#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <atomic>
#include <limits>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>

#include <edge/core/detail/account_traffic.hpp>
#include <edge/core/detail/rate_limit.hpp>
#include <edge/core/sessions.hpp>

namespace tau::edge
{
namespace detail
{
struct session_registry_state
{
    using key = std::pair<std::string, std::string>;

    struct record
    {
        explicit record(const session_meta& session)
            : meta(session)
        {
        }

        session_meta meta;
        account_traffic::binding billing;
        pace::cancellation_source stop;
        // Publish revocation before updating rates, without running cancellation callbacks under the lock.
        std::atomic<bool> revoked{false};
        std::atomic<std::uint64_t> up{0};
        std::atomic<std::uint64_t> down{0};

        void add_to(session_counters& counters) const noexcept
        {
            ++counters.sessions;
            counters.uplink_bytes += up.load(std::memory_order_relaxed);
            counters.downlink_bytes += down.load(std::memory_order_relaxed);
        }
    };

    struct account
    {
        explicit account(const key& identity)
            : identity(identity)
        {
        }

        const key& identity; // stable key in index
        session_counters completed;
        std::list<record> sessions;
        rate_limit uplink;
        rate_limit downlink;

        void set_rates(const session_limit& policy) noexcept
        {
            uplink.set_rate(policy.uplink_bytes_per_second);
            downlink.set_rate(policy.downlink_bytes_per_second);
        }

        void add_live_to(session_counters& counters) const noexcept
        {
            counters.active += sessions.size();
            for (const auto& session : sessions)
            {
                session.add_to(counters);
            }
        }
    };

    explicit session_registry_state(std::size_t limit)
        : idle_limit(limit)
    {
    }

    // Admission, policy changes and mapped-account reservations share one lock. Unmapped I/O and shaping
    // bypass it. Never hold it across a suspension or a cancellation callback.
    std::mutex mutex;
    std::map<key, session_limit> limits;
    account_rules account_limits;
    account_traffic ledger;
    bool restore_closed = false;
    std::multimap<std::chrono::sys_seconds, key> expiry;
    std::map<key, std::list<account>::iterator> index;
    std::list<account> busy;
    std::list<account> idle;
    std::size_t idle_limit;
    session_counters completed;
};
} // namespace detail

namespace
{
using registry = detail::session_registry_state;

std::chrono::sys_seconds now_seconds()
{
    return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
}

std::size_t request_all(const std::vector<pace::cancellation_source>& pending)
{
    // Cancellation can run callbacks that inspect the registry. Never invoke them under the index lock.
    std::size_t requested = 0;
    for (const auto& source : pending)
    {
        requested += source.request_cancellation() ? 1 : 0;
    }
    return requested;
}

/// A live row remains in its account until the last handler or pending operation lets go of it. Moving users to
/// the idle list needs no allocation and leaves their index iterators valid.
struct registration
{
    registration(std::shared_ptr<registry> owner, const session_meta& session)
        : state(std::move(owner))
    {
        std::list<registry::record> staged;
        row = staged.emplace(staged.end(), session);
        registry::key identity{session.inbound_tag, session.user};
        const std::lock_guard lock(state->mutex);
        const auto rule = state->limits.find(identity);
        const session_limit unrestricted;
        const auto& policy = rule == state->limits.end() ? unrestricted : rule->second;
        if (policy.blocked
            || (policy.expires_at != std::chrono::sys_seconds::max() && policy.expires_at <= now_seconds()))
        {
            return;
        }
        // Inbounds identify the authenticated name. Only the node's trusted mapping can grant account access.
        row->meta.account_id = policy.account_id;
        row->meta.device_id = policy.device_id;
        if (policy.max_sessions)
        {
            const auto existing = state->index.find(identity);
            if (existing != state->index.end() && existing->second->sessions.size() >= policy.max_sessions)
            {
                return;
            }
        }
        if (!policy.account_id.empty())
        {
            row->billing =
                state->ledger.prepare(row->meta, detail::account_policy(state->account_limits, policy.account_id));
            if (!row->billing.owner)
            {
                return;
            }
        }
        auto [entry, inserted] = state->index.try_emplace(std::move(identity));
        if (inserted)
        {
            try
            {
                entry->second = state->busy.emplace(state->busy.end(), entry->first);
            }
            catch (...)
            {
                state->index.erase(entry);
                throw;
            }
        }
        else if (entry->second->sessions.empty())
        {
            state->busy.splice(state->busy.end(), state->idle, entry->second);
        }
        if (row->billing.owner)
        {
            state->ledger.admit(row->billing);
        }
        state->restore_closed = true;
        user = entry->second;
        user->set_rates(policy);
        user->sessions.splice(user->sessions.end(), staged);
        accepted = true;
    }

    registration(const registration&) = delete;
    registration& operator=(const registration&) = delete;

    ~registration()
    {
        if (!accepted)
        {
            return;
        }
        const std::lock_guard lock(state->mutex);
        if (row->billing.owner)
        {
            --row->billing.owner->totals.active;
        }
        row->add_to(user->completed);
        row->add_to(state->completed);
        user->sessions.erase(row);
        if (user->sessions.empty())
        {
            state->idle.splice(state->idle.end(), state->busy, user);
            if (state->idle.size() > state->idle_limit)
            {
                const auto oldest = state->index.find(state->idle.front().identity);
                state->idle.pop_front();
                state->index.erase(oldest);
            }
        }
    }

    std::shared_ptr<registry> state;
    std::list<registry::account>::iterator user;
    std::list<registry::record>::iterator row;
    bool accepted = false;
};

[[noreturn]] void quota_exceeded()
{
    throw std::system_error(std::make_error_code(std::errc::permission_denied), "account traffic quota exceeded");
}

// Do not reserve before a blocking receive. An idle read would otherwise prevent the opposite direction
// making progress. A stream can read the remaining prefix, a datagram must be checked at its actual size.
std::size_t read_limit(const registration& entry, std::size_t size)
{
    if (const auto* account = entry.row->billing.owner)
    {
        const std::lock_guard lock(entry.state->mutex);
        const auto& rule = detail::account_policy(entry.state->account_limits, entry.row->meta.account_id);
        if (account->revoked(rule))
        {
            quota_exceeded();
        }
        if (rule.quota_bytes)
        {
            return static_cast<std::size_t>(std::min<std::uint64_t>(size, rule.quota_bytes - account->spent()));
        }
    }
    return size;
}

/// The caller's shared registration keeps both the row and ledger alive until this object commits or unwinds.
class transfer
{
public:
    transfer(const registration& entry, std::size_t size, bool packet = false)
        : entry_(entry)
        , size_(size)
    {
        const auto* account = entry.row->billing.owner;
        if (!account || !size)
        {
            return;
        }
        const std::lock_guard lock(entry.state->mutex);
        const auto& rule = detail::account_policy(entry.state->account_limits, entry.row->meta.account_id);
        auto& ledger = entry.state->ledger;
        const auto left = ledger.available(*account, rule);
        if (!left || (packet && left < size))
        {
            quota_exceeded();
        }
        size_ = static_cast<std::size_t>(std::min<std::uint64_t>(size, left));
        entry.row->billing.owner->reserved += size_;
        ledger.reserved += size_;
        reserved_ = true;
    }

    transfer(const transfer&) = delete;
    transfer& operator=(const transfer&) = delete;

    ~transfer()
    {
        if (reserved_)
        {
            const std::lock_guard lock(entry_.state->mutex);
            release();
        }
    }

    [[nodiscard]] std::size_t size() const noexcept
    {
        return size_;
    }

    void commit(bool uplink) noexcept
    {
        auto& row = *entry_.row;
        auto& bytes = uplink ? row.up : row.down;
        if (!reserved_)
        {
            bytes.fetch_add(size_, std::memory_order_relaxed);
            return;
        }
        const std::lock_guard lock(entry_.state->mutex);
        release();
        entry_.state->ledger.bytes += size_;
        auto field = uplink ? &session_counters::uplink_bytes : &session_counters::downlink_bytes;
        row.billing.owner->totals.*field += size_;
        row.billing.row->*field += size_;
        bytes.fetch_add(size_, std::memory_order_relaxed);
    }

private:
    void release() noexcept
    {
        entry_.row->billing.owner->reserved -= size_;
        entry_.state->ledger.reserved -= size_;
        reserved_ = false;
    }

    const registration& entry_;
    std::size_t size_;
    bool reserved_ = false;
};

template <class Transport>
class metered : public Transport
{
public:
    metered(
        std::unique_ptr<Transport> transport,
        std::shared_ptr<registration> entry,
        std::shared_ptr<void> generation = {}
    )
        : generation_(std::move(generation))
        , inner_(std::move(transport))
        , entry_(std::move(entry))
        , stop_(entry_->row->stop.token())
    {
        // Some transports only wake a pending read on close(). on_cancel runs on this transport's I/O context,
        // even when the request came from a different worker. Its handle unregisters before the transport dies.
        try
        {
            cancelled_ = context().on_cancel(stop_, [this](std::error_code) { close(); });
        }
        catch (...)
        {
            // A concurrent ban may have cancelled the token between admission and callback registration.
            inner_->close();
            throw;
        }
    }

    ~metered() override
    {
        close();
    }

    void close() noexcept override
    {
        if (auto closing = std::exchange(entry_, {}))
        {
            cancelled_.cancel();
            if (waiting_)
            {
                waiting_->request_cancellation();
            }
            inner_->close();
        }
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_->context();
    }

protected:
    [[nodiscard]] std::shared_ptr<registration> current()
    {
        // A ready HTTP request can write again on the same turn, before the posted close has run.
        if (!entry_ || entry_->row->revoked.load(std::memory_order_acquire) || stop_.cancelled())
        {
            close();
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        return entry_;
    }

    pace::task<void> throttle(detail::rate_limit& limit, std::size_t size)
    {
        (void)current();
        if (!waiting_)
        {
            waiting_.emplace();
        }
        co_await pace::with_cancellation(waiting_->token(), limit.acquire(size));
    }

    // QUIC may finish I/O after the request coroutine returns. Keep its outbound alive through destruction.
    std::shared_ptr<void> generation_;
    std::unique_ptr<Transport> inner_;

private:
    std::shared_ptr<registration> entry_;
    pace::cancellation_token stop_;
    std::optional<pace::cancellation_source> waiting_;
    pace::io_context::cancellation_handle cancelled_;
};

class metered_stream final : public metered<stream>
{
public:
    metered_stream(std::unique_ptr<stream> inner, std::shared_ptr<registration> entry, bool backend = false)
        : metered(std::move(inner), std::move(entry))
        , backend_(backend)
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        auto entry = current();
        if (read_interrupted_)
        {
            quota_exceeded();
        }
        const auto size = co_await inner_->read_some(buffer.first(read_limit(*entry, buffer.size())));
        (void)current();
        // A concurrent writer can consume quota while the read waits. If that splits an already-read chunk,
        // never resume beyond its missing suffix, even if another writer later returns a reservation.
        read_interrupted_ = entry->row->billing.owner && size != 0;
        transfer charge(*entry, size);
        auto& limit = backend_ ? entry->user->downlink : entry->user->uplink;
        if (size && limit.enabled())
        {
            co_await throttle(limit, charge.size());
        }
        (void)current();
        charge.commit(!backend_);
        read_interrupted_ = charge.size() < size;
        co_return charge.size();
    }

    pace::task<void> write_all(std::span<const std::byte> buffer) override
    {
        auto entry = current();
        transfer charge(*entry, buffer.size());
        auto& limit = backend_ ? entry->user->uplink : entry->user->downlink;
        if (limit.enabled())
        {
            co_await throttle(limit, charge.size());
        }
        (void)current();
        co_await inner_->write_all(buffer.first(charge.size()));
        charge.commit(backend_);
        if (charge.size() < buffer.size())
        {
            // write_all cannot report success for a prefix, even though it reached the wire.
            quota_exceeded();
        }
    }

    pace::task<void> shutdown_write() override
    {
        auto entry = current();
        co_await inner_->shutdown_write();
    }

private:
    bool backend_;
    bool read_interrupted_ = false;
};

class metered_datagram final : public metered<datagram_session>
{
public:
    metered_datagram(
        std::unique_ptr<datagram_session> inner,
        std::shared_ptr<registration> entry,
        bool backend = false,
        std::shared_ptr<void> generation = {}
    )
        : metered(std::move(inner), std::move(entry), std::move(generation))
        , backend_(backend)
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto entry = current();
        (void)read_limit(*entry, buffer.size());
        auto item = co_await inner_->receive(buffer);
        (void)current();
        transfer charge(*entry, item.size, true);
        auto& limit = backend_ ? entry->user->downlink : entry->user->uplink;
        if (limit.enabled())
        {
            co_await throttle(limit, item.size);
        }
        (void)current();
        charge.commit(!backend_);
        co_return item;
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        auto entry = current();
        transfer charge(*entry, payload.size(), true);
        auto& limit = backend_ ? entry->user->uplink : entry->user->downlink;
        if (limit.enabled())
        {
            co_await throttle(limit, payload.size());
        }
        (void)current();
        co_await inner_->send(peer, payload);
        charge.commit(backend_);
    }

private:
    bool backend_;
};

template <class Wrapper, class Transport, class Handle>
pace::task<void> dispatch(
    std::shared_ptr<registry> state,
    session_handler& next,
    session_meta session,
    std::unique_ptr<Transport> client,
    Handle handle
)
{
    if (!client)
    {
        throw std::invalid_argument("session_registry: missing client");
    }
    auto entry = std::make_shared<registration>(std::move(state), session);
    if (!entry->accepted)
    {
        client->close();
        co_return;
    }
    const auto token = entry->row->stop.token();
    try
    {
        session.account_id = entry->row->meta.account_id;
        session.device_id = entry->row->meta.device_id;
        auto measured = std::make_unique<Wrapper>(std::move(client), entry);
        co_await pace::with_cancellation(
            token,
            [&] { return (next.*handle)(std::move(session), std::move(measured)); }
        );
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled
            || (!token.cancelled() && !entry->row->revoked.load(std::memory_order_acquire)))
        {
            throw;
        }
    }
}
} // namespace

session_registry::session_registry(std::size_t idle_users)
    : state_(std::make_shared<registry>(idle_users))
{
}

void session_registry::set_limits(std::vector<session_limit> limits, std::vector<account_limit> accounts)
{
    std::map<registry::key, session_limit> replacement;
    detail::account_rules policies;
    for (const auto& rule : accounts)
    {
        if (rule.id.empty() || !policies.emplace(rule.id, rule).second)
        {
            throw std::invalid_argument("session limit: empty or duplicate account id");
        }
    }
    std::multimap<std::chrono::sys_seconds, registry::key> expiry;
    const auto now = now_seconds();
    for (auto& item : limits)
    {
        if (item.inbound_tag.empty())
        {
            throw std::invalid_argument("session limit: empty inbound tag");
        }
        if ((!item.account_id.empty() && item.user.empty()) || (!item.device_id.empty() && item.account_id.empty()))
        {
            throw std::invalid_argument("session limit: a device needs an account and an account needs a user");
        }
        registry::key identity{std::move(item.inbound_tag), std::move(item.user)};
        item.blocked = item.blocked || item.expires_at <= now;
        if (!item.blocked && item.expires_at != std::chrono::sys_seconds::max())
        {
            expiry.emplace(item.expires_at, identity);
        }
        if (!replacement.emplace(std::move(identity), std::move(item)).second)
        {
            throw std::invalid_argument("session limit: duplicate inbound and user");
        }
    }
    std::vector<pace::cancellation_source> pending;
    {
        const std::lock_guard lock(state_->mutex);
        const session_limit unrestricted;
        const auto policy_for = [&](const auto& identity) -> const session_limit&
        {
            const auto found = replacement.find(identity);
            return found == replacement.end() ? unrestricted : found->second;
        };
        std::vector<registry::record*> revoked;
        for (auto& user : state_->busy)
        {
            const auto& rule = policy_for(user.identity);
            for (auto& row : user.sessions)
            {
                bool revoke =
                    rule.blocked || row.meta.account_id != rule.account_id || row.meta.device_id != rule.device_id;
                if (const auto* account = row.billing.owner)
                {
                    const auto& next = detail::account_policy(policies, row.meta.account_id);
                    const auto& prior = detail::account_policy(state_->account_limits, row.meta.account_id);
                    const bool lowered =
                        next.quota_bytes && (!prior.quota_bytes || next.quota_bytes < prior.quota_bytes);
                    revoke = revoke || account->revoked(next)
                             || (lowered && account->spent() + account->reserved >= next.quota_bytes);
                }
                if (revoke)
                {
                    pending.push_back(row.stop);
                    revoked.push_back(&row);
                }
            }
        }
        for (auto* row : revoked)
        {
            row->revoked.store(true, std::memory_order_release);
        }
        for (auto& user : state_->busy)
        {
            user.set_rates(policy_for(user.identity));
        }
        state_->limits.swap(replacement);
        state_->account_limits.swap(policies);
        state_->expiry.swap(expiry);
    }
    // Only the sources captured at publication are cancelled, even if another worker has since lifted the ban.
    request_all(pending);
}

std::size_t session_registry::expire(std::chrono::sys_seconds now)
{
    std::vector<pace::cancellation_source> pending;
    {
        const std::lock_guard lock(state_->mutex);
        auto& due = state_->expiry;
        while (!due.empty() && due.begin()->first <= now)
        {
            const auto& identity = due.begin()->second;
            if (const auto active = state_->index.find(identity); active != state_->index.end())
            {
                for (const auto& row : active->second->sessions)
                {
                    pending.push_back(row.stop);
                }
            }
            state_->limits.at(identity).blocked = true;
            due.erase(due.begin());
        }
    }
    return request_all(pending);
}

pace::task<void> session_registry::handle_stream(
    session_handler& next,
    session_meta session,
    std::unique_ptr<stream> client
)
{
    return dispatch<metered_stream>(
        state_,
        next,
        std::move(session),
        std::move(client),
        &session_handler::handle_stream
    );
}

pace::task<void> session_registry::handle_datagram(
    session_handler& next,
    session_meta session,
    std::unique_ptr<datagram_session> client
)
{
    return dispatch<metered_datagram>(
        state_,
        next,
        std::move(session),
        std::move(client),
        &session_handler::handle_datagram
    );
}

namespace
{
template <class Transport, class Dial>
pace::task<std::unique_ptr<Transport>> dial_backend(
    std::shared_ptr<registry> state,
    session_handler& next,
    session_meta session,
    std::string host,
    Dial dial,
    std::shared_ptr<void> generation = {}
)
{
    auto entry = std::make_shared<registration>(std::move(state), session);
    if (!entry->accepted)
    {
        throw std::system_error(std::make_error_code(std::errc::permission_denied));
    }
    const auto token = entry->row->stop.token();
    try
    {
        session.account_id = entry->row->meta.account_id;
        session.device_id = entry->row->meta.device_id;
        auto backend = co_await pace::with_cancellation(token, (next.*dial)(std::move(session), std::move(host)));
        if (!backend)
        {
            throw std::system_error(std::make_error_code(std::errc::connection_refused));
        }
        if constexpr (std::is_same_v<Transport, stream>)
        {
            co_return std::make_unique<metered_stream>(std::move(backend), std::move(entry), true);
        }
        else
        {
            co_return std::make_unique<metered_datagram>(
                std::move(backend),
                std::move(entry),
                true,
                std::move(generation)
            );
        }
    }
    catch (const std::system_error& error)
    {
        if (error.code() == std::errc::operation_canceled && token.cancelled())
        {
            throw std::system_error(std::make_error_code(std::errc::permission_denied));
        }
        throw;
    }
}

} // namespace

bool session_registry::unrestricted(const session_meta& session) const
{
    const std::lock_guard lock(state_->mutex);
    return !state_->limits.contains({session.inbound_tag, session.user});
}

pace::task<std::unique_ptr<stream>> session_registry::connect_stream(
    session_handler& next,
    session_meta session,
    std::string host
)
{
    return dial_backend<stream>(state_, next, std::move(session), std::move(host), &session_handler::connect_stream);
}

pace::task<std::unique_ptr<datagram_session>> session_registry::connect_datagram(
    session_handler& next,
    session_meta session,
    std::string host,
    std::shared_ptr<void> generation
)
{
    return dial_backend<datagram_session>(
        state_,
        next,
        std::move(session),
        std::move(host),
        &session_handler::connect_datagram,
        std::move(generation)
    );
}

std::unique_ptr<stream> session_registry::track_backend(const session_meta& session, std::unique_ptr<stream> backend)
{
    if (!backend)
    {
        return nullptr;
    }
    auto entry = std::make_shared<registration>(state_, session);
    if (!entry->accepted)
    {
        backend->close();
        return nullptr;
    }
    const auto token = entry->row->stop.token();
    try
    {
        return std::make_unique<metered_stream>(std::move(backend), std::move(entry), true);
    }
    catch (const std::system_error& error)
    {
        if (error.code() == std::errc::operation_canceled && token.cancelled())
        {
            return nullptr;
        }
        throw;
    }
}

std::vector<active_session> session_registry::active() const
{
    return active_page(0, std::numeric_limits<std::size_t>::max()).items;
}

session_page<active_session> session_registry::active_page(std::size_t offset, std::size_t limit) const
{
    const std::lock_guard lock(state_->mutex);
    session_page<active_session> result;
    for (const auto& user : state_->busy)
    {
        for (const auto& row : user.sessions)
        {
            if (result.total++ < offset || result.items.size() == limit)
            {
                continue;
            }
            result.items.push_back({
                .meta = row.meta,
                .uplink_bytes = row.up.load(std::memory_order_relaxed),
                .downlink_bytes = row.down.load(std::memory_order_relaxed),
                .cancel_requested = row.stop.token().cancelled(),
            });
        }
    }
    return result;
}

session_counters session_registry::totals() const
{
    const std::lock_guard lock(state_->mutex);
    auto result = state_->completed;
    for (const auto& user : state_->busy)
    {
        user.add_live_to(result);
    }
    return result;
}

session_counters session_registry::totals(std::string_view inbound_tag, std::string_view user) const
{
    const std::lock_guard lock(state_->mutex);
    const auto found = state_->index.find({std::string(inbound_tag), std::string(user)});
    if (found == state_->index.end())
    {
        return {};
    }
    const auto& account = *found->second;
    auto result = account.completed;
    account.add_live_to(result);
    return result;
}

std::vector<traffic_record> session_registry::traffic() const
{
    return traffic_page(0, max_traffic_records).items;
}

session_page<traffic_record> session_registry::traffic_page(
    std::size_t offset,
    std::size_t limit,
    std::optional<std::uint64_t> period
) const
{
    const std::lock_guard lock(state_->mutex);
    return state_->ledger.snapshot(offset, limit, period);
}

std::uint64_t session_registry::billing_period() const
{
    const std::lock_guard lock(state_->mutex);
    return state_->ledger.period.value_or(0);
}

session_counters session_registry::account_totals(std::string_view account_id) const
{
    const std::lock_guard lock(state_->mutex);
    const auto found = state_->ledger.accounts.find(account_id);
    return found != state_->ledger.accounts.end() ? found->second.totals : session_counters{};
}

void session_registry::set_billing_period(std::uint64_t period)
{
    const std::lock_guard lock(state_->mutex);
    if (state_->restore_closed)
    {
        throw std::logic_error("traffic: set the billing period before restore or the first session");
    }
    if (period < state_->ledger.period.value_or(0))
    {
        throw std::invalid_argument("traffic: billing period cannot decrease");
    }
    if (period)
    {
        state_->ledger.period = period;
    }
}

void session_registry::restore_traffic(std::vector<traffic_record> records)
{
    const std::lock_guard lock(state_->mutex);
    if (state_->restore_closed)
    {
        throw std::logic_error("traffic: restore is only permitted once, before the first session");
    }
    detail::account_traffic incoming;
    incoming.period = state_->ledger.period;
    incoming.restore(std::move(records));
    state_->ledger = std::move(incoming);
    state_->restore_closed = true;
}

namespace
{
template <class Predicate>
std::size_t cancel_matching(registry& state, Predicate predicate)
{
    std::vector<pace::cancellation_source> pending;
    {
        const std::lock_guard lock(state.mutex);
        for (const auto& user : state.busy)
        {
            for (const auto& row : user.sessions)
            {
                if (predicate(row.meta))
                {
                    pending.push_back(row.stop);
                }
            }
        }
    }
    return request_all(pending);
}
} // namespace

std::size_t session_registry::cancel_user(std::string_view inbound_tag, std::string_view user)
{
    return cancel_matching(
        *state_,
        [&](const auto& meta) { return meta.inbound_tag == inbound_tag && meta.user == user; }
    );
}

std::size_t session_registry::cancel_account(std::string_view account_id, std::string_view device_id)
{
    return cancel_matching(
        *state_,
        [&](const auto& meta)
        {
            return !account_id.empty() && meta.account_id == account_id
                   && (device_id.empty() || device_id == meta.device_id);
        }
    );
}

bool session_registry::cancel_session(std::uint64_t id)
{
    return cancel_matching(*state_, [id](const auto& meta) { return id && meta.id == id; }) != 0;
}
} // namespace tau::edge
