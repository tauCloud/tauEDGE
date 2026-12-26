#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/net/relay.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/tls.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <list>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/publishing.hpp>
#include <edge/services/tunnel/frp.hpp>
#include <edge/services/tunnel/site_directory.hpp>
#include <edge/services/tunnel/tunnel.hpp>
#include <edge/services/tunnel/udp.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::services::tunnel
{
namespace
{
using namespace std::chrono_literals;
namespace crypto = pace::crypto;
using wire = pace::tls::stream;
using socket = pace::tcp::stream;

constexpr auto handshake_timeout = 8s;
constexpr auto dial_timeout = 5s;
constexpr std::size_t max_connections = 256;
constexpr std::size_t max_services = 32;
constexpr char site_protocol[] = "tauedge-site/1";
constexpr char tcp_protocol[] = "tauedge-tunnel/1";
constexpr char udp_protocol[] = "tauedge-tunnel-udp/1";
constexpr std::size_t max_relays = 128;
constexpr pace::relay_options relay_limits{.idle_timeout = 10min, .linger = 30s};

// One TLS connection carries one assignment. No address, port or credential is sent over the wire.
constexpr std::byte ready{1};
constexpr std::byte start{2};
constexpr std::byte opened{3};
using challenge = std::array<std::byte, 32>;

const char* protocol(const options& settings)
{
    if (settings.network != "tcp" && settings.network != "udp")
    {
        throw std::invalid_argument("tunnel: expected network tcp or udp");
    }
    if (settings.directory)
    {
        return site_protocol;
    }
    return settings.network == "udp" ? udp_protocol : tcp_protocol;
}

std::string proof_prefix(const options& settings)
{
    // Directory grants can change on a credentials-only reload. Bind the grant from
    // the selected credentials when generating the proof, independently of the listener.
    return std::string(settings.network == "udp" ? udp_protocol : tcp_protocol) + "\n" + settings.tag;
}

pace::tls::config configure(const options& settings)
{
    if (settings.directory)
    {
        if (settings.frp || settings.network != "tcp" || settings.tag.find_first_of("\r\n") != std::string::npos)
        {
            throw std::invalid_argument("directory requires a native TCP registration");
        }
        (void)site_directory(*settings.directory, settings.node_id, settings.server);
    }
    if (settings.tag.empty() || settings.tag.size() > 255 || !settings.pool_size || settings.pool_size > 64)
    {
        throw std::invalid_argument("tunnel: require a tag of 1 to 255 bytes and pool_size in 1..64");
    }
    if (settings.token.size() < 32 || settings.token.size() > 4096
        || settings.token.find_first_of("\r\n\0", 0, 3) != std::string::npos)
    {
        throw std::invalid_argument("tunnel: require one token of 32 to 4096 bytes");
    }
    if (!settings.endpoint.port || !detail::is_numeric_host(settings.endpoint.host)
        || (!settings.server && detail::is_unspecified_host(settings.endpoint.host)))
    {
        throw std::invalid_argument("tunnel: expected a numeric endpoint with a nonzero port");
    }
    const bool priv = settings.frp && (settings.network == "stcp" || settings.network == "xtcp");
    if (priv
        && (settings.secret.size() < 32 || settings.secret.size() > 4096 || settings.secret == settings.token
            || settings.secret.find_first_of("\r\n\0", 0, 3) != std::string::npos))
    {
        throw std::invalid_argument("frp: independent private secret of 32 to 4096 bytes required");
    }
    if (settings.network == "xtcp" && !settings.server)
    {
        auto ip = tau::tun::ip_address::parse(settings.bind);
        if (!ip || ip->size() != 4 || settings.bind == "0.0.0.0" || settings.stun.size() != 2 || settings.allow.empty())
        {
            throw std::invalid_argument("frp: concrete IPv4 bind, two STUN endpoints and allow required");
        }
        for (auto& value : settings.allow)
        {
            if (auto prefix = tau::tun::ip_prefix::parse(value);
                !prefix || (settings.xtcp_random_ports && (prefix->address.size() != 4 || prefix->length != 32)))
            {
                throw std::invalid_argument("frp: invalid allow CIDR (random ports require exact IPv4 addresses)");
            }
        }
    }
    if (!(priv && settings.server && settings.local.host.empty())
        && (!settings.local.port || (settings.local.host != "127.0.0.1" && settings.local.host != "::1")))
    {
        throw std::invalid_argument("tunnel: local must use 127.0.0.1 or ::1 and a nonzero port");
    }
    if (settings.network != "udp" && settings.local == settings.endpoint)
    {
        throw std::invalid_argument("tunnel: local and endpoint must differ");
    }
    pace::tls::config tls;
    tls.version = pace::tls::protocol_version::tls13;
    if (settings.tcp_mux && !settings.frp)
    {
        throw std::invalid_argument("tunnel: tcp_mux is only available for frp");
    }
    if (settings.frp)
    {
        const bool web = settings.network == "http" || settings.network == "https";
        if (web ? !detail::canonical_route_host(settings.domain, true)
                : (!settings.domain.empty() || (settings.network != "tcp" && settings.network != "udp" && !priv)))
        {
            throw std::invalid_argument("frp: expected tcp/udp or http/https with one DNS name");
        }
        if ((settings.server || web || priv) == (settings.remote_port != 0))
        {
            throw std::invalid_argument("frp: only a tcp or udp client supplies a nonzero remote_port");
        }
    }
    else
    {
        tls.alpn = {protocol(settings)};
    }
    if (settings.server)
    {
        tls.identity = std::make_shared<const crypto::credentials>(
            crypto::certificates_from_pem(settings.certificate_pem),
            pace::as_bytes(settings.key_pem)
        );
    }
    else
    {
        if (settings.network == "xtcp" && !settings.visitor)
        {
            tls.identity = std::make_shared<const crypto::credentials>(
                crypto::certificates_from_pem(settings.certificate_pem),
                pace::as_bytes(settings.key_pem)
            );
        }
        if (!settings.server_name.empty() && !detail::canonical_route_host(settings.server_name))
        {
            throw std::invalid_argument("tunnel: invalid TLS server_name");
        }
        if (!settings.ca_pem.empty())
        {
            pace::tls::load_verify_pem(tls, settings.ca_pem);
        }
    }
    return tls;
}

struct credentials
{
    explicit credentials(options& settings)
        : tls(configure(settings))
    {
        if (settings.directory)
        {
            directory = std::make_shared<site_directory>(*settings.directory, settings.node_id, settings.server);
        }
        token.assign(pace::as_bytes(settings.token));
        crypto::erase(std::as_writable_bytes(std::span(settings.token)));
        crypto::erase(std::as_writable_bytes(std::span(settings.key_pem)));
    }

    pace::tls::config tls;
    crypto::secret_buffer token;
    pace::cancellation_source revoked;
    std::shared_ptr<site_directory> directory;
};

void require(bool valid)
{
    if (!valid)
    {
        throw std::system_error(std::make_error_code(std::errc::protocol_error), "tunnel: invalid handshake");
    }
}

pace::task<void> expect(wire& stream, std::byte code)
{
    std::byte value{};
    co_await pace::read_exact(stream, std::span(&value, 1));
    require(value == code);
}

pace::task<void> send(wire& stream, std::byte code)
{
    co_await stream.write_all(std::span(&code, 1));
}

template <class Count>
struct count_guard
{
    Count& count;

    ~count_guard()
    {
        --count;
    }
};
} // namespace

void validate(const options& settings)
{
    (void)configure(settings);
}

struct service::state
{
    state(pace::io_context& io, options settings)
        : io(io)
        , identity(std::make_shared<credentials>(settings))
        , endpoint{settings.endpoint.host, settings.endpoint.port}
        , local{settings.local.host, settings.local.port}
        , peer(settings.server_name.empty() ? endpoint.address : settings.server_name)
        , prefix(proof_prefix(settings))
        , pool_size(settings.pool_size)
        , datagrams(settings.network == "udp")
    {
        if (settings.server)
        {
            if (datagrams)
            {
                udp.emplace(io, pace::udp::endpoint{local.address, local.port});
            }
            else
            {
                local_listener.emplace(io, local);
            }
        }
    }

    // An offer lives in its server coroutine until the local accept loop claims it or the peer goes away.
    // Both loops run on the same context. No unassigned local connections are queued.
    struct offer
    {
        explicit offer(state& owner)
            : owner(owner)
            , assigned(owner.io)
            , connected(owner.io)
            , position(owner.idle.insert(owner.idle.end(), this))
        {
            ++owner.available;
        }

        ~offer()
        {
            if (position != owner.idle.end())
            {
                unlink();
            }
        }

        void claim()
        {
            unlink();
            assigned.set();
        }

        void unlink()
        {
            owner.idle.erase(position);
            position = owner.idle.end();
            --owner.available;
        }

        state& owner;
        pace::async_event assigned;
        pace::async_event connected;
        std::optional<socket> client;
        std::unique_ptr<datagram_session> source;
        std::list<offer*>::iterator position;
    };

    crypto::secret_buffer proof(const challenge& nonce, const credentials& access) const
    {
        auto message = prefix;
        if (access.directory)
        {
            message = std::string(site_protocol) + "\n" + access.directory->binding() + "\n" + prefix;
        }
        message.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
        return crypto::hmac(crypto::hash::sha256, access.token, pace::as_bytes(message));
    }

    void revoke() noexcept
    {
        while (!idle.empty())
        {
            idle.front()->unlink();
        }
        if (udp)
        {
            udp->revoke();
        }
        if (identity->directory)
        {
            identity->directory->revoke();
        }
        identity->revoked.request_cancellation();
    }

    std::shared_ptr<credentials> refreshed(options& next) const
    {
        if (!next.server || !is_server() || prefix != proof_prefix(next) || endpoint.address != next.endpoint.host
            || endpoint.port != next.endpoint.port || local.address != next.local.host || local.port != next.local.port)
        {
            throw std::invalid_argument("tunnel: credential updates require the same server and listener addresses");
        }
        auto replacement = std::make_shared<credentials>(next);
        if (identity->tls.identity->chain() == replacement->tls.identity->chain()
            && crypto::constant_time_equal(identity->token, replacement->token)
            && ((!identity->directory && !replacement->directory)
                || (identity->directory && replacement->directory
                    && identity->directory->grant == replacement->directory->grant
                    && identity->directory->node == replacement->directory->node)))
        {
            return identity;
        }
        if (identity->directory && replacement->directory)
        {
            replacement->directory->inherit_versions(*identity->directory);
        }
        return replacement;
    }

    bool is_server() const noexcept
    {
        return local_listener || udp;
    }

    pace::task<void> serve_work(wire& stream, const credentials& access, std::chrono::seconds lifetime)
    {
        stop.token().throw_if_cancelled();
        access.revoked.token().throw_if_cancelled();
        require(identity.get() == &access);
        offer next(*this);
        // Read while waiting for assignment so an idle client that disconnects is removed immediately.
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                (void)group.spawn(
                    [&]() -> pace::task<void>
                    {
                        co_await expect(stream, opened);
                        require(next.client || next.source);
                        next.connected.set();
                    }
                );
                co_await pace::with_deadline(
                    pace::deadline::after(lifetime),
                    [&]() -> pace::task<void> { co_await next.assigned.wait(); }
                );
                co_await pace::with_deadline(
                    pace::deadline::after(handshake_timeout),
                    [&]() -> pace::task<void>
                    {
                        co_await send(stream, start);
                        co_await next.connected.wait();
                    }
                );
            }
        );
        if (next.source)
        {
            co_await relay_udp(stream, *next.source);
        }
        else
        {
            (void)co_await pace::relay(*next.client, stream, relay_limits);
        }
    }

    pace::task<void> accept_local()
    {
        if (udp)
        {
            std::vector<std::byte> buffer(65536);
            for (;;)
            {
                auto incoming = co_await udp->receive_new(buffer);
                if (!idle.empty())
                {
                    auto& next = *idle.front();
                    next.source = udp->assign(std::move(incoming.sender), std::span(buffer).first(incoming.size));
                    next.claim();
                }
            }
        }
        for (;;)
        {
            auto incoming = co_await local_listener->accept();
            if (idle.empty() || (identity->directory && !identity->directory->live()))
            {
                incoming.close();
                continue;
            }
            auto& next = *idle.front();
            next.client.emplace(std::move(incoming));
            next.claim();
        }
    }

    // A distinct authenticated control connection renews the lease. Work channels carry
    // its revision so a retired origin pool cannot be used with a new snapshot.
    pace::task<void> serve_site(wire& stream, const credentials& access, std::chrono::seconds lifetime)
    {
        auto& directory = *access.directory;
        std::array<std::byte, 9> header{};
        co_await pace::with_deadline(pace::deadline::after(handshake_timeout), pace::read_exact(stream, header));
        std::uint64_t revision = 0;
        for (auto byte : std::span(header).subspan(1))
        {
            revision = (revision << 8) | std::to_integer<unsigned>(byte);
        }
        if (header.front() == std::byte{1})
        {
            require(revision == 0);
            co_await directory.receive(stream);
            co_return;
        }
        auto active = directory.attach(revision);
        require(header.front() == std::byte{2} && active);
        co_await pace::with_cancellation(active->token(), serve_work(stream, access, lifetime));
    }

    pace::task<void> connect_work(wire& stream, bool control = false)
    {
        co_await stream.connect(endpoint, peer);
        require(stream.selected_protocol() == identity->tls.alpn.front());
        challenge nonce{};
        co_await pace::read_exact(stream, nonce);
        const auto response = proof(nonce, *identity);
        co_await stream.write_all(response);
        co_await expect(stream, ready);
        if (identity->directory)
        {
            std::array<std::byte, 9> header{};
            header.front() = control ? std::byte{1} : std::byte{2};
            if (!control)
            {
                auto revision = identity->directory->grant.revision;
                for (auto i = header.size() - 1; i; --i)
                {
                    header[i] = std::byte(revision & 255);
                    revision >>= 8;
                }
            }
            co_await stream.write_all(header);
        }
    }

    pace::task<void> forward(wire stream)
    {
        count_guard release{connections};
        try
        {
            if (datagrams)
            {
                auto destination = udp_target(io, {local.address, local.port});
                co_await pace::with_deadline(pace::deadline::after(dial_timeout), send(stream, opened));
                co_await relay_udp(stream, *destination);
                co_return;
            }
            auto destination =
                co_await pace::with_deadline(pace::deadline::after(dial_timeout), pace::tcp::connect(local));
            co_await pace::with_deadline(pace::deadline::after(dial_timeout), send(stream, opened));
            (void)co_await pace::relay(stream, destination, relay_limits);
        }
        catch (const std::system_error&)
        {
            // Failure of the fixed local service must not stop the remaining pool.
        }
    }

    pace::task<void> announce_site()
    {
        const auto cancelled = co_await pace::this_task::cancellation();
        auto retry = 250ms;
        for (;;)
        {
            cancelled.throw_if_cancelled();
            try
            {
                wire stream(io, identity->tls);
                co_await pace::with_deadline(pace::deadline::after(handshake_timeout), connect_work(stream, true));
                co_await identity->directory->publish(stream);
            }
            catch (const std::system_error&)
            {
                cancelled.throw_if_cancelled();
            }
            co_await pace::sleep_for(retry);
            retry = std::min(5000ms, retry * 2);
        }
    }

    pace::task<void> client_worker(pace::task_group& group)
    {
        const auto cancelled = co_await pace::this_task::cancellation();
        auto retry = 250ms;
        for (;;)
        {
            cancelled.throw_if_cancelled();
            if (connections >= max_relays || (identity->directory && !identity->directory->advertising()))
            {
                co_await pace::sleep_for(100ms);
                continue;
            }
            try
            {
                wire stream(io, identity->tls);
                co_await pace::with_deadline(pace::deadline::after(handshake_timeout), connect_work(stream));
                retry = 250ms;
                {
                    ++available;
                    count_guard decrement{available};
                    co_await pace::with_deadline(pace::deadline::after(65s), expect(stream, start));
                }
                if (connections < max_relays)
                {
                    (void)group.spawn(forward(std::move(stream)));
                    ++connections;
                }
                continue;
            }
            catch (const std::system_error&)
            {
                cancelled.throw_if_cancelled();
            }
            co_await pace::sleep_for(retry);
            retry = std::min(5000ms, retry * 2);
        }
    }

    pace::task<void> serve(pace::task_group& group)
    {
        if (is_server())
        {
            co_await accept_local();
            co_return;
        }
        if (identity->directory)
        {
            if (identity->directory->grant.withdrawn)
            {
                co_await announce_site();
                co_return;
            }
            (void)group.spawn(announce_site());
        }
        for (std::size_t i = 1; i < pool_size; ++i)
        {
            (void)group.spawn(client_worker(group));
        }
        co_await client_worker(group);
    }

    static pace::task<void> run(std::shared_ptr<state> self, std::shared_ptr<registration_server> standalone)
    {
        if (&self->io != &pace::this_context() || std::exchange(self->ran, true))
        {
            throw std::logic_error("tunnel: run once on the owning context");
        }

        struct cleanup
        {
            state& owner;

            ~cleanup()
            {
                if (owner.is_server())
                {
                    owner.revoke();
                    if (owner.udp)
                    {
                        owner.udp->close();
                    }
                    else
                    {
                        owner.local_listener->close();
                    }
                }
            }
        } finish{*self};

        try
        {
            co_await pace::with_task_group(
                {.cancellation = self->stop.token()},
                [&](pace::task_group& group)
                {
                    if (standalone)
                    {
                        (void)group.spawn(standalone->run());
                    }
                    return group.own(self)->serve(group);
                }
            );
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::operation_canceled || !self->stop.token().cancelled())
            {
                throw;
            }
        }
    }

    pace::io_context& io;
    std::shared_ptr<credentials> identity;
    pace::tcp::endpoint endpoint;
    pace::tcp::endpoint local;
    std::string peer;
    std::string prefix;
    std::size_t pool_size;
    bool datagrams;
    std::optional<pace::tcp::listener> local_listener;
    std::optional<udp_listener> udp;
    std::list<offer*> idle;
    std::size_t connections = 0;
    std::atomic<std::size_t> available{0};
    pace::cancellation_source stop;
    bool ran = false;
};

service::service(pace::io_context& io, options settings, registration_server* shared)
{
    if (settings.frp)
    {
        if (shared)
        {
            throw std::invalid_argument("frp: expected a dedicated TLS endpoint");
        }
        auto tls = configure(settings);
        frp_ = std::make_shared<frp_service>(io, std::move(settings), std::move(tls));
        return;
    }
    if (shared && (!settings.server || shared->endpoint() != settings.endpoint))
    {
        throw std::invalid_argument("tunnel: expected a server on the shared endpoint");
    }
    if (settings.server && !shared)
    {
        standalone_ = std::make_shared<registration_server>(io, settings.endpoint, settings.dual_stack);
    }
    state_ = std::make_shared<state>(io, std::move(settings));
    if (standalone_)
    {
        standalone_->prepare_update({{this, {}}})();
    }
}

service::~service()
{
    stop();
}

pace::task<void> service::run()
{
    return frp_ ? frp_->run() : state::run(state_, standalone_);
}

void service::stop() noexcept
{
    if (frp_)
    {
        frp_->stop();
        return;
    }
    state_->stop.request_cancellation();
}

std::optional<target> service::http_origin() const
{
    if (state_ && state_->local_listener && available()
        && (!state_->identity->directory || state_->identity->directory->live()))
    {
        return target{state_->local.address, state_->local.port};
    }
    return {};
}

std::optional<origin_status> service::origin() const
{
    if (state_ && state_->local_listener && state_->identity->directory)
    {
        return state_->identity->directory->status();
    }
    return {};
}

std::uint64_t service::object_version(std::string_view path) const
{
    return state_ && state_->identity->directory ? state_->identity->directory->version(path) : 0;
}

std::shared_ptr<const void> service::registration() const noexcept
{
    return state_ ? state_->identity->directory : nullptr;
}

bool service::started() noexcept
{
    return !state_ || !state_->identity->directory || state_->identity->directory->start_request();
}

void service::finished(std::uint64_t us, bool success) noexcept
{
    if (state_ && state_->identity->directory)
    {
        state_->identity->directory->finish_request(us, success);
    }
}

bool service::available() const noexcept
{
    if (frp_)
    {
        return frp_->available();
    }
    return !state_->stop.token().cancelled() && state_->available.load(std::memory_order_relaxed) != 0;
}

std::function<void()> service::prepare_update(options next)
{
    if (frp_)
    {
        auto tls = configure(next);
        return frp_->prepare_update(std::move(next), std::move(tls));
    }
    if (!standalone_)
    {
        throw std::invalid_argument("tunnel: update shared labels through their registration server");
    }
    std::vector<registration_server::member> members;
    members.push_back({this, std::move(next)});
    return standalone_->prepare_update(std::move(members));
}

namespace
{
// Compare effective HMAC keys, including equivalent encodings after HMAC's key normalization.
void check_group(const std::vector<std::shared_ptr<credentials>>& group)
{
    if (group.empty() || group.size() > max_services)
    {
        throw std::invalid_argument("tunnel: expected 1 to 32 labels per TLS endpoint");
    }
    std::vector<crypto::secret_buffer> fingerprints;
    for (const auto& access : group)
    {
        if (!access->tls.identity || access->tls.identity->chain() != group.front()->tls.identity->chain())
        {
            throw std::invalid_argument("tunnel: server labels sharing a TLS endpoint need the same certificate chain");
        }
        auto marker = crypto::hmac(crypto::hash::sha256, access->token, pace::as_bytes("tauedge/tunnel/token-check"));
        for (const auto& previous : fingerprints)
        {
            if (crypto::constant_time_equal(marker, previous))
            {
                throw std::invalid_argument("tunnel: server labels sharing a TLS endpoint need distinct tokens");
            }
        }
        fingerprints.push_back(std::move(marker));
    }
}
} // namespace

void validate_group(std::vector<options> entries)
{
    std::vector<std::shared_ptr<credentials>> group;
    for (auto& settings : entries)
    {
        group.push_back(std::make_shared<credentials>(settings));
    }
    check_group(group);
}

struct registration_server::state
{
    struct route
    {
        std::shared_ptr<service::state> local;
        std::shared_ptr<credentials> access;
        bool operator==(const route&) const = default;
    };

    struct table
    {
        std::vector<route> routes;
        pace::tls::config tls;
        pace::cancellation_source changed;
    };

    state(pace::io_context& io, target endpoint, bool dual_stack)
        : endpoint(std::move(endpoint))
        , listener(io, {dual_stack ? "::" : this->endpoint.host, this->endpoint.port}, {.ipv6_only = !dual_stack})
    {
    }

    static pace::task<route> authenticate(wire& stream, const table& entries, challenge& nonce)
    {
        co_await stream.handshake();
        const auto network = stream.selected_protocol();
        require(network == tcp_protocol || network == udp_protocol || network == site_protocol);
        crypto::random_bytes(nonce);
        co_await stream.write_all(nonce);
        std::array<std::byte, 32> response{};
        co_await pace::read_exact(stream, response);
        // Preserve the single-label wire format. Always check the complete bounded set for this ALPN.
        route selected;
        for (const auto& entry : entries.routes)
        {
            if (network == entry.access->tls.alpn.front())
            {
                const auto expected = entry.local->proof(nonce, *entry.access);
                if (crypto::constant_time_equal(response, expected))
                {
                    require(!selected.local);
                    selected = entry;
                }
            }
        }
        require(selected.local != nullptr);
        entries.changed.token().throw_if_cancelled();
        co_await send(stream, ready);
        co_return selected;
    }

    pace::task<void> accept_work(socket incoming, std::shared_ptr<table> entries)
    {
        count_guard release{connections};
        try
        {
            wire stream(std::move(incoming), entries->tls, pace::tls::role::server);
            challenge nonce{};
            auto service = co_await pace::with_options(
                {.cancellation = entries->changed.token(), .deadline = pace::deadline::after(handshake_timeout)},
                authenticate(stream, *entries, nonce)
            );
            // Check again after READY. A reload may have retired the snapshot while that write was pending.
            require(current == entries && service.local->identity == service.access);
            entries.reset(); // A live relay must not retain unrelated listeners or old allowlists.
            const auto lifetime = 40s + std::chrono::seconds(std::to_integer<unsigned>(nonce.front()) % 20);
            co_await pace::with_cancellation(
                service.access->revoked.token(),
                service.access->directory ? service.local->serve_site(stream, *service.access, lifetime)
                                          : service.local->serve_work(stream, *service.access, lifetime)
            );
        }
        catch (const std::system_error&)
        {
            // Failed authentication, revocation and relay errors affect only this work connection.
        }
    }

    pace::task<void> accept_loop(pace::task_group& group)
    {
        for (;;)
        {
            auto incoming = co_await listener.accept();
            if (connections >= max_connections)
            {
                incoming.close();
                continue;
            }
            (void)group.spawn(accept_work(std::move(incoming), current));
            ++connections;
        }
    }

    static pace::task<void> run(std::shared_ptr<state> self)
    {
        if (!self->current || std::exchange(self->ran, true))
        {
            throw std::logic_error("tunnel: register services before running a TLS endpoint once");
        }

        struct cleanup
        {
            state& owner;

            ~cleanup()
            {
                owner.listener.close();
            }
        } finish{*self};

        try
        {
            co_await pace::with_task_group(
                {.cancellation = self->stop.token()},
                [&](pace::task_group& group) { return group.own(self)->accept_loop(group); }
            );
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::operation_canceled || !self->stop.token().cancelled())
            {
                throw;
            }
        }
    }

    target endpoint;
    pace::tcp::listener listener;
    std::shared_ptr<table> current;
    std::size_t connections = 0;
    pace::cancellation_source stop;
    bool ran = false;
};

registration_server::registration_server(pace::io_context& io, target endpoint, bool dual_stack)
    : state_(std::make_shared<state>(io, std::move(endpoint), dual_stack))
{
}

registration_server::~registration_server()
{
    stop();
}

const target& registration_server::endpoint() const noexcept
{
    return state_->endpoint;
}

std::function<void()> registration_server::prepare_update(std::vector<member> members)
{
    auto next = std::make_shared<state::table>();
    std::vector<std::shared_ptr<credentials>> group;
    for (auto& member : members)
    {
        if (!member.item)
        {
            throw std::invalid_argument("tunnel: missing server service");
        }
        auto local = member.item->state_;
        if (!local || !local->is_server() || local->endpoint.address != endpoint().host
            || local->endpoint.port != endpoint().port)
        {
            throw std::invalid_argument("tunnel: service must belong to this TLS endpoint");
        }
        auto access = member.refresh ? local->refreshed(*member.refresh) : local->identity;
        group.push_back(access);
        next->routes.push_back({std::move(local), std::move(access)});
    }
    check_group(group);
    auto previous = state_->current;
    if (previous && std::ranges::is_permutation(previous->routes, next->routes))
    {
        return {};
    }
    next->tls = group.front()->tls;
    next->tls.alpn.clear();
    for (const auto& access : group)
    {
        const auto& protocol = access->tls.alpn.front();
        if (std::ranges::find(next->tls.alpn, protocol) == next->tls.alpn.end())
        {
            next->tls.alpn.push_back(protocol);
        }
    }

    return [owner = state_, previous = std::move(previous), next = std::move(next)]() noexcept
    {
        if (owner->current != previous)
        {
            return;
        }
        owner->current = next;
        if (previous)
        {
            previous->changed.request_cancellation();
            for (const auto& old : previous->routes)
            {
                if (std::ranges::find(next->routes, old) == next->routes.end())
                {
                    old.local->revoke();
                }
            }
        }
        for (const auto& entry : next->routes)
        {
            entry.local->identity = entry.access;
        }
    };
}

pace::task<void> registration_server::run()
{
    return state::run(state_);
}

void registration_server::stop() noexcept
{
    state_->stop.request_cancellation();
}
} // namespace tau::edge::services::tunnel
