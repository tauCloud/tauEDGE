#include <pace/http1/protocol.hpp>
#include <pace/net/any_stream.hpp>
#include <pace/runtime/ascii.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <format>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/tls.hpp>
#include <edge/core/outbound/urltest.hpp>

namespace tau::edge
{
namespace
{
using clock = std::chrono::steady_clock;

/// The parts of the probe URL a GET needs.
struct probe_url
{
    bool secure = false;
    std::string host;
    std::uint16_t port = 0;
    /// Path and query.
    std::string target = "/";
    /// The Host header: the URL's authority without userinfo.
    std::string authority;
};

probe_url parse_probe(std::string_view url)
{
    const auto invalid = [&]
    {
        return std::invalid_argument(std::format("urltest: \"{}\" is not an http:// or https:// URL with a host", url));
    };
    probe_url probe;
    const auto scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos)
    {
        throw invalid();
    }
    const auto scheme = pace::ascii::to_lower(std::string(url.substr(0, scheme_end)));
    if (scheme == "https")
    {
        probe.secure = true;
    }
    else if (scheme != "http")
    {
        throw invalid();
    }
    auto rest = url.substr(scheme_end + 3);
    const auto authority_end = rest.find_first_of("/?#");
    const auto authority = rest.substr(0, authority_end);
    if (authority_end != std::string_view::npos)
    {
        auto target = rest.substr(authority_end);
        target = target.substr(0, target.find('#'));
        if (target.starts_with('?'))
        {
            probe.target = "/" + std::string(target);
        }
        else if (!target.empty())
        {
            probe.target = std::string(target);
        }
    }
    if (authority.empty() || authority.find('@') != std::string_view::npos)
    {
        throw invalid();
    }
    probe.authority = std::string(authority);
    std::string_view port_text;
    if (authority.starts_with('['))
    {
        const auto close = authority.find(']');
        if (close == std::string_view::npos)
        {
            throw invalid();
        }
        probe.host = std::string(authority.substr(1, close - 1));
        const auto after = authority.substr(close + 1);
        if (!after.empty())
        {
            if (!after.starts_with(':'))
            {
                throw invalid();
            }
            port_text = after.substr(1);
        }
    }
    else
    {
        const auto colon = authority.rfind(':');
        probe.host = std::string(authority.substr(0, colon));
        if (colon != std::string_view::npos)
        {
            port_text = authority.substr(colon + 1);
        }
    }
    probe.port = probe.secure ? 443 : 80;
    if (!port_text.empty())
    {
        const auto [end, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), probe.port);
        if (error != std::errc{} || end != port_text.data() + port_text.size() || probe.port == 0)
        {
            throw invalid();
        }
    }
    if (probe.host.empty())
    {
        throw invalid();
    }
    return probe;
}
} // namespace

namespace detail
{
struct urltest_state
{
    struct measurement
    {
        std::optional<std::chrono::milliseconds> delay;
        clock::time_point tested{};
    };

    std::string tag;
    std::vector<outbound*> members;
    urltest_options options;
    probe_url probe;
    std::atomic<outbound*> selected;

    mutable std::mutex mutex;
    std::vector<measurement> results; ///< By member index, guarded by `mutex`.

    std::atomic<bool> loop_running{false};
    pace::cancellation_source stop;
    std::atomic<clock::rep> last_used{0};

    /// sing-box's choice: keep the current member unless one is faster by more than the tolerance; the first member
    /// while nothing was measured. Call with `mutex` held.
    outbound* choose() const
    {
        outbound* best = nullptr;
        std::chrono::milliseconds best_delay{};
        const auto current = selected.load(std::memory_order_acquire);
        for (std::size_t i = 0; i < members.size(); ++i)
        {
            if (members[i] == current && results[i].delay)
            {
                best = current;
                best_delay = *results[i].delay;
            }
        }
        for (std::size_t i = 0; i < members.size(); ++i)
        {
            const auto& delay = results[i].delay;
            if (delay && (!best || best_delay > *delay + options.tolerance))
            {
                best = members[i];
                best_delay = *delay;
            }
        }
        return best ? best : members.front();
    }

    /// Recomputes the choice; logs a change. Call with `mutex` held.
    void reselect()
    {
        auto* next = choose();
        auto* previous = selected.exchange(next, std::memory_order_acq_rel);
        if (next != previous)
        {
            log::info("urltest \"{}\": now using \"{}\"", tag, next->tag());
        }
    }

    void record(std::size_t index, std::optional<std::chrono::milliseconds> delay, clock::time_point when)
    {
        const std::lock_guard lock(mutex);
        results[index] = {.delay = delay, .tested = when};
    }

    void forget(const outbound* member)
    {
        const std::lock_guard lock(mutex);
        for (std::size_t i = 0; i < members.size(); ++i)
        {
            if (members[i] == member)
            {
                results[i].delay.reset();
            }
        }
        reselect();
    }
};
} // namespace detail

namespace
{
using detail::urltest_state;

/// One GET of the probe through `member`: connect, TLS for https, request, response head.
pace::task<void> fetch_probe(outbound& member, const probe_url& probe)
{
    session_meta session{
        .id = next_session_id(),
        .transport = network::tcp,
        .destination = {probe.host, probe.port},
    };
    auto connection = co_await member.connect(session);
    if (probe.secure)
    {
        outbound_tls_options tls{.enabled = true, .alpn = {"http/1.1"}};
        connection = co_await detail::start_tls(std::move(connection), tls, probe.host);
    }
    pace::http1::limits bounds;
    bounds.max_header_bytes = 16384;
    pace::http1::basic_connection<pace::any_stream> client(detail::owned_stream(std::move(connection)), bounds);
    pace::http::request request{
        .method = "GET",
        .target = probe.target,
        .headers = {{"Host", probe.authority}, {"User-Agent", "tauEDGE"}, {"Accept", "*/*"}},
        .keep_alive = false,
    };
    // Any final status counts. Return at the head even when the origin streams indefinitely.
    pace::http::request_stream probe_body;
    probe_body.receive = [](const pace::http::response&, pace::http::body_reader&) -> pace::task<void> { co_return; };
    (void)co_await client.request(std::move(request), std::move(probe_body));
    client.close();
}

/// Measures one member; empty on failure. Never throws (a task group child that throws would cancel the others).
pace::task<std::optional<std::chrono::milliseconds>> measure(std::shared_ptr<urltest_state> state, std::size_t index)
{
    auto& member = *state->members[index];
    const auto start = clock::now();
    std::optional<std::chrono::milliseconds> delay;
    try
    {
        co_await pace::with_deadline(pace::deadline::after(state->options.timeout), fetch_probe(member, state->probe));
        delay = std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - start);
        log::debug("urltest \"{}\": \"{}\" {} ms", state->tag, member.tag(), delay->count());
    }
    catch (const std::exception& error)
    {
        log::debug("urltest \"{}\": \"{}\" failed: {}", state->tag, member.tag(), error.what());
    }
    catch (...)
    {
        log::debug("urltest \"{}\": \"{}\" failed", state->tag, member.tag());
    }
    state->record(index, delay, clock::now());
    co_return delay;
}

/// Measures the members (all, or with `force` false only those not measured within the interval) concurrently, then
/// chooses again.
pace::task<void> check_members(std::shared_ptr<urltest_state> state, bool force)
{
    std::vector<std::size_t> due;
    {
        const std::lock_guard lock(state->mutex);
        const auto now = clock::now();
        for (std::size_t i = 0; i < state->members.size(); ++i)
        {
            const auto& last = state->results[i];
            if (force || last.tested == clock::time_point{} || now - last.tested >= state->options.interval)
            {
                due.push_back(i);
            }
        }
    }
    if (!due.empty())
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                std::vector<pace::join_handle<std::optional<std::chrono::milliseconds>>> handles;
                handles.reserve(due.size());
                for (const auto index : due)
                {
                    handles.push_back(group.spawn(measure(state, index)));
                }
                for (auto& handle : handles)
                {
                    (void)co_await std::move(handle);
                }
            }
        );
    }
    const std::lock_guard lock(state->mutex);
    state->reselect();
}

pace::task<void> probe_loop(const std::shared_ptr<urltest_state>& state)
{
    for (;;)
    {
        co_await check_members(state, false);
        co_await pace::sleep_for(state->options.interval);
        const auto idle = clock::now() - clock::time_point(clock::duration(state->last_used.load()));
        if (idle >= state->options.idle_timeout)
        {
            log::debug("urltest \"{}\": idle, measuring stops", state->tag);
            co_return;
        }
    }
}

/// The measuring loop (see urltest_outbound): a root task, so it never throws.
pace::task<void> run_loop(std::shared_ptr<urltest_state> state)
{
    struct running
    {
        urltest_state& state;

        ~running()
        {
            state.loop_running.store(false, std::memory_order_release);
        }
    } guard{*state};

    try
    {
        co_await pace::with_cancellation(state->stop.token(), probe_loop(state));
    }
    catch (...)
    {
        // Cancelled with its context; the next session starts a new loop.
    }
}

/// Marks the group used and starts the measuring loop on the caller's context when none runs.
void touch(const std::shared_ptr<urltest_state>& state)
{
    if (state->stop.token().cancelled())
    {
        return;
    }
    state->last_used.store(clock::now().time_since_epoch().count(), std::memory_order_relaxed);
    if (!state->loop_running.exchange(true, std::memory_order_acq_rel))
    {
        try
        {
            pace::this_context().spawn(run_loop(state));
        }
        catch (...)
        {
            state->loop_running.store(false, std::memory_order_release);
            throw;
        }
    }
}

bool is_cancellation(const std::exception_ptr& failure)
{
    try
    {
        std::rethrow_exception(failure);
    }
    catch (const std::system_error& error)
    {
        return error.code() == std::errc::operation_canceled;
    }
    catch (...)
    {
        return false;
    }
}
} // namespace

urltest_outbound::urltest_outbound(std::string tag, std::vector<outbound*> members, urltest_options options)
    : state_(std::make_shared<detail::urltest_state>())
{
    detail::check_group_members("urltest", tag, members);
    if (options.interval <= std::chrono::milliseconds::zero()
        || options.idle_timeout <= std::chrono::milliseconds::zero()
        || options.timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument(
            std::format("urltest outbound \"{}\": interval, idle_timeout and timeout must be positive", tag)
        );
    }
    if (options.tolerance < std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument(std::format("urltest outbound \"{}\": negative tolerance", tag));
    }
    state_->probe = parse_probe(options.url);
    state_->tag = std::move(tag);
    state_->results.resize(members.size());
    state_->selected.store(members.front(), std::memory_order_release);
    state_->members = std::move(members);
    state_->options = std::move(options);
}

urltest_outbound::~urltest_outbound()
{
    (void)try_retire();
}

bool urltest_outbound::try_retire() noexcept
{
    state_->stop.request_cancellation();
    return !state_->loop_running.load(std::memory_order_acquire);
}

std::string_view urltest_outbound::tag() const noexcept
{
    return state_->tag;
}

pace::task<std::unique_ptr<stream>> urltest_outbound::connect(const session_meta& session)
{
    touch(state_);
    auto& member = selected();
    std::exception_ptr failure;
    try
    {
        co_return co_await member.connect(session);
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (!is_cancellation(failure))
    {
        state_->forget(&member);
    }
    std::rethrow_exception(failure);
}

pace::task<std::unique_ptr<datagram_session>> urltest_outbound::open_datagram(const session_meta& session)
{
    touch(state_);
    auto& member = selected();
    std::exception_ptr failure;
    try
    {
        co_return co_await member.open_datagram(session);
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (!is_cancellation(failure))
    {
        state_->forget(&member);
    }
    std::rethrow_exception(failure);
}

pace::task<void> urltest_outbound::check()
{
    co_await check_members(state_, true);
}

outbound& urltest_outbound::selected() const noexcept
{
    return *state_->selected.load(std::memory_order_acquire);
}

std::string_view urltest_outbound::selected_tag() const noexcept
{
    return selected().tag();
}

std::vector<urltest_result> urltest_outbound::results() const
{
    const std::lock_guard lock(state_->mutex);
    std::vector<urltest_result> result;
    result.reserve(state_->members.size());
    for (std::size_t i = 0; i < state_->members.size(); ++i)
    {
        result.push_back(
            {.tag = std::string(state_->members[i]->tag()),
             .delay = state_->results[i].delay,
             .tested = state_->results[i].tested}
        );
    }
    return result;
}

std::span<outbound* const> urltest_outbound::members() const noexcept
{
    return state_->members;
}

const urltest_options& urltest_outbound::options() const noexcept
{
    return state_->options;
}
} // namespace tau::edge
