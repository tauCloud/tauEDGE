#include <pace/runtime/run.hpp>
#include <pace/runtime/task_group.hpp>

#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/core/relay.hpp>
#ifndef TAUEDGE_GATEWAY_ONLY
#include <tau/proxy/anytls/protocol.hpp>
#endif

namespace tau::edge
{
namespace
{
using clock = std::chrono::steady_clock;

/// The largest UDP payload over IPv4 or IPv6 without jumbograms.
constexpr std::size_t max_datagram = 65535;

struct pump_state
{
    datagram_session& client;
    datagram_session& remote;
    pace::task_group& group;
    clock::time_point last = clock::now();

    /// Closing wakes receives that ignore the task's token (the contract only promises close() does); cancelling
    /// the group wakes the idle timer.
    void stop() noexcept
    {
        client.close();
        remote.close();
        group.cancel();
    }
};

pace::task<void> forward(pump_state& state, datagram_session& from, datagram_session& to, std::string_view direction)
{
    // Each mapping has two outstanding receives. Avoid touching 128 KiB of
    // pages per mapping when only a short prefix is ever filled by receive().
    auto storage = std::make_unique_for_overwrite<std::byte[]>(max_datagram);
    const std::span<std::byte> buffer(storage.get(), max_datagram);
    try
    {
        while (true)
        {
            const auto datagram = co_await from.receive(buffer);
            if (datagram.size > buffer.size())
            {
                throw std::length_error("invalid datagram receive size");
            }
            state.last = clock::now();
            co_await to.send(datagram.peer, buffer.first(datagram.size));
        }
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()))
        {
            log::debug("udp {} ended: {}", direction, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::debug("udp {} ended: {}", direction, error.what());
    }
    state.stop();
}

pace::task<void> watch_idle(pump_state& state, std::chrono::milliseconds idle_timeout)
{
    while (true)
    {
        const auto due = state.last + idle_timeout;
        const auto now = clock::now();
        if (now >= due)
        {
            state.stop();
            co_return;
        }
        co_await pace::sleep_for(due - now);
    }
}

void log_failure(const session_meta& session, std::string_view what, std::exception_ptr failure)
{
    try
    {
        std::rethrow_exception(failure);
    }
    catch (const std::system_error& error)
    {
        if (detail::is_cancellation(error.code()))
        {
            log::debug(
                "[{}] {} {}: {}",
                session.id,
                detail::network_name(session.transport),
                detail::format_target(session.destination),
                what
            );
        }
        else
        {
            log::info(
                "[{}] {} {}: {}: {}",
                session.id,
                detail::network_name(session.transport),
                detail::format_target(session.destination),
                what,
                error.what()
            );
        }
    }
    catch (const std::exception& error)
    {
        log::warn(
            "[{}] {} {}: {}: {}",
            session.id,
            detail::network_name(session.transport),
            detail::format_target(session.destination),
            what,
            error.what()
        );
    }
    catch (...)
    {
        log::error("[{}] {}: unknown exception", session.id, what);
    }
}
} // namespace

pace::task<void> pump_datagrams(
    datagram_session& client,
    datagram_session& remote,
    std::chrono::milliseconds idle_timeout
)
{
    if (idle_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("pump_datagrams: idle_timeout must be positive");
    }
    co_await pace::with_task_group(
        [&client, &remote, idle_timeout](pace::task_group& group) -> pace::task<void>
        {
            auto& state = group.own(pump_state{.client = client, .remote = remote, .group = group});
            (void)group.spawn(forward(state, client, remote, "client->remote"));
            (void)group.spawn(forward(state, remote, client, "remote->client"));
            (void)group.spawn(watch_idle(state, idle_timeout));
            co_return;
        }
    );
}

relay_handler::relay_handler(outbound& target, relay_handler_options options)
    : outbound_(target)
    , options_(options)
{
    if (options_.udp_idle_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("relay_handler: udp_idle_timeout must be positive");
    }
}

pace::task<void> relay_handler::handle_stream(session_meta session, std::unique_ptr<stream> client)
{
    if (!co_await try_stream(session, *client))
    {
        client->close();
    }
}

pace::task<bool> relay_handler::try_stream(const session_meta& session, stream& client)
{
    std::unique_ptr<stream> remote;
    bool retry = false;
    std::exception_ptr failure;
    try
    {
        remote = co_await outbound_.connect(session);
    }
    catch (const std::system_error& error)
    {
        const auto code = error.code();
        retry = code == std::errc::connection_refused || code == std::errc::connection_reset
                || code == std::errc::host_unreachable || code == std::errc::network_unreachable
                || code == std::errc::timed_out;
        failure = std::current_exception();
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (!remote)
    {
        if (failure)
        {
            log_failure(session, "connect failed", failure);
        }
        if (retry)
        {
            co_return false;
        }
        client.close();
        co_return true;
    }
    try
    {
        auto options = options_.tcp;
#ifndef TAUEDGE_GATEWAY_ONLY
        if (session.inbound_type == "anytls" || session.inbound_type == "vless" || session.inbound_type == "hysteria2")
        {
            // Leave room for the AnyTLS frame header in a four-record download batch.
            constexpr auto header = tau::proxy::anytls::frame_header_size;
            static_assert(64 * 1024 - header <= tau::proxy::anytls::max_frame_data);
            const auto overhead = session.inbound_type == "anytls" ? header : 0;
            options.b_to_a = {.initial = 16 * 1024 - overhead, .maximum = 64 * 1024 - overhead};
        }
#endif
        const auto moved = co_await pace::relay(client, *remote, options);
        log::debug(
            "[{}] tcp {} closed: {} bytes up, {} down",
            session.id,
            detail::format_target(session.destination),
            moved.a_to_b,
            moved.b_to_a
        );
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (failure)
    {
        log_failure(session, "relay ended", failure);
    }
    client.close();
    remote->close();
    co_return true;
}

pace::task<void> relay_handler::handle_datagram(session_meta session, std::unique_ptr<datagram_session> client)
{
    std::unique_ptr<datagram_session> remote;
    std::exception_ptr failure;
    try
    {
        remote = co_await outbound_.open_datagram(session);
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (!remote)
    {
        log_failure(session, "open failed", failure);
        client->close();
        co_return;
    }
    try
    {
        co_await pump_datagrams(*client, *remote, options_.udp_idle_timeout);
        log::debug("[{}] udp {} closed", session.id, detail::format_target(session.destination));
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (failure)
    {
        log_failure(session, "relay ended", failure);
    }
    client->close();
    remote->close();
}
} // namespace tau::edge
