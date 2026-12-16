#include <pace/runtime/operation.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/detail/proxy_bridge.hpp>
#include <edge/core/log.hpp>
#include <edge/core/prefixed_stream.hpp>

namespace tau::edge::detail
{
namespace
{
pace::task<void> nothing()
{
    co_return;
}

void log_end(std::uint64_t id, const std::string& tag, const std::exception& error)
{
    const auto* failure = dynamic_cast<const std::system_error*>(&error);
    if (!failure || !is_cancellation(failure->code()))
    {
        log::debug("[{}] {}: session ended: {}", id, tag, error.what());
    }
}

pace::task<void> run_stream(session_handler& handler, session_meta meta, std::unique_ptr<stream> client)
{
    const auto id = meta.id;
    const auto tag = meta.inbound_tag;
    try
    {
        co_await handler.handle_stream(std::move(meta), std::move(client));
    }
    catch (const std::exception& error)
    {
        log_end(id, tag, error);
    }
}

/// Waits for the first datagram, which names the session's destination, then hands the session on with that datagram
/// replayed.
pace::task<void> run_datagram(
    session_handler& handler,
    session_meta meta,
    std::unique_ptr<tau::proxy::datagram_session> raw,
    pace::deadline first_deadline
)
{
    auto session = std::make_unique<from_proxy_datagram>(std::move(raw));
    std::deque<prefixed_datagram_session::datagram> prefix;
    try
    {
        // receive() truncates to the supplied span. Reserve its full range without initializing the
        // scratch space, then retain only the bytes actually received for replay.
        constexpr std::size_t capacity = 65535;
        auto scratch = std::make_unique_for_overwrite<std::byte[]>(capacity);
        auto first = co_await pace::with_deadline(
            first_deadline,
            [&]() -> pace::task<datagram_session::received>
            {
                auto cancelled = session->context().on_cancel(
                    co_await pace::this_task::cancellation(),
                    [&](std::error_code) { session->close(); }
                );
                co_return co_await session->receive(std::span(scratch.get(), capacity));
            }
        );
        if (first.size > capacity)
        {
            throw std::system_error(std::make_error_code(std::errc::message_size));
        }
        meta.destination = first.peer;
        prefix.push_back({.peer = std::move(first.peer), .payload = {scratch.get(), scratch.get() + first.size}});
    }
    catch (const std::exception& error)
    {
        session->close();
        log_end(meta.id, meta.inbound_tag, error);
        co_return;
    }
    auto replaying = std::make_unique<prefixed_datagram_session>(std::move(prefix), std::move(session));
    const auto id = meta.id;
    const auto tag = meta.inbound_tag;
    try
    {
        co_await handler.handle_datagram(std::move(meta), std::move(replaying));
    }
    catch (const std::exception& error)
    {
        log_end(id, tag, error);
    }
}
} // namespace

proxy_bridge::proxy_bridge(
    std::string tag,
    std::string_view type,
    session_handler& handler,
    spawner spawn,
    std::chrono::milliseconds first_datagram_timeout
)
    : tag_(std::move(tag))
    , type_(type)
    , handler_(&handler)
    , spawn_(std::move(spawn))
    , first_datagram_timeout_(first_datagram_timeout)
{
}

void proxy_bridge::observe(std::function<void(const tau::proxy::connection_info&)> observer)
{
    observer_ = std::move(observer);
}

void proxy_bridge::detach() noexcept
{
    handler_ = nullptr;
    spawn_ = nullptr;
    observer_ = nullptr;
}

session_meta proxy_bridge::make_meta(network transport, std::string user, const tau::proxy::connection_info& from) const
{
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = tag_,
        .inbound_type = std::string(type_),
        .transport = transport,
        .source = {},
        .destination = {},
        .user = std::move(user),
    };
    meta.connection_id = from.connection_id;
    if (from.source)
    {
        meta.source = to_target(*from.source);
        meta.source.host = unmap_ipv4(std::move(meta.source.host));
    }
    return meta;
}

pace::task<void> proxy_bridge::launch(pace::task<void> work)
{
    if (!spawn_)
    {
        return work;
    }
    if (!spawn_(std::move(work)))
    {
        log::debug("{}: stopping, a new session is dropped", tag_);
    }
    return nothing();
}

pace::task<void> proxy_bridge::handle_stream(
    std::unique_ptr<tau::proxy::stream> client,
    tau::proxy::destination target,
    std::string user
)
{
    return handle_stream_from(std::move(client), std::move(target), std::move(user), {});
}

pace::task<void> proxy_bridge::handle_datagram(std::unique_ptr<tau::proxy::datagram_session> session, std::string user)
{
    return handle_datagram_from(std::move(session), std::move(user), {});
}

pace::task<void> proxy_bridge::handle_stream_from(
    std::unique_ptr<tau::proxy::stream> client,
    tau::proxy::destination target,
    std::string user,
    tau::proxy::connection_info from
)
{
    if (!handler_)
    {
        client->close();
        return nothing();
    }
    if (observer_)
    {
        observer_(from);
    }
    auto meta = make_meta(network::tcp, std::move(user), from);
    meta.destination = to_target(target);
    return launch(run_stream(*handler_, std::move(meta), std::move(client)));
}

pace::task<void> proxy_bridge::handle_datagram_from(
    std::unique_ptr<tau::proxy::datagram_session> session,
    std::string user,
    tau::proxy::connection_info from
)
{
    if (!handler_)
    {
        session->close();
        return nothing();
    }
    if (observer_)
    {
        observer_(from);
    }
    auto meta = make_meta(network::udp, std::move(user), from);
    return launch(
        run_datagram(*handler_, std::move(meta), std::move(session), pace::deadline::after(first_datagram_timeout_))
    );
}
} // namespace tau::edge::detail
