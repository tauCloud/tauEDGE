#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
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
    std::unique_ptr<tau::proxy::datagram_session> raw
)
{
    auto session = std::make_unique<from_proxy_datagram>(std::move(raw));
    std::vector<std::byte> buffer(65535);
    datagram_session::received first;
    try
    {
        first = co_await session->receive(buffer);
    }
    catch (const std::exception& error)
    {
        session->close();
        log_end(meta.id, meta.inbound_tag, error);
        co_return;
    }
    buffer.resize(first.size);
    meta.destination = first.peer;
    std::deque<prefixed_datagram_session::datagram> prefix;
    prefix.push_back({.peer = std::move(first.peer), .payload = std::move(buffer)});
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

proxy_bridge::proxy_bridge(std::string tag, std::string_view type, session_handler& handler, spawner spawn)
    : tag_(std::move(tag))
    , type_(type)
    , handler_(&handler)
    , spawn_(std::move(spawn))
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
    return launch(run_stream(*handler_, std::move(meta), std::make_unique<from_proxy_stream>(std::move(client))));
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
    return launch(run_datagram(*handler_, std::move(meta), std::move(session)));
}
} // namespace tau::edge::detail
