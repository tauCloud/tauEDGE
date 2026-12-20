#include <pace/net/stream_io.hpp>
#include <pace/proxy/server.hpp>
#include <pace/runtime/operation.hpp>

#include <array>
#include <deque>
#include <memory>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/detail/socks_datagram.hpp>
#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/socks.hpp>
#include <edge/core/log.hpp>
#include <edge/core/prefixed_stream.hpp>
#include <edge/core/stream.hpp>
#include <tau/transfer/connection.hpp>

namespace tau::edge
{
namespace
{
using pace::proxy::reply;

target to_target(const pace::tcp::endpoint& endpoint)
{
    return {.host = detail::unmap_ipv4(endpoint.address), .port = endpoint.port};
}

pace::task<pace::proxy::server_request> accept_socks5(
    const proxy_inbound_options& options,
    pace::tcp::stream client,
    std::span<const std::byte> replay
)
{
    pace::proxy::handshake_options limits;
    limits.negotiation_timeout = options.handshake_timeout;
    limits.authentication_timeout = options.handshake_timeout;
    limits.request_timeout = options.handshake_timeout;
    if (options.users.empty())
    {
        return pace::proxy::accept_request(
            std::move(client),
            replay,
            pace::proxy::authentication{pace::proxy::no_auth{}},
            limits
        );
    }
    pace::proxy::authentication policy{pace::proxy::password_method{
        .verify = [users = &options.users](const pace::proxy::password_request& request)
        { return detail::check_user(*users, request.login.username, request.login.password); },
    }};
    return pace::proxy::accept_request(std::move(client), replay, std::move(policy), limits);
}

pace::task<void> serve_udp_associate(
    const detail::inbound_context& inbound,
    pace::proxy::server_request& request,
    pace::deadline handshake
)
{
    // Only the TCP peer may send datagrams. Honor a declared port, never resolve or trust
    // a different address supplied in the command.
    request.target.host = request.source.address;
    pace::proxy::udp_relay_options options;
    options.reassemble = false;
    options.setup_timeout = detail::remaining(handshake);
    auto relay = co_await pace::with_deadline(handshake, pace::proxy::server_udp_association::open(request, options));
    auto first = co_await relay.receive();
    if (!relay.accept_client(first.source))
    {
        co_return;
    }
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = inbound.options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::udp,
        .source = {detail::unmap_ipv4(first.source.address), first.source.port},
        .destination = {std::move(first.target.host), first.target.port},
        .user = std::move(request.user),
        .connection_id = transfer::next_connection_id(),
    };
    std::deque<prefixed_datagram_session::datagram> prefix;
    prefix.push_back({meta.destination, std::move(first.data)});
    auto session = std::make_unique<prefixed_datagram_session>(
        std::move(prefix),
        std::make_unique<detail::socks_datagram<pace::proxy::server_udp_association>>(std::move(relay))
    );
    co_await inbound.handler.handle_datagram(std::move(meta), std::move(session));
}

pace::task<void> serve_socks5(
    const detail::inbound_context& inbound,
    pace::tcp::stream client,
    std::span<const std::byte> replay,
    pace::deadline handshake
)
{
    const auto& options = inbound.options;
    auto request = co_await pace::with_deadline(handshake, accept_socks5(options, std::move(client), replay));
    if (request.cmd == pace::proxy::command::udp_associate && options.udp)
    {
        co_await serve_udp_associate(inbound, request, handshake);
        co_return;
    }
    if (request.cmd != pace::proxy::command::connect)
    {
        co_await pace::with_deadline(handshake, pace::proxy::send_reply(request.control, reply::command_unsupported));
        co_return;
    }
    // Reply before routing so the node can sniff the first payload bytes.
    const auto local = request.control.local_endpoint();
    co_await pace::with_deadline(
        handshake,
        pace::proxy::send_reply(request.control, reply::success, {detail::unmap_ipv4(local.address), local.port})
    );
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::tcp,
        .source = to_target(request.source),
        .destination = {std::move(request.target.host), request.target.port},
        .user = std::move(request.user),
        .connection_id = transfer::next_connection_id(),
    };
    co_await inbound.handler.handle_stream(std::move(meta), make_stream(std::move(request.control)));
}

// ---- SOCKS4/4a -----------------------------------------------------------------------------------------------

pace::task<void> serve_socks4(
    const detail::inbound_context& inbound,
    pace::tcp::stream client,
    std::span<const std::byte> replay,
    pace::deadline handshake
)
{
    auto source = to_target(client.remote_endpoint());
    pace::proxy::socks4_options options;
    options.timeout = inbound.options.handshake_timeout;
    options.require_authentication = !inbound.options.users.empty();
    auto request =
        co_await pace::with_deadline(handshake, pace::proxy::accept_socks4(std::move(client), replay, options));
    co_await pace::with_deadline(handshake, pace::proxy::send_socks4_reply(request.control, true));
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = inbound.options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::tcp,
        .source = std::move(source),
        .destination = {std::move(request.target.host), request.target.port},
        .connection_id = transfer::next_connection_id(),
    };
    co_await inbound.handler.handle_stream(std::move(meta), make_stream(std::move(request.control)));
}
} // namespace

namespace detail
{
pace::task<void> serve_socks(
    const inbound_context& inbound,
    pace::tcp::stream client,
    std::byte version,
    pace::deadline handshake
)
{
    const std::array<std::byte, 1> replay{version};
    if (version == std::byte{5})
    {
        co_await serve_socks5(inbound, std::move(client), replay, handshake);
    }
    else if (version == std::byte{4})
    {
        co_await serve_socks4(inbound, std::move(client), replay, handshake);
    }
    else
    {
        log::debug("{}: not SOCKS (first byte {:#04x})", inbound.options.tag, std::to_integer<unsigned>(version));
    }
}
} // namespace detail

socks_inbound::socks_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler)
    : proxy_inbound(io, std::move(options), handler, "socks")
{
}

pace::task<void> socks_inbound::serve(pace::tcp::stream client, pace::deadline handshake)
{
    std::array<std::byte, 1> version{};
    co_await pace::with_deadline(handshake, pace::read_exact(client, std::span<std::byte>(version)));
    const detail::inbound_context inbound{options(), handler(), type()};
    co_await detail::serve_socks(inbound, std::move(client), version[0], handshake);
}
} // namespace tau::edge
