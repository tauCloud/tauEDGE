#include <pace/http1/forward_proxy.hpp>

#include <string>
#include <utility>

#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/http.hpp>
#include <edge/core/stream.hpp>
#include <tau/transfer/connection.hpp>

namespace tau::edge
{
namespace detail
{
pace::task<void> serve_http(
    const inbound_context& inbound,
    pace::tcp::stream client,
    std::span<const std::byte> pre_read,
    pace::deadline handshake
)
{
    const auto peer = client.remote_endpoint();
    pace::http1::proxy_server_options options;
    options.server.header_timeout = remaining(handshake);
    options.server.request_timeout = remaining(handshake);
    options.server.bounds.max_requests_per_connection = 1;
    options.forward_origin_form = true;
    options.realm = "tauEDGE";
    if (!inbound.options.users.empty())
    {
        options.verify = [&inbound](const pace::http1::proxy_login& login)
        { return check_user(inbound.options.users, login.credentials.username, login.credentials.password); };
    }

    // PACE answers CONNECT before handing off, so routing may inspect the first tunnel bytes.
    auto handle = [&inbound, peer](pace::http1::proxy_request request) -> pace::task<void>
    {
        session_meta meta{
            .id = next_session_id(),
            .inbound_tag = inbound.options.tag,
            .inbound_type = std::string(inbound.type),
            .transport = network::tcp,
            .source = {unmap_ipv4(peer.address), peer.port},
            .destination = {std::move(request.target.host), request.target.port},
            .user = std::move(request.user),
            .connection_id = transfer::next_connection_id(),
        };
        co_await inbound.handler.handle_stream(std::move(meta), make_stream(request.into_stream()));
    };
    co_await pace::http1::serve_proxy(std::move(client), std::move(handle), std::move(options), pre_read);
}
} // namespace detail

http_inbound::http_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler)
    : proxy_inbound(io, std::move(options), handler, "http")
{
}

pace::task<void> http_inbound::serve(pace::tcp::stream client, pace::deadline handshake)
{
    const detail::inbound_context inbound{options(), handler(), type()};
    co_await detail::serve_http(inbound, std::move(client), {}, handshake);
}
} // namespace tau::edge
