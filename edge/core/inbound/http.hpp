#pragma once

#include <edge/core/inbound/proxy_inbound.hpp>

namespace tau::edge
{
/// An HTTP proxy inbound (sing-box's `http`), on PACE's HTTP/1 server (TabNahida/PACE#51 asks PACE for an HTTP
/// proxy server API that hands sessions out).
///
/// - Authentication: with users, every request needs `Proxy-Authorization: Basic …` naming one of them; otherwise
///   the answer is 407 with `Proxy-Authenticate: Basic realm="tauEDGE"`, and the connection closes.
/// - CONNECT host:port: answered with `200 Connection Established` at once (as sing-box does), then the connection
///   is the tunnel handed to the handler.
/// - Forward proxying of `GET http://host[:port]/path …` (any method but CONNECT): the destination is the request's
///   authority (port 80 by default). The handler's stream first delivers the request in origin form
///   (`GET /path HTTP/1.1`) with the proxy fields (Proxy-Authorization, Proxy-Connection, Keep-Alive, TE and the
///   fields Connection names) removed and `Connection: close` added, then the request body and anything else the
///   client sends, unchanged; the server's answer goes back unchanged. So one connection carries one forwarded
///   request: the server closes after its response, and a keep-alive client opens a new connection for the next
///   one. A request that upgrades (`Connection: Upgrade`, such as WebSocket) keeps its Upgrade field and
///   `Connection: Upgrade`, and the connection becomes the upgraded tunnel. `https://` targets are refused (400):
///   clients use CONNECT for them. PACE turns an absolute-form target into origin form plus Host before the inbound
///   sees it, so an origin-form request with a Host field is forwarded the same way (PACE#51).
/// - Malformed requests get PACE's 400/431/505 answers.
///
/// The stream handed to the handler is borrowed from PACE's connection task: it is valid until handle_stream()
/// completes (the inbound awaits it), so a handler must not keep it beyond that.
class http_inbound final : public proxy_inbound
{
public:
    /// See proxy_inbound's constructor. options().udp is ignored.
    http_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler);

protected:
    pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) override;
};
} // namespace tau::edge
