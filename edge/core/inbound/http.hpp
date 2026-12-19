#pragma once

#include <edge/core/inbound/proxy_inbound.hpp>

namespace tau::edge
{
/// An HTTP proxy inbound (sing-box's `http`) on PACE's HTTP/1 server.
///
/// The node accepts both absolute-form and origin-form targets with a valid authority.
/// - Authentication: with users, every request needs `Proxy-Authorization: Basic …` naming one of them; otherwise
///   the answer is 407 with `Proxy-Authenticate: Basic realm="tauEDGE"`, and the connection closes.
/// - CONNECT host:port: answered with `200 Connection Established` at once (as sing-box does), then the connection
///   is the tunnel handed to the handler.
/// - Forward proxying of `GET http://host[:port]/path …` (any method but CONNECT): the destination is the request's
///   authority (port 80 by default). The handler's stream first delivers the request in origin form
///   (`GET /path HTTP/1.1`) with the proxy fields (Proxy-Authorization, Proxy-Connection, Keep-Alive, TE and the
///   fields Connection names) removed and `Connection: close` added, then exactly one framed request body.
///   PACE removes hop-by-hop response fields and discards pipelined requests. A successful Upgrade
///   switches to a tunnel. Clients must use CONNECT for https:// targets.
/// - Malformed requests get PACE's 400/431/505 answers.
class http_inbound final : public proxy_inbound
{
public:
    /// See proxy_inbound's constructor. options().udp is ignored.
    http_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler);

protected:
    pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) override;
};
} // namespace tau::edge
