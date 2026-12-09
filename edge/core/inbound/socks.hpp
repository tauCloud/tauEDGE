#pragma once

#include <edge/core/inbound/proxy_inbound.hpp>

namespace tau::edge
{
/// A SOCKS inbound (sing-box's `socks`): SOCKS5 and SOCKS4/4a on one port, told apart by the version byte.
///
/// SOCKS5 (RFC 1928), negotiated with PACE's frame codecs and authentication policies (TabNahida/PACE#50 asks
/// PACE for this handshake as an API; pace::proxy::serve() connects by itself):
/// - authentication: no-auth without users, else username/password (RFC 1929) only; a wrong password is
///   refused with status 1 and the connection closes;
/// - CONNECT: answered with success at once, before the handler connects anywhere, as sing-box does, so a router
///   may sniff the client's first bytes; a failed outbound connection then shows as the tunnel closing. The
///   stream handed to the handler is the client connection after the reply;
/// - UDP ASSOCIATE (when options().udp): a UDP relay socket on the address the client reached, answered in the
///   reply. Datagrams are accepted from the control connection's client address only (and from the declared port,
///   when the request gave one); the first sender becomes the client. The first datagram opens the session: its
///   destination is session_meta::destination, and the datagram_session is full-cone (each datagram names its
///   destination; replies go back to the client as from the peer that sent them). Fragmented datagrams are
///   dropped. The association ends when its control connection closes, and closes that connection when the
///   handler ends it;
/// - BIND: refused with command_unsupported.
///
/// SOCKS4/4a: CONNECT only, and only without users (SOCKS4 has no passwords); the user ID is ignored. A 4a request
/// for a name keeps the name as the destination.
class socks_inbound final : public proxy_inbound
{
public:
    /// See proxy_inbound's constructor.
    socks_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler);

protected:
    pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) override;
};
} // namespace tau::edge
