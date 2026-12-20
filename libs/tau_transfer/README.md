# tauTransfer

Use the xmake target `tau_transfer` for the proxy and VPN libraries together, or `tau_transfer_core` for the public headers and PACE alone. The full build keeps `tau_proxy` and `tau_vpn` as separate archives. The gateway-only build uses the headers without linking the protocol servers.

| Header under `tau/transfer/` | Contract |
|---|---|
| `capabilities.hpp` | `describe(type)` declares dial, accept, reverse-open and payload support. An IP tunnel or a full-duplex stream alone grants no reverse-open capability. |
| `stream.hpp` | `stream` satisfies `pace::byte_stream`. Use `make_stream` to wrap a concrete stream once. |
| `datagram.hpp` | `datagram_session<Peer>` names the peer on each message. Protocol and node addresses retain their own representations. |
| `detour_socket.hpp` | QUIC packet I/O over an existing datagram session for Hysteria 2 and HTTP/3. |
| `peer_path.hpp` | Full build only. A single peer over PACE ICE/UDP with optional TURN, restart and an explicit relay factory. |
| `packet.hpp` | `packet` owns bytes. The synchronous `packet_route` callback borrows a decrypted IP packet and maps an authenticated ingress index to an optional destination index. |
| `connection.hpp` | `next_connection_id()` identifies one accepted transport for local diagnostics. Copy the ID to all streams on that transport. |

The node owns account mapping, routing policy, device leases and traffic statistics. The IP packet callback does not grant access on its own. The caller supplies the packet switch and enforces the result. See [the roadmap](../../docs/PLAN.md#142-连接分级路由和可选设备身份).

## Peer paths

Call `peer_offer::gather` on a concretely bound socket with trusted numeric STUN servers and optionally an IPv4 TURN server. Send only `offer.local` over authenticated signaling. Keep the offer until negotiation, or explicitly release its TURN allocation if abandoning it. The same direct socket is used for gathering, checks and traffic.

Pass the remote description, independent list of permitted numeric endpoints (canonical spelling and exact ports), opposite ICE roles and a finite setup deadline in `peer_grant`. Use `peer_path<Peer>::open` inside a live task group. The group owns the ICE reader. The optional relay factory is called only after connectivity timeout within the grant and parent deadlines. Authorize the relay independently. The returned session filters the logical peer on both paths. Use `route()` for accounting and `shutdown()` for graceful TURN release. After a network change, exchange fresh offers and grants on both sides before `restart`. Reopen application relays separately.

ICE checks confirm reachability. Protect all application datagrams with an authenticated protocol such as QUIC. An expired grant blocks establishment. The signaling owner must close active paths on revocation. PACE 1.3 can respond to authenticated peer-reflexive checks before the application sees the final pair ([#71](https://github.com/TabNahida/PACE/issues/71)). The adapter checks both offered and selected endpoints before returning a usable path. Keep deployments requiring pre-check enforcement on a managed relay.
