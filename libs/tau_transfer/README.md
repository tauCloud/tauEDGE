# tauTransfer

Use the xmake target `tau_transfer` for the proxy and VPN libraries together, or `tau_transfer_core` for the public headers and PACE alone. The full build keeps `tau_proxy` and `tau_vpn` as separate archives. The gateway-only build uses the headers without linking the protocol servers.

| Header under `tau/transfer/` | Contract |
|---|---|
| `capabilities.hpp` | `describe(type)` declares dial, accept, reverse-open and payload support. An IP tunnel or a full-duplex stream alone grants no reverse-open capability. |
| `stream.hpp` | `stream` satisfies `pace::byte_stream`. Use `make_stream` to wrap a concrete stream once. |
| `datagram.hpp` | `datagram_session<Peer>` names the peer on each message. Protocol and node addresses retain their own representations. |
| `detour_socket.hpp` | QUIC packet I/O over an existing datagram session for Hysteria 2 and HTTP/3. |
| `packet.hpp` | `packet` owns bytes. The synchronous `packet_route` callback borrows a decrypted IP packet and maps an authenticated ingress index to an optional destination index. |
| `connection.hpp` | `next_connection_id()` identifies one accepted transport for local diagnostics. Copy the ID to all streams on that transport. |

The node owns account mapping, routing policy, device leases and traffic statistics. The IP packet callback does not grant access on its own. The caller supplies the packet switch and enforces the result. See [the roadmap](../../docs/PLAN.md#142-连接分级路由和可选设备身份).
