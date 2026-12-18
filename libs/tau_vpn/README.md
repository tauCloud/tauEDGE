# tau_vpn

IP packet tunnel protocols for tauCloud projects. The C++23 library uses [tauTransfer](../tau_transfer/README.md) packet types and
[PACE 1.2.1](https://github.com/TabNahida/PACE/releases/tag/v1.2.1) for cryptography.
Namespace `tau::vpn`, xmake target `tau_vpn`. Callers own sockets, timers, address policy and packet delivery.

## WireGuard

[`wireguard::peer`](include/tau/vpn/wireguard.hpp) handles Noise_IKpsk2 initiation and response,
optional pre-shared keys, cookie replies, key confirmation and rotation, replay protection, IPv4/IPv6
transport and empty keepalives. Use one peer per key pair and serialize calls. The caller schedules
retries, keepalives and rekeying, and enforces source and destination permissions.

[`classify` and `receiver_index`](include/tau/vpn/wireguard_message.hpp) help dispatch incoming UDP
datagrams. An index or a claimed initiator key is only a lookup hint. Authenticate the handshake and
wait for valid transport data or a keepalive before learning a peer's return endpoint.

The [full CLI](../../docs/WIREGUARD.md) uses the responder with a static, per-account virtual network.
The library also exposes initiation for callers implementing a client.

## IKEv2 and IPsec

[`ikev2`](include/tau/vpn/ikev2.hpp) encodes and decodes bounded outer payload chains and distinguishes
NAT-T keepalives, IKE messages and ESP packets. [`ike_keys`](include/tau/vpn/ike_keys.hpp) derives the
IKE and Child SA keys for AES-GCM, ChaCha20-Poly1305 or AES-CBC with HMAC-SHA-256-128. [`ike_sk`](include/tau/vpn/ike_sk.hpp)
protects and opens a single SK envelope, including authenticated inner payload parsing.

[`ikev2::psk_responder`](include/tau/vpn/ike_responder.hpp) handles one initial exchange for a pinned peer.
It selects the first proposal matching the configured cipher suite, PRF-HMAC-SHA-256 and
the offered DH key (groups 14, 19, 20 and 31). Both IKE and ESP accept alternatives within a proposal and return the chosen proposal number.
The responder checks KEY_ID or FQDN and supports PSK, pinned ECDSA signatures or a caller-provided EAP method.
It caches exact retransmissions throughout authentication. By default it
declines the first Child SA. An explicit
`first_child_policy` can authorize one tunnel-mode ESP pair for a fixed IPv4 or IPv6 host at each end.
The cipher suite and selectors must match. By default both selectors name a single host.
For clients requiring a range, `pair_route` permits TSr to cover the two configured addresses
only when they are consecutive. ESP still checks the exact source and destination in each direction. A zero configured initiator SPI
accepts the authenticated peer’s non-reserved SPI. Check `has_child()` before using `seal_ip` and `open_ip`.

Shared listeners can use `pending_identity` as a lookup hint, then `bind_peer` once and verify AUTH.
The responder handles NAT detection, authenticated DPD requests and single IKE or Child SA deletes.
The full CLI supplies UDP NAT-T, optional bare INIT, certificate checks, EAP-TLS 1.3 and optional EAP-MSCHAPv2. The library itself never opens sockets or forwards packets.
ESP Child rekeying by either endpoint supports the same selectors without an additional DH exchange.
Retire the previous pair after a bounded overlap. The node uses 30 seconds or an earlier Delete.
A configuration request can narrow a range to the permitted pair and assign the pinned device address.
IKE rekeying by either endpoint transfers live ESP sequence and replay state. Optional MOBIKE
updates require a validated COOKIE2 response before switching the active endpoint.

[`esp`](include/tau/vpn/esp.hpp) provides one-way security associations with a 16-byte
tag, 32-bit sequence numbers and a 64-packet replay window. Supply fresh key material per direction and SA.
See [the IPsec guide](../../docs/IPSEC.md) for API limits and vector sources.

## Tests

`tau_vpn_tests` exercises peer handshakes, key expiry, packet integrity, replay and malformed input.
The [wireguard-go interoperability test](../../scripts/wireguard-interop/wireguard_test.go) runs separately
against the full executable using loopback UDP and in-memory devices. The [IKEv2](tests/ikev2_tests.cpp),
[key derivation](tests/ike_keys_tests.cpp), [SK and PSK AUTH](tests/ike_responder_tests.cpp) and
[ESP](tests/esp_tests.cpp) tests use independent vectors.
The [Go IKEv2 test](../../scripts/ikev2-interop/main.go) runs two independent initiators over loopback
against the full CLI, including ESP delivery, retransmission, replay rejection, DPD and Delete.
