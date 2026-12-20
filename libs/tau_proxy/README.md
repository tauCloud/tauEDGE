# tau_proxy

Encrypted proxy protocols for tauCloud projects. The current library implements AnyTLS, VLESS with server-side
REALITY and Vision, Hysteria 2 and frp v1 with optional yamux. See [the roadmap](../../docs/PLAN.md) for planned protocols and transports.

Uses [tauTransfer](../tau_transfer/README.md) and [PACE](https://github.com/TabNahida/PACE). It has no configuration format, no accounts and no
routing: callers pass C++ structs and receive callbacks. Namespace `tau::proxy`, xmake target `tau_proxy`.

## Contents

Common (`tau/proxy/`): destinations and the SOCKS/VLESS address codecs (`address.hpp`); UUIDs, including Xray's
UUIDv5 mapping of non-UUID ids (`uuid.hpp`); and the contract every protocol shares (`session.hpp`): a type-erased
`stream`, a full-cone `datagram_session`, and the `server_handler` that servers call for each authenticated request.
Servers never route or dial; clients return streams and datagram sessions and can run over a caller-provided transport
(outbound chaining).

**frp** (`tau/proxy/frp/`) provides bounded v1 frames, token proofs and the control cipher in `wire.hpp`.
`yamux.hpp` multiplexes client-opened streams over one established TLS connection. Each stream has
independent flow control, half-close and reset. The [tunnel service](../../docs/FRP.md) handles JSON,
registration and authorization. Its `tcp_mux = true` setting matches the official transport default.
Both modes have been tested with frpc and frps 0.71.0 and 0.72.1.

**AnyTLS** (`tau/proxy/anytls/`): protocol version 2 of anytls-go / sing-anytls. The server terminates TLS (users
{name, password}, certificate and key from PEM, ALPN), pushes its padding scheme, demultiplexes streams to
`handle_stream` and hands sing-box UDP-over-TCP (v2 and legacy) to `handle_datagram`; an optional fallback receives
the decrypted bytes of a failed login replayed. The client runs over TCP or a caller's transport with TLS (SNI, CA,
pin or insecure), idle-session reuse, padding of the first packets, optional heartbeats and UDP-over-TCP. As in the
reference, a slow stream consumer stops its session from reading (bounded per-stream buffer), and FIN closes a stream
in both directions.

**VLESS** (`tau/proxy/vless/`): wire format, server and client over any byte stream. The server covers the tcp and
udp commands and Mux.Cool with XUDP (full cone, GlobalID rebinding within the same account and context),
applies Xray's user and flow rules, and returns connections that fail before authentication so the caller can fall back. **XTLS Vision**
(`xtls-rprx-vision`) pads the inner TLS handshake and switches each direction to raw copy, as Xray does; it runs on
REALITY or PACE TLS 1.3 connections. The client does TCP, udp-command UDP, XUDP,
and TCP with Vision over an `xtls_connection`.

**REALITY** (`tau/proxy/reality/`): a server on caller-accepted TCP streams that authenticates the ClientHello (SNI,
sealed session id, version, clock, short id), answers authenticated clients with a TLS 1.3 handshake mirrored from
the borrowed site (its ServerHello and record sizes, with the HMAC-signed Ed25519 certificate), and splices everyone
else to the real site. Its TLS 1.3 server side is a minimal key schedule and record layer on `pace::crypto`.
Migration to the PACE 1.1 server hooks is pending. The [REALITY client](../../docs/REALITY.md)
uses the PACE Chrome preset, authenticates the peer proof and supports VLESS with or without Vision.

**Hysteria 2** (`tau/proxy/hysteria2/`): on PACE's native QUIC and HTTP/3. The server authenticates with the HTTP/3
`POST https://hysteria/auth` exchange (status 233), by password or "name:password"; every other request gets a 404
or the caller's masquerade `pace::http::handler`. TCP streams (frame 0x401) go to `handle_stream`, UDP sessions in
QUIC DATAGRAMs (fragmented and reassembled as the reference does) to `handle_datagram`. The client keeps one
connection per server, reopened after loss, with fast open, keep-alive, certificate pinning, port hopping and
chaining over a `datagram_session`. Both ends support Salamander obfuscation (a PACE packet transform) and bandwidth
negotiation. A negotiated rate selects Brutal. Without one, the CLI server defaults to CUBIC and the client
uses BBR. Set `congestion_control = "bbr"` on the inbound to restore BBR, or `ignore_client_bandwidth = true`
to force automatic bandwidth detection on both ends. Library users can opt into CUBIC with `server_options::use_cubic`.
Use `server::bind` for a native PACE listener without obfuscation or a Salamander listener when configured. PACE 1.3.1 provides HTTP/3 handoff,
QUIC PINGs and port switching. Bidirectional UDP and fragmented replies are covered in `scripts/interop.sh`.
The Hysteria 2 server sets a fallback peer frame limit of 1200 bytes when the official client omits it
with Chrome emulation disabled. Explicit limits take precedence. The client keeps standard negotiation
([PACE #59](https://github.com/TabNahida/PACE/issues/59)).

For application-owned UDP ports, `server::listen_on` accepts a PACE injected port. Its owner feeds QUIC packets to the listener on the same event loop and handles discovery separately. The [loopback test](tests/hysteria2/loopback_tests.cpp) runs authenticated TCP and UDP over a nominated [ICE path](../tau_transfer/README.md#peer-paths). The [Realms v1 library](include/tau/proxy/hysteria2/realm.hpp) provides the Hello/ACK exchange for authorized numeric endpoints. Use `realm::open` in a client transport factory and keep the original server name for certificate verification. A single-peer server can call `realm::punch` before starting QUIC. Rendezvous signaling and concurrent attempt dispatch are still pending.

Tests in `tests/frp/` cover frame bounds, authentication, flow control and stream cancellation over TLS.
The libFuzzer targets in `fuzz/` cover AnyTLS, Hysteria 2 and VLESS (`xmake f --fuzz=y` with clang).
