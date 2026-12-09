# tau_proxy

Encrypted proxy protocols for tauCloud projects: VLESS (+REALITY, Vision), AnyTLS, Hysteria2, Trojan,
Shadowsocks, VMess, TUIC, ShadowTLS, Naive, the shell transports (WS, gRPC, HTTPUpgrade, H2, QUIC),
multiplexing (smux, yamux, h2mux, sing-mux) and frp (frps and frpc).

Depends only on [PACE](https://github.com/TabNahida/PACE). It has no configuration format, no accounts and no
routing: callers pass C++ structs and receive callbacks. Namespace `tau::proxy`, xmake target `tau_proxy`.

## Contents

Common (`tau/proxy/`): destinations and the SOCKS/VLESS address codecs (`address.hpp`); UUIDs, including Xray's
UUIDv5 mapping of non-UUID ids (`uuid.hpp`); and the contract every protocol shares (`session.hpp`): a type-erased
`stream`, a full-cone `datagram_session`, and the `server_handler` that servers call for each authenticated request.
Servers never route or dial; clients return streams and datagram sessions and can run over a caller-provided transport
(outbound chaining).

**AnyTLS** (`tau/proxy/anytls/`): protocol version 2 of anytls-go / sing-anytls. The server terminates TLS (users
{name, password}, certificate and key from PEM, ALPN), pushes its padding scheme, demultiplexes streams to
`handle_stream` and hands sing-box UDP-over-TCP (v2 and legacy) to `handle_datagram`; an optional fallback receives
the decrypted bytes of a failed login replayed. The client runs over TCP or a caller's transport with TLS (SNI, CA,
pin or insecure), idle-session reuse, padding of the first packets, optional heartbeats and UDP-over-TCP. As in the
reference, a slow stream consumer stops its session from reading (bounded per-stream buffer), and FIN closes a stream
in both directions.

**VLESS** (`tau/proxy/vless/`): wire format, server and client over any byte stream. The server covers the tcp and
udp commands and Mux.Cool with XUDP (full cone, GlobalID rebinding across reconnects), applies Xray's user and flow
rules, and returns connections that fail before authentication so the caller can fall back. **XTLS Vision**
(`xtls-rprx-vision`) pads the inner TLS handshake and switches each direction to raw copy, as Xray does; it runs on
REALITY connections (Vision over plain TLS waits for TabNahida/PACE#56). The client does TCP, udp-command UDP, XUDP,
and TCP with Vision over an `xtls_connection`.

**REALITY** (`tau/proxy/reality/`): a server on caller-accepted TCP streams that authenticates the ClientHello (SNI,
sealed session id, version, clock, short id), answers authenticated clients with a TLS 1.3 handshake mirrored from
the borrowed site (its ServerHello and record sizes, with the HMAC-signed Ed25519 certificate), and splices everyone
else to the real site. Its TLS 1.3 server side is a minimal key schedule and record layer on `pace::crypto`, because
PACE's TLS server has no hooks for REALITY yet (TabNahida/PACE#55). The REALITY client and uTLS fingerprints come in
M5.

**Hysteria 2** (`tau/proxy/hysteria2/`): on PACE's native QUIC and HTTP/3. The server authenticates with the HTTP/3
`POST https://hysteria/auth` exchange (status 233), by password or "name:password"; every other request gets a 404
or the caller's masquerade `pace::http::handler`. TCP streams (frame 0x401) go to `handle_stream`, UDP sessions in
QUIC DATAGRAMs (fragmented and reassembled as the reference does) to `handle_datagram`. The client keeps one
connection per server, reopened after loss, with fast open, keep-alive, certificate pinning, port hopping and
chaining over a `datagram_session`. Both ends support Salamander obfuscation (a PACE packet transform) and bandwidth
negotiation: Brutal (a PACE congestion controller) at the negotiated rate, BBR otherwise. Against quic-go peers (the
official hysteria, sing-box), UDP loses about every other datagram because PACE's HTTP/3 handoff offers HTTP
Datagrams (TabNahida/PACE#54), and the client's port hopping, which moves with QUIC path validation, never completes
because those servers do not answer it (TabNahida/PACE#58); see `scripts/interop.sh`.

Every parser that faces the Internet is a pure function over byte spans, covered by byte vectors in `tests/` and by
the libFuzzer entries in `fuzz/` (`xmake f --fuzz=y` with clang).
