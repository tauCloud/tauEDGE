# tau_proxy

Encrypted proxy protocols for tauCloud projects: VLESS (+REALITY, Vision), AnyTLS, Hysteria2, Trojan,
Shadowsocks, VMess, TUIC, ShadowTLS, Naive, the shell transports (WS, gRPC, HTTPUpgrade, H2, QUIC),
multiplexing (smux, yamux, h2mux, sing-mux) and frp (frps and frpc).

Depends only on [PACE](https://github.com/TabNahida/PACE). It has no configuration format, no accounts and no
routing: callers pass C++ structs and receive callbacks. Namespace `tau::proxy`, xmake target `tau_proxy`.

Current contents (M0): destination parsing/formatting and the SOCKS/VLESS address codecs; UUIDs.
