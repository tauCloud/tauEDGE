# Using tauWAVE, tauPORT and tauTIDE

[简体中文](INTEGRATIONS.zh-CN.md) · [Documentation](README.md) · [Architecture](ARCHITECTURE.md)

This page only covers the tauEDGE side. Users, tunnels and VPNs are configured in their own projects, and each section ends with links to them.

| You need | Use | How it fits |
|---|---|---|
| Proxy users, VPN, device networks | [tauWAVE](#tauwave) | A separate process that tauEDGE forwards to |
| A private host that only dials out | [tauPORT](#tauport) | A separate process with a local port that tauEDGE connects to |
| tauEDGE to dial upstreams over a proxy protocol | [tauTIDE](#tautide) | Compiled into tauEDGE |

## tauWAVE

tauEDGE does not authenticate proxy users. It delivers connections to the ports tauWAVE listens on.

**TCP protocols** such as AnyTLS and VLESS can share a port with websites and are routed by host name:

```toml
[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "0.0.0.0:443"
routes = [
    { host = "www.example.org", target = "127.0.0.1:8443" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]
```

**UDP protocols** such as Hysteria 2 and WireGuard use a fixed forward:

```toml
[[inbound]]
tag = "quic"
type = "udp"
listen = "0.0.0.0:443/udp"
target = "127.0.0.1:18447"
```

Hysteria 2 can also share this port with an HTTP/3 website. tauWAVE then sends website requests back to tauEDGE. [Share a port with proxies](tutorial/shared-port.md) has the full steps. Read the [security boundary](NODE_ACCESS.md#共享-quic-入口) (Chinese) before deploying it.

After forwarding, tauWAVE sees tauEDGE as the source address. It tells users apart by their proxy credentials.

tauWAVE documentation: [Home](https://github.com/tauCloud/tauWAVE/blob/main/README.md). In Chinese: [accounts and networks](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md) · [enrollment](https://github.com/tauCloud/tauWAVE/blob/main/docs/ENROLLMENT.zh-CN.md) · [WireGuard](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md) · [IKEv2/IPsec](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md) · [Hysteria 2 Realms](https://github.com/tauCloud/tauWAVE/blob/main/docs/REALMS.zh-CN.md)

## tauPORT

`tauport-client` on the private host connects out to `tauport-server` on the edge host. The server opens a port on loopback, and tauEDGE treats it like any other backend:

```toml
[[inbound]]
tag = "public"
type = "tcp"
listen = "0.0.0.0:80"
target = "127.0.0.1:18081"
```

`target` equals `local` in the `tauport-server` configuration. For a UDP service, set `type` to `"udp"`. For HTTP, you can also use `routes` on a `reverse_proxy` to send different hosts or paths to different tunnels.

- Other processes on the same machine can connect to that loopback port and bypass tauEDGE, so use a host you trust.
- When the tunnel is down, nothing answers behind that port. To switch to another origin automatically, use the [signed directory](DISTRIBUTION.md#签名目录与自动选源) (Chinese).

tauPORT documentation: [Home](https://github.com/tauCloud/tauPORT/blob/main/README.md) · [Site snapshots](https://github.com/tauCloud/tauPORT/blob/main/docs/INTEGRATION.md). In Chinese: [native tunnels](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md) · [frp compatibility](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md)

## tauTIDE

tauTIDE is a protocol library with no process or configuration file of its own. A [build](COMPONENTS.md#部署组合) with `--tide=y` adds the `anytls`, `vless` and `hysteria2` outbounds to tauEDGE:

```toml
[[outbound]]
tag = "peer"
type = "anytls"
server = "192.0.2.1:443"
password = "change-me"

[outbound.tls]
server_name = "proxy.example.org"

[route]
final = "peer"
```

Complete examples: [AnyTLS](../examples/gateway-anytls.toml) · [VLESS](../examples/gateway-vless.toml) · [Hysteria 2](../examples/gateway-hysteria2.toml). `tauedge --features` shows what your build supports. The fields are in the [forwarding reference](reference/forwarding.md#proxy-traffic-and-outbounds).

### VLESS REALITY

When the peer uses REALITY, add the public key and short ID from the server to the VLESS outbound:

```toml
[[outbound]]
tag = "remote"
type = "vless"
server = "192.0.2.1:443"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
flow = "xtls-rprx-vision"
packet_encoding = "xudp"

[outbound.tls]
enabled = true
server_name = "example.org"

[outbound.tls.reality]
enabled = true
public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
short_id = "0123"
```

- `tauedge --features` should include `reality-client`.
- `server_name` must be on the server's allow list. `public_key` is a 32-byte X25519 key in Base64URL. `short_id` is up to 8 bytes of hex with an even number of characters, and all zeros if omitted.
- Drop `flow` if the peer does not use Vision. With Vision, keep `xudp` for UDP.
- A custom CA, `insecure` and ALPN cannot be combined with REALITY. Only removing the whole `[outbound.tls.reality]` table returns to plain TLS.
- The handshake always uses the Chrome preset in PACE. Other uTLS fingerprints and the ML-DSA proof are not supported.
- On lossy networks, setup can exceed its 10 second limit. See [known issues](../RELEASE_NOTES.md#known-issues).

The Hysteria 2 outbound only dials fixed addresses and does not support `realm`. Use tauWAVE for Realms.

tauTIDE documentation: [Home](https://github.com/tauCloud/tauTIDE/blob/main/README.md) · [Proxy library](https://github.com/tauCloud/tauTIDE/blob/main/tau_proxy/README.md)
