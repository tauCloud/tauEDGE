# tauEDGE

**[0.1.0-alpha.2](RELEASE_NOTES.md)** is a preview for testing. Start with the loopback [gateway example](examples/gateway.toml).
Configuration and APIs may change. The included sample credentials are public. Replace them before using
any listener outside a private test environment. Native OS IKEv2 client compatibility is still under test.

tauEDGE is a distributed edge gateway and content server. A node can serve its own site, forward TCP and
UDP traffic and publish selected services from authenticated peers. The full build also includes proxy
protocols, reverse tunnels, opt-in VPN services and a TUN client SDK.
Built with C++23, xmake and [PACE 1.3.3](https://github.com/TabNahida/PACE/releases/tag/v1.3.3).

**New since Alpha 2.** The [three-node example](docs/DISTRIBUTION.md) distributes public files from one origin
to two independent edge sites. A route can also select a live origin from an ordered set of authenticated
registrations. The optional [node directory](docs/DISTRIBUTION.md#节点目录与灰度切换) adds time-limited
registrations, health and region aware origin selection, per-object invalidation and site metrics.
[VNet links](docs/NETWORKS.md#跨节点互联) connect explicitly authorized devices belonging to
the same account across nodes, including sites with different IPv4 subnets. With the directory enabled,
only online devices are advertised. Web and VNet grants are separate.

To forward encrypted datagrams to an existing VPN server, use the UDP gateway. The upstream server keeps
its keys. To terminate VPN traffic on tauEDGE, enable `vpn` and `vnet` in the full CLI. [WireGuard](docs/WIREGUARD.md)
supports [persistent address leases](docs/WIREGUARD.md#离线维护地址租约) and opt-in
[userspace TCP/UDP egress and proxy routing](docs/WIREGUARD.md#由节点出网或接入代理链).
[Account routing](examples/account-routing.toml) selects upstreams by authenticated account and destination without requiring a device address.
See [named routing tables](docs/CONTROL.md#账号与子路由表) for lookup and rejection behavior.
The full CLI includes [device registration and sing-box subscriptions](docs/ENROLLMENT.md)
for multiple account-isolated networks. Run `tauedge enroll` for the available actions.
See [Linux VPN outbounds and dynamic VNet](docs/NETWORKS.md) for routing through system WireGuard or XFRM links,
temporary account addresses and a single WireGuard access network. The [combined site example](examples/site-and-gateway.toml)
shares a port between HTTPS and AnyTLS over TCP, and between HTTP/3 and Hysteria 2 over UDP.
The experimental [IKEv2 responder](docs/IPSEC.md) authenticates paired devices with PSK, pinned
certificates, EAP-TLS 1.3 or optional EAP-MSCHAPv2. It supports MOBIKE address updates, active
DPD and IKE and Child SA rekeying by either peer. See the [two-device loopback example](examples/ikev2.toml).

```sh
git submodule update --init --recursive
xmake f -m debug -y
xmake build -a
xmake test
xmake run tauedge check -c examples/gateway.toml
xmake run tauedge run -c examples/gateway.toml
```

**Wildcard listeners now default to both IPv4 and IPv6.** Check firewall rules for both families before
upgrading. Set `dual_stack = false` in `[node]` to keep the family written in each wildcard address
(`0.0.0.0` or `[::]`). This default also covers server tunnel endpoints. Override it per `[[inbound]]`
(except TUN), `[wireguard]` or `[ikev2]`. Concrete addresses, including loopback, stay on that address.
The management API remains loopback only. Dual binding requires both families to be available. Changing
the node default or a VPN listener requires a restart.

For a gateway-only executable, configure with `xmake f -m debug -o build-gateway --gateway_only=y -y`
before building. Use `xmake f -m debug -o build --gateway_only=n -y` to restore the full build.
See [upstream groups and probes](examples/gateway-pool.toml) and
[HTTPS reverse proxying and TLS passthrough](examples/gateway-web.toml).
The current branch also serves [static sites and HTTP/1.1, HTTP/2 and HTTP/3 reverse proxies](docs/WEB.md)
with streaming uploads, downloads and upstream connection reuse in either build. See the [loopback site](examples/gateway-site.toml)
and [WebSocket and native gRPC routes](examples/gateway-web.toml).
The full build supports [VLESS REALITY client connections](docs/REALITY.md), [proxy account quotas and device rules](examples/proxy-access.toml),
[reverse TCP and UDP service publishing](docs/TUNNEL.md) and
[frp v1 over TLS](docs/FRP.md) with official frpc and frps 0.71.0 and 0.72.1. Set `tcp_mux = true`
to match the official default. Existing configurations use separate TLS connections.
For peer connections see [Hysteria 2 Realms](docs/REALMS.md), [STCP and XTCP visitors](docs/FRP.md#私有访问)
and [WireGuard paths between VNet devices](docs/NETWORKS.md#设备直连).

Both CLI builds support optional [backend synchronization and durable accounting](docs/CONTROL.md)
([backend API](api/openapi.yaml)) and a separate [loopback management listener](docs/MANAGEMENT.md)
([local API](api/management.yaml)). Use a separate read-only key for monitoring. Reload after replacing
key files at the same paths. Enable `require_operation_id = true` to require signed single-use IDs for
management writes across retries and restarts. Keep the management listener off public networks.
The offline [archive command](docs/CONTROL.md#离线归档并移除旧账期) exports and removes a settled
historical period. [Restore](docs/CONTROL.md#离线恢复已归档的账期) imports a v2 archive back into
its original ledger using the matching unused receipt.

[The gateway example](examples/gateway.toml) listens on loopback TCP port 18080 and UDP port 51821.
It expects your own upstreams on TCP port 8080 and UDP port 51820 respectively. Set `node.services`
to `["gateway", "proxy"]` when using a proxy outbound. Existing `roles` configurations keep working.

Clone with `--recurse-submodules` and update submodules after switching revisions. Source archives
from GitHub omit submodule contents. [tauFIN](https://github.com/tauCloud/tauFIN) and
[tauTIDE](https://github.com/tauCloud/tauTIDE) supply the stack and protocol code. The
[split plan](docs/PLAN.md#145-按复用边界拆分仓库) tracks service migration. The current full CLI still
hosts tunnel and access services. A gateway can also forward to separate services while serving Web traffic.

| Path | Contents |
|---|---|
| `libs/tau_tun` | TUN devices and a userspace IPv4/IPv6/ICMP/UDP/TCP stack with no dependencies |
| [`libs/tau_tide/tau_transfer`](https://github.com/tauCloud/tauTIDE/blob/main/tau_transfer/README.md) | Shared stream, datagram, IP packet and connection contracts |
| `libs/tau_tide/tau_proxy` | AnyTLS, VLESS with TLS Vision and bidirectional REALITY, Hysteria 2 |
| [tauPORT](https://github.com/tauCloud/tauPORT) in `libs/tau_port` | frp v1 framing, authentication and Yamux |
| [tauWAVE](https://github.com/tauCloud/tauWAVE) in `libs/tau_wave` | VNet addressing, account-scoped packet switching, egress checks and optional peer paths |
| `libs/tau_tide/tau_vpn` | [WireGuard peers, restricted IKEv2 responder, NAT-T dispatch and ESP](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/README.md) |
| `edge/services/gateway` | TCP/UDP forwarding, upstream health checks, static files, HTTP/1.1–3, WebSocket and gRPC reverse proxying and SNI passthrough |
| `edge/services/tunnel` | Native multi-service TLS endpoints and dedicated frp services with fixed loopback targets |
| `edge/services/vpn`, `edge/services/vnet` | WireGuard and IKEv2 responders, device forwarding, address leases and authorized subnet routes |
| `edge/backend` | Policy cache, durable traffic ledger and signed HTTP client |
| `edge/` | Node assembly, configuration, hot reload, local management, DNS, routing and session handlers |
| `apps/tauedge` | The `tauedge` executable |
| `apps/libtauedge` | Embedded C API and mobile TUN engine |

See [runtime limits and tests](edge/README.md), [implementation review](docs/REVIEW.md)
and [the roadmap](docs/PLAN.md#14-里程碑).

Licensed under the [GNU AGPL-3.0](LICENSE). A separate commercial license is available from the copyright
holder. See [component licenses](LICENSING.md) and [contribution policy](CONTRIBUTING.md).
