# tauEDGE

**Development branch.** [Alpha 5 notes](RELEASE_NOTES.md) describe the pending preview. Start with the loopback [gateway example](examples/gateway.toml).
Configuration and APIs may change. The included sample credentials are public. Replace them before using
any listener outside a private test environment. Native OS IKEv2 client compatibility is still under test.

tauEDGE is a distributed edge gateway and content server. A node can serve its own site, forward TCP and
UDP traffic and publish selected services from authenticated peers. Use standalone [WAVE](https://github.com/tauCloud/tauWAVE) for proxy and VPN access and [PORT](https://github.com/tauCloud/tauPORT) for reverse tunnels.
Built with C++23, xmake and [PACE 1.3.10](https://github.com/TabNahida/PACE/releases/tag/v1.3.10).

**Independent services.** The desktop downloads and the default source build run the gateway.
Use `tauedge --features` to inspect a binary. A standard build prints `tauedge gateway`. Use
[direct HTTPS or mutual TLS](docs/DISTRIBUTION.md#节点直连) between sites. Independent
[tauWAVE](https://github.com/tauCloud/tauWAVE) and [tauPORT](https://github.com/tauCloud/tauPORT)
processes can run behind the gateway. Split combined configurations before upgrading. See the
[migration guide](docs/COMPONENTS.md) and [separate site and proxy listeners](docs/WEB.md#网站与独立代理).
WAVE can handle HTTP/3 and Hysteria 2 on one UDP port and forward web traffic to EDGE.
The [three-node example](docs/DISTRIBUTION.md) uses PORT for origins that dial out. Enable
[signed directory updates](docs/DISTRIBUTION.md#签名目录与自动选源) for automatic failover and cache invalidation.
For private origins, [bind route readers to mTLS keys](docs/NODE_ACCESS.md#只让-east-获取商品目录).
Each program owns its TOML. Operators can opt into [versioned local configuration delivery](docs/COMPONENTS.md#本机配置交付).
The native [configuration center](docs/CLUSTER.md) distributes versioned gateway files over mutual TLS.
Run `tauedge cluster serve` on one, three or five centers and `tauedge cluster watch` on each branch.
Set `replicate = true` per publication to copy snapshots from the active center. Branches require a matching majority before installing an update.
These commands use the default C++ binary and need no Python runtime.

The optional [EDGE distribution process](docs/MESH.md) runs as `tauedge mesh serve -c mesh.toml` with mutual TLS. It handles
leased service discovery, explicitly delegated object reads and node-to-node streams for PORT and WAVE.
On Linux, macOS and FreeBSD, local service adapters can also use [PACE Unix sockets with UID checks](docs/MESH.md#本机-unix-套接字).
The C++ gateway builds and runs independently of this process and the four component repositories.

**Access services.** [VNet links](docs/NETWORKS.md#跨节点互联) connect explicitly authorized devices belonging to
the same account across nodes, including sites with different IPv4 subnets. With the directory enabled,
only online devices are advertised. Web and VNet grants are separate.

To forward encrypted datagrams to an existing VPN server, use the UDP gateway. The upstream server keeps
its keys. To terminate VPN traffic, enable `vpn` and `vnet` in WAVE. [WireGuard](docs/WIREGUARD.md)
supports [persistent address leases](docs/WIREGUARD.md#离线维护地址租约) and opt-in
[userspace TCP/UDP egress and proxy routing](docs/WIREGUARD.md#由节点出网或接入代理链).
[Account routing](examples/account-routing.toml) selects upstreams by authenticated account and destination without requiring a device address.
See [named routing tables](docs/CONTROL.md#账号与子路由表) for lookup and rejection behavior.
WAVE includes [device registration and sing-box subscriptions](docs/ENROLLMENT.md)
for multiple account-isolated networks. Run `tauwave enroll` for the available actions.
See [Linux VPN outbounds and dynamic VNet](docs/NETWORKS.md) for routing through system WireGuard or XFRM links,
temporary account addresses and a single WireGuard access network. See the [gateway](examples/site-and-gateway.toml) and [WAVE](examples/site-wave.toml) configurations for sharing TCP by SNI and UDP via WAVE.
The experimental [IKEv2 responder](docs/IPSEC.md) authenticates paired devices with PSK, pinned
certificates, EAP-TLS 1.3 or optional EAP-MSCHAPv2. It supports MOBIKE address updates, active
DPD and IKE and Child SA rekeying by either peer. See the [two-device loopback example](examples/ikev2.toml).

```sh
xmake f -c -m debug -y
xmake build -a
xmake test
xmake run tauedge check -c "$PWD/examples/gateway.toml"
xmake run tauedge run -c "$PWD/examples/gateway.toml"
```

**Wildcard listeners now default to both IPv4 and IPv6.** Check firewall rules for both families before
upgrading. Set `dual_stack = false` in `[node]` to keep the family written in each wildcard address
(`0.0.0.0` or `[::]`). This default also covers server tunnel endpoints. Override it per `[[inbound]]`
(except TUN), `[wireguard]` or `[ikev2]`. Concrete addresses, including loopback, stay on that address.
The management API remains loopback only. Dual binding requires both families to be available. Changing
the node default or a VPN listener requires a restart.

For optional components, run `xmake f -c -P deps --components=all -y` and `xmake build -P deps -y` first.
Configure the root with `xmake f -c -m release --tide=y -y` for [AnyTLS](examples/gateway-anytls.toml), [VLESS](examples/gateway-vless.toml) (including Vision and REALITY) and [Hysteria 2](examples/gateway-hysteria2.toml) clients.
Both the gateway and the [configuration center](docs/CLUSTER.md) can also bind to existing Linux WireGuard and XFRM interfaces.
See the [loopback baseline](docs/benchmarks/gateway-139.md) and [M37 throughput and impaired links](docs/benchmarks/gateway-m37.md) for the test topology, performance samples and limitations.
Run `python3 -I scripts/build_services.py release` to build each service separately for local testing.
The component table below describes the full source set.
See [upstream groups and probes](examples/gateway-pool.toml) and
[HTTPS reverse proxying and TLS passthrough](examples/gateway-web.toml).
The current branch also serves [static sites and HTTP/1.1, HTTP/2 and HTTP/3 reverse proxies](docs/WEB.md)
with streaming uploads, downloads and upstream connection reuse in either build. See the [loopback site](examples/gateway-site.toml)
and [WebSocket and native gRPC routes](examples/gateway-web.toml).
WAVE supports [VLESS REALITY client connections](docs/REALITY.md), [proxy account quotas and device rules](examples/proxy-access.toml). PORT supports
[reverse TCP and UDP service publishing](docs/TUNNEL.md) and
[frp v1 over TLS](docs/FRP.md) with official frpc and frps 0.71.0 and 0.72.1. Set `tcp_mux = true`
to match the official default. Existing configurations use separate TLS connections.
For peer connections see [Hysteria 2 Realms](docs/REALMS.md), [STCP and XTCP visitors](docs/FRP.md#私有访问)
and [WireGuard paths between VNet devices](docs/NETWORKS.md#设备直连).

EDGE and WAVE support optional [backend synchronization and durable accounting](docs/CONTROL.md)
([backend API](api/openapi.yaml)) and a separate [loopback management listener](docs/MANAGEMENT.md)
([local API](api/management.yaml)). Use a separate read-only key for monitoring. Reload after replacing
key files at the same paths. Enable `require_operation_id = true` to require signed single-use IDs for
management writes across retries and restarts. Keep the management listener off public networks.
The offline [archive command](docs/CONTROL.md#离线归档并移除旧账期) exports and removes a settled
historical period. [Restore](docs/CONTROL.md#离线恢复已归档的账期) imports a v2 archive back into
its original ledger using the matching unused receipt.

[The gateway example](examples/gateway.toml) listens on loopback TCP port 18080 and UDP port 51821.
It expects your own upstreams on TCP port 8080 and UDP port 51820 respectively. Use the [AnyTLS client example](examples/gateway-anytls.toml) only with `--tide=y`.

The [component lock](deps/0.1.0-dev.11.lock) selects source packages from
[tauRepo](https://github.com/tauCloud/tauRepo). Repeat the two `-P deps` commands after switching
versions. See [build profiles](docs/COMPONENTS.md) and [verified local installation, upgrade and rollback](docs/DEPLOY.md).
A gateway can forward to standalone services while serving Web traffic.

| Path | Contents |
|---|---|
| `deps/src/tau_tun` | TUN devices and a userspace IPv4/IPv6/ICMP/UDP/TCP stack with no dependencies |
| [`deps/src/tau_tide/tau_transfer`](https://github.com/tauCloud/tauTIDE/blob/main/tau_transfer/README.md) | Shared stream, datagram, IP packet and connection contracts |
| `deps/src/tau_tide/tau_proxy` | AnyTLS, VLESS with TLS Vision and bidirectional REALITY, Hysteria 2 |
| [tauPORT](https://github.com/tauCloud/tauPORT) in `deps/src/tau_port` | Native and frp tunnels, client and server, registration, authorization and reload |
| [tauWAVE](https://github.com/tauCloud/tauWAVE) in `deps/src/tau_wave` | Proxy and VPN services, VNet, enrollment, account policy, quotas and usage |
| `deps/src/tau_tide/tau_vpn` | [WireGuard peers, restricted IKEv2 responder, NAT-T dispatch and ESP](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/README.md) |
| `edge/services/gateway` | TCP/UDP forwarding, upstream health checks, static files, HTTP/1.1–3, WebSocket and gRPC reverse proxying and SNI passthrough |
| `deps/src/tau_wave/runtime` | Node assembly, policy cache, usage ledger, local management, DNS and routing |
| `edge/config`, `edge/node` | Gateway configuration and lifecycle adapters |
| `apps/tauedge` | The `tauedge` executable |
| `apps/libtauedge` | Embedded C API and mobile TUN engine |

See [runtime limits and tests](edge/README.md), [implementation review](docs/REVIEW.md)
and [the roadmap](docs/PLAN.md#14-里程碑).

Licensed under the [GNU AGPL-3.0](LICENSE). A separate commercial license is available from the copyright
holder. See [component licenses](LICENSING.md) and [contribution policy](CONTRIBUTING.md).
