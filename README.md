# tauEDGE

Edge Distributed Gateway Engine: one binary for edge proxying (sing-box class protocols), per-account
virtual networks, and an egress gateway with frp compatibility. Built with C++23, xmake and
[PACE](https://github.com/TabNahida/PACE).

Status: milestone M0 (scaffold). See [docs/PLAN.md](docs/PLAN.md) for the plan and milestones.

```sh
xmake f -m debug -y
xmake build -a
xmake test
xmake run tauedge check -c examples/tauedge.toml
```

| Path | Contents |
|---|---|
| `libs/tau_tun` | TUN devices and a userspace IPv4/IPv6/ICMP/UDP/TCP stack, no dependencies (shared library) |
| `libs/tau_proxy` | Encrypted proxy protocols, shell transports, multiplexing, REALITY/uTLS, frp (shared library) |
| `libs/tau_vpn` | WireGuard and IKEv2/IPsec (shared library) |
| `edge/` | tauEDGE-only logic: configuration, routing, virtual networks, gateway, accounting, backend API |
| `apps/tauedge` | The `tauedge` executable |

Licensed under the [GNU AGPL-3.0](LICENSE); a separate commercial license is available from the copyright
holder. See [CONTRIBUTING.md](CONTRIBUTING.md).
