# tauEDGE 0.1.0 Alpha 2

This preview adds web hosting, device enrollment and opt-in peer connections. It uses PACE 1.3.1.
Use an isolated test environment. Configuration and APIs may change before the stable release.

## Changes since Alpha 1

- [Gateway](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/docs/WEB.md) serves files and streams requests to pooled HTTP/1.1, HTTP/2 and HTTP/3 origins. It can proxy WebSocket upgrades over HTTP/1.1 and native gRPC over HTTP/2. HTTPS and AnyTLS can share a TCP port. HTTP/3 and Hysteria 2 can share a UDP port.
- [Device enrollment](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/docs/ENROLLMENT.md) gives each account a registration link. Each device gets its own keys, stable addresses and sing-box subscription. [Named routing tables](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/docs/CONTROL.md) select upstreams by account and destination.
- [VPN and VNet](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/docs/NETWORKS.md) support Linux system WireGuard and XFRM outbounds, multiple networks behind one WireGuard endpoint and temporary VNet membership. Authorized devices can opt into direct WireGuard paths with automatic fallback to TLS forwarding. Set `gateway_metered = true` to keep billable traffic on the gateway.
- [Hysteria 2 Realms v1](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/docs/REALMS.md) adds rendezvous and live STUN mapping refresh. Realms needs a dedicated UDP listener. [frp](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/docs/FRP.md) adds STCP and XTCP visitors. Random-port traversal is disabled by default and requires individually authorized peer IPv4 addresses. Direct connections can still fail behind restrictive NATs.
- The proxy stack uses PACE's HTTP CONNECT and SOCKS5 handling, UDP associations and adaptive relay buffers.

## Try the full CLI

Verify the archive against `SHA256SUMS`, extract it and run these commands from the extracted directory.
On Windows use `.\tauedge.exe` in place of `./tauedge`.

```sh
./tauedge --version
./tauedge check -c examples/gateway.toml
./tauedge run -c examples/gateway.toml
```

The example forwards loopback TCP 18080 to 8080 and UDP 51821 to 51820. Supply your own target services.
Before upgrading, back up configuration and state, then check your configuration with the new CLI.
Replace public example credentials before deployment. Wildcard listeners enable IPv4 and IPv6 by default.

Native IKEv2 compatibility testing is incomplete on Apple platforms and Windows. Android handover between live networks also needs further testing.

## Loopback download regression

Aggregate throughput in MiB/s on one Apple silicon Mac, with sing-box 1.14.8 as the client.
The servers were the published Alpha 1 macOS binary and a local Alpha 2 release build.
Each cell is the median of 20 downloads over four rounds, alternating server order between rounds.
Each download transferred 256 MiB for VLESS and AnyTLS or 64 MiB for Hysteria 2.

| Protocol | Connections | Alpha 1 | Alpha 2 | Change |
| --- | ---: | ---: | ---: | ---: |
| VLESS | 1 | 1801.9 | 2239.1 | +24.3% |
| VLESS | 8 | 2045.4 | 2402.9 | +17.5% |
| AnyTLS | 1 | 2126.4 | 2347.5 | +10.4% |
| AnyTLS | 8 | 2653.4 | 2613.8 | -1.5% |
| Hysteria 2 | 1 | 244.9 | 247.2 | +0.9% |
| Hysteria 2 | 8 | 100.1 | 186.6 | +86.4% |

AnyTLS at eight connections was slightly slower. Single-connection Hysteria 2 varied across rounds.
These loopback results depend on the host, build and workload. Internet throughput may differ.

[Benchmark script](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.2/scripts/bench_download.py) · [Full comparison](https://github.com/tauCloud/tauEDGE/compare/v0.1.0-alpha.1...v0.1.0-alpha.2)
