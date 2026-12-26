# tauEDGE 0.1.0 Alpha 3

This testing preview adds authenticated site distribution, cross-node virtual networks and independent deployments. It uses PACE 1.3.4 and the first alpha of the four tauCloud libraries.

## Changes since Alpha 2

- [Site distribution](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.3/docs/DISTRIBUTION.md) lets a gateway serve local content and forward requests to authenticated origins. The optional directory tracks leases, health, load and region. Explicitly public responses can be cached with per-object invalidation. Authorization runs before cache lookup.
- [VNet federation](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.3/docs/NETWORKS.md) connects authorized devices on the same account across sites, including distinct IPv4 subnets. Web publication and device access require separate grants.
- [Deployment profiles](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.3/docs/COMPONENTS.md) support the full CLI, a smaller gateway, and either profile with or without embedded tunnels. EDGE can forward to independent tauPORT and tauWAVE processes while hosting websites.
- Fixed a Linux stack overflow during sustained configuration reloads. Failed listeners can restart and report their status. XTCP visitors can fall back to STCP when STUN is unavailable.
- On desktop macOS, the VLESS and AnyTLS listeners request larger TCP send queues. Adaptive download buffers can grow to 192 KiB for VLESS, 256 KiB including framing for AnyTLS and 128 KiB for Hysteria 2. This can increase memory usage on busy nodes. Release builds on this platform also use link-time optimization for PACE.

## Upgrade and try it

Back up configuration and device, lease and usage state before testing. Verify the download against `SHA256SUMS`, then extract the archive. Use `.\tauedge.exe` on Windows.

```sh
./tauedge --version
./tauedge check -c examples/gateway.toml
./tauedge run -c examples/gateway.toml
```

The sample listens on loopback. Supply TCP 8080 and UDP 51820 targets. Check existing deployments with `tauedge check -c` before replacing a running node. Wildcard listeners accept IPv4 and IPv6 by default. Never use example credentials in production.

## Loopback downloads

Median aggregate MiB/s on one Apple silicon Mac, using sing-box 1.14.8 as the client.
The published Alpha 2 binary and local Alpha 3 release build alternated order over four rounds.
Each cell covers 20 downloads, each 256 MiB for VLESS and AnyTLS or 64 MiB for Hysteria 2.
Run the script with `--baseline /path/to/alpha2 --rounds 4 --runs 5`. These measurements describe this host and workload. Network throughput can differ.

| Protocol | Connections | Alpha 2 | Alpha 3 | Change |
| --- | ---: | ---: | ---: | ---: |
| VLESS | 1 | 2434.5 | 2604.2 | +7.0% |
| VLESS | 8 | 2569.5 | 2823.8 | +9.9% |
| AnyTLS | 1 | 2570.8 | 2738.8 | +6.5% |
| AnyTLS | 8 | 2854.8 | 3366.8 | +17.9% |
| Hysteria 2 | 1 | 291.0 | 290.5 | -0.2% |
| Hysteria 2 | 8 | 211.7 | 212.1 | +0.2% |

Hysteria 2 was within 0.2% of Alpha 2 in both cases. It still trailed the sing-box server, which reached 359.0 and 269.3 MiB/s on this host.

[Raw samples](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.3/docs/benchmarks/alpha3-macos-arm64.txt) · [Benchmark script](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.3/scripts/bench_download.py)

## Source and limitations

Source builds now resolve pinned packages from [tauRepo](https://github.com/tauCloud/tauRepo). Run `xmake f -c -P deps -y`, `xmake build -P deps -y` and `python3 -I scripts/check_components.py` before configuring the root project. The full source bundle includes the component sources and their license notices.

APIs and configuration may still change. Native IKEv2 compatibility testing remains incomplete on Apple platforms and Windows. Android network handover needs further testing. Direct peer connectivity depends on network policy and NAT behavior.

[All changes since Alpha 2](https://github.com/tauCloud/tauEDGE/compare/v0.1.0-alpha.2...v0.1.0-alpha.3)
