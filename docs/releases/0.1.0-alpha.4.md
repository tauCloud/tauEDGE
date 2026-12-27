# tauEDGE 0.1.0 Alpha 4

**Breaking deployment change.** The desktop executable serves websites, reverse proxies and TCP/UDP forwarding. It reports `tauedge gateway` with `--features`. Proxy and VPN access now run in [tauWAVE](https://github.com/tauCloud/tauWAVE/releases/tag/v0.1.0-alpha.2), and reverse tunnels in [tauPORT](https://github.com/tauCloud/tauPORT/releases/tag/v0.1.0-alpha.2). The gateway does not start these services or a TUN device. Its build still uses shared WAVE host code, FIN address and routing utilities, and TIDE transport interfaces.

## Before upgrading

Keep the original executable, configuration, leases and ledger until the new services have passed your deployment checks. Split mixed configurations using the [migration guide](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.4/docs/COMPONENTS.md).

- [EDGE and WAVE](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.4/docs/WEB.md) can share a TCP endpoint via SNI. Allocate distinct UDP addresses or ports for HTTP/3 and Hysteria 2.
- [EDGE and PORT](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.4/docs/DISTRIBUTION.md) exchange traffic over local listeners. Route changes are explicit. PORT's in-memory directory, automatic origin selection and per-object invalidation do not cross the process boundary. Keep Alpha 3 if you rely on these features.
- Direct HTTPS and HTTP/2 origins can require mutual TLS. Use a dedicated client CA per trust group. Ordinary HTTP and raw TCP/UDP forwarding retain the configured transport. A gateway compiled with `--tide=y` can also dial a verified AnyTLS server.
- The C ABI for WAVE clients remains available in a separate SDK build. Native OS IKEv2 compatibility is still being tested.

## Try the gateway

Verify the ZIP against `SHA256SUMS` and extract it. The loopback example forwards to TCP 8080 and UDP 51820 on this host. Supply your own targets. On Windows use `.\tauedge.exe`.

```sh
./tauedge --version
./tauedge --features
./tauedge check -c examples/gateway.toml
./tauedge run -c examples/gateway.toml
```

The source ZIP includes the gateway source subset and notices. From a Git checkout, run `xmake f -c -P deps -y`, `xmake build -P deps -y` and `python3 -I scripts/check_components.py` before building. The package lock pins Alpha 2 components. The build uses PACE 1.3.4.

## Loopback downloads

[Raw measurements](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.4/docs/benchmarks/alpha4-wave-macos-arm64.txt) compare the Alpha 3 proxy with the standalone WAVE Alpha 2 process on one Apple silicon Mac. The same sing-box 1.14.8 client ran four alternating rounds with five downloads per cell. Median aggregate MiB/s below, with 256 MiB per download for VLESS and AnyTLS and 64 MiB for Hysteria 2. These results describe the proxy on this host.

| Protocol | Connections | Alpha 3 proxy | WAVE Alpha 2 |
|---|---:|---:|---:|
| VLESS | 1 | 2349.8 | 2414.2 |
| VLESS | 8 | 2641.0 | 2662.6 |
| AnyTLS | 1 | 2573.4 | 2548.5 |
| AnyTLS | 8 | 3064.8 | 3081.5 |
| Hysteria 2 | 1 | 247.1 | 256.4 |
| Hysteria 2 | 8 | 193.6 | 188.9 |

[All changes since Alpha 3](https://github.com/tauCloud/tauEDGE/compare/v0.1.0-alpha.3...v0.1.0-alpha.4)
