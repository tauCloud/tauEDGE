# tauEDGE

English · [简体中文](README.zh-CN.md)　|　[Start the tutorial](docs/tutorial/README.md) · [Architecture](docs/ARCHITECTURE.md) · [Documentation](docs/README.md)

tauEDGE serves websites, proxies HTTP requests and forwards TCP streams and UDP datagrams. Start with a single `tauedge` process. Add a configuration center when multiple sites need coordinated updates.

> **Development branch** · [Beta 1 candidate](docs/releases/beta1-candidate.md). Configuration and APIs may change. Check `tauedge --features` against your [build profile](docs/COMPONENTS.md) before upgrading.

**New to gateways?** [Trace an order lookup](docs/tutorial/01-site.md) from a browser click to the backend. See why a working homepage can still have a broken search button.

## Serve your first HTTPS page

From the repository root, use an installed gateway on `PATH`. If you need a binary, [build the default gateway](docs/tutorial/build.md#build-a-gateway-from-source) with Xmake 3, C++23 and [PACE 1.4.1](https://github.com/TabNahida/PACE/releases/tag/v1.4.1).

```sh
tauedge --features
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

In a second terminal at the repository root, request [the bundled page](examples/www/index.html).

```sh
curl --noproxy '*' -4fsS --cacert examples/tls/example-ca.pem https://localhost:18443/
```

Look for `Your site is live.` Press Ctrl+C in the first terminal to stop. The [sample](examples/gateway-site.toml) uses loopback and public test credentials. Use your own keys and certificates before exposing a listener. Keep the management API on loopback.

## Choose what to run

![A client reaches the gateway, which serves a file or forwards to an origin. Configuration, discovery, access and tunnels are optional processes.](docs/diagrams/architecture.svg)

| Goal | Start here |
|---|---|
| Share one HTTPS endpoint between files and an API | [Route a request](docs/tutorial/02-api.md) · [Web reference](docs/WEB.md) |
| Send TCP and UDP traffic to local services | [Try both transports](docs/tutorial/03-forwarding.md) · [Origin pool](examples/gateway-pool.toml) |
| Distribute configurations or discover services | [Trace a rollout](docs/tutorial/04-cluster.md) · [Cluster](docs/CLUSTER.md) · [Mesh](docs/MESH.md) |
| Reach an origin that can only dial out | [Reverse tunnels](docs/TUNNEL.md) with [tauPORT](https://github.com/tauCloud/tauPORT) |
| Authenticate proxy or VPN clients | [Account networks](docs/NETWORKS.md) with [tauWAVE](https://github.com/tauCloud/tauWAVE) |
| Add AnyTLS, VLESS, Vision, REALITY or Hysteria 2 outbound support | [Build with TIDE](docs/COMPONENTS.md#部署组合) |

## Before deploying

[Install and roll back](docs/DEPLOY.md) · [Check runtime limits](edge/README.md) · [Inspect test coverage](docs/QUALIFICATION.md) · [Release notes](RELEASE_NOTES.md) · [Roadmap](docs/PLAN.md)

Wildcard listeners default to IPv4 and IPv6. Check both firewall policies or set `dual_stack = false` to keep the specified family. Split older combined configurations by process before upgrading. Native OS IKEv2 client interoperability remains experimental.

[AGPL-3.0](LICENSE) · A separate commercial license is available from the copyright holder. See [component licenses](LICENSING.md) and [contributing](CONTRIBUTING.md).
