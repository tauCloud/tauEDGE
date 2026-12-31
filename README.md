# tauEDGE

English · [简体中文](README.zh-CN.md)

tauEDGE is a gateway written in C++23. One process serves websites, proxies HTTP and forwards TCP and UDP. Configuration sync and service discovery across nodes are built in.

## Architecture

![Clients reach the gateway over HTTP, TLS, TCP or UDP. The gateway connects to backends directly, or through mesh, tauPORT or tauWAVE. A sync agent fetches snapshots from the config center and writes the gateway configuration.](docs/diagrams/architecture.svg)

Solid boxes are the gateway itself. Everything dashed is optional, so add it when you need it.

| Part | What it does | How it runs |
|---|---|---|
| Gateway | Static files, HTTP/1.1 to HTTP/3 reverse proxy, WebSocket, gRPC, SNI routing, TCP/UDP forwarding | `tauedge run` |
| Config cluster | Rolls out configuration from a center to many gateways and confirms that each one applied it | `tauedge cluster` |
| Mesh | Lets nodes reach each other's services by explicit grant | `tauedge mesh` |
| [tauTIDE](https://github.com/tauCloud/tauTIDE) | Lets the gateway dial upstreams over AnyTLS, VLESS or Hysteria 2 | Build with `--tide=y` |
| [tauPORT](https://github.com/tauCloud/tauPORT) | Reverse tunnels for private hosts that can only dial out | Separate process |
| [tauWAVE](https://github.com/tauCloud/tauWAVE) | Proxy user authentication, VPN and device networks | Separate process |

[How a request moves through the gateway](docs/ARCHITECTURE.md) covers the internals.

## Quick start

Download a build from [Releases](https://github.com/tauCloud/tauEDGE/releases) or [build from source](docs/tutorial/build.md). Then write `edge.toml`:

```toml
[node]
id = "web"
services = ["gateway"]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "public" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"
```

```sh
tauedge check -c edge.toml
tauedge run -c edge.toml
```

`http://127.0.0.1:18080/` serves the files in `public/`. Requests under `/api` go to the service on port 8080. The gateway reloads when you save the file.

## Documentation

- **Getting started**: [Website and API](docs/tutorial/site.md) · [HTTPS and HTTP/3](docs/tutorial/https.md) · [TCP and UDP forwarding](docs/tutorial/forwarding.md) · [Sharing a port with proxies](docs/tutorial/shared-port.md) · [Publishing configuration](docs/tutorial/cluster.md)
- **Deployment**: [Install and upgrade](docs/DEPLOY.md) · [Websites](docs/WEB.md) · [Cluster](docs/CLUSTER.md) · [Mesh](docs/MESH.md) · [Using tauWAVE, tauPORT and tauTIDE](docs/INTEGRATIONS.md)
- **Look up**: [Configuration fields](docs/reference/README.md) · [All documentation](docs/README.md) · [Release notes](RELEASE_NOTES.md) · [Roadmap](docs/PLAN.md)

## License

[AGPL-3.0](LICENSE), with a commercial license available. See [component licenses](LICENSING.md) and [contributing](CONTRIBUTING.md).
