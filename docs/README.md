# tauEDGE documentation

[简体中文](README.zh-CN.md) · [Project home](../README.md)

## Getting started

If you are new here, [get the program](tutorial/build.md) first and then pick the page you need. Every page runs from start to finish on your own machine.

| Task | What it covers |
|---|---|
| [Publish a site and connect an API](tutorial/site.md) | A web page and a backend behind one address |
| [Enable HTTPS and HTTP/3](tutorial/https.md) | A certificate and a UDP listener for the same site |
| [Forward TCP and UDP](tutorial/forwarding.md) | Databases, custom protocols and other services without HTTP |
| [Share a port with proxies](tutorial/shared-port.md) | A website, AnyTLS and Hysteria 2 on one port number |
| [Publish and roll back configuration](tutorial/cluster.md) | Update gateways from a center and recover from a bad release |

## Deployment

Pages marked *zh* are in Chinese with an English summary.

| Topic | What it covers |
|---|---|
| [Architecture](ARCHITECTURE.md) | Request paths, processes and where certificates live |
| [Install and upgrade](DEPLOY.md) *zh* | Verify, install, switch versions and roll back |
| [Websites](WEB.md) | HTTPS, file directories, TLS to origins, caching, WebSocket and gRPC |
| [Cluster](CLUSTER.md) | One or more centers, staged rollouts, key rotation |
| [Mesh](MESH.md) | Register, discover, grant and revoke services across nodes |
| [Multiple sites](DISTRIBUTION.md) *zh* | Direct node links, reverse tunnels and failover |
| [Node access](NODE_ACCESS.md) *zh* | Limit which paths a node may read |
| [Using tauWAVE, tauPORT and tauTIDE](INTEGRATIONS.md) | The tauEDGE side of each connection and links to each project |

## Look up

| Topic | What it covers |
|---|---|
| [Configuration reference](reference/README.md) | Every field, default, limit and error code |
| [Local management](MANAGEMENT.md) *zh* | Inspect state, close sessions and reload. [API definition](../api/management.yaml) |
| [Control backend](CONTROL.md) *zh* | Deliver policy and collect usage. [API definition](../api/openapi.yaml) |
| [Build profiles](COMPONENTS.md) *zh* | Optional protocols, the mobile SDK and version pins |

## Troubleshooting

| Symptom | Check first |
|---|---|
| `check` passes but startup fails | Whether the port is taken. Look at TCP and UDP separately |
| The page loads but the API returns 502 | [Whether the gateway can reach the backend](tutorial/site.md#when-you-get-a-404-or-502) |
| HTTP/2 works, HTTP/3 fails or returns 404 | [The UDP listener and its routes](tutorial/https.md#when-http3-and-http2-disagree) |
| Configuration is installed but not applied | [How to read `status`](reference/cluster.md#reading-status) |
| A gRPC stream breaks | [Flow control and message size](reference/web.md#grpc) |

## Development

[Source guide](../edge/README.md) · [Contributing](../CONTRIBUTING.md) · [Qualification](QUALIFICATION.md) · [Benchmarks](benchmarks/) · [Implementation review](REVIEW.md) · [Roadmap](PLAN.md) · [Release notes](../RELEASE_NOTES.md) · [Beta 1 test record](releases/beta1-candidate.md)
