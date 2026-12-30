# tauEDGE

English · [简体中文](README.zh-CN.md)　|　[Tutorial](docs/tutorial/README.md) · [Technical reference](docs/reference/README.md) · [Architecture](docs/ARCHITECTURE.md) · [All docs](docs/README.md)

**tauEDGE is an integrated gateway for websites, APIs and proxy traffic, with native configuration clustering.** It can play the familiar NGINX role in front of an application, serving files, terminating HTTPS and routing requests by host and path. The same gateway can forward TCP and UDP for other protocols while it serves the site.

Imagine running a public website and a proxy service at several locations. You need to decide which process receives each connection, who holds the credentials, and how to change the backends without editing every gateway by hand.

[Explore what EDGE can do →](docs/tutorial/README.md)　·　[Try a working site →](docs/tutorial/01-site.md)

## One port number for a website and two proxy protocols

![EDGE uses SNI for HTTPS and AnyTLS on TCP. WAVE separates HTTP/3 from Hysteria 2 on UDP.](docs/diagrams/shared.svg)

On **TCP 18443**, EDGE reads the name in the TLS handshake. Website connections go to its HTTPS listener. AnyTLS connections pass through to tauWAVE for authentication. On **UDP 18443**, EDGE forwards datagrams to WAVE. WAVE handles QUIC, accepts Hysteria 2 and sends ordinary web requests back to EDGE. [Follow all five paths](docs/tutorial/shared.md).

A standalone site can terminate HTTP/3 on EDGE itself. You only need WAVE here because the UDP port also serves Hysteria 2.

## What runs where?

| Need | Component and behavior | Reference |
|---|---|---|
| Publish a site or API | EDGE serves files, streams responses, handles HTTP/1.1, HTTP/2, HTTP/3, WebSocket and gRPC. | [Web listeners](docs/reference/web.md) |
| Forward connections | EDGE routes by TLS SNI or relays TCP streams and UDP datagrams to fixed destinations or pools. The endpoint can speak a proxy or VPN protocol. | [Forwarding and pools](docs/reference/forwarding.md) |
| Select a network path | Match sessions against policy, choose a direct or grouped outbound, resolve names, or use an existing Linux VPN interface. | [Routing and DNS](docs/reference/routing.md) |
| Dial a proxy from EDGE | Build with TIDE for AnyTLS, VLESS including Vision and REALITY, or Hysteria 2 clients. | [Choose a build](docs/COMPONENTS.md) |
| Coordinate gateways | Native centers replicate configuration, elect a leader and track application receipts for staged rollouts. | [Cluster](docs/reference/cluster.md) |
| Find a private origin | Native mesh shares authorized services and objects. A separate tauPORT tunnel can reach an origin that only dials out. | [Mesh](docs/reference/mesh.md) · [Tunnels](docs/TUNNEL.md) |
| Operate a deployment | Check merged configuration, reload listeners, inspect metrics and active connections, synchronize policy and report usage. | [CLI](docs/reference/config.md) · [Operations](docs/reference/operations.md) |

## Start with the default build

The default `tauedge` executable includes `run`, `cluster` and `mesh`. Start the commands you need as separate processes. For proxy users or VPN endpoints, run [tauWAVE](https://github.com/tauCloud/tauWAVE) separately. For reverse tunnels, run [tauPORT](https://github.com/tauCloud/tauPORT).

From this checkout, use `tauedge` on your PATH or [build a gateway](docs/tutorial/build.md).

```sh
tauedge --features
tauedge check -c examples/tutorial/shop.toml
tauedge run -c examples/tutorial/shop.toml
```

Open [the local page](http://127.0.0.1:18080/). The form works immediately. [Start the API](docs/tutorial/01-site.md) to look up orders. Press Ctrl+C to stop.

Keep test credentials on loopback. Replace them for deployment and check both address families when using wildcard listeners.

**Development branch** · [Beta 1 candidate](docs/releases/beta1-candidate.md) · [Installation and rollback](docs/DEPLOY.md) · [Validation](docs/QUALIFICATION.md) · [Releases](RELEASE_NOTES.md) · [Roadmap](docs/PLAN.md)

[AGPL-3.0](LICENSE) · Commercial licensing available. See [component licenses](LICENSING.md) and [contributing](CONTRIBUTING.md).
