# Hands-on tauEDGE

[简体中文](README.zh-CN.md) · [Documentation](../README.md) · [Technical reference](../reference/README.md)

Five lessons take you from an empty configuration file to a website, port forwarding, a shared port and central publishing. Everything runs on your own machine. Each lesson works the same way: write the configuration, run it, compare the output, then break one thing on purpose to learn where to look.

## Lessons

[Set up your environment](build.md) first.

| Lesson | What you build | Also needed |
|---|---|---|
| [1. Publish a site and connect an API](01-site.md) | A web page and a backend API at one address | |
| [2. Enable HTTPS and HTTP/3](02-api.md) | A certificate and a UDP listener for the site from lesson 1 | curl with HTTP/3 (optional) |
| [3. Forward TCP and UDP](03-forwarding.md) | Ports passed unchanged to an existing application | |
| [4. Share a port with proxies](04-shared.md) | A website, AnyTLS and Hysteria 2 on 18443 | tauWAVE, OpenSSL |
| [5. Publish and roll back configuration](05-cluster.md) | A release, a rejected bad release and a rollback | OpenSSL |

Lesson 2 continues with the file from lesson 1. You can take lessons 3 to 5 on their own.

## Choose a listener type

What the gateway can read decides how it can choose a destination.

| You need to | `type` | The gateway reads | Certificate held by |
|---|---|---|---|
| Serve pages or route an API by host and path | `reverse_proxy` | HTTP requests | The gateway |
| Route by host name and let the backend decrypt | `tls_passthrough` | The host name in the TLS handshake (SNI) | The backend |
| Hand a whole connection to one TCP service | `tcp` | Nothing | Up to the backend |
| Forward UDP messages | `udp` | Nothing | Up to the backend |

## Choose the processes you need

With one gateway and backends it can reach directly, `tauedge run` is enough. Add the others when you need them.

![The gateway reaches files and services directly, or other places through mesh, PORT or WAVE. A cluster watcher writes its configuration.](../diagrams/architecture.svg)

| You need to | Add |
|---|---|
| Distribute configuration to several gateways | [`tauedge cluster`](../CLUSTER.md) |
| Reach a service on another node under a grant | [`tauedge mesh`](../MESH.md) |
| Reach an origin that can only dial out | [A tauPORT reverse tunnel](../TUNNEL.md) |
| Authenticate proxy users or offer VPN access | [tauWAVE](https://github.com/tauCloud/tauWAVE) |
| Make the gateway itself a proxy client | [A build with TIDE](../COMPONENTS.md#部署组合) |

[Set up your environment →](build.md)
