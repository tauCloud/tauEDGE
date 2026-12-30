# Hands-on tauEDGE

[简体中文](README.zh-CN.md)  ·  [Documentation](../README.md)

## What can tauEDGE do?

Imagine you run a shop in two cities. Customers open a website. Warehouse staff use an internal application through a proxy. Scanners send UDP messages. When the order service moves, you want to update both sites without editing each gateway by hand.

tauEDGE gives you a place to make three decisions. **Where does a request enter? How does it reach the service? How do other sites learn about a change?** You can start with one process and add the others as those questions arise.

![A gateway can serve files or talk to an origin. Configuration, discovery, authenticated proxies and tunnels run separately.](../diagrams/architecture.svg)

## 1. What can the gateway see?

If you know NGINX, start with the jobs you already do. A web server can select a site by host and route `/api` to an application. A stream forwarder can move an entire TCP connection without understanding application messages. EDGE uses a different listener type for each decision.

| Decision | Input EDGE needs | Use |
|---|---|---|
| Serve a homepage here but send `/api` elsewhere | HTTP host and path. For HTTPS, EDGE needs the site key. | `reverse_proxy` |
| Let a backend keep the certificate | The server name visible in the TLS ClientHello. Paths are still encrypted. | `tls_passthrough` |
| Reach an existing TCP service | The port the client used. The backend owns the application protocol. | `tcp` |
| Carry scanner messages or an existing QUIC service | UDP datagrams and a client mapping for the reply. | `udp` |

One TOML can contain several `[[inbound]]` entries. Each one owns an address and transport. Sharing the number 18443 between TCP and UDP works because they are separate sockets.

## 2. Who speaks the proxy protocol?

Take AnyTLS. The right configuration depends on **who starts the AnyTLS session**.

- **The client already speaks AnyTLS.** EDGE can pass its TCP stream to an existing server. With multiple TLS services on a port, use distinct visible server names. The server authenticates the user. [Try the shared entrance](shared.md).
- **The application sends ordinary TCP.** To carry the connection through a remote AnyTLS peer, build EDGE with TIDE. In [gateway-anytls.toml](../../examples/gateway-anytls.toml), `server` is the proxy peer, `target` is the application reached from that peer, and `route.final` selects the outbound.
- **You also run the proxy service.** Use [tauWAVE](https://github.com/tauCloud/tauWAVE) to accept users and enforce account policy. EDGE can forward to that process regardless of which host runs it.

If the warehouse only allows outbound connections, a [PORT tunnel](../TUNNEL.md) lets the warehouse initiate the connection. EDGE can then use a local tunnel endpoint as its target.

## 3. What needs to change at the other site?

| Problem | Mechanism |
|---|---|
| One of two servers stops answering. | The gateway selects a healthy member of a [local pool](../reference/forwarding.md). |
| Both stores need a new target. | Native [configuration centers](../reference/cluster.md) publish a versioned snapshot for each node. A watcher installs it and reports when the gateway applies it. |
| A site needs to discover a service and lose access when a lease expires. | [Mesh](../reference/mesh.md) tracks grants and leases independently of configuration rollout. |

Configuration centers do not sit on the path of every customer request. If one gateway host fails, the network still needs a way to direct clients to another gateway.

## Choose a lab

Start with [setup](build.md) if you need a binary. Each lab runs on loopback.

1. [Serve a page and look up an order](01-site.md). Distinguish a missing order from an unreachable service.
2. [Add HTTPS](02-api.md). Find where TLS ends.
3. [Forward TCP and UDP](03-forwarding.md). Compare forwarding bytes with routing by path.
4. [Share one port number](shared.md). Trace HTTP/1.1, HTTP/2, HTTP/3, AnyTLS and Hysteria 2 with EDGE and WAVE.
5. [Move a service](04-cluster.md). Follow a snapshot from a center to a live gateway.

Looking up a field? Use the [technical reference](../reference/README.md).

---

[Why does the page load but the order lookup fail?](01-site.md) →
