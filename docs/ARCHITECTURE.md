# How tauEDGE handles a request

[简体中文](ARCHITECTURE.zh-CN.md) · [Tutorial](tutorial/README.md) · [Technical reference](reference/README.md) · [Documentation](README.md)

Start with two questions. Where does the client connect? Which process owns the certificate or credential at that point? These answers determine where to put the listener, route and access policy.

![Process map for the default gateway and optional services](diagrams/architecture.svg)

## 1. Pick the layer that can see your routing rule

| Inbound | What EDGE can use | Where TLS ends | Example |
|---|---|---|---|
| `tcp` | A fixed target or an upstream pool | At the destination if the stream is encrypted | [Round robin](../examples/gateway-pool.toml) |
| `udp` | Datagrams and their forwarding state | The endpoint owns any protocol keys | [UDP forwarding](../examples/gateway.toml) |
| `tls_passthrough` | The hostname in a visible TLS ClientHello | At the selected backend | [SNI on 19443](../examples/gateway-web.toml) |
| `reverse_proxy` | HTTP host, path, headers and protocol | At EDGE for HTTPS. The upstream leg has its own settings. | [Site and API](../examples/gateway-site.toml) |

A site that sends `/api` to a backend must let EDGE read HTTP. A service that keeps its certificate on the backend can share a TCP port by SNI, provided its clients send a matching hostname. For native gRPC, both legs must support HTTP/2. See the [WebSocket and gRPC routes](../examples/gateway-web.toml).

## 2. Separate a request from a connection

![One HTTPS site with separate TCP and UDP listeners](diagrams/request.svg)

In [lesson 2](tutorial/02-api.md) the visitor connects to port 18443. The gateway can answer from disk or open a separate connection to port 8080. The origin never needs the visitor-facing certificate. A successful static request only proves the path to the gateway. Check the origin directly and then repeat the same path through EDGE.

**Sharing UDP with Hysteria 2.** In [the shared-site example](../examples/site-and-gateway.toml), EDGE forwards UDP 18443 to [WAVE](../examples/site-wave.toml) on 18447. WAVE owns QUIC and sends public website traffic to EDGE on loopback 18446. In contrast, the standalone tutorial terminates HTTP/3 directly in EDGE. Choose one owner for a given UDP socket.

## 3. Choose how to reach the origin

When the gateway can dial the origin, start with a direct target. For a remote HTTP origin choose [HTTPS or mutual TLS](DISTRIBUTION.md#节点直连) and define [which node may read each route](NODE_ACCESS.md). Verify both identity and authorization. When the origin can only dial out, add PORT.

![The client initiates TLS to 18443. Requests travel from the gateway to the private app on 8080.](diagrams/tunnel.svg)

The private client initiates the authenticated connection. User requests later travel toward the private service. Each process reads its own file. Follow [the TCP walkthrough](TUNNEL.md#本机演示-tcp) or extend it to [one origin and two sites](../examples/distribution/). For compatibility with official frpc or frps, use [frp mode](FRP.md).

## 4. Distribute configuration and discover services

![Publication from centers to a watcher and the return path for a matching receipt](diagrams/cluster.svg)

`tauedge run` reads a local TOML file. `tauedge cluster serve` and `tauedge cluster watch` run as separate processes when you want coordinated updates. A branch polls one, three or five centers over mutual TLS. It installs a complete snapshot only after checking the leader and matching majority. The gateway reports application separately. [Run the exercise](tutorial/04-cluster.md).

`tauedge mesh serve` handles leased discovery, delegated object reads and streams between authorized nodes. A node that can fetch its own configuration has no automatic right to read another site's objects. Configure [mesh grants](MESH.md) separately. A deployment with fixed targets can omit both mesh and the cluster.

## 5. Locate the owner of a change

| Change | Owner and starting point |
|---|---|
| Listeners, routing and gateway lifecycle | [Gateway sources](../edge/services/gateway/) · [runtime](../gateway/README.md) · [CLI](../apps/tauedge/) |
| Outbound client protocols | [tauTIDE](https://github.com/tauCloud/tauTIDE) linked with `--tide=y`. [Examples](COMPONENTS.md#部署组合) cover AnyTLS, VLESS and Hysteria 2. |
| Proxy authentication, VPN endpoints, device enrollment | [tauWAVE](https://github.com/tauCloud/tauWAVE) · [Account routing](../examples/account-routing.toml) |
| Reverse tunnel registration and clients | [tauPORT](https://github.com/tauCloud/tauPORT) · [Tunnel example](../examples/tunnel-client.toml) |
| Mobile TUN integration | [Embedded API](../apps/libtauedge/) · [SDK profile](COMPONENTS.md#部署组合) |
| Local management and backend usage | [Management API](../api/management.yaml) · [Backend API](../api/openapi.yaml). Choose a single metering point for traffic crossing two services. |

The [component lock](../deps/components.lock) pins the optional sources. Changes belong in their owning repositories. The `deps/src` directory is regenerated during staging. See [build and migration](COMPONENTS.md).
