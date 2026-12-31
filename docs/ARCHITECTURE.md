# Architecture

[简体中文](ARCHITECTURE.zh-CN.md) · [Documentation](README.md) · [Configuration reference](reference/README.md)

![Listeners, routing and outbounds inside tauEDGE, with optional mesh, tauPORT, tauWAVE and config cluster](diagrams/architecture.svg)

## Where a request goes

1. A **listener** accepts the connection. Each `[[inbound]]` is one listener, and its `type` decides how much the gateway can read.
2. **Routing** picks a destination. With HTTP it uses the host and path. With only a TLS handshake it uses SNI. Otherwise it uses the listener's fixed target.
3. An **outbound** connects to the backend: directly, through a pool of healthy upstreams, or over a proxy protocol with tauTIDE.

Visitor to gateway and gateway to backend are two separate connections. They can use different protocols and certificates.

| Listener `type` | The gateway can read | TLS ends at | Example |
|---|---|---|---|
| `reverse_proxy` | Host, path, headers | tauEDGE. The backend leg can be encrypted separately | [Site and API](../examples/gateway-site.toml) |
| `tls_passthrough` | The host name in the TLS handshake | The backend | [SNI routing](../examples/gateway-web.toml) |
| `tcp` | Nothing | The backend | [Round-robin pool](../examples/gateway-pool.toml) |
| `udp` | Nothing | The backend | [UDP forwarding](../examples/gateway.toml) |

So to route on `/api`, the certificate has to be on tauEDGE. If it must stay on the backend, you can only route by host name.

![One website with a TCP and a UDP listener](diagrams/request.svg)

HTTP/3 uses UDP, so a complete website has two listeners, each with its own routes. Only one process can handle QUIC on a UDP port. Normally that is tauEDGE. When you [share the port](tutorial/shared-port.md) with Hysteria 2, it is tauWAVE.

## Reaching the backend

| Where the backend is | What to use |
|---|---|
| The gateway can dial it | A `target` or an upstream pool. Across machines, use [HTTPS or mutual TLS](DISTRIBUTION.md#节点直连) |
| Another tauEDGE node | [Mesh](MESH.md), with a grant per service |
| A private host that only dials out | A reverse tunnel with [tauPORT](INTEGRATIONS.md#tauport) |
| Behind a proxy protocol | A [tauTIDE](INTEGRATIONS.md#tautide) outbound |

Being able to connect is not the same as being allowed to. [Node access](NODE_ACCESS.md) shows how to limit which paths a node may read.

## Where configuration comes from

`tauedge run` reads local TOML files and reloads when they change. If the new configuration is invalid, it keeps using the old one.

To manage several gateways, run the config cluster next to them:

![Publication from centers to a watcher and the return path for a receipt](diagrams/cluster.svg)

- `tauedge cluster serve` is a config center. Run one, three or five.
- `tauedge cluster watch` runs on the gateway's machine and asks the centers over mutual TLS. It installs the complete file only after a majority agrees.
- The gateway leaves a marker once it applies the file, and the watcher reports it. That is how a center tells "delivered" from "in effect".

If every center is offline, gateways keep running with the configuration they have. The cluster only handles configuration. It does not let nodes reach each other, which mesh grants separately.

## Where the code is

| To change | Look in |
|---|---|
| Listeners, routing, reloads | [edge/services/gateway](../edge/services/gateway/) · [gateway](../gateway/README.md) |
| CLI, cluster, mesh | [apps/tauedge](../apps/tauedge/) |
| Mobile SDK | [apps/libtauedge](../apps/libtauedge/) |
| Management and backend APIs | [management.yaml](../api/management.yaml) · [openapi.yaml](../api/openapi.yaml) |
| Proxy protocols, tunnels, user access | [tauTIDE](https://github.com/tauCloud/tauTIDE) · [tauPORT](https://github.com/tauCloud/tauPORT) · [tauWAVE](https://github.com/tauCloud/tauWAVE) |

`deps/src` is generated during the build, so do not edit it. [The lock file](../deps/components.lock) pins each component. See [build profiles](COMPONENTS.md).
