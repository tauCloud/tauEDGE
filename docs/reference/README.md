# tauEDGE technical reference

[简体中文](README.zh-CN.md) · [Tutorial](../tutorial/README.md) · [Architecture](../ARCHITECTURE.md) · [All guides](../README.md)

These pages describe the current gateway executable. For a first deployment, start with [what EDGE can do](../tutorial/README.md). For a configuration question, choose a field below or jump to the process that reads your file.

| Reference | Fields and concepts |
|---|---|
| [CLI and config](config.md#gateway-fields) | `node.services`, `dual_stack`, `conf.d`, `delivery` |
| [Web serving](web.md#route-order) | `inbound.routes`, `host`, `path`, `files` |
| [Origin identity](web.md#client-and-origin-identities) | `client_ca_file`, `readers`, `upstream_certificate_path` |
| [Origins and caching](web.md#registered-origins) | `origins`, `cache`, `ttl_seconds` |
| [Limits and reuse](web.md#reuse-and-limits) | `max_request_bytes`, `max_response_bytes`, `WebSocket`, `gRPC` |
| [Connection forwarding](forwarding.md#choosing-a-backend) | `target`, `upstream`, `health_interval`, `failover` |
| [TLS passthrough](forwarding.md#tls-passthrough) | `tls_passthrough`, `SNI` |
| [Proxy protocols](forwarding.md#proxy-traffic-and-outbounds) | `selector`, `urltest`, `anytls`, `vless`, `hysteria2` |
| [Session policy](routing.md#session-evaluation) | `route.final`, `lookup`, `resolve_strategy` |
| [DNS client](routing.md#dns-client) | `dns.rules`, `bootstrap`, `detour` |
| [Configuration cluster](cluster.md#cluster-toml-fields) | `centers`, `publish`, `via` |
| [Receipts and rollout](cluster.md#reading-status) | `installed`, `applied`, `status` |
| [Node policy](mesh.md#node-policy) | `peer`, `service`, `adapter.toml` |
| [Grants and leases](mesh.md#grant-rules) | `grant`, `actions`, `expires`, `maintain` |
| [Local API](operations.md#local-api) | `management`, `metrics`, `config/reload` |
| [Backend reporting](operations.md#backend-requests) | `backend`, `accounting`, `traffic` |
| [Offline maintenance](operations.md#offline-commands) | `archive`, `restore`, `migrate-backend` |

## Which process reads the file?

| Program / 程序 | Configuration / 配置 |
|---|---|
| `tauedge run` | [shop.toml](../../examples/tutorial/shop.toml) · [gateway-pool.toml](../../examples/gateway-pool.toml) · [site-and-gateway.toml](../../examples/site-and-gateway.toml) |
| `tauedge run` + TIDE | [AnyTLS](../../examples/gateway-anytls.toml) · [VLESS](../../examples/gateway-vless.toml) · [Hysteria 2](../../examples/gateway-hysteria2.toml) |
| `tauedge cluster serve / watch` | [center.toml + branch.toml](../CLUSTER.md#set-up-one-center) |
| `tauedge mesh serve / maintain` | [mesh.toml + adapter.toml](../MESH.md#connect-a-port-tunnel) |
| `tauwave run` | [site-wave.toml](../../examples/site-wave.toml) · [account-routing.toml](../../examples/account-routing.toml) |
| `tauport-server / tauport-client` | [Server](../../examples/tunnel-server.toml) · [Client](../../examples/tunnel-client.toml) |

[Source map](../../edge/README.md) · [Build profiles](../COMPONENTS.md) · [Deployment](../DEPLOY.md) · [Management API](../../api/management.yaml) · [Backend API](../../api/openapi.yaml)
