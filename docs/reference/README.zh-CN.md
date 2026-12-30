# tauEDGE 技术参考

[English](README.md) · [教程](../tutorial/README.zh-CN.md) · [架构](../ARCHITECTURE.zh-CN.md) · [文档索引](../README.md)

这份手册对应当前仓库的网关程序。第一次接触时，先读 [EDGE 能做什么](../tutorial/README.zh-CN.md)。要查配置，可以从字段进入，也可以按下面的进程表找到对应的文件。

| 参考页 | 按字段或概念查找 |
|---|---|
| [命令与配置](config.zh-CN.md#网关字段) | `node.services`、`dual_stack`、`conf.d`、`delivery` |
| [网站与反代](web.zh-CN.md#匹配顺序) | `inbound.routes`、`host`、`path`、`files` |
| [源站身份](web.zh-CN.md#客户端与源站身份) | `client_ca_file`、`readers`、`upstream_certificate_path` |
| [源站与缓存](web.zh-CN.md#已注册的源站) | `origins`、`cache`、`ttl_seconds` |
| [限制与复用](web.zh-CN.md#连接复用与限制) | `max_request_bytes`、`max_response_bytes`、`WebSocket`、`gRPC` |
| [转发与选源](forwarding.zh-CN.md#选择后端与健康检查) | `target`、`upstream`、`health_interval`、`failover` |
| [TLS 透传](forwarding.zh-CN.md#tls-透传) | `tls_passthrough`、`SNI` |
| [代理协议](forwarding.zh-CN.md#代理流量与出站) | `selector`、`urltest`、`anytls`、`vless`、`hysteria2` |
| [会话策略](routing.zh-CN.md#会话规则怎样执行) | `route.final`、`lookup`、`resolve_strategy` |
| [DNS 客户端](routing.zh-CN.md#dns-客户端) | `dns.rules`、`bootstrap`、`detour` |
| [原生配置集群](cluster.zh-CN.md#集群-toml-字段) | `centers`、`publish`、`via` |
| [回执和分批发布](cluster.zh-CN.md#如何读-status) | `installed`、`applied`、`status` |
| [节点策略](mesh.zh-CN.md#节点策略) | `peer`、`service`、`adapter.toml` |
| [授权与租约](mesh.zh-CN.md#授权规则) | `grant`、`actions`、`expires`、`maintain` |
| [本机管理](operations.zh-CN.md#本机接口) | `management`、`metrics`、`config/reload` |
| [策略和计量](operations.zh-CN.md#后端请求) | `backend`、`accounting`、`traffic` |
| [离线维护](operations.zh-CN.md#离线命令) | `archive`、`restore`、`migrate-backend` |

## 哪个进程读取这份文件？

| Program / 程序 | Configuration / 配置 |
|---|---|
| `tauedge run` | [shop.toml](../../examples/tutorial/shop.toml) · [gateway-pool.toml](../../examples/gateway-pool.toml) · [site-and-gateway.toml](../../examples/site-and-gateway.toml) |
| `tauedge run` + TIDE | [AnyTLS](../../examples/gateway-anytls.toml) · [VLESS](../../examples/gateway-vless.toml) · [Hysteria 2](../../examples/gateway-hysteria2.toml) |
| `tauedge cluster serve / watch` | [center.toml + branch.toml](../CLUSTER.zh-CN.md#搭建单中心) |
| `tauedge mesh serve / maintain` | [mesh.toml + adapter.toml](../MESH.zh-CN.md#连接一条-port-链路) |
| `tauwave run` | [site-wave.toml](../../examples/site-wave.toml) · [account-routing.toml](../../examples/account-routing.toml) |
| `tauport-server / tauport-client` | [Server](../../examples/tunnel-server.toml) · [Client](../../examples/tunnel-client.toml) |

[源码导读](../../edge/README.zh-CN.md) · [构建组合](../COMPONENTS.md) · [部署与回退](../DEPLOY.md) · [本机 API](../../api/management.yaml) · [后端 API](../../api/openapi.yaml)
