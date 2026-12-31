# 架构

[English](ARCHITECTURE.md) · [文档目录](README.zh-CN.md) · [配置参考](reference/README.zh-CN.md)

![tauEDGE 的入口、路由和出站，以及可选的 mesh、tauPORT、tauWAVE 和配置集群](diagrams/architecture.zh-CN.svg)

## 请求经过哪里

1. **入口**接收连接。每个 `[[inbound]]` 是一个监听器，`type` 决定网关能读到多少内容。
2. **路由**决定去处。能读到 HTTP 就按域名和路径选，只能读到 TLS 握手就按 SNI 选，其余按监听器的固定目标转发。
3. **出站**建立到后端的连接：直连、从上游池里选一个健康的，或者经 tauTIDE 走代理协议。

访客到网关、网关到后端是两条独立的连接，协议和证书可以不同。

| 入口 `type` | 网关能读到 | TLS 在哪里解密 | 示例 |
|---|---|---|---|
| `reverse_proxy` | 域名、路径、请求头 | tauEDGE，到后端可以另行加密 | [网站和 API](../examples/gateway-site.toml) |
| `tls_passthrough` | TLS 握手里的域名 | 后端 | [SNI 分流](../examples/gateway-web.toml) |
| `tcp` | 不读取 | 后端 | [轮询上游池](../examples/gateway-pool.toml) |
| `udp` | 不读取 | 后端 | [UDP 转发](../examples/gateway.toml) |

所以要按 `/api` 转发，证书就得放在 tauEDGE 上。证书必须留在后端时，只能按域名分流。

![一个网站同时使用 TCP 和 UDP 监听器](diagrams/request.zh-CN.svg)

HTTP/3 走 UDP，因此一个完整的网站有两个监听器，各带一份路由。一个 UDP 端口上的 QUIC 只能由一个进程处理：平时是 tauEDGE，和 Hysteria 2 [共用端口](tutorial/shared-port.zh-CN.md)时是 tauWAVE。

## 怎样到达后端

| 后端在哪里 | 做法 |
|---|---|
| 网关能直接连上 | 写 `target` 或上游池。跨机器时用 [HTTPS 或双向 TLS](DISTRIBUTION.md#节点直连) |
| 另一个 tauEDGE 节点 | 用 [mesh](MESH.zh-CN.md) 按服务授权 |
| 内网主机，只能向外连接 | 用 [tauPORT](INTEGRATIONS.zh-CN.md#tauport) 建反向隧道 |
| 要先通过代理协议 | 启用 [tauTIDE](INTEGRATIONS.zh-CN.md#tautide) 出站 |

能连上不等于有权限。[节点授权](NODE_ACCESS.md)说明怎样限定一个节点能读哪些路径。

## 配置从哪里来

`tauedge run` 只读本机的 TOML 文件，文件变化时自动重载。新配置有问题时，继续使用旧的。

管理多台网关时，另外运行配置集群：

![中心、同步代理和网关之间的发布与回执路径](diagrams/cluster.zh-CN.svg)

- `tauedge cluster serve` 是配置中心，可以有一个、三个或五个。
- `tauedge cluster watch` 和网关在同一台机器上，用双向 TLS 询问中心。多数中心答复一致后，才安装完整的配置文件。
- 网关应用后写下标记，由 watch 报告给中心。所以中心能区分“文件已到”和“已经生效”。

中心全部离线时，网关照常使用手上的配置。集群只管配置，不代表节点之间可以互相访问，后者由 mesh 单独授权。

## 代码在哪里

| 要改的内容 | 位置 |
|---|---|
| 监听、路由、重载 | [edge/services/gateway](../edge/services/gateway/) · [gateway](../gateway/README.md) |
| 命令行、集群、mesh | [apps/tauedge](../apps/tauedge/) |
| 移动端 SDK | [apps/libtauedge](../apps/libtauedge/) |
| 管理和后端接口 | [management.yaml](../api/management.yaml) · [openapi.yaml](../api/openapi.yaml) |
| 代理协议、隧道、用户接入 | [tauTIDE](https://github.com/tauCloud/tauTIDE) · [tauPORT](https://github.com/tauCloud/tauPORT) · [tauWAVE](https://github.com/tauCloud/tauWAVE) |

`deps/src` 是构建时生成的，不要在里面改代码。各组件的版本由[锁文件](../deps/components.lock)固定，见[构建组合](COMPONENTS.md)。
