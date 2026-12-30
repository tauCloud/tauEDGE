# 一次请求如何经过 tauEDGE

[English](ARCHITECTURE.md) · [动手教程](tutorial/README.zh-CN.md) · [技术参考](reference/README.zh-CN.md) · [文档索引](README.md)

先回答两个问题。客户端连接哪里？这一步由哪个进程持有证书或认证凭据？由此就能判断应该在哪个程序中配置监听、路由和访问策略。

![默认网关与可选服务的进程关系](diagrams/architecture.zh-CN.svg)

## 1. 路由规则需要读取什么信息

| 入口 | 网关可以使用的信息 | 加密连接在哪一端终止 | 示例 |
|---|---|---|---|
| `tcp` | 固定目标或上游池 | 如果流量已加密，目标服务负责解密 | [轮询选源](../examples/gateway-pool.toml) |
| `udp` | 数据报与转发状态 | 具体协议的密钥由端点持有 | [UDP 转发](../examples/gateway.toml) |
| `tls_passthrough` | TLS ClientHello 中可见的主机名 | 被选中的后端 | [19443 上的 SNI 分流](../examples/gateway-web.toml) |
| `reverse_proxy` | HTTP 主机、路径、请求头和协议 | HTTPS 在 EDGE 终止，回源段另行配置 | [站点与 API](../examples/gateway-site.toml) |

把 `/api` 发往特定后端时，EDGE 需要能读取 HTTP。证书留在后端时，可以按 SNI 共用 TCP 端口，前提是客户端发送匹配的主机名。原生 gRPC 的两段连接都需要 HTTP/2。见 [WebSocket 和 gRPC 示例](../examples/gateway-web.toml)。

## 2. 区分请求与连接

![一个站点同时使用 TCP 和 UDP 入口](diagrams/request.zh-CN.svg)

[第二课](tutorial/02-api.zh-CN.md)里，访客连接 18443。网关可以直接读文件，也可以另建连接访问 8080。源站无需持有访客侧证书。首页成功只验证了到网关这一段。排查 API 时，先直连源站，再让相同路径经过 EDGE。

**与 Hysteria 2 共享 UDP。** [共享站点示例](../examples/site-and-gateway.toml)把 UDP 18443 转给 18447 上的 [WAVE](../examples/site-wave.toml)。WAVE 负责 QUIC，公共网站流量经回环 18446 交回 EDGE。独立站点教程则由 EDGE 直接处理 HTTP/3。一个 UDP 监听地址只交给一个进程。

## 3. 选择回源方式

网关能主动访问源站时，先用固定目标。跨机器的 HTTP 回源可使用 [HTTPS 或双向 TLS](DISTRIBUTION.md#节点直连)，并明确[每条路由允许哪些节点读取](NODE_ACCESS.md)。身份和权限都要验证。源站只能主动拨出时，加入 PORT。

![隧道客户端主动拨入 18443，访客请求经网关转入内网 8080。](diagrams/tunnel.zh-CN.svg)

内网客户端主动建立认证连接，后续业务请求沿链路进入内网服务。每个进程读取自己的配置。参见 [TCP 本机演示](TUNNEL.md#本机演示-tcp)和[一个源站两个站点](../examples/distribution/)。对接官方 frpc 或 frps 时使用 [frp 模式](FRP.md)。

## 4. 区分配置发布与服务发现

![中心、同步代理和网关之间的发布与回执路径](diagrams/cluster.zh-CN.svg)

`tauedge run` 读取本地 TOML。需要协调发布时，另外启动 `tauedge cluster serve` 和 `tauedge cluster watch`。分节点通过双向 TLS 轮询一个、三个或五个中心，核对主中心与多数派后安装完整快照。网关另行确认已应用。[运行发布演练](tutorial/05-cluster.zh-CN.md)。

`tauedge mesh serve` 处理租约发现、委托对象读取和授权节点间的流量转发。能拉取自身配置的节点不会自动获得读取其他站点对象的权限。[节点分发授权](MESH.zh-CN.md)需要单独配置。只使用固定目标时可以省去分发进程和配置中心。

## 5. 找到负责这项变更的组件

| 变更 | 负责组件与入口 |
|---|---|
| 监听、路由、网关生命周期 | [网关源码](../edge/services/gateway/) · [运行时](../gateway/README.md) · [命令行](../apps/tauedge/) |
| 出站客户端协议 | 通过 `--tide=y` 链接 [tauTIDE](https://github.com/tauCloud/tauTIDE)。[示例](COMPONENTS.md#部署组合)包含 AnyTLS、VLESS 和 Hysteria 2。 |
| 代理认证、VPN 端点、设备注册 | [tauWAVE](https://github.com/tauCloud/tauWAVE) · [账号路由](../examples/account-routing.toml) |
| 反向隧道注册与客户端 | [tauPORT](https://github.com/tauCloud/tauPORT) · [隧道示例](../examples/tunnel-client.toml) |
| 移动端 TUN 集成 | [嵌入式接口](../apps/libtauedge/) · [SDK 构建](COMPONENTS.md#部署组合) |
| 本机管理与后端用量 | [管理 API](../api/management.yaml) · [后端 API](../api/openapi.yaml)。同一条流量跨两个进程时选一个计量位置。 |

[组件锁](../deps/components.lock)固定可选源码。修改应提交到所属仓库。`deps/src` 是构建时生成的目录，重新准备组件时会更新。参见[构建和迁移](COMPONENTS.md)。
