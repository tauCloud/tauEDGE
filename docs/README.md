# tauEDGE 文档 / Documentation

[项目首页](../README.zh-CN.md) · [Project home](../README.md)　|　[中文教程](tutorial/README.zh-CN.md) · [English tutorial](tutorial/README.md)　|　[架构导读](ARCHITECTURE.zh-CN.md) · [Architecture](ARCHITECTURE.md)

第一次接触，先读 [EDGE 能做什么](tutorial/README.zh-CN.md)。要查字段、默认值或报错，打开[技术参考](reference/README.zh-CN.md)。下方的部署专题提供完整配置与操作步骤。

Start with [what EDGE can do](tutorial/README.md), or use the [technical reference](reference/README.md) for fields, defaults and failure behavior. The web, cluster and mesh guides are available in both languages. The other deployment guides below include English summaries and Chinese instructions.

## 第一次运行 / First run

| 目标 | English | 简体中文 | 文件 / Files |
|---|---|---|---|
| 01 | [Publish a site and connect an API](tutorial/01-site.md) | [发布网站并接入 API](tutorial/01-site.zh-CN.md) | [shop.toml](../examples/tutorial/shop.toml) |
| 02 | [Enable HTTPS and HTTP/3](tutorial/02-api.md) | [启用 HTTPS 和 HTTP/3](tutorial/02-api.zh-CN.md) | [gateway-site.toml](../examples/gateway-site.toml) |
| 03 | [Forward TCP and UDP](tutorial/03-forwarding.md) | [转发 TCP 和 UDP](tutorial/03-forwarding.zh-CN.md) | [gateway.toml](../examples/gateway.toml) |
| 04 | [Share a port with proxies](tutorial/04-shared.md) | [网站与代理共用端口](tutorial/04-shared.zh-CN.md) | [EDGE](../examples/site-and-gateway.toml) · [WAVE](../examples/site-wave.toml) |
| 05 | [Publish and roll back configuration](tutorial/05-cluster.md) | [集中发布和回滚配置](tutorial/05-cluster.zh-CN.md) | [e2e_cluster.py](../scripts/e2e_cluster.py) |

## 技术参考 / Technical reference

| 主题 | English | 简体中文 |
|---|---|---|
| CLI, TOML | [Files and reloads](reference/config.md) | [配置合并与重载](reference/config.zh-CN.md) |
| HTTP, TLS | [Sites and origins](reference/web.md) | [站点、回源与缓存](reference/web.zh-CN.md) |
| TCP, UDP, SNI | [Forwarding and proxies](reference/forwarding.md) | [转发、选源与代理协议](reference/forwarding.zh-CN.md) |
| Routing, DNS | [Policy and resolution](reference/routing.md) | [路由与解析](reference/routing.zh-CN.md) |
| Cluster | [Centers and receipts](reference/cluster.md) | [配置中心与回执](reference/cluster.zh-CN.md) |
| Mesh | [Discovery and grants](reference/mesh.md) | [服务发现与授权](reference/mesh.zh-CN.md) |
| Operations | [Management and accounting](reference/operations.md) | [管理接口与计量](reference/operations.zh-CN.md) |

## 按任务查阅 / Find a guide

### 网关与网站 / Gateway and web

| 任务 / Task | 参考 / Guide | 示例 / Example |
|---|---|---|
| 确认构建能力 · Choose a build | [组件 / Components](COMPONENTS.md) | [Pinned versions](../deps/components.lock) |
| 安装、升级、回退 · Manage versions | [部署 / Deployment](DEPLOY.md) | [deploy_gateway.sh](../scripts/deploy_gateway.sh) |
| 静态文件、反代和连接复用 · Serve HTTP | [网站](WEB.zh-CN.md) / [Web](WEB.md) | [WebSocket, gRPC and SNI](../examples/gateway-web.toml) |
| 多站点回源和故障切换 · Route to origins | [分发 / Distribution](DISTRIBUTION.md) | [Three sites](../examples/distribution/) |
| 限定节点可读路径 · Restrict route access | [节点授权 / Node access](NODE_ACCESS.md) | [Route grants](NODE_ACCESS.md#只让-east-获取商品目录) |

### 多节点协作 / Coordination

| 任务 / Task | 参考 / Guide | 使用边界 / Scope |
|---|---|---|
| 复制配置、分批上线 · Roll out snapshots | [配置中心](CLUSTER.zh-CN.md) / [Cluster](CLUSTER.md) | `cluster serve` + `cluster watch` |
| 注册、发现与撤销服务 · Discover services | [节点分发](MESH.zh-CN.md) / [Mesh](MESH.md) | `mesh serve` |
| 查询节点、重载配置 · Inspect and reload | [管理接口 / Management](MANAGEMENT.md) | [Loopback API](../api/management.yaml) |
| 同步策略与用量 · Synchronize policy and usage | [控制后端 / Control](CONTROL.md) | [Backend API](../api/openapi.yaml) |

### 独立服务与可选协议 / Separate services and optional protocols

| 任务 / Task | 参考 / Guide | 示例 / Example |
|---|---|---|
| 内网服务主动拨出 · Publish a private origin | [PORT 隧道 / Reverse tunnels](TUNNEL.md) | [Server](../examples/tunnel-server.toml) · [Client](../examples/tunnel-client.toml) |
| 对接 frpc 或 frps · Use frp peers | [frp 兼容 / Interoperability](FRP.md) | [Server](../examples/frp-server.toml) · [Client](../examples/frp-client.toml) |
| 接入设备与账号网络 · Connect devices | [WAVE 组网 / Networks](NETWORKS.md) | [Account routes](../examples/account-routing.toml) |
| 分发设备订阅 · Issue subscriptions | [设备注册 / Enrollment](ENROLLMENT.md) | [Enrollment files](../examples/enrollment/) |
| 持久设备地址 · Manage leases | [WireGuard](WIREGUARD.md) | [Lease maintenance](WIREGUARD.md#离线维护地址租约) |
| 验证实验性 VPN · Test VPN support | [IKEv2 and IPsec](IPSEC.md) | [Two devices](../examples/ikev2.toml) |
| 配置可选出站 · Add outbound clients | [VLESS REALITY](REALITY.md) · [Hysteria 2 Realms](REALMS.md) | [AnyTLS](../examples/gateway-anytls.toml) · [VLESS](../examples/gateway-vless.toml) · [Hysteria 2](../examples/gateway-hysteria2.toml) |

## 从症状开始 / Troubleshooting

| 现象 / Symptom | 先查什么 / First check |
|---|---|
| `check` 通过但启动失败 · Startup fails after validation | [端口是否已占用，TCP 和 UDP 分别检查 / Check both transports](tutorial/02-api.md) |
| 首页正常但 API 失败 · Only the API fails | [直连源站后对照路径 / Compare the origin and gateway](tutorial/02-api.md) |
| HTTP/2 正常但 HTTP/3 失败 · Only HTTP/3 fails | [客户端能力和 UDP 入口](WEB.zh-CN.md#启用-httpshttp2-和-http3) / [Check curl and the UDP listener](WEB.md#enable-https-http2-and-http3) |
| 配置已安装但未生效 · Installed without application | [核对托管文件和回执](reference/cluster.zh-CN.md#如何读-status) / [Check the file and receipt](reference/cluster.md#reading-status) |
| 原生 gRPC 断流 · A gRPC stream resets | [检查流控与负载](reference/web.zh-CN.md#grpc) / [Check flow control and message size](reference/web.md#grpc) |

## 开发与发布 / Development and releases

- [运行时与测试 / Runtime and tests](../edge/README.md) · [网关源码 / Gateway sources](../gateway/README.md) · [贡献 / Contributing](../CONTRIBUTING.md)
- [验收方法 / Qualification](QUALIFICATION.md) · [历史压测 / Benchmarks](benchmarks/) · [实现审查 / Review](REVIEW.md)
- [路线图 / Roadmap](PLAN.md) · [Beta 1 验收 / Validation](releases/beta1-candidate.md) · [版本记录 / Release notes](../RELEASE_NOTES.md) · [许可 / Licensing](../LICENSING.md)
