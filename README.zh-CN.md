# tauEDGE

[English](README.md) · 简体中文　|　[动手教程](docs/tutorial/README.zh-CN.md) · [架构导读](docs/ARCHITECTURE.zh-CN.md) · [文档索引](docs/README.md)

tauEDGE 可以发布静态网站、反向代理 HTTP 请求、转发 TCP 字节流和 UDP 数据报。一个 `tauedge` 进程就能运行站点。需要协调多个站点的配置更新时，再加入配置中心。

> **开发分支** · 当前目标为 [Beta 1](docs/releases/beta1-candidate.md)。配置和 API 仍可能变化，升级前用 `tauedge --features` 核对[构建能力](docs/COMPONENTS.md)。

**第一次接触网关？** [跟着一次订单查询走](docs/tutorial/01-site.zh-CN.md)，看看为什么页面能打开，点查询却会报错。

## 发布第一个 HTTPS 页面

从仓库根目录运行以下命令，需要 `PATH` 中已有 `tauedge`。也可以按[源码构建步骤](docs/tutorial/build.zh-CN.md#从源码构建网关)使用 Xmake 3、C++23 和 [PACE 1.4.1](https://github.com/TabNahida/PACE/releases/tag/v1.4.1) 编译默认网关。

```sh
tauedge --features
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

在第二个终端也进入仓库根目录，请求[自带首页](examples/www/index.html)。

```sh
curl --noproxy '*' -4fsS --cacert examples/tls/example-ca.pem https://localhost:18443/
```

看到 `Your site is live.` 就表示首页已返回。在第一个终端按 Ctrl+C 停止。[示例配置](examples/gateway-site.toml)使用回环地址和公开的测试凭据。对外开放前更换密钥和证书，管理 API 始终留在回环地址。

## 选择要运行的进程

![客户端通过网关访问本地文件或上游服务。配置发布、服务发现、代理接入和反向隧道均按需启动。](docs/diagrams/architecture.svg)

| 目标 | 从这里开始 |
|---|---|
| 让网站和 API 共用 HTTPS 入口 | [请求如何分流](docs/tutorial/02-api.zh-CN.md) · [网站配置](docs/WEB.md) |
| 把 TCP 和 UDP 流量发给本机服务 | [转发实验](docs/tutorial/03-forwarding.zh-CN.md) · [上游池](examples/gateway-pool.toml) |
| 分发配置或发现服务 | [跟踪一次发布](docs/tutorial/04-cluster.zh-CN.md) · [配置中心](docs/CLUSTER.md) · [节点分发](docs/MESH.md) |
| 访问只能主动拨出的源站 | 使用 [tauPORT](https://github.com/tauCloud/tauPORT) 建立[反向隧道](docs/TUNNEL.md) |
| 认证代理或 VPN 客户端 | 使用 [tauWAVE](https://github.com/tauCloud/tauWAVE) 管理[账号与网络](docs/NETWORKS.md) |
| 增加 AnyTLS、VLESS、Vision、REALITY 或 Hysteria 2 出站 | [启用 TIDE 构建](docs/COMPONENTS.md#部署组合) |

## 部署前

[安装与回退](docs/DEPLOY.md) · [运行限制](edge/README.md) · [验收范围](docs/QUALIFICATION.md) · [版本说明](RELEASE_NOTES.md) · [路线图](docs/PLAN.md)

通配地址默认同时监听 IPv4 和 IPv6。请核对两套防火墙规则，或设置 `dual_stack = false` 保留指定地址族。升级旧版组合配置前，按进程拆分配置文件。原生系统 IKEv2 客户端互通仍处于实验阶段。

[AGPL-3.0](LICENSE) · 可向著作权人另行申请商业许可。参见[组件许可](LICENSING.md)和[贡献指南](CONTRIBUTING.md)。
