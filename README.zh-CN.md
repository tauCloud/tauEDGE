# tauEDGE

[English](README.md) · 简体中文　|　[教程](docs/tutorial/README.zh-CN.md) · [技术参考](docs/reference/README.zh-CN.md) · [架构导读](docs/ARCHITECTURE.zh-CN.md) · [文档索引](docs/README.md)

**tauEDGE 是集网站发布、反向代理、多协议转发和原生集群管理于一体的网关。** 它可以像 NGINX 一样放在应用前面，提供静态文件、终止 HTTPS、按域名和路径分配请求。同一个网关还能同时转发 TCP 和 UDP 流量，把不同的代理协议交给各自的服务处理。

假设你在多个机房运营一个网站和一组代理服务。入口收到连接后该交给谁？证书和账号放在哪里？要换后端，怎么让各机房分批切换？这三个问题分别决定入口、协议处理和集群的配置。

[先了解 EDGE 能做什么 →](docs/tutorial/README.zh-CN.md)　·　[直接运行一个站点 →](docs/tutorial/01-site.zh-CN.md)

## 一个端口号，网站和两种代理协议怎么共存？

![TCP 上 EDGE 按 SNI 分开 HTTPS 和 AnyTLS，UDP 上 WAVE 区分 HTTP/3 与 Hysteria 2。](docs/diagrams/shared.svg)

**TCP 18443** 上，EDGE 先看 TLS 握手里的服务器名称。网站连接交给自己的 HTTPS 入口，AnyTLS 连接原样交给 tauWAVE 认证。**UDP 18443** 上，EDGE 把数据报转给 WAVE。WAVE 处理 QUIC，接收 Hysteria 2，把普通网站请求交回 EDGE。[沿五条实际请求走一遍](docs/tutorial/shared.zh-CN.md)。

单独发布 HTTP/3 网站时，EDGE 自己就可以处理 QUIC。图中用到 WAVE，是因为这个 UDP 端口还要接收 Hysteria 2。

## 具体功能由谁提供？

| 需求 | 实际处理方式 | 技术参考 |
|---|---|---|
| 发布网站和 API | EDGE 提供静态文件、流式反代、HTTP/1.1、HTTP/2、HTTP/3、WebSocket 和 gRPC。 | [网站入口](docs/reference/web.zh-CN.md) |
| 转发连接 | EDGE 按 TLS SNI 分流，或把 TCP 字节流、UDP 数据报转给固定目标或上游池。后端可以是代理或 VPN 服务。 | [转发与选源](docs/reference/forwarding.zh-CN.md) |
| 按策略选择网络出口 | 按会话匹配规则，选择直连、出站组或已有 Linux VPN 接口，控制域名解析。 | [路由和 DNS](docs/reference/routing.zh-CN.md) |
| 由 EDGE 主动连接上游代理 | 编入 TIDE 后可使用 AnyTLS、VLESS（含 Vision 和 REALITY）或 Hysteria 2 客户端出站。 | [构建组合](docs/COMPONENTS.md) |
| 管理多台网关 | 原生配置中心负责主节点选举、快照复制、分批发布和应用回执。 | [集群](docs/reference/cluster.zh-CN.md) |
| 找到内网源站 | 原生 mesh 负责发现与授权。源站只能向外拨号时，可单独部署 tauPORT 反向隧道。 | [节点分发](docs/reference/mesh.zh-CN.md) · [隧道](docs/TUNNEL.md) |
| 运维和对接控制系统 | 检查合并配置、重载监听、查询指标和连接、同步策略、上报用量。 | [命令与配置](docs/reference/config.zh-CN.md) · [运维接口](docs/reference/operations.zh-CN.md) |

## 从默认构建开始

默认的 `tauedge` 已包含 `run`、`cluster` 和 `mesh`，按需启动为独立进程。代理用户认证和 VPN 端点交给 [tauWAVE](https://github.com/tauCloud/tauWAVE)，反向隧道交给 [tauPORT](https://github.com/tauCloud/tauPORT)。

以下命令从仓库根目录运行，假设 `tauedge` 已在 PATH 中。还没有程序时，先[构建网关](docs/tutorial/build.zh-CN.md)。

```sh
tauedge --features
tauedge check -c examples/tutorial/shop.toml
tauedge run -c examples/tutorial/shop.toml
```

打开[本机查询页](http://127.0.0.1:18080/)。此时网关能返回页面，查询订单还需要[启动 API](docs/tutorial/01-site.zh-CN.md)。按 Ctrl+C 停止。

测试凭据只在本机回环使用。部署前换成自己的凭据，监听通配地址时检查 IPv4 和 IPv6 两套访问规则。

**开发分支** · [Beta 1 候选](docs/releases/beta1-candidate.md) · [安装与回退](docs/DEPLOY.md) · [验收范围](docs/QUALIFICATION.md) · [版本说明](RELEASE_NOTES.md) · [路线图](docs/PLAN.md)

[AGPL-3.0](LICENSE) · 可向著作权人另行申请商业许可。参见[组件许可](LICENSING.md)和[贡献指南](CONTRIBUTING.md)。
