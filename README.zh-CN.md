# tauEDGE

[English](README.md) · 简体中文

tauEDGE 是一个用 C++23 编写的网关。它在一个进程里处理网站、反向代理和 TCP/UDP 转发，并自带多节点的配置同步与服务发现。

## 架构

![客户端经 HTTP、TLS、TCP 或 UDP 进入网关，网关按路由直连后端，或经 mesh、tauPORT、tauWAVE 到达其他位置。同步代理从配置中心取回快照并写入网关配置。](docs/diagrams/architecture.zh-CN.svg)

实线是网关本身，虚线都是可选部分，用到时再加。

| 部分 | 作用 | 运行方式 |
|---|---|---|
| 网关 | 静态文件、HTTP/1.1 到 HTTP/3 反向代理、WebSocket、gRPC、按 SNI 分流、TCP/UDP 转发 | `tauedge run` |
| 配置集群 | 从中心向多台网关分批发布配置，并确认每台是否生效 | `tauedge cluster` |
| mesh | 让节点按授权访问彼此的服务 | `tauedge mesh` |
| [tauTIDE](https://github.com/tauCloud/tauTIDE) | 让网关用 AnyTLS、VLESS 或 Hysteria 2 连接上游 | 构建时加 `--tide=y` |
| [tauPORT](https://github.com/tauCloud/tauPORT) | 反向隧道，用来接入只能向外连接的内网主机 | 独立进程 |
| [tauWAVE](https://github.com/tauCloud/tauWAVE) | 代理用户认证、VPN 和设备组网 | 独立进程 |

一次请求在内部怎么走，见[架构说明](docs/ARCHITECTURE.zh-CN.md)。

## 快速开始

从 [Releases](https://github.com/tauCloud/tauEDGE/releases) 下载，或[从源码构建](docs/tutorial/build.zh-CN.md)。然后写一份 `edge.toml`：

```toml
[node]
id = "web"
services = ["gateway"]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "public" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"
```

```sh
tauedge check -c edge.toml
tauedge run -c edge.toml
```

`http://127.0.0.1:18080/` 返回 `public/` 里的文件，`/api` 下的请求转给 8080 端口上的服务。修改并保存配置后，网关会自动重载。

## 文档

- **上手**：[网站和 API](docs/tutorial/site.zh-CN.md) · [HTTPS 与 HTTP/3](docs/tutorial/https.zh-CN.md) · [TCP/UDP 转发](docs/tutorial/forwarding.zh-CN.md) · [与代理共用端口](docs/tutorial/shared-port.zh-CN.md) · [集中发布配置](docs/tutorial/cluster.zh-CN.md)
- **部署**：[安装与升级](docs/DEPLOY.md) · [网站](docs/WEB.zh-CN.md) · [集群](docs/CLUSTER.zh-CN.md) · [mesh](docs/MESH.zh-CN.md) · [接入 tauWAVE、tauPORT 和 tauTIDE](docs/INTEGRATIONS.zh-CN.md)
- **查阅**：[配置字段](docs/reference/README.zh-CN.md) · [全部文档](docs/README.zh-CN.md) · [版本说明](RELEASE_NOTES.md) · [路线图](docs/PLAN.md)

## 许可

[AGPL-3.0](LICENSE)，也可以另行取得商业许可。见[组件许可](LICENSING.md)和[贡献指南](CONTRIBUTING.md)。
