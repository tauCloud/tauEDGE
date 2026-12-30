# tauEDGE 动手教程

[English](README.md) · [文档索引](../README.md) · [技术参考](../reference/README.zh-CN.md)

五节课从一个空配置文件开始，逐步搭出网站、转发、共用端口和集中发布。每节课都在本机运行，步骤相同：写配置、运行、对照结果，再故意改错一处，学会判断问题出在哪里。

## 课程

开始前先[准备环境](build.zh-CN.md)。

| 课 | 你会完成 | 另外需要 |
|---|---|---|
| [1. 发布网站并接入 API](01-site.zh-CN.md) | 用一个地址提供网页和后端 API | |
| [2. 启用 HTTPS 和 HTTP/3](02-api.zh-CN.md) | 给第 1 课的网站加上证书和 UDP 监听器 | 支持 HTTP/3 的 curl（可选） |
| [3. 转发 TCP 和 UDP](03-forwarding.zh-CN.md) | 把端口原样转给已有应用 | |
| [4. 网站与代理共用端口](04-shared.zh-CN.md) | 让网站、AnyTLS 和 Hysteria 2 共用 18443 | tauWAVE、OpenSSL |
| [5. 集中发布和回滚配置](05-cluster.zh-CN.md) | 发布新版本、处理错误发布并回滚 | OpenSSL |

第 2 课接着修改第 1 课的文件，第 3 到 5 课可以单独学习。

## 选择监听器类型

网关能读到什么，决定了它能按什么选择去处。

| 需求 | `type` | 网关读取 | 证书在哪里 |
|---|---|---|---|
| 按域名和路径提供网页或转发 API | `reverse_proxy` | HTTP 请求 | 网关 |
| 按域名分流，由后端解密 | `tls_passthrough` | TLS 握手里的域名（SNI） | 后端 |
| 整条连接交给一个 TCP 服务 | `tcp` | 不读取内容 | 由后端决定 |
| 转发 UDP 消息 | `udp` | 不读取内容 | 由后端决定 |

## 选择需要的进程

只有一台网关、后端能直接访问时，运行 `tauedge run` 就够了。其他进程按需添加。

![网关可直接访问本机文件和服务，也可经 mesh、PORT 或 WAVE 到达其他位置。集群同步代理为网关写入配置。](../diagrams/architecture.zh-CN.svg)

| 需求 | 添加 |
|---|---|
| 给多台网关统一下发配置 | [`tauedge cluster`](../CLUSTER.zh-CN.md) |
| 按授权访问另一个节点上的服务 | [`tauedge mesh`](../MESH.zh-CN.md) |
| 源站只能向外连接 | [tauPORT 反向隧道](../TUNNEL.md) |
| 验证代理用户，或提供 VPN 接入 | [tauWAVE](https://github.com/tauCloud/tauWAVE) |
| 网关自己作为代理客户端连接后端 | [启用 TIDE 的构建](../COMPONENTS.md#部署组合) |

[准备环境 →](build.zh-CN.md)
