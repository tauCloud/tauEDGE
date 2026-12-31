# tauEDGE 文档

[English](README.md) · [项目首页](../README.zh-CN.md)

## 上手

第一次使用时，先[准备程序](tutorial/build.zh-CN.md)，再挑需要的一页。每页都能在本机完整跑通。

| 要做的事 | 说明 |
|---|---|
| [发布网站并接入 API](tutorial/site.zh-CN.md) | 用一个地址提供网页和后端接口 |
| [启用 HTTPS 和 HTTP/3](tutorial/https.zh-CN.md) | 给上一页的网站加证书和 UDP 监听器 |
| [转发 TCP 和 UDP](tutorial/forwarding.zh-CN.md) | 数据库、自定义协议等不走 HTTP 的服务 |
| [网站与代理共用端口](tutorial/shared-port.zh-CN.md) | 网站、AnyTLS 和 Hysteria 2 共用一个端口号 |
| [集中发布和回滚配置](tutorial/cluster.zh-CN.md) | 从中心更新网关，出错时回滚 |

## 部署

| 主题 | 内容 |
|---|---|
| [架构](ARCHITECTURE.zh-CN.md) | 请求路径、进程分工、证书放在哪里 |
| [安装与升级](DEPLOY.md) | 校验、安装、切换版本和回退 |
| [网站](WEB.zh-CN.md) | HTTPS、文件目录、加密回源、缓存、WebSocket 和 gRPC |
| [集群](CLUSTER.zh-CN.md) | 单中心、多中心、分批上线、换钥 |
| [mesh](MESH.zh-CN.md) | 注册、发现、授权和撤销跨节点服务 |
| [多站点回源](DISTRIBUTION.md) | 节点直连、反向隧道、故障切换 |
| [节点授权](NODE_ACCESS.md) | 限定一个节点能读哪些路径 |
| [接入 tauWAVE、tauPORT 和 tauTIDE](INTEGRATIONS.zh-CN.md) | tauEDGE 这一侧的配置，以及各项目文档的入口 |

## 查阅

| 主题 | 内容 |
|---|---|
| [配置参考](reference/README.zh-CN.md) | 全部字段、默认值、限制和错误码 |
| [本机管理接口](MANAGEMENT.md) | 查询状态、断开会话、重载，[API 定义](../api/management.yaml) |
| [控制后端](CONTROL.md) | 下发策略和上报用量，[API 定义](../api/openapi.yaml) |
| [构建组合](COMPONENTS.md) | 可选协议、移动 SDK、版本锁 |

## 排查

| 现象 | 先检查 |
|---|---|
| `check` 通过，启动失败 | 端口是否已被占用，TCP 和 UDP 分别看 |
| 首页正常，API 返回 502 | [网关能否连上后端](tutorial/site.zh-CN.md#返回-404-或-502-时) |
| HTTP/2 正常，HTTP/3 失败或返回 404 | [UDP 监听器和它的路由](tutorial/https.zh-CN.md#http3-和-http2-结果不同) |
| 配置已安装，没有生效 | [怎样看 `status`](reference/cluster.zh-CN.md#如何读-status) |
| gRPC 流中断 | [流控与消息大小](reference/web.zh-CN.md#grpc) |

## 开发

[源码导读](../edge/README.zh-CN.md) · [贡献指南](../CONTRIBUTING.md) · [验收方法](QUALIFICATION.md) · [历史压测](benchmarks/) · [实现审查](REVIEW.md) · [路线图](PLAN.md) · [版本说明](../RELEASE_NOTES.md) · [Beta 1 测试记录](releases/beta1-candidate.md)
