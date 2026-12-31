# 网关源码导读

[English](README.md) · [技术参考](../docs/reference/README.zh-CN.md) · [架构导读](../docs/ARCHITECTURE.zh-CN.md)

默认 `tauedge` 从本仓库构建。这个目录包含网关校验、各类监听器、节点适配代码和测试。其余宿主代码位于 [gateway/](../gateway/README.md)。网关运行时从 tauWAVE 拆出后在这里独立维护。修改另一个 tauWAVE 工作副本不会改变当前网关。

## 跟着一次请求找代码

| 要查的问题 | 从这里读 |
|---|---|
| 哪条命令读取配置？ | [命令分派](../apps/tauedge/main.cpp)处理 cluster、mesh 和 deliveries。[网关 CLI](../gateway/app/main.cpp)负责 check、run 和离线账本操作。 |
| 当前构建允许这个字段吗？ | 依次看[字段定义](../gateway/runtime/edge/config/config.hpp)、[构建能力校验](../gateway/runtime/edge/config/config.cpp)和[网关校验](config/gateway.cpp)。结构体里存在的字段未必能在当前程序启用。 |
| 哪个站点或源站接到请求？ | [HTTP 分流](services/gateway/reverse_proxy.cpp)、[TLS 透传](services/gateway/tls_passthrough.cpp)、[网站监听](services/gateway/web_listener.cpp)、[资源缓存](services/gateway/asset_cache.cpp)。 |
| 转发的连接往哪走？ | [TCP](services/gateway/tcp.cpp) 和 [UDP](services/gateway/udp.cpp) 通过[上游池](services/gateway/upstream.cpp)选目标，[路由器](../gateway/runtime/edge/route/router.cpp)再选出口。 |
| 配置怎么生效？ | [文件合并](../gateway/runtime/edge/config/sources.cpp)、[文件监听](../gateway/runtime/edge/config/reload.cpp)、[应用配置](../gateway/runtime/edge/node/node.cpp)、[更新入口](node/gateway_update.inc)。 |
| 哪个节点有权限？ | [配置中心](../apps/tauedge/cluster.cpp)、[快照文件](../apps/tauedge/cluster_files.cpp)、[节点分发](../apps/tauedge/mesh.cpp)和[授权校验](../apps/tauedge/mesh_policy.cpp)。 |

## 测试

[构建定义](xmake.lua)列出了 `tauedge_core_tests` 实际编入的用例。从[构建能力](tests/gateway_profile_tests.cpp)、[站点重载](tests/publishing_reload_tests.cpp)和[容量限制](tests/gateway_capacity_tests.cpp)看起。涉及多个进程时，运行[端口共享](../scripts/e2e_site_gateway.py)、[配置集群](../scripts/e2e_cluster.py)和[节点分发](../scripts/e2e_mesh.py)测试。

[旧合并版资料](legacy.md)仅供查阅历史实现。当前 tauWAVE 代理和 VPN、tauPORT 隧道分别独立运行，见[组件说明](../docs/COMPONENTS.md)。
