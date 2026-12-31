# 命令、配置文件与重载

[English](config.md) · [技术参考](README.zh-CN.md) · [文档目录](../README.zh-CN.md) · [项目首页](../../README.zh-CN.md)

用实际运行服务的那份程序来校验。以下命令各自独立，路径按本机调整。

```sh
tauedge --features
tauedge check -c examples/tutorial/shop.toml
tauedge check -c examples/tutorial/shop.toml --dump
tauedge deliveries -c examples/tutorial/shop.toml
tauedge run -c examples/tutorial/shop.toml
```

| 命令 | 行为 |
|---|---|
| `--features` | 默认输出 `tauedge gateway`。用 `--tide=y` 构建才会增加协议客户端。`--version` 只回答版本问题。 |
| `check -c FILE` | 读取主文件和附加配置，检查引用关系和构建能力。出错时指出来源文件和字段。通过后尚未绑定端口，也没有验证上游是否在线。 |
| `check … --dump` | 输出合并的 TOML，可查看解析后的路径。内容可能包含内联凭据，请勿直接贴到公开日志。 |
| `deliveries -c FILE` | 用 JSON 返回本机服务交付列表。上例输出 `[]`。读取清单不会启动服务。 |
| `run -c FILE` | 前台运行，监听配置变化，收到终止信号时停止。 |
| `cluster` 和 `mesh` | [配置发布](cluster.zh-CN.md)与[服务发现](mesh.zh-CN.md)各有自己的子命令和配置结构。 |
| `archive`、`restore`、`migrate-backend` | [离线账本操作](operations.zh-CN.md)有独立参数。 |

## 文件怎样合并

先读主文件，再按本机文件名顺序读它旁边的 `conf.d/*.toml`，忽略以点开头的文件。顶层表数组按顺序追加。`[route]` 这样的单表连同内部的 `[[route.rules]]` 只能属于一个文件，跨文件重复定义会报错。证书、网站根目录和密钥文件从声明它们的文件所在目录解析。

例如，`conf.d/20-reports.toml` 可以为 [shop.toml](../../examples/tutorial/shop.toml) 追加下面的入口。它的文件根目录是 `conf.d/reports`。同目录下的其他主文件也会读取这份附加配置，无关的实例应各用独立目录。

```toml
[[inbound]]
tag = "reports"
type = "reverse_proxy"
listen = "127.0.0.1:18082"
files = { root = "reports" }
```

## 网关字段

| 字段 | 类型和默认值 | 约束 |
|---|---|---|
| `node.id` | 必填字符串 | 非空节点标识。启用计量后应保持稳定。 |
| `node.services` | 字符串数组 | 推荐 `["gateway"]`。省略时必须有旧版 `roles`，程序从配置推断服务。填入 `proxy` 无法增加代理服务端。 |
| `node.dual_stack` | 布尔，`true` | 通配监听可覆盖两种地址族。可逐入口覆盖，或显式绑定数字回环地址。 |
| `node.region` | 字符串，空 | 最长 128 字节，无控制字符。 |
| `node.proxy_workers` | 可选整数 | 1–32，大于 1 需要 POSIX。 |
| `log.level` | 字符串，`info` | `debug`、`info`、`warn` 或 `error`。 |
| `[[inbound]]` | 表数组 | 每项有唯一 `tag`、入口 `type`、数字监听地址 `listen`。详见[网站](web.zh-CN.md)和[连接转发](forwarding.zh-CN.md)。 |
| `[[outbound]]`、`[route]`、`[dns]` | 可选 | 未声明出站时提供 `direct`。见[会话路由](routing.zh-CN.md)。 |
| `[[delivery]]` | 可选表数组 | `service` 和 `instance` 组合唯一，`revision` 为正整数，`source` 为简单的 `.toml` 文件名。服务名为 `wave`、`port-client` 或 `port-server`。见[交付流程](../COMPONENTS.md#本机配置交付)。 |

## 一次变更怎样生效

未知字段会报错。建议先写完整文件再原子替换。文件监听可以触发重载，在 POSIX 上也可发送 SIGHUP。核对日志里的 `configuration applied` 或[查询状态](operations.zh-CN.md)。仅解析成功或已发布新版本都不足以证明变更已生效。

只改转发目标时，已有 TCP 连接和 UDP 映射保留原去处。修改 `node.dual_stack`、`node.proxy_workers` 或管理监听器需要重启。重载被拒绝时，当前进程继续使用旧配置，重启前先修正磁盘文件。

[CLI](../../gateway/app/main.cpp) · [TOML](../../gateway/runtime/edge/config/config.hpp) · [Merge / 合并](../../gateway/runtime/edge/config/sources.cpp) · [Reload / 重载](../../gateway/runtime/edge/node/node.cpp)
