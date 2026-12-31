# 本机管理、策略与计量

[参考手册](README.zh-CN.md) · [English](operations.md) · [配置与重载](config.zh-CN.md) · [本机接口](../../api/management.yaml) · [后端接口](../../api/openapi.yaml)

先确定数据属于哪个进程。查网关监听器和会话，访问 **tauEDGE**。查代理用户、设备及其配额，访问执行这些策略的 **tauWAVE**。启用 tauTIDE 只给 tauEDGE 增加出站客户端，代理入口仍由 tauWAVE 提供。两个进程各自使用独立的节点 ID、密钥、管理端口和账本。同一条业务流经过两个进程时，合并用量前应选定一个计量位置，避免重复计费。

[配置](#配置) · [本机接口](#本机接口) · [后端请求](#后端请求) · [计量](#计量) · [离线命令](#离线命令)

## 配置

三个表都可省略。`[management]` 开启本机 HTTP/1.1 监听，`[accounting]` 将用量写入账本。启用 `[backend]` 必须配置账本，节点主动向后端发起请求，无需开放管理端口。

**顶层配置片段。** 本例保留网关本地策略，向示例后端上报用量。请先替换地址、准备互相独立的密钥文件。只需要本机监控时保留 `[management]` 即可。TOML 中的相对路径以声明字段的配置文件为准。

```toml
[management]
listen = "127.0.0.1:19090"
token_file = "admin.token"
read_only_token_file = "monitor.token"
require_operation_id = true

[accounting]
state_file = "usage.json"

[backend]
enabled = true
url = "https://control.example.test/api/v1"
token_file = "node.token"
managed = []
```

### `[management]`

| 字段 | 类型与默认值 | 约束 |
| --- | --- | --- |
| `listen` | 字符串，必填 | 仅允许 TCP 上的 `127.0.0.1:端口` 或 `[::1]:端口`。端口 0 表示自动分配，实际值见启动日志 |
| `token_file` | 字符串，必填 | 管理员签名密钥，具有全部操作权限 |
| `read_only_token_file` | 字符串，默认无 | 独立的监控密钥。只读用户也能看到会话、账号和设备标识 |
| `require_operation_id` | 布尔值，`false` | 设为 `true` 时，所有写请求都必须携带节点签发的操作 ID |

每个管理密钥文件最多 4096 字节，去掉末尾 CR、LF 后至少 32 字节。内部不可含 CR、LF 或 NUL。两种角色使用独立密钥和不同路径，与后端密钥和账本分开存放。管理接口明文传输，响应未签名，只在可信本机使用。详见[生成与轮换密钥](../MANAGEMENT.md#启用与权限)。

### `[backend]`

| 字段 | 类型与默认值 | 约束 |
| --- | --- | --- |
| `enabled` | 布尔值，`false` | `true` 开启注册、心跳和用量上报，须同时配置 `[accounting]` |
| `url` | 字符串，必填 | HTTPS 基础地址，含所需 API 前缀。明文 HTTP 只允许数字地址 `127.0.0.0/8` 或 `[::1]`。不得带凭据、查询串或片段 |
| `token_file` | 字符串，必填 | 文件最多 4096 字节，去掉末尾 CR、LF 后为一行非空内容，内部不可含 CR、LF 或 NUL |
| `ca_file` | 字符串，默认无 | 仅限 HTTPS。最多 1 MiB 的 PEM 证书包，替换系统信任根 |
| `managed` | 字符串数组，`[]` | 从 `users`、`limits`、`routes` 中选择，不可重复。空数组保留本地策略，跳过策略拉取 |
| `sync_interval` | 时长字符串，`"60s"` | 按需注册、轮询策略和发送心跳的间隔 |
| `report_interval` | 时长字符串，`"60s"` | 独立的用量上报间隔 |

即使 `enabled = false`，保留该表也须填写含 HTTP(S) 前缀的 URL 和密钥路径。启用后 `node.id` 仅允许 ASCII 字母、数字和 `-._~`，不可单独使用 `.` 或 `..`。`check` 在本机读取启用后的密钥和 CA，不测试后端是否在线。

### `[accounting]`

| 字段 | 类型与默认值 | 约束 |
| --- | --- | --- |
| `state_file` | 字符串，必填 | 独占账本路径。保留同目录的 `.lock` 文件。节点 ID 最多 255 字节 |
| `checkpoint_interval` | 时长字符串，`"10s"` | 定期保存用量的间隔 |
| `billing_period` | 64 位无符号整数，`0` | 0 表示累计模式。正整数表示启动时选定、整台节点共用的账期编号 |

三个间隔都必须大于零且不超过 365 天。可组合整数和 `ms`、`s`、`m` 或 `h` 单位，例如 `"1m30s"`。

**重启还是重载？** 修改管理配置、已启用的记账或后端配置、与账本绑定的节点 ID 时须重启。已有账本仍绑定原节点。在原路径替换管理密钥后可本地重载，替换失败时两把旧密钥继续生效。后端策略刷新不会轮换管理密钥。

## 本机接口

下表路径均接在 `/api/v1/` 之后。每个请求都须签名，包括指标采集。以下三个头各出现一次。`X-Tau-Timestamp` 为 Unix 秒，允许时差 30 秒。`X-Tau-Nonce` 为每次新生成的 16 字节随机数的小写十六进制。`X-Tau-Signature` 为 HMAC-SHA256 的小写十六进制。签名内容依次为大写方法、带查询串的原始路径、时间戳、nonce 和原始正文 SHA-256 的小写十六进制。各行以 LF 分隔，末尾无 LF。见[签名示例](../MANAGEMENT.md#python-标准库示例)和[接口契约](../../api/management.yaml)。

| 方法与路径 | 权限 | 结果 |
| --- | --- | --- |
| `GET status` | 两种角色 | 200，配置版本、运行代际、后端状态、账期和进程总计 |
| `GET metrics` | 两种角色 | 200，Prometheus 文本，见[站点与源站指标](../MANAGEMENT.md#站点与源站指标) |
| `GET listeners` | 两种角色 | 200，入站地址、服务状态与故障次数 |
| `GET connections` | 两种角色 | 200，活动会话、身份、字节计数及取消状态 |
| `GET stats/users` | 两种角色 | 200，已映射账号的累计用量。可用 `period` 限定账期 |
| `GET operations/next` | 管理员 | 200，下一个 `operation_id` |
| `DELETE connections/{id}` | 管理员 | 204，已请求取消指定会话。使用正十进制会话 `id`，切勿使用共享的 `connection_id`。无可取消会话时返回 404 |
| `POST users/kick` | 管理员 | 200，返回本次新请求取消的会话数。正文为 `{"account_id":"team","device_id":"phone"}`，省略 `device_id` 时覆盖整个账号 |
| `POST config/reload` | 管理员 | 202 并返回 `published_revision`。无配置源时为 409，读取或校验失败为 422 |

仅 `users/kick` 接受正文。取消会话不影响后续准入。三个列表都返回 `{"total":N,"items":[…]}`，每页最多 128 条。从 `offset=0` 开始，按已读行数递增。每页单独取快照，标识与计数需要保留 64 位无符号整数精度。

**写操作重试。** 先请求 `operations/next`，再将 `?operation_id=<id>` 追加至写入路径，对完整请求目标签名。各次独立操作应串行执行。响应丢失时保留原 ID、方法、路径和正文，换新 nonce 重新签名。内存保留最近 64 次操作结果。重启或轮换密钥会使旧 ID 失效。遇到 409 先核对实际状态。详见[安全重试](../MANAGEMENT.md#安全重试写操作)。

**错误和限制。** 认证无效、时差超窗或重复 nonce 返回 401。只读角色请求管理员操作返回 403。缺少必填操作 ID 或参数无效返回 400。监听器最多并发 16 条连接，每连接一个请求。请求头最多 8 KiB，正文最多 4 KiB。读取头部、处理请求和发送响应各限 5 秒。

**确认重载。** 202 表示已接受本地配置读取，随后异步应用。轮询 `status`，检查 `applied_revision` 是否达到返回的版本，同时留意有无更新的发布。`generation` 记录运行代际，`backend_revision` 独立记录后端策略版本。`sync_ok`、`reporting_ok` 仅表示当前没有记录错误，尚未请求后端时也可能为真。`last_report_seq` 表示本进程最近提交的用量回执序号。详见[确认重载结果](../MANAGEMENT.md#确认重载结果)。

## 后端请求

去掉 `backend.url` 末尾的斜杠后拼接下表路径。tauEDGE 用后端密钥签名，路径含配置中的前缀。单次请求限时 10 秒，响应头最多 16 KiB，响应正文最多 1 MiB。不跟随重定向。详见[后端对接](../CONTROL.md#后端对接)和 [OpenAPI](../../api/openapi.yaml)。

| 接口 | 预期响应 |
| --- | --- |
| `POST /edge/register` | 2xx。注册信息包括节点、版本、服务和监听器。后端应允许重复注册 |
| `GET /edge/{node}/config` | 200 返回完整快照。条件请求还可返回增量或 304。如有 ETag，必须与带引号的十进制版本一致 |
| `POST /edge/{node}/status` | 2xx，接收包含进程总计和同步状态的心跳 |
| `POST /edge/{node}/traffic` | 2xx 且回执序号须精确匹配，如 `{"seq":4}`。按 `(node, seq)` 去重并在同一事务内累计增量 |

完整策略须带正整数 `revision`，并且恰好包含 `managed` 列出的段。`routes` 替换节点 `[route]`，网站的 `inbound.routes` 仍由本地维护。`limits` 替换 `[[account]]`。`users` 用于 tauWAVE 的代理入口。tauEDGE 网关没有这类入口，如托管该段，用户映射必须为空对象。详见[托管范围](../CONTROL.md#托管与生效)。

启用托管后，节点启动时须先加载可用的缓存策略或在线取得有效策略，才能开始服务。运行中同步失败则保留已生效策略。用量上报独立执行，重试批次可能先于注册到达。详见[离线运行和恢复](../CONTROL.md#离线运行和恢复)。

## 计量

**为什么 `status` 有活动会话，`stats/users` 却为空？** 进程总计包含未映射账号的会话。账本和用量上报只统计准入时已映射账号的会话，按 `(period, account_id, device_id, inbound_tag, user)` 分行。仅经过网关的流量不会自动生成 tauWAVE 用户记录。

- **持久化。** 节点先将唯一的待确认批次写盘，再发往后端。回执为空、无效或序号不匹配时，重启后仍重试原批次。正确回执落盘后才发送后续增量。无增量时不发送请求。
- **账期。** 将 `billing_period` 改为更大的值并重启即可切换账期。编号不随日历自动递增。沿用当前编号会恢复本期用量。回退或改回零会导致启动失败。历史记录可通过 `GET /api/v1/stats/users?period=202611&offset=0` 查看。详见[切换账期](../CONTROL.md#切换账期)。
- **容量。** 账本最多 32 MiB、16,384 条计费身份记录，历史记录也占用容量。文件中的账号与用量为明文，备份同样需要保护。定期检查点写入失败会使节点停止。意外中断可能丢失最后一次成功写盘之后的用量。

## 离线命令

**先停止持有账本的进程。** 备份账本、相邻的锁文件、密钥与配置。命令需要独占访问，请保留锁文件。tauEDGE 用 `tauedge`，tauWAVE 用 `tauwave`，各自读取对应的配置。命令行指定的归档路径以当前工作目录为准。

下面是**三个独立的命令示例**。使用时替换为实际路径及已结清的历史账期。只读查询请使用 `stats/users`。

**[归档](../CONTROL.md#离线归档并移除旧账期)会新建文件并从原账本删除整期记录。** 此命令没有预检模式。节点须已经成功写入更晚的账期编号。启用上报时，所选记录须全部确认且未被在途批次引用。输出路径必须是新文件。

```sh
tauedge archive -c node.toml --period 202611 --output history/202611.json
```

**[恢复](../CONTROL.md#离线恢复已归档的账期)** 需要未经修改的第 2 版归档，原账本须持有对应的未使用收据。核对预检结果后去掉 `--dry-run` 提交。恢复成功会消耗收据，保留上报确认基线。

```sh
tauedge restore -c node.toml --input history/202611.json --dry-run
```

**[迁移](../CONTROL.md#离线换钥与后端迁移)** 用于变更同一逻辑后端的账本绑定。仅 `backend.url`、`token_file`、`ca_file` 可以不同。只更换 CA 无需迁移。请保留旧密钥。命令不会修改 TOML 或远端状态。

```sh
tauedge migrate-backend -c node.toml --to next.toml --dry-run
```

变更 URL 前应导回未恢复的归档，结清用量，并在目标端核对策略、历史用量和去重记录。提交时去掉 `--dry-run`，通过 `--ack-seq N` 提供目标端已确认的序号。工具仅能核对本地账本。

**源码索引** · [字段](../../gateway/runtime/edge/config/config.hpp) · [校验](../../gateway/runtime/edge/config/config.cpp) · [本机管理](../../gateway/runtime/edge/node/management.cpp) · [同步循环](../../gateway/runtime/edge/node/control.cpp) · [HTTP 客户端](../../gateway/runtime/edge/backend/client.cpp) · [账本](../../gateway/runtime/edge/backend/ledger.cpp) · [命令行](../../gateway/app/main.cpp)
