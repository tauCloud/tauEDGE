# 本机管理接口

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/operations.zh-CN.md) / [Reference](reference/operations.md)

**Local management**　Management is off by default. Enable the loopback listener and provision a separate read-only key for monitoring. The [API contract](../api/management.yaml) includes signing examples.

[Permissions](#启用与权限) · [Signing](#请求签名) · [Safe retries](#安全重试写操作) · [Endpoints](#接口与数据范围)

管理接口默认关闭。启用后，本机运维工具可以查询节点、监听器状态和流量、断开指定会话或设备，并请求重新读取配置。接口使用独立的回环 TCP 监听，提供 HTTP/1.1。路径、请求体、响应及签名测试向量见 [OpenAPI 3.1 规范](../api/management.yaml)。

## 启用与权限

在配置文件所在目录生成专用随机密钥。以下命令以仅当前用户可读写的权限新建文件，遇到同名文件会失败。只需要管理员访问时，跳过第二条命令，并省略配置中的 `read_only_token_file`。

```sh
(umask 077 && python3 -c 'import secrets; open("admin.token", "x").write(secrets.token_hex(32) + "\n")')
(umask 077 && python3 -c 'import secrets; open("reader.token", "x").write(secrets.token_hex(32) + "\n")')
```

将以下配置加入已有的节点配置，启动或重启节点。

```toml
[management]
listen = "127.0.0.1:19090"
token_file = "admin.token"
read_only_token_file = "reader.token"
require_operation_id = true
```

- 只接受 `127.0.0.1` 或 `[::1]` 的 TCP 地址。端口 0 由系统分配，实际端口见启动日志中的 `management listening on 127.0.0.1 port N`。
- `token_file` 必填，授予管理员全部权限，包括断开其他用户的连接和触发重载。`read_only_token_file` 可选，授予监控 GET 权限，获取操作 ID 和写入均返回 403。节点根据签名匹配的密钥确定角色。请求无需携带角色名。
- 只读权限也能查看完整的会话、账号和设备标识。若采集器只需要聚合指标，建议由受信任的本机代理代为签名并仅转交 `metrics` 响应。
- 相对路径以声明该字段的配置文件所在目录为基准。每个密钥文件最多 4096 字节，去除末尾所有 CR 和 LF 后至少 32 字节，内部不允许 CR、LF 或 NUL。签名直接使用剩下的字节，示例生成的十六进制文本无需解码。两种角色必须使用不同路径和独立密钥，相同或等效的 HMAC 密钥会被拒绝。请与[后端同步](CONTROL.md)密钥及流量账本分别存放。
- 启停管理监听、切换操作 ID 要求、变更地址、增删只读角色或变更密钥文件路径均须重启。同路径替换密钥文件后，在本机发出 `SIGHUP`，或用**当前仍生效的管理员密钥**签名调用 `POST /api/v1/config/reload`。后台策略同步不会触发管理密钥轮换。
- 一次本地重载会同时核对两个角色的密钥。新密钥不能与另一角色当前使用的密钥等效，也不能直接互换角色。任一文件无效或配置应用失败，两个角色都继续用原密钥。成功后旧密钥失效，本进程保留已用 nonce。重载响应 202 只表示配置源已发布，须核对实际应用结果，再用新密钥请求状态。
- HTTP 在本机明文传输。HMAC 认证请求，响应未签名，双方流量都未加密。请限制主机及网络命名空间访问，不要用 Gateway、反向隧道或端口映射对外发布此监听。账号、用户、设备和会话标识属于敏感运维数据，避免记录完整响应、签名头及密钥。

## 请求签名

每个请求都要发送下列三个头，各出现一次。所有接口包括 `metrics` 均需认证。

| 请求头 | 值 |
| --- | --- |
| `X-Tau-Timestamp` | 十进制 Unix 秒，允许与节点时钟相差至多 30 秒 |
| `X-Tau-Nonce` | 每次重新生成 16 个随机字节，编码成 32 位小写十六进制 |
| `X-Tau-Signature` | 用管理密钥计算 HMAC-SHA256，编码成 64 位小写十六进制 |

签名原文由以下五行组成，以单个 LF 字节分隔，最后一行没有换行。

```text
大写 HTTP 方法
原始请求路径及查询串
X-Tau-Timestamp 原值
X-Tau-Nonce 原值
请求体原始字节的 SHA-256 小写十六进制
```

路径须包含 `/api/v1/` 和实际发送的查询串，例如 `/api/v1/connections?offset=128`。不要加入协议、主机和端口，也不要重排或解码参数。发送 JSON 时先序列化一次，对同一份 UTF-8 字节签名并发送。没有请求体时计算空字节串的摘要。

通过签名验证后，节点保留该 nonce 到签名时间戳加 30 秒，即使随后因权限不足返回 403 也会保留。两种角色之间不能重用 nonce，每个角色各有 4096 个有效 nonce 的缓存空间。缓存只在当前进程内有效。时间超窗、重复 nonce、签名错误或对应角色缓存已满均返回 401。每次重试都要重新签名。重试写操作时保留原操作 ID。

## 安全重试写操作

建议配置 `require_operation_id = true`。为兼容旧客户端，省略此项时仍接受不带查询串的写入，这类请求只有进程内 nonce 防重放，响应丢失后不能自动重试。

1. 管理员签名请求 `GET /api/v1/operations/next`，读取 JSON 的 `operation_id`（64 位小写十六进制）。同一节点在消费前一直返回同一值，多个管理客户端应串行安排独立操作。
2. 在 DELETE、踢线或重载路径后附上唯一查询参数 `?operation_id=<值>`，对完整路径签名。缺少必填 ID 或格式不符返回 400。认证或权限失败不消耗 ID。
3. 如果响应丢失，用原方法、路径和原始请求体，换用新的 nonce 和有效时间戳重新签名。节点在执行前消耗 ID，缓存最近 64 个操作的状态码和响应体，包括业务拒绝。重复投递命中缓存也会记录本次请求审计。
4. 重用 ID 改写请求、使用未签发或已淘汰的 ID 都返回 409。重启或管理密钥轮换会使全部旧 ID 失效，包括尚未使用的 ID。此机制保证至多执行一次，进程崩溃后无法恢复原结果。收到 409 先核对会话或配置版本，禁止自动领取新 ID 重试。

### Python 标准库示例

在密钥所在目录运行。以下查询使用只读密钥。只配置了管理员时，改用 `admin.token`。使用系统分配的端口时，先替换示例中的 19090。

```python
import hashlib, hmac, http.client, json, secrets, time
from pathlib import Path

key = Path("reader.token").read_bytes().rstrip(b"\r\n")
method, target, body = "GET", "/api/v1/status", b""
stamp, nonce = str(int(time.time())), secrets.token_hex(16)
message = "\n".join([method, target, stamp, nonce, hashlib.sha256(body).hexdigest()])
headers = {
    "X-Tau-Timestamp": stamp,
    "X-Tau-Nonce": nonce,
    "X-Tau-Signature": hmac.new(key, message.encode("ascii"), "sha256").hexdigest(),
}
conn = http.client.HTTPConnection("127.0.0.1", 19090, timeout=5)
try:
    conn.request(method, target, body, headers)
    response = conn.getresponse()
    if response.status != 200:
        raise RuntimeError(f"HTTP {response.status}")
    print(json.loads(response.read())["totals"])
finally:
    conn.close()
```

## 接口与数据范围

下表中的路径均相对于 `/api/v1/`。除 `users/kick` 外，请求体均为空。

| 方法和路径 | 成功响应及用途 |
| --- | --- |
| `GET status` | 200，查看配置代际、各版本号、后端状态和进程会话总计 |
| `GET metrics` | 200，Prometheus 文本，含 `tauedge_active_sessions`、`tauedge_sessions_total`、`tauedge_uplink_bytes_total`、`tauedge_downlink_bytes_total`、`tauedge_listeners`、`tauedge_listeners_down`、`tauedge_listener_failures_total` |
| `GET listeners` | 200，按标签列出 `[[inbound]]` 监听器的类型、实际地址、状态和失败次数 |
| `GET connections` | 200，查询当前活动的会话，含会话 `id`、底层连接 `connection_id`、入口、用户、账号、设备、上下行字节和 `cancel_requested` |
| `GET stats/users` | 200，查询已映射账号的累计流量记录，含已结束会话 |
| `DELETE connections/{id}` | 204，已请求取消指定会话。ID 须为非零十进制整数，找不到可取消会话时返回 404 |
| `POST users/kick` | 200，返回新请求取消的会话数，例如 `{"cancelled":2}` |
| `POST config/reload` | 202，返回配置源的 `published_revision`，运行时随后异步应用 |

`connection_id` 用于关联同一条传输连接上的多条业务会话。当前 HTTP、SOCKS、AnyTLS、VLESS、Hysteria 2 入口提供此值，未提供的入口返回 0。它只在本进程有效，不能证明设备身份。取消会话使用原有的 `id`，不影响共用底层连接的其他会话。

三个列表都返回 `{"total":N,"items":[...]}`。每次最多 128 行，首个偏移量为 0。下页使用 `?offset=已读行数`，直到读满 `total` 或返回空页。每页独立取快照，并发变化可能导致重复或漏行。处理 ID、版本和计数时请保留无符号 64 位整数精度。

### 站点与源站指标

`GET /api/v1/metrics` 仍需管理签名。HTTP 反代含与 Hysteria 2 共用端口的站点，按入口标签 `site` 聚合。一个入口下的多个 Host 和路径共享计数。监听器重建后计数归零。

| 指标前缀 | 后缀 | 含义 |
| --- | --- | --- |
| `tauedge_site_` | `cache_hits_total`、`cache_misses_total`、`cache_hit_ratio` | 已授权且符合缓存条件的查询次数和命中比例，无查询时比例为 0 |
| `tauedge_site_` | `cache_bytes`、`cache_entries` | 缓存实际计费字节与条目数，含未淘汰的旧版本，不含临时回填缓冲 |
| `tauedge_site_` | `upstream_requests_total`、`upstream_errors_total`、`upstream_seconds_total`、`pending` | 回源次数、失败次数、完整流式交换累计秒数与在途请求数 |
| `tauedge_site_` | `switches_total`、`stale_fills_total`、`fill_skips_total` | 路由选中的来源变化、过期回填丢弃、因并发写入或预算不足跳过的回填次数 |
| `tauedge_origin_` | `live`、`revision`、`site_version`、`cooldown` | 按 `tunnel` 标签报告租约有效性、最新快照、站点版本和失败冷却状态 |
| `tauedge_origin_` | `pending`、`latency_seconds`、`load_percent`、`bandwidth_mbps` | 在途请求数、完整回源耗时的移动平均值、通告负载和配置带宽 |

租约有效时仍可能没有空闲工作连接。VNet 由独立进程运行，链路和设备状态见[目录日志](NETWORKS.md#按在线设备更新路由)。

`status.totals` 和指标统计当前进程纳入会话表的流量，重启会重置。上行指从用户到服务的有效载荷，下行方向相反。`stats/users` 只包含已映射账号，按计费周期、账号、设备、入口和用户区分。未指定周期时省略 `period`。若启用了流量账本，结果还包括恢复的历史记录和之前的计费周期。它是累计快照，不能将多次查询的结果相加。账户统计与进程总计的范围不同。

`status.billing_period` 给出当前账期，0 表示累计模式。`GET /api/v1/stats/users?period=202612&offset=0` 先筛选账期再分页，`total` 只统计匹配的记录。`period=0` 只选未指定账期的旧记录，省略参数读取所有账期。签名中保留参数的实际顺序，参数不可重复。

### 监听器状态与自动重启

运行中的 `[[inbound]]` 监听器意外退出时，节点保持运行，只重启这一个监听器。它的现有连接会断开，其他监听器不受影响。首次等待 1 秒，之后逐次翻倍，最长 32 秒，稳定运行一分钟后重新从 1 秒算起。重启沿用原来的实际端口，包括由系统分配的端口。端口被占用时持续重试，不会改用其他端口。

`GET listeners` 中 `state` 为 `serving` 表示正在服务，`restarting` 表示端口暂时不可用。`failures` 是本次启用以来因错误停止服务的次数，不含重新绑定失败的次数，热重载重启该监听器后清零。`last_failure_at` 是最近一次失败的 Unix 秒，0 表示没有。失败原因只写入本机日志，可搜索 `listener failed` 和 `cannot restart the listener`。

监控可对 `tauedge_listeners_down` 大于 0 告警，并用 `tauedge_listener_failures_total` 的增量发现反复重启。后者从进程启动累计，不随热重载清零。

等待重启期间可以正常热重载。目标或用户表的改动在端口恢复后生效，改用新端口会立即绑定，移除该监听器则停止重试。热重载失败后旧监听器无法马上恢复时，也按同样方式继续重试。启动阶段任一监听器绑定失败仍会使节点退出。TUN、WireGuard、IKEv2 和管理监听不在此列，它们运行失败时整个节点退出，由服务管理器重启。

### 断开连接

按设备断开时发送 JSON `{"account_id":"team","device_id":"phone"}`。仅发送 `{"account_id":"team"}` 会请求取消该账号在所有入口、所有设备上的现有会话。字段必须是非空字符串，请显式省略未使用的设备字段。断开会话不修改授权，新连接仍可通过认证。关闭由所属工作线程完成，响应可能早于实际断开。需要长期限制时应更新访问策略。

### 确认重载结果

1. 先在本机更新配置文件，再发送空请求体的 `POST /api/v1/config/reload`。该接口只触发读取，不接受上传配置。嵌入式节点没有关联配置源时返回 409。读取或校验失败返回 422，保留原配置。
2. 202 表示配置源已接受本次读取。记下返回的 `published_revision`。配置没有变化时版本可以不变。
3. 轮询 `GET /api/v1/status`，检查 `applied_revision` 是否达到目标版本。同时观察 `published_revision` 是否已被后续发布覆盖。若应用版本持续落后，请查看本机日志，排查监听冲突或需要重启的变更。`generation` 是运行时代际，`backend_revision` 是后端策略版本，二者与文件版本独立。
4. `sync_ok` 和 `reporting_ok` 分别表示当前没有记录同步、上报错误。后端未启用或尚未发起请求时也可能为真。`last_report_seq` 表示本进程最近提交的流量回执序号。

### 写操作审计与请求限制

每个通过认证的非 GET 请求都会写入一条审计日志，包括因权限不足、参数错误或配置无效而被拒绝的请求。审计记录会写入进程日志，即使普通日志级别设为 `warn` 或 `error`。例如只读密钥尝试踢线会产生以下消息。

```text
management audit operation=users.kick role=read_only status=403
```

操作名限定为 `connections.delete`、`users.kick`、`config.reload` 或 `unknown`。角色为 `admin` 或 `read_only`。审计消息只包含操作名、角色及 HTTP 状态码，省略原始路径、身份、请求内容、签名和凭据。202 仅表示重载请求已接受。认证失败及 GET 请求不产生这类记录。

每个监听最多并发处理 16 个连接，每连接一次请求。请求头上限 8 KiB，请求体上限 4 KiB。读取头部、处理请求和发送响应的超时设置均为 5 秒。响应带 `Cache-Control: no-store`。通过认证及授权后访问未知路径返回 404。可用完整版二进制运行 `python3 -I scripts/e2e_management.py /path/to/tauedge` 完成回环验证。
