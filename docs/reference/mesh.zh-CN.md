# Mesh 服务、租约和授权

[技术参考](README.zh-CN.md) · [English](mesh.md) · [完整 PORT 示例](../MESH.md#一条-port-链路) · [原生配置集群](cluster.zh-CN.md)

`west` 的 PORT 客户端需要访问 `east` 的 PORT 服务端。服务停止时，运维希望这条链路也随之关闭。**授权**规定谁能沿指定路径执行哪些操作。**租约**表示某个本机服务在截止时间前声明自己可用。消费端以授权 ID 选择**路由**。

[命令](#命令) · [策略](#节点策略) · [适配器](#适配器身份) · [授权](#授权规则) · [租约](#租约生命周期) · [恢复](#恢复与排错)

## 一条连接怎么走

两个节点都运行 `tauedge mesh serve`，PORT 和租约适配器各自独立启动。[配置集群](cluster.zh-CN.md)负责分发网关文件。Mesh 在这里**实际承载业务字节流**。

```text
west                                                     east
PORT client → 127.0.0.1:28443 → EDGE ═══ mTLS ═══ EDGE → 127.0.0.1:18443 → PORT server
```

以下片段取自[两端的完整节点策略](../MESH.md#一条-port-链路)。请把占位符换成各自适配器的证书指纹。**west** 是消费端，保留固定回环端口，指定可走的路由。

```toml
[[service]]
id = "port-client"
pins = ["<client-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
bind = 28443
routes = ["home"]
```

**east** 是发布端，为该资源指定唯一的本机目标端口。客户端无法另选目的地。

```toml
[[service]]
id = "port-server"
pins = ["<server-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
target = 18443
```

两端互相登记为对端节点，并各自配置以下授权。`id` 用来选路，`resource` 表示某租户、某类型下的资源名。两者可以取不同的值。请把示例截止时间换成自己的 Unix 时间戳。

```toml
[[grant]]
id = "home"
tenant = "team"
kind = "port"
resource = "home"
path = ["west", "east"]
actions = ["monitor", "connect"]
expires = 1893456000
```

1. 两个适配器分别向本机 mesh 登记租约。业务数据不经过适配器。
2. 客户端连接 `west` 的 28443。EDGE 核对本地租约和 `home` 授权的 `connect` 权限，再与 `east` 建立双向认证连接。
3. `east` 核对上一跳、授权及本机发布端租约后，才连接 18443。PORT 仍会自行验证用户。即使租约有效，也要单独确认 18443 上确实有服务监听。

## 命令

格式为 `tauedge mesh <命令> -c <文件> [选项]`，也可用 `--config`。前两个命令读取**节点策略**，其余命令读取**本机服务适配器配置**。[命令行解析](../../apps/tauedge/mesh.cpp#L730)要求选项和值成对出现。数字参数为十进制正整数，类型为 int64。时间均为 Unix 时间戳，单位为秒。成功返回 0，捕获异常时返回 1 并向标准错误输出 `mesh: …`。

| 命令与选项 | 作用 |
|---|---|
| `check` | 离线检查节点 TOML、身份材料和拓扑。成功时静默。不会验证持久状态、端口占用、目标服务或对端连通性。 |
| `serve` | 启动节点，绑定监听器，加锁并检查持久状态。在 JSON 审计输出中查找 `"decision":"ready"`。 |
| `status` | 查询此适配器的本机租约，关注 `version`、`until` 和 `active`。 |
| `publish --version N --until EPOCH` | 登记或续租本服务，最长 300 秒。 |
| `withdraw --version N` | 以到期时间 0 记录撤回。省略 `--until`。 |
| `maintain --pid PID` | 仅 POSIX。在指定进程存在期间管理本服务的租约。 |
| `discover [--since STAMP]` | 仅消费端。并行使用 `monitor` 探测各条已配置路由，返回可用集合，可能为空。 |
| `monitor --route ID [--since STAMP]` | 仅消费端。查询一条已配置路由的发布端租约、对象版本和有效截止时间。 |
| `invalidate --version N [--route ID]` | 推进站点对象版本。消费端需指定路由，发布端省略。 |
| `write --version N [--route ID]` | 请求非站点发布端交付本机预先准备好的配置。消费端需指定路由，发布端省略。 |

一次性适配器命令输出 JSON。检查租约是否有效时用 `status`，只有它会计算 `active` 字段。数据操作 `connect` 和 `read` 由客户端访问 `bind` 触发，没有相应的适配器命令。

## 节点策略

[类型和默认值](../../apps/tauedge/mesh.hpp#L49) · [加载校验](../../apps/tauedge/mesh_policy.cpp#L83) · [完整示例](../MESH.md#一条-port-链路)

路径是相对于本 TOML 所在目录的字符串。标识符匹配 `[a-z0-9][a-z0-9_-]{0,63}`。端口为 uint16，取值 1–65535。本节点、对端和服务的 ID 不能重名。授权 ID 在授权列表中单独判重。未用的可选字段请省略。非必填数组默认为空。

| 字段 | 类型与默认值 | 规则 |
|---|---|---|
| `node` | 标识符，必填 | 本机身份，独占一个私有状态目录。 |
| `revision` | 正 int64，必填 | 本机策略版本。更改策略或证书时递增。 |
| `listen`、`port` | 数字 IP 字符串和端口，必填 | 对端和本机证书适配器共用的双向 TLS 监听。适配器连接 `127.0.0.1`，监听地址须能接收此连接。 |
| `cert`、`key`、`ca` | 路径，必填 | 本节点的 PEM 证书链（叶证书在前）、私钥和 CA 集合。节点同时充当 TLS 客户端和服务端。 |
| `[local]` | 可选表 | Unix 控制套接字。配置后至少要有一个服务使用 `uid`。 |
| `[[peer]]` | 0–256 张表 | 每个相邻节点一项。必填 `id`（标识符）、`host`（字符串，1–253 字节）、`port` 和 `pins`。`server_name` 为非空字符串，默认 `"localhost"`。 |
| `[[service]]` | 0–256 张表 | 本机消费端或发布端，各自使用独立的适配器身份。 |
| `[[grant]]` | 0–1024 张表 | 经过本节点的有向路径授权。 |

### `[[service]]`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | 标识符 | 必填，标识本机服务及其租约。 |
| `tenant`、`kind`、`resource` | 标识符 | 必填，三者共同确定资源。`kind` 可为 `port`、`vnet`、`exit` 或 `site`。同一资源在本机最多有一个发布端。 |
| `pins` 或 `uid` | 字符串数组或 uint32 | 身份认证方式二选一。UID 在本机服务中唯一，且须小于 4294967295。 |
| `bind`、`routes` | 端口和授权 ID 数组 | 消费端两项必填。依次尝试 1–8 条路由，每条路径须从本节点出发，且资源三项均匹配。端口不能与其他本机入口或 mesh 监听端口冲突。 |
| `target` | 端口 | `port`、`vnet`、`exit` 的发布端必填。不能与 mesh 监听或任何本机入口端口相同。 |
| `file` | 路径 | `site` 发布端必填。仅一个非空对象，最大 1 MiB。 |
| `[service.delivery]` | 可选表 | 仅限设置了 `target` 的发布端。 |

消费端使用 `bind` 和 `routes`，发布端使用 `file` 或 `target`，两组互斥。`bind` 和 `target` 都是固定的 **IPv4 回环端口**。能访问业务入口的本机客户端可直接使用消费端权限，无需出示适配器身份。请限制这些端口的访问范围，保留应用自身的认证。

## 适配器身份

**TLS 方式**下，[节点监听器](../../apps/tauedge/mesh.cpp#L495)要求 TLS 1.3、ALPN `tau-edge/1`、有效证书链和已登记的叶证书。拨号方还会校验服务端名称。每个 `pins` 数组包含一到两个**完整 DER 叶证书**的 SHA-256 指纹，每个为 64 位小写十六进制。它与[配置集群的 SPKI 指纹](cluster.zh-CN.md)不同。节点不能登记自身证书或重复分配同一指纹。

[适配器 TOML](../../apps/tauedge/mesh_policy.cpp#L62)填写服务身份的 `cert`、`key`、`ca` 路径，本机 mesh 的 `port`、`pins` 和可选 `server_name`（默认 `"localhost"`）。节点的服务条目登记**适配器**指纹，适配器登记**节点**指纹。控制请求须同时来自回环地址并使用服务证书。对端节点证书仅标识另一个节点。

**Unix 套接字方式**适用于支持对端凭据的平台。在节点 `[local]` 下指定 `socket`，服务条目用 `uid` 登记适配器的系统账号，省略 `pins`。[套接字适配器](../MESH.md#本机-unix-套接字)填写 `socket`（路径）和 `server_uid`（小于 4294967295 的 uint32，表示**分发进程**的 UID），省略 TLS 路径、指纹和端口。两端兼容旧版 `program` 字符串，但不会执行它。请使用组和其他人均不可写的私有目录。同一 UID 下的进程共享权限。身份不匹配时请求失败，不会回退到 TCP。套接字只承载本机控制。

## 授权规则

每个 `[[grant]]` 必填唯一的 `id`、资源三项标识、`path`（2–5 个互不重复的节点标识数组）、`actions`（1–6 个字符串）和 `expires`（正 int64，Unix 秒）。已过期的正数时间戳可以通过 `check`，实际使用时仍会被拒绝。各节点应保持时钟同步。

| 类型 | 两节点路径可用动作 | 数据路径 |
|---|---|---|
| `site` | `read`、`monitor`、`invalidate` | 固定对象，消费端通过 `GET /` 提供。 |
| `port` | `connect`、`monitor`、`write` | 单跳 TCP 到登记的 PORT 服务。 |
| `exit` | `connect`、`monitor`、`write` | 单跳 TCP 到 WAVE 代理，出口策略由 WAVE 决定。 |
| `vnet` | `connect`、`monitor`、`write` | 单跳 TCP 到 WAVE VNet 监听器，设备由 WAVE 认证。 |

**方向。** 路径上的每个节点都要登记这条授权和相邻节点。终点还须具备对应资源的本机发布端。[转发时](../../apps/tauedge/mesh.cpp#L331)会检查调用者是否为指定上一跳，逐项比对授权 ID、资源三项、有序路径、父授权和网段字符串。每个节点独立检查自己的动作和期限。所有跳都允许才能成功。`monitor` 与 `connect` 互相独立。

**转授。** 超过两个节点的路径仅允许 `site` 的 `read` 和 `monitor`。在子授权中填写 `parent`（父授权 ID）。以 `["west","hub","east"]` 为例，三端都须登记完整子路径，hub 和 east 还须登记 `["hub","east"]` 的父授权。[父授权检查](../../apps/tauedge/mesh_policy.cpp#L226)要求资源一致、动作覆盖子授权、到期时间不早于子授权。更长路径逐层执行相同规则。两节点授权须省略 `parent`。多条直连授权不会自动合并。

**VNet。** 只有 `vnet` 必填 `source_net` 和 `destination_net`（CIDR 字符串）。使用同一地址族、前缀长度非零的网络地址。源网段属于路径起点，目标网段属于终点。同一租户内只有前缀完全相同且所属节点一致时才允许[网段重叠](../../apps/tauedge/mesh_policy.cpp#L200)。EDGE 核对声明的范围。设备和子网访问权仍须在 WAVE 中配置。

## 租约生命周期

对于没有历史版本的新服务，在各适配器自己的目录中分别执行以下命令，手工登记 120 秒租约。如果复用旧服务，请先读取 `status` 的 `version`，将示例中的 1 换成更大的值。

```sh
tauedge mesh status -c adapter.toml
tauedge mesh publish -c adapter.toml --version 1 --until "$(( $(date +%s) + 120 ))"
tauedge mesh status -c adapter.toml
```

随后在消费端目录使用本例的授权 ID 查询。

```sh
tauedge mesh discover -c adapter.toml
tauedge mesh monitor -c adapter.toml --route home
```

- [手工更新](../../apps/tauedge/mesh.cpp#L412)要求发布时 `当前时间 < until ≤ 当前时间 + 300`。版本、策略版本及仍有效的截止时间完全相同时，重复提交不改变状态。延长期限或撤回都要递增版本。撤回后计数仍然保留。
- [自动续租](../../apps/tauedge/mesh.cpp#L673)要求启动时没有活动租约。`maintain` 检查指定的正整数 PID（最大 2147483647），每次登记 30 秒，约每 10 秒续租一次，正常停止或被跟踪进程退出时尝试撤回。异常退出后最后一次截止时间仍然有效。每份租约只由一方管理。PID 存在无法证明服务就绪，也无法防止 PID 被复用。
- [服务发现](../../apps/tauedge/mesh.cpp#L444)要求本机消费端租约有效。每条路由探测限时 5 秒。缺少 `monitor` 权限、租约过期或探测失败的路由不会出现在结果里。`monitor` 检查发布端租约，对 `site` 还会读取文件，但不会拨号测试 TCP 目标。
- 用 `--since` 将上次的 `stamp` 传回同一命令。若 `unchanged = true`，保留路由集合并更新期限。否则用结果整体替换旧集合，即使结果是空数组。`discover` 的 `until` 取本地租约和返回的所有路由期限中的最早值。单条 `monitor` 返回受各跳授权期限约束的发布端租约期限。其 `stamp` 覆盖发布端策略版本、租约版本和对象版本。单独修改文件可能只改变对象摘要，标记保持不变。

## 数据与失败边界

[业务入口](../../apps/tauedge/mesh.cpp#L525)按配置顺序尝试 `routes`。建立连接或取得对象前失败，可以改走下一条已授权路由。一旦开始交付数据，就不会向备用端重放。系统不会自动绕过 mesh 直连。

| 场景 | 行为 |
|---|---|
| TCP | 所有路由失败时关闭连接。[传输帧](../../apps/tauedge/mesh.cpp#L148)支持双向独立半关闭，单块最多 64 KiB，写入时限 30 秒。 |
| 撤销 | 流两端每 250 ms [复核](../../apps/tauedge/mesh.cpp#L218)租约、授权期限和服务代次。撤回或到期后重新登记都会使旧流失效。按时续租可保留现有流。 |
| 站点 | 在 4 秒内发出 `GET / HTTP/1.1` 或 `GET / HTTP/1.0` 及完整请求头。其他请求行返回 400，无可用路由时返回 503。成功时返回 200、`application/octet-stream` 和 `no-store`，随后关闭连接。 |
| 缓存 | 每个转发节点[最多保留 32 条路由缓存](../../apps/tauedge/mesh.cpp#L344)。即使命中也要向上游确认标签并核对 SHA-256 摘要。源站失联时不会使用过期缓存。 |
| 负载 | 各监听器合计最多并发处理 256 条已接入连接，超出的连接会关闭。头部上限 8192 字节。服务端 TLS 握手时限 4 秒，常规对端 RPC 时限 8 秒，适配器一次请求时限 11 秒。 |

## 本机配置交付

发布端适配器可以对自己租约有效的服务发起本机变更。消费端需要有效租约和两端明确授予 `write` 或 `invalidate` 的路由。`invalidate` 推进源站对象版本，不传文件，下次读取时重新核验对象。

如需 `write`，紧接发布端服务配置 [`[service.delivery]`](../MESH.md#交付本机预先审核的配置)。下列字段均为必填字符串。

| 字段 | 含义 |
|---|---|
| `config` | 本机 EDGE 清单，`[[delivery]]` 中恰好一项匹配程序和实例。 |
| `bin_dir` | 校验程序 `tau<program>` 所在目录。 |
| `directory` | 本机源文件和目标文件目录。清单的 `source` 只能是文件名。 |
| `program` | `port` 可选 `port-server` 或 `port-client`，`vnet` 和 `exit` 使用 `wave`。 |
| `instance` | 清单和输出文件名中的实例标识。 |

请求方只能选择版本。[交付过程](../../apps/tauedge/mesh_delivery.cpp#L137)读取最多 4 MiB 的本机源文件，要求版本与清单完全一致。内容有变时调用独立程序的 `check -c` 检查临时文件，复核文件字节和权限后原子写入 `tauedge-<program>-<instance>.managed.toml`。[交付时限](../../apps/tauedge/mesh.cpp#L256)为 6 秒。字节完全一致可直接返回。更新已有文件要求原托管头正确且新版本更高。`validated-and-staged` 仅确认本机文件已就位。请在 PORT 或 WAVE 中另行确认是否生效。

## 恢复与排错

每个节点独占自己的目录、`mesh.lock` 和 [`mesh.state`](../../apps/tauedge/mesh_policy.cpp#L252)。状态文件记录节点、策略版本、指纹以及各服务的租约和对象版本，使用原子替换，上限为 8 MiB。恢复服务时要保留这份历史。

| 现象 | 核查步骤 |
|---|---|
| `check` 通过但 `serve` 启动失败 | 检查端口冲突、套接字归属、是否有进程持锁和状态文件是否有效。若只有旧 `mesh.sqlite3`，须先[离线迁移](../../scripts/migrate_mesh.py)。停止旧进程，备份目录。以 `west` 目录为例，执行一次 `python3 -I scripts/migrate_mesh.py west`，然后递增策略版本。 |
| `stale or conflicting policy` | 指纹覆盖 TOML 原始字节以及 CA 和证书文件的摘要。仅改空白或续签证书也可能需要递增 `revision`。保持节点 ID 不变。 |
| `status` 有版本但不活跃 | 策略版本变化会使旧租约失效，计数仍然保留。用更高版本重新登记。同一策略版本重启时可以沿用未过期的租约。 |
| `another lease is active` | 启动 `maintain` 前核对服务管理器和 `status`。等待过期或由当前管理方撤回。 |
| `discover` 为空，或 `monitor` 成功但业务不通 | 核对两端服务租约、时钟、路由顺序、授权各项及逐跳权限。单独检查 `read` 或 `connect` 并测试真实目标服务。 |
| `mesh operation denied` 或控制连接关闭 | 双向核对适配器和节点身份，检查回环访问或套接字两端 UID。[审计 JSON](../../apps/tauedge/mesh.cpp#L205)中 `epoch` 表示策略版本，`at` 表示 Unix 时间，`decision` 表示事件。`allow` 只说明通过一次授权检查，后续仍可能出现 `unavailable` 或 `deny`。 |

轮换证书时，先让核验证书的对端或适配器同时接受新旧指纹，再切换出示的证书，最后移除旧指纹。每次修改节点策略都要递增受影响节点的版本并重启。重启会关闭现有连接，随后重新登记服务租约。[三节点联测](../../scripts/e2e_mesh.py)覆盖转授、真实 PORT 和 WAVE 流量、撤销、迁移、重启和故障处理。
