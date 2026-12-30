# 原生配置集群

[技术参考](README.zh-CN.md) · [English](cluster.md) · [本机演练](../tutorial/04-cluster.zh-CN.md)

仓库网关 `west` 对客户端一直开放 18080 端口。现在要把新连接切到本机的 8081 服务。谁来传配置，谁来转发请求，怎样判断下一座仓库可以跟进？

[命令](#命令) · [配置示例](#一个分节点涉及的三个文件) · [字段](#集群-toml-字段) · [回执](#如何读-status) · [分批](#复制与分批发布) · [选举](#选举与拉取时序) · [排错](#排错)

| 进程 | 网络上传什么 |
|---|---|
| `tauedge cluster serve` | 各中心互相投票，可选复制快照。主中心向每个分节点提供各自的配置。 |
| `tauedge cluster sync` 或 `watch` | 分节点主动联系所有中心，核对后写文件并上报回执。这些连接只传控制信息。 |
| `tauedge run` | 分节点的网关在 18080 接受客户端连接，转发到选定的服务。请求不经过配置中心。 |
| [`tauedge mesh serve`](mesh.zh-CN.md) | 独立处理服务租约、获授权的对象和跨节点流转发。仅下发配置时无需启动。 |

![同步代理核对多数派，网关应用后由代理向各中心上报回执。](../diagrams/cluster.svg)

## 命令

格式为 `tauedge cluster <动作> -c <文件>`，文件指本机的集群 TOML。所有命令都会加载设置、证书和所选传输。更改这些内容后要重启 `serve` 和 `watch`。只更新快照时，中心无需重启。

| 动作 | 角色 | 结果 |
|---|---|---|
| `check` | 两端 | 离线检查设置、身份材料和已有快照的版本头。未启用复制的源文件必须存在。不会连接对端或完整验证网关配置。成功时无输出。 |
| `members` | 两端 | 按本机登记顺序输出中心，逐行 JSON，字段为 `id`、`membership_pin`、`primary`、`alternate`。未设备用公钥时最后一项是空串。 |
| `status` | 两端 | 读取本机的快照和回执，每个分节点一行 JSON，不发起网络查询。 |
| `serve` | 中心 | 持续监听。`ready a` 表示监听已就绪。多中心环境下 `active a` 表示开始担任主中心。 |
| `sync` | 分节点 | 拉取一次。例如 `installed 2 a` 表示从中心 `a` 安装了版本 2，`current 2 a` 表示本地已是该版本。 |
| `watch` | 分节点 | 持续拉取，记录安装和失败重试。正常轮询遇到内容未变时保持静默。 |

[命令入口](../../apps/tauedge/cluster.cpp#L731)在成功时返回 0，参数格式错误返回 2，捕获到异常返回 1。`watch` 单轮失败会记录 `sync failed: …` 并继续运行。

## 一个分节点涉及的三个文件

此回环示例沿用[联测证书布局](../../scripts/mesh_cert.py)。将 `ca.pem`、`a.pem` 和 `west.pem` 放在各自集群配置旁。每个身份单独用一把密钥，私钥只放在所属节点。中心证书 `a.pem` 的 DNS 名为 `localhost`，支持服务端和客户端认证。分节点证书 `west.pem` 支持客户端认证。

**`center.toml`** 中的 `node = "a"` 命中中心 ID。进程在 `bind` 地址和自己的中心端口监听。认证为 `west` 的客户端只能取得 `west.snapshot`。

```toml
cluster = "demo"
node = "a"
ca = "ca.pem"
certificate = "a.pem"
key = "a.key"
bind = "127.0.0.1"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "localhost"
certificate = "a.pem"

[[publish]]
node = "west"
certificate = "west.pem"
source = "west.snapshot"
```

**`branch.toml`** 中的 `west` 不在中心列表中。分节点拨号到 `host:port`，用 `localhost` 校验证书名称。在配置旁预建私有、可写的 `managed/` 目录，保持目录中无 `conf.d` 配置片段。

```toml
cluster = "demo"
node = "west"
ca = "ca.pem"
certificate = "west.pem"
key = "west.key"
output = "managed/west.managed.toml"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "localhost"
certificate = "a.pem"
```

**`west.snapshot`** 是存放在中心的完整网关 TOML。下面的回环地址指向分节点本机。初始版本接入旧服务 8080。

```toml
# tauedge demo west 1
[node]
id = "west"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"
```

在各自配置目录分别执行 `tauedge cluster check -c center.toml` 和 `tauedge cluster check -c branch.toml`。中心常驻运行 `tauedge cluster serve -c center.toml`。分节点先执行一次 `tauedge cluster sync -c branch.toml` 创建文件，随后分别常驻运行下面两个进程。

```sh
tauedge cluster watch -c branch.toml
```

```sh
tauedge run -c managed/west.managed.toml
```

## 集群 TOML 字段

[类型与默认值](../../apps/tauedge/cluster.hpp#L14) · [加载校验](../../apps/tauedge/cluster_files.cpp#L109) · [身份与传输初始化](../../apps/tauedge/cluster.cpp#L458)

顶层字段写在所有表之前。路径是相对于集群 TOML 所在目录解析的字符串。必填路径不能为空或含 NUL。ID 长 1–64 个 ASCII 字符，可用 `A–Z`、`a–z`、`0–9`、`_` 和 `-`。可选字符串默认空。集群配置和每份快照各自上限为 256 KiB。

| 顶层字段 | 类型与默认值 | 含义 |
|---|---|---|
| `cluster` | ID，必填 | 各端共用的集群名。 |
| `node` | ID，必填 | 与 `centers` 中任一 ID 相同即为中心，其余为分节点。 |
| `ca` | 路径，必填 | 内层双向 TLS 的 PEM 信任根。 |
| `certificate`、`key` | 路径，必填 | 本机 PEM 证书链和私钥，叶证书排在最前。中心公钥必须匹配自身登记的主公钥或备用公钥。分节点必须使用独立密钥。 |
| `bind` | 字符串，中心必填 | 本地监听地址。分节点省略。 |
| `output` | 路径，分节点必填 | 必须以 `.managed.toml` 结尾。中心省略。 |
| `watch_interval_ms` | uint32，`3000` | 仅限分节点，范围 250–60000，含两端。成功轮询后的空闲等待毫秒数。 |

### `[[centers]]`

所有参与者按同一顺序列出相同的 1、3 或 5 个中心。中心也要列出自身。

| 字段 | 类型与默认值 | 含义 |
|---|---|---|
| `id` | ID，必填 | 唯一的中心标识。 |
| `host` | 字符串，必填 | 拨号地址，独立于 `bind`。 |
| `port` | uint16，必填 | 1–65535，同时也是该中心本机的监听端口。 |
| `server_name` | 字符串，必填 | 校验中心 TLS 证书时使用的名称。 |
| `certificate` | 路径，必填 | 用于登记主公钥的公开叶证书。 |
| `alternate_certificate` | 路径，可选 | 换钥期间同时接受的第二把公钥。 |
| `membership_pin` | 字符串，默认主公钥的 SPKI SHA-256 | 唯一且稳定的选举成员标识，64 位小写十六进制。 |

### `[[publish]]`

中心必填 1–256 项。分节点省略此表。各中心要对齐分节点身份、批次和复制策略。

| 字段 | 类型与默认值 | 含义 |
|---|---|---|
| `node` | ID，必填 | 唯一的分节点 ID，不能与中心重名。 |
| `certificate` | 路径，必填 | 分节点叶证书。中心之间复制时也用对应主公钥识别该发布项。 |
| `alternate_certificate` | 路径，可选 | 换钥期间额外接受的分节点公钥。 |
| `source` | 路径，必填 | 运维输入文件。所有发布项的源路径及其追加 `.receipt`、`.replica`、`.partial` 后的路径，规范化后均不得重叠。 |
| `replicate` | 布尔，`false` | 开启后主中心可采纳本地输入，各中心可复制快照。即使暂时没有源文件也要填写路径。 |
| `batch` | uint32，`0` | 发布批次，范围 0–4294967295。批次号越小越先发布。 |

### `[via]`

每个进程可选一张表。省略时直接使用 TCP。设置后影响本进程向中心发起的连接，包括中心间请求。入站监听和网关业务流量各自保持原配置。内层始终使用双向 TLS 和 ALPN `tau-config/1`。外层连接失败时不会回退直连。

| 字段 | 类型与默认值 | 约束 |
|---|---|---|
| `type` | 字符串，必填 | `wireguard`、`ipsec`、`anytls`、`vless` 或 `hysteria2`。 |
| `bind_interface` | 字符串，空 | Linux 系统 VPN 必填，除 `type` 外只填这一项。各中心的 `host` 都填数字 IP，接口为已存在的 WireGuard 或 XFRM 接口。拨号时检查接口。 |
| `host`、`server_name` | 字符串，空 | 三种 TIDE 中继必填中继地址及外层 TLS 名称。需要以 `--tide=y` 构建，省略 `bind_interface`。 |
| `port` | uint16，`0` | 中继必填，1–65535。 |
| `secret_file` | 路径，空 | 中继必填。AnyTLS 和 Hysteria 2 使用密码，VLESS 使用 UUID。去掉末尾 CR/LF 后须有 1–1024 字节。 |
| `ca` | 路径，空 | 常规 TLS 中继必填外层 CA。REALITY 省略此项。顶层 `ca` 始终必填。 |
| `flow` | 字符串，空 | 只有 VLESS 可填 `xtls-rprx-vision`。 |
| `public_key` | 字符串，空 | 仅 VLESS REALITY 使用。填写 Base64URL 编码的非全零 32 字节 X25519 公钥。 |
| `short_id` | 字符串，空 | 依赖 `public_key`。0–8 字节，每字节用两位十六进制表示。 |

[传输示例](../CLUSTER.md#跨节点传输)使用上述平铺字段。网关 `[[outbound]]` 的 `quic_connections` 等参数不适用于这里。

## 发布并核验版本 2

1. 在分节点上确认新服务能直接响应。把完整快照复制到源文件同目录的临时文件，首行改成 `# tauedge demo west 2`，`target` 改成 `"127.0.0.1:8081"`。保留原 `listen`。写完后原子替换 `west.snapshot`。
2. 下次拉取时分节点比对本机和远端摘要，内容不同时由主中心发送完整文件。分节点先取得 `<output>.lock`，检查版本并校验新文件，再通过一次重命名同时更新版本头和正文。
3. 分别读取下列两端状态。等版本都为 2、摘要一致且 `applied = true` 后，向 18080 发起一次**新连接**，确认回复来自 8081。已有会话可能仍连接着 8080。

```sh
tauedge cluster status -c branch.toml
tauedge cluster status -c center.toml
```

### 快照格式与安装条件

[版本头与安装校验](../../apps/tauedge/cluster_files.cpp#L213)要求首行为 `# tauedge <集群名> <分节点名> <版本>`，空格严格如示例，无 BOM 和尾部空白，以 LF 或 CRLF 结束。版本是十进制正整数，类型为 uint64。SHA-256 覆盖**整个文件的原始字节**，含版本头、注释和换行符。字节完全相同时跳过写入。版本倒退或同版本不同内容时拒绝安装。

新增或修改的文件要以单文件形式通过分节点当前构建的网关解析和平台检查。`[node]` 的 `id` 必须与分节点一致，禁止 `management`、`backend` 和 `delivery`。配置引用的本地资源须另外准备。受信任的中心仍能设置监听、路由和文件引用，应限制目录权限，让网关以所需的最低权限运行。

### 如何读 `status`

每行包含 `node`（字符串）、`hash`（十六进制字符串）、`revision`（uint64）、`installed` 和 `applied`（布尔）。分节点尚无输出，或复制模式下本中心尚无副本时，摘要为空串、版本为 0、两项布尔均为假。手工模式缺少源文件会报错。

例如首次安装示例快照后、网关启动前，分节点的状态如下。示例使用 LF 换行并保留最后一个换行符。

```json
{"node":"west","hash":"ad0e05619d409b53352c48b3322fcd5ad3a6f050032727abe3a3cf80355824a7","revision":1,"installed":true,"applied":false}
```

| 观察项 | 分节点看到什么 | 中心看到什么 |
|---|---|---|
| `revision` 和 `hash` | 当前磁盘上的托管文件。 | 手工模式读本机 `source`，复制模式读 `source.replica`。执行 `status` 不会把输入转为副本。 |
| `installed` | 文件存在且版本头有效。 | 本中心已收到对应字节的安装确认。分节点写入后立即尝试向所有中心报告。 |
| `applied` | `<output>.applied` 的内容与当前摘要完全相同。 | 本中心在 `<source>.receipt` 记录了匹配的应用回执。该快照一旦确认过，即使网关随后停止，记录也仍然为真。 |

[网关](../../gateway/runtime/edge/node/node.cpp#L32)在启动和成功热更新时重新打开并解析文件，与运行中的配置比对，一致后写入对应摘要。**分节点在下一次拉取时才会上报应用回执。** 若只用 `sync`，请在网关应用后再执行一次。旧摘要不能推进新发布。服务是否健康还要单独检查。

[离线状态查询](../../apps/tauedge/cluster_files.cpp#L36)遇到文件被替换或短暂锁冲突，会整体重读，最多重试 10 次，累计退避 319 ms。持续占用、多个硬链接或非普通文件仍可能报错。

## 复制与分批发布

默认采用**手工分发**。将同一分节点的快照逐字节一致地部署到各中心。三中心里如果只有主中心更新，必须等至少另一个中心也认可相同摘要才能安装。

**自动复制**按发布项开启。例如把所有中心原来的 `[[publish]]` 段换成下列两项。为 `east` 准备独立身份，使用它自己的快照版本头、节点 ID 和网关设置。

```toml
[[publish]]
node = "west"
certificate = "west.pem"
source = "west.snapshot"
replicate = true
batch = 0

[[publish]]
node = "east"
certificate = "east.pem"
source = "east.snapshot"
replicate = true
batch = 1
```

- 只在**当前主中心**放置已批准的输入。收到快照请求时，主中心将更高版本采纳为 `.replica`，忽略较旧输入，拒绝同版本不同摘要。备用中心接管后也会读取本机输入，因此不要提前放置未经批准的高版本。
- [备用中心](../../apps/tauedge/cluster.cpp#L199)只向自己投票支持的主中心拉取，每块最多 64 KiB。仍有后续块时循环等待 100 ms，否则等待 350 ms。`.partial` 前缀匹配时续传，不匹配则从头传输。[完成时](../../apps/tauedge/cluster_files.cpp#L276)校验归属、摘要和版本再替换 `.replica`。远端副本永远不会覆盖 `source`。
- 新主没有本地源文件也能用已落盘副本继续服务，还能从存活的投票者取回更新的副本。分节点安装仍需多数派一致。回执由各中心独立保存，让同步代理持续运行，便于恢复的中心补收报告。
- [批次规则](../../apps/tauedge/cluster.cpp#L296)由每个响应中心独立检查。要向 `east` 提供版本 2，该中心所有更早批次的**每一项**都须达到版本 2 或更高，且已收到对应当前摘要的应用回执。若 `west` 已到版本 3，它的版本 2 回执就不再有效。即使试点节点配置没有改变，每次发布也要推进首行版本。同批次互不等待。

## 选举与拉取时序

一轮发布有两道多数派检查。配置 1、3、5 个中心时分别需要 1、2、3 票。失联中心仍计入总数。

1. **谁是主中心？** 单中心立即担任主中心。多中心启动后先等完整的 6 秒投票租期才能投票。[心跳](../../apps/tauedge/cluster.cpp#L168)用中心 ID 和本次进程的随机标识区分候选者。中心排列顺序决定初选偏好，健康的现任主中心可以续租，优先级更高的中心恢复后也不会抢占。每个投票者同一时间最多持有一票。[当选](../../apps/tauedge/cluster.cpp#L405)须获含自身在内的多数票，授权从本轮发起时算起最长 4 秒。每轮结束 500 ms 后再开始下一轮。
2. **能安装哪些内容？** [分节点](../../apps/tauedge/cluster.cpp#L619)并行查询各中心。多中心下，投票剩余有效期须超过 2 秒才能给出确认。分节点要收到主中心的有效响应，并有多数派同时认可**同一主中心进程和同一快照摘要**。从发起拉取算起，须在 2 秒内核对收到的字节。备用中心只确认元数据。即使三个中心选出同一位主中心，若另外两处摘要均与主中心不同，安装仍会暂停。

单次请求的客户端时限为 1400 ms。监听端最多同时处理 64 条连接，服务端时限 3 秒，每条认证连接处理一个请求。[对端错误](../../apps/tauedge/cluster.cpp#L357)在分节点往往只表现为缺票。

[持续同步的时序](../../apps/tauedge/cluster.cpp#L676)与投票分开。安装后直到下次空闲轮询前，每 100 ms 检查一次应用标记，匹配就提前拉取并复核文件。曾成功同步后，首次失败等待 500 ms，此后 6 秒内的失败每次等待 1 秒。更久的故障或启动后一直未成功时，等待 3 秒和配置间隔中的较大值。曾经健康的同步恢复时，若本轮内容未变，最多再等 500 ms 就额外检查一次。

## 成员、换钥与恢复

[对端身份](../../apps/tauedge/cluster.cpp#L116)取自通过验证的叶证书公钥。原生集群使用 **SPKI SHA-256**，[mesh 证书指纹](../../apps/tauedge/mesh.cpp#L120)覆盖整张证书。每把登记的主公钥和备用公钥都要唯一。[成员摘要](../../apps/tauedge/cluster.cpp#L470)包含集群名及按顺序排列的中心 ID 和各自的 `membership_pin`。地址和分节点发布项不参与这个摘要。

1. 通过 `tauedge cluster members -c center.toml` 保存最初的 `membership_pin`，与各分节点的本地 `members` 输出核对。
2. 在所有参与者对应的中心条目中，用 `alternate_certificate` 增加新的公开叶证书。逐个重启中心，再重启同步代理。确认各节点重新加入后再继续。
3. 将换钥中心的顶层 `certificate` 和 `key` 切换到新身份，重启并验证分节点能拉取。随后在各端把 `centers.certificate` 换成新证书、移除备用项，同时把 `membership_pin` 显式设为第一步保存的原值。再次滚动重启。以后换钥也要保留此值。它不会让已移除的旧密钥重新获得访问权。

分节点换钥时，先在各中心的 `[[publish]]` 接受新旧两把公钥，再切换分节点身份，最后统一将新公钥设为主公钥。复制请求会检查主公钥，须及时对齐。分节点发布项没有 `membership_pin`。

单中心环境重启期间会短暂中断配置服务。每个投票身份只运行一个实例，使用稳定的单调时钟。调整成员或排列顺序需要协调停机并统一部署。该恢复机制依赖受信任的中心，无法处理虚拟机状态回滚或时钟长时间停顿。

## 排错

| 现象 | 核查与处理 |
|---|---|
| `no active center with matching majority` | 先留出启动和选举时间。逐中心比较 `members` 顺序及指纹、证书名称、网络连通性和 `status` 摘要。检查较小批次是否缺回执。中心内部的 `earlier batch pending` 也会导致这个提示。 |
| `wrong snapshot scope` 或 `invalid revision` | 对照中心和分节点的文件首行，检查空格、集群名、分节点名和行尾换行符。已有输出文件无效也会阻止同步。 |
| `invalid managed gateway or forbidden local controls` | 核对目标构建、节点 ID、受限配置段及所需本地文件。将无关配置片段移出托管目录。`cluster check` 对快照只检查版本头。 |
| `revision rollback`、`revision conflict` 或副本冲突 | 保留已安装的文件和落盘副本。发布所需内容时，版本要**高于所有已观察到的版本**，回滚也遵守这一规则。删除输出文件会丢失分节点的本地版本记录。 |
| `installed` 为真，`applied` 长时间为假 | 对比两端摘要，核对 `run -c` 指向的输出路径，检查应用标记的写权限和网关日志。修改 `node.dual_stack` 等设置可能需要安排网关重启。应用后再次拉取。 |
| 失去多数派 | 让网关继续使用当前生效的配置。恢复足够多的原投票成员，等主中心当选、各副本追平后，重新验证拉取并建立一次真实客户端新连接。 |

相关资料见[选举、复制、分批与真实流量联测](../../scripts/e2e_cluster.py)和[配置中心运维指南](../CLUSTER.md)。
