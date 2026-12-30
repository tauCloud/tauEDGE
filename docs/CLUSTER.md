# 原生配置中心

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/cluster.zh-CN.md) / [Reference](reference/cluster.md)

**Configuration centers**　Run `cluster serve` at the centers and `cluster watch` on the branch. The branch verifies a majority before installation. Use the application receipt to decide when to advance a rollout. [Try the lab](tutorial/04-cluster.md).

[One center](#单中心) · [Failover](#多中心和故障处理) · [Receipts](#复制分批与回执) · [Key rotation](#中心滚动换钥) · [Transport](#跨节点传输)

默认构建的 `tauedge` 可以承担下列三项工作。每项独立启动，运行时无需 Python、TIDE、WAVE 或 PORT。只想看一次完整发布时，可先跑[本机演练](tutorial/04-cluster.zh-CN.md)。

| 进程 | 在哪里运行 | 观察什么 |
|---|---|---|
| `tauedge cluster serve` | 各配置中心 | 主中心、快照版本、分节点回执 |
| `tauedge cluster watch` | 分节点 | 主中心与多数派是否一致、文件是否已安装 |
| `tauedge run` | 分节点 | 服务是否应用配置、是否写出对应的 `.applied` |

![分节点与中心核对版本，网关应用后由同步代理发送回执](diagrams/cluster.svg)

分节点主动连接各中心，适合只允许出站的环境。只有当选的主中心可以发回文件内容。备用中心参加心跳和投票，向分节点确认主中心身份及配置摘要。这里下发的是完整的 EDGE 网关配置。PORT、WAVE 仍各自管理配置，服务发现和跨节点转发见[分发进程](MESH.md)。

## 单中心

给每个进程身份签发独立密钥和证书。中心证书的 DNS SAN 要匹配 `server_name`，多中心的证书同时支持 TLS 服务端和客户端认证。分节点证书支持客户端认证。各端安装可信 CA 和对端的公开叶证书，私钥只留在所属节点。相对路径按集群配置所在目录解析。

中心的 `center.toml` 示例使用回环地址。跨机器部署要同步调整监听和拨号地址。

```toml
cluster = "demo"
node = "a"
bind = "127.0.0.1"
ca = "ca.pem"
certificate = "a.pem"
key = "a.key"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "a.example.net"
certificate = "a.pem"

[[publish]]
node = "west"
certificate = "west.pem"
source = "west.snapshot"
```

中心的 `west.snapshot` 是带版本注释的普通 TOML。首行依次写集群、节点、正整数版本号。更新时先写临时文件，再在同一目录原子替换。每次变更都递增版本，包括回滚旧内容。单个文件上限 256 KiB。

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

分节点的 `branch.toml` 为输出指定本地专用目录。提前创建目录，只允许服务用户写入，保持目录下无 `conf.d` 配置片段。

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
server_name = "a.example.net"
certificate = "a.pem"
```

在中心执行

```sh
tauedge cluster check -c center.toml
tauedge cluster serve -c center.toml
```

在分节点执行首次同步，随后分别运行同步代理与网关

```sh
tauedge cluster check -c branch.toml
tauedge cluster sync -c branch.toml
tauedge cluster watch -c branch.toml
# 另一个进程，在 branch.toml 所在目录运行
tauedge run -c managed/west.managed.toml
```

`check` 检查本地集群设置、身份材料和已有快照的版本头。分节点在安装新版本前使用本机构建的网关配置解析器和平台检查。拒绝 `management`、`backend`、`delivery`、错误节点、降级、同版本不同内容和覆盖非托管文件。版本和配置共同落盘。保留该文件，删除它会同时丢失本地版本记录。中心拥有网关配置的管理权限，包括设置监听、路由和文件引用，只应信任有对应权限的运维方。请用独立低权限用户运行网关。

分节点可在顶层设置 `watch_interval_ms`（250 到 60000 毫秒，默认 3000）。这是 `watch` 成功同步后的空闲轮询间隔，调短会增加所有中心的连接和验签开销。成功同步后如遇短暂故障，首次等待 500 ms。在一个投票租期内，后续失败间隔 1 秒重试，随后恢复为配置间隔和 3 秒中较长者。启动后一直未成功时直接使用较长间隔。恢复同步时若内容未变，输出一次 current 记录，并在最多 500 ms 后再核对一次，避免刚好错过新主的首版发布。投票、租期和多数派检查保持不变。配置未变化时只交换摘要。

安装新配置后，分节点在等待期间每 100 毫秒检查本机 `.applied` 回执。摘要匹配即提前发起正常同步，发送回执前重新检查当前文件和摘要。旧回执不会推进发布批次。同步失败保留原文件。`installed` 表示已经写入，应用回执由运行中的网关写入。支持热更新的回源等设置由现有文件监听器应用，需要重启的变更仍由运维处理。

## 多中心和故障处理

- 所有参与者配置同一集群名和相同顺序的 3 或 5 个 `[[centers]]`，每个中心含自身。每个身份只运行一个实例。不要复制持有同一私钥的活动虚拟机。成员列表与密钥固定，变更成员需要停止旧集群并统一部署。两个中心无法同时满足失联后自动接管和多数票约束。
- 在每个中心分别配置 `[[publish]]` 和相同的分节点公钥。用现有部署工具将同一版本、逐字节相同的快照放到各中心。也可以按下节启用复制。先部署备用中心再更新主中心可以缩短变更窗口。若主中心与多数票的摘要不匹配，分节点暂停安装。
- 连接使用双向 TLS 和专属 ALPN `tau-config/1`。CA 校验之外，使用证书公钥绑定中心和分节点。中心按认证结果选择文件，分节点不能提交路径或代领其他节点的文件。
- 多中心启动后先等待完整的 6 秒投票租期，期间仍发送心跳。每轮结束 500 毫秒后再发起一轮。顺序决定初选优先级。每个投票者同时只认可一个节点及其进程随机标识。主中心从发起投票前开始计时，获得含自身在内的多数票后最多持有 4 秒授权。正常续租时，恢复的高优先级节点不会抢占。单中心没有选举等待。
- 分节点并行询问各中心，要求 2 秒内拿到一致的多数票和主中心响应。备用中心只确认剩余有效期超过 2 秒的票。少数派不能单独更新分节点。遇到 `no active center with matching majority`，检查中心日志、节点公钥、成员顺序、快照内容、证书名称和网络延迟。
- 该模型适用于固定成员、可信中心和稳定单调时钟。未覆盖恶意中心、虚拟机回滚或时钟长时间停顿。跨机部署前应演练断网、证书轮换和重启。

## 复制、分批与回执

每个中心在各自的 `[[publish]]` 条目中指定相同的分节点公钥、批次和复制方式。每个条目使用独立的本地文件名。以下示例要求 west 的网关先接受新版本，然后才允许 east 取同版本的配置。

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

- `replicate` 默认关闭。打开后只需在当前主中心写入源文件。备用中心从自己投票支持的主中心拉取，每块最多 64 KiB。有后续块时复制循环间隔降至 100 毫秒，空闲时仍为 350 毫秒。恢复时双方核对已有前缀和目标摘要，变化时从头传输。新主可以从存活的中心恢复更高版本的完整副本。运维输入文件永远不会被远端覆盖。不要把尚未批准的高版本放在备用中心的源路径上，它接管时会读取本地输入。
- `.partial` 是断点文件，`.replica` 是校验过的副本，`.receipt` 保存分节点确认过的摘要和版本。均追加在 source 文件名之后。目录只能由管理员和服务写入。避免多进程共用路径。复制与发布分开，逐节点仍须主中心和多数票的摘要一致。同版本不得更改内容，纠错使用更高版本。无主或失去多数时分节点保留当前配置。
- `batch` 默认 0。使用统一的发布版本号，每批等待所有更小批次的当前快照达到本次版本且已确认应用。没有变更的节点也要推进首行版本号。回执按配置文件原始字节的 SHA-256 匹配。每次发布前在所有中心对齐发版策略，保持各分节点持续运行 `watch`。
- 在中心运行 `tauedge cluster status -c center.toml`，每行一个 JSON 对象。分节点安装后向所有中心报告 `installed`，失败会在下次同步补报。网关成功建立监听或热更新后复核当前文件与生效配置，写入 `<output>.applied`，下次同步报告 `applied`。回执表示历史上成功应用过，当前健康度要另行检查。需要重启时批次暂停，重启网关后继续。独立 PORT、WAVE 的本机交付仍只确认校验和写入。
- 分节点换钥时先在各中心对应条目添加 `alternate_certificate = "west-new.pem"` 并重启，切换分节点证书和密钥后再统一替换主公钥并移除备用项。中心成员换钥按下文操作。保留相同公钥的证书续期只需确保证书链、用途与名称有效。升级建议先中心后分节点，全部升级后再启用复制和批次。

## 中心滚动换钥

所有中心和分节点都要先升级到支持此配置的版本。保持集群名、中心顺序、ID 和成员数不变。身份仍由 CA、名称、显式登记的公钥和 mTLS 校验。每次只重启一个中心，确认重新加入且副本追平再继续。单中心切换期间仍会短暂停服。

1. 在各节点运行 `tauedge cluster members -c center.toml`，分节点用自己的配置。对照每行的 `id`、`primary`、`alternate` 和 `membership_pin`，保存待轮换成员最初的 `membership_pin`。这些值是公钥指纹，不包含私钥。
2. 在所有中心和分节点的对应 `[[centers]]` 下保留原 `certificate`，新增 `alternate_certificate = "a-next.pem"`，只分发新叶证书。逐个重启中心和 watch 进程以载入双公钥。确认所有节点已接受新公钥。
3. 仅在被轮换中心将顶层 `certificate` 和 `key` 切换到新证书和私钥。重启，确认分节点仍能同步。对比各中心 `cluster status` 的版本和摘要。
4. 在每个节点对应的 `[[centers]]` 下把 `certificate` 换成新证书，删除 `alternate_certificate`，同时写入步骤 1 的 `membership_pin`。逐个重启。此后始终保留这个 64 位小写十六进制值，包括再次换钥时。

`membership_pin` 只用来保持投票成员摘要稳定。默认取主证书的 SPKI SHA-256。显式指定后，旧密钥不会因这个字段获得认证资格。误改它会把节点分到另一个投票集合。不要用它调整成员关系。

在分节点上执行 `tauedge cluster status -c branch.toml` 可离线核对输出文件版本、摘要、是否安装和是否有匹配的应用回执。状态不会发起选举或写文件。它不能证明当前进程存活。查询期间若发布者替换了已打开的文件，或持有短时互斥锁，命令会重新读取快照和回执，全部读取成功后再输出。最多重试 10 次，累计退避 319 ms。持续占用、硬链接数大于一的文件及非普通文件仍然报错。应用回执与当前摘要不一致时，分节点返回 `applied = false`。写入和在线选举不增加等待。故障测试见[验收记录](QUALIFICATION.md#分段长测记录)。

## 跨节点传输

| 路径 | 配置 | 外层认证 |
| --- | --- | --- |
| 直接连接 | 省略 `[via]` | 中心与分节点互认证书 |
| Linux WireGuard 或 IPsec | `wireguard` 或 `ipsec` | 内核管理的 WireGuard 或 XFRM 接口 |
| AnyTLS | `anytls` | 服务器证书与密码 |
| VLESS | `vless` | TLS 证书或 REALITY 公钥、用户 UUID，可选 Vision |
| Hysteria 2 | `hysteria2` | QUIC 上的 TLS 证书与密码 |

所有路径都保留内层双向 TLS。这里的配置只影响本进程的出站连接。中心可为心跳选择传输，分节点也可各自选择传输。接收端仍然使用同一套 mTLS 监听，旧 Python Mesh 的对象与流转发沿用原配置。

### Linux VPN 接口

```toml
[via]
type = "wireguard"
bind_interface = "wg0"
```

IPsec 使用 `type = "ipsec"` 和已配置的 XFRM 接口。默认构建即可使用。由系统维护握手、密钥和路由。每个中心的 `host` 填隧道内 IP，`server_name` 仍填证书名称。检查配置时可离线，实际连接校验接口类型并绑定，接口缺失或不匹配时拒绝更新。不要把 TIDE 的 VPN 数据包原语当作字节流直接传给 TLS。

### TIDE 中继

默认通过 TCP 直接建立 mTLS。用 `--tide=y` 构建后，可为发起连接的一端增加以下配置。中继必须能够到达各中心的 `host` 和 `port`。外层验证中继的 TLS 证书，内层仍校验集群身份，中继失败不会回退直连。

```toml
[via]
type = "vless"
host = "relay.example.net"
port = 443
server_name = "relay.example.net"
ca = "relay-ca.pem"
secret_file = "relay.uuid"
```

凭据文件只放一行，限制读取权限。`anytls` 和 `hysteria2` 填密码，`vless` 填 UUID。Hysteria 2 使用固定 UDP 端口，网关出站可额外设置 `up_mbps` 和 `down_mbps`。当前不接受跳端口、Realm 或混淆设置。

从开发配方 `0.1.0-dev.7` 起，网关的 Hysteria 2 出站在未协商固定上传速率时默认用 CUBIC，可以在 `[[outbound]]` 设置 `congestion_control = "bbr"` 切回 BBR。显式带宽协商成功后仍使用 Brutal。对端明确回复 `auto` 时保留 BBR。独立 TIDE 客户端的默认值不变。

网关的 Hysteria 2 `[[outbound]]` 可设置 `quic_connections = 1` 至 `4`，限制每个 I/O 上下文的并行 QUIC 连接数。默认按活跃 TCP 流分配，最多四条。多连接模式下，UDP 会话使用第一条连接，存续期间新 TCP 流分配给其余连接，已有流保持原路径。最后一个 UDP 会话释放后，第一条连接重新参与 TCP 分配。设置非零带宽或使用 detour 时仅用一条，不能显式指定更大的值。受限链路建议先设为 1，再用[链路压测](benchmarks/gateway-m37.md)比较。该配置不适用于中心连接。

VLESS 可增加 `flow = "xtls-rprx-vision"`。使用 REALITY 时，在 `[via]` 里移除 `ca`，填写对端 `public_key` 和 `short_id`。普通网关的同名字段放在 `[outbound.tls.reality]`，`flow` 放在 `[[outbound]]`。使用真实的服务端公钥，保留内层集群 CA。

普通网关示例见 [VLESS](../examples/gateway-vless.toml)、[AnyTLS](../examples/gateway-anytls.toml) 和 [Hysteria 2](../examples/gateway-hysteria2.toml)。服务端另行部署。

[进程联测](../scripts/e2e_cluster.py)覆盖临时 CA、冒名节点、主备切换、原主恢复、少数派、摘要冲突、错误更新和实际回源切换。Python 只用于这里的测试编排。
