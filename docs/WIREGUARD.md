# 用 WireGuard 连接同一账号下的设备

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**WireGuard devices**　WAVE authenticates devices and manages address leases. EDGE can forward encrypted UDP to WAVE. To allow access to a LAN or egress through the node, grant the required routes explicitly.

[Keys](#准备密钥) · [Node configuration](#配置节点) · [Rotate keys](#轮换密钥) · [Address assignment](#自动分配地址) · [Leases](#离线维护地址租约) · [LAN access](#通过设备访问授权的局域网) · [Egress device](#按目标网段选择出口设备) · [Client checks](#配置设备并验证) · [Kernel peers](#linux-内核对端验收) · [Node egress](#由节点出网或接入代理链)

独立的 `tauwave` 可以作为 WireGuard UDP 响应端，在内存中把已认证的 IP 包转发给同一账号的另一台设备。节点可以按账号自动分配双栈地址，也可以将指定的局域网网段交给某台设备转发。节点无需创建系统 TUN 设备或修改主机路由，可以指定同账号设备转发选定网段，也可以按设备授权节点提供用户态 TCP、UDP 出口和代理分流。如需由 tauEDGE 提供公网入口，可将 UDP 转发到 WAVE 的监听地址。两者在同一台主机上时，请使用不同的监听地址或端口。

## 准备密钥

节点和每台客户端各自生成一对密钥，互相交换公钥。`tauwave generate wireguard-keypair` 输出两行，分别以 `PrivateKey:` 和 `PublicKey:` 开头。以下 POSIX 命令在新的配置目录中将节点密钥分开写入文件，避免把私钥打印到终端。

```sh
umask 077
mkdir keys && tauwave generate wireguard-keypair | awk '
  $1 == "PrivateKey:" { print $2 > "keys/server" }
  $1 == "PublicKey:"  { print $2 > "keys/server.pub" }
'
cat keys/server.pub
```

密钥文件只放 32 字节密钥的标准 Base64 值，含末尾的 `=`，可有一个换行。不要写入字段名、引号或额外空格。私钥仅保留在生成它的设备上。可选的预共享密钥需在对应的两端一致，建议各设备单独生成并安全分发。客户端也可用 [WireGuard 官方工具](https://www.wireguard.com/quickstart/) 生成密钥。

## 配置节点

将以下示例保存为 `node.toml`，替换两个设备公钥。示例默认监听 IPv4 和 IPv6 的 UDP 51820，在 [wireguard] 中设置 `dual_stack = false` 可只监听配置的地址族，按需限制监听地址和防火墙放行范围。

```toml
[node]
id = "home-edge"
services = ["vpn", "vnet"]

[vnet]
ipv4_pool = "10.23.0.0/16"
ipv6_pool = "fd23::/48"

[wireguard]
listen = "0.0.0.0:51820/udp"
private_key_file = "keys/server"
mtu = 1420

[[wireguard.peers]]
public_key = "<手机公钥>"
# preshared_key_file = "keys/phone.psk"
account_id = "home"
device_id = "phone"
address = ["10.23.0.1", "fd23::1"]
allow = ["laptop"]

[[wireguard.peers]]
public_key = "<电脑公钥>"
account_id = "home"
device_id = "laptop"
address = ["10.23.0.2", "fd23::2"]
allow = ["phone"]
```

```sh
tauwave check -c node.toml
tauwave run -c node.toml
```

启动时查找 `WireGuard listening` 日志。监听地址必须用数字 IP，端口为 0 时系统会临时分配端口。声明 `node.services` 时须同时包含 `vpn` 和 `vnet`。`[wireguard]` 和所有 `[[wireguard.peers]]` 放在同一个文件，私钥和预共享密钥路径相对该文件解析。

- `mtu` 限制内层 IP 包的字节数，默认 1420，范围 1280 至 65475。出站填充也受此上限约束。节点会丢弃超长包，请按实际外层路径调整节点与两端设备的 MTU。
- 每个节点可配置 1 至 256 个设备。设备公钥全局唯一且不得与节点自身公钥相同。同一账号内设备 ID 和地址均须唯一，不同账号可以使用相同的设备 ID 和 IP。
- 每个设备至少一个单播地址，IPv4 和 IPv6 各最多一个。手动配置 `address` 时填写裸 IP，不带前缀。全部手动分配时可省略 `[vnet]`，存在时每种使用的地址族都须配置对应地址池。
- `allow` 按发送方限制目标设备 ID。省略时只允许同账号其他设备的直连地址之间通信，空列表禁止发往任何设备。双向通信需要两个方向都获准。代理服务的路由、限速和用量统计不参与此转发。

## 轮换密钥

服务端私钥、设备公钥和预共享密钥可以热更新。监听地址、MTU、设备清单及顺序、账号与设备 ID、地址池、路由和授权规则均须保持不变。变更这些配置需要重启。

1. 先准备新密钥并安排对应客户端同步更新。替换密钥文件时使用同目录临时文件和原子改名，保持文件权限。服务端私钥更换后，所有客户端都需要更新节点公钥。
2. 重新加载配置。同路径替换文件时主动发送 SIGHUP，或使用[本机管理接口](MANAGEMENT.md)的重载请求。节点先校验整组密钥。任何文件错误或公钥冲突都会拒绝整次更新，原有会话继续使用已生效的密钥。
3. 确认日志中出现 `configuration applied`。密钥实际变化时，`WireGuard keys rotated` 会报告重置的设备数。节点保留原 UDP 端口和未变化设备的会话、端点与回放窗。轮换预共享密钥或设备公钥后，该设备需重新握手。轮换服务端私钥后，所有设备均需重新握手。节点不会自动将新凭据分发给客户端。

## 自动分配地址

以手机和电脑为例，把需要自动分配的设备的 `address` 行替换为 `auto_address = true`，保持账号和设备 ID 不变。在上面的 `[vnet]` 中可以显式指定每个账号的前缀长度。

```toml
[vnet]
ipv4_pool = "100.64.0.0/16"
per_account_prefix = 24
ipv6_pool = "fd23::/48"
per_account_ipv6_prefix = 64
```

启用自动分配时至少需要一个池。IPv4 池可位于 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` 或 `100.64.0.0/10`，IPv6 池可位于 `fd00::/8`。用网络地址加前缀长度表示池，主机位必须为零。每账号前缀长度默认分别为 24 和 64，范围分别为 8 至 30、8 至 126，且不能短于池的前缀。每台自动分配的设备从每个已配置的池取得一个地址。分配会跳过全零主机号和 IPv4 广播地址。账号前缀或主机地址耗尽时，配置检查失败。

WAVE 可以在启动前导出实际分配结果。

```sh
tauwave check -c node.toml --addresses
```

标准输出为按配置顺序排列的 JSON 数组。每项含 `account_id`、`device_id`、`address`、`subnets`，不含密钥。将分配结果写入客户端的 `Address` 和对方的 `AllowedIPs`。节点不会通过 WireGuard 握手给客户端下发地址。

账号 ID 决定自动分配的账号前缀，设备 ID 决定该前缀内的起始地址。各账号的自动分配前缀互不重复，首次分配时会跳过同账号的手动地址。冲突按 ID 排序后依次查找空位。单纯调整配置顺序、重启或轮换密钥不会改变结果。默认不保存租约，增删账号或设备后，冲突可能使已有设备的地址变化。需要指定固定地址时使用 `address`，需要保留自动分配结果时启用下方的租约清单。

## 离线维护地址租约

在已有的 `[vnet]` 表中加入 `lease_file = "state/wg-leases.json"`。路径相对声明该表的 TOML 文件解析。至少一台 WireGuard 设备需要设置 `auto_address = true`。手动地址仍由 TOML 指定。租约清单只保存自动分配结果。

**首次启用**时先停止节点，保持设备清单和地址池不变。以下命令会按当前分配规则生成清单。核对客户端地址后再启动。

```sh
tauwave leases -c node.toml --init
tauwave check -c node.toml --addresses
tauwave run -c node.toml
```

**增删设备**时先停机并备份配置和租约清单，再编辑设备配置，执行以下命令。

```sh
tauwave leases -c node.toml
tauwave check -c node.toml --addresses
```

确认地址和授权后重新启动节点。刷新会先保留仍在使用的账号前缀和设备地址，再为新设备分配空位。身份由 `account_id` 和 `device_id` 共同确定。删除后成功刷新会释放该设备的租约，之后用同一 ID 重新加入也可能取得不同地址。向新设备分配已释放地址前，请移除旧客户端上的路由和授权。

- `--init` 拒绝覆盖现有文件。普通刷新要求已有清单，拒绝损坏的清单、不同的节点 ID、不同的地址池或账号前缀长度。新配置的密钥或授权无效、地址耗尽、手动地址占用仍有效的租约时，原清单保留。迁移地址池时应另选新路径初始化，重新核对所有客户端地址。
- `run`、`check` 和重载只读清单。配置与清单中的自动设备集合必须完全一致。节点运行期间持有共享文件锁，允许检查和密钥轮换，拒绝离线刷新。重载发现实际地址变化时会拒绝整个更新，继续使用原交换表和密钥。仅轮换密钥无需刷新租约。
- `leases --init` 和离线刷新会在清单旁创建或复用空文件 `<lease_file>.lock`。刷新持有独占锁直到清单原子替换结束。失败也可能留下空锁文件，进程退出会释放锁。清单和锁文件均需专用，运行中不要删除或替换。旧备份只有清单也能只读加载，首次离线刷新时再补建锁文件。
- 清单是最多 1 MiB 的 JSON，包含节点、账号、设备、地址和池参数，不含密钥。SHA-256 用于检查文件完整性。请限制目录权限，使用支持文件锁和原子替换的本机文件系统，POSIX 首次发布还需要同目录硬链接。清单本身不能是符号链接或多重硬链接。不要在运行中手动改写、移动或删除文件。若文件丢失或损坏，请先停机并恢复与配置匹配的可信备份，重新初始化可能改变地址。

## 通过设备访问授权的局域网

沿用手动地址示例，若电脑负责转发到它背后的两个网段，在电脑的 `[[wireguard.peers]]` 中加入以下一行。

```toml
subnets = ["192.168.45.0/24", "fd42:45::/64"]
```

手机端将这两个前缀加入节点的 `AllowedIPs`。电脑端需能转发两个方向的流量，并为局域网配置返回手机虚拟地址的路径。检查电脑的防火墙后再开放访问。节点只把数据包交给已授权的电脑，不会修改电脑的路由或开启其系统转发功能。

- 每台设备最多 32 个网段，须在上述私有或共享地址范围内，使用网络 CIDR，且设备本身有对应地址族的虚拟 IP。禁止默认路由、主机路由和带主机位的前缀。
- 只要源或目标属于子网，发送设备的 `allow` 就必须显式包含接收设备 ID。上例的手机和电脑已经互相授权。给电脑增加子网前，请复核其他已允许向电脑发送数据的设备。
- 节点在发送方账号内独立匹配源和目标。直接设备地址优先，其次查找最长匹配前缀。相同账号不得重复声明同一个网段。更具体的网段只归其声明者，较宽网段的设备无法冒用该网段内的源地址。权限不足时丢包，不尝试较宽的网段。

## 按目标网段选择出口设备

下面两行放在手机的 `[[wireguard.peers]]` 中。假设电脑的 `device_id` 为 `laptop`，手机与电脑的 `allow` 已显式列出对方。示例使用文档地址，只用于说明配置。

```toml
exit_via = "laptop"
exit_routes = ["192.0.2.0/25", "2001:db8::8/128"]
```

- 每个客户端可指定一台同账号的出口设备和 1 至 32 条互不重叠的 CIDR。每个前缀的地址族必须在两台设备上都有虚拟地址。拒绝默认路由、与同账号虚拟 IP 重叠的前缀和带主机位的网络地址。IPv4 排除私网、共享地址、回环、链路本地、组播及保留高段。IPv6 仅接受 `2000::/3` 内的前缀。
- 只有源地址是客户端自身虚拟 IP 的包才能使用此出口。返回方向仅接受指定出口发送、源地址在授权网段内、目标为该客户端自身虚拟 IP 的包。不能借此转发到另一台设备或客户端背后的 LAN。
- **信任范围**。此处按地址匹配，不维护连接状态。出口设备能用所列地址主动向该客户端发包。只授权可信设备和确有需要的网段。客户端的 WireGuard 路由配置也需包含这些网段。后续转发、NAT 或回程路由由出口设备负责。
- `check --addresses` 显示 `exit_via` 和 `exit_routes`。修改需重启服务。未配置时没有隐式出口。

## 配置设备并验证

以下为手机端示例。填入手机自己的私钥、节点公钥和可达的节点地址。电脑端使用自己的私钥，将 `Address` 和 `AllowedIPs` 两行的地址互换，节点公钥和端点保持相同。

```ini
[Interface]
PrivateKey = <手机私钥>
Address = 10.23.0.1/32, fd23::1/128

[Peer]
PublicKey = <节点公钥>
Endpoint = edge.example.org:51820
AllowedIPs = 10.23.0.2/32, fd23::2/128
PersistentKeepalive = 25
```

若启用手机的预共享密钥，在手机的 `[Peer]` 中加上 `PresharedKey = <对应密钥值>`。两台设备都需主动连接节点。节点在收到认证通过的数据包或保活包后才记录设备端点，目标尚未上线时不缓存报文。示例使用 [25 秒保活间隔](https://www.wireguard.com/quickstart/#nat-and-firewall-traversal-persistence) 维持 NAT 映射。

两端建立握手后，从电脑向 `10.23.0.1` 或 `fd23::1` 发送 ping。若设备防火墙禁止 ICMP，可改用设备上已开启的应用服务验证。排查时先检查端口、双方公钥和预共享密钥，再检查 `AllowedIPs`、账号和双向 `allow`。节点丢弃伪造源地址、分片、含 IPv4 选项或常见 IPv6 扩展头的包。

开发者可在 POSIX 环境中运行 [wireguard-go 互通测试](../scripts/wireguard-interop/wireguard_test.go)。它使用临时节点、回环 UDP 和内存 TUN，另有[密钥轮换](../scripts/wireguard-interop/reload_test.go)和[租约维护](../scripts/wireguard-interop/leases_test.go)用例。整套测试验证显式地址、自动分配结果、设备增删后保留地址、双栈子网转发、握手、MTU 边界、源地址校验与跨账号隔离、旧会话撤销与无效更新回退。测试使用的环境变量仍名为 `TAUEDGE_BIN`，请将它设为独立构建的 `tauwave` 绝对路径。

```sh
cd scripts/wireguard-interop
TAUEDGE_BIN=/absolute/path/to/tauwave go test -mod=readonly -count=1 -timeout 50s -v .
```

## Linux 内核对端验收

[内核互通脚本](../scripts/e2e_wireguard_kernel.py)需要 Linux 内核 WireGuard、IPv6、Python 3.12 或更高版本，以及 `iproute2`、`wireguard-tools`、`iputils-ping` 和 `util-linux`。请在允许创建网络命名空间的隔离测试机上使用可信的 WAVE 构建，在仓库根目录执行。

```sh
sudo /usr/bin/python3 -I scripts/e2e_wireguard_kernel.py /absolute/path/to/tauwave
```

脚本先创建只有回环接口的临时网络命名空间，再启动节点并创建两个内核 WireGuard 接口。两个接口分别移入单独的客户端空间，外层 UDP 留在最初的测试空间内。脚本只在客户端空间添加到对方的 IPv4 和 IPv6 主机路由，无需外网、系统转发或宿主机路由变更。

每次运行生成临时密钥和独立的设备 PSK。两端完成握手后，分别向对端发送小包和恰好达到 1420 字节内层 MTU 的双栈 ICMP 包。脚本会检查节点能否正常停机，退出时释放命名空间和临时目录。测试限时 60 秒，缺少内核支持或权限会报错。脚本也会验证单台设备经节点访问测试网络的 IPv4、IPv6 TCP 和 UDP 服务，另一台未授权设备无法出网。代理不可用时，命中该出站的 IPv4 和 IPv6 UDP 数据报均不得直连目的地。

## 由节点出网或接入代理链

[wireguard-go 用例](../scripts/wireguard-interop/egress_test.go)通过本地 SOCKS5 中继核对 UDP 回程、密钥轮换、持久化用量与超额拒绝。

在需要上网的 `[[wireguard.peers]]` 内加入以下配置。只给有授权的设备配置出口。客户端也要把需要经过隧道的目标放入 `AllowedIPs`，并保留可达外层端点的路径。

```toml
egress_tag = "phone-exit"
node_routes = ["0.0.0.0/0", "::/0"]
```

不配置出站时，节点用自身地址发起 TCP 和 UDP 连接，实现用户态源地址转换。每台设备独立使用内存协议栈，无需修改主机路由或防火墙。该模式不提供内核 NAT、ICMP 出网、分片或任意 IP 协议转发。

如需分流，在显式的 `node.services` 列表加入 `"proxy"`，再增加下列配置。示例将指定网段的 TCP 交给本地 SOCKS5 代理，其余获准流量直连。代理出站还可以通过 `detour` 接入已有出站链。

```toml
[[outbound]]
tag = "internet"
type = "direct"

[[outbound]]
tag = "upstream"
type = "socks"
server = "127.0.0.1:1080"

[route]
final = "internet"

[[route.rules]]
inbound = ["phone-exit"]
network = ["tcp"]
ip_cidr = ["192.0.2.0/24"]
outbound = "upstream"
```

- `egress_tag` 与所有入站和其他设备出口标签互斥，必须同时配置 1 至 32 个互不重叠的 `node_routes`。每条路由都需要对应地址族的设备地址。单栈设备只写一个地址族。可用具体外部 CIDR 进一步限定。也可[显式授权私网前缀](NETWORKS.md)，让节点按账号和目标网段选择上游。更改授权需重启。
- 只允许设备自身虚拟 IP 发起的 TCP、UDP。默认路由也排除上文列出的私网和特殊用途范围。设备直连、子网和指定设备出口优先，拒绝的内部流量不会转为主机出站。公网地址可能指回节点自身或组织内部，请结合防火墙和路由拒绝规则限制目的地。
- 节点出口经会话管理器记录账号和设备，支持流量计量、封禁、并发与配额。每设备上限为 128 个 TCP 连接、128 个 UDP 源会话。轮换密钥会终止对应出口会话并丢弃旧队列。设备之间的直接交换仍独立运行。
