# 部署和运维配置集群

[English](CLUSTER.md) · [文档目录](README.zh-CN.md) · [本机试用](tutorial/cluster.zh-CN.md) · [字段、状态与排错](reference/cluster.zh-CN.md)

本页按操作顺序介绍怎样搭建配置中心、发布变更、分批上线和换钥。字段默认值、`status` 输出、选举时序和报错含义统一放在[技术参考](reference/cluster.zh-CN.md)。

[单中心](#搭建单中心) · [发布变更](#发布一次变更) · [多中心](#扩展到多中心) · [分批上线](#复制与分批上线) · [换钥](#滚动换钥) · [VPN 与中继](#经-vpn-或中继连接中心)

![分节点与中心核对版本，网关应用后由同步代理发送回执](diagrams/cluster.zh-CN.svg)

默认构建的 `tauedge` 就能承担全部角色。中心运行 `cluster serve`。分节点运行 `cluster watch` 和 `run` 两个独立进程，只需主动向外连接。这里下发的是 tauEDGE 网关配置，tauPORT 和 tauWAVE 仍各自管理自己的文件。

## 搭建单中心

以下示例在本机回环上运行，中心为 `a`，分节点为 `west`。

**1. 准备证书。** 每个身份单独用一把密钥，私钥只放在所属节点。中心证书 `a.pem` 的 DNS 名为 `localhost`，支持服务端和客户端认证。分节点证书 `west.pem` 支持客户端认证。将 `ca.pem`、`a.pem` 和 `west.pem` 放在各自集群配置旁。

**2. 在中心写 `center.toml`。**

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

**3. 在中心写 `west.snapshot`。** 这是交给 `west` 的完整网关 TOML，首行依次写集群、节点和版本号。里面的回环地址指向分节点本机。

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

**4. 在分节点写 `branch.toml`。** 在它旁边预建 `managed/` 目录，只允许服务用户写入，不要放 `conf.d` 配置片段。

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

**5. 启动中心。**

```sh
tauedge cluster check -c center.toml
tauedge cluster serve -c center.toml
```

**6. 在分节点首次同步，创建托管文件。**

```sh
tauedge cluster check -c branch.toml
tauedge cluster sync -c branch.toml
```

**7. 在分节点分别常驻运行同步代理和网关。**

```sh
tauedge cluster watch -c branch.toml
```

```sh
tauedge run -c managed/west.managed.toml
```

跨机器部署时，调整中心的 `bind`，以及各端 `[[centers]]` 里的 `host` 和 `server_name`。中心能设置分节点的监听、路由和文件引用，只应交给有对应权限的运维人员管理。

## 发布一次变更

下面把 `west` 的新连接从 8080 切到 8081。

1. 在分节点上确认 8081 的服务能直接响应。
2. 把完整快照复制到源文件同目录的临时文件。首行改成 `# tauedge demo west 2`，`target` 改成 `"127.0.0.1:8081"`，保留原来的 `listen`。写完后原子替换 `west.snapshot`。中心无需重启。
3. 在两端查看状态，等版本都为 2、摘要一致且 `applied` 为 `true`。

   ```sh
   tauedge cluster status -c branch.toml
   tauedge cluster status -c center.toml
   ```

4. 向 18080 发起一次**新连接**，确认回复来自 8081。已有会话可能仍连着 8080。

`installed` 只表示文件已写入，`applied` 表示网关接受过这份配置，两者都不能代替第 4 步的业务检查。`applied` 迟迟不变时，先看网关日志里有没有 `restart required`，再查[排错表](reference/cluster.zh-CN.md#排错)。

**回滚也要用更高的版本号。** 把旧内容重新发布为版本 3。保留分节点的托管文件，删除它会丢失本地版本记录。

## 扩展到多中心

中心数量只能是 1、3 或 5。两个中心无法在一方失联后仍取得多数票。

- 所有参与者按同一顺序列出相同的 `[[centers]]`，中心也要列出自身。
- 每个身份只运行一个实例。不要复制持有同一私钥的活动虚拟机。
- 在每个中心配置相同的 `[[publish]]` 身份、批次和复制方式。
- 未启用复制时，用现有部署工具把逐字节相同的快照放到各中心。先更新备用中心，再更新主中心，可以缩短变更窗口。

失去多数派时，分节点继续使用当前配置，不会安装新版本。增减中心或调整顺序需要停止整个集群，统一部署后再启动。

跨机部署前，演练一次断网、证书轮换和中心重启。升级程序时先升级中心，再升级分节点，全部完成后才启用复制和批次。

## 复制与分批上线

启用复制后，只需在**当前主中心**放置快照，其余中心会自动拉取。下例让 `west` 先接受新版本，再轮到 `east`。在所有中心使用同样的 `[[publish]]`，并为 `east` 准备独立的身份和快照。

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

1. 为本次发布选一个统一的版本号。没有改动的分节点也要推进首行版本，否则后面的批次会一直等待。
2. 在主中心原子替换各个快照。中心日志中的 `active a` 表示 `a` 开始担任主中心。
3. 在中心运行 `tauedge cluster status -c center.toml`。`west` 的当前快照确认应用后，`east` 才能取得同一版本。
4. 每批都做一次业务检查，再放行下一批。需要重启网关的变更会让批次停下，重启后继续。

不要把未经批准的高版本放在备用中心的源路径上，它接管后会读取本地文件。让各分节点持续运行 `watch`，恢复的中心才能补收回执。复制和批次的具体判定见[技术参考](reference/cluster.zh-CN.md#复制与分批规则)。

## 滚动换钥

### 中心

保持集群名、中心顺序、ID 和数量不变。每次只重启一个中心，确认它重新加入且副本追平后再继续。单中心重启期间，配置服务会短暂中断。

1. 在每个节点对自己的集群配置运行 `tauedge cluster members`，核对输出一致。保存待换钥中心的 `membership_pin`。
2. 在所有中心和分节点上，给该中心的 `[[centers]]` 条目增加 `alternate_certificate = "a-next.pem"`。只分发新的公开叶证书。逐个重启中心，再重启 `watch`。
3. 在被换钥的中心把顶层 `certificate` 和 `key` 切换到新身份并重启。确认分节点仍能同步，各中心 `status` 的版本和摘要一致。
4. 在所有节点把该条目的 `certificate` 换成新证书，删除 `alternate_certificate`，把 `membership_pin` 设为第 1 步保存的值。逐个重启。

以后再次换钥也要保留这个 `membership_pin`。改错它会把节点分到另一个投票集合。

### 分节点

1. 在各中心对应的 `[[publish]]` 条目增加 `alternate_certificate = "west-next.pem"` 并逐个重启。
2. 切换分节点的 `certificate` 和 `key`，重启 `watch`，确认能同步。
3. 尽快在所有中心把新证书设为 `certificate` 并移除备用项。中心之间复制时只核对主公钥。

只续期证书、不更换密钥时，无需以上步骤。确认新证书的信任链、用途和名称有效即可。

## 经 VPN 或中继连接中心

默认直接通过 TCP 建立双向 TLS。网络不能直达时，在发起连接的一端增加 `[via]`。它只影响本进程连接中心的路径，不影响网关业务流量。中心之间的双向 TLS 始终保留，外层失败时不会回退直连。

**已有 Linux WireGuard 接口。** 默认构建即可使用。各中心的 `host` 填隧道内 IP，`server_name` 仍填证书名称。IPsec 改用 `type = "ipsec"` 和已有的 XFRM 接口。

```toml
[via]
type = "wireguard"
bind_interface = "wg0"
```

**代理中继。** 需要[用 `--tide=y` 构建](COMPONENTS.md#部署组合)，中继必须能到达各中心的 `host` 和 `port`。`type` 可选 `anytls`、`vless` 或 `hysteria2`。凭据文件只放一行，限制读取权限。

```toml
[via]
type = "vless"
host = "relay.example.net"
port = 443
server_name = "relay.example.net"
ca = "relay-ca.pem"
secret_file = "relay.uuid"
```

使用 REALITY 时移除 `[via]` 里的 `ca`，填写对端的 `public_key` 和 `short_id`。顶层的集群 `ca` 仍要保留。各字段的约束见 [`[via]` 参考](reference/cluster.zh-CN.md#via)。
