# 服务端分流与账号组网

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**Account networks**　Use WAVE for device authentication and routing. Choose temporary VNet addresses for short sessions or persistent WireGuard identities for stable addresses. Authorize cross-node access separately.

[Shared site](#同一节点发布网站与代理) · [VPN upstreams](#将-wireguard-和-ipsec-作为上游) · [Persistent addresses](#单入口持久组网) · [Temporary VNet](#临时组网) · [Direct peers](#设备直连) · [Across nodes](#跨节点互联)

`tauedge` 负责网站和 TCP/UDP 转发。`tauwave` 负责代理凭据、账号策略、VPN 和设备组网。两个程序可以在同一台主机运行，各自使用自己的配置和密钥。下表中的账号授权由 WAVE 执行。不同节点之间还需[单独授权](NODE_ACCESS.md)。

| 需求 | 客户端 | 服务端 |
| --- | --- | --- |
| 多台设备分别访问内网 | 原有代理客户端 | [账号路由表](../examples/account-routing.toml)，响应沿每条原会话返回 |
| 临时双向互访 | 每台机器运行 `tauwave vnet join` | `tauwave vnet serve` 为每条认证连接分配临时地址 |
| 稳定地址、指定服务和多张上游网 | 每台设备导入自己的 sing-box 订阅 | 单个 WireGuard 入口、持久设备凭据和分级路由 |

## 同一节点发布网站与代理

先准备一个监听 127.0.0.1:8080 的 HTTP 服务，再从仓库根目录分别启动 [WAVE](../examples/site-wave.toml) 与 [EDGE](../examples/site-and-gateway.toml)，每个进程使用一个终端。

```sh
tauwave run -c examples/site-wave.toml
tauedge run -c examples/site-and-gateway.toml
```

EDGE 在 TCP 18443 读取 TLS ClientHello 的 SNI。访问 `localhost` 时进入本机 HTTPS 反代，访问 `proxy.example.org` 时转到 WAVE 的 AnyTLS 入口。两个目标需用不同的可见 SNI 名称。示例只适合回环测试，部署时按域名替换证书和口令。WAVE 根据代理认证识别用户，前置连接的源地址不能代表账号。

[网站部署](WEB.zh-CN.md#与代理共用一个端口)说明了 HTTP/3 与 Hysteria 2 的端口安排。独立端口可分别交给 EDGE 和 WAVE。采用[共享 QUIC 入口](NODE_ACCESS.md#共享-quic-入口)时，WAVE 终止 QUIC，将普通网站请求交给本机 EDGE。WireGuard、IKEv2 与启用 Salamander 的 Hysteria 2 仍需独立的 UDP 入口。

## 将 WireGuard 和 IPsec 作为上游

[完整示例](../examples/vpn-upstreams.toml)将 team 账号的请求送入 private 表。去 10.77.1.0/24 走 wg0，去 10.77.2.0/24 走 ipsec0。其他目标拒绝。不同账号需要访问相同地址空间时，按账号分表，再指向不同接口。需要通过另一节点代理时，在下一级 WAVE 配置独立的 AnyTLS 等代理入口，在本级指定对应代理出站。下一级根据它验证过的凭据重新确定账号。共享一份下游凭据会合并身份。

1. Linux 上的 WAVE 和 EDGE 都可绑定现有系统接口。上面的 SOCKS 示例由 WAVE 处理。EDGE 可为 TCP 或 UDP 转发入口单独配置同类出站。宿主机创建 [WireGuard 接口](https://www.wireguard.com/netns/)和 [XFRM 接口](https://docs.strongswan.org/docs/latest/features/routeBasedVpn.html)，配置地址、AllowedIPs、SA、匹配的接口 ID、策略与路由。可用 `ip route get 10.77.1.2 oif wg0` 与 `ip route get 10.77.2.2 oif ipsec0` 检查选路。密钥和协商、换钥由外部工具管理。传统仅策略式 IPsec、VTI 和普通 TUN 都不能替代 XFRM 接口。
2. 替换示例凭据。执行 `tauwave check -c examples/vpn-upstreams.toml` 离线检查结构，再执行 `tauwave run -c examples/vpn-upstreams.toml`。启动时核对接口类型与 UP 状态。新建 TCP、UDP 套接字时绑定并核对接口，绑定失败不回落直连。需要允许进程绑定设备，使用 `routing_mark` 时还要有设置标记的权限。接口 UP 不能证明远端在线。对端故障由内核隧道和连接超时处理。
3. 使用数字目标，或显式配置节点 DNS。解析器按其自己的路由工作，需要把内网 DNS 服务器设为数字地址并将其 `detour` 指向对应的 VPN 出口。代理业务套接字的接口绑定不会自动覆盖 DNS。避免将直连放在同一个故障切换组中。带 VPN 出口的节点禁用绕过路由表的直接上游探测。

这里承载的是所选进程发起的 TCP 和 UDP 会话。若只需透传加密报文到远端 VPN 服务，直接用 UDP 转发即可。需要终止 WireGuard 或 IKEv2 时，在 WAVE 上配置相应的 VPN 服务。

## 单入口持久组网

按[注册说明](ENROLLMENT.md)准备独立目录、用户模板和服务器密钥，选择 [single.json](../examples/enrollment/single.json)。客户端只获得 10.77.0.x 一个地址。电脑和手机分别为 .11 和 .12，其他账号可复用这些地址。账号内的访问由已认证公钥区分设备。

```sh
umask 077
tauwave enroll init single.json
tauwave enroll peers single.json access > access.peers
```

在 WAVE 接入节点使用 `services = ["vpn", "vnet"]`、[WireGuard 监听和私钥配置](WIREGUARD.md)，附加导出的 peer 表。保留[上游示例](../examples/vpn-upstreams.toml)的 outbound 和 route 部分，去掉 SOCKS 入站，将 team 换成实际授权的账号。按需增加其他服务和账号。先用 `tauwave check` 检查节点配置，再启动节点和注册服务。`upstream_routes` 同时写入订阅的 AllowedIPs、分流规则和导出端的 `node_routes`。每个入口最多 32 个互不重叠的 RFC 1918 IPv4 /24，不能和接入网或其他入口重叠。没有授权私网的默认出口仍排除私网。

**明确指定拒绝出口。** 单独导出的 peer 表只授权目的网段，下一跳取决于节点路由。省略路由可能让节点经默认直连访问这些网段。不同账号的网段权限应在服务端收紧。更换下一跳只需调整服务端。改变网段时重新导出 peer、重启相关服务并刷新订阅，保留原状态库与接入地址。双网切换到单网需新库和重新注册。撤销旧设备需同步更新节点 peer 表。

## 临时组网

这是独立的实验性 TLS 协议，由 tauWAVE 提供，适用于桌面终端。只提供同账号的 IPv4 单播互访。设备不登记长期身份，地址不能用作长期授权依据。需要稳定地址、服务白名单或上游私网分流时用持久组网。

在服务端准备证书、私钥和每个账号独立的高熵令牌。示例用 `umask 077` 后执行 `openssl rand -hex 32 > alice.token`。通过受信渠道把该令牌交给这个账号的终端。令牌文件去除末尾换行后为 32 到 256 字节。账号内持有者彼此可达，请用终端防火墙限制可访问的服务。撤销共享令牌需要更换该账号的文件并重启服务端。

服务端执行 `tauwave vnet serve server.json`。路径相对于 JSON 文件。

```json
{
  "host": "0.0.0.0", "port": 9443, "subnet": "10.77.0.0/24",
  "certificate_file": "server.pem", "key_file": "server.key",
  "accounts": [{"id": "alice", "token_file": "alice.token", "capacity": 8}]
}
```

每台终端执行 `tauwave vnet join client.json`，需要创建 TUN 和路由的权限。用实际服务器 IP 与证书域名替换示例地址。使用系统信任根时可省略 `ca_file`。接入网不能覆盖服务器地址或本机已有网络。进程退出时释放设备。断线后需重新运行命令。

```json
{
  "host": "192.0.2.1", "port": 9443, "subnet": "10.77.0.0/24",
  "server_name": "net.example.org", "ca_file": "ca.pem", "token_file": "alice.token"
}
```

TLS 1.3 协商 ALPN `tau-vnet/1`，客户端对包含协议、子网和随机挑战的消息做 HMAC-SHA256。认证后按账号分配 .11 至 .254，每账号最多 244 个名额，单进程合计最多 256。客户端每 10 秒发送心跳。单帧读取限时 45 秒，每条连接独占 64 帧发送队列，满时丢包。只允许源地址与分配结果一致的无分片 IP 包，MTU 1400。断线或超时会销毁原队列，归还名额。此协议运行在 TCP 上，丢包时后续数据需等待重传。

## 设备直连

在 `vnet serve` 的 `accounts` 中添加固定设备。以下账号为两台设备保留 .20 与 .21，同时允许 4 个旧客户端使用 .11 至 .14。只用固定设备时可省略账号级的 `capacity` 和 `token_file`。设备令牌与账号令牌都必须独立，地址和设备名在账号内唯一。

```json
{
  "id": "alice", "direct": true, "gateway_metered": false,
  "capacity": 4, "token_file": "alice.token",
  "devices": [
    {"id":"phone", "host":20, "token_file":"phone.token", "revoked_file":"phone.revoked"},
    {"id":"pc", "host":21, "token_file":"pc.token", "revoked_file":"pc.revoked"}
  ]
}
```

客户端的 `vnet join` 配置改用自己的设备令牌文件，加入 `"direct": true`。服务端与客户端都默认关闭直连。旧客户端仍用 TLS 转发，使用设备令牌时也能取得原来的地址。设备令牌每次只允许一个在线会话。创建相应的 `revoked_file` 标记即可撤销，网关每秒检查并断开连接、通知对端删除旧公钥。移除标记可重新授权。轮换令牌需更新文件并重启服务端。

直连模式协商 `tau-vnet/2`，网关在 TLS 监听端口的同号 UDP 端口接收一次性随机挑战的回包。只接受与 TLS 来源地址一致的映射，只在同账号且有固定授权的双方之间交换地址和每次接入新生成的 WireGuard 公钥。设备之间通过内置 WireGuard 收发 IP 包，不需要安装独立客户端。直连建立前或连续 3 秒没有收到认证包时经网关转发，探测成功后恢复直连。授权 7 秒未更新即失效。探测、授权和撤销等控制帧不占用数据队列，经网关转发拥塞时只丢弃 IP 包，不会断开设备。TLS 会话断开时销毁所有对等路径，重新运行 join 取得相同地址。

连接结束时 `gateway_forwarded_bytes` 记录网关接收并送入目标队列的 IP 字节数。`peer_reported_bytes` 仅为端侧累计上报，不能用于强制扣费。需要强制计费时配置 `gateway_metered = true`，即使双方启用直连也不会下发候选或公钥。

## 跨节点互联

两个 `tauwave vnet serve` 可以把同一账号的部分固定设备连起来。下面先演示两端共用一个私有 IPv4 /24。每个节点仍独立认证自己的设备。举例来说，`alice` 的电脑接入 west，手机接入 east。两边允许互访后，电脑访问 `10.77.0.21` 即可到达手机，手机访问 `10.77.0.20` 即可到达电脑。两台设备继续用原来的 `vnet join` 配置，跨节点数据经两个服务端转发。无需在服务端创建 TUN。

在两台服务器上分别准备 TLS 证书和私钥。生成一份专用于这一对节点和这个账号的随机令牌，例如 `(umask 077 && openssl rand -hex 32 > west-east.token)`，通过受信渠道复制给另一台。设备各自使用独立的令牌。下列配置中的证书、地址和域名需要替换成实际值。路径相对于各自的 JSON 文件。

在 west 运行 `tauwave vnet serve west.json`。此端在已有的 TCP 监听端口接受 east 的连接。

```json
{
  "node_id": "west", "host": "0.0.0.0", "port": 9443, "subnet": "10.77.0.0/24",
  "certificate_file": "west.pem", "key_file": "west.key",
  "accounts": [{"id": "alice", "devices": [
    {"id": "pc", "host": 20, "token_file": "pc.token"}
  ]}],
  "links": [{
    "peer": "east", "account": "alice", "token_file": "west-east.token",
    "local_hosts": [20], "remote_hosts": [21]
  }]
}
```

在 east 运行 `tauwave vnet serve east.json`。此端主动连接 west，同时为本地设备提供接入。只要一端填写连接目标即可。主动端的 `host` 必须为子网外的数字 IP，`server_name` 必须匹配对端证书。省略 `ca_file` 时使用系统信任根。

```json
{
  "node_id": "east", "host": "0.0.0.0", "port": 9443, "subnet": "10.77.0.0/24",
  "certificate_file": "east.pem", "key_file": "east.key",
  "accounts": [{"id": "alice", "devices": [
    {"id": "phone", "host": 21, "token_file": "phone.token"}
  ]}],
  "links": [{
    "peer": "west", "account": "alice", "token_file": "west-east.token",
    "local_hosts": [21], "remote_hosts": [20],
    "host": "192.0.2.10", "port": 9443, "server_name": "west.example.org", "ca_file": "ca.pem"
  }]
}
```

- 未配置 `links` 时关闭互联。每进程最多 32 条，每个对端和账号组合最多一条。两端的节点标识必须不同。参与互联的节点和账号标识限 1 至 128 字节，禁止 ASCII 控制字符。
- 两端默认通过 TLS 1.3 的 `tau-vnet-link/1` 互联。主动端先验证服务端证书，双方再使用独立随机挑战和链接令牌做 HMAC-SHA256 认证。认证包含双方角色、节点标识、账号、子网和两侧主机列表。两端的列表必须互为镜像，顺序不限。设备、账号及其他链接的令牌不得复用。
- `local_hosts` 和 `remote_hosts` 分别填写固定设备地址的末段，取值 11 至 254。授权覆盖两个集合之间的全部组合，每包都核对源和目标。临时分配的设备不能加入互联。同账号的远端地址不能与本地设备、临时地址池或其他对端重叠。不同账号可以复用相同地址。
- 对端节点对其获授权的远端地址负责，能代表这些设备发送数据。节点可读取所转发的 IP 包。不要把不受信任的节点加入链接。只允许单跳，west 同时连接 east 和 north 时，east 无法经 west 到达 north。若需互访，在 east 和 north 单独授权。不会共享控制权限、设备密钥、默认出口或直连候选。
- 握手限时 8 秒。默认每端每 10 秒发送心跳，读取超时 45 秒。每条链接的发送队列上限 64 帧，拥塞或离线时丢包。主动端断线后按 1、2、4、8 秒重试，之后每 8 秒一次。旧队列不会复用。变更授权或轮换链接令牌需重启相应的 `vnet serve`。

### 按在线设备更新路由

在 west 和 east 对应的 `links[]` 项中分别设置 `"directory": true`，客户端无需改动。以下配置可替换上面 west 的链接项。east 也要开启目录，撤销标记则由两端各自配置。

```json
{
  "peer": "east", "account": "alice", "token_file": "west-east.token",
  "local_hosts": [20], "remote_hosts": [21],
  "directory": true, "revoked_file": "east-alice.revoked"
}
```

- 目录链接协商 `tau-vnet-link/2`，认证绑定协议版本。同一监听端口可以为其他账号保留旧协议。只有一端开启目录时握手失败，不自动降级。
- 双方只发布本账号 `local_hosts` 中已认证且在线的固定设备。上线、下线和撤销触发完整快照，空快照撤回全部设备。接收方始终按 `remote_hosts` 限制可用地址，只有最新快照内的设备可以双向收发。重复主机号、越权地址、旧版本或同版本不同内容都会导致断链。
- 快照取代链接心跳，每 2 秒刷新。接收方以本地单调时钟计时，连续 7 秒未更新则停止使用这条链接的设备路由。断链立即撤回，重连认证后从接收方保留的最高版本之后继续。版本记录只在进程内保存，重启后仍需重新认证和发布。
- 创建 west 配置文件目录下的 `east-alice.revoked` 即可暂停该账号与 east 的互联。服务端每秒检查一次，断开已有链接并拒绝新连接。删除标记后主动端会自动重试。新旧协议都支持 `links[].revoked_file`。如只想撤销一台本地设备，使用该设备的 `revoked_file`，其他设备仍可用。
- 日志按 `peer` 和 `account` 记录链接的 `connected=true/false`。收到首个目录快照和设备状态变化时还会记录主机号 `host`、快照版本 `revision` 和 `active=true/false`，可以区分链接在线与实际可达的设备。

### 两端已经有不同子网

例如 west 使用 `10.77.0.0/24`，east 使用 `10.77.1.0/24`。保留各自设备的地址，按下表调整两端。每个客户端的 `subnet` 仍与接入节点一致。

| 配置 | west | east |
| --- | --- | --- |
| 服务端 `subnet` | `10.77.0.0/24` | `10.77.1.0/24` |
| 服务端对应 `links[]` 中的 `remote_subnet` | `10.77.1.0/24` | `10.77.0.0/24` |
| 本地设备地址 | `10.77.0.20` | `10.77.1.21` |
| 客户端 JSON 顶层 `peer_routes` | `["10.77.1.21"]` | `["10.77.0.20"]` |

省略 `remote_subnet` 时按本地子网解释对端主机号。只允许私有 IPv4 /24。客户端最多配置 256 个不重复的远端设备地址，逐个安装 /32，排除本地 VNet 和接入服务器。避免与本机已有路由冲突。对端无法主动下发默认路由。服务端仍会校验每包的双边授权。异网段互访需要使用支持 `peer_routes` 的客户端。

运行 `python3 -I -B scripts/e2e_vnet_mesh.py /path/to/tauwave` 可在 Linux 或 macOS 用三个本机进程验证账号隔离、互访、协议降级拒绝、租约过期、撤销和重连，无需管理员权限。
