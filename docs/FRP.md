# 在 Gateway 上发布 frp 服务

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**frp interoperability**　Choose the PORT client or server to match the external peer. Match transport, authentication and `tcp_mux` settings at both ends. The gateway forwards traffic to the local server.

[TCP lab](#用默认示例验证-tcp) · [Official peers](#与官方实现搭配) · [Proxy types](#选择代理类型) · [Limits](#部署限制与验证) · [Private access](#私有访问)

默认 tauEDGE 网关将访客流量转发给本机的 `tauport-server`。[tauPORT](https://github.com/tauCloud/tauPORT) 提供 frp v1 的客户端与服务端，可分别对接官方 frps 和 frpc。互通测试覆盖 [frp 0.71.0](https://github.com/fatedier/frp/releases/tag/v0.71.0) 和 [frp 0.72.1](https://github.com/fatedier/frp/releases/tag/v0.72.1)。两端都使用 tauPORT 时，也可选择支持多个服务标签共享同一 TLS 端点的[原生协议](TUNNEL.md)。

| 配置 | 边缘端 | 内网端 |
|---|---|---|
| 控制和工作连接 | 监听 `endpoint` | 主动拨号到 `endpoint`，校验服务端证书 |
| TCP 或 UDP | 只在 `local` 回环端口接受访客流量 | 申请的 `remote_port` 必须等于边缘端的回环端口，`local` 指向实际应用 |
| HTTP 或 HTTPS | 核对注册的 `domain`，由 Gateway 对每次请求的 Host 或每条连接的 SNI 做匹配 | 只申请一个 DNS 名，不设置 `remote_port` |

## 用默认示例验证 TCP

按[本机演示](TUNNEL.md#本机演示-tcp)启动回环 HTTP 服务 8080。另开三个终端分别运行[网关](../examples/gateway-tunnel.toml)、[服务端](../examples/frp-server.toml) 和 [客户端](../examples/frp-client.toml)。

```sh
tauedge run -c examples/gateway-tunnel.toml
tauport-server run -c examples/frp-server.toml
tauport-client run -c examples/frp-client.toml
```

从另一个终端执行 `curl --noproxy '*' http://127.0.0.1:18080/`。Gateway 的 18080 是访客入口，18081 是隧道服务的回环端口，18443 只接受 TLS 上的控制和工作连接。内网客户端只访问预配置的本机目标。示例的密钥与证书是公开的，只供本机验证。

## 与官方实现搭配

以下配置从 `examples/` 目录运行。选择一个方向，保留另一端的 tauPORT 示例。先按下表让两端的复用设置匹配，再将通用配置和对应的官方端配置写入同一个 TOML 文件，放在 `[[proxies]]` 之前。

| 连接方式 | tauPORT 的 `[[tunnel]]` | 官方 frpc 或 frps |
| --- | --- | --- |
| 共用 TLS 连接 | 加入 `tcp_mux = true` | 保留官方默认值，省略 `transport.tcpMux` |
| 每条流单独建立 TLS 连接 | 沿用 tauPORT 示例，省略 `tcp_mux` 或设为 `false` | 显式设置 `transport.tcpMux = false` |

`tcp_mux` 仅适用于 `protocol = "frp"`。两个 tauPORT 实例互连时也需同时启用或同时关闭。更换模式时重启服务端，客户端同步调整。协议不会自动协商或降级。

启用后，客户端通过一条经过证书验证的 TLS 连接建立 yamux 会话。第一条逻辑流负责登录和控制，认证完成后最多同时承载 128 条工作流。TCP、UDP、HTTP 和 HTTPS 都能使用此模式。各流独立更新接收窗口，tauPORT 每条流的接收窗口为 256 KiB。单条流取消或超时只复位该流。底层连接中断会结束全部流，客户端随后重连并重新注册。每 30 秒发送一次 yamux Ping，在下一轮仍未收到响应时结束会话。

以下通用配置使用官方默认的复用模式，需在对应的 tauPORT 示例中加入 `tcp_mux = true`。

```toml
auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "tls/example-tunnel.token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
```

**官方 frpc 连接 tauPORT 服务端**。停止示例客户端，把以下内容追加到通用配置。运行 `frpc -c frpc.toml`，仍通过 18080 访问。

```toml
serverAddr = "127.0.0.1"
serverPort = 18443
transport.protocol = "tcp"
transport.wireProtocol = "v1"
transport.poolCount = 0
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = true
transport.tls.trustedCaFile = "tls/example-ca.pem"
transport.tls.serverName = "localhost"

[[proxies]]
name = "home"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18081
```

**tauPORT 客户端连接官方 frps**。停止示例服务端，在另一份通用配置后追加以下内容。运行 `frps -c frps.toml`。若保留网关进程，仍可从 18080 访问。也可直接访问 frps 的 18081 端口。

```toml
bindAddr = "127.0.0.1"
bindPort = 18443
proxyBindAddr = "127.0.0.1"
allowPorts = [{ single = 18081 }]
transport.tls.force = true
transport.tls.certFile = "tls/example.pem"
transport.tls.keyFile = "tls/example.key"
```

## 选择代理类型

- UDP 需要将两端的 `network` 和官方 frpc 的 `type` 设为 `"udp"`。Gateway 入口也用 UDP。控制和工作连接仍走 TCP。一个工作连接承载多个来源的报文，每侧最多跟踪 128 个来源，请求空闲 30 秒回收。tauPORT 单包上限 7500 字节，还受对端缓冲区限制。TCP 重传会延迟后续数据报。
- HTTP 和 HTTPS 在 tauPORT 两端分别设置相同的 `network = "http"` 或 `network = "https"` 和 `domain = "home.example"`。删除 `remote_port`。官方 frpc 使用相应的 `type` 与 `customDomains = ["home.example"]`，删除 `remotePort`。官方 frps 使用 `vhostHTTPPort` 或 `vhostHTTPSPort` 监听访客请求。
- tauPORT 服务端的 `domain` 仅限制可以注册的名称。公开入口需单独配置精确路由。将 `gateway-tunnel.toml` 里的 TCP 入口替换成下面的入口。HTTPS 场景改成 `type = "tls_passthrough"`，由内网应用持有站点证书。HTTP 反代会把后端 Host 改为回环目标地址。没有兜底路由时，未匹配的请求返回 404 或关闭 TLS 连接。

```toml
[[inbound]]
tag = "public"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
routes = [{ host = "home.example", target = "127.0.0.1:18081" }]
```

## 部署限制与验证

1. 每项服务使用独立的 TLS 端点、标签和随机令牌。服务端只允许一个活动注册。客户端的 `tag` 必须匹配完整代理名。令牌为单行 32 至 4096 字节。部署时换成私有证书和随机令牌，客户端校验证书链及名称。双方时钟偏差应在 30 秒以内。frp v1 兼容认证只在 TLS 内使用，心跳和工作连接也要启用令牌校验。
2. 本机回环端口可由同机其他进程访问。请限制主机访问并在应用层校验访客身份。客户端不提供任意目标，服务端不根据申请动态开放公网端口。修改同路径的令牌或证书后在 POSIX 上发送 SIGHUP，成功轮换会撤销旧连接。更改监听地址或协议时如需复用同一端口，应先释放旧绑定。
3. 当前使用 TLS 1.3 上的 frp v1，按需创建工作连接。不开启 `pool_size`、代理层额外加密或压缩。暂不支持 OIDC、分组、通配域名、frp HTTP 认证、头改写、服务端带宽限制、KCP、QUIC 控制连接、WebSocket 或 v2。
4. [双向互通脚本](../scripts/e2e_frp.py)使用回环端口和临时令牌。准备官方 frpc 和 frps 后运行 `python3 -I scripts/e2e_frp.py /path/to/tauedge /path/to/frp-bin --server /path/to/tauport-server --client /path/to/tauport-client`。脚本覆盖复用和非复用模式，验证并发大流量传输、证书和令牌错误、拒绝越权端口与域名、Host 和 SNI 路由，以及不受支持的配置。追加 `--keepalive` 可单独验证空闲 95 秒后旧流仍能通信且能建立新流。`scripts/e2e_tunnel.py` 另验证两个 tauPORT 进程的活动连接撤销和重新注册。

### 复用压力测试

```sh
python3 -I scripts/e2e_frp.py /path/to/tauedge /path/to/frp-bin --server /path/to/tauport-server --client /path/to/tauport-client --stress 30
```

两个方向使用同一对持续运行的进程分别测试。tauPORT 作服务端时填满 128 个工作流，核对第 129 个被拒绝、旧流不受影响、释放一个名额后可重用。每轮暂停一个源端读取，检查其他流、恢复数据、切断底层连接并核对重注册和描述符回收。最后让一条已建立的传输静默丢失所有数据，等待探测超时并验证新连接。官方客户端在密集重连期间有退避，重复测试允许每次注册等待 35 秒。

### 版本矩阵

两个版本的官方 frpc、frps 均从相应 Go 模块源码用 `-tags noweb` 构建。每个版本的验证范围包括下表中的 45 个本机回环场景及双向 95 秒空闲保活测试。测试使用单标签、令牌认证和 TLS 证书校验。其他版本、跨公网链路表现及未列出的代理选项仍需单独验证。

| 模式 | 双向覆盖 | 仅官方 frpc 连接 tauPORT 服务端 |
| --- | --- | --- |
| 复用 | 三条并发 TCP 流各自回显超过 6 MiB，关闭一路后旧流和新流仍可通信。三路 UDP 保持来源和报文边界。HTTP、HTTPS 根据域名路由。TCP 登录令牌错误被拒绝 | 已包含在双向场景中 |
| 复用背压与重连 | 暂停一条 TCP 流的源服务读取，直到访客发送阻塞。确认同一 TLS 连接上的另一条旧流和新建流仍可回显，再恢复读取并逐字节核对积压数据。随后切断底层 TCP 连接，验证两条旧流终止、原进程自动重新注册且新访客能收到回包 | 已包含在双向场景中 |
| 非复用 | TCP、UDP、HTTP、HTTPS 正常收发。TCP 和 UDP 分别测试错误证书名、错误 CA、无效令牌和越权端口 | TCP 和 UDP 拒绝额外加密、压缩和服务端限速。HTTP 和 HTTPS 拒绝越权域名。HTTP 拒绝附加认证配置 |

## 私有访问

tauPORT 支持 frp v1 的 `stcp` 与 `xtcp`。每个私有服务使用一个独立的 TLS 控制端口，三端的 `tag` 都是发布名。控制令牌与 `secret_file` 的内容必须不同，各为 32 至 4096 字节的单行文本。官方 frpc 使用相同的 `secretKey`，访问端用 `serverName` 指定发布名。仅支持默认用户，不启用额外压缩或流加密。

```toml
[[tunnel]]
protocol = "frp"
role = "visitor"
network = "stcp"
tag = "desktop"
endpoint = "192.0.2.1:7000"
server_name = "edge.example.org"
token_file = "control.token"
secret_file = "desktop.secret"
tcp_mux = true
local = "127.0.0.1:18080"
```

- 访问端在上述回环端口接受本机应用连接，校验控制端证书后提交 Visitor 签名。
- 发布端改用 `role = "client"`，`local` 指向实际回环服务，不配 `remote_port`。
- 服务端改用 `role = "server"`，删除 `local` 和 `server_name`，配置 `certificate_path`、`key_path`。仅在签名和登录会话均有效时转发 STCP。

使用 XTCP 时三端都改成 `network = "xtcp"`，发布端与访问端再添加以下字段。使用两个 STUN 地址观察同一 UDP 端口。只向明确允许的 IPv4 候选发送 frp NatHoleSid，打洞成功后在原端口使用 ALPN `frp` 建立 QUIC。默认仅尝试明确的映射和辅助地址。

```toml
bind = "192.0.2.10"
stun = ["192.0.2.20:3478", "192.0.2.21:3478"]
allow = ["198.51.100.0/24"]
```

tauPORT 发布端还需提供 QUIC 的 `certificate_path` 和 `key_path`，访问端默认用 `server_name` 和控制端相同的信任根验证证书。官方 frpc 发布端使用临时证书。仅在接受其信任模型时才给访问端设置 `xtcp_native_tls = true`，此选项跳过对端 QUIC 证书验证，保留 frps 的证书验证和 NatHole 凭据检查。

访问端可设置 `fallback = "desktop-backup"`。需要在同一 frps 上另行发布此 STCP 服务，使用相同的访问密钥。访问端的 STUN 服务器无响应（例如本地网络封锁 UDP），或候选符合策略但 UDP 打洞超时，都会重新发起 STCP 鉴权。个别候选地址无法发送时继续尝试其余候选。发布端无法使用 UDP 时，访问端收不到协商结果，不会回退。控制失败、凭据错误和 QUIC 证书错误均不降级。tauPORT 每个服务独占控制端口，多标签回退使用官方 frps。

### XTCP 随机端口打洞

需要应对 NAT 按目的地改变端口的情况时，给三端对应的 `[[tunnel]]` 添加 `xtcp_random_ports = true`。使用官方 frps 时，由它决定打洞方式。tauPORT 发布端和访问端必须把 `allow` 收窄到逐个授权的对端 IPv4 地址或 `/32`。示例只允许一个对端，替换为对端实际的公网地址。

```toml
xtcp_random_ports = true
allow = ["198.51.100.7"]
```

tauPORT 控制端验证访问签名后，核对两端各自的两次 STUN 观测和 TLS 控制连接来源。如果只有一侧的映射端口变化，安排这一侧发送，映射稳定的一侧增加临时监听。其余情况仍使用固定候选。双方均不接受未配置的 IP，随机端口只用于已授权映射的 NatHoleSid 交换，辅助地址不参与扩展。

每次最多向同一映射 IP 尝试 1000 个随机端口，间隔至少 15 毫秒。每个服务最多同时进行 4 次扩展协商，共用 256 个额外监听名额。只接受会话标识匹配的加密打洞消息，选定后关闭其他套接字，在胜出的原端口上启动 QUIC。地址限制、资源上限或错误凭据导致的失败不会触发 STCP 降级。两端均为严格 NAT 时仍可能超时。

用 `python3 -I scripts/e2e_frp.py /path/to/tauedge /path/to/frp-bin --server /path/to/tauport-server --client /path/to/tauport-client --private` 验证与官方 0.72.1 的互通，包括三种角色、错误访问密钥、UDP 黑洞和 STUN 无响应时的回退。将末尾的 `--private` 换成 `--native-xtcp 5`，可单独重复五轮三端均为 tauPORT 的映射变化测试。每轮验证 32 KiB 回显和三个进程的正常退出。客户端和访问端使用同一个程序，退出异常时按角色分别报告。
