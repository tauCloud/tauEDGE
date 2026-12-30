# 用 Gateway 发布内网 TCP 和 UDP 服务

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**Reverse tunnels**　Start a local origin, the gateway and the two PORT processes. The private client connects to the edge server. The public gateway forwards visitor traffic to the server's local listener.

[TCP lab](#本机演示-tcp) · [UDP lab](#本机演示-udp) · [Separate hosts](#分机部署) · [Multiple services](#在同一个端点注册多个标签) · [Runtime](#运行行为)

内网设备运行 `tauport-client`，主动连接边缘节点的 `tauport-server`。两端事先约定服务标签、令牌、协议和目标。默认的 `tauedge` 网关在服务端所在主机上独立运行，将 TCP 或 UDP 流量发到服务端的回环地址。客户端无需公网监听端口或 TUN 设备。本文说明默认的 `protocol = "tauedge"`。和官方 frpc 或 frps 对接时，请使用[frp 兼容模式](FRP.md)。

![内网客户端主动建立 TLS 连接，业务请求沿隧道到达内网应用。](diagrams/tunnel.zh-CN.svg)

## 本机演示 TCP

将 `tauedge` 和 [tauPORT](https://github.com/tauCloud/tauPORT) 的两个可执行文件加入 PATH。在仓库根目录打开四个终端，依次启动临时 HTTP 服务、[网关](../examples/gateway-tunnel.toml)、[隧道服务端](../examples/tunnel-server.toml)和[隧道客户端](../examples/tunnel-client.toml)。示例使用回环地址和公开的测试凭据。

```sh
site=$(mktemp -d)
printf '%s\n' 'hello from home' > "$site/index.html"
python3 -m http.server --bind 127.0.0.1 --directory "$site" 8080
```

```sh
tauedge run -c examples/gateway-tunnel.toml
```

```sh
tauport-server run -c examples/tunnel-server.toml
```

```sh
tauport-client run -c examples/tunnel-client.toml
```

等待客户端连上后，从另一个终端运行 `curl --noproxy '*' http://127.0.0.1:18080/`，应看到 `hello from home`。

## 本机演示 UDP

先停止上面的演示进程。两组示例共用 TCP 工作端口 18443。[网关](../examples/gateway-tunnel-udp.toml) 将 UDP 入口 18080 收到的报文转给本机 [UDP 服务端](../examples/tunnel-udp-server.toml) 的 18081 端口。[UDP 客户端](../examples/tunnel-udp-client.toml) 通过已认证的工作连接接收报文，交给本机 UDP 服务 8080。

在第一个终端运行回显服务。

```sh
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("127.0.0.1", 8080))
    while True:
        data, peer = s.recvfrom(65535)
        s.sendto(data, peer)
PY
```

在另外三个终端分别启动网关、隧道服务端和客户端。

```sh
tauedge run -c examples/gateway-tunnel-udp.toml
```

```sh
tauport-server run -c examples/tunnel-udp-server.toml
```

```sh
tauport-client run -c examples/tunnel-udp-client.toml
```

等待客户端连上后，从另一个终端向 Gateway 连续发送三份数据报，检查收到的内容及边界。

```sh
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    s.connect(("127.0.0.1", 18080))
    for message in (b"hello", b"", b"a\x00b"):
        s.send(message)
        reply = s.recv(65535)
        assert reply == message
        print(repr(reply))
PY
```

也可在 POSIX 上运行 `python3 -I -B scripts/e2e_tunnel.py /path/to/tauedge --server /path/to/tauport-server --client /path/to/tauport-client`。脚本临时分配端口和令牌，验证 TCP、UDP、共享端点的跨标签拒绝和客户端重新上线。

## 分机部署

1. 边缘节点的 `endpoint` 绑定内网设备可达的地址。客户端的 `endpoint` 填写服务端实际 IP 与端口。两者均要求数字 IP 和非零 TCP 端口。客户端配置与证书匹配的 `server_name`。私有 CA 使用 `ca_file`，否则使用系统信任根。
2. 服务端配置自己的证书链和私钥。给每个服务分配独立的随机令牌，两端通过私密渠道分发同一份文件，并限制文件权限。可在安全目录内执行 `(umask 077 && openssl rand -hex 32 > home.token)`。令牌为单行 32 至 4096 字节，去除末尾换行。两端 `tag` 必须相同。
3. 两端 `[[tunnel]]` 中的 `network` 必须一致，默认 `"tcp"`。转发 UDP 时两端均填 `network = "udp"`，Gateway 入口填 `type = "udp"`。`local` 限制为 `127.0.0.1` 或 `[::1]` 和非零端口，可省略协议后缀，显式后缀须与 `network` 一致。`endpoint` 始终使用 TCP。服务端从 `local` 接收 Gateway 的流量，客户端只向预设的 `local` 转发。访客和远端节点都不能指定其他目标。多项服务分别配置标签和端口。
4. 只对预期的访问者开放 Gateway 入口。令牌认证的是内网客户端。对访客的访问控制由 Gateway 前的网络策略及业务服务负责。**同机进程可以直连服务端的回环端口，绕过 Gateway 入口限制。** 请把 Gateway 和隧道服务端放在可信主机或隔离的网络命名空间中。
5. **UDP 来源端口不能充当用户身份。** 普通回环 UDP 报文不携带 Gateway 的会话编号。若 Gateway 单独重启或提前关闭某个映射，操作系统可能在隧道会话到期前重用该来源端口。此时新访客的报文可能沿用原映射，迟到的回包也可能抵达新访客。涉及敏感数据的服务应在业务协议中认证会话和加密报文。独立重启 Gateway 前可先停止对应的隧道服务，清除旧映射。

## 在同一个端点注册多个标签

每个服务端 `[[tunnel]]` 声明一个允许注册的标签，指定传输协议、密钥和固定回环地址。多个标签可以共用一个对外 TCP 端口，客户端可以分布在不同设备上。标签对应的客户端上线后，认证成功的工作连接自动进入该标签的空闲池。客户端下线时会从池中移除，其他标签继续服务。远端无法添加白名单以外的标签、打开新端口或改变服务端的回环地址。

例如，让第二台设备通过 TCP 演示中的 18443 端点提供 UDP 服务。先为 `metrics` 生成独立令牌，两端分别存为各自配置目录下的 `metrics.token`。将下面的入口追加到 `gateway-tunnel.toml`。

```toml
[[inbound]]
tag = "metrics-public"
type = "udp"
listen = "127.0.0.1:18082"
target = "127.0.0.1:18083"
```

在 `tunnel-server.toml` 中追加相应的服务。

```toml
[[tunnel]]
tag = "metrics"
role = "server"
network = "udp"
endpoint = "127.0.0.1:18443"
local = "127.0.0.1:18083"
token_file = "metrics.token"
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
```

为第二个 `tauport-client` 准备独立配置。这里仍使用单机演示地址。分机部署时替换 `endpoint`、证书和校验名称。

```toml
[node]
id = "metrics-client"

[[tunnel]]
tag = "metrics"
role = "client"
network = "udp"
endpoint = "127.0.0.1:18443"
local = "127.0.0.1:8080"
token_file = "metrics.token"
server_name = "localhost"
ca_file = "tls/example-ca.pem"
```

- 同一服务端端点最多 32 个标签，共用相同的证书链和私钥文件。标签名称在节点内唯一。每个标签独占一组本地 IP、端口和传输协议。不同路径的令牌文件如果实际密钥相同，也会拒绝整次更新。
- 客户端仍按原有协议计算挑战应答。服务端按协商出的 ALPN 和各标签的密钥验证应答，只有匹配的标签可以使用其工作连接。每把密钥代表该标签的全部权限。同一标签下多个客户端持有同一把密钥时，都能承接该标签的流量。若要单独撤销某台设备，请给它独立标签和密钥。
- 热重载可增加或删除标签。更改白名单或凭据后，端点会取消尚未完成的认证，客户端自动重试。删除标签或轮换其令牌时，该标签的空闲连接和活动转发均会撤销，其他标签已认证的连接继续服务。轮换共享证书会撤销该端点上所有旧授权。删除最后一个标签后释放端点。

## 运行行为

- 工作连接使用 TLS 1.3。TCP 与 UDP 分别协商 ALPN `tauedge-tunnel/1` 和 `tauedge-tunnel-udp/1`。客户端校验证书，并用共享密钥对协议标识、服务标签和服务端每次生成的随机挑战计算 HMAC-SHA256。握手成功后才能承接流量。
- 每条工作连接只承载一条 TCP 流或一个 UDP 会话。客户端 `pool_size` 为目标空闲连接数，默认 4，可设 1 至 64。每个服务端 TLS 端点最多同时保留 256 条连接，含握手、空闲连接和活动转发。共享端点的所有标签共用这个上限，配置连接池时需为活动会话预留容量。客户端每项服务最多同时转发 128 个会话。没有空闲连接时，新 TCP 请求会关闭，新来源的 UDP 报文会丢弃。独立网关不能读取服务端的空闲池状态，验证可用性时应检查端到端响应。
- 客户端自动补充连接，重试间隔从 250 毫秒逐步增至 5 秒。活动 TCP 流的空闲超时为 10 分钟，半关闭后等待另一方向最多 30 秒。中断的流需要业务端重新建立。
- 服务端按回环来源 IP 和端口区分 UDP 会话。客户端为每个会话分配独立的 UDP 套接字，只接收固定业务地址和端口的回包。双向均无报文 60 秒后释放会话。后续报文需要重新分配工作连接，业务端看到的来源端口可能改变。
- UDP 工作连接内，每份数据报由两字节大端长度和原始内容组成，允许空报文，不传送地址。每份最多 65,507 字节。系统或链路限制可能更低，报文超过本机发送上限或发送缓冲区暂满时仅丢弃该报文。服务端每个来源最多缓存 32 份待发报文、合计 64 KiB，超过任一限制时丢弃新报文。TLS 底层的 TCP 重传会阻塞同一会话的后续报文。对延迟敏感且已有可达目标的业务，可以使用[普通 UDP 网关](../examples/gateway.toml)直接转发。
- 在原文件路径轮换证书或令牌后，向对应进程发送 SIGHUP。验证失败保留原服务。材料未改变时保留连接，更新成功时撤销旧授权，包括活动流。双方令牌不一致期间无法建立工作连接。端口有重叠时先移除旧绑定再添加，或安排重启。
- 仅支持白名单内的动态注册和固定目标。网关与隧道进程分别管理配置、重载和退出。
