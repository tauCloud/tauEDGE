# 网站与代理共用端口

[English](shared-port.md) · [文档目录](../README.zh-CN.md)

只有一个公网端口可用时，网站、AnyTLS 和 Hysteria 2 也可以放在一起。tauEDGE 站在最前面，代理用户由 [tauWAVE](https://github.com/tauCloud/tauWAVE) 认证。

![网关把 TCP 连接按 SNI 分给网站或 tauWAVE，把 UDP 全部转给 tauWAVE。tauWAVE 验证代理用户，把网站请求交回网关。](../diagrams/shared.zh-CN.svg)

TCP 和 UDP 的分法不一样：

- **TCP**：客户端在 TLS 握手时会带上域名（SNI），tauEDGE 看域名决定交给谁，不用解密。
- **UDP**：HTTP/3 和 Hysteria 2 都是 QUIC，转发前分不出来，所以全部交给 tauWAVE，由它把网站请求送回来。

下面先配 TCP，通了再加 UDP。进程比较多，建议开五个终端：

| 终端 | 运行 | 作用 |
|---|---|---|
| A | `edge.toml` | tauEDGE，监听 18443 |
| B | `origin.py orders` | 网站后端，监听 8080 |
| C | `wave.toml` | tauWAVE 服务端，验证代理用户 |
| D | `client.toml` | 代理客户端，在本机提供 SOCKS 端口 |
| E | curl | 编辑和测试 |

## 准备 tauWAVE 和证书

需要 tauWAVE 0.1.0-alpha.3 或更高版本。在终端 C 和 D 都设好 `WAVE`，例如 `WAVE=$(command -v tauwave)`。`"$WAVE" --features` 应包含 `wave` 和 `tide`。

网站和代理用不同的域名，各要一张证书。示例证书只覆盖 `localhost`，在终端 E 给 `proxy.example.org` 另外生成一张：

```sh
mkdir -p build/lab
cp -R examples/tls build/lab/
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=proxy.example.org -addext subjectAltName=DNS:proxy.example.org -keyout build/lab/tls/proxy.key -out build/lab/tls/proxy.pem
```

## 按域名分流 TCP

`build/lab/edge.toml`：

```toml
[node]
id = "edge"
services = ["gateway"]

[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "127.0.0.1:18443"
routes = [
    { host = "localhost", target = "127.0.0.1:18444" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:18444"
routes = [{ host = "localhost", target = "127.0.0.1:8080" }]

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h2", "http/1.1"]
```

`front` 只看域名。`localhost` 交给下面的 `site`，由它出示网站证书。`proxy.example.org` 原样交给 tauWAVE。

`build/lab/wave.toml`，代理用户和代理域名的私钥只放在这里：

```toml
[node]
id = "wave"
services = ["proxy"]

[[inbound]]
tag = "anytls"
type = "anytls"
listen = "127.0.0.1:18445"
users = [{ name = "alice", password = "change-me-tcp" }]

[inbound.tls]
certificate_path = "tls/proxy.pem"
key_path = "tls/proxy.key"

[[outbound]]
tag = "direct"
type = "direct"
```

`build/lab/client.toml`，相当于用户电脑上的代理客户端：

```toml
[node]
id = "client"
services = ["proxy"]

[[inbound]]
tag = "local-anytls"
type = "mixed"
listen = "127.0.0.1:2080"

[[outbound]]
tag = "anytls"
type = "anytls"
server = "127.0.0.1:18443"
password = "change-me-tcp"

[outbound.tls]
server_name = "proxy.example.org"
certificate_path = "tls/proxy.pem"
```

依次在终端 B、A、C、D 启动：

```sh
python3 -I -B examples/tutorial/origin.py orders
```

```sh
"$EDGE" run -c build/lab/edge.toml
```

```sh
"$WAVE" run -c build/lab/wave.toml
```

```sh
"$WAVE" run -c build/lab/client.toml
```

在终端 E 测试。第一条访问网站，第二条经过 AnyTLS 访问 8080：

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2080 http://127.0.0.1:8080/api/orders/1043
```

```json
{"order": "1042", "status": "packed"}
{"order": "1043", "status": "shipped"}
```

## 再加上 UDP

**tauEDGE**：在 `edge.toml` 的 `site` 里，`listen` 下面加一行 `http3_port = 18443`，再在文件末尾加两个监听器。`quic` 把 UDP 转出去，`site-h3` 接收 tauWAVE 送回来的网站请求。

```toml

[[inbound]]
tag = "quic"
type = "udp"
listen = "127.0.0.1:18443/udp"
target = "127.0.0.1:18447"

[[inbound]]
tag = "site-h3"
type = "reverse_proxy"
listen = "127.0.0.1:18446"
routes = [{ host = "localhost", target = "127.0.0.1:8080" }]
```

**tauWAVE**：在 `wave.toml` 末尾加 Hysteria 2 入口。HTTP/3 的 TLS 也由它处理，所以这里用网站的证书。`http3_gateway` 是网站请求的去处。

```toml

[[inbound]]
tag = "quic"
type = "hysteria2"
listen = "127.0.0.1:18447/udp"
users = [{ name = "alice", password = "change-me-udp" }]
http3_gateway = "127.0.0.1:18446"

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
```

**客户端**：在 `client.toml` 末尾再开一个本机端口，走 Hysteria 2。

```toml

[[inbound]]
tag = "local-hysteria2"
type = "mixed"
listen = "127.0.0.1:2081"

[[outbound]]
tag = "hysteria2"
type = "hysteria2"
server = "127.0.0.1:18443"
password = "change-me-udp"

[outbound.tls]
server_name = "localhost"
certificate_path = "tls/example-ca.pem"

[[route.rules]]
inbound = ["local-hysteria2"]
outbound = "hysteria2"
```

保存后 A、C、D 都会自动重载。在终端 E 再测一次，结果应该和刚才一样。第一条需要支持 HTTP/3 的 curl。

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2081 http://127.0.0.1:8080/api/orders/1043
```

## 只有一部分能用时

先看是哪条路径不通：

| 现象 | 检查 |
|---|---|
| 只有 AnyTLS 不通 | `edge.toml` 里的代理域名是否和客户端的 `server_name` 一致 |
| HTTP/3、AnyTLS、Hysteria 2 都不通，HTTPS 正常 | tauWAVE 是否在运行 |
| 浏览器正常，`--http3-only` 失败 | UDP 不通。浏览器会自动退回 TCP，看不出来 |

改完代理域名要重启客户端再测。AnyTLS 会一直复用已有连接，不重启可能看不到变化。

## 上线之前

tauWAVE 负责 HTTP/3 的解密，所以能看到网站明文，还会占用所有域名下的 `POST /auth`。不能接受的话，就给网站和 Hysteria 2 分开用 UDP 端口。部署步骤见[网站部署](../WEB.zh-CN.md#与代理共用一个端口)。如果不需要 Hysteria 2，直接[由 tauEDGE 处理 HTTP/3](https.zh-CN.md) 更简单。
