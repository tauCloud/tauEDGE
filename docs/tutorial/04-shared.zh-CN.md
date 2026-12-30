# 4. 网站与代理共用端口

[English](04-shared.md) · [教程目录](README.zh-CN.md) · [← 上一课](03-forwarding.zh-CN.md) · [SNI 分流参考](../reference/forwarding.zh-CN.md)

完成后，网站、AnyTLS 和 Hysteria 2 共用端口号 18443。TCP 上由网关按域名分流，UDP 上由 [tauWAVE](https://github.com/tauCloud/tauWAVE) 处理 QUIC，再把网站请求交回网关。

![网关把 TCP 连接按 SNI 分给网站或 WAVE，把 UDP 全部转给 WAVE。WAVE 验证代理用户，把网站请求交回网关。](../diagrams/shared.zh-CN.svg)

先做 TCP，确认通过后再加 UDP。需要五个终端：

| 终端 | 运行 | 作用 |
|---|---|---|
| A | `edge.toml` | 网关，监听 18443 |
| B | `origin.py orders` | 网站后端，监听 8080 |
| C | `wave.toml` | 代理服务端，验证用户 |
| D | `client.toml` | 代理客户端，在本机提供 SOCKS 端口 |
| E | curl | 编辑和测试 |

## 1. 准备 WAVE 和证书

安装 tauWAVE 0.1.0-alpha.3 或更高版本，在终端 C 和 D 都把 `WAVE` 设为它的绝对路径，例如 `WAVE=$(command -v tauwave)`。`"$WAVE" --features` 的输出应包含 `wave` 和 `tide`。

网站和代理使用不同的域名，因此各需一张证书。示例证书只覆盖 `localhost`，在终端 E 为 `proxy.example.org` 生成一张测试证书。

```sh
mkdir -p build/lab
cp -R examples/tls build/lab/
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=proxy.example.org -addext subjectAltName=DNS:proxy.example.org -keyout build/lab/tls/proxy.key -out build/lab/tls/proxy.pem
```

## 2. 按域名分流 TCP

新建 `build/lab/edge.toml`。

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

`front` 只读取 TLS 握手里的域名（SNI），不解密。`localhost` 的连接交给下面的 `site`，由它出示网站证书。`proxy.example.org` 的连接原样交给 WAVE。

新建 `build/lab/wave.toml`。这里才有代理用户和代理域名的私钥。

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

新建 `build/lab/client.toml`，模拟员工电脑上的代理客户端。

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

依次在终端 B、A、C、D 启动。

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

在终端 E 测试。第一条访问网站，第二条经过 AnyTLS 代理访问 8080。

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2080 http://127.0.0.1:8080/api/orders/1043
```

```json
{"order": "1042", "status": "packed"}
{"order": "1043", "status": "shipped"}
```

## 3. 加上 UDP

HTTP/3 和 Hysteria 2 都基于 QUIC，网关无法在转发前区分它们，所以把 UDP 全部交给 WAVE。

**网关。** 在 `edge.toml` 中 `site` 的 `listen` 下面加一行 `http3_port = 18443`，再在文件末尾追加两个监听器。`quic` 转发 UDP，`site-h3` 接收 WAVE 交回的网站请求。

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

**WAVE。** 在 `wave.toml` 末尾追加 Hysteria 2 入口。它负责 HTTP/3 的 TLS，因此使用网站证书。`http3_gateway` 指定网站请求交给谁。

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

**客户端。** 在 `client.toml` 末尾追加第二个本机端口，让它走 Hysteria 2。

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

保存后，A、C、D 都会自动重载。在终端 E 测试，结果应与第 2 步相同。第一条需要支持 HTTP/3 的 curl。

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2081 http://127.0.0.1:8080/api/orders/1043
```

## 4. 故意改错

**写错代理域名。** 把 `edge.toml` 里的 `proxy.example.org` 改成 `proxy.example.net`，保存。在终端 D 按 Ctrl+C，重新启动客户端，再运行第 2 步的两条命令。网站正常，AnyTLS 失败，因为没有路由匹配它的 SNI。不重启客户端时可能看不出问题，因为 AnyTLS 会继续复用已有连接。改回后再测一次。

**停掉 WAVE。** 在终端 C 按 Ctrl+C，再运行第 2 步和第 3 步的命令。

| 路径 | 结果 | 原因 |
|---|---|---|
| 网站，HTTP/1.1 或 HTTP/2 | 正常 | 只经过网关 |
| 网站，HTTP/3 | 失败 | QUIC 由 WAVE 处理 |
| AnyTLS、Hysteria 2 | 失败 | 由 WAVE 认证 |

浏览器遇到 HTTP/3 失败会退回 TCP，因此测试时要用 `--http3-only`。

## 小结

- TCP 按 SNI 分流，每个服务要有自己的域名和证书。
- 同一个 UDP 端口只能由一个进程处理 QUIC。没有 Hysteria 2 时，按[第 2 课](02-api.zh-CN.md)由网关直接处理 HTTP/3 即可。
- WAVE 会占用所有域名下的 `POST /auth`，还能看到网站明文。部署前先看[网站与代理共用端口的部署步骤](../WEB.zh-CN.md#与代理共用一个端口)。

需要网关自己作为 AnyTLS、VLESS 或 Hysteria 2 客户端去连接应用时，参见[出站协议](../reference/forwarding.zh-CN.md)。在所有终端按 Ctrl+C 停止。

[← 转发 TCP 和 UDP](03-forwarding.zh-CN.md) · [下一课：集中发布和回滚配置 →](05-cluster.zh-CN.md)
