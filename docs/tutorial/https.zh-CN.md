# 启用 HTTPS 和 HTTP/3

[English](https.md) · [文档目录](../README.zh-CN.md)

证书放在网关上，后端不用改。这一页给[上一页的网站](site.zh-CN.md)加上 HTTPS，再开启 HTTP/3。HTTP/1.1 和 HTTP/2 走 TCP，HTTP/3 走 UDP，所以会有两个监听器。

![TCP 18443 接收 HTTP/1.1 和 HTTP/2，UDP 18443 接收 HTTP/3。两个监听器各有一份路由，都把 /api 转给 8080。](../diagrams/request.zh-CN.svg)

终端分工和之前一样：A 运行网关，B 运行订单服务，C 编辑和测试。订单服务停了的话，用 `python3 -I -B examples/tutorial/origin.py orders` 重新启动。

## 加上证书

仓库里有一张只适用于 `localhost` 的示例证书，在终端 C 复制过来。它的私钥是公开的，不要用在真实网站上。

```sh
cp -R examples/tls build/lab/
```

把 `build/lab/shop.toml` 改成这样，变化是端口和末尾的 `[inbound.tls]`：

```toml
[node]
id = "shop"
services = ["gateway"]

[[inbound]]
tag = "https"
type = "reverse_proxy"
listen = "127.0.0.1:18443"
files = { root = "www" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h2", "http/1.1"]
```

在终端 A 重新启动：

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

在终端 C 测试。`--cacert` 只让这一次请求信任示例 CA，不影响系统。

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

浏览器到网关这一段已经加密。`target` 没有写协议，所以网关到订单服务仍是明文 HTTP，同一台机器上没有问题。后端在另一台机器上时，请用 [TLS 回源](../WEB.zh-CN.md#通过-tls-连接源站)。

## 加上 HTTP/3

浏览器第一次访问走的是 TCP，需要有人告诉它 UDP 上还有 HTTP/3。在 `tag = "https"` 的 `listen` 下面加一行：

```toml
http3_port = 18443
```

然后在文件末尾加上真正接收 HTTP/3 的 UDP 监听器。TCP 和 UDP 的端口互不影响，可以用同一个号码。

```toml

[[inbound]]
tag = "http3"
type = "reverse_proxy"
listen = "127.0.0.1:18443/udp"
files = { root = "www" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h3"]
```

保存，等 `configuration applied` 出现后看一下响应头：

```sh
curl --noproxy '*' -4sS -o /dev/null -D - --cacert build/lab/tls/example-ca.pem https://localhost:18443/
```

里面的 `alt-svc: h3=":18443"` 就是给浏览器的提示。

要直接测 HTTP/3，需要 `curl -V` 的 Features 里有 `HTTP3`。`--http3-only` 可以防止 curl 悄悄退回 TCP。

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

## HTTP/3 和 HTTP/2 结果不同

两个监听器各有一份路由，只改其中一份是很常见的错误。删掉 `tag = "http3"` 下面的 `[[inbound.routes]]` 三行，保存，再用两种协议各请求一次：

```sh
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http1.1 --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```text
200
404
```

地址一样，结果不一样。浏览器会自己切换协议，用户看到的就是时好时坏。遇到这种情况，先对照两个监听器的路由。把三行加回去就恢复了。

[gateway-site.toml](../../examples/gateway-site.toml) 是一份写好的完整配置。准备上线时，按[网站部署](../WEB.zh-CN.md#启用-httpshttp2-和-http3)里的清单检查一遍。
