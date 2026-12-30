# 2. 启用 HTTPS 和 HTTP/3

[English](02-api.md) · [教程目录](README.zh-CN.md) · [← 上一课](01-site.zh-CN.md) · [网站字段参考](../reference/web.zh-CN.md)

完成后，第 1 课的网站可以通过 `https://localhost:18443/` 用 HTTP/1.1、HTTP/2 和 HTTP/3 访问。订单服务仍然只用 HTTP，不需要任何改动。

![TCP 18443 接收 HTTP/1.1 和 HTTP/2，UDP 18443 接收 HTTP/3。两个监听器各有一份路由，都把 /api 转给 8080。](../diagrams/request.zh-CN.svg)

继续使用三个终端：A 运行网关，B 运行订单服务，C 编辑和测试。如果 B 已停止，重新运行 `python3 -I -B examples/tutorial/origin.py orders`。

## 1. 加上证书

在终端 C 复制示例证书。它只适用于 `localhost`，私钥是公开的，不能用于真实网站。

```sh
cp -R examples/tls build/lab/
```

把 `build/lab/shop.toml` 改成下面这样。`listen` 换成 18443，末尾新增 `[inbound.tls]`。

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

在终端 A 检查并启动。

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

在终端 C 发请求。`--cacert` 让这一次请求信任示例 CA。

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

加密到网关为止。`target` 没有写协议，所以网关到订单服务仍是明文 HTTP。源站在另一台机器上时，应改用 [HTTPS 回源](../WEB.zh-CN.md#通过-tls-连接源站)。

## 2. 加上 HTTP/3

HTTP/3 走 UDP，需要单独的监听器。先在 `tag = "https"` 的 `listen` 下面加一行，让浏览器知道 HTTP/3 的端口。

```toml
http3_port = 18443
```

再在文件末尾追加 UDP 监听器。TCP 和 UDP 互不占用，可以用同一个端口号。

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

保存后等待 `configuration applied`，查看响应头。

```sh
curl --noproxy '*' -4sS -o /dev/null -D - --cacert build/lab/tls/example-ca.pem https://localhost:18443/
```

其中的 `alt-svc: h3=":18443"` 就是 `http3_port` 产生的通告。

`curl -V` 的 Features 列出 `HTTP3` 时，可以直接测试 UDP 监听器。`--http3-only` 防止 curl 退回 TCP。没有的话，换一个支持 HTTP/3 的 curl，或只阅读下一节。

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

## 3. 故意改错

从 `tag = "http3"` 的监听器里删掉 `[[inbound.routes]]` 那三行，保存，再用两种协议各查一次。

```sh
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http1.1 --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```text
200
404
```

地址相同，协议不同，结果也不同。浏览器会自行切换到 HTTP/3，所以这种错误表现为时好时坏。把三行加回去，确认两次都返回 200。

## 小结

- 证书放在网关上，后端无需改动。
- `http3_port` 只负责通告，接收 HTTP/3 的是 UDP 监听器。
- 两个监听器的路由要一起修改。

写好的文件可以和 [gateway-site.toml](../../examples/gateway-site.toml) 对照，它多了一条 `/assets` 路由。在终端 A 和 B 按 Ctrl+C 停止。

[← 发布网站并接入 API](01-site.zh-CN.md) · [下一课：转发 TCP 和 UDP →](03-forwarding.zh-CN.md)
