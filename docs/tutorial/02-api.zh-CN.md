# 订单服务只懂 HTTP，网站怎么用 HTTPS？

[教程目录](README.zh-CN.md)  /  02  ·  [English](02-api.md)  ·  [文档索引](../README.md)

仓库要把查询页换成 HTTPS。订单服务只会说 HTTP，也没有加载证书的功能。可以把证书放在 EDGE 上，让浏览器和网关先建立加密连接。网关解密后就能读到订单路径，再从本机发起另一次 HTTP 请求。

```text
curl → HTTPS :18443 → EDGE → HTTP :8080 → /api/orders/1042
     ←     TLS      ←      ←    JSON    ←
```

## 换成 HTTPS，配置要改哪里？

打开 [gateway-site.toml](../../examples/gateway-site.toml)。`/api` 仍然指向 `127.0.0.1:8080`，这里直接写地址和端口表示通过明文 HTTP 回源。新增的 `[inbound.tls]` 管的是**访客到网关**这一段。如果后端搬到别的机器，第二段连接也需要[单独考虑传输保护](../DISTRIBUTION.md)。

这份配置自带[另一张首页](../../examples/www/index.html)。这次用 curl 代替第一课的按钮，请求同一笔订单。

## 分开验证两段连接

保留 B 的订单服务。若还没启动，运行 `python3 -I -B examples/tutorial/origin.py orders`。停掉第一课的网关，在终端 A 从仓库根目录使用[同一个网关程序](build.zh-CN.md)。

```sh
"$EDGE" check -c examples/gateway-site.toml
"$EDGE" run -c examples/gateway-site.toml
```

在仓库根目录另开终端，先直接问订单服务，再通过 EDGE 查一次。证书对应 `localhost`。示例私钥已公开，只用于本机演练，`--cacert` 只让本次请求信任测试 CA。

```sh
curl --noproxy '*' -fsS http://127.0.0.1:8080/api/orders/1042
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

两次都应拿到下面的订单。B 里也会有两条请求，路径都保留了 `/api` 前缀。

```json
{"order": "1042", "status": "packed"}
```

第一条失败就先查 8080 上的订单服务。只有第二条失败时，先核对证书名称和 18443 监听。若 TLS 已成功，收到的是 502，就沿着 EDGE 到后端这一段查。

## 为什么配置里出现了两次 18443？

![TCP 接收 HTTP/1.1 和 HTTP/2，UDP 接收 HTTP/3。两个入口都要按路径选择文件或订单服务。](../diagrams/request.svg)

HTTP/1.1 和 HTTP/2 走 TCP。HTTP/3 使用基于 UDP 的 QUIC。`http3_port` 用来告诉浏览器去哪个端口，真正接收 UDP 数据的是第二个入口。两个入口都得配置同样的 `/api` 规则，否则浏览器换个协议，查询结果就可能变了。

配置检查通过后，启动时还要实际绑定端口。如果启动失败，分别检查 TCP 和 UDP 的 18443 端口是否被占用。

如果 `curl -V` 列出 HTTP2 或 HTTP3，把 `--http1.1` 换成 `--http2` 或 `--http3-only` 再试，对照订单和 B 的日志。最后在 A 和 B 按 Ctrl+C 停止。

[字段与限制](../reference/web.zh-CN.md)

---

← [首页能打开，为什么查不到订单？](01-site.zh-CN.md)  ·  [什么时候该直接转发 TCP 和 UDP？](03-forwarding.zh-CN.md) →
