# 什么时候该直接转发 TCP 和 UDP？

[教程目录](README.zh-CN.md)  /  03  ·  [English](03-forwarding.md)  ·  [文档索引](../README.md)

仓库又接了一台扫码器。按一下“测试”，它就发出一条 UDP 消息。原有应用已经能读懂这条消息，网关只要把它送过去，再把回复带回来。这里没有可以匹配的 URL。

应用还提供一个 TCP 状态端口。[gateway.toml](../../examples/gateway.toml) 为这两种流量各开一个入口。沿每一行从左往右读，回复再沿原路回来。

```text
                 listen              target
curl   → TCP →   EDGE :18080    →    127.0.0.1:8080
probe  → UDP →   EDGE :51821    →    127.0.0.1:51820
```

扫码器填的是 `listen`，网关转发时连的是 `target`。每个入口只有一个固定去处。TCP 传递连续字节，UDP 则保留每条消息的边界。配置里的 `vpn-forward` 只是名称，这次接收消息的是回显服务。

## 扫码器能收到回复吗？

先停掉前几课的程序。在终端 B 从仓库根目录启动两个服务。[同一个 Python 脚本](../../examples/tutorial/origin.py)运行 `serve` 时扮演应用，稍后运行 `probe` 时扮演扫码器。

```sh
python3 -I -B examples/tutorial/origin.py serve
```

在终端 A 启动[网关](build.zh-CN.md)。

```sh
"$EDGE" run -c examples/gateway.toml
```

再开一个终端，发一次测试消息，然后读一次状态页。

```sh
python3 -I -B examples/tutorial/origin.py probe
curl --noproxy '*' -fsS http://127.0.0.1:18080/
```

```text
UDP 51821 -> 51820 -> hello
{"origin": "demo", "path": "/"}
```

探针收到原样返回的字节后才会打印 `hello`。如果只有 TCP 能通，单独核对 UDP 两端的地址。直接发到 51820 会绕过网关。

## 为什么同一个首页变成了 JSON？

[第一课](01-site.zh-CN.md)访问的也是这个网址。当时 EDGE 读了路径，决定返回首页文件。现在入口换成 `type = "tcp"`，整条字节流都交给了 8080。读到 `GET /` 的是 Python，它对这个路径的回答就是 JSON。需要按路径区分去处时，再选 `reverse_proxy`。

在 A、B 按 Ctrl+C 停止。

[字段与限制](../reference/forwarding.zh-CN.md)

---

← [订单服务只懂 HTTP，网站怎么用 HTTPS？](02-api.zh-CN.md)  ·  [网站和代理共用端口](shared.zh-CN.md) →
