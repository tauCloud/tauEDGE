# 转发 TCP 和 UDP

[English](forwarding.md) · [文档目录](../README.zh-CN.md)

数据库、扫码器或自定义协议没有 URL，网关也不需要看懂内容，把端口原样转过去就行。

```text
             listen                    target
curl   ──TCP──▶ tauEDGE :18080 ──TCP──▶ 127.0.0.1:8080
probe  ──UDP──▶ tauEDGE :51821 ──UDP──▶ 127.0.0.1:51820
```

需要三个终端：A 运行网关，B 运行应用，C 编辑和测试。之前的示例还开着的话，先停掉，它们会占用同样的端口。

## 配置两个端口

在终端 B 启动示例应用。它在 8080 提供一个 TCP 状态页，并把 51820 收到的 UDP 消息原样发回。

```sh
python3 -I -B examples/tutorial/origin.py serve
```

新建 `build/lab/forward.toml`，目录不存在时先运行 `mkdir -p build/lab`。

```toml
[node]
id = "forward"
services = ["gateway"]

[[inbound]]
tag = "status"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"

[[inbound]]
tag = "scanner"
type = "udp"
listen = "127.0.0.1:51821"
target = "127.0.0.1:51820"
```

`tcp` 和 `udp` 监听器只有一个 `target`，没有 `files` 和 `routes`。

在终端 A 启动：

```sh
"$EDGE" check -c build/lab/forward.toml
"$EDGE" run -c build/lab/forward.toml
```

在终端 C 测试，`probe` 会向 51821 发送一条 `hello`：

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
python3 -I -B examples/tutorial/origin.py probe
```

```text
{"origin": "demo", "path": "/"}
UDP 51821 -> 51820 -> hello
```

状态页返回的是应用的 JSON。同样访问 `/`，`reverse_proxy` 会由网关决定怎么处理，`tcp` 则整条连接都交给应用。

## UDP 收不到回复时

TCP 目标写错，连接会马上断开。UDP 没有建立连接的步骤，目标写错时客户端只会一直等。把 `scanner` 的 `target` 改成 `"127.0.0.1:51829"` 再测，状态页正常，`probe` 等 3 秒后报 `timed out`。

所以 UDP 超时要先确认应用真的在监听，再核对 `target`。改回 51820 就恢复了。

## 选哪种监听器

| 需求 | `type` |
|---|---|
| 按域名或路径转发 HTTP | `reverse_proxy` |
| 按域名转发 TLS，由后端解密 | `tls_passthrough` |
| 一个端口整个交给一个 TCP 服务 | `tcp` |
| 转发 UDP，包括已有的 QUIC 或 VPN 服务 | `udp` |

有多个后端时，可以把 `target` 换成带健康检查的[上游池](../reference/forwarding.zh-CN.md#选择后端与健康检查)。
