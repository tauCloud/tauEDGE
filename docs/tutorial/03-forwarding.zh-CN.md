# 3. 转发 TCP 和 UDP

[English](03-forwarding.md) · [教程目录](README.zh-CN.md) · [← 上一课](02-api.zh-CN.md) · [转发字段参考](../reference/forwarding.zh-CN.md)

完成后，网关会把一个 TCP 端口和一个 UDP 端口原样转给后面的应用。数据库、扫码器或自定义协议没有 URL 可以匹配，适合用这种方式。

```text
             listen                    target
curl   ──TCP──▶ tauedge :18080 ──TCP──▶ 127.0.0.1:8080
probe  ──UDP──▶ tauedge :51821 ──UDP──▶ 127.0.0.1:51820
```

客户端连接 `listen`，网关连接 `target`，回复沿原路返回。

需要三个终端：A 运行网关，B 运行应用，C 编辑和测试。先停掉前两课的程序。

## 1. 启动应用

在终端 B 启动示例应用。它在 8080 提供一个 TCP 状态页，在 51820 把收到的 UDP 消息原样发回。

```sh
python3 -I -B examples/tutorial/origin.py serve
```

## 2. 写两个监听器

新建 `build/lab/forward.toml`。如果跳过了前两课，先运行 `mkdir -p build/lab`。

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

每个监听器只有一个固定目标。网关不解析内容，因此这里没有 `files` 和 `routes`。

在终端 A 检查并启动。

```sh
"$EDGE" check -c build/lab/forward.toml
"$EDGE" run -c build/lab/forward.toml
```

## 3. 测试两条路径

在终端 C 访问状态页，再用 `probe` 模拟扫码器，向 51821 发送一条 `hello`。

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
python3 -I -B examples/tutorial/origin.py probe
```

```text
{"origin": "demo", "path": "/"}
UDP 51821 -> 51820 -> hello
```

第 1 课访问 `/` 得到的是网页，这里得到的是应用返回的 JSON。区别在于 `type`：`reverse_proxy` 由网关读取路径，`tcp` 把整条连接交给应用。

## 4. 故意改错

把 `scanner` 的 `target` 改成没有服务的端口 `"127.0.0.1:51829"`，保存后重新运行第 3 步的两条命令。

状态页仍然正常，`probe` 等待 3 秒后报 `timed out`。UDP 没有建立连接的过程，目标写错时，客户端只会等不到回复。排查时先确认应用在监听，再核对 `target`。

改回 51820，确认 `probe` 恢复正常。

## 小结

| 需要 | 使用 |
|---|---|
| 按域名或路径选择去处 | `reverse_proxy` |
| 整条连接交给一个 TCP 服务 | `tcp` |
| 转发 UDP 消息，或已有的 QUIC、VPN 服务 | `udp` |

有多个后端时，可以把 `target` 换成带健康检查的[上游池](../reference/forwarding.zh-CN.md)。在终端 A 和 B 按 Ctrl+C 停止。

[← 启用 HTTPS 和 HTTP/3](02-api.zh-CN.md) · [下一课：网站与代理共用端口 →](04-shared.zh-CN.md)
