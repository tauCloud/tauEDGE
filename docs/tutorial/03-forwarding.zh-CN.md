# 转发 TCP 和 UDP

[教程目录](README.zh-CN.md)  /  03  ·  [English](03-forwarding.md)  ·  [文档索引](../README.md)

保留终端 C 的源站。跳过第二课的读者请先在 C 运行 `python3 -I -B examples/tutorial/origin.py serve`。在 A 换用带两个固定目标的[网关配置](../../examples/gateway.toml)。

```sh
"$EDGE" check -c examples/gateway.toml
"$EDGE" run -c examples/gateway.toml
```

## 沿端口号看数据流

```text
client               tauedge run             origin.py
curl   ── TCP ──►    127.0.0.1:18080   ──►   127.0.0.1:8080
probe  ── UDP ──►    127.0.0.1:51821   ──►   127.0.0.1:51820
```

在 B 分别向两个入口发送一次请求。

```sh
curl --noproxy '*' -fsS http://127.0.0.1:18080/
python3 -I -B examples/tutorial/origin.py probe
```

预期输出如下。

```text
{"origin": "demo", "path": "/"}
UDP 51821 -> 51820 -> hello
```

**为什么同样访问 `/`，首页变成了 JSON？** 这里的入口转发整个 TCP 字节流，由 Python 源站读取 HTTP 请求并选择响应。第二课使用 `reverse_proxy`，EDGE 可以读取路径并直接返回文件。

UDP 探针向 `51821` 发送 `hello` 并校验收到的回显。即使 TCP 测试通过，UDP 回程也可能单独失败。`vpn-forward` 只是标签。本课的目标是回显服务。换成 VPN 端点时，密钥由该端点管理。

UDP 超时时，确认 C 仍在运行，并对照 `listen` 和 `target`。探针应发往 `51821`，直接发往 `51820` 会绕过 EDGE。

**检查点** · 在 A 和 C 分别按 Ctrl+C 停止服务。想尝试两个健康源站轮询，可查看 [gateway-pool.toml](../../examples/gateway-pool.toml)，它还需要一个运行在 `8081` 的服务。

---

← [让站点和 API 共用入口](02-api.zh-CN.md)  ·  [跟踪一次配置发布](04-cluster.zh-CN.md) →
