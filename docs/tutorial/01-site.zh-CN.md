# 发布第一个 HTTPS 站点

[教程目录](README.zh-CN.md)  /  01  ·  [English](01-site.md)  ·  [文档索引](../README.md)

先启动一个网关进程。第一次请求只读本地文件，API 暂时保持离线。

## 终端 A · 启动网关

使用[准备步骤](README.zh-CN.md)设置的 `EDGE`。先检查[站点配置](../../examples/gateway-site.toml)，再启动监听。

```sh
"$EDGE" check -c examples/gateway-site.toml
"$EDGE" run -c examples/gateway-site.toml
```

检查结果应包含 `ok (2 inbounds, 1 outbound, 1 file, services [gateway])`。让第二条命令保持运行。配置能被解析后，进程还需要在启动时实际绑定端口。

## 终端 B · 读取首页

```sh
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
```

在输出中找到 `Your site is live.`，与[首页源码](../../examples/www/index.html)对照。配置里的 `files.root` 是 `www`，相对 TOML 所在目录解析，所以网关读的是 `examples/www/index.html`。

访问地址使用证书对应的 `localhost`，`-4` 让客户端连接 IPv4 监听器。`--cacert` 只给这次请求指定示例 CA。示例私钥已公开，请保持回环监听，上线前换用自己的证书和私钥。

## 为什么有两个入口？

![TCP 与 UDP 使用相同端口号，各自按路径选择静态文件或 API 源站](../diagrams/request.svg)

HTTP/1.1 和 HTTP/2 走 TCP，HTTP/3 使用基于 UDP 的 QUIC。`http3_port` 负责向客户端通告端口，第二个 `[[inbound]]` 才真正打开 UDP 监听。修改网站路由时记得同步两个入口。

**可选验证** · 如果 `curl -V` 列出 HTTP2，执行下方命令，查找 `HTTP/2 200`。客户端支持 HTTP3 时，还可以将 `--http2` 换成 `--http3-only`。

```sh
curl --noproxy '*' -4fsS --http2 --cacert examples/tls/example-ca.pem -I https://localhost:18443/
```

**检查点** · 继续下一课时保持 A 运行。如果绑定失败，检查 `18443` 的 TCP 和 UDP 端口占用。只体验这一课的话，在 A 按 Ctrl+C 结束。

---

← [教程目录](README.zh-CN.md)  ·  [让站点和 API 共用入口](02-api.zh-CN.md) →
