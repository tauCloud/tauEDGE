# 让站点和 API 共用入口

[教程目录](README.zh-CN.md)  /  02  ·  [English](02-api.md)  ·  [文档索引](../README.md)

沿用[第一课](01-site.zh-CN.md)的站点。现在要判断两条路径分别由哪个进程处理。请在仓库根目录再打开一个终端。

## 终端 C · 启动源站

```sh
python3 -I -B examples/tutorial/origin.py serve
```

等待出现 `Ready on 127.0.0.1 (HTTP 8080, UDP 51820)`。[示例源站](../../examples/tutorial/origin.py)只响应 `/` 和 `/api/status` 两个 HTTP 路径，UDP 套接字留给下一课。它不会对外提供仓库文件。

## 终端 B · 对比直连与反代请求

```sh
curl --noproxy '*' -fsS 'http://127.0.0.1:8080/api/status?via=edge'
curl --noproxy '*' -4fsS --cacert examples/tls/example-ca.pem 'https://localhost:18443/api/status?via=edge'
```

两次请求应返回同一段 JSON。终端 C 应出现两条 GET 记录。

```json
{"origin": "demo", "path": "/api/status?via=edge"}
```

第一次请求确认源站能响应。第二次请求通过 HTTPS 到达 EDGE，网关终止 TLS，匹配 `/api` 路由，再通过本机 HTTP 把原始路径和查询串转给源站。这条 HTTP 路由里的裸 `host:port` 表示明文回源。

## 只改变请求路径

```sh
curl --noproxy '*' -4fsS --cacert examples/tls/example-ca.pem https://localhost:18443/
```

这次返回 HTML，终端 C **不会新增请求**。网关的默认文件处理器直接响应了 `/`。还可以在 C 按 Ctrl+C 停掉源站，观察 API 请求失败、首页仍然可用。进入下一课前重新启动 C。

直连失败时先检查 C 和 `8080`。仅 HTTPS 请求失败时检查证书、TCP 入口和 [gateway-site.toml](../../examples/gateway-site.toml) 的路由。跨主机回源可参考[节点直连与 TLS](../DISTRIBUTION.md)。

**检查点** · 在 A 按 Ctrl+C 停掉网关，保留 C 的示例源站。到此结束的话，也请停止 C。

---

← [发布第一个 HTTPS 站点](01-site.zh-CN.md)  ·  [转发 TCP 和 UDP](03-forwarding.zh-CN.md) →
