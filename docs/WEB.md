# 静态网站与 HTTP 反向代理

完整版和精简版 Gateway 都使用 `type = "reverse_proxy"` 发布网站。一个监听器可以同时提供本地文件和后端 API。静态站点无需额外的 HTTP 服务进程。下面是最小明文示例。

```toml
[node]
id = "web"
services = ["gateway"]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:8080"
files = { root = "public" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:9000"
```

把 `index.html` 放在配置文件同目录的 `public/` 下。访问 `/` 可查看首页，访问 `/api/users?q=1` 时原始路径和查询串会传给 9000 端口。

## 试用 HTTPS、HTTP/2 和 HTTP/3

仓库提供了[双监听示例](../examples/gateway-site.toml)和[示例首页](../examples/www/index.html)。在项目根目录运行以下命令。

```sh
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

在另一个终端测试。客户端需要支持对应的协议，可通过 `curl -V` 检查。

```sh
curl -4 --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
curl -4 --http2 --cacert examples/tls/example-ca.pem -I https://localhost:18443/
curl -4 --http3-only --cacert examples/tls/example-ca.pem https://localhost:18443/
```

示例的 `/api` 需要本机 8080 端口的应用。上线前替换公开的示例证书和私钥，并为 TCP 和 UDP 分别配置防火墙。不要在系统全局信任示例 CA。

| 入口 | 配置 |
| --- | --- |
| 明文 HTTP/1.1 | TCP 监听，省略 `[inbound.tls]` |
| HTTPS | TCP 监听，设置证书和私钥。默认 ALPN 为 `["h2", "http/1.1"]`，可以只保留其中一种 |
| HTTP/3 | 单独的 UDP 监听，设置证书和私钥。使用 `listen = "0.0.0.0:443/udp"` 或指定 `alpn = ["h3"]` |

HTTPS 入口的 `http3_port = 443` 让客户端通过 `Alt-Svc` 发现相同主机的 HTTP/3 服务，有效期一小时。这里填客户端可以访问的 UDP 端口。这个选项只生成响应头，UDP 入口需单独配置。对同一个网站，两个入口的路由、证书和访问策略应保持一致。上游的 `Alt-Svc` 会被移除。

TCP 443 仍可在 Gateway 前置 `tls_passthrough` 后按 SNI 区分站点与代理。HTTP/3 和 Hysteria 2 都使用 QUIC，须使用不同的 UDP 地址或端口。已有 Hysteria 2 占用 UDP 443 时，可令 HTTP/3 监听 UDP 8443 并在 HTTPS 配置中写 `http3_port = 8443`。

## 文件发布规则

`files` 可置于入站或单条路由。每个位置只能选 `files` 或 `target`。先选精确 Host，再按路径段匹配最长前缀。根级配置用于兜底。路由的挂载前缀会从文件路径去除，例如以下规则将 `/assets/logo.svg` 映射为 `dist/logo.svg`。命中后文件不存在会返回 404，不再进入其他路由。

```toml
[[inbound.routes]]
host = "www.example.org"
path = "/assets"
files = { root = "dist", index = "", max_file_bytes = 4194304, cache_control = "public, max-age=300" }
```

- `root` 相对定义该项的 TOML 文件解析，包含 `conf.d` 下的配置。使用独立、只放公开文件的目录。静态请求直接由本地处理，不经过出站路由或账号计量。不要用出站拒绝规则保护站点内容。
- `index` 默认 `index.html`，空字符串禁用目录首页。没有目录列表。拒绝隐藏文件、路径穿越和目录内的符号链接。
- 支持 GET、HEAD、MIME 类型、ETag、Last-Modified 和单段 Range。默认 `cache_control = "no-cache"`，留空不发送该头。
- 使用 PACE 的 `gateway::static_files`。每次同步读取完整文件，默认上限 8 MiB，可设为 1 字节到 64 MiB。过大文件返回 500。大文件或慢磁盘场景可使用独立文件源站。
- `check` 会尝试打开目录。重载时先准备新目录和证书，失败时保留现有监听器。原目录下更新文件直接生效，替换整个目录后可发送 SIGHUP 重新打开。

## 反向代理回源

入站和上游可以独立选择 HTTP 版本。以下写法均要求显式端口，目标只包含协议、主机和端口。IPv6 字面量使用方括号。

| `target` | 回源方式 |
| --- | --- |
| `127.0.0.1:9000` 或 `http://127.0.0.1:9000` | 明文 HTTP/1.1 |
| `https://api.example.org:443` | TLS 上的 HTTP/1.1 |
| `h2://api.example.org:443` | TLS 协商 h2 |
| `h3://api.example.org:443` | UDP 上的 QUIC 和 HTTP/3 |

TLS 回源验证服务器证书和目标主机名，默认使用系统信任根。私有 CA 可在 `[[inbound]]` 设置 `upstream_ca_file = "ca.pem"`，替换该监听器的回源信任根。TLS、ALPN 或路由失败均不会降级到明文或绕过节点直连。

每个代理请求通过节点路由单独建立上游会话。路由使用客户端 Host、`protocol = ["http"]` 和回源传输类型。HTTP/3 回源需要允许 UDP，其余回源需要 TCP。Gateway 复用 PACE 的 HTTP 协议组件和静态服务，保留 tauEDGE 的会话准入、出站选择与计量。客户端可并发复用 HTTP/2 和 HTTP/3 连接，上游连接按请求建立。

每个监听器最多 64 个客户端连接。HTTP/2 和 HTTP/3 每连接同时执行最多 8 个请求处理器。代理请求体上限 1 MiB，响应体上限 8 MiB，回源时限 30 秒。当前使用缓冲式请求和响应，不提供 h2c、CONNECT、WebSocket Upgrade 或流式转发。
