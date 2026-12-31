# 发布网站和反向代理

[English](WEB.md) · [文档目录](README.zh-CN.md) · [本机试用](tutorial/site.zh-CN.md) · [字段、限制与错误码](reference/web.zh-CN.md)

本页按任务介绍怎样发布网站、接入源站、开启缓存，以及代理 WebSocket 和 gRPC。字段默认值、匹配规则、运行限制和错误码统一放在[技术参考](reference/web.zh-CN.md)。

[最小站点](#发布一个最小站点) · [HTTPS 和 HTTP/3](#启用-httpshttp2-和-http3) · [文件目录](#单独发布一个文件目录) · [加密回源](#通过-tls-连接源站) · [缓存](#缓存公开资源) · [WebSocket 和 gRPC](#代理-websocket-和-grpc) · [与代理共用端口](#与代理共用一个端口)

## 发布一个最小站点

用 `type = "reverse_proxy"` 同时提供本地文件和后端 API。把以下内容保存为 `site.toml`，在旁边新建 `public/` 目录，放入 `index.html`。

```toml
[node]
id = "web"
services = ["gateway"]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "public" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:9000"
```

```sh
tauedge check -c site.toml
tauedge run -c site.toml
```

访问 `http://127.0.0.1:18080/` 得到首页。`/api/users?q=1` 会带着原始路径和查询串转给 9000 端口。

`public/` 里只放公开文件。静态请求由网关直接读取，出站拒绝规则保护不了这个目录。

## 启用 HTTPS、HTTP/2 和 HTTP/3

仓库里的[双监听示例](../examples/gateway-site.toml)在同一个端口号上同时监听 TCP 和 UDP。从仓库根目录运行。

```sh
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

在另一个终端逐个验证协议。先用 `curl -V` 确认客户端支持 HTTP2 和 HTTP3。

```sh
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
curl --noproxy '*' -4fsS --http2 --cacert examples/tls/example-ca.pem https://localhost:18443/
curl --noproxy '*' -4fsS --http3-only --cacert examples/tls/example-ca.pem https://localhost:18443/
```

三次都应返回包含 `Your site is live.` 的首页。`/api` 还需要 8080 上的应用，可以用[示例订单服务](tutorial/site.zh-CN.md#接上订单服务)。

![同一域名的 TCP 与 UDP 请求经过各自入口，按路径选择文件或 HTTP 源站](diagrams/request.zh-CN.svg)

上线前逐项检查。

- 换掉公开的示例证书和私钥。不要在系统中全局信任示例 CA。
- 分别放行 TCP 和 UDP 端口。
- 让两个监听器的路由、证书和访问策略保持一致，否则浏览器换个协议就会得到不同结果。
- 把 `http3_port` 设为客户端实际访问的 UDP 端口。它只负责通告，真正接收 HTTP/3 的是 UDP 监听器。

重载时，网关先准备好新的目录和证书，再切换监听器，失败则保留现有站点。在原目录里更新文件会直接生效。替换整个目录后，发送 SIGHUP 让网关重新打开它。

## 单独发布一个文件目录

`files` 也可以写在单条路由上。以下规则把 `/assets/logo.svg` 映射到 `dist/logo.svg`，并让浏览器缓存五分钟。`index = ""` 关闭目录首页。

```toml
[[inbound.routes]]
host = "www.example.org"
path = "/assets"
files = { root = "dist", index = "", cache_control = "public, max-age=300" }
```

命中这条路由后，文件不存在就返回 404，不会再尝试其他路由。单个文件默认上限为 8 MiB，每次请求都会完整读入。需要提供大文件，或者磁盘较慢时，改用独立的文件源站。

## 通过 TLS 连接源站

`target` 的前缀决定回源协议，与访客使用的协议无关。例如 `https://api.example.org:443` 通过 TLS 使用 HTTP/1.1，`h2://` 使用 HTTP/2。完整列表见[回源参考](reference/web.zh-CN.md#回源)。

网关会验证源站证书和 `target` 中的主机名，默认使用系统信任根。源站使用私有 CA 时，在 `[[inbound]]` 中指定它。

```toml
upstream_ca_file = "origin-ca.pem"
```

源站还要验证网关身份，或者需要限制每条路由允许哪些节点读取时，参见[节点直连](DISTRIBUTION.md#节点直连)。从多个 tauPORT 源站中自动选择时，使用[签名目录](DISTRIBUTION.md#签名目录与自动选源)。

## 缓存公开资源

只给所有人看到的内容都相同的资源开启缓存。最好在路径里带上内容版本，更新时换新路径。

```toml
[[inbound.routes]]
path = "/images"
target = "127.0.0.1:9000"
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }
```

源站必须明确返回 `Cache-Control: public, max-age=N`，不带其他指令。用不带 Cookie 和查询串的 GET 连续请求两次，命中时响应会带 `Age` 头。

```sh
curl --noproxy '*' -fsS -o /dev/null -D - http://127.0.0.1:18080/images/logo.svg
```

第二次仍然回源时，对照[缓存条件](reference/web.zh-CN.md#缓存)。缓存和 `files.cache_control` 互不影响，后者只控制浏览器。

## 代理 WebSocket 和 gRPC

[完整示例](../examples/gateway-web.toml)在同一个 HTTPS 端口提供 HTTP、WebSocket 和 gRPC。保留监听器的 `alpn = ["h2", "http/1.1"]`，再分别配置路由。

```toml
[[inbound.routes]]
host = "localhost"
path = "/ws"
target = "http://127.0.0.1:8082"

[[inbound.routes]]
host = "localhost"
path = "/example.Echo"
target = "h2c://127.0.0.1:50051"
```

| 协议 | 入口 | 源站 |
|---|---|---|
| WebSocket | HTTP/1.1，明文或 TLS | `http://` 或 `https://` |
| gRPC | HTTP/2 | `h2c://` 或 `h2://` |

gRPC 按 `/包名.服务名` 匹配，`/example.Echo/Send` 会命中上面的第二条路由。跨主机回源时使用 `h2://`。明文 `h2c` 只用于回环或可信内网。

默认不限制代理正文的总大小。需要限制时，在 `[[inbound]]` 下设置。对 gRPC，上限按整个流累计。对 WebSocket，升级成功后不再适用。

```toml
max_request_bytes = 1048576
max_response_bytes = 8388608
```

## 与代理共用一个端口

网站可以和 AnyTLS、Hysteria 2 共用同一个端口号。TCP 上由 tauEDGE 按 SNI 分流，UDP 上由 [tauWAVE](https://github.com/tauCloud/tauWAVE) 处理 QUIC，再把网站请求交回 tauEDGE。[网站与代理共用端口](tutorial/shared-port.zh-CN.md)解释了每一条路径，这里只列部署步骤。需要 tauWAVE 0.1.0-alpha.3 或更高版本。

1. 停止上面的双监听示例。从仓库根目录在三个终端分别启动源站、[tauWAVE](../examples/site-wave.toml) 和 [tauEDGE](../examples/site-and-gateway.toml)。

   ```sh
   python3 -m http.server 8080 --bind 127.0.0.1 --directory examples/www
   ```

   ```sh
   tauwave run -c examples/site-wave.toml
   ```

   ```sh
   tauedge run -c examples/site-and-gateway.toml
   ```

2. 用上面的三条 curl 命令验证网站。`--http3-only` 可以防止客户端退回 TCP。
3. 给代理域名配置单独的证书。示例证书只覆盖 `localhost`，不覆盖 `proxy.example.org`。不要关闭证书验证。
4. 部署时更换全部示例凭据、证书和域名，同时更新 tauEDGE 两个网站监听器的 Host 路由。

tauWAVE 停止时，TCP 网站仍可访问，HTTP/3 和代理会中断。网站自己需要处理 `POST /auth`，或 Hysteria 2 要使用 `obfs`、`realm`、`masquerade` 时，请把 HTTP/3 和 Hysteria 2 分开监听。tauWAVE 能看到网站明文，部署前先读[共享 QUIC 入口的安全边界](NODE_ACCESS.md#共享-quic-入口)。
