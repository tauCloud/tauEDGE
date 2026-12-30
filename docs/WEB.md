# 静态网站与 HTTP 反向代理

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/web.zh-CN.md) / [Reference](reference/web.md)

**Web serving**　Start with [a working site](tutorial/01-site.md). Use `files` to serve a public directory and `routes` to select origins. Keep both listener configurations aligned when adding HTTP/3.

[HTTPS and HTTP/3](#试用-httpshttp2-和-http3) · [Share a site with WAVE](#网站与独立代理) · [File rules](#文件发布规则) · [Origins](#反向代理回源) · [Caching](#多节点分发和公开资源缓存) · [Connection pools](#回源连接池) · [Streaming](#流式转发) · [WebSocket and gRPC](#websocket-和原生-grpc)

网关使用 `type = "reverse_proxy"` 发布网站。一个监听器可以同时提供本地文件和后端 API。静态站点无需额外的 HTTP 服务进程。下面是最小明文示例。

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

![同一域名的 TCP 与 UDP 请求经过各自入口，按路径选择文件或 HTTP 源站](diagrams/request.svg)

首页可独立运行。`/api` 需要本机 8080 端口的应用。[反代练习](tutorial/02-api.zh-CN.md)提供可直接运行的源站，并演示如何通过日志判断请求走向。

上线前替换公开的示例证书和私钥，并为 TCP 和 UDP 分别配置防火墙。不要在系统全局信任示例 CA。

| 入口 | 配置 |
| --- | --- |
| 明文 HTTP/1.1 | TCP 监听，省略 `[inbound.tls]` |
| 明文 HTTP/2 | TCP 监听，设置 `h2c = true` 并省略 `[inbound.tls]`，只接收直接发送 HTTP/2 前言的客户端 |
| HTTPS | TCP 监听，设置证书和私钥。默认 ALPN 为 `["h2", "http/1.1"]`，可以只保留其中一种 |
| HTTP/3 | EDGE 直接终止 QUIC 时，为 UDP 监听设置证书和私钥，使用 `listen = "0.0.0.0:443/udp"` 或指定 `alpn = ["h3"]`。与 Hysteria 2 共享端口时使用下面的 WAVE 配置 |

HTTPS 入口的 `http3_port = 443` 让客户端通过 `Alt-Svc` 发现相同主机的 HTTP/3 服务，有效期一小时。这里填客户端可以访问的 UDP 端口。这个选项只生成响应头，UDP 入口需单独配置。对同一个网站，两个入口的路由、证书和访问策略应保持一致。上游的 `Alt-Svc` 会被移除。

TCP 443 仍可在 Gateway 前置 `tls_passthrough` 后按 SNI 区分站点与代理。

## 网站与独立代理

使用 [WAVE](../examples/site-wave.toml) 0.1.0-alpha.3 或更高版本和独立的 [EDGE](../examples/site-and-gateway.toml)。示例在同一台主机上使用 TCP 和 UDP 的 **18443** 端口。先停止上面的双监听示例，再从仓库根目录打开三个终端，分别运行以下命令。已有本机 8080 站点时省略第一条。

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory examples/www
tauwave run -c examples/site-wave.toml
tauedge run -c examples/site-and-gateway.toml
```

| 客户端入口 | 分发方式 | 后续连接 |
| --- | --- | --- |
| TCP 18443，HTTPS | EDGE 根据 SNI `localhost` 转给自身 TCP 18444 | HTTP/1.1 或 HTTP/2 终止后回源 8080，`Alt-Svc` 公告 UDP 18443 |
| TCP 18443，AnyTLS | EDGE 根据 SNI `proxy.example.org` 透传到 WAVE TCP 18445 | WAVE 验证用户并按代理策略转发 |
| UDP 18443，HTTP/3 | EDGE 原样转发到 WAVE UDP 18447，由 WAVE 终止 QUIC | WAVE 通过 `http3_gateway = "127.0.0.1:18446"` 把网站请求交给 EDGE 的明文 HTTP 监听，再回源 8080 |
| UDP 18443，Hysteria 2 | 与 HTTP/3 使用同一个 UDP 套接字和证书 | WAVE 保留所有 Host 上的 `POST /auth`，认证成功后接管这条连接，失败返回 404，网站收不到认证请求 |

示例的两个网站监听都只接受 `localhost`，其他 Host 返回 404。可重复上面的三条 curl 命令验证网站。使用 `--http3-only` 能避免客户端自动退回 TCP。即使 WAVE 停止，TCP 网站仍然可用，此时 HTTP/3 和代理不可用。

**证书和访问边界**。示例证书可验证 `localhost`，不覆盖 `proxy.example.org`。测试 AnyTLS 时请为该域名单独配置可信证书和对应私钥，客户端拨号到 `127.0.0.1:18443`，设置相应的 SNI。不要关闭证书验证。正式部署时更换全部示例凭据、证书和域名，同时更新两处网站 Host 路由。

`http3_gateway` 默认关闭。它只接受 `127.0.0.1:端口` 或 `[::1]:端口`，端口必须非零。这个 HTTP 入口只应发布公开网站，不能指向管理接口。WAVE 可读取网站明文，会保留 Host、路径、查询串及应用认证信息，过滤 Hysteria 凭据和常见的伪造转发头。EDGE 看到的是回环连接。更换或删除目标会重启对应的 QUIC 监听，现有客户端需重连。无效配置重载保留原设置。需要网站处理 `POST /auth`、使用 `obfs`、`realm` 或 `masquerade` 时，请将 HTTP/3 和 Hysteria 2 分开监听。更多限制见[共享 QUIC 入口](NODE_ACCESS.md#共享-quic-入口)。

[回环测试脚本](../scripts/e2e_site_gateway.py)使用两份示例、临时端口和 OpenSSL 生成的独立 AnyTLS 测试证书，并发验证网站和代理。系统 curl 缺少 HTTP/3 时，用 `CURL_BIN` 指定支持该协议的可执行文件，或运行[独立的 Go 联调测试](../scripts/h3check/gateway_test.go)。

```sh
python3 -I scripts/e2e_site_gateway.py /path/to/tauedge /path/to/tauwave
```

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
| `h2c://127.0.0.1:50051` | 明文 HTTP/2，直接发送连接前言 |
| `h3://api.example.org:443` | UDP 上的 QUIC 和 HTTP/3 |

TLS 回源验证服务器证书和目标主机名，默认使用系统信任根。私有 CA 可在 `[[inbound]]` 设置 `upstream_ca_file = "ca.pem"`，替换该监听器的回源信任根。TLS、ALPN 或路由失败均不会降级到明文或绕过节点直连。

## 多节点分发和公开资源缓存

在 `[[inbound.routes]]` 中选择 `files` 发布静态目录、`target` 指定固定回源地址，或使用 [`origins` 读取 PORT 签名目录](DISTRIBUTION.md#签名目录与自动选源)。固定目标回源失败时通常返回 502。目录路由每次请求先选源，所有候选不可用时返回 503。两种模式都不需要在网关中编译 PORT。

```toml
[[inbound.routes]]
path = "/assets"
target = "127.0.0.1:8080"
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }
```

- 默认关闭。HTTP 回源路由设置 `cache.max_bytes` 开启，每条路由最多 256 MiB、1024 项。单个对象默认 256 KiB，最多 4 MiB 且不能大于预算。过期时间默认 60 秒，可设 1 至 86400 秒。并发填充另留一份同等大小的正文预算，超过时仅转发。缓存预算不等于进程内存上限。
- 只对公开、内容稳定的文件启用。无查询、无正文的普通 GET 可以命中，带 Cookie、Authorization、Range、条件头、自定义头、Cache-Control 或升级请求的流量绕过。只接收完整的 200 响应，要求源站明确返回 `Cache-Control: public, max-age=N`。不接受额外缓存指令、Vary、Set-Cookie、Age、压缩编码、尾部字段或部分内容。沿用源站新鲜期并受本地时限约束，命中时发送 Age。路径建议使用内容版本。
- 先按当前策略授权，拒绝时不访问缓存。路由无法稳定复用时直接按正常转发流程处理，例如有动态出站选择器或会话限制。缓存仅在同一站点路由、配置代际、出站、服务标签、Host 和请求目标之间共享。未命中时继续流式转发，成功完成后才写入缓存。签名目录路由还会检查注册、站点和对象版本。固定目标没有目录版本信息，可使用带版本的资源路径。
- 网关通过 PACE 高层反代转发请求，并在每次查询缓存前应用当前的路由和授权策略。

## 回源连接池

首次拨号通过 tauEDGE 的会话准入、路由、出站和计量。域名规则看客户端 Host，协议规则使用 `protocol = ["http"]`，网络规则看回源传输。HTTP/3 回源需要 UDP，其余回源需要 TCP。

[PACE 1.3.3 高层反代](https://github.com/TabNahida/PACE/issues/66) 按工作线程和回源服务管理连接池。HTTP/1.1 每个池最多保留 16 条空闲连接，最多 64 条活动连接。HTTP/2 和 HTTP/3 的复用范围上限保持 64。空闲达到 30 秒后不再复用。客户端断开后，其专属回源不再匹配新连接，旧套接字可能留在池中直到淘汰。只有客户端连接、规范化的 Host、上游地址和端口、协议、信任根与路由代际都相同才会复用。HTTP/1.1 按顺序复用，HTTP/2 和 HTTP/3 支持并发流。统计中的一个回源会话可承载多个请求。上游关闭空闲 HTTP/1.1 连接时，仅对明确无请求体且未收到任何响应字节的 GET、HEAD 尝试一次重新拨号。

存在动态选择器、URL 测速组、路由阶段 DNS 解析或对应会话限制时，逐请求重新准入并选路。配置代际切换后旧连接不再接收新请求。

## 流式转发

三种入站协议均可向三种上游版本流式上传和下载。每次等待写入完成再继续读取，支持大文件和分段推送。tauEDGE 通过路由回调提供节点选定的 TCP、TLS 或 QUIC 连接和正文限制。PACE 统一处理协议转换、流式读写和尾部字段。

默认不限制代理正文总字节数。要保留先前的 1 MiB 请求和 8 MiB 响应限制，可在入站下设置以下字段。

```toml
max_request_bytes = 1048576
max_response_bytes = 8388608
```

已知长度超限时请求返回 413，回源响应返回 502。未知长度按实际传输累计，前面的数据可能已经转发。响应头发送后遇到错误会中断该流，避免将截断的内容当成成功响应。

每个网站监听器最多 64 个客户端连接。HTTP/2 和 HTTP/3 每连接最多 8 个并发处理器。接收请求限时 5 分钟。回源到收到响应头或完成升级握手限时 30 秒，流式响应开始后连续 30 秒无进展会取消该请求。静态文件仍受 `max_file_bytes` 限制。

## WebSocket 和原生 gRPC

[完整配置](../examples/gateway-web.toml)在同一个 HTTPS 端口提供 HTTP、WebSocket 和 gRPC。保留 `alpn = ["h2", "http/1.1"]`，在该监听器的 `routes` 数组中分别配置回源。

```toml
routes = [
    { host = "localhost", path = "/ws", target = "http://127.0.0.1:8082" },
    { host = "localhost", path = "/example.Echo", target = "h2c://127.0.0.1:50051" },
]
```

### WebSocket

客户端连接 `wss://localhost:18443/ws` 时，Gateway 在 HTTP/1.1 上处理 WebSocket 13 升级。回源使用 `http://` 或 `https://`，也支持明文 HTTP/1.1 入口。升级请求和普通请求走相同的选路、准入与计量。源站会收到原始路径、查询串、Origin、Cookie、Authorization 和子协议列表，Host 按回源地址填写。

Gateway 为每次握手新建独立连接，由 PACE 高层反代验证源站的 101、挑战应答和子协议，保留两端与握手一起到达的帧。源站拒绝升级时，Gateway 返回原始 HTTP 状态、过滤后的响应头和正文。拒绝正文由 PACE 缓冲，最多 1 MiB，若配置了更小的 `max_response_bytes` 则使用该值。拒绝正文超限或升级响应无效时返回 502。握手成功后由 PACE 双向转发，连续空闲 10 分钟关闭连接。HTTP 正文字节上限不适用于升级后的帧。

目前不协商压缩等 WebSocket 扩展，也不支持普通 CONNECT 或 HTTP/2、HTTP/3 扩展 CONNECT。

### gRPC

按 `/包名.服务名` 或完整的 `/包名.服务名/方法名` 匹配。例如 `/example.Echo/Send` 会命中上面的第二条路由，源站收到完整方法路径。入口与源站都必须使用 HTTP/2。跨主机回源可配置 `h2://rpc.example.org:443`。明文 `h2c` 适合回环或可信内网，使用独立的 TCP 入口，不能与 TLS 同时启用，也不接受 HTTP/1.1 的 h2c Upgrade。

原生 gRPC 的 POST 请求使用 `application/grpc` 或 `application/grpc+...`。Gateway 在 HTTP/2 连接池上转发消息流、超时、元数据和尾部字段，支持一元调用、双向流以及只有状态的错误响应。不会在 gRPC-Web 与原生 gRPC 之间转换。上述请求接收时限、回源空闲时限及正文限制也适用于 RPC。两端均使用 PACE 的[按数据传输进度计算的 PING 限额](https://github.com/TabNahida/PACE/issues/64)。[仅状态的错误响应](https://github.com/TabNahida/PACE/issues/65)由 PACE 在首个 HEADERS 帧结束流，保留 gRPC 状态和尾部元数据。

### gRPC 持续回显

使用独立的 grpc-go v1.86.0 客户端和源站，入口及回源均用 h2c。默认混合短消息和 16 KiB 消息，持续复用连接，同时验证 HTTP/1.1 空闲回源重连。可单独选择 `small`（动态窗口小消息）或 `small-fixed`（两端固定窗口小消息）。

```sh
TAUEDGE_BIN="$PWD/bin/tauedge" TAU_HTTP_SOAK=2h TAU_GRPC_PROFILE=mixed \
  go test -C scripts/h3check -mod=readonly -count=1 -timeout 130m -v -run '^TestGatewayEndurance$' .
```

PACE 1.4.1 在 macOS arm64 和 Debian x86_64 上使用默认流控以约 10 ms 间隔发送连续小消息时，观察到第 32 条附近出现 INTERNAL_ERROR。两端均使用固定窗口时短测通过。单流复现中观察到第 33 个 PING 之后出现 GOAWAY 11，已报告 [PACE #114](https://github.com/TabNahida/PACE/issues/114)。保留默认限额，固定窗口组独立记账。
