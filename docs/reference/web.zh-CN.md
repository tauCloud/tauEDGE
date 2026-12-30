# 网站与反向代理

[参考手册](README.zh-CN.md) · [English](web.md) · [建站教程](../tutorial/01-site.zh-CN.md) · [TCP、UDP 与 TLS 透传](forwarding.zh-CN.md)

`reverse_proxy` 按每个 HTTP 请求的 **Host 和路径** 选择本地文件或源站。客户端和源站可以使用不同版本的 HTTP。例如，浏览器用 HTTPS 打开首页时，网关可以直接读取本地文件，再把页面发起的 `/api` 请求通过 HTTP/1.1 交给本机服务。

[监听器](#监听器) · [TLS](#tls) · [匹配顺序](#匹配顺序) · [本地文件](#本地文件) · [回源](#回源) · [缓存](#缓存) · [连接复用与限制](#连接复用与限制) · [WebSocket](#websocket) · [gRPC](#grpc) · [错误](#错误)

**可运行示例。** 在仓库根目录使用包含 `gateway` 的构建。[gateway-site.toml](../../examples/gateway-site.toml) 在回环地址同时监听 TCP 和 UDP。查看首页无需启动源站，示例证书与密钥仅供本机测试。

```sh
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

另开终端，响应应包含 [www/index.html](../../examples/www/index.html) 中的 `Your site is live.`。如果 curl 支持 HTTP/3，将 `--http1.1` 换成 `--http3-only` 可单独验证 UDP。

```sh
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
```

## 监听器

独立网关可在 `[node]` 中设置 `services = ["gateway"]`。下表字段属于 `[[inbound]]`，请写在 `[inbound.tls]` 或 `[[inbound.routes]]` **之前**。TOML 会把新表头之后的字段归入新表。

| 字段 | 类型与默认值 | 约束 |
| --- | --- | --- |
| `tag` | 字符串，必填 | 非空，入站间唯一 |
| `type` | 字符串，必填 | `"reverse_proxy"` |
| `listen` | 字符串，必填 | `IP:端口` 或 `[IPv6]:端口`，可加 `/tcp` 或 `/udp`。端口 0 表示选取空闲端口 |
| `target` / `files` | 字符串 / 表，默认无 | 最多选一个作为兜底。不设兜底时至少配置一条路由 |
| `routes` | 表数组，默认无 | 可写成内联数组或多段 `[[inbound.routes]]` |
| `h2c` | 布尔值，`false` | `true` 仅用于明文 TCP，客户端须直接发送 HTTP/2 连接前言。不接受 HTTP/1.1 Upgrade |
| `http3_port` | 整数，默认无 | 取值 1–65535，仅限 TCP 上的 HTTPS。发送 `Alt-Svc: h3=":端口"; ma=3600` |
| `max_request_bytes` / `max_response_bytes` | 整数，省略时不限总量 | 非负整数，分别限制单次回源的请求和响应正文，单位为字节。静态文件另有限制 |

## TLS

明文 TCP 默认提供 HTTP/1.1。添加 `[inbound.tls]` 后，网关负责终止 TLS。UDP 必须启用 TLS。显式指定的传输层后缀要与 ALPN 一致。

| `[inbound.tls]` 字段 | 类型与默认值 | 约束 |
| --- | --- | --- |
| `enabled` | 布尔值，`true` | 此处不接受 `false`。使用明文时省略整个表 |
| `certificate_path` 或 `certificate` | 字符串，必选一个 | 文件路径或内联 PEM 证书链，叶证书在前 |
| `key_path` 或 `key` | 字符串，必选一个 | 文件路径或内联 PEM 私钥，须未加密且与叶证书匹配 |
| `alpn` | 字符串数组，TCP 默认 `["h2", "http/1.1"]`，UDP 默认 `["h3"]` | TCP 可按偏好填写其中一个或两个，不可重复。UDP 仅允许 `h3` |

**增加 HTTP/3。** `http3_port` 只负责通告端口。另建一个使用 `/udp` 或 `alpn = ["h3"]` 的监听器，并分别配置路由、证书和限制。两种传输可以使用同一个端口号。网关会移除源站的 `Alt-Svc`。TCP 上的 HTTPS 请求成功，仍需单独验证 HTTP/3。

### 客户端与源站身份

以下均为 **监听器** 的可选字符串字段。相对路径以定义该字段的 TOML 文件所在目录为准。

| `[[inbound]]` 字段 | 设置后的行为 |
| --- | --- |
| `client_ca_file` | TLS 握手时强制验证客户端证书。仅限独立 TLS TCP 监听器，不可设置 `http3_port` |
| `upstream_ca_file` | 替换此监听器回源时使用的系统信任根。网关验证 `target` 中的主机名 |
| `upstream_certificate_path` + `upstream_key_path` | 网关向单个源站出示客户端证书。两项和 `upstream_ca_file` 必须同时设置。限 TCP，不可设置 `http3_port`，只能有一个 `https://` 或 `h2://` 目标。可单设兜底，也可只写一条路由且不设兜底 |

需要按路由授权时，配置 `client_ca_file`，取消兜底，并给**每条路由**设置 `readers`。每组包含 1–256 个表，每项指定远端 `node`（字符串，1–128 字节）、`certificate_path`（字符串），可选 `expires_at`（正整数，Unix 秒）。网关逐请求核对叶证书公钥。同一路由内公钥不可重复，跨路由的同一公钥只能对应一个节点。仅允许不带 Upgrade 的 GET 与 HEAD。拒绝后终止匹配。可对照[双向 TLS 测试](../../scripts/e2e_peer_tls.py)。

## 匹配顺序

每条 `[[inbound.routes]]` 可填写两个字符串。`host` 默认 `""`，匹配所有合法主机。`path` 默认 `"/"`。每条路由从 `files`、`target`、`origins` 中选择一个目的地。只有回源路由可以添加 `cache`。

1. 在路径匹配的路由中，先选精确 Host，再选未限定 Host 的路由。每组内取匹配路径最长的那条。声明顺序不影响结果。
2. 前缀按完整路径段匹配。`/api` 能匹配 `/api` 和 `/api/users`，不能匹配 `/apiv2`。匹配时区分大小写，忽略查询串和末尾单个斜杠。
3. 都未命中才使用监听器的兜底配置。没有兜底则返回 404。命中后文件缺失、访问被拒或回源失败均不会改走其他路由。

**监听器片段。** 下例假设配置文件旁有 `www` 目录，另有两个独立的 HTTP 服务。

```toml
[[inbound]]
tag = "store"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "www" }
routes = [
    { path = "/api/orders", target = "127.0.0.1:9000" },
    { host = "shop.test", path = "/api", target = "127.0.0.1:9001" },
    { path = "/assets", files = { root = "www", index = "" } },
]
```

| 客户端 Host | 请求目标 | 处理结果 |
| --- | --- | --- |
| `SHOP.test:18080` | `/api/orders/42?full=1` | 精确主机优先，9001 收到完整的 `/api/orders/42?full=1` |
| `other.test` | `/api/orders/42` | 9000 收到 `/api/orders/42` |
| `shop.test` | `/assets/index.html` | 去掉挂载前缀，读取 `www/index.html` |
| `shop.test` | `/apiv2` | 走兜底，查找 `www/apiv2` |

**校验规则。** `host` 填域名或 IP，不带端口、方括号和通配符。网关匹配时去掉请求端口，规范化 IP，将域名转为小写并忽略末尾的点。`path` 必须是绝对路径，不含查询串或片段。连续斜杠、单独的 `.` 或 `..` 路径段、反斜杠、非法转义，以及编码后的点、斜杠或反斜杠都会被拒绝。其余合法转义按原文匹配。规范化后重复的 `(host, path)` 组合无法通过配置校验。

## 本地文件

`files` 可以配置在监听器或单条路由上。静态请求在本地处理，跳过出站选路与计量。目录里只放公开文件，出站阻断规则无法保护该目录。

| `files` 字段 | 类型与默认值 | 含义 |
| --- | --- | --- |
| `root` | 字符串，必填 | 目录的绝对路径或相对于定义它的 TOML 文件的路径，`conf.d` 中的配置也遵循此规则 |
| `index` | 字符串，`"index.html"` | 单个非隐藏文件名。`""` 禁用目录首页。不提供目录列表 |
| `cache_control` | 字符串，`"no-cache"` | HTTP Cache-Control 响应头的值。`""` 省略此头。不可含控制字符 |
| `max_file_bytes` | 整数，8388608 | 范围 1–67108864 字节。每次同步读完整个文件，文件过大时返回 500 |

支持 GET、HEAD、ETag、Last-Modified 和单段字节范围请求。拒绝隐藏文件和目录内的符号链接。`check` 会尝试打开根目录。在原目录内更新文件立即生效，替换整个目录后需要重载。重载失败时原站点继续服务。

## 回源

固定 `target` 是字符串，必须显式写入主机和 1–65535 的端口。IPv6 地址用方括号包围。不带凭据、路径、查询串或片段。回源协议由目标前缀决定，与入口协议相互独立。

| `target` 示例 | 回源连接 |
| --- | --- |
| `127.0.0.1:9000` 或 `http://[::1]:9000` | 明文 TCP 上的 HTTP/1.1 |
| `https://api.example.org:443` | TLS 上的 HTTP/1.1 |
| `h2://api.example.org:443` | TLS 上的 HTTP/2，ALPN 为 `h2` |
| `h2c://127.0.0.1:50051` | 明文 TCP 上的 HTTP/2，直接发送连接前言 |
| `h3://api.example.org:443` | UDP 上的 QUIC 和 HTTP/3 |

**两处 Host 各取什么值？** 节点选路使用规范化的客户端 Host、协议 `http` 和回源传输层（`h3` 用 UDP，其余用 TCP）。源站收到的 Host 则按回源地址填写，方法、路径、查询串和正文保留原样。网关移除逐跳字段及不可信的转发、身份和改写提示头，包括 `Forwarded`、`X-Forwarded-*`、`X-Real-IP`、`X-Original-URL` 等，也不会另加客户端 IP 头。

### 已注册的源站

在单条路由上设置 `origins` 即可读取独立 tauPORT 提供的签名目录。网关通过本机 HTTP/1.1 连接交接请求，出站必须为直连。即使复用客户端连接，网关仍会逐请求选择可用源站。已发出的请求失败后不会重放到另一候选源站。

- `origins` 是包含 1–16 个表的数组。每项必填八个字符串。`tag` 在路由内唯一，`node` 表示 PORT 服务端，`peer` 表示发布端，各项的 `account` 与 `site` 必须一致。`target` 只能是 `127.0.0.1:端口` 或 `[::1]:端口`。各项使用不同的快照路径 `file`，快照和 `key_file` 都放在公开目录之外。可用候选先比较优先级数值（小者优先），再优先选择本地域，最后综合负载、在途请求、延迟和带宽。详见[签名目录配置](../DISTRIBUTION.md#签名目录与自动选源)。
- **构建边界。** EDGE 默认版和启用 TIDE 的命令行版均未内嵌 tauPORT，都会拒绝旧路由字段 `tunnels`。签名目录使用 `origins`，固定交接地址使用 `target`。见[构建配置](../../xmake.lua)和[服务校验](../../gateway/runtime/edge/config/config.cpp)。

## 缓存

**路由片段。** 仅对所有读者收到相同内容的公开资源开启内存缓存。缓存默认关闭。`files.cache_control` 单独控制客户端缓存。

```toml
[[inbound.routes]]
path = "/images"
target = "127.0.0.1:9000"
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }
```

| `cache` 字段 | 整数默认值 | 范围（含端点） |
| --- | --- | --- |
| `max_bytes` | 必填 | 1–268435456 字节，每个工作线程的每条路由独立计算，最多 1024 项。并发写入时最多另预留一份 `max_bytes` |
| `max_object_bytes` | 262144 | 1–4194304 字节，不超过 `max_bytes` |
| `ttl_seconds` | 60 | 1–86400 秒 |

**为什么第二次请求仍然回源？**

1. 对注册源站先选源，再按当前出站策略授权，最后才查缓存。无法确定稳定出站时跳过缓存。缓存键区分策略代际、出站、注册源站、端口、站点与对象版本、请求 Host 和请求目标。不同客户端可共享同一条目。
2. 仅接受无正文、查询串、尾部字段、分块传输和早期数据的 GET。请求目标最长 4096 字节。允许的头为 Host、User-Agent、Accept、Accept-Encoding、Accept-Language、`Content-Length: 0` 和取值为 keep-alive 或 close 的 Connection。携带 Cookie、Authorization、Range 或条件头会跳过缓存。
3. 仅存储完整的 200 响应，要求一个 `Cache-Control: public, max-age=N` 头且无其他指令，`N` 在 1–31536000 之间。要求关闭连接的响应、带尾部字段的响应，以及带 Set-Cookie、Vary、Content-Range、Pragma、Content-Encoding、Age、Trailer 或 WWW-Authenticate 的响应均不缓存。新鲜期取 `N` 与 `ttl_seconds` 的较小值，扣除按 Date 算出的已有时间和写入耗时。命中时返回 Age。

## 连接复用与限制

每个工作线程按回源服务维护连接。只有**客户端连接**、规范化 Host、源站协议与地址、信任配置、站点版本和路由代际都相同时才复用。只要配置中存在 `selector` 或 `urltest` 出站、启用了路由阶段 DNS 解析，或当前会话受相关限制，就跳过复用和缓存查询。共享的 `[[upstream]]` 池用于 [TCP 与 UDP 转发](forwarding.zh-CN.md)。`reverse_proxy` 不接受 `upstream`。

| 适用范围 | 运行时限制 |
| --- | --- |
| 监听器 | 最多 64 个客户端连接。HTTP/2 和 HTTP/3 每个连接最多 8 个并发处理器 |
| 客户端 | TCP 上的 TLS 握手、HTTP/1 请求头各限 10 秒。接收请求限时 5 分钟，发送超时 30 秒 |
| 回源 | 收到响应头或完成升级握手限时 30 秒。流式传输空闲超时 30 秒 |
| HTTP/1.1 连接池 | 最多 64 条活动连接、16 条空闲连接，按顺序复用。空闲连接被关闭时，仅对明确无正文且未收到任何响应字节的 GET 或 HEAD 尝试一次重连 |
| HTTP/2 与 HTTP/3 连接池 | 最多保留 64 组可复用连接，支持多路并发流。所有协议的连接空闲 30 秒后不再复用 |

请求和响应都可流式传输。已知长度时在转发前检查配置的正文上限。长度未知时按实际传输累计，对端可能已收到部分正文。响应头发出后再遇到错误会中断该流。

## WebSocket

以下**路由片段**取自 [gateway-web.toml](../../examples/gateway-web.toml)，改用表形式展示。`/ws` 需要入口支持 HTTP/1.1，`/example.Echo` 需要 HTTP/2。示例在 TLS 监听器中同时提供两种 ALPN。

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

- **握手。** 客户端发送无正文的 HTTP/1.1 GET，带 `Connection: Upgrade`、`Upgrade: websocket`、版本 13 和合法的 WebSocket 密钥。源站也须使用 HTTP/1.1，可加 TLS。拒绝 CONNECT 与扩展 CONNECT。
- **转发。** 每次握手单独建立回源连接。保留 Origin、Cookie、Authorization 与候选子协议列表，移除扩展协商请求头。网关会验证源站的 101 响应、挑战应答与选定的子协议。
- **限制。** 源站拒绝升级时，保留其 HTTP 状态并返回过滤后的响应。拒绝正文会缓冲，最多 1 MiB，若 `max_response_bytes` 更小则按更小值执行。升级成功后双向中继，空闲 10 分钟断开。HTTP 正文限制不再作用于帧。

## gRPC

携带 `application/grpc` 或 `application/grpc+…` 的 POST 要求两端均为 HTTP/2。入口使用 TLS 协商 `h2` 或直接发送明文 HTTP/2 前言，回源使用 `h2://` 或 `h2c://`。上例会匹配 `/example.Echo/Send` 并转发完整方法路径。若仅为这一方法选路，将 `path` 写成完整方法路径即可。

一元和流式调用转发元数据、超时和尾部字段，包括仅带状态的错误响应。正文上限按整个流计算。网关不提供 gRPC-Web 转换。高频连续小消息出现重置时，可对照 [PACE 1.4.1 流控问题](https://github.com/TabNahida/PACE/issues/114)。

## 错误

下表列出网关在发出响应头之前可能生成的状态。源站也可以返回自己的 HTTP 错误。TLS 握手失败时连接在进入 HTTP 之前就会关闭。

| 状态 | 排查方向 |
| --- | --- |
| 400 | Host 或路径非法、使用绝对 URI、升级请求无效、路由不支持 WebSocket 或 gRPC |
| 403 | 读者未获授权或已过期、已建立连接的客户端信任配置变更、出站策略拒绝 |
| 404 / 405 | 未命中路由或文件不存在 / 使用 CONNECT 或文件服务不支持的方法 |
| 413 / 431 | 请求正文超过配置上限 / HTTP/1 请求头过大 |
| 500 | 文件超过 `max_file_bytes` |
| 502 | 回源拨号、TLS 或协议失败，回源响应过大，或 WebSocket 应答无效 |
| 503 | 无可用注册源站、准入前源站变更或容量耗尽 |
| 504 | 响应开始前回源超时 |

**实现与测试**

- [字段定义](../../gateway/runtime/edge/config/config.hpp) · [监听与 TLS 校验](../../gateway/runtime/edge/config/inbound.cpp) · [目的地校验](../../edge/config/gateway.cpp) · [配置测试](../../edge/tests/config_publishing_tests.cpp)
- [主机与路径规则](../../gateway/runtime/edge/core/detail/publishing.hpp) · [监听器](../../edge/services/gateway/web_listener.cpp) · [路由构造](../../edge/node/gateway_upstreams.inc) · [出站决策](../../gateway/runtime/edge/route/router.cpp)
- [请求处理](../../edge/services/gateway/reverse_proxy.cpp) · [复用条件](../../gateway/runtime/edge/node/node.cpp) · [缓存](../../edge/services/gateway/asset_cache.cpp) · [目录选源](../../edge/services/gateway/directory.cpp)
- [反向代理测试](../../edge/tests/reverse_proxy_tests.cpp) · [重载测试](../../edge/tests/publishing_reload_tests.cpp) · [WebSocket 与 gRPC 互通测试](../../scripts/h3check/rpc_test.go)
