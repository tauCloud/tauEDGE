# TCP、UDP 与 TLS 透传

[参考目录](README.zh-CN.md) · [English](forwarding.md) · [本机试用](../tutorial/forwarding.zh-CN.md) · [HTTP 与站点](web.zh-CN.md)

[入口](#入口字段) · [后端池](#选择后端与健康检查) · [TLS](#tls-透传) · [路由](#出站路由) · [出站](#代理流量与出站) · [tauTIDE](#可选的-tautide-客户端) · [连接](#连接管理) · [错误](#错误)

扫码器把数据报发到 `127.0.0.1:51821`，最后是哪个应用收到它？在 [gateway.toml](../../examples/gateway.toml) 里，沿这三步就能找到答案。

| 要确定什么 | 查哪个字段 | 本例的结果 |
| --- | --- | --- |
| 客户端往哪里发 | `inbound.listen` | tauEDGE 在 UDP 51821 接收。 |
| 哪个服务接收 | `inbound.target` 或 `inbound.upstream` | 目标是 `127.0.0.1:51820`。 |
| 谁负责送达 | `route.rules` → `route.final` | 未声明出站，tauEDGE 直连本机回环地址。 |

如果路由选中了 tauTIDE 客户端，tauEDGE 会先连 `outbound.server` 上的代理服务，再由对端访问**对端机器上**的 `127.0.0.1:51820`。排查端口不通时，先确认应用到底运行在哪台机器。

## 入口字段

下面是可直接运行的[本机转发配置](../../examples/gateway.toml)。需要看到回复时，按[转发 TCP 和 UDP](../tutorial/forwarding.zh-CN.md)启动测试应用。

```toml
[node]
id = "edge-01"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"

[[inbound]]
tag = "vpn-forward"
type = "udp"
listen = "127.0.0.1:51821"
target = "127.0.0.1:51820"
```

| TOML 字段 | 类型与默认值 | 校验与行为 |
| --- | --- | --- |
| `node.id` | 字符串，必填 | 非空节点标识。 |
| `node.services` | 字符串数组 | 使用 `["gateway"]`。省略时必须提供旧版 `node.roles`，如 `["gateway"]`。 |
| `inbound.tag` | 字符串，必填 | 非空且在入口之间唯一，供路由规则引用。 |
| `inbound.type` | 字符串，必填 | `tcp` 转发字节流，`udp` 保留数据报边界，`tls_passthrough` 读取 TCP 上的 ClientHello。按 HTTP 路径分流见 [`reverse_proxy`](web.zh-CN.md)。 |
| `inbound.listen` | 字符串，必填 | 数字地址 `IPv4:端口` 或 `[IPv6]:端口`。可加 `/tcp` 或 `/udp`，须与入口类型一致。端口 0 由系统分配。 |
| `inbound.dual_stack` | 布尔值，继承 `node.dual_stack`，默认 true | 监听 `0.0.0.0` 或 `[::]` 默认同时接收两种地址族。设为 false 只监听对应地址族。指定具体 IP 时只绑定该地址。 |
| `inbound.target` | 字符串，默认未设 | `主机:端口` 或 `[IPv6]:端口`。TCP、UDP 必须在 `target` 和 `upstream` 中二选一。TLS 透传把它用作兜底目标。 |
| `inbound.upstream` | 字符串，默认未设 | 引用已有 `[[upstream]]` 的标签，仅供 TCP、UDP 使用。 |

目标端口范围是 1–65535。地址使用主机名或具体 IP，去掉 URL 的协议头和路径。校验能发现明显的本地回环，例如监听 `0.0.0.0:8080` 又转回 `127.0.0.1:8080`。配置了代理出站时会跳过这项检查，域名别名也不会在校验时解析，需要核实实际去向。

## 选择后端与健康检查

以下片段让两台 TCP 服务轮流接收新连接。保留上面的 `[node]`，用这段替换原来的 `web` 入口。也可以直接用[完整配置](../../examples/gateway-pool.toml)。

```toml
[[upstream]]
tag = "web"
targets = ["127.0.0.1:8080", "127.0.0.1:8081"]
strategy = "round_robin"
health_interval = "10s"

[[inbound]]
tag = "front"
type = "tcp"
listen = "127.0.0.1:18080"
upstream = "web"
```

| `[[upstream]]` 字段 | 类型与默认值 | 行为 |
| --- | --- | --- |
| `tag` | 字符串，必填 | 非空且在池之间唯一。引用同一个池的入口共享轮询位置和健康状态。 |
| `targets` | 字符串数组，必填 | 1–256 个目标。域名转小写，IP 规范化后按主机和端口去重，IPv4 映射的 IPv6 地址也会折算。 |
| `strategy` | 字符串，`"round_robin"` | 在可用目标间轮询。`"failover"` 按声明顺序，每次优先选第一个可用目标。 |
| `health_interval` | 时长字符串，默认关闭 | 必须为正。被引用的池立即分别直连各目标的 TCP 端口再关闭，**每轮探测结束后**等待这段时间。 |
| `health_timeout` | 时长字符串，`"2s"` | 单次探测超时，必须为正。 |
| `failure_threshold` | 整数，2 | 连续失败多少次后停用，最小 1。 |
| `recovery_threshold` | 整数，1 | 连续成功多少次后恢复，最小 1。 |

时长用整数加单位表示，例如 `"500ms"`、`"10s"`、`"1m30s"`、`"1h"`。表中最后三项都要求设置 `health_interval`。开启探测的池不能给 UDP 使用。配置中只要存在代理或 VPN 出站，就不能启用直连探测，即使它们走的是其他路由。

成员初始都可用，只有探测会改变健康状态。连接成功仅表明 TCP 端口接受连接，无法判断 HTTP 响应或 TLS 证书是否正常。日志里的 `down` 和 `recovered` 表示状态变化。所有成员都不可用时，tauEDGE 关闭新来的 TCP 连接。

**TCP 重试。** 两种策略都允许在建连被拒绝、被重置、主机或网络不可达、超时时，再试至多两个健康目标。每个候选目标都要重新匹配路由。策略拒绝后立即结束。开始转发数据后不会把这条流重放给其他后端。

**UDP 选源。** 每个新客户端端点在首包到达时选定一个目标，单个数据报没有重试。UDP 不能启用主动探测，因此 `failover` 会一直选第一个成员。想让不同客户端分摊负载，用 `round_robin`。

## TLS 透传

两个 TLS 服务要共用一个 TCP 端口，各自保管私钥时，用 `tls_passthrough`。下面的片段来自 [site-and-gateway.toml](../../examples/site-and-gateway.toml)。

```toml
[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "127.0.0.1:18443"
routes = [
    { host = "localhost", target = "127.0.0.1:18444" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]
```

1. tauEDGE 会在 **5 秒内**尝试读取 ClientHello，用其中可见的服务器名（SNI）查找表数组 `inbound.routes`。选后端的名字由客户端在握手中提供，和公网域名解析到了哪个 IP 无关。
2. 每条路由必须有 `host`（精确 DNS 名字符串）和 `target`（目标地址字符串）。匹配前把 ASCII 字母转小写，去掉一个结尾的点。每段长 1–63 个字符，只接受字母、数字和位于中间的连字符。全名最长 253 个字符。禁止 IP、端口、通配符和规范化后重复的名字。`path` 保持默认 `"/"`。
3. ClientHello 合法但没有 SNI 或未命中时，使用入口级 `inbound.target` 兜底。没有兜底就关闭连接。握手格式错误、名字非法或超时都不会走兜底。入口至少提供一个兜底目标或一条路由。
4. tauEDGE 把选好的目标、`tls` 协议标识和读到的 SNI 交给出站路由。策略允许后，原始握手记录会一起转发。示例中 18444 负责网站 TLS，18445 由独立的 tauWAVE 服务接收。

这里不能配置 `upstream`、`[inbound.tls]`、`handshake_timeout`、`sniff`、`sniff_timeout` 或 `sniff_override_destination`。HTTP 路径和请求头仍然加密。QUIC 走 UDP，需要另开入口。完整示例把 UDP 18443 转到 tauWAVE 的 18447，由 tauWAVE 区分 HTTP/3 与 Hysteria 2。

## 出站路由

把下面的片段追加到第一个示例。扫码器仍能访问 51820，`web` 上的连接则会落到默认的 `block` 出站。删掉这一段就能恢复两条路径。

```toml
[[outbound]]
tag = "local"
type = "direct"

[[outbound]]
tag = "stop"
type = "block"

[route]
final = "stop"

[[route.rules]]
inbound = ["vpn-forward"]
network = ["udp"]
port = [51820]
outbound = "local"
```

`[[route.rules]]` 按顺序匹配，首条命中就生效。`port` 匹配的是**目标端口 51820**。要按监听端口区分流量，匹配 `inbound` 标签。主表未命中时使用 `route.final`（字符串），默认取第一个声明的出站。没有任何出站声明时只有隐式的 `direct`。显式声明出站后，该隐式标签消失。

运行时可识别的 `protocol` 条件有 `http`、`tls`、`quic`、`dns`。更多条件、动作和命名表跳转见[路由与 DNS](routing.zh-CN.md#会话规则怎样执行)。

**路由能看到什么。** `tcp`、`udp` 的 `inbound.sniff`（布尔值）和 `inbound.sniff_timeout`（时长）继承 `[route]` 下的同名字段，默认 false 和 `"300ms"`。需要识别协议且可以等待首包时再开启。`sniff_override_destination` 必须保持 false。域名规则优先使用识别出的域名或 SNI，IP 规则仍看实际后端。后端为域名时，`route.resolve_strategy` 默认 `"never"`。如需为 IP 条件解析后端，先[配置 DNS 服务器](routing.zh-CN.md#dns-客户端)，再选 `"prefer_ipv4"`、`"prefer_ipv6"`、`"ipv4_only"`、`"ipv6_only"`。

## 代理流量与出站

| 现有需求 | tauEDGE 怎么配 | 谁认证代理会话 |
| --- | --- | --- |
| 客户端自己会说代理协议 | AnyTLS、VLESS 等 TCP 服务用 `tcp` 转发。Hysteria 2 等 UDP 服务用 `udp` 转发。其他协议也可以透传，前提是所需的各条连接和数据报都送到正确端点。 | 下游服务（例如 tauWAVE）认证，tauEDGE 原样转发。 |
| 多个 TLS 服务共享入口端口 | `tls_passthrough` 按可见的 SNI 精确匹配 | 被选中的 TLS 后端。 |
| 普通客户端需要 tauEDGE 通过对端访问应用 | 入口用 `tcp` 或 `udp`，路由选中启用 tauTIDE 的 `[[outbound]]` | tauEDGE 作为代理客户端提供配置中的凭据，tauWAVE 或其他兼容对端负责验证。 |

例如转发 SOCKS 服务的 TCP 端口可以传递控制连接。如果协议另行协商了 UDP 中继地址，还需保证客户端能到达那个地址。两种 tauEDGE 构建都没有原生 SOCKS 或 HTTP 代理出站。`inbound.type` 也不接受 `mixed`、`socks`、`http`、`anytls`、`vless`、`hysteria2` 或 VPN 监听器。代理账号和服务端凭据在 tauWAVE 上配置。

### 内置出站类型

每个 `[[outbound]]` 都要填写非空且唯一的字符串 `tag` 和字符串 `type`。出站组决定通过哪条路径访问目标，`[[upstream]]` 决定访问哪个目标。

| `type` | 字段与行为 |
| --- | --- |
| `direct` | 本机直连。`bind_interface`（字符串）默认不绑定。`"none"` 保持不绑定，`"auto"` 跟随默认接口，也可填写具体接口名。 |
| `block` | 拒绝会话，无需服务器字段。 |
| `wireguard`、`ipsec` | 分别使用 Linux 上已有的 WireGuard 或 XFRM 接口。必填 `bind_interface`，长度 1–15 字节，不接受 `"auto"`、`"none"`。域名目标需要配置 DNS。隧道由操作系统维护。 |
| `selector` | `outbounds` 必填，字符串数组，列出成员标签。`default` 是初始成员标签字符串，默认第一项。重载时该组配置未变就保留选择。 |
| `urltest` | 同样需要 `outbounds`。`url` 默认 `"https://www.gstatic.com/generate_204"`，可指定适合各条路径的 HTTP(S) 地址。`interval` 为正时长，默认 `"3m"`。`tolerance` 是非负整数，单位毫秒，默认 50。 |

组内至少有一个已有成员，禁止重复或循环依赖。`urltest` 首次使用时开始经各成员发送 HTTP GET。在测出结果前选第一项。已有测量值时，其他成员的延迟优势超过 `tolerance` 才会切换。这些探测衡量的是出站路径，和后端池健康检查各自独立。

[URL 测速](../../gateway/runtime/edge/core/outbound/urltest.hpp)从拨号计到收到 HTTP 响应头，包含可选的 TLS 握手。单次探测期限 15 秒。出站组空闲 30 分钟后暂停探测。如果业务连接拨号失败，该成员的测量结果会被清除，影响后续选路。当前会话仍收到错误。

`direct`、VPN 和 tauTIDE 客户端可设置 `connect_timeout`，正时长，默认 `"10s"`。直连和 VPN 出站还可以指定 `routing_mark`，非零 32 位无符号整数，用于 Linux 套接字标记。

### 可选的 tauTIDE 客户端

用 `tauedge --features` 查看有无 `anytls-outbound`、`vless-tls-outbound` 或 `hysteria2-outbound`。先[准备可选组件源码](../COMPONENTS.md#部署组合)，再在 [Xmake 配置步骤](../tutorial/build.zh-CN.md)加 `--tide=y` 启用这三种客户端。它们都能承载 TCP 和 UDP。下表链接指向完整的本机示例，实际转发还需运行配置匹配的对端。

| `type` 与完整示例 | 必填凭据 | 专属字段 |
| --- | --- | --- |
| [`anytls`](../../examples/gateway-anytls.toml) | 非空字符串 `password` | `idle_session_check_interval` 和 `idle_session_timeout` 默认都是 `"30s"`，配置值不超过 5 秒时 tauTIDE 也按 30 秒处理。`min_idle_session` 是非负整数，默认 0。它们管理可复用的代理会话。 |
| [`vless`](../../examples/gateway-vless.toml) | `uuid` 字符串，标准格式或 32 位十六进制 | `flow` 默认空字符串，也可填 `"xtls-rprx-vision"`。UDP 的 `packet_encoding` 默认且只接受 `"xudp"`。 |
| [`hysteria2`](../../examples/gateway-hysteria2.toml) | 非空字符串 `password` | 固定 UDP 端点。`congestion_control` 可选 `"cubic"`（默认）或 `"bbr"`。`up_mbps`、`down_mbps` 为非负整数，默认 0。`quic_connections` 范围 1–4，直连且未限速时默认 4。设置非零带宽或经其他出站转接时只允许 1 条。 |

- `server`（必填字符串）指定**代理对端**。端口在 `server` 中写一次，或单独填 `server_port`（整数 1–65535）。可选字段 `detour` 用另一个出站的标签指定到达对端的路径。访问 Hysteria 2 对端的路径必须能传 UDP。
- `[outbound.tls]` 用于验证对端。TLS 始终开启，禁止 `enabled = false` 和 `insecure = true`。`server_name` 默认取服务器主机名。可用系统信任库，也可指定 `certificate`（PEM 字符串）或 `certificate_path`（相对配置文件的路径）之一。`alpn` 为字符串数组。Hysteria 2 自动协商 `h3`，拒绝手动指定 ALPN，也不支持 `obfs`、`realm`、`server_ports`、`hop_interval`。
- `[outbound.tls.reality]` 仅 VLESS 可选。配置该表时必须明确填写 `outbound.tls.server_name` 和有效的非零 `public_key` 字符串。`short_id` 默认空字符串，接受偶数个十六进制字符，最多 16 个。不要同时指定 CA 或 ALPN。停用 REALITY 时移除该表。

**TCP 和 UDP 共用出站时**

- [AnyTLS](../../gateway/runtime/edge/core/outbound/anytls.cpp) 的两种流量共享空闲 TLS 会话。`idle_session_timeout` 控制池中的空闲连接，活跃 UDP 映射另有空闲计时器。
- [Hysteria 2](../../gateway/runtime/edge/core/outbound/hysteria2.cpp) 有多条 QUIC 连接可用时，会为活跃的 UDP 映射保留第一条。新来的 TCP 流从剩下的连接里挑负载最低的，已有流保持原样。`quic_connections` 按每个 I/O 上下文计算。受限链路先设为 1，再用[链路压测](../benchmarks/gateway-m37.md)比较。
- Hysteria 2 的 `congestion_control` 只决定未协商固定上传速率时的算法。显式带宽协商成功后使用 Brutal，对端明确回复 `auto` 时使用 BBR。
- [VLESS](../../gateway/runtime/edge/core/outbound/vless.cpp) 的 Vision 和 REALITY 使用 TLS 1.3。排查 REALITY 的 TCP 拨号问题时，在 `reality_dial` 日志里对照 `phase`（`tcp`、`tls`、`request`、`ready`）和 `result`。`reset` 能定位在哪个阶段观察到重置，仅凭这项无法断定是哪一端造成的。

**出站组示例。** 把 [gateway-vless.toml](../../examples/gateway-vless.toml) 末尾的 `[route]` 替换成以下片段，初始选择代理，同时保留本地选项。两条路径要能到达预期的应用。特别要注意示例里的 `127.0.0.1` 始终指向最后发起连接的那台主机。

```toml
[[outbound]]
tag = "local"
type = "direct"

[[outbound]]
tag = "delivery"
type = "selector"
outbounds = ["local", "peer"]
default = "peer"

[route]
final = "delivery"
```

## 连接管理

以下是网关实现中的固定限制，无需写进 TOML。

| 范围 | 限制 | 达到限制后 |
| --- | --- | --- |
| 每个 `tcp` 或 `tls_passthrough` 入口 | 同时 1,024 条连接 | 关闭新来的连接。 |
| 每条转发中的字节流 | 双向 5 分钟无数据 | 关闭空闲连接。一端半关闭后，另一方向最多再传 30 秒。 |
| 每个 `udp` 入口 | 最多 1,024 个活跃客户端端点，按源地址、端口和作用域区分 | 丢弃新端点的数据报，保留已有映射。 |
| 每个 UDP 映射 | 双向 1 分钟无数据报 | 释放映射，下一个包重新选源。 |
| 每个 UDP 接收队列 | 32 个数据报或 64 KiB | 超出就丢包。首次读取前，每个入口最多有 32 个映射可临时扩至各 64 个数据报或 96 KiB。 |

成功[重载](config.zh-CN.md)时，如果只改目标、后端池、SNI 路由或出站策略，新配置对新会话生效。已有 TCP 连接和活跃 UDP 映射仍然使用原后端。想立即验证 UDP 切换，可以换个源端口发包。UDP 直连会固定解析出的后端地址和端口，过滤来自其他端点的回复。

排查丢包时，按 `listener` 标签对比 `tauedge_udp_queue_drops_total` 和 `tauedge_udp_client_limit_drops_total`。前者统计队列溢出，后者统计端点数满后丢弃的新客户端数据报。`tauedge_udp_dropped_total` 还包括其他入口丢包。

## 错误

在仓库根目录用将要运行服务的二进制做检查。通过校验后仍需实际发包确认后端可达。

```sh
tauedge --features
tauedge check -c examples/gateway.toml
tauedge check -c examples/gateway-pool.toml
```

| 报错或现象 | 核对什么 |
| --- | --- |
| `set only one of target and upstream` | 切换到后端池时删除旧的 `target`。 |
| `UDP forwarding cannot use an upstream with TCP probes` | 单独定义一个省去所有探测字段的 UDP 池。 |
| `expected an exact DNS name for SNI` | 检查 `routes[].host`，去掉端口、通配符或 IP 字面量。 |
| `unknown outbound "direct"` | 声明一个带有该标签的 `direct` 出站，或改为已有标签。 |
| `outbounds are unavailable in the gateway-only build` | 检查出站类型和当前二进制的功能列表。 |
| `gateway peer verification is required` | 删除 `insecure = true`，核对对端名称与 CA。 |
| `connect failed` | 从实际拨号的机器检查目标地址。TCP 池还要看后续有没有尝试其他成员。 |

## 实现与测试

- [构建支持范围与地址解析](../../gateway/runtime/edge/config/config.cpp) · [转发校验](../../edge/config/gateway.cpp) · [出站字段](../../gateway/runtime/edge/config/routing.cpp)
- [后端池生命周期](../../edge/node/gateway_upstreams.inc) · [选源和探测](../../edge/services/gateway/upstream.cpp) · [TLS 检查](../../edge/services/gateway/tls_passthrough.cpp) · [UDP 队列](../../edge/services/gateway/udp.cpp)
- [路由](../../gateway/runtime/edge/route/router.cpp) · [重试条件](../../gateway/runtime/edge/core/relay.cpp) · [转发限制](../../gateway/runtime/edge/core/relay.hpp) · [出站创建](../../gateway/runtime/edge/node/pipeline.cpp) · [客户端与出站组](../../gateway/runtime/edge/core/outbound)
- [故障切换与重载测试](../../edge/tests/gateway_tests.cpp) · [UDP 容量](../../edge/tests/gateway_capacity_tests.cpp) · [SNI 兜底](../../edge/tests/tls_passthrough_tests.cpp) · [网关功能范围](../../edge/tests/gateway_profile_tests.cpp) · [tauTIDE 和 tauWAVE 集成](../../scripts/e2e_gateway_tide.py)
