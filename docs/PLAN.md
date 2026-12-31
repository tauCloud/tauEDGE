# tauEDGE 项目规划（v7）

[文档目录](README.zh-CN.md)

**Roadmap**　Use the [release checklist](#发布前剩余检查) to track outstanding validation. This roadmap includes planned capabilities. Check the active build and the [architecture guide](ARCHITECTURE.md) for current process boundaries.

> tauEDGE 既是分布式边缘网关引擎，也可以承担源站、内容分发和虚拟网络互联。单节点可独立部署，多节点通过明确授权共享部分服务。
> C++23 · xmake · PACE 1.4.1 · glaze · AGPLv3 + 独立商业授权。

**当前主线是节点间按需共享服务和数据。** [边缘分发](DISTRIBUTION.md)与 [VNet 互联](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md#跨节点互联)共用部署原则，各自独立授权。 已有精简构建、TCP/UDP、上游组、HTTP 与 TLS 发布。[后端托管与计量](CONTROL.md)、[本机管理](MANAGEMENT.md)、[原生反向隧道](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md)、[frp 双向互通](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md)和实验性 [WireGuard 账号网](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md)均有可运行的验收测试。各阶段状态见 [§14](#14-里程碑)。

Proxy、VPN、VNet、Tunnel 和客户端 TUN 均可在本仓库开发。服务可以组合部署，也可以由不同进程或不同机器承担。仓库、构建产物、运行时服务是三个独立的决定。保留 v3 的协议栈实现记录和互通结论，下面的目标设计与已交付范围以 §14 区分。

---

## 0. 已确定的决策

| 项 | 决定 |
|---|---|
| 平台 | macOS / Windows / Linux / Android 同时支持客户端和服务端；iOS 只做客户端；FreeBSD 的 `tau_tun` 已进 CI，整机支持单独排期 |
| 虚拟组网 | 同一账号的设备可在本节点组网，固定设备可经显式授权跨节点互访。不同账号可复用地址 |
| 标准 VPN | 按需在独立服务中实现 WireGuard（M8）和 IKEv2/IPsec（M9） |
| frp | 兼容控制协议与传输层：服务端可接官方 frpc，客户端可连官方 frps；代理类型 tcp/udp/http/https；STCP、XTCP 与 Visitor 见 M16 |
| PACE 缺口 | 向上游提 issue（§2） |
| TUN | 设备层 + 用户态协议栈自研，合在 `tau_tun` 一个库里 |
| TUN MTU | 代理模式下 TUN 入口默认 MTU 9000；VPN 模式按外层路径计算（§6.1） |
| 库划分 | 只有可复用的协议能力做成共享库（§3.1），先放本仓库，暂不安排拆仓；edge 专属部分不做共享库（§3.2） |
| 语言 | C++23 |
| 配置 | TOML，用 glaze 读写；支持热替换；不做控制面板 |
| 后端对接 | 优先由 tauEDGE 主动注册、拉取与上报。后续评估管理入口。JSON 用 glaze（§9） |
| License | AGPLv3 + 独立商业授权：第三方依赖优先宽松许可，tauCloud 组件按 §12 组合，外部贡献需签 CLA（§12） |

---

## 1. 定位与部署

| 节点需要做什么 | 服务组合 | 由谁处理协议与状态 |
|---|---|---|
| 端口转发，含把 VPN 密文送到已有服务端 | `gateway` | 网关维护 TCP 连接或 UDP 客户端映射。远端持有 VPN 密钥和设备状态 |
| 转发经过代理出口，或同时提供代理入口 | `gateway` + `proxy` | Proxy 负责代理握手、认证、封装与解封装。单独的代理节点只开 `proxy` |
| 本地全局代理 | `tun`，按需加 `proxy` | 客户端接入系统设备，由用户态栈把 IP 包转换成流与数据报 |
| 终结 WireGuard 并组网（实验性） | `vpn` + `vnet` | VPN 处理握手、密钥、对端与加解密。VNet 管理账号地址、ACL 和 IP 转发 |
| 发布内网 TCP/UDP 服务 | 边缘节点用 `gateway` + `tunnel`，内网设备用 `tunnel` | Tunnel 管理工作连接与授权，网关选择公开端口与上游 |

部署例子为「客户端 → 边缘 UDP 端口 → 独立 WireGuard 服务端」。这条路径只要求普通 UDP 转发，后端看到网关的出口地址。网关不创建 TUN，也不需要 VPN 凭据。裸 ESP 等非 TCP/UDP 流量超出这条路径的范围。在同一台机器上终结 VPN 时，由 VPN 服务直接拥有监听端口，避免重复绑定。

**接口分两层。** TCP 流与 UDP 数据报继续走 `session_handler`、路由和出站。VPN 解密后的原始 IP 包通过独立接口交给 VNet。后续可扩展系统 TUN 和客户端协议栈。网关不解析 VPN 握手。只有显式配置的协议终结服务才能接触相应凭据。tau 自有帧仅用于可选的设备和隧道协议。

---

## 2. PACE 能力核对（1.4.1）

### 2.1 已提 issue 的状态

| Issue | 内容 | 状态 |
|---|---|---|
| [#25](https://github.com/TabNahida/PACE/issues/25) | TLS 跑在任意字节流上；回放预读字节；校验模式；ClientHello 检查 | ✅ 0.6.1 |
| [#26](https://github.com/TabNahida/PACE/issues/26) | 原生 QUIC/HTTP2/HTTP3，可插拔拥塞控制 | ✅ 已实现（issue 仍为 open） |
| [#27](https://github.com/TabNahida/PACE/issues/27) | QUIC datagram、包变换、共享 socket、端口跳跃、HTTP/3 裸流 | ✅ 已实现（issue 仍为 open） |
| [#28](https://github.com/TabNahida/PACE/issues/28) | 网关：vhost、Upgrade/CONNECT 隧道、流式 body、PROXY protocol | ✅ 已实现（issue 仍为 open） |
| [#29](https://github.com/TabNahida/PACE/issues/29)–[#32](https://github.com/TabNahida/PACE/issues/32) | socket 选项、`relay`、`channel`/`snapshot`/`on`、TUN fd 与 `wait_handle`、信号、`file_watch` | ✅ alpha.2 |
| [#38](https://github.com/TabNahida/PACE/issues/38) | 原生 TLS：ClientHello 指纹模板；发送前改 session_id、读临时 key share 的钩子 | ✅ 1.0.0；REALITY 客户端和 uTLS 用它 |
| [#39](https://github.com/TabNahida/PACE/issues/39) | 原生 TLS：在 record 边界脱离 TLS，交回未处理的传输层字节 | ✅ 1.0.0；XTLS Vision 用它 |
| [#40](https://github.com/TabNahida/PACE/issues/40) | `pace::crypto` 补齐 SHA-1/MD5/SHA-512、BLAKE2s/b、BLAKE3、PBKDF2、AES-ECB/CFB/CBC、XChaCha20-Poly1305、MODP/ECP DH、raw Ed25519、增量哈希 | ✅ 1.0.0；WireGuard、IKEv2、Hy2 Salamander、SS、VMess、frp、VLESS 非 UUID id 用它 |
| [#41](https://github.com/TabNahida/PACE/issues/41) | 包配置暴露 `cxxstandard` | ✅ 已关闭；包配方迁到 `TabNahida/repo-xmake`，tauEDGE 以 `cxxstandard = "cxx23"` 引入 |
| [#42](https://github.com/TabNahida/PACE/issues/42) | 包支持 `android` / `iphoneos` 安装 | ✅ 1.0.0；CI 构建 Android 与 iOS |
| [#47](https://github.com/TabNahida/PACE/issues/47) | 目录事件 | 已用 `directory_watch` 监视 conf.d，保留单文件监听和定期扫描兜底 |
| [#48](https://github.com/TabNahida/PACE/issues/48)–[#51](https://github.com/TabNahida/PACE/issues/51) | 调用方提供传输、HTTP/1 客户端和正向代理、SOCKS5 握手 | 已使用 `serve_proxy`、`accept_request`、`server_udp_association` 和 `open`。URLTest 使用流式 HTTP/1 客户端读取最终响应头。反代见 #66 |
| [#52](https://github.com/TabNahida/PACE/issues/52) | DNS 自定义传输、原始报文与 TTL | 已接入 DoT、DoH（HTTP/2）、DoQ 的指定出站及原始报文交换，域名上游需提供 bootstrap |
| [#53](https://github.com/TabNahida/PACE/issues/53) | 异步同步原语 | UDP 共享 socket 已使用 `async_mutex`，AnyTLS 使用原生互斥锁和事件 |
| [#54](https://github.com/TabNahida/PACE/issues/54)、[#58](https://github.com/TabNahida/PACE/issues/58) | HTTP/3 移交、QUIC 保活与端口切换 | 已使用原生 handoff、PING 和 `switch_route`。双向 UDP、分片和回环端口跳跃通过 |
| [#55](https://github.com/TabNahida/PACE/issues/55)、[#57](https://github.com/TabNahida/PACE/issues/57) | REALITY 服务端钩子与 ML-DSA-65 | 1.1.0 已提供，现有服务端仍使用原记录层 |
| [#56](https://github.com/TabNahida/PACE/issues/56) | TLS 1.3 独立切换读写方向 | 已用于普通 TLS 上的 Vision。Xray 双向互通通过 |
| [#59](https://github.com/TabNahida/PACE/issues/59) | 官方 Hysteria 2 客户端关闭 Chrome 模拟时服务端无法发送 UDP 回包 | 1.1.1 已接入服务端的兼容选项，官方对端双向 UDP 通过 |
| [#62](https://github.com/TabNahida/PACE/issues/62) | 自定义字节流上的 HTTP/1.1 流式回源 | 1.2.1 已接入，三种 HTTP 版本共用 `request_stream` |
| [#63](https://github.com/TabNahida/PACE/issues/63) | 在自定义字节流上发起 HTTP/1.1 Upgrade | 1.2.2 已接入 `request_upgrade`，删除手写握手解析和首帧缓冲 |
| [#64](https://github.com/TabNahida/PACE/issues/64) | grpc-go 在持续传输时的带宽探测触发 PING 限流 | 1.2.2 已按 DATA 进度计入探测，删除两端的限额覆盖 |
| [#65](https://github.com/TabNahida/PACE/issues/65) | 高层反代丢失 gRPC 仅状态响应 | 1.2.2 已修复，删除状态重写，使用 grpc-go 验证错误码、消息和元数据 |
| [#66](https://github.com/TabNahida/PACE/issues/66) | 高层反代支持自定义回源和连接池隔离 | 1.2.3 已接入高层反代，删除本地流式转发和连接池实现 |

### 2.2 直接复用的 PACE 能力

| PACE 能力 | 用途 |
|---|---|
| 原生 TLS 1.2/1.3（OpenSSL 或 AWS-LC 作 crypto provider）：ECH、证书压缩、`select_identity`（拿得到原始 ClientHello）、`verify_peer`、钉扎、insecure、`inspect_client_hello` + handoff | AnyTLS、Trojan、标准 TLS 终结；REALITY 服务端；认证失败时原样转发给目标站 |
| `pace::crypto`：AEAD、HKDF、密钥交换、HPKE、签名、X.509 | WireGuard、IKEv2/ESP、SS2022、VMess 等的密码学 |
| 原生 QUIC：自定义拥塞控制、datagram、包变换、注入式 socket、迁移、多路径 | Hysteria2（Brutal、Salamander、端口跳跃）、TUIC、UDP 端口复用 |
| HTTP/1/2/3、WebSocket、extended CONNECT、CONNECT-UDP、handler 接管连接、HTTP/3 handoff | WS/gRPC/HTTPUpgrade/H2 传输、Naive、Hy2 认证后切换到裸流、网关 |
| 网关：vhost、反代、Upgrade/CONNECT 隧道、PROXY v1/v2 | 端口复用中的 HTTP 部分；frp 的 http/https |
| HTTP 正向代理与 SOCKS5 | `mixed`、`socks`、`http` 共用 PACE 入站握手，SOCKS5 出站通过节点选定的传输握手 |
| `pace::base64`、`pace::ascii`、`pace::crypto::constant_time_equal` | 密钥与持久化编码、域名和字段名比较、口令校验 |
| 原生 DNS：DoT/DoH/DoQ、HTTPS/SVCB 记录 | 上游解析 |
| `relay`、`channel`、`snapshot`、`on`、`shard_for`、`file_watch`、信号、`wait_handle`、TUN fd 就绪、socket 选项 | 转发热路径、热替换、TUN、防路由回环 |

### 2.3 PACE 1.4.1 与节点的分工

- [PACE 1.4.1](https://github.com/TabNahida/PACE/releases/tag/v1.4.1) 可读取已经验证的 TLS 客户端证书并计算 SPKI SHA-256。tauEDGE 用它执行站点读取授权。直接 HTTP/1.1 反代增加响应头编辑与完成统计，受应用选路约束的动态路由仍需单独校验，不能为了加速绕过逐请求授权。
- TCP 和 UDP 已可使用 `socket_options.interface_index`。tauEDGE 与 tauWAVE 已去掉 Darwin、Windows 双栈 UDP 的额外网卡选项，双地址族绑定和重置交给 PACE，见 [#83](https://github.com/TabNahida/PACE/issues/83)。
- 网关用 `pace::net::ip_address`、`ip_prefix` 和 `host_port` 解析文本、保留 CIDR 主机位和处理映射地址，见 [#84](https://github.com/TabNahida/PACE/issues/84)。DNS 与可选协议的二进制地址使用 PACE 的 `ip_address::from_bytes()`，见 [#86](https://github.com/TabNahida/PACE/issues/86)。
- 本机服务可用 [PACE Unix 套接字与双向 UID 校验](MESH.zh-CN.md#改用-unix-套接字)，见 [#85](https://github.com/TabNahida/PACE/issues/85)。站点权限、服务目录和配置分发协议由 tauEDGE 维护。

- [#67](https://github.com/TabNahida/PACE/issues/67) 的 `http_connect` 处理附加请求头、Basic、最终状态与预读数据。节点选择出站、建立 TLS，并转换拒绝原因。
- [#68](https://github.com/TabNahida/PACE/issues/68) 的 `udp_association` 管理控制连接、分片与中继。节点通过指定路径发送，域名中继由该路径验证完整来源，禁止仅凭端口接收。无法核验来源的链式出站需使用数字中继地址。入站保留控制对端限制。
- [#69](https://github.com/TabNahida/PACE/issues/69) 的 `relay` 独立调节双向复制缓冲。节点指定协议对应的初始和最大容量。
- [#70](https://github.com/TabNahida/PACE/issues/70) 的 `accept_socks4` 处理 SOCKS4/4a。启用账号认证时拒绝旧协议，USERID 不作为身份。
- 完整版启用 PACE P2P。精简网关继续仅构建网关需要的能力。

---

## 3. 代码组织

### 3.1 共享库与 tauTIDE

tauTIDE 中的 tauTransfer 是传输协议的统一入口。公共接口放在 `deps/src/tau_tide/tau_transfer`，代理和 VPN 协议保留独立编译目标，完整构建通过 `tau_transfer` 组合，精简网关只使用基础接口与地址编解码。拆分进度见 §14.5。依赖使用 tauRepo 的固定版本源码包。

1. `tau_transfer_core` 只依赖标准库和 PACE。协议模块可向下使用基础接口，互相保持独立。`tau_tun` 仍可单独构建，且不依赖 PACE。
2. 库不读取节点配置，不持有计费、账号策略或路由表。协议负责握手、加密、复用和收发。tauWAVE 负责认证结果与账号的映射、会话生命周期、授权及转发。
3. 分别表达字节流、带对端的数据报、原始 IP 包。适配器必须明确支持的方向和数据类型。IP 包转换成 TCP/UDP 会话时显式接入协议栈。保留现有协议命名空间与头文件路径。

| 库 | 内容 | 对外接口 |
|---|---|---|
| `tau_transfer_core` | 流、数据报、IP 包、转发回调和连接标识 | `tau::transfer`，既有流接口保留兼容别名 |
| `tau_tun` | **TUN 设备 + 用户态协议栈**，不依赖 PACE：六个平台的设备创建、地址/路由/DNS 配置；IPv4/IPv6/ICMP/UDP/TCP 协议栈（§6） | `device`（交出原生 fd/句柄，非阻塞批量读写 IP 包）、`stack`（无 I/O：输入 IP 包和时间，输出要写回的 IP 包、连接事件和定时器截止时间；TCP 连接是带收发缓冲的句柄，支持主动发起）。由 `edge/core` 用 PACE 的 `wait_readable`/`wait_handle` 驱动，并把 TCP 连接包装成 `pace::byte_stream` |
| `tau_proxy` | **加密代理协议与外壳传输**：<br>• 协议：VLESS(+Vision)、AnyTLS、Hysteria2、Trojan、Shadowsocks、VMess、TUIC、ShadowTLS、Naive…<br>• REALITY 与 uTLS 指纹预设<br>• 传输：WS、gRPC、HTTPUpgrade、H2、QUIC<br>• 多路复用：smux、yamux、h2mux、sing-mux | 每个协议的 `client`（拨号：给目标地址，返回流或数据报会话）和 `server`（接受：解析协议头后回调 `(流, 目标, 用户)`）；“认证后接管原始流”的钩子（tau 协议用） |
| `tau_vpn` | **IP 包隧道协议**。WireGuard 对端、握手与计时器，IKEv2 PSK、固定证书与多轮 EAP 响应、NAT-T 分流和 ESP | 提供 IP 包收发与密钥状态机。节点监听、账号映射与设备间转发由 tauWAVE 负责，库不依赖 `tau_tun` |

tauPORT 负责 frp v1 帧和控制通道密码操作。`tunnel` 服务负责注册、授权和连接生命周期。socks/http/mixed 复用 PACE 编解码与网络能力，握手和会话适配见 §2.1。

### 3.2 节点与网关的组合

命名空间和头文件路径保留 `tau::edge` 与 `<edge/...>`。下表的公共运行时模块由 tauWAVE 的 `runtime/edge` 提供，和 tauEDGE 的网关实现一起编译为 `tau_runtime`。`tauedge_core` 是兼容目标。独立 tauWAVE 可关闭 tauPORT，独立 tauPORT 默认只需要 tauFIN、PACE 和配置解析库。

| 模块 | 内容 |
|---|---|
| `edge/core` | 会话、流、数据报、入出站契约、转发和日志。含代理适配器与 TUN 引擎 |
| `edge/route` | 路由、嗅探与 DNS 客户端。DNS 独立演进时再抽到 `edge/dns` |
| `edge/services/gateway` | TCP/UDP、上游组、健康检查、TLS 透传和 HTTP/HTTPS 反代 |
| `edge/core/inbound`、`edge/core/tun` | 代理协议和客户端设备适配。由节点装配，迁移时保持原配置与 SDK 兼容 |
| `tauPORT/src/service` | 原生反向 TCP/UDP 隧道和 frp v1，处理注册、授权与重连 |
| `edge/services/vpn`、`vnet` | WireGuard、IKEv2 响应端、双栈地址、账号内转发与子网授权、可选节点出口 |
| `edge/core/sessions`、`edge/backend` | 会话索引、按身份计量与配额。后端模块独立处理持久化和签名同步，由节点装配 |
| `edge/config` | TOML 读写、能力与字段校验、多文件合并、快照发布 |
| `edge/node` | 组装服务、上下文与路由，管理启动、重载、停止和资源释放 |
| `apps/tauedge`、`apps/libtauedge` | 边缘节点 CLI 和嵌入式客户端 SDK。客户端有独立发布需求时再评估 `apps/tauclient` |

依赖方向由 [分层检查](../scripts/check_layering.py) 约束。node 组装 config、route、各 service 和 core。service 之间通过 core 契约协作，互不包含。config 和 route 均只依赖 core。协议库不反向引用 edge。

运行时用 `node.services` 声明服务。Alpha 4 的 tauEDGE 只负责网关。tauWAVE、tauPORT 各自编译运行，网关可按需启用 tauTIDE 的 AnyTLS 出站。移动端使用 `--gateway=n` 单独构建 tauWAVE 客户端 SDK。

---

## 4. 平台矩阵（目标）

当前验证范围见 §13–14。移动端交叉编译、真机运行和整机互通分别验收。

| | Linux | macOS | Windows | FreeBSD | Android | iOS |
|---|---|---|---|---|---|---|
| 客户端 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 服务端 | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| TUN | `/dev/net/tun`（多队列） | `utun` | Wintun | `/dev/tun*` | `VpnService` fd | `NEPacketTunnelProvider` fd |
| QUIC 类协议 | ✓ | ✓ | ✓（原生 QUIC） | ✓ | ✓ | ✓ |
| 产物 | 可执行文件 | 可执行文件 / 库 | 可执行文件 / 服务 | 可执行文件 | `.so` + JNI | 静态库 + C API |

工具链：
- **C++23 + glaze 抬高了最低编译器版本**。glaze 只承诺最新三个大版本的 GCC/Clang，以及最新的 MSVC 和 Apple Clang。已验证的工具链见 §11 和 CONTRIBUTING.md。FreeBSD 目前只验证了 `tau_tun`。
- **PACE 用同一语言标准编译**（PACE 有 `cxxstandard` 选项）。

iOS Network Extension 的内存上限约 50MB：缓冲池、连接数、协议栈内存池都要能配置上限，CI 里加内存预算测试。

---

## 5. 协议范围与优先级

| 优先级 | 协议 | 所在库 | 依赖 |
|---|---|---|---|
| M4–M5 | TCP/UDP 转发、HTTP 反向代理与 TLS | `edge/services/gateway` | 会话、路由、DNS |
| M2 互通 | VLESS + REALITY + Vision | `tau_proxy` | PACE 1.2.0（#38/#39/#56） |
| M2 互通 | AnyTLS | `tau_proxy` | PACE TLS |
| M2 互通 | Hysteria2（Salamander、端口跳跃、Brutal） | `tau_proxy` | PACE 原生 QUIC |
| M8 | WireGuard | `tau_vpn` | `pace::crypto` |
| M9 | IKEv2/IPsec | `tau_vpn` | 先做服务端，后做客户端（§8） |
| P1 | socks / http / mixed / direct / block / selector / urltest | PACE proxy + `edge/core` | |
| P1 | TUN（自研协议栈）、redirect、tproxy | `tau_tun` + `edge/core` | §6 |
| M7 | 固定目标反向 TCP/UDP | `tauPORT/src/service` | §7.3 |
| M7 已互通 | frp v1 TCP、UDP、HTTP、HTTPS | `tau_port`、`tauPORT/src/service` | TLS 上双向验证，见 §7.3 |
| P2 | Trojan、Shadowsocks（AEAD 与 2022）、VMess、TUIC、ShadowTLS v3、Naive、Hysteria v1、SSH | `tau_proxy` | |
| P2 | WS、gRPC、HTTPUpgrade、H2、QUIC 传输；smux/yamux/h2mux 多路复用、UoT；ECH | `tau_proxy` | 底层大多 PACE 已有 |
| P2 | DNS 规则、fakeip、rule-set、GeoIP | `edge/route` | 上游解析用 PACE DNS |

---

## 6. `tau_tun`：TUN 设备与用户态协议栈（自研）

`tau_tun` 不依赖 PACE，也不自带事件循环：
- **设备层**只负责打开、配置设备，并交出非阻塞的 fd/句柄。
- **协议栈**是无 I/O 的纯逻辑：输入 IP 包，输出要写回的包、事件和下一次定时器截止时间。
- **与 PACE 的对接在 `edge/core`**：用 PACE 等待可读，驱动定时器，并把连接包装成 `pace::byte_stream`。这样协议栈也能单独做确定性测试。

### 6.1 设备层

| 平台 | 打开设备 | 地址、路由、DNS |
|---|---|---|
| Linux | `/dev/net/tun`，`TUNSETIFF`，`IFF_MULTI_QUEUE`；之后可加 `IFF_VNET_HDR` 做 TSO/GRO | 自写 rtnetlink（地址、路由、策略路由、fwmark）；DNS 走 systemd-resolved 或 resolv.conf |
| macOS | `PF_SYSTEM` 控制 socket 打开 `utun` | `PF_ROUTE` 路由 socket；DNS 走 SystemConfiguration |
| FreeBSD | `/dev/tun*`，`TUNSIFHEAD` | `PF_ROUTE` 路由 socket；用 `ioctl` 设置地址；DNS 用 resolvconf（只支持全隧道）。CI 在 FreeBSD 14.3 虚拟机里编译并跑特权测试（v3.10） |
| Windows | 运行时加载 `wintun.dll`（单独分发），读事件用 `wait_handle` 等待 | IP Helper API；DNS 用接口设置或 NRPT |
| Android | Java 层 `VpnService.Builder` 建好设备，把 fd 交给 native | Java 侧配置；出站 socket 通过 PACE 的 connect 前钩子调用 `protect` |
| iOS | `NEPacketTunnelProvider` 配好网络后，取得 utun fd | `NEPacketTunnelNetworkSettings` |

通用部分：
- **防路由回环**：出站 socket 绑定物理网卡，或打 fwmark。
- **退出时恢复路由和 DNS**；崩溃后下次启动先清理残留。
- **包 I/O**：批量读写，借用 buffer 实现零拷贝。
- **内层 MTU**（v3.11）：代理模式（包在 `tau_tun` 协议栈里终结）下，edge 的 TUN 入口默认 MTU 9000（与 sing-box 相同）。内层 MTU 不受外层路径限制，而每个平台的设备路径都按包数受限，在同一轮 CI 里，MTU 9000 让各平台的吞吐提高到 MTU 1500 时的 1.3–5 倍（见 6.2 的“测试与性能”）。VPN 模式（`tau_vpn` 转发 IP 包）的 MTU 必须适配外层路径，另行计算。

### 6.2 协议栈

| 模块 | 内容 |
|---|---|
| IP | IPv4/IPv6 解析与校验和、有上限的分片重组、IPv6 扩展头、ICMP/ICMPv6（echo、不可达、Packet Too Big）、MTU |
| UDP | 五元组会话表、空闲超时、全锥或端口受限映射 |
| TCP | 完整状态机，支持被动打开（截获）和主动打开（向虚拟网内发起）：<br>• 选项：MSS、窗口缩放、SACK、时间戳<br>• 乱序重组<br>• 重传与恢复：RTO（RFC 6298）、快速重传/恢复、SACK 恢复<br>• NewReno/CUBIC 拥塞控制<br>• 延迟 ACK、keepalive、TIME_WAIT |
| 性能 | 每个 worker 一个栈实例（由 edge 分配到 reactor），按五元组分片；包 buffer 池；批量收发；增量校验和；之后支持 TSO/GRO |
| 资源 | 连接数、窗口、缓冲、重组队列都有上限 |

**当前状态（v3.2）**：
- **已完成**：
  - IPv4/IPv6（含扩展头）/TCP/UDP/ICMP 的解析、构造和校验和。
  - TCP：完整状态机、MSS 与窗口缩放、乱序重组、延迟 ACK、RTO（RFC 6298）、NewReno 快速重传/恢复、零窗口探测、RFC 5961 挑战 ACK、TIME-WAIT 复用。
  - UDP 事件；ICMP echo 应答。
- **测试**：双栈在模拟链路上对测。CI 默认跑 8 个种子 × 6 种丢包/乱序配置；本地软测试跑过 300 个种子，并在 ASan/UBSan 下跑过 40 个种子。
- **已补齐（v3.4）**：
  - IPv4/IPv6 分片重组：有内存和数量上限，带超时，重叠分片整包丢弃。`udp_send` 超过 MTU 时自动分片。
  - SACK（RFC 2018）和基于 SACK 的丢包恢复（RFC 6675）：同样 3% 丢包下传 2 MB，重传从 545 次降到 51 次。
  - 时间戳（RFC 7323），每个 ACK 都能测 RTT。
  - 性能：校验和改为按 32 位字累加，收发缓冲改成基于 memcpy 的环形缓冲。双栈同线程吞吐从约 7.6 提升到 35 Gbit/s（MTU 1500）。
- **已补齐（v3.6）**：
  - 定时器改为小顶堆，延迟失效：`advance()`/`next_deadline()` 每个到期定时器 O(log n)。旁边挂 5 万个空闲连接时，吞吐从 1.6 回到约 32 Gbit/s。
  - PAWS（RFC 7323）；TIME-WAIT 也接受时间戳更新的 SYN 复用四元组（RFC 6191）。
  - keepalive（可选，空闲时间、探测间隔、次数可配）。
  - ICMP 差错：按序列号校验（RFC 5927）。Packet Too Big/需要分片会缩小 MSS 并立即重发（RFC 1191/8201）；握手期间收到不可达或超时就结束连接（`close_reason::unreachable`），之后的交给重传定时器。
  - 修复：被动关闭时，如果应用已经 `tcp_close()`，LAST-ACK 收到 ACK 后连接不会被删除（泄漏）。
- **全隧道路由与防回环（v3.7）**：
  - `routes` 里的 /0 拆成两条 /1 安装，系统原有默认路由保留；`excluded_routes` 先做前缀相减（服务器地址、局域网）。
  - `default_interface()` 找系统默认路由所在的物理网卡（跳过 TUN 自己；/1 不影响结果）；`bind_to_interface()` 把出站 socket 绑上去（Linux `SO_BINDTODEVICE`，macOS `IP_BOUND_IF`，Windows `IP_UNICAST_IF`）。
  - macOS 上 `IP_BOUND_IF` 只能走绑定网卡的 scoped 默认路由（RTF_IFSCOPE），系统不给主网卡加这种路由，所以设备创建时给当前出口网卡补一条，关闭时删除；崩溃留下的这条只影响绑定到该网卡的 socket。
  - `route_monitor`：路由、链路、地址变化时唤醒调用方；调用方先 `device::update_egress()`（macOS 把 scoped 默认路由挪到新网卡），再重新探测并重新绑定。
  - Linux 可选策略路由（与 wg-quick 相同）：路由放进独立的表，不带 fwmark 的包查这张表，另加 `suppress_prefixlength 0` 规则让主表里更具体的路由优先；`set_socket_mark()` 打标的 socket 切换网络时不用重绑。崩溃留下的规则在下次创建设备时清掉，`close()` 时删除。
  - 特权测试：短暂把 0/0 和 ::/0 导进设备，只用 UDP connect 看内核选的源地址（不发包），验证普通 socket 走 TUN，排除地址、绑定的 socket、打标的 socket 走物理网卡。
  - Android/iOS 由 `VpnService.protect()` 和 Network Extension 负责。
- **CUBIC（v3.8）**：
  - 默认使用 CUBIC（RFC 9438），`tcp_config::congestion` 可切回 NewReno。慢启动和丢包恢复两者共用，区别只在拥塞避免阶段。
  - 实现了快速收敛、Reno 友好区和 1.5 倍目标上限。曲线的数学部分单独放在 `cubic.hpp`，单测直接验证凹/凸形状和 K 值。
  - 两种算法都只在拥塞窗口确实限制发送时才增长窗口（RFC 7661）；应用空闲后 CUBIC 从当前窗口重新起算，空闲时间不计入增长。
  - 修正：连续 RTO 只有第一次算作拥塞事件（RFC 5681 3.1），后面几次不再用已经塌缩的窗口去压低 ssthresh。
  - 模拟 100 ms RTT、1% 丢包传 16 MB：各个种子下 CUBIC 都比 NewReno 快 15–30%（例如 132.5 s 对 109.3 s）。无丢包时吞吐不变。
- **补齐 §6 的其余部分（v3.9）**：
  - 拥塞控制：
    - HyStart++（RFC 9406）：初始慢启动中，一轮的最小 RTT 一上升就转入保守慢启动。模拟 80 Mbit/s、40 ms、队列一个 BDP 的瓶颈，慢启动阶段的队列丢包从 757 降到 440。按轮比较最小 RTT，窗口翻倍时仍会晚一轮，所以是减少溢出，不是消除。
    - 虚假重传撤销：重传数据的 ACK 回显的是原始段的时间戳时，恢复拥塞前的 cwnd、ssthresh 和 CUBIC 状态（Eifel，RFC 3522/4015）。虚假超时也不再回退重发。
  - UDP 会话表：
    - 每个设备侧端点一个会话（RFC 4787 端点无关映射），空闲 2 分钟超时（DNS 10 秒），超过上限时淘汰最久不活动的会话，都通过 `udp_closed` 事件报告。
    - `udp_send` 带时间参数，用于保活和按会话过滤（全锥、地址受限、端口受限）。
  - ICMP 不可达：`icmp_unreachable()`；`tcp_reject(id, reason)` 用 ICMP 代替 RST，设备上的 `connect()` 得到的是 ENETUNREACH/EHOSTUNREACH，而不是“被拒绝”。
  - `flow_shard()`：每个线程一个栈时决定包交给哪个栈。TCP 按端点，UDP/ICMP/分片按地址对，ICMP 差错按其引用的流。设备极少会把 TCP 分片，这种分片按地址对分发，可能落到另一个栈。
  - 设备层：
    - `set_routes()` 运行中修改路由和排除列表，先加后删。Linux 按地址族增删策略规则，macOS 同步更新 scoped 默认路由。
    - `write_batch()` 批量写。
    - Linux offload（默认开启）：`IFF_VNET_HDR` + `TUNSETOFFLOAD`。内核交来的最大 64 KB 的 TSO 包由 `read()` 拆成 MTU 大小的段；`write_batch()` 把同一连接的连续段合并成 GSO 包写入。拆分与合并是平台无关的纯包处理，在所有平台单测。
  - Fuzz：libFuzzer 目标（ASan/UBSan）覆盖解析器、`flow_shard`、GSO 拆分和跨输入保持状态的协议栈，其中一种模式先修好校验和，以便深入 TCP 状态机。CI 每次推送跑两分钟；单测里另有一组确定性的变异测试。本地跑过约 9000 万个输入，未发现崩溃。
- **测试与性能（v3.10）**：
  - packetdrill 风格的脚本化测试（`tests/script_tests.cpp`）：脚本扮演设备侧对端，逐段核对协议栈发出的每个段及其时间。13 个脚本覆盖握手选项、延迟与立即 ACK、SYN/数据重传退避与放弃、NewReno 快速重传、SACK 恢复、零窗口探测、RFC 5961 挑战 ACK、乱序 SACK、TIME-WAIT、keepalive、PAWS。
  - 脚本查出并修复了三个问题：
    - 进入 SACK 恢复时第一个丢失段会被 pipe 卡住、等到 RTO 才重传（RFC 6675 第 4.3 步要求立即重传）。
    - IsLost 的阈值用错（应为超过 (DupThresh−1)×SMSS）。
    - 填补空洞的段没有立即 ACK（RFC 5681 4.2）。
  - Linux USO（6.2+）：UDP 的 GSO 包拆分，同一流等长数据报合并写入；旧内核自动只开 TCP offload。
  - 修复：拆分 TSO/USO 包时最后一段在拷出前就被释放（use-after-free）。TCP 靠重传掩盖了这个问题，UDP 每 20 个丢 1 个。
  - 真实设备吞吐基准（`tau_tun_device_bench`，CI 每次跑），1 GiB、MTU 1500：

    | 平台 | 上传（内核→栈），MTU 1500 | 下载（栈→内核），MTU 1500 | 上传，MTU 9000 | 下载，MTU 9000 |
    |---|---|---|---|---|
    | Linux，offload 开 | 4–8.7 | 11.6–17 | 19.3 | 24.5 |
    | Linux，offload 关 | 3.1–7.0 | 3.0–5.9 | | |
    | Windows（Wintun） | 5.6–11 | 1.8–3.7 | 10–15 | 5.3–18 |
    | macOS（utun） | 3.5–5.1 | 7–7.6 | 13.3 | 25.6 |
    | FreeBSD 14.3 虚拟机（512 MiB） | 5.7–7.2 | 4.1–6.5 | 21.9 | 13.0 |

    单位 Gbit/s，区间是多次 CI 运行的结果，共享 runner 波动很大。
  - Windows 下载（栈→内核）偏慢，原因在 Wintun 内核侧，不在协议栈。
    - Wintun 用一个最低优先级的内核线程消费发送环，每次只向 NDIS 提交一个包，Windows TCP 的接收处理也在这次提交里同步完成。
    - 实测这条路径的上限约为每秒 19 万个包：栈线程 CPU 只有 30% 左右，在途数据一直等于对端窗口，没有重传。
    - 接收缓冲从自动调优（约 128 KB）固定到 1 MB、4 MB 时，下载分别为 2.2、2.25、2.45 Gbit/s，只是 RTT 从 0.55 ms 涨到 7.6 ms，环也满了，说明放大窗口只会加长队列。
    - MTU 4000 时为 5.2 Gbit/s（每秒 17 万包），MTU 9000 时为 5.3–18 Gbit/s。由此定下代理模式默认 MTU 9000（6.1）。
    - 协议栈新增 `tcp_get_status()`，类似 TCP_INFO：按连接给出 cwnd、在途字节、对端窗口、RTT 和重传数。基准用它采样下载连接。
  - macOS 上传原来只有 0.6 Gbit/s。
    - 原因：utun 在控制 socket 里有 `UTUN_OPT_MAX_PENDING_PACKETS` 个包待读时会暂停输出，这个值默认是 1，于是每个包都要等读端取走上一个、接口重新启动后才能发出。基准的诊断输出显示读端每次唤醒只拿到 1.3 个包，内核 TCP 没有丢包，但排队时延有 29 ms。
    - 上限也不能太高：XNU 每入队、每读一个包都要逐个数一遍待读的包。
    - 扫描结果：4 → 2.8，8 和 16 → 5.9，32 → 4.7，128 → 3.4，1024 → 0.6 Gbit/s。设备现在设为 16。
    - 现在读端受限于每包一次 `recv`（约 1.2 µs）。
    - 基准现在按方向输出栈线程 CPU、每次唤醒读到的包数、每包读耗时、内核 socket 的 cwnd 和重传数，以及接口丢包计数。
  - FreeBSD（tau_tun 部分）：
    - CI 在 FreeBSD 14.3 虚拟机里用系统自带 clang 编译，单测、真实设备特权测试、`set_routes`、全隧道路由和吞吐基准全部通过。
    - 修复：关闭时先关描述符再销毁接口。tun 接口在被打开期间，销毁调用会一直阻塞，原来的顺序会死锁。
    - DNS：用 resolvconf 的独占模式做全隧道；分流 DNS 不支持。
    - 不支持按 socket 绑定网卡，隧道自身的流量靠 `excluded_routes` 排除。
    - 另行排期的是 FreeBSD 上的 PACE 包和 edge 整体。
- **TUN 客户端全局模式（v3.12，客户端支线）**：
  - 配置：`[[inbound]] type = "tun"`，字段参照 sing-box 的 tun 入口：
    - `address`、`mtu`（默认 9000）、`auto_route`（按有地址的协议族装 /0）、`route_address`、`route_exclude_address`；
    - `dns_hijack`（上游列表）、`dns_mode`（`global`/`split`，配 `dns_server`、`dns_match_domains`）；
    - Linux 的 `policy_routing`、协议栈内存上限 `[inbound.stack]`、`workers`。

    tun 入口不需要 `listen`。新增 `[[outbound]] type = "direct"`：`bind_interface`（网卡名、`auto` 或 `none`）、`routing_mark`、`connect_timeout`。第一个出站是默认出站，没有出站时隐含一个 direct。所有校验错误都带 TOML 路径。
  - 组装放在新模块 `edge/node`（include 方向：node → config → core，`check_layering.py` 检查）。
    - `plan_tun()` 由配置算出设备的地址、路由、排除路由、策略路由和系统 DNS 设置。无 detour 的代理出站通过 `bypass_prefixes()` 把数字服务器地址加入排除路由。
    - `pipeline` 将会话交给日志、可选 DNS 劫持和路由器，再按规则选择出站。
    - `tun_client` 依次：
      1. 创建设备，没有权限时直接提示要用 root/管理员，Windows 缺 `wintun.dll` 时也明确报错；
      2. 运行引擎，Linux 上 `workers > 1` 时每个设备队列配一个引擎；
      3. 把 direct 出站绑到 `default_interface()`；
      4. 用 `route_monitor` 跟踪网络变化：默认网卡或网关变了，就先 `update_egress()`，再 `set_egress()`；
      5. 收到 SIGINT/SIGTERM 后正常退出，关闭设备，恢复路由和 DNS。
  - `tauedge run -c` 跑 TUN 客户端；`tauedge check` 同时检查平台相关的问题（例如缺地址、策略路由只支持 Linux）。
  - DNS：
    - macOS 的 `global` 不改系统设置，只靠路由加劫持。系统解析器在本地网段时走 on-link 路由，不进 TUN。
    - `split` 在 FreeBSD 上不可用。
  - `libtauedge` 的 `run_tun_engine()` 用同一条 pipeline：
    - direct 出站的 socket 先经过 App 的 protect 回调；
    - 网络变化时刷新出口绑定，Apple 平台上用 `IP_BOUND_IF` 绑到 App 告知的网卡；
    - 包数、字节数、会话数和丢包计入 `tauedge_get_stats()`。
  - `next_session_id()` 移到 `edge/core/session.hpp`，所有入口共用。
  - 测试：
    - 非特权：pipeline 经内存链路连到 127.0.0.1 上的真实 socket，验证 TCP 回显和 DNS 劫持到上游；C API 经 socketpair 收到 ICMP echo 应答。
    - 特权：`scripts/e2e_tun.sh`（Linux/macOS）和 `scripts/e2e_tun.ps1`（Windows）在 CI 里跑 `tauedge run`。为了不断开 runner，只把 `1.1.1.1/32`、`1.0.0.1/32` 和 TEST-NET 的 `192.0.2.53/32` 路由进 TUN，然后验证三件事：
      1. `curl https://1.1.1.1` 经过 TUN，路由指向设备，节点日志里有这条会话；
      2. 发给 192.0.2.53 的 DNS 查询由劫持经上游应答；
      3. SIGTERM / Ctrl-C 后进程以 0 退出，设备和路由都已删除。
    - CI 还在三个桌面平台上跑引擎的真实设备测试，以及 `tauedge_tun_bench`（release，1 GiB，MTU 1500 和 9000）。
  - TUN 引擎（`edge/core/tun`）：
    - 用 PACE 等待设备可读，每批最多读 256 个包送进协议栈，再统一分发事件、批量写出、按 `next_deadline` 重设定时器。
    - 应用侧的写和关闭只置一个标志，每轮 context 只 flush 一次，避免每次小写都发一次系统调用。
    - 设备写满时保留剩下的包重试，不依赖可写就绪：Linux tun 总是可写，Wintun 没有可写事件。
    - TCP 连接包装成 `stream`，UDP 会话包装成 `datagram_session`。可以推迟 accept，留给以后的路由先连上游、失败时回 ICMP 不可达。
    - 多 worker 只在 Linux 上做（每个设备队列一个引擎）。其他平台的瓶颈在单读线程或 Wintun 内核侧，分发到多个线程只会增加拷贝，没有做。
  - 首次 CI（PACE 1.0.0，release）：三个桌面平台的端到端测试全部通过。引擎吞吐如下，单位 Gbit/s，括号里是同平台 `tau_tun_device_bench` 的原始数值：

    | 平台 | 上传，MTU 1500 | 下载，MTU 1500 | 上传，MTU 9000 | 下载，MTU 9000 |
    |---|---|---|---|---|
    | Linux，offload 开 | 4.0（4–8.7） | 11.3（11.6–17） | 12.7（19.3） | 20.0（24.5） |
    | macOS | 3.2（3.5–5.1） | 6.9（7–7.6） | 11.4（13.3） | 8.4（25.6） |
    | Windows | 5.8（5.6–11） | 2.6（1.8–3.7） | 16.4（10–15） | 12.6（5.3–18） |

    MTU 1500 时与原始设备路径基本持平。MTU 9000 时 Linux 上传的引擎线程 CPU 已满，开销约三成。
  - macOS MTU 9000 下载的 8.4 是 runner 波动，不是引擎瓶颈。
    - `tauedge_tun_bench` 新增 `buffer=KiB`，下载时还会打印协议栈 TCP 的拥塞窗口、在途字节、对端窗口和 RTT。
    - 在同一个 macOS job 里，把 TCP 缓冲设为 1、2、4、6、8 MiB，各跑两次：
      - 引擎下载在 10.7–19.9 Gbit/s 之间，同样 2 MiB 的三次就有 12.6、14.1、19.9；
      - 同一 job 里原始设备路径只有 11.0。
    - 在途字节最多 4 MiB，被 macOS 内核的接收窗口卡住，所以缓冲加到 4 MiB 以上已经不起作用。
    - Linux 上 1 MiB 以上的缓冲都在 21–25 Gbit/s，没有差别。
    - 结论：默认缓冲保持 2 MiB。
  - 构建：Windows 上 xmake 默认用 `-MDd -O2` 编译 debug 构建的依赖包，MSVC 14.52 在这种组合下编译 PACE 1.0.0 的 gateway 会报 C4737。现在 Windows 上各模式都用 release CRT（`set_runtimes("MD")`）。
- **未做**：
  - 与 sing-box gVisor/system 栈的吞吐对比（需要在同一台机器上跑 sing-box，留作手工对比）。
- **DNS 设置（v3.5）**：全局和分流两种模式。
  - Linux 用 systemd-resolved，没有时回退为改写 resolv.conf；Windows 用接口 DNS 加 NRPT 规则。
  - macOS 只做分流（SystemConfiguration 补充解析器，进程退出即消失）。全局模式不改系统设置：改写主服务 DNS 在进程崩溃后无法恢复，CI 里一次超时就让 runner 彻底断网。全隧道改由路由把 DNS 流量导进 TUN，在协议栈里劫持 53 端口（与 sing-box 的做法相同）。
  - 特权测试验证系统解析器确实把查询送进了 TUN。
  - Android/iOS 由系统 VPN 框架负责。FreeBSD 已支持全隧道 DNS。

**设备层（v3.3）**：
- **六个平台都已实现**，具体做法见 §6.1。Windows 用 mingw 做过编译检查，iOS 做过语法检查，macOS 本机构建和单测通过。
- **CI 里跑真实设备的特权测试**，覆盖 Linux、macOS、Windows（Wintun）和 FreeBSD 虚拟机。测试会创建 TUN、配置地址和路由，然后用内核的 TCP（2 MiB 回显）和 UDP，走 IPv4/IPv6 经过本协议栈。这同时也是与内核协议栈的对测。

测试：
- 在 Linux netns 里与内核协议栈对测。
- 用 packetdrill 风格的脚本覆盖 TCP 行为。
- 对包解析做 fuzz。
- 吞吐与 sing-box 的 gVisor/system 栈对比。

---

## 7. 账号虚拟网络与出口网关（edge 专属）

### 7.1 账号虚拟网络（`edge/services/vnet`）

[当前实现](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md)在完整版节点直接监听 WireGuard UDP，独立于网关。每个对端公钥绑定一个账号和一台设备。可手动配置 IPv4、IPv6 地址，或通过 `auto_address` 由账号和设备 ID 从 `[vnet]` 池确定性分配。使用 `tauedge check -c node.toml --addresses` 查看结果。默认模式下增删设备可能影响分配。需要稳定地址时设置 `vnet.lease_file`，先运行 `tauedge leases -c node.toml --init`，拓扑变化后停机执行 `tauedge leases -c node.toml`。刷新会保留仍在使用的地址并释放已删除设备的租约。节点在账号内校验源地址和选路，设备地址优先，`subnets` 按最长前缀匹配。经子网收发时要求发送方显式 `allow`。只在已认证且密钥有效的设备之间交换简单、未分片的 IP 包。设备间转发无需系统 TUN。显式配置 `egress_tag` 与 `node_routes` 的设备可以从节点发起 TCP 或 UDP 连接，按账号和设备计量。

后续目标如下。

- **一个账号就是一张虚拟网**。账号下的设备——tauEDGE 客户端、标准 WireGuard 设备、系统自带 IKEv2 客户端——接入同一个 tauEDGE 节点后处在同一网段，互相可达。
- **地址持久化**。维护账号网段和设备租约，让变更较大的设备清单也能保留原地址。
- **交换**：节点按账号维护“虚拟 IP → 设备会话”的表并转发 IP 包。账号之间严格隔离，账号内可配 ACL。
- **子网路由**。以已配置的私有前缀为授权上限，补充设备在线状态变化及路由收回机制。
- 设备直连按 M14–M17 推进。跨节点的固定设备授权与路由见 M19。

### 7.2 边缘端口转发与服务发布（`edge/services/gateway`）

1. 一个监听器对应一个固定目标。TCP 每连接独立转发，UDP 按客户端端点维护有界会话。目标从配置读取，嗅探只能用于规则匹配。TCP 共用 `tcp_inbound` 的连接上限和任务组。UDP 每个监听器最多 1,024 个映射，每个客户端的常规队列上限为 32 包或 64 KiB，默认空闲一分钟回收。首次读取前最多 32 个客户端可临时缓存 64 包或 96 KiB，额外载荷合计最多 1 MiB。更新目标时，已有连接和 UDP 映射继续使用原目标。`edge_node::udp_status(tag)` 可读取当前映射数、收包数、总丢包数、队列和客户端上限分别造成的丢包数。
2. [上游组](../examples/gateway-pool.toml)由 `[[upstream]]` 声明。TCP/UDP 以 `upstream` 引用组，可选轮询或优先顺序。TCP 在拨号失败且尚未中继数据时最多再选两个健康目标，每次重做路由。策略拒绝不会重试。UDP 只在新映射时选一次。健康检查按连续失败和成功次数摘除或恢复，全部不可用时关闭新连接。主动 TCP 探测为显式启用的直连，仅允许未使用代理出站和 TUN 的 TCP 服务。组定义不变时保留轮询和探测状态。
3. [服务发布](../examples/gateway-web.toml)支持 `tls_passthrough`（5 秒内读取 ClientHello，精确 SNI，原样回放）及 `reverse_proxy`（可终结 TLS，按请求匹配站点）。先匹配精确 Host，再按路径段取最长前缀。未配置兜底目标时未命中返回 HTTP 404 或关闭 TLS。[静态站点和多协议反代](WEB.zh-CN.md)支持 HTTP/1.1、HTTP/2、HTTP/3 独立接入和回源，支持流式上传和下载。回源连接池按客户端连接、Host、目标、协议、信任根和路由代际隔离。完整版可在 Hysteria 2 监听器上发布 HTTP/3。HTTP/1.1 支持 WebSocket Upgrade，HTTP/2 支持原生 gRPC 双向流和尾部元数据，提供 TLS 或显式 h2c。
   - 反代协议处理归 PACE，tauEDGE 负责路由、准入、计量和复用边界。已通过 [PACE #66](https://github.com/TabNahida/PACE/issues/66) 的路由回调接入 `gateway::reverse_proxy`，由 PACE 管理流式转发、协议升级和连接池。验收覆盖选路拒绝、配置代际切换、计量、正文限制及 WebSocket 和 gRPC 互通。
4. 需要代理握手、隧道控制或 VPN 认证时，由对应服务拥有协议处理。普通网关监听器不试探这些协议，也不自动启用其他服务。

### 7.3 发布、出口与 frp 兼容

[反向 TCP/UDP 隧道](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md)支持内网客户端主动连接、TLS 1.3、每服务独立的共享密钥挑战、连接池、断线重连、热撤销和凭据轮换。网关将原协议流量发往服务端回环端口，客户端只访问指定的本机服务。UDP 按源端点分配工作连接，通过独立 ALPN 和长度帧保留报文边界。同一 TLS 端点最多管理 32 个授权标签，TCP 与 UDP 可以共用端口。客户端按标签动态注册工作连接，退出后独立重连。每个标签的独立令牌和回环地址由本地配置指定。回环端口只能部署在可信主机或隔离的网络命名空间。精简网关无需链接隧道实现。

[frp 兼容模式](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md)已用官方 frpc 和 frps 0.71.0、0.72.1 验证双向的 TCP、UDP、HTTP 和 HTTPS。控制与工作连接走 TLS 1.3，启用 v1 令牌认证，按需创建工作连接。默认每条连接独立，`tcp_mux = true` 通过 yamux 在同一 TLS 连接上承载控制流和工作流。每个服务独占端点，只接受指定端口或单个域名。HTTP Host 和 TLS SNI 由网关匹配。兼容模式与原生协议分开配置。

后续按使用场景扩展。

- **发布**。在固定标签授权基础上按需增加带租约的远程发布和账号网内目标，继续由网关控制访客入口。
- **出口**。独立 WireGuard 服务支持[指定对端与目标网段](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md#按目标网段选择出口设备)，以及[节点用户态 TCP/UDP 出口和代理分流](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md#由节点出网或接入代理链)。
- **frp 扩展**。已用官方对端验证工作流容量、慢读流控、静默丢包和重注册。按实际需求评估 v2、代理层加密和压缩，以及 KCP、QUIC、WS 和 WSS。

---

## 8. IKEv2/IPsec（`tau_vpn`，自研）

[IKEv2 节点服务](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md)支持单端口 NAT-T 和可选初始握手端口。可配置 PSK、固定叶证书、EAP-TLS 1.3 或 EAP-MSCHAPv2，支持 KEY_ID 和 FQDN、虚拟地址请求、多提案选择、ESP、双向发起的 IKE 与 Child SA 在线换钥、加密保活和删除、空闲回收与硬期限。每台设备仅与同一账号的指定伙伴交换单主机地址间的 IP 包。与 WireGuard 分别维护转发表。以下系统客户端仍需逐项验证。

- **IKEv2**（RFC 7296）：先做服务端，覆盖各系统自带的客户端：
  - iOS/macOS：证书 + EAP-MSCHAPv2，或双向证书
  - Windows：EAP-MSCHAPv2 或机器证书
  - Android：系统 IKEv2，CI 使用 Android 15/API 35 模拟器、PSK 和两台伙伴的连续地址（`pair_route`）
  - 已支持单主机掩码和伙伴 DNS、MOBIKE 地址切换、主动 DPD 与主动换钥。
- **算法**：AES-GCM、ChaCha20-Poly1305、AES-CBC+HMAC-SHA2；DH 组 14/19/20/31；全部基于 `pace::crypto`。
- **ESP**：在用户态加解密。`tau_vpn` 只负责收发 IP 包，进入账号网由 `edge/services/vnet` 处理。
- **测试**：与 strongSwan（只作测试对端）和各系统自带客户端做互通。

---

## 9. 配置与后端 REST API（edge 专属）

### 9.1 配置（`edge/config`）

最小转发配置见 [examples/gateway.toml](../examples/gateway.toml)。`services` 声明当前进程允许的能力，常规入口由 `[[inbound]]` 配置，反向隧道由 `[[tunnel]]` 配置。未列出的能力不会隐式启用。网关经代理出站时需同时列出 `proxy`。启用 `[wireguard]` 或 `[ikev2]` 需要 `vpn` 与 `vnet`。WireGuard 服务端私钥、对端公钥和预共享密钥支持[热轮换](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md#轮换密钥)。IKEv2 可在相同路径轮换 PSK。设备归属、监听、MTU、路由与地址池变更需要重启。精简构建只接受网关服务。保留旧 `roles` 配置，省略清单时按入站和出站类型推导。

- **glaze**（MIT，C++23）：
  - TOML 用 `glaze/toml.hpp` 读入，配置直接映射到 C++ 聚合结构体，不用手写解析。
  - REST 的 JSON、sing-box JSON 的导入导出也用 glaze，一套反射元数据就够了。
  - glaze 的 TOML 读写已验证，见 §11。
- **文件组织**：主文件 `tauedge.toml`，再合并 `conf.d/*.toml` 片段。
- **热替换**：
  1. 由 SIGHUP、文件或目录事件、已签名的本机重载请求触发。后端策略独立轮询。
  2. 解析并校验，生成不可变快照；
  3. 通过 `pace::snapshot` 发布出去；
  4. 节点另行构建运行代际并绑定监听器。新端口绑定失败时保留旧代际，重新加载同一配置可重试。同端口替换需要先停旧监听器，失败时尝试恢复，恢复不了就继续重试，已中断的连接不能恢复。运行中意外退出的监听器由节点[退避重启](MANAGEMENT.md#监听器状态与自动重启)，与热重载互斥。
  5. `edge_node::status()` 分开展示发布版本、实际应用版本、代际、待重启项、最近错误及待回收数量。禁用运行中的 TUN 需要重启。DNS、URLTest、AnyTLS 和 Hysteria 2 客户端按所属上下文回收。关闭 QUIC 自定义传输时，先拒绝新的 DNS 请求，再等待在途数据报释放引用，最后回收依赖的出站。
  6. 网关目标、映射表和反代证书可原地更换。证书沿用原路径时主动重载配置。AnyTLS 和 VLESS 可原地替换普通凭据表，复用连接上的新子流重新校验凭据。账号或设备映射变化时重启相应监听，防止旧连接继承新权限。
  7. [本地用户策略](../examples/proxy-access.toml)由入口标签与认证名唯一定位。可选 `account_id` 和 `device_id` 由节点提供，可在路由规则中联合匹配。设备标识表示凭据绑定，未做硬件证明。UDP 会话若改发其他目标，需重新匹配并使用同一出口。需要其他出口时新建会话。
  8. `blocked = true` 撤销存量会话，`max_sessions` 约束新建会话。`expires_at` 使用 UTC Unix 秒，到期即拒绝新会话，节点每秒检查应撤销的旧会话。改动限速、并发和过期策略可复用监听。
- **账号额度**。与本地凭据限速叠加的 `[[account]]` 支持跨入口共享并发上限、封禁和双向累计用量。历史用量保留原身份。持久化由 `[accounting]` 启用，`billing_period` 可指定节点级递增账期，默认保持旧累计模式。切换账期需要重启，不影响旧批次重试。记录数、身份字节和文件大小分别在 80%、95% 和 100% 提醒。停机后可执行 [`tauedge archive`](CONTROL.md#离线归档并移除旧账期) 导出并移除已结清的历史账期。 第 2 版归档支持用 [`tauedge restore`](CONTROL.md#离线恢复已归档的账期) 恢复到持有未使用收据的原账本，不改变当前账期和在途批次。
- **管理密钥**。本机管理的管理员和只读签名密钥支持同路径[热轮换](MANAGEMENT.md)。一次本地重载验证整组，失败保留旧密钥，成功后仍保留本进程的 nonce 缓存。
- **后端托管与离线启动**。显式启用 `backend.enabled` 后，按 `managed` 接管用户表、账号限额或路由。策略无法加载时需先在线获取有效策略再开放端口。已应用策略支持离线重启，修订号与本地配置版本分开维护。配置示例和故障恢复见[操作说明](CONTROL.md)。
- **隧道配置**。参考[边缘端](../examples/tunnel-server.toml)和[内网端](../examples/tunnel-client.toml)。只需转发 VPN 密文时使用普通 UDP 入口。

后续导入导出计划如下。

- **导出**：sing-box JSON、mihomo、WireGuard conf、IKEv2 mobileconfig、分享链接。
- **导入**：sing-box JSON 和 frp toml 的子集。

### 9.2 双向 REST API（`edge/backend`）

[OpenAPI 契约](../api/openapi.yaml)描述当前已实现的四个请求。tauEDGE 主动建立 HTTPS 连接，使用时间戳、随机 nonce 和逐请求 HMAC-SHA256。默认不开启。表中路径相对于自定义 URL 前缀。

| 方法 | 路径 | 作用 |
|---|---|---|
| POST | `/edge/register` | 上报节点 ID、版本、服务清单、入口与后端修订号，接受 2xx |
| GET | `/edge/{node}/config` | 拉取完整策略，带 ETag 时也支持 304 和按基准版本更新入口凭据表、限额或路由。基准不符时重试一次全量请求 |
| POST | `/edge/{node}/traffic` | 持久化单个在途增量批次。接收端按节点和序号去重并确认对应序号 |
| POST | `/edge/{node}/status` | 上报已应用的后端修订号、本地版本、代际、待重启项、进程计数和同步健康状态 |

[本机管理接口](MANAGEMENT.md)默认关闭。配置 `[management]` 后仅允许数字回环地址，使用独立密钥、时间窗口和防重放校验。可配置只读密钥 `read_only_token_file`，只允许 GET。已认证的非 GET 请求记录角色、操作和状态码。接口路径相对于 `/api/v1`，详见[管理契约](../api/management.yaml)。

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/status` | 查看运行代际、配置和后端修订号、同步状态与进程计数 |
| POST | `/config/reload` | 请求重读本地配置，随后查询实际应用版本 |
| POST | `/users/kick` | 按账号或账号内的指定设备撤销会话 |
| GET / DELETE | `/connections`、`/connections/{id}` | 分页查看或断开指定连接 |
| GET | `/stats/users`、`/metrics` | 按账期分页查看已映射用量、读取 Prometheus 进程指标 |
| GET | `/listeners` | 分页查看各入站监听器的实际地址、是否在服务和失败次数 |

本机管理接口不返回原始配置或凭据。远端写配置、在线鉴权、SSE 指令与 mTLS 留待独立评估。

- **降级与重试**。托管策略加密缓存。账本绑定节点和上报目标，离线时累积总量，未确认批次保持不变。进程异常中断后可能损失上次成功检查点之后的用量。
- **本地限速**。每个入口下的同一认证名跨 worker、TCP 和 UDP 共享上下行额度。`uplink_bytes_per_second`、`downlink_bytes_per_second` 以客户端为参照，单位为有效载荷字节每秒。按方向独立累计，空闲最多积攒约 100 ms 额度。大报文等够额度再放行。
- **计数**。会话入口按读写方向分别累计，HTTP 反代按后端请求连接计量。进程内保留活动会话和最多 1,024 个空闲用户的累计数据。另按账期、账号、设备、入口和用户名保留累计值。仅已映射账号进入持久化账本和增量上报。

---

## 10. 可选的 tau 自有协议（规划）

```
 外壳（tau_proxy）：REALITY-TLS │ Hysteria2(QUIC) │ AnyTLS │ TLS/WS/gRPC …
   └── 认证：外壳凭据映射到“tau 设备”，通过 tau_proxy 的“认证后接管”钩子拿到原始流
        └── tau 会话：Noise IK 设备身份认证
             └── 帧：STREAM │ DATAGRAM │ PACKET(虚拟网 IP 包) │ CONTROL │ REVERSE
```

- **同端口兼容标准客户端**：凭据属于标准用户就按标准协议处理，属于 tau 设备就切换到 tau 帧。
- **按外壳映射**：QUIC 外壳下，STREAM 对应 QUIC stream，DATAGRAM/PACKET 对应 QUIC datagram；TCP 外壳用 `tau_proxy` 里的 yamux 语义多路复用。
- **WireGuard/IKEv2 不套 tau**，直接进入账号网。
- **CONTROL 帧承载**：地址分配、路由推送、可用外壳列表与优先级、配置下发。

---

## 11. 仓库结构与构建

```
tauEDGE/
├─ xmake.lua                 # set_languages("cxx23")；includes 共享库、edge、apps
├─ api/                      # openapi.yaml 后端同步，management.yaml 本机管理
├─ deps/                     # tauRepo 版本锁、源码校验和安装目标
│  └─ src/                   # 生成的 tau_tun、tau_tide、tau_port、tau_wave
├─ edge/
│  ├─ config/ node/          # 网关配置与服务装配
│  ├─ services/gateway/      # 转发、Web、分发与站点路由
│  └─ tests/ bench/
├─ apps/
│  ├─ tauedge/
│  └─ libtauedge/
├─ platform/{android,ios}/
├─ scripts/                  # 端到端与互通测试，fuzz 入口在各库目录下
└─ docs/
```

依赖版本和编译选项以 [根目录 xmake.lua](../xmake.lua) 为准。使用本地 PACE 时，在 `xmake f` 前设置 `PACE_PACKAGE_SOURCEDIR`，详见 [CONTRIBUTING.md](../CONTRIBUTING.md)。

- **PACE 编译选项**（M0 核对结果）：
  - `certificate_compression = "brotli"` 已在包配置里暴露并启用。
  - `cxxstandard` 已由 #41 加入，tauEDGE 用 C++23 构建 PACE。
  - 包从 1.0.0 起支持 Android/iOS（#42）。CI 构建整个项目和 `libtauedge`：Android arm64-v8a 与 x86_64（API 30，NDK r28c），iOS arm64 真机与模拟器。iOS 最低 16.3，因为 libc++ 的浮点 `std::format` 从 16.3 起才可用。
- **glaze**（M0 核对结果）：v9.1.0 能读写 TOML，`[[array]]`、嵌套可选表、未知键报错都正常。写出时可选子表输出为行内表。

---

## 12. License 与依赖策略

1. 第三方链接依赖沿用宽松许可策略。tauFIN 为 MIT，tauPORT 为 Apache-2.0，tauTIDE 为 GPL-3.0-only 或独立商业许可，tauWAVE 与 tauEDGE 为 AGPL-3.0-only 或独立商业许可。开源组合按 GPLv3 和 AGPLv3 各自第 13 条处理，商业交付须确保全部组件具有相应权利。tauPORT 专项授权只适用于 tauPORT 与原版 tauTIDE 的组合，不能转用于整个 tauEDGE 或 tauWAVE。
2. 外部贡献需签 CLA。
3. 单独分发的 `wintun.dll` 和数据文件（GeoIP、rule-set）按各自条款处理。

| 依赖 | 许可 | 使用方 |
|---|---|---|
| PACE | MIT | 全部 |
| OpenSSL 3.5 或 AWS-LC | Apache-2.0 / Apache-2.0+ISC | PACE crypto provider |
| glaze | MIT | `edge/config`、`edge/backend` |
| ikcp | MIT | `tauPORT`（frp kcp；体量小，也可以自研） |
| snappy | BSD-3 | `tauPORT`（frp 压缩） |
| libmaxminddb | Apache-2.0 | `edge/route` |
| doctest | MIT | 测试 |

共享库不依赖 glaze，只有 edge 用。这样别的项目复用共享库时，不会被迫跟着用 glaze。

---

## 13. 测试与质量

- **互通矩阵**：sing-box、Xray（REALITY/Vision）、官方 hysteria、官方 frp（双向）、wireguard-go/内核 WG、strongSwan 与各系统自带 IKEv2 客户端；Linux CI 用 netns 和容器。
  - M2 已接入：`scripts/interop.sh`（Linux、macOS，全部在 127.0.0.1 上，目标是本地 HTTP 服务、UDP 回显和作为 REALITY dest 的本地 TLS 1.3 服务）和 CI 的 `interop` job（固定 sing-box 1.14.8、Xray 26.11.9、hysteria 2.14.0，校验 SHA-256；放开 53 端口；用 iptables DNAT 测端口跳跃）。每个用例检查 TCP（6 MB 逐字节比对）和 UDP（含 3000 字节回包，回环上不允许丢包）。
  - 通过的互通组合包括 AnyTLS 双向、VLESS REALITY 双向、普通 TLS 和 TLS 1.3 Vision 双向、Hysteria 2 TCP 与 UDP 双向、分片、Salamander、Brutal、认证与回环跳端口。macOS 验证使用单端口切换客户端 socket，跨端口 DNAT 留给 Linux CI。
  - PACE 1.2.0 使用 QUIC PING 保活，HTTP/3 移交后由 Hysteria 2 独占数据报。普通 TLS Vision 测试包含内层 TLS 1.3、XUDP 和 udp 命令。
  - [PACE #59](https://github.com/TabNahida/PACE/issues/59) 已作为常规必过用例。仅在 Hysteria 2 服务端对端未通告 `max_datagram_frame_size` 时按 1200 字节帧上限处理。显式协商的值仍有优先权。外部 HTTP/3 404 检查使用支持 HTTP/3 的 curl 或 [quic-go 检查程序](../scripts/h3check/main.go)。
- **`tau_tun`**：与内核协议栈对测，跑脚本化的 TCP 行为测试，在丢包、乱序、限速条件下验证。
- **抗探测**：REALITY 认证失败时的行为要和直连目标站一致。
- **Fuzz**：所有面向公网的解析器，以及 IP/TCP 包解析。
- **共享库独立性**：CI 允许 `tau_proxy` 和 `tau_vpn` 使用 `tau/transfer/` 基础接口，禁止其他跨库引用和依赖 `edge/`。
- **平台 CI**：Linux、macOS、Windows 整体构建与单测，FreeBSD 单测和设备测试限 `tau_tun`。Android/iOS 已做交叉编译，内存预算测试待补。
- **性能基线**。在同一台服务器上运行 `python3 -I scripts/bench_download.py /path/to/tauedge /path/to/sing-box --baseline /path/to/previous`。固定 sing-box 客户端、TLS 测试证书和回环数据源，分别测三个服务端。单流和 8 路并发都先预热，再统计 5 次总下载吞吐中位数（MiB/s）。VLESS 和 AnyTLS 每次 256 MiB，Hysteria 2 每次 64 MiB，不设置带宽和混淆。连接建立时间不计入。发布回归使用 `--rounds 4` 交替服务端顺序，每项合并 20 个样本计算中位数。不同机器的绝对值不能直接对比。延迟、CPU 和内存另测。

---

## 14. 里程碑

✅ 表示本阶段列出的交付物已有实现和通过的验收记录。未勾选的阶段列出具体缺项。跨版本回归持续运行，独立支线按各自范围验收。

| 阶段 | 内容 | 交付物 |
|---|---|---|
| M0 ✅ | 脚手架：C++23 工具链实测、`tau_proxy`/`tau_vpn` 与 `edge/` 骨架、PACE/glaze 包接入、doctest、依赖越界检查、CI、CLA 草案 | 骨架能编译、能跑测试 |
| M1 ✅ | `edge/core` + PACE proxy 的 mixed/socks/http + direct + `edge/route` + DNS + `relay`；`edge/config`（glaze TOML）与热替换。已完成：入站 mixed/socks/http（`edge/core/inbound`）；出站 socks/http/block/selector/urltest 与出站注册表（`edge/core/outbound`）；`edge/route` 的规则、嗅探（TLS/HTTP/DNS/QUIC）、路由器和 DNS 客户端；配置的 `[route]`/`[dns]`、`conf.d` 合并、`config_source` 热替换；`edge/node` 按配置组装节点，热替换时按代际切换，已有连接用旧代际；`tauedge run` 跟随文件变化和 SIGHUP；CI 端到端测试 `scripts/e2e_proxy.*`。未做：DNS `address_resolver`、`h3://` DNS、rule-set/GeoIP/fakeip（P2）；TUN 入站的改动要重启才生效 | 可用的本地代理 |
| M2 ✅ | AnyTLS、VLESS（[REALITY 双向](INTEGRATIONS.zh-CN.md#vless-reality)、TLS 1.3 Vision 双向、XUDP）、Hysteria 2 双向 | [Linux 39 项](https://github.com/tauCloud/tauEDGE/actions/runs/49342845586)、macOS 35 项，无失败或跳过。客户端已对接 Xray 和 sing-box |
| M3 ✅ | 独立网关和完整节点、服务清单、配置状态、依赖分层与旧代际回收 | [跨平台 CI](https://github.com/tauCloud/tauEDGE/actions/runs/49012508257) 10 个任务通过，含 Linux 精简版。两组 1,000 次重载核对旧代际回收 |
| M4 ✅ | TCP/UDP、轮询与主备、探测、健康状态和热更新 | 1,024 个 UDP 映射和 32 个超额来源。Linux 回收至初始 13 个描述符，macOS Release 三轮共 450 次重载，每轮回到 15 个，原 TCP 连接保持 |
| M5 ✅ | TLS 透传和终结、静态站点、HTTP/1.1、HTTP/2、HTTP/3 反向代理、SNI、Host 和路径发布 | [独立 Go 对端](../scripts/h3check/gateway_test.go)验证三个协议交叉回源、并发与文件服务。原 HTTP/1.1 精简 Debug 与完整 Release 各重复 100 轮，验证证书更新、错误回滚、在途请求、存活探测和停止服务 |
| M6 ✅ | 增量策略、管理 API、账期、归档、恢复、离线换钥和上报 URL 迁移 | 换钥后在途批次按原文重试。36 个账期乱序恢复后账本逐字节相同。[管理写操作](MANAGEMENT.md#安全重试写操作)已通过换签、乱序、并发、崩溃重启及撤权测试 |
| M7 ✅ | 原生反向 TCP/UDP、多标签动态注册、撤销、重连和 frp v1 双向互通 | 官方 frpc/frps 0.71.0、0.72.1 各 45 项。验证 128 流满载、背压隔离、重连、静默中断后恢复和共享端点注册隔离 |
| M8 ✅ | 独立 WireGuard 服务、双栈地址池、租约、账号隔离、子网、指定设备出口、节点 TCP/UDP 出口和代理分流 | [Linux 内核测试](https://github.com/tauCloud/tauEDGE/actions/runs/49352757289)验证双栈直连出网、未授权拒绝和代理离线时禁止回退直连。wireguard-go 核对 SOCKS5 回程、撤销、持久化流量和配额。 |
| M9 进行中 | IKEv2 PSK、双向证书、两种 EAP、地址分配、NAT-T、MOBIKE、ESP、主动 DPD 与双向换钥 | 独立 Go 发起方验证双栈、跨族转发、密钥重叠、重传、硬期限和错误凭据。[strongSwan](https://github.com/tauCloud/tauEDGE/actions/runs/49381365897) 已验证 PSK、证书、两种 EAP、三类加密套件、节点主动换钥和重认证。[Linux 内核双向 ESP](https://github.com/tauCloud/tauEDGE/actions/runs/49439331691) 通过首次连接和三种换钥或重认证场景。[Android 15 模拟器](https://github.com/tauCloud/tauEDGE/actions/runs/49446945740) 通过系统 VPN 的 PSK 接入、断开重连及双向 UDP 测试。其余原生验收见下表 |
| M10 ✅ | tauTransfer 与统一会话 | [传输契约和能力声明](https://github.com/tauCloud/tauTIDE/blob/main/tau_transfer/README.md)、连接与业务会话 ID、统一 IP 包回调。精简构建、分层和代理互通纳入回归 |
| M11 ✅ | 服务端分级路由 | 账号命名表、跨网关的 AnyTLS 转发和 [Linux WireGuard、XFRM 出口](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md)。[隔离网络测试](../scripts/e2e_vpn_outbound.sh)验证 TCP、UDP、错误接口和断链 |
| M12 ✅ | 动态或持久的虚拟网络 | [动态 VNet](../scripts/e2e_vnet.py)和[持久设备](https://github.com/tauCloud/tauWAVE/blob/main/docs/ENROLLMENT.zh-CN.md)覆盖双向互访、账号隔离、断线回收、重连与单入口多网段订阅 |
| M13 ✅ | PACE 1.3.3 与代理清理 | 替换 §2.3 四处实现。验证两种构建、认证与错误映射、UDP 来源校验、半关闭和协议互通 |
| M14 ✅ | tauTransfer 直连与中继路径 | PACE ICE/STUN、可选 TURN、可信候选、超时回退、取消与重启。回环验证双向传输和失败路径 |
| M15 ✅ | Hysteria 2 Realms | 官方客户端和服务端分别与 tauEDGE 互通，覆盖 TCP、UDP、错误凭据和 NAT 映射保持 |
| M16 ✅ | frp 私有访问 | STCP、XTCP、Visitor 与失败回退。两端分别与官方 frpc/frps 验证授权、直连及中继 |
| M17 ✅ | VNet 设备直连 | 同账号发现、加密对等路径与动态切换。验证隔离、撤销、重连、地址稳定和计量边界 |
| M18 ✅ | 单跳服务分发 | 本地站点与远端资源共存。多源站按认证注册状态动态切换，公开对象按路由授权和来源隔离缓存 |
| M19 ✅ | 单跳 VNet 互联 | 同账号固定设备按双边授权跨节点转发，支持相同或不同私有 IPv4 /24。验证重连、隔离和禁止中转 |
| M20 ✅ | 节点目录与动态路由 | 节点身份、按站点与账号的能力授权、带租期的服务及设备通告、主动撤回、健康与负载选路 |
| M21 ✅ | 分发运维与调度 | 对象失效、容量和命中率观测、按区域调度、分区恢复与灰度切换 |

**并行支线。** v3 的 M4 归入 TUN 客户端与 SDK，保留 §6 的设备、协议栈、桌面实现和移动端编译成果，补足 Android 与 iOS 真机验证及内存预算。v3 的 M5 已交付 VLESS REALITY 客户端，其他 uTLS 指纹预设仍为可选扩展。FreeBSD 整机、导入导出和 P2 单独评估。拆仓不作为发布条件。

### 14.1 剩余验收项

截至 2026-12-16，M0–M8 与 M10–M12 已完成表中范围。M9 仍需下列原生系统验收。[51a0fb3 完整跨平台 CI](https://github.com/tauCloud/tauEDGE/actions/runs/49355462868) 的 10 个任务全部通过，执行范围见[验证记录](REVIEW.md#验证范围)。

| 阶段 | 剩余工作 | 通过条件 |
|---|---|---|
| M9 | 标准对端与系统认证 | 补充 iOS、macOS 和 Windows 自带 VPN 的连接、重认证、路径切换与双向业务结果。Android 尚需验证不中断会话的切网与换钥。逐项登记系统版本和配置。参见[原生验收流程](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md#原生客户端验收)及 §8 |
| 并行 | 客户端真机和长期回归 | 切网、休眠、重复挂接、内存峰值与公网长期运行另行记录 |

### 14.2 连接、分级路由和可选设备身份

**M10**网关和代理共用流与数据报契约。连接 ID 标记一次底层接入，多路复用产生的每条业务会话仍有独立 ID、取消令牌和统计。同一账号可有多条连接，源 IP 相同也不合并。连接 ID 只供本进程观测，重连获得新 ID。WireGuard 和 ESP 已共用包类型与解密后的转发回调。[能力表](https://github.com/tauCloud/tauTIDE/blob/main/tau_transfer/include/tau/transfer/capabilities.hpp)分别声明主动拨号、接受新流、反向开流和承载的数据类型。验收包括精简构建、协议互通和独立库分层检查。

**M11** [分级路由示例](../examples/account-routing.toml)使用 `table` 指定规则归属，`lookup` 进入命名表。主表以已认证的账号、入口等条件选择子表。子表按网段、域名、端口等选择已有出站。子表未命中时拒绝，禁止回落到公网默认出口。验证引用、环路、DNS 延迟解析、UDP 目的变化和热重载失败回滚。Linux 完整版和精简版均可按表选择宿主机维护的 WireGuard、IPsec XFRM 接口，支持按账号选择重叠网段。跨网关复用现有代理协议，下一级凭本地认证结果识别账号。

**M12** 客户端只需一个接入网络，A/B 的下一跳由服务端维护。若客户端用分流路由，仍须覆盖要访问的地址范围。保留[现有订阅与设备注册](https://github.com/tauCloud/tauWAVE/blob/main/docs/ENROLLMENT.zh-CN.md)，兼容已发出的双网配置，也可使用[单入口和临时组网](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md)。

| 模式 | 入口和寻址 | 验收 |
|---|---|---|
| 普通代理 | 按账号和目标路由，无需设备注册或虚拟 IP | 同账号并发访问内网，回包只交给原会话 |
| 动态组网 | 独立的 `vnet serve` 和 `vnet join` 通过 TLS 1.3 建立双向 IP 隧道，节点在账号内分配临时 IPv4 地址 | 断线释放，过期连接不能接收地址复用后的流量 |
| 持久组网 | 设备凭据绑定稳定租约，每台设备一个接入地址，服务端选择 A/B | 重连、轮换、撤销、服务白名单与同账号互访 |

普通代理的响应沿原会话返回。设备主动互访需双向 IP 隧道或客户端支持反向开流。禁止通过公网 IP 推断设备，禁止将普通代理业务流直接当成设备注册。跨节点定位还需节点标识、在线状态和过期处理。

### 14.3 P2P 分阶段交付

**M13** 按 [1.3 迁移说明](https://github.com/TabNahida/PACE/blob/v1.3.3/docs/migration/1.2-to-1.3.zh.md) 全量重编。保留已有代理和网关配置，CONNECT 的授权、路由和分帧头由 PACE 管理。

**M14** 在 `tau_transfer` 封装单对端数据报。由上层经认证信令交换每代独立凭据和经授权的候选，限制数量、地址范围和有效期。每个 UDP socket 只有一个读者，收集和建连沿用同一映射。区分直连、TURN 与业务中继，连接超时才按策略回退，取消、身份或策略失败立即终止。运行中失效需重新协商并淘汰旧代。ICE 不提供业务加密，调用方仅传输受保护的数据。

[peer_path](https://github.com/tauCloud/tauWAVE/blob/main/PEER.md) 在建连前检查信令中的候选，建连后再次核验实际对端。[PACE #71](https://github.com/TabNahida/PACE/issues/71) 已解决，每代 ICE 与 TURN 协商均在检查、回复和提名前过滤实际对端。Linux CI [隔离测试](../scripts/e2e_peer_turn.sh) 阻断直连，要求 coturn 实际承载双向流量。

**M15** [Realms v1](https://github.com/tauCloud/tauWAVE/blob/main/docs/REALMS.zh-CN.md) 已接入注册、心跳、事件流、候选过滤、打洞和同端口 QUIC。[回环互通](../scripts/e2e_realms.py) 用官方 2.14.0 客户端和服务端验证 TCP、UDP、错误令牌和重新注册。[PACE #73](https://github.com/TabNahida/PACE/issues/73) 已解决，复用同一 UDP 读取循环刷新 STUN 映射，验证 QUIC 会话存续期间的地址替换。

**M16** [frp 私有访问](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md#私有访问) 支持 STCP、Visitor、原生 NatHole 和 XTCP QUIC。官方 0.72.1 与 tauEDGE 轮换三个角色。新增 9 项覆盖正常访问、错误密钥和显式 STCP 超时回退，保留 45 项原有回归。默认使用固定候选，可显式启用受限的随机打洞。三端回环验证映射变化、协商与 QUIC 转发，单测验证辅助端口胜出和取消回收。

**M17** [VNet 设备直连](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md#设备直连) 使用独立设备令牌、固定租约、同账号候选授权和 WireGuard。支持撤销、动态回退、恢复、旧客户端与强制网关计费。网关实测与端侧报告分别记录。[验证脚本](../scripts/e2e_vnet.py) 在隔离 Linux 网络中加入两台原生 TUN 设备并中断、恢复直连。

---

### 14.4 多节点协作

单机同时提供网站和网关。多个边缘节点可连接同一源站，每个边缘站点也可接入多个来源。站点分发与 VNet 互联分别配置，单独撤销。信任一个节点提供网站资源不会授予其访问账号内网、默认出口或管理 API 的权限。保持现有单机配置的默认行为。

**M18** [三节点分发](DISTRIBUTION.md)由 tauPORT 认证并连接源站，tauEDGE 从本地转发端口回源，按 Host 和路径授权后再查缓存。固定目标通过重载切换，签名目录路由按请求选源。

**M19** 在 [vnet serve](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md#跨节点互联) 之间配置单跳链接。两侧独立校验节点、账号、地址池和允许的固定设备。拓扑与授权预配置，连接和路由可用性随登录、断线与重连变化。[多节点测试](../scripts/e2e_vnet_mesh.py)覆盖同网段和异网段、跨账号地址复用及拒绝第三方中转。Linux CI 另测原生 TUN 主机路由。

**M20** tauPORT 维护发布者租约和版本，tauWAVE 维护 [VNet 在线设备目录](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md#按在线设备更新路由)。tauPORT Alpha 3 可向独立网关传递签名的本机状态快照，使撤销和对象更新生效。

**M21** 独立网关提供站点缓存与请求计数。跨进程的健康、时延、按区域和负载自动选源使用本机签名目录，见[分发说明](DISTRIBUTION.md)。

---

### 14.5 按复用边界拆分仓库

各组件独立提交，tauEDGE 消费 [tauRepo](https://github.com/tauCloud/tauRepo) 源码包。版本、提交、源码摘要与许可文件见[组件锁](../deps/components.lock)。[构建和回退说明](COMPONENTS.md)列出构建组合与独立部署方式。

| 阶段 | 已落地的功能 | 验收入口 |
|---|---|---|
| M22 [x] | tauFIN 独立设备、无 I/O 协议栈、地址和路由，提供静态库和源码包 | tauRepo 的 tests/fin 消费程序，三种桌面与 iOS、Android 交叉构建，FreeBSD 源码安装。每个平台的实际结果以 CI 为准 |
| M23 [x] | tauTIDE 提供流、数据报、IP 包契约和代理、VPN 协议。地址文本只需 tauFIN 的 tau_endpoint | 单独构建 AnyTLS、VLESS 或完整协议集 |
| M24 [x] | tauPORT 接管原生隧道、frp 控制面、TCP/UDP、STCP、XTCP 与重载 | 独立客户端和服务端，客户端可选择 tauTIDE 的 AnyTLS 通道 |
| M25 [x] | tauWAVE 接管代理与 VPN 两端、VNet、设备订阅、租约、账号策略、配额与用量接口。计价、账单与支付留给外部系统 | 独立 tauWAVE 可启用 tauPORT，默认关闭 |
| M26 [x] | tauEDGE 保留网关、站点分发和客户端 SDK。网关转发到独立 tauWAVE 或 tauPORT 时可同时服务网站 | 独立构建、配置重载、[多进程互通](../scripts/e2e_components.py) |
| M27 [x] | tauRepo 固定四份源码，保持 PACE 每日同步。替换子模块，保留历史 CLI、配置与 C ABI | 干净构建、回退旧提交、[源码与许可检查](../scripts/check_components.py) |

WireGuard 对端状态仍属于协议，跨协议路径选择、账号和设备授权归 tauWAVE。更换组件要同步更新版本锁与适配代码。

### 14.6 Alpha 4 的部署边界和后续验收

- [x] 默认发布网关，分别构建各服务并通过真实连接联调，桌面制品与最小源码集仅提供网关。`--features` 标识已编译能力，未启用的服务在检查配置时被拒绝。
- [x] 两个网关通过 PACE 做 HTTPS 或 HTTP/2 回源，可启用双向 TLS。测试信任根更换、连接复用和错误证书。
- [x] 可选的 AnyTLS 出站连接独立 tauWAVE，不启动代理服务。tauFIN 拆出地址库，纯 VPN 的 tauTIDE 不依赖 tauFIN。
- [x] Alpha 5 通过 tauPORT 的签名快照同步健康、租约与版本，支持[自动选源和逐对象失效](DISTRIBUTION.md#签名目录与自动选源)。保留固定目标与显式切换测试。
- [x] Alpha 5 由 tauWAVE 在同一 UDP 端口区分 Hysteria 2 和网站请求，后者进入 tauEDGE 独立回环监听器。两进程共同验证正常转发、认证失败、重载与撤销。
- [ ] 将共享配置与节点运行时从 tauWAVE 服务源码中进一步分离，缩小最小源码包。将 tauWAVE 的 TUN 设备适配与服务端需要的包处理分别编译。
- [ ] 将独立 tauWAVE 的下载回归和 tauPORT 断线重连纳入各自持续测试。tauFIN 验证不同平台的独立安装，tauTIDE 继续跟踪 QUIC 单流吞吐。

### 14.7 节点授权与依赖边界

**跨节点信任和分发由 tauEDGE 统一负责。** tauPORT 与 tauWAVE 是本地服务提供方和消费方，分别通过本机 tauEDGE 的接口发布和消费获准的资源。新建的跨节点共享只经过 tauEDGE 对等连接。一个服务不能借此获得其他服务的控制权。独立部署的代理客户端、原生反向隧道和存量 VNet 直连继续兼容，迁移必须显式选择，不能静默回退到直连。

```text
站点 A                                      站点 B
PORT ─┐                                  ┌─ PORT
      ├─ EDGE A ══ 双向认证、授权、分发 ══ EDGE B ─┤
WAVE ─┘                                  └─ WAVE
```

**配置所有权。** 默认分别读取 edge.toml、wave.toml、port.toml。每个服务独立检查、重载和回退，tauEDGE 配置不覆盖子服务原文件。可选的 tauEDGE TOML 配置分发只把明确指定的片段交给本机已登记的接收方。按实例和版本标识，先校验后切换，拒绝未知目标、越权、重复的冲突版本和旧版本，失败时保留上一份生效配置。内联片段与独立配置的冲突须由接收方显式处理。令牌和私钥留在目标节点，默认只传本地引用。禁止把配置转交当成跨节点远程执行或借机改写本机互信策略。

| 阶段 | 工作范围 | 通过条件 |
| --- | --- | --- |
| M28 [x] | 缩小网关依赖，优先复用 PACE 的地址、前缀和套接字能力。拆出 tauWAVE 公共运行时、tauFIN 设备与包栈、tauTIDE 可选协议。保持分进程构建与独立 TOML | 默认网关仅需 PACE 及通用构建依赖，独立运行时不下载 tauWAVE、tauPORT、tauFIN、tauTIDE。校验依赖图、二进制符号、双栈与重载 |
| M29 [x] | 对等节点身份和配对。用已验证的 mTLS 对端公钥绑定本地节点 ID，支持轮换、吊销与双向确认 | 同一 CA 下未配对节点不能访问受限资源。伪造请求头无效。信任更新覆盖已有 HTTP/1.1、HTTP/2 连接和新连接 |
| M30 [x] | 服务端按调用节点、接收节点、租户、资源、动作和有效期执行单向授权。分别管理读取、发布、失效、监控与写入 | 先授权再选源、查缓存或转发。默认拒绝，不自动互授和转授。覆盖过期、越界、撤销与不含凭据的审计 |
| M31 [x] | tauEDGE 提供本机服务接口，按操作系统身份或专用凭据认证 tauPORT、tauWAVE。支持可选 TOML 分发、健康、租约、发现、增量更新及撤销。tauEDGE 间只交换授权范围内的状态 | 版本下限与撤销可跨重启，乱序消息、断链及重复交付不恢复旧授权。配置提交有结果回执。迁移期间兼容本机签名快照 |
| M32 [x] | tauEDGE 处理跨节点选源、多级缓存、对象失效和受控转授。路径记录、跳数上限和租约阻止环路 | A 授权 B、B 授权 C 时 C 默认不能读取 A。显式转授只允许缩小范围与期限，撤销会级联。跨站缓存、连接池、在途填充相互隔离 |
| M33 [x] | tauPORT 和 tauWAVE 通过 tauEDGE 接口申请隧道、出口与 VNet 分发，保留本地账号、设备和隧道授权。tauEDGE 控制节点连接、路由传播及转发 | 两端授权取交集。验证重叠网段、跨账号隔离、禁止隐式中转、节点离线及撤销。新模式下关闭 tauEDGE 后不可自行绕行 |

开发分支验收范围（[锁定的 Git 提交](../deps/components.lock)）

- M28 的[默认网关运行时](../gateway/README.md)已独立维护。无 deps 目录也能构建。可选 tauTIDE 出站使用同一网关运行时，移动 SDK 单独构建。
- M29、M30 结合[站点 mTLS 读者](NODE_ACCESS.md#只让-east-获取商品目录)与[节点配对](MESH.zh-CN.md)验收。站点绑定已验证的公钥，分发进程固定完整叶证书。修改分发策略需递增版本、重启并重新登记租约。
- M31 的独立适配器通过专用凭据申请租约、报告健康、获取增量状态，允许请求接收端预先批准的本地配置版本。交付回执只确认校验和写入，应用重载归服务管理器。
- M32、M33 的[三节点联测](../scripts/e2e_mesh.py)覆盖受控转授、对象缓存、备用来源、撤销、tauPORT 工作连接、tauWAVE 代理出口与 VNet。分发进程独立启动，运行时已迁至 C++。站点按单个对象授权，流式服务限定单跳 TCP。保留旧协议独立部署。
- 复测入口见[分发说明](reference/mesh.zh-CN.md#恢复与排错)。macOS 本机跑独立进程，Linux CI 同步执行。跨主机部署前仍需按实际拓扑验证网络隔离、证书运维和容量。

### 原生分发与中心管理

| 阶段 | 范围 | 验收 |
| --- | --- | --- |
| M34 [x] | [原生网关配置中心](CLUSTER.zh-CN.md)，单中心和固定成员多中心，按节点公钥分发版本化快照 | [独立进程测试](../scripts/e2e_cluster.py)覆盖接管、原主恢复、少数派停更、跨节点拒绝、回滚保护和运行中切换回源。支持手动预置或 M37 自动复制 |
| M35 [x] | 网关和集群出站复用可选 tauTIDE AnyTLS、VLESS（TLS、Vision、REALITY）、Hysteria 2 客户端。集群默认用 PACE mTLS，也可绑定 Linux WireGuard 和 XFRM 接口 | [回环测试与性能基线](benchmarks/gateway-139.md)覆盖独立 tauWAVE、TCP 与 UDP、错误证书及中继失联。系统 VPN 路径交给 Linux CI 验证 |
| M36 [x] | 将原 Python mesh 的服务注册、租约、授权、对象分发和跨节点流逐项迁入 C++ | [原生 mesh](MESH.zh-CN.md) 复用三节点撤销、隔离、失联与缓存联测，独立 tauPORT、tauWAVE 校验交付。旧状态可离线迁移 |
| M37 [x] | 中心间快照复制与分批发布，收集安装和运行时应用回执 | [中心联测](../scripts/e2e_cluster.py)覆盖断点恢复、版本冲突、少数派隔离、证书轮换和重启门槛。各服务保留配置校验权 |

[M37 性能复测](benchmarks/gateway-m37.md)记录并发回环、高延迟、限速和 UDP 丢包结果。PACE 1.3.11 已包含 [BBRv1 修复](https://github.com/TabNahida/PACE/issues/90) 和 [QUIC 分级等待接口](https://github.com/TabNahida/PACE/issues/91)，继续复测高延迟多流上传。此前问题见 [PACE #89](https://github.com/TabNahida/PACE/issues/89)。

### Beta 1 前的验收

| 里程碑 | 范围 | 验收 |
| --- | --- | --- |
| M38 [x] | [广域网性能与回归](benchmarks/gateway-m38-linux.md) | Linux 独立网络命名空间，双向限速、延迟、抖动、乱序与丢包。校验混合长短流、UDP 和资源占用，保存对照样本，区分 Release 基线与 CI 冒烟测试 |
| M39 [x] | [多中心可靠性](CLUSTER.zh-CN.md#滚动换钥) | 验证三中心轮换密钥、进程骤停、写满与重新入群，连续 24 小时跟踪发布延迟、重连、描述符和常驻内存。跨主机和断电演练与进程测试分别记录 |
| M40 [x] | [Linux 与 macOS 独立网关部署与升级](DEPLOY.md) | 独立安装最小网关，验证配置迁移、升级前检查、异常中断、回退和状态查询。切换可执行文件时保留用户配置与历史版本记录 |

M38 已归档[短测](benchmarks/gateway-m38.md)和[同一次 Linux Release 构建的 75 组基线与原始样本](benchmarks/gateway-m38-linux.md)。[后续 UDP 修复验证](QUALIFICATION.md#udp-冷启动与乱序)单独记录，保留首次基线供对照。

M39 已通过三中心全量换钥与旧信任退役、写满恢复、重新入群和[跨虚拟机断电恢复](https://github.com/tauCloud/tauEDGE/actions/runs/52191295079/job/161391431129)。[分段验收](QUALIFICATION.md#三中心并发负载)分别跟踪稳态、切主和大快照。每组五段合计 24 小时。[Debian 切主与大快照](releases/beta1-candidate.md)分别通过同一进程连续 24 小时验收。独立进程的资源曲线分段统计。

### Beta 1 候选验证

[0.1.0 Beta 1 发行说明](../RELEASE_NOTES.md)列出已知限制。[候选验收记录](releases/beta1-candidate.md)按提交区分测试结果。候选的 CLI 仍显示 Alpha 5，发布包显示 `0.1.0-beta.1`。

- [x] [独立锁定组件](COMPONENTS.md#更新与回退)，从公开仓库安装并复核源码摘要、许可和各仓库已有版本说明，验证旧锁回退。默认网关不依赖四个可选组件。
- [x] [缩短配置应用确认时间](QUALIFICATION.md#配置生效延迟)，验证过期回执不会推进批次。保留多数派、租约和文件持久化要求。
- [x] [安装与回退](DEPLOY.md#候选构建核对)。macOS 验证旧版网关、当前默认网关和可选 tauTIDE 构建，涵盖未完成的切换、摘要不符和配置不兼容。
- [x] 候选 CI 按提交生成网关清单和校验和，自动重测协议矩阵与虚拟机恢复，不重复启动分段长测。

### 发布前剩余检查

- [x] [已复核](https://github.com/tauCloud/tauEDGE/actions/runs/52396300538) [Linux XTCP 退出异常](https://github.com/tauCloud/tauEDGE/actions/runs/52382828727/job/162027480531)。使用更新后的 tauPORT 锁重跑原生三进程传输与退出、官方 frp 互通和重连测试。
- [x] [核对 HTTP 与协议专项](releases/beta1-candidate.md)。原候选 HTTP 混合负载通过，REALITY 丢包工况发生建连超时。
- [ ] 跟进 REALITY 弱网建连长尾和 [PACE #114](https://github.com/TabNahida/PACE/issues/114)，分别复测弱网与动态流控高频小消息。
- [x] M39 分段长测。分别核对三组同一构建的五段样本，复核回执延迟、恢复同步耗时和各进程的资源变化。稳态第三段曾在回执替换时失败，修复后已用新构建从第一段重跑。[已有记录](QUALIFICATION.md#分段长测记录)保留失败原因。
- [x] M39 连续长测。在专用测试机上保持同一个网关和 watch 进程 24 小时，按计划终止并重启当选中心。使用带进程编号与二进制摘要的[连续验收命令](QUALIFICATION.md#三中心并发负载)。
- [ ] 冻结候选提交后核对公开组件配方、依赖锁与发行说明，重新运行独立安装、升级、回退和协议互通。核对实际归档的版本、摘要和默认网关功能清单。复测五种协议的 75 组混合链路负载，单列主动丢包工况。
- [x] 发布说明中注明实际覆盖的环境。跨虚拟机断电结果只覆盖独立内核和虚拟磁盘。物理机掉电及跨机房故障另外记录。

## 15. 主要风险

1. **网关资源与可用性**。重点验证 UDP 映射、慢客户端、队列上限、重载回收和失败回滚。上游不可用时须有明确的行为与指标。
2. **自研 TCP/IP 栈**：正确性和性能都要靠长期压测与 fuzz 保证，移动端还受内存限制。
3. **uTLS 指纹保真度**：需要持续维护，并定期对比真实浏览器的抓包。
4. **IKEv2 自研**：各系统客户端行为差异大，要靠大量真机互通测试。
5. **工具链门槛**：glaze 只跟进最新编译器，加上 C++23，可能卡住 Android NDK、FreeBSD 或老发行版。跟踪最低工具链 CI，必要时单独替换 edge 的配置解析库。
6. **PACE 版本**。tauEDGE 使用 tauRepo 的 1.4.1，各组件源码按完整 Git 提交独立固定。[PACE #72](https://github.com/TabNahida/PACE/issues/72) 已修复 MSVC 14.52 的 C4737，Windows CI 使用默认工具集，保留 C++23 和 `/MD`。升级时对照发行说明，并分别运行协议回环和外部对端矩阵。
7. **范围大**：按里程碑推进，P2 协议按需求驱动。
