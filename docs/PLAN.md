# tauEDGE 项目规划（v3）

> Edge Distributed Gateway Engine：一个二进制同时承担代理（sing-box）、账号级虚拟组网（headscale 类能力）、出口与内网穿透（frp）。
> C++23 · xmake · PACE 1.0 · glaze · AGPLv3 + 独立商业授权。

v3 的变化：

- **共享库只放真正可复用的部分**，合并成三个：`tau_tun`、`tau_proxy`、`tau_vpn`。共享库之间互不依赖，也没有公共的 core。
- **业务逻辑全部归 tauEDGE 自己**：路由、虚拟网、网关、计量、后端对接、配置、tau 协议，以及 edge 专属的 core。
- **配置和 REST 改用 glaze**，全项目升到 C++23。
- **`tau_tun` 不依赖 PACE**（v3.1）：设备层只交出 fd/句柄，协议栈是无 I/O 的纯逻辑；与 PACE 的对接放在 `edge/core`。
- **`tau_tun` 提前开工**（v3.2）：因为上游 PACE 还在变，先做不依赖 PACE 的协议栈。已完成包层和 TCP/UDP/ICMP 协议栈（§6.2 状态），设备层待做。

---

## 0. 已确定的决策

| 项 | 决定 |
|---|---|
| 平台 | macOS / Windows / Linux / Android 同时支持客户端和服务端；iOS 只做客户端；**FreeBSD 放到最后**（M9），在此之前不进 CI、不保证可用 |
| 虚拟组网 | 同一账号的设备接入同一 EDGE 节点后组成该账号的虚拟网络；不兼容 Tailscale |
| 标准 VPN | IKEv2/IPsec，自研 |
| frp | 兼容控制协议与传输层：服务端可接官方 frpc，客户端可连官方 frps；代理类型 tcp/udp/http/https；stcp/xtcp 和打洞暂不做 |
| PACE 缺口 | 向上游提 issue（§2） |
| TUN | 设备层 + 用户态协议栈自研，合在 `tau_tun` 一个库里 |
| TUN MTU | 代理模式下 TUN 入口默认 MTU 9000；VPN 模式按外层路径计算（§6.1） |
| 库划分 | 只有可复用的协议能力做成共享库（§3.1），先放本仓库，之后迁到 `tauCloud/` 下单独存放；edge 专属部分不做共享库（§3.2） |
| 语言 | C++23 |
| 配置 | TOML，用 glaze 读写；支持热替换；不做控制面板 |
| 后端对接 | EDGE 与后端之间用双向 REST API，JSON 也用 glaze（§9） |
| License | AGPLv3 + 独立商业授权：依赖必须是宽松许可，外部贡献需签 CLA（§12） |

---

## 1. 定位

| 主线 | 对标 | 在 tauEDGE 里的形态 |
|---|---|---|
| 代理协议 | sing-box | 标准协议的 inbound/outbound，外部客户端（sing-box、Xray、Hysteria、mihomo、系统自带 IKEv2）可以直接连 |
| 虚拟组网 | headscale 类 | 按账号隔离的虚拟网络，EDGE 节点负责交换和出口 |
| 出口网关 | frp + 反代 | 一个端口复用多种协议；把虚拟网络中的服务发布出去；做虚拟网络的 Internet 出口；兼容 frps/frpc |

核心思路：**代理协议只当外壳**。外壳决定流量在公网上像什么，并负责认证；壳里统一跑 tau 交换协议，承载代理流、UDP、虚拟网 IP 包、控制消息和反向隧道。

同一个二进制按配置开启 `client`、`server`、`gateway` 三种角色。

---

## 2. PACE 能力核对（1.0.0）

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
| [#47](https://github.com/TabNahida/PACE/issues/47) | `directory_watch`：监视目录里新增、删除的文件 | ⏳ `conf.d` 热替换暂时靠定期重新扫描 |
| [#48](https://github.com/TabNahida/PACE/issues/48) | SOCKS5、HTTP CONNECT 客户端和 UDP ASSOCIATE 跑在调用方提供的流或数据报通道上 | ⏳ 出站 detour 链暂时用 PACE 的帧编解码自己实现握手 |
| [#49](https://github.com/TabNahida/PACE/issues/49) | HTTP/1 客户端连接跑在任意字节流上 | ⏳ urltest 暂时手写 HTTP/1.1 GET |
| [#50](https://github.com/TabNahida/PACE/issues/50) | SOCKS5 服务端握手 API：交出流、目标和用户，延迟回复，交出 UDP 关联 | ⏳ socks/mixed 入站暂时自己实现握手 |
| [#51](https://github.com/TabNahida/PACE/issues/51) | HTTP/1 正向代理：保留原始请求目标形式、可转移的隧道、Basic 认证工具 | ⏳ http 入站交出的流不能超出 `handle_stream()` |
| [#52](https://github.com/TabNahida/PACE/issues/52) | DNS 查询走调用方提供的传输；原始报文交换；`resolve()` 带 TTL | ⏳ 明文 UDP/TCP DNS 自己实现；加密 DNS 暂不支持 detour |

### 2.2 直接复用的 PACE 能力

| PACE 能力 | 用途 |
|---|---|
| 原生 TLS 1.2/1.3（OpenSSL 或 AWS-LC 作 crypto provider）：ECH、证书压缩、`select_identity`（拿得到原始 ClientHello）、`verify_peer`、钉扎、insecure、`inspect_client_hello` + handoff | AnyTLS、Trojan、标准 TLS 终结；REALITY 服务端；认证失败时原样转发给目标站 |
| `pace::crypto`：AEAD、HKDF、密钥交换、HPKE、签名、X.509 | WireGuard、IKEv2/ESP、SS2022、VMess 等的密码学 |
| 原生 QUIC：自定义拥塞控制、datagram、包变换、注入式 socket、迁移、多路径 | Hysteria2（Brutal、Salamander、端口跳跃）、TUIC、UDP 端口复用 |
| HTTP/1/2/3、WebSocket、extended CONNECT、CONNECT-UDP、handler 接管连接、HTTP/3 handoff | WS/gRPC/HTTPUpgrade/H2 传输、Naive、Hy2 认证后切换到裸流、网关 |
| 网关：vhost、反代、Upgrade/CONNECT 隧道、PROXY v1/v2 | 端口复用中的 HTTP 部分；frp 的 http/https |
| proxy 模块：SOCKS5 服务端、SOCKS5/HTTP CONNECT 出站链 | mixed/socks/http 的 inbound 和 outbound |
| 原生 DNS：DoT/DoH/DoQ、HTTPS/SVCB 记录 | 上游解析 |
| `relay`、`channel`、`snapshot`、`on`、`shard_for`、`file_watch`、信号、`wait_handle`、TUN fd 就绪、socket 选项 | 转发热路径、热替换、TUN、防路由回环 |

---

## 3. 代码组织

### 3.1 共享库（只有三个）

只有能被 tauCloud 下其他项目复用的协议能力才做成共享库。规则：

1. **依赖**：每个共享库最多依赖 PACE 和宽松许可的第三方库（`tau_tun` 连 PACE 都不依赖），**共享库之间互不依赖，也没有公共的 core 库**。词汇类型直接用 PACE 的（`pace::byte_stream`、`pace::tcp::endpoint`/`udp::endpoint`、`pace::relay` 的 observer 等）。各库需要的少量自有类型（比如“域名或 IP 的目标地址”）放在本库的命名空间里。
2. **没有业务概念**：不解析配置文件，不知道账号、后端或路由。输入是 C++ 配置结构体；用户校验、流量计数、日志通过回调注入。
3. **独立构建**：每个库是自包含目录（`include/tau/<name>/`、`src/`、`tests/`、`xmake.lua`、`README.md`），命名空间 `tau::<name>`，xmake target `tau_<name>`。库内用 xmake option 按协议裁剪，便于 iOS 出小体积产物。
4. **迁出**：先放在本仓库 `libs/` 下；稳定后整个目录搬到 `tauCloud/tau_<name>/` 作为独立仓库，仓库本身也做 xmake 包仓库（和 PACE 一样），tauEDGE 改用 `add_requires`。

| 库 | 内容 | 对外接口 |
|---|---|---|
| `tau_tun` | **TUN 设备 + 用户态协议栈**，不依赖 PACE：六个平台的设备创建、地址/路由/DNS 配置；IPv4/IPv6/ICMP/UDP/TCP 协议栈（§6） | `device`（交出原生 fd/句柄，非阻塞批量读写 IP 包）、`stack`（无 I/O：输入 IP 包和时间，输出要写回的 IP 包、连接事件和定时器截止时间；TCP 连接是带收发缓冲的句柄，支持主动发起）。由 `edge/core` 用 PACE 的 `wait_readable`/`wait_handle` 驱动，并把 TCP 连接包装成 `pace::byte_stream` |
| `tau_proxy` | **所有加密代理协议、外壳传输和 frp**：<br>• 协议：VLESS(+Vision)、AnyTLS、Hysteria2、Trojan、Shadowsocks、VMess、TUIC、ShadowTLS、Naive…<br>• REALITY 与 uTLS 指纹预设<br>• 传输：WS、gRPC、HTTPUpgrade、H2、QUIC<br>• 多路复用：smux、yamux、h2mux、sing-mux<br>• frp：控制协议、kcp/quic/ws 传输、加密与压缩，frps/frpc 两端 | 每个协议的 `client`（拨号：给目标地址，返回流或数据报会话）和 `server`（接受：解析协议头后回调 `(流, 目标, 用户)`）；“认证后接管原始流”的钩子（tau 协议用） |
| `tau_vpn` | **IP 包隧道协议**：WireGuard（Noise IK、数据面、计时器、对端表），IKEv2/IPsec（IKEv2、EAP、ESP、NAT-T、MOBIKE） | 收发 IP 包的隧道会话与对端管理；不依赖 `tau_tun`，由 edge 负责把两者接起来 |

frp 放进 `tau_proxy`，因为它和其他协议共用 yamux、TLS、WS/QUIC 传输。socks/http/mixed 直接用 PACE proxy 模块，不再自写。

### 3.2 tauEDGE 专属部分（不作为共享库）

业务逻辑只有 tauEDGE 用，放在 `edge/` 下，命名空间 `tau::edge`。它编译成一个内部静态库 `tauedge_core`，由可执行文件、移动端 C API 和测试共用。名字带 `tauedge`，就不会和其他项目的 core 混淆。

| 模块 | 内容 |
|---|---|
| `edge/core` | edge 内部的统一抽象：`session_meta`、inbound/outbound 适配（把 `tau_proxy`、`tau_vpn`、`tau_tun`、PACE proxy 包装成统一的入口和出口）、日志、指标 |
| `edge/route` | 路由规则、rule-set（`.srs`）、GeoIP、fakeip、DNS 规则 |
| `edge/vnet` | 账号虚拟网：地址池、交换表、ACL、子网路由、出口（§7.1） |
| `edge/gateway` | 端口复用嗅探、服务发布、出口策略（§7.2–7.3） |
| `edge/tau` | tau 交换协议（§10） |
| `edge/accounting` | 用户、限速、流量计数与汇总 |
| `edge/backend` | 双向 REST API、落盘缓存（§9.2） |
| `edge/config` | glaze 读写 TOML、校验、`conf.d` 合并、热替换、导入导出（§9.1） |
| `edge/node` | 由配置组装运行中的节点：会话 pipeline、桌面 TUN 客户端（§6.2，v3.12）；可 include `config` 和 `core` |
| `apps/tauedge` | 可执行文件：组装角色，处理信号，提供 Windows 服务 |
| `apps/libtauedge` | 移动端与嵌入用的 C API |

模块之间用目录和 include 规则分层，不必各自建 target。依赖方向为 `config/backend → gateway/vnet/route/accounting → core → 共享库 + PACE`，CI 检查有没有反向 include。

---

## 4. 平台矩阵

| | Linux | macOS | Windows | FreeBSD | Android | iOS |
|---|---|---|---|---|---|---|
| 客户端 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 服务端 | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| TUN | `/dev/net/tun`（多队列） | `utun` | Wintun | `/dev/tun*` | `VpnService` fd | `NEPacketTunnelProvider` fd |
| QUIC 类协议 | ✓ | ✓ | ✓（原生 QUIC） | ✓ | ✓ | ✓ |
| 产物 | 可执行文件 | 可执行文件 / 库 | 可执行文件 / 服务 | 可执行文件 | `.so` + JNI | 静态库 + C API |

工具链：
- **C++23 + glaze 抬高了最低编译器版本**。glaze 只承诺最新三个大版本的 GCC/Clang，以及最新的 MSVC 和 Apple Clang。M0 要实测 Android NDK 和 FreeBSD 自带 Clang 能否编译，再定最低版本表。
- **PACE 用同一语言标准编译**（PACE 有 `cxxstandard` 选项）。

iOS Network Extension 的内存上限约 50MB：缓冲池、连接数、协议栈内存池都要能配置上限，CI 里加内存预算测试。

---

## 5. 协议范围与优先级

| 优先级 | 协议 | 所在库 | 依赖 |
|---|---|---|---|
| **P0** | VLESS + REALITY + Vision | `tau_proxy` | PACE 1.0.0 已具备（#38/#39） |
| **P0** | AnyTLS | `tau_proxy` | PACE TLS |
| **P0** | Hysteria2（Salamander、端口跳跃、Brutal） | `tau_proxy` | PACE 原生 QUIC |
| **P0** | WireGuard | `tau_vpn` | `pace::crypto` |
| **P0** | IKEv2/IPsec | `tau_vpn` | 先做服务端，后做客户端（§8） |
| P1 | socks / http / mixed / direct / block / selector / urltest | PACE proxy + `edge/core` | |
| P1 | TUN（自研协议栈）、redirect、tproxy | `tau_tun` + `edge/core` | §6 |
| P1 | frp | `tau_proxy` | §7.3 |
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
  - FreeBSD（tau_tun 部分，提前于 M9 完成）：
    - CI 在 FreeBSD 14.3 虚拟机里用系统自带 clang 编译，单测、真实设备特权测试、`set_routes`、全隧道路由和吞吐基准全部通过。
    - 修复：关闭时先关描述符再销毁接口。tun 接口在被打开期间，销毁调用会一直阻塞，原来的顺序会死锁。
    - DNS：用 resolvconf 的独占模式做全隧道；分流 DNS 不支持。
    - 不支持按 socket 绑定网卡，隧道自身的流量靠 `excluded_routes` 排除。
    - M9 剩下的是 FreeBSD 上的 PACE 包和 edge 整体。
- **TUN 客户端全局模式（v3.12，M4）**：
  - 配置：`[[inbound]] type = "tun"`，字段参照 sing-box 的 tun 入口：
    - `address`、`mtu`（默认 9000）、`auto_route`（按有地址的协议族装 /0）、`route_address`、`route_exclude_address`；
    - `dns_hijack`（上游列表）、`dns_mode`（`global`/`split`，配 `dns_server`、`dns_match_domains`）；
    - Linux 的 `policy_routing`、协议栈内存上限 `[inbound.stack]`、`workers`。

    tun 入口不需要 `listen`。新增 `[[outbound]] type = "direct"`：`bind_interface`（网卡名、`auto` 或 `none`）、`routing_mark`、`connect_timeout`。第一个出站是默认出站，没有出站时隐含一个 direct。所有校验错误都带 TOML 路径。
  - 组装放在新模块 `edge/node`（include 方向：node → config → core，`check_layering.py` 检查）。
    - `plan_tun()` 由配置算出设备的地址、路由、排除路由、策略路由和系统 DNS 设置。代理出站的服务器地址以后通过 `bypass_prefixes()` 进入排除路由；现在只有 direct，所以为空。
    - `pipeline` 把会话依次交给：调试日志 → `dns_hijack` → `relay_handler` → direct 出站。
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
  - Android/iOS 由系统 VPN 框架负责；FreeBSD 留到 M9。

**设备层（v3.3）**：
- **六个平台都已实现**，具体做法见 §6.1。Windows 用 mingw 做过编译检查，iOS 做过语法检查，macOS 本机构建和单测通过。
- **CI 里跑真实设备的特权测试**，覆盖 Linux、macOS 和 Windows（Wintun），FreeBSD 留到 M9：创建 TUN、配置地址和路由，然后用内核的 TCP（2 MiB 回显）和 UDP，走 IPv4/IPv6 经过本协议栈。这同时也是与内核协议栈的对测。

测试：
- 在 Linux netns 里与内核协议栈对测。
- 用 packetdrill 风格的脚本覆盖 TCP 行为。
- 对包解析做 fuzz。
- 吞吐与 sing-box 的 gVisor/system 栈对比。

---

## 7. 账号虚拟网络与出口网关（edge 专属）

### 7.1 账号虚拟网络（`edge/vnet`）

- **一个账号就是一张虚拟网**。账号下的设备——tauEDGE 客户端、标准 WireGuard 设备、系统自带 IKEv2 客户端——接入同一个 EDGE 节点后处在同一网段，互相可达。
- **地址**：每个账号分配一个网段（IPv4 CGNAT 段内划分 + IPv6 ULA）；设备按设备密钥或凭据拿到稳定地址。
- **交换**：节点按账号维护“虚拟 IP → 设备会话”的表并转发 IP 包。账号之间严格隔离，账号内可配 ACL。
- **子网路由**：设备可以把自己背后的局域网网段声明进账号网。
- **暂不做**：P2P 直连/打洞，多个 EDGE 节点之间的账号网互联。

### 7.2 端口复用嗅探（`edge/gateway`）

TCP 连接先 peek 开头字节（有超时和字节上限），再按特征分流：

| 首字节/特征 | 处理 |
|---|---|
| `0x16` ClientHello | 用 `inspect_client_hello` 解析：<br>① REALITY 认证通过 → 走 REALITY；<br>② SNI 命中本地证书 → 终结 TLS 后再嗅探一次：HTTP 交给 PACE 网关，VLESS/Trojan/AnyTLS/tau 按凭据分流；<br>③ 都不符合 → 原样转发 |
| HTTP 方法 | PACE 网关 |
| `0x05` | PACE SOCKS5 |
| frpc 特征 | `tau_proxy` 的 frps |
| 无可识别特征 | 按 Shadowsocks 试解密，失败则拒绝 |

UDP：借助 PACE QUIC 的注入式 socket 共用一个端口，按包分流：
- **QUIC Initial**：按 SNI/ALPN 分到 HTTP/3、Hysteria2 或 TUIC。
- **Salamander**：试解混淆。
- **WireGuard**：Initiation 包长 148 字节，校验 mac1。
- **IKE/ESP**：500 端口走 IKE；4500 端口用 non-ESP marker 区分 IKE 和 ESP。
- **KCP**：交给 frp。

### 7.3 发布、出口与 frp 兼容

- **发布**：按（端口、协议、SNI/Host/路径）把流量发到账号网内的服务、本机上游或某个代理 inbound。目标在 NAT 后面时，用 tau REVERSE 帧让设备主动连出来。
- **出口**：每个账号网配置出口策略——经 EDGE 节点 NAT 上网、经代理链，或按规则分流。
- **frp 兼容**（协议在 `tau_proxy`，与发布表的对接在 `edge/gateway`）：
  - 控制协议：登录鉴权、消息帧、心跳、work conn、UDP 封装。
  - 传输：tcp、kcp、quic、ws/wss；TLS 自定义首字节；yamux；可选的加密（AES-128-CFB）和压缩（snappy）。
  - 代理类型：tcp、udp、http、https。
  - frps 和 frpc 两端都做。
  - 与最近几个 frp 大版本做互通测试。

---

## 8. IKEv2/IPsec（`tau_vpn`，自研）

不用 strongSwan 或 libreswan，因为它们是 GPL，与商业授权冲突。

- **IKEv2**（RFC 7296）：先做服务端，覆盖各系统自带的客户端：
  - iOS/macOS：证书 + EAP-MSCHAPv2，或双向证书
  - Windows：EAP-MSCHAPv2 或机器证书
  - Android：系统 IKEv2，或 strongSwan App
  - 还要支持配置载荷、MOBIKE、NAT-T、DPD 和重新协商。
- **算法**：AES-GCM、ChaCha20-Poly1305、AES-CBC+HMAC-SHA2；DH 组 14/19/20/31；全部基于 `pace::crypto`。
- **ESP**：在用户态加解密。`tau_vpn` 只负责收发 IP 包，进入账号网由 `edge/vnet` 处理。
- **测试**：与 strongSwan（只作测试对端）和各系统自带客户端做互通。

---

## 9. 配置与后端 REST API（edge 专属）

### 9.1 配置（`edge/config`）

- **glaze**（MIT，C++23）：
  - TOML 用 `glaze/toml.hpp` 读入，配置直接映射到 C++ 聚合结构体，不用手写解析。
  - REST 的 JSON、sing-box JSON 的导入导出也用 glaze，一套反射元数据就够了。
  - M0 要确认 glaze 写 TOML 的能力（导出配置时用）。
- **文件组织**：主文件 `tauedge.toml`，再合并 `conf.d/*.toml` 片段。
- **热替换**：
  1. 由 SIGHUP、`pace::file_watch` 或后端推送触发；
  2. 解析并校验，生成不可变快照；
  3. 通过 `pace::snapshot` 发布出去；
  4. 监听器做差异更新，旧连接继续用旧快照；被删除或封禁的用户主动断开。
- **后端托管与降级**：本地文件里声明哪些段由后端托管；后端下发的内容落盘缓存，后端不可达时用缓存启动。

```toml
[node]
id = "racknerd1"
roles = ["server", "gateway"]

[backend]
url = "https://panel.example.com/api/v1"
token_file = "/etc/tauedge/node.token"
managed = ["users", "limits", "routes"]
sync_interval = "60s"
report_interval = "60s"

[[inbound]]
tag = "reality-443"
type = "vless"
listen = "[::]:443"
flow = "xtls-rprx-vision"
[inbound.reality]
dest = "www.example.com:443"
server_names = ["www.example.com"]
private_key_file = "/etc/tauedge/reality.key"

[[inbound]]
tag = "hy2-443"
type = "hysteria2"
listen = "[::]:443/udp"
obfs = { type = "salamander", password_file = "/etc/tauedge/obfs" }
bandwidth = { up = "200mbps", down = "1gbps" }

[vnet]
ipv4_pool = "100.80.0.0/12"
per_account_prefix = 24
ipv6_pool = "fd7a:7a75::/48"

[[publish]]
listen = "[::]:443"
host = "nas.example.com"
to = "account:tab/nas:8080"
```

- **导出**：sing-box JSON、mihomo、WireGuard conf、IKEv2 mobileconfig、分享链接。
- **导入**：sing-box JSON 和 frp toml 的子集。

### 9.2 双向 REST API（`edge/backend`）

规范放在 `api/openapi.yaml`，路径前缀 `/api/v1`，JSON over HTTPS（HTTP 用 PACE，序列化用 glaze）。

**EDGE → 后端**：

| 方法 | 路径 | 作用 |
|---|---|---|
| POST | `/edge/register` | 上报版本、能力、监听，返回配置版本 |
| GET | `/edge/{node}/config` | 拉取后端托管的配置段；用 ETag，未变化返回 304 |
| GET | `/edge/{node}/users?since={rev}` | 增量拉取用户：凭据、账号、限速、配额、到期、设备数上限、路由策略 |
| POST | `/edge/{node}/auth` | 遇到未知凭据时即时询问（结果带 TTL 缓存，并限频） |
| POST | `/edge/{node}/traffic` | 按用户批量上报流量，带单调递增的 `seq`，后端据此去重 |
| POST | `/edge/{node}/online` | 在线用户、设备、来源 IP |
| POST | `/edge/{node}/status` | 负载、连接、带宽、健康 |
| GET | `/edge/{node}/commands` | SSE 指令流，给处在 NAT 后的 EDGE 用 |

**后端 → EDGE**（管理 API，用 mTLS 或签名鉴权）：

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/status`、`/config` | 查看状态、配置和版本 |
| PUT / PATCH | `/config` | 整体替换或按段修改（用 `If-Match` 防并发覆盖），成功后热替换 |
| POST | `/config/reload` | 重新读本地文件 |
| PUT / DELETE | `/users/{id}` | 增删改用户 |
| POST | `/users/{id}/kick` | 断开该用户所有连接 |
| GET / DELETE | `/connections`、`/connections/{id}` | 查看、断开连接 |
| GET | `/stats/users`、`/metrics` | 用户统计、Prometheus 指标 |

- **鉴权**：每个节点一个 token，请求带时间戳 + nonce + HMAC 签名，可叠加 mTLS。
- **降级**：后端不可达时用落盘缓存继续服务；流量上报放进有界队列，恢复后补报。
- **限速**：用 `pace::relay` 的 observer 实现。
- **计数**：每个 worker 本地累加，再定期汇总上报。

---

## 10. tau 自有协议（`edge/tau`）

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

## 11. 仓库结构

```
tauEDGE/
├─ xmake.lua                 # set_languages("cxx23")；includes 共享库、edge、apps
├─ api/openapi.yaml
├─ libs/                     # 共享库，之后迁到 tauCloud/tau_<name>/
│  ├─ tau_tun/    { include/tau/tun/    src/  tests/  xmake.lua  README.md }
│  ├─ tau_proxy/  { include/tau/proxy/  src/  tests/  xmake.lua  README.md }
│  └─ tau_vpn/    { include/tau/vpn/    src/  tests/  xmake.lua  README.md }
├─ edge/                     # tauEDGE 专属，编译为 tauedge_core
│  ├─ core/ route/ vnet/ gateway/ tau/ accounting/ backend/ config/
│  └─ tests/
├─ apps/
│  ├─ tauedge/
│  └─ libtauedge/
├─ platform/{android,ios,windows}/
├─ tests/{interop,fuzz}/
└─ docs/
```

```lua
set_languages("cxx23")
add_repositories("tab-repo https://github.com/TabNahida/repo-xmake.git")
add_requires("pace", {configs = {tls = true, native_tls = true, crypto = "openssl",
                                 quic = true, quic_backend = "native", http2 = true, http3 = true,
                                 websocket = true, dns = true, proxy = true}})
add_requires("glaze")
```

- **开发时**把 PACE 仓库地址指向本地 `../../PACE`。
- **PACE 编译选项**（M0 核对结果）：
  - `certificate_compression = "brotli"` 已在包配置里暴露并启用。
  - `cxxstandard` 已由 #41 加入，tauEDGE 用 C++23 构建 PACE。
  - 包从 1.0.0 起支持 Android/iOS（#42）。CI 构建整个项目和 `libtauedge`：Android arm64-v8a 与 x86_64（API 30，NDK r28c），iOS arm64 真机与模拟器。iOS 最低 16.3，因为 libc++ 的浮点 `std::format` 从 16.3 起才可用。
- **glaze**（M0 核对结果）：v9.1.0 能读写 TOML，`[[array]]`、嵌套可选表、未知键报错都正常。写出时可选子表输出为行内表。

---

## 12. License 与依赖策略

1. 链接进产物的依赖只能是宽松许可；GPL 软件只能作测试对端。
2. 外部贡献需签 CLA。
3. 单独分发的 `wintun.dll` 和数据文件（GeoIP、rule-set）按各自条款处理。

| 依赖 | 许可 | 使用方 |
|---|---|---|
| PACE | MIT | 全部 |
| OpenSSL 3.5 或 AWS-LC | Apache-2.0 / Apache-2.0+ISC | PACE crypto provider |
| glaze | MIT | `edge/config`、`edge/backend` |
| ikcp | MIT | `tau_proxy`（frp kcp；体量小，也可以自研） |
| snappy | BSD-3 | `tau_proxy`（frp 压缩） |
| libmaxminddb | Apache-2.0 | `edge/route` |
| doctest | MIT | 测试 |

共享库不依赖 glaze，只有 edge 用。这样别的项目复用共享库时，不会被迫跟着用 glaze。

---

## 13. 测试与质量

- **互通矩阵**：sing-box、Xray（REALITY/Vision）、官方 hysteria、官方 frp（双向）、wireguard-go/内核 WG、strongSwan 与各系统自带 IKEv2 客户端；Linux CI 用 netns 和容器。
  - M2 已接入：`scripts/interop.sh`（Linux、macOS，全部在 127.0.0.1 上，目标是本地 HTTP 服务、UDP 回显和作为 REALITY dest 的本地 TLS 1.3 服务）和 CI 的 `interop` job（固定 sing-box 1.14.8、Xray 26.11.9、hysteria 2.14.0，校验 SHA-256；放开 53 端口；用 iptables DNAT 测端口跳跃）。每个用例检查 TCP（6 MB 逐字节比对）和 UDP（含 3000 字节回包，回环上不允许丢包）。
  - 通过：AnyTLS 双向（含 UoT、自定义 padding_scheme、错误密码）；VLESS：Xray 客户端（REALITY、chrome 指纹，Vision 与无 flow，XUDP、udp 命令、Mux）、sing-box 客户端（REALITY、uTLS chrome、Vision，xudp 与无 packet_encoding）、REALITY 探测（无认证、错误 SNI）拿到 dest 的证书、普通 TLS 下双向；Hysteria2：双向 TCP（密码与 user:password、Salamander、Brutal 与 BBR）、错误密码得到 404、官方客户端跳端口到我们的服务端、我们的客户端空闲 25 秒不断线。
  - 互通中修掉的问题：Hysteria2 客户端的保活原来发空 DATAGRAM，官方服务端的 HTTP/3 层解析失败，10 秒后以 H3_DATAGRAM_ERROR 断开连接，现在改发一个零字节；AnyTLS 入站认证失败时记一条 debug 日志。REALITY 的 dest 若把 EncryptedExtensions 单独放一个记录，必须像 Go 一样确认 SNI，否则记录比我们的小、握手失败（与参考实现一致），测试用的 dest 已照此配置。
  - 已知失败（脚本里记为 XFAIL）：与 quic-go 对端（官方 hysteria、sing-box）之间的 Hysteria2 UDP 约一半丢失、分片几乎全丢——PACE 的 HTTP/3 移交会通告 SETTINGS_H3_DATAGRAM，quic-go 的 HTTP/3 层随即也读 QUIC DATAGRAM，和应用抢数据（PACE #54 第 6 项）；关掉 Chrome 伪装的官方客户端不发 max_datagram_frame_size，我们的服务端发不了 UDP 回包（#54 第 5 项）；我们的客户端用 `migrate()` 跳端口，而 quic-go 服务端（DisablePathManager）不回 PATH_CHALLENGE，每次跳都被放弃、连接一直留在第一个端口（PACE #58）。
- **`tau_tun`**：与内核协议栈对测，跑脚本化的 TCP 行为测试，在丢包、乱序、限速条件下验证。
- **抗探测**：REALITY 认证失败时的行为要和直连目标站一致。
- **Fuzz**：所有面向公网的解析器，以及 IP/TCP 包解析。
- **共享库独立性**：每个共享库单独构建、单独测试；CI 检查共享库之间没有 include，也不引用 `edge/`。
- **平台 CI**：四个桌面平台构建 + 单测；Android/iOS 交叉编译 + 内存预算测试。
- **性能基线**：与 sing-box 对比吞吐、延迟、CPU 和内存。

---

## 14. 里程碑

| 阶段 | 内容 | 交付物 |
|---|---|---|
| M0 ✅ | 脚手架：C++23 工具链实测、`tau_proxy`/`tau_vpn` 与 `edge/` 骨架、PACE/glaze 包接入、doctest、依赖越界检查、CI、CLA 草案（`tau_tun` 推迟到 M4；互通 harness 随 M2 第一个协议一起做） | 骨架能编译、能跑测试 |
| M1 ✅ | `edge/core` + PACE proxy 的 mixed/socks/http + direct + `edge/route` + DNS + `relay`；`edge/config`（glaze TOML）与热替换。已完成：入站 mixed/socks/http（`edge/core/inbound`）；出站 socks/http/block/selector/urltest 与出站注册表（`edge/core/outbound`）；`edge/route` 的规则、嗅探（TLS/HTTP/DNS/QUIC）、路由器和 DNS 客户端；配置的 `[route]`/`[dns]`、`conf.d` 合并、`config_source` 热替换；`edge/node` 按配置组装节点，热替换时按代际切换，已有连接用旧代际；`tauedge run` 跟随文件变化和 SIGHUP；CI 端到端测试 `scripts/e2e_proxy.*`。未做：DNS `address_resolver`、`h3://` DNS、加密 DNS 的 detour（PACE #52）、rule-set/GeoIP/fakeip（P2）；TUN 入站的改动要重启才生效 | 可用的本地代理 |
| M2 | `tau_proxy`：AnyTLS、VLESS + REALITY 服务端（含 Vision、XUDP）、Hysteria2（Brutal、Salamander、端口跳跃）。已完成：`tau_proxy` 三种协议；`edge/core` 的入站（anytls、vless 走 TCP/TLS/REALITY 并支持 fallback、hysteria2 走 QUIC）与出站（anytls、无 REALITY 的 vless、hysteria2 含端口跳跃与 detour）；配置（sing-box 字段名）、校验、仅改用户时热更新不断连；`tauedge generate reality-keypair`；回环测试与 CI 端到端测试 `scripts/e2e_protocols.*`；与 sing-box、Xray、官方 hysteria 的互通测试 `scripts/interop.sh` 与 CI `interop` job（§13）：AnyTLS、VLESS 全部通过，Hysteria2 的 TCP、认证、Salamander、Brutal 通过。未做：Hysteria2 与 quic-go 对端的 UDP（PACE #54）、客户端对官方服务端的端口跳跃（PACE #58）；Vision 走普通 TLS（PACE #56） | 服务端可以替换现有 VPS 上的三种协议 |
| M3 | `edge/accounting` + `edge/backend` | 可以接入后端运营 |
| M4 | `tau_tun`（六个平台的设备 + 协议栈）+ 客户端全局模式；`libtauedge`。已完成：`tau_tun` 设备与协议栈（v3.2–v3.10）；`edge/core` 的 TUN 引擎、direct 出站与 DNS 劫持；`edge/node` 和 `tauedge run` 的桌面 TUN 客户端（v3.12，§6.2）；`libtauedge` 接上引擎。CI 端到端测试已在 Linux、macOS、Windows 上通过，Android（arm64-v8a、x86_64）和 iOS（真机、模拟器）在 CI 里编译通过。剩下：移动端真机验证、内存预算测试 | 客户端可用，含移动端 |
| M5 | `tau_proxy`：REALITY 客户端与 uTLS、Vision 客户端（#38/#39 已在 1.0.0） | VLESS 客户端完整 |
| M6 | `tau_vpn` 的 WireGuard + `edge/vnet` + `edge/tau` | headscale 类能力 |
| M7 | `edge/gateway` + `tau_proxy` 的 frp | frp 能力和端口复用 |
| M8 | `tau_vpn` 的 IKEv2/ESP/MOBIKE，之后做发起方 | 系统自带 VPN 客户端可接入 |
| M9 | P2 协议与传输、system 栈、导入导出、多 EDGE 互联；FreeBSD 支持（TUN 设备验证、CI、PACE 包）；三个共享库迁到 `tauCloud/` | 协议补齐，FreeBSD 可用，共享库独立 |

可以并行推进的部分：M2 中的各个协议；M4 的 `tau_tun` 与 M2/M3。M5 不再等上游（#38/#39 已在 1.0.0）。

---

## 15. 主要风险

1. **自研 TCP/IP 栈**：正确性和性能都要靠长期压测与 fuzz 保证，移动端还受内存限制。
2. **uTLS 指纹保真度**：需要持续维护，并定期对比真实浏览器的抓包。
3. **IKEv2 自研**：各系统客户端行为差异大，要靠大量真机互通测试。
4. **工具链门槛**：glaze 只跟进最新编译器，加上 C++23，可能卡住 Android NDK、FreeBSD 或老发行版。M0 实测；如果卡住，edge 层的配置解析可以单独换库，共享库不受影响。
5. **PACE 版本**：已锁定 1.0.0（1.x 内源码 API 不变）。升级时跟进 release notes。
6. **范围大**：按里程碑推进，P2 协议按需求驱动。
