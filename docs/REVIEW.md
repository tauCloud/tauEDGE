# tauEDGE 实现审查 · 2026-12-12

[文档目录](README.zh-CN.md)

**Implementation review**　This is a historical review of `82d4b99`. Consult [qualification results](QUALIFICATION.md) for later builds and the [release checklist](PLAN.md#发布前剩余检查) for remaining checks.

[Fixes](#已修复的问题) · [Accounting](#账号后端与服务复核) · [Release scope](#使用与发布边界) · [Tests](#验证范围)

基线为 `82d4b99`。本轮按模块检查实现、测试、构建脚本和计划，重点追踪配置生效、身份与流量归属、转发边界及异常重启后的恢复。审查采用静态阅读和定向回归，未逐行证明全部平台与协议的正确性。

## 已修复的问题

| 模块 | 原有行为与影响 | 修复与验证 |
|---|---|---|
| [VLESS](https://github.com/tauCloud/tauTIDE/blob/main/tau_proxy/src/vless/server.cpp) | 校验比较整个 UUID，服务端查找时忽略路由字段，两个配置账号可能覆盖彼此 | 校验、建表和查找共用同一比较规则。重复键在配置层和库层都被拒绝，更新失败时原表仍可用 |
| [XUDP](https://github.com/tauCloud/tauTIDE/blob/main/tau_proxy/src/vless/mux_server.cpp) | 重连表只按 GlobalID 索引，不同用户可能复用同一数据报会话 | 按配置账号、名称、GlobalID 和 I/O 上下文区分。回环测试覆盖同账号续接和同名不同账号隔离 |
| [热重载](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/node/node.cpp) | 先切代际再监听，绑定失败仍报告应用成功。配置内容不变时节点收不到重试事件 | 先准备监听器，成功后再更新用户表、日志和代际。端口冲突测试覆盖保留旧监听与尝试恢复原端口。实际进程验证了文件变更后同配置 SIGHUP 重试 |
| [配置来源](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/config/sources.cpp) | 目录枚举出错时可能只应用部分文件，重复扫描也可能让文件清单与快照不一致 | 一次扫描同时提供解析输入和文件清单。缺少 conf.d 仍可启动，读取错误拒绝该次加载。空片段改变清单时不增加配置版本 |
| [配置校验](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/config/config.cpp) | 组合时长各段合法时总和仍可能溢出。部分规划中的入站能通过命令行检查，运行时却没有监听器 | 按剩余范围检查时长，节点检查拒绝尚未实现的入站，移动端创建时也检查运行管线 |
| [出口选择](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/node/pipeline.cpp) | 仅调换两个 direct 的顺序时可能漏掉默认出口变化。SOCKS 和 HTTP 可以配置网卡与路由标记，拨号时却忽略了它们 | 检查首个 direct 的变化。指定绑定的代理使用独立直连出口，继承未覆盖的设置。测试覆盖默认网卡变化与其他出口不受影响 |
| [UDP 多目标](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/route/router.cpp) | 同一关联后续发往其他目标时沿用首个目标的路由 | 有规则时重新匹配后续目标。测试覆盖拒绝、走其他出口、仍可使用原出口以及恢复首个目标 |
| [启动与回收](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/config/reload.cpp) | 读取配置后到建立监听之间的文件变化可能漏掉。关闭 QUIC 时仍可能借用旧解析器 | 监听建立后复核主文件和 drop-in。拒绝退役后的查询和重新拨号，等待传输层释放引用后再回收 |
| [UDP 解析](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/core/outbound/direct.cpp) | 会话长期保存成功解析结果，DNS 客户端清缓存后仍可能使用旧地址。失败记录无数量上限 | 成功结果交由解析器管理，每个会话最多保留 64 条短期失败记录。测试验证清缓存后的下一次发送重新查询 |
| [IP 分片](https://github.com/tauCloud/tauFIN/blob/main/src/reassembly.cpp) | 零容量时可能从空队列淘汰，内容冲突的等长分片被当作重复，IPv4 长度上限未计入头部 | 零限制禁用重组，只有数据和末片标志一致才忽略重复项。检查重建长度与剩余字节预算。覆盖 IPv4 和 IPv6 |
| [移动端](../apps/libtauedge/src/node.cpp) 与 [JNI](../platform/android/jni/tauedge_jni.c) | 跳端口的套接字无法使用保护回调。JNI 零句柄可被直接解引用，日志回调替换存在并发读写 | 设置保护回调与 Hysteria 2 跳端口互斥，C API 测试覆盖错误返回。JNI 零句柄交给 C API 报错，串行替换日志回调。JNI 仅做编译语法检查 |

## 账号、后端与服务复核

| 范围 | 判定与修复 |
|---|---|
| [账号计量](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/core/sessions.cpp) | 先预留剩余额度，成功传输才记入快照。跨入口共享并发和字节上限。降额或改绑时先标记会话撤销，再唤醒限速等待者，取消回调在锁外执行 |
| [账本](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/backend/ledger.cpp) | 账本绑定节点 ID 和上报 URL 摘要，拒绝把历史身份和未确认批次发往其他目标。按转义后的身份字节数限制准入。切换账期保留历史和未确认批次，拒绝回退到旧账期 |
| [账本线程](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/backend/client.cpp) | Android NDK r28c 和 macOS 15 CI 的 libc++ 缺少 `std::jthread`。改用 `std::thread`，完成配置读取后才启动，销毁前显式停止存储上下文并等待线程退出。[回归用例](../edge/tests/backend_policy_tests.cpp)验证构造失败后重新打开和连续 16 次快速启停 |
| [策略应用](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/node/control.cpp) | 托管用户表不得导致匿名回退。先验证并绑定，后保存加密策略，最后上报已应用版本。运行代际变化后重新注册。恢复到仅上报模式时清除已撤销的托管缓存 |
| [本机管理](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/node/management.cpp) | 回环监听与后端同步使用独立密钥。状态、指标、查询和操作接口均校验签名、时间窗和 nonce。重载接口仅触发读取，应用结果需查状态 |
| [反向隧道](https://github.com/tauCloud/tauPORT/blob/main/src/service/tunnel.cpp) | TLS 主机名、协议、服务标签与令牌分别核验。每条工作连接承载一条 TCP 流或一个 UDP 会话。失败的重载保留现有连接，成功轮换后撤销旧连接和活动流 |
| [frp v1](https://github.com/tauCloud/tauPORT/blob/main/src/service/frp.cpp) | 单独校验登录、心跳和工作连接。只允许配置内的端口或域名，拒绝不能执行的 HTTP 认证和服务端限速选项。新注册生效前清理旧 UDP 队列，避免将未注册时的报文交给新客户端 |
| [WireGuard](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/services/vpn/wireguard.cpp) | 发起方公钥和接收索引只用于查找候选设备。收到认证通过的传输包或保活包后才更新回包端点。节点检查拒绝重复公钥、节点自身公钥和错误的密钥文件 |
| [账号网络](https://github.com/tauCloud/tauWAVE/blob/main/src/switch.cpp) | 先核验发送设备对源地址的所有权，再在同一账号内查目的地址和单向授权。拒绝分片、隐藏尾部数据、IPv4 选项和已解析的 IPv6 扩展头 |
| [IKEv2](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/src/ikev2.cpp) 和 [ESP](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/src/esp.cpp) | 限制报文长度和载荷数量，拒绝未知关键载荷。ESP 认证后才更新回放窗，出站序号耗尽时要求换钥 |
| [路由](https://github.com/tauCloud/tauWAVE/blob/main/runtime/edge/config/routing.cpp) | 单独设置 `ip_is_private = false` 不构成有效条件，防止空规则意外匹配所有目标 |

## 使用与发布边界

- 同端口替换必须先释放旧监听。恢复监听器无法恢复已终止的连接，恢复失败会单独记录。配置源修订号代表校验通过，节点代际代表实际切换。
- VLESS 用户的 UUID 若只在 vlessRoute 字段不同，需重新分配可区分的 UUID。使用移动端保护回调时，移除 Hysteria 2 的 `server_ports` 和 `hop_interval`。
- 自定义 QUIC detour 等到在途报文释放后再回收旧代际。运行上下文若已停止，未能在原上下文销毁的资源保留至节点退出。
- 普通 AnyTLS 和 VLESS 凭据轮换允许已路由会话结束。显式 `blocked = true` 可取消该用户的存量会话。改绑账号或设备需要重启相应监听。凭据限速按入口和认证名隔离。映射同一账号的用户共享并发和流量上限，可以用独立账本持久化。
- 参考实现的普通 Hysteria 2 UDP 和端口跳跃、普通 TLS Vision 已通过。升级 PACE 1.1.1 后，关闭 Chrome 模拟的官方客户端也能收到 UDP 回包。[PACE #59](https://github.com/TabNahida/PACE/issues/59) 已转为必过回归。
- 账本只对已持久化的批次提供重试。后端仍需按节点与序号原子去重。进程崩溃可能丢失最近一次成功检查点后的新增用量。账期由启动配置显式推进。第 2 版归档只能恢复至持有对应收据的原账本，一次恢复后收据失效。它无法替代账本备份。迁移和账期限额见[控制面说明](CONTROL.md)。
- [本机管理](MANAGEMENT.md)默认关闭。管理员密钥可以断开连接和请求重载。只读密钥能查看所有 GET 结果，包括账号、设备和会话标识。已认证的非 GET 操作记录角色、操作和状态码。回环 HTTP 响应是明文，应限制主机访问，避免通过其他监听器转发管理端口。同路径轮换需本地重载。管理员和只读角色不能交换密钥，进程内 nonce 缓存跨轮换保留。
- [反向 TCP 和 UDP 隧道](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md)的服务端回环入口信任同机进程。隧道令牌认证内网客户端，访客权限需单独配置。UDP 来源端口重用可能使新流量进入尚未过期的映射，应用协议仍需认证会话。
- [frp 兼容模式](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md)每项服务独占 TLS 端点，固定回环目标。域名只用于核对注册，访客请求须配置网关的精确 Host 或 SNI 路由。已验证官方 0.71.0 与 0.72.1 的 v1 协议，覆盖独立 TLS 连接和 `tcp_mux = true` 的 yamux 复用。
-网关可以在不持有密钥的情况下转发加密 UDP。完整版的 [WireGuard 响应端](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md)单独持有密钥，支持手动或自动分配双栈地址。可选离线租约清单保留现有分配，删除设备并刷新后会释放地址。子网路由要求显式授权。指定出口需双方互相授权，受信出口可从指定网段向该客户端发包。设备间转发不进入代理计量。配置 `egress_tag` 和 `node_routes` 可启用独立的用户态 TCP/UDP 出口，使用会话管理、代理分流与配额。热轮换密钥会清除受影响设备的握手、对端地址和旧会话，其他设备的回放窗保持不变。更改设备表或地址池须重启。
- [IKEv2 和 ESP](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md) 支持单端口 NAT-T 或可选初始握手端口、PSK、固定证书与 EAP-TLS。设备对必须显式互相指定、属于同一账号且内层主机地址同族。新握手成功后替换旧会话。双方均可发起 IKE 和 Child SA 换钥。支持 MOBIKE、主动 DPD 及可选 EAP-MSCHAPv2。更改证书或 EAP 密码需重启。原生系统客户端尚未验收。

## 验证范围

2026-12-14 新增以下验证。

- [Linux 互通任务](https://github.com/tauCloud/tauEDGE/actions/runs/49342845586) 通过 39 项，macOS Release 通过 35 项。新增 REALITY 客户端对接 Xray、sing-box 与错误公钥拒绝。该轮 Linux 内核 WireGuard 双栈 TCP/UDP 出口和未授权设备拒绝通过，同一工作流中的 strongSwan 测试环境首次加载配置失败。改用挂载命名空间内的 `/etc/swanctl` 并安装加密插件后，[Linux Release](https://github.com/tauCloud/tauEDGE/actions/runs/49355462868) 的 strongSwan 发起方通过 PSK、NAT-T、ESP 安装、IKE SA 换钥和删除验证。
- [Linux 内核 WireGuard 测试](https://github.com/tauCloud/tauEDGE/actions/runs/49352757289) 进一步验证了 IPv4 和 IPv6 下代理离线时不向目标直发 UDP。ASan/UBSan 插桩的 PACE 和本项目通过 VPN 单测 37 项、节点定向测试 31 项及 Go 的 WireGuard、IKEv2 互通。
- [双栈脚本](../scripts/e2e_dual_stack.py) 通过 10 种 TCP/UDP 绑定策略。完整 Debug 29 组和精简网关 5 组通过。[wireguard-go](../scripts/wireguard-interop/egress_test.go) 两轮竞态检测通过，含代理回程、密钥轮换、用量持久化和配额耗尽。
- [strongSwan 六组互通](https://github.com/tauCloud/tauEDGE/actions/runs/49381365897)通过 PSK、证书、EAP-TLS 1.3、EAP-MSCHAPv2、ChaCha20-Poly1305 和 AES-CBC-SHA256 的内核 ESP 安装、换钥、重新认证与删除。PSK + AES-GCM 组还验证了节点主动换钥与角色互换。此次 frp 双向互通通过。Ubuntu 单元测试遇到 DNS 用例的同号端口冲突。修复后本地强制制造冲突连续 50 次通过，完整 Debug 29 组通过。
- [独立 Go 发起方](../scripts/ikev2-interop/main.go) 通过 PSK、双向 ECDSA、EAP-TLS 1.3、端口切换、FQDN、配置载荷、跨地址族 ESP、IKE 和 Child SA 换钥。另验证 EAP-MSCHAPv2、主动换钥的角色反转、主动 DPD、COOKIE2 和 IPv4 到 IPv6 的路径迁移。错误签名、错误 MSK、其他设备的凭据和未经授权的源端口变更均被拒绝。此项不能代替原生 VPN 客户端验证。

2026-12-13 本机回归新增以下场景。[上轮完整 CI](https://github.com/tauCloud/tauEDGE/actions/runs/49012508257) 对应 `600ae3a`，覆盖 Windows、macOS、Linux、FreeBSD 的 TUN、移动交叉编译、协议互通、分层和模糊测试。该次 Linux 验证了隔离卷写满、内核 WireGuard、精简版编译和 UDP 容量回收。后续提交的跨平台结果以各自的 CI 为准。

- [后端进程测试](../scripts/e2e_backend.py)在上报已入账但未收到回执时终止节点，离线换钥后复用缓存并重签原批次。对账后迁移 URL 前缀，后端拒绝重新全量下发，验证缓存和原序号仍可用。没有跨独立后端复制服务端历史。
- [归档测试](../scripts/e2e_archive.py)的 `--history` 模式跨 36 个账期建立 72 次连接，打乱 35 个历史账期的导出和恢复次序，验证旧备份、重复导入和最终账本逐字节一致。
- [共享服务](../scripts/e2e_tunnel.py)以 `--registrations 30` 保持一条连接，反复重启另一标签客户端。[frp 压测](../scripts/e2e_frp.py)双向验证 128 条工作流的服务端上限、旧流存活、背压隔离、断线重注册、描述符回收和静默丢包。0.72.1 各执行 30 轮，0.71.0 各执行 3 轮。
- [WireGuard](../scripts/wireguard-interop/wireguard_test.go)通过三轮 Go 竞态检测，覆盖双栈设备出口和越界拒绝。[独立 IKEv2 发起方](../scripts/ikev2-interop/main.go)验证两种地址族的 ESP 换钥、旧包延迟、重传、重放、删除及 IPv4 的 30 秒退役和硬期限。

本机验证环境为 macOS arm64、[PACE 1.2.0](https://github.com/TabNahida/PACE/releases/tag/v1.2.0)。完整构建与精简构建共享部分测试。以下按行为列出覆盖范围，独立脚本与单元测试分别执行。

完整版 Debug 与 Release 各通过 29 组 xmake 测试，精简版通过 5 组。精简版核心 98 项，完整版核心 352 项、代理 86 项、VPN 36 项、TUN 76 项通过。3 项 TUN 测试跳过，核心测试中的真实设备分支也因未启用特权而跳过。未更改本机系统路由或 DNS。

[跨平台 CI](https://github.com/tauCloud/tauEDGE/actions/runs/49009856991) 在 `9cf09cf` 通过 FreeBSD、两个 Android ABI、协议互通与模糊测试。Linux 完整版通过特权 TUN 与内核对端测试。精简构建在 GCC 下曾因发布测试引入 REALITY 协程而链接失败，已将[通用 TLS 测试代码](../edge/tests/tls_test_support.hpp)分离。Windows 路径断言已改为按当前平台规范化，并修复了租约原子替换时的句柄占用。最新各平台结果以对应提交的 CI 为准。

| 范围 | 验证方法与边界 |
|---|---|
|网关与代理 | [核心测试](../edge/README.md#tests)覆盖 UDP 超限恢复、证书轮换与回滚、上游失败恢复、账号改绑、封禁与过期、跨线程限速及旧代际回收。[互通脚本](../scripts/interop.sh)使用 sing-box、Xray 和官方 Hysteria 对端，执行项必须通过，按本机工具能力记录跳过项 |
| 后端与账本 | [回环脚本](../scripts/e2e_backend.py)在后端提交但未返回确认时结束临时节点，重启后验证相同序号和内容重发、去重、确认落盘与再次离线启动。[账本单测](../edge/tests/backend_ledger_tests.cpp)覆盖跨账期重试、损坏、锁、容量预警和写入失败。[离线归档](../scripts/e2e_archive.py)另验证文件独占、当前账期保护、只读预检、一次性恢复、篡改拒绝和重启后数据。POSIX 子进程用文件大小上限触发实际短写，确认原账本和收据仍可用。Linux CI 在独立挂载命名空间使用 1 MiB tmpfs，分别在归档前、恢复时和归档已发布但账本未更新时触发 ENOSPC，检查临时文件清理、收据一致性与重试。未模拟断电 |
| 本机管理 | [管理脚本](../scripts/e2e_management.py)覆盖签名、只读权限、非 GET 审计、同路径密钥轮换与失败回退、跨角色防重放、操作 ID 换签重投、并发删除、重启与撤权后的旧指令拒绝、连接与设备取消、账期筛选、分页、指标和重载。接口定义见[本机管理契约](../api/management.yaml)，与[后端同步契约](../api/openapi.yaml)分开维护 |
| 隧道 | [多进程回环脚本](../scripts/e2e_tunnel.py)比对并发 TCP 字节流，验证半关闭、UDP 独立来源映射、数据报边界、共享端点注册和跨标签拒绝、frp 令牌轮换与重连。[官方 frp 互通](../scripts/e2e_frp.py)在 0.71.0 和 0.72.1 上各验证 45 项，包括四类代理、复用流取消与重用、慢读背压隔离、共享连接中断后重新注册及负例。两版本另用 Release 构建通过了 95 秒空闲保活 |
| WireGuard 与 VNet | [wireguard-go 互通测试](../scripts/wireguard-interop/wireguard_test.go)在回环 UDP 和内存 TUN 上验证握手、自动分配、子网路由、IPv4/IPv6 双向转发、MTU 边界、校验和、伪造源与跨账号隔离。[轮换测试](../scripts/wireguard-interop/reload_test.go)验证无效密钥回退、同路径轮换和设备公钥变更。[租约测试](../scripts/wireguard-interop/leases_test.go)核对清单锁、损坏处理和旧备份冲突。[设备转发表测试](../edge/tests/vnet_tests.cpp)另覆盖 IPv6、地址重叠、单向授权和分片拒绝。[内核对端脚本](../scripts/e2e_wireguard_kernel.py)在 [Linux CI](https://github.com/tauCloud/tauEDGE/actions/runs/49009856991/job/150746206391) 通过两个内核对端的 IPv4、IPv6 和 1420 字节 MTU 测试。租约刷新独占同目录的 `.lock` 文件，发布前关闭旧清单的句柄，避免 Windows 拒绝替换 |
| IKEv2 与 ESP | [IKEv2 用例](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/ikev2_tests.cpp)核对完整 IKE 报文和 NAT-T 分类。[密钥派生用例](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/ike_keys_tests.cpp)对照 NIST 向量。[ESP 用例](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/esp_tests.cpp)使用独立 AES-GCM 向量核对认证、填充、回放和计数器边界。[响应端测试](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/ike_responder_tests.cpp)覆盖双向 PSK AUTH、选择器校验和重传。[独立 Go 发起方](../scripts/ikev2-interop/main.go)连接真实节点，核对 多提案选择、对应 SPI、IPv4/IPv6 双向 ESP、加密删除、空闲和硬过期、PSK 轮换及未改设备会话保留 |

### 工具与平台限制

[分层检查](../scripts/check_layering.py)验证模块依赖方向。[契约检查](../scripts/check_openapi.py)校验 OpenAPI 结构、示例和 HMAC 向量。本机 curl 缺少 HTTP/3 时，互通脚本可使用 [quic-go 检查程序](../scripts/h3check/main.go) 在回环地址验证本地 CA 证书链、h3 协商及预期的 404 响应。使用 `go build -C scripts/h3check -mod=readonly -o /path/to/interop-bin/h3check .` 构建后放在参考程序目录，本机 32 项均已通过。

协议栈、VNet、WireGuard 和 IPsec 做过 ASan 和 UBSan 定向检查。将带检测的核心测试与未插桩的 PACE 静态包链接时，HTTP 头容器的创建、扩容和插入使用了不同的 libc++ 容器标注。本次重编 PACE 1.2.0 的所有链接模块，与核心和 VPN 测试一同启用 ASan 和 UBSan，保持容器检测开启，核心 352 项、12405 条断言通过，VPN 36 项、1649 条断言通过。外部 OpenSSL 和 Brotli 沿用已有包。

[容量测试](../scripts/e2e_gateway_capacity.py)以精简 Debug 构建在本机回环验证 1,024 个 UDP 客户端和 32 个额外来源。旧 TCP 连接保持原后端，新连接跟随配置切换。两端收包缓冲区改为按需写入，仍可传递 65,535 字节的会话数据，发送范围限于实际收到的字节数。[转发测试](../edge/tests/relay_tests.cpp)在内存会话上交替发送满缓冲区、短报文与空报文。

另外使用 Release 执行 `--cycles 3 --reloads 150`，满载重载 450 次，三轮描述符均回到 15 个。精简 Debug 与完整 Release 各重复 100 次发布相关的 6 项用例，覆盖证书、SNI、长连接、探测、回滚和上游请求取消。

三轮 IPv4 对照每轮重载 20 次，等待 63 秒回收。满载时三次 RSS 采样从优化前的 165–172 MiB 降到 69–74 MiB。每轮占用的文件描述符都从 1,039 个回到启动时的 15 个，随后接受新来源。分配器可能保留空闲页，RSS 不保证立即回到启动值。结果限于 macOS arm64 的小报文负载，不能推算其他系统或大包负载的内存上限。

本次在 macOS 观察到一次 UDP 轮询测试收到正确内容但源端口错误。用独立的系统套接字复现了双栈通配地址自动选中已有 IPv4 回环端口、回包直达客户端的情形。固定 IPv4 目标改用 IPv4 套接字，其他 Darwin 出站先从 IPv4 获取候选端口，再显式绑定双栈套接字并有限重试。新增[回归测试](../edge/tests/direct_outbound_tests.cpp)同时保留 IPv4 和 IPv6 各 64 个客户端端口，核对 1,025 次出站绑定。网关轮询用例连续 100 次通过。另一次 AnyTLS UDP 超时未确认同源，修复后对应节点用例连续 30 次通过。

在容量测试与互通矩阵同时运行时，Xray 的两个双栈 UDP 端口与容量测试的 IPv4 客户端端口完全重合，VLESS 的两种 UDP 编码均超时。另有一次 Hysteria 客户端连接超时，未确认同源。分开运行后互通 32 项全部通过。容量脚本在 macOS 改用 IPv6 回环客户端与 IPv4 后端，保留来源、内容和容量断言。

另保留 1,056 个 IPv6 回环端口时，旧版在 100 轮中有 2 轮连续 4 次绑定冲突，双栈出站退回了 IPv4。现在 macOS 最多尝试 32 次，耗尽时向调用方返回端口冲突。使用相同负载重测 200 轮，全部通过。

使用 PACE 1.1.0 开发时，一次后端节点测试在 HTTP 连接关闭时触发分配器 SIGTRAP。干净构建后普通版单独运行 8 次、完整插桩版单独运行 10 次均通过。该次崩溃的根因仍未确定，不能由上述容器标注问题推断。如再次出现，应保留崩溃报告、二进制及符号文件，并核对构建配置和依赖版本。

Swift 在 macOS 上完成静态库链接、节点启停和统计读取。Android JNI 仅做 C11 语法检查。本轮本机验证不覆盖其他操作系统的完整构建、真机 VPN、特权路由或 Linux DNAT。跨平台结果须按对应 CI 记录确认。
