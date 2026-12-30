# IKEv2 与 IPsec ESP

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**IKEv2 and IPsec**　Start with the [two-device loopback configuration](../examples/ikev2.toml) in WAVE. Verify the selected authentication method and client interoperability before deployment. Native OS support is still under test.

[Lab](#运行双设备实验节点) · [Authentication](#端口身份与认证) · [Client validation](#原生客户端验收)

M9 目前在 `tau_vpn` 中提供报文编解码、IKEv2 握手、IKE 和 Child SA 换钥、双向 ESP 收发。响应方由独立的 [tauWAVE](https://github.com/tauCloud/tauWAVE) 节点显式启用，支持 PSK、固定叶证书、EAP-TLS 1.3 和显式启用的 EAP-MSCHAPv2。

## 运行双设备实验节点

在 WAVE 配置里启用 `vpn` 和 `vnet`。`tauedge` 网关不含这两项服务，会拒绝这份配置。将 `tauwave` 加入 PATH，先在仓库根目录检查[双设备配置](../examples/ikev2.toml)，再启动回环监听。

```sh
tauwave check -c examples/ikev2.toml
tauwave run -c examples/ikev2.toml
```

**示例 PSK 已公开，只供本机回环测试。** 实际使用时，在私有目录复制 TOML，将两个 `psk_file` 分别改为 `alice.psk` 和 `bob.psk`。在新 TOML 所在目录执行以下命令，为每台设备生成独立密钥。已有同名文件时命令会失败。

```sh
umask 077
python3 -c 'import secrets; open("alice.psk","x").write(secrets.token_hex(32)+"\n")'
python3 -c 'import secrets; open("bob.psk","x").write(secrets.token_hex(32)+"\n")'
```

- `[ikev2]` 使用数值 IP 和 NAT-T 端口。示例在 `127.0.0.1:14500/udp` 直接收发 NAT-T 格式数据，IKE 必须带四字节零标记，ESP 直接以 SPI 开头。默认只启用此端口，可另外设置 `init_port`。通配地址默认同时监听两个地址族。外层可一端 IPv4、另一端 IPv6。
- `responder_id` 和各设备的 `key_id` 必须互不相同，默认使用 `ID_KEY_ID`。每个 `[[ikev2.peers]]` 只配置一个单播主机地址，`partner` 填同账号另一设备的 `device_id`，双方必须互相指定且地址族相同。允许 1 至 128 对设备。只转发通过身份、源地址和目标地址校验的包。与 WireGuard 使用独立转发表，不接系统 TUN、Gateway 或互联网出口。
- `psk_file` 相对声明它的配置文件解析。去掉一处行尾换行后，按原始 32 至 256 字节使用，不解码十六进制文本，不允许内嵌换行或 NUL。原路径更新后，用 `SIGHUP` 或已签名的本机管理重载请求生效。任一密钥无效、重复或占用另一设备当前的密钥，整次更新失败。成功轮换会清理未完成的握手和换钥设备的旧会话，其余设备保留会话和回放窗。修改路径、监听、身份、设备表或其他 IKE 配置均须重启。
- `cipher` 默认 `"aes-gcm"`，另支持 `"chacha20-poly1305"` 和 `"aes-cbc-sha256"`。AES 使用 `aes_bits` 选择 128 或 256 位，ChaCha20 使用 256 位，省略 `aes_bits`。节点为 IKE 和 ESP 配置同一套件，不自动降级。`mtu` 为内层包上限，范围 1280 至 65467，CBC 上限为 65450。示例使用 256 位和 1400 字节。待认证握手保留 15 秒，每个源 IP 最多 8 个，节点共 64 个。初始交换按每秒 16 次补充、突发 64 次限流。IKE 数据最多 8192 字节，不含零标记。
- `mobike = true` 启用 [RFC 4555](https://www.rfc-editor.org/rfc/rfc4555.html) 的对端地址更新，默认关闭。双方在认证阶段协商后，节点只接受已认证的 `UPDATE_SA_ADDRESSES`。切换前通过候选地址发送独立的 `COOKIE2` 探测，最多发送四次，收到来自该路径的正确应答才切换。验证期间原路径继续转发。支持 IPv4 与 IPv6 间切换，仍使用 UDP 封装。一次只处理一条候选路径，不主动发布其他地址。
- Android 15 系统 VPN 在安装起止地址相同的路由时会报 `Invalid range`。仅在对应的 `[[ikev2.peers]]` 中设置 `pair_route = true`，并给两个伙伴分配同一地址族中数值连续的地址，例如 `10.23.0.1` 和 `10.23.0.2`。节点会在 TSr 中返回这两个地址的闭区间，TSi 仍限定为客户端自身。两地址不连续时节点拒绝加载配置。ESP 和账号网继续逐包检查固定的源、目的及配对关系，不能通过此项转发到第三个地址。默认关闭。
- 客户端请求内部地址和掩码时，IPv4 返回 /32，IPv6 返回 /128。若指定伙伴确实提供 DNS，可设置 `partner_dns = true`，客户端请求同族 DNS 时会收到伙伴的隧道地址。默认关闭。此选项不启动解析器，也不放宽流量选择器。
- `ike_rekey_interval = "45m"` 可选。节点使用新 SPI、随机数和 ECP-256 发起 IKE 换钥，间隔至少 1 秒且短于 `lifetime`。成功后节点成为新 SA 的发起方，双方的请求编号重新从零开始，ESP 仍保留原有序号和回放窗口。旧 IKE SA 的删除在原来的加密通道中完成。连续两次成功换钥至少间隔 15 秒。
- `child_rekey_interval = "30m"` 可选。启用后节点主动发起 Child SA 换钥，间隔至少 1 秒且短于 `lifetime`。一次只发起一项交换。节点验证响应中的 SPI、套件和方向相反的选择器，成功后请求删除旧 SA。超时以同一密文退避重试，五次发送后仍无应答则需要重新认证。换钥不会延长身份认证期限。
- `dpd_interval = "15s"` 可选，启用节点主动探测。间隔至少 1 秒且短于空闲期限，建议留出多次重试时间。无新流量时节点按间隔发送加密探测，丢包时原样重传。只有通过验证的当前应答才刷新空闲期限，硬期限保持不变。
- `idle_timeout` 和 `lifetime` 均为 1 秒至 24 小时，后者不得更短。新通过校验的 ESP 和非重传保活请求刷新空闲期限。硬期限或 ESP 出站序号耗尽后须重新握手。未设置上述间隔时仍支持对端发起 IKE 和 ESP Child SA 在线换钥。替换 PSK 文件仍会撤销受影响的会话。删除 Child SA 后不能继续转发，删除 IKE SA 后仅为完全相同的删除重传短暂保留响应。

## 端口、身份与认证

可将回环示例中的 `[ikev2]` 表替换为以下配置，保留两台设备的账号、地址与伙伴关系。这里使用标准 UDP 端口，绑定 500 需要相应系统权限。请确认系统 IPsec 服务没有占用端口。

```toml
[ikev2]
listen = "[::]:4500/udp"
init_port = 500
dual_stack = true
auth = "certificate"
id_type = "fqdn"
responder_id = "edge.example.org"
certificate_path = "keys/edge.pem"
key_path = "keys/edge.key"
```

在两项 `[[ikev2.peers]]` 内删除 `psk_file`，为每台设备设置独立的身份和证书路径。设备保管自己的私钥，节点只需它们的公钥证书。

```toml
# 第一台设备的 [[ikev2.peers]] 内
key_id = "phone.example.org"
certificate_path = "keys/phone.pem"

# 第二台设备在自己的 [[ikev2.peers]] 中设置
# key_id = "laptop.example.org"
# certificate_path = "keys/laptop.pem"
```

- `init_port` 只接受无零标记的 `IKE_SA_INIT`，要求两项 NAT 检测通知。节点仅支持 UDP 封装，通过不匹配的源地址摘要请求对端切换到 NAT-T。切换时要求来源 IP 和本地地址不变，在第一条通过 SK 校验、匹配设备身份的 IKE_AUTH 中确定新来源端口。之后仅通过已协商的 MOBIKE 验证路径变更。详见 [RFC 7296 §2.23](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23) 和 [strongSwan 的 UDP 封装说明](https://docs.strongswan.org/docs/latest/features/natTraversal.html)。
- `id_type` 默认为 `"key_id"`。选择 `"fqdn"` 时双方都用 `ID_FQDN`，配置和报文使用完全相同的小写 ASCII 域名，证书必须有对应的 DNS SAN。拒绝通配符和仅有 CN 的证书。
- `auth` 默认为 `"psk"`。选择 `"certificate"` 后，双方发送 X.509 CERT，使用 [RFC 7427](https://datatracker.ietf.org/doc/html/rfc7427#appendix-A.3.2) 方法 14、ECDSA P-256 和 SHA-256。在 INIT 声明签名哈希算法时必须包含 SHA-256。省略该通知的对端使用 [RFC 4754](https://www.rfc-editor.org/rfc/rfc4754.html) 方法 9，签名为两个 32 字节大端整数，仍使用相同的 P-256、SHA-256 和叶证书校验。每个文件只放一张有效的 PEM 叶证书，DER 上限 4096 字节。服务端使用匹配的未加密 PEM 私钥。每台设备必须使用不同的密钥，不能与服务端共用。固定整张设备叶证书，不接受其他 CA 签发的替代证书。更换证书需重启，原路径证书发生变化时在线重载会被拒绝。
- 改为 `auth = "eap-tls"` 时，服务端仍用签名证明身份。客户端在 EAP-TLS 内提交固定的设备证书。支持 TLS 1.3、分片、受保护成功指示和[密钥导出](https://www.rfc-editor.org/rfc/rfc9190.html#section-2.3)，禁用会话恢复。每个 TLS 片段组最多 64 KiB，一次认证最多 128 个 IKE_AUTH 请求。按 [RFC 7296 §2.16](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.16) 验证 MSK 生成的最后一次 AUTH 后才安装 ESP。此模式不接受账号口令。TLS 导出适配器在 WAVE 的 VPN 服务内使用 PACE 依赖的 OpenSSL 3。
- 为兼容密码型客户端，可选 `auth = "eap-mschapv2"`。保留服务端证书、私钥和 `id_type = "fqdn"`，设备改用独立的 `password_file`，不要同时设置设备证书或 PSK。EAP 用户名须与设备的 `key_id` 完全相同。密码文件只含一行 32 至 256 字节可打印 ASCII（不含空格），建议使用独立随机值，变更后重启。客户端必须校验网关证书和域名。该兼容模式使用 [RFC 2759](https://www.rfc-editor.org/rfc/rfc2759.html) 和 [RFC 3079](https://www.rfc-editor.org/rfc/rfc3079.html) 的旧算法，仅在独立 OpenSSL 上下文加载 legacy 模块。模块不可用时配置检查失败。新部署优先选用双向证书或 EAP-TLS。
- 可在首个 IKE_AUTH 的 SA 前或 TSr 后发送 [CFG_REQUEST](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.15)。请求包含设备对应的地址族时，CFG_REPLY 返回预配置的唯一 IPv4 地址或 IPv6 地址和 /128 前缀。地址提示不能覆盖授权。支持从包含这对主机、覆盖全部端口和协议的候选范围中缩小选择器。仅在明确设置 `partner_dns` 后返回伙伴地址作为 DNS，不分配额外子网。

## 原生客户端验收

[测试配置生成器](../scripts/ikev2_native_lab.py) 在 POSIX 主机上使用 OpenSSL 3 和已构建的 `tauwave`。macOS 自带的 `openssl` 是 LibreSSL，需用 `--openssl` 指定 OpenSSL 3 的路径。以下示例中的 `192.0.2.10` 为文档地址，请换为隔离测试网关的实际 IPv4 地址。新目录须在仓库外。脚本生成文件并执行 `tauwave check`，不会启动服务、安装证书或改动系统 VPN。

```sh
python3 -I scripts/ikev2_native_lab.py /path/to/tauwave /private/tmp/ike-lab --address 192.0.2.10
```

- 仅把 `node/` 放到隔离网关，在该目录用 `tauwave run -c node.toml` 运行。需要 UDP 500、4500 和相应绑定权限。证书有效期两天。测试 CA 的私钥在生成结束时随临时目录清除。
- 两台设备各用一份身份。Alice 的本地标识为 `alice.lab.test`、地址为 `10.23.0.1`，Bob 为 `bob.lab.test`、`10.23.0.2`。服务端身份默认为 `vpn.lab.test`。将设备对应的密码文件与加密身份分开保管。
- iOS 和 macOS 使用各自目录的 `lab.mobileconfig`。文件按 [Apple VPN 配置规范](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.vpn.managed.yaml) 生成，未签名，包含测试根证书和加密的客户端身份。只在测试设备上使用，核对来源和内容，测试结束移除配置及信任。
- Windows 和 Android 可用根证书 `ca.cer` 和设备的 `device.p12` 测试证书接入。比对系统实际发送的 IKE 标识、证书和提案。目标参数为 AES-256-CBC、SHA-256、DH 19、ESP HMAC-SHA-256-128，Child 不额外协商 DH。Windows 参数名见 [Microsoft VPNClient 文档](https://learn.microsoft.com/en-us/powershell/module/vpnclient/set-vpnconnectionipsecconfiguration)。若系统强制其他标识或套件，请登记差异，不能绕过身份校验。
- 分别记录平台及版本、认证方式、分配地址、双向业务包、无关地址拒绝、切网和断线重连。保持会话超过 4 分钟，检查 2 分钟的 Child 换钥与 4 分钟的 IKE 换钥后业务是否连续。测试完毕清除本次测试的身份、根证书和私钥。

已在 macOS 验证证书链、两个 PKCS#12 的密码与完整性、描述文件的 plist 语法和身份引用、节点配置及文件权限。以上检查不代表系统已接受配置或建立 VPN。iOS 27.2 模拟器可加载 VPN 偏好设置，临时签名的测试应用未能启动，未建立隧道。使用 NEVPNManager 管理配置需要 [Personal VPN 权限](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.vpn.api)。iOS、macOS 和 Windows 的原生连接仍待验证。

[Android CI 探针](../scripts/ikev2-interop/android/Probe.java) 通过系统 VpnManager 建立 IKEv2 隧道，要求分配到指定地址，并在断开重连前后各完成三次随机 UDP 往返。[运行脚本](../scripts/ikev2-interop/android/run.sh) 仅使用 Linux CI 预置的 SDK 和许可，在临时 API 35 模拟器中测试，退出时删除本次创建的设备、密钥和新增镜像。在 [Android 15 模拟器测试](https://github.com/tauCloud/tauEDGE/actions/runs/49446945740) 中使用 PSK、AES-256-GCM、DH 14 和 `pair_route = true`，设备获得 `10.23.0.1`，经隧道访问伙伴 `10.23.0.2:10987`。两轮共六次往返通过，日志确认新增镜像已删除。不间断的 MOBIKE 切网和在线换钥仍需单独验收。

## 收发报文

- [`tau::vpn::ikev2`](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/include/tau/vpn/ikev2.hpp) 按 [RFC 7296 §3](https://www.rfc-editor.org/rfc/rfc7296.html#section-3) 处理四种基础交换。裸 IKE 报文可直接交给 `decode`。节点的 NAT-T 端口先按 [RFC 3948 §2](https://www.rfc-editor.org/rfc/rfc3948.html#section-2) 调用 `classify_nat_t`，忽略保活包，去掉 IKE 的四字节零标记，或按 ESP 的 SPI 查找候选入站 SA。分类结果不能证明对端身份。
- `decode` 的视图借用原始字节，消息上限 65,535 字节、64 个载荷。未知的非关键载荷由调用方跳过，未知关键载荷会返回错误和类型。加密载荷 SK 必须在末尾，`inner` 指示密文中的首个载荷。`encode(header, payloads)` 自动填写长度与链接，输出不带 NAT-T 标记。后续认证应使用原始报文，重新编码会清除保留位。
- [`tau::vpn::esp`](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/include/tau/vpn/esp.hpp) 通过 PACE 1.3.3 实现 [AES-GCM](https://www.rfc-editor.org/rfc/rfc4106.html)、[ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc7634.html) 和 [AES-CBC](https://www.rfc-editor.org/rfc/rfc3602.html) 配合 [HMAC-SHA-256-128](https://www.rfc-editor.org/rfc/rfc4868.html)。按方向构造 `outbound_sa(spi, keymat, 0, suite)` 和 `inbound_sa(spi, keymat, suite)`。SPI 取 256 至 0xffffffff。AEAD 密钥后附 4 字节盐，CBC 密钥后附 32 字节完整性密钥。每个方向、每次重建 SA 都要使用独立的新密钥材料，同一 SA 上的操作必须串行执行。
- `seal(packet, next_header)` 封装报文，内层 IPv4 用 4，IPv6 用 41。AEAD 显式 IV 为 32 位序号向高位补零至 8 字节。CBC 每包生成 16 字节随机 IV，在解密前验证覆盖头部、IV 和密文的 16 字节截断 HMAC。序号从 1 开始，耗尽时返回 `rekey_required`，禁止回绕或重用密钥重置序号。`open(packet)` 验证标签后更新 [RFC 4303 §3.4.3](https://www.rfc-editor.org/rfc/rfc4303.html#section-3.4.3) 的 64 包回放窗，丢弃伪造、重复、过旧、填充错误的包和 Next Header 为 59 的伪装包。转发前，调用方还须校验内层 IP、流量选择器和账号授权，并按外层路径 MTU 限制包长。

## 限定组合的 IKEv2 响应方

[`psk_responder`](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/include/tau/vpn/ike_responder.hpp) 每个实例维护一对身份的一次初始交换和后续受限的控制请求。**默认拒绝附带的 Child SA**。调用方可显式允许这对身份在指定的两个单主机地址之间建立一对 ESP 安全关联。库不创建套接字、不直接向网络转发报文。

1. 用 `psk_responder(cipher, responder_spi, peer)` 创建实例。调用方分配唯一、非零的新响应方 SPI。`peer` 提供双方身份的原始值（各 1 至 256 字节，不含类型和保留字段）。默认使用 `ID_KEY_ID`，设置 `fqdn` 时用 `ID_FQDN`。PSK 模式提供一份独立的随机 PSK（32 至 256 字节）。证书模式通过 `certificate_auth` 提供服务端身份、对端叶证书和有效期检查，按需提供 EAP 方法。长度检查无法判断熵，不能直接填口令。对同一实例串行调用。
2. `respond_init(request, endpoints)` 接收去掉 NAT-T 标记的原始 `IKE_SA_INIT` 请求，载荷以 `SA, KE, Ni` 开头，可附加非关键状态通知和厂商 ID。按 [RFC 7296 §3.3](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.3) 选择首个完整匹配的 IKE 提案，需要配置的加密套件、`PRF_HMAC_SHA2_256` 和与 KE 一致的组 14、19、20 或 [31](https://www.rfc-editor.org/rfc/rfc8031.html)。AES 必须包含匹配位数的 Key Length，ChaCha20 不得携带该属性。CBC 必须同时提供 `AUTH_HMAC_SHA2_256_128`。同类候选可以重复，变换顺序不限。PACE 验证 [ECP 公钥](https://www.rfc-editor.org/rfc/rfc5903.html#section-7)，生成临时密钥对，响应方另生成 32 字节 Nr。此时尚未验证对端身份。
3. 在默认 PSK 模式下，`respond_auth(request)` 只处理 SPI 对应、由发起方发送、消息 ID 为 1 的 `IKE_AUTH` 请求，核心载荷依次为 `IDi, [IDr], AUTH, SA, TSi, TSr`。允许一个地址配置请求（CP），可放在 SA 前或 TSr 后，兼容 [Android 发起方](https://android.googlesource.com/platform/packages/modules/IPsec/+/refs/heads/main/src/java/com/android/internal/net/ipsec/ike/IkeSessionStateMachine.java) 的顺序。重复 CP 会被拒绝。可选的 IDr 必须与本地身份匹配。验证 SK 后，检查固定身份并校验 PSK AUTH。成功时返回加密的 `IDr, AUTH` 和 Child SA 协商结果。按 [RFC 7296 §1.2](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.2)，附带的 Child SA 可单独失败。应检查 `has_child()` 再收发 ESP。
4. 无响应时接口返回 `std::nullopt`。首次通过 SK 校验和载荷解析、且首部符合预期的认证请求会用掉本次机会，即使身份或 PSK 校验失败也需重新握手。最近一次成功交换的逐字节相同请求返回缓存结果并标记 `retransmission`，同一消息 ID 的其他报文不能替换缓存。`packet` 借用响应方实例的存储，请在下一次新交换前使用或复制。调用方负责端点绑定、并发和速率上限、超时回收及报文发送。

**提案选择**。[解析与选择实现](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/src/ike_proposal.cpp)逐个检查 IKE 和 ESP 提案的编号、长度、变换数量、链尾标记和属性边界。即使已找到可用组合，结构损坏的后续提案也会使整个 SA 失效。每个提案独立匹配，不能从不同提案拼凑参数。同一类型有多个候选时只取符合配置的一项。AEAD 可省略 INTEG，或显式提供一次 NONE。无法满足的变换类型淘汰当前提案。响应保留被选编号，清零保留字段，按 [RFC 7296 §3.3.6](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.3.6) 仅返回所选变换和属性。

**共享监听器的身份查找**。也可先用 `psk_responder(cipher, responder_spi)` 初始化。完成初始交换后，用 `pending_identity(auth_request)` 取得不含头部的 身份原始值。此时发起方只证明了其持有临时密钥，**身份提示不能用来授权**。调用方据此查找预配置的身份、凭据和流量策略，再一次性调用 `bind_peer(peer, policy)`。`respond_auth` 会重新验证密文、身份、凭据和提案。延迟绑定证书身份时须在 `respond_init` 传入 `signatures = true`。遇到 `eap_continue` 必须继续交换，不能提前授权。已有身份绑定的实例无需再绑定。

**NAT 检测**。按 [RFC 7296 §2.23](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.23)，可传入 `nat_endpoints` 指明本次报文的本地和对端实际 IP、端口。IP 用网络字节序，端口值用主机字节序。对端提供成对的 NAT 检测通知时，库会核对地址摘要并在响应中返回对应通知。多个来源地址中有一个匹配即可。`nat_detected()` 的空值表示缺少通知或端点，不能据此判断是否发生地址转换。协议指定的 SHA-1 仅用于地址提示，不能验证身份或授权端点迁移。

## 可选的首个 Child SA

创建响应方时传入第四个参数 `first_child_policy` 即可启用。以下示例假定调用方已授权这对主机，`spi_i`、`spi_r` 是两端为这次 ESP 交换指定的入站 SPI，`ike_spi_r` 是单独分配的 IKE SPI。

```cpp
using namespace tau::vpn::ikev2;
first_child_policy policy{
    .cipher = aes_gcm_16::aes_128,
    .initiator_spi = spi_i,
    .responder_spi = spi_r,
    .initiator_ip = {std::byte{10}, std::byte{}, std::byte{}, std::byte{1}},
    .responder_ip = {std::byte{10}, std::byte{}, std::byte{}, std::byte{2}},
};
psk_responder server(aes_gcm_16::aes_256, ike_spi_r, peer, policy);
```

- 只支持隧道模式。地址为网络字节序的 4 或 16 字节，必须同族且不同。拒绝未指定地址、回环、组播和映射的 IPv4 地址等。ESP SPI 各为 256 至 0xffffffff，调用方保证本端入站 SPI 在有效期内唯一。请求携带发起方的入站 SPI，响应填写响应方的入站 SPI。`initiator_spi` 为 0 时，从已验证身份的请求中读取该值，仍会拒绝报文中小于 256 的 SPI。非零时必须精确匹配。两方向分别使用独立密钥。
- ESP 选择首个包含以下变换且 SPI 符合策略的提案，要求策略指定的套件和 `NO_ESN`。使用所选提案的发起方 SPI，回复本端分配的 SPI。密钥位数可与 IKE SA 不同。未配置策略或提案不匹配时，返回 `NO_PROPOSAL_CHOSEN`。按 [RFC 7296 §3.13](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.13)，没有地址请求时，TSi、TSr 各须精确匹配配置的选择器，默认起止地址相等，启用 `pair_route` 时 TSr 覆盖相邻的两个地址，协议为 0，端口为 0 到 65535。带 CFG_REQUEST 时可以提交多个候选范围，最终仍仅允许这两个主机。选择器不匹配返回 `TS_UNACCEPTABLE`。
- 身份和策略均通过时，响应中附带选中的 `SA, TSi, TSr`。首次安装后，逐字节重传只取回缓存，不重置序号或回放窗。`seal_ip(packet)` 检查响应方到发起方的地址后封装 ESP，`open_ip(packet)` 验证 ESP 和回放窗，再核对内层协议及发起方到响应方的地址。收发均只接受直接承载 TCP、UDP 或 ICMP 的未分片 IP 报文，拒绝 IPv4 选项和 IPv6 扩展头。检查 IP 长度、IPv4 头校验和及基本传输层长度，传输层校验和留给协议栈。
- `open_ip` 遇到无效输入返回空值。`seal_ip` 返回 `not_established`、`invalid_packet`、`packet_too_large` 或 `rekey_required` 时不得发送。调用方控制实际路径 MTU、有效期和流量上限。对端应在出站序号耗尽前主动发起换钥。

## ESP Child SA 在线换钥

`respond_rekey(request, new_inbound_spi)` 接受已认证的原发起方发来的 `CREATE_CHILD_SA`。按 [RFC 7296 §1.3.3](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.3.3) 处理 `N(REKEY_SA), SA, Ni, TSi, TSr`，不进行额外 DH。通知携带发起方旧的入站 ESP SPI，提案需提供不同的新 SPI。沿用协商的算法和流量选择器，不能扩大授权范围。错误 SPI、不可用提案和选择器不匹配不会替换旧密钥。

- 节点为新入站方向分配未使用的 SPI，生成 32 字节随机数，使用本次交换的两份新随机数和原 IKE SA 的 `SK_d` 派生两方向密钥。消息 ID 与 `INFORMATIONAL` 共用，重传返回原响应，不重装密钥或重置回放窗。
- 按 [RFC 7296 §2.8](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8) 保留新旧两对 ESP 状态。收到通过验证的新版 ESP、收到旧 Child 删除请求或节点等待 30 秒后，出站使用新密钥。切换后迟到的旧包不能让出站回退。每个方向的旧状态在旧 Child 删除或 30 秒期限到达时释放。
- 直接使用库时，调用方应在 `child_rekeyed` 时登记新 SPI，收到 `previous_child_deleted` 时移除旧映射。若旧 SA 未被删除，调用方需在宽限期结束时调用 `retire_previous()` 并移除映射。旧状态未退役时再次请求换钥会收到 `TEMPORARY_FAILURE`。
- Child 换钥只替换 ESP，原 IKE SA 的硬期限保持不变。暂不支持 Child 换钥额外 DH 或并行建立多对独立 Child SA。

## IKE SA 在线换钥

按 [RFC 7296 §2.18](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.18)，发起方在旧 IKE SA 内发送含新 SPI、Nonce 和匹配 DH 组的 KE 的 CREATE_CHILD_SA。响应方通过旧密钥回包，新 SA 从消息 ID 0 开始。当前和重叠期的 ESP 状态随会话转移，序号、回放窗和硬期限保持连续。旧 IKE SA 最多保留 15 秒以响应重传和删除。删除旧 IKE SA 不会删除已经移交的 ESP。换钥不能替代到期时的重新认证。

## 存活探测与删除

`respond_informational(request)` 只接受已完成身份认证、由发起方发出的加密 `INFORMATIONAL` 请求。消息 ID 从最后一轮 AUTH 的下一号开始连续递增，IKE 换钥后重新从 0 开始，同时只处理一个请求，重传复用最近一次响应。与 IKE_AUTH 共享同一方向的 IV 计数器。

- 空 SK 请求返回空 SK 响应，用于[对端存活探测](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.4)（DPD）。服务通过 `poll()` 调度主动探测，发起方和响应方分别计数，同一方向共用加密 IV 序列。
- 按 [RFC 7296 §3.11](https://www.rfc-editor.org/rfc/rfc7296.html#section-3.11)，单个 ESP Delete 请求携带发起方的入站 SPI。命中时，响应携带配对的响应方入站 SPI，并返回 `handshake_event::child_deleted`。未知 SPI 返回空 SK，不改变现有 Child SA。
- IKE Delete 不携带 SPI。返回空 SK，清除 IKE 密钥及配对的 ESP 状态，事件为 `ike_deleted`。收到删除事件后调用方应注销相关映射，并短暂保留响应缓存。相同请求重传时事件为 `none`，不会重复触发删除。摘要或标签损坏、消息 ID 错误、格式不支持的请求没有响应。

## 单独使用 SK 与 PSK AUTH

- [`sk_sender::seal(header, inner)` 和 `open_sk(sk_e, packet)`](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/include/tau/vpn/ike_sk.hpp) 按 [RFC 5282 §5](https://www.rfc-editor.org/rfc/rfc5282.html#section-5) 支持外层仅有一个 SK 的消息。分别使用 `SK_ei` 或 `SK_er`。每个方向的新密钥只创建一个长期使用的发送对象 `sk_sender sender(sk_e)`，显式 IV 由 1 单调递增，禁止重建对象复用同一密钥。重传直接重用原始密文。附加认证数据为原始 IKE 和 SK 头。接收时先验证标签，再检查填充长度及内部载荷链。返回的 `sk_message` 持有明文并在释放时清除，`view()` 借用其存储。独立调用时还需检查 SPI、方向、消息 ID、重复投递和对端身份。
- `make_psk_auth` 和 `verify_psk_auth` 按 [RFC 7296 §2.15](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.15) 构造和验证方法 2 的完整 AUTH 体。发起方使用原始初始请求、Nr、`SK_pi` 和 IDi 体，响应方使用原始初始响应、Ni、`SK_pr` 和 IDr 体。ID 体包含类型及原始保留字段，排除通用载荷头。调用方还需将对端身份与本地授权策略比对。

## 初始密钥派生

[`ike_keys.hpp`](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/include/tau/vpn/ike_keys.hpp) 使用 `PRF_HMAC_SHA2_256`，同时支持 AEAD 与 CBC 加独立完整性算法。派生函数不解析提案，也不验证对端身份。

1. 调用方先核对 IKE 提案、密钥位数、DH 组及对端公钥。按组规范验证并编码共享秘密，保留必要的前导零。库只检查共享秘密非全零且长度在 16 至 1024 字节之间。双方 Nonce 均使用去掉载荷头的 16 至 256 字节，两个 SPI 均须非零。
2. 调用 `derive_ike_keys(cipher, exchange)`，其中 `cipher` 从 `cipher_suite` 选择协商的套件。按 [RFC 7296 §2.14](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.14) 计算 `SKEYSEED = prf(Ni | Nr, g^ir)`，再用 `Ni | Nr | SPIi | SPIr` 扩展。SPI 按网络字节序拼接。此组合下 [prf+](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.13) 与 [HKDF-Expand](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3) 的 HMAC 迭代相同，不再执行 Extract。
3. CBC 按标准顺序在 `SK_d` 后先派生 `SK_ai` 与 `SK_ar`，再派生双向加密和认证密钥。返回时将每个方向的完整性密钥追加在对应的加密密钥后。AEAD 输出按顺序为 `SK_d`、`SK_ei`、`SK_er`、`SK_pi`、`SK_pr`。按 [RFC 5282 §7.1](https://www.rfc-editor.org/rfc/rfc5282.html#section-7.1)，两个加密密钥各含 4 字节盐，完整性密钥长度为零，其余密钥各 32 字节。中间值和结果用 PACE 的 `secret_buffer` 保存，调用方负责清理自己持有的输入秘密。
4. **双方身份认证成功，并确认 Child SA 提案和流量选择器后**，用协商的 ESP 算法、`SK_d` 和原始随机数调用 `derive_first_child_keys(cipher, sk_d, ni, nr)`。按 [RFC 7296 §2.17](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.17) 依次得到发起方向响应方和反方向的 ESP KEYMAT。无额外 DH 的在线换钥使用同一派生函数，传入本次交换的新随机数。收到重传时不得重新安装相同密钥或重置序号。

## 验证与后续

`tau_vpn_tests` 中的 [IKEv2 测试](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/ikev2_tests.cpp) 使用 [RFC 7634 附录 B](https://www.rfc-editor.org/rfc/rfc7634.html#appendix-B) 的完整 IKE 报文验证封装，SK 保持不透明。[ESP 测试](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/esp_tests.cpp) 使用 [McGrew 草案 §4](https://datatracker.ietf.org/doc/html/draft-mcgrew-gcm-test-01#section-4) 的两组独立向量和 CryptoKit 生成的对照数据，覆盖认证、回放、序号耗尽和边界条件。

[派生测试](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/ike_keys_tests.cpp) 对照 [NIST ACVP-Server 的 IKEv2 SHA2-256 样例](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/src/crypto/test/NIST.CVP.ACVTS.Libraries.Crypto.IKEv2.Tests/IKEv2Tests.cs#L20-L25) 核对 SKEYSEED，以及 IKE 和首次 Child SA 密钥流的对应前缀。另用 Python HMAC 独立计算 AES-256 的预期值。向量比对未涉及产品认证。

[握手测试](https://github.com/tauCloud/tauTIDE/blob/main/tau_vpn/tests/ike_responder_tests.cpp) 采用 [RFC 5903 §8.1](https://www.rfc-editor.org/rfc/rfc5903.html#section-8.1) 的 ECP-256 公钥和共享 X 坐标，对照 Python HMAC 与 Apple CryptoKit AES-GCM 独立生成的双向 AUTH 及 SK 字节。另以临时密钥验证两种 AES 位数下的完整初始交换、错误身份、损坏和重复投递，以及 IPv4、IPv6 的双向 ESP 收发、越权地址和重传时序号与回放窗的连续性。

在仓库根目录运行以下命令测试实际节点，参数指向 `tauwave` 可执行文件。

```sh
go run scripts/ikev2-interop/main.go /path/to/tauwave
```

[联调脚本](../scripts/ikev2-interop/main.go) 使用 Go 标准库的 P-256、HMAC 和 AES-GCM 独立实现两个测试发起方，仅绑定回环地址和临时 UDP 端口，自动清理进程及临时配置。一台设备发送单个提案，另一台提供多组 IKE 和 ESP 参数，检验节点选择第二个提案并用对应 SPI 收发流量。覆盖 NAT 检测、错误 PSK、双向 ESP 转发、伪造源、重传、重放、DPD、在线 Child 换钥和两类删除。IPv4 另检查 2 秒空闲过期、换钥后丢失删除请求时的 30 秒退役、删除 Child SA 后的硬期限、同一 UDP 套接字重新握手，以及同路径 PSK 轮换和失败回退。需要 IPv4、IPv6 回环。证书和 EAP-TLS 场景使用临时 P-256 密钥，检查独立签名、分片、MSK 证明、端口切换、虚拟地址、双栈跨族 ESP 和拒绝更换证书时的原会话保留。Linux 和 macOS 无需 TUN 或管理员权限。Windows 运行同一 Go 对端，跳过仅限 POSIX 的 SIGHUP 测试。该测试不调用 Windows 原生 VPN 客户端。

[Linux strongSwan 用例](../scripts/e2e_strongswan.sh) 在隔离的网络与挂载命名空间运行，仅用于一次性测试机。[Linux CI 的 strongSwan 步骤](https://github.com/tauCloud/tauEDGE/actions/runs/49381365897) 已通过 PSK、双向证书、EAP-TLS 1.3、EAP-MSCHAPv2、ChaCha20-Poly1305 和 AES-CBC-SHA256 六组测试。每组验证 NAT-T、内核 ESP 隧道安装、IKE SA 换钥、完整重认证和删除。PSK + AES-GCM 组还验证了节点主动发起 Child SA 和 IKE SA 换钥以及双方角色互换。[后续 Linux 内核测试](https://github.com/tauCloud/tauEDGE/actions/runs/49439331691) 将网关与发起方放入独立网络命名空间。PSK + AES-GCM 组在初次连接、对端 IKE 换钥、重新认证和节点主动换钥后各完成三次随机 UDP 数据往返。测试要求返回内容一致，并检查另一端收到的已认证 ESP 包数。仍需单独验证 iOS、macOS、Windows 和 Android 原生客户端。独立 Go 对端另验证节点发起的两类换钥、主动 DPD、跨地址族 MOBIKE、密码型 EAP 的成功和错误凭据拒绝。未提供扩展序号或通用 IKEv2 客户端。
