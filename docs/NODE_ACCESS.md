# 节点间认证与授权

[文档目录](README.zh-CN.md)

**Node authorization**　Grant one operation in one direction at a time. A node allowed to fetch a web catalog still needs separate permission to reach device routes, register a tunnel or manage another node.

[Decision points](#当前谁在做决定) · [Local services](#本机协作) · [Minimal grants](#当前可用的最小授权示例) · [Tests](#现有回归测试) · [Mesh](#新的节点分发模式)

一台节点可以同时是网站入口、另一台节点的源站和某个账号的网络接入点。**每种用途单独授权。** 例如，允许 east 读取 origin 的商品目录，不会让 east 取得 origin 的设备路由、隧道发布权或管理权限。要让两个节点互相提供内容，需要分别配置两个方向。

本文描述当前开发分支的独立进程行为。站点读者和本机配置交付需要[锁定的 Git 提交](../deps/components.lock)。[本机协作](#本机协作)中的签名快照和共享 QUIC 入口需要对应版本，旧版发布包不能直接使用这些字段。[节点分发](MESH.zh-CN.md)说明可选的跨节点部署。具体构建组合见[组件说明](COMPONENTS.md)。

## 当前谁在做决定

| 通信场景 | 接收方如何确认对方 | 权限止于哪里 |
| --- | --- | --- |
| tauEDGE 直接访问 tauEDGE 源站 | 回源方验证 TLS 服务端证书和目标名称。源站可要求客户端证书，由该监听器的 `client_ca_file` 校验 | 这个监听器发布的目录或服务。仅配 CA 时，受信客户端属于同一组。启用 `readers` 时还须匹配该路由允许的客户端公钥与有效期 |
| tauPORT 原生反向隧道 | 客户端验证服务端证书，服务端按服务标签和独立令牌验证工作连接 | 配置中固定的协议和两端回环地址。客户端不能自行增加标签、开放新入口或选择其他目标 |
| tauPORT 站点目录 | 在原生 TCP 隧道认证中额外绑定双方节点 ID、账号和站点 | 为指定服务发布快照、续租和撤回。对象版本是发布元数据，不能限制访客可访问的 URL |
| tauPORT 的 frp 兼容模式 | 使用 TLS 和 frp 令牌认证。私有访问另需对应的服务密钥 | 仅发布事先允许的端口、域名或私有服务。HTTP Host 与 TLS SNI 的访客入口匹配由网关负责，见 [frp 配置](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md) |
| tauWAVE 代理及 VPN | 接入协议验证用户或设备凭据，tauWAVE 将其映射到账号、设备和路由策略 | 该入口允许的会话、目的地和额度。代理连接的回包沿原会话返回，跨设备主动访问另需组网授权 |
| tauWAVE 跨节点 VNet | 拨号端验证服务端证书，双方用每对节点、每账号独立的链接令牌确认角色、节点、网段和主机集合 | 同账号、双方预先列出的固定设备之间的单跳双向通信。不授予默认出口、第三方中转、远程管理或额外设备路由 |
| 本机管理 API | 启用后仅绑定回环 TCP，按请求签名区分管理员与只读密钥 | 本进程的监控查询，或管理员允许的重载、断开会话等操作。tauPORT、VNet 和其他进程的管理权独立 |
| 节点向控制后端同步 | 节点通过 HTTPS 验证远程后端证书，后端用每个节点独立的密钥校验请求签名 | 本地配置 `backend.managed` 明确列出的策略段。上报权限、策略变更权限和本机管理权限分别配置 |

### 数据经过多个进程时

1. **先确认哪个进程终止连接。** 网关转发原始 TCP、UDP 或 TLS 时，后面的 tauWAVE 仍负责验证代理用户或设备。网关若使用[AnyTLS](../examples/gateway-anytls.toml) 或 [VLESS/TLS](../examples/gateway-vless.toml) 出站拨号，tauWAVE 看到的是网关配置的凭据。多个访客共用这份凭据时，不能据此逐个识别访客。
2. **区分连接分发和用户认证。** Host、SNI、ALPN、QUIC 连接标识和源地址可以辅助分发。同机运行、共用入口或连接复用都不会把一个服务的认证结果自动授予另一个服务。尤其不能仅因报文来自回环地址就接受管理指令。网站与代理的实际监听方式见[网站部署](WEB.zh-CN.md)。
3. **保护本机交接端口。** tauPORT 服务端的 `local` 接收网关发来的业务流量。能直连该端口的本机进程也能触达对应服务。只在受信主机或隔离的网络环境中使用，源站只发布允许整条链路访问的内容。管理接口、账本、设备订阅和私钥应放在独立的访问边界内。
4. **区分共享代码和共享状态。** tauEDGE 已将默认网关运行时、地址工具和传输接口独立到本仓库。tauFIN 处理地址、路由或数据包，tauTIDE 实现协议。各进程仍分别加载配置和密钥，维护会话与授权。相同的节点名、账号名或设备地址不会自动合并权限。

### 撤销在哪一层生效

| 需要撤销的权限 | 当前操作 | 仍需核对 |
| --- | --- | --- |
| 直接回源 | 移除读者或更换源站客户端信任根并重载。旧连接的后续请求会因信任变化被拒绝 | 轮换同一 CA 会影响整个信任组。可用独立 CA 和监听器缩小影响范围。已分发的公开副本仍应按缓存策略处理 |
| 隧道或目录发布 | 删除服务授权或轮换对应令牌并重载 tauPORT。目录发布者也可递增修订号并设置 `withdrawn=true` | 若需永久禁止重新注册，服务端还要取消授权。普通 `target` 路由不读取目录状态。需要联动时，改用下述签名快照 |
| VNet 联邦链接或单台设备 | 若事先配置 `revoked_file`，在对应服务端创建撤销标记。修改链接范围或轮换链接令牌需重启相应的 `tauwave vnet serve` | 链接撤销和设备撤销各自生效。设备注册订阅、WireGuard 公钥表和代理凭据也要分别处理，见[注册与撤销](https://github.com/tauCloud/tauWAVE/blob/main/docs/ENROLLMENT.zh-CN.md) |
| 管理或后端委托 | 在本机独立轮换管理密钥。变更后端委托范围前先准备完整的本地策略，再重启节点 | 后端离线时节点可能继续使用已验证的缓存策略。断开后端连接不会撤销已安装的策略。重载请求返回 202 后仍需检查实际运行代次 |

## 本机协作

### tauPORT 签名快照

**只授权一个确定的服务。** 例如，east 的 tauPORT 服务端只接受 origin 为 team 账号发布的 catalog 站点。沿用[站点目录](DISTRIBUTION.md#节点目录与灰度切换)的双边配置，在本机 `tauport-server` 的原生 TCP 服务端条目中设置 `export_file` 和 `export_key_file`。tauEDGE 使用独立的本地配置决定允许哪些条目。远端发布者不能指定网关要连接的地址。

下例替换 east 的整个 `[[inbound.routes]]` 条目。示例中的 `node` 指导出快照的 tauPORT 服务端 ID，`peer` 指源站 tauPORT 客户端 ID，`target` 必须等于本机服务端的 `local`。配置路径分别相对于各自的配置文件解析。

```toml
[[inbound.routes]]
path = "/shared"

[[inbound.routes.origins]]
tag = "east-catalog"
node = "east"
peer = "origin"
account = "team"
site = "catalog"
target = "127.0.0.1:19101"
file = "run/east-catalog.state"
key_file = "keys/east-catalog.key"
```

八项均为必填。给 tauPORT 配置相应的 `export_file = "run/east-catalog.state"` 和 `export_key_file = "keys/east-catalog.key"`，确保两个进程解析到相同的本机文件。每个导出条目使用单独的输出路径和随机密钥。密钥是 32 到 128 字节的单行文本，与隧道令牌、管理密钥和后端密钥分开。只把隧道令牌交给 tauPORT 双方，快照密钥留在本机。

同一条 HTTP 路由可配置 1 到 16 个来源。每个来源必须属于同一账号和站点，使用不同的服务标签及快照文件。目标仅允许 `127.0.0.1:端口` 或 `[::1]:端口`。密钥和快照均须放在所有静态站点目录之外。此路由不能再指定固定 `target` 或 `files`。没有可用来源时返回 503。

| 需要确认的事项 | 部署和验收要求 |
| --- | --- |
| 文件访问 | 预先创建受限的运行目录。tauPORT 需要写入和原子替换权限，tauEDGE 只需读取。禁止其他进程更换路径或接管回环端口。快照包含节点、账号、版本与运行状态，签名不加密这些内容 |
| 授权范围 | tauEDGE 校验 HMAC 并核对服务标签、双端节点、账号、站点与目标。即使快照本身有效，任一项不符也应排除该来源。签名使用共享密钥，持有验证密钥的进程也能生成签名，因此文件写权限必须独立限制 |
| 失效窗口 | tauPORT 周期性刷新快照，tauEDGE 按请求检查有效期，同一监听器中的同一来源每 25 毫秒最多读一次文件。快照在签发 2.5 秒后失效，签发时间最多允许比本机时钟快 250 毫秒。快照缺失、签名错误、过期、未上线或无可用工作连接的来源不得被选中。此有效期独立于目录租约。异常停机后，最后一份快照仍可能短暂有效 |
| 版本和缓存 | 核对发布代次、站点和对象版本，按有效来源选路。切换来源、撤销后重连或版本变化时，旧响应不能写入新版本。普通固定目标仍可按公开缓存策略离线命中。浏览器和其他下游已取得的副本不会随本机授权撤销 |

快照是状态通知。能读快照的进程没有由此获得管理 API、发布令牌或 VNet 路由。网关仍需限制访客可请求的目录和操作。若业务要求每个请求即时重新鉴权，应让应用执行鉴权并关闭共享缓存。多个网关进程的在途请求和失败记录各自维护，不能把单个进程观察到的负载当作全局硬配额。

### 共享 QUIC 入口

网站和 Hysteria 2 可以共用一个对外 UDP 入口，同时保留两个独立进程。[网站部署](WEB.zh-CN.md#与代理共用一个端口)给出具体监听配置。请求按以下路径处理。

1. tauEDGE 可以把公网 UDP 报文转发到本机 tauWAVE。tauWAVE 持有 QUIC 监听器和 TLS 证书私钥，负责连接状态。即使只查看网站，访客的 HTTP/3 请求也会在 tauWAVE 解密。仅在信任 tauWAVE 处理网站数据时使用此方式。
2. tauWAVE 的 Hysteria 2 入站保留 `POST /auth`。认证失败也不会把这一请求转给网站。网站交接不接受 CONNECT 或扩展 CONNECT。其他符合条件的 HTTP/3 请求通过 `http3_gateway` 转到固定回环 HTTP 入口，例如 `127.0.0.1:18082`。tauEDGE 接收普通 HTTP 请求，QUIC 连接始终由 tauWAVE 持有。
3. 回环目标只能是 `127.0.0.1:端口` 或 `[::1]:端口`，使用非零端口，不带协议或路径。此入口不能同时配置 `obfs`、`masquerade`、`realm` 或进程内网站。需要这些功能时，将 HTTP/3 和代理分开监听。`http3_gateway` 默认关闭。更换或删除目标会重启对应的 QUIC 监听，现有客户端需重连。重载时配置无效则保留原设置。

**本机 HTTP 这一跳没有 TLS。** 设置专用监听器，不要指向管理 API、注册服务或依赖客户端证书的内部入口。tauWAVE 会过滤 Hysteria 凭据和常见的客户端转发头，保留网站 Host 及应用认证信息。Host 只用于站点选择，网站仍须独立检查应用凭据。不要从回环地址推断原始访客或代理账号。若网站本身需要处理 `POST /auth`，应给它独立入口。

## 当前可用的最小授权示例

### 只让 east 获取商品目录

在 [tauEDGE 双向 TLS 示例](DISTRIBUTION.md#节点直连)基础上，保留双方证书与主机名校验。同一客户端 CA 可以签发多张证书。在源站额外安装 east 的公开叶证书作为公钥绑定，客户端私钥始终留在 east。将源站的 `[[inbound]]` 替换为下列专用入口。预先创建 `catalog-public`，其中只放允许 east 读取的文件。文件路径相对于配置文件。

```toml
[[inbound]]
tag = "east-catalog"
type = "reverse_proxy"
listen = "10.0.0.2:9443"
client_ca_file = "clients-ca.pem"

[inbound.tls]
certificate_path = "origin.pem"
key_path = "origin.key"

[[inbound.routes]]
path = "/catalog"
files = { root = "catalog-public", index = "" }

[[inbound.routes.readers]]
node = "east"
certificate_path = "peers/east.pem"
# 可选的过期时间，以 Unix 秒表示
expires_at = 1893456000
```

接收方先要求 PACE 验证客户端证书链，再用叶证书的公钥指纹（SPKI SHA-256）查找匹配路由中的授权。节点名来自本地授权记录，请求头和客户端自报的名称都无效。公钥相同的续签证书仍代表这个节点。轮换时可为同一节点临时配置新旧两个公钥，完成后删除旧记录并重载。同一监听器内不允许一个公钥绑定多个节点。

启用后该专用监听器的每条路由都要列出 1 到 256 名读者，不能有兜底目标。每次请求按匹配到的路由检查授权，只允许 GET 和 HEAD，禁止协议升级。相同 CA 下未获授权的节点收到 403。过期时间为可选项，省略时授权保留到显式移除。更新信任或读者后，旧连接的下一次请求需重新建立 TLS 连接。撤销全部读取权限应移除入口或该路由。**只删除所有 `readers` 字段会恢复 CA 组授权。**

east 使用单一的 `h2://origin.example:9443` 目标、显式 `upstream_ca_file` 以及配对的 `upstream_certificate_path` 和 `upstream_key_path`。在 east 请求 `/catalog/items.json` 应取得源站 `catalog-public/items.json`，请求 `/admin` 应返回 404。不要加兜底目标。回源客户端凭据限定为单个 HTTPS 或 h2 目标，示例中的节点双向认证只用于专用 TLS/TCP 监听器。

若源站只能主动拨出，可改用[独立 tauPORT 双站示例](DISTRIBUTION.md#一个源站两个边缘站点)，只启动 east 和 origin 所需的进程，删除客户端的 west 条目。为 east 单独指定令牌，确认回环地址指向只发布目录的源站。**对每次请求都要重新检查发布权限的内容，关闭共享缓存。** 公开文件的缓存可能在源站下线后继续命中，直到过期或淘汰。

### 只允许一个账号的两台设备互访

使用 `tauwave vnet serve`，按[跨节点示例](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md#跨节点互联)设置两个服务端。下表列出各自 `links[]` 中的关键值，链接密钥由这两个端点专用。设备使用不同的设备令牌。

| 服务端 | `peer` | `account` | `local_hosts` | `remote_hosts` | `directory` |
| --- | --- | --- | --- | --- | --- |
| west | east | alice | `[20]` | `[21]` | `true` |
| east | west | alice | `[21]` | `[20]` | `true` |

两侧都开启在线目录时，只有在授权集合中且当前在线的设备可达。断链后立即撤回，连续 7 秒没有收到目录快照也会停止使用相应路由。对端可以代表其获准的主机号发送数据，因此列表应只包含确需互访的固定设备。每侧填入多个主机号会放行两个集合之间的全部组合。这里授予的是 IP 层互访，仍需由应用或终端防火墙限制可访问的服务。只需一个 Web 服务时，可直接采用上一节的专用监听器。

### 允许上报，保留本地路由决策

按[控制后端配置](CONTROL.md)准备节点 ID、独立密钥和账本。在已启用的 `[backend]` 中选择最小范围。

| 目标 | 当前写法 | 实际影响 |
| --- | --- | --- |
| 仅上报 | `managed = []` | 发送注册、状态和用量，策略留在本地 |
| 只委托账号限制 | `managed = ["limits"]` | 后端可以替换或移除该节点的账号限制。用户表和路由留在本地 |
| 另行委托用户或路由 | 按需增加 `"users"` 或 `"routes"` | 用户表覆盖适用的代理入口，路由段可以在已有出站中重新选择路径。当前不能只委托某个账号或一条规则 |

完整策略必须与托管段集合一致，增量只能操作获准的段。委托路由前要检查所有可选出站，空路由表可能使用首个出站。需要限制代理目的地时，参考 [tauWAVE 服务端示例](https://github.com/tauCloud/tauWAVE/blob/v0.1.0-alpha.2/examples/server.toml)显式设置拒绝出口与允许规则。

只需要指标的采集器无需后端委托。可由受信任的本机采集进程持有[管理只读密钥](MANAGEMENT.md#启用与权限)，向外只提供必要的聚合指标。只读密钥本身还能查询账号、设备和会话标识。管理员写入建议启用 `require_operation_id = true`。管理接口使用本机明文 HTTP 和请求签名，不要通过网关或反向隧道公开该接口。

## 现有回归测试

在 Linux 或 macOS 上按[组件说明](COMPONENTS.md)分别构建服务。从 tauEDGE 仓库根目录运行下列测试，按实际构建位置调整 `bin`。脚本使用本机回环与临时凭据。

```sh
bin="$PWD/build-services/bin"
python3 -I -B scripts/e2e_peer_tls.py "$bin/tauedge"
python3 -I -B scripts/e2e_distribution.py "$bin/tauedge" --server "$bin/tauport-server" --client "$bin/tauport-client"
python3 -I -B scripts/e2e_directory.py "$bin/tauedge" --server "$bin/tauport-server" --client "$bin/tauport-client"
python3 -I -B scripts/e2e_signed_directory.py "$bin/tauedge" --server "$bin/tauport-server" --client "$bin/tauport-client"
python3 -I -B scripts/e2e_vnet_mesh.py "$bin/tauwave"
python3 -I -B scripts/e2e_management.py "$bin/tauwave"
python3 -I -B scripts/e2e_backend.py "$bin/tauwave"
```

这些脚本覆盖错误或缺失的客户端证书、换根后旧连接失效、离线公开缓存、tauPORT 目录授权与过期、显式切换源站、VNet 单跳和账号隔离、管理角色与策略同步。`e2e_signed_directory.py` 还会验证签名快照的授权绑定、过期、故障切换、对象与站点版本失效及主动撤回。

共享 QUIC 的[联调测试](../scripts/h3check/gateway_test.go)需要 Go 和支持 `http3_gateway` 的 tauWAVE。应核对网站请求、代理认证成功与失败、敏感请求头过滤、目标重载及回环限制。以下两个环境变量都必须设置，否则测试会跳过。

```sh
TAUEDGE_BIN="$bin/tauedge" TAUWAVE_BIN="$bin/tauwave" \
  go test -C scripts/h3check -mod=readonly -count=1 -v -run '^TestWaveSharedHTTP3$' .
```

## 新的节点分发模式

按 [节点分发配置](MESH.zh-CN.md) 单独运行 tauEDGE 分发进程。站点读取、健康查询、对象失效、配置交付和流转发分别授权。本机适配器用专用证书或 [Unix 套接字对端 UID](MESH.zh-CN.md#改用-unix-套接字)登记服务、续租和撤回。节点连接、路径选择和分发由 tauEDGE 完成。tauPORT 和 tauWAVE 保留原生认证。存量直连和签名快照仍可独立使用，迁移时必须移除直连后备地址。

站点的 HTTPS 读者使用公钥绑定。分发进程的配对另行固定叶证书，轮换时先登记新旧两张证书，迁移后再移除旧证书。二者不会自动互授。
