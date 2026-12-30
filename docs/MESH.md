# EDGE 节点分发

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/mesh.zh-CN.md) / [Reference](reference/mesh.md)

**Service discovery**　Run `tauedge mesh serve` separately to advertise leases, share selected objects or route streams between authorized peers. For versioned gateway configuration, see [configuration centers](CLUSTER.md).

[PORT path](#一条-port-链路) · [Unix sockets](#本机-unix-套接字) · [Grants](#信任授权和撤销) · [Web and VNet](#站点出口与-vnet) · [Local delivery](#交付本机预先审核的配置) · [Tests](#验证)

只需给分节点分发网关配置时，使用[原生配置中心](CLUSTER.md)。下文的进程处理跨节点服务发现、授权和流量转发。

分发进程由默认 C++ 程序 `tauedge mesh` 提供，使用 PACE 的 TLS 1.3、TCP 和本机套接字。普通网关、配置中心、分发进程各自启动。本机交付只需安装所选的独立 PORT 或 WAVE 程序，无需 Python。

从旧部署迁移时，先停止所有旧分发进程和适配器。备份节点私有目录，在旧环境执行一次 `python3 -I scripts/migrate_mesh.py west`，把 west 目录的 SQLite 版本记录导出为 `mesh.state`。脚本保留历史版本，停止原有租约，拒绝覆盖已有状态。随后递增策略 `revision`，核对证书名称，在所有相关节点切换程序再重新登记租约。发现未迁移的 `mesh.sqlite3` 时服务拒绝启动。新建节点可直接启动。

```text
PORT client → EDGE west → mTLS → EDGE east → PORT server
WAVE link   → EDGE west → mTLS → EDGE east → WAVE VNet
Web gateway → EDGE west → mTLS → EDGE hub → mTLS → EDGE east → object
```

PORT 和 WAVE 各自管理配置、服务身份与设备。服务适配器用自己的 TLS 客户端证书或 [Unix 套接字上的系统身份](#本机-unix-套接字)向本机 EDGE 发布或申请租约，分发进程持有节点间凭据。PORT 与 WAVE 无需解析对端 EDGE 配置。由运维显式启动这些进程。不要在相应客户端配置能绕过 EDGE 的直连后备地址。

## 一条 PORT 链路

先为 east 和 west 准备相互信任的节点证书与私钥。节点同时作 TLS 服务端和客户端。每个本机适配器另用一张客户端证书。使用专门的 CA，按可信渠道核对叶证书的 SHA-256。文件名相对于各自 TOML。证书文件的第一张必须是叶证书。可用下列命令得到 64 位小写十六进制值。

```sh
openssl x509 -in east.pem -outform der | openssl dgst -sha256
```

每个节点独占一个私有目录，保留其中的 `mesh.state` 和 `mesh.lock`。以下示例的主机名和指纹占位符需要替换。分发监听器需允许本机适配器从 127.0.0.1 连接，跨机时同时放行指定对端。控制命令同时要求回环地址和登记过的本机服务证书。节点证书没有本机服务权限。

`east/mesh.toml` 在服务端登记 PORT 的 TLS 控制端口。

```toml
node = "east"
revision = 1
listen = "0.0.0.0"
port = 19443
ca = "ca.pem"
cert = "east.pem"
key = "east.key"

[[peer]]
id = "west"
host = "west.example.net"
server_name = "west.example.net"
port = 19443
pins = ["<west-cert-sha256>"]

[[service]]
id = "port-server"
pins = ["<server-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
target = 18443
```

`west/mesh.toml` 为客户端保留本机入口。

```toml
node = "west"
revision = 1
listen = "0.0.0.0"
port = 19443
ca = "ca.pem"
cert = "west.pem"
key = "west.key"

[[peer]]
id = "east"
host = "east.example.net"
server_name = "east.example.net"
port = 19443
pins = ["<east-cert-sha256>"]

[[service]]
id = "port-client"
pins = ["<client-adapter-cert-sha256>"]
tenant = "team"
kind = "port"
resource = "home"
bind = 28443
routes = ["home"]
```

两份文件末尾各自追加同一条授权。每个接收方独立限制动作和 UTC Unix 到期时间。

```toml
[[grant]]
id = "home"
tenant = "team"
kind = "port"
resource = "home"
path = ["west", "east"]
actions = ["monitor", "connect"]
expires = 1893456000
```

在 east 上将 PORT 服务端的 `endpoint` 设为 `127.0.0.1:18443`。在 west 上将 PORT 客户端的 `endpoint` 设为 `127.0.0.1:28443`。仍然使用 PORT 自己的证书校验、服务标签、令牌和本机业务地址。分发端口只承载已配对节点之间的连接。

为两端的适配器各建一份 `adapter.toml`。下面是 west 的示例。在 east 上换用 east 节点的指纹与服务端适配器的证书和私钥。

```toml
port = 19443
ca = "ca.pem"
server_name = "west.example.net"
cert = "client-adapter.pem"
key = "client-adapter.key"
pins = ["<west-cert-sha256>"]
```

先检查并启动两端分发进程，以下以 west 为例。然后分别启动原有 PORT 程序，使用各自的 TOML。

```sh
tauedge mesh check -c west/mesh.toml
tauedge mesh serve -c west/mesh.toml
```

POSIX 主机上用每个适配器跟踪所在机器的服务进程。服务进程的 PID 由本地服务管理器提供。建议让管理器把适配器和对应服务放在同一生命周期中，避免旧 PID 被复用。适配器每 10 秒续租，正常退出或被跟踪进程退出时撤销，异常退出后 30 秒内过期。控制接口也允许有独立健康检查的服务管理器在确认服务就绪后主动提交绝对截止时间，最长 300 秒。

```sh
tauedge mesh maintain -c west/adapter.toml --pid "$PORT_CLIENT_PID"
tauedge mesh status -c west/adapter.toml
tauedge mesh discover -c west/adapter.toml
tauedge mesh monitor -c west/adapter.toml --route home
```

`status` 查询本机租约和版本。手工管理时用 `publish --version N --until EPOCH`、`withdraw --version N`。同一版本只接受相同内容，不能用重复消息延长租约。不要同时使用手工和自动续租。`monitor --route home --since STAMP` 只返回该授权下的状态，未变更时返回 `unchanged` 和期限。`discover` 并发查询本实例获准监控的来源，返回当前在线的路由和期限。可带 `--since STAMP`，收到更新后用新列表替换旧列表，空列表表示全部下线。健康租约反映适配器的声明，业务可用性仍以实际连接结果为准。

## 本机 Unix 套接字

在 Linux、macOS 或 FreeBSD 上，可选用 PACE 1.4.1 的 `pace::local` 控制通道。本机服务使用系统 UID 作为身份。跨节点连接仍须配置双向 TLS。Windows 或同一个系统账号下需要不同服务身份时，使用前面的独立证书配置。

以 west 为例，在节点配置中添加下表，递增节点 `revision`，并将原有 `[[service]]` 中的 `pins` 替换成 `uid = 501`。把示例值改成适配器进程的实际 UID，不能同时保留 `pins`。一个 UID 只能对应一个服务，拥有该 UID 的所有本机进程均具有相同权限。其他服务仍可独立选用证书。

```toml
[local]
socket = "/var/run/tauedge/west.sock"
```

本机适配器的 TOML 改用以下两个字段。这里的 `server_uid` 指运行分发进程的账号。客户端在发送请求前检查服务端 UID，服务端使用内核返回的 UID 选择对应服务。两端共享原有的租约、版本、授权和审计规则。

```toml
socket = "/var/run/tauedge/west.sock"
server_uid = 501
```

预先建立由服务账号持有、权限为 0700 的私有目录。示例假定适配器和分发进程由同一专用账号运行。套接字默认仅属主可使用。若需不同账号访问，管理员还要单独授予目录遍历和套接字访问权限。保持路径短，预留未占用的名字。两端直接使用 PACE 本机套接字。旧的 `program` 字段只为兼容配置保留，程序不会执行它。退出时监听器清理自己创建的路径，已有文件不会被覆盖。身份不匹配、平台不支持或端点不可用时拒绝操作，不自动切换成 TCP。业务数据入口和节点间流量均不经过这个控制通道。

## 信任、授权和撤销

- TLS 使用专用 ALPN `tau-edge/1`。双方校验证书链后，还要匹配完整叶证书指纹。拨号端还会验证 DNS SAN。在 `[[peer]]` 和适配器配置中用 `server_name` 指定对端证书名，缺省为 `localhost`。握手成功不会自动授予资源访问权，未经授权的对端不能列出全站服务。相比站点 HTTPS 的 SPKI 读者，即使重签证书时沿用公钥，分发进程也需要更新指纹。
- 每个身份最多配置两个指纹，便于先加新证书、切换、再删旧证书。配置变化时递增节点 `revision`，检查后重启分发进程，已有连接随进程停止。该版本下需重新授权租约。删除节点或父授权时同步删除涉及该节点或父授权的子路径。独占锁和原子替换的 `mesh.state` 保存策略版本、租约序号、撤销和对象失效下限。保持目录固定，禁止复制旧数据库覆盖当前状态。
- 每一跳本地核对路径、方向、租户、资源、类型、操作及有效期。两端权限取交集。控制接口区分发布、撤回、监控、读、写、失效和转发。审计输出包含节点、角色对应的本机标识、资源、决策和策略版本，不记录证书、令牌、对象或 TOML 内容。
- `bind` 和 `target` 都只允许配置固定的 IPv4 回环端口。业务入口是透明 TCP 或对象 HTTP 接口，访问者不直接提交节点证书。把入口放在可信主机或隔离网络命名空间内，限制本机进程的访问。PORT、WAVE 自己的认证继续生效。站点入口只应交给有授权检查的网关。不要把管理接口或任意可选目标暴露为业务服务。

## 站点、出口与 VNet

| kind | 发布端 | 申请端 | 限制 |
| --- | --- | --- | --- |
| site | `file = "assets/catalog.bin"` 代替 target | 将 Web 网关的特定路由转到 `bind` 上的 HTTP GET / | 每个资源发布一个 1 B 至 1 MiB 的对象，支持 read、monitor、invalidate |
| port | PORT TLS 监听端口 | 本地 PORT 客户端连接 bind | 单跳 TCP，保留原生隧道鉴权和半关闭 |
| exit | WAVE 代理监听端口 | 让本机程序使用原有的 WAVE 登录方式访问 bind | 单跳 TCP，出口策略归 WAVE |
| vnet | 独立 WAVE VNet 监听端口 | 将 WAVE link 的拨号地址指向 bind，保留原服务端名称 | 单跳双向链路，同一账号内的设备授权仍由两端 WAVE 校验 |

VNet 的 grant 两端都要填写 `source_net = "10.77.1.0/24"` 与 `destination_net = "10.77.0.0/24"`，分别对应路径起点和终点的 WAVE 子网。同一租户不得向不同节点分配重叠网段。不同租户可使用相同地址。EDGE 核对登记的路由范围，无法读取服务内层 TLS 中的设备身份。WAVE 的账号、允许的设备和远程网段必须另行配置。每个资源只接入授权范围相符的本机服务。

同一服务可按优先级列出最多 8 条 `routes`。只在向客户端交付数据前切换来源，已开始的流不会自动重放。每条路由独立使用 TLS 连接。站点缓存在每个节点最多保存 32 个对象，按完整授权对应的本地路由隔离。命中时沿授权路径重新验证租约、版本和内容摘要。未变化时只传元数据。使用 `invalidate --version N` 更新单个对象的失效下限。源站不可达时必须换到独立获准的来源或返回 503。

只有站点 read 和 monitor 允许显式转授。以 `["west","hub","east"]` 为例，三个节点都要登记该完整路径和 `parent = "direct"`。hub 与 east 还需登记 ID 为 direct 的父授权 `["hub","east"]`。子授权只能缩小动作和期限，租户和资源必须相同。路径最多五个节点，不能重复。没有显式子授权时，两条单跳授权不会自动合并。

## 交付本机预先审核的配置

在发布端服务的 `[[service]]` 后添加本机映射，按[本机配置交付](COMPONENTS.md#本机配置交付)在该机准备清单、源文件和独立程序。

```toml
[service.delivery]
config = "edge.toml"
bin_dir = "/usr/local/bin"
directory = "/etc/tauport/west"
program = "port-server"
instance = "west"
```

两端在对应路径上显式加上 `write` 后，消费端适配器可以执行 `write --route home --version 7`。只有接收端本机清单正好登记版本 7 才能提交。远端不能指定路径、上传密钥或执行命令。`validated-and-staged` 表示独立程序已校验且文件已原子交付，运行中的服务仍需按自身机制重载和确认。未登记该映射时拒绝写入。

## 验证

联调脚本使用 Python 模拟 TLS 客户端，先检查当前解释器是否支持 TLS 1.3。输出应为 `True`。若为 `False`，请换用支持 TLS 1.3 的 Python 运行脚本。此项只影响联调客户端。

```sh
python3 -c 'import ssl; print(ssl.HAS_TLSv1_3)'
```

按[独立构建说明](COMPONENTS.md)准备程序后运行 `python3 -I -B scripts/e2e_mesh.py build-services/bin`。测试用临时 CA、三个独立的 EDGE 分发进程、PORT 客户端和服务端、WAVE 代理以及两个 VNet 实例。它不需要虚拟网卡或管理员权限。
