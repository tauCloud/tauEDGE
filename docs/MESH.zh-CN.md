# 用 mesh 连接两个节点上的服务

[English](MESH.md) · [文档目录](README.zh-CN.md) · [命令、字段与排错](reference/mesh.zh-CN.md)

本页介绍怎样让一个节点上的客户端访问另一个节点上的服务，以及怎样撤销访问、换证书和交付配置。字段约束、授权判定、租约时序和报错含义统一放在[技术参考](reference/mesh.zh-CN.md)。

[连接 tauPORT](#连接一条-tauport-链路) · [Unix 套接字](#改用-unix-套接字) · [站点、出口与 VNet](#发布站点出口与-vnet) · [撤销与变更](#撤销访问和变更策略) · [配置交付](#交付本机预先审核的配置) · [旧版迁移](#从旧版分发服务迁移)

`tauedge mesh serve` 在节点之间转发**业务流量**，由授权决定谁能走哪条路径，由租约表示服务当前可用。只想给分节点下发网关配置时，用[配置集群](CLUSTER.zh-CN.md)即可。源站地址固定且网关能直接访问时，也不需要 mesh。

```text
west                                                     east
PORT client → 127.0.0.1:28443 → EDGE ═══ mTLS ═══ EDGE → 127.0.0.1:18443 → PORT server
```

默认构建的 `tauedge` 已包含 mesh。mesh、网关和 tauPORT 或 tauWAVE 都是独立进程，各自管理配置和凭据。

## 连接一条 tauPORT 链路

下例让 `west` 上的 tauPORT 客户端经 mesh 连接 `east` 上的 tauPORT 服务端。

**1. 准备证书。** 使用专门的 CA，签发四张证书，每张单独用一把密钥。

| 证书 | 用途 | 要求 |
|---|---|---|
| `east.pem`、`west.pem` | 两个节点互相认证 | 支持服务端和客户端认证，DNS 名与 `server_name` 一致 |
| `server-adapter.pem`、`client-adapter.pem` | 本机服务向所在节点登记租约 | 支持客户端认证 |

在证书的来源机器上计算每张叶证书的指纹，通过可信渠道交给对方，填入下面的占位符。

```sh
openssl x509 -in east.pem -outform der | openssl dgst -sha256
```

**2. 在 `east` 写 `east/mesh.toml`。** 每个节点独占一个私有目录。`target` 是 tauPORT 服务端的本机端口。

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

**3. 在 `west` 写 `west/mesh.toml`。** `bind` 是留给 tauPORT 客户端的本机入口，`routes` 填授权 ID。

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

**4. 在两份文件末尾追加同一条授权。** `path` 从消费端写到发布端，`expires` 是 Unix 秒。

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

**5. 在两端各写一份 `adapter.toml`。** 下面是 `west` 的示例。`east` 换用自己的 `server_name`、节点指纹和 `server-adapter` 证书。

```toml
port = 19443
ca = "ca.pem"
server_name = "west.example.net"
cert = "client-adapter.pem"
key = "client-adapter.key"
pins = ["<west-cert-sha256>"]
```

**6. 在两端启动节点。** 防火墙只放行指定对端访问 19443，同时保留本机适配器从 `127.0.0.1` 的连接。以 `west` 为例。

```sh
tauedge mesh check -c west/mesh.toml
tauedge mesh serve -c west/mesh.toml
```

**7. 启动 tauPORT。** `east` 上 tauPORT 服务端的 `endpoint` 设为 `127.0.0.1:18443`，`west` 上 tauPORT 客户端的 `endpoint` 设为 `127.0.0.1:28443`。tauPORT 自己的证书校验和令牌照常使用。不要给客户端配置绕过 mesh 的直连后备地址。

**8. 在两端登记租约。** 让服务管理器提供 tauPORT 进程的 PID，并把适配器和 tauPORT 放在同一生命周期里。tauPORT 退出时，适配器会撤回租约。

```sh
tauedge mesh maintain -c west/adapter.toml --pid "$PORT_CLIENT_PID"
```

服务管理器自带健康检查时，可以在确认服务就绪后改用手工租约，每次最长 300 秒。续期和撤回都要递增版本。同一服务不要同时用两种方式。

```sh
tauedge mesh publish -c west/adapter.toml --version 1 --until "$(( $(date +%s) + 120 ))"
```

**9. 从 `west` 检查。** `active` 应为 `true`，`discover` 应列出 `home`。

```sh
tauedge mesh status -c west/adapter.toml
tauedge mesh discover -c west/adapter.toml
tauedge mesh monitor -c west/adapter.toml --route home
```

最后从 tauPORT 客户端发起一次真实连接。租约有效只说明适配器这样声明过，不能证明 18443 上的服务正常。结果为空或连不通时，查[排错表](reference/mesh.zh-CN.md#恢复与排错)。

## 改用 Unix 套接字

在 Linux、macOS 或 FreeBSD 上，本机适配器可以用系统账号代替证书。节点之间仍使用双向 TLS。同一账号下需要区分多个服务，或运行在 Windows 上时，继续使用证书。

1. 建立由服务账号持有、权限为 0700 的目录。套接字路径要短，且未被占用。
2. 在节点配置中加入 `[local]`，把该服务的 `pins` 换成 `uid = 501`，填适配器进程的实际 UID。递增 `revision` 并重启节点。

   ```toml
   [local]
   socket = "/var/run/tauedge/west.sock"
   ```

3. 把适配器配置换成以下两行。`server_uid` 是运行 mesh 节点的账号。

   ```toml
   socket = "/var/run/tauedge/west.sock"
   server_uid = 501
   ```

拥有该 UID 的所有本机进程都会得到相同权限。身份不匹配或平台不支持时请求直接失败，不会改走 TCP。

## 发布站点、出口与 VNet

步骤与 tauPORT 相同，只需更换 `kind`、发布端目标和授权动作。

| `kind` | 发布端 | 消费端怎么用 |
|---|---|---|
| `site` | `file = "assets/catalog.bin"`，一个不超过 1 MiB 的文件 | 对 `bind` 发送 HTTP `GET /` |
| `exit` | `target` 填 tauWAVE 代理端口 | 程序用原有的 tauWAVE 登录方式连接 `bind` |
| `vnet` | `target` 填 tauWAVE VNet 端口 | tauWAVE link 的拨号地址改为 `bind`，保留原服务端名称 |

**把站点对象接到网关。** 站点入口只接受 `GET /`，而网关会原样转发路径。因此给对象单独分配一个域名，不要用 `/catalog` 这样的路径前缀。假设消费端设置了 `bind = 28080`，在网关监听器中添加以下路由。授权动作填 `["read", "monitor"]`。

```toml
[[inbound.routes]]
host = "catalog.example.org"
target = "127.0.0.1:28080"
```

**经中间节点读取站点。** 只有 `site` 的 `read` 和 `monitor` 可以多跳。以 `["west", "hub", "east"]` 为例，先在 `hub` 和 `east` 登记父授权 `["hub", "east"]`，再在三个节点都登记完整路径，并用 `parent` 指向父授权。两条单跳授权不会自动合并。

**VNet 还要写明网段。** 两端的授权都填写 `source_net = "10.77.1.0/24"` 和 `destination_net = "10.77.0.0/24"`，依次对应路径起点和终点的 tauWAVE 子网。tauEDGE 只核对声明的范围，账号、设备和远程网段仍要在 tauWAVE 中授权。

**配置备用来源。** 消费端的 `routes` 可按优先级列出多条授权。网关只在交付数据前切换来源，已开始的流不会重放。

能访问 `bind` 的本机进程都可以使用消费端的权限。把这些端口放在可信主机或隔离的网络环境中，不要用 mesh 发布管理接口。

## 撤销访问和变更策略

**暂时下线一个服务。** 停止 `maintain`，或对手工租约执行 `withdraw`，版本号要比 `status` 显示的更高。现有连接随即关闭。

```sh
tauedge mesh withdraw -c east/adapter.toml --version 2
```

**撤销授权。** 从任一端的 `mesh.toml` 删除 `[[grant]]`，或缩短 `expires`。若它是父授权，一并删除依赖它的子授权。递增 `revision`，执行 `mesh check` 后重启节点。

**更换证书。** 每个身份最多登记两个指纹。

1. 在核验这张证书的一方加入新指纹，保留旧指纹。
2. 切换持有方的证书和私钥。
3. 确认连接正常后移除旧指纹。

即使沿用原来的密钥，重签证书后指纹也会变化。以上每次修改节点策略都要递增 `revision` 并重启。重启会断开现有连接，并使旧租约失效，需要重新登记。保留节点目录里的 `mesh.state`，不要用旧备份覆盖它。

**更新站点对象。** 替换文件后，在发布端推进对象版本，让消费端重新核验。

```sh
tauedge mesh invalidate -c east/adapter.toml --version 1
```

## 交付本机预先审核的配置

消费端可以请求发布端启用一份**已经放在发布端本机**的 tauPORT 或 tauWAVE 配置，自己只能选择版本号，不能指定路径、上传内容或执行命令。

1. 在发布端按[本机配置交付](COMPONENTS.md#本机配置交付)准备清单、源文件和独立程序。
2. 在发布端对应的 `[[service]]` 后紧接着添加映射。

   ```toml
   [service.delivery]
   config = "edge.toml"
   bin_dir = "/usr/local/bin"
   directory = "/etc/tauport/west"
   program = "port-server"
   instance = "west"
   ```

3. 在两端的授权 `actions` 中加入 `"write"`，递增 `revision` 并重启节点。
4. 从消费端请求版本 7。它必须与发布端清单登记的版本一致。

   ```sh
   tauedge mesh write -c west/adapter.toml --route home --version 7
   ```

`validated-and-staged` 表示文件已经校验并就位。运行中的服务仍需自行重载并确认。

## 从旧版分发服务迁移

旧的 Python 分发服务使用 `mesh.sqlite3`，新节点发现未迁移的旧数据库时会拒绝启动。新建节点可跳过本节。

1. 停止所有旧分发进程和适配器，备份节点私有目录。
2. 对每个节点目录执行一次导出。脚本保留版本记录，停止原有租约，不会覆盖已有状态。

   ```sh
   python3 -I scripts/migrate_mesh.py west
   ```

3. 递增策略 `revision`，核对证书名称。
4. 在所有相关节点切换程序，再重新登记租约。
