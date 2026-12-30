# 设备注册和专属订阅

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**Device enrollment**　Use `tauwave enroll` for invitations and subscriptions. The VPN node consumes exported public keys. Keep enrollment state and invitations outside the public web root.

[User steps](#用户怎么用) · [Administration](#管理员准备) · [Publishing](#发布入口) · [State](#状态保护和边界)

由 `tauwave enroll` 管理账号邀请、设备注册和订阅。注册服务使用独立的 JSON 设置和状态文件，VPN 节点通过 `tauwave run` 加载导出的设备公钥表。需要 HTTPS 时，可在注册服务所在主机另启 `tauedge` 做反向代理。三个进程职责不同，网关无需读取注册库、设备私钥或邀请令牌文件。

从旧版合并部署迁移时，先备份设置、模板、状态库与已部署的公钥表，保留原有的路径关系和网络顺序。使用 `tauwave enroll list settings.json` 核对设备清单。下文的 `init` 只用于首次创建注册库。

## 用户怎么用

同一个账号的电脑和手机各自打开一次该账号的注册链接，点“注册这台设备”。预览链接不会消耗名额。将返回的专属订阅地址复制到支持 WireGuard endpoint 的 sing-box 客户端，新增远程配置并启用自动更新。首次启用 TUN 时需要系统授权。不需要再安装 WireGuard。每台设备只注册一次，不要把一份订阅复制给多台设备。

| 账号 | 设备 | east | west |
| --- | --- | --- | --- |
| alice | device-11 | 10.77.1.11 | 10.77.2.11 |
| alice | device-12 | 10.77.1.12 | 10.77.2.12 |
| bob | device-11 | 10.77.1.11 | 10.77.2.11 |

同账号两台设备可以在两张网上双向转发。不同账号可以使用相同的地址。VPN 节点按已认证公钥绑定的账号和设备查找目的端，默认只转发到同账号直连地址。为避免意外暴露仅供本机使用的服务，生成的 sing-box 配置默认拒绝来自虚拟网的入站连接。这里提供 IP 单播，不提供二层广播、设备发现或系统远程桌面服务。

### 只分配一个接入地址

需要从服务端选择多张内网时，使用 [single.json](../examples/enrollment/single.json) 和[单入口部署说明](NETWORKS.md)。每台设备只获得一个接入地址。原双网设置仍然可用。已有注册库不能直接把两个网络改成一个。

## 管理员准备

1. 在每个 VPN 节点用 `tauwave generate wireguard-keypair` 独立生成密钥，按 [WireGuard 密钥准备](WIREGUARD.md#准备密钥) 分别保存私钥和公钥。只把公钥交给注册服务。每个 VNet 对应一个 WAVE WireGuard 响应端。
2. 在仓库外创建仅服务账号可读的目录。将 [settings.json](../examples/enrollment/settings.json) 和 [profile.json](../examples/enrollment/profile.json) 复制进去。示例域名、地址、公钥和代理凭据都必须替换。路径相对设置文件解析。
3. 将 `public_url` 设为独立的 HTTPS 源地址，不带路径或末尾斜线。将每个网络的 `server`、`server_port` 和 `public_key` 设为该节点的公网地址、UDP 端口和公钥。首次部署建议使用数字 IP。每个网络使用不同的 RFC 1918 IPv4 /24，避开客户端已有路由和 TUN 地址段。可配置 1 到 8 个网络。
4. 为每个账号指定自己的 sing-box JSON 模板路径。示例五个账号为演示共用一个模板，生产环境按账号拆分代理凭据。模板需包含非空的 `outbounds`，可以保留原来的三台代理、选择器、DNS 和路由。订阅不改变现有代理服务器的认证方式。不要把服务器端配置、管理员密钥或其他账号的凭据放进客户端模板。
5. 设置每个账号的 `capacity`。每个账号从 .11 开始分配，最多 244 个名额，各账号合计最多 256。账号 ID 和网络标签限 1 到 64 个字母、数字、下划线或连字符。

### 让设备访问彼此的服务

在指定账号上配置可共享的 TCP 端口，例如 `{"id":"alice","capacity":8,"profile":"alice.json","share_tcp_ports":[8080]}`。同账号设备就能经两张网访问各自的 127.0.0.1:8080。手机可以访问电脑的 `http://10.77.1.11:8080` 或 `http://10.77.2.11:8080`。仅允许信任该账号所有设备的服务，避免开放无认证的本机管理端口。列表最多 64 项，省略或留空时不开放服务。变更后重启注册服务并刷新客户端订阅，已下载的旧配置不会自动失效。请勿把设备端规则作为账号隔离的依据，跨账号隔离由 VPN 节点执行。

### 初始化

在设置文件所在目录执行以下命令。先将 `tauwave` 放入 PATH。

```sh
umask 077
tauwave enroll init settings.json
tauwave enroll peers settings.json east > east.peers
tauwave enroll peers settings.json west > west.peers
```

初始化为每个设备名额、每个网络分别生成随机密钥对。两个导出文件只包含账号、设备、地址和公钥。将它们分别交给对应的 VPN 节点。将对应片段放在该节点现有的 `[wireguard]` 之后，与它放在**同一个 TOML 文件**。不要把同一组名额重复追加。新建独立 VPN 节点可以使用以下开头。

```toml
[node]
id = "east"
services = ["vpn", "vnet"]

[wireguard]
listen = "0.0.0.0:51820/udp"
private_key_file = "keys/server"
mtu = 1400
# 在此处放入 east.peers 内容
```

保留其他静态设备时检查总数、设备 ID 和地址冲突。若已有 `[vnet]`，其地址池应容纳相应网络。执行 `tauwave check -c node.toml --addresses` 核对分配，再用 `tauwave run -c node.toml` 启动节点。首次增加设备名额会改变拓扑，已在运行的节点需要重启。日常注册只分配预留名额，无需重启或再次分发公钥表。

## 发布入口

```sh
tauwave enroll links settings.json
tauwave enroll serve settings.json
```

`links` 输出每账号一个保密 URL，只把对应的链接交给本人。`serve` 仅监听 127.0.0.1 和设置中的 TCP 端口。在同机另一个终端切换到 EDGE 仓库根目录，用 `tauedge run -c examples/enrollment/gateway.toml` 启动 [HTTPS 入口](../examples/enrollment/gateway.toml)。示例只监听回环地址，并使用公开测试证书。公网部署应更换为域名匹配、客户端信任的证书链和私钥，调整监听地址，确认反代目标端口和注册服务一致。只发布注册服务，不要公开本机管理 API。禁用访问路径、请求体和响应体日志以及上游缓存。

- `GET /join/<邀请令牌>` 显示表单。`POST` 提交表单中的 `claim`，同一次提交重试只返回原设备。再次打开注册链接会生成新的表单。名额用完返回 HTTP 409。指定 `Accept: application/json` 可获得 `device_id` 和 `subscription`。
- `GET /sub/<设备令牌>` 获取当前客户端 JSON。每次读取最新模板，把私网路由放在既有规则前，添加 `tau-vnet-<标签>` 用户态端点。缺少 `inbounds` 时补一个 TUN，默认使用 172.31.255.1/30 并启用自动路由。自带入站的模板请自行配置 TUN。更换代理时原子替换模板即可，设备地址与密钥保持不变。设置文件中的服务端地址或公钥变更需重启注册服务。
- `tauwave enroll list settings.json` 只列出已分配的设备及地址。注册表记录订阅分配，不跟踪实时在线状态。
- `tauwave enroll rotate settings.json alice` 轮换该账号的邀请码，现有设备仍可刷新。用 `links` 获取新链接。
- `tauwave enroll revoke settings.json alice device-11` 作废订阅和原邀请链接，并为该名额生成全新的密钥。**必须再次导出各网的公钥表，替换节点上的原片段并热重载**。确认每个节点日志中的 `WireGuard keys rotated`，旧密钥才会失效。若代理凭据已泄露，还需在相应代理服务中独立轮换。注册服务不会远程修改服务器。

## 状态保护和边界

邀请链接持有者可以使用该账号剩余名额。订阅链接持有者可以读取该设备的私钥及代理凭据。该版本由服务器保管设备密钥，未实现硬件绑定。状态文件含全部私钥和访问令牌，务必限制目录权限、加密备份，并避免写入版本库或日志。POSIX 文件权限应为 0600，Windows 使用专用目录 ACL。服务用独占锁和原子替换保存注册结果，校验失败时拒绝下发。不要直接修改状态文件或恢复已撤销凭据的旧备份。变更账号清单、容量、网络顺序、标签或子网需要单独迁移，服务会拒绝不匹配的旧状态。

[集成测试](../scripts/wireguard-interop/enrollment_test.go) 使用两台回环 VPN 节点、三个 wireguard-go 设备和内存 TUN，验证双网双向通信、重叠地址的账号隔离、订阅更新、重启和撤销。指定 `SING_BOX_BIN` 时还会运行 `sing-box check`，用两个真实 sing-box 进程经回环 SOCKS 入站替代系统 TUN，验证双网双向 HTTP 和未授权端口拦截。测试不修改主机路由。
