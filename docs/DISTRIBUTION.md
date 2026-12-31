# 多节点站点分发

[文档目录](README.zh-CN.md) · [字段参考](reference/web.zh-CN.md)

**Multi-site delivery**　Use direct TLS when the edge can reach the origin. When only the origin can initiate a connection, use the [three-site example](../examples/distribution/) with two tauPORT servers and a single tauPORT client.

[Direct TLS](#节点直连) · [Three sites](#一个源站两个边缘站点) · [Local exercise](#在本机运行) · [Failover](#一个边缘节点接入主备源站) · [Directory](#节点目录与灰度切换) · [Signed updates](#签名目录与自动选源) · [Verification](#自动验证) · [Separate hosts](#分机部署)

## 节点直连

两台机器能直接建立 TCP 连接时，默认网关即可使用 PACE 的 TLS。将回源目标写成 `https://域名:端口` 或 `h2://域名:端口`，配置可信根并使用与证书匹配的主机名。仅写 `host:port` 的 HTTP 回源仍是明文。需要双向认证时，可按下面的方式分别配置。示例中的路径相对于各自的配置文件。

源站仅向持有专用客户端 CA 所签证书的节点开放站点。

```toml
[node]
id = "origin"
services = ["gateway"]
[[inbound]]
tag = "shared"
type = "reverse_proxy"
listen = "10.0.0.2:9443"
client_ca_file = "edge-clients-ca.pem"
files = { root = "www" }
[inbound.tls]
certificate_path = "origin.pem"
key_path = "origin.key"
```

边缘站点接受本机访问，使用独立的客户端证书回源。将 `origin.example` 换成源站证书上的名称，并确保它解析到源站。

```toml
[node]
id = "east"
services = ["gateway"]
[[inbound]]
tag = "catalog"
type = "reverse_proxy"
listen = "127.0.0.1:19100"
target = "h2://origin.example:9443"
upstream_ca_file = "origin-ca.pem"
upstream_certificate_path = "east.pem"
upstream_key_path = "east.key"
```

客户端 CA 定义信任组。需要按节点隔离时，可为各组设置独立监听器和专用 CA，或[在同一 CA 下为各条路由绑定节点公钥](NODE_ACCESS.md#只让-east-获取商品目录)。双向认证只用于 TCP 上的 TLS，不能在该监听器开启 HTTP/3 或 Alt-Svc。回源客户端身份只允许一个固定的加密目标，可以通过单条路由指定。信任根轮换后重载配置，原先的连接将无法继续访问。用 `python3 -I scripts/e2e_peer_tls.py /path/to/tauedge` 在回环验证。

## 一个源站，两个边缘站点

源站只能主动拨出时，可把 [tauPORT](https://github.com/tauCloud/tauPORT) 与默认的 tauEDGE 分开运行。[三节点示例](../examples/distribution/)有六个进程。每台机器上的两个进程通过回环地址交换 HTTP 请求。跨节点的两条反向连接由源站的同一个 `tauport-client` 主动建立。

| 节点 | tauEDGE | tauPORT |
| --- | --- | --- |
| east | [站点](../examples/distribution/east.toml)监听 19100，访问本机 19101 回源 | [服务端](../examples/distribution/east-server.toml)在 19101 接收请求，19102 接收 TLS 连接 |
| west | [站点](../examples/distribution/west.toml)监听 19200，访问本机 19201 回源 | [服务端](../examples/distribution/west-server.toml)在 19201 接收请求，19202 接收 TLS 连接 |
| origin | [源站](../examples/distribution/origin.toml)在 19000 发布 `/shared` | [客户端](../examples/distribution/origin-client.toml)连接两个服务端，并把请求送到本机 19000 |

访客在 east 请求 `/` 时直接读取 east 的本地文件。请求 `/shared/catalog.txt` 时，east 先按站点策略授权，再查询本地缓存。未命中时，请求从 19101 经过已认证的 east-catalog 隧道到达 origin 的 19000。源站只挂载 [shared 目录](../examples/distribution/shared/)。增加第三个站点时，为它分配新的服务标签和独立令牌，在源站的客户端配置中添加对应的 `[[tunnel]]`。

## 在本机运行

准备好 `tauedge`、`tauport-server` 和 `tauport-client`，将它们加入 PATH。可先运行 `tauedge --features` 确认输出为 `tauedge gateway`。示例只绑定 IPv4 回环地址，证书、私钥和令牌均已公开。请在隔离的测试机上操作。从仓库根目录分别在六个终端运行以下命令，每个终端一行。

```sh
tauport-server run -c examples/distribution/east-server.toml
tauport-server run -c examples/distribution/west-server.toml
tauedge run -c examples/distribution/east.toml
tauedge run -c examples/distribution/west.toml
tauedge run -c examples/distribution/origin.toml
tauport-client run -c examples/distribution/origin-client.toml
```

等源站连上后，在另一个终端检查两个站点。

```sh
for port in 19100 19200; do
    curl --noproxy '*' -fsS "http://127.0.0.1:$port/"
    curl --noproxy '*' -fsSi "http://127.0.0.1:$port/shared/catalog.txt"
    curl --noproxy '*' -fsSi "http://127.0.0.1:$port/shared/catalog.txt"
done
```

第二次获取共享文件时检查响应头中的 `Age`，同一秒内命中时可以为 0。示例源站返回 `Cache-Control: public, max-age=30`。每个边缘站点独立缓存，最长保留 20 秒，单个对象上限 256 KiB，路由预算 8 MiB。

停止 `tauport-client` 后立即重复请求。两个站点的首页仍可用，未过期的缓存可以继续命中。等缓存过期后再请求共享文件，回源失败会返回 502。重新启动客户端即可恢复。

## 一个边缘节点接入主备源站

给两个源站各自配置一个服务标签、一个独立令牌和一个回环端口。先直接请求两个回环端口确认内容正确，再把边缘节点的 `[[inbound.routes]]` 中的 `target` 指向主站端口。需要切换时，把它改为备站端口，运行 `tauedge check -c examples/distribution/east.toml`，确认通过后向对应的网关进程发送 SIGHUP，或使用[管理 API](MANAGEMENT.md)重载。恢复原来的目标并再次重载即可回滚。其他网关保持原策略。

**固定 `target` 需要显式更新路由。** 这条路径只依赖本机地址，切换时需修改配置。若要基于租约和健康自动切换，可按下文启用签名目录。端口可连接不代表能成功回源，建议用实际 HTTP 请求检查状态码和响应内容。

## 节点目录与灰度切换

可选的站点目录由 tauPORT 双方维护。例如，在 `east-server.toml` 的 `[[tunnel]]` 下追加下列字段。

```toml
directory = { peer="origin", account="team", site="catalog", lease_seconds=15 }
```

在 `origin-client.toml` 的 `east-catalog` 条目下添加配对的发布信息，注意放在下一个 `[[tunnel]]` 之前。

```toml
directory = { peer="east", account="team", site="catalog", lease_seconds=15, revision=1, site_version=1, objects=[{path="/shared/catalog.txt", version=1}] }
```

两端的 `peer` 分别指向对方 tauPORT 配置里的 `node.id`。服务标签、账号、站点及令牌也必须匹配。启用后，控制连接定期续租。断开、租约到期或明确撤回时，服务端停止给该发布者分配新请求。发布方每次修改快照都要递增 `revision`，并发送完整版本列表。撤回时设 `withdrawn=true`，恢复时再次递增版本并取消撤回。服务端在进程内保留版本记录，拒绝较旧或有冲突的快照。

**使用固定目标时，tauPORT 的目录版本不会自动使 tauEDGE 的缓存失效。** 需要灰度发布时，先让一个边缘节点切换回源目标，验证内容和[站点指标](MANAGEMENT.md#站点与源站指标)后再逐站切换。对同一地址上更新的公开文件，建议将内容版本写入文件名。每次都要检查发布权限的资源应关闭共享缓存。站点授权与 [VNet 设备授权](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md#按在线设备更新路由)分别管理。

## 签名目录与自动选源

tauEDGE Alpha 5 和 tauPORT Alpha 3 支持在同一台主机上交接站点状态。保留上文两端配对的 `directory`，在 east 的 tauPORT 服务端 `[[tunnel]]` 里增加两个字段。输出目录要预先建立，仅允许 tauPORT 写入。准备独立、随机的 32 至 128 字节单行密钥，禁止复用隧道令牌。密钥和快照都要放在站点目录外。

```toml
export_file = "run/east-catalog.state"
export_key_file = "keys/east-catalog.key"
```

将 east 网关的整条 `[[inbound.routes]]` 替换为下列配置。两个进程中的相对路径分别以配置文件所在目录为准，最终必须指向相同文件。快照由 tauPORT 创建，启动 tauEDGE 时可以还不存在。密钥必须已经可读。

```toml
[[inbound.routes]]
path = "/shared"
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }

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

- 每条路由可列出 1 至 16 个同账号、同站点的来源。更多来源分别配置独立的隧道标签、授权、回环端口、快照和密钥。快照中的 `node` 指 tauPORT 服务端，`peer` 指发布端。网关仅向本地配置的固定回环目标直连，禁止动态改写目的地。
- tauPORT 约每 200 毫秒采样，变化时更新，空闲时约每秒续签。tauEDGE 按需读取，每个监听器针对同一来源最多每 25 毫秒读一次。超过 2.5 秒、身份不符、签名错误、离线或没有空闲工作连接的来源退出选源。没有可用来源时返回 503，已发送的请求不会自动重试。
- 候选按 `priority` 从小到大排序，同优先级先选与 tauEDGE 的 `node.region` 匹配的来源，再比较负载、并发占用、带宽和延迟。连续三次回源失败开始短暂冷却。并发计数和观测延迟按监听器维护。多个独立网关之间没有全局配额。
- 每个请求先选源并检查路由授权，再查缓存。更新对象时同时递增 `revision` 和对象的 `version`，保留同站点版本下其他对象的记录。整站刷新时递增 `revision` 与 `site_version`。授权变化、重启、版本更新及过期均有独立处理，已失效版本不再命中。版本记录保存在进程内，尚未跨重启持久化。

至少验证一次源站断线、整站和单个对象更新、错误密钥、撤回及回滚。密钥持有者也能签名，需隔离进程权限并保护回环端口。详见[节点授权](NODE_ACCESS.md)。

## 自动验证

以下测试在 POSIX 环境中运行，使用临时回环端口和令牌。第一项验证双站认证、断源缓存、独立过期和恢复。第二项启动三个网关、三个 tauPORT 服务端和两个发布端，验证账号与站点隔离、租约到期、版本回退拒绝、手动切换和缓存隔离。第三项覆盖签名绑定、状态过期、健康切换、版本变更及撤回。

```sh
python3 -I -B scripts/e2e_distribution.py "$(command -v tauedge)" --server "$(command -v tauport-server)" --client "$(command -v tauport-client)"
python3 -I -B scripts/e2e_directory.py "$(command -v tauedge)" --server "$(command -v tauport-server)" --client "$(command -v tauport-client)"
python3 -I -B scripts/e2e_signed_directory.py "$(command -v tauedge)" --server "$(command -v tauport-server)" --client "$(command -v tauport-client)"
```

## 分机部署

- 只为边缘站点开放必要的访客端口，按[网站发布文档](WEB.zh-CN.md)启用 HTTPS。通过 DNS 或现有负载均衡器选择边缘站点。各节点不会自动发现其他站点。目录快照只发送给配置过的直接对端。需立即更新的静态资源可在文件名中加入内容版本。
- 为每个边缘节点部署自己的证书和私钥。源站的每条连接填写可达的数字 IP、对应证书的 `server_name` 和受信的 CA。源站验证边缘节点证书，边缘节点验证服务标签对应的令牌证明。每条链路单独生成并安全分发令牌，参见[反向隧道](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md#分机部署)。节点的 `id` 只用于标识，不能授予访问权限。
- 避免把管理 API、敏感目录或需要用户鉴权的业务放到共享监听器。已授权的边缘节点能访问对应的整个源站监听器。访客不需要隧道令牌，本机进程还可以直接访问回环端口。分离不同信任域的监听器和令牌，并隔离不受信任的本机进程。
- 撤销或轮换隧道令牌只改变回源权限。已发布的公开对象可能仍留在边缘或浏览器缓存中。对于必须按请求检查权限的数据，禁用共享缓存。
