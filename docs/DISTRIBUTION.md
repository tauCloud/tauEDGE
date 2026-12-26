# 一个源站，两个边缘站点

每个边缘节点都可以独立发布网站，同时从指定的源站分发公开内容。[示例](../examples/distribution/)用完整版 tauEDGE 的 Gateway 和原生反向隧道启动三个进程。源站主动连接两个边缘节点，无需公开自己的 HTTP 监听端口。

| 节点 | 面向访客的站点 | 节点间 TLS 端点 | 本机服务 |
| --- | --- | --- | --- |
| [east](../examples/distribution/east.toml) | 19100 | 监听 19102 | 19101 接入 east-catalog |
| [west](../examples/distribution/west.toml) | 19200 | 监听 19202 | 19201 接入 west-catalog |
| [origin](../examples/distribution/origin.toml) | 无 | 拨入 19102 和 19202 | 19000 仅发布 `/shared` |

访客在 east 请求 `/` 时直接读取 east 的本地文件。请求 `/shared/catalog.txt` 时，east 先执行路由授权，再检查该路由的缓存。未命中时，Gateway 将请求交给回环端口 19101，经已认证的 east-catalog 隧道送到 origin 的 19000。源站只挂载 [shared 目录](../examples/distribution/shared/)。两个边缘节点各自按需缓存，互不依赖。增加第三个节点时，给它单独的服务标签、凭据和站点配置，在源站增加对应的 `[[tunnel]]`。

## 在本机运行

示例只绑定 IPv4 回环地址，证书、私钥和令牌均已公开。请在隔离的测试机上操作。在仓库根目录的三个终端中分别启动下列进程。

```sh
tauedge run -c examples/distribution/east.toml
tauedge run -c examples/distribution/west.toml
tauedge run -c examples/distribution/origin.toml
```

在第四个终端中检查两个本地站点和共享文件。首次启动时，等源站连上后再请求共享文件。

```sh
for port in 19100 19200; do
    curl --noproxy '*' -fsS "http://127.0.0.1:$port/"
    curl --noproxy '*' -fsSi "http://127.0.0.1:$port/shared/catalog.txt"
    curl --noproxy '*' -fsSi "http://127.0.0.1:$port/shared/catalog.txt"
done
```

第二次获取共享文件时检查响应头中的 `Age`，同一秒内命中时可以为 0。示例源站返回 `Cache-Control: public, max-age=30`。边缘端把本地保存时间限制为 20 秒，单个对象上限 256 KiB，路由的缓存预算为 8 MiB。

停止 origin 后立即重复请求。两个节点的首页仍可用，未过期且未被淘汰的共享文件可继续命中。首次请求其他共享文件或等待缓存过期后再请求，示例中的回源会返回 502。重新启动 origin 即可恢复，无需重启 east 和 west。

也可在 POSIX 环境运行 `python3 -I scripts/e2e_distribution.py /path/to/tauedge`。测试使用临时端口与令牌，验证令牌不匹配、证书域名不匹配、断源后命中及源站重启后再次回源。它还会将临时 west 配置的保存时间缩短到 4 秒，检查两站独立过期、不同 Host 隔离，以及带查询参数、Cookie 或 Authorization 的请求不能复用已缓存的公开响应。

## 一个边缘节点接入主备源站

在同一个边缘节点配置两条原生 TCP 服务端隧道，分别命名为 `primary` 和 `secondary`。每条使用独立的回环交接端口和令牌，由对应源站按相同标签注册。把上面示例中的 `[[inbound.routes]]` 替换为以下配置。

```toml
[[inbound.routes]]
path = "/shared"
tunnels = ["primary", "secondary"]
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }
```

每次请求按列表顺序选择有已认证空闲工作连接的源站。主站断开或没有空闲连接时可以选用备站，主站恢复后优先使用主站。主备缓存相互隔离。两者都没有可用连接时返回 503，即使之前缓存过文件。需要断源后仍能提供缓存内容时，采用前面的固定 `target` 示例。

空闲连接只能表明隧道就绪，源站应用仍可能出错。选定来源后不会在其他节点重放请求。回环交接只允许本地直连出站。两站应提供一致的内容。运行上面的测试脚本还会检查主备切换、主站重新注册和配置校验。标签必须存在且不能重复，同一条路由不得同时配置 `target` 和 `tunnels`。

## 节点目录与灰度切换

目录按每条原生 TCP 隧道单独启用。把 east 示例中的 `target = "127.0.0.1:19101"` 改为 `tunnels = ["east-catalog"]`。在 east 的 `[[tunnel]]` 中加下列字段，原有 TLS、令牌和本地端口配置保留。可以在 `[node]` 里设置 `region = "east"`。

```toml
directory = { peer="origin", account="team", site="catalog", lease_seconds=15, priority=10, region="east", bandwidth_mbps=1000, max_inflight=64 }
```

在 origin 的 `east-catalog` 隧道中加入对应的发布配置。给 west 分发时也要配置对应的隧道和双方授权，并把源站该条隧道的 `peer` 换成 `west`。

```toml
directory = { peer="east", account="team", site="catalog", lease_seconds=15, revision=1, site_version=1, load_percent=0, objects=[{path="/shared/catalog.txt", version=1}] }
```

双方用 `tauedge-site/1` 认证，证明绑定两个节点的 `node.id`、账号、站点和隧道标签。启用目录后不与旧协议自动互通。每条路由最多列 16 个候选，必须全部使用相同目录模式。目录模式要求账号与站点也相同。站点授权不隐含 [VNet 设备授权](NETWORKS.md#按在线设备更新路由)，节点不能代其他节点发布。

- `lease_seconds` 范围 3 到 300 秒，默认 15。边缘端设置上限，源站指定租期并约每三分之一租期续租。断开控制连接、到期或发布 `withdrawn=true` 时撤回该来源并取消工作连接。没有就绪来源时返回 503，缓存也不能绕过撤权。
- 边缘端先排除未就绪、负载为 100%、达到并发上限或处于失败冷却期的来源。连续 3 次回源失败或 5xx 后暂停 1 秒，继续失败最长暂停 3 秒。按 `priority` 从小到大、是否匹配本地 `node.region`、综合开销依次比较，完全相同时取列表靠前者。开销考虑通告的 `load_percent`、本地在途占比、最近完整回源耗时的移动平均值和配置的 `bandwidth_mbps`。带宽是运维估计值，负载由发布方填写，均不自动测速。
- 边缘端默认优先级 100，范围 0 到 65535。带宽为 1 到 1000000 Mbps，默认 1000。`max_inflight` 是每个注册的回源并发上限，范围 1 到 4096，默认 64。新请求会先尝试其他可用来源，已发出的请求不会跨来源重试。并发回填时同一缓存键只允许一个写入者，其他请求仍可流式回源。
- 灰度发布可以先让一个边缘站点优先选用新来源，观察[管理指标](MANAGEMENT.md#站点与源站指标)后逐站推广。两条同优先级隧道分别配置不同区域时，重载其中一个边缘站点的 `node.region` 即可切换或回滚，其他站点保持原策略。DNS 或现有负载均衡器负责访客入口分配。

### 发布更新和失效

1. 先更新源站文件。修改该源站发往各边缘节点的完整快照，任何变更都要递增 `revision`。例如只更新目录文件时，改成 `revision=2`，将 `/shared/catalog.txt` 的 `version` 改成 2，保留 `site_version=1` 和其他路径的版本。切换整站时递增 `site_version`，可以同时清空 `objects`。版本号均从 1 开始。
2. 通过配置重载或重启发布进程送出新快照。重连时自动补发，重复的相同快照只续租。边缘端拒绝较低版本、同版本不同内容、站点版本回退及同一站点版本内遗漏或降低已发布的对象版本。撤回和恢复也要各自增加 `revision`。每个源站独立维护版本，多副本部署请同步更新各个发布者。
3. 路径按请求的规范化路径精确匹配，使用绝对路径，不带查询串和尾斜杠（根路径除外）。百分号编码保留原样，别名需要分别更新，或直接更新站点版本。每个快照最多 128 个路径，单条最多 1024 字节，合计不超过 16384 字节。
4. 旧缓存键立即不可用，占用空间在淘汰时释放。正在传输的旧响应不能写回新版本。版本记录保存在边缘进程内，连接重建和同一授权的凭据轮换保留记录。移除注册或重启边缘进程后需重新认证并以源站完整快照为准。撤销不可信源站时也应删除边缘端授权或轮换令牌。

在 POSIX 环境执行 `python3 -I -B scripts/e2e_directory.py /path/to/tauedge`，可在本机用两个源站和三个边缘进程验证身份、租约、并发回源、失效、灰度及网络分区恢复。

## 分机部署

- 只为边缘站点开放必要的访客端口，按[网站发布文档](WEB.md)启用 HTTPS。通过 DNS 或现有负载均衡器选择边缘站点。各节点不会自动发现其他站点。目录快照只发送给配置过的直接对端。需立即更新的静态资源可在文件名中加入内容版本。
- 为每个边缘节点部署自己的证书和私钥。源站的每条连接填写可达的数字 IP、对应证书的 `server_name` 和受信的 CA。源站验证边缘节点证书，边缘节点验证服务标签对应的令牌证明。每条链路单独生成并安全分发令牌，参见[反向隧道](TUNNEL.md#分机部署)。节点的 `id` 只用于标识，不能授予访问权限。
- 避免把管理 API、敏感目录或需要用户鉴权的业务放到共享监听器。已授权的边缘节点能访问对应的整个源站监听器。访客不需要隧道令牌，本机进程还可以直接访问回环端口。分离不同信任域的监听器和令牌，并隔离不受信任的本机进程。
- 撤销或轮换隧道令牌只改变回源权限。已发布的公开对象可能仍留在边缘或浏览器缓存中。对于必须按请求检查权限的数据，禁用共享缓存。
