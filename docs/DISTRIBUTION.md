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

## 分机部署

- 只为边缘站点开放必要的访客端口，按[网站发布文档](WEB.md)启用 HTTPS。通过 DNS 或现有负载均衡器选择边缘站点。各节点不会自动发现其他站点，也不会广播缓存失效通知。需立即更新的静态资源可在文件名中加入内容版本。
- 为每个边缘节点部署自己的证书和私钥。源站的每条连接填写可达的数字 IP、对应证书的 `server_name` 和受信的 CA。源站验证边缘节点证书，边缘节点验证服务标签对应的令牌证明。每条链路单独生成并安全分发令牌，参见[反向隧道](TUNNEL.md#分机部署)。节点的 `id` 只用于标识，不能授予访问权限。
- 避免把管理 API、敏感目录或需要用户鉴权的业务放到共享监听器。已授权的边缘节点能访问对应的整个源站监听器。访客不需要隧道令牌，本机进程还可以直接访问回环端口。分离不同信任域的监听器和令牌，并隔离不受信任的本机进程。
- 撤销或轮换隧道令牌只改变回源权限。已发布的公开对象可能仍留在边缘或浏览器缓存中。对于必须按请求检查权限的数据，禁用共享缓存。
