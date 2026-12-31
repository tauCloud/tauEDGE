# 会话路由和 DNS

[English](routing.md) · [技术参考](README.zh-CN.md) · [文档目录](../README.zh-CN.md) · [项目首页](../../README.zh-CN.md)

入口先决定**去哪儿**，例如返回本地文件或访问 `localhost:8080`。需要连接后端时，会话路由再决定**从哪个出口去**。网关直接返回文件时，不会建立回源连接。

| 配置位置 | 匹配依据 | 选择结果 |
|---|---|---|
| `inbound.routes` | HTTP 主机与路径，或 TLS 的 SNI | [内容或目标服务](web.zh-CN.md) |
| `inbound.upstream` | 成员健康状态与选择策略 | [TCP 或 UDP 目标](forwarding.zh-CN.md) |
| `route.rules` | 会话信息 | 出站、拒绝、接管 DNS 或跳转到另一张表 |
| `dns.rules` | 查询的域名及可用的入口信息 | DNS 服务器或拒绝解析 |

## 可运行的对照

[policy.toml](../../examples/tutorial/policy.toml) 里的两个入口都把 TCP 流量送往 `localhost:8080`，但只允许 `orders` 使用这个服务。先停掉其他示例，在仓库根目录开两个终端，分别运行[示例 API](../../examples/tutorial/origin.py) 和网关。

```sh
python3 -I -B examples/tutorial/origin.py orders
```

```sh
tauedge run -c examples/tutorial/policy.toml
```

在第三个终端只换端口，比较结果。

```sh
curl --noproxy '*' -fsS --max-time 4 http://127.0.0.1:18080/api/orders/1042
curl --noproxy '*' -fsS --max-time 4 http://127.0.0.1:18081/api/orders/1042
```

18080 返回 `packed`，18081 在返回 HTTP 响应前关闭连接。Python 只记录一次 GET。第二条连接命中了下面的第一条规则，进入 `warehouse` 表之后却没有匹配项。验证完在两个终端按 Ctrl+C 停止。

以下是示例的路由片段。

```toml
[[route.rules]]
inbound = ["orders", "reports"]
lookup = "warehouse"

[[route.rules]]
table = "warehouse"
inbound = ["orders"]
network = ["tcp"]
ip_cidr = ["127.0.0.1/32"]
port = [8080]
outbound = "local"
```

## 会话规则怎样执行

1. 从没有 `table` 字段的主表开始，每张表都按声明顺序取首个匹配项。同一列表命中一个值即可，普通规则的不同条件要同时满足。各域名条件合为一组，`ip_cidr` 和 `ip_is_private` 合为另一组。参见[匹配字段](forwarding.zh-CN.md)。
2. 命中 `lookup` 后转到命名表。这条规则不能同时写 `outbound` 或 `action`。引用未知表、存在不可达表或循环都会导致校验失败。子表中没有规则匹配时**直接拒绝**，不会回到主表。
3. 主表未命中时使用 `route.final`，默认取第一个出站。没有显式声明出站时，只有隐式的 `direct`。若希望默认拒绝，应显式声明 `block` 出站并将其作为兜底。
4. 终止动作有 `route`（默认，需要 `outbound`）、`reject` 和 `hijack-dns`。后两者不能带出站名。接管 DNS 需要配置 DNS 服务器。普通 HTTP 回源需要选中可用的出站。

### 域名和 IP 分别取自哪里

示例中 `port` 匹配的是目标端口 **8080**。要区分客户端连到哪个入口，用 `inbound`。`route.resolve_strategy = "ipv4_only"` 让 IP 条件能检查 `localhost` 解析出的地址。改成 `"never"` 后，仅凭这个域名就无法满足 IP 条件。

- `resolve_strategy` 默认 `never`。其余可选值为 `prefer_ipv4`、`prefer_ipv6`、`ipv4_only`、`ipv6_only`，需要配置 DNS 服务器。前面的规则已经能决定去向时，可以跳过这次解析。为匹配规则查询 IP 不会改写配置的目标。
- 固定回源时，域名规则可以匹配访客给出的 Host 或 SNI，IP 规则检查的仍是实际后端地址。访客无法通过修改 Host 头改写固定目标。TLS 透传可见 SNI，看不到 HTTP 路径。
- 解析失败可能导致 IP 条件不匹配。若必须限制去向，要显式配置拒绝策略，不能假设解析失败会自动拒绝会话。

## DNS 客户端

`dns.final` 填 DNS 服务器标签，`route.final` 填出站标签，两者查找的对象不同。以下沿用实验的解析设置，并显式写出缓存默认值。

```toml
[dns]
strategy = "ipv4_only"
final = "os"

[[dns.servers]]
tag = "os"
address = "local"

[dns.cache]
enabled = true
size = 4096
```

| 字段 | 类型与行为 |
|---|---|
| `dns.servers[].tag` 和 `address` | 唯一字符串标签和地址字符串。`local` 表示系统解析器，裸 IP 表示 UDP，也可用 `udp://`、`tcp://`、`tls://`、`https://`、`h3://` 或 `quic://`。 |
| `bootstrap` | 若解析器地址用域名，填写其数字 IP 字符串数组。地址已经是 IP 时不能填。当前客户端不能单独依赖 `address_resolver`。 |
| `detour` | 可选出站标签，指定 DNS 请求经哪个出口。`local` 和 `h3://` 不支持。 |
| `dns.strategy` 和单个服务器的 `strategy` | 可使用上面四种地址族策略，不含 `never`。全局默认 `prefer_ipv4`，服务器可单独覆盖。 |
| `dns.rules[]` | 取首个匹配项。可用字符串数组 `inbound`、`domain`、`domain_suffix`、`domain_keyword`、`domain_regex` 和可选布尔值 `invert`。`action = "route"` 选择 `server`，`reject` 拒绝查询。 |
| `dns.final` | 字符串标签，默认取第一个 DNS 服务器。 |
| `dns.cache` | 按 TTL 缓存。`enabled` 默认 true，`size` 默认 4096 条。启用时容量必须为正。 |

设置这里的解析器不会修改操作系统的 DNS 设置。

[Router](../../gateway/runtime/edge/route/router.cpp) · [Tables](../../gateway/runtime/edge/core/detail/route_tables.hpp) · [Validation](../../gateway/runtime/edge/config/routing.cpp) · [DNS](../../gateway/runtime/edge/route/dns_client.cpp) · [Pipeline](../../gateway/runtime/edge/node/pipeline.cpp)
