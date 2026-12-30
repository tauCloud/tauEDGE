# Session routing and DNS

[简体中文](routing.zh-CN.md) · [Reference](README.md) · [Docs](../README.md) · [Home](../../README.md)

A gateway makes two separate selections. An inbound chooses a destination, for example a file or `localhost:8080`. For a connection to a backend, the session router chooses an outbound that can reach it. A file served locally needs no outbound connection.

| Configuration | Matches | Result |
|---|---|---|
| `inbound.routes` | HTTP host and path, or TLS SNI | [Content or server](web.md) |
| `inbound.upstream` | Member availability and selection policy | [TCP or UDP target](forwarding.md) |
| `route.rules` | Session metadata | Outbound, rejection, DNS handling or another rule table |
| `dns.rules` | Queried domain and available inbound context | DNS server or refusal |

## A policy you can test

Both listeners in [policy.toml](../../examples/tutorial/policy.toml) forward TCP to `localhost:8080`. Only `orders` may use that service. Start the [sample API](../../examples/tutorial/origin.py) and gateway from the repository root in separate terminals. Stop the other labs first.

```sh
python3 -I -B examples/tutorial/origin.py orders
```

```sh
tauedge run -c examples/tutorial/policy.toml
```

In a third terminal, change only the port.

```sh
curl --noproxy '*' -fsS --max-time 4 http://127.0.0.1:18080/api/orders/1042
curl --noproxy '*' -fsS --max-time 4 http://127.0.0.1:18081/api/orders/1042
```

Port 18080 returns `packed`. Port 18081 closes without an HTTP response. Only one GET reaches Python. The second connection matches the first rule below, then finds no matching row in `warehouse`. Stop both services with Ctrl+C.

Excerpt from the example.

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

## Session evaluation

1. Start with the first rule that has no `table`. In each table the first match wins. A list accepts any item. Distinct conditions in a default rule must all match, with the domain predicates forming one group and `ip_cidr` / `ip_is_private` another. See [condition fields](forwarding.md).
2. A matching `lookup` transfers control to a named table. It cannot carry `outbound` or `action`. Unknown names, unreachable tables and cycles fail validation. A miss in the target table **rejects** the connection. It never resumes the caller.
3. A miss at the root uses `route.final`, defaulting to the first outbound. With no declarations the only implicit tag is `direct`. Set an explicit `block` fallback when unmatched sessions should be denied.
4. A terminal rule selects `action = "route"` (default, requires `outbound`), `reject` or `hijack-dns`. The last two take no outbound. DNS handling requires configured DNS servers. Ordinary HTTP origin requests need a route to a usable outbound.

### Host names and IP addresses

In the example `port` matches **8080**, the destination port. `inbound` identifies the client-facing listener. `route.resolve_strategy = "ipv4_only"` lets the IP condition test the address of `localhost`. Change it to `"never"` and the name alone will no longer satisfy the IP condition.

- `resolve_strategy` defaults to `never`. Other choices are `prefer_ipv4`, `prefer_ipv6`, `ipv4_only` and `ipv6_only`. They require DNS servers. An earlier rule can decide a session without a DNS query. Resolution for a match does not replace the configured destination.
- On a fixed target the published Host or SNI can select a domain rule. The IP rule tests the backend's address. A client cannot redirect a fixed target by changing the Host header. A pass-through connection exposes SNI, not the HTTP path.
- A lookup failure can leave the router with no IP match. Include a restrictive final policy instead of assuming the failed lookup denies the session.

## DNS client

`dns.final` names a DNS server. `route.final` names an outbound. Their tags belong to different sets. Example from the lab, with the default cache made explicit.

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

| Field | Type and behavior |
|---|---|
| `dns.servers[].tag` / `address` | Unique string tag and address string. Use `local` for the system resolver, a numeric address for UDP, or `udp://`, `tcp://`, `tls://`, `https://`, `h3://` or `quic://`. |
| `bootstrap` | String array of numeric addresses for a resolver named by domain. A numeric resolver must omit it. The current client cannot use `address_resolver` alone. |
| `detour` | Optional outbound tag for queries. Unsupported with `local` or `h3://`. |
| `dns.strategy` / server `strategy` | Same four address family choices as above, excluding `never`. A server may override the global default `prefer_ipv4`. |
| `dns.rules[]` | First matching rule. String arrays `inbound`, `domain`, `domain_suffix`, `domain_keyword`, `domain_regex` and optional boolean `invert`. `action = "route"` selects `server`. `reject` refuses the query. |
| `dns.final` | String tag. Defaults to the first DNS server. |
| `dns.cache` | TTL cache. `enabled` defaults to true, `size` to 4096 entries. Enabled capacity must be positive. |

Configuring this client does not change the host system's DNS settings.

[Router](../../gateway/runtime/edge/route/router.cpp) · [Tables](../../gateway/runtime/edge/core/detail/route_tables.hpp) · [Validation](../../gateway/runtime/edge/config/routing.cpp) · [DNS](../../gateway/runtime/edge/route/dns_client.cpp) · [Pipeline](../../gateway/runtime/edge/node/pipeline.cpp)
