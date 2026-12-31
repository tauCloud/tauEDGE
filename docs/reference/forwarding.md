# TCP, UDP and TLS passthrough

[Reference](README.md) · [简体中文](forwarding.zh-CN.md) · [Try it locally](../tutorial/forwarding.md) · [HTTP and sites](web.md)

[Listeners](#listener-fields) · [Pools](#choosing-a-backend) · [TLS](#tls-passthrough) · [Routes](#route-selection) · [Outbounds](#proxy-traffic-and-outbounds) · [tauTIDE](#optional-tautide-clients) · [Connections](#connection-management) · [Errors](#errors)

A scanner sends a datagram to `127.0.0.1:51821`. Which application receives it? Three settings in [gateway.toml](../../examples/gateway.toml) explain the trip.

| Decision | Field | Result |
| --- | --- | --- |
| Where does the client send data? | `inbound.listen` | tauEDGE listens on UDP port 51821. |
| Which service should receive it? | `inbound.target` or `inbound.upstream` | The destination is `127.0.0.1:51820`. |
| Who delivers it? | `route.rules` → `route.final` | No explicit outbounds, so tauEDGE sends directly to its own loopback. |

If the route selects a tauTIDE client, its `outbound.server` receives the proxy connection. The peer then reaches `127.0.0.1:51820` **on the peer's machine**. Check this distinction before changing a port.

## Listener fields

Runnable loopback configuration from [gateway.toml](../../examples/gateway.toml). Start the [test application](../tutorial/forwarding.md) to see replies.

```toml
[node]
id = "edge-01"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"

[[inbound]]
tag = "vpn-forward"
type = "udp"
listen = "127.0.0.1:51821"
target = "127.0.0.1:51820"
```

| TOML key | Type and default | Validation and behavior |
| --- | --- | --- |
| `node.id` | Required string | Nonempty node identifier. |
| `node.services` | Array of strings | Use `["gateway"]`. Omitting it requires legacy `node.roles`, for example `["gateway"]`. |
| `inbound.tag` | Required string | Nonempty and unique among listeners. Rules refer to this tag. |
| `inbound.type` | Required string | `tcp` forwards a byte stream, `udp` preserves datagrams, `tls_passthrough` inspects a TCP ClientHello. See [`reverse_proxy`](web.md) for HTTP routing. |
| `inbound.listen` | Required string | Numeric `IPv4:port` or `[IPv6]:port`. Optional `/tcp` or `/udp` must agree with `type`. Port 0 asks the OS for a free port. |
| `inbound.dual_stack` | Boolean, inherits `node.dual_stack` (true) | A wildcard (`0.0.0.0` or `[::]`) accepts both families by default. Set false for one family. A specific IP stays specific. |
| `inbound.target` | String, unset | `host:port` or `[IPv6]:port`. TCP and UDP require exactly one of `target` and `upstream`. On TLS passthrough this is the fallback. |
| `inbound.upstream` | String, unset | Tag of an existing `[[upstream]]`. TCP and UDP only. |

Destination ports are 1–65535. Use a hostname or a concrete IP without a URL scheme or path. Validation catches obvious local loops such as listening on `0.0.0.0:8080` and forwarding to `127.0.0.1:8080`. It skips this check when proxy egress is configured and does not resolve DNS aliases. Check those paths yourself.

## Choosing a backend

Fragment for two interchangeable TCP servers. Replace the `web` listener above and keep the `[node]` section. [Full configuration](../../examples/gateway-pool.toml).

```toml
[[upstream]]
tag = "web"
targets = ["127.0.0.1:8080", "127.0.0.1:8081"]
strategy = "round_robin"
health_interval = "10s"

[[inbound]]
tag = "front"
type = "tcp"
listen = "127.0.0.1:18080"
upstream = "web"
```

| `[[upstream]]` key | Type and default | Meaning |
| --- | --- | --- |
| `tag` | Required string | Nonempty and unique among groups. Listeners referencing the same tag share its cursor and health state. |
| `targets` | Required string array | 1–256 destinations. Duplicate host and port pairs are rejected after lowercasing domain names and normalizing IPs, including IPv4-mapped IPv6. |
| `strategy` | String, `"round_robin"` | Rotate through eligible members. `"failover"` always starts with the first eligible member in declaration order. |
| `health_interval` | Duration string, off | Positive delay **after** a probe completes. Each referenced member gets a direct TCP connect and close, starting immediately. |
| `health_timeout` | Duration string, `"2s"` | Positive deadline per probe. |
| `failure_threshold` | Integer, 2 | Consecutive failures to mark down, minimum 1. |
| `recovery_threshold` | Integer, 1 | Consecutive successes to restore, minimum 1. |

Durations use integer units such as `"500ms"`, `"10s"`, `"1m30s"` or `"1h"`. The last three controls require `health_interval`. A probed pool cannot serve UDP. Configuring **any** proxy or VPN outbound disables the option to use direct probes, even on a different route.

Members start healthy. Only probes change that state, and a successful connect proves the port accepts TCP. It says nothing about the HTTP response or TLS certificate. Watch the `down` and `recovered` log entries. If no member is healthy, tauEDGE closes a new TCP connection.

**TCP retries.** Either strategy can try up to two additional healthy destinations on a refused or reset dial, host or network unreachable, or a timeout. Each attempt runs the routing rules again. A policy rejection ends the attempt. Once relay starts, tauEDGE never replays the stream to another backend.

**UDP selection.** A new client endpoint picks one target on its first packet. No per-packet retry occurs. With `failover` and no probes, UDP keeps picking the first member. Use `round_robin` to distribute different clients.

## TLS passthrough

Use `tls_passthrough` when two TLS services share a TCP port and each keeps its own private key. This fragment comes from [site-and-gateway.toml](../../examples/site-and-gateway.toml).

```toml
[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "127.0.0.1:18443"
routes = [
    { host = "localhost", target = "127.0.0.1:18444" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]
```

1. tauEDGE waits up to **5 seconds** for a ClientHello and looks up the visible server name (SNI) in `inbound.routes`, an array of tables. The client supplies the name. DNS resolution of the public name does not select the backend.
2. Each table needs `host` (exact DNS name string) and `target` (destination string). tauEDGE lowercases ASCII letters and removes one trailing dot. Labels must be 1–63 characters, with letters, digits and interior hyphens only. The full name may contain up to 253 characters. IP literals, ports, wildcards and duplicate names are invalid. Leave `path` at `"/"`.
3. A valid ClientHello with missing or unmatched SNI uses the optional top-level `inbound.target`. Without it tauEDGE closes the connection. Malformed hellos, invalid names and timeouts fail even with a fallback. Provide a fallback or at least one route.
4. Routing policy still applies. tauEDGE passes the selected target, the `tls` protocol and any SNI to the router, then replays the original records to the chosen backend. In the example, port 18444 terminates website TLS and port 18445 belongs to a separate tauWAVE service.

Omit `upstream`, `[inbound.tls]`, `handshake_timeout`, `sniff`, `sniff_timeout` and `sniff_override_destination` here. HTTP paths and headers remain encrypted. QUIC uses UDP and needs a separate listener. In the full example, UDP 18443 goes to tauWAVE on 18447, where HTTP/3 and Hysteria 2 are distinguished.

## Route selection

Fragment to append to the first example. The scanner still reaches port 51820. A connection on `web` now hits the default `block` outbound. Remove the fragment to restore both paths.

```toml
[[outbound]]
tag = "local"
type = "direct"

[[outbound]]
tag = "stop"
type = "block"

[route]
final = "stop"

[[route.rules]]
inbound = ["vpn-forward"]
network = ["udp"]
port = [51820]
outbound = "local"
```

The router tests `[[route.rules]]` in order. The first match wins. Here `port` sees the **destination** 51820. Match the listening side by `inbound` tag. Unmatched traffic uses `route.final` (string), defaulting to the first declared outbound. With no declarations the sole tag is `direct`. Adding explicit outbounds removes that implicit tag.

The runtime can classify `http`, `tls`, `quic` and `dns` in `protocol` rules. For other conditions, actions and named table lookups, see [Routing and DNS](routing.md#session-evaluation).

**What the router sees.** For `tcp` and `udp`, `inbound.sniff` (boolean) and `inbound.sniff_timeout` (duration) inherit `[route]` settings of the same name, defaulting to false and `"300ms"`. Enable sniffing to classify traffic when the extra wait is acceptable. Keep `sniff_override_destination` false. A detected domain or SNI takes priority for domain rules. IP rules still use the configured backend. For hostname backends, `route.resolve_strategy` defaults to `"never"`. To resolve for IP conditions, configure [DNS servers](routing.md#dns-client) and choose `"prefer_ipv4"`, `"prefer_ipv6"`, `"ipv4_only"` or `"ipv6_only"`.

## Proxy traffic and outbounds

| What already exists? | tauEDGE configuration | Who authenticates the proxy session? |
| --- | --- | --- |
| A client already speaks a proxy protocol | `tcp` to a TCP service such as AnyTLS or VLESS. `udp` to a UDP service such as Hysteria 2. Other protocols work if all required streams or datagrams reach the right endpoints. | The downstream service, for example tauWAVE. tauEDGE forwards opaque data. |
| Several services share a TLS port | `tls_passthrough` and exact visible SNI | The selected TLS backend. |
| A plain client needs tauEDGE to reach a service through a peer | `tcp` or `udp` plus a tauTIDE-enabled `[[outbound]]` selected by a route | tauEDGE acts as the proxy client with the configured credential. tauWAVE or another compatible peer checks it. |

A raw TCP forward to a SOCKS server carries its control connection. A separate UDP relay address negotiated by that protocol needs its own reachable path. tauEDGE has no native SOCKS or HTTP proxy outbound in either build. The gateway rejects `mixed`, `socks`, `http`, `anytls`, `vless`, `hysteria2` and VPN listeners as `inbound.type`. Configure proxy accounts and server credentials on tauWAVE.

### Built-in outbound types

Each `[[outbound]]` needs a nonempty unique string `tag` and a string `type`. Groups choose a way to reach the destination. Use `[[upstream]]` to choose the destination itself.

| `type` | Fields and behavior |
| --- | --- |
| `direct` | Connect locally. `bind_interface` (string) defaults to unbound. `"none"` keeps it unbound, `"auto"` follows the default interface, a name pins it. |
| `block` | Refuse the session. No server fields. |
| `wireguard`, `ipsec` | Bind sockets to an existing Linux WireGuard or XFRM link respectively. `bind_interface` is required, 1–15 bytes, excluding `"auto"` and `"none"`. Hostname destinations require configured DNS. The OS owns the tunnel. |
| `selector` | `outbounds` is a required array of member tags. `default` is a string naming the initial member, defaulting to the first. An unchanged selector retains its selection on reload. |
| `urltest` | Same `outbounds` array. `url` defaults to `"https://www.gstatic.com/generate_204"`. Use an HTTP(S) URL suitable for all paths. `interval` is a positive duration, default `"3m"`. `tolerance` is a nonnegative integer in milliseconds, default 50. |

Groups require at least one existing member, with no duplicates or dependency cycles. On first use `urltest` starts HTTP GET probes through its members. It uses the first member until it has results and keeps a measured choice until a competitor improves latency by more than `tolerance`. These probes measure outbound paths independently of backend health.

[URL test timing](../../gateway/runtime/edge/core/outbound/urltest.hpp) includes the connection, optional TLS and the HTTP response head. A probe has a 15-second deadline. Probes pause after 30 minutes of group inactivity. A failed session dial discards that member's result for future selections. The failed session itself gets the error.

Dialers (`direct`, VPN and tauTIDE clients) accept `connect_timeout`, a positive duration defaulting to `"10s"`. Direct and VPN outbounds also accept `routing_mark`, an optional nonzero 32-bit unsigned integer for Linux socket marking.

### Optional tauTIDE clients

Check `tauedge --features` for `anytls-outbound`, `vless-tls-outbound` or `hysteria2-outbound`. Prepare the [pinned component sources](../COMPONENTS.md#部署组合), then add `--tide=y` to the [Xmake configuration step](../tutorial/build.md). Each supports both TCP and UDP forwarding. The links below are complete loopback examples. A matching peer is required for traffic to pass.

| `type` and example | Required credential | Protocol-specific fields |
| --- | --- | --- |
| [`anytls`](../../examples/gateway-anytls.toml) | Nonempty `password` string | `idle_session_check_interval` and `idle_session_timeout` default to `"30s"` each. tauTIDE uses 30 seconds for values ≤5 seconds. `min_idle_session` is a nonnegative integer, default 0. These settings control reusable proxy sessions. |
| [`vless`](../../examples/gateway-vless.toml) | `uuid` string, canonical or 32 hex digits | `flow` defaults to the empty string, or use `"xtls-rprx-vision"`. UDP `packet_encoding` defaults to `"xudp"`, the only accepted value. |
| [`hysteria2`](../../examples/gateway-hysteria2.toml) | Nonempty `password` string | Fixed UDP endpoint. `congestion_control` is `"cubic"` (default) or `"bbr"`. `up_mbps` and `down_mbps` are nonnegative integers, default 0. `quic_connections` is 1–4, default 4 on an unmetered direct path. Nonzero bandwidth or a detour limits it to 1. |

- `server` (required string) names the **proxy peer**. Specify the port once, in `server` or as `server_port` (integer 1–65535). `detour` optionally names another outbound for reaching that peer. The path to a Hysteria 2 peer must carry UDP.
- `[outbound.tls]` verifies the peer. TLS is always on. `enabled = false` and `insecure = true` are rejected. `server_name` defaults to the server host. Use system trust or supply one of `certificate` (PEM string) and `certificate_path` (file path relative to the configuration). `alpn` takes a string array. Hysteria 2 negotiates `h3` automatically and rejects an ALPN override, `obfs`, `realm`, `server_ports` and `hop_interval`.
- `[outbound.tls.reality]` is optional for VLESS only. A configured table requires an explicit `outbound.tls.server_name` and a valid nonzero `public_key` string. `short_id` defaults to empty and accepts an even number of hexadecimal digits up to 16. Omit certificate and ALPN overrides. Remove the table to disable REALITY.

**When TCP and UDP share an outbound**

- [AnyTLS](../../gateway/runtime/edge/core/outbound/anytls.cpp) reuses idle TLS sessions across both traffic types. `idle_session_timeout` governs idle transports in the pool. An active UDP mapping has its own idle timer.
- [Hysteria 2](../../gateway/runtime/edge/core/outbound/hysteria2.cpp) reserves the first QUIC connection for active UDP mappings when several connections are available. New TCP streams choose a least-loaded remaining connection. Existing streams stay put. `quic_connections` applies per I/O context. On a constrained link start with 1 and compare using the [link benchmark](../benchmarks/gateway-m37.md).
- Hysteria 2 `congestion_control` only selects the algorithm used without a negotiated upload rate. A negotiated explicit bandwidth uses Brutal. A peer that answers `auto` keeps BBR.
- [VLESS](../../gateway/runtime/edge/core/outbound/vless.cpp) uses TLS 1.3 for Vision and REALITY. For a REALITY TCP dial, look for `reality_dial` and compare `phase` (`tcp`, `tls`, `request`, `ready`) with `result`. A `reset` locates the observed failure stage without identifying which side caused it.

**Example of a group.** In [gateway-vless.toml](../../examples/gateway-vless.toml) replace the final `[route]` section with this fragment to choose the proxy at startup and keep a local option. Verify that the destination means the same thing from both paths. In this loopback example `127.0.0.1` refers to the host doing the final dial.

```toml
[[outbound]]
tag = "local"
type = "direct"

[[outbound]]
tag = "delivery"
type = "selector"
outbounds = ["local", "peer"]
default = "peer"

[route]
final = "delivery"
```

## Connection management

These limits are compiled into the gateway. They are not TOML fields.

| Scope | Limit | At the limit |
| --- | --- | --- |
| Each `tcp` or `tls_passthrough` listener | 1,024 simultaneous connections | Close new arrivals. |
| Each relayed stream | 5 minutes with no bytes in either direction | Close the idle connection. After one side half-closes, the opposite direction gets up to 30 seconds. |
| Each `udp` listener | 1,024 active client endpoints, keyed by source address, port and scope | Drop datagrams from new endpoints. Leave existing mappings alone. |
| Each UDP mapping | 1 minute of inactivity in both directions | Release the mapping. The next packet chooses again. |
| Each UDP receive queue | 32 datagrams or 64 KiB | Drop excess packets. Before the first read, up to 32 mappings per listener can temporarily queue up to 64 datagrams or 96 KiB each. |

Changing only the target, pool, SNI routes or outbound policy in a successful [reload](config.md) affects new sessions. An open TCP stream or active UDP mapping keeps its backend. To test an immediate UDP switch, send from a new source port. Direct UDP pins the resolved backend address and port and filters replies from other endpoints.

For drops, compare `tauedge_udp_queue_drops_total` and `tauedge_udp_client_limit_drops_total` by `listener`. The first counts queue overflow, the second counts packets from new clients when full. `tauedge_udp_dropped_total` also includes other ingress drops.

## Errors

From the repository root, use the binary that will run the gateway. A successful check validates configuration without testing reachability.

```sh
tauedge --features
tauedge check -c examples/gateway.toml
tauedge check -c examples/gateway-pool.toml
```

| Message or symptom | Check |
| --- | --- |
| `set only one of target and upstream` | Remove the old `target` when switching to a pool. |
| `UDP forwarding cannot use an upstream with TCP probes` | Define a separate UDP group with all probe fields omitted. |
| `expected an exact DNS name for SNI` | Remove ports, wildcard labels and IP literals from `routes[].host`. |
| `unknown outbound "direct"` | Create a `direct` outbound with this tag or reference an existing tag. |
| `outbounds are unavailable in the gateway-only build` | Check the outbound type and the binary's features. |
| `gateway peer verification is required` | Remove `insecure = true`. Check the peer name and CA. |
| `connect failed` | Check the destination from the machine that performs the dial. Look for subsequent attempts when using a TCP pool. |

## Implementation and tests

- [Build profile and address parsing](../../gateway/runtime/edge/config/config.cpp) · [Forwarding checks](../../edge/config/gateway.cpp) · [Outbound fields](../../gateway/runtime/edge/config/routing.cpp)
- [Pool lifecycle](../../edge/node/gateway_upstreams.inc) · [Selection and probes](../../edge/services/gateway/upstream.cpp) · [TLS inspection](../../edge/services/gateway/tls_passthrough.cpp) · [UDP queues](../../edge/services/gateway/udp.cpp)
- [Routing](../../gateway/runtime/edge/route/router.cpp) · [Retry conditions](../../gateway/runtime/edge/core/relay.cpp) · [Relay limits](../../gateway/runtime/edge/core/relay.hpp) · [Outbound construction](../../gateway/runtime/edge/node/pipeline.cpp) · [Clients and groups](../../gateway/runtime/edge/core/outbound)
- [Failover and reload tests](../../edge/tests/gateway_tests.cpp) · [UDP capacity](../../edge/tests/gateway_capacity_tests.cpp) · [SNI fallback](../../edge/tests/tls_passthrough_tests.cpp) · [Gateway profile](../../edge/tests/gateway_profile_tests.cpp) · [tauTIDE and tauWAVE integration](../../scripts/e2e_gateway_tide.py)
