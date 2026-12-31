# Archived combined runtime notes / 历史合并版运行时

> **Historical only.** This page describes earlier combined builds and obsolete limits. For the current executable use the [gateway reference](../docs/reference/README.md) and [source map](README.md).
>
> **仅供查阅旧代码。** 本页记录早期合并构建，部分能力和限制已变化。当前版本请使用[网关技术参考](../docs/reference/README.zh-CN.md)与[源码导读](README.zh-CN.md)。

The CLI, SDK and tests share `tau_runtime` from [tauWAVE](https://github.com/tauCloud/tauWAVE/tree/main/runtime).
Module names below follow the stable `<edge/...>` include paths. The gateway, its configuration and
its lifecycle adapters live in this repository. [tauPORT](https://github.com/tauCloud/tauPORT)
provides the optional tunnel service. See [build profiles](../docs/COMPONENTS.md).

## Modules

| Module | Contents |
|---|---|
| `core` | The contracts every inbound and outbound shares (`session.hpp`, `stream.hpp`, `datagram.hpp`, `outbound.hpp`, `inbound.hpp`), logging, `relay_handler`, DNS hijacking (`dns_hijack.hpp`, with `resolver_query_handler`), the `resolver` interface the DNS client of `route` implements (`resolver.hpp`), a DNS message codec (`dns_message.hpp`), replaying wrappers for sniffed sessions (`prefixed_stream.hpp`), and the TUN inbound engine (`tun/`: `tau_tun`'s stack driven by PACE). |
| `core/inbound` | Local proxy inbounds (sing-box's): `socks` (SOCKS5 with UDP ASSOCIATE, SOCKS4/4a), `http` (CONNECT and forward proxying), `mixed` (both on one port), sharing `proxy_inbound` (users and handshake timeout) on `tcp_inbound` (listener and connection limit). The protocol servers of `tau_proxy`: `anytls`, `vless` (TCP, TLS or REALITY, Vision, fallback) on `proxy_inbound`, and `hysteria2` on a QUIC listener, turning `tau::proxy::server_handler` calls into sessions through `detail::proxy_bridge`. |
| `core/outbound` | `direct` (happy eyeballs, egress binding, an optional resolver), `block`, `socks` and `http` (optionally over TLS) through a detour outbound, the protocol clients `anytls`, `vless` (plain or TLS) and `hysteria2` (its own UDP socket with port hopping, or QUIC through a detour), the groups `selector` and `urltest`, and `outbound_registry` with `build_order()` (dependency order, cycle detection). |
| `config` | `tauedge.toml` read and written with glaze, `validate()`, which reports every problem with its TOML path, conf.d drop-ins, `diff()` and `config_source` (snapshots, `reload()`, file watch, subscriptions). |
| `route` | sing-box-style routing: rule fields and matchers (`rule.hpp`: domain/suffix/keyword/regex sets, CIDR sets, ports, logical and/or, invert), protocol sniffing (`sniff.hpp`: TLS and QUIC SNI, HTTP Host, DNS), the `router` session handler (`router.hpp`: sniff, match, then route/reject/hijack-dns through outbounds looked up by tag) and the DNS client (`dns_client.hpp`: servers with detours, rules with route/reject, strategies, TTL cache, coalescing). `core` sees the DNS client only as `core/resolver.hpp`. |
| `services/gateway` | TCP/UDP forwarding, upstream selection and probing, TLS passthrough, HTTP and HTTPS service publishing. |
| `services/tunnel` | Native authenticated TLS pools and [frp v1](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md) with optional yamux over TLS. |
| `services/vpn` | WireGuard responder and an IKEv2 PSK responder prototype with ESP forwarding. |
| `services/vnet` | Per-account IPv4 and IPv6 forwarding, persistent address leases, source checks and device allowlists. |
| `backend` | Outbound REST client, encrypted policy cache and durable usage ledger with offline archive and restore. |
| `node` | Configuration mapping (`build.hpp`), generations of outbounds, DNS and routing (`pipeline.hpp`), lifecycle and reload (`node.hpp`), desktop TUN client, backend synchronization, local management and service wiring. |

[The layering check](../scripts/check_layering.py) keeps `core` independent of other modules.
Each service, `config` and `route` can use `core`. The node assembles them and owns the service lifecycle.

## Gateway and service selection

Run `tauedge run -c examples/gateway.toml` from the project root. The first listener forwards TCP
connections on `127.0.0.1:18080` to `127.0.0.1:8080`. The second forwards UDP datagrams from port
51821 to 51820, including the replies. The example starts no upstreams.

| `node.services` entry | Enables |
|---|---|
| `gateway` | `tcp`, `udp`, `reverse_proxy` and `tls_passthrough` listeners |
| `proxy` | `mixed`, `socks`, `http`, `anytls`, `vless`, `hysteria2` inbounds and supported proxy outbounds |
| `tun` | The TUN client, including the embedded SDK |
| `tunnel` | [Reverse TCP and UDP tunnels](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md) configured by `[[tunnel]]` in the full CLI |
| `vpn` and `vnet` | [WireGuard](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md) via `[wireguard]` or the [IKEv2 prototype](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md) via `[ikev2]` in the full CLI |

The list limits which services a configuration may use. It opens no ports on its own. A gateway routing to
a proxy needs both services. `direct`, `block`, `selector` and `urltest` are shared. Without the list, the CLI
requires the original `roles` field and infers services from the configuration. `tauedge check` reports
the resulting list. `libtauedge` uses an attached TUN descriptor. Gateway listeners, reverse tunnels,
VPN responders, account limits, persistent accounting, backend sync and local management require the CLI.
The default [gateway build](../docs/COMPONENTS.md) includes shared
address parsing, interface binding, routing, DNS, Gateway, backend sync, accounting and local management.
Proxy protocols, TUN devices, the userspace stack, reverse tunnels, SDK, credential generators and VPN
library are omitted. The binary rejects disabled services even when reading legacy role-based configurations.

- Set `listen` to a numeric address and port, optionally with the matching `/tcp` or `/udp` suffix.
  `target` accepts `host:port` or `[IPv6]:port`. Use a nonzero target port and avoid forwarding loops.
  Keep listeners on a trusted interface or restrict access upstream. Anyone reaching a listener can use it.
- TCP accepts up to 1,024 simultaneous connections per listener. UDP maps each client endpoint to an
  independent session, up to 1,024 per listener. A full queue drops new packets at 32 datagrams or 64 KiB
  per client. Before the first read, up to 32 clients can buffer 64 datagrams or 96 KiB each to cover the
  outbound handshake. The extra payload budget is capped at 1 MiB per listener. The default relay idle
  timeout is one minute for UDP. Direct UDP pins a resolved endpoint
  for the session and filters replies by address and port. Upstreams see the gateway's source address.
  `edge_node::udp_status(tag)` on context 0 reports active mappings, incoming packets, and drops due to
  queue saturation and the client limit.
- Rules can inspect traffic. `sniff_override_destination` must be false on a fixed-target listener.
  Changing only the target keeps the bound port, existing TCP connections and UDP mappings. New sessions use
  the new target. A server can speak first over TCP. No service needs to unwrap VPN traffic on this path.

### Upstream pools

[The pool example](../examples/gateway-pool.toml) uses `upstream` in place of `target`.
A shared `[[upstream]]` lists destinations in `targets`. The default `round_robin` strategy rotates through
healthy members. `failover` starts with the first healthy member. TCP tries at most two additional members
on connection refusal, reset, timeout or unreachable network/host before relay. Each attempt runs through
the router again. A policy rejection ends the session. UDP chooses once per client mapping and never retries
a datagram. Editing a group preserves established sessions. Unchanged groups keep their health and cursor.

TCP probes are opt-in with `health_interval`. They start with all members considered healthy and use direct
connections, independent of client routing rules. The defaults are a 2 s timeout, two consecutive failures
to remove a member and one success to restore it. Probes cannot be used with UDP listeners, proxy egress
or TUN. If every member is down, new connections close and new UDP mappings are refused.
`edge_node::upstream_status(tag)` on context 0 returns the primary selections, probes, failures and health.

### Publishing HTTP and TLS

[The web example](../examples/gateway-web.toml) uses loopback listeners. Never deploy the example private key.

- `reverse_proxy` accepts HTTP/1.1, or HTTPS with `[inbound.tls]`. Each request selects an exact Host
  before host-independent routes, then the longest path prefix at a segment boundary. The original path
  and query go to the HTTP/1.1 backend. It receives its own Host and no client-provided forwarding headers.
  CONNECT, Upgrade and absolute URLs are refused. The listener accepts 64 connections and buffers up to
  1 MiB per request body and 8 MiB per upstream response body. No streaming or HTTP/2 is implemented here.
- `tls_passthrough` checks the ClientHello within 5 seconds, selects an exact DNS SNI and replays every
  byte to the chosen backend. Only that backend needs the TLS identity. This is a separate listener.
- Both support an optional fallback `target`. Without it, unmatched HTTP requests receive 404 and
  unmatched TLS connections close. Host and SNI feed routing rules and cannot replace a backend address.
  Route edits preserve the bound port. A keep-alive HTTP client uses new routes on its next request.
  Replacing a certificate or key at the same path requires a configuration reload (SIGHUP on POSIX).
  Failed validation leaves the old identity in use. Existing TLS handshakes keep their original identity.

### Reverse tunnels

Each [`[[tunnel]]`](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md) has a fixed tag, a TCP endpoint and a loopback `local` address.
With the default protocol the client registers a pool of TLS 1.3 connections with its own service token. A server endpoint accepts
up to 32 configured tags on one certificate. Each tag has an independent token and local handoff. Clients
cannot choose a public port or register a service outside that list.
Each connection carries one TCP stream or one UDP session, according to `network` on both ends.
For UDP, each loopback source endpoint gets its own mapping and datagrams are length-prefixed over TLS.
TCP retransmission can delay later datagrams on that mapping.

The server's loopback port is accessible to local processes. A UDP source port can be reused while the
previous mapping is still active. Authenticate visitors separately at the application or network boundary.
Reloading a changed certificate or token revokes the old work connections and active sessions.

With [`protocol = "frp"`](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md), each service uses a dedicated TLS endpoint and on-demand
work connections. TCP and UDP clients specify a fixed `remote_port`. HTTP and HTTPS use one `domain`
and require matching Gateway routes for Host or SNI on a tauEDGE server. Enable token authentication
for heartbeats and new work connections. Set `tcp_mux = true` to match the official frp default and
share one TLS connection across control and work streams. Omit it for independent TLS connections and
set `transport.tcpMux = false` on the official peer. Both modes work with frpc and frps 0.71.0 and 0.72.1.

### WireGuard and account networks

The [WireGuard responder](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md) serves a static peer list on a dedicated UDP socket.
The inner MTU defaults to 1420 bytes and also bounds outbound padding.
Configure both `vpn` and `vnet` when listing services. Each public key identifies a device. Specify its
IPv4 or IPv6 addresses directly or use `auto_address = true` with `[vnet]` pools. Inspect assignments
with `tauedge check -c node.toml --addresses`. The switch validates source and destination within
the account. Direct device addresses take priority over longest-prefix matches on configured `subnets`.
An omitted `allow` permits direct device addresses only. Subnet traffic requires an explicit allowlist.
An empty list denies all outgoing traffic.
Both directions must be allowed for request and reply traffic.

To preserve automatic assignments across membership changes, configure [`vnet.lease_file`](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md#离线维护地址租约).
With the node stopped, run `tauedge leases -c node.toml --init` once. After adding or removing devices,
run `tauedge leases -c node.toml` offline. Refresh preserves addresses for remaining account and device
pairs. Startup, checks and reloads only read the lease file.

The CLI learns endpoints from authenticated transport packets, including keepalives. It drops traffic for
offline devices, fragments and packets with IPv4 options or parsed IPv6 extension headers. This path uses
neither the host routing table for inner packets nor the proxy session registry. Proxy account quotas,
traffic reports and connection cancellation do not cover WireGuard peers. No system TUN device is required.

### IKEv2 PSK prototype

The full CLI can also run an [IKEv2 responder](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md) on a single UDP NAT-T port. Enable
`vpn` and `vnet`, then configure `[ikev2]` and reciprocal `[[ikev2.peers]]` entries as in the
[two-device example](../examples/ikev2.toml). Each device needs its own identity, PSK file and fixed
host address. ESP forwarding is limited to the configured partner in the same account and address family.
The prototype chooses the configured suite from one or more proposals and requires exact host selectors. Online rekeying, certificate authentication,
EAP and interoperability with standard VPN clients remain open. Reload to rotate PSKs
in place. Changed peers must reconnect. Other configuration changes require a restart.

## The local proxy node (M1)

`tauedge run -c tauedge.toml` runs `node::edge_node` (see `examples/client-proxy.toml`): every mixed/socks/http
`[[inbound]]` (and every anytls/vless/hysteria2 one, below) listens on context 0 (port 0 lets the system pick; the log names the port), a TUN inbound runs the
TUN client below, and both hand their sessions to the current **generation** (`node::pipeline`), built from one
configuration snapshot:

- **outbounds** (`outbound_registry`, in `build_order()`): `direct`, `block`, `socks`, `http`, `anytls`, `vless`,
  `hysteria2`, `selector`, `urltest`. The node's direct outbound (the first `type = "direct"`, else an implicit one
  tagged `direct`) is the default detour of socks/http/anytls/vless outbounds and of the DNS servers, so the TUN client's egress binding applies to
  sockets opened through it. A SOCKS or HTTP outbound with its own `bind_interface` or `routing_mark` gets a
  private direct detour that inherits the primary settings and overrides the specified fields.
- **DNS** supports plain UDP/TCP and encrypted DoT, DoH and DoQ through an explicit `detour`.
  A detoured DNS server named by domain needs numeric `bootstrap` addresses. DoH over a detour uses HTTP/2.
  Without an explicit detour, plain queries use the primary direct outbound and encrypted queries use PACE's
  native transports. With an SDK socket protection callback, encrypted DNS also uses a protected outbound,
  and configured DNS servers must have numeric addresses or bootstrap IPs. `local` cannot be protected.
- **router** (`route::router` from `[route]`): rules, `final` (default: the first outbound), sniffing (per inbound,
  defaulting to `[route]`'s), `resolve_strategy`; `hijack-dns` answers through the DNS client (or the TUN inbound's
  `dns_hijack` upstreams);
- **handler chains**: a debug line per session, then for the TUN inbound `dns_hijack` (with `dns_hijack` upstreams),
  then the router.

`build.hpp` documents how the configuration maps onto the route structs where they differ. `node::check()` (run
by `tauedge check`, `tauedge run` and every reload) builds a generation without binding anything and reports what
the constructors reject with TOML paths (rules, DNS servers, unimplemented inbound types and unsupported settings such as `address_resolver`, a DoH
server named by domain without `bootstrap` next to a TUN inbound, protocols nothing sniffs yet), plus the platform
checks of the TUN client. It also reads local management credentials and, in the full build, validates
tunnel, WireGuard and IKEv2 settings and key files. It does not contact the backend or acquire the ledger lock.

**Hot reload** (`config::config_source`): saving the main file or a conf.d drop-in, or SIGHUP (POSIX; Windows reloads
on file changes only), reloads the configuration; a rejected one is logged and changes nothing. An applied one
builds a new generation and makes it current. Sessions keep the generation they started with; new sessions use the
new one. Listeners follow `config::diff()`: added ones start, removed ones stop, changed ones restart when a listener
setting changed (sniff settings need no restart), unchanged ones keep running. A selector whose settings did not
change keeps its choice. Service constraints and logging apply on reload. Dropping the TUN service while its
device is running requires a restart. TUN device settings, node identity and roles take effect at the
next start. Enabling or changing persistent accounting and its backend requires a restart. With accounting
active, a reload changing these settings or the node ID is rejected as a whole. Management key contents
can rotate on reload. Changes to the management listener or key paths require a restart.
WireGuard supports [key rotation](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md#轮换密钥)
on reload. Only peers whose keys changed lose their sessions. Changes to the WireGuard listener, MTU,
device list, peer order, addresses, subnets, pools or access rules require a restart.
Idle generations drain their probes, DNS requests and connection pools. The node
rechecks every second. A custom Hysteria 2 path keeps its borrowed outbound alive until the last
in-flight datagram releases it. A draining DNS client refuses new lookups before closing its pools.

`edge_node::status()` reports the last published revision observed by `follow()`, applied revision, generation,
retired generation count, pending restart fields and last apply error. It also exposes the installed backend revision,
last receipt in this process and separate synchronization and reporting errors. A direct apply has no source revision.
A bind failure keeps the previous pipeline, log level and user tables. Reloading
the same file retries the bind. When replacing a listener on the same port, the old listener has to stop first.
The node tries to restore it on failure and logs any restoration error. Connections stopped in the process are lost.

## Protocol servers and clients (M2)

On POSIX, AnyTLS and VLESS (except REALITY) distribute accepted TCP connections across
up to four runtime contexts by default. Set `proxy_workers = 1` in `[node]` to disable this,
or choose 1–32 at startup. A multi-queue TUN determines the available context count when
enabled. A runtime created without these proxy listeners may have only one context until restart.
The connection cap and accounting are shared. Each transport and all its multiplexed streams
stay on the same worker. Windows uses one TCP context. Adjusting this option requires restart.

`tauedge run` serves AnyTLS, VLESS (+REALITY, +XTLS Vision) and Hysteria 2 from `tau_proxy` as `[[inbound]]`s, for
sing-box, Xray, mihomo and the official clients, and speaks them as `[[outbound]]`s (see `examples/server-*.toml` and
`examples/client-*.toml`). Field names follow sing-box's JSON in snake_case; REALITY keeps Xray's `dest` and
`server_names`.

| Inbound | Settings |
|---|---|
| all three | `listen` (anytls, vless: TCP; hysteria2: UDP, `"[::]:443/udp"`), `users` (at least one), `sniff*` |
| `anytls` | `users = [{ name, password }]`, `[inbound.tls]` (required), `padding_scheme` (lines), `handshake_timeout` |
| `vless` | `users = [{ name, uuid, flow }]` (`flow = "xtls-rprx-vision"` needs REALITY or TLS 1.3), `[inbound.tls]` or `[inbound.reality]` or neither (plain TCP), `fallback = "host:port"`, `handshake_timeout` |
| `hysteria2` | `users = [{ name, password }]`, `[inbound.tls]` (required), `up_mbps`, `down_mbps`, `congestion_control` (default `"cubic"`, also `"bbr"`), `ignore_client_bandwidth`, `obfs = { type = "salamander", password }`, `masquerade` (`type = "string"` with `status_code`, `content`, `content_type`; or `type = "proxy"` with `url`) |

- `[inbound.tls]`: `certificate` or `certificate_path`, `key` or `key_path` (PEM text or files; relative paths are
  relative to the file that names them), `alpn`.
- `[inbound.reality]`: `dest` (the borrowed TLS 1.3 site, `host:port`), `server_names`, `private_key` or
  `private_key_file` (base64url as `tauedge generate reality-keypair` and `xray x25519` print it), `short_id` (a
  list), `max_time_difference`. A client that does not authenticate is spliced to `dest` and sees the real site.
- Sessions carry the inbound's tag and type, the user's `name` (`session_meta::user`, so route rules can match
  `user`) and the client's address (`tau::proxy::connection_info`). A UDP session (AnyTLS UDP-over-TCP, VLESS UDP and
  XUDP, Hysteria 2 datagrams) selects an outbound using its first datagram. When route rules are present,
  packets for a different destination are checked independently. Rejected packets and packets requiring another
  outbound are dropped. Use a separate association for a different outbound or a fragmented QUIC handshake.
- `handshake_timeout` (default 10 s) bounds the TLS handshake and the first request of anytls and vless; a REALITY
  handshake is not bounded (an unauthenticated client is spliced to `dest` for as long as it lasts). A VLESS
  connection that fails before authentication goes to `fallback` (spliced over TCP with the bytes already read), or is
  closed.

| Outbound | Settings |
|---|---|
| all three | `server` (`host:port`, or `server_port`), `detour`, `connect_timeout`, `[outbound.tls]` (`server_name`, `insecure`, `alpn`, `certificate`/`certificate_path` as CA) |
| `anytls` | `password`, `idle_session_check_interval`, `idle_session_timeout`, `min_idle_session`; reports itself as `tauEDGE/<version>` |
| `vless` | `uuid`, `flow` (`""` or `"xtls-rprx-vision"` over TLS 1.3), `packet_encoding` (`"xudp"`, the default, or `"none"`), `tls.enabled` |
| `hysteria2` | `password` (or `user:password`), `up_mbps`, `down_mbps` (unset: BBR), `obfs`, `server_ports` (`"443"`, `"20000:30000"`), `hop_interval` |

- With `server_ports`, Hysteria 2 waits up to 500 ms beyond `hop_interval` for outstanding QUIC packets to be
  acknowledged before changing sockets. It continues hopping even if the peer goes silent.
- Bandwidths are Mbps, converted to bytes per second as sing-box does (x 125000).
- anytls and vless reach their server through `detour` (default: the node's direct outbound, so the TUN client's
  egress binding applies). hysteria2 without `detour` uses its own UDP socket (port hopping, path MTU); with one, its
  QUIC packets go through the detour's UDP (no hopping, 1200-byte packets). A TUN client routes the numeric servers of
  those without detour around the device. Where the system's VPN needs every socket protected (Android), a
  hysteria2 outbound without a detour sends through the direct outbound. Registering the protect callback fails
  with `TAUEDGE_ERROR_INVALID_CONFIG` if `server_ports` is set. Remove `server_ports` and `hop_interval` to use it.
- [Reference interoperability tests](../scripts/interop.sh) cover both directions for AnyTLS with sing-box
  and VLESS with sing-box and Xray, including TLS Vision with Xray. A TLS listener with any Vision user
  requires TLS 1.3 for new handshakes.
  Hysteria 2 uses HTTP/3 handoff, native QUIC keep-alive and route switching. The official client with
  `quic.disableChromeParrot=true` can receive UDP replies, including fragmented responses ([PACE #59](https://github.com/TabNahida/PACE/issues/59)).

### Local session controls (M6)

The [SOCKS example](../examples/proxy-access.toml) permits one credential to reach a single local TCP service.
The policy key is the listener tag plus the authenticated `username` for mixed/SOCKS/HTTP or a unique nonempty
`name` for protocol servers. The node supplies `account_id` and optionally `device_id` after authentication.
A device ID labels the credential. It does not attest hardware. Match both fields when a device name is local
to an account. Use an explicit final block outbound to deny all unmatched destinations.

| User setting | Effect |
|---|---|
| `max_sessions` | Limits new routed sessions, including multiplexed streams and UDP associations. Lowering it keeps existing sessions. |
| `blocked = true` | Cancels current sessions and refuses new sessions. |
| `expires_at` | UTC Unix seconds. Admission checks expiry immediately and the node cancels expired sessions on its next one-second sweep. |
| `uplink_bytes_per_second`, `downlink_bytes_per_second` | Per-direction payload bytes per second from the client's perspective. The same listener and name share each budget across workers, TCP and UDP. Idle credit is capped at 100 ms. A large I/O waits for enough credit before delivery. |

Omit a numeric limit to disable it. Changing these controls keeps the listener open. Reassigning an account or
device restarts the affected listener and requires fresh authentication. Ordinary AnyTLS and VLESS credential
updates keep existing routed sessions. New substreams recheck the original credential against the new user table.
Hysteria 2 credential changes restart the listener. Protocol server certificates are read on listener startup.

`edge_node::sessions()` exposes active sessions, byte counts and cancellation by session, local user, account or
device. Its metadata shows the initial target before sniffing and retries. The routing log records each attempt.
Counting happens once at the inbound stream or datagram boundary. The HTTP reverse proxy counts the upstream
HTTP wire bytes per request. Totals live for the process lifetime, with up to 1,024 idle user counters.
For users mapped to an account, the node additionally keeps cumulative counters per billing period,
account, device, listener and user. `[[account]]` limits concurrent sessions and combined traffic across
mapped credentials on the node. The optional `[accounting]` ledger restores these counters after restart.
The default period is cumulative. Increasing `billing_period` at startup starts a new quota period while
retaining prior records and pending reports. The period cannot decrease.
Capacity warnings track row count, identity bytes and stored file size. After stopping the node,
`tauedge archive -c node.toml --period 202611 --output closed.json` writes a new archive and removes
that historical period from the ledger. The period must be older than the active one and fully settled.
`tauedge restore -c node.toml --input closed.json` [restores a v2 archive](../docs/CONTROL.md#离线恢复已归档的账期)
to its original offline ledger. The matching receipt is consumed once. Restored traffic is not reported
again and does not change current quota usage. Version 1 archives remain readable offline only.

`[backend]` requires an explicit `enabled = true` and a ledger. A backend can replace configured proxy users,
account limits and routing rules. A pending traffic batch retains its sequence and contents across retries
and restarts. The backend must deduplicate by node and sequence. See [policy and accounting](../docs/CONTROL.md)
and the [backend contract](../api/openapi.yaml) for signing, reporting and offline recovery.

### Local management

Both CLI builds support an optional [`[management]` listener](../docs/MANAGEMENT.md) on `127.0.0.1` or `::1`.
Every request requires an HMAC signature, including Prometheus metrics. A dedicated key grants access to
status, live sessions, usage, session and device cancellation, and local configuration reload.
An optional independent `read_only_token_file` grants all GET requests, including session and device
identifiers. Authenticated non-GET requests log the role, action and status code. Keep the
listener private. HTTP responses travel in cleartext. A successful reload request publishes a configuration
for asynchronous application. Check `applied_revision` in status before relying on the change.
To rotate keys, replace the files at their existing paths and trigger a reload. Verify each new key
with a signed status request because the TOML revision can stay unchanged. The listener keeps its
replay caches. Invalid replacements and attempts to switch a live key to the other role are rejected.
See the [management API](../api/management.yaml) for request and response formats.

The full CLI generates credentials with `tauedge generate reality-keypair`, `tauedge generate wireguard-keypair`
and `tauedge generate uuid`. WireGuard key files contain just the Base64 value without its field label.

## The TUN client ("global mode")

A configuration with an `[[inbound]]` of `type = "tun"` (see `examples/client-tun.toml`) makes `tauedge run` a TUN
client. `node::tun_client` does the following:

1. **Plan** (`plan_tun()`; `tauedge check` reports its problems through `node::check()`):
   - the device's addresses and MTU (9000 by default, PLAN §6.1);
   - its routes: `route_address`, plus `0.0.0.0/0` and `::/0` for `auto_route`, plus host routes for the DNS
     servers given to the system;
   - its exclusions: `route_exclude_address`, plus `bypass_prefixes()`: the numeric servers of socks/http
     and anytls/vless/hysteria2 outbounds without a detour.
   - Linux policy routing, and the system DNS settings for `dns_mode` (none on macOS, where global DNS is done by
     routes and hijacking only, PLAN §6.2);
   - the stack limits and the direct outbound's settings.
2. **Create** the device (`tau::tun::device::create`; root/administrator, and `wintun.dll` beside `tauedge.exe` on
   Windows). Direct outbounds bind to `tau::tun::default_interface()` (`bind_interface = "auto"`, the default with
   a TUN inbound), to a named interface, or not at all. On Linux with `policy_routing`, the fwmark keeps sockets off
   the tunnel instead.
3. **Run** the engine with the generation's `pipeline::tun_handler()`:
   - each session is logged at debug level;
   - `dns_hijack` answers port 53 through `dns_forwarder` when `dns_hijack` upstreams are set;
   - the router sends everything else by the rules.

   On Linux, `workers = N` opens N device queues and runs one engine per queue and thread (`tun_inbound_group`);
   elsewhere one engine runs.
4. **Follow the network**: a `route_monitor` wakes the node when routes or links change. If the default interface
   or gateway changed, it calls `device::update_egress()` (macOS moves its scoped default route) and rebinds the
   direct outbounds of every generation (`pipeline::set_default_interface()`). Existing connections keep their
   sockets.
5. **Stop** on SIGINT/SIGTERM (Ctrl-C or closing the console on Windows): the engines reset their connections and
   join their handlers. Closing the device then removes its routes and restores the system's DNS settings.

`apps/libtauedge` (Android, iOS) runs the same pipeline on a descriptor the system's VPN framework created
(`run_tun_engine()`). There the app's protect callback, or the Network Extension, keeps the node's sockets out of
the tunnel. `tauedge_notify_network_change()` renews the egress binding; on Apple platforms it pins sockets to the
named interface.

## Tests

- [Layering](../scripts/check_layering.py) and [API contract checks](../scripts/check_openapi.py) run separately
  from the C++ unit tests.
- `tauedge_core_tests` (`xmake test`):
  - `gateway*_tests.cpp`, `reverse_proxy_tests.cpp`, `publishing_reload_tests.cpp` and `tls_passthrough_tests.cpp`
    cover fixed forwarding, overload recovery, publishing routes and identity changes.
  - `account_session_tests.cpp`, `session_tracking_tests.cpp`, `rate_limit_tests.cpp` and `backend_*_tests.cpp`
    cover quotas, cancellation, accounting, policy application and reporting.
  - `tunnel_node_tests.cpp`, `wireguard_config_tests.cpp`, `ikev2_node_tests.cpp` and `vnet_tests.cpp` cover reverse tunnel lifecycle,
    peer credentials, address ownership and account isolation in the full build.
  - `config_*_tests.cpp`: the schema, validation, conf.d merging, diff and reload;
  - `inbound_*_tests.cpp`, `outbound_*_tests.cpp`: the proxy inbounds and outbounds over loopback;
  - `route_*_tests.cpp`: rule matching, sniffing (from built and captured ClientHellos, QUIC Initials from PACE's
    client), the router over fake outbounds; `dns_client_tests.cpp`: the DNS client against a fake server on
    127.0.0.1 (strategies, cache, coalescing, rules, reject, detours) and the direct outbound resolving through it;
  - `node_tests.cpp`: TUN plans, and the pipeline over an in-memory link to real sockets on 127.0.0.1;
  - `config_protocol_tests.cpp`: the anytls, vless and hysteria2 schema (mapping onto every adapter option, TOML
    round trip), each problem with its path and message, node::check reading certificates and keys;
  - `node_protocol_tests.cpp`: each protocol inbound with its outbound adapter (session metadata, TCP, UDP, wrong
    credentials), a server node and a client node chained through a mixed inbound for each protocol, VLESS over
    REALITY with a loopback TLS 1.3 dest (and a prober reaching it), the VLESS fallback, and a reload of users;
  - `node_proxy_tests.cpp`: the config → route mapping, `check()` paths, every file in `examples/`, a proxy node
    over loopback (SOCKS5 and HTTP clients through a mixed inbound, block, a socks chain to PACE's SOCKS5 server,
    DNS through a fake server) and reloads (inbounds added/removed/kept, rules changed under a running session,
    selector choice kept, a failing generation changing nothing);
  - `tun_*`: the engine.
- The [Gateway capacity check](../scripts/e2e_gateway_capacity.py) runs with either profile on Linux and
  macOS. It needs at least 1,152 descriptors per process, `ps`, and either `/proc` or `lsof`. Use
  `python3 -I scripts/e2e_gateway_capacity.py /path/to/tauedge --cycles 3 --reloads 20`.
  Each cycle fills 1,024 UDP mappings, checks admission and live TCP routing, waits 63 seconds for
  idle expiry, then verifies descriptor recovery and admission of a previously rejected source.
  RSS is reported for comparison across runs. Run separately from other network benchmarks.
- The POSIX loopback scripts take a full `tauedge` executable path. Run them with `python3 -I`.
  [Backend](../scripts/e2e_backend.py) checks policy delivery, lost acknowledgements, crash recovery and
  offline startup. [Archive](../scripts/e2e_archive.py) checks exclusive access, removal and recovery.
  [Management](../scripts/e2e_management.py) checks roles, key rotation, audit records, signatures, replay rejection, session
  cancellation, metrics and reload. [Tunnels](../scripts/e2e_tunnel.py) checks TCP half-close, UDP mappings,
  per-tag registration and frp rotation. [frp interoperability](../scripts/e2e_frp.py) takes an additional
  path to a directory containing frpc and frps. Add `--keepalive` to run the separate 95-second idle test.
- [WireGuard interoperability](../scripts/wireguard-interop/wireguard_test.go) uses wireguard-go clients and
  in-memory TUN devices. See the [WireGuard guide](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md) for lease and key rotation tests.
- [IKEv2 loopback tests](../scripts/ikev2-interop/main.go) use two independent Go test initiators to
  exercise PSK authentication, bidirectional ESP forwarding, replay rejection and session cleanup.
- `scripts/e2e_proxy.sh` (Linux, macOS) and `scripts/e2e_proxy.ps1` (Windows) run `tauedge run` as a local proxy
  without privileges: curl through socks5h:// and http:// to `https://1.1.1.1/cdn-cgi/trace` and
  `https://www.cloudflare.com/cdn-cgi/trace` (resolved by `[dns]`), a blocked domain, a reload adding an inbound
  (file watch, and SIGHUP on POSIX), and a clean exit on SIGTERM / Ctrl-C.
- `scripts/e2e_protocols.sh` (Linux, macOS) and `scripts/e2e_protocols.ps1` (Windows) run `tauedge run` as an anytls,
  vless (TLS) and hysteria2 server and as their client (mixed inbound → protocol outbound → protocol inbound →
  direct), curl through the client to `https://1.1.1.1/cdn-cgi/trace` and `https://www.cloudflare.com/cdn-cgi/trace`,
  check the server's session log, pass a plain TLS client through a REALITY inbound to `www.cloudflare.com`, and stop
  both nodes cleanly.
- `scripts/interop.sh path/to/tauedge <directory with sing-box, xray, hysteria>` (Linux, macOS) runs anytls, vless
  and hysteria2 against sing-box, Xray and the official hysteria, both directions where both ends exist, on
  127.0.0.1: curl (a small file and 6 MB) and UDP datagrams (a 3000-byte answer among them) through the client's
  SOCKS5 inbound, TLS and REALITY with Vision, XUDP, the udp command and Mux, REALITY probes reaching the dest, wrong
  passwords, Hysteria 2 port hopping (`INTEROP_PORT_HOPPING=1` adds a DNAT'ed range on Linux). All executed checks must pass.
  CI's `interop` job runs it with pinned, checksummed releases.
- With root/administrator:
  - `TAUEDGE_PRIVILEGED=1 tauedge_core_tests -tc='*real device*'` runs the engine on a real device;
  - `scripts/e2e_tun.sh` (Linux, macOS) and `scripts/e2e_tun.ps1` (Windows) run `tauedge run` end to end. They
    route only `1.1.1.1/32`, `1.0.0.1/32` and the TEST-NET address `192.0.2.53/32` into the device, never the
    default route. Then they check `curl https://1.1.1.1/cdn-cgi/trace`, a DNS query answered by the hijack, and a
    clean exit that removes the device and its routes.

- `tauedge_tun_bench`: the engine's throughput on a real device (or `memory`).
