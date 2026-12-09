# edge

tauEDGE-only logic, namespace `tau::edge`, built into the static library `tauedge_core` that `apps/tauedge`,
`apps/libtauedge` and the tests link (docs/PLAN.md §3.2). Headers are included as `<edge/<module>/<file>.hpp>`.

## Modules

| Module | Contents |
|---|---|
| `core` | The contracts every inbound and outbound shares (`session.hpp`, `stream.hpp`, `datagram.hpp`, `outbound.hpp`, `inbound.hpp`), logging, `relay_handler`, DNS hijacking (`dns_hijack.hpp`, with `resolver_query_handler`), the `resolver` interface the DNS client of `route` implements (`resolver.hpp`), a DNS message codec (`dns_message.hpp`), replaying wrappers for sniffed sessions (`prefixed_stream.hpp`), and the TUN inbound engine (`tun/`: `tau_tun`'s stack driven by PACE). |
| `core/inbound` | Local proxy inbounds (sing-box's): `socks` (SOCKS5 with UDP ASSOCIATE, SOCKS4/4a), `http` (CONNECT and forward proxying), `mixed` (both on one port), sharing `proxy_inbound` (listener, users, handshake timeout, connection limit). The protocol servers of `tau_proxy`: `anytls`, `vless` (TCP, TLS or REALITY, Vision, fallback) on `proxy_inbound`, and `hysteria2` on a QUIC listener, turning `tau::proxy::server_handler` calls into sessions through `detail::proxy_bridge`. |
| `core/outbound` | `direct` (happy eyeballs, egress binding, an optional resolver), `block`, `socks` and `http` (optionally over TLS) through a detour outbound, the protocol clients `anytls`, `vless` (plain or TLS) and `hysteria2` (its own UDP socket with port hopping, or QUIC through a detour), the groups `selector` and `urltest`, and `outbound_registry` with `build_order()` (dependency order, cycle detection). |
| `config` | `tauedge.toml` read and written with glaze, `validate()`, which reports every problem with its TOML path, conf.d drop-ins, `diff()` and `config_source` (snapshots, `reload()`, file watch, subscriptions). |
| `route` | sing-box-style routing: rule fields and matchers (`rule.hpp`: domain/suffix/keyword/regex sets, CIDR sets, ports, logical and/or, invert), protocol sniffing (`sniff.hpp`: TLS and QUIC SNI, HTTP Host, DNS), the `router` session handler (`router.hpp`: sniff, match, then route/reject/hijack-dns through outbounds looked up by tag) and the DNS client (`dns_client.hpp`: servers with detours, rules with route/reject, strategies, TTL cache, coalescing). `core` sees the DNS client only as `core/resolver.hpp`. |
| `node` | A running node assembled from an `edge_config`: the config → option mapping (`build.hpp`), one generation of outbounds, DNS client and router with its handler chains (`pipeline.hpp`), the running node with hot reload (`node.hpp`: `edge_node`, `check()`) and the desktop TUN client (`tun_client.hpp`). |

Include direction (checked by `scripts/check_layering.py`): `core` includes no other module, `config` and `route`
include `core`, `node` includes `config`, `route` and `core`. Configuration flows config → node → route/core.

## The local proxy node (M1)

`tauedge run -c tauedge.toml` runs `node::edge_node` (see `examples/client-proxy.toml`): every mixed/socks/http
`[[inbound]]` (and every anytls/vless/hysteria2 one, below) listens on context 0 (port 0 lets the system pick; the log names the port), a TUN inbound runs the
TUN client below, and both hand their sessions to the current **generation** (`node::pipeline`), built from one
configuration snapshot:

- **outbounds** (`outbound_registry`, in `build_order()`): `direct`, `block`, `socks`, `http`, `anytls`, `vless`,
  `hysteria2`, `selector`, `urltest`. The node's direct outbound (the first `type = "direct"`, else an implicit one
  tagged `direct`) is the default detour of socks/http/anytls/vless outbounds and of the DNS servers, so the TUN client's egress binding applies to
  everything that leaves the node;
- **DNS** (`route::dns_client` from `[dns]`, when it has servers): sends through the direct outbound, which then
  resolves destinations through it (`direct_outbound::set_name_resolver`). Without `[dns]` the direct outbound uses
  the system resolver;
- **router** (`route::router` from `[route]`): rules, `final` (default: the first outbound), sniffing (per inbound,
  defaulting to `[route]`'s), `resolve_strategy`; `hijack-dns` answers through the DNS client (or the TUN inbound's
  `dns_hijack` upstreams);
- **handler chains**: a debug line per session, then for the TUN inbound `dns_hijack` (with `dns_hijack` upstreams),
  then the router.

`build.hpp` documents how the configuration maps onto the route structs where they differ. `node::check()` (run
by `tauedge check`, `tauedge run` and every reload) builds a generation without binding anything and reports what
the constructors reject with TOML paths (rules, DNS servers, unsupported settings such as `address_resolver`, a DoH
server named by domain without `bootstrap` next to a TUN inbound, protocols nothing sniffs yet), plus the platform
checks of the TUN client.

**Hot reload** (`config::config_source`): saving the main file or a conf.d drop-in, or SIGHUP (POSIX; Windows reloads
on file changes only), reloads the configuration; a rejected one is logged and changes nothing. An applied one
builds a new generation and makes it current. Sessions keep the generation they started with; new sessions use the
new one. Listeners follow `config::diff()`: added ones start, removed ones stop, changed ones restart when a listener
setting changed (sniff settings need no restart), unchanged ones keep running. A selector whose settings did not
change keeps its choice. TUN inbound changes, `[node]`, `[backend]` and `[vnet]` apply at the next start; `[log]` at
once. Retired generations live until the node stops (their DNS client has per-context state that must be destroyed
on its contexts).

## Protocol servers and clients (M2)

`tauedge run` serves AnyTLS, VLESS (+REALITY, +XTLS Vision) and Hysteria 2 from `tau_proxy` as `[[inbound]]`s, for
sing-box, Xray, mihomo and the official clients, and speaks them as `[[outbound]]`s (see `examples/server-*.toml` and
`examples/client-*.toml`). Field names follow sing-box's JSON in snake_case; REALITY keeps Xray's `dest` and
`server_names`.

| Inbound | Settings |
|---|---|
| all three | `listen` (anytls, vless: TCP; hysteria2: UDP, `"[::]:443/udp"`), `users` (at least one), `sniff*` |
| `anytls` | `users = [{ name, password }]`, `[inbound.tls]` (required), `padding_scheme` (lines), `handshake_timeout` |
| `vless` | `users = [{ name, uuid, flow }]` (`flow = "xtls-rprx-vision"` needs REALITY: Vision over plain TLS waits for TabNahida/PACE#56), `[inbound.tls]` or `[inbound.reality]` or neither (plain TCP), `fallback = "host:port"`, `handshake_timeout` |
| `hysteria2` | `users = [{ name, password }]`, `[inbound.tls]` (required), `up_mbps`, `down_mbps`, `ignore_client_bandwidth`, `obfs = { type = "salamander", password }`, `masquerade` (`type = "string"` with `status_code`, `content`, `content_type`; or `type = "proxy"` with `url`) |

- `[inbound.tls]`: `certificate` or `certificate_path`, `key` or `key_path` (PEM text or files; relative paths are
  relative to the file that names them), `alpn`.
- `[inbound.reality]`: `dest` (the borrowed TLS 1.3 site, `host:port`), `server_names`, `private_key` or
  `private_key_file` (base64url as `tauedge generate reality-keypair` and `xray x25519` print it), `short_id` (a
  list), `max_time_difference`. A client that does not authenticate is spliced to `dest` and sees the real site.
- Sessions carry the inbound's tag and type, the user's `name` (`session_meta::user`, so route rules can match
  `user`) and the client's address (`tau::proxy::connection_info`). A UDP session (AnyTLS UDP-over-TCP, VLESS UDP and
  XUDP, Hysteria 2 datagrams) is routed by the destination of its first datagram.
- `handshake_timeout` (default 10 s) bounds the TLS handshake and the first request of anytls and vless; a REALITY
  handshake is not bounded (an unauthenticated client is spliced to `dest` for as long as it lasts). A VLESS
  connection that fails before authentication goes to `fallback` (spliced over TCP with the bytes already read), or is
  closed.

| Outbound | Settings |
|---|---|
| all three | `server` (`host:port`, or `server_port`), `detour`, `connect_timeout`, `[outbound.tls]` (`server_name`, `insecure`, `alpn`, `certificate`/`certificate_path` as CA) |
| `anytls` | `password`, `idle_session_check_interval`, `idle_session_timeout`, `min_idle_session`; reports itself as `tauEDGE/<version>` |
| `vless` | `uuid`, `flow` (`""` only: Vision and `tls.reality` need the REALITY client of M5), `packet_encoding` (`"xudp"`, the default, or `"none"`), `tls.enabled` |
| `hysteria2` | `password` (or `user:password`), `up_mbps`, `down_mbps` (unset: BBR), `obfs`, `server_ports` (`"443"`, `"20000:30000"`), `hop_interval` |

- Bandwidths are Mbps, converted to bytes per second as sing-box does (x 125000).
- anytls and vless reach their server through `detour` (default: the node's direct outbound, so the TUN client's
  egress binding applies). hysteria2 without `detour` uses its own UDP socket (port hopping, path MTU); with one, its
  QUIC packets go through the detour's UDP (no hopping, 1200-byte packets). A TUN client routes the numeric servers of
  those without detour around the device. Where the system's VPN needs every socket protected (Android), a
  hysteria2 outbound without detour or server_ports sends through the direct outbound, whose sockets are.
- Interop with the reference implementations (`scripts/interop.sh`, below): AnyTLS and VLESS work both ways with
  sing-box and Xray. Hysteria 2 TCP works both ways with the official hysteria and sing-box, but their UDP loses
  about every other datagram (PACE's HTTP/3 handoff offers HTTP Datagrams, so quic-go's HTTP/3 layer reads them
  too: TabNahida/PACE#54), and the hysteria2 outbound's port hopping only takes effect against tauEDGE servers: the
  reference servers never answer its path validation, so it stays on its first port (TabNahida/PACE#58).
- tau_proxy's clients belong to one context, so these outbounds keep one client per context they are used on. A
  retired generation keeps its clients until the node stops: an idle Hysteria 2 connection stays up (keep-alives)
  until then.

**Reload**: changing only the `users` of an anytls or vless inbound updates its user table in place
(`apply_result::updated`): established connections stay, new ones authenticate against the new users. Every other
change of a protocol inbound (hysteria2 users included: tau_proxy's server has no user update) restarts its listener.
Certificate files are read when the listener starts: after renewing one, change the configuration or restart.

**Key material**: `tauedge generate reality-keypair` prints `PrivateKey`, `PublicKey` and `ShortId`; `tauedge generate
uuid` a random user id.

## The TUN client ("global mode")

A configuration with an `[[inbound]]` of `type = "tun"` (see `examples/client-tun.toml`) makes `tauedge run` a TUN
client. `node::tun_client` does the following:

1. **Plan** (`plan_tun()`; `tauedge check` reports its problems through `node::check()`):
   - the device's addresses and MTU (9000 by default, PLAN §6.1);
   - its routes: `route_address`, plus `0.0.0.0/0` and `::/0` for `auto_route`, plus host routes for the DNS
     servers given to the system;
   - its exclusions: `route_exclude_address`, plus `bypass_prefixes()`: the numeric servers of socks/http
     outbounds;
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

- `tauedge_core_tests` (`xmake test`):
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
  SOCKS5 inbound, REALITY with Vision, XUDP, the udp command and Mux, REALITY probes reaching the dest, wrong
  passwords, Hysteria 2 port hopping (`INTEROP_PORT_HOPPING=1` adds a DNAT'ed range on Linux). Known failures are
  reported as XFAIL with their issue. CI's `interop` job runs it with pinned, checksummed releases.
- With root/administrator:
  - `TAUEDGE_PRIVILEGED=1 tauedge_core_tests -tc='*real device*'` runs the engine on a real device;
  - `scripts/e2e_tun.sh` (Linux, macOS) and `scripts/e2e_tun.ps1` (Windows) run `tauedge run` end to end. They
    route only `1.1.1.1/32`, `1.0.0.1/32` and the TEST-NET address `192.0.2.53/32` into the device, never the
    default route. Then they check `curl https://1.1.1.1/cdn-cgi/trace`, a DNS query answered by the hijack, and a
    clean exit that removes the device and its routes.

  CI runs all of them.
- `tauedge_tun_bench`: the engine's throughput on a real device (or `memory`).
