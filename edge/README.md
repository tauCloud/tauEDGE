# edge

tauEDGE-only logic, namespace `tau::edge`, built into the static library `tauedge_core` that `apps/tauedge`,
`apps/libtauedge` and the tests link (docs/PLAN.md §3.2). Headers are included as `<edge/<module>/<file>.hpp>`.

## Modules

| Module | Contents |
|---|---|
| `core` | The contracts every inbound and outbound shares (`session.hpp`, `stream.hpp`, `datagram.hpp`, `outbound.hpp`), logging, `relay_handler`, DNS hijacking (`dns_hijack.hpp`, with `resolver_query_handler`), the `resolver` interface the DNS client of `route` implements (`resolver.hpp`), a DNS message codec (`dns_message.hpp`), replaying wrappers for sniffed sessions (`prefixed_stream.hpp`), the direct outbound (`outbound/direct.hpp`) and the TUN inbound engine (`tun/`: `tau_tun`'s stack driven by PACE). |
| `config` | `tauedge.toml` read and written with glaze, and `validate()`, which reports every problem with its TOML path. |
| `route` | sing-box-style routing: rule fields and matchers (`rule.hpp`: domain/suffix/keyword/regex sets, CIDR sets, ports, logical and/or, invert), protocol sniffing (`sniff.hpp`: TLS and QUIC SNI, HTTP Host, DNS), the `router` session handler (`router.hpp`: sniff, match, then route/reject/hijack-dns through outbounds looked up by tag) and the DNS client (`dns_client.hpp`: servers with detours, rules, strategies, TTL cache, coalescing). `core` sees the DNS client only as `core/resolver.hpp`. |
| `node` | A running node assembled from an `edge_config`: the session pipeline (`pipeline.hpp`) and the desktop TUN client (`tun_client.hpp`). |

Include direction (checked by `scripts/check_layering.py`): `core` includes no other module, `config` and `route`
include `core`, `node` includes `config`, `route` and `core`. Configuration flows config → node → route/core.

## The TUN client ("global mode")

A configuration with an `[[inbound]]` of `type = "tun"` (see `examples/client-tun.toml`) makes `tauedge run` a TUN
client. `node::tun_client` does the following:

1. **Plan** (`plan_tun()`; `tauedge check` reports its problems through `node::check()`):
   - the device's addresses and MTU (9000 by default, PLAN §6.1);
   - its routes: `route_address`, plus `0.0.0.0/0` and `::/0` for `auto_route`, plus host routes for the DNS
     servers given to the system;
   - its exclusions: `route_exclude_address`, plus `bypass_prefixes()`, where proxy outbounds' server addresses will
     go (none yet);
   - Linux policy routing, and the system DNS settings for `dns_mode` (none on macOS, where global DNS is done by
     routes and hijacking only, PLAN §6.2);
   - the stack limits and the direct outbound's settings.
2. **Create** the device (`tau::tun::device::create`; root/administrator, and `wintun.dll` beside `tauedge.exe` on
   Windows). It binds the direct outbound to `tau::tun::default_interface()` (`bind_interface = "auto"`, the
   default with a TUN inbound), to a named interface, or not at all. On Linux with `policy_routing`, the fwmark keeps
   sockets off the tunnel instead.
3. **Run** the engine with the session pipeline:
   - `pipeline::handler()` logs each session at debug level;
   - `dns_hijack` answers port 53 through `dns_forwarder` when `dns_hijack` upstreams are set;
   - `relay_handler` sends everything else to the default outbound (the first `[[outbound]]`, or an implicit
     direct one).

   On Linux, `workers = N` opens N device queues and runs one engine per queue and thread (`tun_inbound_group`);
   elsewhere one engine runs.
4. **Follow the network**: a `route_monitor` wakes the node when routes or links change. If the default interface
   or gateway changed, it calls `device::update_egress()` (macOS moves its scoped default route) and rebinds the
   direct outbound (`direct_outbound::set_egress()`). Existing connections keep their sockets.
5. **Stop** on SIGINT/SIGTERM (Ctrl-C or closing the console on Windows): the engines reset their connections and
   join their handlers. Closing the device then removes its routes and restores the system's DNS settings.

`apps/libtauedge` (Android, iOS) runs the same pipeline on a descriptor the system's VPN framework created
(`run_tun_engine()`). There the app's protect callback, or the Network Extension, keeps the node's sockets out of
the tunnel. `tauedge_notify_network_change()` renews the egress binding; on Apple platforms it pins sockets to the
named interface.

## Tests

- `tauedge_core_tests` (`xmake test`):
  - `config_tests.cpp`: the schema and validation;
  - `route_*_tests.cpp`: rule matching, sniffing (from built and captured ClientHellos, QUIC Initials from PACE's
    client), the router over fake outbounds; `dns_client_tests.cpp`: the DNS client against a fake server on
    127.0.0.1 (strategies, cache, coalescing, rules, detours) and the direct outbound resolving through it;
  - `node_tests.cpp`: plans, and the pipeline over an in-memory link to real sockets on 127.0.0.1;
  - `tun_*`: the engine.
- With root/administrator:
  - `TAUEDGE_PRIVILEGED=1 tauedge_core_tests -tc='*real device*'` runs the engine on a real device;
  - `scripts/e2e_tun.sh` (Linux, macOS) and `scripts/e2e_tun.ps1` (Windows) run `tauedge run` end to end. They
    route only `1.1.1.1/32`, `1.0.0.1/32` and the TEST-NET address `192.0.2.53/32` into the device, never the
    default route. Then they check `curl https://1.1.1.1/cdn-cgi/trace`, a DNS query answered by the hijack, and a
    clean exit that removes the device and its routes.

  CI runs both.
- `tauedge_tun_bench`: the engine's throughput on a real device (or `memory`).
