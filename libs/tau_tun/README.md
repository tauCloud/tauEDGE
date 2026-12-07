# tau_tun

TUN devices and a userspace IPv4/IPv6/ICMP/UDP/TCP stack for tauCloud projects. No dependencies: not even
PACE. Namespace `tau::tun`, xmake target `tau_tun`.

## Stack (`<tau/tun/stack.hpp>`)

Sans-I/O: the caller feeds IP packets read from the device with `input()`, writes every `pop_output()` packet
back, handles `pop_event()`, and calls `advance()` at `next_deadline()`. All calls take the current time, so
the stack runs on any event loop and tests run in simulated time.

- **TCP** terminates locally: a SYN from the device raises `tcp_incoming`; the application decides with
  `tcp_accept()` / `tcp_reject()` (for example after connecting upstream), or sets `auto_accept`.
  `tcp_connect()` opens connections towards hosts behind the device.
  - RFC 9293 state machine; MSS and window scaling (RFC 7323).
  - Out-of-order reassembly; delayed ACKs; receiver silly-window avoidance.
  - RFC 6298 RTO with Karn's rule; NewReno fast retransmit and recovery (RFC 6582) with the RFC 6928
    initial window.
  - CUBIC congestion control (RFC 9438) by default, NewReno on request (`tcp_config::congestion`). CUBIC uses
    fast convergence and the Reno-friendly region. Either way the window grows only while it limits the
    sender (RFC 7661), and only the first timeout of a loss episode lowers ssthresh.
  - HyStart++ (RFC 9406, `tcp_config::hystart`) leaves the initial slow start when the RTT starts to rise.
  - Spurious recoveries are undone: when the ACK for retransmitted data echoes the original's timestamp, the
    window, ssthresh and CUBIC state from before the loss come back (Eifel, RFC 3522 / RFC 4015;
    `tcp_spurious_recoveries`).
  - Zero-window persist probing; RFC 5961 RST/SYN challenge ACKs; TIME-WAIT reuse by a SYN with a newer
    sequence number or timestamp (RFC 6191).
  - SACK (RFC 2018) with SACK-based loss recovery (RFC 6675) and timestamps for per-ACK RTT measurement and
    PAWS (RFC 7323); both negotiated and individually switchable.
  - Optional keepalive (`keepalive_idle`, `keepalive_interval`, `keepalive_probes`).
  - ICMP errors about segments in flight (validated against the sequence space, RFC 5927): packet-too-big
    shrinks the segment size and resends at once (RFC 1191 / 8201); unreachable or time exceeded ends a
    handshake (`close_reason::unreachable`) and is otherwise left to the retransmission timer.
  - `tcp_reject(id, reason)` can answer a SYN with an ICMP unreachable error instead of RST, so the device's
    `connect()` fails with `ENETUNREACH`/`EHOSTUNREACH` rather than "refused".
- **Timers** live in a heap with lazy cancellation, so `advance()` and `next_deadline()` cost O(log n) per
  expired timer rather than O(connections).
- **UDP** datagrams become `udp_datagram` events naming a session: one per device-side endpoint
  (endpoint-independent mapping, RFC 4787), closed after an idle timeout (2 minutes; 10 s for DNS) or by the
  session limit, both reported as `udp_closed`. `udp_send()` writes replies, keeps the session alive, applies
  its filtering (`udp_filtering`: full cone, address or port restricted) and fragments datagrams larger than
  the MTU. `icmp_unreachable()` reports an unreachable destination to the device's socket.
- **Sharding**: `flow_shard()` picks one of several stacks (one per thread) so every packet of a flow meets in
  one: TCP by endpoints; UDP, ICMP and fragments by address pair; ICMP errors by the flow they quote.
- **Fragments** (IPv4 and IPv6) are reassembled with bounded memory and a timeout; overlapping fragments
  discard the datagram (RFC 5722).
- **ICMP/ICMPv6** echo requests are answered for any destination.

## Packets (`<tau/tun/packet.hpp>`)

Parsers and builders for IPv4/IPv6 (with extension headers), TCP (with options), UDP and ICMP, and RFC 1071
checksum helpers.

## Devices (`<tau/tun/device.hpp>`)

`device::create()` makes and configures an interface (MTU, addresses, routes, up); routes go away with it.
`device::adopt()` wraps a descriptor the system VPN framework created. Devices are non-blocking: wait on
`wait_handle()` (a descriptor, or a Win32 event on Windows) and `read()` until `operation_would_block`.

| Platform | Creation | Configuration | Framing |
|---|---|---|---|
| Linux | `/dev/net/tun`, `IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE`; `open_queue()` adds queues | rtnetlink | none |
| macOS | `utun` kernel control socket | `SIOCSIFMTU`, `SIOCAIFADDR(_IN6)`, `PF_ROUTE` | 4-byte AF |
| FreeBSD | cloned `/dev/tun`, `TUNSIFHEAD`; descriptor closed, then the interface destroyed | `SIOCSIFMTU`, `SIOCAIFADDR(_IN6)`, `PF_ROUTE` | 4-byte AF |
| Windows | Wintun (`wintun.dll` loaded at run time, shipped separately) | IP Helper API | none |
| Android | `adopt()` the `VpnService` descriptor | `VpnService.Builder` | none |
| iOS | `adopt(find_utun_descriptor())` in a packet tunnel provider | `NEPacketTunnelNetworkSettings` | 4-byte AF |

Creating devices needs root/administrator (Linux: `CAP_NET_ADMIN`).

`set_routes()` changes the routes and exclusions of a live device: new routes go in before old ones come out.
`write_batch()` writes several packets at once. On Linux, `device_config::offload` (on by default) opens the
device with `IFF_VNET_HDR` and enables TSO and (Linux 6.2+) USO: the kernel hands over TCP data, and UDP sent
with `UDP_SEGMENT`, in pieces of up to 64 KB, which `read()` splits into MTU-sized packets, and `write_batch()`
merges runs of TCP segments of one connection, or of equal-sized datagrams of one UDP flow, into single GSO
writes the kernel splits again. `statistics()` says whether offload is in use.

### DNS

`device_config::dns` or `device::set_dns()` points the system resolver at servers reached through the device,
either for every name (full tunnel) or only for match domains (split DNS); `clear_dns()` and `close()` revert.

| Platform | Mechanism | Crash cleanup |
|---|---|---|
| Linux | systemd-resolved link DNS and routing domains (`~.` for a full tunnel) via `resolvectl`; without it, a full tunnel replaces `/etc/resolv.conf` (split DNS unsupported) | resolved forgets the link with the interface; a saved resolv.conf is restored on the next `set_dns` |
| macOS | SystemConfiguration supplemental resolver, split DNS only; for a full tunnel route the resolvers into the device and answer port 53 in the stack | supplemental keys vanish with the process |
| Windows | `SetInterfaceDnsSettings` plus volatile NRPT rules (`.domain`, or `.` for a full tunnel) | stale rules for the device name are removed on the next `set_dns`; volatile keys vanish at reboot |
| FreeBSD | full tunnel only: `resolvconf -x` (exclusive), removed on close | split DNS: `operation_not_supported` |
| Android / iOS | not handled here (VpnService / NEPacketTunnelNetworkSettings) | |


### Full tunnel

`device_config::routes = {0.0.0.0/0, ::/0}` captures everything. Each /0 is installed as its two /1 halves, which
beat the system's default route by length while leaving it in place. `excluded_routes` is subtracted first
(`subtract_prefixes()`), so the tunnel server's addresses and local networks keep the system's route.

The tunnel's own sockets must not loop back into the device:

- `default_interface(version, device.index())` finds the interface of the system's default route (the /1
  halves do not hide it), and `bind_to_interface()` pins a socket to it: `SO_BINDTODEVICE` on Linux,
  `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS, `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows.
- On macOS a socket bound with `IP_BOUND_IF` only finds a route through a default route scoped to its interface
  (`RTF_IFSCOPE`), which the system does not add for the primary interface. The device adds one for the current
  default interface and removes it on close; a crash leaves it behind, which only affects sockets bound there.
- `route_monitor` (rtnetlink groups, a `PF_ROUTE` socket, or `NotifyRouteChange2`) wakes the caller when routes,
  links or addresses change: call `device::update_egress()` (moves the macOS scoped route), then
  `default_interface()` again, and rebind.
- Linux can use policy routing instead (`device_config::policy_routing`, as wg-quick does): the routes go into
  their own table, a rule sends every packet without the fwmark there, and a `suppress_prefixlength 0` rule
  keeps more specific main-table routes. Sockets marked with `set_socket_mark()` need no rebinding when the
  network changes. Rules left by a crashed process are replaced by the next device; `close()` removes them.
- Android and iOS: `VpnService.protect()` and the Network Extension do this; the functions report
  `operation_not_supported`.

Routes into the device disappear with the interface on every platform. A crash leaves Linux policy rules
(cleaned up as above) and the macOS scoped default route.

## Performance

`tau_tun_device_bench [MiB] [offload] [mtu=N] [socket-buffer=KiB] [utun-pending=N]` (root/administrator) runs
kernel TCP through a real device into the stack and back. Per direction it reports:
- the stack thread's CPU use, packets per wakeup, and time per device read and write;
- the kernel socket's congestion window and retransmissions (Linux, macOS);
- the stack connection's window, flight and RTT (`tcp_get_status()`);
- the interface's drop counters (macOS, FreeBSD).

CI runners, 1 GiB each way, in Gbit/s. Ranges cover several runs, which vary a lot on shared runners:

| Runner | Upload (kernel → stack), MTU 1500 | Download (stack → kernel), MTU 1500 | Upload, MTU 9000 | Download, MTU 9000 |
|---|---|---|---|---|
| Linux, offload on | 4–8.7 | 11.6–17 | 19.3 | 24.5 |
| Linux, offload off | 3.1–7.0 | 3.0–5.9 | | |
| Windows (Wintun) | 5.6–11 | 1.8–3.7 | 10–15 | 5.3–18 |
| macOS (utun) | 3.5–5.1 | 7–7.6 | 13.3 | 25.6 |
| FreeBSD 14.3 VM (tun, 512 MiB) | 5.7–7.2 | 4.1–6.5 | 21.9 | 13.0 |

Every device path is bound by packets per second, so an application whose packets end in this stack (a proxy)
gains most from a large MTU: nothing outside the machine sees it.

macOS upload used to run at 0.6 Gbit/s.
- **Cause**: utun stops its output queue while `UTUN_OPT_MAX_PENDING_PACKETS` packets wait in the control socket,
  and that limit starts at 1. Each packet waited for the reader to take the previous one and for the interface
  to restart. The benchmark showed 1.3 packets per reader wakeup, no losses, and 29 ms of queueing in the kernel.
- **Why the limit cannot simply be large**: XNU counts the waiting packets one by one for every packet queued
  and read, so a high limit is as slow.
- **Fix**: the device sets 16. Sweep results:

  | Limit | Upload |
  |---|---|
  | 4 | 2.8 Gbit/s |
  | 8 | 5.9 Gbit/s |
  | 16 | 5.9 Gbit/s |
  | 32 | 4.7 Gbit/s |
  | 128 | 3.4 Gbit/s |
  | 1024 | 0.6 Gbit/s |

- **Now**: the reader is CPU-bound on one `recv` per packet (about 1.2 µs).

The slow Windows download is in Wintun, not in the stack.
- **Where the time goes**: one lowest-priority kernel thread drains the send ring. It hands NDIS one packet at a
  time, and Windows' TCP receive runs inside that call. This caps the path at about 190k packets a second.
- **What the benchmark shows**: the stack thread idles at about 30% CPU, and its flight always equals the
  peer's window, with no retransmissions.
- **Larger windows only lengthen the queue**: fixing the receiver's buffer at 1 MB or 4 MB instead of
  autotuning (about 128 KB) moved the download from 2.2 to only 2.25 and 2.45 Gbit/s. Meanwhile the RTT grew
  from 0.55 to 7.6 ms and the ring filled.
- **Larger packets help**: MTU 4000 gives 5.2 Gbit/s.


`xmake build tau_tun_bench && xmake run tau_tun_bench [MiB] [mtu] [idle connections]` pushes a bulk transfer
between two stacks in one thread (both ends' CPU cost). On an Apple M-series machine: about 32–35 Gbit/s at
MTU 1500 and 60 Gbit/s at MTU 9000. Checksums sum 32-bit words; TCP buffers are memcpy ring buffers. With
50,000 idle connections beside the transfer the rate stays at about 32 Gbit/s (it fell to 1.6 Gbit/s when
timers were found by scanning every connection).

## Tests

`xmake test tau_tun_tests/*` runs two stacks against each other over a simulated link with loss, reordering
and latency. `tests/script_tests.cpp` adds packetdrill-style scripts: the device-side peer segment by segment,
every segment the stack sends checked at the time it sends it (handshake options, delayed and immediate ACKs,
retransmission backoff and give-up, fast retransmit, SACK recovery, zero-window probes, RFC 5961 challenge
ACKs, out-of-order SACKs, TIME-WAIT, keepalive, PAWS). `TAU_TUN_SEEDS=300` widens the randomized sweep, `TAU_TUN_PROFILE=<seed>:<index>` runs one
combination, and `TAU_TUN_TRACE=1` prints every packet. The CUBIC curve is tested on its own as well:
concave up to the previous peak, convex beyond it, and Reno-friendly on short paths. Over a simulated
100 ms, 1%-loss path, CUBIC moves 16 MB 15–30% sooner than NewReno.

With root/administrator rights, `TAU_TUN_PRIVILEGED=1` enables a test that creates a real device, routes two
prefixes into it and runs kernel TCP (2 MiB echo) and UDP (including 4000-byte fragmented datagrams) over IPv4
and IPv6 through the stack, then checks that the system resolver sends split-DNS and full-tunnel queries to a DNS
responder running on the stack. A second test routes 0.0.0.0/0 and ::/0 into a device for a moment and checks,
without sending anything, which source address the kernel picks: the tunnel's for ordinary sockets, the physical
interface's for excluded addresses, bound sockets and (Linux policy routing) marked sockets. CI runs it on
Linux, macOS, Windows (with Wintun) and FreeBSD (a 14.3 VM, built with the base clang). FreeBSD has no
per-socket interface binding (`bind_to_interface()` reports `operation_not_supported`): there the tunnel's own
traffic relies on `excluded_routes`. The library also builds on its own:
`xmake f -P libs/tau_tun -y && xmake build -P libs/tau_tun tau_tun_tests`.

The privileged tests also change routes on a live device (on Linux in both routing modes) and, on Linux, run
the kernel TCP echo with and without offload, checking that TSO reads and merged writes happened.

HyStart++ is measured over a simulated bottleneck with a one-BDP queue (764 queue drops without it, 440 with
it); a link that freezes and then delivers what it held shows a spurious timeout being undone.

### Fuzzing

`fuzz/packet_fuzzer.cpp` is a libFuzzer target (ASan and UBSan) for everything that reads device input: the
parsers, `flow_shard()`, the GSO splitter and a stack that keeps state across inputs. One mode repairs the
checksums first so random contents reach the TCP state machine. `fuzz/corpus` holds seeds.

```
xmake f -P libs/tau_tun -o build-fuzz --toolchain=clang --fuzz=y --tests=n -y
xmake build -P libs/tau_tun tau_tun_fuzz
build-fuzz/<plat>/<arch>/debug/tau_tun_fuzz -max_total_time=60 corpus libs/tau_tun/fuzz/corpus
```

CI fuzzes for two minutes on every push. A deterministic mutation sweep of the same code runs with the unit
tests (`TAU_TUN_FUZZ_ITERATIONS` raises it from 30,000).
