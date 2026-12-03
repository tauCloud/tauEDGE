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
  - Zero-window persist probing; RFC 5961 RST/SYN challenge ACKs; TIME-WAIT reuse by a newer SYN.
- **UDP** datagrams become `udp_datagram` events; `udp_send()` writes replies.
- **ICMP/ICMPv6** echo requests are answered for any destination.
- IPv4 fragments are counted and dropped (reassembly is not implemented yet). SACK and timestamps are parsed
  but not used.

## Packets (`<tau/tun/packet.hpp>`)

Parsers and builders for IPv4/IPv6 (with extension headers), TCP (with options), UDP and ICMP, and RFC 1071
checksum helpers.

## Devices

Not implemented yet: Linux `/dev/net/tun` + rtnetlink, macOS `utun`, FreeBSD `/dev/tun`, Windows Wintun,
Android `VpnService` and iOS `NEPacketTunnelProvider` descriptors.

## Tests

`xmake test tau_tun_tests/*` runs two stacks against each other over a simulated link with loss, reordering
and latency. `TAU_TUN_SEEDS=300` widens the randomized sweep, `TAU_TUN_PROFILE=<seed>:<index>` runs one
combination, and `TAU_TUN_TRACE=1` prints every packet.
