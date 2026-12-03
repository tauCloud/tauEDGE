# tau_vpn

IP packet tunnel protocols for tauCloud projects: WireGuard and IKEv2/IPsec (ESP, NAT-T, MOBIKE).
Sessions take and produce IP packets; attaching them to a TUN device or a virtual network is the caller's job.

Depends only on [PACE](https://github.com/TabNahida/PACE) (`pace::crypto`; the WireGuard and IKEv2 handshakes
need the primitives requested in TabNahida/PACE#40). Namespace `tau::vpn`, xmake target `tau_vpn`.

Current contents (M0): WireGuard message classification and receiver-index lookup for UDP demultiplexing.
