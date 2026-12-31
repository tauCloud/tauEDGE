# Standalone gateway host

The default gateway builds directly from this tree. It has no generated component includes.
The original extraction used [these component revisions](https://github.com/tauCloud/tauEDGE/blob/5ccda79d0f30eff1b75189435ad6ed771e743dfa/deps/0.1.0-dev.2.lock).

* `app` and `runtime` derive from tauWAVE 23c1e17, AGPL-3.0-only (see [LICENSE](../LICENSE)).
  The gateway profile was selected at extraction. Maintain gateway changes here.
* `network` retains the MIT license and notices from tauFIN d70aa09 for the endpoint types. PACE 1.4.1 handles address, prefix and host/port parsing, including IPv4 unmapping. DNS and tauTIDE use [from_bytes](https://github.com/TabNahida/PACE/issues/86) for network-order address octets.
* `contracts` retains the GPL-3.0-only license from tauTIDE cc2fa70 for the abstract I/O interfaces.

Do not refresh this directory from an installed package. The mobile SDK and optional protocol builds
have their own dependency graph. No tauPORT or tauWAVE process is launched by the binary.
