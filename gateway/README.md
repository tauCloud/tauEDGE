# Standalone gateway host

The default gateway builds directly from this tree. It has no generated component includes.
The following code was extracted at the revisions in [the development lock](../deps/0.1.0-dev.2.lock).

* `app` and `runtime` derive from tauWAVE 23c1e17, AGPL-3.0-only (see [LICENSE](../LICENSE)).
  The gateway profile was selected at extraction. Maintain gateway changes here.
* `network` retains the MIT license and notices from tauFIN d70aa09 for the address and endpoint codecs.
* `contracts` retains the GPL-3.0-only license from tauTIDE cc2fa70 for the abstract I/O interfaces.

Do not refresh this directory from an installed package. The mobile SDK and optional protocol builds
have their own dependency graph. No PORT or WAVE process is launched by the binary.
