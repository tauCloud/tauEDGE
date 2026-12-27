# tauEDGE 0.1.0 Alpha 5

This preview adds optional coordination between independently deployed gateways, tunnel servers and proxies. Keep your existing binaries and configuration until you have tested your deployment. Alpha 4 fixed targets and separate UDP ports still work.

## Changes since [Alpha 4](https://github.com/tauCloud/tauEDGE/releases/tag/v0.1.0-alpha.4)

- [Signed origin directory](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.5/docs/DISTRIBUTION.md). tauPORT Alpha 3 publishes a local snapshot for each configured native TCP origin. EDGE checks the signature, identities, site, account and fixed loopback destination before selection. Priorities, region, load, capacity and observed failures affect which origin handles the next request.
- Registered routes check liveness even on cache hits. Site and object revisions isolate cached responses. Expired or withdrawn routes without a healthy alternative return HTTP 503. A failed request is never retried against a different origin.
- [Shared UDP entry point](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.5/docs/WEB.md). tauWAVE Alpha 3 terminates QUIC, handles Hysteria 2 authentication and forwards ordinary HTTP/3 requests to a dedicated loopback HTTP listener on EDGE. The website cannot use POST /auth on this entry point.
- [Node permissions](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-alpha.5/docs/NODE_ACCESS.md) document which operations a peer may perform and when a revocation takes effect.

## Deployment

The desktop ZIP contains the gateway only. Run `tauedge --features` to confirm. Build [PORT Alpha 3](https://github.com/tauCloud/tauPORT/releases/tag/v0.1.0-alpha.3) or [WAVE Alpha 3](https://github.com/tauCloud/tauWAVE/releases/tag/v0.1.0-alpha.3) separately for the optional integrations. FIN and TIDE remain at Alpha 2. PACE remains at 1.3.4.

Use a protected local directory and a distinct HMAC key per export. Readers of a shared key can sign snapshots. A stalled publisher's last snapshot may remain eligible for up to 2.5 seconds. Version history is held in memory. Protect loopback listeners from untrusted local processes. The HTTP handoff is plaintext and conveys no authenticated client IP.

For rollback, restore the previous configuration with fixed targets and separate UDP ports before restarting the older binaries. Verify downloads with SHA256SUMS. See [all changes](https://github.com/tauCloud/tauEDGE/compare/v0.1.0-alpha.4...v0.1.0-alpha.5).
