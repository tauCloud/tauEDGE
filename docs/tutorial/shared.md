# One port number for the site and the proxy

[简体中文](shared.zh-CN.md) · [Tutorial](README.md) · 04 · [Docs](../README.md) · [Home](../../README.md)

Your website already uses HTTPS. Staff need AnyTLS and Hysteria 2, but the network exposes one port number on both transports. Which process should read each connection?

![EDGE uses SNI on TCP. WAVE handles QUIC and hands web requests back to EDGE.](../diagrams/shared.svg)

The diagram uses the ports from the examples. The lab substitutes temporary ports.

## TCP can choose before decryption

The browser and proxy client use different names. This excerpt from [site-and-gateway.toml](../../examples/site-and-gateway.toml) puts one dispatcher in front of two TLS servers.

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

The browser sends `localhost` in the handshake. EDGE passes the connection to its HTTPS listener on 18444, which presents the site certificate, negotiates HTTP/1.1 or HTTP/2 and forwards to 8080. The proxy client sends `proxy.example.org`. WAVE on 18445 holds the key for that name and authenticates the user.

With identical SNI values this rule cannot distinguish the two applications. Give them different names or ports.

## UDP needs one QUIC endpoint

Both an HTTP/3 browser and a Hysteria 2 client send datagrams to UDP 18443. EDGE forwards them **all** to WAVE on 18447. WAVE terminates QUIC with the site certificate. This line on the Hysteria 2 listener in [site-wave.toml](../../examples/site-wave.toml) determines where web traffic goes.

```toml
http3_gateway = "127.0.0.1:18446"
```

Web requests return to the EDGE HTTP listener on 18446, then go to 8080. WAVE reserves `POST /auth` on every host for Hysteria 2. If the site uses that endpoint, separate the UDP listeners. Keep 18446 on loopback and serve only public routes there.

## Prove all five paths

Use the [default gateway](build.md) in terminal A. Set `WAVE` to the absolute path of [standalone WAVE](../COMPONENTS.md), or use the command below if it is on PATH. The script expects `tauedge gateway` and `tauwave wave tide tun` from `--features`. Run from the repository root with Python 3.10+, OpenSSL and curl. Check `curl -V` for HTTP2 and HTTP3. Set `CURL_BIN` to another curl executable if needed.

```sh
WAVE=${WAVE:-$(command -v tauwave)}
python3 -I -B scripts/e2e_site_gateway.py "$EDGE" "$WAVE"
```

```text
PASS independent EDGE and WAVE on one TCP/UDP port: /site, /site-h2, /site-h3?q=1, /anytls, /hysteria2
```

[The lab](../../scripts/e2e_site_gateway.py) creates a temporary certificate for the proxy name and runs requests concurrently. `/anytls` and `/hysteria2` identify test requests at the origin. They play no role in protocol selection. Only paths listed on the PASS line were tested. The website example certificate alone does not cover the proxy name.

The last check stops WAVE and requests the TCP site again. Neither TCP web hop needs WAVE, so the page still loads. An HTTP/3 client would lose its QUIC endpoint. Test with `--http3-only` to prevent silent fallback.

## What if the application cannot speak AnyTLS?

In the lab above, the proxy client starts AnyTLS before it reaches the gateway. A second design works for an application that only speaks ordinary TCP. The EDGE listener now takes plain traffic and **opens** an AnyTLS session to a peer. This requires the [TIDE build](../COMPONENTS.md#部署组合).

Read [gateway-anytls.toml](../../examples/gateway-anytls.toml) in connection order. The application connects to `listen` on 18080. The tag in `route.final` selects the peer at `server` on 8443. After authenticating the gateway, that peer dials `target` on 8080. The two loopback addresses are relative to different processes. If WAVE moves to another machine, its 8080 moves with it.

For a local comparison, set `EDGE` to the default executable, `TIDE_EDGE` to the TIDE-enabled build and `WAVE` to the standalone executable. This optional test uses temporary endpoints.

```sh
python3 -I -B scripts/e2e_gateway_tide.py --edge "$EDGE" --tide "$TIDE_EDGE" --wave "$WAVE"
```

[This test](../../scripts/e2e_gateway_tide.py) checks TCP and UDP in five profiles and verifies that a wrong peer name keeps the request from reaching the origin. Look for a PASS line each for `anytls`, `vless`, `vision`, `reality` and `hysteria2`.

[← TCP and UDP](03-forwarding.md) · [Move a service with the native cluster →](04-cluster.md)
