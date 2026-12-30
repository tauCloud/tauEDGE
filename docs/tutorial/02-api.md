# Add HTTPS without changing the API

[Tutorial](README.md)  /  02  ·  [简体中文](02-api.zh-CN.md)  ·  [Documentation](../README.md)

The warehouse wants an HTTPS site. The order service already works over HTTP and cannot load a certificate. Put the certificate on EDGE. The browser negotiates TLS with EDGE, which can then read the path and make a separate HTTP request on loopback.

```text
curl → HTTPS :18443 → EDGE → HTTP :8080 → /api/orders/1042
     ←     TLS      ←      ←    JSON    ←
```

## What changes in the configuration?

Open [gateway-site.toml](../../examples/gateway-site.toml). The `/api` rule still points to `127.0.0.1:8080`. A bare address here selects cleartext HTTP. The new `[inbound.tls]` section configures the **visitor side**. For a remote backend, plan [transport protection](../DISTRIBUTION.md) for the second leg as well.

This example has its own [homepage](../../examples/www/index.html). Use curl to make the same lookup as the button did in lesson 1.

## Compare the two legs

Keep the order service running in B, or start it with `python3 -I -B examples/tutorial/origin.py orders`. Stop the first gateway. In terminal A, from the repository root, use the [same binary](build.md).

```sh
"$EDGE" check -c examples/gateway-site.toml
"$EDGE" run -c examples/gateway-site.toml
```

In a third terminal at the repository root, ask the service directly, then go through EDGE. The certificate names `localhost`. The test key is public, so keep this lab on loopback and trust the sample CA only for this command.

```sh
curl --noproxy '*' -fsS http://127.0.0.1:8080/api/orders/1042
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

Both replies should contain the same order. Look in B for two requests with the **full path**, including `/api`.

```json
{"order": "1042", "status": "packed"}
```

If the first fails, check the service on 8080. If only the second fails, check the certificate name and the 18443 listener. A 502 after TLS succeeds points to the connection from EDGE to the service.

## Why does the file define port 18443 twice?

![TCP serves HTTP/1.1 and HTTP/2. UDP serves HTTP/3. Both select a file or an origin by path.](../diagrams/request.svg)

HTTP/1.1 and HTTP/2 use TCP. HTTP/3 uses QUIC over UDP. `http3_port` advertises the port. The second listener actually binds UDP. Both need the same `/api` rule or the result can depend on which protocol the browser picks.

A successful configuration check cannot tell you whether those sockets are free. If startup fails, check both TCP and UDP on 18443.

If `curl -V` lists HTTP2 or HTTP3, try `--http2` or `--http3-only` in place of `--http1.1`. Compare the order and the log in B again. Stop A and B with Ctrl+C.

[Fields and limits](../reference/web.md)

---

← [Why does the page load but the order lookup fail?](01-site.md)  ·  [When should the gateway forward the whole connection?](03-forwarding.md) →
