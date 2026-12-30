# Route requests to an API

[Tutorial](README.md)  /  02  ·  [简体中文](02-api.zh-CN.md)  ·  [Documentation](../README.md)

Reuse the site from [lesson 1](01-site.md). The goal is to prove which process handles each path. Open a third terminal in the repository root.

## Terminal C · Start an origin

```sh
python3 -I -B examples/tutorial/origin.py serve
```

Wait for `Ready on 127.0.0.1 (HTTP 8080, UDP 51820)`. This [demo process](../../examples/tutorial/origin.py) answers two HTTP paths, `/` and `/api/status`. Its UDP socket is for the next lesson. Neither socket serves files from your checkout.

## Terminal B · Compare direct and proxied requests

```sh
curl --noproxy '*' -fsS 'http://127.0.0.1:8080/api/status?via=edge'
curl --noproxy '*' -4fsS --cacert examples/tls/example-ca.pem 'https://localhost:18443/api/status?via=edge'
```

Both requests should return the same JSON. Look for two GET lines in C.

```json
{"origin": "demo", "path": "/api/status?via=edge"}
```

The first request establishes that the origin is healthy. The second reaches EDGE over HTTPS. EDGE terminates TLS, matches the `/api` route and forwards the original path and query over local HTTP. A bare `host:port` in this HTTP route selects plaintext upstream traffic.

## Change one thing

```sh
curl --noproxy '*' -4fsS --cacert examples/tls/example-ca.pem https://localhost:18443/
```

You should see HTML and **no new request** in C. The default file handler answered `/`. For a second experiment, stop C with Ctrl+C. The API request should now fail while the homepage still loads. Restart C before lesson 3.

If the direct request fails, check C and port `8080`. If only the HTTPS request fails, check the certificate, the TCP listener and the route in [gateway-site.toml](../../examples/gateway-site.toml). For an encrypted connection between hosts, see [origin TLS](../DISTRIBUTION.md).

**Checkpoint** · Stop the gateway in A with Ctrl+C. Leave C running. If you are done, stop C too.

---

← [Serve an HTTPS site](01-site.md)  ·  [Forward TCP and UDP](03-forwarding.md) →
