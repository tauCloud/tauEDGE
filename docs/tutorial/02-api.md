# 2. Enable HTTPS and HTTP/3

[简体中文](02-api.zh-CN.md) · [Tutorial](README.md) · [← Previous](01-site.md) · [Web reference](../reference/web.md)

By the end, the site from lesson 1 answers at `https://localhost:18443/` over HTTP/1.1, HTTP/2 and HTTP/3. The order service still speaks plain HTTP and needs no changes.

![TCP 18443 accepts HTTP/1.1 and HTTP/2. UDP 18443 accepts HTTP/3. Each listener has its own routes and sends /api to 8080.](../diagrams/request.svg)

Keep the same three terminals: A for the gateway, B for the order service, C for editing and testing. If B has stopped, run `python3 -I -B examples/tutorial/origin.py orders` again.

## 1. Add a certificate

In terminal C, copy the sample certificate. It only covers `localhost` and its key is public, so never use it for a real site.

```sh
cp -R examples/tls build/lab/
```

Change `build/lab/shop.toml` to the following. `listen` moves to 18443 and `[inbound.tls]` is new.

```toml
[node]
id = "shop"
services = ["gateway"]

[[inbound]]
tag = "https"
type = "reverse_proxy"
listen = "127.0.0.1:18443"
files = { root = "www" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h2", "http/1.1"]
```

Check it and start the gateway in terminal A.

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

Send a request from terminal C. `--cacert` trusts the sample CA for this request only.

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

Encryption ends at the gateway. `target` names no scheme, so the gateway still uses plain HTTP to reach the order service. When the origin is on another machine, [connect to it over TLS](../WEB.md#connect-to-an-origin-over-tls).

## 2. Add HTTP/3

HTTP/3 runs over UDP and needs its own listener. First add one line under `listen` in the `tag = "https"` listener. It tells browsers which port serves HTTP/3.

```toml
http3_port = 18443
```

Then append the UDP listener to the end of the file. TCP and UDP ports are separate, so both can use the same number.

```toml

[[inbound]]
tag = "http3"
type = "reverse_proxy"
listen = "127.0.0.1:18443/udp"
files = { root = "www" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h3"]
```

Save it, wait for `configuration applied`, and look at the response headers.

```sh
curl --noproxy '*' -4sS -o /dev/null -D - --cacert build/lab/tls/example-ca.pem https://localhost:18443/
```

`alt-svc: h3=":18443"` is the advertisement that `http3_port` adds.

If `curl -V` lists `HTTP3` under Features, test the UDP listener directly. `--http3-only` keeps curl from falling back to TCP. Otherwise use a curl build with HTTP/3, or just read the next section.

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

## 3. Break it on purpose

Delete the three `[[inbound.routes]]` lines from the `tag = "http3"` listener and save. Look up the order once with each protocol.

```sh
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http1.1 --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```text
200
404
```

The same URL gives different results depending on the protocol. Browsers switch to HTTP/3 on their own, so this mistake looks like an intermittent fault. Put the three lines back and confirm that both requests return 200.

## Recap

- The gateway holds the certificate. The backend does not change.
- `http3_port` only advertises HTTP/3. The UDP listener accepts it.
- Change the routes on both listeners together.

Compare your file with [gateway-site.toml](../../examples/gateway-site.toml), which adds an `/assets` route. Stop terminals A and B with Ctrl+C.

[← Publish a site and connect an API](01-site.md) · [Next: forward TCP and UDP →](03-forwarding.md)
