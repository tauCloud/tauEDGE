# Enable HTTPS and HTTP/3

[简体中文](https.zh-CN.md) · [Documentation](../README.md)

The certificate goes on the gateway and the backend stays as it is. This page adds HTTPS to [the site you just built](site.md) and then turns on HTTP/3. HTTP/1.1 and HTTP/2 use TCP while HTTP/3 uses UDP, so you end up with two listeners.

![TCP 18443 accepts HTTP/1.1 and HTTP/2. UDP 18443 accepts HTTP/3. Each listener has its own routes and sends /api to 8080.](../diagrams/request.svg)

The terminals keep their roles: A for the gateway, B for the order service, C for editing and testing. If the order service has stopped, start it again with `python3 -I -B examples/tutorial/origin.py orders`.

## Add a certificate

The repository has a sample certificate for `localhost`. Copy it in terminal C. Its private key is public, so never use it for a real site.

```sh
cp -R examples/tls build/lab/
```

Change `build/lab/shop.toml` to this. The port and the `[inbound.tls]` table are what changed.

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

Restart the gateway in terminal A:

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

Test it from terminal C. `--cacert` trusts the sample CA for this one request and leaves your system alone.

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

Traffic from the browser to the gateway is now encrypted. `target` names no scheme, so the gateway still talks plain HTTP to the order service. That is fine on one machine. If the backend is on another one, [use TLS to the origin](../WEB.md#connect-to-an-origin-over-tls).

## Add HTTP/3

A browser's first visit uses TCP, so something has to tell it that HTTP/3 is available on UDP. Add this line under `listen` in the `tag = "https"` listener:

```toml
http3_port = 18443
```

Then add the UDP listener that accepts HTTP/3 at the end of the file. TCP and UDP ports are independent, so both can use the same number.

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

Save, wait for `configuration applied`, and look at the response headers:

```sh
curl --noproxy '*' -4sS -o /dev/null -D - --cacert build/lab/tls/example-ca.pem https://localhost:18443/
```

`alt-svc: h3=":18443"` is the hint for browsers.

To test HTTP/3 directly, you need a curl that lists `HTTP3` under Features in `curl -V`. `--http3-only` stops it from quietly falling back to TCP.

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

## When HTTP/3 and HTTP/2 disagree

Each listener has its own routes, and changing only one of them is an easy mistake. Delete the three `[[inbound.routes]]` lines under `tag = "http3"`, save, and send one request over each protocol:

```sh
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http1.1 --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '*' -4sS -o /dev/null -w '%{http_code}\n' --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
```

```text
200
404
```

Same URL, different answers. Browsers switch protocols on their own, so users see a site that works only some of the time. When that happens, compare the routes of the two listeners first. Put the three lines back to fix it.

[gateway-site.toml](../../examples/gateway-site.toml) is a complete version of this configuration. Before going live, work through the checklist in the [web guide](../WEB.md#enable-https-http2-and-http3).
