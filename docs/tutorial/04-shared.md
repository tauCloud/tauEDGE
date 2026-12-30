# 4. Share a port with proxies

[简体中文](04-shared.zh-CN.md) · [Tutorial](README.md) · [← Previous](03-forwarding.md) · [SNI routing reference](../reference/forwarding.md)

By the end, a website, AnyTLS and Hysteria 2 share port number 18443. On TCP, the gateway routes by host name. On UDP, [tauWAVE](https://github.com/tauCloud/tauWAVE) handles QUIC and hands website requests back to the gateway.

![The gateway sends TCP connections to the site or to WAVE by SNI, and all UDP to WAVE. WAVE authenticates proxy users and returns website requests to the gateway.](../diagrams/shared.svg)

Start with TCP and add UDP once that works. You need five terminals.

| Terminal | Runs | Role |
|---|---|---|
| A | `edge.toml` | The gateway, listening on 18443 |
| B | `origin.py orders` | The website backend on 8080 |
| C | `wave.toml` | The proxy server, which authenticates users |
| D | `client.toml` | A proxy client that offers local SOCKS ports |
| E | curl | Editing and testing |

## 1. Prepare WAVE and certificates

Install tauWAVE 0.1.0-alpha.3 or later. In terminals C and D, set `WAVE` to its absolute path, for example `WAVE=$(command -v tauwave)`. The output of `"$WAVE" --features` should include `wave` and `tide`.

The site and the proxy use different host names, so each needs a certificate. The sample certificate only covers `localhost`. In terminal E, create a test certificate for `proxy.example.org`.

```sh
mkdir -p build/lab
cp -R examples/tls build/lab/
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=proxy.example.org -addext subjectAltName=DNS:proxy.example.org -keyout build/lab/tls/proxy.key -out build/lab/tls/proxy.pem
```

## 2. Route TCP by host name

Create `build/lab/edge.toml`.

```toml
[node]
id = "edge"
services = ["gateway"]

[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "127.0.0.1:18443"
routes = [
    { host = "localhost", target = "127.0.0.1:18444" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:18444"
routes = [{ host = "localhost", target = "127.0.0.1:8080" }]

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
alpn = ["h2", "http/1.1"]
```

`front` reads only the host name in the TLS handshake (SNI) and does not decrypt anything. Connections for `localhost` go to `site` below, which presents the website certificate. Connections for `proxy.example.org` go to WAVE unchanged.

Create `build/lab/wave.toml`. Only this file holds the proxy users and the private key for the proxy name.

```toml
[node]
id = "wave"
services = ["proxy"]

[[inbound]]
tag = "anytls"
type = "anytls"
listen = "127.0.0.1:18445"
users = [{ name = "alice", password = "change-me-tcp" }]

[inbound.tls]
certificate_path = "tls/proxy.pem"
key_path = "tls/proxy.key"

[[outbound]]
tag = "direct"
type = "direct"
```

Create `build/lab/client.toml`. It plays the proxy client on an employee's computer.

```toml
[node]
id = "client"
services = ["proxy"]

[[inbound]]
tag = "local-anytls"
type = "mixed"
listen = "127.0.0.1:2080"

[[outbound]]
tag = "anytls"
type = "anytls"
server = "127.0.0.1:18443"
password = "change-me-tcp"

[outbound.tls]
server_name = "proxy.example.org"
certificate_path = "tls/proxy.pem"
```

Start these in terminals B, A, C and D, in that order.

```sh
python3 -I -B examples/tutorial/origin.py orders
```

```sh
"$EDGE" run -c build/lab/edge.toml
```

```sh
"$WAVE" run -c build/lab/wave.toml
```

```sh
"$WAVE" run -c build/lab/client.toml
```

Test from terminal E. The first command visits the website. The second reaches 8080 through the AnyTLS proxy.

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2080 http://127.0.0.1:8080/api/orders/1043
```

```json
{"order": "1042", "status": "packed"}
{"order": "1043", "status": "shipped"}
```

## 3. Add UDP

HTTP/3 and Hysteria 2 both run on QUIC and the gateway cannot tell them apart before forwarding, so it sends all UDP to WAVE.

**Gateway.** In `edge.toml`, add the line `http3_port = 18443` under `listen` in `site`. Then append two listeners. `quic` forwards UDP and `site-h3` accepts the website requests that WAVE hands back.

```toml

[[inbound]]
tag = "quic"
type = "udp"
listen = "127.0.0.1:18443/udp"
target = "127.0.0.1:18447"

[[inbound]]
tag = "site-h3"
type = "reverse_proxy"
listen = "127.0.0.1:18446"
routes = [{ host = "localhost", target = "127.0.0.1:8080" }]
```

**WAVE.** Append a Hysteria 2 listener to `wave.toml`. It terminates TLS for HTTP/3, so it uses the website certificate. `http3_gateway` says where website requests go.

```toml

[[inbound]]
tag = "quic"
type = "hysteria2"
listen = "127.0.0.1:18447/udp"
users = [{ name = "alice", password = "change-me-udp" }]
http3_gateway = "127.0.0.1:18446"

[inbound.tls]
certificate_path = "tls/example.pem"
key_path = "tls/example.key"
```

**Client.** Append a second local port to `client.toml` that uses Hysteria 2.

```toml

[[inbound]]
tag = "local-hysteria2"
type = "mixed"
listen = "127.0.0.1:2081"

[[outbound]]
tag = "hysteria2"
type = "hysteria2"
server = "127.0.0.1:18443"
password = "change-me-udp"

[outbound.tls]
server_name = "localhost"
certificate_path = "tls/example-ca.pem"

[[route.rules]]
inbound = ["local-hysteria2"]
outbound = "hysteria2"
```

A, C and D reload when you save. Test from terminal E and expect the same results as in step 2. The first command needs a curl with HTTP/3.

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2081 http://127.0.0.1:8080/api/orders/1043
```

## 4. Break it on purpose

**Misspell the proxy name.** Change `proxy.example.org` in `edge.toml` to `proxy.example.net` and save. Stop the client in terminal D with Ctrl+C, start it again, and repeat both commands from step 2. The website works and AnyTLS fails, because no route matches its SNI. Without the client restart you might not notice, since AnyTLS keeps reusing open connections. Restore the name and test again.

**Stop WAVE.** Press Ctrl+C in terminal C and repeat the commands from steps 2 and 3.

| Path | Result | Reason |
|---|---|---|
| Website over HTTP/1.1 or HTTP/2 | Works | Only the gateway is involved |
| Website over HTTP/3 | Fails | WAVE handles QUIC |
| AnyTLS, Hysteria 2 | Fail | WAVE authenticates them |

Browsers fall back to TCP when HTTP/3 fails, so test with `--http3-only`.

## Recap

- TCP is routed by SNI. Each service needs its own host name and certificate.
- Only one process can handle QUIC on a UDP port. Without Hysteria 2, let the gateway serve HTTP/3 directly as in [lesson 2](02-api.md).
- WAVE reserves `POST /auth` on every host and sees website plaintext. Read the [deployment steps for a shared port](../WEB.md#share-a-port-with-proxies) before going live.

To make the gateway itself an AnyTLS, VLESS or Hysteria 2 client, see [outbound protocols](../reference/forwarding.md). Stop every terminal with Ctrl+C.

[← Forward TCP and UDP](03-forwarding.md) · [Next: publish and roll back configuration →](05-cluster.md)
