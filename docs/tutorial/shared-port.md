# Share a port with proxies

[简体中文](shared-port.zh-CN.md) · [Documentation](../README.md)

If you only have one public port, a website, AnyTLS and Hysteria 2 can all live on it. tauEDGE sits in front and [tauWAVE](https://github.com/tauCloud/tauWAVE) authenticates the proxy users.

![The gateway sends TCP connections to the site or to tauWAVE by SNI, and all UDP to tauWAVE. tauWAVE authenticates proxy users and returns website requests to the gateway.](../diagrams/shared.svg)

TCP and UDP are split in different ways:

- **TCP**: the client names a host in the TLS handshake (SNI). tauEDGE reads that name and picks a destination without decrypting anything.
- **UDP**: HTTP/3 and Hysteria 2 are both QUIC and look the same before decryption. Everything goes to tauWAVE, which sends website requests back.

Set up TCP first and add UDP once it works. There are quite a few processes, so open five terminals:

| Terminal | Runs | Role |
|---|---|---|
| A | `edge.toml` | tauEDGE, listening on 18443 |
| B | `origin.py orders` | The website backend on 8080 |
| C | `wave.toml` | The tauWAVE server, which authenticates proxy users |
| D | `client.toml` | A proxy client with local SOCKS ports |
| E | curl | Editing and testing |

## Prepare tauWAVE and certificates

You need tauWAVE 0.1.0-alpha.3 or later. Set `WAVE` in terminals C and D, for example with `WAVE=$(command -v tauwave)`. `"$WAVE" --features` should include `wave` and `tide`.

The site and the proxy use different host names and each needs a certificate. The sample one only covers `localhost`, so create another for `proxy.example.org` in terminal E:

```sh
mkdir -p build/lab
cp -R examples/tls build/lab/
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=proxy.example.org -addext subjectAltName=DNS:proxy.example.org -keyout build/lab/tls/proxy.key -out build/lab/tls/proxy.pem
```

## Route TCP by host name

`build/lab/edge.toml`:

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

`front` only looks at the host name. `localhost` goes to `site` below, which presents the website certificate. `proxy.example.org` goes to tauWAVE untouched.

`build/lab/wave.toml`, the only place for proxy users and the private key of the proxy name:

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

`build/lab/client.toml`, standing in for the proxy client on a user's computer:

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

Start these in terminals B, A, C and D, in that order:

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

Test from terminal E. The first command visits the website. The second reaches 8080 through AnyTLS.

```sh
curl --noproxy '*' -4sS --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2080 http://127.0.0.1:8080/api/orders/1043
```

```json
{"order": "1042", "status": "packed"}
{"order": "1043", "status": "shipped"}
```

## Add UDP

**tauEDGE**: add the line `http3_port = 18443` under `listen` in `site` in `edge.toml`, then add two listeners at the end. `quic` sends UDP out and `site-h3` takes the website requests that tauWAVE sends back.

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

**tauWAVE**: add a Hysteria 2 listener at the end of `wave.toml`. It also handles TLS for HTTP/3, so it uses the website certificate. `http3_gateway` is where website requests go.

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

**Client**: open a second local port at the end of `client.toml` that uses Hysteria 2.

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

A, C and D reload when you save. Test again from terminal E and expect the same results. The first command needs a curl with HTTP/3.

```sh
curl --noproxy '*' -4sS --http3-only --cacert build/lab/tls/example-ca.pem https://localhost:18443/api/orders/1042
curl --noproxy '' -sS -x socks5h://127.0.0.1:2081 http://127.0.0.1:8080/api/orders/1043
```

## When only part of it works

Start with which path is broken:

| Symptom | Check |
|---|---|
| Only AnyTLS fails | Whether the proxy name in `edge.toml` matches `server_name` in the client |
| HTTP/3, AnyTLS and Hysteria 2 all fail, HTTPS works | Whether tauWAVE is running |
| Browsers work but `--http3-only` fails | UDP is broken. Browsers fall back to TCP, which hides it |

After changing the proxy name, restart the client before testing. AnyTLS keeps reusing open connections, so you may not see the change otherwise.

## Before going live

tauWAVE decrypts HTTP/3, so it sees website plaintext. It also reserves `POST /auth` on every host. If that is not acceptable, give the website and Hysteria 2 separate UDP ports. The [web guide](../WEB.md#share-a-port-with-proxies) has the deployment steps. If you do not need Hysteria 2, [serving HTTP/3 from tauEDGE](https.md) is simpler.
