# Forward TCP and UDP

[简体中文](forwarding.zh-CN.md) · [Documentation](../README.md)

Databases, scanners and custom protocols have no URL, and the gateway does not need to understand them. It can pass the port straight through.

```text
             listen                    target
curl   ──TCP──▶ tauEDGE :18080 ──TCP──▶ 127.0.0.1:8080
probe  ──UDP──▶ tauEDGE :51821 ──UDP──▶ 127.0.0.1:51820
```

Open three terminals: A for the gateway, B for the application, C for editing and testing. If an earlier example is still running, stop it first because it uses the same ports.

## Set up two ports

Start the sample application in terminal B. It serves a TCP status page on 8080 and echoes UDP messages on 51820.

```sh
python3 -I -B examples/tutorial/origin.py serve
```

Create `build/lab/forward.toml`. Run `mkdir -p build/lab` first if the directory does not exist.

```toml
[node]
id = "forward"
services = ["gateway"]

[[inbound]]
tag = "status"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"

[[inbound]]
tag = "scanner"
type = "udp"
listen = "127.0.0.1:51821"
target = "127.0.0.1:51820"
```

A `tcp` or `udp` listener has a single `target` and no `files` or `routes`.

Start the gateway in terminal A:

```sh
"$EDGE" check -c build/lab/forward.toml
"$EDGE" run -c build/lab/forward.toml
```

Test it from terminal C. `probe` sends one `hello` to 51821.

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
python3 -I -B examples/tutorial/origin.py probe
```

```text
{"origin": "demo", "path": "/"}
UDP 51821 -> 51820 -> hello
```

The status page is JSON from the application. With `reverse_proxy` the gateway decides what to do with `/`. With `tcp` the whole connection belongs to the application.

## When UDP gets no reply

With a wrong TCP target, the connection closes right away. UDP has no connection step, so with a wrong target the client just waits. Change the `target` of `scanner` to `"127.0.0.1:51829"` and test again. The status page works, and `probe` reports `timed out` after 3 seconds.

So for a UDP timeout, first make sure the application is listening, then check `target`. Change it back to 51820 and it works again.

## Which listener to use

| You want to | `type` |
|---|---|
| Route HTTP by host or path | `reverse_proxy` |
| Route TLS by host and let the backend decrypt it | `tls_passthrough` |
| Hand a whole port to one TCP service | `tcp` |
| Forward UDP, including an existing QUIC or VPN service | `udp` |

With several backends, replace `target` with a health-checked [upstream pool](../reference/forwarding.md#choosing-a-backend).
