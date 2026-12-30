# 3. Forward TCP and UDP

[简体中文](03-forwarding.zh-CN.md) · [Tutorial](README.md) · [← Previous](02-api.md) · [Forwarding reference](../reference/forwarding.md)

By the end, the gateway passes one TCP port and one UDP port unchanged to an application behind it. This suits databases, scanners and custom protocols, which have no URL to match.

```text
             listen                    target
curl   ──TCP──▶ tauedge :18080 ──TCP──▶ 127.0.0.1:8080
probe  ──UDP──▶ tauedge :51821 ──UDP──▶ 127.0.0.1:51820
```

Clients connect to `listen` and the gateway connects to `target`. Replies come back the same way.

You need three terminals: A for the gateway, B for the application, C for editing and testing. Stop the programs from the first two lessons.

## 1. Start the application

Start the sample application in terminal B. It serves a TCP status page on 8080 and echoes UDP messages on 51820.

```sh
python3 -I -B examples/tutorial/origin.py serve
```

## 2. Write two listeners

Create `build/lab/forward.toml`. If you skipped the earlier lessons, run `mkdir -p build/lab` first.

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

Each listener has one fixed target. The gateway does not parse the content, so there are no `files` or `routes`.

Check the file and start the gateway in terminal A.

```sh
"$EDGE" check -c build/lab/forward.toml
"$EDGE" run -c build/lab/forward.toml
```

## 3. Test both paths

In terminal C, request the status page. Then let `probe` play the scanner and send `hello` to 51821.

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
python3 -I -B examples/tutorial/origin.py probe
```

```text
{"origin": "demo", "path": "/"}
UDP 51821 -> 51820 -> hello
```

In lesson 1, `/` returned a web page. Here it returns JSON from the application. The difference is `type`: with `reverse_proxy` the gateway reads the path, and with `tcp` it hands the whole connection to the application.

## 4. Break it on purpose

Change the `target` of `scanner` to `"127.0.0.1:51829"`, where nothing is listening. Save it and run both commands from step 3 again.

The status page still works. `probe` waits 3 seconds and reports `timed out`. UDP has no connection setup, so a client with a wrong target simply never hears back. Check that the application is listening, then check `target`.

Change it back to 51820 and confirm that `probe` works again.

## Recap

| You need to | Use |
|---|---|
| Choose a destination by host or path | `reverse_proxy` |
| Hand a whole connection to one TCP service | `tcp` |
| Forward UDP messages or an existing QUIC or VPN service | `udp` |

With several backends, replace `target` with a health-checked [upstream pool](../reference/forwarding.md). Stop terminals A and B with Ctrl+C.

[← Enable HTTPS and HTTP/3](02-api.md) · [Next: share a port with proxies →](04-shared.md)
