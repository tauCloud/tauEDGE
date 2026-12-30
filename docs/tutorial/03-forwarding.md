# When should the gateway forward the whole connection?

[Tutorial](README.md)  /  03  ·  [简体中文](03-forwarding.zh-CN.md)  ·  [Documentation](../README.md)

The warehouse now has a scanner. It sends one UDP datagram when someone presses **Test**. The existing application understands the message. The gateway only needs to get it there and return the reply. There is no URL to match.

The same application also has a TCP status port. Here is how [gateway.toml](../../examples/gateway.toml) connects the two services. Read each row from left to right, then follow the reply back.

```text
                 listen              target
curl   → TCP →   EDGE :18080    →    127.0.0.1:8080
probe  → UDP →   EDGE :51821    →    127.0.0.1:51820
```

The device sends to `listen`. EDGE sends to `target`. Both rows have a fixed destination. The TCP listener passes a stream of bytes. The UDP listener preserves the boundaries between messages. The tag `vpn-forward` is just a name. This lab uses an echo service.

## Did the reply make it back?

Stop previous examples. From the repository root, start both services in terminal B. The [Python helper](../../examples/tutorial/origin.py) plays the application. Its `probe` command will play the scanner.

```sh
python3 -I -B examples/tutorial/origin.py serve
```

In terminal A, start the [gateway](build.md).

```sh
"$EDGE" run -c examples/gateway.toml
```

In a third terminal, send one message and request the status page.

```sh
python3 -I -B examples/tutorial/origin.py probe
curl --noproxy '*' -fsS http://127.0.0.1:18080/
```

```text
UDP 51821 -> 51820 -> hello
{"origin": "demo", "path": "/"}
```

The probe prints `hello` only after it receives the original bytes back. If only TCP works, check the UDP addresses separately. Sending directly to 51820 would bypass EDGE.

## Why did the homepage turn into JSON?

[Lesson 1](01-site.md) used the very same URL. That listener read the path and chose a file. With `type = "tcp"` the whole stream goes to 8080. Python now reads `GET /` and returns JSON. To make different paths go to different places, switch back to `reverse_proxy`.

Stop A and B with Ctrl+C.

[Fields and limits](../reference/forwarding.md)

---

← [Add HTTPS without changing the API](02-api.md)  ·  [Website and proxies on one port](shared.md) →
