# Forward TCP and UDP

[Tutorial](README.md)  /  03  ·  [简体中文](03-forwarding.zh-CN.md)  ·  [Documentation](../README.md)

Keep the origin in terminal C. If you skipped lesson 2, run `python3 -I -B examples/tutorial/origin.py serve` in C first. In A, use the [gateway configuration](../../examples/gateway.toml) with two fixed targets.

```sh
"$EDGE" check -c examples/gateway.toml
"$EDGE" run -c examples/gateway.toml
```

## Follow the port numbers

```text
client               tauedge run             origin.py
curl   ── TCP ──►    127.0.0.1:18080   ──►   127.0.0.1:8080
probe  ── UDP ──►    127.0.0.1:51821   ──►   127.0.0.1:51820
```

In B, send one request through each listener.

```sh
curl --noproxy '*' -fsS http://127.0.0.1:18080/
python3 -I -B examples/tutorial/origin.py probe
```

Expect two lines.

```text
{"origin": "demo", "path": "/"}
UDP 51821 -> 51820 -> hello
```

**Why did `/` change from HTML to JSON?** This listener forwards the TCP stream. The Python origin receives the HTTP request and chooses the response. Lesson 2 used `reverse_proxy`, where EDGE could read the path and choose the file itself.

The UDP probe sends `hello` to `51821` and checks the reply. It can detect a broken return path even if the TCP test succeeds. The `vpn-forward` tag is only a label. In this lab the destination is an echo socket. If you substitute a VPN endpoint, that endpoint owns the VPN keys.

If UDP times out, confirm C is running and compare `listen` with `target`. The probe must send to `51821`. Sending directly to `51820` would bypass EDGE.

**Checkpoint** · Stop A and C with Ctrl+C. For two healthy origins and round-robin selection, see [gateway-pool.toml](../../examples/gateway-pool.toml). It needs a second server on port `8081`.

---

← [Route requests to an API](02-api.md)  ·  [Follow a configuration rollout](04-cluster.md) →
