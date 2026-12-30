# Serve an HTTPS site

[Tutorial](README.md)  /  01  ·  [简体中文](01-site.zh-CN.md)  ·  [Documentation](../README.md)

Start with one process. Your first request will read a file from disk. The API can stay offline for now.

## Terminal A · Start the gateway

Use the `EDGE` variable from [setup](README.md). Check the [site configuration](../../examples/gateway-site.toml) before binding a port.

```sh
"$EDGE" check -c examples/gateway-site.toml
"$EDGE" run -c examples/gateway-site.toml
```

Look for `ok (2 inbounds, 1 outbound, 1 file, services [gateway])`. Leave the second command running. A successful check confirms the configuration can be read. The operating system checks port availability when the process starts.

## Terminal B · Read the page

```sh
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
```

Find `Your site is live.` in the output. Compare it with [the HTML file](../../examples/www/index.html). The `files.root` value `www` resolves relative to the TOML file, so the gateway reads `examples/www/index.html`.

Use `localhost` for certificate verification and `-4` for the IPv4 listener. The sample CA applies to this request only. The test private key is public. Keep the example on loopback and use your own certificate and key before deployment.

## Why are there two listeners?

![TCP and UDP listeners share a port number and apply the same route list](../diagrams/request.svg)

HTTP/1.1 and HTTP/2 use TCP. HTTP/3 uses QUIC over UDP. `http3_port` advertises the UDP endpoint to clients. The second `[[inbound]]` actually opens it. Keep both sets of routes in sync.

**Optional** · If `curl -V` lists HTTP2, run the following and look for `HTTP/2 200`. A client with HTTP3 support can also try `--http3-only` in place of `--http2`.

```sh
curl --noproxy '*' -4fsS --http2 --cacert examples/tls/example-ca.pem -I https://localhost:18443/
```

**Checkpoint** · Keep A running for lesson 2. If you see a bind error, check both TCP and UDP on `18443`. If you stop here, press Ctrl+C in A.

---

← [Tutorial](README.md)  ·  [Route requests to an API](02-api.md) →
