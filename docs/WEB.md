# Publish websites and reverse proxies

[简体中文](WEB.zh-CN.md) · [Documentation](README.md) · [Try it locally](tutorial/site.md) · [Fields, limits and status codes](reference/web.md)

This guide covers publishing a site, connecting origins, caching, and proxying WebSocket and gRPC. Defaults, matching rules, runtime limits and status codes live in the [technical reference](reference/web.md).

[Minimal site](#publish-a-minimal-site) · [HTTPS and HTTP/3](#enable-https-http2-and-http3) · [File directory](#publish-a-separate-file-directory) · [Encrypted origins](#connect-to-an-origin-over-tls) · [Cache](#cache-public-assets) · [WebSocket and gRPC](#proxy-websocket-and-grpc) · [Share a port](#share-a-port-with-proxies)

## Publish a minimal site

Use `type = "reverse_proxy"` to serve local files and a backend API together. Save the following as `site.toml`, create a `public/` directory beside it and add an `index.html`.

```toml
[node]
id = "web"
services = ["gateway"]

[[inbound]]
tag = "site"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "public" }

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:9000"
```

```sh
tauedge check -c site.toml
tauedge run -c site.toml
```

`http://127.0.0.1:18080/` returns the home page. `/api/users?q=1` goes to port 9000 with its original path and query.

Keep only public files in `public/`. The gateway reads static files directly, so outbound block rules cannot protect this directory.

## Enable HTTPS, HTTP/2 and HTTP/3

The [two-listener example](../examples/gateway-site.toml) serves TCP and UDP on the same port number. Run it from the repository root.

```sh
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

Check each protocol from another terminal. Use `curl -V` first to confirm that your client supports HTTP2 and HTTP3.

```sh
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
curl --noproxy '*' -4fsS --http2 --cacert examples/tls/example-ca.pem https://localhost:18443/
curl --noproxy '*' -4fsS --http3-only --cacert examples/tls/example-ca.pem https://localhost:18443/
```

Each should return the home page containing `Your site is live.` The `/api` route also needs an application on 8080. You can use the [sample order service](tutorial/site.md#connect-the-order-service).

![TCP and UDP requests for one host use separate listeners, then select files or an HTTP origin by path](diagrams/request.svg)

Before going live, check the following.

- Replace the public example certificate and key. Never trust the example CA system-wide.
- Open the TCP and UDP ports separately.
- Keep routes, certificates and access policy the same on both listeners. Otherwise a browser gets different results when it changes protocol.
- Set `http3_port` to the UDP port clients actually use. It only advertises the port. The UDP listener is what accepts HTTP/3.

On reload the gateway prepares the new directory and certificate before switching listeners. A failure keeps the current site. Edits inside the directory take effect immediately. After replacing the directory itself, send SIGHUP so the gateway opens it again.

## Publish a separate file directory

`files` also works on a single route. This rule maps `/assets/logo.svg` to `dist/logo.svg` and lets browsers cache it for five minutes. `index = ""` turns off directory indexes.

```toml
[[inbound.routes]]
host = "www.example.org"
path = "/assets"
files = { root = "dist", index = "", cache_control = "public, max-age=300" }
```

Once this route matches, a missing file returns 404 without trying another route. A file can be up to 8 MiB by default and is read in full on each request. For large files or slow disks, use a separate file origin.

## Connect to an origin over TLS

The scheme in `target` chooses the origin protocol, whatever the visitor uses. For example, `https://api.example.org:443` uses HTTP/1.1 over TLS and `h2://` uses HTTP/2. See [origins](reference/web.md#origins) for the full list.

The gateway verifies the origin's certificate and the host in `target` against the system trust roots. If the origin uses a private CA, name it under `[[inbound]]`.

```toml
upstream_ca_file = "origin-ca.pem"
```

If the origin must also verify the gateway, or each route should admit only certain nodes, see [direct node connections](DISTRIBUTION.md#节点直连). To choose among several tauPORT origins automatically, use a [signed directory](DISTRIBUTION.md#签名目录与自动选源).

## Cache public assets

Enable the cache only for content that is identical for everyone. Prefer versioned paths and publish updates under a new path.

```toml
[[inbound.routes]]
path = "/images"
target = "127.0.0.1:9000"
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }
```

The origin must return exactly `Cache-Control: public, max-age=N` with no other directives. Send the same GET twice without cookies or a query. A hit carries an `Age` header.

```sh
curl --noproxy '*' -fsS -o /dev/null -D - http://127.0.0.1:18080/images/logo.svg
```

If the second request still reaches the origin, compare it with the [cache conditions](reference/web.md#cache). This cache is separate from `files.cache_control`, which only instructs browsers.

## Proxy WebSocket and gRPC

The [complete example](../examples/gateway-web.toml) serves HTTP, WebSocket and gRPC on one HTTPS port. Keep `alpn = ["h2", "http/1.1"]` on the listener and add a route for each.

```toml
[[inbound.routes]]
host = "localhost"
path = "/ws"
target = "http://127.0.0.1:8082"

[[inbound.routes]]
host = "localhost"
path = "/example.Echo"
target = "h2c://127.0.0.1:50051"
```

| Protocol | Listener | Origin |
|---|---|---|
| WebSocket | HTTP/1.1, plain or TLS | `http://` or `https://` |
| gRPC | HTTP/2 | `h2c://` or `h2://` |

gRPC routes match `/package.Service`, so `/example.Echo/Send` uses the second route above. Use `h2://` across hosts. Keep cleartext `h2c` to loopback or a trusted network.

Proxied bodies have no total size limit by default. Set one under `[[inbound]]` if you need it. For gRPC it counts the whole stream. For WebSocket it stops applying after the upgrade.

```toml
max_request_bytes = 1048576
max_response_bytes = 8388608
```

## Share a port with proxies

A website can share one port number with AnyTLS and Hysteria 2. On TCP, tauEDGE routes by SNI. On UDP, [tauWAVE](https://github.com/tauCloud/tauWAVE) handles QUIC and hands website requests back to tauEDGE. [Share a port with proxies](tutorial/shared-port.md) explains each path. These are the deployment steps. They need tauWAVE 0.1.0-alpha.3 or later.

1. Stop the two-listener example above. From the repository root, start the origin, [tauWAVE](../examples/site-wave.toml) and [tauEDGE](../examples/site-and-gateway.toml) in three terminals.

   ```sh
   python3 -m http.server 8080 --bind 127.0.0.1 --directory examples/www
   ```

   ```sh
   tauwave run -c examples/site-wave.toml
   ```

   ```sh
   tauedge run -c examples/site-and-gateway.toml
   ```

2. Verify the site with the three curl commands above. `--http3-only` keeps the client from falling back to TCP.
3. Give the proxy domain its own certificate. The example certificate covers `localhost` but not `proxy.example.org`. Do not turn off certificate verification.
4. For deployment, replace every example credential, certificate and domain. Update the Host routes on both tauEDGE website listeners.

If tauWAVE stops, the TCP website stays up while HTTP/3 and the proxies are interrupted. Use separate listeners for HTTP/3 and Hysteria 2 if the site itself handles `POST /auth` or Hysteria 2 needs `obfs`, `realm` or `masquerade`. tauWAVE sees website plaintext. Read the [security boundaries of the shared QUIC entry point](NODE_ACCESS.md#共享-quic-入口) before deploying.
