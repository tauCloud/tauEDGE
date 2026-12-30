# Web serving and reverse proxy

[Reference](README.md) · [简体中文](web.zh-CN.md) · [Site tutorial](../tutorial/01-site.md) · [TCP, UDP and TLS passthrough](forwarding.md)

A `reverse_proxy` listener handles HTTP requests. It matches the **client Host and path** before it opens a file or selects an origin. The client and origin can use different HTTP versions. For example, an HTTPS page can load from disk while its `/api` requests go to a local HTTP/1.1 service.

[Listener](#listener) · [TLS](#tls) · [Route order](#route-order) · [Files](#files) · [Origins](#origins) · [Cache](#cache) · [Reuse and limits](#reuse-and-limits) · [WebSocket](#websocket) · [gRPC](#grpc) · [Errors](#errors)

**Runnable example.** From the repository root, use a build with `gateway`. [gateway-site.toml](../../examples/gateway-site.toml) binds TCP and UDP on loopback. The home page needs no origin. Keep the bundled certificate and key for local testing only.

```sh
tauedge check -c examples/gateway-site.toml
tauedge run -c examples/gateway-site.toml
```

In a second terminal, expect `Your site is live.` from [www/index.html](../../examples/www/index.html). Use `--http3-only` in place of `--http1.1` to test UDP with an HTTP/3 build of curl.

```sh
curl --noproxy '*' -4fsS --http1.1 --cacert examples/tls/example-ca.pem https://localhost:18443/
```

## Listener

Set `services = ["gateway"]` in `[node]` for a dedicated gateway. Put the fields below in `[[inbound]]`, **before** opening `[inbound.tls]` or `[[inbound.routes]]`. After a table header, TOML assigns subsequent fields to that table.

| Field | Type and default | Constraint |
| --- | --- | --- |
| `tag` | String, required | Nonempty, unique among inbounds |
| `type` | String, required | `"reverse_proxy"` |
| `listen` | String, required | `IP:port` or `[IPv6]:port`, optional `/tcp` or `/udp`. Port 0 selects a free port |
| `target` / `files` | String / table, absent | One optional fallback. Without a fallback, supply at least one route |
| `routes` | Array of tables, absent | Inline array or repeated `[[inbound.routes]]` |
| `h2c` | Boolean, `false` | `true` selects HTTP/2 prior knowledge on cleartext TCP only. No HTTP/1.1 Upgrade |
| `http3_port` | Integer, absent | 1–65535 on HTTPS over TCP. Advertises `Alt-Svc: h3=":PORT"; ma=3600` |
| `max_request_bytes` / `max_response_bytes` | Integers, unlimited when omitted | Nonnegative byte limits per proxied body, independent of file limits |

## TLS

Plain TCP serves HTTP/1.1 by default. Adding `[inbound.tls]` terminates TLS at the gateway. UDP always requires TLS. An explicit transport suffix must agree with ALPN.

| Field under `[inbound.tls]` | Type and default | Constraint |
| --- | --- | --- |
| `enabled` | Boolean, `true` | `false` is invalid here. Omit the table for plaintext |
| `certificate_path` or `certificate` | String, one required | Path or inline PEM chain, leaf first |
| `key_path` or `key` | String, one required | Path or inline unencrypted PEM private key matching the leaf |
| `alpn` | String array, TCP `["h2", "http/1.1"]`, UDP `["h3"]` | TCP takes one or both protocols in preference order without duplicates. UDP takes only `h3` |

**Adding HTTP/3.** `http3_port` only advertises a port. Create a separate listener with `/udp` or `alpn = ["h3"]` and configure its own routes, credentials and limits. The same port number can serve both transports. The gateway removes the origin's `Alt-Svc`. A successful HTTPS request over TCP alone cannot verify HTTP/3.

### Client and origin identities

These optional **listener** fields are file paths relative to the defining TOML file.

| `[[inbound]]` field | Effect when set |
| --- | --- |
| `client_ca_file` | Requires a verified client certificate at the TLS handshake. Dedicated TLS TCP listener only, no `http3_port` |
| `upstream_ca_file` | Replaces system trust roots for TLS origins on this listener. The gateway verifies the host in `target` |
| `upstream_certificate_path` + `upstream_key_path` | Present a client certificate to one origin. Both paths and `upstream_ca_file` are required. Use TCP without `http3_port` and exactly one `https://` or `h2://` target, either the sole fallback or a single route without fallback |

For per-route access, add `readers` to **every** route, set `client_ca_file` and omit the fallback. Each array contains 1–256 tables with a remote `node` (string, 1–128 bytes), `certificate_path` (string) and optional `expires_at` (positive Unix seconds). The gateway matches the leaf public key on each request. A key must be unique per route and identify only one node across routes. Only GET and HEAD without Upgrade are allowed. A denied request stops on that route. See [the peer TLS test](../../scripts/e2e_peer_tls.py).

## Route order

Each `[[inbound.routes]]` takes optional strings `host` (default `""`, any valid host) and `path` (default `"/"`). Choose exactly one destination per route — `files`, `target` or `origins`. Add `cache` only to origin routes.

1. Among matching paths, try routes for the exact host first, then routes without a host. Within each group, the longest matching path wins. Declaration order has no effect.
2. A prefix matches a whole path segment. `/api` matches `/api` and `/api/users`, but skips `/apiv2`. Matching is case sensitive and ignores the query and a single trailing slash.
3. If no route matches, use the listener fallback or return 404. A missing file, access denial or origin failure ends the request on the selected route.

**Listener fragment.** The following example assumes a `www` directory next to the configuration and two independent HTTP services.

```toml
[[inbound]]
tag = "store"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "www" }
routes = [
    { path = "/api/orders", target = "127.0.0.1:9000" },
    { host = "shop.test", path = "/api", target = "127.0.0.1:9001" },
    { path = "/assets", files = { root = "www", index = "" } },
]
```

| Client Host | Request target | Result |
| --- | --- | --- |
| `SHOP.test:18080` | `/api/orders/42?full=1` | Port 9001 receives `/api/orders/42?full=1`. Exact host wins |
| `other.test` | `/api/orders/42` | Port 9000 receives `/api/orders/42` |
| `shop.test` | `/assets/index.html` | Reads `www/index.html` after removing the mount prefix |
| `shop.test` | `/apiv2` | Fallback looks for `www/apiv2` |

**Validation.** Specify a DNS name or IP without a port, brackets or wildcards in `host`. The gateway removes the request port, normalizes IP literals and lowercases DNS names, ignoring a final dot. Use an absolute path without query or fragment. Repeated slashes, dot segments, backslashes, malformed escapes and encoded dots, slashes or backslashes are rejected. Valid escapes remain literal for matching. Duplicate normalized `(host, path)` pairs fail validation.

## Files

Use `files` on the listener or a route. A file request stays local and skips outbound routing and accounting. Keep only public files in the root. Outbound block rules cannot protect this directory.

| `files` field | Type and default | Meaning |
| --- | --- | --- |
| `root` | String, required | Directory relative to the defining TOML file, including in `conf.d`, or an absolute path |
| `index` | String, `"index.html"` | Single visible file name. `""` disables indexes. No directory listing |
| `cache_control` | String, `"no-cache"` | Value of the HTTP Cache-Control header. `""` omits it. Control characters are invalid |
| `max_file_bytes` | Integer, 8388608 | 1–67108864 bytes. Each file is read synchronously in full. An oversized file returns 500 |

GET and HEAD support ETag, Last-Modified and a single byte range. Hidden files and symlinks within the tree are excluded. `check` opens the root. Edits inside the directory are visible immediately. Reload after replacing the directory itself. A failed reload keeps the current site.

## Origins

A fixed `target` string requires a host and an explicit port from 1 to 65535. Bracket IPv6 addresses. Omit credentials, path, query and fragment. The scheme determines the origin protocol independently of the listener.

| Example `target` | Origin connection |
| --- | --- |
| `127.0.0.1:9000` or `http://[::1]:9000` | HTTP/1.1 over cleartext TCP |
| `https://api.example.org:443` | HTTP/1.1 over TLS |
| `h2://api.example.org:443` | HTTP/2 over TLS with ALPN `h2` |
| `h2c://127.0.0.1:50051` | HTTP/2 prior knowledge over cleartext TCP |
| `h3://api.example.org:443` | HTTP/3 over QUIC and UDP |

**Two different host names.** Node routing sees the normalized client Host, protocol `http` and origin transport (UDP for `h3`, TCP otherwise). The origin sees its own authority as Host, plus the original method, path, query and body. The gateway strips hop-by-hop fields and untrusted forwarding, identity and rewrite hints such as `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and `X-Original-URL`. It does not synthesize a client IP header.

### Registered origins

Use `origins` on a route to read a standalone tauPORT signed directory. It requires a local HTTP/1.1 handoff and a direct outbound. The gateway selects an available origin for each request, even on a reused connection. It does not replay a failed request to another candidate.

- `origins` takes 1–16 tables. Each requires eight strings. `tag` is unique on the route, `node` identifies the PORT server, `peer` the publisher, and `account` and `site` must agree across candidates. `target` must be `127.0.0.1:port` or `[::1]:port`. Use separate snapshot `file` paths and keep both snapshots and `key_file` outside public roots. Eligible entries rank by ascending priority, then local region preference, then load, outstanding requests, latency and bandwidth. See [signed directory configuration](../DISTRIBUTION.md#签名目录与自动选源).
- **Build support.** Both the default EDGE CLI and the TIDE-enabled CLI reject the legacy `tunnels` route field. Neither embeds tauPORT. Use `origins` for a signed directory or `target` for a fixed handoff. See [build profiles](../../xmake.lua) and [service validation](../../gateway/runtime/edge/config/config.cpp).

## Cache

**Route fragment.** Enable the in-memory cache only for public assets served identically to all readers. It is off by default. `files.cache_control` controls the client's cache separately.

```toml
[[inbound.routes]]
path = "/images"
target = "127.0.0.1:9000"
cache = { max_bytes = 8388608, max_object_bytes = 262144, ttl_seconds = 20 }
```

| `cache` field | Integer default | Inclusive range |
| --- | --- | --- |
| `max_bytes` | Required | 1–268435456 bytes per route per worker, up to 1024 entries. Concurrent fills can reserve another `max_bytes` |
| `max_object_bytes` | 262144 | 1–4194304 bytes, at most `max_bytes` |
| `ttl_seconds` | 60 | 1–86400 seconds |

**Why did a request reach the origin again?**

1. The gateway selects any registered origin and checks current outbound policy before lookup. Without a stable outbound decision, it bypasses the cache. Keys separate policy generation, outbound, registered origin, port, site and object versions, request Host and target. Different clients may share an entry.
2. Only bodyless GET requests without query, trailers, chunking or early data qualify. The target may contain up to 4096 bytes. Allowed headers are Host, User-Agent, Accept, Accept-Encoding, Accept-Language, `Content-Length: 0` and Connection set to keep-alive or close. Cookies, Authorization, Range and conditional headers bypass lookup.
3. Only a complete 200 response with one `Cache-Control: public, max-age=N` field and no extra directives qualifies. `N` must be 1–31536000. Connection close, trailers, Set-Cookie, Vary, Content-Range, Pragma, Content-Encoding, Age, Trailer and WWW-Authenticate prevent storage. The smaller of `N` and `ttl_seconds` applies, less age from Date and time spent filling. Hits report Age.

## Reuse and limits

Origin connections are private to a worker and service. Reuse requires the same **client connection**, normalized Host, origin protocol and address, trust settings, site version and routing generation. A selector or URL test outbound anywhere in the configuration, routing DNS resolution or applicable session limits disable reuse and cache lookup. Shared `[[upstream]]` pools belong to [TCP and UDP forwarding](forwarding.md). A `reverse_proxy` rejects `upstream`.

| Scope | Runtime limit |
| --- | --- |
| Listener | 64 client connections. HTTP/2 and HTTP/3 allow 8 concurrent handlers per connection |
| Client | TCP TLS handshake and HTTP/1 headers each have 10 s. Request receive timeout 5 min, send timeout 30 s |
| Origin | 30 s through response headers or upgrade handshake. Stream idle timeout 30 s |
| HTTP/1.1 pool | 64 active, 16 idle. Sequential reuse. After an idle close, one reconnect is possible for a known bodyless GET or HEAD before any response bytes |
| HTTP/2 and HTTP/3 pools | Up to 64 reuse scopes with multiplexed streams. All protocols discard connections idle for 30 s before reuse |

Proxy bodies stream in both directions. Known sizes are checked against the configured limits before forwarding. Unknown sizes are counted during transfer, so the receiver may already have part of the body. After response headers have been sent, a failure interrupts the stream.

## WebSocket

**Route fragments** from [gateway-web.toml](../../examples/gateway-web.toml), shown as tables. The listener must offer HTTP/1.1 for `/ws` and HTTP/2 for `/example.Echo`. The example uses TLS with both ALPN values.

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

- **Handshake.** Use a bodyless HTTP/1.1 GET with `Connection: Upgrade`, `Upgrade: websocket`, version 13 and a valid WebSocket key. The origin must use HTTP/1.1, optionally with TLS. CONNECT and extended CONNECT are rejected.
- **Forwarding.** Each handshake opens a dedicated connection. Origin, Cookie, Authorization and offered subprotocols pass through. Extension offers are stripped. The gateway verifies the 101 response, challenge and chosen subprotocol.
- **Limits.** A rejected upgrade preserves the origin's HTTP status and filtered response, with a buffered body limited to 1 MiB or a smaller `max_response_bytes`. A successful upgrade switches to bidirectional relay with a 10-minute idle timeout. HTTP body limits no longer apply to frames.

## gRPC

A POST with `application/grpc` or `application/grpc+…` requires HTTP/2 on both legs. Use TLS with `h2` or cleartext prior knowledge at the listener, and `h2://` or `h2c://` at the origin. The example matches `/example.Echo/Send` and forwards the full method path. To route just that method, put the full path in `path`.

Unary and streaming calls preserve metadata, deadlines and trailers, including trailers-only errors. The body limits apply to the stream as a whole. There is no gRPC-Web conversion. For rapid, repeated small messages, check the [PACE 1.4.1 flow-control issue](https://github.com/TabNahida/PACE/issues/114) when diagnosing resets.

## Errors

These are gateway-generated responses before headers are committed. Origins can return their own HTTP errors. A failed TLS handshake closes the connection before HTTP.

| Status | Check |
| --- | --- |
| 400 | Invalid Host or request path, absolute URI, invalid Upgrade, unsupported WebSocket or gRPC route |
| 403 | Reader denied or expired, client trust changed on an open connection, or outbound policy denied |
| 404 / 405 | No route or missing file / CONNECT or unsupported file method |
| 413 / 431 | Request body over the configured limit / oversized HTTP/1 request headers |
| 500 | File exceeds `max_file_bytes` |
| 502 | Origin dial, TLS or protocol failure, oversized origin response or invalid WebSocket response |
| 503 | No eligible registration, origin changed before admission or capacity exhausted |
| 504 | Origin timeout before a response starts |

**Implementation and tests**

- [Fields](../../gateway/runtime/edge/config/config.hpp) · [Listener and TLS checks](../../gateway/runtime/edge/config/inbound.cpp) · [Destination checks](../../edge/config/gateway.cpp) · [Configuration tests](../../edge/tests/config_publishing_tests.cpp)
- [Host and path rules](../../gateway/runtime/edge/core/detail/publishing.hpp) · [Listener](../../edge/services/gateway/web_listener.cpp) · [Route construction](../../edge/node/gateway_upstreams.inc) · [Outbound decision](../../gateway/runtime/edge/route/router.cpp)
- [Request handling](../../edge/services/gateway/reverse_proxy.cpp) · [Reuse eligibility](../../gateway/runtime/edge/node/node.cpp) · [Cache](../../edge/services/gateway/asset_cache.cpp) · [Directory selection](../../edge/services/gateway/directory.cpp)
- [Proxy tests](../../edge/tests/reverse_proxy_tests.cpp) · [Reload tests](../../edge/tests/publishing_reload_tests.cpp) · [WebSocket and gRPC interoperability](../../scripts/h3check/rpc_test.go)
