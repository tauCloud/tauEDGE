# 1. Publish a site and connect an API

[简体中文](01-site.zh-CN.md) · [Tutorial](README.md) · [Setup](build.md) · [Web reference](../reference/web.md)

By the end, a browser opens an order lookup page at `http://127.0.0.1:18080/`. The gateway serves the page itself and passes lookups to an order service. The browser only ever uses one address.

![The gateway returns the page from a local file. A lookup matches the /api route and goes to port 8080.](../diagrams/orders.svg)

You need three terminals, all starting at the repository root. A runs the gateway, B runs the order service, and C is for editing files and sending requests.

## 1. Publish the page

In terminal C, create a working directory and copy the sample page. Git ignores `build/`, so you can change anything in it.

```sh
mkdir -p build/lab
cp -R examples/tutorial/www build/lab/
```

Create `build/lab/shop.toml` with this content.

```toml
[node]
id = "shop"
services = ["gateway"]

[[inbound]]
tag = "shop"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "www" }
```

- `[[inbound]]` defines a listener. One file can hold several.
- `type = "reverse_proxy"` means the gateway reads HTTP requests, so it can choose a destination by path.
- `files.root` is the public directory, relative to the configuration file.

Check the file and start the gateway in terminal A.

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

Open <http://127.0.0.1:18080/> to see the lookup page. Click **Look up**. The request log shows `HTTP 404` because the gateway does not know where `/api` should go yet.

## 2. Connect the order service

Append a route to `shop.toml` and save it.

```toml

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"
```

The gateway reloads by itself and terminal A prints `configuration applied`. Click **Look up** again. The result is now `502`: the route matches, but nothing is listening on 8080.

Start the order service in terminal B and look up the order again.

```sh
python3 -I -B examples/tutorial/origin.py orders
```

You can also check with curl in terminal C.

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

Terminal B logs the full path `/api/orders/1042`. The gateway does not strip the matched prefix.

## 3. Break it on purpose

Change `path = "/api"` in `shop.toml` to `path = "/app"`, save it and look up 1042. Then restore `/api` and look up order 9999, which does not exist.

| Action | Result | New line in terminal B? | Where the problem is |
|---|---|---|---|
| Route says `/app` | 404 | No | The gateway has no matching route |
| Look up 9999 | 404 | Yes | The order service has no such order |
| Stop terminal B | 502 | No | The gateway cannot reach the order service |

Both 404s look alike. Whether the backend received the request tells you which side to fix.

## Recap

- Requests without a matching route use `files`. A match goes to `target`.
- Saving the file reloads it. Look for `configuration applied` in the log.

Make sure `path` is back to `/api`, because the next lesson continues with this file. Stop the gateway in terminal A with Ctrl+C and leave the order service running.

[Tutorial](README.md) · [Next: enable HTTPS and HTTP/3 →](02-api.md)
