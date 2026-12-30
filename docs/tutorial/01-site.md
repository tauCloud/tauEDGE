# Why does the page load but the order lookup fail?

[Tutorial](README.md)  /  01  ·  [简体中文](01-site.zh-CN.md)  ·  [Documentation](../README.md)

A warehouse worker bookmarks one page. Opening it draws the search box. Clicking **Look up** asks for the latest status of order 1042. Those are two separate requests, even though the address bar never changes.

![EDGE returns HTML for the page. Only the lookup goes on to the order service at port 8080.](../diagrams/orders.svg)

## What tells EDGE which way to go?

Here is the listener in [shop.toml](../../examples/tutorial/shop.toml). Both requests arrive at the same address, so the gateway needs to read the HTTP path. That is why we chose `reverse_proxy`.

```toml
[[inbound]]
tag = "orders"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "www", index = "index.html" }
routes = [{ path = "/api", target = "127.0.0.1:8080" }]
```

**Open the page.** The browser connects to `listen` and asks for `/`. No route matches, so `files` takes over. The root directory is relative to the TOML file. EDGE reads [www/index.html](../../examples/tutorial/www/index.html) and sends it back. The order service has done no work.

**Look up 1042.** The page calls `fetch` with the relative URL `/api/orders/1042`. The browser goes back to the same address. This time the `/api` route matches. EDGE connects to `target`, passes on the full path, and relays the reply. Only EDGE needs to know port 8080.

## Try it with the order service offline

In terminal A, use the [gateway you prepared](build.md). Run this from the repository root with port 8080 free.

```sh
"$EDGE" run -c examples/tutorial/shop.toml
```

Open [the local page](http://127.0.0.1:18080/) and look up **1042**. The form works, but the request log shows `502`. EDGE matched the route and could not reach the service. Changing the HTML would leave that connection broken.

## Start just the missing service

Leave A running. In terminal B, from the same directory, start the [sample API](../../examples/tutorial/origin.py).

```sh
python3 -I -B examples/tutorial/origin.py orders
```

Click again without restarting EDGE. Compare the result with the log in B.

| Order | Page | What B received |
|---|---|---|
| 1042 | Packed | `GET /api/orders/1042` → 200 |
| 1043 | Shipped | `GET /api/orders/1043` → 200 |
| 9999 | Order not found | `GET /api/orders/9999` → 404 |

**Who returned the 404?** The line in B proves the request reached the order service. This time the connection worked. Now reload the page without clicking. There is no new `GET /` in B. The homepage still comes from disk.

Stop A with Ctrl+C. Leave B running for lesson 2, or stop it too. These loopback addresses assume both processes run on the same host.

[Fields and limits](../reference/web.md)

---

← [Tutorial](README.md)  ·  [Add HTTPS without changing the API](02-api.md) →
