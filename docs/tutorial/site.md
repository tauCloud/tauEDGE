# Publish a site and connect an API

[简体中文](site.zh-CN.md) · [Documentation](../README.md)

Putting a web page and its backend behind one address is the most common job for a gateway. This page uses a small order lookup site. tauEDGE returns the page itself and passes everything under `/api` to an order service.

![The gateway returns the page from a local file. A lookup matches the /api route and goes to port 8080.](../diagrams/orders.svg)

Open three terminals at the repository root: A for the gateway, B for the order service, and C for editing files and sending requests. If you have not set `EDGE` yet, [get the program](build.md) first.

## Get the page up

In terminal C, make a working directory and copy the sample page into it. Git ignores `build/`, so change whatever you like.

```sh
mkdir -p build/lab
cp -R examples/tutorial/www build/lab/
```

Create `build/lab/shop.toml`:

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

Each `[[inbound]]` is one listener. `reverse_proxy` parses HTTP, which is what lets you route by path later. `files.root` is the public directory, relative to the configuration file.

Check the file and start the gateway in terminal A:

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

<http://127.0.0.1:18080/> now shows the lookup page. **Look up** returns 404 for the moment, because nothing says where `/api` should go.

## Connect the order service

Add a route at the end of `shop.toml` and save:

```toml

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"
```

No restart is needed. Once terminal A prints `configuration applied`, the new file is live. Click **Look up** again and the 404 has become a 502: the route matches, but nothing is running on 8080.

Start the order service in terminal B:

```sh
python3 -I -B examples/tutorial/origin.py orders
```

The lookup works now. curl shows it more directly:

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

Terminal B logs the path as `/api/orders/1042`. tauEDGE passes paths through unchanged and does not strip `/api`.

## When you get a 404 or 502

A 404 can come from the gateway or from the backend. Whether the backend saw the request tells you which. To see both, change the route to `/app` and look up 1042, then restore `/api` and look up 9999, which does not exist.

| Result | Backend logged it | Cause |
|---|---|---|
| 404 | No | The gateway has no matching route |
| 404 | Yes | The backend returned it, for example for an unknown order |
| 502 | No | The gateway cannot reach the backend |

Set `path` back to `/api` when you are done, since [Enable HTTPS and HTTP/3](https.md) continues with this file. For more routing options, see the [web guide](../WEB.md) and the [field reference](../reference/web.md).
