# 1. 发布网站并接入 API

[English](01-site.md) · [教程目录](README.zh-CN.md) · [准备环境](build.zh-CN.md) · [网站字段参考](../reference/web.zh-CN.md)

完成后，浏览器通过 `http://127.0.0.1:18080/` 打开一个订单查询页。页面由网关直接提供，查询请求由网关转给订单服务，浏览器始终只访问一个地址。

![打开页面时，网关直接返回本机文件。查询订单时，网关匹配 /api 路由，把请求转给 8080。](../diagrams/orders.zh-CN.svg)

需要三个终端，都从仓库根目录开始。A 运行网关，B 运行订单服务，C 用来编辑文件和发请求。

## 1. 发布页面

在终端 C 建立练习目录，复制示例网页。`build/` 已被 Git 忽略，可以随意修改。

```sh
mkdir -p build/lab
cp -R examples/tutorial/www build/lab/
```

新建 `build/lab/shop.toml`，写入以下内容。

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

- `[[inbound]]` 定义一个监听器，一份文件里可以有多个。
- `type = "reverse_proxy"` 表示网关会读取 HTTP 请求，因此能按路径选择去处。
- `files.root` 是公开目录，从配置文件所在的目录算起。

在终端 A 检查并启动。

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

打开 <http://127.0.0.1:18080/>，能看到查询页。点**查询**，请求记录显示 `HTTP 404`，因为网关还不知道 `/api` 该交给谁。

## 2. 接入订单服务

在 `shop.toml` 末尾追加一条路由并保存。

```toml

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"
```

网关会自动重载，终端 A 出现 `configuration applied`。再点**查询**，结果变成 `502`：路由已经匹配，但 8080 上还没有服务。

在终端 B 启动订单服务，再查询一次。

```sh
python3 -I -B examples/tutorial/origin.py orders
```

也可以在终端 C 用 curl 验证。

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

终端 B 记录的路径是完整的 `/api/orders/1042`。网关不会去掉匹配到的前缀。

## 3. 故意改错

把 `shop.toml` 里的 `path = "/api"` 改成 `path = "/app"`，保存后再查询 1042。然后改回 `/api`，查询一个不存在的订单 9999。

| 操作 | 结果 | 终端 B 有新记录吗 | 问题在哪里 |
|---|---|---|---|
| 路由写成 `/app` | 404 | 没有 | 网关没有匹配的路由 |
| 查询 9999 | 404 | 有 | 订单服务找不到这笔订单 |
| 停掉终端 B | 502 | 没有 | 网关连不上订单服务 |

同样是 404，看后端有没有收到请求，就能分清该改网关还是改应用。

## 小结

- 没有匹配的路由时使用 `files`，匹配后转给 `target`。
- 保存配置即可重载，以日志中的 `configuration applied` 为准。

确认 `path` 已改回 `/api`，下一课继续使用这份文件。在终端 A 按 Ctrl+C 停止网关，保留订单服务。

[教程目录](README.zh-CN.md) · [下一课：启用 HTTPS 和 HTTP/3 →](02-api.zh-CN.md)
