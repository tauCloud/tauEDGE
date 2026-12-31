# 发布网站并接入 API

[English](site.md) · [文档目录](../README.zh-CN.md)

网页和后端接口放在同一个地址下，是网关最常见的用法。这一页用一个订单查询页来演示：网页由 tauEDGE 直接返回，`/api` 下的请求转给后面的订单服务。

![打开页面时，网关直接返回本机文件。查询订单时，网关匹配 /api 路由，把请求转给 8080。](../diagrams/orders.zh-CN.svg)

需要三个终端，都停在仓库根目录：A 运行网关，B 运行订单服务，C 编辑文件和发请求。还没有 `EDGE` 变量的话，先看[准备程序](build.zh-CN.md)。

## 先让网页打开

在终端 C 建一个练习目录，把示例网页复制进去。`build/` 不会进 Git，可以随便改。

```sh
mkdir -p build/lab
cp -R examples/tutorial/www build/lab/
```

新建 `build/lab/shop.toml`：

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

一个 `[[inbound]]` 就是一个监听器。`reverse_proxy` 会解析 HTTP，所以后面能按路径转发。`files.root` 是对外公开的目录，相对于配置文件所在的位置。

在终端 A 检查配置并启动：

```sh
"$EDGE" check -c build/lab/shop.toml
"$EDGE" run -c build/lab/shop.toml
```

打开 <http://127.0.0.1:18080/> 就能看到查询页。这时点**查询**会得到 404，因为还没有配置 `/api` 该转到哪里。

## 接上订单服务

在 `shop.toml` 末尾加一条路由，保存：

```toml

[[inbound.routes]]
path = "/api"
target = "127.0.0.1:8080"
```

不用重启。终端 A 出现 `configuration applied`，说明新配置已经生效。再点一次**查询**，404 变成了 502：路由找到了，但 8080 上还没有程序。

在终端 B 把订单服务跑起来：

```sh
python3 -I -B examples/tutorial/origin.py orders
```

现在能查到订单了。用 curl 看得更清楚：

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/api/orders/1042
```

```json
{"order": "1042", "status": "packed"}
```

终端 B 里记录的路径是 `/api/orders/1042`。tauEDGE 会原样传递路径，不会去掉 `/api`。

## 返回 404 或 502 时

404 可能来自网关，也可能来自后端，看后端有没有收到请求就能区分。可以自己试一下：把路由改成 `/app` 再查 1042，或者改回 `/api` 查一个不存在的 9999。

| 现象 | 后端有记录 | 原因 |
|---|---|---|
| 404 | 没有 | 网关里没有匹配的路由 |
| 404 | 有 | 后端自己返回了 404，比如订单不存在 |
| 502 | 没有 | 网关连不上后端 |

试完记得把 `path` 改回 `/api`。[启用 HTTPS 和 HTTP/3](https.zh-CN.md) 会接着用这份文件。更多路由写法见[网站部署](../WEB.zh-CN.md)和[字段参考](../reference/web.zh-CN.md)。
