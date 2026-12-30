# 首页能打开，为什么查不到订单？

[教程目录](README.zh-CN.md)  /  01  ·  [English](01-site.md)  ·  [文档索引](../README.md)

仓库同事收藏了一个查订单的网址。打开页面时，浏览器只需要拿到查询框。点下**查询**，它才会去问订单 1042 有没有发货。地址栏一直没变，浏览器却发出了两次不同的请求。

![打开首页时 EDGE 返回 HTML。查询订单时，EDGE 把请求交给 8080，收到结果后再回复浏览器。](../diagrams/orders.svg)

## 同一个端口，网关怎么知道该找谁？

看 [shop.toml](../../examples/tutorial/shop.toml) 里的这一段。两次请求都到了 `18080`，只看端口分不出它们。选择 `reverse_proxy`，让 EDGE 读到 HTTP 请求里的路径。

```toml
[[inbound]]
tag = "orders"
type = "reverse_proxy"
listen = "127.0.0.1:18080"
files = { root = "www", index = "index.html" }
routes = [{ path = "/api", target = "127.0.0.1:8080" }]
```

**打开页面。** 浏览器连到 `listen` 指定的地址，请求 `/`。这条路径没有匹配到 `/api`，于是网关按 `files` 找首页。`www` 从配置文件所在的目录算起。EDGE 读出 [www/index.html](../../examples/tutorial/www/index.html) 就可以回复，全程用不到订单服务。

**查询 1042。** 页面把相对路径 `/api/orders/1042` 交给 `fetch`，浏览器仍然访问原来的地址。这次匹配到了 `/api`。EDGE 连到 `target`，把完整路径交给订单服务，再把结果带回浏览器。这样，网页里就不用写后端的端口号。

## 先让订单服务保持离线

在终端 A 使用[准备好的网关](build.zh-CN.md)。确认本机 8080 端口空闲，从仓库根目录运行。

```sh
"$EDGE" run -c examples/tutorial/shop.toml
```

打开[本机查询页](http://127.0.0.1:18080/)，点**查询**。页面下方的请求记录会显示 `502`。网关已经选中了订单路由，但连不上后端。这时改首页文件解决不了问题。

## 只补上缺的那一段

保持 A 运行。在终端 B 进入同一仓库根目录，启动[示例订单服务](../../examples/tutorial/origin.py)。

```sh
python3 -I -B examples/tutorial/origin.py orders
```

不用重启 EDGE，再点一次查询。换两个订单号，观察 B 里多了什么。

| 订单号 | 页面结果 | 终端 B 的请求记录 |
|---|---|---|
| 1042 | 已打包 | `GET /api/orders/1042` → 200 |
| 1043 | 已发货 | `GET /api/orders/1043` → 200 |
| 9999 | 未找到订单 | `GET /api/orders/9999` → 404 |

**这次的 404 是谁返回的？** B 里有这条记录，说明请求已经到了订单服务。连接通了，只是查不到这笔订单。再刷新页面，先别点查询。B 里不会多出 `GET /`，因为首页仍然由 EDGE 直接读取。

在 A 按 Ctrl+C 停掉网关。继续下一课就留着 B，否则一起停掉。示例用回环地址，假设网关和订单服务运行在同一台机器上。

[字段与限制](../reference/web.zh-CN.md)

---

← [教程目录](README.zh-CN.md)  ·  [订单服务只懂 HTTP，网站怎么用 HTTPS？](02-api.zh-CN.md) →
