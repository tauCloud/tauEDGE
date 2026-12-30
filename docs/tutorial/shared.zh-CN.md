# 网站和代理怎么共用一个端口号？

[English](shared.md) · [教程目录](README.zh-CN.md) · 04 · [文档索引](../README.md) · [项目首页](../../README.zh-CN.md)

网站已经能用 HTTPS 了。员工还要用 AnyTLS 和 Hysteria 2，而网络只放行同一个端口号的 TCP 和 UDP。两个进程该怎样分工？

![TCP 上按握手名称分配连接，UDP 上等到 QUIC 解密后再区分业务。](../diagrams/shared.svg)

图中用的是配置文件里的端口号。下面的实验会临时换成空闲端口。

## TCP 这条路，可以先选服务再解密

浏览器和 AnyTLS 客户端使用不同的域名。看 [site-and-gateway.toml](../../examples/site-and-gateway.toml) 的第一段，在两个 TLS 服务前面放一个只负责分流的入口。

```toml
[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "127.0.0.1:18443"
routes = [
    { host = "localhost", target = "127.0.0.1:18444" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]
```

浏览器在握手里发送 `localhost`。EDGE 把连接交给自己在 18444 的 HTTPS 入口，由它出示网站证书，协商 HTTP/1.1 或 HTTP/2，再访问 8080。代理客户端发送 `proxy.example.org`，由 18445 的 WAVE 持有对应私钥并验证用户。

如果两边的 SNI 相同，这条规则无法区分它们，要改用不同域名或端口。

## UDP 这条路，谁来处理 QUIC？

HTTP/3 浏览器和 Hysteria 2 客户端都把 UDP 报文发往 18443。EDGE 将它们**全部**转给 18447 上的 WAVE。WAVE 持有网站证书，负责终止 QUIC。哪一行决定网站请求的去向？在 [site-wave.toml](../../examples/site-wave.toml) 的 Hysteria 2 入口里找这一行。

```toml
http3_gateway = "127.0.0.1:18446"
```

普通网站请求会交回 18446 上的 EDGE 明文 HTTP 入口，再转给 8080。所有主机名下的 `POST /auth` 都由 WAVE 留给 Hysteria 2。如果网站也需要这个接口，就得拆开 UDP 入口。18446 只监听回环地址，只放公开站点路由。

## 验证五条路径

在终端 A 使用[默认网关](build.zh-CN.md)。把 `WAVE` 设为[独立 WAVE](../COMPONENTS.md) 的绝对路径。若它已经在 PATH 中，可以直接用下面的命令。脚本要求两者的 `--features` 分别输出 `tauedge gateway` 和 `tauwave wave tide tun`。从仓库根目录运行，需要 Python 3.10 以上、OpenSSL 和 curl。用 `curl -V` 确认支持 HTTP2、HTTP3，也可用 `CURL_BIN` 指向支持它们的 curl。

```sh
WAVE=${WAVE:-$(command -v tauwave)}
python3 -I -B scripts/e2e_site_gateway.py "$EDGE" "$WAVE"
```

```text
PASS independent EDGE and WAVE on one TCP/UDP port: /site, /site-h2, /site-h3?q=1, /anytls, /hysteria2
```

[演练脚本](../../scripts/e2e_site_gateway.py)临时为代理域名签发独立证书，并发发起请求。`/anytls` 和 `/hysteria2` 是源站用来分辨测试请求的路径，网关不会根据它们判断代理协议。只有 PASS 行列出的路径实际跑过。仓库自带的网站证书无法覆盖代理域名。

脚本最后会停掉 WAVE，再访问一次 TCP 网站。沿图看一遍，两段 TCP 网站链路都不用经过 WAVE，所以页面仍能打开。HTTP/3 这时已经失去 QUIC 入口，手工检查时用 `--http3-only` 防止回退到 TCP。

## 应用自己不会说 AnyTLS 怎么办？

前面的实验中，代理客户端到达网关之前就已经发起了 AnyTLS 握手。如果应用只支持普通 TCP，可以让 EDGE 接收普通连接，再由它**主动发起** AnyTLS 会话。这时需要[启用 TIDE 的构建](../COMPONENTS.md#部署组合)。

按建连顺序读 [gateway-anytls.toml](../../examples/gateway-anytls.toml)。应用先连 `listen` 的 18080。网关按 `route.final` 的标签找到出站，连到 `server` 的 8443。代理节点验证网关身份后，才去连 `target` 的 8080。两个回环地址分别由不同的进程解释。如果把 WAVE 搬到另一台机器，8080 也指向那台机器。

想做本机对照时，分别把 `EDGE`、`TIDE_EDGE`、`WAVE` 设为默认网关、带 TIDE 的网关和独立 WAVE 的路径。下面的可选测试会临时创建各个端点。

```sh
python3 -I -B scripts/e2e_gateway_tide.py --edge "$EDGE" --tide "$TIDE_EDGE" --wave "$WAVE"
```

[对照脚本](../../scripts/e2e_gateway_tide.py)逐项测试 TCP 和 UDP，并验证对端名称错误时请求不会到达源站。应看到 `anytls`、`vless`、`vision`、`reality`、`hysteria2` 各一行 PASS。

[← TCP 和 UDP 转发](03-forwarding.zh-CN.md) · [用原生集群迁移服务 →](04-cluster.zh-CN.md)
