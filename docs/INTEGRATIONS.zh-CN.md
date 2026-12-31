# 接入 tauWAVE、tauPORT 和 tauTIDE

[English](INTEGRATIONS.md) · [文档目录](README.zh-CN.md) · [架构](ARCHITECTURE.zh-CN.md)

这里只写 tauEDGE 这一侧怎么配。用户、隧道、VPN 等配置由各自的仓库维护，每节末尾有入口。

| 需要 | 使用 | 关系 |
|---|---|---|
| 代理用户、VPN、设备组网 | [tauWAVE](#tauwave) | 独立进程，tauEDGE 把流量转给它 |
| 接入只能向外连接的内网主机 | [tauPORT](#tauport) | 独立进程，tauEDGE 连接它的本机端口 |
| tauEDGE 用代理协议连接上游 | [tauTIDE](#tautide) | 编译进 tauEDGE |

## tauWAVE

tauEDGE 不认证代理用户，只负责把连接送到 tauWAVE 的监听端口。

**TCP 协议**，例如 AnyTLS 和 VLESS，可以和网站共用端口，按域名分流：

```toml
[[inbound]]
tag = "front"
type = "tls_passthrough"
listen = "0.0.0.0:443"
routes = [
    { host = "www.example.org", target = "127.0.0.1:8443" },
    { host = "proxy.example.org", target = "127.0.0.1:18445" },
]
```

**UDP 协议**，例如 Hysteria 2 和 WireGuard，用固定转发：

```toml
[[inbound]]
tag = "quic"
type = "udp"
listen = "0.0.0.0:443/udp"
target = "127.0.0.1:18447"
```

Hysteria 2 还能和 HTTP/3 网站共用这个端口，由 tauWAVE 把网站请求送回 tauEDGE。[网站与代理共用端口](tutorial/shared-port.zh-CN.md)有完整步骤，部署前请看[安全边界](NODE_ACCESS.md#共享-quic-入口)。

经过转发后，tauWAVE 看到的来源地址是 tauEDGE，用户身份要靠代理凭据区分。

tauWAVE 文档：[首页](https://github.com/tauCloud/tauWAVE/blob/main/README.zh-CN.md) · [账号与组网](https://github.com/tauCloud/tauWAVE/blob/main/docs/NETWORKS.zh-CN.md) · [设备注册](https://github.com/tauCloud/tauWAVE/blob/main/docs/ENROLLMENT.zh-CN.md) · [WireGuard](https://github.com/tauCloud/tauWAVE/blob/main/docs/WIREGUARD.zh-CN.md) · [IKEv2/IPsec](https://github.com/tauCloud/tauWAVE/blob/main/docs/IPSEC.zh-CN.md) · [Hysteria 2 Realms](https://github.com/tauCloud/tauWAVE/blob/main/docs/REALMS.zh-CN.md)

## tauPORT

内网主机上的 `tauport-client` 主动连接边缘主机上的 `tauport-server`。服务端在本机回环地址开一个端口，tauEDGE 把它当作普通后端：

```toml
[[inbound]]
tag = "public"
type = "tcp"
listen = "0.0.0.0:80"
target = "127.0.0.1:18081"
```

`target` 等于 `tauport-server` 配置里的 `local`。UDP 服务把 `type` 换成 `"udp"`。HTTP 服务也可以用 `reverse_proxy` 的 `routes`，按域名或路径分给不同的隧道。

- 同一台机器上的其他进程也能连接这个回环端口，绕过 tauEDGE 的限制。请放在可信主机上。
- 隧道断开时，这个端口没有可用的后端。要自动切换到其他源站，用[签名目录](DISTRIBUTION.md#签名目录与自动选源)。

tauPORT 文档：[首页](https://github.com/tauCloud/tauPORT/blob/main/README.zh-CN.md) · [原生隧道](https://github.com/tauCloud/tauPORT/blob/main/docs/TUNNEL.zh-CN.md) · [frp 兼容](https://github.com/tauCloud/tauPORT/blob/main/docs/FRP.zh-CN.md) · [站点快照](https://github.com/tauCloud/tauPORT/blob/main/docs/INTEGRATION.zh-CN.md)

## tauTIDE

tauTIDE 是协议库，没有自己的进程和配置文件。用 `--tide=y` [构建](COMPONENTS.md#部署组合)后，tauEDGE 多出 `anytls`、`vless` 和 `hysteria2` 三种出站：

```toml
[[outbound]]
tag = "peer"
type = "anytls"
server = "192.0.2.1:443"
password = "change-me"

[outbound.tls]
server_name = "proxy.example.org"

[route]
final = "peer"
```

完整示例：[AnyTLS](../examples/gateway-anytls.toml) · [VLESS](../examples/gateway-vless.toml) · [Hysteria 2](../examples/gateway-hysteria2.toml)。`tauedge --features` 可以确认当前程序支持哪些。字段见[转发参考](reference/forwarding.zh-CN.md#代理流量与出站)。

### VLESS REALITY

对端启用了 REALITY 时，在 VLESS 出站里加上服务端给出的公钥和短 ID：

```toml
[[outbound]]
tag = "remote"
type = "vless"
server = "192.0.2.1:443"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
flow = "xtls-rprx-vision"
packet_encoding = "xudp"

[outbound.tls]
enabled = true
server_name = "example.org"

[outbound.tls.reality]
enabled = true
public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
short_id = "0123"
```

- `tauedge --features` 应包含 `reality-client`。
- `server_name` 要在服务端允许的列表里。`public_key` 是 Base64URL 编码的 32 字节 X25519 公钥。`short_id` 是最多 8 字节的十六进制，字符数为偶数，省略时为全零。
- 对端没有启用 Vision 时去掉 `flow`。使用 Vision 时，UDP 建议保留 `xudp`。
- 不能同时使用自定义 CA、`insecure` 或 ALPN。删掉整个 `[outbound.tls.reality]` 才会回到普通 TLS。
- 客户端握手固定使用 PACE 的 Chrome 模板，不支持选择其他 uTLS 指纹，也不支持 ML-DSA 附加证明。
- 网络丢包较多时可能在 10 秒内连不上，见[已知问题](../RELEASE_NOTES.md#已知问题)。

Hysteria 2 出站只能连接固定地址，不支持 `realm`。需要 Realms 时使用 tauWAVE。

tauTIDE 文档：[首页](https://github.com/tauCloud/tauTIDE/blob/main/README.zh-CN.md) · [代理协议库](https://github.com/tauCloud/tauTIDE/blob/main/tau_proxy/README.md)
