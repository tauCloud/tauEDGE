# VLESS REALITY 客户端

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/forwarding.zh-CN.md) / [Reference](reference/forwarding.md)

**VLESS REALITY clients**　Use the public key, short ID, server name and account settings supplied by the peer. The optional TIDE build provides the EDGE outbound. For client programs and server roles, check the WAVE configuration.

用 `--tide=y` 构建的网关可在 VLESS 出站上开启 REALITY，默认构建不含此出站。先[选择构建组合](COMPONENTS.md#部署组合)，用 `tauedge --features` 确认输出包含 `reality-client`。下例的服务器地址、UUID、公钥、短 ID 和域名都要换成服务端分配的值。客户端只需要服务端公钥。省略 `flow` 可以连接未启用 Vision 的用户。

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

- `server_name` 是服务端允许的 DNS 名称。公钥是 32 字节的 X25519 公钥，采用 Base64URL 编码。短 ID 是 0 至 8 字节的十六进制字符串，必须有偶数个字符，省略时使用全零值。
- 每条连接使用独立的临时密钥。客户端验证服务端临时证书的公钥证明、TLS 1.3 签名与握手结果。认证失败会断开连接。不能混用自定义 CA、`insecure` 或 ALPN。移除整个 `[outbound.tls.reality]` 表才会切回普通 TLS。
- 当前使用 PACE 的 Chrome 模板，不提供独立 uTLS 引擎、任意模板选择或 ML-DSA 附加证明。建议 Vision 使用 XUDP。TCP、内层 TLS、UDP 和错误密钥用例见 [互通测试](../scripts/interop.sh)。
