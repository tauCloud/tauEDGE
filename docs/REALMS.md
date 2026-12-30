# 通过 Realms 接入 Hysteria 2

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**Hysteria 2 Realms**　Realms runs in WAVE. The EDGE gateway rejects `realm` and needs a fixed Hysteria 2 endpoint. The rendezvous service helps peers locate one another. Configure independent Hysteria 2 credentials, server identity and TLS settings. Keep the rendezvous token in a separate file.

本页配置用于独立的 [tauWAVE](https://github.com/tauCloud/tauWAVE)。EDGE 网关的 Hysteria 2 出站只接受固定端点，会拒绝 `realm`。

在 WAVE 的 `[[inbound]]` 或 `[[outbound]]` 下添加 `realm`。仍使用独立的 Hysteria 2 用户、密码、TLS 证书和服务器名。会合服务只交换地址与短期打洞材料。会合令牌单独保存在文件中。

服务端使用具体网卡地址，例如 `listen = "192.0.2.10:443/udp"`。该端口由一个接收循环分发打洞和 QUIC 报文，不能配置共享 HTTP/3 网站。客户端保留正常的 `server` 和 `tls.server_name`，实际 UDP 对端由会合结果确定。不能同时设置跳端口、detour 或跳过证书验证。

以下是客户端配置片段。示例地址仅用于说明，需要替换为实际地址。

```toml
[outbound.realm]
id = "office"
endpoint = "192.0.2.20:443"
server_name = "realm.example.org"
token_file = "realm.token"
bind = "192.0.2.30:0"
allow = ["198.51.100.0/24"]
stun = ["192.0.2.40:3478"]
```

服务端改用 `[inbound.realm]`，省略 `bind`，并把 `allow` 改成允许访问的客户端地址范围。白名单检查候选地址和入站包来源。每次最多尝试 8 个候选，无法发送的候选会被跳过，不影响监听器和其余候选。会合服务地址用数字 IP 和端口，TLS 用 `server_name` 验证，可用 `ca_file` 指定信任根。只有回环测试可以省略服务器名使用 HTTP。会合 ID 可用字母、数字、下划线和连字符。

服务端注册后通过 SSE 接收 punch 事件，按 TTL 续期，事件流断开后重新注册。服务端通过 [PACE 的 binding_transaction](https://github.com/TabNahida/PACE/issues/73) 在原 UDP 端口收集映射，约每 15 秒重新探测。单个读取循环按 STUN 来源和事务 ID 匹配应答，同时处理打洞与 QUIC。新映射会替换对应 STUN 服务的旧结果，随下一次心跳或打洞应答发布。45 秒未确认的映射停止发布。已有 QUIC 连接不因探测而重建。不能保证任意 NAT 下都能直连。

[回环测试](../scripts/e2e_realms.py) 启动临时的 Realms v1 服务和 STUN 应答器。运行 `python3 -I scripts/e2e_realms.py /path/to/tauwave /path/to/hysteria`，需要 OpenSSL 3 和官方 Hysteria 2.14.0。测试服务只适用于本机验证。
