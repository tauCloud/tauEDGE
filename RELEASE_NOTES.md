# tauEDGE 0.1.0 Beta 1

[简体中文](#简体中文) · [Known issues](#known-issues) · [已知问题](#已知问题)

tauEDGE is an integrated gateway for websites, reverse proxying, TCP/UDP forwarding and native clusters. **This is a prerelease for testing.** The desktop ZIP contains the standalone gateway with PACE **1.4.1**. It reports `tauedge gateway`. WAVE and PORT run separately. TIDE outbound protocols require a source build with `--tide=y`.

## Changes since Alpha 4

- Serve HTTPS and proxy traffic on one address. WAVE can now hand HTTP/3 requests to a dedicated EDGE listener while handling Hysteria 2 on the same UDP port. Reserve `POST /auth` for WAVE. Keep the plaintext handoff on loopback.
- Select healthy TCP origins from signed PORT snapshots. Health, lease expiry and revision changes affect subsequent requests. Existing fixed targets and separate listeners still work.
- Replicate configurations across centers, stage rollouts and track installation separately from successful application. The watcher can acknowledge a change sooner. Quorum and lease checks remain in force. Mesh peers can share individual services and revoke access.
- Build the default gateway without installing FIN, TIDE, PORT or WAVE. An optional TIDE build adds AnyTLS, VLESS, Vision, REALITY and Hysteria 2 outbounds. Cold UDP sessions can temporarily buffer more datagrams during setup.

## Known issues

- **gRPC streaming.** A bidirectional grpc-go stream sending small messages about every 10 ms with default dynamic flow control can reset near message 32. If you control both endpoints, fixed windows passed a short test. Test your own workload before switching. [PACE #114](https://github.com/TabNahida/PACE/issues/114#issuecomment-8210681513) was fixed upstream in 1.5.0-alpha.1. This release uses 1.4.1.
- **REALITY over lossy links, optional TIDE build.** With 2% loss injected in each direction, two short connections exhausted the shared 10 s TCP and TLS setup deadline and clients observed a reset. The original candidate failed the four-hour protocol test. A separate 78-round pass does not clear that failure. Treat this scenario as experimental.
- **Capacity.** Throughput fell during the shared-host endurance test. The cause remains open. Measure capacity on isolated cores before sizing a deployment.

## Upgrade and rollback

Verify the ZIP against `SHA256SUMS`. Back up the executable, configuration, certificates and state. Run `tauedge --version` (expect `tauedge 0.1.0-beta.1`), `tauedge --features` and `tauedge check -c edge.toml` with your configuration. Upgrade one node at a time and verify traffic before continuing. For rollback, restore a compatible configuration and the previous executable. Publish managed changes as a higher revision. The deployment script supports Linux and macOS. On Windows use `.\tauedge.exe` and switch binaries manually.

## 简体中文

**这是供测试使用的预发布版。** tauEDGE 将网站、反向代理、TCP/UDP 转发和原生集群管理集成在同一个网关里。桌面发行包提供独立网关，固定使用 PACE **1.4.1**。WAVE 和 PORT 需要单独运行，可选 TIDE 出站需要从源码构建。

### 从 Alpha 4 升级能用到什么

- **网站与代理共用入口。** WAVE 可在同一个 UDP 端口处理 Hysteria 2，并把 HTTP/3 网站请求交给 EDGE。此时要为 WAVE 保留 `POST /auth`，明文交接监听器只绑定本机回环地址。
- **按健康状态选源。** EDGE 校验 PORT 发布的签名快照，再根据健康状态、租约和版本选择后续请求的目标。原有固定目标和分端口配置仍可使用。
- **原生集群。** 多中心复制配置，分批发布，分别确认安装和应用结果。watch 可以更早确认变更，继续执行多数派和租约检查。Mesh 节点可以按服务授权和撤销访问。
- **独立构建。** 默认网关无需安装其他四个组件。启用 `--tide=y` 后可使用 AnyTLS、VLESS、Vision、REALITY 和 Hysteria 2 出站。UDP 新会话建立期间可临时增大缓冲队列。

### 已知问题

- **gRPC 高频小消息。** grpc-go 双向流使用默认动态流控、约每 10 毫秒发一条小消息时，可能在第 32 条附近断流。两端固定窗口的短测通过。若能控制两端，请先用实际负载验证。上游已在 1.5.0-alpha.1 修复 [PACE #114](https://github.com/TabNahida/PACE/issues/114)，本版仍受影响。
- **REALITY 弱网建连。** 仅涉及可选 TIDE 出站。双向各注入 2% 丢包时，两次短连接耗尽 TCP 和 TLS 共用的 10 秒期限，客户端收到连接重置。原候选未通过四小时协议专项。另一构建有一次 78 轮通过记录，弱网场景仍按实验性能力评估。
- **容量评估。** 共享宿主机上的长测后段出现吞吐下降，原因尚未确定。建议隔离物理核后再测容量。

### 升级与回退

先用 `SHA256SUMS` 核对下载包，备份旧程序、配置、证书和状态。确认 `tauedge --version` 输出 `tauedge 0.1.0-beta.1`，`tauedge --features` 输出 `tauedge gateway`。用 `tauedge check -c edge.toml` 检查实际配置，再逐台切换并验证业务。回退时先恢复兼容配置，再切回旧程序。托管配置需以更高版本重新发布。部署脚本支持 Linux 和 macOS，Windows 使用 `.\tauedge.exe` 手动切换。

## Validation / 验收范围

Candidate `4762b7c` ran two continuous 24-hour tests on Debian and three segmented 24-hour profiles on GitHub Actions. Across 240 takeovers, the cluster tests recorded no forwarding errors. Recovery tests covered separate virtual machines. Physical power loss and site outages remain untested.

上述结果来自候选构建。Debian 两组各连续 24 小时，GitHub 三组各分五段累计 24 小时。集群长测共 240 次接管，转发错误为零。恢复演练覆盖独立虚拟机，尚未覆盖物理机掉电和跨机房故障。

[Validation details / 测试记录](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-beta.1/docs/releases/beta1-candidate.md) · [Tutorial / 教程](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-beta.1/docs/README.md) · [Deployment / 部署](https://github.com/tauCloud/tauEDGE/blob/v0.1.0-beta.1/docs/DEPLOY.md) · [Changes / 变更](https://github.com/tauCloud/tauEDGE/compare/v0.1.0-alpha.4...v0.1.0-beta.1)
