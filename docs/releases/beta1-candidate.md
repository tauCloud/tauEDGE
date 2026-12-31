# tauEDGE 0.1.0 Beta 1 · Candidate results / 候选验收记录

[Release notes / 发行说明](../../RELEASE_NOTES.md) · [Methods / 测试方法](../QUALIFICATION.md) · [Deployment / 部署](../DEPLOY.md)

These measurements cover [4762b7c](https://github.com/tauCloud/tauEDGE/commit/4762b7cd53f1ed1b7379b8466b45448a89145a9a), built with PACE 1.4.1. The candidate CLI reported Alpha 5. Use the manifest to distinguish it from the Beta 1 binaries. The cluster tests used the default gateway. The protocol tests used a separate TIDE build with WAVE.

测试使用 PACE 1.4.1。候选程序仍显示 Alpha 5，核对时以 Git 提交和清单为准。以下长测使用候选程序，发布归档另行构建。集群组运行默认网关，协议组运行带 TIDE 出站的网关和独立 WAVE。

## Cluster / 集群

| Environment / 环境 | Profile / 负载 | Seconds / 秒 | Takeovers / 接管 | Slowest / 最慢 | Forwarding errors / 转发错误 |
|---|---|---:|---:|---:|---:|
| Debian | Failover / 切主 | 86,401 | 96 | 6.739 s | 0 |
| Debian | Snapshots / 大快照 | 86,402 | 24 | 6.851 s | 0 |
| GitHub | Steady / 稳态 | 86,408 | 0 | — | 0 |
| GitHub | Failover / 切主 | 86,403 | 95 | 6.701 s | 0 |
| GitHub | Snapshots / 大快照 | 86,409 | 25 | 6.701 s | 0 |

Each Debian profile kept one gateway and watcher throughout. The [GitHub run](https://github.com/tauCloud/tauEDGE/actions/runs/52614662557) started fresh processes for each of five segments per profile. All 15 cluster segments passed. A separate protocol job failed. About 124 TiB of echo traffic was verified. Control-plane retries are counted separately from forwarding errors.

Debian 两组分别保持网关和 watch 进程连续运行 24 小时。预热后首尾窗口的网关常驻内存中位数没有增长。两组末四小时的吞吐均比起始四小时低约 31%，共享宿主机上无法区分相邻虚拟机、处理器频率或应用本身的影响。GitHub 各组分五段重建进程，不能把五段拼成连续的内存曲线。控制面同步重试单独计数。

## Protocols / 协议

- **HTTP and gRPC** · The two-hour mixed run completed 2,001,711 HTTP requests and 669,313 gRPC echoes. 高频小消息动态窗口仍可断流，混合负载不覆盖 [PACE #114](https://github.com/TabNahida/PACE/issues/114)。
- **REALITY** · The first protocol attempt stopped on gateway startup after 10 rounds. The [retry](https://github.com/tauCloud/tauEDGE/actions/runs/52614662557/job/163659283280) stopped in round 47 on a download probe. TCP took 2.111 s and TLS 7.890 s under 2% loss in each direction. 网关在进入 VLESS 请求阶段前耗尽 10 秒建连期限，客户端收到重置。探针自身期限为 60 秒。现有证据不足以将该现象归因于 PACE。
- **Separate rerun / 独立复测** · [4f5c4d0](https://github.com/tauCloud/tauEDGE/commit/4f5c4d08244c1bd6402298c416abae858affc70a) changed the test harness. Its first run hit the same deadline on upload in round 65. A [second run](https://github.com/tauCloud/tauEDGE/actions/runs/52660047938/attempts/2) completed 78 rounds in 14,561.52 s. 复测使用另一构建，单独记录，不抵消此前的失败。
- **AnyTLS** · Across 198 completed rounds from those four attempts, all 25,344 UDP echoes arrived on time. 在 32 并发、8 Mbit/s 工况下未重现之前的八次回显超时。该样本不能保证其他网络条件下的结果。
- **Recovery / 恢复** · [Linux qualification](https://github.com/tauCloud/tauEDGE/actions/runs/52535518420) covered the 75 link configurations and recovery across VMs with separate kernels and virtual disks. 恢复测试尚未覆盖物理机掉电或机房中断。
