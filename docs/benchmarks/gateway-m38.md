# M38 至 M40 的发布前验证

2026-12-27。本页记录短测，长测单独判定。开发分支没有发布新版本。

## M38 混合负载

[bench_netem.py](../../scripts/bench_netem.py) 同时执行大文件传输、短 TCP 探针和 UDP 回显。每个 TCP 流校验 CRC 和长度，UDP 校验序号和内容。下载和上传分开计时。输出包括短连接耗时、UDP 应答数、进程常驻内存与文件描述符的采样最大值，以及每个工况累计的内核队列计数。RSS 包含共享的协议状态和缓冲区，不能用总量除以并发数推算单连接成本。

### Linux 内核链路基线

本机 Lima，Debian arm64，内核 6.12.115，关闭分段和聚合卸载，MTU 1500。在新的网络命名空间内按源端口和目的端口分别排队。TCP 和 UDP 共享各方向带宽。原始传输，未运行网关。8 个并发流，每方向 2 MiB，共一轮。下表单位为 MiB/s。

| 工况 | 下载 | 上传 | 两方向队列合计丢弃 |
| --- | ---: | ---: | ---: |
| 回环 | 906.155 | 372.470 | 0 |
| 160 ms RTT，100 Mbit/s | 1.874 | 2.245 | 0 |
| 90 ms RTT，8 Mbit/s，单向抖动 10 ms | 0.865 | 0.863 | 0 |
| 60 ms RTT，30 Mbit/s，单向抖动 3 ms，丢包 2% | 0.952 | 0.812 | 102 |
| 60 ms RTT，30 Mbit/s，乱序 5% | 1.247 | 1.682 | 0 |

队列丢弃包括 TCP 和 UDP 数据包。各工况合计收到 475/480 个 UDP 应答。2% 是每方向的随机注入概率。每次运行的计数会不同。

### macOS 协议混合回环

Apple M6，Release。独立 tauEDGE 和 tauWAVE，1 和 8 并发，每方向 8 MiB，一轮，共收到 1152/1152 个 UDP 应答。短探针和小文件会影响吞吐。下面的 8 并发样本仅验证测试路径，不与 [M37 的 128 MiB 基线](gateway-m37.md) 直接比较。

| 路径 | 下载 MiB/s | 上传 MiB/s |
| --- | ---: | ---: |
| Direct | 1520.094 | 1675.349 |
| AnyTLS | 591.448 | 463.718 |
| VLESS | 1012.066 | 605.006 |
| Vision | 725.210 | 583.885 |
| REALITY | 744.604 | 517.067 |
| Hysteria 2 | 186.165 | 135.712 |

[本机原始数据](gateway-m38.jsonl) 各自带平台字段。Linux CI 的 components 作业另测 AnyTLS、Hysteria 2，加密段使用双向内核队列。调试构建的结果保存在 linux-debug-link-and-cluster-smoke，检查数据完整性和实际队列计数，不设绝对吞吐门槛。

### 复现

Linux 需要 iproute2、unshare 和内核 netem，建议安装 ethtool。优先使用支持非特权用户命名空间的测试机。仅 clean 可以直接在 Mac 上运行。离开命名空间会自动回收队列。每流字节数必须为 256 KiB 的整数倍。

```sh
python3 -I -B scripts/bench_netem.py --profiles raw --clients 8 --runs 1 --datagrams 48
python3 -I -B scripts/bench_netem.py --edge "$tide" --wave "$wave" --cases clean \
  --profiles direct anytls vless vision reality hysteria2 --clients 1 8 --mib 8 --runs 1 --datagrams 48
python3 -I -B scripts/bench_netem.py --edge "$tide" --wave "$wave" \
  --profiles anytls vless vision reality hysteria2 --clients 1 8 32 --mib 32 --runs 5
```

## M39 三中心恢复

[短测记录](cluster-m39.jsonl)覆盖 102.7 秒、10 次应用确认、3 次强制终止当选进程、两个中心切换新密钥。三个接管耗时为 5.802、5.721、6.149 秒。接管期间的同步失败按重试次数记录。每次更新都等待所有中心的副本追平和本机网关回执。原主回归后曾一直为自己续票，无法同步后续版本。修复后，收到在任中心的活跃心跳时暂缓新竞选，已发出的选票仍须等到原租期结束。

[16 并发短测](cluster-m39-load.jsonl)在 macOS 上持续 36 秒，强制切主两次，保持 16 条 TCP 长连接，完成 339 次额外短连接和 645 个 UDP 回显请求。四个版本均确认应用，最长接管耗时 6.045 秒。独立的三中心演练逐个轮换全部密钥，再逐个移除旧证书信任。每次停机期间验证另外两个中心仍能同步，重新加入后验证新版本已复制到三份副本，七个版本均通过。详细验收条件见[长测说明](../QUALIFICATION.md)。

默认短测包含一次主进程退出。长测按独立目录生成临时身份并启动三个中心、一个 watch 和一个网关。退出时回收子进程。最后一行须为 complete 且持续时间达到 86400 秒。检查各进程长期 RSS 和描述符走势，区分计划内切主重试和意外错误。机器休眠、会话结束或测试中断时不要计入通过。

```sh
python3 -I -B scripts/soak_cluster.py --edge "$edge" --seconds 86400 --clients 16 --period 60 --crash-interval 3600 > soak.jsonl
python3 -I -B scripts/e2e_recovery.py --edge "$edge"
sudo unshare --mount --propagation private python3 -I -B scripts/e2e_recovery.py --edge "$edge" --tmpfs
```

第二条命令只给测试子进程设置文件尺寸上限，验证中途写入失败后旧快照和回执保持一致并可重试。第三条命令在 Linux 临时挂载命名空间额外写满独立的 1 MiB tmpfs。两台独立内核虚拟机的断电及 ext4 恢复[已通过](https://github.com/tauCloud/tauEDGE/actions/runs/52191295079/job/161391431129)。真实物理主机和硬件断电仍需另行验证。

## M40 部署

按[部署说明](../DEPLOY.md)验证两个真实网关构建的安装、摘要校验、配置拒绝、中断保护和回退。旧 SQLite 版本迁移、撤销和重新登记由 [mesh 联测](../../scripts/e2e_mesh.py) 覆盖。
