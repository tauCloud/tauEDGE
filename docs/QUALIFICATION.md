# 发布前长测和压力测试

[Linux Release 工作流](../.github/workflows/qualification.yml)在开发分支推送修改工作流的 `qualify:` 提交时启动。工作流进入默认分支后也可手动触发。推送包含工作流文件或受监测测试脚本变更的 `benchmark:` 提交时，仅重建协议测试程序并重跑五种链路测试。单项工况出错后继续收集独立工况样本，最后统一判失败。普通 CI 不取消长测，不推送标签或发布包。下载的测试二进制均核对同一构建生成的 SHA-256。

## 三中心并发负载

| 配置 | 持续 TCP 连接 | 发布间隔 | 计划切主 | 快照 |
| --- | ---: | ---: | ---: | ---: |
| steady | 4 | 60 s | 关闭 | 原始大小 |
| failover | 16 | 30 s | 首轮及每 15 分钟 | 原始大小 |
| snapshots | 32 | 45 s | 首轮及每小时 | 240 KiB，跨四块 |

三组使用独立 Linux 运行器。除长连接外，每组持续建立短 TCP 连接并发出 UDP 请求。长流每次发送 32 KiB，收到并校验回显后再发下一块，每分钟的前三秒加压。短连接的响应标识实际源站，应用回执后必须连到新源站。报错、数据不一致、连接异常断开或无有效载荷都会使测试失败。长流保持原来连接，控制面切换不会主动重拨。echo_mib_s 是单向有效载荷，包含限速等待，不能当作峰值带宽。

[GitHub 托管运行器](https://docs.github.com/en/actions/reference/limits)每个任务最长 6 小时。每种配置串行执行 5 个独立的 17280 秒片段。每段从首次应用确认后计时，重建进程和临时身份。通过 5 段表示累计 24 小时，单进程连续时长约 4 小时 48 分钟。每段上传独立的 soak-配置-序号 样本。检查常驻内存、描述符趋势时不可拼接不同进程。需要长于 6 小时的单进程验收时使用专用测试机，例如在同一进程内连续运行下面的命令。

```sh
python3 -I -B scripts/soak_cluster.py --edge "$edge" --seconds 86400 --clients 16 --period 30 --crash-interval 900 > continuous.jsonl
python3 -I -B scripts/soak_report.py continuous.jsonl --seconds 86400
```

下载同一配置的 5 个 Actions 产物到分别命名的目录后，可用 `python3 -I -B scripts/soak_report.py soak-failover-*/sample.jsonl --seconds 17280` 核验每段及合计时长。缺少任一片段不能判为 24 小时通过。控制面 sync_retries 是接管期间的重试次数，业务流校验独立统计。

## Linux Release 链路

另起独立任务测 AnyTLS、VLESS、Vision、REALITY 和 Hysteria 2，使用 PACE 1.3.10 的 TIDE 网关与独立 WAVE。每种协议在干净回环、延迟、弱网、丢包和乱序环境中测试 1、8、32 并发，单方向每轮 16 MiB、3 轮。原始结果见 release-netem-协议 产物。核对各方向内核队列包数以及每个样本的传输校验。共享运行器的吞吐只能用于趋势排查。与[旧基线](benchmarks/gateway-m38.md)比较时要对齐环境、并发、传输大小和预热顺序。

每个方向的 netem 包数上限按链路速率、单程延迟、抖动和额外 250 ms 的满包排队预算计算。原先的 4096 包队列在 8 Mbit/s 下可额外排队 6.14 秒，已观察到多个协议的握手超时。新旧队列结果分开比较。干净回环短探针超时仍为 8 秒。受损链路在 8 秒后继续计时至 60 秒，单列 probes_over_8s，保留实际延迟样本。连接提前断开、无响应、内容错误依然失败。

## 跨内核恢复

[虚拟机测试](../scripts/e2e_vm_recovery.py)在全新的无外网 Linux 网络命名空间内建立私有桥。宿主和两台 QEMU 客机各运行一个中心，客机使用各自的内核和 ext4 数据盘。副本写入一部分后强制终止一台虚拟机，检查剩余多数能否继续发布。换钥启动原磁盘，检查未完成的前缀能否恢复并追平。再终止宿主中心，要求两台客机独立接管、分节点仍持有原快照。临时材料只包括测试身份，退出时回收虚拟机和磁盘。[首次通过的运行记录](https://github.com/tauCloud/tauEDGE/actions/runs/52191295079/job/161391431129)使用 PACE 1.3.10。该实验覆盖虚拟机突然失电，不覆盖真实硬件缓存和整站断电。

## 复核失败的测试

工作流调整后，可在同一分支用 `recheck: 52189070803 hysteria2` 格式的提交标题复测指定协议。数字是仍有构建产物的原始 Release 验收运行编号，也可选 links 复测五种协议、recovery 仅复测虚拟机或 all 复测两项。仅接受同仓库同分支的 push 验收产物，沿用原二进制和摘要。该入口不替换正在执行的长测。应用代码修改后需要重新构建。

Linux 托管运行器的混合测试将默认接收缓冲上限和默认大小至少设为 8 MiB，结束时恢复。每轮保存缺失序号与网络命名空间内 UDP 错误增量。干净回环任何丢包仍判失败。首次采用系统默认参数的 Hysteria 2 测试出现漏包，此轮调优结果需要和默认参数结果区分。

PACE 1.3.10 后，Mac 模拟 160 ms RTT 和 100 Mbit/s、4 条 QUIC 连接、每方向 2 MiB 连跑 5 轮。直接启动 8 并发的上传中位数为 5.979 MiB/s，先跑单流再转 8 并发为 0.918 MiB/s。独立控制器测试复现 probe_bw 下的带宽估计衰减，已提交 [PACE #90](https://github.com/TabNahida/PACE/issues/90)。

开发配方 `0.1.0-dev.7` 使用 CUBIC 作为网关 Hysteria 2 出站的自动上传控制器。用锁定依赖重新构建并重复上述单流转 8 并发实验，上传中位数为 5.978 MiB/s，下载中位数为 5.941 MiB/s。[原始数据](benchmarks/hysteria2-1310.jsonl)中同一组分段使用相同的客户端池。重现命令如下。

```sh
python3 -I -B scripts/bench_links.py --edge "$tide" --wave "$wave" --profiles hysteria2 \
  --cases delay --clients 1 8 --quic-connections 4 --runs 5 --mib 2
```

本机干净回环混合测试使用 1、8、32 并发，每个方向每组 16 MiB、3 轮。1152 个 UDP 数据报全部返回。Linux 内核队列下的长流、短连接和 UDP 混合压力另行验收，不能从此处的短测推断。
