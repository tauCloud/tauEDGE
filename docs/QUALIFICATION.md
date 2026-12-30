# 发布前长测和压力测试

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)

**Release qualification**　Compare the commit, binary digest, profile and duration before combining samples. Five hosted segments use fresh processes. Only a continuous run can track a single gateway and watcher for 24 hours.

[Cluster load](#三中心并发负载) · [Link matrix](#linux-release-链路) · [Recovery](#跨内核恢复) · [Repeat a suite](#单组重跑) · [Failure analysis](#复核失败的测试) · [gRPC](#grpc-持续回显) · [Hysteria 2](#hysteria-2-大批量写入回归) · [REALITY](#reality-短连接诊断) · [AnyTLS](#anytls-弱网回显) · [Cold UDP](#udp-冷启动与乱序) · [Apply latency](#配置生效延迟)

[Linux Release 工作流](../.github/workflows/qualification.yml)在 main 或原开发分支推送修改工作流的 `qualify:` 提交时启动。也可手动触发。推送包含工作流文件或受监测测试脚本变更的 `benchmark:` 提交时，仅重建协议测试程序并重跑五种链路测试。单项工况出错后继续收集独立工况样本，最后统一判失败。普通 CI 不取消长测，不推送标签或发布包。下载的测试二进制均核对同一构建生成的 SHA-256。

## 三中心并发负载

| 配置 | 持续 TCP 连接 | 发布间隔 | 计划切主 | 快照 |
| --- | ---: | ---: | ---: | ---: |
| steady | 4 | 60 s | 关闭 | 原始大小 |
| failover | 16 | 30 s | 首轮及每 15 分钟 | 原始大小 |
| snapshots | 32 | 45 s | 首轮及每小时 | 240 KiB，跨四块 |

三组使用独立 Linux 运行器。除长连接外，每组持续建立短 TCP 连接并发出 UDP 请求。长流每次发送 32 KiB，收到并校验回显后再发下一块，默认节流模式每分钟的前三秒加压。GitHub 分段和显式指定 `--sustained` 的连续测试在每次回显校验成功后立即发送下一块，短 TCP 和 UDP 探针分别间隔 10 和 5 ms。短连接的响应标识实际源站，应用回执后必须连到新源站。报错、数据不一致、连接异常断开或无有效载荷都会使测试失败。长流保持原来连接，控制面切换不会主动重拨。echo_mib_s 是单向有效载荷，节流模式包含限速等待，不能当作峰值带宽。

[GitHub 托管运行器](https://docs.github.com/en/actions/reference/limits)每个任务最长 6 小时。每种配置串行执行 5 个独立的 17280 秒片段。每段从首次应用确认后计时，重建进程和临时身份。通过 5 段表示累计 24 小时，单进程连续时长约 4 小时 48 分钟。每段上传独立的 soak-配置-序号 样本。检查常驻内存、描述符趋势时不可拼接不同进程。连续验收使用独立 Linux 主机，建议一台 Debian 13 x86_64，4 vCPU、8 GiB 内存、40 GiB SSD。所有测试流量留在回环接口。安装 Python 3.11+、Git、OpenSSL 和网关所需运行库。使用独立工作目录检出候选提交，解压同一提交的 CI 产物 `tauedge-Linux-X64` 到 `bin/`，保留清单和校验和。先短测，再在持久终端中运行全天验收。两个输出目录都必须是新目录。

```sh
python3 -I -B scripts/soak_candidate.py bin build/preflight --profile snapshots --smoke --sustained
python3 -I -B scripts/soak_candidate.py bin build/continuous --profile failover --sustained
```

[候选验收脚本](../scripts/soak_candidate.py)在启动前和结束后核对归档与 Git 提交，校验样本里的可执行文件摘要、负载、计时与接管记录。输出包含 `sample.jsonl`、`manifest.json` 和通过后生成的 `report.md`。短测使用 28 秒目标与加速切主，不计入连续验收。可分别指定 `steady`、`failover`、`snapshots`。切主配置在进程启动前把三方和分节点的中心顺序统一为 A、C、B，要求首次由 A 切至 C。普通 CI 另测 A 切至 B。保持 6 秒投票租期和 500 ms 选举间隔，重启旧主后要求下一版本在全部副本追平，检查持续连接及新连接路由。

每次发布从原子替换开始计时，约每 20 ms 观测一次。分别记录目标文件安装 `install_ms`、网关应用标记 `apply_ms`、当选中心收到同版本同摘要的应用回执 `leader_ack_ms` 和三副本内容一致 `replicas_ms`。复制可能早于安装，也可能晚于回执。`confirmed_ms` 包含全部检查及路由验证。分阶段记录从 timing_version 1 开始，旧数据只展示已有字段。

下载同一配置的 5 个 Actions 产物到分别命名的目录后，可用 `python3 -I -B scripts/soak_report.py soak-failover-*/sample.jsonl --seconds 17280 --profile failover` 核验每段及合计时长。缺少任一片段不能判为 24 小时通过。控制面 sync_retries 是接管期间的重试次数，业务流校验独立统计。

[报告工作流](../.github/workflows/qualification-report.yml)在验收工作流结束后按原运行编号下载样本。三个负载配置分别检查，即使同时运行的其他任务失败也能核验已完成的长测。每个配置需要五个编号不同、内容不同、参数匹配的片段。检查时间、版本、回执、切主双方、流量进度和换钥记录。报告包含确认延迟 P95、最长接管时间、同步重试、TCP/UDP 计数和各进程的 RSS、描述符首值、末值及峰值。报告保留 30 天。

连续验收要求一份完整的 86,400 秒样本。采集器启动和结束时核对网关二进制摘要，每次应用后记录进程编号。仅主动切主时允许原主换进程。网关与 watch 必须保持同一进程。报告按中心每次重新启动拆分资源记录。首轮和最后一轮之间不能缺少超过发布间隔加 120 秒的观测，最后一次确认与结束间隔不得超过 10 秒。计划切主的配置还须覆盖首次接管和后续接管周期。生成的测试数据只用于校验报告逻辑，不能作为验收记录。

`resync_ms` 从终止当选中心开始，计至分节点首次同步成功。`elapsed_ms` 还包括验证版本、必要时换钥以及发起原主重启，后续发布会等待原主副本追平。早期样本没有进程编号、可执行文件摘要或首次同步耗时。它们可以核对分段运行，不能与新样本拼接或用于连续验收。

### 同一候选的持续负载

[Candidate endurance](../.github/workflows/candidate-soak.yml) 从同一 main 提交的两次成功 push 工作流取样，`ci` 填 CI 编号，`links` 填 Linux release qualification 编号。推送以 `benchmark: candidate` 开头的候选并完成短测后执行。流程不创建版本标签。三组分段及 HTTP 验收共用 CI 发布格式的默认网关，五段样本必须逐个匹配清单摘要。协议压测使用 Linux 验收的 TIDE 和 WAVE 程序，单独记录摘要。

```sh
gh workflow run candidate-soak.yml --ref main -f ci="$CI_RUN" -f links="$LINK_RUN"
```

只重测协议时加 `-f scope=protocols`。仍须核对同一提交的两个成功构建。协议专项独立排队，不重启已有的分段或 HTTP 测试。每轮同时为网关、管理接口、代理和本地 TLS 站点选择监听端口，按实际 TCP 或 UDP 类型绑定检查。进程启动失败时，样本记录程序名、退出码和错误类别，不保存原始配置或调试日志。

- 版本 2 采样按 A、B、C 记录各副本首次匹配本次发布的毫秒数。全体一致后再检查一次，防止中途回退。主中心终止到独立同步探针成功和到 watch 首次报告新主分别计时。watch 时间取其标准输出到达观察进程的时刻，包含调度开销。旧主追平从新版本发布计时。首版、次版、常规版分列确认 P95，排除进程启动。使用 `--watch-ms` 对照空闲轮询，正式验收沿用 3000 ms。
- Linux 按实际窗口分别计算网关与驱动进程的平均 CPU 核数。1.0 表示一个逻辑核。驱动包含本地回源和采样开销。每次校验所有持久流均有进展，直方图统计操作延迟，保留精确最大值。PID 不变时，比较预热 30 分钟后首个 10 分钟和最后 10 分钟的 RSS 与 FD 中位数。报告列出 KiB/h 和末次 FD，短于 50 分钟不外推。不同压力模式和轮询周期不能拼接。
- HTTP 持续 2 小时。一个网关处理八个并发 HTTP/1.1 客户端，源站会关闭空闲连接，客户端交替复用及轮换。该负载下 Linux 网关 FD 超过 64 时判失败。h2c 上反复建立 2 分钟的 gRPC 双向流，校验每个响应、取消同连接旁路流、检查最终状态，每分钟记录进程资源。普通 CI 用原生动态流控混合消息和固定窗口小消息各跑一次短测。单独设置 `TAU_GRPC_PROFILE=small` 可复测默认动态流控的小消息兼容性，见 [gRPC 持续回显](#grpc-持续回显)。
- [协议专项](../scripts/soak_protocols.py) 交替执行 REALITY 单流双向各 2% 丢包和 AnyTLS 32 并发弱网。每轮各方向传输 16 MiB，在独立网络命名空间重建两端，运行至少 4 小时并完成当前轮。逐轮保存 JSONL 和摘要，遇到失败直接退出。重建进程的协议轮次用于重复验证建连、并发和回显，不能代替单进程连续运行。
- Debian 归档预检和 24 小时运行都使用 `--sustained`。结束后按配置分别检查服务退出状态及 report.md。中途停止时保留样本，不补写 complete 事件。

### 分段长测记录

2026-12-28 23:54 UTC 前完成的分段已逐段复核。下表每组分别来自同一运行编号，周期切主已通过[独立验收](https://github.com/tauCloud/tauEDGE/actions/runs/52412097214/job/162126426242)。共 4,527 次应用确认、115 次切主，未记录业务流错误。切主与大快照的旧样本只记录完整接管时间。三组构建均早于候选版本的提前确认优化。

| 运行 | 已完成 | 确认次数 | 各段确认 P95（ms） | 最长接管（ms） | 每段网关 FD 首值 → 末值 |
| --- | ---: | ---: | --- | ---: | --- |
| [稳态重跑](https://github.com/tauCloud/tauEDGE/actions/runs/52308238732) | 2/5 | 542 | 4121 / 4088 | 无 | 20 → 20 |
| [周期切主](https://github.com/tauCloud/tauEDGE/actions/runs/52189070803) | 5/5 | 2631 | 6449 / 6472 / 6343 / 5921 / 6465 | 6686 | 44 → 44 |
| [大快照](https://github.com/tauCloud/tauEDGE/actions/runs/52210953726) | 4/5 | 1354 | 7009 / 6942 / 6992 / 6948 | 6741 | 76 → 76 |

[旧构建](https://github.com/tauCloud/tauEDGE/actions/runs/52189070803)稳态前两段分别确认 271 和 272 版，确认 P95 为 4067 和 4073 ms。[稳态第三段](https://github.com/tauCloud/tauEDGE/actions/runs/52189070803/job/161631519022)在第 21 次确认后遇到 `invalid lock file`。原子替换后仍打开的旧文件可能已没有目录项。Mac 上并发替换 240 KiB 快照，修复前 80 次离线查询有 29 次失败，修复后全部成功。这个问题与[早期大快照组](https://github.com/tauCloud/tauEDGE/actions/runs/52189070803/job/161389371548)的短时互斥锁竞争不同。稳态旧段不折算入新一轮。可以在[验收工作流](https://github.com/tauCloud/tauEDGE/actions/workflows/qualification.yml)按 `steady` 查看从 main 发起的新运行。

## Linux Release 链路

[候选提交 a79b6cc 的 Linux 复测](https://github.com/tauCloud/tauEDGE/actions/runs/52382828921)和[独立样本校验](https://github.com/tauCloud/tauEDGE/actions/runs/52389239197)覆盖 75 组工况。450 次长流传输通过，21,401 次短请求均在 8 秒内完成。无主动丢包的四组链路收到 23,040/23,040 个 UDP 回显。双向各注入 2% 丢包时收到 5,719/5,760 个，缺失的 41 个均来自 Hysteria 2。两类工况的 RcvbufErrors 都为 0。此结果只覆盖该次链路测试。三进程 XTCP 退出由独立互通任务检查。

另起独立任务测 AnyTLS、VLESS、Vision、REALITY 和 Hysteria 2，使用 PACE 1.4.1 的 TIDE 网关与独立 WAVE。每种协议在干净回环、延迟、弱网、丢包和乱序环境中测试 1、8、32 并发，单方向每轮 16 MiB、3 轮。原始结果见 release-netem-协议-all 产物。Hysteria 2 按工况使用独立任务，产物名以工况结尾。所有任务都在独立网络命名空间中运行，包括单独测试干净回环时。核对各方向内核队列包数以及每个样本的传输校验。共享运行器的吞吐只能用于趋势排查。与[旧基线](benchmarks/gateway-m38.md)比较时要对齐环境、并发、传输大小和预热顺序。

每个方向的 netem 包数上限按链路速率、单程延迟、抖动和额外 250 ms 的满包排队预算计算。原先的 4096 包队列在 8 Mbit/s 下可额外排队 6.14 秒，已观察到多个协议的握手超时。新旧队列结果分开比较。干净回环短探针超时仍为 8 秒。受损链路在 8 秒后继续计时至 60 秒，单列 probes_over_8s，保留实际延迟样本。连接提前断开、无响应、内容错误依然失败。

## 跨内核恢复

[虚拟机测试](../scripts/e2e_vm_recovery.py)在全新的无外网 Linux 网络命名空间内建立私有桥。宿主和两台 QEMU 客机各运行一个中心，客机使用各自的内核和 ext4 数据盘。副本写入一部分后强制终止一台虚拟机，检查剩余多数能否继续发布。换钥启动原磁盘，检查未完成的前缀能否恢复并追平。再终止宿主中心，要求两台客机独立接管、分节点仍持有原快照。临时材料只包括测试身份，退出时回收虚拟机和磁盘。[首次通过的运行记录](https://github.com/tauCloud/tauEDGE/actions/runs/52191295079/job/161391431129)使用 PACE 1.3.10。该实验覆盖虚拟机突然失电，不覆盖真实硬件缓存和整站断电。

## 单组重跑

手动运行 Linux release qualification 时，`profile` 默认 `full`。选择 `steady`、`failover` 或 `snapshots` 时只构建当前提交的默认网关，从第一段开始跑这一组的五个片段。其他组继续执行。验收报告始终按同一次运行编号取样，失败任务的部分时长不结转。

```sh
gh workflow run qualification.yml --ref main -f profile=snapshots
```

[初次 32 并发快照测试](https://github.com/tauCloud/tauEDGE/actions/runs/52189070803/job/161389371548)完成 190 次确认和 3 次接管。第 191 版应用后，状态读取与 watch 的独占编辑锁竞争，测试提前结束。现在相同内容的同步只需要共享读锁。发布新内容仍需独占锁，状态命令遇到临时冲突时会重新打开文件，退避等待合计上限 319 ms。持续占锁和文件错误仍会失败。复现脚本见 `scripts/e2e_recovery.py`。

## 复核失败的测试

工作流调整后，可在同一分支用 `recheck: 52189070803 hysteria2` 格式的提交标题复测指定协议。数字是仍有构建产物的原始 Release 验收运行编号，也可选 links 复测五种协议、recovery 仅复测虚拟机或 all 复测两项。仅接受同仓库同分支的 push 验收产物，沿用原二进制和摘要。该入口不替换正在执行的长测。应用代码修改后需要重新构建。

Linux 托管运行器的混合测试将默认接收缓冲上限和默认大小至少设为 64 MiB，结束时恢复。每轮保存缺失序号与网络命名空间内 UDP 错误增量。干净回环任何丢包仍判失败。以前使用 8 MiB 缓冲的 32 并发样本中，内核记录了 91 次接收缓冲区溢出。新的缓冲仅用于临时托管运行器，结果应与系统默认值及旧版区分。

[PACE 1.3.11](https://github.com/TabNahida/PACE/releases/tag/v1.3.11) 修复了 #90 的 BBRv1 带宽估计衰减，提供 #91 的流级 `drain_to`。TIDE 在已有自适应限额的路径上使用半窗口分块，按待确认字节预留下一块空间。无限额路径保持直接写入。此次未变更默认拥塞控制器。

PACE 1.3.10 后，Mac 模拟 160 ms RTT 和 100 Mbit/s、4 条 QUIC 连接、每方向 2 MiB 连跑 5 轮。直接启动 8 并发的上传中位数为 5.979 MiB/s，先跑单流再转 8 并发为 0.918 MiB/s。独立控制器测试复现 probe_bw 下的带宽估计衰减，已提交 [PACE #90](https://github.com/TabNahida/PACE/issues/90)。

开发配方 `0.1.0-dev.7` 使用 CUBIC 作为网关 Hysteria 2 出站的自动上传控制器。用锁定依赖重新构建并重复上述单流转 8 并发实验，上传中位数为 5.978 MiB/s，下载中位数为 5.941 MiB/s。[原始数据](benchmarks/hysteria2-1310.jsonl)中同一组分段使用相同的客户端池。重现命令如下。

```sh
python3 -I -B scripts/bench_links.py --edge "$tide" --wave "$wave" --profiles hysteria2 \
  --cases delay --clients 1 8 --quic-connections 4 --runs 5 --mib 2
```

本机干净回环混合测试使用 1、8、32 并发，每个方向每组 16 MiB、3 轮。1152 个 UDP 数据报全部返回。Linux 内核队列下的长流、短连接和 UDP 混合压力另行验收，不能从此处的短测推断。

开发配方 `0.1.0-dev.8` 将长流分批写入。TIDE 在 RTT 至少 5 ms 且拥塞窗口小于 256 KiB 时，每条流按三倍拥塞窗口分批，最小 16 KiB。下一批开始前等待本流已写入的数据得到确认。客户端和服务端使用相同逻辑。对照时保留 10 秒出站连接超时，测试脚本不会重试已失败的短连接。本地 `bench_links.py --probes` 可并发发送短请求。

[本机对照样本](benchmarks/hysteria2-dev8-macos.jsonl)使用 8 MiB、每方向一轮、8 和 32 并发。两个方向均完成了弱网、2% 丢包和 160 ms RTT 的短请求与长流混合测试。32 并发弱网下载只采集到两次短请求，最长约 8.69 秒。该模拟器未限制等待队列，不能代替 Linux 内核测试。[PACE #91](https://github.com/TabNahida/PACE/issues/91) 跟踪共享连接的发送排队问题。

下载同一轮的全部 Release 样本，保持原来的产物目录名，执行以下命令生成 75 组对照表。任一工况缺失、重复、报错或干净回环漏包时返回失败。单项重测不混入此前的完整运行。

```sh
gh run download "$run" -p 'release-netem-*' -D samples
python3 -I -B scripts/netem_report.py samples/release-netem-*/samples.jsonl
```

## gRPC 持续回显

使用独立的 grpc-go v1.86.0 客户端和源站，入口及回源均用 h2c。默认混合短消息和 16 KiB 消息，持续复用连接，同时验证 HTTP/1.1 空闲回源重连。可单独选择 `small`（动态窗口小消息）或 `small-fixed`（两端固定窗口小消息）。

```sh
TAUEDGE_BIN="$PWD/bin/tauedge" TAU_HTTP_SOAK=2h TAU_GRPC_PROFILE=mixed \
  go test -C scripts/h3check -mod=readonly -count=1 -timeout 130m -v -run '^TestGatewayEndurance$' .
```

PACE 1.4.1 在 macOS arm64 和 Debian x86_64 上使用默认流控以约 10 ms 间隔发送连续小消息时，观察到第 32 条附近出现 INTERNAL_ERROR。两端均使用固定窗口时短测通过。单流复现中观察到第 33 个 PING 之后出现 GOAWAY 11，已报告 [PACE #114](https://github.com/TabNahida/PACE/issues/114)。保留默认限额，固定窗口组独立记账。

## Hysteria 2 大批量写入回归

本机模拟 8 Mbit/s、90 ms RTT、每向 10 ms 抖动，保持四条 QUIC 路径，先测 8 并发再复用连接测 32 并发。每方向 16 MiB。原 dev.8 在 8 并发下载时短连接超时，测得模拟器下行排队峰值 5574 ms。该模拟器没有 Linux netem 的包数上限。

开发配方 `0.1.0-dev.9` 在非本地延迟条件下按连接内活跃流数量分摊初始写入量。当最新或平滑 RTT 超过 100 ms 且大于最小 RTT 的两倍，收紧下一批的额度。低于 5 ms 的平滑 RTT 继续交给传输层批处理。未改动连接超时。

[同一台 Mac 单轮对照](benchmarks/hysteria2-dev9-macos.jsonl)的 `queue_peak_ms` 按上行、下行排序，表示模拟器中包开始传输前等待的最长时间。8 并发下行排队峰值降至 683 ms，32 并发为 2403 ms。两个方向有效吞吐在 0.902 至 0.920 MiB/s 之间，32 并发的下载短请求 P95 为 3007 ms，上传为 2460 ms。再用 160 ms、100 Mbit/s 的单流转 8 并发条件复核，每方向 2 MiB、5 轮，8 并发上传中位数为 5.984 MiB/s，下载为 5.938 MiB/s。该样本用于定位排队，Linux Release 矩阵另行验收。

```sh
python3 -I -B scripts/bench_links.py --edge "$tide" --wave "$wave" --profiles hysteria2 \
  --cases weak --clients 8 32 --quic-connections 4 --probes --mib 16 --runs 1
```

## REALITY 短连接诊断

Linux 混合负载在每轮每个方向保留首个成功探针的 `first_probe`。短连接失败时，`release-netem-reality-all/samples.jsonl` 的 `probe_error` 行包含工况、方向、轮次、探针序号和 `diagnostic`。首次预热失败标记为 `mode=warmup`。失败仍会终止该工况，不重试，不更改连接期限。

- `probe` 记录驱动到本机网关的连接、发送、接收或校验阶段，本地端口、耗时和系统错误码。实际耗时用微秒，配置期限用毫秒。
- `edge` 通过本次探针的端口关联 EDGE 会话，分别记录连接到对端的 TCP、TLS 握手和提交 VLESS 请求的耗时。未进入的阶段用 -1 表示。默认 10 秒出站期限覆盖 TCP 和 TLS。成功提交请求不保证后续转发成功。若驱动先超时，`pending` 只代表最后一次进度，耗时截至该阶段开始。失败时 `tcp_failure` 按会话号区分建连和转发错误。
- 本机直连时，将 EDGE 的 `local_port` 对应到 WAVE 的 `peer_port`。端口 0 表示未知。WAVE 记录握手结果和请求或转发失败。缺少匹配日志不能证明对端未收到连接。日志只在本次探针的窗口内关联，找不到唯一会话时记录 `join` 状态。
- Linux 的 `namespace_tcp` 是探针期间整个隔离网络内的计数增量，包括并发的长流。仅凭 `TCPAbortOnClose` 或探针收到的连接重置无法确定握手失败原因。

两端的 debug 日志只在 REALITY 诊断时临时采集。样本只提取指定字段，不保留原始日志、密钥、用户标识或负载。可运行 `python3 -I -B scripts/e2e_reality_trace.py --edge /path/to/tauedge --wave /path/to/tauwave` 验证成功握手、TCP 拒连、TLS 超时及探针提前超时。

## AnyTLS 弱网回显

每批 64 个报文的按时截止点仍为首包起算 4.32 秒。之后原套接字只收不发，最多再观察 4 秒。样本用独立批次标识和序号关联发送、源站首次到达、客户端首次回显，时间为相对批次起点的单调时钟微秒数。报告分别列出按时、迟到和观察结束仍缺失的数量。内核 NoPorts 是网络命名空间计数，不能单独用来认定某个包的去向。网关通过只读管理接口采集监听器接收、队列丢弃、客户上限丢弃和总丢弃增量。旧样本缺少的列用短横线表示。

AnyTLS 在每个工作线程优先复用空闲的 TLS 连接，正在传输的长流不会被分配给新的 UDP 隧道。按隧道的实际发送时间记录 UDP 活动，避免空闲连接复用后沿用旧的流量类型。Linux 直连时，至少 8 条 TCP 连接竞争且平滑 RTT 达到 20 ms 才对大块写入施加背压。UDP 活动后单次最多等待 500 ms，按实际发送队列和拥塞窗口控制写入。此外，在 Linux 直连握手 RTT 至少 20 ms 且近期存在 UDP 活动时，最多 8 个新 TCP 流可立即开始，后续流按四分之一 RTT 错开，每个间隔最多 25 ms。调度最多等待 500 ms，计入原有连接超时。每轮额外记录从启动客户端到全部就绪的 `setup_ms` 和包含建连的 `end_to_end_mib_s`，与所有流就绪后计时的吞吐分开。常规矩阵也检查 AnyTLS 32 并发弱网的按时交付和丢弃计数。独立任务在每向 8 Mbit/s、单向 45 ± 10 ms、32 并发下各做 5 轮 16 MiB 上传与下载。用 `python3 -I -B scripts/netem_report.py --anytls-weak repeat.jsonl` 检查 640 个回显，要求全数按时且没有网关丢弃、NoPorts 或接收缓冲溢出。原始证据保存在 `anytls-weak-repeat`。

## UDP 冷启动与乱序

[首轮 Linux 基线](benchmarks/gateway-m38-linux.md)覆盖全部 75 组。高延迟下，VLESS、Vision 和 REALITY 新建 UDP 映射在出站握手完成前常常填满 32 包队列。现在每个监听器最多允许 32 个新会话在首次读取前借用缓冲，单会话临时上限为 64 包或 96 KiB。积压回落到常规上限或会话结束就归还名额。常规上限保持在 32 包或 64 KiB。

Hysteria 2 的 1200 字节 UDP 载荷在部分路径上需要分片。TIDE 允许同一会话交错重组最多 16 个包，窗口保留 5 秒，最多 256 个分片槽和 65,535 字节待组装载荷。同一包内地址与分片数必须一致。已经需要分片的报文按 QUIC 最小路径 MTU 留足封装空间，避免排队期间路径回落使大分片无法发出。完整报文能放入当前帧时仍直接发送。

[macOS 回环样本](benchmarks/udp-burst-dev11-macos.jsonl)使用开发配方 `0.1.0-dev.11`。每批用新 UDP 套接字，每 5 ms 发送一个 1200 字节报文，共 64 个。五种协议均测 160 ms RTT，Hysteria 2 额外测 60 ms RTT、30 Mbit/s、每向 5% 概率提前 30 ms 投递。每项四轮，合计收到 1536/1536 个回显。此处没有并行长流，内核混合负载另测。

```sh
python3 -I -B scripts/bench_udp_burst.py --edge "$tide" --wave "$wave"
```

## 配置生效延迟

macOS ARM64 Release 回环对照，基线 `4391c4a`，相同的 3 秒空闲轮询间隔。使用 `scripts/soak_cluster.py --edge "$edge" --seconds 42 --period 3 --crash-interval 0 --clients 4`。第二组将最后的参数改成 `--clients 32 --snapshot-kib 240`。统计全部 applied 事件，包括首次发布。确认耗时从源文件发布开始，包括等待副本和网关应用。最后一列是逐次计算差值后取中位数。

| 负载 | 构建 | 发布次数 | 安装中位数 ms | 确认中位数 ms | 安装到确认中位数 ms |
|---|---|---:|---:|---:|---:|
| 4 个长连接 | 基线 | 6 | 2916 | 5936 | 3022 |
| 4 个长连接 | 优化后 | 8 | 2914 | 3097 | 188 |
| 32 个长连接，240 KiB | 基线 | 6 | 2923 | 5922 | 3017 |
| 32 个长连接，240 KiB | 优化后 | 8 | 2912 | 3102 | 191 |

短测仅用于检查轮询等待，样本量不足以推断长尾或跨机房延迟。M39 长测按二进制摘要分开记录。

以 `benchmark: candidate` 为提交标题前缀并命中 qualification 工作流路径时，CI 重新构建默认网关、可选协议网关与独立 WAVE，复测 75 组链路和虚拟机断电恢复，同时生成 Linux 与 Windows 的[网关归档清单](DEPLOY.md#候选构建核对)。不启动额外长测，不发布版本。
