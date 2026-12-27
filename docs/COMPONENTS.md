# 组件构建和回退

从 Alpha 4 起，官方桌面版和新建构建目录都默认只运行网关。已发布的 Alpha 3 包保持原有组合。
升级前运行 `tauedge --features` 确认能力，再用 `tauedge check -c 现有配置.toml` 检查配置。若配置要求未编译的服务，启动会失败。可以保留现有节点，把代理或隧道迁移到独立进程，再切换入口。

EDGE 通过 [tauRepo](https://github.com/tauCloud/tauRepo) 安装固定提交的源码包，开发配方 `0.1.0-dev.2` 固定 WAVE 开发提交，保留原有 PORT、FIN 和 TIDE 提交。官方源码压缩包预置网关子集。从 Git 检出时，在项目根目录执行下列命令。前两步在构建主机运行，交叉编译参数从第四步开始传入。

```sh
xmake f -c -P deps -y
xmake build -P deps -y
python3 -I scripts/check_components.py
xmake f -c -m release -o build-gateway -y
xmake build -a -y
xmake test
xmake run tauedge --features
```

已有的 Xmake 缓存找不到新配方时，先运行 `xmake repo -u tau-repo -P deps` 再重新配置。联调尚未推送的提交时，可先 `export TAUCLOUD_LOCAL="$(cd .. && pwd)"` 指向包含各仓库和 tauRepo 的可信目录，完成后 `unset TAUCLOUD_LOCAL`。脚本仍按提交固定源码并核验摘要。组件仅在各自仓库维护，`deps/src` 是生成目录。

## 部署组合

除默认组合外，先运行 `xmake f -c -P deps --components=all -y` 和 `xmake build -P deps -y` 获取可选源码。执行 `python3 -I scripts/check_components.py` 后，切换构建时将下表参数加到根项目的 `xmake f -c`，使用独立的输出目录，再重新编译。

| 根项目参数 | 网关之外的功能 |
|---|---|
| 无 | 仅网关。支持静态站点、反代、TCP/UDP 转发和节点间 TLS |
| `--tide=y` | [AnyTLS 出站客户端](../examples/gateway-anytls.toml)，可连接独立 WAVE，要求校验服务端证书 |
| `--gateway=n` | 单独构建 WAVE 客户端 SDK，兼容原 `libtauedge` C ABI。不会生成网关 CLI |

Alpha 3 的合并配置需要按进程拆分。将网站与转发入口交给 EDGE，代理、设备和 VPN 交给 WAVE，隧道两端分别交给 PORT。参见[独立站点和代理](WEB.md#网站与独立代理)与[独立源站分发](DISTRIBUTION.md)。旧的 `--gateway_only=n` 和 `--tunnels=enabled` 不再用于组装 EDGE。从 Alpha 5 起，可在 WAVE Alpha 3 配置 `http3_gateway` 共享 UDP 入口，或由 PORT Alpha 3 的 `export_file` 向 EDGE 的 `origins` 传递授权范围内的站点状态。回退前先恢复分端口和固定目标的配置。

准备全部组件后，`python3 -I scripts/build_services.py release` 分别执行各项目的独立构建，得到 `build-services/bin/` 下的 `tauedge`、`tauwave`、`tauport-server` 和 `tauport-client`。网站分发和多进程测试使用各自的配置，不能把它们拼接成一份配置。

标准构建不获取 PORT。它从 FIN 选取端点与地址工具，从 TIDE 选取传输接口，从 WAVE 选取配置、路由和节点运行时代码。它不编译 TUN 设备、用户态协议栈、代理协议或 VPN 服务端。Linux 仍可选用操作系统已有的 VPN 接口。FIN 的虚拟设备由 WAVE 的 TUN 功能使用，WAVE 的服务端还需要网络包处理和用户态出网能力。

网关使用 FIN 的 `tau_endpoint` 解析 `host:port`、`[IPv6]:port` 与 CIDR 前缀，统一 IPv4 和 IPv6 地址的比较。出站网卡绑定使用 PACE，Windows 和 macOS 双栈 UDP 还会为映射地址补设 IPv4 网卡选项。这些功能与创建 TUN 设备无关。WAVE 的 `runtime` 同时承载配置加载、路由、DNS、重载、管理 API 和会话调度，网关还复用其命令行入口。只运行网关时不需要安装或启动 WAVE。

后续先将主机网络工具与虚拟设备适配拆成独立构建目标，再把共享运行时与代理服务的编译清单分开。是否需要独立仓库取决于实际复用需求。详见[拆分计划](PLAN.md#147-节点授权与依赖边界)。

独立运行的 WAVE 默认关闭 PORT，独立 PORT 默认关闭 TIDE。两者分别通过 `--tunnels=enabled` 和 `--tide=y` 选择附加能力。网关可把 TCP 或 UDP 转发给同机或其他主机的这些进程。

准备好完整源码后，在 Linux 或 macOS 上可运行 `bash scripts/test_components.sh /path/to/tauedge`。脚本默认最多使用 3 个编译任务，可用 `TAU_BUILD_JOBS` 调整。脚本从安装好的源码包分别构建服务、执行单测并运行下面的多进程测试。

独立运行各组件时，将 FIN、TIDE、PORT、WAVE 按仓库名放在同级目录。按[客户端和服务端说明](https://github.com/tauCloud/tauPORT)分别构建默认版和启用 TIDE 的客户端，并构建[独立 WAVE](https://github.com/tauCloud/tauWAVE)。在支持 SIGHUP 的主机执行以下测试，参数替换为实际路径。

```sh
python3 -I scripts/e2e_components.py --server /path/to/tauport-server \
  --client /plain/tauport-client --tide-client /linked/tauport-client \
  --wave /path/to/tauwave --edge /path/to/tauedge
```

## 本机配置交付

默认让 `tauedge`、`tauwave`、`tauport-server` 和 `tauport-client` 分别以 `run -c` 读取自己的文件。以下开发功能由本机运维人员显式执行。仅在需要按版本向某个服务交付配置时，在正常工作的 EDGE 配置中添加引用。EDGE 不读取子服务的源文件内容。不同实例使用各自受保护的目录，不要放在站点根目录中。

```toml
[[delivery]]
service = "wave"
instance = "west"
revision = 1
source = "wave.toml"

[[delivery]]
service = "port-server"
instance = "west"
revision = 1
source = "port.toml"
```

`source` 相对于操作员为该实例指定的目录。文件名主体和实例名只接受小写字母、数字、下划线和连字符。服务可选 `wave`、`port-client` 或 `port-server`。对应实例的源文件、托管文件和相对路径引用的证书应在同一私有目录下解析。二进制目录和目标目录都由本机操作员提供，不能由清单指定。

```sh
bin="$PWD/build-services/bin"
"$bin/tauedge" deliveries -c edge.toml
python3 -I scripts/deliver_config.py -c edge.toml --bin-dir "$bin" \
  --service wave --instance west --directory /etc/tauwave/west
"$bin/tauwave" run -c /etc/tauwave/west/tauedge-wave-west.managed.toml
```

第一条程序命令打印验证后的 JSON 清单。脚本将一个不超过 4 MiB 的完整 TOML 文件交给指定程序执行 `check`，通过后才发布同目录的托管副本，保留独立源文件。首次发布要求文件系统支持同目录硬链接，更新使用原子替换。相同版本与内容重复执行不写盘。内容改变或回滚都须提高版本号。托管文件首行保存版本，请勿手动修改。保留上一次的源文件备份，避免删除托管文件后丢失版本记录。

`published` 表示本机文件已更新。进程启动、重载和确认生效仍由各自的服务管理器负责。多个实例逐一交付，当前没有跨实例事务。网关启动或重载不会自动运行部署脚本。脚本不发送远端配置，不自动授予节点访问权。使用 `python3 -I scripts/e2e_delivery.py build-services/bin` 验证。

## 发布前检查

使用 Release 配置构建后，执行 `python3 -I scripts/check_components.py --release "$(./tauedge --version)"`，将命令中的二进制路径替换为实际位置。脚本会核对当前源码集的组件摘要、版本和发布说明。默认发布包只包含网关 CLI，运行 `tauedge --features` 应输出 `tauedge gateway`。发布分支用 `release:` 开头的提交触发 Linux、Windows CLI 检查和 Linux 回环压测。macOS 与 iOS 在本机验证，必要时可手动触发。发布标签还要与 CLI 版本一致。

## 更新与回退

1. 在所属仓库提交并推送，向 tauRepo 添加新的不可变版本，未改动的组件沿用原提交。保留旧版本。
2. 将唯一的 `deps/*.lock` 文件改名为新版本，填写配方提交、四个源码提交和许可文件列表。重新安装，核对安装文件与相应源码提交，用 `scripts/check_components.py` 的 digest 函数计算每个包的摘要。同步更新 CI 中的 FIN 消费程序提交和文档链接。
3. 验证上表组合、历史配置、独立进程和移动端 ABI 后一起提交适配代码和版本锁。分发时保留[各组件许可和对应源码](../LICENSING.md)。
4. 回退时在独立工作树检出原 EDGE 提交。包版本间切换后重新运行上述命令，上一套生成目录保存在 `deps/previous`。回到拆分前的提交 `2049693` 时改用 `git submodule update --init --recursive`，再使用该版本的构建命令。先用 `tauedge check -c` 验证原配置，避免覆盖运行中的部署。
