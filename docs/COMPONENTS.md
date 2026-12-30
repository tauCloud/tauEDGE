# 组件构建和回退

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/config.zh-CN.md) / [Reference](reference/config.md)

**Build profiles**　Use the default build for websites and forwarding. Check `tauedge --features` before selecting a configuration. Enable `--tide=y` for outbound protocols or build WAVE and PORT as independent services.

[Profiles](#部署组合) · [Local delivery](#本机配置交付) · [Release checks](#发布前检查) · [Updates and rollback](#更新与回退)

| 当前情况 | 下一步 |
|---|---|
| 第一次构建 | 按[源码构建](tutorial/build.zh-CN.md#从源码构建网关)检出与 CI 相同的配方版本，保留当前终端里的 `TAUCLOUD_REGISTRY` |
| 已经有二进制文件 | 按[部署说明](DEPLOY.md)核对摘要、安装和回退 |
| 升级早期组合版本 | 先读[进程关系](ARCHITECTURE.zh-CN.md)，再按下表拆分配置 |

从 Alpha 4 起，官方桌面版和新建构建目录都默认只运行网关。已发布的 Alpha 3 包保持原有组合。
升级前运行 `tauedge --features` 确认能力，再用 `tauedge check -c 现有配置.toml` 检查配置。若配置要求未编译的服务，启动会失败。可以保留现有节点，把代理或隧道迁移到独立进程，再切换入口。

默认网关使用通用构建依赖和 PACE。可选协议或移动 SDK 通过 [tauRepo](https://github.com/tauCloud/tauRepo) 安装固定版本的源码包。[锁文件](../deps/components.lock)将 EDGE、TIDE、WAVE 和 PORT 的独立构建统一到 PACE 1.4.1，FIN 维持原提交。

已经准备好配方仓库时，可在项目根目录构建并运行单元测试。

```sh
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
| `--tide=y` | [AnyTLS](../examples/gateway-anytls.toml)、[VLESS](../examples/gateway-vless.toml)（可选 Vision 和 REALITY）与 [Hysteria 2](../examples/gateway-hysteria2.toml) 出站。网关和[配置中心](CLUSTER.zh-CN.md)验证对端证书或 REALITY 公钥 |
| `--gateway=n` | 单独构建 WAVE 客户端 SDK，兼容原 `libtauedge` C ABI。不会生成网关 CLI |

Alpha 3 的合并配置需要按进程拆分。将网站与转发入口交给 EDGE，代理、设备和 VPN 交给 WAVE，隧道两端分别交给 PORT。参见[独立站点和代理](WEB.zh-CN.md#与代理共用一个端口)与[独立源站分发](DISTRIBUTION.md)。旧的 `--gateway_only=n` 和 `--tunnels=enabled` 不再用于组装 EDGE。从 Alpha 5 起，可在 WAVE Alpha 3 配置 `http3_gateway` 共享 UDP 入口，或由 PORT Alpha 3 的 `export_file` 向 EDGE 的 `origins` 传递授权范围内的站点状态。回退前先恢复分端口和固定目标的配置。

准备全部组件后，`python3 -I scripts/build_services.py release` 分别执行各项目的独立构建，得到 `build-services/bin/` 下的 `tauedge`、`tauwave`、`tauport-server` 和 `tauport-client`。网站分发和多进程测试使用各自的配置，不能把它们拼接成一份配置。

默认网关的 [gateway/](../gateway/README.md) 包含专用运行时、地址和 CIDR 解析、抽象传输接口及其原始许可。构建不再下载 FIN、TIDE、PORT 或 WAVE。IP、CIDR 和端点解析以及双栈 UDP 的网卡绑定交给 PACE 1.4.1。仅保留裸主机路由、可选端口与监听协议后缀等网关配置规则。Linux 可以使用系统已有的 VPN 接口。网关不创建 TUN 设备。

[节点分发进程](MESH.zh-CN.md) 独立启动，不影响 C++ 网关依赖。它与服务通过有独立身份的本机适配器协作。默认部署不启动该进程。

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

1. 在所属仓库推送变更，将 `deps/xmake.lua` 和 `deps/components.lock` 中对应组件的提交更新为完整的 40 位 Git ID。其他组件无需改版。仅在配方变化时更新锁中的 tauRepo 提交。CI 按锁检出同一份配方，供 EDGE、可选源码包和 FIN 消费程序使用。只固定配方而仍从公开仓库获取组件时，可设置 `TAUCLOUD_REGISTRY` 指向该提交的本地 tauRepo 目录。`TAUCLOUD_LOCAL` 优先。
2. 重新安装，核对相应源码提交和许可文件，用 `scripts/check_components.py` 的 digest 函数更新该包的源码摘要，再执行校验。缓存以锁文件的 SHA-256 和构建组合区分。
3. 验证上表组合、历史配置、独立进程和移动端 ABI 后一起提交适配代码和版本锁。分发时保留[各组件许可和对应源码](../LICENSING.md)。
4. 回退时在独立工作树检出原 EDGE 提交。若旧版使用数字版本配方，请在独立目录按照旧锁的 `tauRepo` 提交检出配方，设置 `TAUCLOUD_LOCAL` 指向包含它和四个组件仓库的父目录。切换后重新运行上述命令，上一套生成目录保存在 `deps/previous`。回到拆分前的提交 `2049693` 时改用 `git submodule update --init --recursive`，再使用该版本的构建命令。先用 `tauedge check -c` 验证原配置，避免覆盖运行中的部署。
