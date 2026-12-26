# 组件构建和回退

EDGE 通过 [tauRepo](https://github.com/tauCloud/tauRepo) 安装固定提交的源码包。FIN 另提供可独立安装的静态库。0.1.0-alpha.1.1 是四个组件的同步包修订号，对应各仓库的产品标签 v0.1.0-alpha.1。

在项目根目录执行以下命令。前两步在构建主机运行，交叉编译参数从第四步开始传入。

```sh
xmake f -c -P deps -y
xmake build -P deps -y
python3 -I scripts/check_components.py
xmake f -c -m debug -y --gateway_only=n --tunnels=default
xmake build -a -y
xmake test
```

已有的 Xmake 缓存找不到新配方时，先运行 `xmake repo -u tau-repo -P deps` 再重新配置。校验覆盖安装的源文件、测试、构建脚本与许可声明。组件仅在各自仓库维护，`deps/src` 是生成目录。校验失败时将该目录移到项目外保留副本，重新安装并查明差异。

## 部署组合

| gateway_only | tunnels | 可启动的服务 |
|---|---|---|
| y | default 或 disabled | 网关、静态文件、反代、转发 |
| y | enabled | 网关及 PORT，包括依赖隧道的站点发布 |
| n | disabled | 网关及 WAVE 的代理、VPN、VNet，无内嵌隧道 |
| n | default 或 enabled | 完整服务 |

精简版仍使用 FIN 的地址和路由工具、TIDE 接口、WAVE 的公共宿主和 PORT 的配置类型。切换组合使用 `xmake f -c`，分别指定输出目录。网关可将 TCP 或 UDP 的目标设置为独立服务的监听地址。单独部署时，WAVE 默认关闭 PORT，PORT 默认关闭 TIDE。需要相应能力时分别配置 `--tunnels=enabled` 和 `--tide=y`。后者支持通过 AnyTLS 访问原生 TCP 隧道的固定源站。

在 Linux 或 macOS 上可运行 `bash scripts/test_components.sh /path/to/tauedge`。脚本默认最多使用 3 个编译任务，可用 `TAU_BUILD_JOBS` 调整。脚本从安装好的源码包分别构建服务、执行单测并运行下面的多进程测试。

独立运行各组件时，将 FIN、TIDE、PORT、WAVE 按仓库名放在同级目录。按[客户端和服务端说明](https://github.com/tauCloud/tauPORT)分别构建默认版和启用 TIDE 的客户端，并构建[独立 WAVE](https://github.com/tauCloud/tauWAVE)。在支持 SIGHUP 的主机执行以下测试，参数替换为实际路径。

```sh
python3 -I scripts/e2e_components.py --server /path/to/tauport-server \
  --client /plain/tauport-client --tide-client /linked/tauport-client \
  --wave /path/to/tauwave --edge /path/to/tauedge
```

## 发布前检查

使用 Release 配置构建后，执行 `python3 -I scripts/check_components.py --release "$(./tauedge --version)"`，将命令中的二进制路径替换为实际位置。脚本会核对组件摘要、四个库及 EDGE 的版本和发布说明。发布分支用 `release:` 开头的提交触发三平台 CLI 检查和 Linux 回环压测。发布标签还要与 CLI 版本一致。

## 更新与回退

1. 在所属仓库提交并推送，向 tauRepo 添加新的不可变版本，未改动的组件沿用原提交。保留旧版本。
2. 将唯一的 `deps/*.lock` 文件改名为新版本，填写配方提交、四个源码提交和许可文件列表。重新安装，核对安装文件与相应源码提交，用 `scripts/check_components.py` 的 digest 函数计算每个包的摘要。同步更新 CI 中的 FIN 消费程序提交和文档链接。
3. 验证四种组合、历史配置、独立进程和移动端 ABI 后一起提交适配代码和版本锁。分发时保留[各组件许可和对应源码](../LICENSING.md)。
4. 回退时在独立工作树检出原 EDGE 提交。包版本间切换后重新运行上述命令，上一套生成目录保存在 `deps/previous`。回到拆分前的提交 `2049693` 时改用 `git submodule update --init --recursive`，再使用该版本的构建命令。先用 `tauedge check -c` 验证原配置，避免覆盖运行中的部署。
