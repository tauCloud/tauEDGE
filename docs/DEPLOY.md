# 独立网关的本地安装与升级

[文档索引 / Docs](README.md)　·　[中文教程](tutorial/README.zh-CN.md)　·　[English tutorial](tutorial/README.md)　·　[字段参考](reference/config.zh-CN.md) / [Reference](reference/config.md)

**Install and roll back**　Use `deploy_gateway.sh` with a trusted digest and a configuration outside the version directory. The script switches the `current` symlink. Restart and probe the service separately.

[Install](#首次安装) · [Upgrade and rollback](#升级与回退) · [Verify a candidate](#候选构建核对)

Linux 和 macOS 可用 [deploy_gateway.sh](../scripts/deploy_gateway.sh) 管理独立 EDGE 的多个构建。只需要系统 shell、常用文件工具和 sha256sum 或 shasum。默认构建无需 Python、TIDE、WAVE 或 PORT。服务进程、开机启动和配置文件由部署者独立管理。

## 首次安装

用运行网关的用户创建专用私有目录。前缀和配置均使用绝对路径。配置放在版本目录外，避免随回退切换。只使用可信构建，在可信发布记录或独立的构建记录中取得 SHA-256。对未知下载现场计算摘要不能验证来源。

```sh
prefix="$HOME/.local/tauedge"
config="$HOME/.config/tauedge/edge.toml"
deploy=./scripts/deploy_gateway.sh
"$deploy" install "$prefix" "$binary" "$sha256" "$config"
"$deploy" status "$prefix"
"$prefix/current/tauedge" run -c "$config"
```

脚本在执行候选程序前验证输入文件和副本的摘要，检查网关功能与现有 TOML，包括同目录的 conf.d。通过后原子替换 current 符号链接。状态命令复核当前文件和配置，显示版本、构建功能、摘要、配置路径和上一版本。不会向外传输配置。

## 升级与回退

```sh
"$deploy" upgrade "$prefix" "$new_binary" "$new_sha256"
"$deploy" status "$prefix"
# 需要回退时
"$deploy" rollback "$prefix"
```

- 脚本不会重启进程。服务管理器应始终使用 current 下的路径。切换后逐个重启实例，验证业务探针，再处理下一台。相同摘要的重复升级只复核现状。
- 候选程序或旧程序拒绝当前配置时，切换失败并保留现有入口。提前备份配置、证书与运行状态。先用兼容新旧版的配置完成升级，再启用新字段。回退前恢复兼容配置。托管快照需要按更高版本重新发布，不得降低版本或删除历史记录。
- 从旧 Python 分发服务迁入时，应先停机备份，按 [mesh 迁移说明](MESH.zh-CN.md#从旧版分发服务迁移) 转换旧状态和递增策略版本。二进制回退不会转换数据库，跨格式恢复需配套还原并核对最新撤销记录。
- 操作通过前缀内的 .deploy.lock 目录互斥。异常断电或强制终止后，先确认没有部署进程，检查 current 和 status。检查 .deploy.lock/next 只是未使用的临时链接后，移除该链接和空锁目录。不要把未完成的目录直接设为 current。保留当前和后续可能回退到的版本。此机制不提供断电后的磁盘持久性保证。
- 只对独占的本地文件系统目录操作，禁止其他用户写入。Windows 仍可独立构建和使用 check 校验配置，本脚本未适配 Windows。

回归测试使用默认网关和可选 TIDE 网关两个不同的真实构建，在临时目录中执行。

```sh
python3 -I -B scripts/e2e_deploy.py --edge "$edge" --tide "$tide"
```

## 候选构建核对

从可信来源下载对应平台的独立网关归档。解压后在归档目录运行 `sha256sum -c SHA256SUMS`（macOS 用 `shasum -a 256 -c SHA256SUMS`），核对 `manifest.json` 中的 Git 提交、CLI 版本、功能、PACE 版本和依赖锁摘要。默认 CLI 只显示 `tauedge gateway`。清单只用于核对内容，不能单独证明来源。

在对应提交的干净工作树运行 `python3 -I -B scripts/check_components.py --verify-archive 解压目录`，可跨平台核对归档。命令核对三个文件、二进制与清单摘要、源码提交、依赖锁、版本和默认功能，不执行下载的程序，也无需安装可选组件。CI 先在原平台运行程序核对实际输出，上传后再下载复核。

在临时目录验证旧版升级及回退可运行 `python3 -I scripts/e2e_deploy.py --previous "$previous" --edge "$edge" --tide "$tide"`。三个路径分别指向可信的旧网关、新网关和带可选 TIDE 出站的新网关。测试使用示例配置，不会启动生产服务。
