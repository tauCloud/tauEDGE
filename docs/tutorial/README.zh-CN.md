# tauEDGE 动手教程

[English](README.md)  ·  [文档索引](../README.md)

从浏览器的一次请求开始，最后在同一台机器上观察三个配置中心如何完成发布。全程用普通用户运行，所有监听器只绑定回环地址。

| 课程 | 你将验证什么 |
|---|---|
| [01 · 发布 HTTPS 站点](01-site.zh-CN.md) | 无需后端，默认网关就能返回首页。 |
| [02 · 让站点和 API 共用入口](02-api.zh-CN.md) | 同一个端口上的两条路径可以走向不同的目的地。 |
| [03 · 转发 TCP 和 UDP](03-forwarding.zh-CN.md) | 字节流和数据报通过独立入口到达同一个示例程序。 |
| [04 · 跟踪配置发布](04-cluster.zh-CN.md) | 观察主中心切换，以及运行中的网关如何确认新回源地址。 |

## 准备终端

使用 Linux 或 macOS，准备 POSIX shell、Git、curl 和 Python 3.10 以上版本。第 4 课还需要 OpenSSL 命令行工具。Python 仅用于实验辅助程序。每个终端都从同一个仓库根目录开始。

```sh
git clone https://github.com/tauCloud/tauEDGE.git
cd tauEDGE
```

**已有网关程序？** 在终端 A 运行 `EDGE=$(command -v tauedge)`，也可以将 `EDGE` 设为可执行文件的绝对路径。运行 `"$EDGE" --features`，确认输出包含 `tauedge gateway`，然后进入[第一课](01-site.zh-CN.md)。

## 从源码构建网关

安装 Xmake 3 或更高版本和支持 C++23 的编译工具链。下面的命令与 CI 一样，使用[组件锁文件](../../deps/components.lock)指定的配方仓库提交。在全新检出的仓库中运行一次，确保当前终端未设置 `TAUCLOUD_LOCAL`。

```sh
registry=$(python3 -c 'import json; print(json.load(open("deps/components.lock"))["tauRepo"])')
git clone --no-checkout https://github.com/tauCloud/tauRepo.git build/registry
git -C build/registry checkout --detach "$registry"
export TAUCLOUD_REGISTRY="$PWD/build/registry"
xmake f -P . -c -m release -o build-gateway -y
xmake build -P . -y tauedge
EDGE=$(find "$PWD/build-gateway" -type f -name tauedge -print -quit)
"$EDGE" --features
```

保持终端 A 打开。后面四课都用 `EDGE` 指向这个文件。重新打开终端后执行最后两行即可。更换项目版本时，先切换配方仓库到对应提交，再重新配置构建。已有 `build/registry` 时跳过克隆该目录的命令。

如果构建时提示找不到 PACE 分支，先用 `git -C build/registry rev-parse HEAD` 对照锁文件，再确认当前终端已导出 `TAUCLOUD_REGISTRY`。可选出站协议见[组件构建](../COMPONENTS.md)。

---

[发布第一个 HTTPS 站点](01-site.zh-CN.md) →
