# 准备本机环境

[English](build.md) · [教程](README.zh-CN.md)

## 准备终端

使用 Linux 或 macOS，准备 POSIX shell、Git、curl 和 Python 3.10 以上版本。第 4、5 课还需要 OpenSSL 命令行工具，第 4 课另需 tauWAVE。Python 只用来运行示例应用。每个终端都从同一个仓库根目录开始。

```sh
git clone https://github.com/tauCloud/tauEDGE.git
cd tauEDGE
```

教程用 `EDGE` 表示网关程序的路径。它只在当前终端有效，每个要运行 `"$EDGE"` 的终端都要设置一次。

**已有网关程序？** 运行 `EDGE=$(command -v tauedge)`，也可以将 `EDGE` 设为可执行文件的绝对路径。运行 `"$EDGE" --features`，确认输出包含 `tauedge gateway`，然后进入[第一课](01-site.zh-CN.md)。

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

在其他终端里，只需执行最后两行。更换项目版本时，先切换配方仓库到对应提交，再重新配置构建。已有 `build/registry` 时跳过克隆该目录的命令。

如果构建时提示找不到 PACE 分支，先用 `git -C build/registry rev-parse HEAD` 对照锁文件，再确认当前终端已导出 `TAUCLOUD_REGISTRY`。可选出站协议见[组件构建](../COMPONENTS.md)。

[第 1 课：发布网站并接入 API →](01-site.zh-CN.md)
