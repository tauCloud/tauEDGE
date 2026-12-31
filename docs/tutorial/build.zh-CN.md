# 准备程序

[English](build.md) · [文档目录](../README.zh-CN.md)

示例适用于 Linux 和 macOS，需要 Git、curl 和 Python 3.10 以上版本。Python 只用来运行示例后端。先取得仓库：

```sh
git clone https://github.com/tauCloud/tauEDGE.git
cd tauEDGE
```

文档里用 `EDGE` 表示网关程序的路径，每个要运行 `"$EDGE"` 的终端都要设置。

## 使用现成的程序

从 [Releases](https://github.com/tauCloud/tauEDGE/releases) 下载并[校验安装](../DEPLOY.md)，然后：

```sh
EDGE=$(command -v tauedge)
"$EDGE" --features
```

输出包含 `tauedge gateway` 就可以开始[发布网站](site.zh-CN.md)了。

## 从源码构建

需要 Xmake 3 或更高版本，以及支持 C++23 的编译器。下面的命令和 CI 一样，使用[锁文件](../../deps/components.lock)指定的依赖版本。在新检出的仓库里运行一次即可。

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

换了终端，重新执行最后两行。切换到别的提交后，要先让 `build/registry` 也切换到对应版本，再重新配置。

提示找不到 PACE 时，检查两件事：`git -C build/registry rev-parse HEAD` 是否和锁文件一致，当前终端是否导出了 `TAUCLOUD_REGISTRY`、并且没有设置 `TAUCLOUD_LOCAL`。

需要 AnyTLS、VLESS 或 Hysteria 2 出站时，见[构建组合](../COMPONENTS.md)。
