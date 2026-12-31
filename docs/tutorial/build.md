# Get the program

[简体中文](build.zh-CN.md) · [Documentation](../README.md)

The examples run on Linux and macOS with Git, curl and Python 3.10 or newer. Python is only used for the sample backends. Get the repository first:

```sh
git clone https://github.com/tauCloud/tauEDGE.git
cd tauEDGE
```

The documentation uses `EDGE` for the path to the gateway. Set it in every terminal that runs `"$EDGE"`.

## Use a release

Download a build from [Releases](https://github.com/tauCloud/tauEDGE/releases), [verify and install it](../DEPLOY.md), then run:

```sh
EDGE=$(command -v tauedge)
"$EDGE" --features
```

If the output includes `tauedge gateway`, go ahead and [publish a site](site.md).

## Build from source

You need Xmake 3 or newer and a C++23 compiler. Like CI, these commands use the dependency versions in [the lock file](../../deps/components.lock). Run them once in a fresh checkout.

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

In a new terminal, run the last two lines again. After switching to another commit, move `build/registry` to the matching version before you reconfigure.

If PACE cannot be found, check two things: `git -C build/registry rev-parse HEAD` matches the lock file, and this terminal exports `TAUCLOUD_REGISTRY` and does not set `TAUCLOUD_LOCAL`.

For AnyTLS, VLESS or Hysteria 2 outbounds, see [build profiles](../COMPONENTS.md).
