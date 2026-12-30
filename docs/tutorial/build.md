# Set up a local gateway

[简体中文](build.zh-CN.md) · [Tutorial](README.md)

## Prepare a terminal

Use Linux or macOS with a POSIX shell, Git, curl and Python 3.10 or newer. Lessons 4 and 5 also use the OpenSSL command line, and lesson 4 needs tauWAVE. Python only runs the sample applications. Start every terminal at the root of the same checkout.

```sh
git clone https://github.com/tauCloud/tauEDGE.git
cd tauEDGE
```

The lessons use `EDGE` for the path to the gateway. It only applies to the current terminal, so set it in each terminal that runs `"$EDGE"`.

**Already have a gateway?** Run `EDGE=$(command -v tauedge)` or set `EDGE` to the absolute path of your executable. Check `"$EDGE" --features` for `tauedge gateway` and skip to [lesson 1](01-site.md).

## Build a gateway from source

Install Xmake 3 or newer and a C++23 toolchain. The following commands use the registry revision recorded in [the component lock](../../deps/components.lock), as CI does. Run them once in a fresh checkout without a `TAUCLOUD_LOCAL` override.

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

Keep terminal A open. The shell variable `EDGE` points to your executable in the gateway examples. If you reopen the shell, repeat the last two lines. When switching commits, check out the corresponding registry revision before reconfiguring. Reuse an existing `build/registry` checkout by skipping the clone line.

If a build tries to clone a missing PACE branch, check `git -C build/registry rev-parse HEAD` against the lock and make sure `TAUCLOUD_REGISTRY` is exported in this shell. See [build profiles](../COMPONENTS.md) for optional outbound protocols.

[Serve the order page →](01-site.md)
