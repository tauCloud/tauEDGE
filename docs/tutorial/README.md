# Hands-on tauEDGE

[简体中文](README.zh-CN.md)  ·  [Documentation](../README.md)

Start with a browser request and end with three configuration centers. All four exercises run on one machine. Use a normal user account and keep every listener on loopback.

| Lesson | What you will prove |
|---|---|
| [01 · Serve an HTTPS site](01-site.md) | The default gateway can serve a file before you start a backend. |
| [02 · Route requests to an API](02-api.md) | Two paths on one port can reach different destinations. |
| [03 · Forward TCP and UDP](03-forwarding.md) | A byte stream and a datagram reach the same demo application through separate listeners. |
| [04 · Follow a rollout](04-cluster.md) | A live gateway can acknowledge a new origin after a leader change. |

## Prepare a terminal

Use Linux or macOS with a POSIX shell, Git, curl and Python 3.10 or newer. Lesson 4 calls the OpenSSL CLI. Python runs the lab tools only. Start every terminal at the root of the same checkout.

```sh
git clone https://github.com/tauCloud/tauEDGE.git
cd tauEDGE
```

**Already have a gateway?** In terminal A, run `EDGE=$(command -v tauedge)` or set `EDGE` to the absolute path of your executable. Check `"$EDGE" --features` for `tauedge gateway` and skip to [lesson 1](01-site.md).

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

Keep terminal A open. The shell variable `EDGE` points to your executable for all four lessons. If you reopen the shell, repeat the last two lines. When switching commits, check out the corresponding registry revision before reconfiguring. Reuse an existing `build/registry` checkout by skipping the clone line.

If a build tries to clone a missing PACE branch, check `git -C build/registry rev-parse HEAD` against the lock and make sure `TAUCLOUD_REGISTRY` is exported in this shell. See [build profiles](../COMPONENTS.md) for optional outbound protocols.

---

[Serve an HTTPS site](01-site.md) →
