# Contributing to tauEDGE

## Licensing and the CLA

tauEDGE is dual-licensed: [AGPL-3.0](LICENSE) for everyone, and a separate commercial license from the
copyright holder. To keep both possible, every external contribution must be covered by a signed
Contributor License Agreement (see [CLA.md](CLA.md)) before it can be merged.

Keep third-party runtime dependencies permissively licensed. The first-party packages have
[their own terms](LICENSING.md). Submit changes to the owning project, then update the pinned
package set here with integration tests. See [package updates](docs/COMPONENTS.md).

## Layout

| Path | What lives there | May depend on |
|---|---|---|
| `gateway/` | Standalone host, contracts and address codecs | PACE, glaze and optional tauTIDE client |
| `deps/src/tau_<name>/` | Generated package sources | Change these in the upstream repository |
| `deps/src/tau_wave/runtime/edge` | Shared host, proxy and VPN services | tauFIN, tauTIDE and optional tauPORT |
| `edge/` | Gateway, site routing, composition and integration tests | Core contracts, PACE and glaze |
| `apps/` | Executables and SDKs | Node composition and shared libraries |

Gateway uses core contracts for forwarding. Protocol-specific libraries belong in their own adapters.
CI runs `python3 -I scripts/check_layering.py` on every change.

## Building

Requires xmake 3.0+ and a C++23 compiler (GCC 14+, Clang 18+/Apple Clang 16+, MSVC 19.4x).

```sh
xmake f -c -m debug -y
xmake build -a
xmake test
```

Windows CI uses the runner's default MSVC toolset. PACE 1.3.4 and later include the [optimized reverse proxy build fix](https://github.com/TabNahida/PACE/issues/72). This repository pins PACE 1.4.1.

If a cached package repository cannot find PACE 1.4.1 or the development packages, run `xmake repo -P deps -u tau-repo` and `xmake repo -u tau-repo` before configuring again.
To build against a local PACE checkout, set `PACE_PACKAGE_SOURCEDIR=/path/to/PACE` before `xmake f`.

The mobile SDK builds the tauWAVE client runtime without gateway services. Run the host steps before selecting a cross toolchain.

```sh
xmake f -c -P deps --components=all -y
xmake build -P deps -y
xmake f -c --gateway=n -p android -a arm64-v8a --ndk=/path/to/ndk --ndk_sdkver=30 -m release --tests=n -y && xmake build -a
xmake f -c --gateway=n -p iphoneos -a arm64 --target_minver=16.3 -m release --tests=n -y && xmake build -a
```

On a macOS host, the Android build of OpenSSL (a PACE dependency) runs the host's `ranlib`, which breaks ELF
archives: put a `ranlib` symlink to the NDK's `llvm-ranlib` first in `PATH` for the first configure.

## Style

Format with the repository `.clang-format` (the PACE style: Allman braces, 120 columns, 4-space indent).
Public headers carry `///` comments for every declaration.
