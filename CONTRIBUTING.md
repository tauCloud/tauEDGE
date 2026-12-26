# Contributing to tauEDGE

## Licensing and the CLA

tauEDGE is dual-licensed: [AGPL-3.0](LICENSE) for everyone, and a separate commercial license from the
copyright holder. To keep both possible, every external contribution must be covered by a signed
Contributor License Agreement (see [CLA.md](CLA.md)) before it can be merged.

Keep third-party runtime dependencies permissively licensed. The first-party submodules have
[their own terms](LICENSING.md). Submit changes to the owning project, then update the pinned
commit here with integration tests. Verify the source commit is public before pushing the pointer.

## Layout

| Path | What lives there | May depend on |
|---|---|---|
| `libs/tau_<name>/` | Pinned tauCloud submodules | PACE and permissive third-party code. TIDE protocols use transfer contracts. WAVE may use FIN and transfer contracts. No `edge/` or glaze |
| `edge/` | tauEDGE-only logic, built as `tauedge_core` | Shared libraries, PACE, glaze; `edge/core` must not include other `edge/` modules |
| `edge/services/<name>/` | One service, composed by `edge/node` | Its own headers and `edge/core` within `edge/` |
| `apps/` | Executables and SDKs | Node composition and shared libraries |

Gateway uses core contracts for forwarding. Protocol-specific libraries belong in their own adapters.
CI runs `python3 -I scripts/check_layering.py` on every change.

## Building

Requires xmake 3.0+ and a C++23 compiler (GCC 14+, Clang 18+/Apple Clang 16+, MSVC 19.4x).

```sh
git submodule update --init --recursive
xmake f -m debug -y
xmake build -a
xmake test
```

Windows CI uses the runner's default MSVC toolset. PACE 1.3.3 includes the [optimized reverse proxy build fix](https://github.com/TabNahida/PACE/issues/72).

If an existing package repository cannot find PACE 1.3.3, run `xmake repo -u tab-repo` and configure again.
To build against a local PACE checkout, set `PACE_PACKAGE_SOURCEDIR=/path/to/PACE` before `xmake f`.

Mobile builds (see `.github/workflows/ci.yml`; tests are desktop only):

```sh
xmake f -p android -a arm64-v8a --ndk=/path/to/ndk --ndk_sdkver=30 -m release --tests=n -y && xmake build -a
xmake f -p iphoneos -a arm64 --target_minver=16.3 -m release --tests=n -y && xmake build -a
```

On a macOS host, the Android build of OpenSSL (a PACE dependency) runs the host's `ranlib`, which breaks ELF
archives: put a `ranlib` symlink to the NDK's `llvm-ranlib` first in `PATH` for the first configure.

## Style

Format with the repository `.clang-format` (the PACE style: Allman braces, 120 columns, 4-space indent).
Public headers carry `///` comments for every declaration.
