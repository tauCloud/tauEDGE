# Contributing to tauEDGE

## Licensing and the CLA

tauEDGE is dual-licensed: [AGPL-3.0](LICENSE) for everyone, and a separate commercial license from the
copyright holder. To keep both possible, every external contribution must be covered by a signed
Contributor License Agreement (see [CLA.md](CLA.md)) before it can be merged.

Dependencies linked into tauEDGE must use a permissive license (MIT, BSD, Apache-2.0, ISC, zlib or the
OpenSSL license). GPL/LGPL software may only be used as an external test peer, never linked or vendored.

## Layout

| Path | What lives there | May depend on |
|---|---|---|
| `libs/tau_<name>/` | Independently built libraries kept in this repository | PACE and permissive third-party code. Proxy and VPN may use `tau/transfer/`. No other cross-library includes, `edge/` or glaze |
| `edge/` | tauEDGE-only logic, built as `tauedge_core` | Shared libraries, PACE, glaze; `edge/core` must not include other `edge/` modules |
| `edge/services/<name>/` | One service, composed by `edge/node` | Its own headers and `edge/core` within `edge/` |
| `apps/` | Executables and SDKs | Node composition and shared libraries |

Gateway uses core contracts for forwarding. Protocol-specific libraries belong in their own adapters.
CI runs `python3 -I scripts/check_layering.py` on every change.

## Building

Requires xmake 3.0+ and a C++23 compiler (GCC 14+, Clang 18+/Apple Clang 16+, MSVC 19.4x).

```sh
xmake f -m debug -y
xmake build -a
xmake test
```

On Windows, CI uses MSVC 14.44 (v143). If the default toolset is 14.52, install the v143 x64/x86 tools and add `--vs_toolset=14.44` to the xmake configure command. MSVC 14.52 reports C4737 in the PACE 1.3.0 reverse proxy during an optimized build ([PACE #72](https://github.com/TabNahida/PACE/issues/72)).

If an existing package repository cannot find PACE 1.3.0, run `xmake repo -u tab-repo` and configure again.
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
