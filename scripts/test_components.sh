#!/usr/bin/env bash
# Run from the EDGE root after resolving deps. Extra arguments select the host compiler.
set -euo pipefail
edge="${1:?path to the built tauedge CLI required}"
shift
python3 -I scripts/check_components.py
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
root=$(cd "$root" && pwd)
cp -R deps/src/tau_tun "$root/tauFIN"
cp -R deps/src/tau_tide "$root/tauTIDE"
cp -R deps/src/tau_port "$root/tauPORT"
cp -R deps/src/tau_wave "$root/tauWAVE"

(
    cd "$root/tauPORT"
    xmake f -c -m debug -y --tide=n --tide_dir=unavailable "$@"
    xmake build -a -y -j "${TAU_BUILD_JOBS:-3}"
    xmake test -v
    cp "$(find build -type f -name tauport-server -print -quit)" "$root/server"
    cp "$(find build -type f -name tauport-client -print -quit)" "$root/client"
    xmake f -c -m debug -y --tide=y -o build-linked "$@"
    xmake build -a -y -j "${TAU_BUILD_JOBS:-3}"
    xmake test -v
    cp "$(find build-linked -type f -name tauport-client -print -quit)" "$root/linked"
)
(
    cd "$root/tauWAVE"
    xmake f -c -m debug -y --port_dir=unavailable --tunnels=disabled "$@"
    xmake build -a -y -j "${TAU_BUILD_JOBS:-3}"
    xmake test -v
    cp "$(find build -type f -name tauwave -print -quit)" "$root/wave"
)
python3 -I -B scripts/e2e_components.py --edge "$edge" --server "$root/server" \
    --client "$root/client" --tide-client "$root/linked" --wave "$root/wave"
