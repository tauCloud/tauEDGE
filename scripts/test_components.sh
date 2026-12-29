#!/usr/bin/env bash
# Run from the EDGE root after resolving deps. Extra arguments select the host compiler.
set -euo pipefail
edge="${1:?path to the built tauedge CLI required}"
shift
python3 -I scripts/check_components.py
if [[ $(cat deps/src/PROFILE) != all ]]; then
    echo 'Integration tests require xmake f -c -P deps --components=all -y && xmake build -P deps -y' >&2
    exit 1
fi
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
if [[ -n "${TAU_TIDE_GATEWAY:-}" ]]; then
    python3 -I -B scripts/e2e_cluster.py --edge "$edge" --tide "$TAU_TIDE_GATEWAY" --wave "$root/wave"
    python3 -I -B scripts/e2e_deploy.py --edge "$edge" --tide "$TAU_TIDE_GATEWAY"
    python3 -I -B scripts/e2e_gateway_tide.py --edge "$edge" --tide "$TAU_TIDE_GATEWAY" --wave "$root/wave"
    python3 -I -B scripts/e2e_reality_trace.py --edge "$TAU_TIDE_GATEWAY" --wave "$root/wave"
    python3 -I -B scripts/bench_udp_burst.py --check-pools --edge "$TAU_TIDE_GATEWAY" --wave "$root/wave"
    if [[ -n "${TAU_NETEM_RESULT:-}" ]]; then
        bash scripts/ci_netem.sh --edge "$TAU_TIDE_GATEWAY" --wave "$root/wave" \
            --profiles anytls hysteria2 --cases clean delay weak loss reorder --clients 4 --runs 1 --mib 1 \
            --datagrams 32 | tee "$TAU_NETEM_RESULT"
    fi
fi
