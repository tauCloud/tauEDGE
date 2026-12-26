#!/usr/bin/env bash
# Build each service with its own project and default service selection.
set -euo pipefail
mode=${1:?expected debug or release}
shift
suffix=
py=python3
if [[ "${OS:-}" == Windows_NT ]]; then
    suffix=.exe
    py=python
fi
"$py" -I scripts/check_components.py
[[ $(cat deps/src/PROFILE) == all ]] || { echo 'Reconfigure deps with --components=all' >&2; exit 1; }
root=$PWD/build-services
mkdir -p "$root/bin"
src=$(mktemp -d)
trap 'rm -rf -- "$src"' EXIT
src=$(cd "$src" && pwd)
cp -R deps/src/tau_tun "$src/tauFIN"
cp -R deps/src/tau_tide "$src/tauTIDE"
cp -R deps/src/tau_wave "$src/tauWAVE"
build_service() (
    local name=$1
    shift
    xmake f -c -m "$mode" -o build -y --tests=n "$@"
    xmake build -y
    local targets=("$name")
    if [[ "$name" == tauport ]]; then targets=(tauport-server tauport-client); fi
    for app in "${targets[@]}"; do
        local binary
        binary=$(find build -type f -name "$app$suffix" -print -quit)
        test -n "$binary"
        cp "$binary" "$root/bin/$app$suffix"
        "$root/bin/$app$suffix" --version
    done
)
# Build the dependencies before introducing PORT so that WAVE cannot use its checkout.
(cd "$src/tauWAVE" && build_service tauwave --port_dir=unavailable "$@")
cp -R deps/src/tau_port "$src/tauPORT"
(cd "$src/tauPORT" && build_service tauport --tide_dir=unavailable "$@")
xmake f -c -m "$mode" -o build-gateway -y "$@"
xmake build -y tauedge
cp "$(find build-gateway -type f -path "*/$mode/tauedge$suffix" -print -quit)" "$root/bin/tauedge$suffix"
test "$("$root/bin/tauedge$suffix" --features | tr -d '\r')" = 'tauedge gateway'
test "$("$root/bin/tauwave$suffix" --features | tr -d '\r')" = 'tauwave wave tide tun'
