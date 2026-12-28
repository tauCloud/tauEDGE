#!/usr/bin/env bash
# Provision burst headroom only on ephemeral hosted runners. Keep the zero-loss
# clean-loopback assertion, and restore the runner defaults even on test failure.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]; then
    old_max=$(sysctl -n net.core.rmem_max)
    old_default=$(sysctl -n net.core.rmem_default)
    restore() {
        sudo sysctl -q -w "net.core.rmem_default=$old_default" "net.core.rmem_max=$old_max"
    }
    trap restore EXIT
    # One listener receives bursts from four independent QUIC paths. Linux
    # charges skb allocation sizes (including metadata), not payload bytes.
    target=$((64 * 1024 * 1024))
    if (( old_max < target )); then sudo sysctl -q -w "net.core.rmem_max=$target"; fi
    if (( old_default < target )); then sudo sysctl -q -w "net.core.rmem_default=$target"; fi
    sysctl net.core.rmem_default net.core.rmem_max >&2
fi
sudo python3 -I -B scripts/bench_netem.py "$@"
