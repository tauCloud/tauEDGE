#!/usr/bin/env bash
# No route to the host network. Only packets between the two direct endpoints are blocked.
set -euo pipefail
test -x "${1:?expected tauedge_core_tests}"
sudo unshare --net bash -euo pipefail -s -- "$1" "$(id -u)" "$(id -g)" <<'NAMESPACE'
ip link set lo up
for host in 1 2 3; do ip address add "192.0.2.$host/32" dev lo; done
# Dropping at local output fails sendto with EPERM. Drop on input to model a silent transit loss.
nft -f - <<'RULES'
table ip ice {
    chain input {
        type filter hook input priority 0; policy accept;
        ip saddr 192.0.2.2 ip daddr 192.0.2.3 drop
        ip saddr 192.0.2.3 ip daddr 192.0.2.2 drop
    }
}
RULES
run=(setpriv --reuid="$2" --regid="$3" --clear-groups)
"${run[@]}" turnserver -n --no-cli --no-tcp --no-tls --no-dtls --no-tcp-relay \
    --no-multicast-peers --userdb=:memory: --log-file=stdout --pidfile= --relay-threads=1 \
    --listening-ip=192.0.2.1 --relay-ip=192.0.2.1 --realm=tau.test \
    --lt-cred-mech --user=tau:loopback-only --min-port=45000 --max-port=45100 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" || true' EXIT
for attempt in {1..50}; do
    kill -0 "$server"
    if ss -uln | grep -qF '192.0.2.1:3478'; then break; fi
    sleep 0.1
done
ss -uln | grep -qF '192.0.2.1:3478'
"${run[@]}" env TAUEDGE_TEST_TURN=1 "$1" --test-case='peer path: coturn*' --success
NAMESPACE
