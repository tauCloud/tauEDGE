#!/usr/bin/env bash
# End-to-end test of the TUN client on Linux and macOS (Windows: scripts/e2e_tun.ps1). Needs root.
#
#   sudo scripts/e2e_tun.sh path/to/tauedge
#
# Runs `tauedge run` with a TUN inbound that routes only a few prefixes into the device, never the default route
# (a full tunnel once cut a macOS CI runner off, PLAN §6.2):
#   1.1.1.1/32, 1.0.0.1/32  Cloudflare, which serves HTTPS on those addresses with IP SANs
#   192.0.2.53/32           TEST-NET-1: a DNS server that exists nowhere, answered by dns_hijack
# and checks that
#   1. curl https://1.1.1.1/cdn-cgi/trace works, the route to 1.1.1.1 is the device's, and the node logged the
#      session (so it went through the stack and the direct outbound, bound to the physical interface);
#   2. a DNS query to 192.0.2.53 is answered through the hijack and its upstreams;
#   3. SIGTERM stops the node with status 0, and the device and its routes are gone.
# Everything is printed when a check fails.
set -uo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 path/to/tauedge" >&2
    exit 2
fi
tauedge=$1
if [ "$(id -u)" != 0 ]; then
    echo "$0: needs root (creating a TUN device)" >&2
    exit 2
fi

os=$(uname -s)
work=$(mktemp -d "${TMPDIR:-/tmp}/tauedge-e2e.XXXXXX")
config=$work/client-e2e.toml
log=$work/tauedge.log
pid=
device=
failures=0

interface_line=
if [ "$os" = Linux ]; then
    interface_line='interface_name = "tauedge-e2e"'
fi

cat > "$config" <<EOF
[node]
id = "e2e"
roles = ["client"]

[log]
level = "debug"

[[inbound]]
tag = "tun-e2e"
type = "tun"
$interface_line
mtu = 9000
address = ["10.96.0.1/30"]
route_address = ["1.1.1.1/32", "1.0.0.1/32", "192.0.2.53/32"]
dns_hijack = ["8.8.8.8", "1.1.1.1"]

[[outbound]]
tag = "direct"
type = "direct"
bind_interface = "auto"
connect_timeout = "10s"
EOF

diagnostics() {
    echo "---- tauedge log ($log)"
    cat "$log" 2>/dev/null
    echo "---- interfaces and routes"
    if [ "$os" = Linux ]; then
        ip addr
        ip route
        ip rule
        sysctl net.ipv4.conf.all.rp_filter
    else
        ifconfig
        netstat -rn -f inet
    fi
}

fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

finish() {
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null
        sleep 2
        kill -KILL "$pid" 2>/dev/null
    fi
    if [ "$failures" -ne 0 ]; then
        diagnostics
        echo "$failures check(s) failed"
        exit 1
    fi
    echo "end-to-end TUN client test passed"
    exit 0
}

route_interface() { # the interface the system routes $1 through
    if [ "$os" = Linux ]; then
        ip route get "$1" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1
    else
        route -n get "$1" 2>/dev/null | awk '/interface:/ {print $2}'
    fi
}

device_exists() {
    if [ "$os" = Linux ]; then
        ip link show "$1" >/dev/null 2>&1
    else
        ifconfig "$1" >/dev/null 2>&1
    fi
}

dns_query() { # A query for example.com to $1:53; prints the answer count, fails without a valid answer
    python3 -I - "$1" <<'PY'
import random, socket, struct, sys

server = sys.argv[1]
qid = random.randrange(65536)
question = b"".join(bytes([len(label)]) + label.encode() for label in "example.com".split(".")) + b"\0"
query = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)
for attempt in range(3):
    sock.sendto(query, (server, 53))
    try:
        data, peer = sock.recvfrom(4096)
    except socket.timeout:
        print(f"attempt {attempt + 1}: no answer", file=sys.stderr)
        continue
    rid, flags, _, answers = struct.unpack(">HHHH", data[:8])
    if peer[0] != server or rid != qid or not flags & 0x8000:
        print(f"unexpected reply from {peer}: id {rid:#x} flags {flags:#x}", file=sys.stderr)
        continue
    if flags & 0xF != 0 or answers == 0:
        print(f"rcode {flags & 0xF}, {answers} answers", file=sys.stderr)
        sys.exit(1)
    print(answers)
    sys.exit(0)
sys.exit(1)
PY
}

trap finish EXIT

if [ "$os" = Linux ]; then
    # Replies to the direct outbound's sockets arrive on the physical interface from addresses routed into the
    # device; strict reverse-path filtering would drop them (tau_tun's README, policy routing).
    sysctl -qw net.ipv4.conf.all.rp_filter=2
fi

echo "== tauedge check"
if ! "$tauedge" check -c "$config"; then
    fail "tauedge check rejected the configuration"
    exit
fi

echo "== tauedge run"
"$tauedge" run -c "$config" >"$log" 2>&1 &
pid=$!
for _ in $(seq 1 100); do
    if grep -q "direct sockets leave through" "$log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    sleep 0.2
done
device=$(sed -n 's/.*: device \([^ ]*\) up,.*/\1/p' "$log" | head -1)
if [ -z "$device" ] || ! kill -0 "$pid" 2>/dev/null; then
    fail "the node did not come up"
    exit
fi
echo "device $device"

echo "== 1. HTTPS to 1.1.1.1 through the device"
via=$(route_interface 1.1.1.1)
echo "route to 1.1.1.1: $via"
[ "$via" = "$device" ] || fail "1.1.1.1 is routed through '$via', not $device"
trace=
for attempt in 1 2 3; do
    if trace=$(curl -sS --max-time 20 https://1.1.1.1/cdn-cgi/trace); then
        break
    fi
    echo "curl attempt $attempt failed"
    trace=
    sleep 1
done
echo "$trace"
echo "$trace" | grep -q '^ip=' || fail "curl https://1.1.1.1/cdn-cgi/trace did not answer"
grep -q "tun-e2e tcp .* -> 1.1.1.1:443" "$log" || fail "the node did not log a TCP session to 1.1.1.1:443"

echo "== 2. DNS to 192.0.2.53, answered by the hijack"
via=$(route_interface 192.0.2.53)
[ "$via" = "$device" ] || fail "192.0.2.53 is routed through '$via', not $device"
if answers=$(dns_query 192.0.2.53); then
    echo "example.com: $answers answer(s)"
else
    fail "no DNS answer from 192.0.2.53"
fi
grep -q "tun-e2e udp .* -> 192.0.2.53:53" "$log" || fail "the node did not log the DNS session"

echo "== 3. SIGTERM"
kill -TERM "$pid"
(sleep 20 && kill -KILL "$pid" 2>/dev/null && echo "killed: no exit within 20 s of SIGTERM") &
watchdog=$!
wait "$pid"
status=$?
kill "$watchdog" 2>/dev/null
wait "$watchdog" 2>/dev/null
pid=
echo "exit status $status"
[ "$status" = 0 ] || fail "the node exited with status $status after SIGTERM"
grep -q "stopped after" "$log" || fail "the node did not log its shutdown"
if device_exists "$device"; then
    fail "device $device still exists"
fi
via=$(route_interface 1.1.1.1)
echo "route to 1.1.1.1 after stop: $via"
[ "$via" != "$device" ] || fail "1.1.1.1 is still routed through $device"
tail -5 "$log"
exit
