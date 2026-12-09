#!/usr/bin/env bash
# End-to-end test of the local proxy node on Linux and macOS (Windows: scripts/e2e_proxy.ps1). No root needed.
#
#   scripts/e2e_proxy.sh path/to/tauedge
#
# Runs `tauedge run` with a mixed inbound on 127.0.0.1 (a port the system picks, read from the log), a rule sending
# example.org to `block`, and a [dns] section with 1.1.1.1, then checks that
#   1. curl through socks5h:// and http:// reaches https://1.1.1.1/cdn-cgi/trace and, by name (resolved by the
#      node's DNS client), https://www.cloudflare.com/cdn-cgi/trace;
#   2. example.org is blocked;
#   3. adding a second inbound to the file starts it (file watch), SIGHUP reloads too, and curl works through it;
#   4. SIGTERM stops the node with status 0.
# Everything is printed when a check fails.
set -uo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 path/to/tauedge" >&2
    exit 2
fi
tauedge=$1
work=$(mktemp -d "${TMPDIR:-/tmp}/tauedge-e2e-proxy.XXXXXX")
config=$work/proxy-e2e.toml
log=$work/tauedge.log
pid=
failures=0

cat > "$config" <<'EOF'
[node]
id = "e2e-proxy"
roles = ["client"]

[log]
level = "debug"

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"

[[outbound]]
tag = "direct"
type = "direct"
connect_timeout = "10s"

[[outbound]]
tag = "block"
type = "block"

[[route.rules]]
domain_suffix = ["example.org"]
outbound = "block"

[[dns.servers]]
tag = "cloudflare"
address = "1.1.1.1"
EOF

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
        echo "---- tauedge log ($log)"
        cat "$log" 2>/dev/null
        echo "---- configuration ($config)"
        cat "$config" 2>/dev/null
        echo "$failures check(s) failed"
        exit 1
    fi
    rm -rf "$work"
    echo "end-to-end proxy test passed"
    exit 0
}

wait_for_port() { # the port inbound $1 listens on, once the log says so (10 s at most)
    local port=
    for _ in $(seq 1 50); do
        port=$(sed -n "s/.*$1: [a-z]* inbound listening on 127\.0\.0\.1:\([0-9]*\).*/\1/p" "$log" | tail -1)
        if [ -n "$port" ] || ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.2
    done
    echo "$port"
}

fetch() { # curl through proxy $1 to URL $2, three attempts; prints the body
    local body
    for attempt in 1 2 3; do
        if body=$(curl -sS --max-time 20 -x "$1" "$2"); then
            echo "$body"
            return 0
        fi
        echo "curl -x $1 $2: attempt $attempt failed" >&2
        sleep 1
    done
    return 1
}

check_trace() { # proxy URL, target URL
    local trace
    trace=$(fetch "$1" "$2")
    echo "$trace" | grep -E '^(h|ip)='
    echo "$trace" | grep -q '^ip=' || fail "curl -x $1 $2 did not answer"
}

trap finish EXIT

echo "== tauedge check"
if ! "$tauedge" check -c "$config"; then
    fail "tauedge check rejected the configuration"
    exit
fi

echo "== tauedge run"
"$tauedge" run -c "$config" >"$log" 2>&1 &
pid=$!
port=$(wait_for_port mixed-in)
if [ -z "$port" ]; then
    fail "the node did not come up"
    exit
fi
echo "mixed inbound on 127.0.0.1:$port"

echo "== 1. curl through the mixed inbound"
for proxy in "socks5h://127.0.0.1:$port" "http://127.0.0.1:$port"; do
    check_trace "$proxy" https://1.1.1.1/cdn-cgi/trace
    check_trace "$proxy" https://www.cloudflare.com/cdn-cgi/trace
done
grep -q "mixed-in tcp .* -> www.cloudflare.com:443" "$log" || fail "the node did not log a session to www.cloudflare.com"

echo "== 2. a blocked domain"
if curl -sS --max-time 20 -x "socks5h://127.0.0.1:$port" https://example.org/ >/dev/null 2>&1; then
    fail "example.org was not blocked (socks5h)"
fi
if curl -sS --max-time 20 -x "http://127.0.0.1:$port" https://example.org/ >/dev/null 2>&1; then
    fail "example.org was not blocked (http)"
fi
grep -q 'blocked by outbound "block"' "$log" || fail "the node did not log the blocked session"

echo "== 3. reload: a second inbound"
cat >> "$config" <<'EOF'

[[inbound]]
tag = "socks-2"
type = "socks"
listen = "127.0.0.1:0"
EOF
second=$(wait_for_port socks-2)
if [ -z "$second" ]; then
    fail "the file change did not start the second inbound"
else
    echo "second inbound on 127.0.0.1:$second"
    check_trace "socks5h://127.0.0.1:$second" https://www.cloudflare.com/cdn-cgi/trace
fi
kill -HUP "$pid"
for _ in $(seq 1 25); do
    grep -q "configuration reloaded: unchanged" "$log" && break
    sleep 0.2
done
grep -q "received SIGHUP" "$log" || fail "the node did not log SIGHUP"
kill -0 "$pid" 2>/dev/null || fail "the node stopped after SIGHUP"
check_trace "socks5h://127.0.0.1:$port" https://1.1.1.1/cdn-cgi/trace

echo "== 4. SIGTERM"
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
grep -q "tauedge stopped" "$log" || fail "the node did not log its shutdown"
tail -5 "$log"
exit
