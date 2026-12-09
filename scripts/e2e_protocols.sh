#!/usr/bin/env bash
# End-to-end test of the protocol servers and clients on Linux and macOS (Windows: scripts/e2e_protocols.ps1). No
# root needed.
#
#   scripts/e2e_protocols.sh path/to/tauedge
#
# For each of anytls, vless (over TLS) and hysteria2 it runs two nodes with `tauedge run`:
#   - a server: the protocol inbound on 127.0.0.1 (a port the system picks, read from the log) with the test
#     certificate, in front of a direct outbound;
#   - a client: a mixed inbound on 127.0.0.1 in front of the protocol outbound pointing at the server;
# then checks that
#   1. curl through the client's mixed inbound (socks5h:// and http://) reaches https://1.1.1.1/cdn-cgi/trace and,
#      by name (resolved by the server), https://www.cloudflare.com/cdn-cgi/trace;
#   2. the server logged the session with the protocol's inbound;
#   3. SIGTERM stops both nodes with status 0.
# The vless server also runs a REALITY inbound borrowing www.cloudflare.com:443: a plain TLS client (curl) gets the
# real site through it. Everything is printed when a check fails.
set -uo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 path/to/tauedge" >&2
    exit 2
fi
tauedge=$1
root=$(cd "$(dirname "$0")/.." && pwd)
tls_dir=$root/edge/tests/data/tls
work=$(mktemp -d "${TMPDIR:-/tmp}/tauedge-e2e-protocols.XXXXXX")
pids=()
failures=0

fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

stop_all() {
    for pid in ${pids[@]+"${pids[@]}"}; do
        if kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null
        fi
    done
    sleep 1
    for pid in ${pids[@]+"${pids[@]}"}; do
        kill -KILL "$pid" 2>/dev/null
    done
    pids=()
}

finish() {
    stop_all
    if [ "$failures" -ne 0 ]; then
        for file in "$work"/*; do
            echo "---- $file"
            cat "$file"
        done
        echo "$failures check(s) failed"
        exit 1
    fi
    rm -rf "$work"
    echo "end-to-end protocol test passed"
    exit 0
}

wait_for_port() { # log, inbound tag, pid: the port it listens on, once the log says so (10 s at most)
    local port=
    for _ in $(seq 1 50); do
        port=$(sed -n "s/.*$2: [a-z0-9]* inbound listening on 127\.0\.0\.1:\([0-9]*\).*/\1/p" "$1" | tail -1)
        if [ -n "$port" ] || ! kill -0 "$3" 2>/dev/null; then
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

start() { # name, config file: starts `tauedge run`, sets $started_pid
    "$tauedge" run -c "$2" >"$work/$1.log" 2>&1 &
    started_pid=$!
    pids+=("$started_pid")
}

stop() { # name, pid: SIGTERM, then the exit status must be 0
    local status
    kill -TERM "$2"
    (sleep 20 && kill -KILL "$2" 2>/dev/null && echo "killed $1: no exit within 20 s of SIGTERM") &
    local watchdog=$!
    wait "$2"
    status=$?
    kill "$watchdog" 2>/dev/null
    wait "$watchdog" 2>/dev/null
    [ "$status" = 0 ] || fail "$1 exited with status $status after SIGTERM"
    grep -q "tauedge stopped" "$work/$1.log" || fail "$1 did not log its shutdown"
}

server_inbound() { # protocol: the server's [[inbound]]
    local tls="
[inbound.tls]
certificate_path = \"$tls_dir/localhost.pem\"
key_path = \"$tls_dir/localhost.key\"
"
    case $1 in
        anytls)
            printf '[[inbound]]\ntag = "anytls-in"\ntype = "anytls"\nlisten = "127.0.0.1:0"\n'
            printf 'users = [{ name = "e2e", password = "e2e-anytls" }]\n%s' "$tls"
            ;;
        vless)
            printf '[[inbound]]\ntag = "vless-in"\ntype = "vless"\nlisten = "127.0.0.1:0"\n'
            printf 'users = [{ name = "e2e", uuid = "%s" }]\n%s\n' "$uuid" "$tls"
            printf '[[inbound]]\ntag = "reality-in"\ntype = "vless"\nlisten = "127.0.0.1:0"\n'
            printf 'users = [{ name = "e2e", uuid = "%s", flow = "xtls-rprx-vision" }]\n\n' "$uuid"
            printf '[inbound.reality]\ndest = "www.cloudflare.com:443"\nserver_names = ["www.cloudflare.com"]\n'
            printf 'private_key = "%s"\nshort_id = ["%s"]\n' "$reality_private" "$reality_short_id"
            ;;
        hysteria2)
            printf '[[inbound]]\ntag = "hysteria2-in"\ntype = "hysteria2"\nlisten = "127.0.0.1:0/udp"\n'
            printf 'users = [{ name = "e2e", password = "e2e-hysteria2" }]\n'
            printf 'obfs = { type = "salamander", password = "e2e-obfs" }\n%s' "$tls"
            ;;
    esac
}

client_outbound() { # protocol, server port: the client's protocol [[outbound]]
    local tls="tls = { server_name = \"localhost\", certificate_path = \"$tls_dir/ca.pem\" }"
    case $1 in
        anytls)
            printf '[[outbound]]\ntag = "proxy"\ntype = "anytls"\nserver = "127.0.0.1:%s"\n' "$2"
            printf 'password = "e2e-anytls"\n%s\n' "$tls"
            ;;
        vless)
            printf '[[outbound]]\ntag = "proxy"\ntype = "vless"\nserver = "127.0.0.1:%s"\nuuid = "%s"\n' "$2" "$uuid"
            printf 'tls = { enabled = true, server_name = "localhost", certificate_path = "%s/ca.pem" }\n' "$tls_dir"
            ;;
        hysteria2)
            printf '[[outbound]]\ntag = "proxy"\ntype = "hysteria2"\nserver = "127.0.0.1:%s"\n' "$2"
            printf 'password = "e2e-hysteria2"\nobfs = { type = "salamander", password = "e2e-obfs" }\n%s\n' "$tls"
            ;;
    esac
}

trap finish EXIT

uuid=$("$tauedge" generate uuid)
keys=$("$tauedge" generate reality-keypair)
reality_private=$(echo "$keys" | sed -n 's/^PrivateKey: //p')
reality_short_id=$(echo "$keys" | sed -n 's/^ShortId: //p')
if [ -z "$uuid" ] || [ -z "$reality_private" ] || [ -z "$reality_short_id" ]; then
    fail "tauedge generate printed no key material"
    exit
fi

for protocol in anytls vless hysteria2; do
    echo "==== $protocol"
    server_config=$work/$protocol-server.toml
    client_config=$work/$protocol-client.toml
    {
        printf '[node]\nid = "e2e-%s-server"\nroles = ["server"]\n\n[log]\nlevel = "debug"\n\n' "$protocol"
        server_inbound "$protocol"
        printf '\n[[outbound]]\ntag = "direct"\ntype = "direct"\n'
    } >"$server_config"
    if ! "$tauedge" check -c "$server_config"; then
        fail "tauedge check rejected the $protocol server configuration"
        continue
    fi
    start "$protocol-server" "$server_config"
    server_pid=$started_pid
    server_port=$(wait_for_port "$work/$protocol-server.log" "$protocol-in" "$server_pid")
    if [ -z "$server_port" ]; then
        fail "the $protocol server did not come up"
        stop_all
        continue
    fi
    echo "$protocol server on 127.0.0.1:$server_port"

    {
        printf '[node]\nid = "e2e-%s-client"\nroles = ["client"]\n\n[log]\nlevel = "debug"\n\n' "$protocol"
        printf '[[inbound]]\ntag = "mixed-in"\ntype = "mixed"\nlisten = "127.0.0.1:0"\n\n'
        client_outbound "$protocol" "$server_port"
    } >"$client_config"
    if ! "$tauedge" check -c "$client_config"; then
        fail "tauedge check rejected the $protocol client configuration"
        stop_all
        continue
    fi
    start "$protocol-client" "$client_config"
    client_pid=$started_pid
    mixed_port=$(wait_for_port "$work/$protocol-client.log" mixed-in "$client_pid")
    if [ -z "$mixed_port" ]; then
        fail "the $protocol client did not come up"
        stop_all
        continue
    fi
    echo "$protocol client: mixed inbound on 127.0.0.1:$mixed_port"

    echo "== 1. curl through the client and the $protocol server"
    for proxy in "socks5h://127.0.0.1:$mixed_port" "http://127.0.0.1:$mixed_port"; do
        check_trace "$proxy" https://1.1.1.1/cdn-cgi/trace
        check_trace "$proxy" https://www.cloudflare.com/cdn-cgi/trace
    done

    echo "== 2. the server's log"
    grep -q "$protocol-in tcp .* -> www.cloudflare.com:443" "$work/$protocol-server.log" \
        || fail "the $protocol server did not log a session to www.cloudflare.com"

    if [ "$protocol" = vless ]; then
        echo "== REALITY: a plain TLS client reaches the borrowed site"
        reality_port=$(wait_for_port "$work/$protocol-server.log" reality-in "$server_pid")
        if [ -z "$reality_port" ]; then
            fail "the REALITY inbound did not come up"
        elif ! curl -sS --max-time 20 -o /dev/null -w 'HTTP %{http_code} from the site\n' \
            --resolve "www.cloudflare.com:$reality_port:127.0.0.1" \
            "https://www.cloudflare.com:$reality_port/cdn-cgi/trace"; then
            fail "a TLS client through the REALITY inbound did not get www.cloudflare.com (certificate or handshake)"
        fi
    fi

    echo "== 3. SIGTERM"
    stop "$protocol-client" "$client_pid"
    stop "$protocol-server" "$server_pid"
    pids=()
done
exit
