#!/usr/bin/env bash
# Interoperability of tauEDGE's AnyTLS, VLESS (+REALITY, +Vision) and Hysteria 2 with the reference implementations
# (sing-box, Xray, the official hysteria), on Linux and macOS. Everything runs on 127.0.0.1; nothing needs the
# Internet or root.
#
#   scripts/interop.sh path/to/tauedge [directory with sing-box, xray and hysteria]
#
# Environment:
#   SING_BOX, XRAY, HYSTERIA   the binaries (default: <directory>/sing-box, <directory>/xray, <directory>/hysteria)
#   H3CHECK                    optional HTTP/3 checker built from scripts/h3check when curl lacks HTTP/3
#   PYTHON                     a python3 whose ssl module has TLS 1.3 (default: the first python3 on PATH that has)
#   INTEROP_CASES              an extended regex: run only the cases whose name matches
#   INTEROP_PORT_HOPPING=1     also run the Hysteria 2 port hopping cases over a real port range. Linux only: they
#                              redirect UDP ports 47000-47010 on 127.0.0.1 to the server with iptables (sudo), as
#                              a server behind DNAT sees them. (The loopback hopping cases always run: a one-port
#                              range, so each hop is a new client socket.)
#   INTEROP_KEEP=1             keep the work directory (configurations and logs) even when everything passed
#
# Each case starts the processes it needs (tauedge with `tauedge run`, the reference binary, on free ports), sends
# traffic through the client's local SOCKS5/mixed inbound to targets on 127.0.0.1 and prints PASS or FAIL with the
# reason; a failed case prints its logs. Targets:
#   - an HTTP server: a small file and 6 MB (flow control, Vision's direct copy), compared byte for byte;
#   - a UDP echo on a high port, and one on port 53 when it can be bound (Xray's udp command): short, 1000-byte and
#     a 3000-byte answer (more than one QUIC datagram: Hysteria 2 fragmentation), three of each, none may be lost;
#   - a TLS 1.3 server with the test certificate: the REALITY dest, which probes must reach. It acknowledges SNI in
#     EncryptedExtensions as Go servers do (see interop_tool.py).
# All executed checks must pass, including UDP without Chrome emulation.
set -uo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 path/to/tauedge [binary directory]" >&2
    exit 2
fi
tauedge=$1
bin_dir=${2:-}
sing_box=${SING_BOX:-${bin_dir:+$bin_dir/}sing-box}
xray=${XRAY:-${bin_dir:+$bin_dir/}xray}
hysteria=${HYSTERIA:-${bin_dir:+$bin_dir/}hysteria}
h3check=${H3CHECK:-${bin_dir:+$bin_dir/}h3check}
root=$(cd "$(dirname "$0")/.." && pwd)
tool=$root/scripts/interop_tool.py
tls_dir=$root/edge/tests/data/tls
work=$(mktemp -d "${TMPDIR:-/tmp}/tauedge-interop.XXXXXX")

# A filtered run can target just one peer. The selected cases still check
# each peer's configuration and process exit status when launching it.
binaries=("$tauedge")
if [ -z "${INTEROP_CASES:-}" ]; then
    binaries+=("$sing_box" "$xray" "$hysteria")
fi
for binary in "${binaries[@]}"; do
    if [ ! -x "$binary" ] && ! command -v "$binary" >/dev/null 2>&1; then
        echo "not found or not executable: $binary" >&2
        exit 2
    fi
done

python=${PYTHON:-}
if [ -z "$python" ]; then
    for candidate in python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
        if "$candidate" -I -c 'import ssl, sys; sys.exit(0 if ssl.HAS_TLSv1_3 else 1)' 2>/dev/null; then
            python=$candidate
            break
        fi
    done
fi
if [ -z "$python" ]; then
    echo "no python3 with TLS 1.3 (set PYTHON)" >&2
    exit 2
fi

global_pids=()
case_pids=()
passed=0
failed=0
skipped=0
failed_names=()

kill_pids() { # pids...
    local pid
    for pid in "$@"; do
        kill -TERM "$pid" 2>/dev/null
    done
    for pid in "$@"; do
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    done
}

finish() {
    local status=$?
    kill_pids ${case_pids[@]+"${case_pids[@]}"}
    kill_pids ${global_pids[@]+"${global_pids[@]}"}
    if [ -n "${hop_cleanup:-}" ]; then
        eval "$hop_cleanup"
    fi
    echo
    echo "interop: $passed passed, $failed failed, $skipped skipped"
    if [ "$failed" -ne 0 ]; then
        printf '  failed: %s\n' "${failed_names[@]}"
        echo "logs: $work"
        exit 1
    fi
    if [ "$status" -ne 0 ]; then
        echo "interop interrupted (exit $status), logs: $work" >&2
        exit "$status"
    fi
    if [ "${INTEROP_KEEP:-0}" = 1 ]; then
        echo "work directory: $work"
    else
        rm -rf "$work"
    fi
    exit 0
}
trap finish EXIT
trap 'exit 130' INT TERM

setup_error() { # message
    echo "$*" >&2
    failed=$((failed + 1))
    failed_names+=("setup: $*")
    exit 1
}

free_port() { # tcp|udp
    "$python" -I "$tool" free-port "$1"
}

wait_file() { # file, pid: waits (10 s at most) for the file to exist, prints its first line
    for _ in $(seq 1 100); do
        if [ -s "$1" ]; then
            head -1 "$1"
            return 0
        fi
        kill -0 "$2" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

# ---- targets shared by every case

mkdir -p "$work/www"
echo "interop hello" >"$work/www/hello.txt"
"$python" -I -c 'import os, sys; open(sys.argv[1], "wb").write(os.urandom(6 * 1024 * 1024))' "$work/www/big.bin"

"$python" -I "$tool" http-server "$work/www" "$work/http.port" 2>>"$work/targets.log" &
global_pids+=($!)
http_port=$(wait_file "$work/http.port" $!) || setup_error "the HTTP target did not start: $(cat "$work/targets.log")"
"$python" -I "$tool" udp-echo 0 "$work/udp.port" 2>>"$work/targets.log" &
global_pids+=($!)
udp_port=$(wait_file "$work/udp.port" $!) || setup_error "the UDP echo did not start: $(cat "$work/targets.log")"
# Port 53 (Xray sends UDP to 53 with the udp command): only where it can be bound without root.
udp53=
"$python" -I "$tool" udp-echo 53 "$work/udp53.port" 2>/dev/null &
global_pids+=($!)
if wait_file "$work/udp53.port" $! >/dev/null; then
    udp53=53
fi
"$python" -I "$tool" tls-server "$tls_dir/localhost.pem" "$tls_dir/localhost.key" "$work/dest.port" 2>>"$work/targets.log" &
global_pids+=($!)
dest_port=$(wait_file "$work/dest.port" $!) || setup_error "the TLS dest did not start: $(cat "$work/targets.log")"
echo "targets: HTTP 127.0.0.1:$http_port, UDP echo 127.0.0.1:$udp_port${udp53:+ and :53}, TLS dest 127.0.0.1:$dest_port"

uuid=$("$tauedge" generate uuid)
keys=$("$tauedge" generate reality-keypair)
reality_private=$(echo "$keys" | sed -n 's/^PrivateKey: //p')
reality_public=$(echo "$keys" | sed -n 's/^PublicKey: //p')
short_id=$(echo "$keys" | sed -n 's/^ShortId: //p')
if [ -z "$uuid" ] || [ -z "$reality_private" ] || [ -z "$reality_public" ] || [ -z "$short_id" ]; then
    setup_error "tauedge generate printed no key material"
fi

# ---- cases

case_name=
case_dir=
case_reasons=
case_skip=

wanted() { # case name
    [ -z "${INTEROP_CASES:-}" ] || echo "$1" | grep -Eq "$INTEROP_CASES"
}

begin() { # case name
    case_name=$1
    case_dir=$work/$(echo "$1" | tr -cs 'A-Za-z0-9.-' '_' | sed 's/_$//')
    mkdir -p "$case_dir"
    case_reasons=
    case_skip=
    case_pids=()
    echo "==== $case_name"
}

fail_kind() { # kind of check (tcp, udp, ...), reason
    local kind=$1
    shift
    echo "  check failed ($kind): $*"
    case_reasons="${case_reasons:+$case_reasons; }$*"
}

fail() { # reason: a failure of any other kind
    fail_kind other "$@"
}

skip() { # reason
    case_skip=$*
}

end() {
    kill_pids ${case_pids[@]+"${case_pids[@]}"}
    case_pids=()
    if [ -n "$case_skip" ]; then
        echo "SKIP  $case_name: $case_skip"
        skipped=$((skipped + 1))
    elif [ -z "$case_reasons" ]; then
        echo "PASS  $case_name"
        passed=$((passed + 1))
    else
        echo "FAIL  $case_name: $case_reasons"
        failed=$((failed + 1))
        failed_names+=("$case_name")
        local file
        for file in "$case_dir"/*; do
            echo "---- $file"
            tail -n 80 "$file"
        done
    fi
}

spawn() { # name, command...: runs the command in the background, its output in $case_dir/<name>.log
    local name=$1
    shift
    "$@" >"$case_dir/$name.log" 2>&1 &
    spawned_pid=$!
    case_pids+=("$spawned_pid")
}

wait_tcp() { # port, pid: until something accepts on 127.0.0.1:port (10 s at most)
    for _ in $(seq 1 100); do
        if "$python" -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' "$1" \
            2>/dev/null; then
            return 0
        fi
        kill -0 "$2" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

wait_log() { # file, extended regex, pid: until the file has a matching line (10 s at most)
    for _ in $(seq 1 100); do
        grep -Eq "$2" "$1" 2>/dev/null && return 0
        kill -0 "$3" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

tauedge_port() { # log, inbound tag, pid: the port the inbound listens on, from the log (10 s at most)
    local port=
    for _ in $(seq 1 100); do
        port=$(sed -n "s/.*$2: [a-z0-9]* inbound listening on 127\.0\.0\.1:\([0-9]*\).*/\1/p" "$1" | tail -1)
        if [ -n "$port" ] || ! kill -0 "$3" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    echo "$port"
}

run_tauedge() { # name, config file: `tauedge run`; sets $spawned_pid
    if ! "$tauedge" check -c "$2" >"$case_dir/$1.check.log" 2>&1; then
        fail "tauedge check rejected $1's configuration: $(tail -3 "$case_dir/$1.check.log" | tr '\n' ' ')"
        return 1
    fi
    spawn "$1" "$tauedge" run -c "$2"
}

tauedge_server() { # name, inbound TOML, inbound tag: starts a tauedge server; sets $server_port
    local config=$case_dir/$1.toml
    {
        printf '[node]\nid = "interop-%s"\nroles = ["server"]\n\n[log]\nlevel = "debug"\n\n' "$1"
        printf '%s\n' "$2"
        printf '\n[[outbound]]\ntag = "direct"\ntype = "direct"\n'
    } >"$config"
    server_port=
    run_tauedge "$1" "$config" || return 1
    server_port=$(tauedge_port "$case_dir/$1.log" "$3" "$spawned_pid")
    if [ -z "$server_port" ]; then
        fail "the tauedge server did not come up"
        return 1
    fi
}

tauedge_client() { # name, outbound TOML: starts a tauedge client with a mixed inbound; sets $socks_port
    local config=$case_dir/$1.toml
    {
        printf '[node]\nid = "interop-%s"\nroles = ["client"]\n\n[log]\nlevel = "debug"\n\n' "$1"
        printf '[[inbound]]\ntag = "mixed-in"\ntype = "mixed"\nlisten = "127.0.0.1:0"\n\n'
        printf '%s\n' "$2"
    } >"$config"
    socks_port=
    run_tauedge "$1" "$config" || return 1
    socks_port=$(tauedge_port "$case_dir/$1.log" mixed-in "$spawned_pid")
    if [ -z "$socks_port" ]; then
        fail "the tauedge client did not come up"
        return 1
    fi
}

sing_box_run() { # name, JSON: sing-box with this configuration; sets $spawned_pid
    local config=$case_dir/$1.json
    printf '%s\n' "$2" >"$config"
    if ! "$sing_box" check -c "$config" >"$case_dir/$1.check.log" 2>&1; then
        fail "sing-box check rejected $1's configuration: $(tail -3 "$case_dir/$1.check.log" | tr '\n' ' ')"
        return 1
    fi
    spawn "$1" "$sing_box" run -c "$config"
}

sing_box_client() { # name, outbound JSON: sing-box with a mixed inbound; sets $socks_port
    socks_port=$(free_port tcp)
    sing_box_run "$1" "{
  \"log\": { \"level\": \"debug\", \"timestamp\": true },
  \"inbounds\": [ { \"type\": \"mixed\", \"tag\": \"mixed-in\", \"listen\": \"127.0.0.1\", \"listen_port\": $socks_port } ],
  \"outbounds\": [ $2 ]
}" || return 1
    wait_tcp "$socks_port" "$spawned_pid" || {
        fail "the sing-box client did not come up"
        return 1
    }
}

sing_box_server() { # name, inbound JSON (listen_port $server_port), wait mode tcp|udp: sing-box with direct out
    sing_box_run "$1" "{
  \"log\": { \"level\": \"debug\", \"timestamp\": true },
  \"inbounds\": [ $2 ],
  \"outbounds\": [ { \"type\": \"direct\", \"tag\": \"direct\" } ]
}" || return 1
    if [ "$3" = tcp ]; then
        wait_tcp "$server_port" "$spawned_pid"
    else
        wait_log "$case_dir/$1.log" 'sing-box started' "$spawned_pid"
    fi || {
        fail "the sing-box server did not come up"
        return 1
    }
}

xray_run() { # name, JSON, environment assignments...: Xray with this configuration; sets $spawned_pid
    local name=$1 config=$case_dir/$1.json
    printf '%s\n' "$2" >"$config"
    shift 2
    if ! env "$@" "$xray" run -test -c "$config" >"$case_dir/$name.check.log" 2>&1; then
        fail "xray -test rejected $name's configuration: $(tail -3 "$case_dir/$name.check.log" | tr '\n' ' ')"
        return 1
    fi
    spawn "$name" env "$@" "$xray" run -c "$config"
}

xray_client() { # name, outbound JSON, environment assignments...: Xray with a SOCKS5 inbound; sets $socks_port
    local name=$1 outbound=$2
    shift 2
    socks_port=$(free_port tcp)
    xray_run "$name" "{
  \"log\": { \"loglevel\": \"debug\" },
  \"inbounds\": [ { \"tag\": \"socks-in\", \"listen\": \"127.0.0.1\", \"port\": $socks_port, \"protocol\": \"socks\",
                  \"settings\": { \"auth\": \"noauth\", \"udp\": true, \"ip\": \"127.0.0.1\" } } ],
  \"outbounds\": [ $outbound ]
}" "$@" || return 1
    wait_tcp "$socks_port" "$spawned_pid" || {
        fail "the Xray client did not come up"
        return 1
    }
}

xray_server() { # name, inbound JSON (port $server_port): Xray with a freedom outbound
    # Freedom refuses private addresses unless a final rule allows them; the targets are on 127.0.0.1.
    xray_run "$1" "{
  \"log\": { \"loglevel\": \"debug\" },
  \"inbounds\": [ $2 ],
  \"outbounds\": [ { \"protocol\": \"freedom\", \"tag\": \"direct\",
                   \"settings\": { \"finalRules\": [ { \"action\": \"allow\", \"ip\": [ \"127.0.0.0/8\" ] } ] } } ]
}" || return 1
    wait_tcp "$server_port" "$spawned_pid" || {
        fail "the Xray server did not come up"
        return 1
    }
}

hysteria_run() { # name, mode client|server, YAML; sets $spawned_pid
    local config=$case_dir/$1.yaml
    printf '%s\n' "$3" >"$config"
    spawn "$1" env HYSTERIA_LOG_LEVEL=debug HYSTERIA_UDPHOP_DEBUG=1 "$hysteria" "$2" -c "$config" --disable-update-check
}

# ---- traffic checks through a local SOCKS5 port

check_small() { # SOCKS5 port: one short request
    local body
    body=$(curl -sS --max-time 15 --socks5-hostname "127.0.0.1:$1" "http://127.0.0.1:$http_port/hello.txt" \
        2>"$case_dir/curl.err")
    if [ "$body" != "interop hello" ]; then
        fail_kind tcp "small file: $(tr '\n' ' ' <"$case_dir/curl.err")"
        return 1
    fi
}

check_tcp() { # SOCKS5 port: a small file, then the big one, through it
    check_small "$1" || return 1
    rm -f "$case_dir/big.bin"
    if ! curl -sS --max-time 60 --socks5-hostname "127.0.0.1:$1" -o "$case_dir/big.bin" \
        "http://127.0.0.1:$http_port/big.bin" 2>"$case_dir/curl.err"; then
        fail_kind tcp "6 MB download: $(tr '\n' ' ' <"$case_dir/curl.err")"
        return 1
    fi
    if ! cmp -s "$case_dir/big.bin" "$work/www/big.bin"; then
        fail_kind tcp "the 6 MB download differs ($(wc -c <"$case_dir/big.bin") bytes)"
        return 1
    fi
    rm -f "$case_dir/big.bin" "$case_dir/curl.err"
    echo "  TCP: small file and 6 MB OK"
}

check_tcp_fails() { # SOCKS5 port: the small file must not arrive
    local body
    body=$(curl -sS --max-time 10 --socks5-hostname "127.0.0.1:$1" "http://127.0.0.1:$http_port/hello.txt" 2>/dev/null)
    if [ "$body" = "interop hello" ]; then
        fail_kind auth "TCP went through with a wrong password"
        return 1
    fi
    echo "  TCP refused as expected"
}

check_udp() { # SOCKS5 port, [target port]: datagrams to the UDP echo (a 3000-byte reply among them)
    local port=${2:-$udp_port}
    if "$python" -I "$tool" socks-udp "$1" 127.0.0.1 "$port" 3000 >"$case_dir/udp.out" 2>&1; then
        echo "  UDP to :$port OK (echo, 1000 bytes, 3000-byte reply)"
    else
        fail_kind udp "UDP to :$port: $(grep -v ': 3/3 answered' "$case_dir/udp.out" | tr '\n' ' ')"
    fi
}

log_has() { # log name, extended regex, what, kind of check
    grep -Eq "$2" "$case_dir/$1.log" || fail_kind "${4:-other}" "$1's log shows no $3"
}

# ---- settings shared by the cases

ca=$tls_dir/ca.pem
cert=$tls_dir/localhost.pem
key=$tls_dir/localhost.key
password=interop-password
obfs_password=interop-obfs
tauedge_tls="
[inbound.tls]
certificate_path = \"$cert\"
key_path = \"$key\""
tauedge_tls_out="tls = { server_name = \"localhost\", certificate_path = \"$ca\" }"
sb_tls_in="\"tls\": { \"enabled\": true, \"certificate_path\": \"$cert\", \"key_path\": \"$key\" }"
sb_tls_out="\"tls\": { \"enabled\": true, \"server_name\": \"localhost\", \"certificate_path\": \"$ca\" }"
padding_scheme='["stop=4", "0=40-40", "1=200-300", "2=300-400,c,500-600", "3=10-10,600-700"]'

# ---------------------------------------------------------------- AnyTLS

anytls_server_toml() { # padding scheme TOML array or ""
    printf '[[inbound]]\ntag = "anytls-in"\ntype = "anytls"\nlisten = "127.0.0.1:0"\n'
    printf 'users = [{ name = "interop", password = "%s" }]\n' "$password"
    [ -z "$1" ] || printf 'padding_scheme = %s\n' "$1"
    printf '%s\n' "$tauedge_tls"
}

case_anytls_sing_box_client() { # name, server padding scheme
    begin "$1"
    if tauedge_server server "$(anytls_server_toml "$2")" anytls-in \
        && sing_box_client client "{ \"type\": \"anytls\", \"tag\": \"proxy\", \"server\": \"127.0.0.1\",
            \"server_port\": $server_port, \"password\": \"$password\", $sb_tls_out }"; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
        log_has server 'anytls-in tcp .*127\.0\.0\.1' "TCP session" tcp
        log_has server 'anytls-in udp .*127\.0\.0\.1' "UDP session" udp
    fi
    end
}

case_anytls_tauedge_client() { # name, server padding scheme JSON or ""
    begin "$1"
    server_port=$(free_port tcp)
    if sing_box_server server "{ \"type\": \"anytls\", \"tag\": \"anytls-in\", \"listen\": \"127.0.0.1\",
            \"listen_port\": $server_port, \"users\": [ { \"name\": \"interop\", \"password\": \"$password\" } ],
            ${2:+\"padding_scheme\": $2,} $sb_tls_in }" tcp \
        && tauedge_client client "$(printf '[[outbound]]\ntag = "proxy"\ntype = "anytls"\nserver = "127.0.0.1:%s"\npassword = "%s"\n%s\n' \
            "$server_port" "$password" "$tauedge_tls_out")"; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
    fi
    end
}

case_anytls_wrong_password() {
    begin "$1"
    if tauedge_server server "$(anytls_server_toml "")" anytls-in \
        && sing_box_client client "{ \"type\": \"anytls\", \"tag\": \"proxy\", \"server\": \"127.0.0.1\",
            \"server_port\": $server_port, \"password\": \"not-$password\", $sb_tls_out }"; then
        check_tcp_fails "$socks_port"
        grep -q 'anytls-in: connection refused: authentication failed' "$case_dir/server.log" \
            || fail "the tauedge server logged no authentication failure"
    fi
    kill_pids ${case_pids[@]+"${case_pids[@]}"}
    case_pids=()
    server_port=$(free_port tcp)
    if sing_box_server server2 "{ \"type\": \"anytls\", \"tag\": \"anytls-in\", \"listen\": \"127.0.0.1\",
            \"listen_port\": $server_port, \"users\": [ { \"name\": \"interop\", \"password\": \"$password\" } ],
            $sb_tls_in }" tcp \
        && tauedge_client client2 "$(printf '[[outbound]]\ntag = "proxy"\ntype = "anytls"\nserver = "127.0.0.1:%s"\npassword = "not-%s"\n%s\n' \
            "$server_port" "$password" "$tauedge_tls_out")"; then
        check_tcp_fails "$socks_port"
    fi
    end
}

# ---------------------------------------------------------------- VLESS

reality_inbound_toml() { # flow
    printf '[[inbound]]\ntag = "vless-in"\ntype = "vless"\nlisten = "127.0.0.1:0"\n'
    printf 'users = [{ name = "interop", uuid = "%s", flow = "%s" }]\n\n' "$uuid" "$1"
    printf '[inbound.reality]\ndest = "127.0.0.1:%s"\nserver_names = ["localhost"]\n' "$dest_port"
    printf 'private_key = "%s"\nshort_id = ["%s"]\n' "$reality_private" "$short_id"
}

vless_tls_inbound_toml() { # optional flow
    printf '[[inbound]]\ntag = "vless-in"\ntype = "vless"\nlisten = "127.0.0.1:0"\n'
    printf 'users = [{ name = "interop", uuid = "%s", flow = "%s" }]\n%s\n' "$uuid" "${1:-}" "$tauedge_tls"
}

xray_reality_outbound() { # flow, mux JSON or ""
    echo "{ \"protocol\": \"vless\", \"tag\": \"proxy\",
    \"settings\": { \"vnext\": [ { \"address\": \"127.0.0.1\", \"port\": $server_port,
        \"users\": [ { \"id\": \"$uuid\", \"encryption\": \"none\", \"flow\": \"$1\" } ] } ] },
    \"streamSettings\": { \"network\": \"raw\", \"security\": \"reality\",
        \"realitySettings\": { \"serverName\": \"localhost\", \"fingerprint\": \"chrome\",
            \"publicKey\": \"$reality_public\", \"shortId\": \"$short_id\", \"spiderX\": \"/\" } }
    ${2:+, \"mux\": $2} }"
}

case_vless_xray_reality() { # name, flow, mux JSON or "", environment assignment or ""
    begin "$1"
    if tauedge_server server "$(reality_inbound_toml "$2")" vless-in \
        && xray_client client "$(xray_reality_outbound "$2" "$3")" ${4:+"$4"}; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
        if [ -z "$2" ] && [ -z "$3" ]; then
            if [ -n "$udp53" ]; then
                check_udp "$socks_port" 53
            else
                echo "  UDP to :53 skipped: port 53 cannot be bound here"
            fi
        fi
        log_has server 'vless-in tcp .*127\.0\.0\.1' "TCP session" tcp
        log_has server 'vless-in udp .*127\.0\.0\.1' "UDP session" udp
    fi
    end
}

case_vless_sing_box_reality() { # name, flow, packet_encoding
    begin "$1"
    if tauedge_server server "$(reality_inbound_toml "$2")" vless-in \
        && sing_box_client client "{ \"type\": \"vless\", \"tag\": \"proxy\", \"server\": \"127.0.0.1\",
            \"server_port\": $server_port, \"uuid\": \"$uuid\", \"flow\": \"$2\", \"packet_encoding\": \"$3\",
            \"tls\": { \"enabled\": true, \"server_name\": \"localhost\",
                \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" },
                \"reality\": { \"enabled\": true, \"public_key\": \"$reality_public\", \"short_id\": \"$short_id\" } } }"; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
        log_has server 'vless-in tcp .*127\.0\.0\.1' "TCP session" tcp
        log_has server 'vless-in udp .*127\.0\.0\.1' "UDP session" udp
    fi
    end
}

case_vless_reality_probe() {
    begin "$1"
    if tauedge_server server "$(reality_inbound_toml xtls-rprx-vision)" vless-in; then
        local body
        body=$(curl -sS --max-time 10 --cacert "$ca" --resolve "localhost:$server_port:127.0.0.1" \
            "https://localhost:$server_port/" 2>"$case_dir/curl.err")
        if [ "$body" = "reality-dest-ok" ]; then
            echo "  TLS client with the right SNI and no REALITY auth: the dest answered, its certificate verified"
        else
            fail "curl with SNI localhost did not reach the dest: $(tr '\n' ' ' <"$case_dir/curl.err")"
        fi
        local sni subject
        for sni in wrong.example localhost; do
            subject=$(openssl s_client -connect "127.0.0.1:$server_port" -servername "$sni" -CAfile "$ca" \
                </dev/null 2>/dev/null | sed -n 's/^ *0 s:\(.*\)/\1/p; s/^subject=\(.*\)/\1/p' | head -1)
            case $subject in
                *localhost*) echo "  openssl s_client, SNI $sni: the dest's certificate ($subject)" ;;
                *) fail "openssl s_client with SNI $sni got '$subject', not the dest's certificate" ;;
            esac
        done
    fi
    end
}

check_vision_tls() { # SOCKS5 port: the inner TLS 1.3 exchange exercises Vision's direction changes
    local body
    body=$(curl -sS --max-time 15 --noproxy "" --socks5-hostname "127.0.0.1:$1" --cacert "$ca" \
        "https://127.0.0.1:$dest_port/" 2>"$case_dir/vision.err")
    if [ "$body" != "reality-dest-ok" ]; then
        fail_kind tcp "Vision inner TLS: $(tr '\n' ' ' <"$case_dir/vision.err")"
        return 1
    fi
    echo "  inner TLS 1.3 verified and answered"
}

case_reality_client() {
    local flow=$2 peer=$3 config
    begin "$1"
    server_port=$(free_port tcp)
    if [ "$peer" = xray ]; then
        xray_server server "{ \"tag\":\"vless-in\", \"listen\":\"127.0.0.1\", \"port\":$server_port, \"protocol\":\"vless\",
          \"settings\":{\"clients\":[{\"id\":\"$uuid\",\"flow\":\"$flow\"}],\"decryption\":\"none\"},
          \"streamSettings\":{\"network\":\"raw\",\"security\":\"reality\",
          \"realitySettings\":{\"target\":\"127.0.0.1:$dest_port\",\"serverNames\":[\"localhost\"],
          \"privateKey\":\"$reality_private\",\"shortIds\":[\"$short_id\"]}}}" || { end; return; }
    else
        sing_box_server server "{ \"type\":\"vless\", \"listen\":\"127.0.0.1\", \"listen_port\":$server_port,
          \"users\":[{\"uuid\":\"$uuid\",\"flow\":\"$flow\"}], \"tls\":{\"enabled\":true, \"server_name\":\"localhost\",
          \"reality\":{\"enabled\":true,\"handshake\":{\"server\":\"127.0.0.1\",\"server_port\":$dest_port},
          \"private_key\":\"$reality_private\",\"short_id\":[\"$short_id\"]}}}" tcp || { end; return; }
    fi
    config=$(printf '[[outbound]]\ntag="proxy"\ntype="vless"\nserver="127.0.0.1:%s"\nuuid="%s"\nflow="%s"\n[outbound.tls]\nenabled=true\nserver_name="localhost"\n[outbound.tls.reality]\nenabled=true\npublic_key="%s"\nshort_id="%s"\n' \
        "$server_port" "$uuid" "$flow" "$reality_public" "$short_id")
    if tauedge_client client "$config"; then
        check_tcp "$socks_port"
        if [ -n "$flow" ]; then check_vision_tls "$socks_port"; fi
        check_udp "$socks_port"
    fi
    local wrong
    wrong=$("$tauedge" generate reality-keypair | sed -n 's/^PublicKey: //p')
    if tauedge_client wrong-key "${config/$reality_public/$wrong}"; then
        check_tcp_fails "$socks_port"
    fi
    end
}

case_vless_tauedge_client_xray() {
    local flow=${2:-}
    begin "$1"
    server_port=$(free_port tcp)
    if xray_server server "{ \"tag\": \"vless-in\", \"listen\": \"127.0.0.1\", \"port\": $server_port, \"protocol\": \"vless\",
            \"settings\": { \"clients\": [ { \"id\": \"$uuid\", \"flow\": \"$flow\" } ], \"decryption\": \"none\" },
            \"streamSettings\": { \"network\": \"raw\", \"security\": \"tls\",
                \"tlsSettings\": { \"certificates\": [ { \"certificateFile\": \"$cert\", \"keyFile\": \"$key\" } ] } } }"; then
        local encoding
        for encoding in xudp none; do
            if tauedge_client "client-$encoding" "$(printf '[[outbound]]\ntag = "proxy"\ntype = "vless"\nserver = "127.0.0.1:%s"\nuuid = "%s"\nflow = "%s"\npacket_encoding = "%s"\ntls = { enabled = true, server_name = "localhost", certificate_path = "%s" }\n' \
                "$server_port" "$uuid" "$flow" "$encoding" "$ca")"; then
                echo "  packet_encoding = $encoding"
                check_tcp "$socks_port"
                if [ -n "$flow" ]; then
                    check_vision_tls "$socks_port"
                fi
                check_udp "$socks_port"
            fi
        done
    fi
    end
}

case_vless_tauedge_client_sing_box() {
    begin "$1"
    server_port=$(free_port tcp)
    if sing_box_server server "{ \"type\": \"vless\", \"tag\": \"vless-in\", \"listen\": \"127.0.0.1\",
            \"listen_port\": $server_port, \"users\": [ { \"name\": \"interop\", \"uuid\": \"$uuid\" } ], $sb_tls_in }" tcp; then
        local encoding
        for encoding in xudp none; do
            if tauedge_client "client-$encoding" "$(printf '[[outbound]]\ntag = "proxy"\ntype = "vless"\nserver = "127.0.0.1:%s"\nuuid = "%s"\npacket_encoding = "%s"\ntls = { enabled = true, server_name = "localhost", certificate_path = "%s" }\n' \
                "$server_port" "$uuid" "$encoding" "$ca")"; then
                echo "  packet_encoding = $encoding"
                check_tcp "$socks_port"
                check_udp "$socks_port"
            fi
        done
    fi
    end
}

case_vless_xray_tls_client() {
    local flow=${2:-}
    begin "$1"
    if tauedge_server server "$(vless_tls_inbound_toml "$flow")" vless-in \
        && xray_client client "{ \"protocol\": \"vless\", \"tag\": \"proxy\",
            \"settings\": { \"vnext\": [ { \"address\": \"127.0.0.1\", \"port\": $server_port,
                \"users\": [ { \"id\": \"$uuid\", \"encryption\": \"none\", \"flow\": \"$flow\" } ] } ] },
            \"streamSettings\": { \"network\": \"raw\", \"security\": \"tls\",
                \"tlsSettings\": { \"serverName\": \"localhost\",
                    \"certificates\": [ { \"usage\": \"verify\", \"certificateFile\": \"$ca\" } ] } } }"; then
        check_tcp "$socks_port"
        if [ -n "$flow" ]; then
            check_vision_tls "$socks_port"
        fi
        check_udp "$socks_port"
    fi
    end
}

case_vless_sing_box_tls_client() {
    begin "$1"
    if tauedge_server server "$(vless_tls_inbound_toml)" vless-in \
        && sing_box_client client "{ \"type\": \"vless\", \"tag\": \"proxy\", \"server\": \"127.0.0.1\",
            \"server_port\": $server_port, \"uuid\": \"$uuid\", $sb_tls_out }"; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
    fi
    end
}

# ---------------------------------------------------------------- Hysteria 2

hy2_server_toml() { # salamander yes|no, bandwidth Mbps or ""
    printf '[[inbound]]\ntag = "hy2-in"\ntype = "hysteria2"\nlisten = "127.0.0.1:0/udp"\n'
    printf 'users = [{ name = "interop", password = "%s" }]\n' "$password"
    [ "$1" = no ] || printf 'obfs = { type = "salamander", password = "%s" }\n' "$obfs_password"
    [ -z "$2" ] || printf 'up_mbps = %s\ndown_mbps = %s\n' "$2" "$2"
    printf '%s\n' "$tauedge_tls"
}

hy2_client_toml() { # server port, auth, salamander yes|no, bandwidth or "", extra lines
    printf '[[outbound]]\ntag = "proxy"\ntype = "hysteria2"\nserver = "127.0.0.1:%s"\npassword = "%s"\n' "$1" "$2"
    [ "$3" = no ] || printf 'obfs = { type = "salamander", password = "%s" }\n' "$obfs_password"
    [ -z "$4" ] || printf 'up_mbps = %s\ndown_mbps = %s\n' "$4" "$4"
    [ -z "${5:-}" ] || printf '%s\n' "$5"
    printf '%s\n' "$tauedge_tls_out"
}

hysteria_client_yaml() { # server address, auth, salamander yes|no, bandwidth or "", SOCKS5 port
    echo "server: $1
auth: \"$2\"
tls:
  sni: localhost
  ca: $ca
socks5:
  listen: 127.0.0.1:$5"
    [ "$3" = no ] || printf 'obfs:\n  type: salamander\n  salamander:\n    password: %s\n' "$obfs_password"
    [ -z "$4" ] || printf 'bandwidth:\n  up: %s mbps\n  down: %s mbps\n' "$4" "$4"
}

case_hy2_hysteria_client() { # name, auth (password or user:password), salamander yes|no, bandwidth or "", more YAML
    begin "$1"
    if tauedge_server server "$(hy2_server_toml "$3" "$4")" hy2-in; then
        socks_port=$(free_port tcp)
        hysteria_run client client "$(hysteria_client_yaml "127.0.0.1:$server_port" "$2" "$3" "$4" "$socks_port")
${5:-}"
        if wait_tcp "$socks_port" "$spawned_pid" && wait_log "$case_dir/client.log" 'connected to server' "$spawned_pid"; then
            check_tcp "$socks_port"
            check_udp "$socks_port"
            log_has server 'hy2-in tcp .*127\.0\.0\.1' "TCP session" tcp
            log_has server 'hy2-in udp .*127\.0\.0\.1' "UDP session" udp
        else
            fail "the hysteria client did not connect"
        fi
    fi
    end
}

case_hy2_tauedge_client_hysteria() { # name, auth mode password|userpass, salamander yes|no, bandwidth or ""
    begin "$1"
    server_port=$(free_port udp)
    local auth client_auth
    if [ "$2" = userpass ]; then
        auth="auth:
  type: userpass
  userpass:
    interop: $password"
        client_auth="interop:$password"
    else
        auth="auth:
  type: password
  password: $password"
        client_auth=$password
    fi
    hysteria_run server server "listen: 127.0.0.1:$server_port
tls:
  cert: $cert
  key: $key
$auth
$([ "$3" = no ] || printf 'obfs:\n  type: salamander\n  salamander:\n    password: %s\n' "$obfs_password")
$([ -z "$4" ] || printf 'bandwidth:\n  up: %s mbps\n  down: %s mbps\n' "$4" "$4")"
    if wait_log "$case_dir/server.log" 'server up and running' "$spawned_pid"; then
        if tauedge_client client "$(hy2_client_toml "$server_port" "$client_auth" "$3" "$4")"; then
            check_tcp "$socks_port"
            check_udp "$socks_port"
        fi
    else
        fail "the hysteria server did not come up"
    fi
    end
}

case_hy2_wrong_password() {
    begin "$1"
    # The official client gets the server's answer to a failed authentication: 404, as for any other request.
    if tauedge_server server "$(hy2_server_toml no "")" hy2-in; then
        socks_port=$(free_port tcp)
        hysteria_run client client "$(hysteria_client_yaml "127.0.0.1:$server_port" "not-$password" no "" "$socks_port")"
        if wait_log "$case_dir/client.log" 'status code: 404' "$spawned_pid"; then
            echo "  the hysteria client was refused with 404"
        else
            fail_kind auth "the hysteria client did not report a 404 from the tauedge server"
        fi
    fi
    kill_pids ${case_pids[@]+"${case_pids[@]}"}
    case_pids=()
    server_port=$(free_port udp)
    hysteria_run server2 server "listen: 127.0.0.1:$server_port
tls:
  cert: $cert
  key: $key
auth:
  type: password
  password: $password"
    if wait_log "$case_dir/server2.log" 'server up and running' "$spawned_pid"; then
        if tauedge_client client2 "$(hy2_client_toml "$server_port" "not-$password" no "")"; then
            check_tcp_fails "$socks_port"
        fi
    else
        fail "the hysteria server did not come up"
    fi
    end
}

case_hy2_idle_tauedge_client() {
    begin "$1"
    # PACE 1.1.0 uses QUIC PING for keep-alive. The former empty DATAGRAM made the official server
    # close the connection with H3_DATAGRAM_ERROR (TabNahida/PACE#54, item 6).
    server_port=$(free_port udp)
    hysteria_run server server "listen: 127.0.0.1:$server_port
tls:
  cert: $cert
  key: $key
auth:
  type: password
  password: $password"
    if wait_log "$case_dir/server.log" 'server up and running' "$spawned_pid"; then
        if tauedge_client client "$(hy2_client_toml "$server_port" "$password" no "")"; then
            check_tcp "$socks_port"
            sleep 25
            check_tcp "$socks_port"
            local connected disconnected
            connected=$(grep -c 'client connected' "$case_dir/server.log")
            disconnected=$(grep -c 'client disconnected' "$case_dir/server.log")
            if [ "$connected" != 1 ] || [ "$disconnected" != 0 ]; then
                fail_kind keepalive "over 25 s idle the server saw $connected connection(s), $disconnected closed: $(
                    sed -n 's/.*client disconnected.*"error": "\([^"]*\)".*/\1/p' "$case_dir/server.log" | head -1)"
            else
                echo "  one connection kept over 25 s idle"
            fi
        fi
    else
        fail "the hysteria server did not come up"
    fi
    end
}

case_hy2_sing_box_client() {
    begin "$1"
    if tauedge_server server "$(hy2_server_toml yes 100)" hy2-in \
        && sing_box_client client "{ \"type\": \"hysteria2\", \"tag\": \"proxy\", \"server\": \"127.0.0.1\",
            \"server_port\": $server_port, \"password\": \"$password\", \"up_mbps\": 100, \"down_mbps\": 100,
            \"obfs\": { \"type\": \"salamander\", \"password\": \"$obfs_password\" }, $sb_tls_out }"; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
    fi
    end
}

case_hy2_tauedge_client_sing_box() {
    begin "$1"
    server_port=$(free_port udp)
    if sing_box_server server "{ \"type\": \"hysteria2\", \"tag\": \"hy2-in\", \"listen\": \"127.0.0.1\",
            \"listen_port\": $server_port, \"users\": [ { \"name\": \"interop\", \"password\": \"$password\" } ],
            \"up_mbps\": 100, \"down_mbps\": 100,
            \"obfs\": { \"type\": \"salamander\", \"password\": \"$obfs_password\" }, $sb_tls_in }" udp \
        && tauedge_client client "$(hy2_client_toml "$server_port" "$password" yes 100)"; then
        check_tcp "$socks_port"
        check_udp "$socks_port"
    fi
    end
}

case_hy2_masquerade() {
    begin "$1"
    local use_go=0
    if ! curl --version 2>/dev/null | grep -q HTTP3; then
        if [ -z "${H3CHECK:-}" ] && ! command -v "$h3check" >/dev/null 2>&1; then
            skip "curl has no HTTP/3 and scripts/h3check is not installed"
            end
            return
        fi
        use_go=1
    fi
    if tauedge_server server "$(hy2_server_toml no "")" hy2-in; then
        if [ "$use_go" = 1 ]; then
            "$h3check" "$ca" "$server_port" || fail "HTTP/3 loopback check failed"
        else
            local status
            status=$(curl -sS --http3-only --max-time 10 --cacert "$ca" -o /dev/null -w '%{http_code}' \
                --resolve "localhost:$server_port:127.0.0.1" "https://localhost:$server_port/" 2>"$case_dir/curl.err")
            [ "$status" = 404 ] || fail "HTTP/3 GET answered '$status': $(tr '\n' ' ' <"$case_dir/curl.err")"
        fi
    fi
    end
}

# Port hopping. "loopback": the hop range is the server's port alone, so every hop is a new client socket (a new
# source port, which is what the server sees behind DNAT too) without firewall rules. "dnat": a range of 11 ports
# redirected to the server with iptables (Linux, sudo). Each case checks that the connection survived the hops (one
# connection, streams from several source ports on the server) and that streams still work after them.
hop_cleanup=
hop_first=47000
hop_last=47010

hop_redirect() { # server port: redirect the hop range on 127.0.0.1 to it
    sudo iptables -t nat -A OUTPUT -o lo -p udp -d 127.0.0.1 --dport "$hop_first:$hop_last" \
        -j REDIRECT --to-ports "$1"
    hop_cleanup="sudo iptables -t nat -D OUTPUT -o lo -p udp -d 127.0.0.1 --dport $hop_first:$hop_last -j REDIRECT --to-ports $1"
}

hop_unredirect() {
    if [ -n "$hop_cleanup" ]; then
        eval "$hop_cleanup"
        hop_cleanup=
    fi
}

hop_usable() { # mode: skips the case when the mode cannot run here
    if [ "$1" = dnat ] && { [ "$(uname -s)" != Linux ] || ! command -v iptables >/dev/null 2>&1; }; then
        skip "needs Linux and iptables"
        return 1
    fi
}

udp_ports_of() { # pid: the local UDP ports the process has open, one per line
    # lsof's NAME column: "*:port", "127.0.0.1:port", or "local->remote" for a connected socket.
    lsof -nP -a -p "$1" -iUDP 2>/dev/null | sed -n 's/.* UDP \([^ ]*\).*/\1/p' | sed -e 's/->.*//' -e 's/.*://' | sort -u
}

case_hy2_hop_tauedge_client() { # name, server tauedge|hysteria|sing-box, mode loopback|dnat|delayed
    begin "$1"
    if ! hop_usable "$3"; then
        end
        return
    fi
    server_port=$(free_port udp)
    if [ "$2" = tauedge ]; then
        if ! tauedge_server server "$(hy2_server_toml no "")" hy2-in; then
            end
            return
        fi
    elif [ "$2" = hysteria ]; then
        hysteria_run server server "listen: 127.0.0.1:$server_port
tls:
  cert: $cert
  key: $key
auth:
  type: password
  password: $password"
        if ! wait_log "$case_dir/server.log" 'server up and running' "$spawned_pid"; then
            fail "the hysteria server did not come up"
            end
            return
        fi
    elif ! sing_box_server server "{ \"type\": \"hysteria2\", \"tag\": \"hy2-in\", \"listen\": \"127.0.0.1\",
            \"listen_port\": $server_port, \"users\": [ { \"name\": \"interop\", \"password\": \"$password\" } ],
            $sb_tls_in }" udp; then
        end
        return
    fi
    if [ "$3" = delayed ]; then
        spawn relay "$python" -I "$tool" delayed-hops "$server_port" "$case_dir/relay.port"
        local relay_port relay_pid=$spawned_pid
        if ! relay_port=$(wait_file "$case_dir/relay.port" "$spawned_pid"); then
            fail "the delayed UDP relay did not start"
        elif tauedge_client client "$(hy2_client_toml "$relay_port" "$password" no "" "server_ports = [\"$relay_port\"]
hop_interval = \"100ms\"")"; then
            # Keep the original curl deadlines. Each request opens a fresh stream on the same connection.
            local request
            for request in 1 2 3 4 5 6; do
                check_small "$socks_port" || break
                sleep 0.15
            done
            if ! kill -0 "$relay_pid" 2>/dev/null; then
                fail_kind hop "the delayed UDP relay exited during the test"
            elif ! grep -q '^route 3 ' "$case_dir/relay.log"; then
                fail_kind hop "fewer than two socket changes through the delayed relay"
            fi
            if grep -q '^new handshake' "$case_dir/relay.log"; then
                fail_kind hop "the client reconnected during the delayed hops"
            fi
        fi
        end
        return
    fi
    local ports=$server_port first=$server_port
    if [ "$3" = dnat ]; then
        hop_redirect "$server_port"
        ports=$hop_first:$hop_last
        first=$hop_first
    fi
    if tauedge_client client "$(hy2_client_toml "$first" "$password" no "" "server_ports = [\"$ports\"]
hop_interval = \"1s\"")"; then
        # Previous paths can linger for a hop interval. After five intervals the initial socket must be gone.
        local client_pid=$spawned_pid before after
        check_tcp "$socks_port"
        before=$(udp_ports_of "$client_pid")
        sleep 5
        after=$(udp_ports_of "$client_pid")
        check_tcp "$socks_port"
        if [ -z "$before" ] || [ -z "$after" ]; then
            fail "lsof shows no UDP socket of the tauedge client"
        elif echo "$after" | grep -qx "$(echo "$before" | head -1)"; then
            fail_kind hop "the client is still on its first socket (UDP ports $(echo $before) -> $(echo $after)): no hop completed"
        else
            echo "  client UDP ports $(echo $before) -> $(echo $after): the connection hopped"
        fi
    fi
    hop_unredirect
    end
}

case_hy2_hop_sing_box_client() { # name, mode dnat (sing-box hops between server ports only: no loopback mode)
    begin "$1"
    if ! hop_usable "$2"; then
        end
        return
    fi
    if tauedge_server server "$(hy2_server_toml no "")" hy2-in; then
        hop_redirect "$server_port"
        if sing_box_client client "{ \"type\": \"hysteria2\", \"tag\": \"proxy\", \"server\": \"127.0.0.1\",
            \"server_ports\": [ \"$hop_first:$hop_last\" ], \"hop_interval\": \"5s\",
            \"password\": \"$password\", $sb_tls_out }"; then
            check_tcp "$socks_port"
            sleep 6
            check_tcp "$socks_port"
            local ended
            ended=$(grep -c 'hy2-in: connection ended' "$case_dir/server.log")
            if [ "$ended" != 0 ]; then
                fail_kind hop "the tauedge server ended $ended connection(s) during the hops"
            else
                echo "  one connection across the client's hops"
            fi
        fi
        hop_unredirect
    fi
    end
}

case_hy2_hop_hysteria_client() { # name, mode loopback|dnat
    begin "$1"
    if ! hop_usable "$2"; then
        end
        return
    fi
    if tauedge_server server "$(hy2_server_toml no "")" hy2-in; then
        local target=127.0.0.1:$server_port-$server_port
        if [ "$2" = dnat ]; then
            hop_redirect "$server_port"
            target=127.0.0.1:$hop_first-$hop_last
        fi
        socks_port=$(free_port tcp)
        # The official client hops at most every 5 s.
        hysteria_run client client "$(hysteria_client_yaml "$target" "$password" no "" "$socks_port")
transport:
  udp:
    hopInterval: 5s"
        if wait_tcp "$socks_port" "$spawned_pid" && wait_log "$case_dir/client.log" 'connected to server' "$spawned_pid"; then
            check_tcp "$socks_port"
            sleep 6
            check_tcp "$socks_port"
            local connected ended hops
            connected=$(grep -c 'connected to server' "$case_dir/client.log")
            ended=$(grep -c 'hy2-in: connection ended' "$case_dir/server.log")
            hops=$(grep -c 'Hop after' "$case_dir/client.log")
            if [ "$connected" != 1 ] || [ "$ended" != 0 ]; then
                fail_kind hop "the client connected $connected time(s), the server ended $ended connection(s)"
            elif [ "$hops" -lt 1 ]; then
                fail_kind hop "the hysteria client did not hop"
            else
                echo "  one connection across $hops hop(s) of the client"
            fi
        else
            fail "the hysteria client did not connect"
        fi
        hop_unredirect
    fi
    end
}

# ---------------------------------------------------------------- run

run() { # case name, function, arguments...: the function gets the name first
    local name=$1 function=$2
    shift 2
    wanted "$name" || return 0
    "$function" "$name" "$@"
}

run "anytls: sing-box client -> tauedge server" case_anytls_sing_box_client ""
run "anytls: sing-box client -> tauedge server (custom padding scheme)" case_anytls_sing_box_client "$padding_scheme"
run "anytls: tauedge client -> sing-box server" case_anytls_tauedge_client ""
run "anytls: tauedge client -> sing-box server (custom padding scheme)" case_anytls_tauedge_client "$padding_scheme"
run "anytls: wrong password, both directions" case_anytls_wrong_password

run "vless: Xray client (REALITY, chrome, vision) -> tauedge server" case_vless_xray_reality xtls-rprx-vision "" ""
run "vless: Xray client (REALITY, chrome, no flow) -> tauedge server" case_vless_xray_reality "" "" ""
run "vless: Xray client (REALITY, no flow, cone disabled: udp command) -> tauedge server" case_vless_xray_reality \
    "" "" XRAY_CONE_DISABLED=true
run "vless: Xray client (REALITY, mux, xudp) -> tauedge server" case_vless_xray_reality "" \
    '{ "enabled": true, "concurrency": 8, "xudpConcurrency": 8, "xudpProxyUDP443": "reject" }' ""
run "vless: sing-box client (REALITY, utls chrome, vision, xudp) -> tauedge server" case_vless_sing_box_reality \
    xtls-rprx-vision xudp
run "vless: sing-box client (REALITY, utls chrome, vision, no packet encoding) -> tauedge server" \
    case_vless_sing_box_reality xtls-rprx-vision ""
run "vless: REALITY probes (no REALITY auth, wrong SNI) reach the dest" case_vless_reality_probe
run "vless: REALITY client -> Xray server (Vision)" case_reality_client xtls-rprx-vision xray
run "vless: REALITY client -> Xray server (no flow)" case_reality_client "" xray
run "vless: REALITY client -> sing-box server (Vision)" case_reality_client xtls-rprx-vision sing-box
run "vless: tauedge client -> Xray server (TLS, xudp and none)" case_vless_tauedge_client_xray
run "vless: tauedge client -> sing-box server (TLS, xudp and none)" case_vless_tauedge_client_sing_box
run "vless: Xray client (TLS, no flow) -> tauedge server" case_vless_xray_tls_client
run "vless: Xray client (TLS, vision) -> tauedge server" case_vless_xray_tls_client xtls-rprx-vision
run "vless: tauedge client -> Xray server (TLS, vision, xudp and none)" case_vless_tauedge_client_xray xtls-rprx-vision
run "vless: sing-box client (TLS, no flow) -> tauedge server" case_vless_sing_box_tls_client

run "hysteria2: hysteria client -> tauedge server (password, salamander, brutal 100 Mbps)" case_hy2_hysteria_client \
    "$password" yes 100
run "hysteria2: hysteria client -> tauedge server (user:password, BBR)" case_hy2_hysteria_client \
    "interop:$password" no ""
run "hysteria2: tauedge client -> hysteria server (password, salamander, brutal 100 Mbps)" \
    case_hy2_tauedge_client_hysteria password yes 100
run "hysteria2: tauedge client -> hysteria server (userpass, BBR)" case_hy2_tauedge_client_hysteria userpass no ""
run "hysteria2: hysteria client without the Chrome parrot (no max_datagram_frame_size) -> tauedge server" \
    case_hy2_hysteria_client "$password" no "" "quic:
  disableChromeParrot: true"
run "hysteria2: wrong password, both directions" case_hy2_wrong_password
run "hysteria2: tauedge client idle 25 s on the hysteria server (keep-alive)" case_hy2_idle_tauedge_client
run "hysteria2: sing-box client -> tauedge server (salamander, 100 Mbps)" case_hy2_sing_box_client
run "hysteria2: tauedge client -> sing-box server (salamander, 100 Mbps)" case_hy2_tauedge_client_sing_box
run "hysteria2: HTTP/3 request to the tauedge server gets 404 (masquerade)" case_hy2_masquerade
# Check that the client actually changed its socket against each server.
run "hysteria2: tauedge client hopping (new socket every second) -> tauedge server (control)" \
    case_hy2_hop_tauedge_client tauedge loopback
run "hysteria2: tauedge client hopping (new socket every second) -> hysteria server" case_hy2_hop_tauedge_client \
    hysteria loopback
run "hysteria2: tauedge client hopping (new socket every second) -> sing-box server" case_hy2_hop_tauedge_client \
    sing-box loopback
run "hysteria2: tauedge client hopping with delayed replies -> sing-box server" case_hy2_hop_tauedge_client \
    sing-box delayed
run "hysteria2: hysteria client hopping (new socket every 5 s) -> tauedge server" case_hy2_hop_hysteria_client loopback
if [ "${INTEROP_PORT_HOPPING:-0}" = 1 ]; then
    run "hysteria2: tauedge client hopping over a DNAT'ed port range -> tauedge server (control)" \
        case_hy2_hop_tauedge_client tauedge dnat
    run "hysteria2: tauedge client hopping over a DNAT'ed port range -> hysteria server" case_hy2_hop_tauedge_client \
        hysteria dnat
    run "hysteria2: hysteria client hopping over a DNAT'ed port range -> tauedge server" case_hy2_hop_hysteria_client dnat
    run "hysteria2: sing-box client hopping over a DNAT'ed port range -> tauedge server" case_hy2_hop_sing_box_client dnat
fi
exit
