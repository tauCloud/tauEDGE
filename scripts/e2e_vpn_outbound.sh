#!/usr/bin/env bash
# Run in private mount and network namespaces. Only the two tunnel links
# can reach the echo services. No keys, routes or interfaces persist.
set -euo pipefail
binary=$(realpath "$1")
if [[ "${2:-}" != isolated ]]; then
    exec unshare --net --mount --propagation private bash "$0" "$binary" isolated
fi
mount -t tmpfs -o mode=0700 tmpfs /run
scripts=$(dirname "$(realpath "$0")")
cd /run
umask 077
ip link set lo up
ip netns add peer
ip link add left type veth peer name right netns peer
ip addr add 192.0.2.1/30 dev left
ip link set left up
ip -n peer addr add 192.0.2.2/30 dev right
ip -n peer link set right up
ip -n peer link set lo up
cleanup() {
    if [[ -n ${node:-} ]]; then kill "$node" 2>/dev/null || true; wait "$node" || true; fi
    if [[ -n ${echo_pid:-} ]]; then kill "$echo_pid" 2>/dev/null || true; wait "$echo_pid" || true; fi
    ip netns del peer
}
trap cleanup EXIT

wg genkey > a.key
wg genkey > b.key
ip link add wg0 type wireguard
ip -n peer link add wg0 type wireguard
wg set wg0 private-key a.key peer "$(wg pubkey < b.key)" allowed-ips 10.77.1.2/32 endpoint 192.0.2.2:51900
ip netns exec peer wg set wg0 private-key /run/b.key listen-port 51900 peer "$(wg pubkey < a.key)" allowed-ips 10.77.1.1/32
ip addr add 10.77.1.1/30 dev wg0
ip -n peer addr add 10.77.1.2/30 dev wg0
ip link set wg0 up
ip -n peer link set wg0 up

# Independent ephemeral ESP SAs. The IKE handshake suite runs separately.
ip link add sec0 type xfrm dev left if_id 42
ip -n peer link add sec0 type xfrm dev right if_id 42
ip addr add 10.77.2.1/30 dev sec0
ip -n peer addr add 10.77.2.2/30 dev sec0
ip link set sec0 up
ip -n peer link set sec0 up
for a in 1 2; do
    b=$((3-a))
    key=0x$(openssl rand -hex 20)
    for side in 1 2; do
        args=()
        if [[ $side == 2 ]]; then args=(-n peer); fi
        dir=in
        if [[ $side == "$a" ]]; then dir=out; fi
        endpoints=(src "192.0.2.$a" dst "192.0.2.$b" proto esp spi "$((1000+a))" mode tunnel)
        ip "${args[@]}" xfrm state add "${endpoints[@]}" if_id 42 aead 'rfc4106(gcm(aes))' "$key" 128
        ip "${args[@]}" xfrm policy add src "10.77.2.$a/32" dst "10.77.2.$b/32" dir "$dir" if_id 42 tmpl "${endpoints[@]}"
    done
done

python3 -I -B "$scripts/e2e_cluster.py" --edge "$binary" --vpn

cat > node.toml <<'TOML'
[node]
id = "vpn-upstreams"
services = ["gateway"]
[[outbound]]
tag = "wg"
type = "wireguard"
bind_interface = "wg0"
[[outbound]]
tag = "esp"
type = "ipsec"
bind_interface = "sec0"
[[outbound]]
tag = "deny"
type = "block"
[route]
final = "deny"
[[route.rules]]
inbound = ["tcp1","udp1","tcp2","udp2"]
lookup = "vpn"
[[route.rules]]
table = "vpn"
ip_cidr = ["10.77.1.0/24"]
outbound = "wg"
[[route.rules]]
table = "vpn"
ip_cidr = ["10.77.2.0/24"]
outbound = "esp"
TOML
for n in 1 2; do
    for protocol in tcp udp; do
        cat >> node.toml <<TOML
[[inbound]]
tag = "$protocol$n"
type = "$protocol"
listen = "127.0.0.1:1200$n"
target = "10.77.$n.2:8080"
TOML
    done
done
sed 's/bind_interface = "wg0"/bind_interface = "left"/' node.toml > wrong.toml
if timeout 5 "$binary" run -c wrong.toml >wrong.log 2>&1; then exit 1; fi
grep -q 'requires an active wireguard link' wrong.log || { cat wrong.log; exit 1; }

ip netns exec peer python3 -I -u - <<'PY' &
import selectors, socket, pathlib
poll = selectors.DefaultSelector()
for n in (1, 2):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        s = socket.socket(type=kind)
        s.bind((f'10.77.{n}.2', 8080))
        if kind == socket.SOCK_STREAM:
            s.listen()
        poll.register(s, selectors.EVENT_READ, bytes([n]))
pathlib.Path('/run/echo.ready').touch()
while True:
    for key, _ in poll.select():
        s = key.fileobj
        if s.type == socket.SOCK_STREAM:
            with s.accept()[0] as c:
                c.settimeout(5)
                data = c.recv(20)
                if data:
                    c.sendall(key.data + data)
        else:
            data, addr = s.recvfrom(20)
            s.sendto(key.data + data, addr)
PY
echo_pid=$!
"$binary" run -c node.toml &
node=$!
python3 -I - <<'PY'
import socket, pathlib, time, subprocess
for _ in range(100):
    if pathlib.Path('echo.ready').exists():
        try:
            with socket.create_connection(('127.0.0.1',12001), timeout=1):
                break
        except ConnectionRefusedError:
            pass
    time.sleep(.05)
for n in (1, 2):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(type=kind) as c:
            c.settimeout(5)
            c.connect(('127.0.0.1', 12000+n))
            c.sendall(b"ok")
            if c.recv(3, socket.MSG_WAITALL) != bytes([n])+b'ok':
                raise RuntimeError("wrong upstream")
# After loss of the VPN, a direct route to the same service must not be used.
for n, link in [(1, "wg0"), (2, "sec0")]:
    subprocess.run(['ip','link','del',link], check=True)
    subprocess.run(['ip','route','add',f'10.77.{n}.2/32','via','192.0.2.2'], check=True)
    with socket.create_connection(('127.0.0.1',12000+n),timeout=3) as c:
        try:
            c.sendall(b"no")
            if c.recv(3):
                raise RuntimeError("VPN fallback to direct")
        except ConnectionResetError:
            pass
print("PASS kernel WireGuard and IPsec upstream TCP/UDP, link type and link removal")
PY
kill -TERM "$node"
wait "$node"
node=
