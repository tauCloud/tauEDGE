#!/usr/bin/env bash
# Run only on a disposable Linux runner. Isolate sockets, XFRM policy and daemon files.
set -euo pipefail
if [[ $# != 1 || $EUID != 0 ]]; then
    echo "usage: sudo bash scripts/e2e_strongswan.sh /path/to/tauedge" >&2
    exit 2
fi
if [[ -z "${TAUEDGE_SWAN_NS:-}" ]]; then
    export TAUEDGE_SWAN_NS=$(readlink /proc/self/ns/net)
    exec unshare --mount --net --pid --fork --mount-proc --kill-child bash "$0" "$(realpath "$1")"
fi
[[ $$ == 1 && $(readlink /proc/self/ns/net) != "$TAUEDGE_SWAN_NS" ]]
mount -t tmpfs tmpfs /run
# Ubuntu confines swanctl to its normal configuration directory. Bind a
# private tree there inside our mount namespace without changing host files.
mkdir -m 700 /run/swanctl
mkdir /run/swanctl/{x509,x509ca,x509ocsp,x509aa,x509ac,x509crl,pubkey,private,rsa,ecdsa,bliss,pkcs8,pkcs12}
mount --bind /run/swanctl /etc/swanctl
ip link set lo up
ip addr add 10.23.0.1/32 dev lo
umask 077
cd /run
openssl rand -hex 32 > alice.psk
openssl rand -hex 32 > bob.psk
cat > node.toml <<'TOML'
[node]
id="strongswan-test"
services=["vpn","vnet"]
[ikev2]
listen="127.0.0.1:14500/udp"
responder_id="edge"
[[ikev2.peers]]
device_id="phone"
account_id="test"
key_id="alice"
psk_file="alice.psk"
address="10.23.0.1"
partner="laptop"
[[ikev2.peers]]
device_id="laptop"
account_id="test"
key_id="bob"
psk_file="bob.psk"
address="10.23.0.2"
partner="phone"
TOML
cat > /etc/swanctl/swanctl.conf <<CONF
connections {
    edge {
        version = 2
        local_addrs = 127.0.0.2
        remote_addrs = 127.0.0.1
        local_port = 4500
        remote_port = 14500
        proposals = aes256gcm16-prfsha256-ecp256
        mobike = no
        encap = yes
        send_certreq = no
        local {
            auth = psk
            id = "@#616c696365"
        }
        remote {
            auth = psk
            id = "@#65646765"
        }
        children {
            net {
                local_ts = 10.23.0.1/32
                remote_ts = 10.23.0.2/32
                esp_proposals = aes256gcm16-noesn
            }
        }
    }
}
secrets {
    ike-test {
        id = "@#616c696365"
        secret = "$(cat alice.psk)"
    }
}
CONF
"$1" run -c node.toml &
node=$!
/usr/lib/ipsec/charon --debug-ike 2 --debug-enc 1 >charon.log 2>&1 &
daemon=$!
cleanup() {
    kill "$node" "$daemon" 2>/dev/null || :
    wait "$node" || :
    wait "$daemon" || :
    tail -90 charon.log
}
trap cleanup EXIT
for i in {1..100}; do
    if [[ -S /run/charon.vici ]]; then break; fi
    sleep 0.05
done
swanctl --load-all --noprompt
swanctl --list-conns | tee conns.log
grep -q '^edge: IKEv2' conns.log
swanctl --initiate --child net --timeout 12
swanctl --list-sas | tee sas.log
grep -q 'INSTALLED, TUNNEL-in-UDP' sas.log
swanctl --rekey --ike edge
for i in {1..60}; do
    swanctl --list-sas >sas.log
    if grep -q 'edge: #2, ESTABLISHED' sas.log && grep -q 'INSTALLED, TUNNEL' sas.log; then break; fi
    sleep 0.1
done
cat sas.log
grep -q 'edge: #2, ESTABLISHED' sas.log
grep -q 'INSTALLED, TUNNEL' sas.log
swanctl --terminate --ike edge --timeout 8
echo 'PASS strongSwan NAT-T, PSK, ESP installation, IKE SA rekey and Delete'
