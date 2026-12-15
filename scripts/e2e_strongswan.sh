#!/usr/bin/env bash
# Run only on a disposable Linux runner. Isolate sockets, XFRM policy and daemon files.
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || $EUID != 0 ]]; then
    echo "usage: sudo bash scripts/e2e_strongswan.sh /path/to/tauedge [/path/to/ike-partner]" >&2
    exit 2
fi
if [[ -z "${TAUEDGE_SWAN_NS:-}" ]]; then
    export TAUEDGE_SWAN_NS=$(readlink /proc/self/ns/net)
    if [[ $# == 2 ]]; then
        export TAUEDGE_SWAN_PARTNER
        TAUEDGE_SWAN_PARTNER=$(realpath "$2")
        test -x "$TAUEDGE_SWAN_PARTNER"
    fi
    result=0
    for mode in psk certificate eap-tls eap-mschapv2 chacha20-poly1305 aes-cbc-sha256; do
        echo "Testing strongSwan $mode"
        TAUEDGE_SWAN_AUTH=$mode unshare --mount --net --pid --fork --mount-proc --kill-child bash "$0" "$(realpath "$1")" || result=1
    done
    exit "$result"
fi
[[ $$ == 1 && $(readlink /proc/self/ns/net) != "$TAUEDGE_SWAN_NS" ]]
mount -t tmpfs tmpfs /run
# Ubuntu confines swanctl to its normal configuration directory. Bind a
# private tree there inside our mount namespace without changing host files.
mkdir -m 700 /run/swanctl
mkdir /run/swanctl/{x509,x509ca,x509ocsp,x509aa,x509ac,x509crl,pubkey,private,rsa,ecdsa,bliss,pkcs8,pkcs12}
mount --bind /run/swanctl /etc/swanctl
# libtls defaults to a maximum of TLS 1.2. Exercise the RFC 9190
# implementation with TLS 1.3 in this private mount namespace only.
if [[ $TAUEDGE_SWAN_AUTH == eap-tls ]]; then
    cp /etc/strongswan.conf /run/strongswan.conf
    cat >> /run/strongswan.conf <<'CONF'

charon {
    tls {
        version_min = 1.3
        version_max = 1.3
    }
}
CONF
    mount --bind /run/strongswan.conf /etc/strongswan.conf
fi
ip link set lo up
ip addr add 10.23.0.1/32 dev lo
# The gateway and its loopback partner must be outside the client's XFRM namespace.
ip netns add gateway
ip link add client type veth peer name server netns gateway
ip addr add 192.0.2.2/30 dev client
ip link set client up
ip -n gateway link set lo up
ip -n gateway addr add 192.0.2.1/30 dev server
ip -n gateway link set server up
ip route add 10.23.0.2/32 via 192.0.2.1 dev client src 10.23.0.1
umask 077
cd /run
mode=$TAUEDGE_SWAN_AUTH
cipher=aes-gcm
ike=aes256gcm16-prfsha256-ecp256
esp=aes256gcm16-noesn
case "$mode" in
    chacha20-poly1305)
        cipher=$mode
        mode=psk
        ike=chacha20poly1305-prfsha256-curve25519
        esp=chacha20poly1305-noesn
        ;;
    aes-cbc-sha256)
        cipher=$mode
        mode=psk
        ike=aes256-sha256-prfsha256-modp2048
        esp=aes256-sha256-noesn
        ;;
esac
if [[ $mode == psk ]]; then
    openssl rand -hex 32 > alice.psk
    openssl rand -hex 32 > bob.psk
    server=edge
    alice=alice
    bob=bob
    settings=''
    if [[ $cipher == aes-gcm ]]; then
        settings='child_rekey_interval="4s"
ike_rekey_interval="7s"
dpd_interval="2s"'
    fi
    alice_key='psk_file="alice.psk"'
    bob_key='psk_file="bob.psk"'
    local_auth=psk
    remote_auth=psk
    local_id='@#616c696365'
    remote_id='@#65646765'
    credentials=''
else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -sha256 \
        -subj /CN=TestCA -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
        -keyout ca.key -out /etc/swanctl/x509ca/ca.pem
    serial=10
    for name in edge alice bob; do
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$name.test" \
            -keyout "$name.key" -out "$name.csr"
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:%s.test\n' "$name" >leaf.ext
        openssl x509 -req -in "$name.csr" -CA /etc/swanctl/x509ca/ca.pem -CAkey ca.key \
            -set_serial "$((++serial))" -days 1 -sha256 -extfile leaf.ext -out "$name.pem"
    done
    if [[ $mode != eap-mschapv2 ]]; then
        cp alice.pem /etc/swanctl/x509/
        cp alice.key /etc/swanctl/pkcs8/
    fi
    server=edge.test
    alice=alice.test
    bob=bob.test
    settings='id_type="fqdn"
certificate_path="edge.pem"
key_path="edge.key"'
    alice_key='certificate_path="alice.pem"'
    bob_key='certificate_path="bob.pem"'
    local_auth=pubkey
    remote_auth=pubkey
    local_id=@alice.test
    remote_id=@edge.test
    credentials='certs = alice.pem'
    if [[ $mode == eap-tls ]]; then
        local_auth=eap-tls
        credentials='eap_id = @alice.test'
    elif [[ $mode == eap-mschapv2 ]]; then
        local_auth=eap-mschapv2
        credentials='eap_id = alice.test'
        openssl rand -hex 32 > alice.pass
        openssl rand -hex 32 > bob.pass
        alice_key='password_file="alice.pass"'
        bob_key='password_file="bob.pass"'
    fi
fi
cat > node.toml <<TOML
[node]
id="strongswan-test"
services=["vpn","vnet"]
[ikev2]
listen="0.0.0.0:14500/udp"
dual_stack=false
auth="$mode"
cipher="$cipher"
responder_id="$server"
$settings
[[ikev2.peers]]
device_id="phone"
account_id="test"
key_id="$alice"
$alice_key
address="10.23.0.1"
partner="laptop"
[[ikev2.peers]]
device_id="laptop"
account_id="test"
key_id="$bob"
$bob_key
address="10.23.0.2"
partner="phone"
TOML
cat > /etc/swanctl/swanctl.conf <<CONF
connections {
    edge {
        version = 2
        local_addrs = 192.0.2.2
        remote_addrs = 192.0.2.1
        local_port = 4500
        remote_port = 14500
        proposals = $ike
        mobike = no
        encap = yes
        send_certreq = no
        send_cert = always
        local {
            auth = $local_auth
            id = "$local_id"
            $credentials
        }
        remote {
            auth = $remote_auth
            id = "$remote_id"
        }
        children {
            net {
                local_ts = 10.23.0.1/32
                remote_ts = 10.23.0.2/32
                esp_proposals = $esp
            }
        }
    }
}
CONF
if [[ $mode == psk ]]; then
    cat >> /etc/swanctl/swanctl.conf <<CONF
secrets {
    ike-test {
        id = "@#616c696365"
        secret = "$(cat alice.psk)"
    }
}
CONF
elif [[ $mode == eap-mschapv2 ]]; then
    cat >> /etc/swanctl/swanctl.conf <<CONF
secrets {
    eap-alice {
        id = alice.test
        secret = "$(cat alice.pass)"
    }
}
CONF
fi
ip netns exec gateway "$1" run -c node.toml &
node=$!
/usr/lib/ipsec/charon --debug-ike 2 --debug-enc 1 --debug-tls 2 >charon.log 2>&1 &
daemon=$!
cleanup() {
    if [[ $? != 0 ]]; then
        swanctl --list-sas || :
        ip -s link show client || :
        grep -vE '[[:space:]]0$' /proc/net/xfrm_stat || :
        if [[ -f partner.log ]]; then cat partner.log; fi
    fi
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
# The optional Go partner owns only the opposite test IP. Any challenge
# returned here must have crossed Alice's kernel XFRM policies in both directions.
test_data() {
    [[ -n "${TAUEDGE_SWAN_PARTNER:-}" && $mode == psk && $cipher == aes-gcm ]] || return 0
    ip netns exec gateway "$TAUEDGE_SWAN_PARTNER" --partner 14500 bob.psk >partner.log 2>&1 &
    local peer=$!
    for attempt in {1..100}; do
        grep -q 'partner ready' partner.log && break
        kill -0 "$peer" 2>/dev/null || { cat partner.log; return 1; }
        sleep 0.02
    done
    grep -q 'partner ready' partner.log
    python3 -I - <<'PYTHON'
import os
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(2)
    udp.bind(("10.23.0.1", 0))
    udp.connect(("10.23.0.2", 10987))
    for i in range(3):
        challenge = os.urandom(16)
        udp.send(challenge)
        if udp.recv(2048) != challenge:
            raise RuntimeError("wrong reply over ESP")
PYTHON
    test "$(grep -c 'authenticated ESP challenge echoed' partner.log)" -eq 3
    kill "$peer" 2>/dev/null || :
    wait "$peer" || :
    echo "PASS Linux kernel bidirectional ESP $1"
}
swanctl --initiate --child net --timeout 12
swanctl --list-sas | tee sas.log
grep -q 'INSTALLED, TUNNEL-in-UDP' sas.log
test_data initial
# A rekey inherits authentication. A reauthentication has to rebuild
# the IKE and Child SAs and verify the peer's credentials again.
for stage in rekey reauth; do
    if [[ $stage == rekey ]]; then
        swanctl --rekey --ike edge
    else
        swanctl --rekey --ike edge --reauth
    fi
    previous=$(awk '/^edge: .*ESTABLISHED/ {print $2; exit}' sas.log)
    test -n "$previous"
    for i in {1..100}; do
        swanctl --list-sas >sas.log
        if awk -v old="$previous" '
            /^edge:/ { fresh = ($2 != old && $3 == "ESTABLISHED,") }
            fresh && /INSTALLED, TUNNEL-in-UDP/ { ok=1 }
            END { exit !ok }
        ' sas.log; then break; fi
        sleep 0.1
    done
    cat sas.log
    test "$i" -lt 100
    test_data "$stage"
done
if [[ $mode == psk && $cipher == aes-gcm ]]; then
    # A fresh authentication reset both timers. Wait for the responder to
    # replace the Child and then initiate an IKE rekey (local role becomes R).
    child=$(awk '/^  net: .*INSTALLED/ {print $2; exit}' sas.log)
    test -n "$child"
    for i in {1..70}; do
        swanctl --list-sas >sas.log
        if awk -v old="$child" '
            /^edge:/ { locally_rekeyed = ($3 == "ESTABLISHED," && $0 ~ /_r\*/) }
            locally_rekeyed && /^  net: .*INSTALLED, TUNNEL-in-UDP/ && $2 != old { ok=1 }
            END { exit !ok }
        ' sas.log; then break; fi
        sleep 0.2
    done
    cat sas.log
    test "$i" -lt 70
    test_data node-rekey
    echo "PASS tauEDGE-initiated ESP and IKE rekey with strongSwan role reversal"
fi
swanctl --terminate --ike edge --timeout 8
echo "PASS strongSwan NAT-T, $mode, $cipher, ESP installation, IKE SA rekey, reauthentication and Delete"
