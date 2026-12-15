#!/usr/bin/env bash
# Disposable GitHub-hosted Linux runner. Use only the runner's existing SDK and accepted licenses.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && $# == 2 ]]
node=$(realpath "$1")
partner=$(realpath "$2")
src=$(dirname "$(realpath "$0")")
sdk=${ANDROID_HOME:?missing Android SDK}
image="system-images;android-35;default;x86_64"
export PATH="$sdk/platform-tools:$sdk/emulator:$sdk/cmdline-tools/latest/bin:$PATH"
tools=$(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*.0.[0-9]' | sort -V | tail -1)
jar="$sdk/platforms/android-35/android.jar"
test -f "$jar"
test -x "$tools/aapt"
work=$(mktemp -d "$RUNNER_TEMP/tauedge-avd.XXXXXXXX")
export ANDROID_AVD_HOME="$work/avd"
export ANDROID_SERIAL=emulator-5554
cd "$work"
cleanup() {
    set +e
    if [[ -n ${avd_pid:-} ]]; then
        timeout 10 adb emu kill
        kill "$avd_pid" 2>/dev/null
        timeout 10 tail --pid="$avd_pid" -f /dev/null || kill -KILL "$avd_pid" 2>/dev/null
        wait "$avd_pid" 2>/dev/null
    fi
    if [[ -n ${peer_pid:-} ]]; then kill "$peer_pid" 2>/dev/null; fi
    if [[ -n ${node_pid:-} ]]; then kill "$node_pid" 2>/dev/null; fi
    cd "$RUNNER_TEMP"
    rm -rf -- "$work"
    if [[ ${added_image:-} == yes ]]; then
        sdkmanager --uninstall "$image" </dev/null
        [[ ! -e "$sdk/system-images/android-35/default/x86_64/system.img" ]] || exit 1
        echo "Removed temporary API 35 image"
    fi
}
trap cleanup EXIT
umask 077
mkdir assets classes avd
openssl rand -hex 32 | tr -d '\n' > assets/alice.psk
openssl rand -hex 32 > bob.psk
cat >node.toml <<'TOML'
[node]
id="android-lab"
services=["vpn","vnet"]
[ikev2]
listen="127.0.0.1:4500/udp"
init_port=500
auth="psk"
cipher="aes-gcm"
aes_bits=256
responder_id="edge"
mobike=true
[[ikev2.peers]]
account_id="lab"
device_id="phone"
key_id="alice"
psk_file="assets/alice.psk"
partner="peer"
pair_route=true
address="10.23.0.1"
[[ikev2.peers]]
account_id="lab"
device_id="peer"
key_id="bob"
psk_file="bob.psk"
partner="phone"
address="10.23.0.2"
TOML
"$node" check -c node.toml
javac --release 11 -classpath "$jar" -d classes "$src/Probe.java"
"$tools/d8" --min-api 33 --lib "$jar" --output . classes/test/tauedge/ike/*.class
"$tools/aapt" package -f -I "$jar" -M "$src/AndroidManifest.xml" -A assets -F plain.apk
"$tools/aapt" add plain.apk classes.dex
"$tools/zipalign" -f 4 plain.apk lab.apk
keytool -genkeypair -keystore lab.jks -alias lab -keyalg RSA -storepass disposable -keypass disposable -dname "CN=tauEDGE lab" -validity 1
"$tools/apksigner" sign --ks lab.jks --ks-pass pass:disposable lab.apk
if [[ ! -e "$sdk/system-images/android-35/default/x86_64/system.img" ]]; then
    added_image=yes
    sdkmanager --install "$image" </dev/null
    test -f "$sdk/system-images/android-35/default/x86_64/system.img"
fi
avdmanager create avd --name edge --package "$image" --device pixel_6 <<<no
[[ -w /dev/kvm ]] || sudo setfacl -m "u:$(id -u):rw" /dev/kvm
emulator -avd edge -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect >emulator.log 2>&1 &
avd_pid=$!
for i in {1..120}; do
    if [[ $(timeout 3 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]]; then break; fi
    kill -0 "$avd_pid" || { tail -40 emulator.log; exit 1; }
    sleep 2
done
adb shell getprop ro.build.version.release
adb shell pm list features | grep android.software.ipsec_tunnels
adb install --no-incremental lab.apk
adb shell wm dismiss-keyguard
adb shell appops set --uid test.tauedge.ike ACTIVATE_PLATFORM_VPN allow
adb shell appops get --uid test.tauedge.ike ACTIVATE_PLATFORM_VPN
"$node" run -c node.toml >node.log 2>&1 &
node_pid=$!
for i in {1..50}; do grep -q 'IKEv2 listening' node.log && break; sleep 0.1; done
grep -q 'IKEv2 listening' node.log || { cat node.log; exit 1; }
"$partner" --partner 4500 bob.psk >partner.log 2>&1 &
peer_pid=$!
for i in {1..50}; do grep -q 'partner ready' partner.log && break; sleep 0.1; done
grep -q 'partner ready' partner.log || { cat partner.log; exit 1; }
adb logcat -c
adb shell am start -n test.tauedge.ike/.Probe
for i in {1..80}; do
    adb logcat -d -s TauEdgeIKE:I >result.log
    if grep -q 'PASS Android' result.log; then
        cat result.log
        test "$(grep -c 'authenticated ESP challenge echoed' partner.log)" -eq 6
        exit 0
    fi
    if grep -q 'FAIL Android' result.log; then break; fi
    # Only the disposable AVD's system VPN dialog for this exact test app.
    if [[ -z ${confirmed:-} ]] && grep -q 'Waiting for VPN consent' result.log; then
        adb shell uiautomator dump /sdcard/dialog.xml >/dev/null
        adb exec-out cat /sdcard/dialog.xml >dialog.xml
        if point=$(python3 -I - <<'PYTHON'
import re
import xml.etree.ElementTree as ET
nodes = ET.parse("dialog.xml").findall(".//node[@package='com.android.vpndialogs']")
if not any("tauEDGE IKEv2 lab" in n.get("text", "") for n in nodes):
    raise SystemExit(1)
for node in nodes:
    if node.get("resource-id") == "android:id/button1" and node.get("enabled") == "true":
        left, top, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
        print((left + right) // 2, (top + bottom) // 2)
        break
else:
    raise SystemExit(1)
PYTHON
        ); then
            read -r x y <<<"$point"
            adb shell input tap "$x" "$y"
            confirmed=yes
        elif ((i > 5)); then
            echo "No matching system VPN prompt"
            break
        fi
    fi
    sleep 1
done
cat node.log partner.log result.log
adb logcat -d | grep -Ei 'IkeSession|Ikev2VpnRunner|AndroidRuntime|IkeConnection|IpSecService|VpnManager' | tail -80
exit 1
