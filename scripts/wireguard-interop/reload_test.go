//go:build unix

package interop

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"
)

const rejected = -1

func (node *runningNode) reload(t *testing.T, changed int) {
	t.Helper()
	check(t, node.process.Signal(syscall.SIGHUP))
	const hup = "received SIGHUP"
	const applied = "configuration applied (generation"
	const rotated = "WireGuard keys rotated, reset "
	// A TOML edit may reach the file watcher before SIGHUP. Count a rotation from
	// either trigger, but always wait for the explicit reload to finish.
	signaled, reset := false, false
	for {
		line := node.waitFor(t, hup, rotated, applied, "configuration reload rejected", "configuration not applied")
		switch {
		case strings.Contains(line, hup):
			signaled = true
		case strings.Contains(line, rotated):
			if reset || changed <= 0 || !strings.Contains(line, fmt.Sprintf("%s%d peer sessions", rotated, changed)) {
				t.Fatalf("unexpected session reset, expected %d peers", changed)
			}
			reset = true
		case strings.Contains(line, applied):
			if !signaled {
				continue
			}
			if changed == rejected || (changed > 0 && !reset) {
				t.Fatalf("unexpected successful reload, expected %d peers to change", changed)
			}
			return
		default:
			if !signaled || changed != rejected {
				t.Fatal("unexpected key update rejection")
			}
			return
		}
	}
}

func TestWireGuardKeyRotation(t *testing.T) {
	dir := t.TempDir()
	replace := func(name, contents string) {
		t.Helper()
		path := filepath.Join(dir, name)
		check(t, os.WriteFile(path+".new", []byte(contents+"\n"), 0600))
		check(t, os.Rename(path+".new", path))
	}
	newPSK := func() []byte {
		psk := make([]byte, 32)
		_, err := rand.Read(psk)
		check(t, err)
		return psk
	}
	b64 := base64.StdEncoding.EncodeToString
	server := key(t)
	keys := []*ecdh.PrivateKey{key(t), key(t), key(t)}
	psks := [][]byte{newPSK(), newPSK(), newPSK()}
	replace("private", b64(server.Bytes()))
	for i, psk := range psks {
		replace(fmt.Sprintf("psk%d", i), b64(psk))
	}
	writeConfig := func() {
		config := "[node]\nid = \"rotate\"\nservices = [\"vpn\",\"vnet\"]\n" +
			"[wireguard]\nlisten = \"127.0.0.1:0/udp\"\nprivate_key_file = \"private\"\n"
		for i, k := range keys {
			config += fmt.Sprintf("[[wireguard.peers]]\npublic_key = %q\npreshared_key_file = \"psk%d\"\n"+
				"account_id = \"one\"\ndevice_id = \"peer%d\"\naddress = [\"10.23.0.%d\"]\n",
				b64(k.PublicKey().Bytes()), i, i, i+1)
		}
		replace("node.toml", config)
	}
	writeConfig()
	node := startNode(t, binaryPath(t), dir)
	connect := func(i int) *tuntest.ChannelTUN {
		t.Helper()
		return client(t, keys[i], server.PublicKey().Bytes(), psks[i], node.address)
	}
	a, b, c := connect(0), connect(1), connect(2)
	ipA := netip.MustParseAddr("10.23.0.1")
	ipB := netip.MustParseAddr("10.23.0.2")
	ipC := netip.MustParseAddr("10.23.0.3")
	traffic := func() {
		t.Helper()
		verify(t, a, b, ping(ipB, ipA))
		verify(t, b, a, ping(ipA, ipB))
		verify(t, c, b, ping(ipB, ipC))
	}
	// A live destination distinguishes retirement of an old session from an offline node.
	revoked := func() {
		t.Helper()
		verify(t, b, c, ping(ipC, ipB))
		send(t, a, ping(ipB, ipA))
		send(t, b, ping(ipA, ipB))
		select {
		case <-a.Inbound:
			t.Fatal("retired peer still received traffic")
		case <-b.Inbound:
			t.Fatal("traffic from a retired peer was forwarded")
		case <-time.After(300 * time.Millisecond):
		}
		verify(t, c, b, ping(ipB, ipC))
	}
	traffic()

	t.Log("identical key material preserves all peers")
	replace("psk0", b64(psks[0]))
	node.reload(t, 0)
	traffic()

	t.Log("invalid PSK preserves the live sessions")
	replace("psk0", "short")
	node.reload(t, rejected)
	traffic()

	t.Log("rotating one PSK keeps B and C connected")
	psks[0] = newPSK()
	replace("psk0", b64(psks[0]))
	node.reload(t, 1)
	revoked()
	a = connect(0)
	traffic()

	t.Log("invalid server key preserves all peers")
	replace("private", b64(make([]byte, 32)))
	node.reload(t, rejected)
	traffic()

	t.Log("rotating the server key requires fresh handshakes on the original port")
	server = key(t)
	replace("private", b64(server.Bytes()))
	node.reload(t, 3)
	b, c = connect(1), connect(2)
	revoked()
	a = connect(0)
	traffic()

	t.Log("changing one public key preserves the other peers")
	keys[0] = key(t)
	writeConfig()
	node.reload(t, 1)
	revoked()
	a = connect(0)
	traffic()
}
