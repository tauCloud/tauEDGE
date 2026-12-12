//go:build unix

package interop

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestWireGuardLeases(t *testing.T) {
	binary, dir := binaryPath(t), t.TempDir()
	b64 := base64.StdEncoding.EncodeToString
	server := key(t)
	keys := map[string]*ecdh.PrivateKey{"e": key(t), "a": key(t)}
	psk := make([]byte, 32)
	_, err := rand.Read(psk)
	check(t, err)
	write := func(t *testing.T, name, value string) {
		t.Helper()
		check(t, os.WriteFile(filepath.Join(dir, name), []byte(value), 0600))
	}
	// Both IDs initially select the same host in these small pools. Without
	// leases the second device would take the first one's addresses.
	configure := func(leases string, ids ...string) {
		config := "[node]\nid = 'leases'\nservices = ['vpn','vnet']\n" +
			"[vnet]\nlease_file = '" + leases + "'\nipv4_pool = '10.23.0.0/30'\nper_account_prefix = 30\n" +
			"ipv6_pool = 'fd23::/126'\nper_account_ipv6_prefix = 126\n" +
			"[wireguard]\nlisten = '127.0.0.1:0/udp'\nprivate_key_file = 'private'\n"
		for _, id := range ids {
			config += fmt.Sprintf("[[wireguard.peers]]\naccount_id = 'one'\ndevice_id = %q\n"+
				"public_key = %q\nauto_address = true\n", id, b64(keys[id].PublicKey().Bytes()))
			if id == "e" {
				config += "preshared_key_file = 'psk'\n"
			}
		}
		write(t, "node.toml", config)
	}
	run := func(t *testing.T, ok bool, command string, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, append([]string{command, "-c", "node.toml"}, args...)...)
		cmd.Dir = dir
		data, err := cmd.Output()
		check(t, ctx.Err())
		if (err == nil) != ok || (!ok && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() <= 0)) {
			t.Fatalf("unexpected %s exit, expected success=%v, got %v", command, ok, err)
		}
		return data
	}
	plan := func() []assignment {
		t.Helper()
		var rows []assignment
		check(t, json.Unmarshal(run(t, true, "check", "--addresses"), &rows))
		return rows
	}
	file := filepath.Join(dir, "leases.json")
	snapshot := func(t *testing.T) []byte {
		t.Helper()
		data, err := os.ReadFile(file)
		check(t, err)
		if bytes.Contains(data, []byte(b64(server.Bytes()))) || bytes.Contains(data, []byte(b64(psk))) {
			t.Fatal("lease file contains secret material")
		}
		return data
	}
	write(t, "private", b64(server.Bytes()))
	write(t, "psk", b64(psk))
	configure("leases.json", "e")
	run(t, false, "check")
	run(t, false, "leases")
	run(t, true, "leases", "--init")
	run(t, false, "leases", "--init")
	original, initial := plan(), snapshot(t)
	configure("leases.json", "e", "a")
	run(t, false, "check", "--addresses")
	run(t, false, "run")
	write(t, "psk", "invalid")
	run(t, false, "leases")
	if !bytes.Equal(initial, snapshot(t)) {
		t.Fatal("failed validation changed the previous leases")
	}
	write(t, "psk", b64(psk))
	run(t, true, "leases")
	both, current := plan(), snapshot(t)
	if len(original) != 1 || len(both) != 2 || len(both[0].Address) != 2 || len(both[1].Address) != 2 ||
		!slices.Equal(both[0].Address, original[0].Address) {
		t.Fatal("adding a colliding device changed the first lease")
	}
	// Simulate a valid old backup with the same identities but a different allocation.
	configure("fresh.json", "e", "a")
	run(t, true, "leases", "--init")
	fresh, err := os.ReadFile(filepath.Join(dir, "fresh.json"))
	check(t, err)
	if bytes.Equal(current, fresh) {
		t.Fatal("expected the two fresh IDs to collide")
	}
	configure("leases.json", "e", "a")
	if !t.Run("running", func(t *testing.T) {
		node := startNode(t, binary, dir)
		pub := server.PublicKey().Bytes()
		a := client(t, keys["a"], pub, make([]byte, 32), node.address)
		e := client(t, keys["e"], pub, psk, node.address)
		verify(t, a, e, ping(both[0].Address[0], both[1].Address[0]))
		run(t, true, "check", "--addresses")
		run(t, false, "leases")
		// POSIX advisory locks cannot stop a manual write. Even a valid backup
		// must not change the running switch or become active on a key refresh.
		for _, invalid := range []string{"corrupt", string(initial), string(fresh)} {
			write(t, "leases.json", invalid)
			node.reload(t, rejected)
			verify(t, e, a, ping(both[1].Address[0], both[0].Address[0]))
		}
		write(t, "leases.json", string(current))
		_, err := rand.Read(psk)
		check(t, err)
		write(t, "psk", b64(psk))
		node.reload(t, 1)
		e = client(t, keys["e"], pub, psk, node.address)
		verify(t, e, a, ping6(t, both[1].Address[1], both[0].Address[1], 80))
		run(t, false, "leases")
		if !bytes.Equal(current, snapshot(t)) {
			t.Fatal("startup, check or key rotation modified the lease file")
		}
	}) {
		return
	}
	configure("leases.json", "a")
	run(t, false, "check")
	run(t, true, "leases")
	if remaining := plan(); len(remaining) != 1 || !slices.Equal(remaining[0].Address, both[1].Address) {
		t.Fatal("removing a device moved a surviving lease")
	}
	configure("leases.json", "a", "e")
	run(t, false, "check")
	run(t, true, "leases")
	if restored := plan(); len(restored) != 2 || !slices.Equal(restored[0].Address, both[1].Address) {
		t.Fatal("re-adding a device moved a surviving lease")
	}
}
