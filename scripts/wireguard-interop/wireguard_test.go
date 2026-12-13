// Exercise three independent wireguard-go clients against the tauedge UDP responder.
// ChannelTUN is entirely in memory. This test installs no routes or operating-system devices.
package interop

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func key(t *testing.T) *ecdh.PrivateKey {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	return k
}

func client(t *testing.T, k *ecdh.PrivateKey, pub, psk []byte, endpoint string) *tuntest.ChannelTUN {
	tun := tuntest.NewChannelTUN()
	dev := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "peer: "))
	t.Cleanup(dev.Close)
	check(t, dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\npreshared_key=%x\nendpoint=%s\n"+
		"allowed_ip=10.23.0.0/23\nallowed_ip=fd23::/63\nallowed_ip=192.168.45.0/24\nallowed_ip=fd42::/64\n"+
		"allowed_ip=192.0.2.0/24\nallowed_ip=2001:db8::/64\n"+
		"persistent_keepalive_interval=1\n", k.Bytes(), pub, psk, endpoint)))
	check(t, dev.Up())
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status, err := dev.IpcGet()
		check(t, err)
		if strings.Contains(status, "last_handshake_time_sec=") && !strings.Contains(status, "last_handshake_time_sec=0\n") {
			return tun
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("wireguard-go handshake timed out")
	return nil
}

// The switch validates inner IPv4 checksums. Supply complete wire packets, including both checksums.
func ping(dst, src netip.Addr) []byte {
	pkt := tuntest.Ping(dst, src)
	for _, part := range []struct {
		header []byte
		offset int
	}{{pkt[:20], 10}, {pkt[20:], 2}} {
		binary.BigEndian.PutUint16(part.header[part.offset:], 0)
		var sum uint32
		for i := 0; i < len(part.header); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part.header[i:]))
		}
		for sum > 65535 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(part.header[part.offset:], ^uint16(sum))
	}
	return pkt
}

func ping6(t *testing.T, dst, src netip.Addr, size int) []byte {
	t.Helper()
	payload := &icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: 1, Seq: 1, Data: make([]byte, size-48)},
	}
	data, err := payload.Marshal(icmp.IPv6PseudoHeader(src.AsSlice(), dst.AsSlice()))
	check(t, err)
	header := make([]byte, 40)
	header[0], header[6], header[7] = 0x60, 58, 64
	binary.BigEndian.PutUint16(header[4:6], uint16(len(data)))
	copy(header[8:24], src.AsSlice())
	copy(header[24:40], dst.AsSlice())
	return append(header, data...)
}

func send(t *testing.T, from *tuntest.ChannelTUN, pkt []byte) {
	t.Helper()
	select {
	case from.Outbound <- pkt:
	case <-time.After(2 * time.Second):
		t.Fatal("channel TUN write timed out")
	}
}

func verify(t *testing.T, from, to *tuntest.ChannelTUN, pkt []byte) {
	t.Helper()
	send(t, from, pkt)
	select {
	case got := <-to.Inbound:
		if !bytes.Equal(got, pkt) {
			t.Fatalf("unexpected inner packet %x", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no forwarded packet")
	}
}

func TestVirtualNetwork(t *testing.T) {
	t.Run("explicit", func(t *testing.T) { virtualNetwork(t, false) })
	t.Run("automatic", func(t *testing.T) { virtualNetwork(t, true) })
}

type assignment struct {
	Account    string         `json:"account_id"`
	Device     string         `json:"device_id"`
	Address    []netip.Addr   `json:"address"`
	Subnets    []netip.Prefix `json:"subnets"`
	ExitVia    string         `json:"exit_via"`
	ExitRoutes []netip.Prefix `json:"exit_routes"`
}

func binaryPath(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("TAUEDGE_BIN")
	if binary == "" {
		t.Fatal("set TAUEDGE_BIN to a full tauedge build")
	}
	binary, err := filepath.Abs(binary)
	check(t, err)
	return binary
}

type runningNode struct {
	process *os.Process
	address string
	lines   <-chan string
}

func (node *runningNode) waitFor(t *testing.T, markers ...string) string {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case line, ok := <-node.lines:
			if !ok {
				t.Fatalf("node stopped while waiting for %q", markers)
			}
			if node.address != "" && strings.Contains(line, "WireGuard listening on") {
				t.Fatal("WireGuard listener restarted during reload")
			}
			for _, marker := range markers {
				if strings.Contains(line, marker) {
					return line
				}
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %q", markers)
		}
	}
}

func startNode(t *testing.T, binary, dir string) *runningNode {
	t.Helper()
	cmd := exec.Command(binary, "run", "-c", "node.toml")
	cmd.Dir = dir
	output, err := cmd.StdoutPipe()
	check(t, err)
	cmd.Stderr = cmd.Stdout
	check(t, cmd.Start())
	done := make(chan error, 1)
	lines := make(chan string, 32)
	stop := make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			t.Log(scanner.Text())
			select {
			case lines <- scanner.Text():
			case <-stop:
			}
		}
		close(lines)
		done <- cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		close(stop)
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("node failed to shut down")
		}
	})
	node := &runningNode{process: cmd.Process, lines: lines}
	const listening = "WireGuard listening on 127.0.0.1 port "
	_, suffix, _ := strings.Cut(node.waitFor(t, listening), listening)
	port, _, _ := strings.Cut(suffix, " ")
	node.address = "127.0.0.1:" + port
	return node
}

func virtualNetwork(t *testing.T, automatic bool) {
	t.Helper()
	binary := binaryPath(t)
	dir := t.TempDir()
	server := key(t)
	psk := make([]byte, 32)
	_, err := rand.Read(psk)
	check(t, err)
	b64 := base64.StdEncoding.EncodeToString
	check(t, os.WriteFile(filepath.Join(dir, "private"), []byte(b64(server.Bytes())+"\n"), 0600))
	check(t, os.WriteFile(filepath.Join(dir, "psk"), []byte(b64(psk)), 0600))
	config := "[node]\nid = \"test\"\nservices = [\"vpn\",\"vnet\"]\n[wireguard]\nlisten = \"127.0.0.1:0/udp\"\nprivate_key_file = \"private\"\n"
	if automatic {
		config += "[vnet]\nipv4_pool = \"10.23.0.0/23\"\nipv6_pool = \"fd23::/63\"\n"
	}
	keys := []*ecdh.PrivateKey{key(t), key(t), key(t)}
	for i, k := range keys {
		account := "one"
		if i == 2 {
			account = "two"
		}
		config += fmt.Sprintf("[[wireguard.peers]]\npublic_key = %q\npreshared_key_file = \"psk\"\naccount_id = %q\ndevice_id = \"peer%d\"\n", b64(k.PublicKey().Bytes()), account, i)
		if !automatic {
			config += fmt.Sprintf("address = [\"10.23.0.%d\",\"fd23::%d\"]\n", i+1, i+1)
			continue
		}
		config += "auto_address = true\n"
		if i == 0 {
			config += "allow = [\"peer1\"]\n"
			config += "exit_via = \"peer1\"\nexit_routes = [\"192.0.2.0/25\",\"2001:db8::8/128\"]\n"
		} else if i == 1 {
			config += "allow = [\"peer0\"]\nsubnets = [\"192.168.45.0/24\",\"fd42::/64\"]\n"
		}
	}
	check(t, os.WriteFile(filepath.Join(dir, "node.toml"), []byte(config), 0600))
	plan := exec.Command(binary, "check", "-c", "node.toml", "--addresses")
	plan.Dir = dir
	report, err := plan.Output()
	check(t, err)
	if bytes.Contains(report, []byte(b64(server.Bytes()))) || bytes.Contains(report, []byte(b64(psk))) {
		t.Fatal("address plan included secret key material")
	}
	var rows []assignment
	check(t, json.Unmarshal(report, &rows))
	if len(rows) != len(keys) {
		t.Fatal("wrong peer count in address plan")
	}
	for i, row := range rows {
		if row.Account != []string{"one", "one", "two"}[i] || row.Device != fmt.Sprintf("peer%d", i) ||
			len(row.Address) != 2 || !row.Address[0].Is4() || !row.Address[1].Is6() {
			t.Fatalf("invalid assignment for peer %d", i)
		}
	}
	if automatic && (len(rows[1].Subnets) != 2 || rows[1].Subnets[0].String() != "192.168.45.0/24" ||
		rows[1].Subnets[1].String() != "fd42::/64") {
		t.Fatal("missing LAN grants in address plan")
	}
	address := startNode(t, binary, dir).address
	peers := make([]*tuntest.ChannelTUN, len(keys))
	for i, k := range keys {
		peers[i] = client(t, k, server.PublicKey().Bytes(), psk, address)
	}
	a, b, c := rows[0].Address[0], rows[1].Address[0], rows[2].Address[0]
	a6, b6 := rows[0].Address[1], rows[1].Address[1]
	if !automatic && (a.String() != "10.23.0.1" || b6.String() != "fd23::2") {
		t.Fatal("explicit addresses changed")
	}
	verify(t, peers[0], peers[1], ping(b, a))
	verify(t, peers[1], peers[0], ping(a, b))
	verify(t, peers[0], peers[1], ping6(t, b6, a6, 1420))
	verify(t, peers[1], peers[0], ping6(t, a6, b6, 79))
	if automatic {
		if rows[0].ExitVia != "peer1" || len(rows[0].ExitRoutes) != 2 ||
			rows[0].ExitRoutes[0].String() != "192.0.2.0/25" || len(rows[1].ExitRoutes) != 0 {
			t.Fatal("incorrect exit route assignment")
		}
		ext := netip.MustParseAddr("192.0.2.8")
		ext6 := netip.MustParseAddr("2001:db8::8")
		verify(t, peers[0], peers[1], ping(ext, a))
		verify(t, peers[1], peers[0], ping(a, ext))
		verify(t, peers[0], peers[1], ping6(t, ext6, a6, 88))
		verify(t, peers[1], peers[0], ping6(t, a6, ext6, 88))
		send(t, peers[0], ping(netip.MustParseAddr("192.0.2.128"), a))
		send(t, peers[2], ping(ext, c))
		send(t, peers[1], ping6(t, a6, netip.MustParseAddr("2001:db8::9"), 88))
		select {
		case <-peers[0].Inbound:
			t.Fatal("exit returned a packet outside its assigned prefix")
		case <-time.After(350 * time.Millisecond):
		}
		lan := netip.MustParseAddr("192.168.45.7")
		lan6 := netip.MustParseAddr("fd42::7")
		verify(t, peers[0], peers[1], ping(lan, a))
		verify(t, peers[1], peers[0], ping(a, lan))
		verify(t, peers[0], peers[1], ping6(t, lan6, a6, 80))
		verify(t, peers[1], peers[0], ping6(t, a6, lan6, 80))
		send(t, peers[0], ping(b, lan)) // Only B owns the LAN.
		send(t, peers[2], ping(lan, c)) // C cannot use B's account-scoped route.
	}
	send(t, peers[0], ping6(t, b6, a6, 1421)) // Above the node's inner MTU.
	broken := ping(b, a)
	broken[10] ^= 1
	send(t, peers[0], broken)
	send(t, peers[0], ping(b, c)) // A cannot claim C's address.
	send(t, peers[2], ping(b, c)) // C belongs to a different account.
	select {
	case <-peers[1].Inbound:
		t.Fatal("oversized, invalid, spoofed or cross-account packet delivered")
	case <-time.After(350 * time.Millisecond):
	}
	verify(t, peers[0], peers[1], ping(b, a))
}
