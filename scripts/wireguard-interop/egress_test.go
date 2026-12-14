//go:build unix

package interop

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// IPv4 UDP with no UDP checksum. Only the relay sees the documentation address.
func udpQuery() []byte {
	pkt := []byte{0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 10, 23, 0, 1, 192, 0, 2, 7, 0x12, 0x34, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4}
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i:]))
	}
	for sum > 65535 {
		sum = (sum >> 16) + (sum & 65535)
	}
	binary.BigEndian.PutUint16(pkt[10:], ^uint16(sum))
	return pkt
}

func TestNodeEgress(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	defer listener.Close()
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	defer relay.Close()
	root := t.TempDir()
	srv, peer := key(t), key(t)
	enc := base64.StdEncoding.EncodeToString
	check(t, os.WriteFile(filepath.Join(root, "private"), []byte(enc(srv.Bytes())), 0600))
	config := fmt.Sprintf(`[node]
id="wg-exit"
services=["vpn","vnet","proxy"]
[accounting]
state_file="usage.json"
[[account]]
id="home"
quota_bytes=16
[wireguard]
listen="0.0.0.0:0/udp"
private_key_file="private"
[[wireguard.peers]]
account_id="home"
device_id="phone"
public_key=%q
preshared_key_file="psk"
address=["10.23.0.1"]
egress_tag="phone-exit"
node_routes=["192.0.2.0/24"]
[[outbound]]
tag="deny"
type="block"
[[outbound]]
tag="relay"
type="socks"
server=%q
[route]
final="deny"
[[route.rules]]
inbound=["phone-exit"]
account_id=["home"]
device_id=["phone"]
network=["udp"]
port=[53]
outbound="relay"
`, enc(peer.PublicKey().Bytes()), listener.Addr().String())
	check(t, os.WriteFile(filepath.Join(root, "node.toml"), []byte(config), 0600))
	// Register before startNode so its SIGTERM and final checkpoint run first.
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		saved, err := os.ReadFile(filepath.Join(root, "usage.json"))
		check(t, err)
		var ledger struct {
			Data struct {
				Rows []struct {
					Total struct {
						Account string `json:"account_id"`
						Device  string `json:"device_id"`
						Tag     string `json:"inbound_tag"`
						Up      int    `json:"uplink_bytes"`
						Down    int    `json:"downlink_bytes"`
					}
				}
			}
		}
		check(t, json.Unmarshal(saved, &ledger))
		rows := ledger.Data.Rows
		if len(rows) != 1 {
			t.Fatalf("unexpected number of usage rows: %d", len(rows))
		}
		r := rows[0].Total
		if r.Account != "home" || r.Device != "phone" || r.Tag != "phone-exit" || r.Up != 8 || r.Down != 8 {
			t.Fatalf("wrong WireGuard usage after rekey: %+v", r)
		}
	})
	var node *runningNode
	var previous net.Conn
	for i := 0; i < 2; i++ {
		psk := make([]byte, 32)
		_, err = rand.Read(psk)
		check(t, err)
		check(t, os.WriteFile(filepath.Join(root, "psk"), []byte(enc(psk)), 0600))
		if node == nil {
			node = startNode(t, binaryPath(t), root)
		} else {
			node.reload(t, 1)
			check(t, previous.SetReadDeadline(time.Now().Add(2*time.Second)))
			if _, err := previous.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("old association survived rotation: %v", err)
			}
		}
		endpoint := node.address
		if i == 1 {
			_, port, _ := net.SplitHostPort(endpoint)
			endpoint = net.JoinHostPort("::1", port)
		}
		tun := client(t, peer, srv.PublicKey().Bytes(), psk, endpoint)
		send(t, tun, udpQuery())
		until := time.Now().Add(3 * time.Second)
		check(t, listener.SetDeadline(until))
		control, err := listener.Accept()
		check(t, err)
		defer control.Close()
		previous = control
		check(t, control.SetDeadline(until))
		buf := make([]byte, 512)
		_, err = io.ReadFull(control, buf[:3])
		check(t, err)
		if !bytes.Equal(buf[:3], []byte{5, 1, 0}) {
			t.Fatal("unexpected SOCKS greeting")
		}
		_, err = control.Write([]byte{5, 0})
		check(t, err)
		_, err = io.ReadFull(control, buf[:10])
		check(t, err)
		if buf[1] != 3 {
			t.Fatal("expected UDP associate")
		}
		port := relay.LocalAddr().(*net.UDPAddr).Port
		_, err = control.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		check(t, err)
		check(t, relay.SetDeadline(until))
		n, src, err := relay.ReadFromUDP(buf)
		check(t, err)
		if !bytes.Equal(buf[:n], []byte{0, 0, 0, 1, 192, 0, 2, 7, 0, 53, 1, 2, 3, 4}) {
			t.Fatalf("wrong relay request %x", buf[:n])
		}
		_, err = relay.WriteToUDP(buf[:n], src)
		check(t, err)
		select {
		case reply := <-tun.Inbound:
			if len(reply) != 32 || !bytes.Equal(reply[12:24], []byte{192, 0, 2, 7, 10, 23, 0, 1, 0, 53, 0x12, 0x34}) || !bytes.Equal(reply[28:], buf[10:n]) {
				t.Fatalf("unexpected UDP reply %x", reply)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing encrypted reply")
		}
		if i == 1 {
			// After 2 * (4 up + 4 down), a fresh flow cannot reach the relay.
			packet := udpQuery()
			packet[21]++
			send(t, tun, packet)
			check(t, listener.SetDeadline(time.Now().Add(500*time.Millisecond)))
			conn, err := listener.Accept()
			if err == nil {
				conn.Close()
				t.Fatal("quota exhausted but new proxy session accepted")
			}
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatalf("waiting for quota denial: %v", err)
			}
		}
	}
}
