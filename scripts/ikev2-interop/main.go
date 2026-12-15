// Run two independent, in-memory IKEv2 initiators against a temporary tauedge node.
// go run scripts/ikev2-interop/main.go /path/to/tauedge
// No OS IPsec stack, TUN device, route changes, external packages or privileged ports.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // NAT detection and legacy EAP test vectors
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func must(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func check(err error) {
	if err != nil {
		panic(err)
	}
}
func random(n int) []byte {
	data := make([]byte, n)
	_, err := rand.Read(data)
	check(err)
	return data
}
func unhex(s string) []byte       { b, err := hex.DecodeString(s); check(err); return b }
func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var be = binary.BigEndian

func u16(n int) []byte    { return be.AppendUint16(nil, uint16(n)) }
func u32(n uint32) []byte { return be.AppendUint32(nil, n) }
func u64(n uint64) []byte { return be.AppendUint64(nil, n) }

func mac(key []byte, parts ...[]byte) []byte {
	hash := hmac.New(sha256.New, key)
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

func expand(key, seed []byte, size int) []byte {
	var result, block []byte
	for n := byte(1); len(result) < size; n++ {
		block = mac(key, block, seed, []byte{n})
		result = append(result, block...)
	}
	return result[:size]
}

func proof(psk, init, nonce, key, id []byte) []byte {
	return join([]byte{2, 0, 0, 0}, mac(mac(psk, []byte("Key Pad for IKEv2")), init, nonce, mac(key, id)))
}

func gcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key[:32])
	check(err)
	aead, err := cipher.NewGCM(block)
	check(err)
	return aead
}

func protect(key, aad, clear []byte, seq uint32) []byte {
	iv := u64(uint64(seq))
	return join(aad, iv, gcm(key).Seal(nil, join(key[32:], iv), clear, aad))
}

func decrypt(key, wire []byte, n int) []byte {
	must(len(wire) >= n+8+16, "truncated AEAD packet")
	clear, err := gcm(key).Open(nil, join(key[32:], wire[n:n+8]), wire[n+8:], wire[:n])
	check(err)
	return clear
}

func payload(next byte, body []byte) []byte { return join([]byte{next, 0}, u16(len(body)+4), body) }
func header(spis []byte, next, kind, flags byte, id uint32, size int) []byte {
	return join(spis, []byte{next, 0x20, kind, flags}, u32(id), u32(uint32(28+size)))
}

func nat(spis []byte, code int, addr net.Addr) []byte {
	endpoint := addr.(*net.UDPAddr)
	ip := endpoint.IP.To4()
	if ip == nil {
		ip = endpoint.IP.To16()
	}
	sum := sha1.Sum(join(spis, ip, u16(endpoint.Port)))
	return join([]byte{0, 0}, u16(code), sum[:])
}

func selector(ip []byte) []byte {
	if len(ip) == 16 {
		return join(unhex("01000000080000280000ffff"), ip, ip)
	}
	return join(unhex("01000000070000100000ffff"), ip, ip)
}

func address(loopback string, host byte) net.IP {
	if loopback == "::1" {
		ip := net.ParseIP("fd23::")
		ip[15] = host
		return ip
	}
	return net.IP{10, 23, 0, host}
}

type client struct {
	fixedSignature             bool
	mobile                     bool
	wrongPin                   bool
	initPort                   int
	certs                      *certSet
	nextID                     uint32
	conn                       *net.UDPConn
	ip, target                 []byte
	spis, tx, rx, skD          []byte
	authRequest, authResponse  []byte
	txSPI, rxSPI, txKey, rxKey []byte
	sequence, received         uint32
}

func dial(loopback string, port int, host, partner byte) *client {
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(loopback), Port: port})
	check(err)
	return &client{conn: conn, ip: address(loopback, host), target: address(loopback, partner)}
}

func (c *client) write(packet []byte) {
	check(c.conn.SetWriteDeadline(time.Now().Add(time.Second)))
	n, err := c.conn.Write(packet)
	check(err)
	must(n == len(packet), "short UDP write")
}

func (c *client) read() []byte {
	check(c.conn.SetReadDeadline(time.Now().Add(3 * time.Second)))
	buf := make([]byte, 65535)
	n, err := c.conn.Read(buf)
	check(err)
	return buf[:n]
}

func (c *client) expectSilence() {
	check(c.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)))
	_, err := c.conn.Read(make([]byte, 65535))
	e, ok := err.(net.Error)
	must(ok && e.Timeout(), "unexpected datagram after rejection")
}

// IKE traffic uses the four-octet non-ESP marker. ESP never carries it.
func (c *client) ike(request []byte) []byte {
	c.write(join(u32(0), request))
	response := c.read()
	must(len(response) >= 32 && be.Uint32(response) == 0, "expected a marked IKE response")
	return response[4:]
}

func (c *client) sk(kind byte, id uint32, first byte, body []byte) []byte {
	size := 4 + 8 + len(body) + 1 + 16
	aad := join(header(c.spis, 46, kind, 8, id, size), []byte{first, 0}, u16(size))
	return protect(c.tx, aad, join(body, []byte{0}), id)
}

func (c *client) openSK(wire []byte, kind byte, id uint32, first byte) []byte {
	size := len(wire) - 28
	expected := join(header(c.spis, 46, kind, 32, id, size), []byte{first, 0}, u16(size))
	must(bytes.HasPrefix(wire, expected), "wrong SK header, SPI pair or message ID")
	clear := decrypt(c.rx, wire, 32)
	must(len(clear) > 0 && int(clear[len(clear)-1]) < len(clear), "bad SK padding")
	return clear[:len(clear)-1-int(clear[len(clear)-1])]
}

func (c *client) handshake(id string, psk []byte, valid bool) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	check(err)
	initiator := join(random(8), u64(0))
	nonce := random(32)
	sa := unhex("00000024010100030300000c01000014800e010003000008020000050000000804000013")
	offer := sa
	if id == "bob" {
		// The first suite only offers AES-128. In proposal 2, group 19 comes
		// first, followed by two candidate PRFs and both GCM key sizes.
		sa[4] = 2
		offer = unhex("02000024010100030300000c01000014800e008003000008020000050000000804000013" +
			"0000003802010005030000080400001303000008020000060300000802000005" +
			"0300000c01000014800e00800000000c01000014800e0100")
	}
	ke := join(u32(19<<16), key.PublicKey().Bytes()[1:])
	initial := c
	sendInit := c.ike
	source := c.conn.RemoteAddr()
	if c.initPort != 0 {
		ip := source.(*net.UDPAddr).IP
		initial = dial(ip.String(), c.initPort, 1, 2)
		defer initial.conn.Close()
		must(initial.conn.LocalAddr().String() != c.conn.LocalAddr().String(), "source port did not change")
		source = &net.UDPAddr{IP: ip, Port: 0} // responder signals mandatory UDP encapsulation
		sendInit = func(request []byte) []byte { initial.write(request); return initial.read() }
	}
	body := join(payload(34, offer), payload(40, ke), payload(41, nonce),
		payload(41, nat(initiator, 16388, initial.conn.LocalAddr())), c.natTail(initiator, initial.conn.RemoteAddr()))
	init := join(header(initiator, 33, 34, 8, 0, len(body)), body)
	response := sendInit(init)
	must(bytes.Equal(sendInit(init), response), "INIT retransmission changed")
	must(len(response) >= 232 && bytes.Equal(response[:8], initiator[:8]) && be.Uint64(response[8:16]) != 0, "bad INIT response")
	c.spis = response[:16]
	peer, err := ecdh.P256().NewPublicKey(join([]byte{4}, response[76:140]))
	check(err)
	nr := response[144:176]
	expected := join(header(c.spis, 33, 34, 32, 0, len(response)-28), payload(34, sa),
		payload(40, join(u32(19<<16), peer.Bytes()[1:])), payload(41, nr),
		payload(41, nat(c.spis, 16388, source)), c.natTail(c.spis, initial.conn.LocalAddr()))
	must(bytes.Equal(response, expected), "bad INIT proposal, key exchange or NAT detection")
	dh, err := key.ECDH(peer)
	check(err)
	nonces := join(nonce, nr)
	material := expand(mac(nonces, dh), join(nonces, c.spis), 168)
	c.skD, c.tx, c.rx = material[:32], material[32:68], material[68:104]
	idi, idr := join([]byte{11, 0, 0, 0}, []byte(id)), join([]byte{11, 0, 0, 0}, []byte("edge"))
	if c.certs != nil {
		idi = join([]byte{2, 0, 0, 0}, []byte(id+".test"))
		idr = join([]byte{2, 0, 0, 0}, []byte("edge.test"))
	}
	auth := proof(psk, init, nr, material[104:136], idi)
	c.rxSPI = random(4)
	c.rxSPI[0] |= 128
	proposal := func(spi []byte) []byte {
		return join(unhex("00000020"), []byte{sa[4], 3, 4, 2}, spi, unhex("0300000c01000014800e01000000000805000000"))
	}
	espOffer := proposal(c.rxSPI)
	if id == "bob" {
		// Use distinct SPIs. The compatible proposal offers ESN and NO_ESN.
		// Successful data transfer confirms use of the SPI from that proposal.
		espOffer = join(unhex("0200002001030402010203040300000c01000014800e00800000000805000000"),
			unhex("0000002802030403"), c.rxSPI, unhex("030000080500000103000008050000000000000c01000014800e0100"))
	}
	selectors := join(payload(45, selector(c.ip)), payload(0, selector(c.target)))
	if c.mobile {
		selectors = join(payload(45, selector(c.ip)), payload(41, selector(c.target)), payload(0, unhex("0000400c")))
	}
	var reply, prefix []byte
	if c.certs != nil {
		reply = c.certAuth(id, valid, init, response, nonce, nr, material, idi, idr, espOffer)
		if !valid {
			return
		}
	} else {
		clear := join(payload(39, idi), payload(33, auth), payload(44, espOffer), selectors)
		c.authRequest = c.sk(35, 1, 35, clear)
		if !valid {
			c.write(join(u32(0), c.authRequest))
			c.expectSilence()
			return
		}
		c.authResponse = c.ike(c.authRequest)
		reply = c.openSK(c.authResponse, 35, 1, 36)
		prefix = join(payload(39, idr), payload(33, proof(psk, response, nonce, material[136:], idr)))
	}
	pos := len(prefix) + 12
	must(len(reply) >= pos+4, "no Child SA")
	c.txSPI = reply[pos : pos+4]
	must(be.Uint32(c.txSPI) >= 256 && hmac.Equal(reply, join(prefix, payload(44, proposal(c.txSPI)), selectors)),
		"wrong responder AUTH, Child SA or selectors")
	child := expand(material[:32], nonces, 72)
	c.txKey, c.rxKey = child[:36], child[36:]
}

// Exercise replacement independently of the C++ codec. Change only the Child
// SPI and keys, keeping the authenticated IKE session and its message counter.
func (c *client) rekey(id uint32, wrongSelector bool) []byte {
	ni := random(32)
	spi := random(4)
	spi[0] |= 128
	for bytes.Equal(spi, c.rxSPI) {
		spi = random(4)
		spi[0] |= 128
	}
	proposal := func(v []byte) []byte {
		return join(unhex("0000002001030402"), v, unhex("0300000c01000014800e01000000000805000000"))
	}
	dst := c.target
	if wrongSelector {
		dst = c.ip
	}
	selectors := join(payload(45, selector(c.ip)), payload(0, selector(dst)))
	body := join(payload(33, join(unhex("03044009"), c.rxSPI)), payload(40, proposal(spi)), payload(44, ni), selectors)
	request := c.sk(36, id, 41, body)
	bad := bytes.Clone(request)
	bad[len(bad)-1] ^= 1
	c.write(join(u32(0), bad))
	c.expectSilence()
	reply := c.ike(request)
	must(bytes.Equal(c.ike(request), reply), "rekey retransmission changed")
	if wrongSelector {
		must(bytes.Equal(c.openSK(reply, 36, id, 41), payload(0, u32(38))), "accepted a changed selector")
		return nil
	}
	clear := c.openSK(reply, 36, id, 33)
	must(len(clear) >= 72, "short rekey response")
	local, nr := clear[12:16], clear[40:72]
	must(be.Uint32(local) >= 256 && !bytes.Equal(local, c.txSPI), "invalid replacement SPI")
	must(bytes.Equal(clear, join(payload(40, proposal(local)), payload(44, nr), selectors)), "bad replacement proposal")
	keys := expand(c.skD, join(ni, nr), 72)
	c.txSPI, c.rxSPI = local, spi
	c.txKey, c.rxKey = keys[:36], keys[36:]
	c.sequence, c.received = 0, 0
	return request
}

func (c *client) rekeyIKE(id uint32) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	check(err)
	ni, spi := random(32), random(8)
	proposal := func(s []byte) []byte {
		return join(unhex("0000002c01010803"), s, unhex("0300000c01000014800e010003000008020000050000000804000013"))
	}
	body := join(payload(40, proposal(spi)), payload(34, ni), payload(0, join(u32(19<<16), key.PublicKey().Bytes()[1:])))
	request := c.sk(36, id, 33, body)
	response := c.ike(request)
	must(bytes.Equal(c.ike(request), response), "IKE rekey retransmission changed")
	clear := c.openSK(response, 36, id, 33)
	must(len(clear) == 156, "IKE rekey response length")
	responder, nr := clear[12:20], clear[52:84]
	must(be.Uint64(responder) != 0 && !bytes.Equal(responder, c.spis[8:]), "responder SPI reused")
	must(bytes.Equal(clear, join(payload(40, proposal(responder)), payload(34, nr), payload(0, join(u32(19<<16), clear[92:])))), "wrong IKE rekey payloads")
	pub, err := ecdh.P256().NewPublicKey(join([]byte{4}, clear[92:]))
	check(err)
	shared, err := key.ECDH(pub)
	check(err)
	c.spis = join(spi, responder)
	keys := expand(mac(c.skD, shared, ni, nr), join(ni, nr, c.spis), 168)
	c.skD, c.tx, c.rx = keys[:32], keys[32:68], keys[68:104]
}

func (c *client) info(id uint32, body, expected []byte) {
	first := byte(0)
	if len(body) > 0 {
		first = 42
		body = payload(0, body)
	}
	request := c.sk(37, id, first, body)
	reply := c.ike(request)
	must(bytes.Equal(c.ike(request), reply), "INFORMATIONAL retransmission changed")
	first = 0
	if len(expected) > 0 {
		first = 42
		expected = payload(0, expected)
	}
	must(bytes.Equal(c.openSK(reply, 37, id, first), expected), "bad DPD or Delete response")
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		sum += uint32(be.Uint16(data[i:]))
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ping(src, dst []byte, seq int) []byte {
	if len(src) == 16 {
		data := join(unhex("800000001234"), u16(seq), []byte("test"))
		pseudo := join(src, dst, u32(uint32(len(data))), u32(58))
		be.PutUint16(data[2:], checksum(join(pseudo, data)))
		return join(unhex("60000000"), u16(len(data)), []byte{58, 64}, src, dst, data)
	}
	header := join(unhex("450000200001400040010000"), src, dst)
	be.PutUint16(header[10:], checksum(header))
	data := join(unhex("080000001234"), u16(seq), []byte("test"))
	be.PutUint16(data[2:], checksum(data))
	return join(header, data)
}

func espBody(ip []byte) []byte {
	next := byte(4)
	if ip[0]>>4 == 6 {
		next = 41
	}
	return join(ip, []byte{1, 2, 2, next})
}

func (c *client) esp(ip []byte) []byte {
	c.sequence++
	return protect(c.txKey, join(c.txSPI, u32(c.sequence)), espBody(ip), c.sequence)
}

func forward(a, b *client, n int) []byte {
	ip := ping(a.ip, b.ip, n)
	request := a.esp(ip)
	a.write(request)
	response := b.read()
	b.received++
	must(bytes.HasPrefix(response, join(b.rxSPI, u32(b.received))), "wrong ESP SPI or sequence")
	must(bytes.Equal(decrypt(b.rxKey, response, 8), espBody(ip)), "unexpected forwarded IP packet")
	return request
}

func exercise(loopback string, port int, alicePSK, bobPSK []byte) {
	wrong := dial(loopback, port, 1, 2)
	defer wrong.conn.Close()
	wrong.handshake("alice", bobPSK, false)
	alice, bob := dial(loopback, port, 1, 2), dial(loopback, port, 2, 1)
	defer alice.conn.Close()
	defer bob.conn.Close()
	alice.handshake("alice", alicePSK, true)
	bob.handshake("bob", bobPSK, true)
	must(!bytes.Equal(alice.txSPI, bob.txSPI), "responder SPI collision")
	packet := forward(alice, bob, 1)
	forward(bob, alice, 2)
	for _, c := range []*client{alice, bob} {
		must(bytes.Equal(c.ike(c.authRequest), c.authResponse), "AUTH retransmission changed")
	}
	alice.write(packet)
	alice.write(alice.esp(ping(address(loopback, 99), bob.ip, 3)))
	forged := alice.esp(ping(alice.ip, bob.ip, 4))
	forged[len(forged)-1] ^= 1
	alice.write(forged)
	forward(alice, bob, 5)
	forward(bob, alice, 6)
	alice.info(2, nil, nil)
	bob.info(2, nil, nil)
	alice.rekey(3, true)
	forward(alice, bob, 7)
	old := *alice
	request := alice.rekey(4, false)
	forward(bob, &old, 8) // Before proof of receipt, the responder still sends on the old pair.
	delayed := forward(&old, bob, 9)
	first := forward(alice, bob, 10)
	forward(bob, alice, 11)
	_ = alice.ike(request)
	old.write(delayed)
	alice.write(first)
	bob.expectSilence() // Neither replay window may reset on retransmission.
	forward(&old, bob, 12)
	forward(bob, alice, 13) // A late old packet must not undo the switch.
	prior := *alice
	alice.rekeyIKE(5)
	alice.info(0, nil, nil)
	prior.info(6, unhex("01000000"), nil)
	alice.write(first)
	old.write(delayed)
	bob.expectSilence()
	forward(bob, alice, 20)
	forward(&old, bob, 21)
	alice.info(1, join(unhex("03040001"), old.rxSPI), join(unhex("03040001"), old.txSPI))
	old.write(old.esp(ping(old.ip, bob.ip, 14)))
	bob.expectSilence()
	forward(alice, bob, 15)
	forward(bob, alice, 16)
	// A further Child rekey must derive its keys from the new SK_d.
	alice.rekey(2, false)
	forward(alice, bob, 22)
	forward(bob, alice, 23)
	alice.info(3, join(unhex("03040001"), alice.rxSPI), join(unhex("03040001"), alice.txSPI))
	alice.write(alice.esp(ping(alice.ip, bob.ip, 17)))
	bob.expectSilence()
	alice.info(4, unhex("01000000"), nil)
	// Keep receiving across a maintenance tick. Require the first response
	// and the cached retransmission for every authenticated request.
	for id := uint32(3); id < 83; id++ {
		bob.info(id, nil, nil)
		time.Sleep(15 * time.Millisecond)
	}
	bob.info(83, unhex("01000000"), nil)
}

func expire(port int, psk []byte) {
	const loopback = "127.0.0.1"
	idle := dial(loopback, port, 1, 2)
	defer idle.conn.Close()
	idle.handshake("alice", psk, true)
	time.Sleep(2500 * time.Millisecond)
	idle.write(join(u32(0), idle.sk(37, 2, 0, nil)))
	idle.expectSilence()
	idle.write(join(u32(0), idle.authRequest))
	idle.expectSilence()
	// A fresh exchange on the same UDP socket must still succeed.
	idle.handshake("alice", psk, true)
	idle.info(2, nil, nil)
	idle.info(3, unhex("01000000"), nil)
}

// Use the node's final application result as the synchronization point. The file watcher
// and an explicit SIGHUP may report at different times, and a parsed file can still be rejected.
func reload(process *os.Process, events <-chan string, accept, rotate bool) {
	check(process.Signal(syscall.SIGHUP))
	deadline := time.After(5 * time.Second)
	signaled, changed := false, false
	for {
		select {
		case line, ok := <-events:
			must(ok, "node stopped during PSK reload")
			switch {
			case strings.Contains(line, "received SIGHUP"):
				signaled = true
			case strings.Contains(line, "IKEv2 pre-shared keys rotated"):
				must(rotate && !changed, "unexpected PSK rotation")
				changed = true
			case signaled && strings.Contains(line, "configuration applied (generation"):
				must(accept && changed == rotate, "unexpected successful PSK reload")
				return
			case signaled && (strings.Contains(line, "configuration not applied") || strings.Contains(line, "configuration reload rejected")):
				must(!accept && !changed, "unexpected PSK reload rejection")
				return
			}
		case <-deadline:
			panic("PSK reload timed out")
		}
	}
}

func rotation(port int, alicePSK, bobPSK []byte, cmd *exec.Cmd, events <-chan string) {
	const loopback = "127.0.0.1"
	alice, bob := dial(loopback, port, 1, 2), dial(loopback, port, 2, 1)
	defer alice.conn.Close()
	defer bob.conn.Close()
	alice.handshake("alice", alicePSK, true)
	bob.handshake("bob", bobPSK, true)
	next := []byte(hex.EncodeToString(random(32)))
	replace := func(name string, psk []byte) {
		path := filepath.Join(cmd.Dir, name+".psk")
		check(os.WriteFile(path+".new", join(psk, []byte("\n")), 0600))
		check(os.Rename(path+".new", path))
	}
	// All changes are made at the original file paths, without editing the TOML.
	replace("alice", alicePSK)
	reload(cmd.Process, events, true, false)
	forward(alice, bob, 10)
	forward(bob, alice, 11)

	// Neither a broken companion key nor assigning each device the other's key
	// may publish a partial update or reset either live session.
	probe := dial(loopback, port, 1, 2)
	defer probe.conn.Close()
	replace("alice", next)
	replace("bob", []byte("short"))
	reload(cmd.Process, events, false, false)
	probe.handshake("alice", next, false)
	forward(alice, bob, 12)
	forward(bob, alice, 13)
	replace("alice", bobPSK)
	replace("bob", alicePSK)
	reload(cmd.Process, events, false, false)
	probe.handshake("alice", bobPSK, false)
	forward(alice, bob, 14)
	replay := forward(bob, alice, 15)

	replace("alice", next)
	replace("bob", bobPSK)
	reload(cmd.Process, events, true, true)
	alice.write(join(u32(0), alice.sk(37, 2, 0, nil)))
	alice.expectSilence()
	alice.write(alice.esp(ping(alice.ip, bob.ip, 16)))
	bob.expectSilence()
	probe.handshake("alice", alicePSK, false)
	bob.info(2, nil, nil)
	probe.handshake("alice", next, true)
	// Bob's old ESP packet was already delivered to Alice before rotation.
	// Neither Bob's replay window nor the outbound sequence may have restarted.
	bob.write(replay)
	probe.expectSilence()
	forward(bob, probe, 17)
	forward(probe, bob, 18)
}

func overlapExpiry(port int, alicePSK, bobPSK []byte) {
	alice, bob := dial("127.0.0.1", port, 1, 2), dial("127.0.0.1", port, 2, 1)
	defer alice.conn.Close()
	defer bob.conn.Close()
	alice.handshake("alice", alicePSK, true)
	bob.handshake("bob", bobPSK, true)
	old := *alice
	alice.rekey(2, false)
	forward(&old, bob, 1)
	// Lose the response and omit Delete. The node must discard the old
	// inbound key and use the replacement for outbound traffic on its own.
	time.Sleep(31 * time.Second)
	old.write(old.esp(ping(old.ip, bob.ip, 2)))
	bob.expectSilence()
	forward(bob, alice, 3)
	forward(alice, bob, 4)
	alice.info(3, join(unhex("03040001"), old.rxSPI), nil)
	alice.info(4, unhex("01000000"), nil)
}

func childDeadline(port int, psk []byte) {
	c := dial("127.0.0.1", port, 1, 2)
	defer c.conn.Close()
	c.handshake("alice", psk, true)
	// Anchor to successful AUTH. The Child-only Delete and a fresh DPD must not
	// extend the IKE key lifetime to the much longer response-cache retention.
	deadline := time.Now().Add(2200 * time.Millisecond)
	c.rekey(2, false)
	c.info(3, join(unhex("03040001"), c.rxSPI), join(unhex("03040001"), c.txSPI))
	c.info(4, nil, nil)
	time.Sleep(time.Until(deadline))
	c.write(join(u32(0), c.sk(37, 5, 0, nil)))
	c.expectSilence()
	c.handshake("alice", psk, true)
	c.info(2, nil, nil)
}

func activeIKE(port int, alice, bob []byte) {
	a := dial("127.0.0.1", port, 1, 2)
	defer a.conn.Close()
	a.handshake("alice", alice, true)
	replay := a.esp(ping(a.ip, a.target, 1))
	a.write(replay)
	request := a.read()
	must(bytes.HasPrefix(request, join(u32(0), header(a.spis, 46, 36, 0, 0, 185), unhex("210000b9"))), "wrong IKE rekey header")
	clear := decrypt(a.rx, request[4:], 32)
	must(len(clear) == 157 && clear[156] == 0, "wrong rekey payload length")
	spi, ni := clear[12:20], clear[52:84]
	proposal := func(s []byte) []byte {
		return join(unhex("0000002c01010803"), s, unhex("0300000c01000014800e010003000008020000050000000804000013"))
	}
	must(bytes.Equal(clear[:156], join(payload(40, proposal(spi)), payload(34, ni), payload(0, join(u32(19<<16), clear[92:156])))), "bad IKE offer")
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	check(err)
	remote, err := ecdh.P256().NewPublicKey(join([]byte{4}, clear[92:156]))
	check(err)
	shared, err := key.ECDH(remote)
	check(err)
	responder, nr := random(8), random(32)
	reply := join(payload(40, proposal(responder)), payload(34, nr), payload(0, join(u32(19<<16), key.PublicKey().Bytes()[1:])), []byte{0})
	answer := join(u32(0), protect(a.tx, join(header(a.spis, 46, 36, 0x28, 0, 185), unhex("210000b9")), reply, 0x80000000))
	bad := bytes.Clone(answer)
	bad[len(bad)-1] ^= 1
	a.write(bad)
	must(bytes.Equal(a.read(), request), "forged IKE response consumed local request")
	a.write(answer)
	del := a.read()
	must(bytes.HasPrefix(del, join(u32(0), header(a.spis, 46, 37, 0, 1, 37), unhex("2a000025"))), "wrong old IKE Delete header")
	must(bytes.Equal(decrypt(a.rx, del[4:], 32), unhex("000000080100000000")), "wrong IKE Delete")
	a.write(join(u32(0), protect(a.tx, join(header(a.spis, 46, 37, 0x28, 1, 29), u32(29)), []byte{0}, 0x80000001)))
	a.spis = join(spi, responder)
	keys := expand(mac(a.skD, shared, ni, nr), join(ni, nr, a.spis), 168)
	a.skD, a.rx, a.tx = keys[:32], keys[32:68], keys[68:104]
	// The original initiator is now the responder, including on its own requests.
	dpd := protect(a.tx, join(header(a.spis, 46, 37, 0, 0, 29), u32(29)), []byte{0}, 1)
	response := a.ike(dpd)
	must(bytes.HasPrefix(response, join(header(a.spis, 46, 37, 0x28, 0, 29), u32(29))) && bytes.Equal(decrypt(a.rx, response, 32), []byte{0}), "IKE roles did not reverse")
	b := dial("127.0.0.1", port, 2, 1)
	defer b.conn.Close()
	b.handshake("bob", bob, true)
	a.write(replay)
	b.expectSilence()
	forward(a, b, 2)
	forward(b, a, 3)
}

func activeRekey(port int, alice, bob []byte) {
	a := dial("127.0.0.1", port, 1, 2)
	defer a.conn.Close()
	a.handshake("alice", alice, true)
	read := func(wire []byte, kind byte, id uint32, first byte) []byte {
		size := len(wire) - 32
		must(bytes.HasPrefix(wire, join(u32(0), header(a.spis, 46, kind, 0, id, size), []byte{first, 0}, u16(size))), "wrong local request")
		clear := decrypt(a.rx, wire[4:], 32)
		must(clear[len(clear)-1] == 0, "unexpected padding")
		return clear[:len(clear)-1]
	}
	answer := func(kind byte, id uint32, first byte, body []byte, iv uint32) []byte {
		size := 29 + len(body)
		aad := join(header(a.spis, 46, kind, 0x28, id, size), []byte{first, 0}, u16(size))
		return join(u32(0), protect(a.tx, aad, join(body, []byte{0}), iv))
	}
	packet := a.read()
	req := read(packet, 36, 0, 41)
	must(bytes.Equal(take(&req, 33), join(unhex("03044009"), a.txSPI)), "wrong REKEY_SA SPI")
	sa := take(&req, 40)
	local := bytes.Clone(sa[8:12])
	must(!bytes.Equal(local, a.txSPI) && be.Uint32(local) >= 256, "reserved replacement SPI")
	ni := take(&req, 44)
	selectors := join(payload(45, selector(a.target)), payload(0, selector(a.ip)))
	must(bytes.Equal(req, selectors), "wrong rekey selector direction")
	remote, nr := random(4), random(32)
	remote[0] |= 128
	copy(sa[8:12], remote)
	prefix := join(payload(40, sa), payload(44, nr))
	a.write(answer(36, 0, 33, join(prefix, payload(45, selector(a.ip)), payload(0, selector(a.target))), 0x80000000))
	must(bytes.Equal(packet, a.read()), "bad selectors consumed the request or changed retry bytes")
	response := answer(36, 0, 33, join(prefix, selectors), 0x80000001)
	a.write(response)
	del := read(a.read(), 37, 1, 42)
	must(bytes.Equal(del, payload(0, join(unhex("03040001"), a.txSPI))), "wrong retiring SPI")
	a.write(answer(37, 1, 42, payload(0, join(unhex("03040001"), a.rxSPI)), 0x80000002))
	keys := expand(a.skD, join(ni, nr), 72)
	old := *a
	a.txSPI, a.rxSPI = local, remote
	a.rxKey, a.txKey = keys[:36], keys[36:]
	b := dial("127.0.0.1", port, 2, 1)
	defer b.conn.Close()
	b.handshake("bob", bob, true)
	forward(a, b, 1)
	forward(b, a, 2)
	a.write(response)
	old.write(old.esp(ping(old.ip, b.ip, 3)))
	b.expectSilence()
	forward(b, a, 4)
	a.info(2, unhex("01000000"), nil)
}

func activeDPD(port int, key []byte) {
	c := dial("127.0.0.1", port, 1, 2)
	defer c.conn.Close()
	c.handshake("alice", key, true)
	probe := func(id uint32) []byte {
		wire := c.read()
		expected := join(u32(0), header(c.spis, 46, 37, 0, id, 29), u32(29))
		must(bytes.HasPrefix(wire, expected), "wrong active DPD message ID")
		must(bytes.Equal(decrypt(c.rx, wire[4:], 32), []byte{0}), "nonempty DPD")
		return wire
	}
	answer := func(id uint32) []byte {
		aad := join(header(c.spis, 46, 37, 0x28, id, 29), u32(29))
		return join(u32(0), protect(c.tx, aad, []byte{0}, 0x80000000+id))
	}
	first := probe(0)
	damaged := answer(0)
	damaged[len(damaged)-1] ^= 1
	c.write(damaged)
	must(bytes.Equal(first, probe(0)), "forged response consumed probe")
	c.write(answer(0))
	second := probe(1)
	c.write(answer(0))
	must(bytes.Equal(second, probe(1)), "stale response consumed new probe")
	c.write(answer(1))
	c.info(2, nil, nil)
	c.info(3, unhex("01000000"), nil)
}

func mobility(port int, alice, bob []byte) {
	a, b := dial("127.0.0.1", port, 1, 2), dial("127.0.0.1", port, 2, 1)
	defer a.conn.Close()
	defer b.conn.Close()
	a.mobile = true
	a.handshake("alice", alice, true)
	b.handshake("bob", bob, true)
	forward(b, a, 1)
	old := a.conn
	next := dial("::1", port, 1, 2)
	defer next.conn.Close()
	// A valid but unrelated request must not be accepted from a new path.
	next.write(join(u32(0), a.sk(37, 2, 0, nil)))
	next.expectSilence()
	a.info(2, nil, nil)
	echo := join(unhex("00004011"), random(16))
	update := join(payload(41, unhex("00004010")), payload(0, echo))
	req := a.sk(37, 3, 41, update)
	ack := next.ike(req)
	must(bytes.Equal(a.openSK(ack, 37, 3, 41), payload(0, echo)), "wrong MOBIKE cookie echo")
	probe := next.read()
	must(bytes.HasPrefix(probe, join(u32(0), header(a.spis, 46, 37, 0, 0, 53), unhex("29000035"))), "missing return routability check")
	clear := decrypt(a.rx, probe[4:], 32)
	must(len(clear) == 25 && bytes.HasPrefix(clear, unhex("0000001800004011")), "malformed COOKIE2")
	aad := join(header(a.spis, 46, 37, 0x28, 0, 53), unhex("29000035"))
	good := join(u32(0), protect(a.tx, aad, clear, 0x80000000))
	clear[10] ^= 1
	next.write(join(u32(0), protect(a.tx, aad, clear, 0x80000001)))
	a.write(good) // A valid proof on the old path is not sufficient.
	forward(b, a, 2)
	next.write(good)
	a.conn = next.conn
	a.info(4, nil, nil)
	forward(b, a, 3)
	forward(a, b, 4)
	check(old.SetWriteDeadline(time.Now().Add(time.Second)))
	_, err := old.Write(a.esp(ping(a.ip, b.ip, 5)))
	check(err)
	b.expectSilence()
	a.info(5, unhex("01000000"), nil)
}

type scenario int

const (
	forwarding scenario = iota
	idleExpiry
	rotatePSKs
	hardDeadline
	overlapDeadline
	probeMode
	activeRekeyMode
	activeIKEMode
	mobilityMode
	certificateMode
	eapMode
	passwordMode
)

func run(binary, loopback string, mode scenario) {
	binary, err := filepath.Abs(binary)
	check(err)
	dir, err := os.MkdirTemp("", "tauedge-ike-")
	check(err)
	defer os.RemoveAll(dir)
	config := fmt.Sprintf(`[node]
id="test"
services=["vpn","vnet"]
[ikev2]
listen=%q
responder_id="edge"
aes_bits=256
mtu=1400
`, net.JoinHostPort("::", "0")+"/udp")
	var pins *certSet
	switch mode {
	case certificateMode, eapMode, passwordMode:
		pins = &certSet{mode: mode, identities: map[string]tls.Certificate{}}
		for _, id := range []string{"edge", "alice", "bob"} {
			pins.issue(dir, id)
		}
		method := "certificate"
		if mode == eapMode {
			method = "eap-tls"
		} else if mode == passwordMode {
			method = "eap-mschapv2"
		}
		config = strings.Replace(config, `responder_id="edge"`, `responder_id="edge.test"`, 1)
		config += fmt.Sprintf(`id_type="fqdn"
init_port=0
partner_dns=true
auth=%q
certificate_path="edge.pem"
key_path="edge.key"
`, method)
	case idleExpiry:
		config += "idle_timeout=\"2s\"\n"
	case activeIKEMode:
		config += "ike_rekey_interval=\"1s\"\n"
	case activeRekeyMode:
		config += "child_rekey_interval=\"1s\"\n"
	case mobilityMode:
		config += "mobike=true\n"
	case probeMode:
		config += "dpd_interval=\"1s\"\nidle_timeout=\"8s\"\n"
	case overlapDeadline:
		config += "idle_timeout=\"90s\"\n"
	case hardDeadline:
		config += "idle_timeout=\"2s\"\nlifetime=\"2s\"\n"
	}
	add := func(id, device, partner string, host int) []byte {
		psk := []byte(hex.EncodeToString(random(32)))
		if pins == nil {
			check(os.WriteFile(filepath.Join(dir, id+".psk"), join(psk, []byte("\n")), 0600))
		}
		identity := id
		if pins != nil {
			identity += ".test"
		}
		config += fmt.Sprintf(`[[ikev2.peers]]
account_id="team"
device_id=%q
partner=%q
key_id=%q
address=%q
`, device, partner, identity, address(loopback, byte(host)).String())
		if pins == nil {
			config += fmt.Sprintf("psk_file=%q\n", id+".psk")
		} else if mode == passwordMode {
			check(os.WriteFile(filepath.Join(dir, id+".pass"), []byte("tauedge-loopback-only-"+id+"-test-secret"), 0600))
			config += fmt.Sprintf("password_file=%q\n", id+".pass")
		} else {
			config += fmt.Sprintf("certificate_path=%q\n", id+".pem")
		}
		return psk
	}
	alice := add("alice", "phone", "laptop", 1)
	bob := add("bob", "laptop", "phone", 2)
	check(os.WriteFile(filepath.Join(dir, "node.toml"), []byte(config), 0600))
	timeout := 30 * time.Second
	if mode == overlapDeadline {
		timeout = 55 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-c", "node.toml")
	cmd.Dir = dir
	pipe, err := cmd.StdoutPipe()
	check(err)
	cmd.Stderr = cmd.Stdout
	check(cmd.Start())
	done := make(chan error, 1)
	ready := make(chan int, 1)
	var initPort int
	events := make(chan string, 32)
	stop := make(chan struct{})
	go func() {
		scan := bufio.NewScanner(pipe)
		for scan.Scan() {
			line := scan.Text()
			if strings.Contains(line, "error") {
				fmt.Fprintln(os.Stderr, line)
			}
			if mode == rotatePSKs || pins != nil {
				select {
				case events <- line:
				case <-stop:
				}
			}
			if _, tail, ok := strings.Cut(line, "IKEv2 INIT listening on IPv4+IPv6 port "); ok {
				value, _, _ := strings.Cut(tail, " ")
				initPort, _ = strconv.Atoi(value)
			}
			if _, tail, ok := strings.Cut(line, "IKEv2 listening on IPv4+IPv6 port "); ok {
				value, _, _ := strings.Cut(tail, " ")
				port, err := strconv.Atoi(value)
				if err == nil && port > 0 && port <= 65535 {
					select {
					case ready <- port:
					default:
					}
				}
			}
		}
		close(events)
		done <- cmd.Wait()
		close(done)
	}()
	defer func() {
		close(stop)
		if runtime.GOOS == "windows" {
			// os.Process.Signal cannot deliver POSIX signals on Windows.
			check(cmd.Process.Kill())
			<-done
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			check(err)
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			panic("node shutdown timed out")
		}
	}()
	select {
	case port := <-ready:
		switch mode {
		case certificateMode, eapMode, passwordMode:
			bad := dial(loopback, port, 1, 2)
			defer bad.conn.Close()
			bad.certs = pins
			bad.fixedSignature = true
			bad.handshake("alice", nil, false)
			// An otherwise valid proof from a different registered device must fail.
			bad.wrongPin = true
			bad.handshake("alice", nil, false)
			a, b := dial(loopback, port, 1, 2), dial(map[string]string{"::1": "127.0.0.1", "127.0.0.1": "::1"}[loopback], port, 2, 1)
			defer a.conn.Close()
			defer b.conn.Close()
			a.certs, b.certs = pins, pins
			must(initPort > 0 && initPort != port, "missing dedicated initial port")
			a.initPort, b.initPort = initPort, initPort
			b.ip, b.target = a.target, a.ip
			a.handshake("alice", nil, true)
			b.handshake("bob", nil, true)
			forward(a, b, 1)
			forward(b, a, 2)
			// Replaying the next authenticated request from another port must not move an established SA.
			req := a.sk(37, a.nextID, 0, nil)
			bad.write(join(u32(0), req))
			bad.expectSilence()
			a.info(a.nextID, nil, nil)
			b.info(b.nextID, nil, nil)
			// Failed reauthentication must leave the current SA usable. A
			// successful fresh AUTH replaces it and invalidates its ESP keys.
			bad.handshake("alice", nil, false)
			forward(a, b, 5)
			replacement := dial(loopback, port, 1, 2)
			defer replacement.conn.Close()
			replacement.certs, replacement.initPort = pins, initPort
			replacement.fixedSignature = true
			replacement.handshake("alice", nil, true)
			a.write(a.esp(ping(a.ip, b.ip, 6)))
			b.expectSilence()
			a = replacement
			forward(a, b, 7)
			forward(b, a, 8)
			if runtime.GOOS == "windows" {
				return // only the following SIGHUP reload checks are POSIX-only
			}
			reload(cmd.Process, events, true, false)
			// Reject a valid but changed pin on reload. Preserve established sessions.
			if mode == passwordMode {
				check(os.WriteFile(filepath.Join(dir, "alice.pass"), []byte(hex.EncodeToString(random(32))), 0600))
			} else {
				pins.issue(dir, "alice")
			}
			reload(cmd.Process, events, false, false)
			forward(a, b, 3)
			forward(b, a, 4)
		case activeIKEMode:
			activeIKE(port, alice, bob)
		case activeRekeyMode:
			activeRekey(port, alice, bob)
		case mobilityMode:
			mobility(port, alice, bob)
		case probeMode:
			activeDPD(port, alice)
		case forwarding:
			exercise(loopback, port, alice, bob)
		case idleExpiry:
			expire(port, alice)
		case rotatePSKs:
			rotation(port, alice, bob, cmd, events)
		case hardDeadline:
			childDeadline(port, alice)
		case overlapDeadline:
			overlapExpiry(port, alice, bob)
		}
	case err := <-done:
		panic(fmt.Sprintf("node stopped before listening: %v", err))
	case <-time.After(8 * time.Second):
		panic("node startup timed out")
	}
}

// A loopback-only partner for OS IPsec clients. Only echo 16-byte UDP challenges
// from the paired address. The OS must route the reply through its installed SA.
func partner(portText, file string) {
	port, err := strconv.Atoi(portText)
	check(err)
	must(port > 0 && port <= 65535, "invalid lab port")
	psk, err := os.ReadFile(file)
	check(err)
	b := dial("127.0.0.1", port, 2, 1)
	defer b.conn.Close()
	b.handshake("bob", bytes.TrimSuffix(psk, []byte("\n")), true)
	fmt.Println("partner ready")
	deadline := time.Now().Add(90 * time.Second)
	for {
		check(b.conn.SetReadDeadline(deadline))
		wire := make([]byte, 2048)
		n, err := b.conn.Read(wire)
		check(err)
		if n < 8 || !bytes.Equal(wire[:4], b.rxSPI) {
			continue
		}
		raw := decrypt(b.rxKey, wire[:n], 8)
		seq := be.Uint32(wire[4:8])
		if seq <= b.received {
			continue
		}
		b.received = seq
		if len(raw) != 48 || raw[46] != 2 || raw[47] != 4 {
			continue
		}
		ip := raw[:44]
		if ip[0] != 0x45 || ip[9] != 17 || be.Uint16(ip[2:]) != 44 || checksum(ip[:20]) != 0 ||
			!bytes.Equal(ip[12:16], b.target) || !bytes.Equal(ip[16:20], b.ip) ||
			be.Uint16(ip[22:]) != 10987 || be.Uint16(ip[24:]) != 24 {
			continue
		}
		// Swapping both addresses and ports preserves the IP and UDP checksums.
		copy(ip[12:16], b.ip)
		copy(ip[16:20], b.target)
		ip[20], ip[21], ip[22], ip[23] = ip[22], ip[23], ip[20], ip[21]
		b.write(b.esp(ip))
		fmt.Println("authenticated ESP challenge echoed")
	}
}

func main() {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintln(os.Stderr, "IKEv2 test failed:", err)
			debug.PrintStack()
			os.Exit(1)
		}
	}()
	if len(os.Args) == 4 && os.Args[1] == "--partner" {
		partner(os.Args[2], os.Args[3])
		return
	}
	must(len(os.Args) == 2, "expected a full tauedge binary path")
	run(os.Args[1], "127.0.0.1", passwordMode)
	fmt.Println("IKEv2 EAP-MSCHAPv2, wrong credentials, wrong MSK, reauthentication and ESP passed")
	run(os.Args[1], "127.0.0.1", activeIKEMode)
	fmt.Println("IKEv2 active IKE rekey, role reversal, DPD, ESP replay window and replacement SA passed")
	run(os.Args[1], "127.0.0.1", activeRekeyMode)
	fmt.Println("IKEv2 active Child rekey, selector checks, retransmission and deletion passed")
	run(os.Args[1], "127.0.0.1", mobilityMode)
	fmt.Println("IKEv2 MOBIKE cross-family path validation and stale ESP rejection passed")
	run(os.Args[1], "127.0.0.1", probeMode)
	fmt.Println("IKEv2 active DPD, forged and stale responses and independent counters passed")
	run(os.Args[1], "127.0.0.1", certificateMode)
	fmt.Println("IKEv2 ECDSA mutual pins, invalid signature and cross-family ESP passed")
	run(os.Args[1], "::1", eapMode)
	fmt.Println("IKEv2 EAP-TLS 1.3, fragmented records, invalid MSK and cross-family ESP passed")
	run(os.Args[1], "127.0.0.1", forwarding)
	// The two-second idle policy belongs only to the expiry test. A busy runner
	// may pause either end during the multi-stage IPv4 or IPv6 exchange.
	run(os.Args[1], "127.0.0.1", idleExpiry)
	fmt.Println("IKEv2 IPv4 loopback passed (PSK, NAT-T, ESP, IKE and Child rekey, retransmissions, DPD, Delete and idle expiry)")
	if runtime.GOOS != "windows" {
		run(os.Args[1], "127.0.0.1", rotatePSKs)
		fmt.Println("IKEv2 SIGHUP passed (atomic PSK rotation, selective revocation and retained replay window)")
	}
	run(os.Args[1], "127.0.0.1", hardDeadline)
	fmt.Println("IKEv2 hard lifetime after Child rekey and Delete passed")
	run(os.Args[1], "127.0.0.1", overlapDeadline)
	fmt.Println("IKEv2 previous Child expiry without Delete passed")
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		fmt.Println("Skipping IPv6 loopback:", err)
		return
	}
	check(probe.Close())
	run(os.Args[1], "::1", forwarding)
	fmt.Println("IKEv2 IPv6 loopback passed (PSK, NAT-T, ESP, IKE and Child rekey, retransmissions, DPD and Delete)")
}

type certSet struct {
	mode       scenario
	identities map[string]tls.Certificate
}

func (s *certSet) issue(dir, id string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	leaf := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(random(16)), DNSNames: []string{id + ".test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &k.PublicKey, k)
	check(err)
	leaf, err = x509.ParseCertificate(der)
	check(err)
	s.identities[id] = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	check(os.WriteFile(filepath.Join(dir, id+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	if id == "edge" {
		key, err := x509.MarshalPKCS8PrivateKey(k)
		check(err)
		check(os.WriteFile(filepath.Join(dir, "edge.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	}
}

func (c *client) natTail(spis []byte, addr net.Addr) []byte {
	end := nat(spis, 16389, addr)
	if c.certs == nil || c.fixedSignature {
		return payload(0, end)
	}
	return join(payload(41, end), payload(0, unhex("0000402f0002")))
}

func take(buf *[]byte, next byte) []byte {
	b := *buf
	must(len(b) >= 4 && b[0] == next, "unexpected IKE_AUTH payload type")
	n := int(be.Uint16(b[2:]))
	must(n >= 4 && n <= len(b), "invalid IKE_AUTH length")
	*buf = b[n:]
	return b[4:n]
}

// Require byte-for-byte retransmissions throughout multi-round authentication.
func (c *client) authRound(first byte, body []byte, want byte, valid bool) []byte {
	req := c.sk(35, c.nextID, first, body)
	if !valid {
		c.write(join(u32(0), req))
		c.expectSilence()
		return nil
	}
	if c.nextID == 2 {
		// An unauthenticated datagram must not destroy an in-progress TLS method.
		damaged := bytes.Clone(req)
		damaged[len(damaged)-1] ^= 1
		c.write(join(u32(0), damaged))
	}
	resp := c.ike(req)
	must(bytes.Equal(resp, c.ike(req)), "changed IKE_AUTH retransmission")
	out := c.openSK(resp, 35, c.nextID, want)
	c.nextID++
	return out
}

// RFC 2759 and 3079 loopback-only fixtures for the two public test
// passwords created above. No credential input or external connections.
func (c *client) passwordExchange(id string, start []byte) []byte {
	must(len(start) > 26 && start[4] == 26 && start[5] == 1 && start[9] == 16, "missing MSCHAPv2 challenge")
	user := []byte(id + ".test")
	hash, twice := unhex("574cef76663c272cefe42f294dd7588c"), unhex("43dbfb90478cd692bbf723466e069428")
	if id == "bob" || c.wrongPin {
		hash, twice = unhex("1eeb2cfdfb16012af1bfe188912e569b"), unhex("1c15ba9f2fb23478823e4e97a55693ed")
	}
	sum := func(parts ...[]byte) []byte {
		v := sha1.Sum(join(parts...))
		return v[:]
	}
	peer := random(16)
	challenge := sum(peer, start[10:26], user)[:8]
	padded := join(hash, make([]byte, 5))
	proof := make([]byte, 24)
	for i := 0; i < 3; i++ {
		v := be.Uint64(join(padded[7*i:7*i+7], []byte{0}))
		k := make([]byte, 8)
		for j := range k {
			k[j] = byte(v>>(56-7*j)) & 0xfe
		}
		block, err := des.NewCipher(k)
		check(err)
		block.Encrypt(proof[i*8:], challenge)
	}
	response := join([]byte{2, 1}, u16(59+len(user)), []byte{26, 2, 1}, u16(54+len(user)), []byte{49}, peer, make([]byte, 8), proof, []byte{0}, user)
	out := c.authRound(48, payload(0, response), 48, !c.wrongPin)
	if c.wrongPin {
		return nil
	}
	auth := sum(twice, proof, []byte("Magic server to client signing constant"))
	expected := fmt.Sprintf("S=%X", sum(auth, challenge, []byte("Pad to make it do more than one iteration")))
	success := take(&out, 0)
	must(len(success) >= 9 && success[5] == 3 && string(success[9:]) == expected, "invalid server credential proof")
	out = c.authRound(48, payload(0, unhex("020200061a03")), 48, true)
	must(bytes.Equal(take(&out, 0), unhex("03020004")), "EAP did not finish")
	master := sum(twice, proof, []byte("This is the MPPE Master Key"))[:16]
	session := func(first, second string) []byte {
		label := fmt.Sprintf("On the client side, this is the %s key; on the server side, it is the %s key.", first, second)
		return sum(master, make([]byte, 40), []byte(label), bytes.Repeat([]byte{0xf2}, 40))[:16]
	}
	return join(session("send", "receive"), session("receive", "send"), make([]byte, 32))
}

func (c *client) certAuth(id string, valid bool, init, response, nonce, nr, keys, idi, idr, offer []byte) []byte {
	me, server := c.certs.identities[id], c.certs.identities["edge"].Leaf
	if c.wrongPin {
		me = c.certs.identities["bob"]
	}
	alg := unhex("0e0000000c300a06082a8648ce3d040302")
	if c.fixedSignature {
		alg = unhex("09000000")
	}
	eap := c.certs.mode == eapMode || c.certs.mode == passwordMode
	c.nextID = 1
	// Request both address families, with a different IPv4 hint and broad selectors.
	// Verify only the configured host pair is installed, even after many EAP rounds.
	cp := unhex("0100000000010004c0000201000800000002000000030000000a0000")
	all4 := unhex("070000100000ffff00000000ffffffff")
	all6 := join(unhex("080000280000ffff"), make([]byte, 16), bytes.Repeat([]byte{255}, 16))
	anyIP := join(u32(2<<24), all4, all6)
	selectors := join(payload(45, anyIP), payload(0, anyIP))
	expected := join(unhex("0200000000010004"), c.ip, unhex("00020004ffffffff00030004"), c.target)
	if len(c.ip) == 16 {
		expected = join(unhex("0200000000080011"), c.ip, []byte{128}, unhex("000a0010"), c.target)
	}
	first := join(payload(38, idi), payload(36, []byte{4}), payload(47, idr))
	next := byte(48)
	if !eap {
		next = 47
		hash := sha256.Sum256(join(init, nr, mac(keys[104:136], idi)))
		var sig []byte
		if c.fixedSignature {
			r, s, err := ecdsa.Sign(rand.Reader, me.PrivateKey.(*ecdsa.PrivateKey), hash[:])
			check(err)
			sig = join(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32)))
		} else {
			var err error
			sig, err = ecdsa.SignASN1(rand.Reader, me.PrivateKey.(*ecdsa.PrivateKey), hash[:])
			check(err)
		}
		if !valid && !c.wrongPin {
			sig[len(sig)-1] ^= 1
		}
		first = join(payload(37, idi), payload(38, join([]byte{4}, me.Leaf.Raw)), payload(36, []byte{4}), payload(39, idr), payload(47, join(alg, sig)))
	}
	reply := c.authRound(35, join(first, payload(33, cp), payload(44, offer), selectors), 36, valid || eap)
	if !valid && !eap {
		return nil
	}
	must(bytes.Equal(take(&reply, 37), idr), "wrong certificate identity")
	must(bytes.Equal(take(&reply, 39), join([]byte{4}, server.Raw)), "wrong server pin")
	sig := take(&reply, next)
	hash := sha256.Sum256(join(response, nonce, mac(keys[136:], idr)))
	must(bytes.HasPrefix(sig, alg), "unexpected signature method")
	if c.fixedSignature {
		must(len(sig) == 68 && ecdsa.Verify(server.PublicKey.(*ecdsa.PublicKey), hash[:], new(big.Int).SetBytes(sig[4:36]), new(big.Int).SetBytes(sig[36:])), "bad fixed-width server signature")
	} else {
		must(ecdsa.VerifyASN1(server.PublicKey.(*ecdsa.PublicKey), hash[:], sig[len(alg):]), "bad server signature")
	}
	if !eap {
		must(bytes.Equal(take(&reply, 33), expected), "wrong assigned internal address")
		return reply
	}
	start := take(&reply, 0)
	must(len(reply) == 0, "premature Child SA")
	var key []byte
	if c.certs.mode == passwordMode {
		key = c.passwordExchange(id, start)
	} else {
		must(bytes.Equal(start, unhex("010100060d20")), "bad EAP-TLS start")
		key = c.tlsExchange(me, server)
	}
	if c.wrongPin {
		return nil
	}
	if !valid {
		key[0] ^= 1
	}
	reply = c.authRound(39, payload(0, proof(key, init, nr, keys[104:136], idi)), 39, valid)
	if !valid {
		return nil
	}
	must(hmac.Equal(take(&reply, 47), proof(key, response, nonce, keys[136:], idr)), "bad responder MSK proof")
	must(bytes.Equal(take(&reply, 33), expected), "wrong EAP internal address")
	return reply
}

func (c *client) tlsExchange(me tls.Certificate, server *x509.Certificate) []byte {
	roots := x509.NewCertPool()
	roots.AddCert(server)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	check(a.SetDeadline(time.Now().Add(5 * time.Second)))
	check(b.SetDeadline(time.Now().Add(5 * time.Second)))
	conn := tls.Client(a, &tls.Config{ServerName: "edge.test", RootCAs: roots, Certificates: []tls.Certificate{me}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
	type outcome struct {
		key []byte
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		defer a.Close()
		var one [1]byte
		_, err := io.ReadFull(conn, one[:])
		if err != nil || one[0] != 0 {
			done <- outcome{nil, fmt.Errorf("protected success: %x, %v", one, err)}
			return
		}
		state := conn.ConnectionState()
		key, err := state.ExportKeyingMaterial("EXPORTER_EAP_TLS_Key_Material", []byte{13}, 128)
		done <- outcome{key, err}
	}()
	id := byte(1)
	rejectFlight := false
	exchange := func(flags byte, part []byte) []byte {
		p := join([]byte{2, id}, u16(6+len(part)), []byte{13, flags}, part)
		reply := c.authRound(48, payload(0, p), 48, !rejectFlight)
		if rejectFlight {
			return nil
		}
		msg := take(&reply, 0)
		must(len(reply) == 0 && len(msg) >= 4 && int(be.Uint16(msg[2:])) == len(msg), "bad EAP framing")
		if msg[0] == 3 {
			must(bytes.Equal(msg, []byte{3, id, 0, 4}), "bad EAP success")
			return nil
		}
		id++
		must(len(msg) >= 6 && msg[0] == 1 && msg[1] == id && msg[4] == 13, "bad EAP request")
		return msg[5:]
	}
	for flight := 0; flight < 2; flight++ {
		buf := make([]byte, 65536)
		n, err := b.Read(buf)
		check(err)
		buf = buf[:n]
		// Force client-side fragmentation even for a short certificate chain.
		for len(buf) > 192 {
			part := buf[:192]
			flags := byte(0x40)
			if len(buf) == n {
				flags |= 0x80
				part = join(u32(uint32(n)), part)
			}
			must(bytes.Equal(exchange(flags, part), []byte{0}), "missing EAP fragment ACK")
			buf = buf[192:]
		}
		rejectFlight = flight == 1 && c.wrongPin
		chunk := exchange(0, buf)
		if rejectFlight {
			return nil
		}
		must(len(chunk) > 1, "empty EAP-TLS flight")
		size := len(chunk) - 1
		if chunk[0] == 0xc0 {
			size = int(be.Uint32(chunk[1:]))
			chunk = join([]byte{0x40}, chunk[5:])
		}
		var wire []byte
		for {
			must(len(chunk) > 1 && (chunk[0] == 0x40 || chunk[0] == 0), "bad fragment flags")
			wire = append(wire, chunk[1:]...)
			if chunk[0] == 0 {
				break
			}
			chunk = exchange(0, nil)
		}
		must(len(wire) == size, "fragmented length mismatch")
		_, err = b.Write(wire)
		check(err)
	}
	result := <-done
	check(result.err)
	must(exchange(0, nil) == nil, "expected EAP-Success")
	return result.key[:64]
}
