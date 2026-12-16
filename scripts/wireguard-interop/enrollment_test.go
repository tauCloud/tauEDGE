package interop

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

type profile struct {
	Endpoints []struct {
		Address []string
		Private string `json:"private_key"`
		Peers   []struct {
			Public  string   `json:"public_key"`
			Allowed []string `json:"allowed_ips"`
		}
	}
	Outbounds []struct{ Tag string }
	Route     struct {
		Rules []struct {
			Outbound string
			CIDR     []string `json:"ip_cidr"`
		}
	}
}

func TestEnrollment(t *testing.T) {
	dir := t.TempDir()
	binary := binaryPath(t)
	write := func(file string, value string) {
		t.Helper()
		check(t, os.WriteFile(filepath.Join(dir, file), []byte(value), 0600))
	}
	cmd := func(action string, args ...string) *exec.Cmd {
		c := exec.Command(binary, append([]string{"enroll", action, "settings.json"}, args...)...)
		c.Dir = dir
		return c
	}
	admin := func(action string, args ...string) string {
		t.Helper()
		c := cmd(action, args...)
		c.Stderr = os.Stderr
		out, err := c.Output()
		check(t, err)
		return string(out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	check(t, l.Close())
	service, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer service.Close()
	servicePort := service.Addr().(*net.TCPAddr).Port
	servers := []*ecdh.PrivateKey{key(t), key(t)}
	b64 := base64.StdEncoding.EncodeToString
	settings := func(first, second uint16) string {
		return fmt.Sprintf(`{"public_url":"https://enroll.example","port":%d,"state_file":"state.json",
        "accounts":[{"id":"alice","capacity":2,"profile":"alice.json","share_tcp_ports":[%d]},{"id":"bob","capacity":1,"profile":"bob.json"}],
        "networks":[{"tag":"one","subnet":"10.23.0.0/24","upstream_routes":["10.77.1.0/24"],"server":"127.0.0.1","server_port":%d,"public_key":"%s"},
        {"tag":"two","subnet":"10.23.1.0/24","server":"127.0.0.1","server_port":%d,"public_key":"%s"}]}`,
			port, servicePort, first, b64(servers[0].PublicKey().Bytes()), second, b64(servers[1].PublicKey().Bytes()))
	}
	write("settings.json", settings(51820, 51821))
	template := `{"outbounds":[{"type":"direct","tag":"first"},{"type":"direct","tag":"second"},{"type":"direct","tag":"third"}],"route":{"rules":[{"ip_cidr":["192.0.2.0/24"],"outbound":"third"}]}}`
	write("alice.json", template)
	write("bob.json", `{"outbounds":[{"type":"direct","tag":"bob"}]}`)
	admin("init")
	if cmd("init").Run() == nil {
		t.Fatal("overwrote enrollment state")
	}
	info, err := os.Stat(filepath.Join(dir, "state.json"))
	check(t, err)
	if info.Mode().Perm()&0077 != 0 {
		t.Fatal("state readable by other users")
	}
	links := strings.Fields(admin("links"))
	if len(links) != 4 || links[1] == links[3] {
		t.Fatal("expected two separate invitations")
	}
	// Install the public peer tables before either user joins.
	nodes := make([]*runningNode, 2)
	paths := make([]string, 2)
	const prefix = "[node]\nid=\"vpn\"\nservices=[\"vpn\",\"vnet\"]\n[wireguard]\nlisten=\"127.0.0.1:0/udp\"\nprivate_key_file=\"private\"\n"
	for n, tag := range []string{"one", "two"} {
		peerDir := t.TempDir()
		check(t, os.WriteFile(filepath.Join(peerDir, "private"), []byte(b64(servers[n].Bytes())), 0600))
		paths[n] = filepath.Join(peerDir, "node.toml")
		config := prefix + admin("peers", tag)
		check(t, os.WriteFile(filepath.Join(peerDir, "node.toml"), []byte(config), 0600))
		if strings.Contains(config, "node_routes") != (n == 0) {
			t.Fatal("upstream grants must be scoped to the selected network")
		}
		nodes[n] = startNode(t, binary, peerDir)
	}
	write("settings.json", settings(netip.MustParseAddrPort(nodes[0].address).Port(), netip.MustParseAddrPort(nodes[1].address).Port()))
	startWeb := func() *exec.Cmd {
		web := cmd("serve")
		web.Stderr = os.Stderr
		check(t, web.Start())
		t.Cleanup(func() {
			if web.ProcessState == nil {
				_ = web.Process.Kill()
				_ = web.Wait()
			}
		})
		for i := 0; i < 100; i++ {
			c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if e == nil {
				c.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		return web
	}
	web := startWeb()
	httpClient := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	request := func(link, body string, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req, err := http.NewRequest(method, strings.Replace(link, "https://enroll.example", "http://"+addr, 1), strings.NewReader(body))
		check(t, err)
		req.Header.Set("Accept", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal("enrollment HTTP request failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("HTTP status %d, expected %d with no-store", resp.StatusCode, want)
		}
		data, err := io.ReadAll(resp.Body)
		check(t, err)
		return string(data)
	}
	ticket := func(link string) string {
		page := request(link, "", 200)
		match := regexp.MustCompile("name=claim value='([0-9a-f]{64})'").FindStringSubmatch(page)
		if match == nil {
			t.Fatal("missing registration form")
		}
		return "claim=" + match[1]
	}
	first := ticket(links[1])
	write("alice.json", "{")
	request(links[1], first, 503)
	write("alice.json", template)
	if admin("list") != "" {
		t.Fatal("GET used a slot")
	}
	request(links[1], "claim=x", 400)
	request("https://enroll.example/sub/"+strings.Repeat("0", 64), "", 404)
	var profiles []profile
	var configs []string
	var urls []string
	for i, link := range []string{links[1], links[1], links[3]} {
		claim := first
		if i > 0 {
			claim = ticket(link)
		}
		raw := request(link, claim, 200)
		if request(link, claim, 200) != raw {
			t.Fatal("registration retry allocated a second slot")
		}
		var reply struct{ Subscription string }
		check(t, json.Unmarshal([]byte(raw), &reply))
		urls = append(urls, reply.Subscription)
		data := request(reply.Subscription, "", 200)
		var p profile
		check(t, json.Unmarshal([]byte(data), &p))
		configs = append(configs, data)
		offset := 1 // Reject unshared inbound services.
		if i < 2 {
			offset++
		}
		if len(p.Endpoints) != 2 || p.Endpoints[0].Private == p.Endpoints[1].Private ||
			p.Route.Rules[offset].Outbound != "tau-vnet-one" || p.Route.Rules[offset+1].Outbound != "tau-vnet-two" {
			t.Fatal("incomplete device profile")
		}
		if strings.Join(p.Endpoints[0].Peers[0].Allowed, ",") != "10.23.0.0/24,10.77.1.0/24" || strings.Join(p.Route.Rules[offset].CIDR, ",") != "10.23.0.0/24,10.77.1.0/24" {
			t.Fatal("upstream routes missing from client")
		}
		if i < 2 && (len(p.Outbounds) != 4 || p.Route.Rules[offset+2].Outbound != "third") || i == 2 && p.Outbounds[0].Tag != "bob" {
			t.Fatal("account template changed")
		}
		if path := os.Getenv("SING_BOX_BIN"); path != "" {
			write("client.json", data)
			validate := exec.Command(path, "check", "-c", filepath.Join(dir, "client.json"))
			validate.Stderr = os.Stderr
			check(t, validate.Run())
		}
		profiles = append(profiles, p)
	}
	if path := os.Getenv("SING_BOX_BIN"); path != "" {
		t.Run("sing-box", func(t *testing.T) { checkServices(t, path, configs[:2], service) })
	}
	request(links[1], ticket(links[1]), 409)
	check(t, web.Process.Signal(syscall.SIGTERM))
	check(t, web.Wait())
	startWeb()
	var clients [][]*tuntest.ChannelTUN
	for n, node := range nodes {
		var tun []*tuntest.ChannelTUN
		var ip []netip.Addr
		for i, p := range profiles {
			endpoint := p.Endpoints[n]
			priv, err := base64.StdEncoding.DecodeString(endpoint.Private)
			check(t, err)
			secret, err := ecdh.X25519().NewPrivateKey(priv)
			check(t, err)
			pub, err := base64.StdEncoding.DecodeString(endpoint.Peers[0].Public)
			check(t, err)
			tun = append(tun, client(t, secret, pub, make([]byte, 32), node.address))
			ip = append(ip, netip.MustParsePrefix(endpoint.Address[0]).Addr())
			if ip[i].String() != fmt.Sprintf("10.23.%d.%d", n, 11+i%2) {
				t.Fatal("wrong address")
			}
		}
		clients = append(clients, tun)
		verify(t, tun[0], tun[1], ping(ip[1], ip[0]))
		verify(t, tun[1], tun[0], ping(ip[0], ip[1]))
		send(t, tun[2], ping(ip[1], ip[2]))
		select {
		case <-tun[1].Inbound:
			t.Fatal("cross-account delivery")
		case <-time.After(150 * time.Millisecond):
		}
	}
	write("alice.json", strings.Replace(template, "first", "updated", 1))
	var changed profile
	check(t, json.Unmarshal([]byte(request(urls[1], "", 200)), &changed))
	if changed.Outbounds[0].Tag != "updated" || changed.Endpoints[1].Private != profiles[1].Endpoints[1].Private ||
		changed.Endpoints[0].Address[0] != profiles[1].Endpoints[0].Address[0] {
		t.Fatal("profile refresh lost identity")
	}
	admin("rotate", "bob")
	request(links[3], "", 404)
	request(urls[2], "", 200)
	old := admin("peers", "one")
	admin("revoke", "alice", "device-11")
	request(urls[0], "", 404)
	request(links[1], "", 404)
	request(urls[1], "", 200)
	if old == admin("peers", "one") {
		t.Fatal("revocation did not replace peer key")
	}
	for i, tag := range []string{"one", "two"} {
		check(t, os.WriteFile(paths[i]+".new", []byte(prefix+admin("peers", tag)), 0600))
		check(t, os.Rename(paths[i]+".new", paths[i]))
		check(t, nodes[i].process.Signal(syscall.SIGHUP))
		nodes[i].waitFor(t, "WireGuard keys rotated")
		from := netip.MustParsePrefix(profiles[0].Endpoints[i].Address[0]).Addr()
		to := netip.MustParsePrefix(profiles[1].Endpoints[i].Address[0]).Addr()
		send(t, clients[i][0], ping(to, from))
		select {
		case <-clients[i][1].Inbound:
			t.Fatal("revoked device still reaches its peer")
		case <-time.After(150 * time.Millisecond):
		}
	}
	check(t, os.Chmod(filepath.Join(dir, "state.json"), 0644))
	request(urls[1], "", 503)
	check(t, os.Chmod(filepath.Join(dir, "state.json"), 0600))
	write("state.json", "{}")
	request(urls[1], "", 503)
}

// Only replace the privileged TUN capture with a loopback SOCKS listener.
// Both userspace endpoints and the service rules come from the subscriptions.
func checkServices(t *testing.T, binary string, configs []string, service net.Listener) {
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "through both peers")
	})}
	go server.Serve(service)
	defer server.Close()
	blocked := httptest.NewServer(server.Handler)
	defer blocked.Close()
	var clients []*http.Client
	for _, data := range configs {
		var config map[string]any
		check(t, json.Unmarshal([]byte(data), &config))
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		check(t, err)
		addr := listener.Addr()
		check(t, listener.Close())
		config["log"] = map[string]string{"level": "error"}
		config["inbounds"] = []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": addr.(*net.TCPAddr).Port}}
		config["route"].(map[string]any)["auto_detect_interface"] = false
		cfg, err := json.Marshal(config)
		check(t, err)
		path := filepath.Join(t.TempDir(), "client.json")
		check(t, os.WriteFile(path, cfg, 0600))
		cmd := exec.Command(binary, "run", "-c", path)
		cmd.Stderr = os.Stderr
		check(t, cmd.Start())
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		dialer, err := proxy.SOCKS5("tcp", addr.String(), nil, proxy.Direct)
		check(t, err)
		transport := &http.Transport{DialContext: dialer.(proxy.ContextDialer).DialContext, DisableKeepAlives: true}
		clients = append(clients, &http.Client{Transport: transport, Timeout: 2 * time.Second})
	}
	for i, client := range clients {
		for n := 0; n < 2; n++ {
			url := fmt.Sprintf("http://10.23.%d.%d:%d/", n, 12-i, service.Addr().(*net.TCPAddr).Port)
			ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
			defer cancel()
			for {
				req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
				check(t, err)
				resp, err := client.Do(req)
				if err == nil {
					data, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					check(t, err)
					if string(data) != "through both peers" {
						t.Fatal("wrong service")
					}
					break
				}
				if ctx.Err() != nil {
					t.Fatal(err)
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
	}
	other := fmt.Sprintf("http://10.23.0.12:%d/", blocked.Listener.Addr().(*net.TCPAddr).Port)
	if resp, err := clients[0].Get(other); err == nil {
		resp.Body.Close()
		t.Fatal("unlisted service reachable")
	}
}
