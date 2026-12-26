// Independent HTTP/1.1, HTTP/2 and HTTP/3 clients and origins for the Gateway.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestWebGateway(t *testing.T) {
	testGateway(t, false)
}

func TestSharedQUIC(t *testing.T) {
	if os.Getenv("TAUEDGE_GATEWAY_ONLY") != "" {
		t.Skip("requires proxy service")
	}
	testGateway(t, true)
}

func testGateway(t *testing.T, shared bool) {
	binary := os.Getenv("TAUEDGE_BIN")
	if binary == "" {
		t.Skip("set TAUEDGE_BIN to test the Gateway")
	}
	certs, err := filepath.Abs("../../examples/tls")
	must(t, err)
	pem, key, ca := filepath.Join(certs, "example.pem"), filepath.Join(certs, "example.key"), filepath.Join(certs, "example-ca.pem")
	roots := x509.NewCertPool()
	trusted, err := os.ReadFile(ca)
	must(t, err)
	if !roots.AppendCertsFromPEM(trusted) {
		t.Fatal("test CA")
	}
	pair, err := tls.LoadX509KeyPair(pem, key)
	must(t, err)
	// Two independent barriers prove that the first bytes cross the gateway before EOF.
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	const size = 9 * 1024 * 1024
	data := strings.Repeat("0abcdef1", size/8)
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/one/ws") {
			serveSocket(w, r)
			return
		}
		if strings.Contains(r.URL.Path, "/asset/") {
			w.Header().Set("Cache-Control", "public, max-age=60")
			switch filepath.Base(r.URL.Path) {
			case "private":
				w.Header().Set("Cache-Control", "private, max-age=60")
			case "cookie":
				w.Header().Set("Set-Cookie", "id=test")
			case "vary":
				w.Header().Set("Vary", "Accept")
			case "trailers":
				w.Header().Set("Trailer", "X-Result")
			}
			io.WriteString(w, "asset")
			if strings.HasSuffix(r.URL.Path, "/trailers") {
				w.Header().Set("X-Result", "done")
			}
			return
		}
		w.Header().Set("X-Origin-Connection", r.RemoteAddr)
		if strings.HasSuffix(r.URL.Path, "/stream") {
			prefix := make([]byte, 5)
			if _, err := io.ReadFull(r.Body, prefix); err != nil || string(prefix) != "start" {
				http.Error(w, "upload", 400)
				return
			}
			arrived <- struct{}{}
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil || n != size {
				http.Error(w, "size", 400)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, "start")
			w.(http.Flusher).Flush()
			select {
			case <-release:
				io.WriteString(w, data)
			case <-r.Context().Done():
			}
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Hysteria-Auth") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Authorization") != "test" {
			http.Error(w, "headers or body", 400)
			return
		}
		w.Header().Set("Alt-Svc", "h3=\":12345\"")
		fmt.Fprintf(w, "%d %s %s %s", r.ProtoMajor, r.Method, r.RequestURI, b)
	})
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	tcpServer := http.Server{Handler: origin}
	go tcpServer.ServeTLS(tcp, pem, key)
	defer tcpServer.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(t, err)
	defer udp.Close()
	h3Server := http3.Server{Handler: origin, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}}
	go h3Server.Serve(udp)
	defer h3Server.Close()
	plainRPC := serveRPC(t, nil)
	secureRPC := serveRPC(t, &pair)
	dir := t.TempDir()
	must(t, os.Mkdir(filepath.Join(dir, "www"), 0700))
	must(t, os.Mkdir(filepath.Join(dir, "assets"), 0700))
	write := func(name, body string) { must(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0600)) }
	write("www/index.html", "home")
	write("www/.hidden", "hidden")
	write("assets/asset.txt", "abcdef")
	write("secret", "outside")
	must(t, os.Symlink(filepath.Join(dir, "secret"), filepath.Join(dir, "www", "link")))
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	addr := probe.Addr().String()
	socket, err := net.ListenPacket("udp4", addr)
	must(t, err)
	var config strings.Builder
	config.WriteString("[node]\nid=\"publish\"\n")
	if shared {
		config.WriteString("services=[\"gateway\",\"proxy\"]\n")
	} else {
		config.WriteString("services=[\"gateway\"]\n")
	}
	for _, network := range []string{"tcp", "udp"} {
		advertise := ""
		kind := "reverse_proxy"
		if shared && network == "udp" {
			kind = "hysteria2"
			advertise = "users = [{name=\"test\",password=\"test-password\"}]"
		}
		if network == "tcp" {
			advertise = fmt.Sprintf("http3_port = %d", probe.Addr().(*net.TCPAddr).Port)
		}
		fmt.Fprintf(&config, `
[[inbound]]
tag = "site-%s"
type = "%s"
listen = "%s/%s"
files = {root = "www"}
upstream_ca_file = %q
%s
[inbound.tls]
certificate_path = %q
key_path = %q
[[inbound.routes]]
path = "/downloads"
files = {root = "assets", cache_control = "public, max-age=60"}
[[inbound.routes]]
path = "/one"
cache = {max_bytes = 2097152}
target = "https://%s"
[[inbound.routes]]
path = "/two"
cache = {max_bytes = 2097152}
target = "h2://%s"
[[inbound.routes]]
path = "/three"
cache = {max_bytes = 2097152}
target = "h3://%s"
[[inbound.routes]]
path = "/grpc.testing.TestService/UnaryCall"
target = "h2c://%s"
[[inbound.routes]]
path = "/grpc.testing.TestService"
target = "h2://%s"
`, network, kind, addr, network, ca, advertise, pem, key, tcp.Addr(), tcp.Addr(), udp.LocalAddr(), plainRPC, secureRPC)
	}
	clear, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	fmt.Fprintf(&config, `
[[inbound]]
tag = "clear-rpc"
type = "reverse_proxy"
listen = "%s"
h2c = true
upstream_ca_file = %q
target = "h2://%s"
`, clear.Addr(), ca, secureRPC)
	config.WriteString(`
[[route.rules]]
protocol = ["http"]
domain = ["blocked.example"]
action = "reject"
`)
	write("node.toml", config.String())
	clear.Close()
	probe.Close()
	socket.Close()
	cmd := exec.Command(binary, "run", "-c", filepath.Join(dir, "node.toml"))
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() {
		if cmd.Process.Signal(syscall.SIGTERM) == nil {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				cmd.Process.Kill()
				t.Error("gateway shutdown timeout")
			}
		}
	}()
	for range 200 {
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("gateway exit: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Run("WebSocket", func(t *testing.T) { testSocket(t, addr, roots) })
	t.Run("gRPC", func(t *testing.T) { testRPC(t, addr, roots) })
	t.Run("gRPC-h2c", func(t *testing.T) { testRPC(t, clear.Addr().String(), nil) })
	for _, version := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			tlsConfig := &tls.Config{RootCAs: roots, ServerName: "localhost"}
			client := http.Client{Timeout: 20 * time.Second}
			if version == 3 {
				transport := &http3.Transport{TLSClientConfig: tlsConfig}
				defer transport.Close()
				client.Transport = transport
			} else {
				transport := &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: version == 2}
				defer transport.CloseIdleConnections()
				client.Transport = transport
			}
			request := func(t *testing.T, method, path string, status int, body string, headers ...string) *http.Response {
				t.Helper()
				payload := ""
				if method == "POST" {
					payload = "data"
				}
				req, err := http.NewRequest(method, "https://"+addr+path, strings.NewReader(payload))
				must(t, err)
				req.Header.Set("X-Forwarded-For", "untrusted")
				req.Header.Set("Hysteria-Auth", "discard")
				req.Header.Set("Authorization", "test")
				for i := 0; i < len(headers); i += 2 {
					if headers[i] == "Host" {
						req.Host = headers[i+1]
					} else {
						req.Header.Set(headers[i], headers[i+1])
					}
				}
				res, err := client.Do(req)
				must(t, err)
				defer res.Body.Close()
				b, err := io.ReadAll(res.Body)
				must(t, err)
				expectedAltSvc := ""
				if version != 3 {
					expectedAltSvc = fmt.Sprintf("h3=\":%d\"; ma=3600", probe.Addr().(*net.TCPAddr).Port)
				}
				if res.ProtoMajor != version || res.StatusCode != status || (status < 300 && string(b) != body) || res.Header.Get("Alt-Svc") != expectedAltSvc {
					t.Fatalf("%s %s: %s %s %q %v", method, path, res.Proto, res.Status, b, res.Header)
				}
				return res
			}
			home := request(t, "GET", "/?q=1", 200, "home")
			if home.Header.Get("ETag") == "" || !strings.HasPrefix(home.Header.Get("Content-Type"), "text/html") {
				t.Fatal(home.Header)
			}
			request(t, "GET", "/", 304, "", "If-None-Match", home.Header.Get("ETag"))
			if request(t, "HEAD", "/", 200, "").ContentLength != 4 {
				t.Fatal("incorrect HEAD length")
			}
			asset := request(t, "GET", "/downloads/asset.txt", 206, "bcd", "Range", "bytes=1-3")
			if asset.Header.Get("Cache-Control") != "public, max-age=60" {
				t.Fatal(asset.Header)
			}
			request(t, "GET", "/downloads/asset.txt", 416, "", "Range", "bytes=22-")
			request(t, "POST", "/", 405, "")
			request(t, "GET", "/link", 404, "")
			request(t, "GET", "/.hidden", 400, "")
			request(t, "GET", "/%2e%2e/secret", 400, "")
			var multiplexedAddr string
			for i, prefix := range []string{"one", "two", "three"} {
				for _, kind := range []string{"public", "private", "cookie", "vary", "trailers"} {
					url := fmt.Sprintf("https://%s/%s/asset/%d/%s", addr, prefix, version, kind)
					for n := 0; n < 2; n++ {
						resp, err := client.Get(url)
						must(t, err)
						body, err := io.ReadAll(resp.Body)
						resp.Body.Close()
						must(t, err)
						hit := resp.Header.Get("Age") != ""
						if resp.StatusCode != 200 || string(body) != "asset" || hit != (n == 1 && kind == "public") {
							t.Fatalf("cache %s #%d: %s %q %v", url, n, resp.Status, body, resp.Header)
						}
						if kind == "trailers" && resp.Trailer.Get("X-Result") != "done" {
							t.Fatalf("missing origin trailer: %v", resp.Trailer)
						}
					}
				}
				path := "/" + prefix + "/echo?x=1"
				first := request(t, "POST", path, 200, fmt.Sprintf("%d POST %s data", i+1, path))
				second := request(t, "GET", path, 200, fmt.Sprintf("%d GET %s ", i+1, path))
				if key := first.Header.Get("X-Origin-Connection"); key == "" || second.Header.Get("X-Origin-Connection") != key {
					t.Fatalf("%s origin was not reused: %v %v", path, first.Header, second.Header)
				}
				if prefix == "three" {
					multiplexedAddr = first.Header.Get("X-Origin-Connection")
				}
				request(t, "GET", path, 403, "", "Host", "blocked.example")
			}
			if shared && version == 3 {
				request(t, "POST", "/auth", 404, "", "Host", "hysteria", "Hysteria-Auth", "incorrect")
				request(t, "GET", "/", 200, "home")
			}
			if !shared || version == 3 {
				for _, prefix := range []string{"one", "two", "three"} {
					t.Run("stream-"+prefix, func(t *testing.T) {
						reader, writer := io.Pipe()
						defer reader.Close()
						req, err := http.NewRequest("POST", "https://"+addr+"/"+prefix+"/stream", reader)
						must(t, err)
						uploads := make(chan error, 1)
						go func() {
							_, err := io.WriteString(writer, "start")
							if err == nil {
								select {
								case <-arrived:
									_, err = io.WriteString(writer, data)
								case <-time.After(5 * time.Second):
									err = fmt.Errorf("first upload bytes buffered")
								}
							}
							writer.CloseWithError(err)
							uploads <- err
						}()
						res, err := client.Do(req)
						must(t, err)
						defer res.Body.Close()
						must(t, <-uploads)
						buf := make([]byte, 5)
						_, err = io.ReadFull(res.Body, buf)
						must(t, err)
						if string(buf) != "start" || res.StatusCode != 200 {
							t.Fatalf("stream: %s %s", res.Status, buf)
						}
						select {
						case release <- struct{}{}:
						case <-time.After(5 * time.Second):
							t.Fatal("response stalled")
						}
						b, err := io.ReadAll(res.Body)
						must(t, err)
						if string(b) != data {
							t.Fatalf("received %d bytes, expected %d", len(b), size)
						}
					})
				}
			}
			if version != 1 {
				t.Run("multiplex", func(t *testing.T) {
					for i := range 12 {
						t.Run(fmt.Sprint(i), func(t *testing.T) {
							t.Parallel()
							path := fmt.Sprintf("/three/request/%d", i)
							res := request(t, "POST", path, 200, "3 POST "+path+" data")
							if res.Header.Get("X-Origin-Connection") != multiplexedAddr {
								t.Error("parallel HTTP/3 requests opened another connection")
							}
						})
					}
				})
			}
		})
	}
}
