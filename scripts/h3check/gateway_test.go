// Independent HTTP/1.1, HTTP/2 and HTTP/3 clients and origins for the Gateway.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

func startNode(t *testing.T, binary, config string, stderr io.Writer) <-chan error {
	t.Helper()
	return startTrackedNode(t, binary, config, stderr, nil)
}

func startTrackedNode(t *testing.T, binary, config string, stderr io.Writer, pid *int) <-chan error {
	t.Helper()
	cmd := exec.Command(binary, "run", "-c", config)
	cmd.Stderr = stderr
	cmd.Stdout = os.Stdout
	must(t, cmd.Start())
	if pid != nil {
		*pid = cmd.Process.Pid
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Errorf("%s stopped before shutdown: %v", binary, err)
			return
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s shutdown: %v", binary, err)
			}
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-done
			t.Errorf("%s shutdown timeout", binary)
		}
	})
	return done
}

func testCertificates(t *testing.T) (string, string, string, *x509.CertPool) {
	t.Helper()
	certs, err := filepath.Abs("../../examples/tls")
	must(t, err)
	pem, key, ca := filepath.Join(certs, "example.pem"), filepath.Join(certs, "example.key"), filepath.Join(certs, "example-ca.pem")
	roots := x509.NewCertPool()
	trusted, err := os.ReadFile(ca)
	must(t, err)
	if !roots.AppendCertsFromPEM(trusted) {
		t.Fatal("test CA")
	}
	return pem, key, ca, roots
}

// EDGE forwards one public UDP socket to WAVE. WAVE owns QUIC and sends only
// ordinary website requests back to the private TCP listener in the same EDGE.
func TestWaveSharedHTTP3(t *testing.T) {
	edge, wave := os.Getenv("TAUEDGE_BIN"), os.Getenv("TAUWAVE_BIN")
	if edge == "" || wave == "" {
		t.Skip("set TAUEDGE_BIN and TAUWAVE_BIN to test a shared UDP socket")
	}
	pem, key, _, roots := testCertificates(t)
	dir := t.TempDir()
	site, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer site.Close()
	backend, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(t, err)
	defer backend.Close()
	public, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(t, err)
	defer public.Close()
	path := filepath.Join(dir, "wave.toml")
	writeWave := func(settings string) {
		t.Helper()
		body := fmt.Sprintf(`[node]
id = "access"
services = ["proxy"]
[[inbound]]
tag = "quic"
type = "hysteria2"
listen = "%s/udp"
users = [{name="test",password="test-password"}]
%s
[inbound.tls]
certificate_path = %q
key_path = %q
[[outbound]]
tag = "direct"
type = "direct"
`, backend.LocalAddr(), settings, pem, key)
		must(t, os.WriteFile(path, []byte(body), 0600))
	}
	gateway := fmt.Sprintf("http3_gateway = %q", site.Addr().String())
	for _, settings := range []string{
		`http3_gateway = "localhost:8080"`,
		`http3_gateway = "192.0.2.1:80"`,
		`http3_gateway = "[2001:db8::1]:80"`,
		`http3_gateway = "127.0.0.1:0"`,
		`http3_gateway = "127.0.0.1:80/tcp"`,
		`http3_gateway = "http://127.0.0.1:80/path"`,
		gateway + "\n" + `obfs = {type="salamander",password="test"}`,
		gateway + "\n" + `masquerade = {type="string", content="invalid"}`,
		gateway + "\n" + `realm = {}`,
		gateway + "\n" + `files = {root="www"}`,
	} {
		writeWave(settings)
		if out, err := exec.Command(wave, "check", "-c", path).CombinedOutput(); err == nil || !strings.Contains(string(out), "http3_gateway") {
			t.Fatalf("expected http3_gateway validation error for %q: %v %s", settings, err, out)
		}
	}
	writeWave(`http3_gateway = "[::1]:8080"`)
	if out, err := exec.Command(wave, "check", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("IPv6 loopback: %v %s", err, out)
	}
	// The catch-all origin makes any misrouted /auth visible, even when EDGE
	// would otherwise have returned the same 404 as TIDE.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path == "/auth" || r.Header.Get("Authorization") != "app-token" {
			t.Errorf("unexpected request at HTTP origin: %s %s (%v)", r.Method, r.URL.Path, err)
			w.WriteHeader(400)
			return
		}
		for _, fields := range []http.Header{r.Header, r.Trailer} {
			for name := range fields {
				n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
				if strings.HasPrefix(n, "hysteria-") || strings.HasPrefix(n, "x-forwarded-") || n == "forwarded" || n == "x-real-ip" {
					t.Errorf("leaked field %q", name)
				}
			}
		}
		w.Header().Set("Hysteria-UDP", "spoofed")
		fmt.Fprintf(w, "%s %s %s", r.Method, r.RequestURI, b)
	}))
	defer origin.Close()
	must(t, os.Mkdir(filepath.Join(dir, "www"), 0700))
	must(t, os.WriteFile(filepath.Join(dir, "www", "index.html"), []byte("shared site"), 0600))
	node := fmt.Sprintf(`[node]
id = "publish"
services = ["gateway"]
[[inbound]]
tag = "wave-forward"
type = "udp"
listen = "%s"
target = "%s"
[[inbound]]
tag = "web"
type = "reverse_proxy"
listen = "%s"
target = %q
[[inbound.routes]]
host = "site.example"
files = {root="www"}
`, public.LocalAddr(), backend.LocalAddr(), site.Addr(), origin.URL)
	edgePath := filepath.Join(dir, "edge.toml")
	must(t, os.WriteFile(edgePath, []byte(node), 0600))
	writeWave(gateway)
	logs, err := os.Create(filepath.Join(dir, "wave.log"))
	must(t, err)
	t.Cleanup(func() { logs.Close() })
	waitLog := func(event string) {
		t.Helper()
		for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			text, err := os.ReadFile(logs.Name())
			must(t, err)
			if strings.Contains(string(text), event) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("waiting for %q: %s", event, text)
			}
		}
	}
	must(t, backend.Close())
	startNode(t, wave, path, logs)
	waitLog("quic: hysteria2 inbound listening")
	must(t, public.Close())
	must(t, site.Close())
	startNode(t, edge, edgePath, logs)
	waitLog("web: reverse_proxy inbound listening")
	newClient := func() *http.Client {
		transport := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}}
		t.Cleanup(func() { transport.Close() })
		return &http.Client{Transport: transport, Timeout: 8 * time.Second}
	}
	client := newClient()
	request := func(host, method, target, auth string, status int, want string) {
		t.Helper()
		req, err := http.NewRequest(method, "https://"+public.LocalAddr().String()+target, strings.NewReader("body"))
		must(t, err)
		req.Host = host
		req.Header.Set("Hysteria-Auth", auth)
		req.Header.Set("Hysteria_CC_RX", "spoofed")
		req.Header.Set("Forwarded", "for=spoofed")
		req.Header.Set("X_Forwarded_For", "spoofed")
		req.Header.Set("X-Real-IP", "spoofed")
		req.Header.Set("Authorization", "app-token")
		if method == "POST" && strings.HasPrefix(target, "/echo") {
			req.Trailer = http.Header{"Hysteria-Auth": {"discard"}, "X-Forwarded-For": {"spoofed"}}
		}
		resp, err := client.Do(req)
		must(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		must(t, err)
		udp := ""
		if status == 233 {
			udp = "true"
		}
		if resp.ProtoMajor != 3 || resp.StatusCode != status || resp.Header.Get("Hysteria-UDP") != udp || (want != "" && string(b) != want) {
			t.Fatalf("%s %s: got %s %s %q %v, want HTTP/3 %d %q", method, target, resp.Proto, resp.Status, b, resp.Header, status, want)
		}
	}
	reload := func(settings, event string) {
		t.Helper()
		writeWave(settings)
		waitLog(event)
	}
	// The same HTTP/3 session remains usable after unsuccessful logins.
	request("hysteria", "POST", "/auth", "incorrect", 404, "")
	request("other.example", "POST", "/auth?q=1", "test-password", 404, "")
	request("site.example", "GET", "/?q=1", "discard", 200, "shared site")
	request("other.example", "POST", "/echo?x=2", "discard", 200, "POST /echo?x=2 body")
	reload(`http3_gateway = "192.0.2.1:80"`, "configuration reload rejected")
	request("site.example", "GET", "/", "discard", 200, "shared site")
	request("hysteria", "POST", "/auth", "test-password", 233, "")

	// Bypass the second header filter in EDGE so WAVE must scrub the request by itself.
	reload(fmt.Sprintf("http3_gateway = %q", origin.Listener.Addr().String()), "configuration applied (generation 2)")
	client = newClient()
	request("site.example", "POST", "/echo?x=3", "discard", 200, "POST /echo?x=3 body")
	request("hysteria", "POST", "/auth", "incorrect", 404, "")
	reload("", "configuration applied (generation 3)")
	client = newClient()
	request("site.example", "GET", "/", "discard", 404, "")
	request("hysteria", "POST", "/auth", "test-password", 233, "")
}

func TestWebGateway(t *testing.T) {
	binary := os.Getenv("TAUEDGE_BIN")
	if binary == "" {
		t.Skip("set TAUEDGE_BIN to test the Gateway")
	}
	pem, key, ca, roots := testCertificates(t)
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
	config.WriteString("[node]\nid=\"publish\"\nservices=[\"gateway\"]\n")
	for _, network := range []string{"tcp", "udp"} {
		advertise := ""
		if network == "tcp" {
			advertise = fmt.Sprintf("http3_port = %d", probe.Addr().(*net.TCPAddr).Port)
		}
		fmt.Fprintf(&config, `
[[inbound]]
tag = "site-%s"
type = "reverse_proxy"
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
`, network, addr, network, ca, advertise, pem, key, tcp.Addr(), tcp.Addr(), udp.LocalAddr(), plainRPC, secureRPC)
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
	done := startNode(t, binary, filepath.Join(dir, "node.toml"), os.Stderr)
	for deadline := time.Now().Add(10 * time.Second); ; {
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gateway did not listen on %s: %v", addr, err)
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
