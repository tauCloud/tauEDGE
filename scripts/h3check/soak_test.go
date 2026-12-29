package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	pb "google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/status"
)

// Keep one gateway and both pools alive. Force the origin to silently close
// idle connections and cancel sibling streams while an RPC is making progress.
func TestGatewayEndurance(t *testing.T) {
	raw := os.Getenv("TAU_HTTP_SOAK")
	if raw == "" {
		t.Skip("opt in with TAU_HTTP_SOAK")
	}
	duration, err := time.ParseDuration(raw)
	must(t, err)
	if duration < 3*time.Second || duration > 24*time.Hour {
		t.Fatal("expected 3s..24h")
	}
	var requests, opens, messages, resets atomic.Int64
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("unexpected upstream HTTP version %s", r.Proto)
		}
		fmt.Fprint(w, r.URL.Path)
	}))
	origin.Config.IdleTimeout = 350 * time.Millisecond
	origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opens.Add(1)
		}
	}
	origin.Start()
	defer origin.Close()
	var opts []grpc.ServerOption
	dial := []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	mode := os.Getenv("TAU_GRPC_PROFILE")
	switch mode {
	case "", "mixed", "small", "small-fixed":
	default:
		t.Fatal("expected mixed, small or small-fixed")
	}
	t.Logf("grpc profile=%q duration=%v", mode, duration)
	if mode == "small-fixed" {
		opts = append(opts, grpc.StaticConnWindowSize(1024*1024))
		dial = append(dial, grpc.WithStaticConnWindowSize(1024*1024))
	}
	rpc := serveRPC(t, nil, opts...)
	var listeners []net.Listener
	for range 2 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		must(t, err)
		listeners = append(listeners, ln)
	}
	a, b := listeners[0].Addr().String(), listeners[1].Addr().String()
	config := fmt.Sprintf(`[node]
id = "http-soak"
services = ["gateway"]
[log]
level = "error"
[[inbound]]
tag = "web"
type = "reverse_proxy"
listen = %q
target = %q
[[inbound]]
tag = "rpc"
type = "reverse_proxy"
listen = %q
h2c = true
target = "h2c://%s"
`, a, origin.URL, b, rpc)
	path := filepath.Join(t.TempDir(), "gateway.toml")
	must(t, os.WriteFile(path, []byte(config), 0600))
	for _, l := range listeners {
		l.Close()
	}
	var pid int
	done := startTrackedNode(t, os.Getenv("TAUEDGE_BIN"), path, os.Stderr, &pid)
	for deadline := time.Now().Add(10 * time.Second); ; {
		c, err := net.DialTimeout("tcp", a, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("gateway exit %v", err)
		case <-time.After(25 * time.Millisecond):
		}
	}
	conn, err := grpc.NewClient("passthrough:///"+b, dial...)
	must(t, err)
	defer conn.Close()
	client := pb.NewTestServiceClient(conn)
	ctx, cancel := context.WithCancel(t.Context())
	deadline := time.Now().Add(duration)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	// Each worker retains its downstream TCP connection during the idle
	// interval. A replacement upstream must return the correct per-request ID.
	for i := range 8 {
		wg.Go(func() {
			tr := &http.Transport{MaxConnsPerHost: 1}
			defer tr.CloseIdleConnections()
			cl := &http.Client{Transport: tr, Timeout: 8 * time.Second}
			for j := 0; time.Now().Before(deadline) && ctx.Err() == nil; j++ {
				id := fmt.Sprintf("/%d/%d", i, j)
				req, err := http.NewRequestWithContext(ctx, "GET", "http://"+a+id, nil)
				if err != nil {
					t.Error(err)
					cancel()
					return
				}
				resp, err := cl.Do(req)
				if err != nil {
					if ctx.Err() == nil {
						t.Error(err)
					}
					cancel()
					return
				}
				body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || string(body) != id {
					t.Errorf("HTTP echo %s: status=%d body=%q error=%v", id, resp.StatusCode, body, err)
					cancel()
					return
				}
				requests.Add(1)
				if j%24 == 23 {
					// Retire a downstream scope every other batch. The
					// remaining batches exercise idle FIN on a live client.
					if j%48 == 47 {
						tr.CloseIdleConnections()
					}
					time.Sleep(600 * time.Millisecond)
				} else {
					time.Sleep(3 * time.Millisecond)
				}
			}
		})
	}
	// Watch for a hung read or write during a multi-hour run.
	wg.Go(func() {
		var last int64
		tick := time.NewTicker(12 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				n := messages.Load()
				if n == last {
					t.Error("h2c stream stalled")
					cancel()
					return
				}
				last = n
			}
		}
	})
	report := func() {
		sample := ""
		if runtime.GOOS == "linux" {
			base := fmt.Sprintf("/proc/%d", pid)
			fds, err := os.ReadDir(base + "/fd")
			must(t, err)
			// One worker, eight HTTP clients and one gRPC client. Leave
			// headroom for descriptors sampled in the middle of a dial.
			if len(fds) > 64 {
				t.Fatalf("unexpected descriptor growth: %d", len(fds))
			}
			data, err := os.ReadFile(base + "/status")
			must(t, err)
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					sample = fmt.Sprintf(" fds=%d rss_kib=%s", len(fds), strings.Fields(line)[1])
				}
			}
		}
		t.Logf("pid=%d http=%d origins=%d grpc=%d cancelled=%d%s", pid, requests.Load(), opens.Load(), messages.Load(), resets.Load(), sample)
	}
	lastReport := time.Now()
	// A request has a five-minute lifetime. End each stream normally
	// and verify its final status before opening the next on this channel.
	var seq int
	padding := make([]byte, 16*1024)
	for time.Now().Before(deadline) {
		stream, err := client.FullDuplexCall(ctx)
		must(t, err)
		until := time.Now().Add(2 * time.Minute)
		for ; time.Now().Before(deadline) && time.Now().Before(until); seq++ {
			body := []byte(fmt.Sprintf("echo-%d", seq))
			if (mode == "" || mode == "mixed") && seq%5 != 0 {
				body = append(body, padding...)
			}
			req := &pb.StreamingOutputCallRequest{Payload: &pb.Payload{Body: body}}
			if seq%64 == 0 {
				other, stop := context.WithTimeout(ctx, 8*time.Second)
				sibling, err := client.FullDuplexCall(other)
				if err != nil {
					stop()
					t.Fatal(err)
				}
				if err := sibling.Send(req); err != nil {
					stop()
					t.Fatal(err)
				}
				msg, err := sibling.Recv()
				stop()
				must(t, err)
				if !bytes.Equal(msg.GetPayload().GetBody(), body) {
					t.Fatal("sibling mismatch")
				}
				if _, err := sibling.Recv(); status.Code(err) != codes.Canceled {
					t.Fatalf("cancel: %v", err)
				}
				resets.Add(1)
			}
			must(t, stream.Send(req))
			msg, err := stream.Recv()
			if err != nil {
				t.Fatalf("message %d: %v", seq, err)
			}
			if !bytes.Equal(msg.GetPayload().GetBody(), body) {
				t.Fatal("stream mismatch")
			}
			messages.Add(1)
			if seq == 0 || time.Since(lastReport) >= time.Minute {
				report()
				lastReport = time.Now()
			}
			time.Sleep(10 * time.Millisecond)
		}
		must(t, stream.CloseSend())
		if _, err := stream.Recv(); status.Code(err) != codes.OutOfRange {
			t.Fatalf("final trailer: %v", err)
		}
	}
	cancel()
	wg.Wait()
	report()
	if requests.Load() <= opens.Load() || opens.Load() <= 8 || resets.Load() < 2 {
		t.Fatal("missing reuse, idle retirement or cancellation coverage")
	}
}
