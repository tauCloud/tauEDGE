package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	pb "google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func serveSocket(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/one/ws/invalid" {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Sec-WebSocket-Accept", "invalid")
		w.WriteHeader(101)
		return
	}
	if r.URL.RawQuery != "id=test" || r.Header.Get("Authorization") != "test" || r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "denied", 403)
		return
	}
	upgrader := websocket.Upgrader{Subprotocols: []string{"echo"}}
	c, err := upgrader.Upgrade(w, r, http.Header{"Set-Cookie": {"site=test"}})
	if err != nil {
		return
	}
	defer c.Close()
	c.WriteMessage(websocket.TextMessage, []byte("hello"))
	for {
		kind, msg, err := c.ReadMessage()
		if err != nil || c.WriteMessage(kind, msg) != nil {
			return
		}
	}
}

func testSocket(t *testing.T, addr string, roots *x509.CertPool) {
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost"}, HandshakeTimeout: 5 * time.Second, Subprotocols: []string{"other", "echo"}, EnableCompression: true}
	url := "wss://" + addr + "/one/ws"
	for _, tc := range []struct {
		path   string
		header http.Header
		status int
		body   string
	}{
		{"", nil, 403, "denied\n"},
		{"/invalid", nil, 502, "Invalid upstream response\n"},
		{"?id=test", http.Header{"Host": {"blocked.example"}, "Authorization": {"test"}}, 403, "Forbidden\n"},
	} {
		c, resp, err := dialer.Dial(url+tc.path, tc.header)
		if c != nil {
			c.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != tc.status {
			t.Fatalf("expected %d, got %v %v", tc.status, resp, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		must(t, err)
		if string(body) != tc.body {
			t.Fatalf("upgrade refusal %q: got %q, want %q", tc.path, body, tc.body)
		}
	}
	c, resp, err := dialer.Dial(url+"?id=test", http.Header{"Authorization": {"test"}, "X-Forwarded-For": {"discard"}})
	must(t, err)
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	must(t, c.SetReadDeadline(deadline))
	must(t, c.SetWriteDeadline(deadline))
	if c.Subprotocol() != "echo" || resp.Header.Get("Set-Cookie") != "site=test" {
		t.Fatalf("upgrade: %v", resp.Header)
	}
	kind, msg, err := c.ReadMessage()
	must(t, err)
	if kind != websocket.TextMessage || string(msg) != "hello" {
		t.Fatal("lost first frame")
	}
	data := bytes.Repeat([]byte{0, 1, 0xff}, 65536)
	var pong string
	c.SetPongHandler(func(data string) error { pong = data; return nil })
	must(t, c.WriteMessage(websocket.PingMessage, []byte("ping")))
	must(t, c.WriteMessage(websocket.BinaryMessage, data))
	kind, msg, err = c.ReadMessage()
	must(t, err)
	if pong != "ping" || kind != websocket.BinaryMessage || !bytes.Equal(msg, data) {
		t.Fatal("binary echo mismatch")
	}
	must(t, c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")))
	if _, _, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("close: %v", err)
	}
}

type rpcOrigin struct {
	pb.UnimplementedTestServiceServer
}

func serveRPC(t *testing.T, pair *tls.Certificate) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	var opts []grpc.ServerOption
	if pair != nil {
		opts = append(opts, grpc.Creds(credentials.NewServerTLSFromCert(pair)))
	}
	s := grpc.NewServer(opts...)
	pb.RegisterTestServiceServer(s, rpcOrigin{})
	go s.Serve(ln)
	t.Cleanup(s.Stop)
	return ln.Addr().String()
}

func (rpcOrigin) UnaryCall(ctx context.Context, req *pb.SimpleRequest) (*pb.SimpleResponse, error) {
	if len(metadata.ValueFromIncomingContext(ctx, "x-test")) == 0 {
		grpc.SetTrailer(ctx, metadata.Pairs("x-denied", "true"))
		return nil, status.Error(codes.PermissionDenied, "denied % test")
	}
	grpc.SetHeader(ctx, metadata.Pairs("x-start", "one"))
	grpc.SetTrailer(ctx, metadata.Pairs("x-finish-bin", "\x00\xab"))
	return &pb.SimpleResponse{Payload: req.Payload}, nil
}

func (rpcOrigin) FullDuplexCall(s grpc.BidiStreamingServer[pb.StreamingOutputCallRequest, pb.StreamingOutputCallResponse]) error {
	for {
		req, err := s.Recv()
		if err == io.EOF {
			return status.Error(codes.OutOfRange, "done")
		}
		if err != nil {
			return err
		}
		if err := s.Send(&pb.StreamingOutputCallResponse{Payload: req.Payload}); err != nil {
			return err
		}
	}
}

func testRPC(t *testing.T, addr string, roots *x509.CertPool) {
	var creds credentials.TransportCredentials = insecure.NewCredentials()
	if roots != nil {
		creds = credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: "localhost"})
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(creds))
	must(t, err)
	defer conn.Close()
	client := pb.NewTestServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// Exercise grpc-go's bandwidth estimation PINGs along with both flow-control windows.
	data := bytes.Repeat([]byte("data"), 512*1024)
	var header, trailer metadata.MD
	resp, err := client.UnaryCall(metadata.AppendToOutgoingContext(ctx, "x-test", "one"), &pb.SimpleRequest{Payload: &pb.Payload{Body: data}}, grpc.Header(&header), grpc.Trailer(&trailer))
	must(t, err)
	if !bytes.Equal(resp.GetPayload().GetBody(), data) || !slices.Equal(header.Get("x-start"), []string{"one"}) || !slices.Equal(trailer.Get("x-finish-bin"), []string{"\x00\xab"}) {
		t.Fatalf("unary: %v %v", header, trailer)
	}
	_, err = client.UnaryCall(ctx, &pb.SimpleRequest{}, grpc.Trailer(&trailer))
	if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "denied % test" || !slices.Equal(trailer.Get("x-denied"), []string{"true"}) {
		t.Fatalf("trailers-only: %v %v", err, trailer)
	}
	s, err := client.FullDuplexCall(ctx)
	must(t, err)
	// A sibling stream can reset without truncating an ongoing RPC on the same origin.
	other, stop := context.WithCancel(ctx)
	defer stop()
	sibling, err := client.FullDuplexCall(other)
	must(t, err)
	for i, body := range [][]byte{[]byte("first"), data} {
		if i == 1 {
			must(t, sibling.Send(&pb.StreamingOutputCallRequest{}))
			_, err := sibling.Recv()
			must(t, err)
			stop()
			if _, err := sibling.Recv(); status.Code(err) != codes.Canceled {
				t.Fatalf("cancel: %v", err)
			}
		}
		must(t, s.Send(&pb.StreamingOutputCallRequest{Payload: &pb.Payload{Body: body}}))
		echo, err := s.Recv()
		must(t, err)
		if !bytes.Equal(echo.GetPayload().GetBody(), body) {
			t.Fatal("duplex mismatch")
		}
	}
	must(t, s.CloseSend())
	if _, err := s.Recv(); status.Code(err) != codes.OutOfRange {
		t.Fatalf("final stream status: %v", err)
	}
}
