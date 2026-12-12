// Command h3check checks the loopback Hysteria listener when curl lacks HTTP/3.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func check(ca, port string) error {
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("invalid UDP port %q", port)
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("no CA certificates in %s", ca)
	}
	transport := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: "localhost", RootCAs: roots}}
	defer transport.Close()
	client := http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+port+"/", nil)
	if err != nil {
		return err
	}
	req.Host = "localhost:" + port
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if _, err = io.Copy(io.Discard, res.Body); err != nil {
		return err
	}
	if res.TLS == nil || res.TLS.NegotiatedProtocol != "h3" || len(res.TLS.VerifiedChains) == 0 {
		return fmt.Errorf("expected a verified h3 connection")
	}
	if res.ProtoMajor != 3 || res.StatusCode != http.StatusNotFound {
		return fmt.Errorf("unexpected response %s %s", res.Proto, res.Status)
	}
	fmt.Printf("  %s %s with verified localhost certificate\n", res.Proto, res.Status)
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: h3check ca.pem port")
		os.Exit(2)
	}
	if err := check(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
