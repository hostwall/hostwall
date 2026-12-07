package server

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/quic-go/quic-go/http3"

	"github.com/hostwall/hostwall/internal/testcert"
)

func TestHTTP3RoundTrip(t *testing.T) {
	certPEM, keyPEM := testcert.Valid("localhost")
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	h3 := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Proto)
		}),
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
	}
	go func() { _ = h3.Serve(pc) }()
	defer h3.Close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(certPEM))
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}
	defer tr.Close()
	resp, err := (&http.Client{Transport: tr}).Get("https://" + pc.LocalAddr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "HTTP/3.0" {
		t.Fatalf("got %q", body)
	}

	// Alt-Svc advertises the UDP port being listened on.
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	rec := http.Header{}
	_ = h3.SetQUICHeaders(rec)
	if got := rec.Get("Alt-Svc"); got != `h3=":`+port+`"; ma=2592000` {
		t.Errorf("Alt-Svc = %q", got)
	}
}
