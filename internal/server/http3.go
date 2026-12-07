package server

import (
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// listenHTTP3 serves the proxy over HTTP/3 (QUIC) on the UDP side of the
// HTTPS address. It returns nil when UDP can't be used; HTTPS over TCP
// works without it, so that is only a warning.
func (s *Server) listenHTTP3(addr string) (*listener, *http3.Server) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		s.log.Warn("HTTP/3 is off: cannot listen on UDP", "addr", addr, "err", err)
		return nil, nil
	}
	h3 := &http3.Server{
		Addr:           addr,
		Handler:        s.handler,
		TLSConfig:      http3.ConfigureTLSConfig(s.certs.TLSConfig()),
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	s.log.Info("listening", "name", "http3", "addr", pc.LocalAddr().String(), "tls", true)
	return &listener{name: "http3", serve: func() error { return h3.Serve(pc) }, shutdown: h3.Shutdown, close: pc.Close}, h3
}

// altSvc tells browsers on HTTPS that the same site is on HTTP/3, so they
// switch to it for later requests.
func altSvc(h3 *http3.Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = h3.SetQUICHeaders(w.Header())
		next.ServeHTTP(w, r)
	})
}
