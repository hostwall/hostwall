package proxy

import (
	"context"
	"net/http"
	"time"
)

func contextWith(r *http.Request, st *reqState) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, st)
}

// NewTransport returns the HTTP transport used to reach upstreams.
func NewTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil // never route upstream traffic through an environment proxy
	t.MaxIdleConns = 512
	t.MaxIdleConnsPerHost = 64
	t.IdleConnTimeout = 90 * time.Second
	t.TLSHandshakeTimeout = 10 * time.Second
	t.ExpectContinueTimeout = time.Second
	t.ForceAttemptHTTP2 = true
	return t
}
