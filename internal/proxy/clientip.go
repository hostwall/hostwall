package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/hostwall/hostwall/internal/config"
)

// ClientIP returns the real client address. Forwarding headers are only
// believed when the direct peer is a trusted proxy (for example a CDN or a
// load balancer you run); otherwise anyone could spoof their IP.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	peer := peerAddr(r.RemoteAddr)
	if !peer.IsValid() {
		return r.RemoteAddr
	}
	if !isTrusted(peer, trusted) {
		return peer.String()
	}
	// Walk X-Forwarded-For from the right: the last address that isn't a
	// trusted proxy is the client.
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		parts := strings.Split(strings.Join(xff, ","), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				break
			}
			a = a.Unmap()
			if !isTrusted(a, trusted) {
				return a.String()
			}
		}
	}
	// Without a usable X-Forwarded-For, fall back to single-address headers.
	// CF-Connecting-IP and True-Client-IP are only believed from Cloudflare
	// itself: another trusted proxy (nginx, a load balancer) usually passes
	// them through unchanged, so a visitor could set them.
	if a, ok := singleAddrHeader(r, peer); ok {
		return a
	}
	return peer.String()
}

// singleAddrHeader returns the client address from CF-Connecting-IP,
// True-Client-IP or X-Real-IP, if the peer may set it.
func singleAddrHeader(r *http.Request, peer netip.Addr) (string, bool) {
	names := []string{"X-Real-IP"}
	if config.IsCloudflare(peer) {
		names = []string{"CF-Connecting-IP", "True-Client-IP", "X-Real-IP"}
	}
	for _, h := range names {
		if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(h))); err == nil {
			return a.Unmap().String(), true
		}
	}
	return "", false
}

// spoofableIPHeaders are client-address headers some apps believe (for
// example WordPress and Magento plugins built for Cloudflare). They are
// removed before the request reaches the app unless they agree with the
// client address HostWall worked out.
var spoofableIPHeaders = []string{"CF-Connecting-IP", "True-Client-IP"}

// scrubIPHeaders removes client-address headers that don't match ip.
func scrubIPHeaders(h http.Header, ip string) {
	for _, name := range spoofableIPHeaders {
		v := h.Get(name)
		if v == "" {
			continue
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err != nil || a.Unmap().String() != ip || len(h.Values(name)) > 1 {
			h.Del(name)
		}
	}
}

// forwardedProto is the scheme the client used: ours, or the one a trusted
// proxy in front of us reports (it may have terminated HTTPS).
func forwardedProto(r *http.Request, trusted []netip.Prefix) string {
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	if peer := peerAddr(r.RemoteAddr); peer.IsValid() && isTrusted(peer, trusted) {
		if p := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); p == "http" || p == "https" {
			return p
		}
	}
	return proto
}

func peerAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
