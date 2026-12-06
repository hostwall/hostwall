package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
)

func TestClientIPSingleAddressHeaders(t *testing.T) {
	trusted, _ := config.ParseTrustedProxies([]string{"private", "cloudflare"})
	cases := []struct {
		name, remote, header, value, want string
	}{
		{"CF header from Cloudflare", "162.158.1.1:1", "CF-Connecting-IP", "203.0.113.7", "203.0.113.7"},
		{"True-Client-IP from Cloudflare", "162.158.1.1:1", "True-Client-IP", "203.0.113.7", "203.0.113.7"},
		{"CF header via nginx is ignored", "10.0.0.5:1", "CF-Connecting-IP", "203.0.113.7", "10.0.0.5"},
		{"True-Client-IP via nginx is ignored", "10.0.0.5:1", "True-Client-IP", "203.0.113.7", "10.0.0.5"},
		{"X-Real-IP from a trusted proxy", "10.0.0.5:1", "X-Real-IP", "203.0.113.7", "203.0.113.7"},
		{"CF header from an untrusted peer", "198.51.100.1:1", "CF-Connecting-IP", "203.0.113.7", "198.51.100.1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set(c.header, c.value)
		if got := ClientIP(r, trusted); got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestScrubIPHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("CF-Connecting-IP", "6.6.6.6")
	h.Set("True-Client-IP", "203.0.113.7")
	scrubIPHeaders(h, "203.0.113.7")
	if h.Get("CF-Connecting-IP") != "" {
		t.Error("a CF-Connecting-IP that disagrees with the client address must be removed")
	}
	if h.Get("True-Client-IP") != "203.0.113.7" {
		t.Error("a True-Client-IP that matches the client address should be kept")
	}

	h = http.Header{}
	h.Add("CF-Connecting-IP", "203.0.113.7")
	h.Add("CF-Connecting-IP", "6.6.6.6")
	scrubIPHeaders(h, "203.0.113.7")
	if len(h.Values("CF-Connecting-IP")) != 0 {
		t.Error("repeated CF-Connecting-IP headers must be removed")
	}
}

// The app must not see a CF-Connecting-IP a visitor made up.
func TestProxyRemovesSpoofedCFHeader(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("GET", "http://app.test/", "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "1.1.1.1")
		r.Header.Set("True-Client-IP", "1.1.1.1")
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	up := <-f.seen
	if v := up.Header.Get("CF-Connecting-IP"); v != "" {
		t.Errorf("app received spoofed CF-Connecting-IP %q", v)
	}
	if v := up.Header.Get("True-Client-IP"); v != "" {
		t.Errorf("app received spoofed True-Client-IP %q", v)
	}
	if v := up.Header.Get("X-Real-IP"); v != "198.51.100.20" {
		t.Errorf("X-Real-IP = %q, want the visitor's address", v)
	}
}
