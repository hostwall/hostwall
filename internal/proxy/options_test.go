package proxy

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

func TestHostHeaderOptions(t *testing.T) {
	for _, tc := range []struct{ setting, want string }{
		{"", "shop.example.com"},
		{"internal.example", "internal.example"},
	} {
		f := setup(t, config.Site{Domain: "shop.example.com", Mode: "block", TLS: "off", HostHeader: tc.setting})
		if w := f.do("GET", "http://shop.example.com/", "", nil); w.Code != 200 {
			t.Fatalf("%q: status %d", tc.setting, w.Code)
		}
		if got := (<-f.seen).Host; got != tc.want {
			t.Errorf("host_header %q: app got Host %q, want %q", tc.setting, got, tc.want)
		}
	}
	// "upstream" sends the app address's own host (127.0.0.1:port).
	f := setup(t, config.Site{Domain: "shop.example.com", Mode: "block", TLS: "off", HostHeader: "upstream"})
	f.do("GET", "http://shop.example.com/", "", nil)
	if got := (<-f.seen).Host; !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("host_header upstream: app got Host %q", got)
	}
}

func TestHeaderRules(t *testing.T) {
	f := setup(t, config.Site{Domain: "shop.example.com", Mode: "block", TLS: "off",
		RequestHeaders:  []string{"X-Team: web", "-Accept"},
		ResponseHeaders: []string{"-X-Powered-By", "Cache-Control: no-store"}})
	w := f.do("GET", "http://shop.example.com/", "", nil)
	r := <-f.seen
	if r.Header.Get("X-Team") != "web" || r.Header.Get("Accept") != "" {
		t.Errorf("request headers not applied: %v", r.Header)
	}
	if w.Header().Get("X-Powered-By") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("response headers not applied: %v", w.Header())
	}
}

func TestMaxBody(t *testing.T) {
	f := setup(t, config.Site{Domain: "shop.example.com", Mode: "block", TLS: "off", MaxBody: "1KB"})
	if w := f.do("POST", "http://shop.example.com/upload", strings.Repeat("a", 2000), nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("big body: status %d, want 413", w.Code)
	}
	if w := f.do("POST", "http://shop.example.com/upload", "small=1", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }); w.Code != 200 {
		t.Errorf("small body: status %d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	f := setup(t, config.Site{Domain: "rl.example.com", Mode: "block", TLS: "off", RateLimit: 10})
	codes := map[int]int{}
	for i := 0; i < 14; i++ {
		codes[f.do("GET", "http://rl.example.com/", "", nil).Code]++
	}
	// The minute may roll over during the loop; allow for that.
	if codes[200] < 10 || codes[429] == 0 && codes[200] != 14 {
		t.Fatalf("got %v, want 10 allowed then 429", codes)
	}
	if codes[429] == 0 {
		t.Skip("minute rolled over during the test")
	}
	evs := drain(t, f)
	n := 0
	for _, e := range evs {
		if e.Category == storage.CategoryRateLimited {
			n++
			full, err := f.db.Event(context.Background(), e.ID)
			if err != nil {
				t.Fatal(err)
			}
			if e.Status != 429 || full.Details.RateLimit != 10 {
				t.Errorf("event %+v", e)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d rate limit events, want 1 per address per minute", n)
	}
}

func TestRateLimiterWindow(t *testing.T) {
	l := &rateLimiter{limit: 2, window: 60}
	now := time.Unix(6000, 0)
	for i := 1; i <= 3; i++ {
		if got := l.hit("a", now); got != i {
			t.Fatalf("hit %d = %d", i, got)
		}
	}
	if l.hit("b", now) != 1 {
		t.Error("addresses share a count")
	}
	if l.hit("a", now.Add(time.Minute)) != 1 {
		t.Error("count did not reset in the next minute")
	}
}

func TestIPHashIsSticky(t *testing.T) {
	s := &Site{Config: config.Site{LoadBalance: config.LBIPHash}}
	s.upstreams = make([]*url.URL, 3)
	first := s.pickUpstream("203.0.113.9")
	for i := 0; i < 20; i++ {
		if s.pickUpstream("203.0.113.9") != first {
			t.Fatal("ip_hash picked a different app address for the same visitor")
		}
	}
	rr := &Site{Config: config.Site{LoadBalance: config.LBRoundRobin}}
	rr.upstreams = make([]*url.URL, 3)
	seen := map[int]bool{}
	for i := 0; i < 6; i++ {
		seen[rr.pickUpstream("203.0.113.9")] = true
	}
	if len(seen) != 3 {
		t.Errorf("round robin used %d of 3 addresses", len(seen))
	}
}

func TestTransportForIsCached(t *testing.T) {
	base := NewTransport()
	s := config.Site{TLSSkipVerify: true, Timeout: 5}
	a, b := transportFor(base, s), transportFor(base, s)
	if a != b {
		t.Error("transport not reused across reloads")
	}
	tr := a.(*http.Transport)
	if !tr.TLSClientConfig.InsecureSkipVerify || tr.ResponseHeaderTimeout != 5*time.Second {
		t.Errorf("options not applied: %+v", tr)
	}
	if transportFor(base, config.Site{}) != http.RoundTripper(base) {
		t.Error("default site should use the shared transport")
	}
}
