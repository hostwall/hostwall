package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
)

func TestCustomErrorPages(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.ErrorPages = map[string]map[string]string{"errpages.test": {
			config.PageBlocked:     "<h1>Nope</h1><p>ref {{request_id}}, status {{status}}</p>",
			config.PageRateLimited: "<h1>Slow down</h1>",
		}}
	}, config.Site{Domain: "errpages.test", Mode: config.ModeBlock, RateLimit: 10}, config.Site{Domain: "other.test", Mode: config.ModeBlock})

	w := f.do("GET", "http://errpages.test"+sqli, "", nil)
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.HasPrefix(body, "<h1>Nope</h1><p>ref ") || !strings.Contains(body, "status 403") ||
		strings.Contains(body, "{{request_id}}") || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("blocked: %d %q %v", w.Code, body, w.Header())
	}
	// API clients still get JSON.
	w = f.do("GET", "http://errpages.test"+sqli, "", func(r *http.Request) { r.Header.Set("Accept", "application/json") })
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !strings.Contains(w.Body.String(), `"error"`) {
		t.Fatalf("json: %v %q", w.Header(), w.Body.String())
	}
	// Other sites and other pages keep the built-in page.
	w = f.do("GET", "http://other.test"+sqli, "", nil)
	if !strings.Contains(w.Body.String(), "Protected by HostWall") {
		t.Fatalf("other site: %q", w.Body.String())
	}
	for range 12 {
		w = f.do("GET", "http://errpages.test/", "", nil)
	}
	if w.Code != http.StatusTooManyRequests || w.Body.String() != "<h1>Slow down</h1>" {
		t.Fatalf("rate limited: %d %q", w.Code, w.Body.String())
	}
}
