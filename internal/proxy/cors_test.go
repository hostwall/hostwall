package proxy

import (
	"net/http"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
)

func TestCORS(t *testing.T) {
	f := setup(t, config.Site{Domain: "api.test", Mode: config.ModeBlock,
		Password: nil,
		CORS: &config.CORS{Origins: []string{"https://app.example.com", "https://*.partner.test"},
			Paths: []string{"/api"}, Credentials: true, Expose: []string{"X-Total"}}})
	origin := func(o string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("Origin", o) } }

	// Preflight from an allowed origin is answered by HostWall.
	w := f.do("OPTIONS", "http://api.test/api/items", "", func(r *http.Request) {
		r.Header.Set("Origin", "https://app.example.com")
		r.Header.Set("Access-Control-Request-Method", "PUT")
		r.Header.Set("Access-Control-Request-Headers", "content-type, x-token")
	})
	h := w.Header()
	if w.Code != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "https://app.example.com" ||
		h.Get("Access-Control-Allow-Credentials") != "true" || h.Get("Access-Control-Allow-Headers") != "content-type, x-token" ||
		h.Get("Access-Control-Allow-Methods") != "GET, HEAD, POST, PUT, PATCH, DELETE" || h.Get("Access-Control-Max-Age") != "600" {
		t.Fatalf("preflight %d %v", w.Code, h)
	}
	// Not allowed: no Access-Control headers.
	w = f.do("OPTIONS", "http://api.test/api/items", "", func(r *http.Request) {
		r.Header.Set("Origin", "https://evil.example")
		r.Header.Set("Access-Control-Request-Method", "PUT")
	})
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Fatalf("evil preflight %d %v", w.Code, w.Header())
	}

	// Real requests: the app's headers are replaced by the policy.
	for o, want := range map[string]string{
		"https://app.example.com":     "https://app.example.com",
		"https://a.partner.test":      "https://a.partner.test",
		"https://partner.test":        "",
		"https://a.partner.test.evil": "",
		"null":                        "",
		"https://evil.example":        "",
	} {
		w = f.do("GET", "http://api.test/api/items", "", origin(o))
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != want {
			t.Errorf("%s: allow origin %q, want %q", o, got, want)
		}
		if len(w.Header().Values("Access-Control-Allow-Origin")) > 1 {
			t.Errorf("%s: duplicate allow origin", o)
		}
	}
	if w := f.do("GET", "http://api.test/api/items", "", origin("https://app.example.com")); w.Header().Get("Access-Control-Expose-Headers") != "X-Total" {
		t.Errorf("expose: %v", w.Header())
	}
	// HostWall's own pages carry the headers too, so the page can read them.
	w = f.do("GET", "http://api.test/api/items?id=1'%20UNION%20SELECT%20password%20FROM%20users--", "", origin("https://app.example.com"))
	if w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("block page %d %v", w.Code, w.Header())
	}
	// Outside the paths, the app decides (the test app sends *).
	w = f.do("GET", "http://api.test/other", "", origin("https://app.example.com"))
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("the app's own header was changed outside the paths: %v", w.Header())
	}
	w = f.do("OPTIONS", "http://api.test/other", "", func(r *http.Request) {
		r.Header.Set("Origin", "https://app.example.com")
		r.Header.Set("Access-Control-Request-Method", "PUT")
	})
	if w.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Fatal("uncovered preflight answered")
	}
}

func TestCORSAnyOrigin(t *testing.T) {
	f := setup(t, config.Site{Domain: "api.test", Mode: config.ModeBlock, CORS: &config.CORS{Origins: []string{"*"}}})
	w := f.do("GET", "http://api.test/x", "", func(r *http.Request) { r.Header.Set("Origin", "https://any.example") })
	if w.Header().Get("Access-Control-Allow-Origin") != "*" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("%v", w.Header())
	}
}

func TestCORSValidation(t *testing.T) {
	bad := []config.CORS{
		{Origins: []string{"*"}, Credentials: true},
		{Origins: []string{"app.example.com"}},
		{Origins: []string{"https://app.example.com/path"}},
		{Origins: []string{"https://a.*.example.com"}},
		{Origins: []string{"ftp://example.com"}},
		{Origins: []string{"https://example.com"}, Paths: []string{"api"}},
		{Origins: []string{"https://example.com"}, Headers: []string{"bad header"}},
		{Origins: []string{"https://example.com"}, MaxAge: 100000},
	}
	for _, c := range bad {
		sc := config.Site{Domain: "a.test", Upstream: config.StringList{"x:1"}, CORS: &c}
		config.Default().Normalize(&sc)
		if err := config.ValidateSite(&sc); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}
