package waf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// go test ./internal/waf -bench . -benchmem -run '^$'

func BenchmarkInspectCleanGET(b *testing.B) {
	e, err := New([]SiteRules{{Domain: "a.test", Paranoia: 1}}, nil, 1<<20)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r := httptest.NewRequest("GET", "http://a.test/blog/hello-world?page=2&sort=new", nil)
		r.Header.Set("User-Agent", ua)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Cookie", "session=abc123; theme=dark")
		v, done, err := e.Inspect(r, "a.test", "203.0.113.9")
		if err != nil || v.Interrupted {
			b.Fatal("unexpected", err)
		}
		done()
	}
}

func BenchmarkInspectJSONPost(b *testing.B) {
	e, err := New([]SiteRules{{Domain: "a.test", Paranoia: 1}}, nil, 1<<20)
	if err != nil {
		b.Fatal(err)
	}
	body := `{"name":"Sales by region","filters":{"from":"2026-07-01","to":"2026-09-30"},"items":[` + strings.Repeat(`{"sku":"TSHIRT-RED-L","qty":2},`, 50) + `{"sku":"X","qty":1}]}`
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r := httptest.NewRequest("POST", "http://a.test/api/orders", strings.NewReader(body))
		r.Header.Set("User-Agent", ua)
		r.Header.Set("Content-Type", "application/json")
		v, done, err := e.Inspect(r, "a.test", "203.0.113.9")
		if err != nil || v.Interrupted {
			b.Fatal("unexpected", err)
		}
		done()
	}
}

var _ = http.MethodGet
