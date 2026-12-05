package proxy

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

func TestPathRateLimit(t *testing.T) {
	f := setup(t, config.Site{Domain: "prl.example.com", Mode: "block", TLS: "off",
		RateLimits: []config.RateLimitRule{
			{Path: "/login", Requests: 3, Per: "hour", Methods: []string{"POST"}},
			{Path: "/api", Requests: 1000, Per: "hour"},
		}})
	// GETs to /login and other paths are not limited by the POST rule.
	for i := 0; i < 6; i++ {
		if c := f.do("GET", "http://prl.example.com/login", "", nil).Code; c != 200 {
			t.Fatalf("GET /login = %d", c)
		}
	}
	codes := map[int]int{}
	for i := 0; i < 5; i++ {
		codes[f.do("POST", "http://prl.example.com/login/", "", nil).Code]++
	}
	if codes[200] != 3 || codes[429] != 2 {
		t.Fatalf("POST /login: %v, want 3 allowed then 429", codes)
	}
	if c := f.do("POST", "http://prl.example.com/loginx", "", nil).Code; c != 200 {
		t.Errorf("/loginx matched the /login rule: %d", c)
	}
	n := 0
	for _, e := range drain(t, f) {
		if e.Category != storage.CategoryRateLimited {
			continue
		}
		n++
		full, err := f.db.Event(context.Background(), e.ID)
		if err != nil {
			t.Fatal(err)
		}
		if full.Details.RatePath != "/login" || full.Details.RatePer != "hour" || full.Details.RateLimit != 3 {
			t.Errorf("details %+v", full.Details)
		}
	}
	if n != 1 {
		t.Errorf("%d rate limit events, want 1", n)
	}
}

func TestPathLimitsMostSpecificFirst(t *testing.T) {
	s := &Site{pathLimits: pathLimitsFor(config.Site{Domain: "order.example.com", RateLimits: []config.RateLimitRule{
		{Path: "/", Requests: 1000, Per: "minute"},
		{Path: "/api/login", Requests: 1, Per: "minute"},
		{Path: "/api", Requests: 1000, Per: "minute"},
	}})}
	now := time.Unix(9000, 0)
	r := httptest.NewRequest("GET", "http://order.example.com/api/./login", nil)
	if s.checkRate(r, "198.51.100.1", now, true) != nil {
		t.Fatal("first request limited")
	}
	hit := s.checkRate(r, "198.51.100.1", now, true)
	if hit == nil || hit.path != "/api/login" {
		t.Fatalf("hit = %+v, want the /api/login rule", hit)
	}
	if got := hit.l.retryAfter(now.Add(15 * time.Second)); got != 45 {
		t.Errorf("retry after %d, want 45", got)
	}
	if s.checkRate(httptest.NewRequest("GET", "http://order.example.com/api/other", nil), "198.51.100.1", now, true) != nil {
		t.Error("/api/other was limited")
	}
}
