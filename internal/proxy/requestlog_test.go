package proxy

import (
	"context"
	"net/http"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

func TestRequestLog(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	f.rec.SetRequestLog(true)
	if w := f.do("GET", "http://app.test/hello?token=secret123&q=1", "", nil); w.Code != 200 {
		t.Fatalf("got %d", w.Code)
	}
	<-f.seen
	<-f.body
	if w := f.do("GET", "http://app.test"+sqli, "", nil); w.Code != 403 {
		t.Fatalf("got %d", w.Code)
	}
	drain(t, f)
	list, err := f.db.Requests(context.Background(), storage.RequestFilter{})
	if err != nil || len(list) != 2 {
		t.Fatalf("requests %v %v", list, err)
	}
	blocked, clean := list[0], list[1]
	if blocked.Status != 403 || blocked.Action != storage.RequestBlocked || !blocked.Inspected || blocked.RequestID == "" {
		t.Fatalf("blocked entry %+v", blocked)
	}
	if clean.Status != 200 || clean.Action != storage.RequestAllowed || clean.Bytes == 0 || clean.Host != "app.test" || clean.ClientIP != "198.51.100.20" {
		t.Fatalf("clean entry %+v", clean)
	}
	if clean.URI != "/hello?token=%5Bredacted%5D&q=1" {
		t.Fatalf("token not redacted: %q", clean.URI)
	}
	only4xx, _ := f.db.Requests(context.Background(), storage.RequestFilter{Status: 4})
	if len(only4xx) != 1 || only4xx[0].Status != 403 {
		t.Fatalf("status filter %v", only4xx)
	}
}

func TestRequestLogOffForSite(t *testing.T) {
	off := false
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock, LogRequests: &off})
	f.rec.SetRequestLog(true)
	f.do("GET", "http://app.test"+sqli, "", nil)
	drain(t, f)
	if list, _ := f.db.Requests(context.Background(), storage.RequestFilter{}); len(list) != 0 {
		t.Fatalf("logged %d requests for a site with log_requests: false", len(list))
	}
}

func TestSkipPaths(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock, SkipPaths: []string{"/healthz"}})
	attack := "?id=1'%20UNION%20SELECT%20password%20FROM%20users--"
	if w := f.do("GET", "http://app.test/healthz"+attack, "", nil); w.Code != http.StatusOK {
		t.Fatalf("skip path inspected: %d", w.Code)
	}
	if w := f.do("GET", "http://app.test/healthz/deep"+attack, "", nil); w.Code != http.StatusOK {
		t.Fatalf("sub-path of skip path inspected: %d", w.Code)
	}
	for _, p := range []string{"/healthzX", "/healthz/../admin", "/other"} {
		if w := f.do("GET", "http://app.test"+p+attack, "", nil); w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", p, w.Code)
		}
	}
}
