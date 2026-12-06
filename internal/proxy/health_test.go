package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/recorder"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/waf"
)

// deadAddr returns an address that refuses connections.
func deadAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func healthTable(t *testing.T, h *Health, sc config.Site) *Handler {
	t.Helper()
	cfg := config.Default()
	cfg.Normalize(&sc)
	if err := config.ValidateSite(&sc); err != nil {
		t.Fatal(err)
	}
	engine, err := waf.New([]waf.SiteRules{{Domain: sc.Domain, Paranoia: 1}}, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rec := recorder.New(db, log)
	table, err := NewTable([]config.Site{sc}, TableOptions{Engine: engine, HTTPSAddr: "off", Transport: NewTransport(), Recorder: rec, Log: log, Health: h})
	if err != nil {
		t.Fatal(err)
	}
	return NewHandler(table, rec, log)
}

func get(hd *Handler, method, url, body string) int {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, url, rd)
	r.RemoteAddr = "198.51.100.20:5555"
	r.Header.Set("User-Agent", "Mozilla/5.0 Firefox/120")
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	hd.ServeHTTP(w, r)
	return w.Code
}

func TestFailoverToAnotherAddress(t *testing.T) {
	var hits atomic.Int32
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "ok")
	}))
	defer good.Close()
	dead := deadAddr(t)
	h := NewHealth(nil)
	hd := healthTable(t, h, config.Site{Domain: "app.test", Mode: config.ModeBlock,
		Upstream: config.StringList{dead, good.URL}})

	// Every GET gets through: the first one to the dead address is sent
	// again to the good one, and then the dead one is skipped.
	for i := range 6 {
		if c := get(hd, "GET", "http://app.test/page", ""); c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if hits.Load() != 6 {
		t.Fatalf("good address got %d requests", hits.Load())
	}
	st := h.Site("app.test")
	if len(st) != 2 || st[0].Up || !strings.Contains(st[0].Error, "refused") || !st[1].Up {
		t.Fatalf("status %+v", st)
	}
	// Requests with a body go to the good address while the other is down.
	if c := get(hd, "POST", "http://app.test/form", "a=1"); c != 200 {
		t.Fatalf("POST: %d", c)
	}

	// After the back-off, the address is tried again; it's still dead, so
	// it goes back to being skipped and nothing fails.
	u := hd.Table().sites[0].health[0]
	u.retryAt.Store(time.Now().Add(-time.Second).UnixNano())
	for range 4 {
		if c := get(hd, "GET", "http://app.test/", ""); c != 200 {
			t.Fatalf("after back-off: %d", c)
		}
	}
	if !u.down.Load() {
		t.Fatal("dead address marked up")
	}

	// A reload keeps what is known.
	hd2 := healthTable(t, h, config.Site{Domain: "app.test", Mode: config.ModeBlock,
		Upstream: config.StringList{dead, good.URL}})
	if !hd2.Table().sites[0].health[0].down.Load() {
		t.Fatal("reload forgot the address is down")
	}
	// A removed site is forgotten.
	healthTable(t, h, config.Site{Domain: "other.test", Upstream: config.StringList{good.URL}})
	if len(h.Site("app.test")) != 0 {
		t.Fatal("removed site still tracked")
	}
}

func TestAllAddressesDown(t *testing.T) {
	h := NewHealth(nil)
	hd := healthTable(t, h, config.Site{Domain: "app.test", Mode: config.ModeBlock,
		Upstream: config.StringList{deadAddr(t), deadAddr(t)}})
	for range 3 {
		if c := get(hd, "GET", "http://app.test/", ""); c != http.StatusBadGateway {
			t.Fatalf("got %d", c)
		}
	}
	for _, st := range h.Site("app.test") {
		if st.Up {
			t.Fatalf("%+v", st)
		}
	}
}

func TestActiveHealthCheck(t *testing.T) {
	var sick atomic.Bool
	var host atomic.Value
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			host.Store(r.Host)
			if sick.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		io.WriteString(w, "ok")
	}))
	defer app.Close()
	h := NewHealth(nil)
	hd := healthTable(t, h, config.Site{Domain: "app.test", Mode: config.ModeBlock,
		Upstream:    config.StringList{app.URL},
		HealthCheck: &config.HealthCheck{Path: "/healthz", Interval: 5}})
	u := hd.Table().sites[0].health[0]
	ctx := context.Background()

	h.probe(ctx, u)
	if host.Load() != "app.test" {
		t.Fatalf("health check Host = %v", host.Load())
	}
	sick.Store(true)
	h.probe(ctx, u)
	if st := h.Site("app.test")[0]; !st.Up || !st.Checked {
		t.Fatalf("one failed check took it down: %+v", st)
	}
	h.probe(ctx, u)
	st := h.Site("app.test")[0]
	if st.Up || !strings.Contains(st.Error, "503") {
		t.Fatalf("two failed checks: %+v", st)
	}
	// With a health check, the back-off doesn't bring it back; a good
	// check does.
	u.retryAt.Store(0)
	if u.usable(time.Now()) {
		t.Fatal("down address usable before a good check")
	}
	sick.Store(false)
	h.probe(ctx, u)
	if !h.Site("app.test")[0].Up {
		t.Fatal("good check didn't bring it back")
	}
}

func TestHealthCheckConfig(t *testing.T) {
	for _, hc := range []config.HealthCheck{{Path: "healthz", Interval: 10}, {Path: "/ok", Interval: 1}, {Path: "/a b", Interval: 10}} {
		sc := config.Site{Domain: "a.test", Upstream: config.StringList{"x:1"}, HealthCheck: &hc}
		config.Default().Normalize(&sc)
		if err := config.ValidateSite(&sc); err == nil {
			t.Errorf("%+v accepted", hc)
		}
	}
	sc := config.Site{Domain: "a.test", Upstream: config.StringList{"x:1"}, HealthCheck: &config.HealthCheck{Path: "/up"}}
	config.Default().Normalize(&sc)
	if err := config.ValidateSite(&sc); err != nil || sc.HealthCheck.Interval != config.DefaultHealthInterval {
		t.Fatalf("%v %+v", err, sc.HealthCheck)
	}
}
