package proxy

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/recorder"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/waf"
)

type fixture struct {
	h    *Handler
	db   *storage.DB
	rec  *recorder.Recorder
	seen chan *http.Request
	body chan string
}

func setup(t *testing.T, sites ...config.Site) *fixture {
	t.Helper()
	return setupWith(t, nil, sites...)
}

// setupWith is setup with a hook to change the table options.
func setupWith(t *testing.T, opts func(*TableOptions), sites ...config.Site) *fixture {
	t.Helper()
	f := &fixture{seen: make(chan *http.Request, 10), body: make(chan string, 10)}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.seen <- r
		f.body <- string(b)
		w.Header().Set("X-Powered-By", "PHP/8")
		w.Header().Set("Access-Control-Allow-Origin", "*") // replaced where a CORS policy applies
		io.WriteString(w, "hello from upstream")
	}))
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	var rules []waf.SiteRules
	for i := range sites {
		sites[i].Upstream = config.StringList{upstream.URL}
		cfg.Normalize(&sites[i])
		rules = append(rules, waf.SiteRules{Domain: sites[i].Domain, Paranoia: sites[i].Paranoia, App: sites[i].App})
	}
	engine, err := waf.New(rules, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.db = db
	f.rec = recorder.New(db, log)
	trusted, _ := config.ParseTrustedProxies([]string{"10.0.0.0/8"})
	o := TableOptions{Engine: engine, TrustedProxies: trusted, HTTPSAddr: ":8443",
		Transport: NewTransport(), Recorder: f.rec, Log: log}
	if opts != nil {
		opts(&o)
	}
	table, err := NewTable(sites, o)
	if err != nil {
		t.Fatal(err)
	}
	f.h = NewHandler(table, f.rec, log)
	return f
}

func (f *fixture) do(method, target, body string, mod func(*http.Request)) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.RemoteAddr = "198.51.100.20:5555"
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0")
	r.Header.Set("Accept", "text/html")
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

const sqli = "/products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--"

func TestCleanRequestIsForwarded(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("POST", "http://app.test/form", "name=Ada&message=Hello", func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	if w.Code != 200 || w.Body.String() != "hello from upstream" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	up := <-f.seen
	if got := <-f.body; got != "name=Ada&message=Hello" {
		t.Fatalf("upstream got body %q", got)
	}
	if up.Host != "app.test" || up.Header.Get("X-Forwarded-For") != "198.51.100.20" || up.Header.Get("X-Request-Id") == "" {
		t.Fatalf("bad forwarding headers: host=%q %v", up.Host, up.Header)
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers not added")
	}
}

func TestAttackIsBlockedAndRecorded(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("GET", "http://app.test"+sqli, "", nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Request blocked") {
		t.Fatalf("got %d", w.Code)
	}
	select {
	case <-f.seen:
		t.Fatal("blocked request reached the upstream")
	default:
	}
	events := drain(t, f)
	if len(events) != 1 || events[0].Action != storage.ActionBlocked || events[0].Category != "SQL injection" || events[0].ClientIP != "198.51.100.20" {
		t.Fatalf("events %+v", events)
	}
}

func TestMonitorModeAllowsButRecords(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeMonitor})
	w := f.do("GET", "http://app.test"+sqli, "", nil)
	if w.Code != 200 {
		t.Fatalf("monitor mode blocked: %d", w.Code)
	}
	<-f.seen
	events := drain(t, f)
	if len(events) != 1 || events[0].Action != storage.ActionMonitored || events[0].Status != 200 {
		t.Fatalf("events %+v", events)
	}
}

func TestOffModeSkipsInspection(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeOff})
	if w := f.do("GET", "http://app.test"+sqli, "", nil); w.Code != 200 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestUnknownHost(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test"})
	if w := f.do("GET", "http://other.test/", "", nil); w.Code != 404 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestWildcardAlias(t *testing.T) {
	f := setup(t, config.Site{Domain: "apps.test", Aliases: []string{"*.apps.test"}, Mode: config.ModeBlock})
	for host, want := range map[string]int{"apps.test": 200, "shop.apps.test": 200, "a.b.apps.test": 404, "xapps.test": 404} {
		if w := f.do("GET", "http://"+host+"/", "", nil); w.Code != want {
			t.Errorf("%s: got %d, want %d", host, w.Code, want)
		}
	}
}

func TestHTTPSRedirect(t *testing.T) {
	f := setup(t, config.Site{Domain: "shop.example.com"})
	w := f.do("GET", "http://shop.example.com/cart?x=1", "", nil)
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "https://shop.example.com:8443/cart?x=1" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestClientIP(t *testing.T) {
	trusted, _ := config.ParseTrustedProxies([]string{"10.0.0.0/8"})
	cases := []struct {
		remote, xff, want string
	}{
		{"198.51.100.1:1", "1.2.3.4", "198.51.100.1"},           // untrusted peer: header ignored
		{"10.0.0.5:1", "1.2.3.4", "1.2.3.4"},                    // trusted peer
		{"10.0.0.5:1", "6.6.6.6, 1.2.3.4, 10.0.0.9", "1.2.3.4"}, // spoofed left entry ignored
		{"[::ffff:10.0.0.5]:1", "203.0.113.5", "203.0.113.5"},   // mapped IPv6 peer
		{"10.0.0.5:1", "", "10.0.0.5"},                          // no header
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := ClientIP(r, trusted); got != c.want {
			t.Errorf("remote=%s xff=%q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestCanUseACME(t *testing.T) {
	for h, want := range map[string]bool{"example.com": true, "localhost": false, "10.0.0.1": false, "app.test": false, "nas.local": false, "*.example.com": false} {
		if CanUseACME(h) != want {
			t.Errorf("%s: want %v", h, want)
		}
	}
}

// drain waits for the recorder to write queued events.
func drain(t *testing.T, f *fixture) []storage.Event {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.rec.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	events, err := f.db.Events(context.Background(), storage.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return events
}
