package alerts

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

type sink struct {
	mu   sync.Mutex
	got  []map[string]any
	hdrs []http.Header
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m := map[string]any{}
	if json.Unmarshal(body, &m) != nil {
		m["raw"] = string(body)
	}
	s.mu.Lock()
	s.got = append(s.got, m)
	s.hdrs = append(s.hdrs, r.Header.Clone())
	s.mu.Unlock()
}

func (s *sink) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.got) }

func newManager() *Manager { return New(slog.New(slog.DiscardHandler)) }

func TestSenders(t *testing.T) {
	k := &sink{}
	srv := httptest.NewServer(k)
	defer srv.Close()
	m := newManager()
	chans := []config.AlertChannel{{Type: "slack", URL: srv.URL}, {Type: "discord", URL: srv.URL}, {Type: "webhook", URL: srv.URL}, {Type: "ntfy", URL: srv.URL}}
	if err := m.Test(context.Background(), chans); err != nil {
		t.Fatal(err)
	}
	if k.count() != 4 {
		t.Fatalf("got %d requests", k.count())
	}
	if k.got[0]["text"] == nil || k.got[1]["content"] == nil || k.got[2]["event"] != "test" {
		t.Errorf("bodies: %v", k.got)
	}
	if k.hdrs[3].Get("Title") != "Test alert from HostWall" {
		t.Errorf("ntfy title: %q", k.hdrs[3].Get("Title"))
	}
}

func TestSendError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no such hook", 404) }))
	defer srv.Close()
	err := newManager().Test(context.Background(), []config.AlertChannel{{Type: "slack", URL: srv.URL}})
	if err == nil {
		t.Fatal("want an error")
	}
}

func TestCooldownAndSpike(t *testing.T) {
	k := &sink{}
	srv := httptest.NewServer(k)
	defer srv.Close()
	m := newManager()
	m.Configure(config.Alerts{Channels: []config.AlertChannel{{Type: "webhook", URL: srv.URL}}, AttackThreshold: 3, Events: []string{config.AlertAttacks, config.AlertSiteDown}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	m.Notify(Alert{Event: config.AlertSignIn, Title: "not wanted"})
	m.Notify(Alert{Event: config.AlertSiteDown, Site: "a.test", Title: "down"})
	m.Notify(Alert{Event: config.AlertSiteDown, Site: "a.test", Title: "down again"}) // cooldown
	m.Blocked("b.test", "sqli")
	m.Blocked("b.test", "sqli")
	m.Blocked("b.test", "sqli") // reaches 3
	m.Blocked("b.test", "sqli") // cooldown

	deadline := time.Now().Add(3 * time.Second)
	for k.count() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := k.count(); n != 2 {
		t.Fatalf("sent %d alerts, want 2: %v", n, k.got)
	}
	if st := m.Statuses(); len(st) != 1 || st[0].SentAt.IsZero() || st[0].Error != "" {
		t.Errorf("status: %+v", st)
	}
}
