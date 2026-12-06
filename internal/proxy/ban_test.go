package proxy

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

type banLog struct {
	mu   sync.Mutex
	bans []string
	got  chan struct{}
}

func (l *banLog) on(ip, reason string, _ time.Time) {
	l.mu.Lock()
	l.bans = append(l.bans, ip+": "+reason)
	l.mu.Unlock()
	l.got <- struct{}{}
}

func TestBannerCounts(t *testing.T) {
	l := &banLog{got: make(chan struct{}, 10)}
	b := NewBanner(l.on)
	now := time.Now()
	// No limits yet: nothing counts.
	for i := 0; i < 10; i++ {
		b.Attack("192.0.2.1", now)
	}
	b.SetLimits(BanLimits{Attacks: 3, NotFound: 5, Window: 10 * time.Minute, Duration: time.Hour})
	b.Attack("192.0.2.1", now)
	b.Attack("192.0.2.1", now)
	// The window ends: counting starts over.
	b.Attack("192.0.2.1", now.Add(11*time.Minute))
	b.Attack("192.0.2.1", now.Add(11*time.Minute))
	select {
	case <-l.got:
		t.Fatalf("banned too early: %v", l.bans)
	case <-time.After(50 * time.Millisecond):
	}
	b.Attack("192.0.2.1", now.Add(12*time.Minute))
	<-l.got
	// Banned: no second ban while it lasts.
	for i := 0; i < 5; i++ {
		b.Attack("192.0.2.1", now.Add(13*time.Minute))
	}
	for i := 0; i < 5; i++ {
		b.NotFound("192.0.2.2", now)
	}
	<-l.got
	select {
	case <-l.got:
		t.Fatalf("extra ban: %v", l.bans)
	case <-time.After(50 * time.Millisecond):
	}
	if l.bans[0] != "192.0.2.1: 3 attacks blocked in 10 minutes" || l.bans[1] != "192.0.2.2: 5 pages not found in 10 minutes" {
		t.Fatalf("bans %q", l.bans)
	}
	// Forget lets an unbanned address be counted again at once.
	b.Forget("192.0.2.1")
	for i := 0; i < 3; i++ {
		b.Attack("192.0.2.1", now.Add(14*time.Minute))
	}
	<-l.got
	// A limit of 0 is off.
	b.SetLimits(BanLimits{Attacks: 0, NotFound: 5, Window: time.Minute, Duration: time.Hour})
	for i := 0; i < 50; i++ {
		b.Attack("192.0.2.3", now)
	}
	select {
	case <-l.got:
		t.Fatalf("attack limit 0 banned: %v", l.bans)
	case <-time.After(50 * time.Millisecond):
	}
	var nilB *Banner
	nilB.Attack("x", now) // safe
}

func TestSpell(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Minute: "1 minute", 10 * time.Minute: "10 minutes", time.Hour: "1 hour", 90 * time.Minute: "90 minutes", 48 * time.Hour: "2 days", 30 * time.Second: "30 seconds"} {
		if got := spell(d); got != want {
			t.Errorf("spell(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestAttacksLeadToBan(t *testing.T) {
	l := &banLog{got: make(chan struct{}, 10)}
	b := NewBanner(l.on)
	b.SetLimits(BanLimits{Attacks: 3, Window: time.Minute, Duration: time.Hour})
	f := setupWith(t, func(o *TableOptions) { o.Banner = b }, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	for i := 0; i < 3; i++ {
		if w := f.do("GET", "http://app.test"+sqli, "", nil); w.Code != http.StatusForbidden {
			t.Fatalf("attack %d: %d", i, w.Code)
		}
	}
	select {
	case <-l.got:
	case <-time.After(2 * time.Second):
		t.Fatal("no ban after 3 attacks")
	}
	// The server adds a block rule; the table applies it without a rebuild.
	f.h.Table().SetAccessRules([]storage.AccessRule{{ID: 9, CIDR: "198.51.100.20/32", Action: storage.AccessBlock}})
	if w := f.do("GET", "http://app.test/", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("banned address got %d", w.Code)
	}
	// Monitor mode never bans.
	l2 := &banLog{got: make(chan struct{}, 10)}
	b2 := NewBanner(l2.on)
	b2.SetLimits(BanLimits{Attacks: 3, Window: time.Minute, Duration: time.Hour})
	f2 := setupWith(t, func(o *TableOptions) { o.Banner = b2 }, config.Site{Domain: "app.test", Mode: config.ModeMonitor})
	for i := 0; i < 5; i++ {
		f2.do("GET", "http://app.test"+sqli, "", nil)
		<-f2.seen
	}
	select {
	case <-l2.got:
		t.Fatal("monitor mode banned")
	case <-time.After(100 * time.Millisecond):
	}
}
