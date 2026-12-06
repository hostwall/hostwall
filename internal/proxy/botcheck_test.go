package proxy

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/hostwall/hostwall/internal/bots"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// testDNS says 66.249.66.1 is Googlebot; everything else has no name.
type testDNS struct{}

func (testDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if addr == "66.249.66.1" {
		return []string{"crawl-66-249-66-1.googlebot.com."}, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (testDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if host == "crawl-66-249-66-1.googlebot.com" {
		return []net.IPAddr{{IP: net.ParseIP("66.249.66.1")}}, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

const googlebotUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func TestBots(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.Bots = bots.NewVerifier(testDNS{})
		o.Challenger = testChallenger(config.ChallengePoW)
	},
		config.Site{Domain: "bots.test", Mode: config.ModeBlock, Challenge: config.ChallengeAll, RateLimit: 10,
			Bots: config.SiteBots{AICrawlers: config.BotBlock}},
		config.Site{Domain: "mon.test", Mode: config.ModeMonitor, Bots: config.SiteBots{SEOTools: config.BotBlock}})

	ua := func(s, ip string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("User-Agent", s); r.RemoteAddr = ip + ":1234" }
	}
	// The real Googlebot skips the visitor check and the site-wide limit.
	for i := 0; i < 12; i++ {
		if w := f.do("GET", "http://bots.test/page", "", ua(googlebotUA, "66.249.66.1")); w.Code != 200 {
			t.Fatalf("real Googlebot request %d = %d", i, w.Code)
		}
		<-f.seen
		<-f.body
	}
	// A fake one is blocked.
	if w := f.do("GET", "http://bots.test/page", "", ua(googlebotUA, "203.0.113.50")); w.Code != http.StatusForbidden || w.Header().Get("X-Hostwall-Challenge") != "" {
		t.Errorf("fake Googlebot = %d", w.Code)
	}
	// AI crawlers are blocked on this site.
	if w := f.do("GET", "http://bots.test/page", "", ua("Mozilla/5.0 (compatible; GPTBot/1.2)", "203.0.113.51")); w.Code != http.StatusForbidden || w.Header().Get("X-Hostwall-Challenge") != "" {
		t.Errorf("GPTBot = %d", w.Code)
	}
	// Twice in a minute: still blocked, recorded once.
	f.do("GET", "http://bots.test/other", "", ua("Mozilla/5.0 (compatible; GPTBot/1.2)", "203.0.113.51"))
	// Monitor mode only records the SEO crawler.
	if w := f.do("GET", "http://mon.test/", "", ua("Mozilla/5.0 (compatible; AhrefsBot/7.0)", "203.0.113.52")); w.Code != 200 {
		t.Errorf("monitor mode SEO bot = %d", w.Code)
	}
	<-f.seen
	<-f.body

	got := map[string]int{}
	for _, e := range drain(t, f) {
		got[e.Category+"/"+e.Action]++
		if e.Category == storage.CategoryFakeBot {
			full, _ := f.db.Event(context.Background(), e.ID)
			if full.Details.Bot != "Googlebot" {
				t.Errorf("fake bot details %+v", full.Details)
			}
		}
	}
	want := map[string]int{
		storage.CategoryFakeBot + "/blocked":   1,
		storage.CategoryAICrawler + "/blocked": 1,
		storage.CategorySEOBot + "/monitored":  1,
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %d events, want %d (all: %v)", k, got[k], n, got)
		}
	}
}
