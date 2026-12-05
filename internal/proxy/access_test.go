package proxy

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

func rule(site, cidr, action string) storage.AccessRule {
	return storage.AccessRule{ID: 1, Site: site, CIDR: cidr, Action: action}
}

func TestAccessListMatch(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Minute)
	l := compileAccess([]storage.AccessRule{
		rule("", "203.0.113.0/24", storage.AccessBlock),
		rule("", "203.0.113.7/32", storage.AccessAllow),
		rule("shop.test", "198.51.100.9/32", storage.AccessBlock),
		{ID: 9, CIDR: "192.0.2.1/32", Action: storage.AccessBlock, ExpiresAt: &past},
		rule("", "2001:db8::/32", storage.AccessBlock),
		{ID: 20, Country: "DE", Action: storage.AccessBlock},
		{ID: 21, Site: "shop.test", Country: "FR", Action: storage.AccessBlock},
		{ID: 22, Country: "US", Action: storage.AccessAllow}, // countries can only be blocked
	}, now, func(a netip.Addr) string {
		return map[string]string{"192.0.2.50": "DE", "203.0.113.7": "DE", "192.0.2.60": "FR", "192.0.2.70": "US"}[a.String()]
	})
	cases := []struct {
		site, ip string
		want     string // "", "block" or "allow"
	}{
		{"any.test", "203.0.113.50", "block"},
		{"any.test", "203.0.113.7", "allow"}, // allow wins over the wider block
		{"shop.test", "198.51.100.9", "block"},
		{"blog.test", "198.51.100.9", ""}, // site rule only applies to its site
		{"any.test", "192.0.2.1", ""},     // expired
		{"any.test", "::ffff:203.0.113.50", "block"},
		{"any.test", "2001:db8::5", "block"},
		{"any.test", "not-an-ip", ""},
		{"any.test", "192.0.2.50", "block"},  // country DE, all sites
		{"any.test", "203.0.113.7", "allow"}, // an allowed address beats its blocked country
		{"shop.test", "192.0.2.60", "block"}, // country FR on shop.test only
		{"blog.test", "192.0.2.60", ""},
		{"any.test", "192.0.2.70", ""}, // country allow rules are ignored
	}
	for _, c := range cases {
		got := ""
		if r := l.match(c.site, c.ip, now); r != nil {
			got = map[bool]string{true: "allow", false: "block"}[r.allow]
		}
		if got != c.want {
			t.Errorf("match(%s, %s) = %q, want %q", c.site, c.ip, got, c.want)
		}
	}
	// A rule that expires after the table was built stops matching.
	soon := now.Add(time.Second)
	l = compileAccess([]storage.AccessRule{{ID: 2, CIDR: "192.0.2.2/32", Action: storage.AccessBlock, ExpiresAt: &soon}}, now, nil)
	if l.match("x", "192.0.2.2", now) == nil || l.match("x", "192.0.2.2", now.Add(2*time.Second)) != nil {
		t.Fatal("expiry not honoured at match time")
	}
}

func TestBlockedIPIsRefusedAndRecorded(t *testing.T) {
	page := map[string]storage.BlockPage{"": {Title: "Access denied", Contact: "security@example.com"}}
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{{ID: 4, CIDR: "198.51.100.0/24", Action: storage.AccessBlock}}
		o.BlockPages = page
	}, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("GET", "http://app.test/", "", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "Access denied") || !strings.Contains(body, `href="mailto:security@example.com"`) {
		t.Fatalf("custom block page not used: %s", body)
	}
	select {
	case <-f.seen:
		t.Fatal("blocked IP reached the upstream")
	default:
	}
	events := drain(t, f)
	if len(events) != 1 || events[0].Category != storage.CategoryBlockedIP || events[0].Action != storage.ActionBlocked {
		t.Fatalf("events %+v", events)
	}
	// The list leaves details out; load the event itself.
	e, err := f.db.Event(context.Background(), events[0].ID)
	if err != nil || e.Details.AccessRule != 4 || e.Details.AccessCIDR != "198.51.100.0/24" || e.Details.Host != "app.test" {
		t.Fatalf("event %+v %v", e, err)
	}
}

func TestAllowedIPSkipsInspection(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{{ID: 1, CIDR: "198.51.100.20/32", Action: storage.AccessAllow}}
	}, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("GET", "http://app.test"+sqli, "", nil)
	if w.Code != 200 {
		t.Fatalf("allowed IP was blocked: %d", w.Code)
	}
	<-f.seen
	if events := drain(t, f); len(events) != 0 {
		t.Fatalf("allowed IP produced events: %+v", events)
	}
}

func TestBlockedIPInMonitorModeIsOnlyRecorded(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{{ID: 1, Site: "app.test", CIDR: "198.51.100.20/32", Action: storage.AccessBlock}}
	}, config.Site{Domain: "app.test", Mode: config.ModeMonitor})
	if w := f.do("GET", "http://app.test/", "", nil); w.Code != 200 {
		t.Fatalf("monitor mode refused: %d", w.Code)
	}
	<-f.seen
	events := drain(t, f)
	if len(events) != 1 || events[0].Action != storage.ActionMonitored || events[0].Status != 200 {
		t.Fatalf("events %+v", events)
	}
}

func TestBlockPageText(t *testing.T) {
	p := blockedPage(403, "abc", storage.BlockPage{})
	if p.Title != storage.DefaultBlockPage.Title || p.Contact != "" {
		t.Fatalf("defaults: %+v", p)
	}
	p = blockedPage(403, "abc", storage.BlockPage{Message: "Call us", Contact: "https://example.com/help"})
	if p.Title != storage.DefaultBlockPage.Title || p.Message != "Call us" || p.ContactHref != "https://example.com/help" {
		t.Fatalf("custom: %+v", p)
	}
	// Site text, then all-sites text, field by field.
	tb := &Table{pages: map[string]storage.BlockPage{"": {Title: "All", Message: "All msg"}, "a.test": {Title: "A"}}}
	if got := tb.blockPage("a.test"); got.Title != "A" || got.Message != "All msg" {
		t.Fatalf("merge: %+v", got)
	}
	// html/template refuses a javascript: link even if one got stored.
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{{ID: 1, CIDR: "198.51.100.20/32", Action: storage.AccessBlock}}
		o.BlockPages = map[string]storage.BlockPage{"": {Contact: "javascript:alert(1)"}}
	}, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	if body := f.do("GET", "http://app.test/", "", nil).Body.String(); strings.Contains(body, "javascript:") && strings.Contains(body, `href="javascript`) {
		t.Fatalf("unsafe link rendered: %s", body)
	}
}

func TestBlockedCountryIsRefusedAndRecorded(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{{ID: 7, Country: "NL", Action: storage.AccessBlock}}
		o.Country = func(netip.Addr) string { return "NL" }
	}, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	if w := f.do("GET", "http://app.test/", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
	events := drain(t, f)
	if len(events) != 1 || events[0].Category != storage.CategoryBlockedCountry || events[0].Country != "NL" {
		t.Fatalf("events %+v", events)
	}
	e, err := f.db.Event(context.Background(), events[0].ID)
	if err != nil || e.Details.AccessRule != 7 || e.Details.AccessCountry != "NL" {
		t.Fatalf("event %+v %v", e, err)
	}
}
