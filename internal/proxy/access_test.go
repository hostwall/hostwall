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
	}, now, Lookups{Country: func(a netip.Addr) string {
		return map[string]string{"192.0.2.50": "DE", "203.0.113.7": "DE", "192.0.2.60": "FR", "192.0.2.70": "US"}[a.String()]
	}})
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
		if r := l.match(c.site, accessQuery{ip: c.ip}, now); r != nil {
			got = map[bool]string{true: "allow", false: "block"}[r.allow]
		}
		if got != c.want {
			t.Errorf("match(%s, %s) = %q, want %q", c.site, c.ip, got, c.want)
		}
	}
	// A rule that expires after the table was built stops matching.
	soon := now.Add(time.Second)
	l = compileAccess([]storage.AccessRule{{ID: 2, CIDR: "192.0.2.2/32", Action: storage.AccessBlock, ExpiresAt: &soon}}, now, Lookups{})
	if q := (accessQuery{ip: "192.0.2.2"}); l.match("x", q, now) == nil || l.match("x", q, now.Add(2*time.Second)) != nil {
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
		o.Lookups.Country = func(netip.Addr) string { return "NL" }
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

func TestAccessListOtherKinds(t *testing.T) {
	now := time.Now()
	hostCalls := 0
	look := Lookups{
		Country: func(a netip.Addr) string { return map[string]string{"192.0.2.10": "DE"}[a.String()] },
		ASN: func(a netip.Addr) uint32 {
			return map[string]uint32{"192.0.2.20": 64500, "192.0.2.21": 64501, "192.0.2.30": 64500}[a.String()]
		},
		Hostname: func(_ context.Context, ip string) string {
			hostCalls++
			return map[string]string{"192.0.2.30": "crawl-1.partner.example", "192.0.2.40": "x.scanner.example", "192.0.2.41": "scanner.example.evil.test"}[ip]
		},
	}
	l := compileAccess([]storage.AccessRule{
		{ID: 1, Kind: storage.AccessKindASN, Value: "AS64500", Action: storage.AccessBlock},
		{ID: 2, Kind: storage.AccessKindASN, Value: "64501", Action: storage.AccessChallenge},
		{ID: 3, Kind: storage.AccessKindHost, Value: "*.partner.example", Action: storage.AccessAllow},
		{ID: 4, Kind: storage.AccessKindHost, Value: "scanner.example", Action: storage.AccessBlock},
		{ID: 5, Kind: storage.AccessKindAgent, Value: "sqlmap", Action: storage.AccessBlock},
		{ID: 6, Site: "shop.test", Kind: storage.AccessKindPath, Value: "/Admin", Action: storage.AccessBlock},
		{ID: 7, Kind: storage.AccessKindPath, Value: "/login", Action: storage.AccessChallenge},
		{ID: 8, Kind: storage.AccessKindAgent, Value: "curl", Action: storage.AccessAllow}, // can't allow a user agent
		{ID: 9, Kind: storage.AccessKindASN, Value: "not-a-number", Action: storage.AccessBlock},
	}, now, look)
	cases := []struct {
		name, site, ip, ua, path string
		want                     int64 // matching rule id, 0 for none
	}{
		{"network block", "any.test", "192.0.2.20", "", "/", 1},
		{"network check", "any.test", "192.0.2.21", "", "/", 2},
		{"checked hostname allowed over its blocked network", "any.test", "192.0.2.30", "", "/", 3},
		{"hostname block", "any.test", "192.0.2.40", "", "/", 4},
		{"look-alike hostname", "any.test", "192.0.2.41", "", "/", 0},
		{"user agent, any case", "any.test", "192.0.2.99", "Mozilla sqlMap/1.7", "/", 5},
		{"user agent allow is ignored", "any.test", "192.0.2.99", "curl/8", "/", 0},
		{"path on its site", "shop.test", "192.0.2.99", "", "/admin/users", 6},
		{"path, other spellings", "shop.test", "192.0.2.99", "", "//ADMIN/./x;jsessionid=1", 6},
		{"path prefix isn't a path", "shop.test", "192.0.2.99", "", "/administrator", 0},
		{"path on another site", "blog.test", "192.0.2.99", "", "/admin", 0},
		{"check path", "blog.test", "192.0.2.99", "", "/login", 7},
		{"block beats check", "any.test", "192.0.2.20", "", "/login", 1},
	}
	for _, c := range cases {
		var got int64
		if h := l.match(c.site, accessQuery{ctx: context.Background(), ip: c.ip, ua: c.ua, path: c.path}, now); h != nil {
			got = h.id
		}
		if got != c.want {
			t.Errorf("%s: got rule %d, want %d", c.name, got, c.want)
		}
	}
	// A hostname is only looked up when a rule needs it.
	hostCalls = 0
	l.match("any.test", accessQuery{ctx: context.Background(), ip: "192.0.2.99", ua: "sqlmap"}, now)
	l2 := compileAccess([]storage.AccessRule{{ID: 5, Kind: storage.AccessKindAgent, Value: "sqlmap", Action: storage.AccessBlock}}, now, look)
	l2.match("any.test", accessQuery{ctx: context.Background(), ip: "192.0.2.99", ua: "x"}, now)
	if hostCalls != 1 { // the first table has a hostname allow rule, the second none
		t.Fatalf("hostname lookups: %d", hostCalls)
	}
	// Without the lookups, rules that need them are left out.
	if h := compileAccess([]storage.AccessRule{{ID: 1, Kind: storage.AccessKindASN, Value: "64500", Action: storage.AccessBlock}}, now, Lookups{}).
		match("x", accessQuery{ip: "192.0.2.20"}, now); h != nil {
		t.Fatal("network rule matched without a network lookup")
	}
}

func TestBlockedUserAgentIsRecorded(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{{ID: 3, Kind: storage.AccessKindAgent, Value: "BadBot", Action: storage.AccessBlock}}
	}, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	if w := f.do("GET", "http://app.test/", "", func(r *http.Request) { r.Header.Set("User-Agent", "Mozilla/5.0 badbot/2") }); w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
	events := drain(t, f)
	if len(events) != 1 || events[0].Category != storage.CategoryBlockedAgent {
		t.Fatalf("events %+v", events)
	}
	e, err := f.db.Event(context.Background(), events[0].ID)
	if err != nil || e.Details.AccessRule != 3 || e.Details.AccessKind != storage.AccessKindAgent || e.Details.AccessValue != "BadBot" {
		t.Fatalf("event %+v %v", e.Details, err)
	}
}

// A ready-made rule blocks like any other and is named in the event.
func TestPresetRuleIsRecorded(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.AccessRules = []storage.AccessRule{
			{Kind: storage.AccessKindPath, Value: "/.git", Action: storage.AccessBlock, Preset: "secrets"},
			{Site: "other.test", Kind: storage.AccessKindPath, Value: "/backup.zip", Action: storage.AccessBlock, Preset: "secrets"},
		}
	}, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	if w := f.do("GET", "http://app.test/.git/config", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
	if w := f.do("GET", "http://app.test/backup.zip", "", nil); w.Code == http.StatusForbidden {
		t.Fatal("a preset for another site blocked this one")
	}
	events := drain(t, f)
	if len(events) != 1 || events[0].Category != storage.CategoryBlockedPath {
		t.Fatalf("events %+v", events)
	}
	e, err := f.db.Event(context.Background(), events[0].ID)
	if err != nil || e.Details.AccessPreset != "secrets" || e.Details.AccessValue != "/.git" || e.Details.AccessRule != 0 {
		t.Fatalf("event %+v %v", e.Details, err)
	}
}

func TestCleanRulePath(t *testing.T) {
	for in, want := range map[string]string{"/a/b/": "/a/b", "a": "/a", "//A//./b/../c": "/a/c", "/x;y/z;w": "/x/z", "/": "/"} {
		if got := cleanRulePath(in); got != want {
			t.Errorf("cleanRulePath(%q) = %q, want %q", in, got, want)
		}
	}
	if !pathCovers("/", "/anything") || pathCovers("/a", "/ab") || !pathCovers("/a", "/a/b") {
		t.Fatal("pathCovers")
	}
}
