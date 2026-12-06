package config

import (
	"strings"
	"testing"
	"time"
)

func TestProxyOptionValidation(t *testing.T) {
	c := Default()
	base := func() Site {
		return Site{Domain: "shop.example.com", Upstream: StringList{"localhost:3000"}}
	}
	ok := []func(*Site){
		func(s *Site) {},
		func(s *Site) { s.HostHeader = "upstream" },
		func(s *Site) { s.HostHeader = "internal.example:8080" },
		func(s *Site) { s.Timeout = 30; s.MaxBody = "50MB"; s.LoadBalance = "IP_HASH"; s.RateLimit = 600 },
		func(s *Site) {
			s.RequestHeaders = []string{"X-Team: web", " -Cookie "}
			s.ResponseHeaders = []string{"-Server"}
		},
	}
	for i, mod := range ok {
		s := base()
		mod(&s)
		c.Normalize(&s)
		if err := ValidateSite(&s); err != nil {
			t.Errorf("ok %d: %v", i, err)
		}
	}
	bad := map[string]func(*Site){
		"host_header":      func(s *Site) { s.HostHeader = "not a host" },
		"timeout":          func(s *Site) { s.Timeout = 4000 },
		"max_body":         func(s *Site) { s.MaxBody = "lots" },
		"at least 1KB":     func(s *Site) { s.MaxBody = "10B" },
		"load_balance":     func(s *Site) { s.LoadBalance = "random" },
		"rate_limit":       func(s *Site) { s.RateLimit = 5 },
		"Name: value":      func(s *Site) { s.RequestHeaders = []string{"X-Team web"} },
		"managed by":       func(s *Site) { s.RequestHeaders = []string{"Host: evil.example"} },
		"valid header":     func(s *Site) { s.ResponseHeaders = []string{"Bad Name: x"} },
		"response_headers": func(s *Site) { s.ResponseHeaders = []string{"-Content-Length"} },
	}
	for want, mod := range bad {
		s := base()
		mod(&s)
		c.Normalize(&s)
		err := ValidateSite(&s)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestNormalizeProxyDefaults(t *testing.T) {
	s := Site{Domain: "a.example", Upstream: StringList{"localhost:1"}, RequestHeaders: []string{"", " X-A: 1 "}}
	Default().Normalize(&s)
	if s.LoadBalance != LBRoundRobin || len(s.RequestHeaders) != 1 || s.RequestHeaders[0] != "X-A: 1" {
		t.Errorf("got %+v", s)
	}
	if (Site{MaxBody: "2KB"}).MaxBodyBytes() != 2048 {
		t.Error("MaxBodyBytes")
	}
}

func TestRateLimitOverride(t *testing.T) {
	base := Site{RateLimit: 0}
	o := DiffOverride(base, Site{RateLimit: 120})
	if o.RateLimit == nil || *o.RateLimit != 120 {
		t.Fatalf("diff %+v", o)
	}
	s := base
	o.Apply(&s)
	if s.RateLimit != 120 || len(s.Overrides) != 1 || s.Overrides[0] != "rate_limit" {
		t.Errorf("apply %+v", s)
	}
}

func TestRateLimitRules(t *testing.T) {
	c := Default()
	s := Site{Domain: "shop.example.com", Upstream: StringList{"localhost:3000"},
		RateLimits: []RateLimitRule{{Path: " /login/ ", Requests: 10, Methods: []string{" post"}}}}
	c.Normalize(&s)
	if err := ValidateSite(&s); err != nil {
		t.Fatal(err)
	}
	r := s.RateLimits[0]
	if r.Path != "/login" || r.Per != "minute" || r.Methods[0] != "POST" || r.WindowSeconds() != 60 {
		t.Errorf("normalized %+v", r)
	}
	for p, want := range map[string]bool{"/login": true, "/login/x": true, "/loginx": false, "/": false} {
		if r.MatchesPath(p) != want {
			t.Errorf("MatchesPath(%q) = %v", p, !want)
		}
	}
	if !(RateLimitRule{Path: "/"}).MatchesPath("/anything") || r.MatchesMethod("GET") || !r.MatchesMethod("POST") {
		t.Error("match")
	}
	bad := map[string][]RateLimitRule{
		"plain path":    {{Path: "login", Requests: 1}},
		"plain path ":   {{Path: "/a*", Requests: 1}},
		"requests must": {{Path: "/a", Requests: 0}},
		"per must":      {{Path: "/a", Requests: 1, Per: "day"}},
		"not an HTTP":   {{Path: "/a", Requests: 1, Methods: []string{"PO ST"}}},
		"keep one":      {{Path: "/a", Requests: 1}, {Path: "/a/", Requests: 2}},
	}
	for want, rules := range bad {
		s := Site{Domain: "shop.example.com", Upstream: StringList{"localhost:3000"}, RateLimits: rules}
		c.Normalize(&s)
		err := ValidateSite(&s)
		if err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestChallengeSettings(t *testing.T) {
	var c Challenge
	c.Normalize()
	if c.Provider != ChallengePoW || c.Difficulty != 18 || c.Duration().Hours() != 1 || c.Validate() != nil {
		t.Fatalf("defaults %+v", c)
	}
	for want, ch := range map[string]Challenge{
		"site_key":   {Provider: "turnstile", Difficulty: 18, ValidFor: "1h"},
		"provider":   {Provider: "recaptcha", Difficulty: 18, ValidFor: "1h"},
		"difficulty": {Provider: "pow", Difficulty: 40, ValidFor: "1h"},
		"valid_for":  {Provider: "pow", Difficulty: 18, ValidFor: "200h"},
	} {
		if err := ch.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	s := Site{Domain: "shop.example.com", Upstream: StringList{"localhost:3000"}, Challenge: "ALL"}
	Default().Normalize(&s)
	if s.Challenge != ChallengeAll || ValidateSite(&s) != nil {
		t.Errorf("site challenge %q", s.Challenge)
	}
	s.Challenge = "sometimes"
	if err := ValidateSite(&s); err == nil {
		t.Error("bad site challenge accepted")
	}
}

func TestSiteBots(t *testing.T) {
	s := Site{Domain: "shop.example.com", Upstream: StringList{"localhost:3000"}, Bots: SiteBots{AICrawlers: "BLOCK"}}
	Default().Normalize(&s)
	if s.Bots != (SiteBots{AICrawlers: "block", SEOTools: "allow", FakeBots: "block"}) || ValidateSite(&s) != nil {
		t.Fatalf("bots %+v", s.Bots)
	}
	s.Bots.SEOTools = "maybe"
	if err := ValidateSite(&s); err == nil || !strings.Contains(err.Error(), "seo_tools") {
		t.Errorf("bad value: %v", err)
	}
	base := Site{Domain: "a.example.com", Upstream: StringList{"localhost:3000"}}
	Default().Normalize(&base)
	want := base
	want.Bots.AICrawlers = "block"
	o := DiffOverride(base, want)
	if o.Bots == nil || o.Bots.AICrawlers != "block" {
		t.Fatalf("override %+v", o.Bots)
	}
	got := base
	o.Apply(&got)
	if got.Bots.AICrawlers != "block" || got.Bots.FakeBots != "block" {
		t.Errorf("applied %+v", got.Bots)
	}
}

func TestBans(t *testing.T) {
	c := Default()
	c.applyDefaults()
	if c.Bans == nil || *c.Bans != DefaultBans || c.Bans.Validate() != nil {
		t.Fatalf("defaults %+v", c.Bans)
	}
	// A bans section with a limit left out turns that limit off.
	c = Default()
	c.Bans = &Bans{Attacks: 10}
	c.applyDefaults()
	if c.Bans.NotFound != 0 || c.Bans.Window != "10m" || c.Bans.Duration != "1h" || c.Bans.WindowDuration() != 10*time.Minute {
		t.Fatalf("partial %+v", c.Bans)
	}
	for _, bad := range []Bans{
		{Attacks: 2, Window: "10m", Duration: "1h"},
		{NotFound: 5, Window: "10m", Duration: "1h"},
		{Attacks: 10, Window: "10s", Duration: "1h"},
		{Attacks: 10, Window: "10m", Duration: "1000h"},
		{Attacks: 10, Window: "soon", Duration: "1h"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSitePassword(t *testing.T) {
	hash := "$2a$12$" + strings.Repeat("a", 53)
	s := Site{Domain: "shop.example.com", Upstream: StringList{"localhost:3000"},
		Password: &SitePassword{Paths: []string{"admin/", "/wp-admin//"}, Users: []PasswordUser{{Name: " alice ", Hash: hash}}}}
	Default().Normalize(&s)
	if err := ValidateSite(&s); err != nil {
		t.Fatal(err)
	}
	if s.Password.Paths[0] != "/admin" || s.Password.Paths[1] != "/wp-admin" || s.Password.Users[0].Name != "alice" {
		t.Fatalf("normalized %+v", s.Password)
	}
	if !s.Password.Covers("/admin") || !s.Password.Covers("/admin/x") || s.Password.Covers("/administrator") || s.Password.Covers("/") {
		t.Fatal("Covers")
	}
	for _, bad := range []SitePassword{
		{Users: []PasswordUser{{Name: "a:b", Hash: hash}}},
		{Users: []PasswordUser{{Name: "a", Hash: "plain"}}},
		{Users: []PasswordUser{{Name: "a", Hash: hash}, {Name: "A", Hash: hash}}},
		{Paths: []string{"/x"}},
	} {
		b := bad
		s2 := Site{Domain: "a.example.com", Upstream: StringList{"localhost:3000"}, Password: &b}
		Default().Normalize(&s2)
		if ValidateSite(&s2) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Overrides: turning the file's gate off, and on.
	base := s
	want := s
	want.Password = nil
	o := DiffOverride(base, want)
	got := base
	o.Apply(&got)
	if got.Password != nil {
		t.Fatalf("override off: %+v", got.Password)
	}
	base.Password = nil
	o = DiffOverride(base, s)
	got = base
	o.Apply(&got)
	if got.Password == nil || got.Password.Users[0].Name != "alice" {
		t.Fatalf("override on: %+v", got.Password)
	}
}
