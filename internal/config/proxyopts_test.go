package config

import (
	"strings"
	"testing"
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
