package config

import "testing"

func TestAppSetting(t *testing.T) {
	c := Default()
	s := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}, App: " WordPress "}
	c.Normalize(&s)
	if err := ValidateSite(&s); err != nil || s.App != "wordpress" {
		t.Fatalf("%q %v", s.App, err)
	}
	bad := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}, App: "wordpres"}
	c.Normalize(&bad)
	if ValidateSite(&bad) == nil {
		t.Fatal("unknown app accepted")
	}
	for _, a := range Apps {
		if a.ID == "" || a.Name == "" {
			t.Fatalf("app %+v", a)
		}
		for _, l := range a.Logins {
			probe := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}, RateLimits: []RateLimitRule{l}}
			c.Normalize(&probe)
			if err := ValidateSite(&probe); err != nil {
				t.Fatalf("%s login limit %+v: %v", a.ID, l, err)
			}
		}
	}
}

func TestEffectiveRateLimits(t *testing.T) {
	s := Site{App: "drupal", RateLimits: []RateLimitRule{{Path: "/user/login", Requests: 3, Per: "minute"}, {Path: "/api", Requests: 100, Per: "minute"}}}
	got := s.EffectiveRateLimits()
	// Own /user/login and /api, plus the app's /user/password.
	if len(got) != 3 || got[0].Requests != 3 || got[2].Path != "/user/password" {
		t.Fatalf("%+v", got)
	}
	if n := len(Site{RateLimits: s.RateLimits}.EffectiveRateLimits()); n != 2 {
		t.Fatalf("no app: %d", n)
	}
}

func TestAppOverride(t *testing.T) {
	c := Default()
	base := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}, App: "magento"}
	c.Normalize(&base)
	same := base
	if o := DiffOverride(base, same); o.App != nil {
		t.Fatalf("unchanged app overridden: %v", *o.App)
	}
	want := base
	want.App = ""
	o := DiffOverride(base, want)
	got := base
	o.Apply(&got)
	if o.App == nil || got.App != "" || len(got.Overrides) != 1 || got.Overrides[0] != "app" {
		t.Fatalf("%+v", got)
	}
}
