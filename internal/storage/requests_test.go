package storage

import (
	"context"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

func TestRequestLogStorage(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	now := time.Now()
	err := db.InsertRequests(ctx, []RequestLog{
		{Time: now.AddDate(0, 0, -5), RequestID: "old", Site: "a.com", ClientIP: "1.1.1.1", Method: "GET", URI: "/old", Status: 200, Action: RequestAllowed},
		{Time: now, RequestID: "r1", Site: "a.com", ClientIP: "1.1.1.1", Method: "GET", URI: "/home", Status: 200, Action: RequestAllowed},
		{Time: now, RequestID: "r2", Site: "b.com", ClientIP: "2.2.2.2", Method: "POST", URI: "/login", Status: 403, Action: RequestBlocked, Inspected: true},
		{Time: now, RequestID: "r3", Site: "a.com", ClientIP: "1.1.1.1", Method: "GET", URI: "/missing", Status: 404, Action: RequestAllowed},
	})
	if err != nil {
		t.Fatal(err)
	}
	count := func(f RequestFilter) int {
		l, err := db.Requests(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	for name, c := range map[string]struct {
		f    RequestFilter
		want int
	}{
		"all":       {RequestFilter{}, 4},
		"site":      {RequestFilter{Site: "a.com"}, 3},
		"4xx":       {RequestFilter{Status: 4}, 2},
		"exact":     {RequestFilter{Status: 404}, 1},
		"method":    {RequestFilter{Method: "post"}, 1},
		"action":    {RequestFilter{Action: RequestBlocked}, 1},
		"search":    {RequestFilter{Search: "logi"}, 1},
		"requestid": {RequestFilter{Search: "r3"}, 1},
		"ip":        {RequestFilter{ClientIP: "2.2.2.2"}, 1},
	} {
		if got := count(c.f); got != c.want {
			t.Errorf("%s: got %d, want %d", name, got, c.want)
		}
	}
	if err := db.PruneRequests(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if got := count(RequestFilter{}); got != 3 {
		t.Fatalf("after prune: %d", got)
	}
}

func TestSiteOverrides(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	cfg := config.Default()
	cfg.Sites = []config.Site{{Domain: "file.test", Upstream: config.StringList{"localhost:3000"}, Mode: "block"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	m := "monitor"
	skip := []string{"healthz"}
	if err := db.SaveSiteOverride(ctx, "file.test", config.SiteOverride{Mode: &m, SkipPaths: &skip}); err != nil {
		t.Fatal(err)
	}
	sites, warnings, err := db.AllSites(ctx, cfg)
	if err != nil || len(warnings) != 0 || len(sites) != 1 {
		t.Fatalf("%v %v %v", sites, warnings, err)
	}
	s := sites[0]
	if s.Mode != "monitor" || len(s.SkipPaths) != 1 || s.SkipPaths[0] != "/healthz" || len(s.Overrides) != 2 || s.Source != config.SourceFile {
		t.Fatalf("override not applied: %+v", s)
	}
	if cfg.Sites[0].Mode != "block" {
		t.Fatal("override changed the loaded config")
	}
	// A bad override is ignored with a warning, never breaking the site.
	bad := "panic"
	_ = db.SaveSiteOverride(ctx, "file.test", config.SiteOverride{Mode: &bad})
	sites, warnings, _ = db.AllSites(ctx, cfg)
	if len(warnings) != 1 || sites[0].Mode != "block" {
		t.Fatalf("bad override: %v %+v", warnings, sites[0])
	}
	_ = db.DeleteSiteOverride(ctx, "file.test")
	sites, _, _ = db.AllSites(ctx, cfg)
	if sites[0].Mode != "block" || len(sites[0].Overrides) != 0 {
		t.Fatalf("reset: %+v", sites[0])
	}
}
