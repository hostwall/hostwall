package storage

import (
	"context"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

func TestAccessRules(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	id, err := db.SaveAccessRule(ctx, AccessRule{CIDR: "203.0.113.7/32", Action: AccessBlock, Note: "scanner", CreatedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	// Same site and range: updated in place, not duplicated.
	exp := time.Now().Add(time.Hour)
	id2, err := db.SaveAccessRule(ctx, AccessRule{CIDR: "203.0.113.7/32", Action: AccessAllow, ExpiresAt: &exp})
	if err != nil || id2 != id {
		t.Fatalf("resave: %d %v", id2, err)
	}
	if _, err := db.SaveAccessRule(ctx, AccessRule{Site: "shop.test", CIDR: "203.0.113.7/32", Action: AccessBlock}); err != nil {
		t.Fatal(err)
	}
	rules, err := db.AccessRules(ctx)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules %v %v", rules, err)
	}
	r, err := db.AccessRule(ctx, id)
	if err != nil || r.Action != AccessAllow || r.ExpiresAt == nil || r.ExpiresAt.Unix() != exp.Unix() || r.Expired(time.Now()) {
		t.Fatalf("rule %+v %v", r, err)
	}
	if !r.Expired(exp.Add(time.Second)) {
		t.Fatal("Expired after the expiry time")
	}
	if err := db.DeleteAccessRule(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteAccessRule(ctx, id); err != ErrNotFound {
		t.Fatalf("second delete: %v", err)
	}
	// Deleting a site removes its rules.
	if err := db.SaveSite(ctx, config.Site{Domain: "shop.test", Upstream: config.StringList{"localhost:3000"}, Mode: "block"}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSite(ctx, "shop.test"); err != nil {
		t.Fatal(err)
	}
	if rules, _ := db.AccessRules(ctx); len(rules) != 0 {
		t.Fatalf("site rules left after delete: %v", rules)
	}
	// Prune removes rules that expired over a day ago.
	old := time.Now().Add(-48 * time.Hour)
	if _, err := db.SaveAccessRule(ctx, AccessRule{CIDR: "192.0.2.1/32", Action: AccessBlock, ExpiresAt: &old}); err != nil {
		t.Fatal(err)
	}
	if err := db.Prune(ctx, 30, 7); err != nil {
		t.Fatal(err)
	}
	if rules, _ := db.AccessRules(ctx); len(rules) != 0 {
		t.Fatalf("expired rule not pruned: %v", rules)
	}
}

func TestAuditLog(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	for _, e := range []AuditEntry{
		{Actor: "admin", IP: "127.0.0.1", Action: "auth.login"},
		{Actor: "admin", Action: "site.update", Target: "shop.example.com", Details: "mode monitor → block"},
		{Actor: "cli", Action: "site.create", Target: "blog_1.example.com"},
	} {
		if err := db.AddAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	all, err := db.AuditLog(ctx, AuditFilter{})
	if err != nil || len(all) != 3 || all[0].Action != "site.create" || all[0].Time.IsZero() {
		t.Fatalf("all %+v %v", all, err)
	}
	if site, _ := db.AuditLog(ctx, AuditFilter{Action: "site"}); len(site) != 2 {
		t.Fatalf("action prefix: %+v", site)
	}
	// "_" and "%" are literal in search.
	if q, _ := db.AuditLog(ctx, AuditFilter{Q: "blog_1"}); len(q) != 1 {
		t.Fatalf("search: %+v", q)
	}
	if q, _ := db.AuditLog(ctx, AuditFilter{Q: "blog%"}); len(q) != 0 {
		t.Fatalf("wildcard not escaped: %+v", q)
	}
	page, _ := db.AuditLog(ctx, AuditFilter{Before: all[0].ID, Limit: 1})
	if len(page) != 1 || page[0].ID != all[1].ID {
		t.Fatalf("paging: %+v", page)
	}
	// Who and when.
	old := time.Now().Add(-10 * 24 * time.Hour)
	if err := db.AddAudit(ctx, AuditEntry{Time: old, Actor: "HostWall", Action: "access.ban", Target: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if cli, _ := db.AuditLog(ctx, AuditFilter{Actor: "cli"}); len(cli) != 1 || cli[0].Action != "site.create" {
		t.Fatalf("actor: %+v", cli)
	}
	week := AuditFilter{Since: time.Now().Add(-7 * 24 * time.Hour)}
	if recent, _ := db.AuditLog(ctx, week); len(recent) != 3 {
		t.Fatalf("since: %+v", recent)
	}
	if n, err := db.AuditCount(ctx, week); err != nil || n != 3 {
		t.Fatalf("count: %d %v", n, err)
	}
	before := AuditFilter{Until: time.Now().Add(-7 * 24 * time.Hour)}
	if older, _ := db.AuditLog(ctx, before); len(older) != 1 || older[0].Actor != "HostWall" {
		t.Fatalf("until: %+v", older)
	}
	if n, _ := db.AuditCount(ctx, AuditFilter{Action: "site", Actor: "admin"}); n != 1 {
		t.Fatalf("count with filters: %d", n)
	}
	if actors, err := db.AuditActors(ctx); err != nil || len(actors) != 3 || actors[0] != "admin" {
		t.Fatalf("actors: %v %v", actors, err)
	}
}

func TestBlockPages(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	if p, err := db.BlockPages(ctx); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	if err := db.SaveBlockPage(ctx, "", BlockPage{Title: "Denied"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveBlockPage(ctx, "a.test", BlockPage{Contact: "x@example.com"}); err != nil {
		t.Fatal(err)
	}
	p, _ := db.BlockPages(ctx)
	if p[""].Title != "Denied" || p["a.test"].Contact != "x@example.com" {
		t.Fatalf("pages %+v", p)
	}
	_ = db.SaveBlockPage(ctx, "", BlockPage{})
	_ = db.SaveBlockPage(ctx, "a.test", BlockPage{})
	if v, _ := db.Setting(ctx, KeyBlockPages); v != "" {
		t.Fatalf("setting left after clearing: %q", v)
	}
}

func TestAccessRuleKinds(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	ua, err := db.SaveAccessRule(ctx, AccessRule{Kind: AccessKindAgent, Value: "sqlmap", Action: AccessBlock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveAccessRule(ctx, AccessRule{Kind: AccessKindPath, Value: "/admin", Action: AccessChallenge}); err != nil {
		t.Fatal(err)
	}
	// The same kind and value again updates the rule.
	if id, err := db.SaveAccessRule(ctx, AccessRule{Kind: AccessKindAgent, Value: "sqlmap", Action: AccessChallenge}); err != nil || id != ua {
		t.Fatalf("resave: %d %v", id, err)
	}
	if _, err := db.SaveAccessRule(ctx, AccessRule{CIDR: "192.0.2.1/32", Action: AccessBlock}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveAccessRule(ctx, AccessRule{Country: "DE", Action: AccessBlock}); err != nil {
		t.Fatal(err)
	}
	rules, err := db.AccessRules(ctx)
	if err != nil || len(rules) != 4 {
		t.Fatalf("rules %+v %v", rules, err)
	}
	kinds := map[string]AccessRule{}
	for _, r := range rules {
		kinds[r.Kind] = r
	}
	if kinds[AccessKindAgent].Value != "sqlmap" || kinds[AccessKindAgent].Action != AccessChallenge ||
		kinds[AccessKindPath].Value != "/admin" || kinds[AccessKindIP].CIDR != "192.0.2.1/32" || kinds[AccessKindCountry].Country != "DE" {
		t.Fatalf("kinds %+v", kinds)
	}
}
