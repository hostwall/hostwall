package dashboard

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// signedIn starts a dashboard with one site and a signed-in admin.
func signedIn(t *testing.T) (*client, *storage.DB, *fakeBackend) {
	t.Helper()
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery staple")
	if _, err := db.CreateUser(ctx, storage.User{Email: "admin", PassHash: hash}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveSite(ctx, config.Site{Domain: "shop.test", Upstream: config.StringList{"localhost:3000"}, Mode: "block"}); err != nil {
		t.Fatal(err)
	}
	be := &fakeBackend{db: db}
	srv := httptest.NewServer(New(Options{DB: db, Backend: be, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test"}))
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: srv.URL, http: &http.Client{Jar: jar}}
	if st, _ := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "wrong"}); st != 401 {
		t.Fatalf("wrong password: %d", st)
	}
	if st, body := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "correct horse battery staple"}); st != 200 {
		t.Fatalf("login %d %v", st, body)
	}
	return c, db, be
}

func TestParseAccessCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":         "203.0.113.7/32",
		" 203.0.113.9/24 ":    "203.0.113.0/24",
		"2001:db8::1":         "2001:db8::1/128",
		"2001:db8::/32":       "2001:db8::/32",
		"::ffff:203.0.113.7":  "203.0.113.7/32",
		"10.0.0.0/8":          "10.0.0.0/8",
		"::ffff:10.0.0.0/104": "10.0.0.0/8",
	} {
		if p, err := ParseAccessCIDR(in); err != nil || p.String() != want {
			t.Errorf("%q: got %v %v, want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"", "nope", "203.0.113.0/4", "0.0.0.0/0", "2001:db8::/8", "::/0", "fe80::1%eth0", "300.1.1.1"} {
		if _, err := ParseAccessCIDR(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestAccessRulesAPI(t *testing.T) {
	c, _, be := signedIn(t)
	for _, bad := range []map[string]any{
		{"ip": "nope", "action": "block"},
		{"ip": "203.0.113.0/4", "action": "block"},
		{"ip": "203.0.113.7", "action": "ban"},
		{"ip": "203.0.113.7", "action": "block", "site": "unknown.test"},
		{"ip": "203.0.113.7", "action": "block", "expires_in": 30},
		{"ip": "203.0.113.7", "action": "block", "expires_in": 400 * 24 * 3600},
	} {
		if st, body := c.call("POST", "/api/access", bad); st != 400 {
			t.Errorf("%v: %d %v", bad, st, body)
		}
	}
	st, body := c.call("POST", "/api/access", map[string]any{"ip": "203.0.113.7", "action": "block", "note": "scanner"})
	rule, _ := body["rule"].(map[string]any)
	if st != 200 || rule["cidr"] != "203.0.113.7/32" || rule["site"] != "" || rule["created_by"] != "admin" || body["includes_you"] != false ||
		strings.HasPrefix(rule["created_at"].(string), "0001") {
		t.Fatalf("create %d %v", st, body)
	}
	id := strconv.Itoa(int(rule["id"].(float64)))
	// The test client connects from 127.0.0.1: the response says so.
	st, body = c.call("POST", "/api/access", map[string]any{"ip": "127.0.0.0/8", "action": "allow", "site": "shop.test", "expires_in": 3600})
	if st != 200 || body["includes_you"] != true {
		t.Fatalf("create allow %d %v", st, body)
	}
	if be.reloads != 2 {
		t.Fatalf("reloads = %d, want 2", be.reloads)
	}
	st, body = c.call("GET", "/api/access", nil)
	rules, _ := body["rules"].([]any)
	if st != 200 || len(rules) != 2 || body["your_ip"] != "127.0.0.1" {
		t.Fatalf("list %d %v", st, body)
	}
	if r0 := rules[0].(map[string]any); r0["expires_at"] == nil || r0["expired"] != false {
		t.Fatalf("temporary rule: %v", r0)
	}
	if st, _ := c.call("DELETE", "/api/access/"+id, nil); st != 200 {
		t.Fatalf("delete %d", st)
	}
	if st, _ := c.call("DELETE", "/api/access/"+id, nil); st != 404 {
		t.Fatalf("second delete %d", st)
	}
}

func TestBlockPageAPI(t *testing.T) {
	c, db, _ := signedIn(t)
	for _, bad := range []map[string]any{
		{"site": "", "contact": "javascript:alert(1)"},
		{"site": "", "contact": "not an address"},
		{"site": "nope.test", "title": "x"},
		{"site": "", "title": string(make([]byte, 81))},
	} {
		if st, body := c.call("PUT", "/api/settings/block-page", bad); st != 400 {
			t.Errorf("%v: %d %v", bad, st, body)
		}
	}
	if st, body := c.call("PUT", "/api/settings/block-page", map[string]any{"site": "", "title": "Access denied", "contact": "https://example.com/help"}); st != 200 {
		t.Fatalf("save %d %v", st, body)
	}
	if st, body := c.call("PUT", "/api/settings/block-page", map[string]any{"site": "shop.test", "contact": "security@example.com"}); st != 200 {
		t.Fatalf("save site %d %v", st, body)
	}
	st, body := c.call("GET", "/api/settings/block-page", nil)
	pages, _ := body["pages"].(map[string]any)
	all, _ := pages[""].(map[string]any)
	if st != 200 || all["title"] != "Access denied" || pages["shop.test"] == nil || body["defaults"] == nil {
		t.Fatalf("get %d %v", st, body)
	}
	// Saving empty text removes the customisation.
	if st, _ := c.call("PUT", "/api/settings/block-page", map[string]any{"site": "shop.test"}); st != 200 {
		t.Fatal("reset failed")
	}
	if p, _ := db.BlockPages(context.Background()); len(p) != 1 {
		t.Fatalf("pages after reset: %v", p)
	}
}

func TestAuditTrail(t *testing.T) {
	c, _, _ := signedIn(t)
	c.call("POST", "/api/access", map[string]any{"ip": "198.51.100.0/24", "action": "block"})
	c.call("PUT", "/api/sites/shop.test", map[string]any{"domain": "shop.test", "upstream": []string{"localhost:3000"}, "mode": "monitor",
		"paranoia": 1, "fail": "open", "tls": "auto", "headers": "basic", "skip_paths": []string{}, "inspect_static": false})
	c.call("PUT", "/api/settings/block-page", map[string]any{"site": "", "title": "Nope"})
	st, body := c.call("GET", "/api/audit", nil)
	entries, _ := body["entries"].([]any)
	if st != 200 {
		t.Fatalf("audit %d %v", st, body)
	}
	got := map[string]map[string]any{}
	for _, e := range entries {
		m := e.(map[string]any)
		got[m["action"].(string)] = m
	}
	for _, want := range []string{"auth.login_failed", "auth.login", "access.create", "site.update", "settings.block_page"} {
		if got[want] == nil {
			t.Errorf("no %s entry in %v", want, entries)
		}
	}
	if su := got["site.update"]; su != nil && su["details"] != "mode block → monitor" {
		t.Errorf("site.update details = %q", su["details"])
	}
	if lf := got["auth.login_failed"]; lf != nil && (lf["actor"] != "admin" || lf["ip"] != "127.0.0.1") {
		t.Errorf("login_failed entry %v", lf)
	}
	st, body = c.call("GET", "/api/audit?action=access", nil)
	if entries, _ := body["entries"].([]any); st != 200 || len(entries) != 1 || body["total"] != float64(1) {
		t.Fatalf("filtered %d %v", st, body)
	}
	if actors, _ := body["actors"].([]any); len(actors) != 1 || actors[0] != "admin" {
		t.Fatalf("actors %v", body["actors"])
	}
	// Dates: nothing in the future, everything since yesterday.
	tomorrow := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	yesterday := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	if _, body = c.call("GET", "/api/audit?since="+tomorrow, nil); body["total"] != float64(0) {
		t.Fatalf("since tomorrow %v", body)
	}
	if _, body = c.call("GET", "/api/audit?since="+yesterday+"&until="+tomorrow+"&actor=admin", nil); body["total"] != float64(len(entries)) {
		t.Fatalf("since yesterday %v, want %d", body["total"], len(entries))
	}
	if st, _ = c.call("GET", "/api/audit?since=yesterday", nil); st != 400 {
		t.Fatalf("bad since: %d", st)
	}
	// Later pages don't repeat the count.
	if _, body = c.call("GET", "/api/audit?before=999999", nil); body["total"] != nil {
		t.Fatalf("paged %v", body)
	}
}

func TestAccessRuleKindsAPI(t *testing.T) {
	c, _, _ := signedIn(t)
	for _, bad := range []map[string]any{
		{"kind": "ua", "value": "ab", "action": "block"},
		{"kind": "ua", "value": "curl", "action": "allow"},
		{"kind": "path", "value": "admin", "action": "block"},
		{"kind": "path", "value": "/x?y=1", "action": "block"},
		{"kind": "path", "value": "/./", "action": "block"},
		{"kind": "host", "value": "not a domain", "action": "block"},
		{"kind": "host", "value": "localhost", "action": "block"},
		{"kind": "asn", "value": "AS64500", "action": "block"}, // no network database in this test
		{"kind": "asn", "value": "ASx", "action": "block"},
		{"kind": "regex", "value": ".*", "action": "block"},
	} {
		if st, body := c.call("POST", "/api/access", bad); st != 400 {
			t.Errorf("%v: %d %v", bad, st, body)
		}
	}
	for _, ok := range []struct {
		in        map[string]any
		kind, val string
	}{
		{map[string]any{"kind": "ua", "value": " SQLmap ", "action": "block"}, "ua", "sqlmap"},
		{map[string]any{"kind": "path", "value": "/wp-admin/", "action": "challenge"}, "path", "/wp-admin"},
		{map[string]any{"kind": "host", "value": "*.Crawl.Example.com.", "action": "allow"}, "host", "crawl.example.com"},
	} {
		st, body := c.call("POST", "/api/access", ok.in)
		rule, _ := body["rule"].(map[string]any)
		if st != 200 || rule["kind"] != ok.kind || rule["value"] != ok.val || rule["cidr"] != "" {
			t.Errorf("%v: %d %v", ok.in, st, body)
		}
	}
	_, body := c.call("GET", "/api/access", nil)
	if rules, _ := body["rules"].([]any); len(rules) != 3 {
		t.Fatalf("rules %v", body)
	}
}

func TestAccessPresetsAPI(t *testing.T) {
	c, db, _ := signedIn(t)
	presetOf := func(body map[string]any, id string) map[string]any {
		list, _ := body["presets"].([]any)
		for _, p := range list {
			if m, _ := p.(map[string]any); m["id"] == id {
				return m
			}
		}
		return nil
	}
	_, body := c.call("GET", "/api/access", nil)
	if p := presetOf(body, "scanners"); p == nil || p["on"] != false || len(p["values"].([]any)) == 0 {
		t.Fatalf("presets %v", body["presets"])
	}
	if p := presetOf(body, "cloud"); p == nil || p["unavailable"] == "" {
		t.Fatalf("cloud needs the network database: %v", p)
	}
	for _, bad := range []struct {
		id   string
		in   map[string]any
		want int
	}{
		{"nope", map[string]any{"on": true}, 404},
		{"scanners", map[string]any{"on": true, "site": "missing.test"}, 400},
		{"cloud", map[string]any{"on": true}, 400}, // no network database in this test
	} {
		if st, b := c.call("PUT", "/api/access/presets/"+bad.id, bad.in); st != bad.want {
			t.Errorf("%s %v: %d %v", bad.id, bad.in, st, b)
		}
	}
	st, body := c.call("PUT", "/api/access/presets/secrets", map[string]any{"on": true, "site": "shop.test"})
	if p := presetOf(body, "secrets"); st != 200 || p == nil || p["on"] != true || p["state"].(map[string]any)["site"] != "shop.test" {
		t.Fatalf("turn on: %d %v", st, body)
	}
	rules, _ := db.EffectiveAccessRules(context.Background())
	if len(rules) == 0 || rules[0].Preset != "secrets" || rules[0].Site != "shop.test" {
		t.Fatalf("effective rules %v", rules)
	}
	// Preset rules aren't listed with the user's own rules.
	if _, body = c.call("GET", "/api/access", nil); len(body["rules"].([]any)) != 0 {
		t.Fatalf("rules %v", body["rules"])
	}
	if st, body = c.call("PUT", "/api/access/presets/secrets", map[string]any{"on": false}); st != 200 || presetOf(body, "secrets")["on"] != false {
		t.Fatalf("turn off: %d %v", st, body)
	}
	if rules, _ = db.EffectiveAccessRules(context.Background()); len(rules) != 0 {
		t.Fatalf("left over %v", rules)
	}
}
