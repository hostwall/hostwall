package dashboard

import (
	"context"
	"encoding/json"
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
	"github.com/hostwall/hostwall/internal/tlsmgr"
)

type fakeBackend struct {
	db      *storage.DB
	reloads int
}

func (b *fakeBackend) Snapshot() Snapshot {
	cfg := config.Default()
	sites, _ := b.db.Sites(context.Background())
	for i := range sites {
		cfg.Normalize(&sites[i])
	}
	until, _ := b.db.UnderAttack(context.Background())
	return Snapshot{Config: cfg, Sites: sites, TLSSites: map[string]bool{}, StartedAt: time.Now(), UnderAttackUntil: until}
}
func (b *fakeBackend) Reload(context.Context) error { b.reloads++; return nil }
func (b *fakeBackend) Certs() *tlsmgr.Manager       { return nil }

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func (c *client) call(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if method != http.MethodGet {
		req.Header.Set("X-Hostwall", "1")
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestSetupLoginAndSites(t *testing.T) {
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	initial := auth.InitialPassword()
	hash, _ := auth.HashPassword(initial)
	if err := db.ResetUser(ctx, "admin", hash); err != nil {
		t.Fatal(err)
	}
	changed := 0

	be := &fakeBackend{db: db}
	srv := httptest.NewServer(New(Options{DB: db, Backend: be, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test",
		OnPasswordChanged: func() { changed++ }}))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: srv.URL, http: &http.Client{Jar: jar}}

	// Static UI is served.
	resp, err := http.Get(srv.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("index: %v %v", resp, err)
	}
	resp.Body.Close()

	if st, body := c.call("GET", "/api/state", nil); st != 200 || body["user"] != nil {
		t.Fatalf("state %d %v", st, body)
	}
	// Private endpoints need a session.
	if st, _ := c.call("GET", "/api/sites", nil); st != 401 {
		t.Fatalf("sites without login: %d", st)
	}
	// CSRF header is required.
	req, _ := http.NewRequest("POST", srv.URL+"/api/login", strings.NewReader("{}"))
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 403 {
		t.Fatalf("missing CSRF header accepted: %d", r.StatusCode)
	}

	// First sign-in with the generated password; no code needed.
	if st, _ := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "wrong password"}); st != 401 {
		t.Fatalf("wrong password: %d", st)
	}
	if st, body := c.call("POST", "/api/login", map[string]string{"username": "Admin", "password": initial}); st != 200 {
		t.Fatalf("initial login %d %v", st, body)
	}
	st, body := c.call("GET", "/api/state", nil)
	user, _ := body["user"].(map[string]any)
	if st != 200 || user["must_change_password"] != true || user["totp_enabled"] != false {
		t.Fatalf("state after first login: %v", body)
	}
	// Everything else is closed until the password is changed.
	if st, body := c.call("GET", "/api/sites", nil); st != 403 || body["must_change_password"] != true {
		t.Fatalf("sites before password change: %d %v", st, body)
	}
	if st, _ := c.call("POST", "/api/account/password", map[string]string{"current": initial, "new": "short"}); st != 400 {
		t.Fatalf("short password: %d", st)
	}
	if st, _ := c.call("POST", "/api/account/password", map[string]string{"current": initial, "new": initial}); st != 400 {
		t.Fatalf("same password: %d", st)
	}
	if st, body := c.call("POST", "/api/account/password", map[string]string{"current": initial, "new": "my own long password"}); st != 200 || changed != 1 {
		t.Fatalf("password change %d %v", st, body)
	}

	// Turn on 2FA.
	st, body = c.call("POST", "/api/account/2fa/setup", map[string]string{})
	if st != 200 || !strings.HasPrefix(body["qr"].(string), "data:image/png;base64,") {
		t.Fatalf("2fa setup %d %v", st, body)
	}
	secret := body["secret"].(string)
	if st, _ := c.call("POST", "/api/account/2fa/enable", map[string]string{"code": "000000"}); st != 401 {
		t.Fatalf("wrong 2fa code accepted: %d", st)
	}
	totp, _ := auth.TOTPCode(secret, time.Now())
	if st, body := c.call("POST", "/api/account/2fa/enable", map[string]string{"code": totp}); st != 200 {
		t.Fatalf("2fa enable %d %v", st, body)
	}
	// Sign out and back in: now the code is required.
	c.call("POST", "/api/logout", nil)
	if st, body := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "my own long password"}); st != 401 || body["need_code"] != true {
		t.Fatalf("login without code: %d %v", st, body)
	}
	next, _ := auth.TOTPCode(secret, time.Now().Add(30*time.Second)) // the current code was used (replay protection)
	if st, body := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "my own long password", "code": next}); st != 200 {
		t.Fatalf("login with code %d %v", st, body)
	}
	if st, body := c.call("GET", "/api/state", nil); st != 200 || body["user"].(map[string]any)["totp_enabled"] != true {
		t.Fatalf("state: %v", body)
	}

	// Sites CRUD.
	site := map[string]any{"domain": "shop.test", "upstream": []string{"localhost:8080"}, "mode": "monitor"}
	if st, body := c.call("POST", "/api/sites", site); st != 200 {
		t.Fatalf("create site %d %v", st, body)
	}
	if st, _ := c.call("POST", "/api/sites", site); st != 409 {
		t.Fatalf("duplicate site: %d", st)
	}
	if st, body := c.call("POST", "/api/sites", map[string]any{"domain": "bad site", "upstream": []string{"x:1"}}); st != 400 {
		t.Fatalf("invalid site: %d %v", st, body)
	}
	site["mode"] = "block"
	if st, body := c.call("PUT", "/api/sites/shop.test", site); st != 200 {
		t.Fatalf("update %d %v", st, body)
	}
	st, body = c.call("GET", "/api/sites", nil)
	sites := body["sites"].([]any)
	if st != 200 || len(sites) != 1 || sites[0].(map[string]any)["mode"] != "block" {
		t.Fatalf("sites %v", body)
	}
	if be.reloads != 2 {
		t.Fatalf("reloads %d", be.reloads)
	}

	// Events, explanation and "allow this".
	db.InsertEvents(ctx, []storage.Event{{Time: time.Now(), RequestID: "r1", Site: "shop.test", Action: storage.ActionBlocked, Status: 403,
		ClientIP: "1.2.3.4", Method: "GET", URI: "/p?id=1'or'1", Category: "SQL injection", Score: 5, RuleIDs: []int{942100},
		Details: storage.EventDetails{Matches: []storage.Match{{RuleID: 942100, Message: "SQLi", Variable: "ARGS", Key: "id", Value: "1'or'1"}}}}})
	st, body = c.call("GET", "/api/events", nil)
	events := body["events"].([]any)
	if st != 200 || len(events) != 1 {
		t.Fatalf("events %v", body)
	}
	id := int(events[0].(map[string]any)["id"].(float64))
	path := "/api/events/" + strconv.Itoa(id)
	st, body = c.call("GET", path, nil)
	if st != 200 || body["explanation"] == nil || !strings.Contains(body["curl"].(string), "curl") {
		t.Fatalf("event detail %v", body)
	}
	if st, body := c.call("POST", path+"/allow", map[string]string{"scope": "param"}); st != 200 || len(body["created"].([]any)) != 1 {
		t.Fatalf("allow %d %v", st, body)
	}
	exc, _ := db.Exceptions(ctx, "shop.test")
	if len(exc) != 1 || exc[0].Target != "ARGS:id" || exc[0].Path != "/p" {
		t.Fatalf("exception %+v", exc)
	}

	if st, _ := c.call("GET", "/api/overview?range=24h", nil); st != 200 {
		t.Fatalf("overview %d", st)
	}
	if st, _ := c.call("DELETE", "/api/sites/shop.test", nil); st != 200 {
		t.Fatalf("delete %d", st)
	}
	if st, _ := c.call("POST", "/api/logout", nil); st != 200 {
		t.Fatal("logout")
	}
	if st, _ := c.call("GET", "/api/sites", nil); st != 401 {
		t.Fatal("still signed in after logout")
	}
}

func TestOverviewExtrasAndCategoryFilter(t *testing.T) {
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.CreateUser(ctx, storage.User{Email: "a@b.co", PassHash: "x", TOTPSecret: "x"}); err != nil {
		t.Fatal(err)
	}
	be := &fakeBackend{db: db}
	s := New(Options{DB: db, Backend: be, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test"})
	srv := httptest.NewServer(s)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: srv.URL, http: &http.Client{Jar: jar}}
	// Sign in by creating a session directly.
	rec := httptest.NewRecorder()
	if err := s.startSession(rec, httptest.NewRequest("GET", "/", nil), 1); err != nil {
		t.Fatal(err)
	}
	u, _ := http.NewRequest("GET", srv.URL, nil)
	jar.SetCookies(u.URL, rec.Result().Cookies())

	if st, body := c.call("POST", "/api/sites", map[string]any{"domain": "shop.test", "upstream": []string{"localhost:8080"}, "mode": "block"}); st != 200 {
		t.Fatalf("create site %d %v", st, body)
	}
	now := time.Now()
	minute := now.Unix() / 60
	db.AddStats(ctx, []storage.StatRow{
		{Minute: minute, Site: "shop.test", Requests: 10, Blocked: 2},
		{Minute: minute - 30*60, Site: "shop.test", Requests: 4, Blocked: 1}, // 30h ago: previous 24h period
	})
	ev := func(cat, uri string) storage.Event {
		return storage.Event{Time: now, Site: "shop.test", Action: storage.ActionBlocked, ClientIP: "1.2.3.4", Method: "GET", URI: uri, Category: cat}
	}
	db.InsertEvents(ctx, []storage.Event{ev("SQL injection", "/a"), ev("Path traversal", "/SQL injection"), ev("SQL injection", "/b")})

	st, body := c.call("GET", "/api/overview?range=24h", nil)
	if st != 200 {
		t.Fatalf("overview %d", st)
	}
	prev := body["previous"].(map[string]any)
	if prev["requests"].(float64) != 4 || prev["blocked"].(float64) != 1 {
		t.Fatalf("previous %v", prev)
	}
	cl := body["checklist"].(map[string]any)
	if cl["site_added"] != true || cl["traffic_seen"] != true || cl["attack_seen"] != true || cl["block_mode"] != true || cl["https_active"] != false {
		t.Fatalf("checklist %v", cl)
	}

	st, body = c.call("GET", "/api/sites", nil)
	site := body["sites"].([]any)[0].(map[string]any)
	series := site["series_24h"].([]any)
	if st != 200 || len(series) < 23 {
		t.Fatalf("site series %d %v", st, len(series))
	}
	var sum float64
	for _, p := range series {
		sum += p.(map[string]any)["requests"].(float64)
	}
	if sum != 10 {
		t.Fatalf("site series sum %v", sum)
	}

	// Category filter is exact: the traversal event whose URI contains
	// "SQL injection" must not show up.
	st, body = c.call("GET", "/api/events?category=SQL+injection", nil)
	if events := body["events"].([]any); st != 200 || len(events) != 2 {
		t.Fatalf("category filter %d %v", st, body)
	}
	st, body = c.call("GET", "/api/events?category=SQL+injection&q=/b&limit=1", nil)
	if events := body["events"].([]any); st != 200 || len(events) != 1 || events[0].(map[string]any)["uri"] != "/b" {
		t.Fatalf("category + search %d %v", st, body)
	}
}
