package dashboard

import (
	"context"
	"strings"
	"testing"
)

func TestErrorPagesAPI(t *testing.T) {
	c, db, _ := signedIn(t)
	if st, _ := c.call("POST", "/api/sites", map[string]any{"domain": "pages.test", "upstream": []string{"localhost:8080"}}); st != 200 {
		t.Fatal("create site")
	}
	if st, _ := c.call("PUT", "/api/settings/error-pages", map[string]string{"kind": "nope", "html": "<p>x</p>"}); st != 400 {
		t.Fatal("unknown kind accepted")
	}
	if st, _ := c.call("PUT", "/api/settings/error-pages", map[string]string{"site": "missing.test", "kind": "blocked", "html": "<p>x</p>"}); st != 400 {
		t.Fatal("unknown site accepted")
	}
	if st, _ := c.call("PUT", "/api/settings/error-pages", map[string]string{"kind": "blocked", "html": strings.Repeat("x", 300<<10)}); st != 400 {
		t.Fatal("huge page accepted")
	}
	if st, body := c.call("PUT", "/api/settings/error-pages", map[string]string{"site": "pages.test", "kind": "unavailable", "html": "<h1>Back soon</h1>"}); st != 200 {
		t.Fatalf("save %d %v", st, body)
	}
	pages, _ := db.ErrorPages(context.Background())
	if pages["pages.test"]["unavailable"] != "<h1>Back soon</h1>" {
		t.Fatalf("stored %v", pages)
	}
	_, body := c.call("GET", "/api/settings/error-pages", nil)
	if !strings.Contains(stringify(body), "Back soon") || !strings.Contains(stringify(body), `"kinds"`) {
		t.Fatalf("list %v", body)
	}
	if st, _ := c.call("PUT", "/api/settings/error-pages", map[string]string{"site": "pages.test", "kind": "unavailable", "html": "  "}); st != 200 {
		t.Fatal("reset")
	}
	if pages, _ := db.ErrorPages(context.Background()); len(pages) != 0 {
		t.Fatalf("not removed: %v", pages)
	}
}
