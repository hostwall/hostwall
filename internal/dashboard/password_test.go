package dashboard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hostwall/hostwall/internal/auth"
)

func TestSitePasswordAPI(t *testing.T) {
	c, db, _ := signedIn(t)
	site := map[string]any{"domain": "gate.test", "upstream": []string{"localhost:8080"}, "mode": "block",
		"password": map[string]any{"paths": []string{"/admin"}, "users": []map[string]string{{"name": "alice", "password": "short"}}}}
	if st, body := c.call("POST", "/api/sites", site); st != 400 || !strings.Contains(body["error"].(string), "alice") {
		t.Fatalf("short password: %d %v", st, body)
	}
	site["password"] = map[string]any{"paths": []string{"/admin"}, "users": []map[string]string{{"name": "alice", "password": "a long enough password"}}}
	st, body := c.call("POST", "/api/sites", site)
	if st != 200 || strings.Contains(stringify(body), "$2a$") {
		t.Fatalf("create %d %v", st, body)
	}
	stored := func() string {
		sites, _ := db.Sites(context.Background())
		for _, s := range sites {
			if s.Domain == "gate.test" && s.Password != nil {
				return s.Password.Users[0].Hash
			}
		}
		return ""
	}
	hash := stored()
	if !auth.CheckPassword(hash, "a long enough password") {
		t.Fatal("stored hash doesn't match")
	}
	// The list never shows the hash.
	if _, body := c.call("GET", "/api/sites", nil); strings.Contains(stringify(body), "$2a$") || !strings.Contains(stringify(body), "alice") {
		t.Fatalf("list leaks or lacks the user: %v", body)
	}
	// Saving without a password keeps the hash; a new user needs one.
	site["password"] = map[string]any{"paths": []string{"/admin"}, "users": []map[string]string{{"name": "alice"}}}
	if st, body := c.call("PUT", "/api/sites/gate.test", site); st != 200 || stored() != hash {
		t.Fatalf("keep: %d %v", st, body)
	}
	site["password"] = map[string]any{"users": []map[string]string{{"name": "alice"}, {"name": "bob"}}}
	if st, body := c.call("PUT", "/api/sites/gate.test", site); st != 400 || !strings.Contains(body["error"].(string), "bob") {
		t.Fatalf("new user without password: %d %v", st, body)
	}
	// Off.
	site["password"] = nil
	if st, _ := c.call("PUT", "/api/sites/gate.test", site); st != 200 {
		t.Fatal("off")
	}
	if stored() != "" {
		t.Fatal("still on")
	}
}

func stringify(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
