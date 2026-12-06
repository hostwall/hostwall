package dashboard

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/storage"
)

// A stolen session must not be usable to guess the account password through
// the change-password form.
func TestPasswordChangeIsThrottled(t *testing.T) {
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	initial := auth.InitialPassword()
	hash, _ := auth.HashPassword(initial)
	if err := db.ResetUser(context.Background(), "admin", hash); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{DB: db, Backend: &fakeBackend{db: db}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test"}))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: srv.URL, http: &http.Client{Jar: jar}}
	if st, body := c.call("POST", "/api/login", map[string]string{"username": "admin", "password": initial}); st != 200 {
		t.Fatalf("login %d %v", st, body)
	}
	for i := 0; i < 5; i++ {
		if st, _ := c.call("POST", "/api/account/password", map[string]string{"current": "guess number " + string(rune('a'+i)), "new": "another long password"}); st != 401 {
			t.Fatalf("guess %d: status %d", i, st)
		}
	}
	// Even the right password is refused now.
	if st, _ := c.call("POST", "/api/account/password", map[string]string{"current": initial, "new": "another long password"}); st != 429 {
		t.Fatalf("after 5 wrong passwords: status %d, want 429", st)
	}
}
