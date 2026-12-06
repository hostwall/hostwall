package dashboard

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hostwall/hostwall/internal/storage"
)

func TestHealthz(t *testing.T) {
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{DB: db, Backend: &fakeBackend{db: db}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "v9.9.9"}))
	defer srv.Close()

	get := func() (int, map[string]string) {
		resp, err := http.Get(srv.URL + "/healthz") // no session, no CSRF header
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if st, body := get(); st != 200 || body["status"] != "ok" || body["version"] != "v9.9.9" {
		t.Fatalf("healthy: %d %v", st, body)
	}
	db.Close()
	if st, body := get(); st != http.StatusServiceUnavailable || body["status"] != "error" {
		t.Fatalf("database closed: %d %v", st, body)
	}
}
