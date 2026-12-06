package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/update"
)

func TestVersionAPI(t *testing.T) {
	calls := 0
	var fail error
	s := &Server{o: Options{Version: "0.1.0", LatestRelease: func(context.Context) (*update.Release, error) {
		calls++
		if fail != nil {
			return nil, fail
		}
		return &update.Release{Tag: "v0.2.0", URL: ReleasesURL + "/tag/v0.2.0"}, nil
	}}}
	get := func() map[string]any {
		w := httptest.NewRecorder()
		s.handleVersion(w, httptest.NewRequest("GET", "/api/version", nil), storage.User{})
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	v := get()
	if v["version"] != "0.1.0" || v["latest"] != "v0.2.0" || v["newer"] != true || v["latest_url"] != ReleasesURL+"/tag/v0.2.0" || v["check"] != true {
		t.Fatalf("version %v", v)
	}
	// Cached: the release server is asked once.
	get()
	if calls != 1 {
		t.Fatalf("release lookups: %d", calls)
	}
	// After the cache runs out, a failed lookup keeps the last answer.
	s.releases.checked = time.Now().Add(-releaseCheckEvery)
	fail = errors.New("offline")
	if v = get(); calls != 2 || v["latest"] != "v0.2.0" || v["error"] != "offline" {
		t.Fatalf("after failure: %v (%d lookups)", v, calls)
	}
	// Up to date, or a development build: nothing newer.
	for _, running := range []string{"0.2.0", "v0.2.0", "dev"} {
		s := &Server{o: Options{Version: running, LatestRelease: func(context.Context) (*update.Release, error) {
			return &update.Release{Tag: "v0.2.0"}, nil
		}}}
		w := httptest.NewRecorder()
		s.handleVersion(w, httptest.NewRequest("GET", "/api/version", nil), storage.User{})
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if out["newer"] != false || out["latest_url"] != ReleasesURL+"/latest" {
			t.Errorf("%s: %v", running, out)
		}
	}
	// Update checks off: only the running version and the releases link.
	off := &Server{o: Options{Version: "0.1.0"}}
	w := httptest.NewRecorder()
	off.handleVersion(w, httptest.NewRequest("GET", "/api/version", nil), storage.User{})
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["check"] != false || out["latest"] != nil || out["latest_url"] != ReleasesURL+"/latest" {
		t.Fatalf("off: %v", out)
	}
}

func TestCountOf(t *testing.T) {
	for _, c := range []struct {
		n    int64
		want string
	}{{0, "0 requests"}, {1, "1 request"}, {2, "2 requests"}, {12345, "12,345 requests"}} {
		if got := countOf(c.n, "request"); got != c.want {
			t.Errorf("countOf(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}
