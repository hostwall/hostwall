package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestManagerDownloadsAndReloads(t *testing.T) {
	db := gz(buildDB(t, map[string]string{"203.0.113.0/24": "DE"}))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !strings.Contains(r.URL.Path, "2025-12") { // only last month exists
			http.NotFound(w, r)
			return
		}
		w.Write(db)
	}))
	defer srv.Close()
	dir := t.TempDir()
	m := New(ModeAuto, dir, quiet())
	m.URL = func(month string) string { return srv.URL + "/db-" + month + ".mmdb.gz" }
	m.Now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	if m.Country("203.0.113.5") != "" {
		t.Fatal("country before loading")
	}
	if err := m.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := m.Country("203.0.113.5"); got != "DE" {
		t.Fatalf("after update: %q", got)
	}
	if hits.Load() != 2 {
		t.Fatalf("tried %d URLs, want this month then last month", hits.Load())
	}
	if st := m.Status(); !st.Loaded || st.Type != "Test-Country" || st.Attribution == "" {
		t.Fatalf("status %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, "geoip", FileName)); err != nil {
		t.Fatal(err)
	}
	// The same build again changes nothing.
	if err := m.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A new manager loads the saved file at start without downloading.
	before := hits.Load()
	m2 := New(ModeAuto, dir, quiet())
	m2.URL = m.URL
	m2.Now = func() time.Time { return time.Date(2025, 12, 20, 0, 0, 0, 0, time.UTC) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m2.Start(ctx)
	if got := m2.CountryAddr(netip.MustParseAddr("203.0.113.5")); got != "DE" {
		t.Fatalf("loaded from disk: %q", got)
	}
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != before {
		t.Fatal("downloaded although the saved database is current")
	}
}

func TestManagerRejectsBadDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(gz([]byte("not a database")))
	}))
	defer srv.Close()
	m := New(ModeAuto, t.TempDir(), quiet())
	m.URL = func(string) string { return srv.URL + "/x.mmdb.gz" }
	if err := m.Update(context.Background()); err == nil {
		t.Fatal("bad file accepted")
	}
	if m.Status().Loaded {
		t.Fatal("loaded a bad file")
	}
}

func TestManagerOwnFileAndOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "my.mmdb")
	os.WriteFile(path, buildDB(t, map[string]string{"198.51.100.0/24": "FR"}), 0o600)
	m := New(path, "", quiet())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	if m.Country("198.51.100.1") != "FR" || m.Status().Mode != "file" {
		t.Fatalf("own file: %q %+v", m.Country("198.51.100.1"), m.Status())
	}
	if err := m.Update(ctx); err == nil {
		t.Fatal("update ran for an own file")
	}
	off := New(ModeOff, t.TempDir(), quiet())
	off.Start(ctx)
	if off.Country("198.51.100.1") != "" || off.Status().Mode != ModeOff {
		t.Fatal("off mode looked something up")
	}
	var nilM *Manager
	if nilM.Country("1.2.3.4") != "" || nilM.Status().Mode != ModeOff {
		t.Fatal("nil manager")
	}
	if Name("de") != "Germany" || !Known("FR") || Known("ZZ") || len(Codes()) < 240 {
		t.Fatal("names")
	}
}
