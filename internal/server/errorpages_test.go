package server

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

func TestErrorPagesMerge(t *testing.T) {
	dir := t.TempDir()
	db, err := storage.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := os.WriteFile(filepath.Join(dir, "down.html"), []byte("file down"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Path: filepath.Join(dir, "hostwall.yaml")}
	_ = db.SaveErrorPage(ctx, "", config.PageBlocked, "all blocked")
	_ = db.SaveErrorPage(ctx, "", config.PageUnavailable, "all down")
	_ = db.SaveErrorPage(ctx, "a.test", config.PageBlocked, "a blocked")
	sites := []config.Site{
		{Domain: "a.test", ErrorPages: map[string]string{config.PageUnavailable: "down.html", config.PageBlocked: "down.html"}},
		{Domain: "b.test"},
	}
	got, err := s.errorPages(ctx, cfg, sites)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"a.test": {config.PageBlocked: "a blocked", config.PageUnavailable: "file down"},
		"b.test": {config.PageBlocked: "all blocked", config.PageUnavailable: "all down"},
	}
	for site, kinds := range want {
		for k, v := range kinds {
			if got[site][k] != v {
				t.Errorf("%s %s = %q, want %q", site, k, got[site][k], v)
			}
		}
	}
	sites[1].ErrorPages = map[string]string{config.PageBlocked: "missing.html"}
	if _, err := s.errorPages(ctx, cfg, sites); err == nil {
		t.Fatal("missing file accepted")
	}
}
