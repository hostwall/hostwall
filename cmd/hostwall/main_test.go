package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/storage"
)

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{nil, 0},
		{[]string{"help"}, 0},
		{[]string{"version"}, 0},
		{[]string{"nope"}, 2},
		{[]string{"upgrade", "--no-such-flag"}, 1}, // no network access in tests
	}
	for _, c := range cases {
		var out, errOut bytes.Buffer
		if got := run(c.args, &out, &errOut); got != c.want {
			t.Errorf("run(%v) = %d, want %d (stderr %q)", c.args, got, c.want, errOut.String())
		}
	}
}

func TestValidate(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "hostwall.yaml")
	os.WriteFile(cfg, []byte("sites:\n  - domain: a.test\n    upstream: localhost:3000\n"), 0o600)
	var out, errOut bytes.Buffer
	if code := run([]string{"validate", "--config", cfg}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "valid") {
		t.Fatalf("code %d out %q err %q", code, out.String(), errOut.String())
	}
	os.WriteFile(cfg, []byte("sites:\n  - domain: a.test\n"), 0o600)
	if code := run([]string{"validate", "--config", cfg}, &out, &errOut); code != 1 {
		t.Fatalf("invalid config accepted: %d", code)
	}
}

func TestSiteCommandsAndBackup(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	cfg := filepath.Join(dir, "none.yaml")
	common := []string{"--config", cfg, "--data", data}

	// The database must exist first; status should explain that.
	var out, errOut bytes.Buffer
	if code := run(append([]string{"status"}, common...), &out, &errOut); code != 1 {
		t.Fatalf("status without data: %d", code)
	}
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	// Create the database by opening it via backup's path: run "site add" after creating it.
	if _, err := openForTest(data); err != nil {
		t.Fatal(err)
	}

	steps := [][]string{
		{"site", "add", "shop.test", "--upstream", "localhost:8080", "--mode", "block"},
		{"site", "mode", "shop.test", "monitor"},
		{"site", "list"},
		{"status"},
		{"reload"},
		{"logs"},
	}
	for _, s := range steps {
		out.Reset()
		errOut.Reset()
		if code := run(append(s, common...), &out, &errOut); code != 0 {
			t.Fatalf("%v: code %d, stderr %q", s, code, errOut.String())
		}
	}
	if !strings.Contains(out.String(), "No security events") {
		t.Fatalf("logs output %q", out.String())
	}

	backup := filepath.Join(dir, "b.tar.gz")
	if code := run(append([]string{"backup", "--out", backup}, common...), &out, &errOut); code != 0 {
		t.Fatalf("backup: %q", errOut.String())
	}
	restoreData := filepath.Join(dir, "restored")
	if code := run([]string{"restore", "--config", cfg, "--data", restoreData, backup}, &out, &errOut); code != 0 {
		t.Fatalf("restore: %q", errOut.String())
	}
	out.Reset()
	if code := run([]string{"site", "list", "--config", cfg, "--data", restoreData}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "shop.test") {
		t.Fatalf("restored data missing site: %q %q", out.String(), errOut.String())
	}
	if code := run([]string{"site", "remove", "shop.test", "--config", cfg, "--data", restoreData}, &out, &errOut); code != 0 {
		t.Fatalf("remove: %q", errOut.String())
	}
}

func TestHashPassword(t *testing.T) {
	var out, errOut strings.Builder
	if err := cmdHashPassword(nil, strings.NewReader("a long password\n"), &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if h := strings.TrimSpace(out.String()); !auth.CheckPassword(h, "a long password") {
		t.Fatalf("hash %q", h)
	}
	if err := cmdHashPassword(nil, strings.NewReader("short\n"), &out, &errOut); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestSiteAddWithApp(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := openForTest(data); err != nil {
		t.Fatal(err)
	}
	common := []string{"--config", filepath.Join(dir, "none.yaml"), "--data", data}
	var out, errOut bytes.Buffer
	if code := run(append([]string{"site", "add", "wp.test", "--upstream", "127.0.0.1:8080", "--app", "WordPress"}, common...), &out, &errOut); code != 0 {
		t.Fatalf("add with app: code %d, %q", code, errOut.String())
	}
	db, err := storage.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	sites, err := db.Sites(context.Background())
	db.Close()
	if err != nil || len(sites) != 1 || sites[0].App != "wordpress" {
		t.Fatalf("saved sites %+v (err %v), want app wordpress", sites, err)
	}
	errOut.Reset()
	if code := run(append([]string{"site", "add", "x.test", "--upstream", "127.0.0.1:8080", "--app", "notanapp"}, common...), &out, &errOut); code == 0 {
		t.Fatal("unknown app accepted")
	}
}

func TestHealthCommand(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	common := []string{"--config", filepath.Join(dir, "none.yaml"), "--data", data}
	db, err := storage.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(append([]string{"health"}, common...), &out, &errOut); code != 1 {
		t.Fatalf("no heartbeat: code %d, want 1", code)
	}
	_ = db.SetSetting(context.Background(), storage.KeyHeartbeat, time.Now().UTC().Format(time.RFC3339))
	db.Close()
	out.Reset()
	if code := run(append([]string{"health"}, common...), &out, &errOut); code != 0 || strings.TrimSpace(out.String()) != "ok" {
		t.Fatalf("fresh heartbeat: code %d, out %q, err %q", code, out.String(), errOut.String())
	}
}
