package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hostwall.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadMissingFileGivesDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Path != "" || c.Server.HTTP != ":80" || c.Defaults.Mode != ModeMonitor || *c.Server.DashboardTLS != true || !*c.Server.UpdateCheck {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestLoadEmptyFile(t *testing.T) {
	if _, err := Load(writeFile(t, "")); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSites(t *testing.T) {
	c, err := Load(writeFile(t, `
server:
  http: ":8080"
  body_inspect_limit: 2MB
sites:
  - domain: Example.COM.
    aliases: [www.example.com]
    upstream: localhost:3000
    mode: block
  - domain: api.example.com
    upstream: [http://10.0.0.5:8080, http://10.0.0.6:8080]
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Sites) != 2 {
		t.Fatalf("got %d sites", len(c.Sites))
	}
	s := c.Sites[0]
	if s.Domain != "example.com" || s.Mode != ModeBlock || s.Paranoia != 1 || s.TLS != "auto" || s.Source != SourceFile {
		t.Fatalf("site not normalised: %+v", s)
	}
	if len(c.Sites[1].Upstream) != 2 || c.Sites[1].Mode != ModeMonitor {
		t.Fatalf("second site wrong: %+v", c.Sites[1])
	}
	if c.Server.BodyInspect != 2<<20 {
		t.Fatalf("body limit %d", c.Server.BodyInspect)
	}
}

func TestLoadRejectsMistakes(t *testing.T) {
	cases := map[string]string{
		"unknown key":    "sites:\n  - domain: a.com\n    upstrem: x:1\n",
		"no upstream":    "sites:\n  - domain: a.com\n",
		"bad mode":       "sites:\n  - domain: a.com\n    upstream: x:1\n    mode: blok\n",
		"duplicate host": "sites:\n  - domain: a.com\n    upstream: x:1\n  - domain: b.com\n    aliases: [a.com]\n    upstream: x:1\n",
		"bad scheme":     "sites:\n  - domain: a.com\n    upstream: ftp://x:1\n",
		"bad host":       "sites:\n  - domain: 'a com'\n    upstream: x:1\n",
		"bad paranoia":   "sites:\n  - domain: a.com\n    upstream: x:1\n    paranoia: 9\n",
		"bad proxy":      "server:\n  trusted_proxies: [nonsense]\n",
		"bad listener":   "server:\n  http: '80'\n",
		"bad tls":        "sites:\n  - domain: a.com\n    upstream: x:1\n    tls: manual\n",
		"cert no key":    "sites:\n  - domain: a.com\n    upstream: x:1\n    cert: a.pem\n",
		"cert with auto": "sites:\n  - domain: a.com\n    upstream: x:1\n    tls: auto\n    cert: a.pem\n    key: a.key\n",
	}
	for name, y := range cases {
		if _, err := Load(writeFile(t, y)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseUpstream(t *testing.T) {
	u, err := ParseUpstream("localhost:3000")
	if err != nil || u.String() != "http://localhost:3000" {
		t.Fatalf("got %v %v", u, err)
	}
	if _, err := ParseUpstream("http://user:pw@x:1"); err == nil {
		t.Fatal("credentials should be rejected")
	}
}

func TestTrustedProxies(t *testing.T) {
	p, err := ParseTrustedProxies([]string{"private", "203.0.113.7", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	if len(p) < 8 {
		t.Fatalf("got %d prefixes", len(p))
	}
}

func TestParseByteSize(t *testing.T) {
	for in, want := range map[string]int64{"1MB": 1 << 20, "512kb": 512 << 10, "100": 100} {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("%s: got %d %v", in, got, err)
		}
	}
	if _, err := ParseByteSize("lots"); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Error("expected error")
	}
}

func TestCustomTLS(t *testing.T) {
	cfg, err := Load(writeFile(t, "sites:\n  - domain: a.com\n    upstream: x:1\n    cert: certs/a.pem\n    key: certs/a.key\n  - domain: b.com\n    upstream: x:1\n    tls: custom\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sites[0].TLS != TLSCustom || cfg.Sites[1].TLS != TLSCustom {
		t.Fatalf("tls = %q, %q", cfg.Sites[0].TLS, cfg.Sites[1].TLS)
	}
	if got := cfg.Resolve("certs/a.pem"); got != filepath.Join(filepath.Dir(cfg.Path), "certs/a.pem") {
		t.Fatalf("Resolve = %s", got)
	}
}
