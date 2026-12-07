package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// To search for new inputs:
// go test -run '^$' -fuzz '^FuzzLoad$' -fuzztime 30s ./internal/config/

// FuzzLoad feeds arbitrary YAML to the config loader: it may refuse the file
// but must not panic, and a file it accepts must validate again.
func FuzzLoad(f *testing.F) {
	f.Add("sites:\n  - domain: example.com\n    upstream: localhost:3000\n")
	f.Add("server:\n  http: \":8080\"\n  body_inspect: 2MB\nsites: []\n")
	f.Add("sites:\n  - domain: a.example\n    upstream: http://10.0.0.5:8080\n    mode: block\n    request_headers: [\"X-A: b\"]\n")
	f.Add("{")
	f.Add("")
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data string) {
		p := filepath.Join(dir, "hostwall.yaml")
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err != nil {
			return
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("loaded config does not validate again: %v", err)
		}
	})
}

func FuzzParseByteSize(f *testing.F) {
	for _, s := range []string{"10MB", "512kb", "1GB", "0", "123", " 5 MB ", "-1", "9999999999999GB", "MB"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := ParseByteSize(s)
		if s == "9999999999999GB" && err == nil {
			t.Fatal("overflow accepted")
		}
		if err == nil && n < 0 {
			t.Fatalf("ParseByteSize(%q) = %d", s, n)
		}
	})
}

func FuzzParseUpstream(f *testing.F) {
	for _, s := range []string{"localhost:3000", "http://10.0.0.5:8080", "https://app.internal", "ftp://x", "http://u:p@h", "http://h/?q", "://"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseUpstream(s)
		if err != nil {
			return
		}
		if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("ParseUpstream(%q) accepted %v", s, u)
		}
	})
}

func FuzzParseHeaderRules(f *testing.F) {
	f.Add("X-A: b\n-X-Remove\nX-C:")
	f.Add(":\n\n-")
	f.Fuzz(func(t *testing.T, lines string) {
		_, _ = ParseHeaderRules(strings.Split(lines, "\n"))
	})
}

func FuzzParseTrustedProxies(f *testing.F) {
	f.Add("private,cloudflare")
	f.Add("10.0.0.0/8,2001:db8::/32,1.2.3.4")
	f.Add("bogus,,/")
	f.Fuzz(func(t *testing.T, list string) {
		ps, err := ParseTrustedProxies(strings.Split(list, ","))
		if err != nil {
			return
		}
		for _, p := range ps {
			if !p.IsValid() {
				t.Fatalf("ParseTrustedProxies(%q) returned an invalid prefix", list)
			}
		}
	})
}
