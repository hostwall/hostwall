package waf

import "testing"

func TestNormalizePathIsOSIndependent(t *testing.T) {
	cases := map[string]string{
		"/etc/passwd":            "/etc/passwd",
		"/a/../etc/./passwd":     "/etc/passwd",
		"../../etc/passwd":       "../../etc/passwd",
		"/dir/":                  "/dir/",
		`..\..\windows\win.ini`:  "../../windows/win.ini",
		"/web.config::$DATA":     "/web.config",
		"/secret.txt. ":          "/secret.txt",
		"C:/inetpub/../boot.ini": "C:/boot.ini",
	}
	for in, want := range cases {
		got, _, _ := normalizePathWin(in)
		if got != want {
			t.Errorf("normalizePathWin(%q) = %q, want %q", in, got, want)
		}
	}
	if got, _, _ := normalizePath("/a//b/../c"); got != "/a/c" {
		t.Errorf("normalizePath gave %q", got)
	}
}
