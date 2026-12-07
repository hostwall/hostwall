package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"

	"github.com/hostwall/hostwall/internal/config"
)

// Fuzz tests run their seed corpus with plain `go test`. To search for new
// inputs: go test -run '^$' -fuzz '^FuzzSafeReturn$' -fuzztime 30s ./internal/proxy/

func FuzzSafeReturn(f *testing.F) {
	for _, s := range []string{"/", "/a?b=c", "//evil.com", `/\evil.com`, "/\t/evil", "https://x", "", "/" + ChallengePath} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := safeReturn(s)
		if !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") || strings.HasPrefix(got, "/\\") {
			t.Fatalf("safeReturn(%q) = %q leaves the site", s, got)
		}
		for i := 0; i < len(got); i++ {
			if got[i] < 0x20 || got[i] == 0x7f {
				t.Fatalf("safeReturn(%q) = %q keeps a control character", s, got)
			}
		}
		if got != "/" && got != s {
			t.Fatalf("safeReturn(%q) = %q: must be the input or /", s, got)
		}
	})
}

func FuzzCleanRulePath(f *testing.F) {
	for _, s := range []string{"/Admin/", "//admin", "/admin;x", "admin", "/a/../b", "/%2e%2e/", ";", "/a;b/c;d"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := cleanRulePath(s)
		if s == "" {
			if got != "" {
				t.Fatalf("cleanRulePath(\"\") = %q", got)
			}
			return
		}
		if !strings.HasPrefix(got, "/") {
			t.Fatalf("cleanRulePath(%q) = %q does not start with /", s, got)
		}
		if strings.Contains(got, ";") || strings.Contains(got, "//") || got != strings.ToLower(got) {
			t.Fatalf("cleanRulePath(%q) = %q is not clean", s, got)
		}
		if again := cleanRulePath(got); again != got {
			t.Fatalf("cleanRulePath not stable: %q -> %q -> %q", s, got, again)
		}
	})
}

func FuzzChooseEncoding(f *testing.F) {
	for _, s := range []string{"gzip, deflate, br", "br;q=0, gzip", "*", "*;q=0", "identity", "BR", "gzip;q=0.0", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ae string) {
		switch got := chooseEncoding(ae); got {
		case "", "br", "gzip":
		default:
			t.Fatalf("chooseEncoding(%q) = %q", ae, got)
		}
	})
}

// FuzzCompressRoundTrip checks that what compressResponse sends decodes back
// to the original body, for both encodings.
func FuzzCompressRoundTrip(f *testing.F) {
	f.Add([]byte(strings.Repeat("hello world ", 200)), true)
	f.Add(bytes.Repeat([]byte{0, 255}, 700), false)
	f.Fuzz(func(t *testing.T, body []byte, useBrotli bool) {
		if len(body) < minCompressSize {
			body = append(body, bytes.Repeat([]byte("x"), minCompressSize)...)
		}
		ae := "gzip"
		if useBrotli {
			ae = "br"
		}
		resp := &http.Response{
			StatusCode:    200,
			Header:        http.Header{"Content-Type": {"text/plain"}},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
		}
		compressResponse(resp, ae)
		if resp.Header.Get("Content-Encoding") != ae {
			t.Fatalf("Content-Encoding = %q, want %q", resp.Header.Get("Content-Encoding"), ae)
		}
		var r io.Reader
		if useBrotli {
			r = brotli.NewReader(resp.Body)
		} else {
			zr, err := gzip.NewReader(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			r = zr
		}
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("round trip changed the body (%d bytes in, %d out)", len(body), len(got))
		}
	})
}

func FuzzClientIP(f *testing.F) {
	trusted, err := config.ParseTrustedProxies([]string{"private", "cloudflare"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add("10.0.0.1:1234", "203.0.113.7, 10.0.0.2", "198.51.100.1")
	f.Add("173.245.48.1:443", "", "2001:db8::1")
	f.Add("203.0.113.9:80", "1.2.3.4", "5.6.7.8")
	f.Add("[::ffff:10.0.0.1]:1", "::ffff:1.2.3.4", "")
	f.Add("garbage", "x", "y")
	f.Fuzz(func(t *testing.T, remote, xff, real string) {
		r := &http.Request{RemoteAddr: remote, Header: http.Header{}}
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if real != "" {
			r.Header.Set("X-Real-IP", real)
			r.Header.Set("CF-Connecting-IP", real)
		}
		got := ClientIP(r, trusted)
		peer := peerAddr(remote)
		if !peer.IsValid() {
			if got != remote {
				t.Fatalf("invalid peer %q: got %q", remote, got)
			}
			return
		}
		a, err := netip.ParseAddr(got)
		if err != nil {
			t.Fatalf("ClientIP = %q is not an address", got)
		}
		// Headers are only believed from a trusted peer.
		if !isTrusted(peer, trusted) && a != peer {
			t.Fatalf("untrusted peer %v, but ClientIP believed a header: %q", peer, got)
		}
	})
}

func FuzzChallengeToken(f *testing.F) {
	c := NewChallenger([]byte("0123456789abcdef0123456789abcdef"), config.Challenge{})
	f.Add("c1|example.com|1700000000|bind|18|abcd", "")
	f.Add("", "not.a.token")
	f.Add("k1|a|b", "...")
	f.Fuzz(func(t *testing.T, payload, forged string) {
		// A token we signed opens to the same fields.
		if tok := c.sign(payload); len(tok) <= 1024 {
			fields, ok := c.open(tok)
			if !ok || strings.Join(fields, "|") != payload {
				t.Fatalf("sign/open round trip failed for %q", payload)
			}
			// Any change to the signed token must be refused.
			if len(tok) > 1 {
				bad := []byte(tok)
				i := len(bad) - 1
				if bad[i] == 'A' {
					bad[i] = 'B'
				} else {
					bad[i] = 'A'
				}
				if _, ok := c.open(string(bad)); ok {
					t.Fatalf("tampered token accepted: %q", bad)
				}
			}
		}
		// Arbitrary input must not panic.
		_, _ = c.open(forged)
	})
}
