package proxy

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

func testChallenger(provider string) *Challenger {
	c := config.Challenge{Provider: provider, Difficulty: 12, SiteKey: "site", SecretKey: "secret"}
	c.Normalize()
	return NewChallenger([]byte("0123456789abcdef0123456789abcdef"), c)
}

func withChallenger(c *Challenger) func(*TableOptions) {
	return func(o *TableOptions) { o.Challenger = c }
}

var tokenRe = regexp.MustCompile(`name="c" value="([^"]+)"`)

func solve(t *testing.T, token string, diff int) string {
	t.Helper()
	for n := 0; n < 1<<24; n++ {
		s := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(token + ":" + s))
		if leadingZeroBits(sum[:]) >= diff {
			return s
		}
	}
	t.Fatal("no solution")
	return ""
}

func post(f *fixture, target string, form url.Values, mod func(*http.Request)) *httptest.ResponseRecorder {
	return f.do("POST", target, form.Encode(), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if mod != nil {
			mod(r)
		}
	})
}

func TestChallengeFlow(t *testing.T) {
	f := setupWith(t, withChallenger(testChallenger(config.ChallengePoW)),
		config.Site{Domain: "chal.test", Mode: config.ModeMonitor, Challenge: config.ChallengeAll, SkipPaths: []string{"/healthz"}})

	w := f.do("GET", "http://chal.test/page?x=1", "", nil)
	if w.Code != http.StatusForbidden || w.Header().Get("X-Hostwall-Challenge") != "1" {
		t.Fatalf("first visit = %d, want the check page", w.Code)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'nonce-") {
		t.Errorf("csp %q", csp)
	}
	m := tokenRe.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("no token on the page")
	}
	token := m[1]

	// A wrong answer gets the page again.
	if w := post(f, "http://chal.test"+ChallengePath, url.Values{"c": {token}, "n": {"1"}, "r": {"/page?x=1"}}, nil); w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), "didn&#39;t pass") {
		t.Fatalf("wrong answer = %d %s", w.Code, w.Body.String()[:200])
	}
	// The answer must come from the same browser.
	n := solve(t, token, 12)
	if w := post(f, "http://chal.test"+ChallengePath, url.Values{"c": {token}, "n": {n}}, func(r *http.Request) { r.Header.Set("User-Agent", "curl/8") }); w.Code != http.StatusForbidden {
		t.Fatalf("other browser = %d", w.Code)
	}
	w = post(f, "http://chal.test"+ChallengePath, url.Values{"c": {token}, "n": {n}, "r": {"/page?x=1"}}, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/page?x=1" {
		t.Fatalf("right answer = %d %q", w.Code, w.Header().Get("Location"))
	}
	var pass *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == clearCookie {
			pass = c
		}
	}
	if pass == nil || !pass.HttpOnly || pass.MaxAge != 3600 {
		t.Fatalf("cookie %+v", pass)
	}

	// With the pass the visitor reaches the app, which doesn't see it.
	w = f.do("GET", "http://chal.test/page", "", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "session", Value: "abc"})
		r.AddCookie(pass)
	})
	if w.Code != 200 {
		t.Fatalf("with pass = %d", w.Code)
	}
	got := <-f.seen
	<-f.body
	if c := got.Header.Get("Cookie"); c != "session=abc" {
		t.Errorf("app got cookies %q", c)
	}
	// From another network the pass doesn't count.
	if w := f.do("GET", "http://chal.test/page", "", func(r *http.Request) { r.RemoteAddr = "192.0.2.9:1"; r.AddCookie(pass) }); w.Code != http.StatusForbidden {
		t.Errorf("other network = %d", w.Code)
	}
	// Skip paths aren't checked.
	if w := f.do("GET", "http://chal.test/healthz", "", nil); w.Code != 200 {
		t.Errorf("skip path = %d", w.Code)
	}
	<-f.seen
	<-f.body
	// A different site doesn't accept the pass either.
	if c := testChallenger(config.ChallengePoW); c.Cleared(httptest.NewRequest("GET", "/", nil), "other.test", "198.51.100.20", time.Now()) {
		t.Error("no cookie cleared")
	}
}

func TestChallengeOffMode(t *testing.T) {
	f := setupWith(t, withChallenger(testChallenger(config.ChallengePoW)),
		config.Site{Domain: "off.test", Mode: config.ModeOff, Challenge: config.ChallengeAll})
	if w := f.do("GET", "http://off.test/", "", nil); w.Code != 200 {
		t.Fatalf("off mode = %d, want no check", w.Code)
	}
}

func TestChallengeAccessRule(t *testing.T) {
	rules := []storage.AccessRule{
		{ID: 1, CIDR: "198.51.100.0/24", Action: storage.AccessChallenge},
		{ID: 2, CIDR: "203.0.113.0/24", Action: storage.AccessChallenge},
		{ID: 3, CIDR: "203.0.113.5/32", Action: storage.AccessBlock},
	}
	f := setupWith(t, func(o *TableOptions) { o.Challenger = testChallenger(config.ChallengePoW); o.AccessRules = rules },
		config.Site{Domain: "rule.test", Mode: config.ModeBlock})
	if w := f.do("GET", "http://rule.test/", "", nil); w.Code != http.StatusForbidden || w.Header().Get("X-Hostwall-Challenge") != "1" {
		t.Errorf("challenged range = %d", w.Code)
	}
	if w := f.do("GET", "http://rule.test/", "", func(r *http.Request) { r.RemoteAddr = "203.0.113.5:1" }); w.Code != http.StatusForbidden || w.Header().Get("X-Hostwall-Challenge") != "" {
		t.Errorf("block should win over challenge: %d", w.Code)
	}
	if w := f.do("GET", "http://rule.test/", "", func(r *http.Request) { r.RemoteAddr = "192.0.2.1:1" }); w.Code != 200 {
		t.Errorf("other address = %d", w.Code)
	}
}

func TestChallengeTurnstile(t *testing.T) {
	verify := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := r.PostForm.Get("secret") == "secret" && r.PostForm.Get("response") == "good" && r.PostForm.Get("remoteip") == "198.51.100.20"
		w.Write([]byte(`{"success":` + strconv.FormatBool(ok) + `}`))
	}))
	defer verify.Close()
	old := turnstileVerifyURL
	turnstileVerifyURL = verify.URL
	defer func() { turnstileVerifyURL = old }()

	f := setupWith(t, withChallenger(testChallenger(config.ChallengeTurnstile)),
		config.Site{Domain: "ts.test", Mode: config.ModeBlock, Challenge: config.ChallengeAll})
	w := f.do("GET", "http://ts.test/", "", nil)
	if !strings.Contains(w.Body.String(), `data-sitekey="site"`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "challenges.cloudflare.com") {
		t.Fatal("no Turnstile widget")
	}
	token := tokenRe.FindStringSubmatch(w.Body.String())[1]
	if w := post(f, "http://ts.test"+ChallengePath, url.Values{"c": {token}, "t": {"bad"}}, nil); w.Code != http.StatusForbidden {
		t.Errorf("bad token = %d", w.Code)
	}
	if w := post(f, "http://ts.test"+ChallengePath, url.Values{"c": {token}, "t": {"good"}, "r": {"//evil.example"}}, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Errorf("good token = %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestChallengeTokens(t *testing.T) {
	c := testChallenger(config.ChallengePoW)
	now := time.Unix(100000, 0)
	tok := c.clearance("a.test", binding("198.51.100.20", "UA"), now)
	f, ok := c.open(tok)
	if !ok || !valid(f, "k1", "a.test", binding("198.51.100.99", "UA"), 4, now) {
		t.Fatal("same network should pass")
	}
	if valid(f, "k1", "a.test", binding("198.51.100.20", "UA2"), 4, now) {
		t.Error("other browser passed")
	}
	if valid(f, "k1", "a.test", binding("198.51.100.20", "UA"), 4, now.Add(2*time.Hour)) {
		t.Error("expired pass accepted")
	}
	if _, ok := c.open(tok[:len(tok)-2] + "xx"); ok {
		t.Error("tampered token accepted")
	}
	// A challenge token can't be used as a pass.
	ch := c.issue("a.test", binding("198.51.100.20", "UA"), now)
	if f, ok := c.open(ch); !ok || valid(f, "k1", "a.test", binding("198.51.100.20", "UA"), 4, now) {
		t.Error("challenge token works as a pass")
	}
	if binding("2001:db8:1:2::1", "") != binding("2001:db8:1:2:ffff::9", "") || binding("2001:db8:1:3::1", "") == binding("2001:db8:1:2::1", "") {
		t.Error("IPv6 binding should use the /64")
	}
	for in, want := range map[string]string{"/a?b=1": "/a?b=1", "//evil": "/", "/\\evil": "/", "https://x": "/", ChallengePath: "/", "": "/", "/\t/evil": "/", "/\n/evil": "/", "/ok\x7f": "/"} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q", in, got)
		}
	}
	if powOK("t", "12a", 1) || powOK("t", "", 0) {
		t.Error("bad nonce accepted")
	}
}

// Behind a proxy that ends HTTPS (Cloudflare), the pass is still HTTPS-only.
func TestChallengeCookieSecureBehindProxy(t *testing.T) {
	f := setupWith(t, withChallenger(testChallenger(config.ChallengePoW)),
		config.Site{Domain: "chal.test", Mode: config.ModeMonitor, Challenge: config.ChallengeAll})
	viaProxy := func(r *http.Request) {
		r.RemoteAddr = "10.0.0.5:1" // trusted in the fixture
		r.Header.Set("X-Forwarded-For", "198.51.100.20")
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	pass := func(mod func(*http.Request)) *http.Cookie {
		w := f.do("GET", "http://chal.test/", "", mod)
		m := tokenRe.FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatal("no token on the page")
		}
		w = post(f, "http://chal.test"+ChallengePath, url.Values{"c": {m[1]}, "n": {solve(t, m[1], 12)}}, mod)
		for _, c := range w.Result().Cookies() {
			if c.Name == clearCookie {
				return c
			}
		}
		t.Fatalf("no pass cookie (status %d)", w.Code)
		return nil
	}
	if c := pass(viaProxy); !c.Secure {
		t.Error("pass over HTTPS via a trusted proxy is not Secure")
	}
	if c := pass(nil); c.Secure {
		t.Error("pass over plain HTTP must not be Secure, or the browser drops it")
	}
}
