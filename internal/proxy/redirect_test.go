package proxy

import (
	"net/http"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
)

func TestRedirects(t *testing.T) {
	f := setup(t, config.Site{Domain: "shop.test", Aliases: []string{"www.shop.test"}, Mode: config.ModeBlock,
		Redirects: []config.Redirect{
			{From: "/old", To: "/new"},
			{From: "/blog/*", To: "https://blog.example.com/*", Status: 302},
			{From: "/blog/archive/*", To: "/archive/*", Status: 308},
			{From: "/docs/*", To: "/manual/"},
			{From: "/*", To: "https://new.example.com/*"}, // only reached by paths no other rule takes
			{From: "www.shop.test/*", To: "https://shop.test/*"},
		}})
	cases := []struct {
		url, want string
		code      int
	}{
		{"http://shop.test/old", "/new", 301},
		{"http://shop.test/old?a=1", "/new?a=1", 301},
		{"http://shop.test/blog/post-1?utm=x", "https://blog.example.com/post-1?utm=x", 302},
		{"http://shop.test/blog/archive/2020/", "/archive/2020/", 308},
		{"http://shop.test/docs/a/b", "/manual/", 301},
		{"http://shop.test/blog//evil.example/x", "https://blog.example.com/evil.example/x", 302},
		{"http://shop.test/other", "https://new.example.com/other", 301},
		{"http://shop.test//evil.example", "https://new.example.com/evil.example", 301},
		{"http://www.shop.test/old?a=1", "https://shop.test/old?a=1", 301},
	}
	for _, c := range cases {
		w := f.do("GET", c.url, "", nil)
		if w.Code != c.code || w.Header().Get("Location") != c.want {
			t.Errorf("%s: got %d %q, want %d %q", c.url, w.Code, w.Header().Get("Location"), c.code, c.want)
		}
	}
}

func TestRedirectsAfterAccessChecks(t *testing.T) {
	f := setup(t, config.Site{Domain: "limited-redirect.test", Mode: config.ModeBlock, RateLimit: 10,
		Redirects: []config.Redirect{{From: "/old", To: "/new"}}})
	codes := map[int]int{}
	for range 15 {
		codes[f.do("GET", "http://limited-redirect.test/old", "", nil).Code]++
	}
	if codes[http.StatusMovedPermanently] != 10 || codes[http.StatusTooManyRequests] != 5 {
		t.Fatalf("codes %v", codes)
	}
}

func TestRedirectValidation(t *testing.T) {
	bad := []config.Redirect{
		{From: "old", To: "/new"},                     // not a path or host/path
		{From: "/old", To: "new"},                     // not a path or URL
		{From: "/old", To: "//evil.example/"},         // protocol-relative
		{From: "/old*", To: "/new"},                   // * not after /
		{From: "/a/*/b", To: "/new"},                  // * in the middle
		{From: "/old", To: "/new/*"},                  // * in to without one in from
		{From: "/a/*", To: "https://example.com*"},    // could change the host
		{From: "/old", To: "/old"},                    // loop
		{From: "/*", To: "/x/*"},                      // loop through the wildcard
		{From: "/blog/*", To: "/blog/new/"},           // loop through the wildcard
		{From: "/old", To: "/new", Status: 200},       // not a redirect
		{From: "/old", To: "javascript:alert(1)"},     // not http(s)
		{From: "/old?x=1", To: "/new"},                // query in from
		{From: "bad host!/x", To: "https://a.test/"},  // bad hostname
		{From: "/old", To: "https://user@a.test/new"}, // credentials
	}
	for _, r := range bad {
		sc := config.Site{Domain: "a.test", Upstream: config.StringList{"x:1"}, Redirects: []config.Redirect{r}}
		config.Default().Normalize(&sc)
		if err := config.ValidateSite(&sc); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
	sc := config.Site{Domain: "a.test", Upstream: config.StringList{"x:1"},
		Redirects: []config.Redirect{{From: "/old", To: "/new"}, {From: "/old", To: "/other"}}}
	config.Default().Normalize(&sc)
	if err := config.ValidateSite(&sc); err == nil {
		t.Error("duplicate accepted")
	}
}
