package waf

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hostwall/hostwall/internal/storage"
)

var (
	sharedOnce sync.Once
	shared     *Engine
	sharedErr  error
)

// engine compiles the CRS once for all tests that don't need exceptions.
func engine(t *testing.T) *Engine {
	t.Helper()
	sharedOnce.Do(func() {
		shared, sharedErr = New([]SiteRules{{Domain: "a.test", Paranoia: 1}, {Domain: "strict.test", Paranoia: 2}}, nil, 1<<20)
	})
	if sharedErr != nil {
		t.Fatal(sharedErr)
	}
	return shared
}

func inspect(t *testing.T, e *Engine, r *http.Request, site string) *Verdict {
	t.Helper()
	v, done, err := e.Inspect(r, site, "203.0.113.9")
	defer done()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func browserGet(target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	return r
}

func TestCleanRequestsPass(t *testing.T) {
	e := engine(t)
	for _, target := range []string{
		"http://a.test/",
		"http://a.test/blog/hello-world?page=2&sort=new",
		"http://a.test/search?q=how+to+select+a+good+table",
		"http://a.test/static/app.3f2a.js",
	} {
		if v := inspect(t, e, browserGet(target), "a.test"); v.Interrupted {
			t.Errorf("%s was blocked: %+v", target, v.Matches)
		}
	}
}

func TestAttacksAreBlocked(t *testing.T) {
	e := engine(t)
	cases := map[string]string{
		"SQL injection":              "http://a.test/products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--",
		"Cross-site scripting (XSS)": "http://a.test/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
		"Path traversal":             "http://a.test/download?file=../../../../etc/passwd",
		"Command injection":          "http://a.test/ping?host=127.0.0.1;cat%20/etc/passwd",
	}
	for want, target := range cases {
		v := inspect(t, e, browserGet(target), "a.test")
		if !v.Interrupted {
			t.Errorf("%s not blocked: %s", want, target)
			continue
		}
		if v.Category != want {
			t.Errorf("%s: category %q (matches %+v)", target, v.Category, v.Matches)
		}
		if v.Score < 5 || len(v.Matches) == 0 {
			t.Errorf("%s: score %d, %d matches", target, v.Score, len(v.Matches))
		}
	}
}

func TestScannerUserAgent(t *testing.T) {
	r := browserGet("http://a.test/")
	r.Header.Set("User-Agent", "sqlmap/1.8#stable (https://sqlmap.org)")
	v := inspect(t, engine(t), r, "a.test")
	if !v.Interrupted || v.Category != "Scanner or attack tool" {
		t.Fatalf("got %+v", v)
	}
}

func TestJSONBodyAttackBlockedAndBodyPreserved(t *testing.T) {
	e := engine(t)
	body := `{"comment":"nice","id":"1' OR '1'='1' --"}`
	r := httptest.NewRequest(http.MethodPost, "http://a.test/api/comments", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "application/json")
	v := inspect(t, e, r, "a.test")
	if !v.Interrupted || v.Category != "SQL injection" {
		t.Fatalf("got %+v", v)
	}

	clean := `{"comment":"Great post, thanks!","rating":5}`
	r = httptest.NewRequest(http.MethodPost, "http://a.test/api/comments", strings.NewReader(clean))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "application/json")
	v, done, err := e.Inspect(r, "a.test", "203.0.113.9")
	if err != nil || v.Interrupted {
		t.Fatalf("clean JSON blocked: %+v %v", v, err)
	}
	got, _ := io.ReadAll(r.Body)
	done()
	if string(got) != clean {
		t.Fatalf("body not preserved: %q", got)
	}
}

func TestSpoofedSiteHeaderIgnored(t *testing.T) {
	r := browserGet("http://a.test/?q=hello")
	r.Header.Set(SiteHeader, "strict.test")
	if v := inspect(t, engine(t), r, "a.test"); v.Interrupted {
		t.Fatalf("clean request blocked: %+v", v)
	}
}

func TestExceptionAllowsRequest(t *testing.T) {
	target := "http://shop.test/products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--"
	v := inspect(t, engine(t), browserGet(target), "shop.test")
	if !v.Interrupted {
		t.Fatal("expected a block before the exception")
	}
	ev := storage.Event{ID: 7, Site: "shop.test", URI: "/products?id=x", Details: storage.EventDetails{Matches: v.Matches}}
	exc, err := ExceptionsFor(ev, ScopeParam)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range exc {
		if x.Path != "/products" {
			t.Fatalf("exception path %q", x.Path)
		}
	}
	e2, err := New([]SiteRules{{Domain: "shop.test", Paranoia: 1}}, exc, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if v := inspect(t, e2, browserGet(target), "shop.test"); v.Interrupted {
		t.Fatalf("still blocked after exception: %+v", v.Matches)
	}
	// The exception is narrow: another path is still protected.
	other := strings.Replace(target, "/products", "/other", 1)
	if v := inspect(t, e2, browserGet(other), "shop.test"); !v.Interrupted {
		t.Fatal("exception leaked to another path")
	}
	// ...and another site is still protected.
	if v := inspect(t, e2, browserGet(target), "other.test"); !v.Interrupted {
		t.Fatal("exception leaked to another site")
	}
}

func TestExplain(t *testing.T) {
	ex := Explain(storage.Event{Category: "SQL injection", Score: 10, Action: storage.ActionMonitored,
		Details: storage.EventDetails{Matches: []storage.Match{{RuleID: 942100, Message: "SQL Injection Attack Detected via libinjection", Variable: "ARGS", Key: "id", Value: "1' or 1=1"}}}})
	if !strings.Contains(ex.Summary, "SQL") || len(ex.Details) != 2 || !strings.Contains(ex.Details[0], `parameter "id"`) || !strings.Contains(ex.Advice, "monitor mode") {
		t.Fatalf("got %+v", ex)
	}
}

func TestUnsafeExceptionsAreSkipped(t *testing.T) {
	d, err := buildDirectives(nil, []storage.Exception{
		{Site: "a.test", RuleID: 942100, Path: `/x" "id:1,phase:1,deny`},
		{Site: "a.test", RuleID: 942100, Target: `ARGS:a" ,deny`},
		{Site: "a.test", RuleID: 942100, Path: "/ok"},
	}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(d, "deny`") || strings.Count(d, "ruleRemoveById=942100") != 1 {
		t.Fatalf("unsafe exception made it into the rules:\n%s", d)
	}
}

func TestExplainAccessKinds(t *testing.T) {
	for _, c := range []struct {
		cat, kind, value, want string
	}{
		{storage.CategoryBlockedASN, storage.AccessKindASN, "64500", "AS64500"},
		{storage.CategoryBlockedHost, storage.AccessKindHost, "scanner.example", "scanner.example"},
		{storage.CategoryBlockedAgent, storage.AccessKindAgent, "sqlmap", `"sqlmap"`},
		{storage.CategoryBlockedPath, storage.AccessKindPath, "/admin", "/admin"},
	} {
		ex := Explain(storage.Event{Category: c.cat, ClientIP: "192.0.2.1", Action: storage.ActionBlocked,
			Details: storage.EventDetails{AccessRule: 3, AccessKind: c.kind, AccessValue: c.value, AccessHost: "x.scanner.example"}})
		if !strings.Contains(ex.Summary, c.want) || len(ex.Details) == 0 || ex.Advice == "" {
			t.Errorf("%s: %+v", c.cat, ex)
		}
	}
	// A ready-made rule is named, and the advice is to turn it off.
	ex := Explain(storage.Event{Category: storage.CategoryBlockedAgent, ClientIP: "192.0.2.1", Action: storage.ActionBlocked,
		Details: storage.EventDetails{AccessKind: storage.AccessKindAgent, AccessValue: "nikto", AccessPreset: "scanners"}})
	if !strings.Contains(ex.Summary, `"nikto"`) || !strings.Contains(ex.Details[0], "Vulnerability scanners") || !strings.Contains(ex.Advice, "turn the ready-made rule off") {
		t.Errorf("preset: %+v", ex)
	}
}
