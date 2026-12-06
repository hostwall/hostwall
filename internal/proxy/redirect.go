package proxy

import (
	"net/http"
	"sort"
	"strings"

	"github.com/hostwall/hostwall/internal/config"
)

// redirects are a site's compiled redirect rules.
type redirects struct {
	exact    map[string]config.Redirect // host + " " + path; host "" for every hostname
	prefixes []redirectPrefix           // longest first
}

type redirectPrefix struct {
	host, prefix string // prefix ends in "/"
	rule         config.Redirect
}

func compileRedirects(rs []config.Redirect) *redirects {
	if len(rs) == 0 {
		return nil
	}
	c := &redirects{exact: map[string]config.Redirect{}}
	for _, r := range rs {
		host, path := r.SplitFrom()
		if strings.HasSuffix(path, "/*") {
			c.prefixes = append(c.prefixes, redirectPrefix{host: host, prefix: strings.TrimSuffix(path, "*"), rule: r})
		} else {
			c.exact[host+" "+path] = r
		}
	}
	sort.SliceStable(c.prefixes, func(i, j int) bool { return len(c.prefixes[i].prefix) > len(c.prefixes[j].prefix) })
	return c
}

// target returns where to send a request, or "".
func (c *redirects) target(host string, r *http.Request) (string, int) {
	if c == nil {
		return "", 0
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	rule, rest, ok := config.Redirect{}, "", false
	// Rules for this hostname come first, then rules for every hostname;
	// within each, an exact path before the longest prefix.
	for _, hst := range [2]string{host, ""} {
		if rl, found := c.exact[hst+" "+path]; found {
			rule, ok = rl, true
			break
		}
		for _, p := range c.prefixes {
			if p.host == hst && strings.HasPrefix(path, p.prefix) {
				rule, rest, ok = p.rule, path[len(p.prefix):], true
				break
			}
		}
		if ok {
			break
		}
	}
	if !ok {
		return "", 0
	}
	to := rule.To
	if strings.HasSuffix(to, "*") {
		// The matched rest never starts with "/", so it can't turn the
		// target into another site ("//evil.example").
		to = strings.TrimSuffix(to, "*") + strings.TrimLeft(rest, "/")
	}
	if r.URL.RawQuery != "" && !strings.Contains(to, "?") {
		to += "?" + r.URL.RawQuery
	}
	return to, rule.Status
}
