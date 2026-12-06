package config

import (
	"fmt"
	"net/url"
	"strings"
)

// Redirect sends visitors from one address of a site to another, before
// the request reaches the app.
type Redirect struct {
	// From is a path ("/old-page"), or a prefix ending in "/*"
	// ("/blog/*"). It may start with one of the site's hostnames
	// ("www.example.com/*") to redirect only that name.
	From string `yaml:"from" json:"from"`
	// To is a path or a full URL. A "*" at its end is replaced by what
	// the "*" in From matched.
	To string `yaml:"to" json:"to"`
	// Status is 301 (permanent, the default), 302, 307 or 308.
	Status int `yaml:"status,omitempty" json:"status"`
}

// MaxRedirects is the most redirects a site can have.
const MaxRedirects = 1000

// RedirectStatuses are the allowed redirect statuses.
var RedirectStatuses = []int{301, 302, 307, 308}

// SplitFrom splits a redirect's From into its hostname ("" for every
// hostname of the site) and path.
func (r Redirect) SplitFrom() (host, path string) {
	if strings.HasPrefix(r.From, "/") {
		return "", r.From
	}
	host, path, _ = strings.Cut(r.From, "/")
	return strings.ToLower(host), "/" + path
}

func normalizeRedirects(rs []Redirect) []Redirect {
	out := make([]Redirect, 0, len(rs))
	for _, r := range rs {
		r.From, r.To = strings.TrimSpace(r.From), strings.TrimSpace(r.To)
		if r.From == "" && r.To == "" {
			continue
		}
		if r.Status == 0 {
			r.Status = 301
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateRedirects(s *Site) error {
	if len(s.Redirects) > MaxRedirects {
		return fmt.Errorf("a site can have at most %d redirects", MaxRedirects)
	}
	seen := map[string]bool{}
	for _, r := range s.Redirects {
		if err := validateRedirect(r); err != nil {
			return fmt.Errorf("redirect %s: %w", r.From, err)
		}
		host, path := r.SplitFrom()
		if seen[host+path] {
			return fmt.Errorf("redirect %s is listed twice", r.From)
		}
		seen[host+path] = true
	}
	return nil
}

func validateRedirect(r Redirect) error {
	if r.From == "" || r.To == "" {
		return fmt.Errorf("needs both from and to")
	}
	if strings.ContainsAny(r.From+r.To, " \t\r\n") {
		return fmt.Errorf("from and to can't contain spaces")
	}
	if !strings.Contains(r.From, "/") {
		return fmt.Errorf("from is a path starting with /, like /old-page")
	}
	host, path := r.SplitFrom()
	if host != "" && !ValidHost(host) {
		return fmt.Errorf("%q isn't a hostname", host)
	}
	if strings.Contains(path, "?") || strings.Contains(path, "#") {
		return fmt.Errorf("from is a path, without ? or #")
	}
	wild := strings.HasSuffix(path, "/*")
	if strings.Contains(strings.TrimSuffix(path, "*"), "*") || (strings.HasSuffix(path, "*") && !wild) {
		return fmt.Errorf("a * in from goes only at the end, after a /, like /blog/*")
	}
	if strings.Contains(r.To, "*") {
		if !wild {
			return fmt.Errorf("a * in to needs a * at the end of from")
		}
		if !strings.HasSuffix(r.To, "/*") || strings.Count(r.To, "*") > 1 {
			return fmt.Errorf("a * in to goes only at the end, after a /, like /news/*")
		}
	}
	if strings.HasPrefix(r.To, "/") {
		if strings.HasPrefix(r.To, "//") {
			return fmt.Errorf("to starts with //; write the full address, like https://example.com/")
		}
		to := strings.TrimSuffix(r.To, "*")
		if to == strings.TrimSuffix(path, "*") || (wild && strings.HasPrefix(to, strings.TrimSuffix(path, "*"))) {
			return fmt.Errorf("to is covered by from, so visitors would be sent round in circles")
		}
	} else {
		u, err := url.Parse(strings.TrimSuffix(r.To, "*"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("to is a path starting with / or a full address starting with https://")
		}
	}
	for _, st := range RedirectStatuses {
		if r.Status == st {
			return nil
		}
	}
	return fmt.Errorf("status must be 301, 302, 307 or 308, not %d", r.Status)
}
