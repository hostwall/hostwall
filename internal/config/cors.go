package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// CORS lets web pages on other sites call this one from the browser
// (cross-origin resource sharing). HostWall answers the browser's
// preflight requests and sets the Access-Control headers itself.
type CORS struct {
	// Origins are the sites allowed: "https://app.example.com",
	// "https://*.example.com" (any subdomain) or "*" (any site).
	Origins []string `yaml:"origins" json:"origins"`
	// Paths limits CORS to these paths and everything below them; empty
	// is the whole site.
	Paths []string `yaml:"paths,omitempty" json:"paths"`
	// Methods allowed; empty is GET, HEAD, POST, PUT, PATCH and DELETE.
	Methods []string `yaml:"methods,omitempty" json:"methods"`
	// Headers the page may send; empty allows any it asks for.
	Headers []string `yaml:"headers,omitempty" json:"headers"`
	// Expose are response headers the page may read, beyond the basic ones.
	Expose []string `yaml:"expose,omitempty" json:"expose"`
	// Credentials allows cookies and HTTP authentication.
	Credentials bool `yaml:"credentials,omitempty" json:"credentials"`
	// MaxAge is how many seconds the browser may remember a preflight
	// answer (default 600).
	MaxAge int `yaml:"max_age,omitempty" json:"max_age"`
}

// DefaultCORSMethods are allowed when a policy lists none.
var DefaultCORSMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

func normalizeCORS(c *CORS) *CORS {
	if c == nil {
		return nil
	}
	c.Origins = cleanList(c.Origins, func(s string) string { return strings.TrimSuffix(strings.ToLower(s), "/") })
	if len(c.Origins) == 0 {
		return nil
	}
	c.Paths = cleanList(c.Paths, func(s string) string { return s })
	c.Methods = cleanList(c.Methods, strings.ToUpper)
	c.Headers = cleanList(c.Headers, func(s string) string { return s })
	c.Expose = cleanList(c.Expose, func(s string) string { return s })
	if c.MaxAge == 0 {
		c.MaxAge = 600
	}
	return c
}

func cleanList(in []string, f func(string) string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		if s = f(strings.TrimSpace(s)); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func validateCORS(c *CORS) error {
	if c == nil {
		return nil
	}
	if len(c.Origins) > 100 {
		return errors.New("cors: at most 100 origins")
	}
	for _, o := range c.Origins {
		if o == "*" {
			if c.Credentials {
				return errors.New("cors: any site (*) can't be combined with credentials; list the sites allowed to send cookies")
			}
			continue
		}
		if err := validOrigin(o); err != nil {
			return fmt.Errorf("cors: origin %q: %w", o, err)
		}
	}
	for _, p := range c.Paths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("cors: path %q must start with /", p)
		}
	}
	for _, m := range c.Methods {
		if !isToken(m) {
			return fmt.Errorf("cors: %q isn't a method", m)
		}
	}
	for _, h := range append(append([]string{}, c.Headers...), c.Expose...) {
		if !isToken(h) {
			return fmt.Errorf("cors: %q isn't a header name", h)
		}
	}
	if c.MaxAge < 0 || c.MaxAge > 86400 {
		return fmt.Errorf("cors: max_age must be 0 to 86400 seconds, not %d", c.MaxAge)
	}
	return nil
}

// validOrigin checks scheme://host[:port], where host may start with "*."
func validOrigin(o string) error {
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("write it as https://app.example.com, without a path")
	}
	host := strings.TrimPrefix(u.Hostname(), "*.")
	if strings.Contains(host, "*") || !ValidHost(host) {
		return errors.New("a * goes only at the start of the hostname, like https://*.example.com")
	}
	return nil
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", c) {
			return false
		}
	}
	return true
}

// AllowsOrigin reports whether origin (as the browser sends it) is allowed.
func (c *CORS) AllowsOrigin(origin string) bool {
	if c == nil || origin == "" || origin == "null" {
		return false
	}
	origin = strings.ToLower(origin)
	for _, o := range c.Origins {
		switch {
		case o == "*", o == origin:
			return true
		case strings.Contains(o, "://*."):
			scheme, rest, _ := strings.Cut(o, "://*.")
			if strings.HasPrefix(origin, scheme+"://") {
				host := strings.TrimPrefix(origin, scheme+"://")
				if strings.HasSuffix(host, "."+rest) && !strings.Contains(strings.TrimSuffix(host, "."+rest), "/") {
					return true
				}
			}
		}
	}
	return false
}

// Covers reports whether CORS applies to a cleaned, lower-case path.
func (c *CORS) Covers(path string) bool {
	if c == nil {
		return false
	}
	if len(c.Paths) == 0 {
		return true
	}
	for _, p := range c.Paths {
		p = strings.ToLower(strings.TrimSuffix(p, "/"))
		if path == p || strings.HasPrefix(path, p+"/") || p == "" {
			return true
		}
	}
	return false
}
