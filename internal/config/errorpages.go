package config

import (
	"fmt"
	"slices"
	"strings"
)

// Kinds of HostWall's own pages that can be replaced with your own HTML.
const (
	PageBlocked     = "blocked"      // 403: an attack rule, access rule, bot rule or ban
	PageRateLimited = "rate_limited" // 429: over a rate limit
	PageUnavailable = "unavailable"  // 502: the app isn't answering
	PageTooLarge    = "too_large"    // 413: over max_body
	PageError       = "error"        // 503: the request couldn't be checked (fail: closed)
)

// ErrorPageKinds lists the pages that can be replaced, in display order.
var ErrorPageKinds = []string{PageBlocked, PageRateLimited, PageUnavailable, PageTooLarge, PageError}

// MaxErrorPageBytes is the largest custom page.
const MaxErrorPageBytes = 256 << 10

func validateErrorPages(pages map[string]string) error {
	for kind, path := range pages {
		if !slices.Contains(ErrorPageKinds, kind) {
			return fmt.Errorf("error_pages: %q isn't a page; use %s", kind, strings.Join(ErrorPageKinds, ", "))
		}
		if strings.TrimSpace(path) == "" {
			return fmt.Errorf("error_pages: %s needs the path of an HTML file", kind)
		}
	}
	return nil
}
