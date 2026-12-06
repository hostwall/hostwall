package proxy

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/hostwall/hostwall/internal/config"
)

// corsHeaders sets the CORS response headers for an allowed origin, on
// every answer: the app's and HostWall's own pages alike, so a page on
// another site can read a 403 or 429. It reports whether the site's
// policy covers the request; the app's own CORS headers are then removed.
func corsHeaders(c *config.CORS, w http.ResponseWriter, r *http.Request) bool {
	if c == nil || !c.Covers(cleanRulePath("/"+r.URL.Path)) {
		return false
	}
	h := w.Header()
	h.Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	if !c.AllowsOrigin(origin) {
		return true
	}
	if slices.Contains(c.Origins, "*") {
		h.Set("Access-Control-Allow-Origin", "*")
	} else {
		h.Set("Access-Control-Allow-Origin", origin)
	}
	if c.Credentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	if len(c.Expose) > 0 {
		h.Set("Access-Control-Expose-Headers", strings.Join(c.Expose, ", "))
	}
	return true
}

// isPreflight reports whether r is a browser's CORS preflight request.
func isPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Origin") != "" &&
		r.Header.Get("Access-Control-Request-Method") != ""
}

// answerPreflight answers a preflight request for a covered path. An
// origin that isn't allowed gets no Access-Control headers, so the
// browser stops there.
func answerPreflight(c *config.CORS, w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	if c.AllowsOrigin(r.Header.Get("Origin")) {
		methods := c.Methods
		if len(methods) == 0 {
			methods = config.DefaultCORSMethods
		}
		h.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
		if len(c.Headers) > 0 {
			h.Set("Access-Control-Allow-Headers", strings.Join(c.Headers, ", "))
		} else if asked := r.Header.Get("Access-Control-Request-Headers"); asked != "" {
			h.Set("Access-Control-Allow-Headers", asked)
		}
		h.Set("Access-Control-Max-Age", strconv.Itoa(c.MaxAge))
	}
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// stripCORS removes the app's own CORS headers where HostWall's policy
// applies.
func stripCORS(h http.Header) {
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			delete(h, k)
		}
	}
}
