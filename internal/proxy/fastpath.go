package proxy

import (
	"net/http"
	"path"
	"strings"
)

// Static assets (images, CSS, JS, fonts) are most of a website's requests,
// and a request for one with no query string, no encoding and a plain path
// has nowhere to carry an attack except its headers. Those requests skip
// the rule engine when their headers are also clean. Everything else, and
// every request with anything unusual, is inspected in full.

var staticExt = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".avif": true, ".svg": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".ogg": true, ".wav": true, ".m4a": true,
}

// suspicious substrings in header values that keep a request on the slow
// path: template/JNDI lookups (Log4Shell), markup, shell function syntax
// (Shellshock), path tricks and control characters.
var suspicious = []string{"${", "<", ">", "`", "() {", "../", "..\\", "\x00", "%00", "%2e", "%2f", "jndi:", "\r", "\n"}

func staticFastPath(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || strings.ContainsAny(r.RequestURI, "%?#;\\") {
		return false
	}
	p := r.URL.Path
	if len(p) < 2 || len(p) > 512 || !staticExt[strings.ToLower(path.Ext(p))] {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	// No empty, dot or hidden segments ("//", "/../", "/.git/x.png").
	if strings.Contains(p, "//") || strings.Contains(p, "/.") {
		return false
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	for _, vs := range r.Header {
		for _, v := range vs {
			if len(v) > 8192 {
				return false
			}
			lv := strings.ToLower(v)
			for _, s := range suspicious {
				if strings.Contains(lv, s) {
					return false
				}
			}
		}
	}
	return true
}
