package proxy

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

var pageTmpl = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Title}}</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#1b1d21;--muted:#5d6470;--accent:{{.Color}}}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--text:#e7e9ee;--muted:#9aa3b2}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:520px;margin:24px;padding:36px 32px;background:var(--card);border-radius:14px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-top:4px solid var(--accent)}
h1{margin:0 0 8px;font-size:24px}p{margin:8px 0;color:var(--muted)}
a{color:var(--accent)}code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace;background:var(--bg);padding:2px 6px;border-radius:4px;color:var(--text)}
footer{margin-top:20px;font-size:12px;color:var(--muted)}
</style>
</head>
<body><main>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
{{if .Contact}}<p>Think this is a mistake? <a href="{{.ContactHref}}">{{.Contact}}</a></p>{{end}}
{{if .RequestID}}<p>If you need help, give the site owner this reference: <code>{{.RequestID}}</code></p>{{end}}
<footer>Protected by HostWall</footer>
</main></body></html>`))

type page struct {
	// Kind names the page for custom error pages (config.PageBlocked, ...);
	// "" can't be replaced.
	Kind      string
	Status    int
	Title     string
	Message   string
	RequestID string
	Color     template.CSS
	// Contact is shown as a link on block pages; ContactHref is its target
	// (mailto: for an email address). html/template drops unsafe schemes.
	Contact     string
	ContactHref string
}

func writePage(w http.ResponseWriter, r *http.Request, p page) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(r.Header.Get("Accept"), "application/json") && !strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(p.Status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": p.Title, "message": p.Message, "request_id": p.RequestID})
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	if custom := customPage(w, p); custom != "" {
		w.WriteHeader(p.Status)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(custom))
		}
		return
	}
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(p.Status)
	if r.Method != http.MethodHead {
		_ = pageTmpl.Execute(w, p)
	}
}

// customPage returns the site's own HTML for p, with {{request_id}} and
// {{status}} filled in, or "".
func customPage(w http.ResponseWriter, p page) string {
	sw, ok := w.(*statusWriter)
	if !ok || p.Kind == "" || sw.pages == nil {
		return ""
	}
	html := sw.pages[p.Kind]
	if html == "" {
		return ""
	}
	return strings.NewReplacer("{{request_id}}", template.HTMLEscapeString(p.RequestID),
		"{{status}}", strconv.Itoa(p.Status)).Replace(html)
}

// blockedPage is the page for a blocked request, with the site's custom
// text where set.
func blockedPage(status int, requestID string, custom storage.BlockPage) page {
	p := page{Kind: config.PageBlocked, Status: status, Title: storage.DefaultBlockPage.Title, Message: storage.DefaultBlockPage.Message, RequestID: requestID, Color: "#d1242f"}
	if custom.Title != "" {
		p.Title = custom.Title
	}
	if custom.Message != "" {
		p.Message = custom.Message
	}
	if c := custom.Contact; c != "" {
		p.Contact = c
		p.ContactHref = c
		if !strings.Contains(c, "://") && strings.Contains(c, "@") {
			p.ContactHref = "mailto:" + c
		}
	}
	return p
}

func rateLimitedPage(requestID string, custom storage.BlockPage) page {
	p := blockedPage(http.StatusTooManyRequests, requestID, custom)
	p.Kind = config.PageRateLimited
	p.Title = "Too many requests"
	p.Message = "You're sending requests faster than this website allows. Please wait a minute and try again."
	p.Color = "#b45309"
	return p
}

func tooLargePage(requestID string) page {
	return page{Kind: config.PageTooLarge, Status: http.StatusRequestEntityTooLarge, Title: "Request too large",
		Message:   "What you sent is bigger than this website accepts.",
		RequestID: requestID, Color: "#b45309"}
}

func unavailablePage(requestID string) page {
	return page{Kind: config.PageUnavailable, Status: http.StatusBadGateway, Title: "Website unavailable",
		Message:   "The website isn't responding right now. Please try again in a moment.",
		RequestID: requestID, Color: "#b45309"}
}

func failClosedPage(requestID string) page {
	return page{Kind: config.PageError, Status: http.StatusServiceUnavailable, Title: "Temporarily unavailable",
		Message:   "The request couldn't be checked by the website's security system, so it wasn't sent. Please try again.",
		RequestID: requestID, Color: "#b45309"}
}

func notFoundPage() page {
	return page{Status: http.StatusNotFound, Title: "Site not found",
		Message: "No website is configured for this address.", Color: "#5d6470"}
}

func busyPage(requestID string) page {
	return page{Kind: config.PageError, Status: http.StatusServiceUnavailable, Title: "Busy, try again",
		Message:   "The website's security system is very busy and couldn't check what you sent. Please try again in a few seconds.",
		RequestID: requestID, Color: "#b45309"}
}
