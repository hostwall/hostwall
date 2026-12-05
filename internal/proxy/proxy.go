// Package proxy is hostwall's data plane: it routes requests to sites,
// runs them through the WAF and forwards allowed requests to upstreams.
package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/recorder"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/waf"
)

// Site is a configured site ready to serve.
type Site struct {
	Config    config.Site
	TLS       bool // served over HTTPS with an automatic certificate
	upstreams []*url.URL
	next      atomic.Uint64
	proxy     *httputil.ReverseProxy
}

// Table is an immutable routing table. Reloads build a new Table and swap
// it in atomically, so in-flight requests finish on the old one.
type Table struct {
	hosts     map[string]*Site
	sites     []*Site
	engine    *waf.Engine
	trusted   []netip.Prefix
	httpsPort string // "" if HTTPS is off; "443" or a custom port
}

// TableOptions configure NewTable.
type TableOptions struct {
	Engine         *waf.Engine
	TrustedProxies []netip.Prefix
	HTTPSAddr      string // server.https, e.g. ":443" or "off"
	Transport      http.RoundTripper
	Recorder       *recorder.Recorder
	Log            *slog.Logger
}

// NewTable builds a routing table from validated sites.
func NewTable(sites []config.Site, o TableOptions) (*Table, error) {
	t := &Table{hosts: map[string]*Site{}, engine: o.Engine, trusted: o.TrustedProxies}
	if o.HTTPSAddr != "off" {
		if _, port, err := net.SplitHostPort(o.HTTPSAddr); err == nil {
			t.httpsPort = port
		}
	}
	for _, sc := range sites {
		s := &Site{Config: sc, TLS: t.httpsPort != "" && sc.TLS == "auto" && CanUseACME(sc.Domain)}
		for _, u := range sc.Upstream {
			pu, err := config.ParseUpstream(u)
			if err != nil {
				return nil, err
			}
			s.upstreams = append(s.upstreams, pu)
		}
		s.proxy = newReverseProxy(s, o.Transport, o.Recorder, o.Log)
		t.sites = append(t.sites, s)
		for _, h := range sc.Hosts() {
			t.hosts[h] = s
		}
	}
	return t, nil
}

// lookup finds the site for a hostname: an exact match first, then a
// wildcard alias ("*.example.com" matches "shop.example.com" but not
// "example.com" or "a.b.example.com").
func (t *Table) lookup(host string) *Site {
	if s := t.hosts[host]; s != nil {
		return s
	}
	if _, rest, ok := strings.Cut(host, "."); ok && rest != "" {
		return t.hosts["*."+rest]
	}
	return nil
}

// TLSDomains returns the hostnames that need certificates.
func (t *Table) TLSDomains() []string {
	var out []string
	for _, s := range t.sites {
		if s.TLS {
			for _, h := range s.Config.Hosts() {
				if CanUseACME(h) {
					out = append(out, h)
				}
			}
		}
	}
	return out
}

// CanUseACME reports whether a public certificate can be issued for host.
func CanUseACME(host string) bool {
	if net.ParseIP(host) != nil || host == "localhost" || strings.HasPrefix(host, "*.") {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".test", ".internal", ".lan", ".home.arpa", ".example", ".invalid", ".intranet", ".corp"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return strings.Contains(host, ".")
}

// Handler serves all sites. It is safe for concurrent use.
type Handler struct {
	table atomic.Pointer[Table]
	rec   *recorder.Recorder
	log   *slog.Logger
}

// NewHandler creates a Handler with an initial table.
func NewHandler(t *Table, rec *recorder.Recorder, log *slog.Logger) *Handler {
	h := &Handler{rec: rec, log: log}
	h.table.Store(t)
	return h
}

// Swap installs a new routing table.
func (h *Handler) Swap(t *Table) { h.table.Store(t) }

// Table returns the current routing table.
func (h *Handler) Table() *Table { return h.table.Load() }

type ctxKey struct{}

// reqState travels with the request so the reverse proxy callbacks can
// update the outcome and event.
type reqState struct {
	id       string
	clientIP string
	proto    string // scheme the client used
	outcome  recorder.Outcome
	event    *storage.Event
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	t := h.table.Load()
	host := normalizeHost(r.Host)
	site := t.lookup(host)
	if site == nil {
		writePage(w, r, notFoundPage())
		return
	}

	sw := &statusWriter{ResponseWriter: w}
	st := &reqState{id: newRequestID(), clientIP: ClientIP(r, t.trusted), proto: forwardedProto(r, t.trusted)}
	st.outcome.Site = site.Config.Domain
	if h.rec != nil && site.Config.LogRequestsOn() {
		defer func() { h.rec.LogRequest(requestLog(r, host, st, sw, start)) }()
	}

	// Only redirect hostnames that get a certificate (not wildcard matches).
	if r.TLS == nil && site.TLS && t.hosts[host] != nil && CanUseACME(host) {
		target := "https://" + host
		if t.httpsPort != "443" {
			target += ":" + t.httpsPort
		}
		http.Redirect(sw, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
		return
	}

	r.Header.Del(waf.SiteHeader)

	defer func() { h.rec.Request(st.outcome) }()

	if shouldInspect(site.Config, t.engine != nil, r) {
		v, done, err := t.engine.Inspect(r, site.Config.Domain, st.clientIP)
		defer done()
		if err != nil {
			st.outcome.Error = true
			h.log.Warn("inspection failed", "site", site.Config.Domain, "request_id", st.id, "err", err)
			if site.Config.Fail == "closed" {
				writePage(sw, r, failClosedPage(st.id))
				return
			}
		} else {
			st.outcome.Inspected = true
			st.outcome.WAF = v.Duration
			if v.Interrupted {
				ev := buildEvent(r, site, st, v)
				if site.Config.Mode == config.ModeBlock {
					st.outcome.Blocked = true
					ev.Action = storage.ActionBlocked
					ev.Status = v.Status
					h.rec.Event(ev)
					writePage(sw, r, blockedPage(v.Status, st.id))
					return
				}
				st.outcome.Monitored = true
				ev.Action = storage.ActionMonitored
				st.event = &ev
			}
		}
	}

	site.proxy.ServeHTTP(sw, r.WithContext(contextWith(r, st)))
	if st.event != nil {
		st.event.Status = sw.status
		h.rec.Event(*st.event)
	}
}

// shouldInspect decides whether the WAF looks at a request.
func shouldInspect(s config.Site, haveEngine bool, r *http.Request) bool {
	if s.Mode == config.ModeOff || !haveEngine {
		return false
	}
	if len(s.SkipPaths) > 0 {
		// Clean the decoded path so "/healthz/../admin" can't hide behind a
		// skip path.
		p := path.Clean("/" + r.URL.Path)
		if s.SkipInspection(p) {
			return false
		}
	}
	return s.InspectStatic || !staticFastPath(r)
}

// requestLog builds the request log entry for a finished request.
func requestLog(r *http.Request, host string, st *reqState, sw *statusWriter, start time.Time) storage.RequestLog {
	uri := r.URL.RequestURI() // path and query, also for absolute-form requests
	status := sw.status
	if status == 0 && r.Header.Get("Upgrade") != "" {
		status = http.StatusSwitchingProtocols // hijacked WebSocket
	}
	action := storage.RequestAllowed
	switch {
	case st.outcome.Blocked:
		action = storage.RequestBlocked
	case st.outcome.Monitored:
		action = storage.RequestMonitored
	case st.outcome.Error:
		action = storage.RequestError
	}
	return storage.RequestLog{
		Time:      start,
		RequestID: st.id,
		Site:      st.outcome.Site,
		ClientIP:  st.clientIP,
		Method:    r.Method,
		Host:      host,
		URI:       clip(redactURI(uri), 2048),
		Status:    status,
		Bytes:     sw.bytes,
		Duration:  time.Since(start).Microseconds(),
		WAF:       st.outcome.WAF.Microseconds(),
		Action:    action,
		Inspected: st.outcome.Inspected,
		UserAgent: clip(r.UserAgent(), 256),
		Referer:   clip(redactURI(r.Referer()), 512),
	}
}

func buildEvent(r *http.Request, site *Site, st *reqState, v *waf.Verdict) storage.Event {
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	ids := make([]int, 0, len(v.Matches))
	seen := map[int]bool{}
	for _, m := range v.Matches {
		if !seen[m.RuleID] {
			seen[m.RuleID] = true
			ids = append(ids, m.RuleID)
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	headers := map[string]string{}
	for _, k := range []string{"User-Agent", "Referer", "Content-Type", "Content-Length", "Accept", "Accept-Language", "Origin"} {
		if val := r.Header.Get(k); val != "" {
			headers[k] = clip(val, 512)
		}
	}
	return storage.Event{
		Time:      time.Now(),
		RequestID: st.id,
		Site:      site.Config.Domain,
		ClientIP:  st.clientIP,
		Method:    r.Method,
		URI:       clip(redactURI(uri), 2048),
		UserAgent: clip(r.UserAgent(), 512),
		Category:  v.Category,
		Score:     v.Score,
		RuleIDs:   ids,
		Details: storage.EventDetails{
			Matches:     redactMatches(v.Matches),
			Headers:     headers,
			Host:        normalizeHost(r.Host),
			Scheme:      scheme,
			Paranoia:    site.Config.Paranoia,
			InterruptBy: v.RuleID,
		},
	}
}

func newReverseProxy(s *Site, transport http.RoundTripper, rec *recorder.Recorder, log *slog.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			st, _ := pr.In.Context().Value(ctxKey{}).(*reqState)
			up := s.upstreams[s.next.Add(1)%uint64(len(s.upstreams))]
			pr.SetURL(up)
			pr.Out.Host = pr.In.Host
			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			if st != nil && st.proto != "" {
				proto = st.proto
			}
			if st != nil {
				pr.Out.Header.Set("X-Forwarded-For", st.clientIP)
				pr.Out.Header.Set("X-Real-IP", st.clientIP)
				pr.Out.Header.Set("X-Request-Id", st.id)
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
		},
		ModifyResponse: func(resp *http.Response) error {
			applySecurityHeaders(resp, s.Config.Headers)
			if s.Config.CompressOn() && resp.Request != nil {
				compressResponse(resp, resp.Request.Header.Get("Accept-Encoding"))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			st, _ := r.Context().Value(ctxKey{}).(*reqState)
			id := ""
			if st != nil {
				st.outcome.Error = true
				id = st.id
			}
			if r.Context().Err() == nil {
				log.Warn("upstream error", "site", s.Config.Domain, "request_id", id, "err", err)
			}
			writePage(w, r, unavailablePage(id))
		},
	}
}

func applySecurityHeaders(resp *http.Response, preset string) {
	if preset == "off" {
		return
	}
	h := resp.Header
	setDefault := func(k, v string) {
		if h.Get(k) == "" {
			h.Set(k, v)
		}
	}
	setDefault("X-Content-Type-Options", "nosniff")
	setDefault("X-Frame-Options", "SAMEORIGIN")
	setDefault("Referrer-Policy", "strict-origin-when-cross-origin")
	if preset == "strict" {
		if resp.Request != nil && resp.Request.TLS != nil {
			setDefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		setDefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		setDefault("Cross-Origin-Opener-Policy", "same-origin")
		h.Del("X-Powered-By")
	}
}

// statusWriter records the response status. Unwrap lets
// http.ResponseController reach Flush and Hijack (WebSockets).
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func normalizeHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return strings.Trim(h, "[]")
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
