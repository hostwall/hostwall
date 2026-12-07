// Package proxy is hostwall's data plane: it routes requests to sites,
// runs them through the WAF and forwards allowed requests to upstreams.
package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hostwall/hostwall/internal/bots"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/recorder"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/waf"
)

// Site is a configured site ready to serve.
type Site struct {
	Config     config.Site
	TLS        bool // served over HTTPS, with an automatic certificate or your own
	upstreams  []*url.URL
	health     []*upstream // per upstream; nil without a Health tracker
	redirects  *redirects
	errorPages map[string]string // kind -> HTML
	next       atomic.Uint64
	proxy      *httputil.ReverseProxy

	maxBody     int64
	reqHeaders  []config.HeaderRule
	respHeaders []config.HeaderRule
	limiter     *rateLimiter
	pathLimits  []pathLimit
	flood       *flood        // nil when flood protection is off
	gate        *passwordGate // nil without a password
}

// Table is an immutable routing table. Reloads build a new Table and swap
// it in atomically, so in-flight requests finish on the old one.
type Table struct {
	bots        *bots.Verifier
	challenge   *Challenger
	attackUntil time.Time
	onFlood     func(site string, threshold int)
	hosts       map[string]*Site
	sites       []*Site
	engine      *waf.Engine
	trusted     []netip.Prefix
	httpsPort   string // "" if HTTPS is off; "443" or a custom port
	access      atomic.Pointer[accessList]
	look        Lookups
	banner      *Banner
	pages       map[string]storage.BlockPage // custom block pages; "" applies to all sites
	customHosts map[string]bool              // hostnames your own certificates cover
	wildcards   bool                         // wildcard hostnames can get automatic certificates
}

// TableOptions configure NewTable.
type TableOptions struct {
	Engine         *waf.Engine
	TrustedProxies []netip.Prefix
	HTTPSAddr      string // server.https, e.g. ":443" or "off"
	Transport      http.RoundTripper
	Recorder       *recorder.Recorder
	Log            *slog.Logger
	// AccessRules are the IP block and allow rules from the Access page.
	AccessRules []storage.AccessRule
	// BlockPages hold custom block page text: site domain (or "" for all
	// sites) -> page.
	BlockPages map[string]storage.BlockPage
	// Lookups find the country, network and hostname of an address for
	// access rules. Nil ones turn off the rules that need them.
	Lookups
	// Challenger runs visitor checks; nil turns them off.
	Challenger *Challenger
	// UnderAttackUntil turns on "under attack" mode, which checks every
	// visitor of every site, until that time. Zero is off.
	UnderAttackUntil time.Time
	// OnFlood is called (in its own goroutine) when a site goes over its
	// flood threshold and starts checking every visitor.
	OnFlood func(site string, threshold int)
	// Bots verifies search engine crawlers; nil skips verification.
	Bots *bots.Verifier
	// Banner bans addresses that misbehave; nil turns automatic bans off.
	Banner *Banner
	// Health tracks which app addresses answer; nil sends traffic to every
	// address regardless.
	Health *Health
	// ErrorPages are custom error pages: site domain -> page kind -> HTML,
	// already merged from the config file and the dashboard.
	ErrorPages map[string]map[string]string
	// CustomCertHosts are the hostnames (lower case) that your own
	// certificates cover, for sites with tls: custom.
	CustomCertHosts map[string]bool
	// Wildcards: the DNS challenge is set up, so wildcard hostnames such as
	// "*.example.com" can get automatic certificates.
	Wildcards bool
}

// NewTable builds a routing table from validated sites.
func NewTable(sites []config.Site, o TableOptions) (*Table, error) {
	t := &Table{hosts: map[string]*Site{}, engine: o.Engine, trusted: o.TrustedProxies,
		look: o.Lookups, pages: o.BlockPages, challenge: o.Challenger,
		attackUntil: o.UnderAttackUntil, onFlood: o.OnFlood, bots: o.Bots, banner: o.Banner,
		customHosts: o.CustomCertHosts, wildcards: o.Wildcards}
	t.access.Store(compileAccess(o.AccessRules, time.Now(), o.Lookups))
	if o.HTTPSAddr != "off" {
		if _, port, err := net.SplitHostPort(o.HTTPSAddr); err == nil {
			t.httpsPort = port
		}
	}
	for _, sc := range sites {
		s := &Site{Config: sc, TLS: t.httpsPort != "" &&
			(sc.TLS == config.TLSAuto && t.acme(sc.Domain) || sc.TLS == config.TLSCustom)}
		for _, u := range sc.Upstream {
			pu, err := config.ParseUpstream(u)
			if err != nil {
				return nil, err
			}
			s.upstreams = append(s.upstreams, pu)
		}
		s.maxBody = sc.MaxBodyBytes()
		var err error
		if s.reqHeaders, err = config.ParseHeaderRules(sc.RequestHeaders); err != nil {
			return nil, err
		}
		if s.respHeaders, err = config.ParseHeaderRules(sc.ResponseHeaders); err != nil {
			return nil, err
		}
		s.limiter = limiterFor(sc)
		s.pathLimits = pathLimitsFor(sc)
		if sc.FloodThreshold > 0 {
			s.flood = floodFor(sc.Domain)
		}
		s.gate = newPasswordGate(sc.Password)
		s.redirects = compileRedirects(sc.Redirects)
		s.errorPages = o.ErrorPages[sc.Domain]
		transport := transportFor(o.Transport, sc)
		if o.Health != nil {
			s.health = o.Health.track(sc, s.upstreams, transport)
			transport = &failover{site: s, health: o.Health, next: transport}
		}
		s.proxy = newReverseProxy(s, transport, o.Recorder, o.Log)
		t.sites = append(t.sites, s)
		for _, h := range sc.Hosts() {
			t.hosts[h] = s
		}
	}
	if o.Health != nil {
		keep := make(map[string]bool, len(sites))
		for _, sc := range sites {
			keep[sc.Domain] = true
		}
		o.Health.retain(keep)
	}
	return t, nil
}

// blockPage returns the block page text for a site: its own text where
// set, then the all-sites text, then the defaults.
func (t *Table) blockPage(site string) storage.BlockPage {
	p := t.pages[site]
	all := t.pages[""]
	if p.Title == "" {
		p.Title = all.Title
	}
	if p.Message == "" {
		p.Message = all.Message
	}
	if p.Contact == "" {
		p.Contact = all.Contact
	}
	return p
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

// TLSDomains returns the hostnames that need automatic certificates.
func (t *Table) TLSDomains() []string {
	var out []string
	for _, s := range t.sites {
		if s.TLS && s.Config.TLS == config.TLSAuto {
			for _, h := range s.Config.Hosts() {
				if t.acme(h) {
					out = append(out, h)
				}
			}
		}
	}
	return out
}

// certFor reports whether a request for host (matched exactly or by a
// wildcard) has a certificate to serve over HTTPS.
func (t *Table) certFor(site *Site, host string) bool {
	if t.hosts[host] != nil {
		return t.hasCert(site, host)
	}
	if _, rest, ok := strings.Cut(host, "."); ok {
		return t.hasCert(site, "*."+rest)
	}
	return false
}

// hasCert reports whether HTTPS for host has a certificate to serve.
func (t *Table) hasCert(site *Site, host string) bool {
	if site.Config.TLS == config.TLSCustom {
		return t.customHosts[host]
	}
	return t.acme(host)
}

// acme reports whether host can get an automatic certificate: a public
// name, or a wildcard of one when the DNS challenge is set up.
func (t *Table) acme(host string) bool {
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		return t.wildcards && CanUseACME(rest)
	}
	return CanUseACME(host)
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

// SetAccessRules replaces the table's access rules without rebuilding the
// rest of it, e.g. after an automatic ban.
func (t *Table) SetAccessRules(rules []storage.AccessRule) {
	t.access.Store(compileAccess(rules, time.Now(), t.look))
}

// Table returns the current routing table.
func (h *Handler) Table() *Table { return h.table.Load() }

type ctxKey struct{}

// reqState travels with the request so the reverse proxy callbacks can
// update the outcome and event.
type reqState struct {
	id       string
	clientIP string
	proto    string // scheme the client used
	upstream int    // the app address used, plus one; 0 before it is chosen
	cors     bool   // the site's CORS policy covers the request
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

	sw := &statusWriter{ResponseWriter: w, pages: site.errorPages}
	st := &reqState{id: newRequestID(), clientIP: ClientIP(r, t.trusted), proto: forwardedProto(r, t.trusted)}
	st.outcome.Site = site.Config.Domain
	if h.rec != nil && site.Config.LogRequestsOn() {
		defer func() { h.rec.LogRequest(requestLog(r, host, st, sw, start)) }()
	}

	// Only redirect hostnames that have a certificate.
	if r.TLS == nil && site.TLS && t.certFor(site, host) {
		target := "https://" + host
		if t.httpsPort != "443" {
			target += ":" + t.httpsPort
		}
		http.Redirect(sw, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
		return
	}

	r.Header.Del(waf.SiteHeader)
	st.cors = corsHeaders(site.Config.CORS, sw, r)

	defer func() { h.rec.Request(st.outcome) }()

	if site.maxBody > 0 {
		if r.ContentLength > site.maxBody {
			writePage(sw, r, tooLargePage(st.id))
			return
		}
		r.Body = http.MaxBytesReader(sw, r.Body, site.maxBody)
	}
	limitBodyRate(sw, r)

	now := time.Now()
	if site.flood != nil && site.Config.Mode != config.ModeOff && site.flood.hit(now, site.Config.FloodThreshold) {
		h.log.Warn("flood detected: checking every visitor", "site", site.Config.Domain, "threshold", site.Config.FloodThreshold)
		if t.onFlood != nil {
			go t.onFlood(site.Config.Domain, site.Config.FloodThreshold)
		}
	}

	// Access rules come first: an allowed address skips inspection, a
	// blocked one is refused (or only recorded in monitor mode).
	inspect := shouldInspect(site.Config, t.engine != nil, r)
	rule := t.access.Load().match(site.Config.Domain, accessQuery{ctx: r.Context(), ip: st.clientIP, ua: r.UserAgent(), path: r.URL.Path}, time.Now())
	if rule != nil && site.Config.Mode == config.ModeOff {
		rule = nil
	}
	// Well-known bots: verified search engines skip the site-wide rate
	// limit and visitor checks; fake ones, and AI or SEO crawlers the site
	// refuses, get the block page.
	var bot botVerdict
	if site.Config.Mode != config.ModeOff && (rule == nil || !rule.allow) {
		bot = t.checkBot(r, site, st.clientIP)
		if bot.refuse != "" {
			ev := botEvent(r, site, st, bot)
			if site.Config.Mode == config.ModeBlock {
				st.outcome.Blocked = true
				if firstBotEvent(site.Config.Domain, bot.bot.Name, st.clientIP, now) {
					ev.Action = storage.ActionBlocked
					ev.Status = http.StatusForbidden
					h.rec.Event(ev)
				}
				writePage(sw, r, blockedPage(http.StatusForbidden, st.id, t.blockPage(site.Config.Domain)))
				return
			}
			st.outcome.Monitored = true
			if firstBotEvent(site.Config.Domain, bot.bot.Name, st.clientIP, now) {
				ev.Action = storage.ActionMonitored
				st.event = &ev
			}
		}
	}
	// The rate limit applies to everyone but always-allowed addresses.
	if (site.limiter != nil || len(site.pathLimits) > 0) && site.Config.Mode != config.ModeOff && (rule == nil || !rule.allow) {
		now := time.Now()
		if hit := site.checkRate(r, st.clientIP, now, !bot.verified); hit != nil {
			first := hit.first // one event per address per window
			if site.Config.Mode == config.ModeBlock {
				st.outcome.Blocked = true
				if first {
					ev := rateEvent(r, site, st, hit)
					ev.Action = storage.ActionBlocked
					ev.Status = http.StatusTooManyRequests
					h.rec.Event(ev)
				}
				sw.Header().Set("Retry-After", strconv.Itoa(hit.l.retryAfter(now)))
				writePage(sw, r, rateLimitedPage(st.id, t.blockPage(site.Config.Domain)))
				return
			}
			if first && (rule == nil || rule.challenge) {
				st.outcome.Monitored = true
				ev := rateEvent(r, site, st, hit)
				ev.Action = storage.ActionMonitored
				st.event = &ev
			}
		}
	}
	if rule != nil && !rule.challenge {
		inspect = false
		if !rule.allow {
			ev := accessEvent(r, site, st, rule)
			if site.Config.Mode == config.ModeBlock {
				st.outcome.Blocked = true
				ev.Action = storage.ActionBlocked
				ev.Status = http.StatusForbidden
				h.rec.Event(ev)
				writePage(sw, r, blockedPage(http.StatusForbidden, st.id, t.blockPage(site.Config.Domain)))
				return
			}
			st.outcome.Monitored = true
			ev.Action = storage.ActionMonitored
			st.event = &ev
		}
	}

	// CORS preflights are answered here: browsers send them without
	// cookies or passwords, so the checks below would refuse them.
	if st.cors && isPreflight(r) {
		answerPreflight(site.Config.CORS, sw, r)
		return
	}
	// Password gate: covered paths need a user name and password.
	if site.gate != nil && site.Config.Mode != config.ModeOff {
		switch site.gate.check(r, st.clientIP, now) {
		case gateAsk:
			st.outcome.Blocked = true
			askPassword(sw, r, site.Config.Domain, st.id)
			return
		case gateLocked:
			st.outcome.Blocked = true
			if firstBotEvent(site.Config.Domain, "password", st.clientIP, now) {
				ev := passwordEvent(r, site, st)
				ev.Action = storage.ActionBlocked
				ev.Status = http.StatusTooManyRequests
				h.rec.Event(ev)
			}
			sw.Header().Set("Retry-After", "900")
			writePage(sw, r, passwordLockedPage(st.id))
			return
		}
		if site.Config.Password.Covers(cleanRulePath("/" + r.URL.Path)) {
			r.Header.Del("Authorization") // the password is for HostWall, not the app
		}
	}
	// Visitor checks: the answer to a check, then the check page for
	// visitors without a pass.
	if t.challenge != nil && r.URL.Path == ChallengePath && r.Method == http.MethodPost && site.Config.Mode != config.ModeOff {
		st.outcome.Challenged = true
		t.challenge.Answer(sw, r, site.Config.Domain, st.clientIP, st.id, st.proto == "https")
		return
	}
	if t.challenge != nil && site.Config.Mode != config.ModeOff && (rule == nil || !rule.allow) &&
		(site.Config.Challenge == config.ChallengeAll || rule != nil && rule.challenge || t.underAttack(now) ||
			site.flood != nil && site.flood.active(now)) && !bot.verified && !skipped(site.Config, r) {
		if !t.challenge.Cleared(r, site.Config.Domain, st.clientIP, now) {
			st.outcome.Challenged = true
			t.challenge.Serve(sw, r, site.Config.Domain, st.clientIP, returnPath(r), "", st.id)
			if st.event != nil { // recorded in monitor mode before the check
				st.event.Status = http.StatusForbidden
				h.rec.Event(*st.event)
			}
			return
		}
		stripClearCookie(r)
	}
	if to, code := site.redirects.target(host, r); to != "" {
		http.Redirect(sw, r, to, code)
		return
	}
	if inspect {
		v, done, err := t.engine.Inspect(r, site.Config.Domain, st.clientIP)
		defer done()
		if errors.Is(err, waf.ErrBusy) {
			// Never pass a body on unchecked because the firewall is busy,
			// even on fail-open sites: a flood would switch it off.
			st.outcome.Error = true
			h.logBusy(site.Config.Domain)
			sw.Header().Set("Retry-After", "5")
			writePage(sw, r, busyPage(st.id))
			return
		}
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
					if !bot.verified {
						t.banner.Attack(st.clientIP, now)
					}
					writePage(sw, r, blockedPage(v.Status, st.id, t.blockPage(site.Config.Domain)))
					return
				}
				st.outcome.Monitored = true
				ev.Action = storage.ActionMonitored
				st.event = &ev
			}
		}
	}

	site.proxy.ServeHTTP(sw, r.WithContext(contextWith(r, st)))
	// Scanners probing for files get many "not found" answers. Verified
	// crawlers and always-allowed addresses aren't counted.
	if (sw.status == http.StatusNotFound || sw.status == http.StatusGone) && site.Config.Mode == config.ModeBlock &&
		!bot.verified && (rule == nil || !rule.allow) {
		t.banner.NotFound(st.clientIP, now)
	}
	if st.event != nil {
		st.event.Status = sw.status
		h.rec.Event(*st.event)
	}
}

// skipped reports whether the request is under one of the site's skip
// paths, which also skip visitor checks.
func skipped(s config.Site, r *http.Request) bool {
	return len(s.SkipPaths) > 0 && s.SkipInspection(path.Clean("/"+r.URL.Path))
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
	case st.outcome.Challenged:
		action = storage.RequestChallenged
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
			ip := ""
			if st != nil {
				ip = st.clientIP
			}
			idx := s.pickUpstream(ip)
			if st != nil {
				st.upstream = idx + 1
			}
			up := s.upstreams[idx]
			pr.SetURL(up)
			switch s.Config.HostHeader {
			case "":
				pr.Out.Host = pr.In.Host
			case "upstream":
				pr.Out.Host = up.Host
			default:
				pr.Out.Host = s.Config.HostHeader
			}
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
				scrubIPHeaders(pr.Out.Header, st.clientIP)
				pr.Out.Header.Set("X-Request-Id", st.id)
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			applyHeaderRules(pr.Out.Header, s.reqHeaders)
		},
		ModifyResponse: func(resp *http.Response) error {
			if st, _ := resp.Request.Context().Value(ctxKey{}).(*reqState); st != nil && st.cors {
				stripCORS(resp.Header)
			}
			applySecurityHeaders(resp, s.Config.Headers)
			applyHeaderRules(resp.Header, s.respHeaders)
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
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writePage(w, r, tooLargePage(id))
				return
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
	pages  map[string]string // the site's custom error pages: kind -> HTML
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
