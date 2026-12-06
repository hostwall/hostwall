package dashboard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/proxy"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/tlsmgr"
	"github.com/hostwall/hostwall/internal/waf"
)

// ---------- overview ----------

func parseRange(s string) (time.Duration, time.Duration) {
	switch s {
	case "1h":
		return time.Hour, time.Minute
	case "7d":
		return 7 * 24 * time.Hour, time.Hour
	case "30d":
		return 30 * 24 * time.Hour, 6 * time.Hour
	default:
		return 24 * time.Hour, 15 * time.Minute
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, _ storage.User) {
	ctx := r.Context()
	period, bucket := parseRange(r.URL.Query().Get("range"))
	site := r.URL.Query().Get("site")
	since := time.Now().Add(-period)

	totals, err := s.o.DB.StatsTotals(ctx, site, since)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	series, err := s.o.DB.StatsSeries(ctx, site, since, bucket)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	// The same-length period just before this one, for "change vs previous".
	before, err := s.o.DB.StatsTotals(ctx, site, since.Add(-period))
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	previous := storage.Totals{
		Requests:  before.Requests - totals.Requests,
		Blocked:   before.Blocked - totals.Blocked,
		Monitored: before.Monitored - totals.Monitored,
		Errors:    before.Errors - totals.Errors,
	}
	cats, _ := s.o.DB.TopEvents(ctx, "category", site, since, 6)
	ips, _ := s.o.DB.TopEvents(ctx, "client_ip", site, since, 6)
	paths, _ := s.o.DB.TopEvents(ctx, "uri", site, since, 6)
	recent, _ := s.o.DB.Events(ctx, storage.EventFilter{Site: site, Limit: 8})
	s.fillEventCountries(recent)
	countries, _ := s.o.DB.TopEvents(ctx, "country", site, since, 300)
	ipCountries := map[string]string{}
	for _, c := range ips {
		if cc := s.country(c.Label); cc != "" {
			ipCountries[c.Label] = cc
		}
	}

	snap := s.o.Backend.Snapshot()
	health := "ok"
	var problems []string
	if snap.ReloadError != "" {
		health = "warning"
		problems = append(problems, "The last configuration change failed: "+snap.ReloadError)
	}
	monitorSites, blockSites := 0, 0
	for _, st := range snap.Sites {
		switch st.Mode {
		case config.ModeMonitor:
			monitorSites++
		case config.ModeBlock:
			blockSites++
		}
	}
	for _, st := range snap.Sites {
		for _, u := range snap.Upstreams[st.Domain] {
			if !u.Up {
				health = "warning"
				problems = append(problems, fmt.Sprintf("App address %s of %s is down: %s", u.Address, st.Domain, u.Error))
			}
		}
	}
	validCerts := 0
	if certs := s.o.Backend.Certs(); certs != nil {
		for _, c := range certs.All() {
			if c.State == "valid" {
				validCerts++
			}
			if c.State == "error" {
				health = "warning"
				problems = append(problems, fmt.Sprintf("HTTPS certificate for %s failed: %s", c.Domain, c.Error))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"totals":         totals,
		"series":         series,
		"bucket_minutes": int(bucket / time.Minute),
		"top_categories": nonNil(cats),
		"top_ips":        nonNil(ips),
		"top_paths":      nonNil(paths),
		"top_countries":  nonNil(countries),
		"ip_countries":   ipCountries,
		"geo":            s.geoOn(),
		"recent":         nonNil(recent),
		"sites":          len(snap.Sites),
		"monitor_sites":  monitorSites,
		"health":         health,
		"problems":       problems,
		"previous":       previous,
		"checklist":      s.checklist(ctx, snap, blockSites, validCerts),
	})
}

// checklist reports which getting-started steps a new install has done.
func (s *Server) checklist(ctx context.Context, snap Snapshot, blockSites, validCerts int) map[string]any {
	allTime, _ := s.o.DB.StatsTotals(ctx, "", time.Unix(0, 0))
	anyEvent, _ := s.o.DB.Events(ctx, storage.EventFilter{Limit: 1})
	httpsOn := snap.Config != nil && snap.Config.Server.HTTPS != "off" && snap.Config.Server.HTTPS != ""
	return map[string]any{
		"site_added":     len(snap.Sites) > 0,
		"traffic_seen":   allTime.Requests > 0,
		"https_listener": httpsOn,
		"https_active":   validCerts > 0,
		"attack_seen":    len(anyEvent) > 0,
		"block_mode":     blockSites > 0,
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// ---------- sites ----------

type siteView struct {
	config.Site
	Editable bool `json:"editable"` // all settings, and delete (dashboard sites)
	// Configurable: protection settings can be changed here. For config-file
	// sites they are stored as overrides; Locked lists what only the file sets.
	Configurable bool     `json:"configurable"`
	Locked       []string `json:"locked"`
	// FloodUntil is set while the site is in flood mode.
	FloodUntil *time.Time      `json:"flood_until,omitempty"`
	HTTPS      bool            `json:"https"`
	Certs      []tlsmgr.Status `json:"certs"`
	// UpstreamHealth is the health of each app address.
	UpstreamHealth []proxy.UpstreamStatus `json:"upstream_health"`
	// Certificate describes your own certificate, for tls: custom.
	Certificate *certInfo      `json:"certificate,omitempty"`
	Stats       storage.Totals `json:"stats_24h"`
	// Series is hourly traffic over the last 24 hours, for a sparkline.
	Series []storage.SeriesPoint `json:"series_24h"`
}

func (s *Server) handleSites(w http.ResponseWriter, r *http.Request, _ storage.User) {
	snap := s.o.Backend.Snapshot()
	stats, err := s.o.DB.StatsBySite(r.Context(), time.Now().Add(-24*time.Hour))
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	certs := s.o.Backend.Certs()
	out := make([]siteView, 0, len(snap.Sites))
	for _, st := range snap.Sites {
		v := siteView{Site: st, Editable: st.Source == config.SourceDashboard, Configurable: true, Locked: []string{},
			HTTPS: snap.TLSSites[st.Domain] && snap.Config.Server.HTTPS != "off", Stats: stats[st.Domain], Certs: []tlsmgr.Status{}}
		if !v.Editable {
			v.Locked = []string{"domain", "aliases", "upstream", "tls", "host_header", "tls_skip_verify", "timeout", "max_body", "load_balance", "health_check", "redirects", "cors", "request_headers", "response_headers"}
		}
		if until, ok := snap.Floods[st.Domain]; ok && until.After(time.Now()) {
			v.FloodUntil = &until
		}
		v.Site = scrubSite(v.Site)
		v.SkipPaths = nonNil(v.SkipPaths)
		v.RequestHeaders = nonNil(v.RequestHeaders)
		v.RateLimits = nonNil(v.RateLimits)
		v.Redirects = nonNil(v.Redirects)
		v.ResponseHeaders = nonNil(v.ResponseHeaders)
		v.Series, _ = s.o.DB.StatsSeries(r.Context(), st.Domain, time.Now().Add(-23*time.Hour), time.Hour)
		v.Series = nonNil(v.Series)
		v.Certificate = s.siteCertInfo(r.Context(), snap.Config, st)
		v.UpstreamHealth = nonNil(snap.Upstreams[st.Domain])
		if v.HTTPS && certs != nil {
			for _, h := range st.Hosts() {
				v.Certs = append(v.Certs, certs.Status(h))
			}
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": out, "config_path": snap.Config.Path, "apps": config.Apps,
		"https_listener": snap.Config.Server.HTTPS != "off"})
}

type siteInput struct {
	Domain   string   `json:"domain"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Mode     string   `json:"mode"`
	Paranoia int      `json:"paranoia"`
	// App is the application the site runs; nil keeps the current one.
	App     *string `json:"app"`
	Fail    string  `json:"fail"`
	TLS     string  `json:"tls"`
	Headers string  `json:"headers"`

	Compress       *bool                  `json:"compress"`
	SkipPaths      []string               `json:"skip_paths"`
	InspectStatic  bool                   `json:"inspect_static"`
	LogRequests    *bool                  `json:"log_requests"`
	RateLimit      int                    `json:"rate_limit"`
	RateLimits     []config.RateLimitRule `json:"rate_limits"`
	Challenge      string                 `json:"challenge"`
	FloodThreshold int                    `json:"flood_threshold"`
	Bots           config.SiteBots        `json:"bots"`
	// Password is the password gate; nil turns it off. A user without a
	// password keeps the one already saved.
	Password *passwordInput `json:"password"`
	// password is Password with the passwords hashed, set by the handler.
	password *config.SitePassword
	// Certificate is your own certificate, for tls: custom; nil keeps the
	// one already saved.
	Certificate *certInput `json:"certificate"`

	HostHeader      string              `json:"host_header"`
	TLSSkipVerify   bool                `json:"tls_skip_verify"`
	Timeout         int                 `json:"timeout"`
	MaxBody         string              `json:"max_body"`
	LoadBalance     string              `json:"load_balance"`
	HealthCheck     *config.HealthCheck `json:"health_check"`
	Redirects       []config.Redirect   `json:"redirects"`
	CORS            *config.CORS        `json:"cors"`
	RequestHeaders  []string            `json:"request_headers"`
	ResponseHeaders []string            `json:"response_headers"`
}

func (in siteInput) site() config.Site {
	var aliases []string
	for _, a := range in.Aliases {
		if strings.TrimSpace(a) != "" {
			aliases = append(aliases, a)
		}
	}
	var ups config.StringList
	for _, u := range in.Upstream {
		if strings.TrimSpace(u) != "" {
			ups = append(ups, u)
		}
	}
	skip := in.SkipPaths
	if skip == nil {
		skip = []string{}
	}
	return config.Site{Domain: in.Domain, Aliases: aliases, Upstream: ups, Mode: in.Mode, Paranoia: in.Paranoia,
		Fail: in.Fail, TLS: in.TLS, Headers: in.Headers, Compress: in.Compress, SkipPaths: skip,
		InspectStatic: in.InspectStatic, LogRequests: in.LogRequests, RateLimit: in.RateLimit, RateLimits: in.RateLimits, Challenge: in.Challenge, FloodThreshold: in.FloodThreshold, Bots: in.Bots, Password: in.password,
		HostHeader: in.HostHeader, TLSSkipVerify: in.TLSSkipVerify, Timeout: in.Timeout, MaxBody: in.MaxBody,
		LoadBalance: in.LoadBalance, HealthCheck: in.HealthCheck, Redirects: in.Redirects, CORS: in.CORS, RequestHeaders: in.RequestHeaders, ResponseHeaders: in.ResponseHeaders,
		App: in.appOr(""), Source: config.SourceDashboard}
}

func (in siteInput) appOr(current string) string {
	if in.App == nil {
		return current
	}
	return strings.ToLower(strings.TrimSpace(*in.App))
}

// saveSite validates a site against all others, stores it and reloads.
func (s *Server) saveSite(w http.ResponseWriter, r *http.Request, u storage.User, site config.Site, replacing string) {
	snap := s.o.Backend.Snapshot()
	all := []config.Site{}
	for _, st := range snap.Sites {
		if st.Domain != replacing {
			all = append(all, st)
		}
	}
	all = append(all, site)
	if err := config.ValidateSites(snap.Config, all); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	site = all[len(all)-1]
	ctx := r.Context()
	old, hadOld := s.findSite(replacing)
	if replacing != "" && replacing != site.Domain {
		writeError(w, http.StatusBadRequest, "the domain of a site can't be changed; add a new site instead")
		return
	}
	if err := s.o.DB.SaveSite(ctx, site); err != nil {
		s.internalError(w, "could not save site", err)
		return
	}
	if hadOld && replacing != "" {
		s.audit(r, u.Email, "site.update", site.Domain, siteChanges(old, site))
	} else {
		s.audit(r, u.Email, "site.create", site.Domain, fmt.Sprintf("mode %s, app %s", site.Mode, strings.Join(site.Upstream, ", ")))
	}
	s.reloadAndRespond(w, ctx, map[string]any{"site": scrubSite(site)})
}

func (s *Server) reloadAndRespond(w http.ResponseWriter, ctx context.Context, body map[string]any) {
	_ = s.o.DB.BumpConfigVersion(ctx)
	if err := s.o.Backend.Reload(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, "saved, but applying the change failed: "+err.Error())
		return
	}
	body["ok"] = true
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleSiteCreate(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in siteInput
	if !readJSON(w, r, &in) {
		return
	}
	var err error
	if in.password, err = resolvePassword(in.Password, nil); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	site := in.site()
	for _, st := range s.o.Backend.Snapshot().Sites {
		if strings.EqualFold(st.Domain, strings.TrimSpace(site.Domain)) {
			writeError(w, http.StatusConflict, "a site for this domain already exists")
			return
		}
	}
	site.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(site.Domain)), ".")
	if !s.applyCert(w, r, u, site, in.Certificate) {
		return
	}
	s.saveSite(w, r, u, site, "")
}

func (s *Server) findSite(domain string) (config.Site, bool) {
	for _, st := range s.o.Backend.Snapshot().Sites {
		if st.Domain == domain {
			return st, true
		}
	}
	return config.Site{}, false
}

func (s *Server) handleSiteUpdate(w http.ResponseWriter, r *http.Request, u storage.User) {
	domain := r.PathValue("domain")
	existing, ok := s.findSite(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}
	var in siteInput
	if !readJSON(w, r, &in) {
		return
	}
	if in.Domain == "" {
		in.Domain = domain
	}
	var err error
	if in.password, err = resolvePassword(in.Password, existing.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if existing.Source != config.SourceDashboard {
		if !s.applyCert(w, r, u, existing, in.Certificate) {
			return
		}
		s.saveOverride(w, r, u, domain, in)
		return
	}
	site := in.site()
	site.App = in.appOr(existing.App)
	if !s.applyCert(w, r, u, site, in.Certificate) {
		return
	}
	s.saveSite(w, r, u, site, domain)
}

// fileSite returns a config-file site as the file defines it, before any
// dashboard overrides.
func (s *Server) fileSite(domain string) (config.Site, bool) {
	snap := s.o.Backend.Snapshot()
	for _, st := range snap.Config.Sites {
		if st.Domain == domain {
			return st, true
		}
	}
	return config.Site{}, false
}

// saveOverride stores the protection settings of a config-file site as a
// dashboard override. The domain, aliases, upstream and TLS stay in the file.
func (s *Server) saveOverride(w http.ResponseWriter, r *http.Request, u storage.User, domain string, in siteInput) {
	base, ok := s.fileSite(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found in the config file")
		return
	}
	want := in.site()
	if cur, ok := s.findSite(domain); ok {
		want.App = in.appOr(cur.App)
	}
	snap := s.o.Backend.Snapshot()
	probe := want
	probe.Aliases, probe.Upstream, probe.TLS = base.Aliases, base.Upstream, base.TLS
	snap.Config.Normalize(&probe)
	if (len(want.Upstream) > 0 && strings.Join(want.Upstream, ",") != strings.Join(base.Upstream, ",")) ||
		(in.Aliases != nil && strings.Join(probe.Aliases, ",") != strings.Join(normList(want.Aliases), ",")) ||
		(want.TLS != "" && strings.ToLower(want.TLS) != base.TLS) {
		writeError(w, http.StatusConflict, "the domain, other names, app address and HTTPS of this site come from "+snap.Config.Path+"; change them there")
		return
	}
	o := config.DiffOverride(base, want)
	check := base
	o.Apply(&check)
	snap.Config.Normalize(&check)
	if err := config.ValidateSite(&check); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	old, hadOld := s.findSite(domain)
	if err := s.o.DB.SaveSiteOverride(r.Context(), domain, o); err != nil {
		s.internalError(w, "could not save site", err)
		return
	}
	if hadOld {
		s.audit(r, u.Email, "site.update", domain, siteChanges(old, check))
	}
	s.reloadAndRespond(w, r.Context(), map[string]any{"site": scrubSite(check)})
}

func normList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), "."); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) handleSiteReset(w http.ResponseWriter, r *http.Request, u storage.User) {
	domain := r.PathValue("domain")
	if _, ok := s.fileSite(domain); !ok {
		writeError(w, http.StatusNotFound, "no config-file site with this domain")
		return
	}
	if err := s.o.DB.DeleteSiteOverride(r.Context(), domain); err != nil {
		s.internalError(w, "could not reset site", err)
		return
	}
	s.audit(r, u.Email, "site.reset", domain, "back to the config file")
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

func (s *Server) handleSiteDelete(w http.ResponseWriter, r *http.Request, u storage.User) {
	domain := r.PathValue("domain")
	existing, ok := s.findSite(domain)
	if !ok {
		writeError(w, http.StatusNotFound, "site not found")
		return
	}
	if existing.Source != config.SourceDashboard {
		writeError(w, http.StatusConflict, "this site is defined in the config file; remove it there")
		return
	}
	if err := s.o.DB.DeleteSite(r.Context(), domain); err != nil {
		s.internalError(w, "could not delete site", err)
		return
	}
	if err := s.o.DB.DeleteSiteCert(r.Context(), domain); err != nil {
		s.o.Log.Warn("could not delete the site's certificate", "site", domain, "err", err)
	}
	s.audit(r, u.Email, "site.delete", domain, "")
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

func (s *Server) handleSiteCheck(w http.ResponseWriter, r *http.Request, _ storage.User) {
	var in struct {
		Domain   string `json:"domain"`
		Upstream string `json:"upstream"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	out := map[string]any{}
	if d := strings.TrimSpace(strings.ToLower(in.Domain)); d != "" {
		out["dns"] = checkDNS(ctx, d)
	}
	if in.Upstream != "" {
		out["upstream"] = checkUpstream(ctx, in.Upstream, strings.TrimSpace(strings.ToLower(in.Domain)))
	}
	writeJSON(w, http.StatusOK, out)
}

type check struct {
	OK        bool     `json:"ok"`
	Warning   bool     `json:"warning"`
	Message   string   `json:"message"`
	Addresses []string `json:"addresses,omitempty"`
	// App and AppName are the application recognised at the address.
	App     string `json:"app,omitempty"`
	AppName string `json:"app_name,omitempty"`
}

func checkDNS(ctx context.Context, domain string) check {
	if !config.ValidHost(domain) {
		return check{Message: "That isn't a valid domain name."}
	}
	if net.ParseIP(domain) != nil {
		return check{OK: true, Message: "Using an IP address: no DNS needed (HTTPS certificates need a domain name)."}
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, domain)
	if err != nil || len(addrs) == 0 {
		return check{Warning: true, Message: "This domain doesn't resolve yet. Point an A/AAAA record at this server; HTTPS starts working once it does."}
	}
	local := map[string]bool{}
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			if ipn, ok := a.(*net.IPNet); ok {
				local[ipn.IP.String()] = true
			}
		}
	}
	for _, a := range addrs {
		if local[a] {
			return check{OK: true, Addresses: addrs, Message: "The domain points to this server."}
		}
	}
	return check{OK: true, Warning: true, Addresses: addrs,
		Message: "The domain points to " + strings.Join(addrs, ", ") + ". That's fine if this server is behind NAT, a load balancer or a CDN; otherwise update the DNS record."}
}

// checkUpstream asks the app for its home page, as a visitor to domain
// would, and tries to recognise the app.
func checkUpstream(ctx context.Context, raw, domain string) check {
	u, err := config.ParseUpstream(strings.TrimSpace(raw))
	if err != nil {
		return check{Message: err.Error()}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "hostwall-check")
	if config.ValidHost(domain) {
		req.Host = domain
	}
	resp, err := client.Do(req)
	if err != nil {
		return check{Message: "Can't reach " + u.Host + ": " + shortErr(err) + ". Check that the app is running and the address is right."}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	resp.Body.Close()
	c := check{OK: true, Message: fmt.Sprintf("Your app answered (HTTP %d).", resp.StatusCode)}
	if app, ok := config.AppByID(detectApp(resp.Header, body)); ok {
		c.App, c.AppName = app.ID, app.Name
		c.Message = fmt.Sprintf("Your app answered (HTTP %d). It looks like %s.", resp.StatusCode, app.Name)
	}
	return c
}

func shortErr(err error) string {
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return strings.TrimRight(msg, ".")
}

// ---------- events ----------

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, _ storage.User) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	f := storage.EventFilter{Site: q.Get("site"), Action: q.Get("action"), ClientIP: q.Get("ip"), Country: q.Get("country"),
		Search: strings.TrimSpace(q.Get("q")), BeforeID: before, Limit: limit}
	if rng := q.Get("range"); rng != "" {
		period, _ := parseRange(rng)
		f.Since = time.Now().Add(-period)
	}
	var events []storage.Event
	var next int64
	var err error
	if cat := strings.TrimSpace(q.Get("category")); cat != "" {
		events, next, err = s.eventsInCategory(r.Context(), f, cat)
	} else {
		events, err = s.o.DB.Events(r.Context(), f)
		if len(events) == limit {
			next = events[len(events)-1].ID
		}
	}
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	s.fillEventCountries(events)
	writeJSON(w, http.StatusOK, map[string]any{"events": nonNil(events), "next_before": next})
}

// eventsInCategory returns events whose category is exactly cat. Storage has
// no category filter, so it narrows with a text search for the category and
// filters the batches here; the user's own search is applied to the results.
func (s *Server) eventsInCategory(ctx context.Context, f storage.EventFilter, cat string) ([]storage.Event, int64, error) {
	limit, search := f.Limit, strings.ToLower(f.Search)
	f.Search, f.Limit = cat, 200
	var out []storage.Event
	for range 25 {
		batch, err := s.o.DB.Events(ctx, f)
		if err != nil {
			return nil, 0, err
		}
		for _, e := range batch {
			if !strings.EqualFold(e.Category, cat) || (search != "" && !eventMatches(e, search)) {
				continue
			}
			out = append(out, e)
			if len(out) == limit {
				return out, e.ID, nil
			}
		}
		if len(batch) < f.Limit {
			return out, 0, nil
		}
		f.BeforeID = batch[len(batch)-1].ID
	}
	// Scanned enough rows for one request; the client can ask for more.
	return out, f.BeforeID, nil
}

// eventMatches mirrors storage's text search; q is lowercase.
func eventMatches(e storage.Event, q string) bool {
	return strings.Contains(strings.ToLower(e.URI), q) || strings.Contains(strings.ToLower(e.UserAgent), q) ||
		strings.Contains(strings.ToLower(e.Category), q) || strings.ToLower(e.ClientIP) == q
}

func (s *Server) loadEvent(w http.ResponseWriter, r *http.Request) (storage.Event, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid event id")
		return storage.Event{}, false
	}
	e, err := s.o.DB.Event(r.Context(), id)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "event not found (it may have been pruned)")
		return e, false
	}
	if err != nil {
		s.internalError(w, "database error", err)
		return e, false
	}
	return e, true
}

func (s *Server) handleEvent(w http.ResponseWriter, r *http.Request, _ storage.User) {
	e, ok := s.loadEvent(w, r)
	if !ok {
		return
	}
	scopes := map[string]any{}
	for _, sc := range []waf.ExceptionScope{waf.ScopeParam, waf.ScopeRulePath, waf.ScopeRuleSite} {
		if ex, err := waf.ExceptionsFor(e, sc); err == nil {
			scopes[string(sc)] = ex
		}
	}
	if e.Country == "" {
		e.Country = s.country(e.ClientIP)
	}
	existing, _ := s.o.DB.Exceptions(r.Context(), e.Site)
	var related []storage.Exception
	for _, x := range existing {
		if x.EventID == e.ID {
			related = append(related, x)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"event":       e,
		"explanation": waf.Explain(e),
		"curl":        curlFor(e),
		"scopes":      scopes,
		"exceptions":  nonNil(related),
	})
}

func (s *Server) handleAllow(w http.ResponseWriter, r *http.Request, u storage.User) {
	e, ok := s.loadEvent(w, r)
	if !ok {
		return
	}
	var in struct {
		Scope string `json:"scope"`
		Note  string `json:"note"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if _, ok := s.findSite(e.Site); !ok {
		writeError(w, http.StatusConflict, "the site for this event no longer exists")
		return
	}
	exceptions, err := waf.ExceptionsFor(e, waf.ExceptionScope(in.Scope))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var created []storage.Exception
	for _, x := range exceptions {
		x.Note = clip(in.Note, 200)
		x.CreatedBy = u.Email
		x.CreatedAt = time.Now()
		id, err := s.o.DB.AddException(r.Context(), x)
		if err != nil {
			s.internalError(w, "could not save exception", err)
			return
		}
		x.ID = id
		created = append(created, x)
		s.audit(r, u.Email, "exception.create", e.Site, exceptionText(x))
	}
	s.reloadAndRespond(w, r.Context(), map[string]any{"created": created})
}

func (s *Server) handleExceptions(w http.ResponseWriter, r *http.Request, _ storage.User) {
	list, err := s.o.DB.Exceptions(r.Context(), r.URL.Query().Get("site"))
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exceptions": nonNil(list)})
}

func (s *Server) handleExceptionDelete(w http.ResponseWriter, r *http.Request, u storage.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var gone storage.Exception
	if all, err := s.o.DB.Exceptions(r.Context(), ""); err == nil {
		for _, x := range all {
			if x.ID == id {
				gone = x
			}
		}
	}
	if err := s.o.DB.DeleteException(r.Context(), id); errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "exception not found")
		return
	} else if err != nil {
		s.internalError(w, "could not delete exception", err)
		return
	}
	s.audit(r, u.Email, "exception.delete", gone.Site, exceptionText(gone))
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

// ---------- system ----------

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request, _ storage.User) {
	snap := s.o.Backend.Snapshot()
	c := snap.Config
	var dbSize int64
	if fi, err := os.Stat(s.o.DB.Path); err == nil {
		dbSize = fi.Size()
	}
	var certs []tlsmgr.Status
	if m := s.o.Backend.Certs(); m != nil {
		certs = m.All()
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       s.o.Version,
		"go":            runtime.Version(),
		"os":            runtime.GOOS + "/" + runtime.GOARCH,
		"started_at":    snap.StartedAt,
		"last_reload":   snap.LastReload,
		"reload_error":  snap.ReloadError,
		"under_attack":  attackState(snap, time.Now()),
		"waf_build_ms":  snap.WAFBuild.Milliseconds(),
		"config_path":   c.Path,
		"data_dir":      c.Server.DataDir,
		"database_size": dbSize,
		"memory_mb":     float64(mem.Sys) / (1 << 20),
		"listeners": map[string]string{
			"http": c.Server.HTTP, "https": c.Server.HTTPS, "dashboard": c.Server.Dashboard, "metrics": c.Server.Metrics,
		},
		"defaults":        c.Defaults,
		"trusted_proxies": nonNil(c.Server.TrustedProxies),
		"certs":           nonNil(certs),
	})
}

// ---------- helpers ----------

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func curlFor(e storage.Event) string {
	scheme := e.Details.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host := e.Details.Host
	if host == "" {
		host = e.Site
	}
	var b strings.Builder
	b.WriteString("curl")
	if e.Method != http.MethodGet {
		b.WriteString(" -X " + shellQuote(e.Method))
	}
	b.WriteString(" " + shellQuote(scheme+"://"+host+e.URI))
	for _, k := range []string{"User-Agent", "Content-Type", "Referer"} {
		if v := e.Details.Headers[k]; v != "" {
			b.WriteString(" -H " + shellQuote(k+": "+v))
		}
	}
	return b.String()
}
