// Package server wires hostwall together: configuration, storage, the WAF,
// the proxy listeners, automatic HTTPS, the dashboard and live reload.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/alerts"
	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/bots"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/dashboard"
	"github.com/hostwall/hostwall/internal/feeds"
	"github.com/hostwall/hostwall/internal/geoip"
	"github.com/hostwall/hostwall/internal/proxy"
	"github.com/hostwall/hostwall/internal/recorder"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/tlsmgr"
	"github.com/hostwall/hostwall/internal/update"
	"github.com/hostwall/hostwall/internal/waf"
)

// Options configure Run.
type Options struct {
	ConfigPath string
	DataDir    string // overrides server.data_dir when set
	Version    string
	Log        *slog.Logger
}

// Server is a running hostwall instance.
type Server struct {
	opts      Options
	log       *slog.Logger
	db        *storage.DB
	rec       *recorder.Recorder
	geo       *geoip.Manager
	asn       *geoip.Manager
	feeds     *feeds.Manager
	dnsbl     *feeds.DNSBL
	banner    *proxy.Banner
	health    *proxy.Health
	alerts    *alerts.Manager
	certs     *tlsmgr.Manager
	handler   *proxy.Handler
	transport *http.Transport
	startedAt time.Time

	reloadMu sync.Mutex // serialises reloads

	mu             sync.RWMutex // guards the fields below
	cfg            *config.Config
	sites          []config.Site
	tlsSites       map[string]bool
	lastReload     time.Time
	reloadError    string
	wafBuild       time.Duration
	cfgModTime     time.Time
	cfgVersion     int64
	requestLog     bool
	requestLogDays int
	attackUntil    time.Time // "under attack" mode ends; zero is off
	bots           *bots.Verifier
}

// LoadConfig loads the config file and applies a data-dir override.
func LoadConfig(path, dataDir string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if dataDir != "" {
		cfg.Server.DataDir = dataDir
	}
	return cfg, nil
}

// Run starts hostwall and blocks until ctx is cancelled or a listener fails.
func Run(ctx context.Context, o Options) error {
	log := o.Log
	cfg, err := LoadConfig(o.ConfigPath, o.DataDir)
	if err != nil {
		return err
	}
	db, err := storage.Open(cfg.Server.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()

	s := &Server{opts: o, log: log, db: db, cfg: cfg, startedAt: time.Now(), transport: proxy.NewTransport()}
	s.cfgModTime = modTime(cfg.Path)
	s.cfgVersion, _ = db.ConfigVersion(ctx)
	s.geo = geoip.New(cfg.Server.GeoIP, cfg.Server.DataDir, log)
	s.geo.Start(ctx)
	s.asn = geoip.NewASN(cfg.Server.ASN, cfg.Server.DataDir, log)
	s.asn.Start(ctx)
	s.feeds = feeds.New(cfg.Server.DataDir, log)
	s.feeds.Start(ctx)
	s.dnsbl = feeds.NewDNSBL()
	s.rec = recorder.New(db, log)
	if cfg.Server.GeoIP != geoip.ModeOff {
		s.rec.Country = s.geo.Country
	}
	recCtx, stopRec := context.WithCancel(context.Background())
	recDone := make(chan struct{})
	go func() { s.rec.Run(recCtx); close(recDone) }()
	defer func() { stopRec(); <-recDone }()

	s.health = proxy.NewHealth(log)

	if cfg.Server.HTTPS != "off" {
		s.certs = tlsmgr.New(cfg.Server.DataDir, cfg.TLS, log)
	}
	s.startAlerts(ctx)
	go s.health.Run(ctx)

	if cfg.Path != "" {
		log.Info("loaded config", "path", cfg.Path)
	} else {
		log.Info("no config file found, using defaults", "looked_for", o.ConfigPath)
	}
	log.Info("data directory", "path", cfg.Server.DataDir)

	table, err := s.build(ctx, cfg)
	if err != nil {
		return err
	}
	s.handler = proxy.NewHandler(table, s.rec, log)
	s.manageCerts(ctx, table)

	if err := s.ensureAdmin(ctx); err != nil {
		return err
	}

	servers, err := s.listen(cfg)
	if err != nil {
		return err
	}

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func(srv *listener) {
			if err := srv.serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s listener: %w", srv.name, err)
			}
		}(srv)
	}
	go s.watch(ctx)
	// Lets `hostwall upgrade` confirm the new version came up.
	_ = db.SetSetting(ctx, storage.KeyRunning, o.Version+" "+time.Now().UTC().Format(time.RFC3339))

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case runErr = <-errc:
		log.Error("stopping", "err", runErr)
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.shutdown(shutCtx)
	}
	return runErr
}

// build compiles the WAF and routing table for cfg plus dashboard sites.
func (s *Server) build(ctx context.Context, cfg *config.Config) (*proxy.Table, error) {
	sites, warnings, err := s.db.AllSites(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		s.log.Warn(w)
	}
	exceptions, err := s.db.Exceptions(ctx, "")
	if err != nil {
		return nil, err
	}
	rules := make([]waf.SiteRules, 0, len(sites))
	for _, st := range sites {
		rules = append(rules, waf.SiteRules{Domain: st.Domain, Paranoia: st.Paranoia, App: st.App})
	}
	engine, err := waf.New(rules, exceptions, int64(cfg.Server.BodyInspect))
	if err != nil {
		return nil, err
	}
	access, err := s.db.EffectiveAccessRules(ctx)
	if err != nil {
		return nil, err
	}
	pages, err := s.db.BlockPages(ctx)
	if err != nil {
		s.log.Warn("ignoring unreadable custom block pages", "err", err)
	}
	challenger, err := s.challenger(ctx, cfg)
	if err != nil {
		return nil, err
	}
	attackUntil, err := s.db.UnderAttack(ctx)
	if err != nil {
		return nil, err
	}
	trusted, err := config.ParseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, err
	}
	own, err := s.customCerts(ctx, cfg, sites)
	if err != nil {
		return nil, err
	}
	errorPages, err := s.errorPages(ctx, cfg, sites)
	if err != nil {
		return nil, err
	}
	ownHosts := make(map[string]bool, len(own))
	for h := range own {
		ownHosts[h] = true
	}
	table, err := proxy.NewTable(sites, proxy.TableOptions{
		Engine: engine, TrustedProxies: trusted, HTTPSAddr: cfg.Server.HTTPS,
		Transport: s.transport, Recorder: s.rec, Log: s.log,
		AccessRules: access, BlockPages: pages, Lookups: s.lookups(access), Challenger: challenger,
		UnderAttackUntil: attackUntil, OnFlood: s.floodStarted, Bots: s.botVerifier(), Banner: s.banLimits(ctx, cfg),
		CustomCertHosts: ownHosts, Wildcards: cfg.TLS.DNS != nil, Health: s.health, ErrorPages: errorPages,
	})
	if err != nil {
		return nil, err
	}
	s.applyAlerts(ctx, cfg)
	logOn, logDays := requestLogSettings(ctx, cfg, s.db)
	s.rec.SetRequestLog(logOn)
	tlsSites := map[string]bool{}
	for _, d := range table.TLSDomains() {
		tlsSites[d] = true
	}
	for h := range ownHosts {
		tlsSites[h] = true
	}
	if s.certs != nil {
		s.certs.SetCustom(own)
	}
	siteTLS := map[string]bool{}
	for _, st := range sites {
		siteTLS[st.Domain] = tlsSites[st.Domain]
	}

	s.mu.Lock()
	s.cfg = cfg
	s.sites = sites
	s.tlsSites = siteTLS
	s.wafBuild = engine.BuildTime
	s.requestLog, s.requestLogDays = logOn, logDays
	s.attackUntil = attackUntil
	s.lastReload = time.Now()
	s.reloadError = ""
	s.mu.Unlock()
	s.log.Info("configuration applied", "sites", len(sites), "exceptions", len(exceptions), "access_rules", len(access), "waf_compile", engine.BuildTime.Round(time.Millisecond))
	return table, nil
}

// challenger returns the visitor check settings in use: the Settings
// page's where saved, else the config file's.
func (s *Server) challenger(ctx context.Context, cfg *config.Config) (*proxy.Challenger, error) {
	key, err := s.db.ChallengeKey(ctx)
	if err != nil {
		return nil, err
	}
	c := cfg.Challenge
	if saved, err := s.db.ChallengeSettings(ctx); err != nil {
		s.log.Warn("ignoring unreadable challenge settings", "err", err)
	} else if saved != nil {
		if err := saved.Validate(); err != nil {
			s.log.Warn("ignoring invalid challenge settings from the dashboard", "err", err)
		} else {
			c = *saved
		}
	}
	return proxy.NewChallenger(key, c), nil
}

// banLimits returns the shared Banner with the limits from the dashboard,
// or else the config file.
func (s *Server) banLimits(ctx context.Context, cfg *config.Config) *proxy.Banner {
	s.mu.Lock()
	if s.banner == nil {
		s.banner = proxy.NewBanner(s.ban)
	}
	b := s.banner
	s.mu.Unlock()
	limits := config.DefaultBans
	if cfg.Bans != nil {
		limits = *cfg.Bans
	}
	if saved, err := s.db.BanSettings(ctx); err != nil {
		s.log.Warn("ignoring unreadable ban settings", "err", err)
	} else if saved != nil {
		if err := saved.Validate(); err != nil {
			s.log.Warn("ignoring invalid ban settings from the dashboard", "err", err)
		} else {
			limits = *saved
		}
	}
	b.SetLimits(proxy.BanLimits{Attacks: limits.Attacks, NotFound: limits.NotFound, Window: limits.WindowDuration(), Duration: limits.BanDuration()})
	return b
}

// ban blocks an address that went over a ban limit on every site until
// the given time, records it in the activity log and applies it at once.
func (s *Server) ban(ip, reason string, until time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	cidr := netip.PrefixFrom(addr, addr.BitLen()).String()
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	rules, err := s.db.AccessRules(ctx)
	if err != nil {
		s.log.Warn("automatic ban failed", "ip", ip, "err", err)
		return
	}
	now := time.Now()
	for _, r := range rules {
		if r.Site == "" && r.CIDR == cidr && !r.Expired(now) {
			return // someone already decided about this address
		}
	}
	rule := storage.AccessRule{CIDR: cidr, Action: storage.AccessBlock, Note: "Automatic ban: " + reason, CreatedBy: storage.BanCreator, ExpiresAt: &until}
	if _, err := s.db.SaveAccessRule(ctx, rule); err != nil {
		s.log.Warn("automatic ban failed", "ip", ip, "err", err)
		return
	}
	_ = s.db.AddAudit(ctx, storage.AuditEntry{Actor: storage.BanCreator, Action: "access.ban", Target: addr.String(),
		Details: fmt.Sprintf("%s: blocked on all sites until %s", reason, until.UTC().Format("2 Jan 2006 15:04 UTC"))})
	s.log.Warn("address banned", "ip", addr.String(), "reason", reason, "until", until.Format(time.RFC3339))
	if rules, err = s.db.EffectiveAccessRules(ctx); err == nil && s.handler != nil {
		s.handler.Table().SetAccessRules(rules)
	}
}

// botVerifier returns the bot verifier, kept across reloads so its cache
// of DNS answers survives them.
func (s *Server) botVerifier() *bots.Verifier {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bots == nil {
		s.bots = bots.NewVerifier(nil)
	}
	return s.bots
}

// floodStarted records in the activity log that a site went over its
// flood threshold and now checks every visitor.
func (s *Server) floodStarted(site string, threshold int) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.db.AddAudit(ctx, storage.AuditEntry{Actor: "HostWall", Action: "site.flood", Target: site,
		Details: fmt.Sprintf("more than %d requests a second: checking every visitor for %d minutes", threshold, int(proxy.FloodHold.Minutes()))})
	s.alerts.Notify(alerts.Alert{Event: config.AlertFlood, Severity: "warning", Site: site,
		Title: fmt.Sprintf("Flood on %s", site),
		Text: fmt.Sprintf("%s got more than %d requests a second, so HostWall checks every visitor for the next %d minutes.",
			site, threshold, int(proxy.FloodHold.Minutes()))})
}

// unban lets an address's counts start afresh when its ban is removed.
func (s *Server) unban(ip string) {
	s.mu.Lock()
	b := s.banner
	s.mu.Unlock()
	b.Forget(ip)
}

// lookups returns the country, network and hostname lookups for access
// rules. A lookup that's turned off is nil. The network database is
// fetched the first time there's a network rule.
func (s *Server) lookups(rules []storage.AccessRule) proxy.Lookups {
	var l proxy.Lookups
	if s.geo != nil && s.geo.Status().Mode != geoip.ModeOff {
		l.Country = s.geo.CountryAddr
	}
	if s.asn != nil && s.asn.Status().Mode != geoip.ModeOff {
		asn := s.asn
		l.ASN = func(a netip.Addr) uint32 { n, _ := asn.ASN(a); return n }
		for _, r := range rules {
			if r.Kind == storage.AccessKindASN {
				asn.Want()
				break
			}
		}
	}
	l.Hostname = s.botVerifier().Hostname
	var want []string
	for _, r := range rules {
		if r.Kind == storage.AccessKindFeed {
			want = append(want, r.Value)
		}
	}
	s.feeds.Want(want)
	l.Feed = s.feeds.Contains
	l.DNSBL = s.dnsbl.Listed
	return l
}

// requestLogSettings returns whether the request log is on and how many
// days it keeps: the dashboard's setting if one was saved, else the file's.
func requestLogSettings(ctx context.Context, cfg *config.Config, db *storage.DB) (bool, int) {
	on, days := *cfg.Server.RequestLog, cfg.Server.RequestLogDays
	if v, err := db.Setting(ctx, storage.KeyRequestLog); err == nil && v != "" {
		on = v == "true"
	}
	if v, err := db.Setting(ctx, storage.KeyRequestLogDays); err == nil && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 90 {
			days = n
		}
	}
	return on, days
}

// Reload re-reads the config file and database and swaps in the result.
// On error the running configuration stays in place.
func (s *Server) Reload(ctx context.Context) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	s.mu.RLock()
	path, dataDir := s.cfg.Path, s.cfg.Server.DataDir
	old := s.cfg
	s.mu.RUnlock()
	if path == "" {
		path = s.opts.ConfigPath
	}
	// Read the version before building so a change made during the build
	// still triggers another reload from the watcher.
	ver, verErr := s.db.ConfigVersion(ctx)
	cfg, err := LoadConfig(path, s.opts.DataDir)
	if err == nil && cfg.Server.DataDir != dataDir {
		err = errors.New("server.data_dir changed; restart hostwall to use a new data directory")
	}
	var table *proxy.Table
	if err == nil {
		table, err = s.build(ctx, cfg)
	}
	if err != nil {
		s.mu.Lock()
		s.reloadError = err.Error()
		s.mu.Unlock()
		s.log.Error("reload failed; keeping the previous configuration", "err", err)
		return err
	}
	if listenersChanged(old, cfg) {
		s.log.Warn("listener or TLS settings changed; restart hostwall to apply them")
	}
	s.handler.Swap(table)
	s.manageCerts(ctx, table)
	s.mu.Lock()
	s.cfgModTime = modTime(cfg.Path)
	if verErr == nil {
		s.cfgVersion = ver
	}
	s.mu.Unlock()
	return nil
}

func listenersChanged(a, b *config.Config) bool {
	return a.Server.HTTP != b.Server.HTTP || a.Server.HTTPS != b.Server.HTTPS ||
		a.Server.Dashboard != b.Server.Dashboard || a.Server.Metrics != b.Server.Metrics ||
		*a.Server.DashboardTLS != *b.Server.DashboardTLS || !reflect.DeepEqual(a.TLS, b.TLS)
}

func (s *Server) manageCerts(ctx context.Context, t *proxy.Table) {
	if s.certs != nil {
		s.certs.Manage(context.WithoutCancel(ctx), t.TLSDomains())
	}
}

// Snapshot implements dashboard.Backend.
func (s *Server) Snapshot() dashboard.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return dashboard.Snapshot{
		Config: s.cfg, Sites: s.sites, TLSSites: s.tlsSites, StartedAt: s.startedAt,
		LastReload: s.lastReload, ReloadError: s.reloadError, WAFBuild: s.wafBuild,
		RequestLog: s.requestLog, RequestLogDays: s.requestLogDays,
		UnderAttackUntil: s.attackUntil, Floods: proxy.Floods(time.Now()),
		Upstreams: s.health.All(),
	}
}

// Certs implements dashboard.Backend.
func (s *Server) Certs() *tlsmgr.Manager { return s.certs }

// watch reloads when the config file or the database config version
// changes (for example after `hostwall reload` or a CLI edit), writes a
// heartbeat, and prunes old data.
func (s *Server) watch(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var lastBeat, lastPrune, lastExpiry time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.mu.RLock()
			path, mod, ver, days, reqDays := s.cfg.Path, s.cfgModTime, s.cfgVersion, s.cfg.Server.EventRetention, s.requestLogDays
			s.mu.RUnlock()
			if path == "" {
				path = s.opts.ConfigPath
			}
			newVer, err := s.db.ConfigVersion(ctx)
			if err != nil {
				continue
			}
			newMod := modTime(path)
			if newVer != ver || !newMod.Equal(mod) {
				s.mu.Lock()
				s.cfgVersion = newVer
				s.cfgModTime = newMod
				s.mu.Unlock()
				s.log.Info("configuration change detected, reloading")
				_ = s.Reload(ctx)
			}
			if now.Sub(lastBeat) >= 10*time.Second {
				lastBeat = now
				_ = s.db.SetSetting(ctx, storage.KeyHeartbeat, now.UTC().Format(time.RFC3339))
			}
			// The first check waits a minute so certificates load first.
			if lastExpiry.IsZero() {
				lastExpiry = now.Add(time.Minute - 24*time.Hour)
			}
			if now.Sub(lastExpiry) >= 24*time.Hour {
				lastExpiry = now
				s.checkExpiry()
			}
			if now.Sub(lastPrune) >= time.Hour {
				lastPrune = now
				if err := s.db.Prune(ctx, days, reqDays); err != nil {
					s.log.Warn("pruning old events failed", "err", err)
				}
			}
		}
	}
}

// ensureAdmin creates the "admin" account with a random password on first
// start and prints the credentials. Until that password is changed, every
// start prints it again (it's also kept in initial-admin.txt, readable only
// by the service user).
func (s *Server) ensureAdmin(ctx context.Context) error {
	n, err := s.db.UserCount(ctx)
	if err != nil {
		return err
	}
	file := filepath.Join(s.dataDir(), InitialAdminFile)
	var password string
	if n == 0 {
		password = auth.InitialPassword()
		hash, err := auth.HashPassword(password)
		if err != nil {
			return err
		}
		if err := s.db.ResetUser(ctx, AdminUser, hash); err != nil {
			return err
		}
		if err := WriteInitialAdmin(s.dataDir(), password); err != nil {
			s.log.Warn("could not write the initial password file", "err", err)
		}
		s.log.Info("admin account created", "username", AdminUser)
	} else {
		u, err := s.db.UserByEmail(ctx, AdminUser)
		if err != nil || !u.MustChange {
			return nil
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return nil
		}
		password = initialPasswordFrom(string(b))
		if password == "" {
			return nil
		}
	}
	printCredentials(s.dashboardURL(), password)
	return nil
}

// AdminUser is the account created on first start.
const AdminUser = "admin"

// InitialAdminFile holds the generated password until it's changed.
const InitialAdminFile = "initial-admin.txt"

// WriteInitialAdmin stores the generated credentials for the operator.
func WriteInitialAdmin(dataDir, password string) error {
	text := fmt.Sprintf("username: %s\npassword: %s\n\nSign in to the hostwall dashboard and choose a new password.\nThis file is deleted when you do.\n", AdminUser, password)
	return os.WriteFile(filepath.Join(dataDir, InitialAdminFile), []byte(text), 0o600)
}

func initialPasswordFrom(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "password: "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func printCredentials(url, password string) {
	fmt.Fprintf(os.Stderr, "\n"+
		"[HostWall] Dashboard:          %s\n"+
		"[HostWall] Initial username:   %s\n"+
		"[HostWall] Initial password:   %s\n"+
		"[HostWall] You'll choose a new password when you first sign in.\n\n", url, AdminUser, password)
}

func (s *Server) dataDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Server.DataDir
}

func (s *Server) dashboardURL() string {
	s.mu.RLock()
	c := s.cfg.Server
	s.mu.RUnlock()
	if c.Dashboard == "off" {
		return "(dashboard is off)"
	}
	host, port, _ := net.SplitHostPort(c.Dashboard)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "<this-server-ip>"
	}
	scheme := "http"
	if *c.DashboardTLS {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func (s *Server) onPasswordChanged() {
	_ = os.Remove(filepath.Join(s.dataDir(), InitialAdminFile))
}

func modTime(path string) time.Time {
	if path == "" {
		return time.Time{}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// ---------- listeners ----------

type listener struct {
	name     string
	serve    func() error
	shutdown func(context.Context) error
	close    func() error
}

func newHTTPServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
}

// listen binds every configured port up front so errors (port in use,
// permission denied) are reported before anything starts.
func (s *Server) listen(cfg *config.Config) ([]*listener, error) {
	var out []*listener
	closeAll := func() {
		for _, l := range out {
			_ = l.close()
		}
	}
	add := func(name, addr string, h http.Handler, tc *tls.Config) error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("%s listener on %s: %w", name, addr, err)
		}
		srv := newHTTPServer(h, s.log)
		l := &listener{name: name, shutdown: srv.Shutdown, close: ln.Close}
		if tc != nil {
			srv.TLSConfig = tc
			l.serve = func() error { return srv.ServeTLS(ln, "", "") }
		} else {
			l.serve = func() error { return srv.Serve(ln) }
		}
		out = append(out, l)
		s.log.Info("listening", "name", name, "addr", ln.Addr().String(), "tls", tc != nil)
		return nil
	}

	if cfg.Server.HTTP != "off" {
		var h http.Handler = s.handler
		if s.certs != nil {
			h = s.certs.HTTPChallengeHandler(s.handler)
		}
		if err := add("http", cfg.Server.HTTP, h, nil); err != nil {
			closeAll()
			return nil, err
		}
	}
	if cfg.Server.HTTPS != "off" {
		var h http.Handler = s.handler
		if *cfg.Server.HTTP3 {
			if l, h3 := s.listenHTTP3(cfg.Server.HTTPS); l != nil {
				out = append(out, l)
				h = altSvc(h3, s.handler)
			}
		}
		if err := add("https", cfg.Server.HTTPS, h, s.certs.TLSConfig()); err != nil {
			closeAll()
			return nil, err
		}
	}
	if cfg.Server.Dashboard != "off" {
		dash := dashboard.New(dashboard.Options{
			DB: s.db, Backend: s, Log: s.log, Version: s.opts.Version,
			SecureCookies: *cfg.Server.DashboardTLS, OnPasswordChanged: s.onPasswordChanged, OnUnban: s.unban,
			OnSignIn: s.signedIn, Alerts: s.alerts,
			Geo: s.geo, ASN: s.asn, Feeds: s.feeds, Live: s.rec.Live, LatestRelease: latestRelease(cfg),
		})
		var tc *tls.Config
		if *cfg.Server.DashboardTLS {
			cert, err := dashboardCert(cfg.Server.DataDir, cfg.Server.Dashboard)
			if err != nil {
				closeAll()
				return nil, err
			}
			tc = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
		if err := add("dashboard", cfg.Server.Dashboard, dash, tc); err != nil {
			closeAll()
			return nil, err
		}
	}
	if cfg.Server.Metrics != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", dashboard.HealthHandler(s.db, s.opts.Version))
		mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			s.rec.WriteMetrics(w, s.opts.Version)
		})
		if err := add("metrics", cfg.Server.Metrics, mux, nil); err != nil {
			closeAll()
			return nil, err
		}
	}
	return out, nil
}

// latestRelease returns the dashboard's lookup of the newest release, or
// nil when server.update_check is off. It only reads the public release
// list; upgrading is still done with "hostwall upgrade".
func latestRelease(cfg *config.Config) func(context.Context) (*update.Release, error) {
	if cfg.Server.UpdateCheck != nil && !*cfg.Server.UpdateCheck {
		return nil
	}
	c := &update.Client{HTTP: &http.Client{Timeout: 10 * time.Second}, API: "https://api.github.com", Repo: "hostwall/hostwall"}
	return func(ctx context.Context) (*update.Release, error) { return c.Latest(ctx, "") }
}
