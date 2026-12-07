// Package dashboard serves hostwall's web UI and the JSON API behind it.
package dashboard

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/alerts"
	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/feeds"
	"github.com/hostwall/hostwall/internal/geoip"
	"github.com/hostwall/hostwall/internal/proxy"
	"github.com/hostwall/hostwall/internal/recorder"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/tlsmgr"
	"github.com/hostwall/hostwall/internal/update"
)

//go:embed web
var webFS embed.FS

// Snapshot is the running configuration as the dashboard sees it.
type Snapshot struct {
	Config      *config.Config
	Sites       []config.Site // file sites then dashboard sites, validated
	TLSSites    map[string]bool
	StartedAt   time.Time
	LastReload  time.Time
	ReloadError string
	// RequestLog and RequestLogDays are the request log settings in effect.
	RequestLog     bool
	RequestLogDays int
	WAFBuild       time.Duration
	// UnderAttackUntil is when "under attack" mode ends (zero: off).
	UnderAttackUntil time.Time
	// Floods are the sites in flood mode and when it ends.
	Floods map[string]time.Time
	// Upstreams is the health of each site's app addresses.
	Upstreams map[string][]proxy.UpstreamStatus
}

// Backend is what the dashboard needs from the running server.
type Backend interface {
	Snapshot() Snapshot
	// Reload rebuilds configuration from the file and database.
	Reload(ctx context.Context) error
	// Certs returns the certificate manager, or nil when HTTPS is off.
	Certs() *tlsmgr.Manager
}

// Options configure the dashboard.
type Options struct {
	DB                *storage.DB
	Backend           Backend
	Log               *slog.Logger
	Version           string
	SecureCookies     bool   // set when the dashboard is served over HTTPS
	OnPasswordChanged func() // called when a user replaces their password
	// OnSignIn is called after a successful sign-in with the account and
	// the client address.
	OnSignIn func(user, ip string)
	// Alerts reports alert channel status and sends test alerts; may be nil.
	Alerts *alerts.Manager
	// OnUnban is called with the address when an automatic ban is removed.
	OnUnban func(ip string)
	// Geo looks up countries; nil when geolocation is off.
	Geo *geoip.Manager
	// ASN looks up networks for ASN rules; nil or off when turned off.
	ASN *geoip.Manager
	// Feeds keeps the threat lists of the "known attackers" and Tor presets.
	Feeds *feeds.Manager
	// Live returns requests per second for the last minute; may be nil.
	Live func() []recorder.LivePoint
	// LatestRelease looks up the newest published release, for the
	// sidebar's "update available"; nil when update checks are off.
	LatestRelease func(context.Context) (*update.Release, error)
}

// Server is the dashboard HTTP handler.
type Server struct {
	o      Options
	mux    *http.ServeMux
	totp   *auth.TOTPVerifier
	logins *auth.Limiter // per client IP
	// analytics caches Analytics page results for a few seconds.
	analytics analyticsCache
	// userLogins is per account and much looser, so one attacker can't lock
	// the admin out; it only slows guessing spread across many IPs.
	userLogins *auth.Limiter
	// confirm limits wrong passwords and codes on signed-in pages (change
	// password, turn off 2FA), per account, so a stolen session can't be used
	// to guess the password.
	confirm  *auth.Limiter
	pending  sync.Map // user ID -> pendingTOTP (2FA being turned on)
	releases releaseCheck
}

type pendingTOTP struct {
	secret  string
	expires time.Time
}

const (
	cookieName = "hw_session"
	sessionTTL = 7 * 24 * time.Hour
)

// New builds the dashboard handler.
func New(o Options) *Server {
	s := &Server{
		o:          o,
		mux:        http.NewServeMux(),
		totp:       auth.NewTOTPVerifier(),
		logins:     auth.NewLimiter(5, 15*time.Minute),
		userLogins: auth.NewLimiter(100, 15*time.Minute),
		confirm:    auth.NewLimiter(5, 15*time.Minute),
	}
	pub := func(pattern string, h http.HandlerFunc) { s.mux.HandleFunc(pattern, h) }
	priv := func(pattern string, h func(http.ResponseWriter, *http.Request, storage.User)) {
		s.mux.HandleFunc(pattern, s.requireUser(roleCheck(pattern, h), false))
	}
	admin := func(pattern string, h func(http.ResponseWriter, *http.Request, storage.User)) {
		s.mux.HandleFunc(pattern, s.requireUser(adminOnly(h), false))
	}

	pub("GET /healthz", HealthHandler(o.DB, o.Version))
	pub("GET /api/state", s.handleState)
	pub("POST /api/login", s.handleLogin)
	pub("POST /api/logout", s.handleLogout)

	// Allowed while the initial password still has to be changed.
	s.mux.HandleFunc("POST /api/account/password", s.requireUser(s.handlePassword, true))
	priv("POST /api/account/2fa/setup", s.handleTOTPSetup)
	priv("POST /api/account/2fa/enable", s.handleTOTPEnable)
	priv("POST /api/account/2fa/disable", s.handleTOTPDisable)
	priv("GET /api/overview", s.handleOverview)
	priv("GET /api/sites", s.handleSites)
	priv("POST /api/sites", s.handleSiteCreate)
	priv("POST /api/sites/check", s.handleSiteCheck)
	priv("PUT /api/sites/{domain}", s.handleSiteUpdate)
	priv("DELETE /api/sites/{domain}", s.handleSiteDelete)
	priv("DELETE /api/sites/{domain}/overrides", s.handleSiteReset)
	priv("GET /api/requests", s.handleRequests)
	priv("GET /api/requests/{id}", s.handleRequest)
	priv("GET /api/settings/request-log", s.handleRequestLogSettings)
	priv("PUT /api/settings/request-log", s.handleRequestLogSave)
	priv("DELETE /api/settings/request-log", s.handleRequestLogReset)
	priv("GET /api/events", s.handleEvents)
	priv("GET /api/events/{id}", s.handleEvent)
	priv("POST /api/events/{id}/allow", s.handleAllow)
	priv("GET /api/exceptions", s.handleExceptions)
	priv("DELETE /api/exceptions/{id}", s.handleExceptionDelete)
	priv("GET /api/access", s.handleAccess)
	priv("POST /api/access", s.handleAccessCreate)
	priv("DELETE /api/access/{id}", s.handleAccessDelete)
	priv("PUT /api/access/presets/{id}", s.handlePresetSet)
	priv("GET /api/audit", s.handleAudit)
	priv("GET /api/version", s.handleVersion)
	priv("GET /api/geo", s.handleGeo)
	priv("GET /api/live", s.handleLive)
	priv("GET /api/analytics", s.handleAnalytics)
	priv("GET /api/under-attack", s.handleUnderAttack)
	priv("PUT /api/under-attack", s.handleUnderAttackOn)
	priv("DELETE /api/under-attack", s.handleUnderAttackOff)
	priv("DELETE /api/floods/{site}", s.handleFloodEnd)
	priv("GET /api/settings/challenge", s.handleChallengeSettings)
	priv("PUT /api/settings/challenge", s.handleChallengeSave)
	priv("DELETE /api/settings/challenge", s.handleChallengeReset)
	priv("GET /api/settings/bans", s.handleBanSettings)
	priv("PUT /api/settings/bans", s.handleBanSave)
	priv("DELETE /api/settings/bans", s.handleBanReset)
	admin("GET /api/settings/alerts", s.handleAlertSettings)
	admin("PUT /api/settings/alerts", s.handleAlertSave)
	admin("DELETE /api/settings/alerts", s.handleAlertReset)
	admin("POST /api/settings/alerts/test", s.handleAlertTest)
	priv("GET /api/settings/block-page", s.handleBlockPage)
	priv("PUT /api/settings/block-page", s.handleBlockPageSave)
	priv("GET /api/settings/error-pages", s.handleErrorPages)
	priv("PUT /api/settings/error-pages", s.handleErrorPageSave)
	priv("GET /api/system", s.handleSystem)
	admin("GET /api/users", s.handleUsers)
	admin("POST /api/users", s.handleUserCreate)
	admin("PUT /api/users/{id}", s.handleUserUpdate)
	admin("POST /api/users/{id}/reset", s.handleUserReset)
	admin("DELETE /api/users/{id}", s.handleUserDelete)
	pub("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "unknown API endpoint")
	})

	static, _ := fs.Sub(webFS, "web")
	if dir := os.Getenv("HOSTWALL_DEV_WEB"); dir != "" {
		// Development: serve the UI from disk so edits show on reload.
		static = os.DirFS(dir)
		o.Log.Warn("serving the dashboard UI from disk (HOSTWALL_DEV_WEB)", "dir", dir)
	}
	files := http.FileServerFS(static)
	pub("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" && !strings.Contains(r.URL.Path, ".") {
			r.URL.Path = "/" // single-page app routes
		}
		if r.URL.Path == "/" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
	return s
}

// ServeHTTP adds security headers and CSRF protection, then routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if s.o.SecureCookies {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Cache-Control", "no-store")
		// Browsers can't send custom headers cross-site without a CORS
		// preflight, which we never allow: this blocks CSRF.
		if r.Method != http.MethodGet && r.Header.Get("X-Hostwall") != "1" {
			writeError(w, http.StatusForbidden, "missing X-Hostwall header")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) requireUser(h func(http.ResponseWriter, *http.Request, storage.User), allowMustChange bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.currentUser(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "please sign in")
			return
		}
		if u.MustChange && !allowMustChange {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "choose a new password first", "must_change_password": true})
			return
		}
		h(w, r, u)
	}
}

func (s *Server) currentUser(r *http.Request) (storage.User, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return storage.User{}, false
	}
	u, err := s.o.DB.SessionUser(r.Context(), auth.HashToken(c.Value))
	return u, err == nil
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "request too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid JSON: trailing data")
		return false
	}
	return true
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) internalError(w http.ResponseWriter, msg string, err error) {
	s.o.Log.Error(msg, "err", err)
	writeError(w, http.StatusInternalServerError, msg)
}
