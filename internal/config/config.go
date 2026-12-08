// Package config loads, validates and normalises hostwall configuration.
//
// Configuration comes from two places that are merged at load time:
//   - an optional YAML file (sites declared there are read-only in the dashboard),
//   - sites created from the dashboard or CLI, stored in the database.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Modes a site can run in.
const (
	ModeMonitor = "monitor" // inspect and log, never block
	ModeBlock   = "block"   // inspect and block attacks
	ModeOff     = "off"     // proxy only, no inspection
)

// Site sources.
const (
	SourceFile      = "file"
	SourceDashboard = "dashboard"
)

// Config is the whole hostwall configuration.
type Config struct {
	Server   Server       `yaml:"server" json:"server"`
	TLS      TLS          `yaml:"tls" json:"tls"`
	Defaults SiteDefaults `yaml:"defaults" json:"defaults"`
	Sites    []Site       `yaml:"sites" json:"sites"`
	// Challenge sets how visitors prove they're people when a site or an
	// access rule asks for a check.
	Challenge Challenge `yaml:"challenge" json:"challenge"`
	// Bans block addresses that misbehave for a while. Without a bans
	// section the defaults apply; with one, a limit left out is off.
	Bans *Bans `yaml:"bans" json:"bans"`
	// Alerts send messages about attacks, outages, certificates and sign-ins.
	Alerts Alerts `yaml:"alerts" json:"alerts"`

	// Path is the file the config was loaded from ("" if none).
	Path string `yaml:"-" json:"path"`
}

// Server holds listener and storage settings.
type Server struct {
	HTTP           string   `yaml:"http" json:"http"`                       // ":80"; "off" disables
	HTTPS          string   `yaml:"https" json:"https"`                     // ":443"; "off" disables
	Dashboard      string   `yaml:"dashboard" json:"dashboard"`             // "127.0.0.1:9443"; "off" disables
	DashboardTLS   *bool    `yaml:"dashboard_tls" json:"dashboard_tls"`     // self-signed HTTPS for the dashboard (default true)
	Metrics        string   `yaml:"metrics" json:"metrics"`                 // Prometheus listener, e.g. "127.0.0.1:9180"; "" disables
	DataDir        string   `yaml:"data_dir" json:"data_dir"`               // database, certificates
	TrustedProxies []string `yaml:"trusted_proxies" json:"trusted_proxies"` // CIDRs, or "private", "cloudflare"
	BodyInspect    ByteSize `yaml:"body_inspect_limit" json:"body_inspect_limit"`
	EventRetention int      `yaml:"event_retention_days" json:"event_retention_days"`
	RequestLog     *bool    `yaml:"request_log" json:"request_log"`           // keep a log of every request (default true)
	RequestLogDays int      `yaml:"request_log_days" json:"request_log_days"` // how long to keep it (default 3)
	GeoIP          string   `yaml:"geoip" json:"geoip"`                       // "auto" (download DB-IP Lite), "off", or a .mmdb file
	// ASN is where network (ASN) numbers come from, for ASN access rules:
	// "auto" (download DB-IP ASN Lite once there's an ASN rule), "off", or
	// a .mmdb file.
	ASN string `yaml:"asn,omitempty" json:"asn"`
	// UpdateCheck lets the dashboard look up the newest release on GitHub,
	// at most twice a day, to show when an update is available (default true).
	UpdateCheck *bool `yaml:"update_check,omitempty" json:"update_check"`
	// HTTP3 also serves HTTPS over HTTP/3 (QUIC, UDP) on the HTTPS port and
	// tells browsers about it (default true).
	HTTP3 *bool `yaml:"http3,omitempty" json:"http3"`
}

// TLS holds automatic HTTPS settings.
type TLS struct {
	Email   string `yaml:"email" json:"email"`
	Staging bool   `yaml:"staging" json:"staging"` // use Let's Encrypt staging (for testing)
	CA      string `yaml:"ca" json:"ca"`           // custom ACME directory URL
	// DNS uses the DNS challenge, which wildcard certificates need and
	// which works without port 80. nil: the HTTP challenge on port 80.
	DNS *DNSChallenge `yaml:"dns,omitempty" json:"dns,omitempty"`
}

// DNSChallenge is the DNS provider HostWall creates challenge records with.
// Each secret falls back to an environment variable (HOSTWALL_DNS_API_TOKEN,
// HOSTWALL_DNS_API_KEY, HOSTWALL_DNS_API_SECRET), to keep it out of the file.
type DNSChallenge struct {
	Provider string `yaml:"provider" json:"provider"`
	APIToken string `yaml:"api_token,omitempty" json:"-"`
	// APIKey and APISecret: Porkbun, GoDaddy and Namecheap keys, OVH
	// application key and secret, Route 53 access key ID and secret key.
	APIKey    string `yaml:"api_key,omitempty" json:"-"`
	APISecret string `yaml:"api_secret,omitempty" json:"-"`
	// User is the Namecheap account name.
	User string `yaml:"user,omitempty" json:"user,omitempty"`
	// ConsumerKey and Endpoint (default ovh-eu) are for OVH.
	ConsumerKey string `yaml:"consumer_key,omitempty" json:"-"`
	Endpoint    string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
}

// DNSProviders are the DNS providers HostWall supports for the DNS
// challenge, with the settings each needs.
var DNSProviders = []string{
	"cloudflare", "bunny", "desec", "digitalocean", "duckdns", "gandi", "godaddy",
	"hetzner", "namecheap", "ovh", "porkbun", "route53",
}

// Token returns the API token, from the file or the environment.
func (d *DNSChallenge) Token() string {
	return orEnv(d.APIToken, "HOSTWALL_DNS_API_TOKEN")
}

// Key returns the API key, from the file or the environment. For Route 53,
// AWS_ACCESS_KEY_ID works too.
func (d *DNSChallenge) Key() string {
	v := orEnv(d.APIKey, "HOSTWALL_DNS_API_KEY")
	if v == "" && d.Provider == "route53" {
		v = os.Getenv("AWS_ACCESS_KEY_ID")
	}
	return v
}

// Secret returns the API secret, from the file or the environment. For
// Route 53, AWS_SECRET_ACCESS_KEY works too.
func (d *DNSChallenge) Secret() string {
	v := orEnv(d.APISecret, "HOSTWALL_DNS_API_SECRET")
	if v == "" && d.Provider == "route53" {
		v = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	return v
}

func orEnv(v, env string) string {
	if v != "" {
		return v
	}
	return os.Getenv(env)
}

// Validate checks that the provider is known and has its credentials.
func (d *DNSChallenge) Validate() error {
	need := func(what ...string) error {
		return fmt.Errorf("tls.dns: %s needs %s (in the file or the HOSTWALL_DNS_* environment variables)", d.Provider, strings.Join(what, " and "))
	}
	switch d.Provider {
	case "cloudflare", "bunny", "desec", "digitalocean", "duckdns", "gandi", "hetzner":
		if d.Token() == "" {
			return need("api_token")
		}
	case "godaddy", "porkbun", "route53":
		if d.Key() == "" || d.Secret() == "" {
			return need("api_key", "api_secret")
		}
	case "namecheap":
		if d.Key() == "" || d.User == "" {
			return need("api_key", "user")
		}
	case "ovh":
		if d.Key() == "" || d.Secret() == "" || d.ConsumerKey == "" {
			return need("api_key", "api_secret", "consumer_key")
		}
	default:
		return fmt.Errorf("tls.dns.provider must be one of %s, not %q", strings.Join(DNSProviders, ", "), d.Provider)
	}
	return nil
}

// Challenge providers.
const (
	ChallengePoW       = "pow"       // built in: the browser solves a small puzzle
	ChallengeTurnstile = "turnstile" // Cloudflare Turnstile
	ChallengeHCaptcha  = "hcaptcha"  // hCaptcha
)

// Challenge is how visitors are checked. The built-in check needs no
// account: the visitor's browser solves a small proof-of-work puzzle in
// about a second, which costs a person nothing but makes floods expensive.
// Turnstile and hCaptcha need a site key and secret key from the provider.
type Challenge struct {
	Provider   string `yaml:"provider" json:"provider"`     // pow (default), turnstile or hcaptcha
	Difficulty int    `yaml:"difficulty" json:"difficulty"` // pow: leading zero bits, 12 to 24 (default 18)
	// ValidFor is how long a visitor who passed isn't asked again, e.g.
	// "1h" (default) or "30m"; at most "168h".
	ValidFor  string `yaml:"valid_for" json:"valid_for"`
	SiteKey   string `yaml:"site_key,omitempty" json:"site_key"`
	SecretKey string `yaml:"secret_key,omitempty" json:"secret_key,omitempty"`
}

// Normalize fills in defaults.
// Bans are the limits for automatic bans. A limit of 0 is off.
type Bans struct {
	// Attacks is how many blocked attacks from one address within Window
	// get it banned.
	Attacks int `yaml:"attacks" json:"attacks"`
	// NotFound is how many "not found" (404 or 410) answers to one address
	// within Window get it banned: scanners probing for files.
	NotFound int `yaml:"not_found" json:"not_found"`
	// Window is the time the counts cover, e.g. "10m".
	Window string `yaml:"window" json:"window"`
	// Duration is how long a ban lasts, e.g. "1h".
	Duration string `yaml:"duration" json:"duration"`
}

// DefaultBans are the limits without a bans section.
var DefaultBans = Bans{Attacks: 20, NotFound: 100, Window: "10m", Duration: "1h"}

// Normalize fills in the window and duration.
func (b *Bans) Normalize() {
	b.Window, b.Duration = strings.TrimSpace(b.Window), strings.TrimSpace(b.Duration)
	if b.Window == "" {
		b.Window = DefaultBans.Window
	}
	if b.Duration == "" {
		b.Duration = DefaultBans.Duration
	}
}

// WindowDuration returns Window as a duration.
func (b Bans) WindowDuration() time.Duration {
	d, err := time.ParseDuration(b.Window)
	if err != nil || d <= 0 {
		return 10 * time.Minute
	}
	return d
}

// BanDuration returns Duration as a duration.
func (b Bans) BanDuration() time.Duration {
	d, err := time.ParseDuration(b.Duration)
	if err != nil || d <= 0 {
		return time.Hour
	}
	return d
}

// Validate checks the limits.
func (b Bans) Validate() error {
	if b.Attacks != 0 && (b.Attacks < 3 || b.Attacks > 10000) {
		return fmt.Errorf("bans.attacks must be 0 (off) or between 3 and 10000, not %d", b.Attacks)
	}
	if b.NotFound != 0 && (b.NotFound < 10 || b.NotFound > 100000) {
		return fmt.Errorf("bans.not_found must be 0 (off) or between 10 and 100000, not %d", b.NotFound)
	}
	if d, err := time.ParseDuration(b.Window); err != nil || d < time.Minute || d > 24*time.Hour {
		return fmt.Errorf("bans.window must be a duration from 1m to 24h, not %q", b.Window)
	}
	if d, err := time.ParseDuration(b.Duration); err != nil || d < time.Minute || d > 30*24*time.Hour {
		return fmt.Errorf("bans.duration must be a duration from 1m to 720h (30 days), not %q", b.Duration)
	}
	return nil
}

func (c *Challenge) Normalize() {
	c.Provider = lower(c.Provider)
	if c.Provider == "" {
		c.Provider = ChallengePoW
	}
	if c.Difficulty == 0 {
		c.Difficulty = 18
	}
	c.ValidFor = strings.TrimSpace(c.ValidFor)
	if c.ValidFor == "" {
		c.ValidFor = "1h"
	}
	c.SiteKey, c.SecretKey = strings.TrimSpace(c.SiteKey), strings.TrimSpace(c.SecretKey)
}

// Duration returns ValidFor as a duration (one hour if it doesn't parse).
func (c Challenge) Duration() time.Duration {
	d, err := time.ParseDuration(c.ValidFor)
	if err != nil || d <= 0 {
		return time.Hour
	}
	return d
}

// Validate checks normalized challenge settings.
func (c Challenge) Validate() error {
	switch c.Provider {
	case ChallengePoW:
	case ChallengeTurnstile, ChallengeHCaptcha:
		if c.SiteKey == "" || c.SecretKey == "" {
			return fmt.Errorf("challenge: %s needs a site_key and a secret_key", c.Provider)
		}
	default:
		return fmt.Errorf("challenge.provider must be pow, turnstile or hcaptcha, not %q", c.Provider)
	}
	if c.Difficulty < 12 || c.Difficulty > 24 {
		return fmt.Errorf("challenge.difficulty must be 12 to 24, not %d", c.Difficulty)
	}
	d, err := time.ParseDuration(c.ValidFor)
	if err != nil || d < 5*time.Minute || d > 168*time.Hour {
		return fmt.Errorf("challenge.valid_for must be a duration from 5m to 168h, such as 1h, not %q", c.ValidFor)
	}
	if len(c.SiteKey) > 200 || len(c.SecretKey) > 200 {
		return errors.New("challenge keys are too long")
	}
	return nil
}

// HealthCheck is an active check of a site's app addresses.
type HealthCheck struct {
	// Path is requested from each address, e.g. /healthz. An answer below
	// 500 counts as healthy.
	Path string `yaml:"path" json:"path"`
	// Interval is the seconds between checks (default 10).
	Interval int `yaml:"interval,omitempty" json:"interval"`
}

// DefaultHealthInterval is the seconds between health checks.
const DefaultHealthInterval = 10

// Site HTTPS settings.
const (
	TLSAuto   = "auto"   // a certificate from Let's Encrypt (or the configured ACME CA)
	TLSCustom = "custom" // your own certificate
	TLSOff    = "off"
)

// SitePassword is a password gate (HTTP basic authentication).
type SitePassword struct {
	// Paths limits the gate to these paths and everything below them;
	// empty means the whole site.
	Paths []string `yaml:"paths,omitempty" json:"paths"`
	// Users who can sign in.
	Users []PasswordUser `yaml:"users" json:"users"`
}

// PasswordUser is one user of a password gate.
type PasswordUser struct {
	Name string `yaml:"name" json:"name"`
	// Hash is the password's bcrypt hash; "hostwall hash-password" makes one.
	Hash string `yaml:"hash" json:"hash"`
}

// MaxPasswordUsers is the most users a password gate can have.
const MaxPasswordUsers = 100

func (p *SitePassword) normalize() {
	for i, pa := range p.Paths {
		pa = strings.TrimSpace(pa)
		if pa != "" && pa != "/" {
			pa = strings.TrimSuffix(path.Clean("/"+pa), "/")
		}
		p.Paths[i] = pa
	}
	for i := range p.Users {
		p.Users[i].Name = strings.TrimSpace(p.Users[i].Name)
		p.Users[i].Hash = strings.TrimSpace(p.Users[i].Hash)
	}
}

func (p *SitePassword) validate() error {
	if len(p.Users) == 0 {
		return errors.New("password needs at least one user")
	}
	if len(p.Users) > MaxPasswordUsers {
		return fmt.Errorf("password can have at most %d users", MaxPasswordUsers)
	}
	seen := map[string]bool{}
	for _, u := range p.Users {
		switch {
		case u.Name == "" || len(u.Name) > 64:
			return errors.New("password user names must be 1 to 64 characters")
		case strings.ContainsAny(u.Name, ":\r\n"):
			return fmt.Errorf("password user name %q can't contain a colon", u.Name)
		case seen[strings.ToLower(u.Name)]:
			return fmt.Errorf("password user %q is listed twice", u.Name)
		case !IsBcryptHash(u.Hash):
			return fmt.Errorf("password user %q needs a bcrypt hash (run hostwall hash-password)", u.Name)
		}
		seen[strings.ToLower(u.Name)] = true
	}
	for _, pa := range p.Paths {
		if pa == "" || !strings.HasPrefix(pa, "/") {
			return fmt.Errorf("password paths start with /, not %q", pa)
		}
	}
	return nil
}

// IsBcryptHash reports whether h looks like a bcrypt hash.
func IsBcryptHash(h string) bool {
	return len(h) == 60 && (strings.HasPrefix(h, "$2a$") || strings.HasPrefix(h, "$2b$") || strings.HasPrefix(h, "$2y$"))
}

// Covers reports whether the gate covers a cleaned request path, in any
// case.
func (p *SitePassword) Covers(reqPath string) bool {
	if p == nil {
		return false
	}
	if len(p.Paths) == 0 {
		return true
	}
	// Any case: some apps (IIS, for one) treat /ADMIN as /admin.
	reqPath = strings.ToLower(reqPath)
	for _, pa := range p.Paths {
		pa = strings.ToLower(pa)
		if pa == "/" || reqPath == pa || strings.HasPrefix(reqPath, pa+"/") {
			return true
		}
	}
	return false
}

// Bot actions.
const (
	BotAllow = "allow"
	BotBlock = "block"
)

// SiteBots controls well-known crawlers on a site.
type SiteBots struct {
	// AICrawlers is "allow" (default) or "block" for AI crawlers and
	// assistants such as GPTBot, ClaudeBot and PerplexityBot.
	AICrawlers string `yaml:"ai_crawlers,omitempty" json:"ai_crawlers"`
	// SEOTools is "allow" (default) or "block" for SEO crawlers such as
	// AhrefsBot and SemrushBot.
	SEOTools string `yaml:"seo_tools,omitempty" json:"seo_tools"`
	// FakeBots is "block" (default) or "allow" for requests that claim to
	// be a search engine but don't come from it.
	FakeBots string `yaml:"fake_bots,omitempty" json:"fake_bots"`
}

func (b *SiteBots) normalize() {
	b.AICrawlers, b.SEOTools, b.FakeBots = lower(b.AICrawlers), lower(b.SEOTools), lower(b.FakeBots)
	if b.AICrawlers == "" {
		b.AICrawlers = BotAllow
	}
	if b.SEOTools == "" {
		b.SEOTools = BotAllow
	}
	if b.FakeBots == "" {
		b.FakeBots = BotBlock
	}
}

func (b SiteBots) validate() error {
	for name, v := range map[string]string{"ai_crawlers": b.AICrawlers, "seo_tools": b.SEOTools, "fake_bots": b.FakeBots} {
		if v != "" && v != BotAllow && v != BotBlock {
			return fmt.Errorf("bots.%s must be allow or block, not %q", name, v)
		}
	}
	return nil
}

// Site challenge settings.
const (
	ChallengeOff = "off" // only access rules can ask for a check
	ChallengeAll = "all" // every visitor is checked once per valid_for
)

// SiteDefaults apply to sites that don't set a value.
type SiteDefaults struct {
	Mode     string `yaml:"mode" json:"mode"`
	Paranoia int    `yaml:"paranoia" json:"paranoia"`
	Fail     string `yaml:"fail" json:"fail"`
	Headers  string `yaml:"headers" json:"headers"`
	Compress *bool  `yaml:"compress" json:"compress"` // gzip text responses (default true)
}

// Site is one protected website or API.
type Site struct {
	Domain   string     `yaml:"domain" json:"domain"`
	Aliases  []string   `yaml:"aliases,omitempty" json:"aliases"`
	Upstream StringList `yaml:"upstream" json:"upstream"`
	Mode     string     `yaml:"mode,omitempty" json:"mode"`
	Paranoia int        `yaml:"paranoia,omitempty" json:"paranoia"`
	// App is the application the site runs ("wordpress", "magento", ...),
	// which turns on rules made for it; "" is any other app.
	App  string `yaml:"app,omitempty" json:"app"`
	Fail string `yaml:"fail,omitempty" json:"fail"` // "open" or "closed"
	TLS  string `yaml:"tls,omitempty" json:"tls"`   // "auto" (Let's Encrypt), "custom" (your own certificate) or "off"
	// CertFile and KeyFile are your own certificate (PEM, with any
	// intermediates) and its private key, for tls: custom. Without them, a
	// certificate uploaded in the dashboard is used.
	CertFile string `yaml:"cert,omitempty" json:"cert,omitempty"`
	KeyFile  string `yaml:"key,omitempty" json:"key,omitempty"`
	Headers  string `yaml:"headers,omitempty" json:"headers"`             // "basic", "strict" or "off"
	Compress *bool  `yaml:"compress,omitempty" json:"compress,omitempty"` // gzip text responses

	// SkipPaths are path prefixes that are never inspected, e.g. "/healthz".
	SkipPaths []string `yaml:"skip_paths,omitempty" json:"skip_paths"`
	// InspectStatic inspects static files (images, CSS, JS) too. By default
	// plain GET requests for them skip the WAF.
	InspectStatic bool `yaml:"inspect_static,omitempty" json:"inspect_static"`
	// LogRequests adds this site's requests to the request log (default true).
	LogRequests *bool `yaml:"log_requests,omitempty" json:"log_requests,omitempty"`
	// RateLimit is the most requests one IP address may make per minute;
	// more get status 429 (block mode) or are recorded (monitor mode). 0 is off.
	RateLimit int `yaml:"rate_limit,omitempty" json:"rate_limit"`
	// RateLimits are stricter limits for paths, such as a login page. Each
	// is counted on its own, per IP address.
	RateLimits []RateLimitRule `yaml:"rate_limits,omitempty" json:"rate_limits"`
	// Challenge "all" checks every visitor before they reach the site (see
	// the top-level challenge settings); "off" (default) leaves it to access
	// rules.
	Challenge string `yaml:"challenge,omitempty" json:"challenge"`
	// FloodThreshold turns on flood protection: when the site gets more
	// requests than this in one second, it checks every visitor for a while.
	// 0 is off.
	FloodThreshold int `yaml:"flood_threshold,omitempty" json:"flood_threshold"`
	// Bots says what to do with AI crawlers, SEO crawlers and fake bots.
	Bots SiteBots `yaml:"bots,omitempty" json:"bots"`
	// Password asks visitors for a user name and password before they reach
	// the site, or some of its paths. Nil: no password.
	Password *SitePassword `yaml:"password,omitempty" json:"password,omitempty"`

	// Reverse proxy settings.

	// HostHeader is the Host header sent to the app: "" keeps the visitor's
	// host, "upstream" uses the host of the app address, anything else is
	// sent as written.
	HostHeader string `yaml:"host_header,omitempty" json:"host_header"`
	// TLSSkipVerify accepts any certificate from an https:// app address,
	// for apps with a self-signed certificate.
	TLSSkipVerify bool `yaml:"tls_skip_verify,omitempty" json:"tls_skip_verify"`
	// Timeout is how many seconds to wait for the app to start answering;
	// 0 waits as long as the visitor does.
	Timeout int `yaml:"timeout,omitempty" json:"timeout"`
	// MaxBody is the largest request body accepted, e.g. "50MB"; "" is no
	// limit. Bigger requests get status 413.
	MaxBody string `yaml:"max_body,omitempty" json:"max_body"`
	// LoadBalance picks the app address for each request when there are
	// several: "round_robin" (default) or "ip_hash" (the same visitor always
	// goes to the same address).
	LoadBalance string `yaml:"load_balance,omitempty" json:"load_balance"`
	// HealthCheck asks each app address for a page now and then, and sends
	// no traffic to an address that stops answering. Nil only notices
	// addresses that refuse connections.
	HealthCheck *HealthCheck `yaml:"health_check,omitempty" json:"health_check,omitempty"`
	// Redirects send visitors from one address to another before the
	// request reaches the app.
	Redirects []Redirect `yaml:"redirects,omitempty" json:"redirects"`
	// CORS lets web pages on other sites call this one; nil leaves CORS
	// to the app.
	CORS *CORS `yaml:"cors,omitempty" json:"cors,omitempty"`
	// ErrorPages replace HostWall's own pages with your HTML files: page
	// kind ("blocked", "unavailable", ...) -> path, relative to the config
	// file. Pages can also be set in the dashboard.
	ErrorPages map[string]string `yaml:"error_pages,omitempty" json:"error_pages,omitempty"`
	// RequestHeaders and ResponseHeaders change headers on the way to the
	// app and back: "Name: value" sets a header, "-Name" removes it.
	RequestHeaders  []string `yaml:"request_headers,omitempty" json:"request_headers"`
	ResponseHeaders []string `yaml:"response_headers,omitempty" json:"response_headers"`

	Source string `yaml:"-" json:"source"`
	// Overrides lists the settings changed in the dashboard for a site from
	// the config file.
	Overrides []string `yaml:"-" json:"overrides,omitempty"`
}

// LogRequestsOn reports whether the site's requests go to the request log.
func (s Site) LogRequestsOn() bool { return s.LogRequests == nil || *s.LogRequests }

// SkipInspection reports whether a cleaned URL path is under a skip path.
func (s Site) SkipInspection(cleanPath string) bool {
	for _, p := range s.SkipPaths {
		if cleanPath == p || strings.HasPrefix(cleanPath, p+"/") {
			return true
		}
	}
	return false
}

// Hosts returns the primary domain and all aliases.
func (s Site) Hosts() []string {
	return append([]string{s.Domain}, s.Aliases...)
}

// StringList accepts either a single string or a list in YAML.
type StringList []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = StringList{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*l = list
	return nil
}

// ByteSize accepts sizes like "1MB", "512KB" or a plain number of bytes.
type ByteSize int64

// UnmarshalYAML implements yaml.Unmarshaler.
func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseByteSize(n.Value)
	if err != nil {
		return err
	}
	*b = ByteSize(v)
	return nil
}

// ParseByteSize parses "10MB", "512KB", "1GB" or a number of bytes.
func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suffix) {
			mult = u.mult
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			break
		}
	}
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("size %q is too large", s)
	}
	return n * mult, nil
}

// DefaultConfigPath is where hostwall looks for its config file.
func DefaultConfigPath() string {
	if p := os.Getenv("HOSTWALL_CONFIG"); p != "" {
		return p
	}
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(programData(), "hostwall", "hostwall.yaml")
	case "darwin":
		return "/usr/local/etc/hostwall/hostwall.yaml"
	default:
		return "/etc/hostwall/hostwall.yaml"
	}
}

// DefaultDataDir is where hostwall stores its data.
func DefaultDataDir() string {
	if p := os.Getenv("HOSTWALL_DATA"); p != "" {
		return p
	}
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(programData(), "hostwall", "data")
	case "darwin":
		return "/usr/local/var/hostwall"
	default:
		return "/var/lib/hostwall"
	}
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// Default returns a configuration with every default applied and no sites.
func Default() *Config {
	c := &Config{}
	c.applyDefaults()
	return c
}

// Load reads the YAML file at path. A missing file is not an error: the
// defaults are returned and Path stays empty. Unknown keys are rejected so
// typos fail loudly instead of silently weakening protection.
func Load(path string) (*Config, error) {
	c := &Config{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		c.Path = path
	}
	c.applyDefaults()
	for i := range c.Sites {
		c.Sites[i].Source = SourceFile
	}
	if err := c.Validate(); err != nil {
		if c.Path != "" {
			return nil, fmt.Errorf("%s: %w", c.Path, err)
		}
		return nil, err
	}
	return c, nil
}

func (c *Config) applyDefaults() {
	s := &c.Server
	if s.HTTP == "" {
		s.HTTP = ":80"
	}
	if s.HTTPS == "" {
		s.HTTPS = ":443"
	}
	if s.Dashboard == "" {
		s.Dashboard = "127.0.0.1:9443"
		if v := os.Getenv("HOSTWALL_DASHBOARD"); v != "" { // set by the Docker image
			s.Dashboard = v
		}
	}
	if s.DashboardTLS == nil {
		t := true
		s.DashboardTLS = &t
	}
	if s.HTTP3 == nil {
		t := true
		s.HTTP3 = &t
	}
	if s.DataDir == "" {
		s.DataDir = DefaultDataDir()
	}
	if s.BodyInspect == 0 {
		s.BodyInspect = 1 << 20 // 1 MB inspected; larger bodies are inspected partially
	}
	if s.EventRetention == 0 {
		s.EventRetention = 30
	}
	if s.RequestLog == nil {
		t := true
		s.RequestLog = &t
	}
	if s.RequestLogDays == 0 {
		s.RequestLogDays = 3
	}
	if s.UpdateCheck == nil {
		t := true
		s.UpdateCheck = &t
	}
	s.GeoIP = strings.TrimSpace(s.GeoIP)
	if s.GeoIP == "" || strings.EqualFold(s.GeoIP, "auto") {
		s.GeoIP = "auto"
	} else if strings.EqualFold(s.GeoIP, "off") {
		s.GeoIP = "off"
	}
	s.ASN = strings.TrimSpace(s.ASN)
	if s.ASN == "" || strings.EqualFold(s.ASN, "auto") {
		s.ASN = "auto"
	} else if strings.EqualFold(s.ASN, "off") {
		s.ASN = "off"
	}
	c.Challenge.Normalize()
	if c.Bans == nil {
		b := DefaultBans
		c.Bans = &b
	}
	c.Bans.Normalize()
	d := &c.Defaults
	d.Mode, d.Fail, d.Headers = lower(d.Mode), lower(d.Fail), lower(d.Headers)
	if d.Mode == "" {
		d.Mode = ModeMonitor
	}
	if d.Paranoia == 0 {
		d.Paranoia = 1
	}
	if d.Fail == "" {
		d.Fail = "open"
	}
	if d.Headers == "" {
		d.Headers = "basic"
	}
	if d.Compress == nil {
		t := true
		d.Compress = &t
	}
}

// CompressOn reports whether responses for the site are gzip-compressed.
func (s Site) CompressOn() bool { return s.Compress == nil || *s.Compress }

// Normalize fills a site's empty fields from the defaults and cleans values.
func (c *Config) Normalize(s *Site) {
	s.Domain = normHost(s.Domain)
	for i, a := range s.Aliases {
		s.Aliases[i] = normHost(a)
	}
	for i, u := range s.Upstream {
		s.Upstream[i] = strings.TrimSpace(u)
	}
	s.Mode, s.Fail, s.Headers, s.TLS = lower(s.Mode), lower(s.Fail), lower(s.Headers), lower(s.TLS)
	if s.Mode == "" {
		s.Mode = c.Defaults.Mode
	}
	if s.Paranoia == 0 {
		s.Paranoia = c.Defaults.Paranoia
	}
	if s.Fail == "" {
		s.Fail = c.Defaults.Fail
	}
	if s.Headers == "" {
		s.Headers = c.Defaults.Headers
	}
	s.CertFile, s.KeyFile = strings.TrimSpace(s.CertFile), strings.TrimSpace(s.KeyFile)
	if s.TLS == "" {
		s.TLS = TLSAuto
		if s.CertFile != "" {
			s.TLS = TLSCustom
		}
	}
	if s.Compress == nil && c.Defaults.Compress != nil {
		v := *c.Defaults.Compress
		s.Compress = &v
	}
	s.SkipPaths = cleanSkipPaths(s.SkipPaths)
	s.HostHeader = strings.TrimSpace(s.HostHeader)
	s.MaxBody = strings.TrimSpace(s.MaxBody)
	s.LoadBalance = lower(s.LoadBalance)
	s.App = lower(s.App)
	s.RateLimits = cleanRateLimits(s.RateLimits)
	s.Bots.normalize()
	if s.Password != nil {
		if len(s.Password.Users) == 0 && len(s.Password.Paths) == 0 {
			s.Password = nil
		} else {
			s.Password.normalize()
		}
	}
	if s.Challenge = lower(s.Challenge); s.Challenge == "" {
		s.Challenge = ChallengeOff
	}
	if s.LoadBalance == "" {
		s.LoadBalance = LBRoundRobin
	}
	s.Redirects = normalizeRedirects(s.Redirects)
	s.CORS = normalizeCORS(s.CORS)
	if s.HealthCheck != nil {
		s.HealthCheck.Path = strings.TrimSpace(s.HealthCheck.Path)
		if s.HealthCheck.Path == "" {
			s.HealthCheck = nil
		} else if s.HealthCheck.Interval == 0 {
			s.HealthCheck.Interval = DefaultHealthInterval
		}
	}
	s.RequestHeaders = cleanLines(s.RequestHeaders)
	s.ResponseHeaders = cleanLines(s.ResponseHeaders)
}

func cleanLines(in []string) []string {
	var out []string
	for _, l := range in {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// RateLimitRule limits how often one IP address may request a path.
type RateLimitRule struct {
	// Path matches itself and everything below it, like skip_paths.
	Path     string `yaml:"path" json:"path"`
	Requests int    `yaml:"requests" json:"requests"`
	// Per is the window: "second", "minute" (default) or "hour".
	Per string `yaml:"per,omitempty" json:"per"`
	// Methods limits the rule to some request methods, e.g. [POST]; empty
	// means all.
	Methods []string `yaml:"methods,omitempty" json:"methods"`
}

// Rate limit windows.
var rateWindows = map[string]int64{"second": 1, "minute": 60, "hour": 3600}

// WindowSeconds returns the length of the rule's window.
func (r RateLimitRule) WindowSeconds() int64 { return rateWindows[r.Per] }

// MatchesPath reports whether a cleaned request path is under the rule's path.
func (r RateLimitRule) MatchesPath(cleanPath string) bool {
	return r.Path == "/" || cleanPath == r.Path || strings.HasPrefix(cleanPath, r.Path+"/")
}

// MatchesMethod reports whether the rule applies to a request method.
func (r RateLimitRule) MatchesMethod(m string) bool {
	if len(r.Methods) == 0 {
		return true
	}
	for _, x := range r.Methods {
		if x == m {
			return true
		}
	}
	return false
}

func cleanRateLimits(in []RateLimitRule) []RateLimitRule {
	var out []RateLimitRule
	for _, r := range in {
		r.Path = strings.TrimSpace(r.Path)
		if r.Path != "/" {
			r.Path = strings.TrimSuffix(r.Path, "/")
		}
		r.Per = lower(r.Per)
		if r.Per == "" {
			r.Per = "minute"
		}
		var ms []string
		for _, m := range r.Methods {
			if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
				ms = append(ms, m)
			}
		}
		r.Methods = ms
		out = append(out, r)
	}
	return out
}

// Load balancing methods.
const (
	LBRoundRobin = "round_robin"
	LBIPHash     = "ip_hash"
)

// HeaderRule is one parsed request_headers or response_headers line.
type HeaderRule struct {
	Name   string // canonical header name
	Value  string
	Remove bool
}

// headers HostWall manages itself, which header rules can't touch.
var reservedHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Upgrade": true, "Te": true, "Trailer": true, "Keep-Alive": true,
}

// ParseHeaderRules parses "Name: value" and "-Name" lines.
func ParseHeaderRules(lines []string) ([]HeaderRule, error) {
	if len(lines) > 30 {
		return nil, errors.New("at most 30 header changes")
	}
	var out []HeaderRule
	for _, l := range lines {
		var r HeaderRule
		if name, ok := strings.CutPrefix(l, "-"); ok {
			r.Name, r.Remove = strings.TrimSpace(name), true
		} else {
			name, value, found := strings.Cut(l, ":")
			if !found {
				return nil, fmt.Errorf("header %q must look like \"Name: value\", or \"-Name\" to remove it", l)
			}
			r.Name, r.Value = strings.TrimSpace(name), strings.TrimSpace(value)
		}
		if !validHeaderName(r.Name) {
			return nil, fmt.Errorf("%q is not a valid header name", r.Name)
		}
		if strings.ContainsAny(r.Value, "\r\n\x00") || len(r.Value) > 1024 {
			return nil, fmt.Errorf("the value of header %s is not valid", r.Name)
		}
		r.Name = http.CanonicalHeaderKey(r.Name)
		if reservedHeaders[r.Name] {
			return nil, fmt.Errorf("the %s header is managed by HostWall and can't be changed", r.Name)
		}
		out = append(out, r)
	}
	return out, nil
}

func validHeaderName(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// MaxBodyBytes returns the request body limit in bytes; 0 is no limit.
func (s Site) MaxBodyBytes() int64 {
	if s.MaxBody == "" {
		return 0
	}
	n, err := ParseByteSize(s.MaxBody)
	if err != nil {
		return 0
	}
	return n
}

func cleanSkipPaths(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		p = path.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

var hostRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHost reports whether h is a valid hostname or IP address for a site.
func ValidHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	return len(h) <= 253 && hostRe.MatchString(h)
}

// Validate checks the server settings and every site.
func (c *Config) Validate() error {
	var errs []error
	for _, l := range []struct{ name, addr string }{
		{"server.http", c.Server.HTTP}, {"server.https", c.Server.HTTPS}, {"server.dashboard", c.Server.Dashboard},
	} {
		if l.addr == "off" {
			continue
		}
		if _, _, err := net.SplitHostPort(l.addr); err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not host:port", l.name, l.addr))
		}
	}
	if err := dashboardExposure(c.Server.Dashboard, c.Server.DashboardTLS); err != nil {
		errs = append(errs, err)
	}
	if c.Server.Metrics != "" {
		if _, _, err := net.SplitHostPort(c.Server.Metrics); err != nil {
			errs = append(errs, fmt.Errorf("server.metrics: %q is not host:port", c.Server.Metrics))
		}
	}
	if _, err := ParseTrustedProxies(c.Server.TrustedProxies); err != nil {
		errs = append(errs, fmt.Errorf("server.trusted_proxies: %w", err))
	}
	if c.Server.EventRetention < 1 || c.Server.EventRetention > 3650 {
		errs = append(errs, fmt.Errorf("server.event_retention_days must be between 1 and 3650, not %d", c.Server.EventRetention))
	}
	if c.Server.RequestLogDays < 1 || c.Server.RequestLogDays > 90 {
		errs = append(errs, fmt.Errorf("server.request_log_days must be between 1 and 90, not %d", c.Server.RequestLogDays))
	}
	if g := c.Server.GeoIP; g != "auto" && g != "off" && !strings.HasSuffix(strings.ToLower(g), ".mmdb") {
		errs = append(errs, fmt.Errorf("server.geoip must be auto, off or the path of a .mmdb file, not %q", g))
	}
	if a := c.Server.ASN; a != "auto" && a != "off" && !strings.HasSuffix(strings.ToLower(a), ".mmdb") {
		errs = append(errs, fmt.Errorf("server.asn must be auto, off or the path of a .mmdb file, not %q", a))
	}
	if c.Server.BodyInspect < 1024 {
		errs = append(errs, fmt.Errorf("server.body_inspect_limit must be at least 1KB"))
	}
	if d := c.TLS.DNS; d != nil {
		if err := d.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.Challenge.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.Alerts.Validate(); err != nil {
		errs = append(errs, err)
	}
	if c.Bans != nil {
		if err := c.Bans.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := validateSiteFields(c.Defaults); err != nil {
		errs = append(errs, fmt.Errorf("defaults: %w", err))
	}
	if err := ValidateSites(c, c.Sites); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ValidateSites normalises and checks a list of sites, including that no
// hostname is used twice.
func ValidateSites(c *Config, sites []Site) error {
	var errs []error
	seen := map[string]string{}
	for i := range sites {
		s := &sites[i]
		c.Normalize(s)
		if err := ValidateSite(s); err != nil {
			errs = append(errs, fmt.Errorf("site %q: %w", s.Domain, err))
			continue
		}
		for _, h := range s.Hosts() {
			if other, ok := seen[h]; ok {
				errs = append(errs, fmt.Errorf("site %q: hostname %q is already used by site %q", s.Domain, h, other))
			}
			seen[h] = s.Domain
		}
	}
	return errors.Join(errs...)
}

// ValidateSite checks one normalised site.
func ValidateSite(s *Site) error {
	if s.Domain == "" {
		return errors.New("domain is required")
	}
	for _, h := range s.Hosts() {
		if !ValidHost(h) {
			return fmt.Errorf("%q is not a valid hostname", h)
		}
	}
	if len(s.Upstream) == 0 {
		return errors.New("upstream is required")
	}
	for _, u := range s.Upstream {
		if _, err := ParseUpstream(u); err != nil {
			return err
		}
	}
	if s.TLS != TLSAuto && s.TLS != TLSOff && s.TLS != TLSCustom {
		return fmt.Errorf("tls must be auto, custom or off, not %q", s.TLS)
	}
	if (s.CertFile == "") != (s.KeyFile == "") {
		return errors.New("cert and key go together: set both, or neither to use a certificate uploaded in the dashboard")
	}
	if s.CertFile != "" && s.TLS != TLSCustom {
		return fmt.Errorf("cert and key need tls: custom, not %q", s.TLS)
	}
	if len(s.SkipPaths) > 50 {
		return errors.New("skip_paths can have at most 50 entries")
	}
	for _, p := range s.SkipPaths {
		if p == "/" {
			return errors.New(`skip_paths can't contain "/" (that skips everything; use mode: off instead)`)
		}
		if strings.ContainsAny(p, "*?#") || len(p) > 200 {
			return fmt.Errorf("skip path %q must be a plain path prefix such as /healthz", p)
		}
	}
	if err := validateProxyFields(s); err != nil {
		return err
	}
	return validateSiteFields(SiteDefaults{Mode: s.Mode, Paranoia: s.Paranoia, Fail: s.Fail, Headers: s.Headers})
}

func validateProxyFields(s *Site) error {
	if s.HostHeader != "" && s.HostHeader != "upstream" && !ValidHost(strings.TrimSuffix(hostOnly(s.HostHeader), ".")) {
		return fmt.Errorf("host_header %q must be a hostname, or \"upstream\"", s.HostHeader)
	}
	if s.Timeout < 0 || s.Timeout > 3600 {
		return fmt.Errorf("timeout must be 0 to 3600 seconds, not %d", s.Timeout)
	}
	if s.MaxBody != "" {
		n, err := ParseByteSize(s.MaxBody)
		if err != nil {
			return fmt.Errorf("max_body: %w", err)
		}
		if n < 1<<10 {
			return fmt.Errorf("max_body must be at least 1KB")
		}
	}
	if s.LoadBalance != LBRoundRobin && s.LoadBalance != LBIPHash {
		return fmt.Errorf("load_balance must be round_robin or ip_hash, not %q", s.LoadBalance)
	}
	if err := validateRedirects(s); err != nil {
		return err
	}
	if err := validateCORS(s.CORS); err != nil {
		return err
	}
	if err := validateErrorPages(s.ErrorPages); err != nil {
		return err
	}
	if hc := s.HealthCheck; hc != nil {
		if !strings.HasPrefix(hc.Path, "/") || strings.ContainsAny(hc.Path, " \t\r\n#") {
			return fmt.Errorf("health_check.path must be a path like /healthz, not %q", hc.Path)
		}
		if hc.Interval < 2 || hc.Interval > 3600 {
			return fmt.Errorf("health_check.interval must be 2 to 3600 seconds, not %d", hc.Interval)
		}
	}
	if err := validateApp(s.App); err != nil {
		return err
	}
	if s.RateLimit != 0 && (s.RateLimit < 10 || s.RateLimit > 1000000) {
		return fmt.Errorf("rate_limit must be 0 (off) or 10 to 1000000 requests a minute, not %d", s.RateLimit)
	}
	if len(s.RateLimits) > 20 {
		return errors.New("rate_limits can have at most 20 rules")
	}
	if s.Password != nil {
		if err := s.Password.validate(); err != nil {
			return err
		}
	}
	if err := s.Bots.validate(); err != nil {
		return err
	}
	if s.FloodThreshold != 0 && (s.FloodThreshold < 10 || s.FloodThreshold > 10000000) {
		return fmt.Errorf("flood_threshold must be 0 (off) or 10 to 10000000 requests a second, not %d", s.FloodThreshold)
	}
	if s.Challenge != "" && s.Challenge != ChallengeOff && s.Challenge != ChallengeAll {
		return fmt.Errorf("challenge must be off or all, not %q", s.Challenge)
	}
	seenLimit := map[string]bool{}
	for _, r := range s.RateLimits {
		if !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "*?# ") || len(r.Path) > 200 {
			return fmt.Errorf("rate limit path %q must be a plain path such as /login", r.Path)
		}
		if r.Requests < 1 || r.Requests > 1000000 {
			return fmt.Errorf("rate limit for %s: requests must be 1 to 1000000, not %d", r.Path, r.Requests)
		}
		if r.WindowSeconds() == 0 {
			return fmt.Errorf("rate limit for %s: per must be second, minute or hour, not %q", r.Path, r.Per)
		}
		for _, m := range r.Methods {
			if !validHeaderName(m) || strings.ContainsAny(m, "-_") {
				return fmt.Errorf("rate limit for %s: %q is not an HTTP method", r.Path, m)
			}
		}
		key := r.Path + " " + strings.Join(r.Methods, ",")
		if seenLimit[key] {
			return fmt.Errorf("there are two rate limits for %s; keep one", r.Path)
		}
		seenLimit[key] = true
	}
	if _, err := ParseHeaderRules(s.RequestHeaders); err != nil {
		return fmt.Errorf("request_headers: %w", err)
	}
	if _, err := ParseHeaderRules(s.ResponseHeaders); err != nil {
		return fmt.Errorf("response_headers: %w", err)
	}
	return nil
}

// hostOnly strips a port from a host header value.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func validateSiteFields(f SiteDefaults) error {
	switch f.Mode {
	case ModeMonitor, ModeBlock, ModeOff:
	default:
		return fmt.Errorf("mode must be monitor, block or off, not %q", f.Mode)
	}
	if f.Paranoia < 1 || f.Paranoia > 4 {
		return fmt.Errorf("paranoia must be 1 to 4, not %d", f.Paranoia)
	}
	if f.Fail != "open" && f.Fail != "closed" {
		return fmt.Errorf("fail must be open or closed, not %q", f.Fail)
	}
	switch f.Headers {
	case "basic", "strict", "off":
	default:
		return fmt.Errorf("headers must be basic, strict or off, not %q", f.Headers)
	}
	return nil
}

// ParseUpstream turns "localhost:3000", "http://10.0.0.5:8080" or
// "https://app.internal" into a URL. A missing scheme means http.
func ParseUpstream(s string) (*url.URL, error) {
	raw := s
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("upstream %q is not a valid address", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("upstream %q must use http or https", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("upstream %q must not contain a query, fragment or credentials", raw)
	}
	return u, nil
}

// Resolve returns p, a path from the config file, relative to the file's
// directory when it isn't absolute.
func (c *Config) Resolve(p string) string {
	if p == "" || filepath.IsAbs(p) || c.Path == "" {
		return p
	}
	return filepath.Join(filepath.Dir(c.Path), p)
}

// dashboardExposure refuses a dashboard that other machines can reach over
// plain HTTP: the password and session cookie would cross the network
// unencrypted. Without HTTPS it must listen on a loopback address (reach it
// with an SSH tunnel, or put your own HTTPS proxy on the same machine).
func dashboardExposure(addr string, tlsOn *bool) error {
	if addr == "off" || tlsOn == nil || *tlsOn {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil // reported by the host:port check
	}
	if host == "localhost" {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return nil
	}
	return fmt.Errorf("server.dashboard: %q is reachable from other machines but dashboard_tls is off; "+
		"turn dashboard_tls on, or listen on 127.0.0.1 and use an SSH tunnel", addr)
}
