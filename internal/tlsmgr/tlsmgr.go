// Package tlsmgr obtains and renews HTTPS certificates automatically with
// ACME (Let's Encrypt by default), using certmagic, and serves your own
// certificates for sites that bring one.
package tlsmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/bunny"
	"github.com/libdns/cloudflare"
	"github.com/libdns/desec"
	"github.com/libdns/duckdns"
	"github.com/libdns/gandi"
	"github.com/libdns/godaddy"
	"github.com/libdns/hetzner"
	"github.com/libdns/namecheap"
	"github.com/libdns/ovh"
	"github.com/libdns/porkbun"
	"go.uber.org/zap"

	"github.com/hostwall/hostwall/internal/config"
)

// Status describes the certificate for one hostname.
type Status struct {
	Domain  string    `json:"domain"`
	State   string    `json:"state"` // "valid", "pending", "error", "none"
	Expires time.Time `json:"expires,omitzero"`
	Issuer  string    `json:"issuer,omitempty"`
	Error   string    `json:"error,omitempty"`
	Updated time.Time `json:"updated,omitzero"`
	// Custom is set for your own certificate, which HostWall doesn't renew.
	Custom bool `json:"custom,omitempty"`
}

// Manager manages certificates for site hostnames.
type Manager struct {
	cfg    *certmagic.Config
	issuer *certmagic.ACMEIssuer
	cache  *certmagic.Cache
	log    *slog.Logger

	// OnFailed, when set, is called (in its own goroutine) when getting or
	// renewing a certificate fails.
	OnFailed func(domain, reason string)

	mu      sync.Mutex
	managed map[string]bool
	status  map[string]*Status

	// custom maps a hostname (lower case) to your own certificate.
	custom atomic.Pointer[map[string]*tls.Certificate]
}

// New creates a manager storing certificates under dataDir/certs.
func New(dataDir string, tc config.TLS, log *slog.Logger) *Manager {
	m := &Manager{log: log, managed: map[string]bool{}, status: map[string]*Status{}}
	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return m.cfg, nil },
		Logger:           zap.NewNop(),
	})
	m.cfg = certmagic.New(m.cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: filepath.Join(dataDir, "certs")},
		Logger:  zap.NewNop(),
		OnEvent: m.onEvent,
	})
	ca := certmagic.LetsEncryptProductionCA
	if tc.Staging {
		ca = certmagic.LetsEncryptStagingCA
	}
	if tc.CA != "" {
		ca = tc.CA
	}
	issuer := certmagic.ACMEIssuer{
		CA:     ca,
		Email:  tc.Email,
		Agreed: true,
		Logger: zap.NewNop(),
	}
	if tc.DNS != nil {
		issuer.DNS01Solver = &certmagic.DNS01Solver{DNSManager: certmagic.DNSManager{
			DNSProvider: dnsProvider(tc.DNS),
			Logger:      zap.NewNop(),
		}}
	}
	m.issuer = certmagic.NewACMEIssuer(m.cfg, issuer)
	m.cfg.Issuers = []certmagic.Issuer{m.issuer}
	return m
}

// Manage starts obtaining and renewing certificates for any hostnames not
// already managed. It returns immediately; progress shows in Status.
func (m *Manager) Manage(ctx context.Context, domains []string) {
	var fresh []string
	m.mu.Lock()
	want := make(map[string]bool, len(domains))
	for _, d := range domains {
		want[d] = true
	}
	// Hostnames that left (a deleted site, or one now on its own
	// certificate or off) are no longer reported. A certificate already
	// in the cache stays there until it expires or HostWall restarts.
	for d := range m.managed {
		if !want[d] {
			delete(m.managed, d)
			delete(m.status, d)
		}
	}
	for _, d := range domains {
		if !m.managed[d] {
			m.managed[d] = true
			fresh = append(fresh, d)
			if m.status[d] == nil {
				m.status[d] = &Status{Domain: d, State: "pending", Updated: time.Now()}
			}
		}
	}
	m.mu.Unlock()
	if len(fresh) == 0 {
		return
	}
	if err := m.cfg.ManageAsync(ctx, fresh); err != nil {
		m.log.Error("manage certificates", "domains", fresh, "err", err)
	}
}

// SetCustom replaces your own certificates: hostname -> certificate, with
// the parsed leaf set. They are served before any automatic one.
func (m *Manager) SetCustom(certs map[string]*tls.Certificate) {
	c := make(map[string]*tls.Certificate, len(certs))
	for h, cert := range certs {
		c[strings.ToLower(h)] = cert
	}
	m.custom.Store(&c)
}

func (m *Manager) customFor(host string) *tls.Certificate {
	if p := m.custom.Load(); p != nil {
		return (*p)[strings.ToLower(strings.TrimSuffix(host, "."))]
	}
	return nil
}

// TLSConfig returns the TLS configuration for the HTTPS listener.
func (m *Manager) TLSConfig() *tls.Config {
	tc := m.cfg.TLSConfig()
	auto := tc.GetCertificate
	tc.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := m.customFor(hello.ServerName); c != nil {
			return c, nil
		}
		return auto(hello)
	}
	tc.NextProtos = append([]string{"h2", "http/1.1"}, tc.NextProtos...)
	tc.MinVersion = tls.VersionTLS12
	return tc
}

// HTTPChallengeHandler answers ACME HTTP-01 challenges and passes every
// other request to next.
func (m *Manager) HTTPChallengeHandler(next http.Handler) http.Handler {
	return m.issuer.HTTPChallengeHandler(next)
}

// Status returns the certificate state for a hostname.
func (m *Manager) Status(domain string) Status {
	if c := m.customFor(domain); c != nil && c.Leaf != nil {
		s := Status{Domain: domain, State: "valid", Expires: c.Leaf.NotAfter, Issuer: c.Leaf.Issuer.CommonName, Custom: true}
		if time.Now().After(c.Leaf.NotAfter) {
			s.State, s.Error = "error", "your certificate has expired; upload a new one"
		}
		return s
	}
	m.mu.Lock()
	st, ok := m.status[domain]
	var s Status
	if ok {
		s = *st
	} else {
		s = Status{Domain: domain, State: "none"}
	}
	m.mu.Unlock()
	for _, c := range m.cache.AllMatchingCertificates(domain) {
		if c.Leaf != nil && c.Leaf.NotAfter.After(s.Expires) {
			s.Expires = c.Leaf.NotAfter
			s.Issuer = c.Leaf.Issuer.CommonName
			if time.Now().Before(c.Leaf.NotAfter) {
				s.State = "valid"
				s.Error = ""
			}
		}
	}
	return s
}

// All returns the status of every hostname with an automatic certificate
// or your own.
func (m *Manager) All() []Status {
	m.mu.Lock()
	names := make([]string, 0, len(m.managed))
	for d := range m.managed {
		names = append(names, d)
	}
	m.mu.Unlock()
	if p := m.custom.Load(); p != nil {
		for d := range *p {
			if !slices.Contains(names, d) {
				names = append(names, d)
			}
		}
	}
	sort.Strings(names)
	out := make([]Status, 0, len(names))
	for _, d := range names {
		out = append(out, m.Status(d))
	}
	return out
}

func (m *Manager) onEvent(_ context.Context, event string, data map[string]any) error {
	id, _ := data["identifier"].(string)
	if id == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status[id]
	if st == nil {
		st = &Status{Domain: id}
		m.status[id] = st
	}
	st.Updated = time.Now()
	switch event {
	case "cert_obtaining":
		st.State = "pending"
	case "cert_obtained", "cached_managed_cert":
		st.State = "valid"
		st.Error = ""
		m.log.Info("certificate ready", "domain", id)
	case "cert_failed":
		st.State = "error"
		if err, ok := data["error"].(error); ok {
			st.Error = err.Error()
		}
		m.log.Warn("certificate failed", "domain", id, "err", st.Error)
		if m.OnFailed != nil {
			go m.OnFailed(id, st.Error)
		}
	}
	return nil
}

// ParsePair reads a PEM certificate (with any intermediates) and its
// private key, and checks that they belong together.
func ParsePair(certPEM, keyPEM []byte) (*tls.Certificate, error) {
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "private key does not match"):
			return nil, errors.New("the private key doesn't belong to this certificate")
		case strings.Contains(msg, "failed to find any PEM data in certificate"):
			return nil, errors.New("the certificate isn't in PEM form (it should start with -----BEGIN CERTIFICATE-----)")
		case strings.Contains(msg, "failed to find any PEM data in key"), strings.Contains(msg, "failed to find PEM block with type ending in \"PRIVATE KEY\""):
			return nil, errors.New("the private key isn't in PEM form (it should start with -----BEGIN ... PRIVATE KEY-----)")
		}
		return nil, fmt.Errorf("certificate and key: %v", err)
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// Covers reports whether a certificate is valid for host.
func Covers(c *tls.Certificate, host string) bool {
	return c != nil && c.Leaf != nil && c.Leaf.VerifyHostname(host) == nil
}

// dnsProvider returns the libdns provider for the DNS challenge.
func dnsProvider(d *config.DNSChallenge) certmagic.DNSProvider {
	switch d.Provider {
	case "cloudflare":
		return &cloudflare.Provider{APIToken: d.Token()}
	case "bunny":
		return &bunny.Provider{AccessKey: d.Token()}
	case "desec":
		return &desec.Provider{Token: d.Token()}
	case "digitalocean":
		return newDigitalOcean(d.Token())
	case "duckdns":
		return &duckdns.Provider{APIToken: d.Token()}
	case "gandi":
		return &gandi.Provider{BearerToken: d.Token()}
	case "godaddy":
		return &godaddy.Provider{APIToken: d.Key() + ":" + d.Secret()}
	case "hetzner":
		return &hetzner.Provider{AuthAPIToken: d.Token()}
	case "namecheap":
		return &namecheap.Provider{APIKey: d.Key(), User: d.User}
	case "ovh":
		endpoint := d.Endpoint
		if endpoint == "" {
			endpoint = "ovh-eu"
		}
		return &ovh.Provider{Endpoint: endpoint, ApplicationKey: d.Key(), ApplicationSecret: d.Secret(), ConsumerKey: d.ConsumerKey}
	case "porkbun":
		return &porkbun.Provider{APIKey: d.Key(), APISecretKey: d.Secret()}
	case "route53":
		return newRoute53(d.Key(), d.Secret(), os.Getenv("AWS_SESSION_TOKEN"))
	}
	return nil // refused by config validation
}
