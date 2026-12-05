// Package tlsmgr obtains and renews HTTPS certificates automatically with
// ACME (Let's Encrypt by default), using certmagic.
package tlsmgr

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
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
}

// Manager manages certificates for site hostnames.
type Manager struct {
	cfg    *certmagic.Config
	issuer *certmagic.ACMEIssuer
	cache  *certmagic.Cache
	log    *slog.Logger

	mu      sync.Mutex
	managed map[string]bool
	status  map[string]*Status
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
	m.issuer = certmagic.NewACMEIssuer(m.cfg, certmagic.ACMEIssuer{
		CA:     ca,
		Email:  tc.Email,
		Agreed: true,
		Logger: zap.NewNop(),
	})
	m.cfg.Issuers = []certmagic.Issuer{m.issuer}
	return m
}

// Manage starts obtaining and renewing certificates for any hostnames not
// already managed. It returns immediately; progress shows in Status.
func (m *Manager) Manage(ctx context.Context, domains []string) {
	var fresh []string
	m.mu.Lock()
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

// TLSConfig returns the TLS configuration for the HTTPS listener.
func (m *Manager) TLSConfig() *tls.Config {
	tc := m.cfg.TLSConfig()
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

// All returns the status of every managed hostname.
func (m *Manager) All() []Status {
	m.mu.Lock()
	names := make([]string, 0, len(m.managed))
	for d := range m.managed {
		names = append(names, d)
	}
	m.mu.Unlock()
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
	}
	return nil
}
