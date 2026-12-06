package dashboard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
	"github.com/hostwall/hostwall/internal/tlsmgr"
)

// certInput is your own certificate as the site form sends it: PEM text.
type certInput struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// certInfo describes a site's own certificate for the site page. The
// private key is never sent.
type certInfo struct {
	Source     string    `json:"source"` // "file" or "upload"; "" when there is none yet
	File       string    `json:"file,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	NotBefore  time.Time `json:"not_before,omitzero"`
	NotAfter   time.Time `json:"not_after,omitzero"`
	Names      []string  `json:"names"`   // the names the certificate is for
	Covers     []string  `json:"covers"`  // the site's hostnames it covers
	Missing    []string  `json:"missing"` // the site's hostnames it doesn't
	UploadedBy string    `json:"uploaded_by,omitempty"`
	UploadedAt time.Time `json:"uploaded_at,omitzero"`
	Error      string    `json:"error,omitempty"`
}

func siteHosts(st config.Site) []string {
	out := []string{}
	for _, h := range st.Hosts() {
		if h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// checkCert parses a certificate for a site and checks that it can be
// used: the key matches, it hasn't expired and it covers at least one of
// the site's hostnames.
func checkCert(in *certInput, hosts []string, now time.Time) (*tls.Certificate, error) {
	if strings.TrimSpace(in.Cert) == "" || strings.TrimSpace(in.Key) == "" {
		return nil, errors.New("add both the certificate and its private key")
	}
	if len(in.Cert) > 1<<20 || len(in.Key) > 1<<20 {
		return nil, errors.New("the certificate or key is too large")
	}
	c, err := tlsmgr.ParsePair([]byte(in.Cert), []byte(in.Key))
	if err != nil {
		return nil, err
	}
	if now.After(c.Leaf.NotAfter) {
		return nil, fmt.Errorf("this certificate expired on %s", c.Leaf.NotAfter.Format("2 January 2006"))
	}
	for _, h := range hosts {
		if tlsmgr.Covers(c, h) {
			return c, nil
		}
	}
	return nil, fmt.Errorf("this certificate is for %s, not for %s", strings.Join(certNames(c), ", "), strings.Join(hosts, ", "))
}

func certNames(c *tls.Certificate) []string {
	names := append([]string{}, c.Leaf.DNSNames...)
	for _, ip := range c.Leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && c.Leaf.Subject.CommonName != "" {
		names = append(names, c.Leaf.Subject.CommonName)
	}
	return names
}

func describeCert(c *tls.Certificate, hosts []string) certInfo {
	info := certInfo{Subject: c.Leaf.Subject.CommonName, Issuer: c.Leaf.Issuer.CommonName,
		NotBefore: c.Leaf.NotBefore, NotAfter: c.Leaf.NotAfter, Names: certNames(c), Covers: []string{}, Missing: []string{}}
	if info.Issuer == "" && len(c.Leaf.Issuer.Organization) > 0 {
		info.Issuer = c.Leaf.Issuer.Organization[0]
	}
	for _, h := range hosts {
		if tlsmgr.Covers(c, h) {
			info.Covers = append(info.Covers, h)
		} else {
			info.Missing = append(info.Missing, h)
		}
	}
	return info
}

// siteCertInfo describes the own certificate of a site with tls: custom.
func (s *Server) siteCertInfo(ctx context.Context, cfg *config.Config, st config.Site) *certInfo {
	if st.TLS != config.TLSCustom {
		return nil
	}
	hosts := siteHosts(st)
	empty := &certInfo{Names: []string{}, Covers: []string{}, Missing: hosts}
	if st.CertFile != "" {
		empty.Source, empty.File = "file", st.CertFile
		certPEM, err := os.ReadFile(cfg.Resolve(st.CertFile))
		if err != nil {
			empty.Error = err.Error()
			return empty
		}
		keyPEM, err := os.ReadFile(cfg.Resolve(st.KeyFile))
		if err != nil {
			empty.Error = err.Error()
			return empty
		}
		c, err := tlsmgr.ParsePair(certPEM, keyPEM)
		if err != nil {
			empty.Error = err.Error()
			return empty
		}
		info := describeCert(c, hosts)
		info.Source, info.File = "file", st.CertFile
		return &info
	}
	up, err := s.o.DB.SiteCert(ctx, st.Domain)
	if err != nil || up == nil {
		return empty
	}
	c, err := tlsmgr.ParsePair([]byte(up.Cert), []byte(up.Key))
	if err != nil {
		empty.Source, empty.Error = "upload", err.Error()
		return empty
	}
	info := describeCert(c, hosts)
	info.Source, info.UploadedBy, info.UploadedAt = "upload", up.UploadedBy, up.UploadedAt
	return &info
}

// applyCert checks and stores a certificate sent with a site (target is
// the site as it will be saved), and makes sure a site with tls: custom
// has one. It writes the error response and returns false on failure.
func (s *Server) applyCert(w http.ResponseWriter, r *http.Request, u storage.User, target config.Site, in *certInput) bool {
	tlsMode := strings.ToLower(strings.TrimSpace(target.TLS))
	if in != nil && tlsMode != config.TLSCustom {
		writeError(w, http.StatusBadRequest, "choose \"Your own certificate\" for HTTPS to add a certificate")
		return false
	}
	if tlsMode != config.TLSCustom {
		return true
	}
	if target.CertFile != "" {
		if in != nil {
			writeError(w, http.StatusConflict, "this site's certificate comes from "+target.CertFile+" in the config file; replace the file instead")
			return false
		}
		return true
	}
	ctx := r.Context()
	if in == nil {
		up, err := s.o.DB.SiteCert(ctx, target.Domain)
		if err != nil {
			s.internalError(w, "database error", err)
			return false
		}
		if up == nil {
			writeError(w, http.StatusBadRequest, "add your certificate and its private key, or choose another HTTPS option")
			return false
		}
		return true
	}
	hosts := siteHosts(target)
	c, err := checkCert(in, hosts, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if err := s.o.DB.SaveSiteCert(ctx, target.Domain, storage.SiteCert{Cert: in.Cert, Key: in.Key, UploadedBy: u.Email, UploadedAt: time.Now().UTC()}); err != nil {
		s.internalError(w, "could not save the certificate", err)
		return false
	}
	info := describeCert(c, hosts)
	details := fmt.Sprintf("issued by %s, valid until %s, for %s", info.Issuer, info.NotAfter.Format("2 Jan 2006"), strings.Join(info.Names, ", "))
	s.audit(r, u.Email, "site.certificate", target.Domain, details)
	return true
}
