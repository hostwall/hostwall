package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/tlsmgr"
)

// customCerts loads your own certificates for sites with tls: custom:
// from the cert and key files in the config, or else the one uploaded in
// the dashboard. It returns hostname -> certificate for every hostname a
// certificate covers. An unreadable or broken file is an error, so a bad
// config doesn't replace a working one; a missing upload is only a warning.
func (s *Server) customCerts(ctx context.Context, cfg *config.Config, sites []config.Site) (map[string]*tls.Certificate, error) {
	out := map[string]*tls.Certificate{}
	for _, st := range sites {
		if st.TLS != config.TLSCustom {
			continue
		}
		var cert *tls.Certificate
		if st.CertFile != "" {
			certPEM, err := os.ReadFile(cfg.Resolve(st.CertFile))
			if err != nil {
				return nil, fmt.Errorf("site %s: certificate: %w", st.Domain, err)
			}
			keyPEM, err := os.ReadFile(cfg.Resolve(st.KeyFile))
			if err != nil {
				return nil, fmt.Errorf("site %s: private key: %w", st.Domain, err)
			}
			if cert, err = tlsmgr.ParsePair(certPEM, keyPEM); err != nil {
				return nil, fmt.Errorf("site %s: %w", st.Domain, err)
			}
		} else {
			up, err := s.db.SiteCert(ctx, st.Domain)
			if err != nil {
				return nil, err
			}
			if up == nil {
				s.log.Warn("site uses its own certificate but none is uploaded; HTTPS is off for it until you add one", "site", st.Domain)
				continue
			}
			if cert, err = tlsmgr.ParsePair([]byte(up.Cert), []byte(up.Key)); err != nil {
				s.log.Warn("ignoring the uploaded certificate", "site", st.Domain, "err", err)
				continue
			}
		}
		for _, h := range st.Hosts() {
			if tlsmgr.Covers(cert, h) {
				out[h] = cert
			} else {
				s.log.Warn("your certificate doesn't cover this hostname; it stays on plain HTTP", "site", st.Domain, "host", h)
			}
		}
	}
	return out, nil
}
