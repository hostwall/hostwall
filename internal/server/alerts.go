package server

import (
	"context"
	"fmt"
	"time"

	"github.com/hostwall/hostwall/internal/alerts"
	"github.com/hostwall/hostwall/internal/config"
)

// startAlerts creates the alert manager and connects it to the parts of
// HostWall that raise alerts.
func (s *Server) startAlerts(ctx context.Context) {
	s.alerts = alerts.New(s.log)
	go s.alerts.Run(ctx)
	s.rec.OnBlocked = s.alerts.Blocked
	s.health.OnChange = func(site, addr string, down bool, reason string) {
		if down {
			s.alerts.Notify(alerts.Alert{Event: config.AlertSiteDown, Severity: "critical", Site: site, Key: "down|" + site + "|" + addr,
				Title: fmt.Sprintf("%s: app address %s is down", site, addr),
				Text:  fmt.Sprintf("HostWall can't reach %s for %s (%s). Traffic goes to the site's other addresses, if any.", addr, site, reason)})
			return
		}
		s.alerts.Notify(alerts.Alert{Event: config.AlertSiteDown, Severity: "info", Site: site, Key: "up|" + site + "|" + addr,
			Title: fmt.Sprintf("%s: app address %s is back up", site, addr),
			Text:  fmt.Sprintf("%s answers again for %s.", addr, site)})
	}
	if s.certs != nil {
		s.certs.OnFailed = func(domain, reason string) {
			s.alerts.Notify(alerts.Alert{Event: config.AlertCertificate, Severity: "critical", Site: domain, Key: "certfail|" + domain,
				Title: fmt.Sprintf("Certificate for %s failed", domain),
				Text:  fmt.Sprintf("HostWall couldn't get or renew the HTTPS certificate for %s: %s", domain, reason)})
		}
	}
}

// applyAlerts uses the dashboard's alert settings, or else the file's.
func (s *Server) applyAlerts(ctx context.Context, cfg *config.Config) {
	a, _, err := s.db.EffectiveAlerts(ctx, cfg.Alerts)
	if err != nil {
		s.log.Warn("ignoring alert settings from the dashboard", "err", err)
	}
	s.alerts.Configure(a)
}

// signedIn sends a sign-in alert.
func (s *Server) signedIn(user, ip string) {
	s.alerts.Notify(alerts.Alert{Event: config.AlertSignIn, Severity: "info", Key: "signin|" + user + "|" + ip,
		Title: fmt.Sprintf("%s signed in to the HostWall dashboard", user),
		Text:  fmt.Sprintf("%s signed in from %s at %s.", user, ip, time.Now().UTC().Format("2006-01-02 15:04 UTC"))})
}

// checkExpiry warns about certificates that expire within 14 days, which
// means renewal has been failing.
func (s *Server) checkExpiry() {
	if s.certs == nil {
		return
	}
	for _, st := range s.certs.All() {
		if st.Expires.IsZero() {
			continue
		}
		left := time.Until(st.Expires)
		if left > 14*24*time.Hour {
			continue
		}
		what := "renewal hasn't worked yet; check the Settings page"
		if st.Custom {
			what = "it's your own certificate, so upload a new one"
		}
		s.alerts.Notify(alerts.Alert{Event: config.AlertCertificate, Severity: "warning", Site: st.Domain, Key: "expiry|" + st.Domain,
			Title: fmt.Sprintf("Certificate for %s expires in %d days", st.Domain, int(left.Hours()/24)),
			Text:  fmt.Sprintf("The HTTPS certificate for %s expires on %s; %s.", st.Domain, st.Expires.UTC().Format("2006-01-02"), what)})
	}
}
