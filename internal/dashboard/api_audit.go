package dashboard

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// audit records an administrator action for the Activity page. Failures
// are logged, never shown: the change itself already happened.
func (s *Server) audit(r *http.Request, actor, action, target, details string) {
	err := s.o.DB.AddAudit(r.Context(), storage.AuditEntry{Actor: actor, IP: clientKey(r), Action: action, Target: target, Details: details})
	if err != nil {
		s.o.Log.Warn("could not write audit entry", "action", action, "err", err)
	}
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ storage.User) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	f := storage.AuditFilter{
		Before: before, Action: q.Get("action"), Actor: q.Get("actor"), Q: strings.TrimSpace(q.Get("q")), Limit: limit,
	}
	// since and until are RFC 3339 times, e.g. the start of a day in the
	// browser's time zone; until is exclusive.
	for _, p := range []struct {
		name string
		to   *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := q.Get(p.name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, http.StatusBadRequest, p.name+" must be a time like 2026-12-01T00:00:00Z")
				return
			}
			*p.to = t
		}
	}
	list, err := s.o.DB.AuditLog(r.Context(), f)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	for i := range list {
		list[i].Country = s.country(list[i].IP)
	}
	out := map[string]any{"entries": nonNil(list), "keep_days": storage.AuditKeepDays}
	if before == 0 { // the first page also says how many match, and who can be filtered on
		total, err := s.o.DB.AuditCount(r.Context(), f)
		if err != nil {
			s.internalError(w, "database error", err)
			return
		}
		actors, err := s.o.DB.AuditActors(r.Context())
		if err != nil {
			s.internalError(w, "database error", err)
			return
		}
		out["total"], out["actors"] = total, nonNil(actors)
	}
	writeJSON(w, http.StatusOK, out)
}

// siteChanges describes what differs between two versions of a site, e.g.
// "mode monitor → block, paranoia 1 → 2".
func siteChanges(a, b config.Site) string {
	var out []string
	add := func(name, x, y string) {
		if x != y {
			out = append(out, fmt.Sprintf("%s %s → %s", name, orNone(x), orNone(y)))
		}
	}
	add("mode", a.Mode, b.Mode)
	if pa, pb := passwordText(a.Password), passwordText(b.Password); pa != pb {
		add("password", pa, pb)
	} else if a.Password != nil && b.Password != nil && fmt.Sprint(a.Password.Users) != fmt.Sprint(b.Password.Users) {
		out = append(out, "password changed")
	}
	add("paranoia", strconv.Itoa(a.Paranoia), strconv.Itoa(b.Paranoia))
	add("application rules", appName(a.App), appName(b.App))
	add("if inspection fails", a.Fail, b.Fail)
	add("HTTPS", a.TLS, b.TLS)
	add("headers", a.Headers, b.Headers)
	add("app", strings.Join(a.Upstream, ", "), strings.Join(b.Upstream, ", "))
	add("other names", strings.Join(a.Aliases, ", "), strings.Join(b.Aliases, ", "))
	add("skipped paths", strings.Join(a.SkipPaths, ", "), strings.Join(b.SkipPaths, ", "))
	add("compression", onOff(a.CompressOn()), onOff(b.CompressOn()))
	add("request log", onOff(a.LogRequestsOn()), onOff(b.LogRequestsOn()))
	add("inspect static files", onOff(a.InspectStatic), onOff(b.InspectStatic))
	add("rate limit", perMinute(a.RateLimit), perMinute(b.RateLimit))
	add("path rate limits", rateRules(a.RateLimits), rateRules(b.RateLimits))
	add("visitor check", a.Challenge, b.Challenge)
	add("flood protection", perSecond(a.FloodThreshold), perSecond(b.FloodThreshold))
	add("AI crawlers", a.Bots.AICrawlers, b.Bots.AICrawlers)
	add("SEO crawlers", a.Bots.SEOTools, b.Bots.SEOTools)
	add("fake bots", a.Bots.FakeBots, b.Bots.FakeBots)
	add("host header", a.HostHeader, b.HostHeader)
	add("verify app certificate", onOff(!a.TLSSkipVerify), onOff(!b.TLSSkipVerify))
	add("timeout", seconds(a.Timeout), seconds(b.Timeout))
	add("max upload", a.MaxBody, b.MaxBody)
	add("load balancing", a.LoadBalance, b.LoadBalance)
	add("health check", healthText(a.HealthCheck), healthText(b.HealthCheck))
	add("redirects", redirectsText(a.Redirects), redirectsText(b.Redirects))
	add("CORS", corsText(a.CORS), corsText(b.CORS))
	add("request headers", strings.Join(a.RequestHeaders, "; "), strings.Join(b.RequestHeaders, "; "))
	add("response headers", strings.Join(a.ResponseHeaders, "; "), strings.Join(b.ResponseHeaders, "; "))
	if len(out) == 0 {
		return "no changes"
	}
	return strings.Join(out, ", ")
}

func rateRules(rs []config.RateLimitRule) string {
	var out []string
	for _, r := range rs {
		m := ""
		if len(r.Methods) > 0 {
			m = strings.Join(r.Methods, ",") + " "
		}
		out = append(out, fmt.Sprintf("%s%s %d/%s", m, r.Path, r.Requests, r.Per))
	}
	return strings.Join(out, "; ")
}

func perSecond(n int) string {
	if n == 0 {
		return "off"
	}
	return fmt.Sprintf("over %d/s", n)
}

func perMinute(n int) string {
	if n == 0 {
		return "off"
	}
	return strconv.Itoa(n) + "/min"
}

func corsText(c *config.CORS) string {
	if c == nil {
		return "off"
	}
	s := strings.Join(c.Origins, ", ")
	if len(c.Paths) > 0 {
		s += " on " + strings.Join(c.Paths, ", ")
	}
	if c.Credentials {
		s += " with credentials"
	}
	return s
}

func redirectsText(rs []config.Redirect) string {
	switch len(rs) {
	case 0:
		return "none"
	case 1:
		return fmt.Sprintf("%s to %s (%d)", rs[0].From, rs[0].To, rs[0].Status)
	}
	return fmt.Sprintf("%d redirects", len(rs))
}

func healthText(hc *config.HealthCheck) string {
	if hc == nil {
		return "off"
	}
	return fmt.Sprintf("%s every %ds", hc.Path, hc.Interval)
}

func seconds(n int) string {
	if n == 0 {
		return "none"
	}
	return strconv.Itoa(n) + "s"
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// exceptionText describes an exception, e.g. "rule 942100 on /search (ARGS:q)".
func exceptionText(x storage.Exception) string {
	t := fmt.Sprintf("rule %d", x.RuleID)
	if x.Path != "" {
		t += " on " + x.Path
	} else {
		t += " on the whole site"
	}
	if x.Target != "" {
		t += " (" + x.Target + ")"
	}
	return t
}

func appName(id string) string {
	if a, ok := config.AppByID(id); ok {
		return a.Name
	}
	return id
}
