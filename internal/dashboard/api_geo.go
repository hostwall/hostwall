package dashboard

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/geoip"
	"github.com/hostwall/hostwall/internal/storage"
)

// country returns the country code of ip, or "".
func (s *Server) country(ip string) string { return s.o.Geo.Country(ip) }

// geoOn reports whether countries can be looked up.
func (s *Server) geoOn() bool { return s.o.Geo != nil && s.o.Geo.Status().Loaded }

func (s *Server) fillEventCountries(list []storage.Event) {
	for i := range list {
		if list[i].Country == "" {
			list[i].Country = s.country(list[i].ClientIP)
		}
	}
}

func (s *Server) fillRequestCountries(list []storage.RequestLog) {
	for i := range list {
		if list[i].Country == "" {
			list[i].Country = s.country(list[i].ClientIP)
		}
	}
}

// handleGeo reports the geolocation database state and the country names.
//
//	GET /api/geo
func (s *Server) handleGeo(w http.ResponseWriter, r *http.Request, _ storage.User) {
	countries := map[string]string{}
	for _, c := range geoip.Codes() {
		countries[c] = geoip.Name(c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": s.o.Geo.Status(), "countries": countries})
}

// handleLive returns requests per second for the last minute.
//
//	GET /api/live
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request, _ storage.User) {
	var points any = []any{}
	if s.o.Live != nil {
		points = s.o.Live()
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": points})
}

// analyticsCache keeps results briefly: the queries scan the request log.
type analyticsCache struct {
	mu      sync.Mutex
	entries map[string]analyticsEntry
}

type analyticsEntry struct {
	at   time.Time
	data map[string]any
}

const analyticsTTL = 15 * time.Second

// clientCount is one row of the browsers and bots list.
type clientCount struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Count int64  `json:"count"`
}

// handleAnalytics summarises the request log: visitors, status codes,
// countries, clients, referrers, paths and sites.
//
//	GET /api/analytics?range=24h&site=
func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request, _ storage.User) {
	q := r.URL.Query()
	rng := q.Get("range")
	switch rng {
	case "1h", "24h", "7d", "30d":
	default:
		rng = "24h"
	}
	site := q.Get("site")
	key := rng + "|" + site
	s.analytics.mu.Lock()
	if e, ok := s.analytics.entries[key]; ok && time.Since(e.at) < analyticsTTL {
		s.analytics.mu.Unlock()
		writeJSON(w, http.StatusOK, e.data)
		return
	}
	s.analytics.mu.Unlock()

	data, err := s.buildAnalytics(r.Context(), rng, site)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	s.analytics.mu.Lock()
	if s.analytics.entries == nil || len(s.analytics.entries) > 64 {
		s.analytics.entries = map[string]analyticsEntry{}
	}
	s.analytics.entries[key] = analyticsEntry{at: time.Now(), data: data}
	s.analytics.mu.Unlock()
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) buildAnalytics(ctx context.Context, rng, site string) (map[string]any, error) {
	period, _ := parseRange(rng)
	since := time.Now().Add(-period)
	db := s.o.DB
	summary, err := db.TrafficSummary(ctx, site, since)
	if err != nil {
		return nil, err
	}
	countries, err := db.RequestCountries(ctx, site, since)
	if err != nil {
		return nil, err
	}
	statuses, err := db.TopRequests(ctx, "status", site, since, 12)
	if err != nil {
		return nil, err
	}
	agents, err := db.TopRequests(ctx, "user_agent", site, since, 500)
	if err != nil {
		return nil, err
	}
	referers, err := db.TopRequests(ctx, "referer", site, since, 300)
	if err != nil {
		return nil, err
	}
	paths, err := db.TopRequests(ctx, "path", site, since, 10)
	if err != nil {
		return nil, err
	}
	sites, err := db.TopRequests(ctx, "site", "", since, 10)
	if err != nil {
		return nil, err
	}
	snap := s.o.Backend.Snapshot()
	clients := groupClients(agents, summary.Requests)
	insights := s.insights(ctx, insightInput{rng: rng, site: site, period: period, summary: summary,
		clients: clients, countries: countries, logOn: snap.RequestLog})
	return map[string]any{
		"insights":    insights,
		"range":       rng,
		"enabled":     snap.RequestLog,
		"days":        snap.RequestLogDays,
		"summary":     summary,
		"countries":   nonNil(countries),
		"statuses":    nonNil(statuses),
		"clients":     clients,
		"referrers":   groupReferrers(referers, ownHosts(snap)),
		"paths":       nonNil(paths),
		"sites":       nonNil(sites),
		"geo":         s.o.Geo.Status(),
		"generatedAt": time.Now(),
	}, nil
}

// groupClients merges user agents into named clients. Agents beyond the
// top ones are counted as "Other".
func groupClients(agents []storage.Count, total int64) []clientCount {
	by := map[string]*clientCount{}
	var seen int64
	for _, a := range agents {
		name, kind := classifyUA(a.Label)
		c := by[name]
		if c == nil {
			c = &clientCount{Name: name, Kind: kind}
			by[name] = c
		}
		c.Count += a.Count
		seen += a.Count
	}
	if rest := total - seen; rest > 0 {
		c := by["Other"]
		if c == nil {
			c = &clientCount{Name: "Other", Kind: kindUnknown}
			by["Other"] = c
		}
		c.Count += rest
	}
	out := make([]clientCount, 0, len(by))
	for _, c := range by {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

// groupReferrers reduces referer URLs to their host and drops your own
// sites, so the list shows where visitors come from.
func groupReferrers(refs []storage.Count, own map[string]bool) []storage.Count {
	by := map[string]int64{}
	for _, r := range refs {
		u, err := url.Parse(r.Label)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
		if own[host] {
			continue
		}
		by[host] += r.Count
	}
	out := make([]storage.Count, 0, len(by))
	for h, n := range by {
		out = append(out, storage.Count{Label: h, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

func ownHosts(snap Snapshot) map[string]bool {
	own := map[string]bool{}
	for _, st := range snap.Sites {
		own[strings.TrimPrefix(strings.ToLower(st.Domain), "www.")] = true
		for _, a := range st.Aliases {
			own[strings.TrimPrefix(strings.ToLower(a), "www.")] = true
		}
	}
	return own
}
