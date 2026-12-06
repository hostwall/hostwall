package dashboard

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/geoip"
	"github.com/hostwall/hostwall/internal/storage"
)

// Insight is one plain-language finding, with what to do about it.
type Insight struct {
	Level  string         `json:"level"` // warn, info or good
	Icon   string         `json:"icon"`
	Title  string         `json:"title"`
	Text   string         `json:"text"`
	Action *InsightAction `json:"action,omitempty"`
	rank   int
}

// InsightAction is a button: a link, or a rule the dashboard can create.
type InsightAction struct {
	Label   string `json:"label"`
	Href    string `json:"href,omitempty"`
	Kind    string `json:"kind,omitempty"` // block_ip, block_country
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	Site    string `json:"site,omitempty"`
}

// insightInput is what the Analytics page already loaded.
type insightInput struct {
	rng, site string
	period    time.Duration
	summary   storage.TrafficSummary
	clients   []clientCount
	countries []storage.CountryCount
	logOn     bool
}

// rangeWords describes a range for sentences: "the last 24 hours".
func rangeWords(rng string) string {
	switch rng {
	case "1h":
		return "the last hour"
	case "7d":
		return "the last 7 days"
	case "30d":
		return "the last 30 days"
	}
	return "the last 24 hours"
}

func pct(part, whole int64) float64 {
	if whole <= 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

func fmtPct(p float64) string {
	if p < 10 {
		return fmt.Sprintf("%.1f%%", p)
	}
	return fmt.Sprintf("%.0f%%", p)
}

// insights looks for things worth acting on, most important first.
func (s *Server) insights(ctx context.Context, in insightInput) []Insight {
	db := s.o.DB
	now := time.Now()
	since := now.Add(-in.period)
	when := rangeWords(in.rng)
	var out []Insight
	add := func(rank int, i Insight) { i.rank = rank; out = append(out, i) }

	totals, _ := db.StatsTotals(ctx, in.site, since)
	both, _ := db.StatsTotals(ctx, in.site, since.Add(-in.period))
	attacks := totals.Blocked + totals.Monitored
	prevAttacks := both.Blocked + both.Monitored - attacks
	rules, _ := db.AccessRules(ctx)

	// 1. One address doing most of the damage.
	if top, _ := db.TopEvents(ctx, "client_ip", in.site, since, 1); len(top) == 1 && top[0].Count >= 20 && !blockedIP(rules, top[0].Label, in.site, now) {
		ip := top[0].Label
		where := ""
		if cc := s.country(ip); cc != "" {
			where = " from " + geoip.Name(cc)
		}
		share := ""
		if attacks > 0 {
			share = fmt.Sprintf(" That's %s of all attacks.", fmtPct(pct(top[0].Count, attacks)))
		}
		add(10, Insight{Level: "warn", Icon: "ban", Title: fmt.Sprintf("%s sent %s", ip, countOf(top[0].Count, "attack")),
			Text:   fmt.Sprintf("One address%s is behind many of the attacks in %s.%s Blocking it stops it before inspection.", where, when, share),
			Action: &InsightAction{Label: "Block this IP", Kind: "block_ip", IP: ip, Site: in.site}})
	}

	// 2. Sites in monitor mode that would have blocked attacks.
	snap := s.o.Backend.Snapshot()
	for _, st := range snap.Sites {
		if st.Mode != config.ModeMonitor || (in.site != "" && st.Domain != in.site) {
			continue
		}
		t, _ := db.StatsTotals(ctx, st.Domain, since)
		if t.Monitored >= 5 {
			add(20, Insight{Level: "warn", Icon: "eye", Title: fmt.Sprintf("%s would have blocked %s", st.Domain, countOf(t.Monitored, "attack")),
				Text:   "This site is in monitor mode, so attacks reach your app. Check the Attacks page for false positives, then switch it to block.",
				Action: &InsightAction{Label: "Review attacks", Href: "#/attacks?site=" + st.Domain + "&action=monitored"}})
		}
	}

	// 3. Attack volume compared with the period before.
	if attacks >= 50 && prevAttacks > 0 && float64(attacks) >= 2*float64(prevAttacks) {
		add(30, Insight{Level: "warn", Icon: "trendUp", Title: fmt.Sprintf("Attacks are up %.1f×", float64(attacks)/float64(prevAttacks)),
			Text:   fmt.Sprintf("%s in %s, compared with %s in the period before.", countOf(attacks, "attack"), when, groupNum(prevAttacks)),
			Action: &InsightAction{Label: "See attacks", Href: "#/attacks?range=" + in.rng}})
	} else if prevAttacks >= 50 && attacks*2 <= prevAttacks {
		add(80, Insight{Level: "good", Icon: "trendDown", Title: fmt.Sprintf("Attacks are down %s", fmtPct(100-pct(attacks, prevAttacks))),
			Text: fmt.Sprintf("%s in %s, compared with %s in the period before.", countOf(attacks, "attack"), when, groupNum(prevAttacks))})
	}

	// 4. A country that sends attacks but almost no real traffic.
	if c, n := s.attackCountry(ctx, in, since, attacks, rules, now); c != "" {
		add(25, Insight{Level: "info", Icon: "globe", Title: fmt.Sprintf("%s of attacks come from %s", fmtPct(pct(n, attacks)), geoip.Name(c)),
			Text:   fmt.Sprintf("%s from %s, but almost no normal visitors. If you don't serve visitors there, blocking the country removes this noise.", countOf(n, "attack"), geoip.Name(c)),
			Action: &InsightAction{Label: "Block " + geoip.Name(c), Kind: "block_country", Country: c, Site: in.site}})
	}

	sum := in.summary
	if in.logOn && sum.Requests >= 100 {
		// 5. Server errors from the app.
		if r := pct(sum.Status5xx, sum.Requests); sum.Status5xx >= 20 && r >= 2 {
			add(15, Insight{Level: "warn", Icon: "xCircle", Title: fmt.Sprintf("%s of requests failed with a server error", fmtPct(r)),
				Text:   fmt.Sprintf("Your app returned %s with status 5xx in %s. These are problems in the app or its upstream, not attacks.", countOf(sum.Status5xx, "response"), when),
				Action: &InsightAction{Label: "See failed requests", Href: "#/requests?status=5xx"}})
		}
		// 6. Many "not found" responses usually mean scanners.
		if r := pct(sum.Status4xx, sum.Requests); r >= 25 {
			add(50, Insight{Level: "info", Icon: "search", Title: fmt.Sprintf("%s of requests got a 4xx response", fmtPct(r)),
				Text:   "A high share of not-found and refused requests usually means bots probing for files such as .env or wp-login.php.",
				Action: &InsightAction{Label: "See 4xx requests", Href: "#/requests?status=4xx"}})
		}
		// 7. Automated traffic.
		var auto, scanners int64
		var scannerNames []string
		for _, c := range in.clients {
			switch c.Kind {
			case kindBot, kindTool:
				auto += c.Count
			case kindScanner:
				auto += c.Count
				scanners += c.Count
				scannerNames = append(scannerNames, c.Name)
			}
		}
		if scanners > 0 {
			add(35, Insight{Level: "warn", Icon: "radar", Title: fmt.Sprintf("Security scanners made %s", countOf(scanners, "request")),
				Text:   fmt.Sprintf("%s identified themselves in %s. Someone is looking for weaknesses; HostWall inspects every one of these requests.", strings.Join(scannerNames, ", "), when),
				Action: &InsightAction{Label: "See their requests", Href: "#/requests?q=" + scannerNames[0]}})
		}
		if r := pct(auto, sum.Requests); r >= 30 {
			add(60, Insight{Level: "info", Icon: "bot", Title: fmt.Sprintf("%s of traffic is bots and scripts", fmtPct(r)),
				Text: "Search engines, AI crawlers, monitors and HTTP libraries. See Browsers and bots below for who they are."})
		}
		// 8. Slow responses.
		if sum.AvgMicros >= 1_000_000 {
			add(55, Insight{Level: "info", Icon: "clock", Title: fmt.Sprintf("Responses take %.1f s on average", sum.AvgMicros/1e6),
				Text:   "That's slow for visitors. Inspection adds well under a millisecond, so the time is spent in your app.",
				Action: &InsightAction{Label: "See requests", Href: "#/requests"}})
		}
	}

	if !in.logOn {
		add(40, Insight{Level: "info", Icon: "activity", Title: "The request log is off",
			Text:   "Visitor numbers, countries, status codes and clients come from the request log. Turn it on to see them.",
			Action: &InsightAction{Label: "Open settings", Href: "#/settings"}})
	}
	if st := s.o.Geo.Status(); st.Mode != geoip.ModeOff && !st.Loaded {
		text := "The country database is downloading. Countries appear for new traffic once it's ready."
		if st.Error != "" {
			text = "The country database couldn't be loaded: " + st.Error
		}
		add(45, Insight{Level: "info", Icon: "globe", Title: "Countries aren't available yet", Text: text})
	}
	if attacks == 0 && len(out) == 0 {
		add(90, Insight{Level: "good", Icon: "checkCircle", Title: "No attacks in " + when,
			Text: "Nothing needed your attention. HostWall keeps inspecting every request."})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].rank < out[j].rank })
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// attackCountry finds a country with at least half the attacks (and 30 or
// more) whose clean traffic is under 5% of all clean traffic.
func (s *Server) attackCountry(ctx context.Context, in insightInput, since time.Time, attacks int64, rules []storage.AccessRule, now time.Time) (string, int64) {
	if attacks < 30 || !s.geoOn() {
		return "", 0
	}
	top, _ := s.o.DB.TopEvents(ctx, "country", in.site, since, 1)
	if len(top) == 0 || top[0].Label == "" || top[0].Count < 30 || top[0].Count*2 < attacks {
		return "", 0
	}
	cc := top[0].Label
	for _, r := range rules {
		if r.Country == cc && (r.Site == "" || r.Site == in.site) && !r.Expired(now) {
			return "", 0
		}
	}
	var clean, cleanAll int64
	for _, c := range in.countries {
		ok := c.Requests - c.Blocked
		cleanAll += ok
		if c.Country == cc {
			clean = ok
		}
	}
	if in.logOn && cleanAll > 0 && pct(clean, cleanAll) >= 5 {
		return "", 0
	}
	return cc, top[0].Count
}

// blockedIP reports whether a block rule already covers ip.
func blockedIP(rules []storage.AccessRule, ip, site string, now time.Time) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, r := range rules {
		if r.Action != storage.AccessBlock || r.CIDR == "" || r.Expired(now) || (r.Site != "" && r.Site != site) {
			continue
		}
		if p, err := netip.ParsePrefix(r.CIDR); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// groupNum formats 12345 as "12,345".
// countOf says how many of a thing there are, e.g. "1 attack" or "1,204 attacks".
func countOf[N int | int64](n N, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return groupNum(int64(n)) + " " + noun + "s"
}

func groupNum(n int64) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return "-" + groupNum(-n)
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
