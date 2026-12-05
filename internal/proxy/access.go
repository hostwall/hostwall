package proxy

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
)

// accessRule is a compiled access rule.
type accessRule struct {
	id      int64
	site    string // "" for all sites
	cidr    string
	country string // ISO code for a country rule; prefix is then unset
	prefix  netip.Prefix
	allow   bool
	// challenge asks for a visitor check instead of blocking.
	challenge bool
	expires   time.Time // zero: never
}

// accessList holds the IP block and allow rules and the country block
// rules, compiled for matching.
type accessList struct {
	global []accessRule
	bySite map[string][]accessRule
	// countries is set when there are country rules: it returns the
	// country of an address.
	countries func(netip.Addr) string
}

// compileAccess turns stored rules into an accessList. Rules that fail to
// parse or have expired are skipped, and country rules are skipped when
// there is no country lookup.
func compileAccess(rules []storage.AccessRule, now time.Time, country func(netip.Addr) string) *accessList {
	l := &accessList{bySite: map[string][]accessRule{}}
	for _, r := range rules {
		if r.Expired(now) {
			continue
		}
		ar := accessRule{id: r.ID, site: r.Site, cidr: r.CIDR, allow: r.Action == storage.AccessAllow, challenge: r.Action == storage.AccessChallenge}
		if r.Country != "" {
			if country == nil || ar.allow {
				continue // countries can be blocked or challenged, not allowed
			}
			ar.country = r.Country
			l.countries = country
		} else {
			p, err := netip.ParsePrefix(r.CIDR)
			if err != nil {
				continue
			}
			ar.prefix = p.Masked()
		}
		if r.ExpiresAt != nil {
			ar.expires = *r.ExpiresAt
		}
		if r.Site == "" {
			l.global = append(l.global, ar)
		} else {
			l.bySite[r.Site] = append(l.bySite[r.Site], ar)
		}
	}
	return l
}

// match returns the rule that decides a request from ip to site, or nil.
// Address rules come first, and among them "always allow" wins over
// "block", which wins over "challenge", so a trusted address can't be
// locked out by a wider block range or a blocked country. Among country
// rules, "block" wins over "challenge".
func (l *accessList) match(site, ip string, now time.Time) *accessRule {
	if l == nil || (len(l.global) == 0 && len(l.bySite[site]) == 0) {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	live := func(r *accessRule) bool { return r.expires.IsZero() || r.expires.After(now) }
	var block, challenge *accessRule
	for _, set := range [][]accessRule{l.bySite[site], l.global} {
		for i := range set {
			r := &set[i]
			if r.country != "" || !r.prefix.Contains(addr) || !live(r) {
				continue
			}
			switch {
			case r.allow:
				return r
			case r.challenge:
				if challenge == nil {
					challenge = r
				}
			case block == nil:
				block = r
			}
		}
	}
	if block != nil {
		return block
	}
	if l.countries == nil {
		return challenge
	}
	cc := ""
	for _, set := range [][]accessRule{l.bySite[site], l.global} {
		for i := range set {
			r := &set[i]
			if r.country == "" || !live(r) {
				continue
			}
			if cc == "" {
				if cc = l.countries(addr); cc == "" {
					return nil
				}
			}
			if r.country != cc {
				continue
			}
			if !r.challenge {
				return r
			}
			if challenge == nil {
				challenge = r
			}
		}
	}
	return challenge
}

// rateEvent builds the event for a request over the site's rate limit.
func rateEvent(r *http.Request, site *Site, st *reqState, hit *rateHit) storage.Event {
	ev := accessEvent(r, site, st, &accessRule{id: 0})
	ev.Category = storage.CategoryRateLimited
	ev.Details.AccessRule = 0
	ev.Details.RateLimit = hit.l.limit
	ev.Details.RatePath = hit.path
	if hit.per != "minute" {
		ev.Details.RatePer = hit.per
	}
	return ev
}

// accessEvent builds the event for a request refused by a block rule.
func accessEvent(r *http.Request, site *Site, st *reqState, rule *accessRule) storage.Event {
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	category := storage.CategoryBlockedIP
	if rule.country != "" {
		category = storage.CategoryBlockedCountry
	}
	return storage.Event{
		Time:      time.Now(),
		RequestID: st.id,
		Site:      site.Config.Domain,
		ClientIP:  st.clientIP,
		Method:    r.Method,
		URI:       clip(redactURI(uri), 2048),
		UserAgent: clip(r.UserAgent(), 512),
		Category:  category,
		Country:   rule.country,
		RuleIDs:   []int{},
		Details: storage.EventDetails{
			Matches:       []storage.Match{},
			Host:          normalizeHost(r.Host),
			Scheme:        scheme,
			Paranoia:      site.Config.Paranoia,
			AccessRule:    rule.id,
			AccessCIDR:    rule.cidr,
			AccessCountry: rule.country,
			AccessSite:    rule.site,
		},
	}
}
