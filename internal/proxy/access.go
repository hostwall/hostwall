package proxy

import (
	"context"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
)

// accessRule is a compiled access rule.
type accessRule struct {
	id      int64
	site    string // "" for all sites
	kind    string // storage.AccessKind*
	cidr    string
	country string // ISO code for a country rule
	value   string // ASN, hostname, user agent or path rules: as stored
	prefix  netip.Prefix
	asn     uint32
	match   string // lower case: the domain, user agent text or path
	allow   bool
	// challenge asks for a visitor check instead of blocking.
	challenge bool
	expires   time.Time // zero: never
	preset    string    // ready-made rule ID, if from one
}

func (r *accessRule) live(now time.Time) bool { return r.expires.IsZero() || r.expires.After(now) }

// Lookups find out more about a visitor's address for access rules. Any of
// them can be nil, and rules that need a missing one are skipped.
type Lookups struct {
	Country  func(netip.Addr) string
	ASN      func(netip.Addr) uint32
	Hostname func(ctx context.Context, ip string) string
	// Feed reports whether an address is on a threat feed; DNSBL whether
	// it is known to be on a DNS blocklist (never waiting for DNS).
	Feed  func(id string, a netip.Addr) bool
	DNSBL func(zone string, a netip.Addr) bool
}

// accessList holds the access rules, compiled for matching.
type accessList struct {
	global ruleSet
	bySite map[string]*ruleSet
	look   Lookups
}

// ruleSet holds one scope's rules. Single addresses are kept in a map, so
// a long list of banned addresses costs one lookup.
type ruleSet struct {
	addrs  map[netip.Addr][]*accessRule
	ranges []*accessRule
	other  []*accessRule // country, ASN, hostname, user agent and path rules
	allows bool          // has hostname allow rules
}

func (s *ruleSet) empty() bool {
	return s == nil || (len(s.addrs) == 0 && len(s.ranges) == 0 && len(s.other) == 0)
}

// compileAccess turns stored rules into an accessList. Rules that fail to
// parse, have expired or need a lookup that isn't available are skipped.
func compileAccess(rules []storage.AccessRule, now time.Time, look Lookups) *accessList {
	l := &accessList{bySite: map[string]*ruleSet{}, look: look}
	for _, r := range rules {
		if r.Expired(now) {
			continue
		}
		ar := &accessRule{id: r.ID, site: r.Site, kind: r.Kind, cidr: r.CIDR, country: r.Country, value: r.Value, preset: r.Preset,
			allow: r.Action == storage.AccessAllow, challenge: r.Action == storage.AccessChallenge}
		if ar.kind == "" {
			ar.kind = storage.AccessKindIP
			if r.Country != "" {
				ar.kind = storage.AccessKindCountry
			}
		}
		if r.ExpiresAt != nil {
			ar.expires = *r.ExpiresAt
		}
		// Only addresses and checked hostnames can be always allowed:
		// anyone can claim any user agent or ask for any path.
		if ar.allow && ar.kind != storage.AccessKindIP && ar.kind != storage.AccessKindHost {
			continue
		}
		set := &l.global
		if r.Site != "" {
			if l.bySite[r.Site] == nil {
				l.bySite[r.Site] = &ruleSet{}
			}
			set = l.bySite[r.Site]
		}
		switch ar.kind {
		case storage.AccessKindIP:
			p, err := netip.ParsePrefix(r.CIDR)
			if err != nil {
				continue
			}
			ar.prefix = p.Masked()
			if p.IsSingleIP() {
				if set.addrs == nil {
					set.addrs = map[netip.Addr][]*accessRule{}
				}
				a := p.Addr().Unmap()
				set.addrs[a] = append(set.addrs[a], ar)
			} else {
				set.ranges = append(set.ranges, ar)
			}
			continue
		case storage.AccessKindCountry:
			if look.Country == nil {
				continue
			}
		case storage.AccessKindASN:
			n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(r.Value), "AS"), 10, 32)
			if err != nil || n == 0 || look.ASN == nil {
				continue
			}
			ar.asn = uint32(n)
		case storage.AccessKindHost:
			ar.match = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(r.Value, ".")), "*.")
			if ar.match == "" || look.Hostname == nil {
				continue
			}
			set.allows = set.allows || ar.allow
		case storage.AccessKindAgent:
			if ar.match = strings.ToLower(r.Value); ar.match == "" {
				continue
			}
		case storage.AccessKindPath:
			if ar.match = cleanRulePath(r.Value); ar.match == "" {
				continue
			}
		case storage.AccessKindFeed:
			if ar.match = r.Value; ar.match == "" || look.Feed == nil {
				continue
			}
		case storage.AccessKindDNSBL:
			if ar.match = r.Value; ar.match == "" || look.DNSBL == nil {
				continue
			}
		default:
			continue
		}
		set.other = append(set.other, ar)
	}
	return l
}

// cleanRulePath lower-cases and cleans a path, and drops ";params" from
// each segment, so "/Admin/", "//admin" and "/admin;x" all read "/admin".
func cleanRulePath(p string) string {
	if p == "" {
		return ""
	}
	if strings.Contains(p, ";") {
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if j := strings.IndexByte(s, ';'); j >= 0 {
				segs[i] = s[:j]
			}
		}
		p = strings.Join(segs, "/")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ToLower(path.Clean(p))
}

// pathCovers reports whether rule path p covers request path req; both are
// cleaned. "/admin" covers "/admin" and "/admin/users", not "/administrator".
func pathCovers(p, req string) bool {
	if p == "/" || p == req {
		return true
	}
	return strings.HasPrefix(req, p) && req[len(p)] == '/'
}

// accessQuery is what a request offers for matching.
type accessQuery struct {
	ctx  context.Context
	ip   string
	ua   string
	path string // the request's path, decoded
}

// accessHit is the rule that decides a request, with the visitor's checked
// hostname for hostname rules.
type accessHit struct {
	*accessRule
	host string
}

// match returns the rule that decides a request to site, or nil.
//
// "Always allow" rules win, so a trusted address can't be locked out by a
// wider block range, a blocked country or a ban. Then block rules, then
// "check visitors" rules. Within each, cheap checks come first: addresses,
// paths, user agents, countries, networks and, last, hostnames, which need
// a DNS lookup (cached).
func (l *accessList) match(site string, q accessQuery, now time.Time) *accessHit {
	if l == nil {
		return nil
	}
	sets := []*ruleSet{l.bySite[site], &l.global}
	if sets[0].empty() && sets[1].empty() {
		return nil
	}
	addr, err := netip.ParseAddr(q.ip)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()

	// Address rules, collected by action.
	var block, challenge *accessRule
	pick := func(r *accessRule) *accessHit {
		if !r.live(now) {
			return nil
		}
		switch {
		case r.allow:
			return &accessHit{accessRule: r}
		case r.challenge:
			if challenge == nil {
				challenge = r
			}
		case block == nil:
			block = r
		}
		return nil
	}
	for _, s := range sets {
		if s == nil {
			continue
		}
		for _, r := range s.addrs[addr] {
			if h := pick(r); h != nil {
				return h
			}
		}
		for _, r := range s.ranges {
			if r.prefix.Contains(addr) {
				if h := pick(r); h != nil {
					return h
				}
			}
		}
	}

	// Worked out at most once per request, and only when a rule needs it.
	var (
		country, host, reqPath, reqUA      string
		asn                                uint32
		gotCC, gotASN, gotHost, gotP, gotU bool
	)
	matches := func(r *accessRule) bool {
		switch r.kind {
		case storage.AccessKindPath:
			if !gotP {
				gotP, reqPath = true, cleanRulePath(q.path)
			}
			return reqPath != "" && pathCovers(r.match, reqPath)
		case storage.AccessKindAgent:
			if !gotU {
				gotU, reqUA = true, strings.ToLower(q.ua)
			}
			return strings.Contains(reqUA, r.match)
		case storage.AccessKindCountry:
			if !gotCC {
				gotCC, country = true, l.look.Country(addr)
			}
			return country != "" && country == r.country
		case storage.AccessKindASN:
			if !gotASN {
				gotASN, asn = true, l.look.ASN(addr)
			}
			return asn != 0 && asn == r.asn
		case storage.AccessKindFeed:
			return l.look.Feed(r.match, addr)
		case storage.AccessKindDNSBL:
			return l.look.DNSBL(r.match, addr)
		case storage.AccessKindHost:
			if !gotHost {
				gotHost, host = true, l.look.Hostname(q.ctx, addr.String())
			}
			return host != "" && (host == r.match || strings.HasSuffix(host, "."+r.match))
		}
		return false
	}
	hit := func(r *accessRule) *accessHit {
		if r == nil {
			return nil
		}
		h := &accessHit{accessRule: r}
		if r.kind == storage.AccessKindHost {
			h.host = host
		}
		return h
	}

	// Hostname allow rules.
	for _, s := range sets {
		if s == nil || !s.allows {
			continue
		}
		for _, r := range s.other {
			if r.allow && r.live(now) && matches(r) {
				return hit(r)
			}
		}
	}
	if block != nil {
		return hit(block)
	}
	// The other kinds, cheapest first; a block ends the search.
	for _, kind := range []string{storage.AccessKindPath, storage.AccessKindAgent, storage.AccessKindFeed, storage.AccessKindCountry, storage.AccessKindASN, storage.AccessKindDNSBL, storage.AccessKindHost} {
		for _, s := range sets {
			if s == nil {
				continue
			}
			for _, r := range s.other {
				if r.kind != kind || r.allow || !r.live(now) || (r.challenge && challenge != nil) || !matches(r) {
					continue
				}
				if !r.challenge {
					return hit(r)
				}
				challenge = r
			}
		}
	}
	return hit(challenge)
}

// rateEvent builds the event for a request over the site's rate limit.
func rateEvent(r *http.Request, site *Site, st *reqState, hit *rateHit) storage.Event {
	ev := accessEvent(r, site, st, &accessHit{accessRule: &accessRule{}})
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
func accessEvent(r *http.Request, site *Site, st *reqState, rule *accessHit) storage.Event {
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	category := storage.CategoryBlockedIP
	var kind, value string
	switch rule.kind {
	case storage.AccessKindCountry:
		category = storage.CategoryBlockedCountry
	case storage.AccessKindASN:
		category, kind, value = storage.CategoryBlockedASN, rule.kind, rule.value
	case storage.AccessKindHost:
		category, kind, value = storage.CategoryBlockedHost, rule.kind, rule.value
	case storage.AccessKindAgent:
		category, kind, value = storage.CategoryBlockedAgent, rule.kind, rule.value
	case storage.AccessKindPath:
		category, kind, value = storage.CategoryBlockedPath, rule.kind, rule.value
	case storage.AccessKindFeed, storage.AccessKindDNSBL:
		category, kind, value = storage.CategoryThreatList, rule.kind, rule.value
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
			AccessKind:    kind,
			AccessValue:   value,
			AccessHost:    rule.host,
			AccessPreset:  rule.preset,
		},
	}
}
