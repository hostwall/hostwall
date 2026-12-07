package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/feeds"
	"github.com/hostwall/hostwall/internal/geoip"
	"github.com/hostwall/hostwall/internal/storage"
)

// maxAccessExpiry is the longest temporary rule; longer means "never".
const maxAccessExpiry = 365 * 24 * time.Hour

type accessView struct {
	storage.AccessRule
	Expired bool `json:"expired"`
}

func (s *Server) handleAccess(w http.ResponseWriter, r *http.Request, _ storage.User) {
	rules, err := s.o.DB.AccessRules(r.Context())
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	now := time.Now()
	out := make([]accessView, 0, len(rules))
	for _, a := range rules {
		out = append(out, accessView{AccessRule: a, Expired: a.Expired(now)})
	}
	asn := geoip.Status{Mode: geoip.ModeOff}
	if s.o.ASN != nil {
		asn = s.o.ASN.Status()
	}
	presets, err := s.presetViews(r)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out, "presets": presets, "your_ip": clientKey(r), "asn": asn})
}

// presetView is a ready-made rule as the dashboard shows it.
type presetView struct {
	storage.AccessPreset
	On    bool                 `json:"on"`
	State *storage.PresetState `json:"state,omitempty"`
	// Unavailable says why the preset can't work here, e.g. network rules
	// without the network database.
	Unavailable string `json:"unavailable,omitempty"`
	// Feeds describes the threat lists of a feed preset that is on.
	Feeds []feeds.Status `json:"feeds,omitempty"`
}

func (s *Server) presetViews(r *http.Request) ([]presetView, error) {
	states, err := s.o.DB.PresetStates(r.Context())
	if err != nil {
		return nil, err
	}
	out := make([]presetView, 0, len(storage.AccessPresets))
	for _, p := range storage.AccessPresets {
		v := presetView{AccessPreset: p, Unavailable: s.presetUnavailable(p)}
		if st, ok := states[p.ID]; ok {
			v.On, v.State = true, &st
			if p.Kind == storage.AccessKindFeed && s.o.Feeds != nil {
				for _, fs := range s.o.Feeds.Status() {
					if slices.Contains(p.Values, fs.ID) {
						v.Feeds = append(v.Feeds, fs)
					}
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// presetUnavailable says why a preset can't work, or "".
func (s *Server) presetUnavailable(p storage.AccessPreset) string {
	if p.Kind == storage.AccessKindASN && (s.o.ASN == nil || s.o.ASN.Status().Mode == geoip.ModeOff) {
		return "needs the network database; set server.asn to auto"
	}
	return ""
}

// handlePresetSet turns a ready-made rule on (for all sites or one) or off.
func (s *Server) handlePresetSet(w http.ResponseWriter, r *http.Request, u storage.User) {
	p, ok := storage.AccessPresetByID(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "unknown ready-made rule")
		return
	}
	var in struct {
		On   bool   `json:"on"`
		Site string `json:"site"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var st *storage.PresetState
	detail := "off"
	if in.On {
		if why := s.presetUnavailable(p); why != "" {
			writeError(w, http.StatusBadRequest, p.Name+" "+why)
			return
		}
		if in.Site != "" {
			if _, ok := s.findSite(in.Site); !ok {
				writeError(w, http.StatusBadRequest, "unknown site "+strconv.Quote(in.Site))
				return
			}
		}
		st = &storage.PresetState{Site: in.Site, Since: time.Now().Truncate(time.Second), By: u.Email}
		detail = "on for all sites"
		if in.Site != "" {
			detail = "on for " + in.Site
		}
	}
	if err := s.o.DB.SetPreset(r.Context(), p.ID, st); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	s.audit(r, u.Email, "access.preset", p.Name, detail)
	views, err := s.presetViews(r)
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	s.reloadAndRespond(w, r.Context(), map[string]any{"presets": views})
}

// ParseAccessCIDR turns an address ("203.0.113.7", "2001:db8::1") or a range
// ("203.0.113.0/24") into a normalised prefix. Ranges wider than /8 (IPv4)
// or /16 (IPv6) are refused, so one typo can't block most of the internet.
func ParseAccessCIDR(in string) (netip.Prefix, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return netip.Prefix{}, errors.New("enter an IP address or range")
	}
	var p netip.Prefix
	if strings.Contains(in, "/") {
		var err error
		if p, err = netip.ParsePrefix(in); err != nil {
			return p, fmt.Errorf("%q isn't a valid IP range; use a form like 203.0.113.0/24", in)
		}
	} else {
		a, err := netip.ParseAddr(in)
		if err != nil {
			return p, fmt.Errorf("%q isn't a valid IP address", in)
		}
		if a.Zone() != "" {
			return p, errors.New("IPv6 zones (%...) aren't allowed")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		a := p.Addr().Unmap()
		bits := p.Bits() - 96
		if bits < 0 {
			return p, fmt.Errorf("%q is too wide", in)
		}
		p = netip.PrefixFrom(a, bits)
	}
	min := 8
	if p.Addr().Is6() {
		min = 16
	}
	if p.Bits() < min {
		return p, fmt.Errorf("the range /%d is too wide; use /%d or narrower", p.Bits(), min)
	}
	return p.Masked(), nil
}

func (s *Server) handleAccessCreate(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		IP      string `json:"ip"`
		Country string `json:"country"` // instead of ip: block a country
		// Kind and Value, instead of ip or country: a network ("asn"),
		// hostname ("host"), user agent ("ua") or path ("path") rule.
		Kind      string `json:"kind"`
		Value     string `json:"value"`
		Site      string `json:"site"`
		Action    string `json:"action"`
		Note      string `json:"note"`
		ExpiresIn int64  `json:"expires_in"` // seconds; 0 means never
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Action != storage.AccessBlock && in.Action != storage.AccessAllow && in.Action != storage.AccessChallenge {
		writeError(w, http.StatusBadRequest, `action must be "block", "challenge" or "allow"`)
		return
	}
	var p netip.Prefix
	country := strings.ToUpper(strings.TrimSpace(in.Country))
	kind, value := strings.TrimSpace(in.Kind), ""
	if kind == storage.AccessKindIP || kind == storage.AccessKindCountry {
		kind = ""
	}
	if kind != "" {
		var err error
		if value, err = s.parseAccessValue(kind, in.Value, in.Action); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if country != "" {
		switch {
		case !geoip.Known(country):
			writeError(w, http.StatusBadRequest, "unknown country code "+strconv.Quote(in.Country))
			return
		case in.Action == storage.AccessAllow:
			writeError(w, http.StatusBadRequest, "countries can be blocked or challenged, not allowed; allow trusted addresses instead")
			return
		case s.o.Geo.Status().Mode == geoip.ModeOff:
			writeError(w, http.StatusBadRequest, "country rules need geolocation; set server.geoip to auto or a .mmdb file")
			return
		}
	} else {
		var err error
		if p, err = ParseAccessCIDR(in.IP); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if in.Site != "" {
		if _, ok := s.findSite(in.Site); !ok {
			writeError(w, http.StatusBadRequest, "unknown site "+strconv.Quote(in.Site))
			return
		}
	}
	cidr := ""
	if country == "" && kind == "" {
		cidr = p.String()
	}
	if kind != "" {
		country = ""
	}
	rule := storage.AccessRule{Site: in.Site, CIDR: cidr, Country: country, Kind: kind, Value: value, Action: in.Action, Note: clip(strings.TrimSpace(in.Note), 200), CreatedBy: u.Email}
	if in.ExpiresIn != 0 {
		d := time.Duration(in.ExpiresIn) * time.Second
		if in.ExpiresIn < 60 || d > maxAccessExpiry {
			writeError(w, http.StatusBadRequest, "a temporary rule lasts from 1 minute to 365 days")
			return
		}
		t := time.Now().Add(d).Truncate(time.Second)
		rule.ExpiresAt = &t
	}
	id, err := s.o.DB.SaveAccessRule(r.Context(), rule)
	if err != nil {
		s.internalError(w, "could not save rule", err)
		return
	}
	rule.ID = id
	if saved, err := s.o.DB.AccessRule(r.Context(), id); err == nil {
		rule = saved // with the stored creation time
	}
	s.audit(r, u.Email, "access.create", accessTarget(rule), accessText(rule))
	you, _ := netip.ParseAddr(clientKey(r))
	includesYou := you.IsValid() && p.IsValid() && p.Contains(you.Unmap())
	switch {
	case kind == storage.AccessKindAgent:
		includesYou = strings.Contains(strings.ToLower(r.UserAgent()), value)
	case kind == storage.AccessKindASN && s.o.ASN != nil:
		n, _ := s.o.ASN.ASN(you.Unmap())
		includesYou = n != 0 && strconv.FormatUint(uint64(n), 10) == value
	case kind != "":
		includesYou = false
	case country != "":
		includesYou = s.o.Geo.CountryAddr(you) == country
	}
	s.reloadAndRespond(w, r.Context(), map[string]any{"rule": rule, "includes_you": includesYou})
}

func (s *Server) handleAccessDelete(w http.ResponseWriter, r *http.Request, u storage.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	rule, err := s.o.DB.AccessRule(r.Context(), id)
	if err == nil {
		err = s.o.DB.DeleteAccessRule(r.Context(), id)
	}
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "rule not found (it may have expired)")
		return
	} else if err != nil {
		s.internalError(w, "could not delete rule", err)
		return
	}
	s.audit(r, u.Email, "access.delete", accessTarget(rule), accessText(rule))
	if rule.CreatedBy == storage.BanCreator && s.o.OnUnban != nil {
		if p, err := netip.ParsePrefix(rule.CIDR); err == nil && p.IsSingleIP() {
			s.o.OnUnban(p.Addr().String())
		}
	}
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

// parseAccessValue checks and normalises the target of a network,
// hostname, user agent or path rule.
func (s *Server) parseAccessValue(kind, in, action string) (string, error) {
	v := strings.TrimSpace(in)
	if action == storage.AccessAllow && kind != storage.AccessKindHost {
		return "", errors.New("only addresses and hostnames can be always allowed; anyone can send any user agent or ask for any path")
	}
	switch kind {
	case storage.AccessKindASN:
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(v), "AS"), 10, 32)
		if err != nil || n == 0 {
			return "", fmt.Errorf("%q isn't a network number; use a form like AS64500", in)
		}
		if s.o.ASN == nil || s.o.ASN.Status().Mode == geoip.ModeOff {
			return "", errors.New("network rules need the network database; set server.asn to auto or a .mmdb file")
		}
		return strconv.FormatUint(n, 10), nil
	case storage.AccessKindHost:
		v = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(v, ".")), "*.")
		if !validDomain(v) {
			return "", fmt.Errorf("%q isn't a domain; use a form like crawl.example.com", in)
		}
		return v, nil
	case storage.AccessKindAgent:
		v = strings.ToLower(v)
		switch {
		case len(v) < 3:
			return "", errors.New("enter at least 3 characters of the user agent, so the rule doesn't catch everyone")
		case len(v) > 200:
			return "", errors.New("keep the user agent text under 200 characters")
		case strings.ContainsAny(v, "\r\n"):
			return "", errors.New("the user agent text must be on one line")
		}
		return v, nil
	case storage.AccessKindPath:
		switch {
		case !strings.HasPrefix(v, "/"):
			return "", errors.New("a path starts with /, like /admin")
		case strings.ContainsAny(v, "?# \t\r\n"):
			return "", errors.New("enter only the path, without a query (?) or spaces")
		case len(v) > 200:
			return "", errors.New("keep the path under 200 characters")
		}
		clean := path.Clean(v)
		if clean == "/" {
			return "", errors.New("that covers the whole site; use the site's settings instead")
		}
		return clean, nil
	}
	return "", fmt.Errorf("unknown rule kind %q", kind)
}

// validDomain reports whether v looks like a domain name with a dot.
func validDomain(v string) bool {
	if len(v) < 3 || len(v) > 253 || !strings.Contains(v, ".") || strings.HasPrefix(v, ".") || strings.Contains(v, "..") {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// accessTarget names what a rule covers, for the audit log.
func accessTarget(a storage.AccessRule) string {
	switch a.Kind {
	case storage.AccessKindFeed:
		return "threat list " + a.Value
	case storage.AccessKindDNSBL:
		return "DNS blocklist " + a.Value
	case storage.AccessKindASN:
		return "network AS" + a.Value
	case storage.AccessKindHost:
		return "hostname " + a.Value
	case storage.AccessKindAgent:
		return "user agent " + strconv.Quote(a.Value)
	case storage.AccessKindPath:
		return "path " + a.Value
	}
	if a.Country != "" {
		return geoip.Name(a.Country) + " (" + a.Country + ")"
	}
	return a.CIDR
}

// accessText describes a rule, e.g. "block on all sites until 5 Dec 14:00 UTC (scanner)".

func accessText(a storage.AccessRule) string {
	verb := "block"
	switch a.Action {
	case storage.AccessAllow:
		verb = "always allow"
	case storage.AccessChallenge:
		verb = "check visitors"
	}
	where := "all sites"
	if a.Site != "" {
		where = a.Site
	}
	t := fmt.Sprintf("%s on %s", verb, where)
	if a.ExpiresAt != nil {
		t += " until " + a.ExpiresAt.UTC().Format("2 Jan 2006 15:04 UTC")
	}
	if a.Note != "" {
		t += " (" + a.Note + ")"
	}
	return t
}

// ---------- block page ----------

func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request, _ storage.User) {
	pages, err := s.o.DB.BlockPages(r.Context())
	if err != nil {
		s.internalError(w, "database error", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pages":    pages,
		"defaults": storage.DefaultBlockPage,
	})
}

func (s *Server) handleBlockPageSave(w http.ResponseWriter, r *http.Request, u storage.User) {
	var in struct {
		Site string `json:"site"`
		storage.BlockPage
	}
	if !readJSON(w, r, &in) {
		return
	}
	p := storage.BlockPage{Title: strings.TrimSpace(in.Title), Message: strings.TrimSpace(in.Message), Contact: strings.TrimSpace(in.Contact)}
	if err := validateBlockPage(p); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Site != "" {
		if _, ok := s.findSite(in.Site); !ok {
			writeError(w, http.StatusBadRequest, "unknown site "+strconv.Quote(in.Site))
			return
		}
	}
	if err := s.o.DB.SaveBlockPage(r.Context(), in.Site, p); err != nil {
		s.internalError(w, "could not save", err)
		return
	}
	target := in.Site
	if target == "" {
		target = "all sites"
	}
	detail := "custom text"
	if p.Empty() {
		detail = "back to the default text"
	}
	s.audit(r, u.Email, "settings.block_page", target, detail)
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

func validateBlockPage(p storage.BlockPage) error {
	switch {
	case len(p.Title) > 80:
		return errors.New("keep the title under 80 characters")
	case len(p.Message) > 600:
		return errors.New("keep the message under 600 characters")
	case len(p.Contact) > 200:
		return errors.New("keep the contact under 200 characters")
	}
	if c := p.Contact; c != "" {
		low := strings.ToLower(c)
		isURL := strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")
		isMail := !strings.Contains(c, "://") && strings.Count(c, "@") == 1 && !strings.ContainsAny(c, " <>\"'")
		if !isURL && !isMail {
			return errors.New("the contact must be an email address or a link starting with https://")
		}
		if strings.ContainsAny(c, " \t\r\n<>\"") {
			return errors.New("the contact can't contain spaces, quotes or angle brackets")
		}
	}
	return nil
}
