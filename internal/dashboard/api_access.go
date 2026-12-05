package dashboard

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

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
	writeJSON(w, http.StatusOK, map[string]any{"rules": out, "your_ip": clientKey(r)})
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
		IP        string `json:"ip"`
		Country   string `json:"country"` // instead of ip: block a country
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
	if country != "" {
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
	if country == "" {
		cidr = p.String()
	}
	rule := storage.AccessRule{Site: in.Site, CIDR: cidr, Country: country, Action: in.Action, Note: clip(strings.TrimSpace(in.Note), 200), CreatedBy: u.Email}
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
	if country != "" {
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
	s.reloadAndRespond(w, r.Context(), map[string]any{})
}

// accessText describes a rule, e.g. "block on all sites until 5 Dec 14:00 UTC (scanner)".
// accessTarget names what a rule covers, for the audit log.
func accessTarget(a storage.AccessRule) string {
	if a.Country != "" {
		return geoip.Name(a.Country) + " (" + a.Country + ")"
	}
	return a.CIDR
}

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
