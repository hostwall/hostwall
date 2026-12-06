package config

import (
	"reflect"
	"strings"
)

// SiteOverride holds settings changed in the dashboard (or with
// `hostwall site mode`) for a site defined in the config file. The file
// stays the source of truth for the domain, aliases, upstream and TLS; these
// protection settings are layered on top and can be reset at any time.
type SiteOverride struct {
	Mode           *string          `json:"mode,omitempty"`
	Paranoia       *int             `json:"paranoia,omitempty"`
	App            *string          `json:"app,omitempty"`
	Fail           *string          `json:"fail,omitempty"`
	Headers        *string          `json:"headers,omitempty"`
	Compress       *bool            `json:"compress,omitempty"`
	SkipPaths      *[]string        `json:"skip_paths,omitempty"`
	InspectStatic  *bool            `json:"inspect_static,omitempty"`
	LogRequests    *bool            `json:"log_requests,omitempty"`
	RateLimit      *int             `json:"rate_limit,omitempty"`
	RateLimits     *[]RateLimitRule `json:"rate_limits,omitempty"`
	Challenge      *string          `json:"challenge,omitempty"`
	FloodThreshold *int             `json:"flood_threshold,omitempty"`
	Bots           *SiteBots        `json:"bots,omitempty"`
	// Password replaces the file's password gate; one without users turns
	// it off.
	Password *SitePassword `json:"password,omitempty"`
}

// Empty reports whether the override changes nothing.
func (o SiteOverride) Empty() bool { return reflect.ValueOf(o).IsZero() }

// Apply sets the overridden fields on s and records their names in
// s.Overrides.
func (o SiteOverride) Apply(s *Site) {
	s.Overrides = nil
	mark := func(name string) { s.Overrides = append(s.Overrides, name) }
	if o.Mode != nil {
		s.Mode = lower(*o.Mode)
		mark("mode")
	}
	if o.Paranoia != nil {
		s.Paranoia = *o.Paranoia
		mark("paranoia")
	}
	if o.App != nil {
		s.App = lower(*o.App)
		mark("app")
	}
	if o.Fail != nil {
		s.Fail = lower(*o.Fail)
		mark("fail")
	}
	if o.Headers != nil {
		s.Headers = lower(*o.Headers)
		mark("headers")
	}
	if o.Compress != nil {
		v := *o.Compress
		s.Compress = &v
		mark("compress")
	}
	if o.SkipPaths != nil {
		s.SkipPaths = cleanSkipPaths(*o.SkipPaths)
		mark("skip_paths")
	}
	if o.InspectStatic != nil {
		s.InspectStatic = *o.InspectStatic
		mark("inspect_static")
	}
	if o.LogRequests != nil {
		v := *o.LogRequests
		s.LogRequests = &v
		mark("log_requests")
	}
	if o.RateLimit != nil {
		s.RateLimit = *o.RateLimit
		mark("rate_limit")
	}
	if o.RateLimits != nil {
		s.RateLimits = cleanRateLimits(*o.RateLimits)
		mark("rate_limits")
	}
	if o.Challenge != nil {
		s.Challenge = *o.Challenge
		mark("challenge")
	}
	if o.FloodThreshold != nil {
		s.FloodThreshold = *o.FloodThreshold
		mark("flood_threshold")
	}
	if o.Password != nil {
		if len(o.Password.Users) == 0 {
			s.Password = nil
		} else {
			p := *o.Password
			s.Password = &p
		}
		mark("password")
	}
	if o.Bots != nil {
		s.Bots = *o.Bots
		s.Bots.normalize()
		mark("bots")
	}
}

// DiffOverride returns the override that turns base (a normalised file
// site) into want. Fields that match the file are left out, so resetting a
// value to what the file says removes the override for it.
func DiffOverride(base, want Site) SiteOverride {
	var o SiteOverride
	if m := lower(want.Mode); m != "" && m != base.Mode {
		o.Mode = &m
	}
	if want.Paranoia != 0 && want.Paranoia != base.Paranoia {
		p := want.Paranoia
		o.Paranoia = &p
	}
	if a := lower(want.App); a != base.App {
		o.App = &a
	}
	if f := lower(want.Fail); f != "" && f != base.Fail {
		o.Fail = &f
	}
	if h := lower(want.Headers); h != "" && h != base.Headers {
		o.Headers = &h
	}
	if want.Compress != nil && *want.Compress != base.CompressOn() {
		v := *want.Compress
		o.Compress = &v
	}
	if want.SkipPaths != nil {
		sp := cleanSkipPaths(want.SkipPaths)
		if strings.Join(sp, "\n") != strings.Join(base.SkipPaths, "\n") {
			if sp == nil {
				sp = []string{}
			}
			o.SkipPaths = &sp
		}
	}
	if want.InspectStatic != base.InspectStatic {
		v := want.InspectStatic
		o.InspectStatic = &v
	}
	if want.LogRequests != nil && *want.LogRequests != base.LogRequestsOn() {
		v := *want.LogRequests
		o.LogRequests = &v
	}
	if want.RateLimit != base.RateLimit {
		v := want.RateLimit
		o.RateLimit = &v
	}
	if c := lower(want.Challenge); c != "" && c != base.Challenge && !(c == ChallengeOff && base.Challenge == "") {
		o.Challenge = &c
	}
	if !reflect.DeepEqual(want.Password, base.Password) {
		if want.Password == nil {
			o.Password = &SitePassword{}
		} else {
			p := *want.Password
			o.Password = &p
		}
	}
	if wb := want.Bots; wb != (SiteBots{}) {
		wb.normalize()
		if wb != base.Bots {
			o.Bots = &wb
		}
	}
	if want.FloodThreshold != base.FloodThreshold {
		v := want.FloodThreshold
		o.FloodThreshold = &v
	}
	if want.RateLimits != nil {
		rl := cleanRateLimits(want.RateLimits)
		if !reflect.DeepEqual(rl, base.RateLimits) && !(len(rl) == 0 && len(base.RateLimits) == 0) {
			if rl == nil {
				rl = []RateLimitRule{}
			}
			o.RateLimits = &rl
		}
	}
	return o
}
