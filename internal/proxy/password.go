package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/auth"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// passwordGate checks HTTP basic authentication for a site. Checking a
// bcrypt hash takes a noticeable fraction of a second, so a successful
// sign-in is remembered for a while by a salted hash of the credentials,
// and the password itself is never kept.
type passwordGate struct {
	cfg   *config.SitePassword
	users map[string]string // name -> bcrypt hash
	salt  [32]byte

	mu    sync.Mutex
	known map[[32]byte]time.Time // credentials digest -> valid until
	fails *auth.Limiter          // failed sign-ins per address
}

const (
	passwordRemember = 10 * time.Minute
	passwordMaxKnown = 10000
	// passwordFails failed sign-ins from one address within
	// passwordFailWindow lock it out until the window passes.
	passwordFails      = 10
	passwordFailWindow = 15 * time.Minute
)

func newPasswordGate(p *config.SitePassword) *passwordGate {
	if p == nil || len(p.Users) == 0 {
		return nil
	}
	g := &passwordGate{cfg: p, users: map[string]string{}, known: map[[32]byte]time.Time{},
		fails: auth.NewLimiter(passwordFails, passwordFailWindow)}
	for _, u := range p.Users {
		g.users[u.Name] = u.Hash
	}
	_, _ = rand.Read(g.salt[:])
	return g
}

// gateResult is what the gate decided.
type gateResult int

const (
	gateOpen   gateResult = iota // not covered, or signed in
	gateAsk                      // ask for a user name and password
	gateLocked                   // too many failed sign-ins from the address
)

// check decides a request from ip. A covered request without valid
// credentials is asked to sign in.
func (g *passwordGate) check(r *http.Request, ip string, now time.Time) gateResult {
	if g == nil || !g.cfg.Covers(cleanRulePath("/"+r.URL.Path)) {
		return gateOpen
	}
	if !g.fails.Allowed(ip) {
		return gateLocked
	}
	name, pw, ok := r.BasicAuth()
	if !ok {
		return gateAsk
	}
	digest := sha256.Sum256(append(append(g.salt[:], name+"\x00"...), pw...))
	g.mu.Lock()
	until, seen := g.known[digest]
	g.mu.Unlock()
	if seen && now.Before(until) {
		return gateOpen
	}
	hash, exists := g.users[name]
	if !auth.CheckPasswordOrDummy(hash, pw) || !exists {
		g.fails.Fail(ip)
		if !g.fails.Allowed(ip) {
			return gateLocked
		}
		return gateAsk
	}
	g.mu.Lock()
	if len(g.known) >= passwordMaxKnown {
		g.known = map[[32]byte]time.Time{}
	}
	g.known[digest] = now.Add(passwordRemember)
	g.mu.Unlock()
	return gateOpen
}

// askPassword answers 401 with a challenge for the site.
func askPassword(w http.ResponseWriter, r *http.Request, site, requestID string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+strings.ReplaceAll(site, `"`, "")+`", charset="UTF-8"`)
	writePage(w, r, page{Status: http.StatusUnauthorized, Title: "Sign in required",
		Message:   "This page is protected by a password. Enter the user name and password you were given.",
		RequestID: requestID, Color: "#5d6470"})
}

// passwordLockedPage answers an address with too many failed sign-ins.
func passwordLockedPage(requestID string) page {
	return page{Status: http.StatusTooManyRequests, Title: "Too many sign-in attempts",
		Message:   "There were too many wrong passwords from your address. Please wait 15 minutes and try again.",
		RequestID: requestID, Color: "#b45309"}
}

// passwordEvent builds the event recorded when an address is locked out.
func passwordEvent(r *http.Request, site *Site, st *reqState) storage.Event {
	ev := accessEvent(r, site, st, &accessHit{accessRule: &accessRule{}})
	ev.Category = storage.CategoryPasswordGuessing
	return ev
}
