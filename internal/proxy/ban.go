package proxy

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// BanLimits are the limits for automatic bans. A limit of 0 is off.
type BanLimits struct {
	Attacks  int // blocked attacks within Window
	NotFound int // "not found" answers within Window
	Window   time.Duration
	Duration time.Duration // how long a ban lasts
}

// Banner counts bad behaviour per address and bans an address that goes
// over a limit by calling OnBan, which adds a temporary block rule. It is
// kept across configuration reloads so counts survive them.
type Banner struct {
	limits atomic.Pointer[BanLimits]
	onBan  func(ip, reason string, until time.Time)

	mu   sync.Mutex
	m    map[string]*banCount
	adds int
}

type banCount struct {
	start    time.Time // start of the current window
	attacks  int
	notFound int
	until    time.Time // banned until; no counting before then
}

// maxBanEntries caps the addresses tracked; past it, counting starts over.
const maxBanEntries = 200000

// NewBanner returns a Banner that calls onBan (in its own goroutine) when
// an address goes over a limit.
func NewBanner(onBan func(ip, reason string, until time.Time)) *Banner {
	return &Banner{onBan: onBan, m: map[string]*banCount{}}
}

// SetLimits changes the limits.
func (b *Banner) SetLimits(l BanLimits) {
	if b == nil {
		return
	}
	b.limits.Store(&l)
}

// Attack counts a blocked attack from ip.
func (b *Banner) Attack(ip string, now time.Time) { b.note(ip, true, now) }

// NotFound counts a "not found" answer to ip.
func (b *Banner) NotFound(ip string, now time.Time) { b.note(ip, false, now) }

func (b *Banner) note(ip string, attack bool, now time.Time) {
	if b == nil || ip == "" {
		return
	}
	l := b.limits.Load()
	if l == nil || l.Window <= 0 || (attack && l.Attacks == 0) || (!attack && l.NotFound == 0) {
		return
	}
	b.mu.Lock()
	c := b.m[ip]
	if c == nil {
		if len(b.m) >= maxBanEntries {
			b.m = map[string]*banCount{}
		}
		c = &banCount{start: now}
		b.m[ip] = c
	}
	if now.Before(c.until) {
		b.mu.Unlock()
		return
	}
	if now.Sub(c.start) >= l.Window {
		*c = banCount{start: now}
	}
	reason := ""
	if attack {
		if c.attacks++; c.attacks >= l.Attacks {
			reason = fmt.Sprintf("%d attacks blocked in %s", c.attacks, spell(l.Window))
		}
	} else if c.notFound++; c.notFound >= l.NotFound {
		reason = fmt.Sprintf("%d pages not found in %s", c.notFound, spell(l.Window))
	}
	var until time.Time
	if reason != "" {
		until = now.Add(l.Duration)
		*c = banCount{start: now, until: until}
	}
	if b.adds++; b.adds%1000 == 0 {
		b.prune(now, l.Window)
	}
	b.mu.Unlock()
	if reason != "" && b.onBan != nil {
		go b.onBan(ip, reason, until)
	}
}

// prune forgets addresses whose window and ban are over. b.mu is held.
func (b *Banner) prune(now time.Time, window time.Duration) {
	for ip, c := range b.m {
		if now.Sub(c.start) >= window && !now.Before(c.until) {
			delete(b.m, ip)
		}
	}
}

// Forget clears an address's counts and ban, so it is counted afresh;
// used when someone removes its ban.
func (b *Banner) Forget(ip string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	delete(b.m, ip)
	b.mu.Unlock()
}

// spell writes a duration the way people say it: "10 minutes", "1 hour".
func spell(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return unit(int(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int(d/time.Hour), "hour")
	case d >= time.Minute:
		return unit(int(d/time.Minute), "minute")
	}
	return unit(int(d/time.Second), "second")
}
