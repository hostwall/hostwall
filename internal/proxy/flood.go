package proxy

import (
	"sync"
	"sync/atomic"
	"time"
)

// FloodHold is how long a site keeps checking every visitor after a flood:
// each second over the threshold extends it.
const FloodHold = 10 * time.Minute

// flood counts a site's requests per second. Counts are approximate under
// heavy concurrency, which is fine for spotting a flood.
type flood struct {
	sec   atomic.Int64
	n     atomic.Int64
	until atomic.Int64 // unix seconds; checks run while now < until
}

// floods keeps each site's counter across reloads.
var floods sync.Map // domain -> *flood

func floodFor(domain string) *flood {
	if v, ok := floods.Load(domain); ok {
		return v.(*flood)
	}
	v, _ := floods.LoadOrStore(domain, &flood{})
	return v.(*flood)
}

// hit counts a request. It reports whether this request started a flood:
// the site went over threshold requests in one second while not already
// in flood mode.
func (f *flood) hit(now time.Time, threshold int) bool {
	sec := now.Unix()
	if old := f.sec.Load(); old != sec && f.sec.CompareAndSwap(old, sec) {
		f.n.Store(0)
	}
	if f.n.Add(1) <= int64(threshold) {
		return false
	}
	hold := now.Add(FloodHold).Unix()
	for {
		prev := f.until.Load()
		if prev >= hold {
			return false
		}
		if f.until.CompareAndSwap(prev, hold) {
			return prev <= sec
		}
	}
}

// active reports whether the site is in flood mode.
func (f *flood) active(now time.Time) bool { return now.Unix() < f.until.Load() }

// Floods returns the sites in flood mode and when it ends.
func Floods(now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	floods.Range(func(k, v any) bool {
		if u := v.(*flood).until.Load(); now.Unix() < u {
			out[k.(string)] = time.Unix(u, 0)
		}
		return true
	})
	return out
}

// EndFlood takes a site out of flood mode, for example after the admin
// checked that the traffic is real.
func EndFlood(domain string) {
	if v, ok := floods.Load(domain); ok {
		f := v.(*flood)
		f.until.Store(0)
		f.n.Store(0)
	}
}

// underAttack reports whether "under attack" mode is on: every visitor of
// every site is checked.
func (t *Table) underAttack(now time.Time) bool {
	return !t.attackUntil.IsZero() && now.Before(t.attackUntil)
}
