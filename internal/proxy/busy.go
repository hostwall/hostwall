package proxy

import (
	"sync/atomic"
	"time"
)

// busyCount and busyLogged rate-limit the "too busy" warning: during a flood
// it would otherwise be logged for every refused request.
var (
	busyCount  atomic.Int64
	busyLogged atomic.Int64 // Unix seconds of the last warning
)

func (h *Handler) logBusy(site string) {
	n := busyCount.Add(1)
	now := time.Now().Unix()
	last := busyLogged.Load()
	if now-last < 10 || !busyLogged.CompareAndSwap(last, now) {
		return
	}
	busyCount.Add(-n)
	h.log.Warn("request bodies refused: every inspection slot was busy (a flood of large requests?)",
		"site", site, "refused", n)
}
