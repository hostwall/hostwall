package waf

import (
	"errors"
	"net/http"
	"runtime"
	"time"
)

// ErrBusy means a request body couldn't be inspected because every body
// inspection slot stayed busy for longer than bodyWait. The request must be
// refused (not passed on uninspected, even on fail-open sites): otherwise a
// flood of large bodies would switch the firewall off for everyone.
var ErrBusy = errors.New("too many request bodies being inspected; try again")

// Checking a request body costs far more than checking headers: every form
// or JSON field runs through the rules (about 0.5 ms a field on a small
// CPU). Body inspections share a fixed number of slots, about half the CPU
// cores, so a flood of large bodies can't take the CPU away from page views
// and other requests without a body, which never wait.
var (
	bodySlots = make(chan struct{}, bodySlotCount())
	bodyWait  = 3 * time.Second // a variable so tests can shorten it
)

func bodySlotCount() int {
	n := runtime.GOMAXPROCS(0) / 2
	if n < 1 {
		n = 1
	}
	return n
}

// hasBody reports whether r carries a body to inspect.
func hasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

// acquireBodySlot waits for a body inspection slot. It returns a release
// function, or ErrBusy after bodyWait (or when the request is cancelled).
func acquireBodySlot(r *http.Request) (func(), error) {
	select {
	case bodySlots <- struct{}{}:
		return func() { <-bodySlots }, nil
	default:
	}
	t := time.NewTimer(bodyWait)
	defer t.Stop()
	select {
	case bodySlots <- struct{}{}:
		return func() { <-bodySlots }, nil
	case <-t.C:
		return nil, ErrBusy
	case <-r.Context().Done():
		return nil, ErrBusy
	}
}
