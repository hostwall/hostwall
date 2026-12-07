package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// Passive checks: an address that refuses connections gets no traffic for
// a while, doubling up to a minute while it keeps refusing.
const (
	firstBackoff = 5 * time.Second
	maxBackoff   = time.Minute
	// activeFails is how many failed health checks in a row take an
	// address out of rotation; one good check brings it back.
	activeFails  = 2
	checkTimeout = 5 * time.Second
)

// Health tracks whether each app address answers. It outlives routing
// tables, so a reload keeps what it knows. Every address is watched
// passively (connections refused); sites with a health check are also
// asked for a page now and then.
type Health struct {
	log *slog.Logger
	// OnChange, when set, is called when an app address goes down or comes
	// back, outside the lock.
	OnChange func(site, addr string, down bool, reason string)

	mu    sync.Mutex
	ups   map[string]*upstream // site + " " + address
	sites map[string][]string  // site -> keys, in config order
}

type upstream struct {
	site, addr string
	key        string

	down    atomic.Bool
	active  atomic.Bool  // has a health check
	retryAt atomic.Int64 // unix nanoseconds; passive: try again after this

	// Guarded by Health.mu.
	url       *url.URL
	check     config.HealthCheck
	host      string
	transport http.RoundTripper
	backoff   time.Duration
	fails     int
	lastErr   string
	since     time.Time
	lastCheck time.Time
	nextCheck time.Time
	checking  bool
}

// UpstreamStatus is the health of one app address.
type UpstreamStatus struct {
	Address string `json:"address"`
	Up      bool   `json:"up"`
	// Checked is set when the site has a health check.
	Checked   bool      `json:"checked"`
	Error     string    `json:"error,omitempty"`
	Since     time.Time `json:"since,omitzero"` // when it last went up or down
	LastCheck time.Time `json:"last_check,omitzero"`
}

// NewHealth returns an empty tracker; Run starts the health checks.
func NewHealth(log *slog.Logger) *Health {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Health{log: log, ups: map[string]*upstream{}, sites: map[string][]string{}}
}

// track registers a site's addresses and returns their trackers, in the
// order of urls.
func (h *Health) track(sc config.Site, urls []*url.URL, transport http.RoundTripper) []*upstream {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*upstream, len(urls))
	keys := make([]string, len(urls))
	host := sc.Domain
	for i, u := range urls {
		addr := u.String()
		if i < len(sc.Upstream) {
			addr = strings.TrimSpace(sc.Upstream[i]) // as written in the settings
		}
		key := sc.Domain + " " + addr
		up := h.ups[key]
		if up == nil {
			up = &upstream{site: sc.Domain, addr: addr, key: key, since: time.Now()}
			h.ups[key] = up
		}
		up.url, up.transport = u, transport
		switch sc.HostHeader {
		case "":
			up.host = host
		case "upstream":
			up.host = u.Host
		default:
			up.host = sc.HostHeader
		}
		if sc.HealthCheck != nil {
			if up.check != *sc.HealthCheck {
				up.nextCheck = time.Time{} // check soon after a change
			}
			up.check = *sc.HealthCheck
			up.active.Store(true)
		} else {
			up.check = config.HealthCheck{}
			up.active.Store(false)
		}
		out[i], keys[i] = up, key
	}
	h.sites[sc.Domain] = keys
	return out
}

// retain forgets sites that are no longer configured.
func (h *Health) retain(sites map[string]bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for site := range h.sites {
		if !sites[site] {
			delete(h.sites, site)
		}
	}
	keep := map[string]bool{}
	for _, keys := range h.sites {
		for _, k := range keys {
			keep[k] = true
		}
	}
	for k := range h.ups {
		if !keep[k] {
			delete(h.ups, k)
		}
	}
}

// usable reports whether an address may get traffic now. An address that
// refused connections is tried again after its back-off, unless the site
// has a health check, which decides when it is back.
func (u *upstream) usable(now time.Time) bool {
	if !u.down.Load() {
		return true
	}
	return !u.active.Load() && now.UnixNano() >= u.retryAt.Load()
}

// failed records a refused connection or a failed health check.
func (h *Health) failed(u *upstream, reason string, active bool) {
	wentDown := false
	defer func() {
		if wentDown && h.OnChange != nil {
			h.OnChange(u.site, u.addr, true, reason)
		}
	}()
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	u.lastErr = reason
	if active {
		u.fails++
		if u.fails < activeFails {
			return
		}
	}
	if u.down.Load() {
		u.backoff = min(u.backoff*2, maxBackoff)
	} else {
		u.backoff = firstBackoff
		u.since = now
		u.down.Store(true)
		wentDown = true
		h.log.Warn("app address is down; sending its traffic to the others", "site", u.site, "address", u.addr, "reason", reason)
	}
	u.retryAt.Store(now.Add(u.backoff).UnixNano())
}

// ok records an answer from the address.
func (h *Health) ok(u *upstream) {
	cameBack := false
	defer func() {
		if cameBack && h.OnChange != nil {
			h.OnChange(u.site, u.addr, false, "")
		}
	}()
	h.mu.Lock()
	defer h.mu.Unlock()
	u.fails = 0
	if u.down.Load() {
		u.down.Store(false)
		cameBack = true
		u.since = time.Now()
		u.lastErr = ""
		h.log.Info("app address is back up", "site", u.site, "address", u.addr)
	}
}

// Run checks addresses with a health check until ctx ends.
func (h *Health) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			h.checkDue(ctx, now)
		}
	}
}

func (h *Health) checkDue(ctx context.Context, now time.Time) {
	h.mu.Lock()
	var due []*upstream
	for _, u := range h.ups {
		if u.active.Load() && !u.checking && !now.Before(u.nextCheck) {
			u.checking = true
			u.nextCheck = now.Add(time.Duration(u.check.Interval) * time.Second)
			due = append(due, u)
		}
	}
	h.mu.Unlock()
	for _, u := range due {
		go h.probe(ctx, u)
	}
}

// probe asks one address for the health check page. An answer below 500
// is healthy: a 404 or a redirect still means the app is running.
func (h *Health) probe(ctx context.Context, u *upstream) {
	h.mu.Lock()
	target := *u.url
	target.Path = strings.TrimSuffix(target.Path, "/") + u.check.Path
	host, transport := u.host, u.transport
	timeout := min(time.Duration(u.check.Interval)*time.Second, checkTimeout)
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reason := ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err == nil {
		req.Host = host
		req.Header.Set("User-Agent", "HostWall health check")
		var resp *http.Response
		if resp, err = transport.RoundTrip(req); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			if resp.StatusCode >= 500 {
				reason = "health check answered " + resp.Status
			}
		}
	}
	if err != nil {
		reason = "health check failed: " + shortNetError(err)
	}
	if ctx.Err() == context.Canceled {
		return
	}
	if reason == "" {
		h.ok(u)
	} else {
		h.failed(u, reason, true)
	}
	h.mu.Lock()
	u.checking = false
	u.lastCheck = time.Now()
	h.mu.Unlock()
}

// Site returns the health of a site's addresses, in config order.
func (h *Health) Site(domain string) []UpstreamStatus {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []UpstreamStatus
	for _, k := range h.sites[domain] {
		u := h.ups[k]
		if u == nil {
			continue
		}
		out = append(out, UpstreamStatus{Address: u.addr, Up: !u.down.Load(), Checked: u.active.Load(),
			Error: u.lastErr, Since: u.since, LastCheck: u.lastCheck})
	}
	return out
}

// All returns the health of every site's addresses.
func (h *Health) All() map[string][]UpstreamStatus {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	sites := make([]string, 0, len(h.sites))
	for s := range h.sites {
		sites = append(sites, s)
	}
	h.mu.Unlock()
	out := make(map[string][]UpstreamStatus, len(sites))
	for _, s := range sites {
		out[s] = h.Site(s)
	}
	return out
}

// isDialError reports whether err happened before anything was sent: the
// address refused the connection or couldn't be reached.
func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func shortNetError(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		msg := op.Err.Error()
		switch {
		case strings.Contains(msg, "refused"):
			return "connection refused"
		case strings.Contains(msg, "timeout"), strings.Contains(msg, "i/o timeout"):
			return "no answer (timed out)"
		}
		return msg
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer (timed out)"
	}
	return err.Error()
}

// failover sends a request to another address when its address refuses
// the connection. Only requests without a body are sent again: nothing
// reached the app, but the body can't be read twice.
type failover struct {
	site   *Site
	health *Health
	next   http.RoundTripper
}

func (f *failover) RoundTrip(req *http.Request) (*http.Response, error) {
	st, _ := req.Context().Value(ctxKey{}).(*reqState)
	if st == nil || st.upstream <= 0 || st.upstream > len(f.site.health) {
		return f.next.RoundTrip(req)
	}
	idx := st.upstream - 1
	resp, err := f.next.RoundTrip(req)
	if err == nil {
		if f.site.health[idx].down.Load() {
			f.health.ok(f.site.health[idx])
		}
		return resp, nil
	}
	if !isDialError(err) || req.Context().Err() != nil {
		return nil, err
	}
	f.health.failed(f.site.health[idx], shortNetError(err), false)
	if req.Body != nil && req.Body != http.NoBody {
		return nil, err
	}
	alt := f.site.alternative(idx, time.Now())
	if alt < 0 {
		return nil, err
	}
	from, to := f.site.upstreams[idx], f.site.upstreams[alt]
	if from.Path != to.Path {
		return nil, err
	}
	r2 := req.Clone(req.Context())
	r2.URL.Scheme, r2.URL.Host = to.Scheme, to.Host
	if f.site.Config.HostHeader == "upstream" {
		r2.Host = to.Host
	}
	st.upstream = alt + 1
	resp, err = f.next.RoundTrip(r2)
	if err == nil {
		if f.site.health[alt].down.Load() {
			f.health.ok(f.site.health[alt])
		}
	} else if isDialError(err) {
		f.health.failed(f.site.health[alt], shortNetError(err), false)
	}
	return resp, err
}

// alternative returns another usable address than idx, or -1.
func (s *Site) alternative(idx int, now time.Time) int {
	n := len(s.upstreams)
	for k := 1; k < n; k++ {
		j := (idx + k) % n
		if s.health[j].usable(now) {
			return j
		}
	}
	return -1
}
