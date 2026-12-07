// Package recorder collects security events and traffic counters from the
// request path without slowing it down, writes them to storage in batches,
// and exposes Prometheus metrics.
package recorder

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
)

// Outcome describes how one request was handled.
type Outcome struct {
	Site      string
	Blocked   bool
	Monitored bool
	// Challenged got the visitor check page (or answered one).
	Challenged bool
	Error      bool // upstream error or inspection failure
	Inspected  bool
	WAF        time.Duration
}

// Recorder buffers events and counters. All methods are safe for
// concurrent use; Request and Event never block.
type Recorder struct {
	// OnBlocked, when set, is told about every blocked request (for attack
	// alerts). It must be fast and must not block.
	OnBlocked func(site, category string)

	db  *storage.DB
	log *slog.Logger

	events  chan storage.Event
	dropped atomic.Int64

	requests    chan storage.RequestLog
	droppedReqs atomic.Int64
	logRequests atomic.Bool

	// Country, if set, adds the visitor's country to events and request log
	// entries as they are written, off the request path. Set it before Run.
	Country func(ip string) string

	mu      sync.Mutex
	pending map[statKey]*storage.StatRow
	metrics map[string]*siteMetrics
	live    [liveSeconds]liveSlot
}

// liveSeconds is how far back Live reports.
const liveSeconds = 60

type liveSlot struct {
	sec               int64
	requests, blocked int64
}

type statKey struct {
	minute int64
	site   string
}

type siteMetrics struct {
	allowed, blocked, monitored, errors int64
	wafSeconds                          float64
	inspected                           int64
}

// New creates a recorder. Call Run to start writing.
func New(db *storage.DB, log *slog.Logger) *Recorder {
	return &Recorder{
		db:       db,
		log:      log,
		events:   make(chan storage.Event, 4096),
		requests: make(chan storage.RequestLog, 16384),
		pending:  map[statKey]*storage.StatRow{},
		metrics:  map[string]*siteMetrics{},
	}
}

// Request counts one handled request.
func (r *Recorder) Request(o Outcome) {
	minute := time.Now().Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	k := statKey{minute, o.Site}
	row := r.pending[k]
	if row == nil {
		row = &storage.StatRow{Minute: minute, Site: o.Site}
		r.pending[k] = row
	}
	m := r.metrics[o.Site]
	if m == nil {
		m = &siteMetrics{}
		r.metrics[o.Site] = m
	}
	row.Requests++
	now := time.Now().Unix()
	slot := &r.live[now%liveSeconds]
	if slot.sec != now {
		*slot = liveSlot{sec: now}
	}
	slot.requests++
	if o.Blocked {
		slot.blocked++
	}
	switch {
	case o.Blocked:
		row.Blocked++
		m.blocked++
	case o.Monitored:
		row.Monitored++
		m.monitored++
	default:
		m.allowed++
	}
	if o.Error {
		row.Errors++
		m.errors++
	}
	if o.Inspected {
		row.Inspected++
		row.WAFMicros += o.WAF.Microseconds()
		m.inspected++
		m.wafSeconds += o.WAF.Seconds()
	}
}

// Event queues a security event. If the queue is full (for example during a
// flood) the event is dropped and counted rather than slowing requests.
func (r *Recorder) Event(e storage.Event) {
	if r.OnBlocked != nil && e.Action == storage.ActionBlocked {
		r.OnBlocked(e.Site, e.Category)
	}
	select {
	case r.events <- e:
	default:
		r.dropped.Add(1)
	}
}

// SetRequestLog turns the request log on or off.
func (r *Recorder) SetRequestLog(on bool) { r.logRequests.Store(on) }

// RequestLogOn reports whether the request log is on.
func (r *Recorder) RequestLogOn() bool { return r.logRequests.Load() }

// LogRequest queues a request log entry. Like Event it never blocks: when
// the queue is full the entry is dropped and counted.
func (r *Recorder) LogRequest(l storage.RequestLog) {
	if !r.logRequests.Load() {
		return
	}
	select {
	case r.requests <- l:
	default:
		r.droppedReqs.Add(1)
	}
}

// Run writes buffered data until ctx is cancelled, then flushes once more.
func (r *Recorder) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	statsEvery := 0
	var batch []storage.Event
	flushEvents := func() {
		if len(batch) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.db.InsertEvents(wctx, batch); err != nil {
			r.log.Error("write events", "err", err, "count", len(batch))
		}
		batch = batch[:0]
	}
	var reqs []storage.RequestLog
	flushRequests := func() {
		if len(reqs) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.db.InsertRequests(wctx, reqs); err != nil {
			r.log.Error("write request log", "err", err, "count", len(reqs))
		}
		reqs = reqs[:0]
	}
	for {
		select {
		case e := <-r.events:
			batch = append(batch, r.withCountry(e))
			if len(batch) >= 200 {
				flushEvents()
			}
		case l := <-r.requests:
			reqs = append(reqs, r.reqWithCountry(l))
			if len(reqs) >= 1000 {
				flushRequests()
			}
		case <-ticker.C:
			flushEvents()
			flushRequests()
			statsEvery++
			if statsEvery >= 10 {
				statsEvery = 0
				r.flushStats()
			}
			if n := r.dropped.Swap(0); n > 0 {
				r.log.Warn("security events dropped because the queue was full", "count", n)
			}
			if n := r.droppedReqs.Swap(0); n > 0 {
				r.log.Warn("request log entries dropped because the queue was full", "count", n)
			}
		case <-ctx.Done():
			for {
				select {
				case e := <-r.events:
					batch = append(batch, r.withCountry(e))
					continue
				case l := <-r.requests:
					reqs = append(reqs, r.reqWithCountry(l))
					continue
				default:
				}
				break
			}
			flushEvents()
			flushRequests()
			r.flushStats()
			return
		}
	}
}

func (r *Recorder) withCountry(e storage.Event) storage.Event {
	if e.Country == "" && r.Country != nil {
		e.Country = r.Country(e.ClientIP)
	}
	return e
}

func (r *Recorder) reqWithCountry(l storage.RequestLog) storage.RequestLog {
	if l.Country == "" && r.Country != nil {
		l.Country = r.Country(l.ClientIP)
	}
	return l
}

// LivePoint is one second of traffic.
type LivePoint struct {
	Time     int64 `json:"t"` // Unix seconds
	Requests int64 `json:"requests"`
	Blocked  int64 `json:"blocked"`
}

// Live returns requests per second for the last minute, oldest first. It
// works whether or not the request log is on.
func (r *Recorder) Live() []LivePoint {
	now := time.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]LivePoint, 0, liveSeconds)
	for s := now - liveSeconds + 1; s <= now; s++ {
		p := LivePoint{Time: s}
		if slot := r.live[s%liveSeconds]; slot.sec == s {
			p.Requests, p.Blocked = slot.requests, slot.blocked
		}
		out = append(out, p)
	}
	return out
}

func (r *Recorder) flushStats() {
	r.mu.Lock()
	if len(r.pending) == 0 {
		r.mu.Unlock()
		return
	}
	rows := make([]storage.StatRow, 0, len(r.pending))
	for _, row := range r.pending {
		rows = append(rows, *row)
	}
	r.pending = map[statKey]*storage.StatRow{}
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.db.AddStats(ctx, rows); err != nil {
		r.log.Error("write stats", "err", err)
	}
}

// Flush writes pending stats now (used by tests and on shutdown).
func (r *Recorder) Flush() { r.flushStats() }

// WriteMetrics writes counters in the Prometheus text format.
func (r *Recorder) WriteMetrics(w io.Writer, version string) {
	r.mu.Lock()
	sites := make([]string, 0, len(r.metrics))
	snap := map[string]siteMetrics{}
	for s, m := range r.metrics {
		sites = append(sites, s)
		snap[s] = *m
	}
	r.mu.Unlock()
	sort.Strings(sites)

	fmt.Fprintf(w, "# HELP hostwall_build_info hostwall version.\n# TYPE hostwall_build_info gauge\nhostwall_build_info{version=%q} 1\n", version)
	fmt.Fprint(w, "# HELP hostwall_requests_total Requests handled, by site and result.\n# TYPE hostwall_requests_total counter\n")
	for _, s := range sites {
		m := snap[s]
		for _, kv := range []struct {
			result string
			n      int64
		}{{"allowed", m.allowed}, {"blocked", m.blocked}, {"monitored", m.monitored}} {
			fmt.Fprintf(w, "hostwall_requests_total{site=%q,result=%q} %d\n", label(s), kv.result, kv.n)
		}
	}
	fmt.Fprint(w, "# HELP hostwall_upstream_errors_total Requests that failed to reach the upstream.\n# TYPE hostwall_upstream_errors_total counter\n")
	for _, s := range sites {
		fmt.Fprintf(w, "hostwall_upstream_errors_total{site=%q} %d\n", label(s), snap[s].errors)
	}
	fmt.Fprint(w, "# HELP hostwall_waf_seconds Time spent inspecting requests.\n# TYPE hostwall_waf_seconds summary\n")
	for _, s := range sites {
		fmt.Fprintf(w, "hostwall_waf_seconds_sum{site=%q} %g\nhostwall_waf_seconds_count{site=%q} %d\n",
			label(s), snap[s].wafSeconds, label(s), snap[s].inspected)
	}
}

func label(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}
