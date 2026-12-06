package proxy

import (
	"crypto/tls"
	"fmt"
	"hash/fnv"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// Per-site reverse proxy options: upstream transport, load balancing,
// header rules and the per-IP rate limit.

type transportKey struct {
	base       http.RoundTripper
	skipVerify bool
	timeout    int
}

// transports caches derived transports so that reloads (which happen on
// every access rule change) reuse connection pools instead of opening new
// ones.
var transports sync.Map // transportKey -> http.RoundTripper

// transportFor returns base, or a copy of it that skips certificate checks
// or limits how long the app may take to answer.
func transportFor(base http.RoundTripper, s config.Site) http.RoundTripper {
	if !s.TLSSkipVerify && s.Timeout == 0 {
		return base
	}
	bt, ok := base.(*http.Transport)
	if !ok {
		return base
	}
	key := transportKey{base, s.TLSSkipVerify, s.Timeout}
	if t, ok := transports.Load(key); ok {
		return t.(http.RoundTripper)
	}
	t := bt.Clone()
	if s.TLSSkipVerify {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if bt.TLSClientConfig != nil {
			cfg = bt.TLSClientConfig.Clone()
		}
		cfg.InsecureSkipVerify = true //nolint:gosec // the site owner asked for it (tls_skip_verify)
		t.TLSClientConfig = cfg
	}
	if s.Timeout > 0 {
		t.ResponseHeaderTimeout = time.Duration(s.Timeout) * time.Second
	}
	actual, _ := transports.LoadOrStore(key, http.RoundTripper(t))
	return actual.(http.RoundTripper)
}

// pickUpstream chooses the app address for a request.
func (s *Site) pickUpstream(clientIP string) int {
	n := len(s.upstreams)
	if n == 1 {
		return 0
	}
	var i int
	if s.Config.LoadBalance == config.LBIPHash && clientIP != "" {
		h := fnv.New32a()
		h.Write([]byte(clientIP))
		i = int(h.Sum32() % uint32(n))
	} else {
		i = int(s.next.Add(1) % uint64(n))
	}
	if s.health == nil {
		return i
	}
	// Skip addresses that are down. When all are, try the usual one:
	// it may be back, and the visitor gets an error page either way.
	now := time.Now()
	for k := range n {
		if j := (i + k) % n; s.health[j].usable(now) {
			return j
		}
	}
	return i
}

func applyHeaderRules(h http.Header, rules []config.HeaderRule) {
	for _, r := range rules {
		if r.Remove {
			h.Del(r.Name)
		} else {
			h.Set(r.Name, r.Value)
		}
	}
}

const rateShards = 32

// rateLimiter counts requests per IP address in fixed windows (a second, a
// minute or an hour). Each shard forgets its counts when a new window
// starts, so memory stays bounded by the addresses seen in one window.
type rateLimiter struct {
	limit  int
	window int64 // seconds
	shards [rateShards]rateShard
}

type rateShard struct {
	mu     sync.Mutex
	slot   int64
	counts map[string]int
}

// limiters keeps limiters across reloads, so a config change doesn't reset
// everyone's count. Keys include the limit, so changing it starts afresh.
var limiters sync.Map // key -> *rateLimiter

func sharedLimiter(key string, limit int, window int64) *rateLimiter {
	key = fmt.Sprintf("%s|%d|%d", key, limit, window)
	if v, ok := limiters.Load(key); ok {
		return v.(*rateLimiter)
	}
	v, _ := limiters.LoadOrStore(key, &rateLimiter{limit: limit, window: window})
	return v.(*rateLimiter)
}

// limiterFor returns the site-wide limiter (requests a minute), or nil.
func limiterFor(s config.Site) *rateLimiter {
	if s.RateLimit <= 0 {
		return nil
	}
	return sharedLimiter(s.Domain, s.RateLimit, 60)
}

// pathLimit is one path rate limit with its counter.
type pathLimit struct {
	rule config.RateLimitRule
	l    *rateLimiter
}

// pathLimitsFor returns the site's path limits, most specific first: longer
// paths before shorter ones, and rules for some methods before rules for all.
func pathLimitsFor(s config.Site) []pathLimit {
	var out []pathLimit
	for _, r := range s.EffectiveRateLimits() {
		key := s.Domain + "|" + r.Path + "|" + strings.Join(r.Methods, ",")
		out = append(out, pathLimit{rule: r, l: sharedLimiter(key, r.Requests, r.WindowSeconds())})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].rule, out[j].rule
		if len(a.Path) != len(b.Path) {
			return len(a.Path) > len(b.Path)
		}
		return len(a.Methods) > len(b.Methods)
	})
	return out
}

// hit counts a request and returns how many requests the address has made
// in the current window, including this one.
func (l *rateLimiter) hit(ip string, now time.Time) int {
	h := fnv.New32a()
	h.Write([]byte(ip))
	sh := &l.shards[h.Sum32()%rateShards]
	slot := now.Unix() / l.window
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.slot != slot || sh.counts == nil {
		sh.slot = slot
		sh.counts = make(map[string]int)
	}
	sh.counts[ip]++
	return sh.counts[ip]
}

// retryAfter is the number of seconds until the window ends.
func (l *rateLimiter) retryAfter(now time.Time) int {
	return int(l.window - now.Unix()%l.window)
}

// rateHit describes a request over a rate limit.
type rateHit struct {
	l     *rateLimiter
	path  string // "" for the site-wide limit
	per   string
	first bool // the first request over the limit in this window
}

// checkRate counts the request against the most specific path limit that
// matches and, if siteWide, the site-wide limit, and reports the limit it
// went over.
func (s *Site) checkRate(r *http.Request, ip string, now time.Time, siteWide bool) *rateHit {
	var hit *rateHit
	if len(s.pathLimits) > 0 {
		p := path.Clean("/" + r.URL.Path)
		for _, pl := range s.pathLimits {
			if !pl.rule.MatchesPath(p) || !pl.rule.MatchesMethod(r.Method) {
				continue
			}
			if n := pl.l.hit(ip, now); n > pl.l.limit {
				hit = &rateHit{l: pl.l, path: pl.rule.Path, per: pl.rule.Per, first: n == pl.l.limit+1}
			}
			break
		}
	}
	if s.limiter != nil && siteWide {
		if n := s.limiter.hit(ip, now); n > s.limiter.limit && hit == nil {
			hit = &rateHit{l: s.limiter, per: "minute", first: n == s.limiter.limit+1}
		}
	}
	return hit
}
