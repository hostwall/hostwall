package proxy

import (
	"crypto/tls"
	"hash/fnv"
	"net/http"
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
	if s.Config.LoadBalance == config.LBIPHash && clientIP != "" {
		h := fnv.New32a()
		h.Write([]byte(clientIP))
		return int(h.Sum32() % uint32(n))
	}
	return int(s.next.Add(1) % uint64(n))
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

// rateLimiter counts requests per IP address in fixed one-minute windows.
// Each shard forgets its counts when a new minute starts, so memory stays
// bounded by the addresses seen in one minute.
type rateLimiter struct {
	limit  int
	shards [rateShards]rateShard
}

type rateShard struct {
	mu     sync.Mutex
	minute int64
	counts map[string]int
}

// limiters keeps one limiter per site across reloads, so a config change
// doesn't reset everyone's count.
var limiters sync.Map // domain -> *rateLimiter

func limiterFor(s config.Site) *rateLimiter {
	if s.RateLimit <= 0 {
		limiters.Delete(s.Domain)
		return nil
	}
	if v, ok := limiters.Load(s.Domain); ok {
		l := v.(*rateLimiter)
		if l.limit == s.RateLimit {
			return l
		}
	}
	l := &rateLimiter{limit: s.RateLimit}
	limiters.Store(s.Domain, l)
	return l
}

// hit counts a request and returns how many requests the address has made
// this minute, including this one.
func (l *rateLimiter) hit(ip string, now time.Time) int {
	h := fnv.New32a()
	h.Write([]byte(ip))
	sh := &l.shards[h.Sum32()%rateShards]
	minute := now.Unix() / 60
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.minute != minute || sh.counts == nil {
		sh.minute = minute
		sh.counts = make(map[string]int)
	}
	sh.counts[ip]++
	return sh.counts[ip]
}

// retryAfter is the number of seconds until the current window ends.
func retryAfter(now time.Time) int {
	return 60 - int(now.Unix()%60)
}
