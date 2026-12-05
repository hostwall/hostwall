// Package bots recognises well-known crawlers by their user agent and
// verifies the ones whose operators publish how: a reverse DNS lookup of
// the address must give a host name under the operator's domain, and that
// name must resolve back to the same address.
package bots

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// Categories of bots.
const (
	Search  = "search"  // search engines
	AI      = "ai"      // AI crawlers and assistants
	SEO     = "seo"     // SEO and marketing crawlers
	Preview = "preview" // link previews in chat and social apps
	Monitor = "monitor" // uptime monitors
)

// Bot is a known crawler.
type Bot struct {
	Name     string
	Category string
	// Domains are the reverse DNS domains the operator documents. Empty
	// means the bot can't be verified this way.
	Domains []string
	needle  string // lowercase substring of the user agent
}

// Verifiable reports whether the bot's address can be checked.
func (b *Bot) Verifiable() bool { return len(b.Domains) > 0 }

// known is checked in order: specific names before the names they contain.
var known = []*Bot{
	// Search engines that document reverse DNS verification.
	{needle: "googlebot", Name: "Googlebot", Category: Search, Domains: []string{"googlebot.com", "google.com"}},
	{needle: "google-inspectiontool", Name: "Google Inspection Tool", Category: Search, Domains: []string{"googlebot.com", "google.com"}},
	{needle: "adsbot-google", Name: "Google AdsBot", Category: Search, Domains: []string{"googlebot.com", "google.com"}},
	{needle: "mediapartners-google", Name: "Google AdSense", Category: Search, Domains: []string{"googlebot.com", "google.com"}},
	{needle: "storebot-google", Name: "Google StoreBot", Category: Search, Domains: []string{"googlebot.com", "google.com"}},
	{needle: "bingbot", Name: "Bingbot", Category: Search, Domains: []string{"search.msn.com"}},
	{needle: "adidxbot", Name: "Bing AdIdxBot", Category: Search, Domains: []string{"search.msn.com"}},
	{needle: "bingpreview", Name: "Bing Preview", Category: Search, Domains: []string{"search.msn.com"}},
	{needle: "applebot", Name: "Applebot", Category: Search, Domains: []string{"applebot.apple.com"}},
	{needle: "yandex", Name: "Yandex", Category: Search, Domains: []string{"yandex.ru", "yandex.net", "yandex.com"}},
	{needle: "baiduspider", Name: "Baidu", Category: Search, Domains: []string{"baidu.com", "baidu.jp"}},
	{needle: "petalbot", Name: "PetalBot", Category: Search, Domains: []string{"petalsearch.com", "aspiegel.com"}},
	{needle: "duckduckbot", Name: "DuckDuckBot", Category: Search},
	{needle: "seznambot", Name: "SeznamBot", Category: Search, Domains: []string{"seznam.cz"}},

	// AI crawlers and assistants.
	{needle: "amazonbot", Name: "Amazonbot", Category: AI, Domains: []string{"crawl.amazonbot.amazon"}},
	{needle: "gptbot", Name: "GPTBot (OpenAI)", Category: AI},
	{needle: "chatgpt-user", Name: "ChatGPT", Category: AI},
	{needle: "oai-searchbot", Name: "OpenAI Search", Category: AI},
	{needle: "claudebot", Name: "ClaudeBot (Anthropic)", Category: AI},
	{needle: "claude-user", Name: "Claude", Category: AI},
	{needle: "claude-searchbot", Name: "Claude Search", Category: AI},
	{needle: "anthropic-ai", Name: "Anthropic", Category: AI},
	{needle: "perplexitybot", Name: "PerplexityBot", Category: AI},
	{needle: "perplexity-user", Name: "Perplexity", Category: AI},
	{needle: "ccbot", Name: "Common Crawl", Category: AI},
	{needle: "bytespider", Name: "Bytespider (ByteDance)", Category: AI},
	{needle: "meta-externalagent", Name: "Meta AI", Category: AI},
	{needle: "meta-externalfetcher", Name: "Meta AI", Category: AI},
	{needle: "google-extended", Name: "Google-Extended", Category: AI},
	{needle: "applebot-extended", Name: "Applebot-Extended", Category: AI},
	{needle: "cohere-ai", Name: "Cohere", Category: AI},
	{needle: "diffbot", Name: "Diffbot", Category: AI},
	{needle: "youbot", Name: "You.com", Category: AI},
	{needle: "mistralai-user", Name: "Mistral", Category: AI},
	{needle: "timpibot", Name: "Timpi", Category: AI},
	{needle: "imagesiftbot", Name: "ImageSift", Category: AI},

	// SEO and marketing crawlers.
	{needle: "ahrefsbot", Name: "AhrefsBot", Category: SEO},
	{needle: "ahrefssiteaudit", Name: "Ahrefs Site Audit", Category: SEO},
	{needle: "semrushbot", Name: "SemrushBot", Category: SEO},
	{needle: "mj12bot", Name: "Majestic", Category: SEO},
	{needle: "dotbot", Name: "Moz DotBot", Category: SEO},
	{needle: "rogerbot", Name: "Moz Rogerbot", Category: SEO},
	{needle: "blexbot", Name: "BLEXBot", Category: SEO},
	{needle: "dataforseobot", Name: "DataForSEO", Category: SEO},
	{needle: "serpstatbot", Name: "Serpstat", Category: SEO},
	{needle: "barkrowler", Name: "Babbar", Category: SEO},
	{needle: "screaming frog", Name: "Screaming Frog", Category: SEO},

	// Link previews.
	{needle: "facebookexternalhit", Name: "Facebook", Category: Preview},
	{needle: "twitterbot", Name: "Twitter/X", Category: Preview},
	{needle: "linkedinbot", Name: "LinkedIn", Category: Preview},
	{needle: "slackbot", Name: "Slack", Category: Preview},
	{needle: "discordbot", Name: "Discord", Category: Preview},
	{needle: "telegrambot", Name: "Telegram", Category: Preview},
	{needle: "whatsapp", Name: "WhatsApp", Category: Preview},
	{needle: "pinterestbot", Name: "Pinterest", Category: Preview},
	{needle: "redditbot", Name: "Reddit", Category: Preview},

	// Uptime monitors.
	{needle: "uptimerobot", Name: "UptimeRobot", Category: Monitor},
	{needle: "pingdom", Name: "Pingdom", Category: Monitor},
	{needle: "statuscake", Name: "StatusCake", Category: Monitor},
	{needle: "betteruptime", Name: "Better Stack", Category: Monitor},
	{needle: "site24x7", Name: "Site24x7", Category: Monitor},
}

// Identify returns the known bot a user agent names, or nil.
func Identify(ua string) *Bot {
	if ua == "" || len(ua) > 1024 {
		return nil
	}
	l := strings.ToLower(ua)
	// "applebot-extended" and similar are robots.txt tokens, but check the
	// longer names first anyway.
	for _, b := range known {
		if b.needle == "applebot" && strings.Contains(l, "applebot-extended") {
			continue
		}
		if strings.Contains(l, b.needle) {
			return b
		}
	}
	return nil
}

// Result of a verification.
type Result int

const (
	Unknown  Result = iota // couldn't tell (DNS error, or too busy)
	Verified               // the address belongs to the bot's operator
	Fake                   // the address doesn't belong to the bot's operator
)

// Resolver does the DNS lookups (net.DefaultResolver in production).
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Verifier checks bot addresses and caches the answers.
type Verifier struct {
	res     Resolver
	timeout time.Duration
	sem     chan struct{}

	mu       sync.Mutex
	cache    map[string]entry
	inflight map[string]chan struct{}
}

type entry struct {
	r       Result
	host    string // for Hostname: the checked name, or ""
	expires time.Time
}

const maxCache = 100000

// NewVerifier returns a Verifier using res (nil: the system resolver).
func NewVerifier(res Resolver) *Verifier {
	if res == nil {
		res = net.DefaultResolver
	}
	return &Verifier{res: res, timeout: 2 * time.Second, sem: make(chan struct{}, 32),
		cache: map[string]entry{}, inflight: map[string]chan struct{}{}}
}

// Verify checks whether ip belongs to b's operator. Answers are cached for
// a day (an hour when unknown). Bots that can't be verified are Unknown.
func (v *Verifier) Verify(ctx context.Context, b *Bot, ip string) Result {
	if !b.Verifiable() {
		return Unknown
	}
	return v.cached(ctx, b.Domains[0]+"|"+ip, func(ctx context.Context) entry {
		return entry{r: v.lookup(ctx, b, ip)}
	}).r
}

// Hostname returns ip's reverse DNS name if that name also points back to
// ip, lower case without the final dot, or "" if there's none or DNS
// didn't answer. Answers are cached like Verify's.
func (v *Verifier) Hostname(ctx context.Context, ip string) string {
	return v.cached(ctx, "host|"+ip, func(ctx context.Context) entry {
		h, r := v.hostname(ctx, ip)
		return entry{r: r, host: h}
	}).host
}

// cached returns the cached answer for key or works it out with fn, making
// sure only one lookup per key runs at a time.
func (v *Verifier) cached(ctx context.Context, key string, fn func(context.Context) entry) entry {
	for {
		v.mu.Lock()
		if e, ok := v.cache[key]; ok && time.Now().Before(e.expires) {
			v.mu.Unlock()
			return e
		}
		if wait, ok := v.inflight[key]; ok {
			v.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return entry{r: Unknown}
			}
		}
		done := make(chan struct{})
		v.inflight[key] = done
		v.mu.Unlock()

		e := entry{r: Unknown}
		select {
		case v.sem <- struct{}{}:
			e = fn(ctx)
			<-v.sem
		default: // too many lookups at once: don't hold the request up
		}
		ttl := 24 * time.Hour
		if e.r == Unknown {
			ttl = time.Hour
		}
		e.expires = time.Now().Add(ttl)
		v.mu.Lock()
		if len(v.cache) >= maxCache {
			v.cache = map[string]entry{}
		}
		if e.r != Unknown || ctx.Err() == nil {
			v.cache[key] = e
		}
		delete(v.inflight, key)
		close(done)
		v.mu.Unlock()
		return e
	}
}

// hostname does Hostname's lookup. The Result is Verified with a name,
// Fake when there's no confirmed name and Unknown when DNS failed.
func (v *Verifier) hostname(ctx context.Context, ip string) (string, Result) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	names, err := v.res.LookupAddr(ctx, ip)
	if err != nil {
		if notFound(err) {
			return "", Fake
		}
		return "", Unknown
	}
	want := net.ParseIP(ip)
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if n == "" {
			continue
		}
		addrs, err := v.res.LookupIPAddr(ctx, n)
		if err != nil {
			if notFound(err) {
				continue
			}
			return "", Unknown
		}
		for _, a := range addrs {
			if a.IP.Equal(want) {
				return n, Verified
			}
		}
	}
	return "", Fake
}

func (v *Verifier) lookup(ctx context.Context, b *Bot, ip string) Result {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	names, err := v.res.LookupAddr(ctx, ip)
	if err != nil {
		if notFound(err) {
			return Fake // no reverse DNS at all: not the operator's crawler
		}
		return Unknown
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if !underAny(n, b.Domains) {
			continue
		}
		addrs, err := v.res.LookupIPAddr(ctx, n)
		if err != nil {
			if notFound(err) {
				continue
			}
			return Unknown
		}
		want := net.ParseIP(ip)
		for _, a := range addrs {
			if a.IP.Equal(want) {
				return Verified
			}
		}
	}
	return Fake
}

func underAny(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}
