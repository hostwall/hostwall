package bots

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
)

type fakeDNS struct {
	ptr   map[string][]string
	fwd   map[string][]string
	fail  bool
	calls atomic.Int32
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.calls.Add(1)
	if f.fail {
		return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	}
	if n, ok := f.ptr[addr]; ok {
		return n, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (f *fakeDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, a := range f.fwd[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(a)})
	}
	if out == nil {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	return out, nil
}

func TestIdentify(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":   "Googlebot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)": "GPTBot (OpenAI)",
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)":         "AhrefsBot",
		"facebookexternalhit/1.1": "Facebook",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537": "",
		"": "",
	} {
		b := Identify(ua)
		got := ""
		if b != nil {
			got = b.Name
		}
		if got != want {
			t.Errorf("Identify(%q) = %q, want %q", ua, got, want)
		}
	}
	if b := Identify("Googlebot"); !b.Verifiable() || b.Category != Search {
		t.Error("Googlebot should be a verifiable search engine")
	}
}

func TestVerify(t *testing.T) {
	dns := &fakeDNS{
		ptr: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.9":  {"evil.example.com."},
			"203.0.113.10": {"crawl-1.googlebot.com.evil.example."},
			"198.51.100.7": {"crawl-198-51-100-7.googlebot.com."}, // forward doesn't match
		},
		fwd: map[string][]string{
			"crawl-66-249-66-1.googlebot.com":  {"66.249.66.1"},
			"crawl-198-51-100-7.googlebot.com": {"66.249.66.99"},
		},
	}
	v := NewVerifier(dns)
	g := Identify("Googlebot/2.1")
	ctx := context.Background()
	for ip, want := range map[string]Result{
		"66.249.66.1": Verified, "203.0.113.9": Fake, "203.0.113.10": Fake, "198.51.100.7": Fake, "192.0.2.1": Fake,
	} {
		if got := v.Verify(ctx, g, ip); got != want {
			t.Errorf("Verify(%s) = %v, want %v", ip, got, want)
		}
	}
	// Cached: no new lookups.
	n := dns.calls.Load()
	v.Verify(ctx, g, "66.249.66.1")
	if dns.calls.Load() != n {
		t.Error("not cached")
	}
	// DNS trouble is never "fake".
	broken := NewVerifier(&fakeDNS{fail: true})
	if got := broken.Verify(ctx, g, "66.249.66.1"); got != Unknown {
		t.Errorf("DNS failure = %v, want Unknown", got)
	}
	// Bots without a documented domain can't be verified.
	if got := v.Verify(ctx, Identify("GPTBot"), "192.0.2.1"); got != Unknown {
		t.Errorf("GPTBot = %v", got)
	}
	if notFound(errors.New("x")) {
		t.Error("plain error counted as not found")
	}
}

func TestHostname(t *testing.T) {
	dns := &fakeDNS{
		ptr: map[string][]string{"192.0.2.1": {"Mail.Example.COM."}, "192.0.2.2": {"spoofed.example.com."}},
		fwd: map[string][]string{"mail.example.com": {"192.0.2.1"}, "spoofed.example.com": {"192.0.2.99"}},
	}
	v := NewVerifier(dns)
	ctx := context.Background()
	for ip, want := range map[string]string{"192.0.2.1": "mail.example.com", "192.0.2.2": "", "192.0.2.3": ""} {
		if got := v.Hostname(ctx, ip); got != want {
			t.Errorf("Hostname(%s) = %q, want %q", ip, got, want)
		}
	}
	n := dns.calls.Load()
	v.Hostname(ctx, "192.0.2.1")
	if dns.calls.Load() != n {
		t.Error("not cached")
	}
	if got := NewVerifier(&fakeDNS{fail: true}).Hostname(ctx, "192.0.2.1"); got != "" {
		t.Errorf("DNS failure gave %q", got)
	}
}
