package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Built-in trusted proxy groups usable in server.trusted_proxies.
//
// The Cloudflare list is a snapshot of https://www.cloudflare.com/ips/ taken
// for Phase 1. Phase 2 replaces it with an automatically updated feed from
// cloud-ip-ranges.
var proxyGroups = map[string][]string{
	"private": {
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "fc00::/7",
	},
	"cloudflare": {
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	},
}

// ParseTrustedProxies turns CIDRs, single IPs and group names into prefixes.
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range list {
		item = strings.TrimSpace(strings.ToLower(item))
		if group, ok := proxyGroups[item]; ok {
			for _, c := range group {
				out = append(out, netip.MustParsePrefix(c))
			}
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		return nil, fmt.Errorf("%q is not a CIDR, IP address or known group (private, cloudflare)", item)
	}
	return out, nil
}

// cloudflarePrefixes is the "cloudflare" group, parsed once.
var cloudflarePrefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(proxyGroups["cloudflare"]))
	for _, c := range proxyGroups["cloudflare"] {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// IsCloudflare reports whether a is one of Cloudflare's addresses. Headers
// only Cloudflare sets (CF-Connecting-IP) are believed only from these.
func IsCloudflare(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range cloudflarePrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
