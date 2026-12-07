package feeds

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DNS blocklists HostWall can query. Spamhaus ZEN answers 127.0.0.10 and
// .11 for its Policy Block List (ordinary home and mobile addresses that
// shouldn't send mail) and 127.255.255.x for errors such as queries through
// public resolvers: neither means the address did something wrong.
var dnsblZones = map[string]func(a netip.Addr) bool{
	"zen.spamhaus.org": func(a netip.Addr) bool {
		b := a.As4()
		return b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] >= 2 && b[3] <= 9
	},
	"dnsbl.dronebl.org": func(a netip.Addr) bool {
		b := a.As4()
		return b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] >= 2 && b[3] < 255
	},
}

// ValidDNSBL reports whether HostWall knows zone.
func ValidDNSBL(zone string) bool { _, ok := dnsblZones[zone]; return ok }

const (
	dnsblTTL      = time.Hour
	dnsblErrTTL   = 5 * time.Minute
	dnsblTimeout  = 3 * time.Second
	dnsblMaxCache = 200_000
	dnsblParallel = 16
)

type dnsblEntry struct {
	listed  bool
	pending bool
	expires time.Time
}

// DNSBL looks addresses up in DNS blocklists. Lookups run in the background
// and are cached, so a request never waits for DNS: the first request from
// a new address is let through unchecked and later ones use the answer.
type DNSBL struct {
	Resolver *net.Resolver
	mu       sync.Mutex
	cache    map[string]*dnsblEntry
	sem      chan struct{}
	now      func() time.Time
}

// NewDNSBL returns a DNSBL using the system resolver.
func NewDNSBL() *DNSBL {
	return &DNSBL{Resolver: net.DefaultResolver, cache: map[string]*dnsblEntry{}, sem: make(chan struct{}, dnsblParallel), now: time.Now}
}

// Listed reports whether addr is known to be on zone. An address not looked
// up yet reads as not listed, and a lookup starts.
func (d *DNSBL) Listed(zone string, addr netip.Addr) bool {
	ok := dnsblZones[zone]
	if d == nil || ok == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	key := zone + "|" + addr.String()
	now := d.now()
	d.mu.Lock()
	e := d.cache[key]
	if e != nil && (e.pending || now.Before(e.expires)) {
		listed := e.listed
		d.mu.Unlock()
		return listed
	}
	if len(d.cache) >= dnsblMaxCache {
		d.cache = map[string]*dnsblEntry{}
	}
	listed := e != nil && e.listed // keep the old answer while refreshing
	d.cache[key] = &dnsblEntry{listed: listed, pending: true}
	d.mu.Unlock()
	select {
	case d.sem <- struct{}{}:
		go d.lookup(key, zone, addr, ok)
	default: // too many lookups at once: try again on a later request
		d.mu.Lock()
		delete(d.cache, key)
		d.mu.Unlock()
	}
	return listed
}

func (d *DNSBL) lookup(key, zone string, addr netip.Addr, ok func(netip.Addr) bool) {
	defer func() { <-d.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), dnsblTimeout)
	defer cancel()
	ips, err := d.Resolver.LookupNetIP(ctx, "ip4", reverseName(addr)+"."+zone+".")
	listed, ttl := false, dnsblTTL
	if err != nil {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			ttl = dnsblErrTTL
		}
	}
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() && ok(ip) {
			listed = true
		}
	}
	d.mu.Lock()
	d.cache[key] = &dnsblEntry{listed: listed, expires: d.now().Add(ttl)}
	d.mu.Unlock()
}

// reverseName is the address in DNSBL order: "4.3.2.1" for 1.2.3.4, and
// reversed nibbles for IPv6.
func reverseName(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0]))
	}
	b := a.As16()
	const hex = "0123456789abcdef"
	parts := make([]string, 0, 32)
	for i := 15; i >= 0; i-- {
		parts = append(parts, string(hex[b[i]&0xf]), string(hex[b[i]>>4]))
	}
	return strings.Join(parts, ".")
}
