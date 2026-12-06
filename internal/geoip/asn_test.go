package geoip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func asnDB(t *testing.T) []byte {
	rec := func(n uint64, org string) func(*enc) {
		return func(e *enc) {
			e.mapHead(2)
			e.str("autonomous_system_number")
			e.uint(tUint32, n, 4)
			e.str("autonomous_system_organization")
			e.str(org)
		}
	}
	return buildDBWith(t, "DBIP-ASN-Lite", nil, map[string]func(*enc){
		"203.0.113.0/24": rec(64500, "Example Hosting"),
		"2001:db8::/32":  rec(64501, "Example Six"),
	})
}

func TestReaderASN(t *testing.T) {
	r, err := Open(asnDB(t))
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]uint32{"203.0.113.9": 64500, "::ffff:203.0.113.9": 64500, "2001:db8::1": 64501, "198.51.100.1": 0} {
		n, org := r.ASN(netip.MustParseAddr(ip))
		if n != want || (n != 0 && org == "") {
			t.Errorf("ASN(%s) = %d %q, want %d", ip, n, org, want)
		}
	}
	// Twice, from the cache.
	if n, org := r.ASN(netip.MustParseAddr("203.0.113.9")); n != 64500 || org != "Example Hosting" {
		t.Fatalf("cached: %d %q", n, org)
	}
	if n, _ := (*Reader)(nil).ASN(netip.MustParseAddr("203.0.113.9")); n != 0 {
		t.Fatal("nil reader")
	}
}

func TestASNManagerIsLazy(t *testing.T) {
	db := gz(asnDB(t))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write(db)
	}))
	defer srv.Close()
	m := NewASN(ModeAuto, t.TempDir(), quiet())
	m.URL = func(month string) string { return srv.URL + "/asn-" + month + ".mmdb.gz" }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	time.Sleep(100 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatal("downloaded before any ASN rule")
	}
	m.Want()
	for i := 0; i < 100 && m.Status().Loaded == false; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if n, org := m.ASN(netip.MustParseAddr("203.0.113.1")); n != 64500 || org != "Example Hosting" {
		t.Fatalf("after Want: %d %q (status %+v)", n, org, m.Status())
	}
	if st := m.Status(); st.Attribution != ASNAttribution {
		t.Fatalf("status %+v", st)
	}
	// A country database is refused as an ASN one.
	m2 := NewASN(ModeAuto, t.TempDir(), quiet())
	cdb := gz(buildDB(t, map[string]string{"203.0.113.0/24": "DE"}))
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(cdb) }))
	defer srv2.Close()
	m2.URL = func(string) string { return srv2.URL + "/x.mmdb.gz" }
	if err := m2.Update(context.Background()); err == nil {
		t.Fatal("accepted a country database")
	}
}
