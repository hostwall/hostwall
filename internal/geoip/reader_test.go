package geoip

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
)

// ---------- a tiny MaxMind DB writer for tests ----------

type enc struct{ bytes.Buffer }

func (e *enc) ctrl(typ, size int) {
	sz, extra := size, -1
	if size >= 29 { // 29 to 284: one more size byte
		sz, extra = 29, size-29
	}
	if typ > 7 {
		e.WriteByte(byte(sz))
		e.WriteByte(byte(typ - 7))
	} else {
		e.WriteByte(byte(typ<<5 | sz))
	}
	if extra >= 0 {
		e.WriteByte(byte(extra))
	}
}
func (e *enc) str(s string) { e.ctrl(tString, len(s)); e.WriteString(s) }
func (e *enc) uint(typ int, v uint64, n int) {
	e.ctrl(typ, n)
	for i := n - 1; i >= 0; i-- {
		e.WriteByte(byte(v >> (8 * i)))
	}
}
func (e *enc) mapHead(n int)    { e.ctrl(tMap, n) }
func (e *enc) pointer0(off int) { e.WriteByte(byte(tPointer<<5 | off>>8)); e.WriteByte(byte(off)) }

type trie struct {
	kids [][2]int // -1 empty, >=0 node, <= -2 data offset as -(off+2)
}

func (t *trie) insert(bits []byte, n int, dataOff int) {
	if len(t.kids) == 0 {
		t.kids = append(t.kids, [2]int{-1, -1})
	}
	node := 0
	for i := 0; i < n; i++ {
		bit := int(bits[i>>3]>>(7-uint(i&7))) & 1
		if i == n-1 {
			t.kids[node][bit] = -(dataOff + 2)
			return
		}
		next := t.kids[node][bit]
		if next < 0 {
			t.kids = append(t.kids, [2]int{-1, -1})
			next = len(t.kids) - 1
			t.kids[node][bit] = next
		}
		node = next
	}
}

// buildDB returns an IPv6 database mapping each prefix to a country.
func buildDB(t *testing.T, nets map[string]string) []byte {
	t.Helper()
	namesOff := -1
	recs := map[string]func(*enc){}
	for prefix, cc := range nets {
		recs[prefix] = func(data *enc) {
			if namesOff < 0 {
				panic("names not written")
			}
			data.mapHead(2)
			data.str("continent")
			data.mapHead(1)
			data.str("names")
			data.pointer0(namesOff)
			data.str("country")
			data.mapHead(2)
			data.str("names")
			data.pointer0(namesOff)
			data.str("iso_code")
			data.str(cc)
		}
	}
	return buildDBWith(t, "Test-Country", func(data *enc) {
		// A shared "names" map reached through a pointer, as real files do.
		namesOff = data.Len()
		data.mapHead(1)
		data.str("en")
		data.str("Somewhere")
	}, recs)
}

// buildDBWith returns an IPv6 database of the given type: head writes
// shared data first, then each prefix's record is written by its function.
func buildDBWith(t *testing.T, dbType string, head func(*enc), recs map[string]func(*enc)) []byte {
	t.Helper()
	var data enc
	if head != nil {
		head(&data)
	}
	var tr trie
	for prefix, write := range recs {
		p := netip.MustParsePrefix(prefix)
		var bits []byte
		n := p.Bits()
		if p.Addr().Is4() {
			a := p.Addr().As4()
			bits = append(make([]byte, 12), a[:]...)
			n += 96
		} else {
			a := p.Addr().As16()
			bits = a[:]
		}
		off := data.Len()
		write(&data)
		tr.insert(bits, n, off)
	}
	nodes := len(tr.kids)
	var out bytes.Buffer
	rec := func(v int) {
		switch {
		case v == -1:
			v = nodes
		case v <= -2:
			v = nodes + 16 + (-v - 2)
		}
		out.Write([]byte{byte(v >> 16), byte(v >> 8), byte(v)})
	}
	for _, k := range tr.kids {
		rec(k[0])
		rec(k[1])
	}
	out.Write(make([]byte, 16))
	out.Write(data.Bytes())
	out.Write(metaMarker)
	var m enc
	m.mapHead(6)
	m.str("node_count")
	m.uint(tUint32, uint64(nodes), 4)
	m.str("record_size")
	m.uint(tUint16, 24, 1)
	m.str("ip_version")
	m.uint(tUint16, 6, 1)
	m.str("database_type")
	m.str(dbType)
	m.str("build_epoch")
	m.uint(tUint64, 1764547200, 8)
	m.str("description")
	m.mapHead(1)
	m.str("en")
	m.str("test")
	out.Write(m.Bytes())
	return out.Bytes()
}

func TestReader(t *testing.T) {
	buf := buildDB(t, map[string]string{
		"203.0.113.0/24":  "de",
		"198.51.100.0/25": "FR",
		"2001:db8::/32":   "JP",
	})
	r, err := Open(buf)
	if err != nil {
		t.Fatal(err)
	}
	md := r.Metadata()
	if md.DatabaseType != "Test-Country" || md.IPVersion != 6 || md.RecordSize != 24 || md.BuildTime.Year() != 2025 || md.Description != "test" {
		t.Fatalf("metadata %+v", md)
	}
	for ip, want := range map[string]string{
		"203.0.113.9":          "DE",
		"::ffff:203.0.113.200": "DE",
		"198.51.100.1":         "FR",
		"198.51.100.200":       "", // outside the /25
		"2001:db8::1":          "JP",
		"192.0.2.1":            "",
		"::1":                  "",
	} {
		for i := 0; i < 2; i++ { // the second lookup hits the cache
			if got := r.Country(netip.MustParseAddr(ip)); got != want {
				t.Errorf("Country(%s) = %q, want %q", ip, got, want)
			}
		}
	}
	if (*Reader)(nil).Country(netip.MustParseAddr("203.0.113.9")) != "" {
		t.Error("nil reader")
	}
}

func TestReaderRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("hello"), append([]byte("xx"), metaMarker...)} {
		if _, err := Open(b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
	// A truncated file must fail cleanly, never panic.
	buf := buildDB(t, map[string]string{"203.0.113.0/24": "DE"})
	for n := 0; n < len(buf); n += 7 {
		if r, err := Open(buf[:n]); err == nil {
			r.Country(netip.MustParseAddr("203.0.113.1"))
		}
	}
}

// TestRealDatabase checks a downloaded DB-IP Lite or GeoLite2 file when
// HOSTWALL_TEST_MMDB points at one.
func TestRealDatabase(t *testing.T) {
	path := os.Getenv("HOSTWALL_TEST_MMDB")
	if path == "" {
		t.Skip("set HOSTWALL_TEST_MMDB to a country .mmdb file")
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(buf)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", r.Metadata())
	if cc := r.Country(netip.MustParseAddr("2001:4860:4860::8888")); len(cc) != 2 {
		t.Errorf("IPv6 lookup = %q", cc)
	}
	for ip, want := range map[string]string{"8.8.8.8": "US", "81.2.69.160": "GB", "127.0.0.1": "", "10.1.2.3": ""} {
		if got := r.Country(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Country(%s) = %q, want %q", ip, got, want)
		}
	}
}

func BenchmarkCountry(b *testing.B) {
	path := os.Getenv("HOSTWALL_TEST_MMDB")
	if path == "" {
		b.Skip("set HOSTWALL_TEST_MMDB")
	}
	buf, _ := os.ReadFile(path)
	r, err := Open(buf)
	if err != nil {
		b.Fatal(err)
	}
	ip := netip.MustParseAddr("81.2.69.160")
	for i := 0; i < b.N; i++ {
		r.Country(ip)
	}
}
