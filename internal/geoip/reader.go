// Package geoip looks up the country of an IP address in a MaxMind DB
// (.mmdb) file, such as DB-IP Lite or GeoLite2 Country, and keeps the free
// DB-IP Lite database up to date.
//
// The reader follows the MaxMind DB format specification
// (https://maxmind.github.io/MaxMind-DB/) and has no dependencies.
package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Metadata describes a database.
type Metadata struct {
	DatabaseType string
	Description  string
	BuildTime    time.Time
	IPVersion    int
	NodeCount    int
	RecordSize   int
}

// Reader looks up addresses in an in-memory database. It is safe for
// concurrent use.
type Reader struct {
	buf       []byte
	data      []byte // data section
	meta      Metadata
	treeSize  int
	ipv4Start int // node for ::/96, where IPv4 addresses live in an IPv6 tree

	cache    sync.Map // data offset -> country code
	asnCache sync.Map // data offset -> asnInfo
}

var metaMarker = []byte("\xAB\xCD\xEFMaxMind.com")

// maxMetadata is how far from the end the metadata may start.
const maxMetadata = 128 * 1024

// Open parses a database held in buf. buf must not be modified afterwards.
func Open(buf []byte) (*Reader, error) {
	start := len(buf) - maxMetadata
	if start < 0 {
		start = 0
	}
	i := bytes.LastIndex(buf[start:], metaMarker)
	if i < 0 {
		return nil, errors.New("not a MaxMind DB file (no metadata)")
	}
	metaStart := start + i + len(metaMarker)
	md := decoder{buf: buf[metaStart:]}
	v, _, err := md.decode(0, 0)
	if err != nil {
		return nil, fmt.Errorf("read metadata: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("read metadata: not a map")
	}
	meta := Metadata{
		DatabaseType: str(m["database_type"]),
		IPVersion:    int(num(m["ip_version"])),
		NodeCount:    int(num(m["node_count"])),
		RecordSize:   int(num(m["record_size"])),
		BuildTime:    time.Unix(int64(num(m["build_epoch"])), 0).UTC(),
	}
	if d, ok := m["description"].(map[string]any); ok {
		meta.Description = str(d["en"])
	}
	switch meta.RecordSize {
	case 24, 28, 32:
	default:
		return nil, fmt.Errorf("unsupported record size %d", meta.RecordSize)
	}
	if meta.IPVersion != 4 && meta.IPVersion != 6 {
		return nil, fmt.Errorf("unsupported IP version %d", meta.IPVersion)
	}
	treeSize := meta.NodeCount * meta.RecordSize / 4
	if meta.NodeCount <= 0 || treeSize+16 > start+i {
		return nil, errors.New("search tree is larger than the file")
	}
	r := &Reader{buf: buf, meta: meta, treeSize: treeSize, data: buf[treeSize+16 : start+i]}
	if meta.IPVersion == 6 {
		node := 0
		for b := 0; b < 96 && node < meta.NodeCount; b++ {
			node = r.record(node, 0)
		}
		r.ipv4Start = node
	}
	return r, nil
}

// Metadata returns the database's metadata.
func (r *Reader) Metadata() Metadata { return r.meta }

// record returns the left (bit 0) or right (bit 1) record of a node.
func (r *Reader) record(node, bit int) int {
	b := r.buf
	switch r.meta.RecordSize {
	case 24:
		o := node*6 + bit*3
		return int(b[o])<<16 | int(b[o+1])<<8 | int(b[o+2])
	case 28:
		o := node * 7
		if bit == 0 {
			return int(b[o+3]&0xF0)<<20 | int(b[o])<<16 | int(b[o+1])<<8 | int(b[o+2])
		}
		return int(b[o+3]&0x0F)<<24 | int(b[o+4])<<16 | int(b[o+5])<<8 | int(b[o+6])
	default:
		o := node*8 + bit*4
		return int(binary.BigEndian.Uint32(b[o:]))
	}
}

// find walks the search tree and returns the data offset for ip, or -1.
func (r *Reader) find(ip netip.Addr) (int, error) {
	ip = ip.Unmap()
	var raw []byte
	node := 0
	if ip.Is4() {
		a := ip.As4()
		raw = a[:]
		if r.meta.IPVersion == 6 {
			node = r.ipv4Start
		}
	} else {
		if r.meta.IPVersion == 4 {
			return -1, nil
		}
		a := ip.As16()
		raw = a[:]
	}
	n := r.meta.NodeCount
	for i := 0; i < len(raw)*8 && node < n; i++ {
		node = r.record(node, int(raw[i>>3]>>(7-uint(i&7)))&1)
	}
	switch {
	case node == n:
		return -1, nil // no data for this address
	case node > n:
		off := node - n - 16
		if off < 0 || off >= len(r.data) {
			return -1, errors.New("corrupt search tree")
		}
		return off, nil
	}
	return -1, errors.New("corrupt search tree")
}

// Country returns the ISO 3166-1 alpha-2 code for ip ("DE"), or "" if the
// database has none (private addresses, for example).
func (r *Reader) Country(ip netip.Addr) string {
	if r == nil || !ip.IsValid() {
		return ""
	}
	off, err := r.find(ip)
	if err != nil || off < 0 {
		return ""
	}
	if v, ok := r.cache.Load(off); ok {
		return v.(string)
	}
	d := decoder{buf: r.data}
	code := ""
	// GeoLite2 and DB-IP use country.iso_code; fall back to the registered
	// country for anycast ranges without one.
	for _, key := range []string{"country", "registered_country"} {
		if s, ok := d.path(off, key, "iso_code"); ok && len(s) == 2 {
			code = strings.ToUpper(s)
			break
		}
	}
	r.cache.Store(off, code)
	return code
}

type asnInfo struct {
	n   uint32
	org string
}

// ASN returns the autonomous system number and organisation for ip, from an
// ASN database (DB-IP ASN Lite or GeoLite2 ASN), or 0.
func (r *Reader) ASN(ip netip.Addr) (uint32, string) {
	if r == nil || !ip.IsValid() {
		return 0, ""
	}
	off, err := r.find(ip.Unmap())
	if err != nil || off < 0 {
		return 0, ""
	}
	if v, ok := r.asnCache.Load(off); ok {
		a := v.(asnInfo)
		return a.n, a.org
	}
	d := decoder{buf: r.data}
	var a asnInfo
	if at, ok := d.walk(off, "autonomous_system_number"); ok {
		if v, _, err := d.decode(at, 0); err == nil {
			if f, ok := v.(float64); ok && f > 0 && f <= math.MaxUint32 {
				a.n = uint32(f)
			}
		}
	}
	a.org, _ = d.path(off, "autonomous_system_organization")
	r.asnCache.Store(off, a)
	return a.n, a.org
}

// ---------- data section decoder ----------

type decoder struct{ buf []byte }

const (
	tExtended = 0
	tPointer  = 1
	tString   = 2
	tDouble   = 3
	tBytes    = 4
	tUint16   = 5
	tUint32   = 6
	tMap      = 7
	tInt32    = 8
	tUint64   = 9
	tUint128  = 10
	tArray    = 11
	tCache    = 12
	tEnd      = 13
	tBool     = 14
	tFloat    = 15
)

var errCorrupt = errors.New("corrupt data section")

// ctrl reads a field's control bytes at off and returns its type, its size
// (or, for a pointer, the target offset) and where its payload starts.
func (d *decoder) ctrl(off int) (typ, size, next int, err error) {
	b := d.buf
	if off >= len(b) {
		return 0, 0, 0, errCorrupt
	}
	c := b[off]
	off++
	typ = int(c >> 5)
	if typ == tPointer {
		ss := int(c>>3) & 3
		v := int(c & 7)
		n := ss + 1
		if off+n > len(b) {
			return 0, 0, 0, errCorrupt
		}
		p := 0
		for _, x := range b[off : off+n] {
			p = p<<8 | int(x)
		}
		switch ss {
		case 0:
			p |= v << 8
		case 1:
			p = (p | v<<16) + 2048
		case 2:
			p = (p | v<<24) + 526336
		}
		return tPointer, p, off + n, nil
	}
	if typ == tExtended {
		if off >= len(b) {
			return 0, 0, 0, errCorrupt
		}
		typ = 7 + int(b[off])
		off++
	}
	size = int(c & 0x1f)
	if size >= 29 {
		n := size - 28
		if off+n > len(b) {
			return 0, 0, 0, errCorrupt
		}
		v := 0
		for _, x := range b[off : off+n] {
			v = v<<8 | int(x)
		}
		off += n
		switch n {
		case 1:
			size = 29 + v
		case 2:
			size = 285 + v
		default:
			size = 65821 + v
		}
	}
	return typ, size, off, nil
}

// decode reads the value at off and returns it with the offset after it.
func (d *decoder) decode(off, depth int) (any, int, error) {
	if depth > 32 {
		return nil, 0, errCorrupt
	}
	typ, size, next, err := d.ctrl(off)
	if err != nil {
		return nil, 0, err
	}
	b := d.buf
	payload := func(n int) ([]byte, error) {
		if next+n > len(b) || n < 0 {
			return nil, errCorrupt
		}
		return b[next : next+n], nil
	}
	switch typ {
	case tPointer:
		v, _, err := d.decode(size, depth+1)
		return v, next, err
	case tString:
		p, err := payload(size)
		return string(p), next + size, err
	case tBytes:
		p, err := payload(size)
		return append([]byte(nil), p...), next + size, err
	case tDouble:
		p, err := payload(8)
		if err != nil {
			return nil, 0, err
		}
		return math.Float64frombits(binary.BigEndian.Uint64(p)), next + 8, nil
	case tFloat:
		p, err := payload(4)
		if err != nil {
			return nil, 0, err
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(p))), next + 4, nil
	case tUint16, tUint32, tUint64, tUint128, tInt32:
		p, err := payload(size)
		if err != nil || size > 16 {
			return nil, 0, errCorrupt
		}
		var v uint64
		for _, x := range p {
			v = v<<8 | uint64(x)
		}
		if typ == tInt32 {
			return float64(int32(uint32(v))), next + size, nil
		}
		return float64(v), next + size, nil
	case tBool:
		return size != 0, next, nil
	case tMap:
		m := make(map[string]any, size)
		for i := 0; i < size; i++ {
			k, n, err := d.decode(next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, 0, errCorrupt
			}
			v, n2, err := d.decode(n, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[key] = v
			next = n2
		}
		return m, next, nil
	case tArray:
		a := make([]any, 0, size)
		for i := 0; i < size; i++ {
			v, n, err := d.decode(next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			a = append(a, v)
			next = n
		}
		return a, next, nil
	}
	return nil, 0, fmt.Errorf("unsupported data type %d", typ)
}

// skip returns the offset after the value at off without decoding it.
func (d *decoder) skip(off, depth int) (int, error) {
	if depth > 32 {
		return 0, errCorrupt
	}
	typ, size, next, err := d.ctrl(off)
	if err != nil {
		return 0, err
	}
	switch typ {
	case tPointer, tBool:
		return next, nil
	case tString, tBytes, tUint16, tUint32, tUint64, tUint128, tInt32:
		return next + size, nil
	case tDouble:
		return next + 8, nil
	case tFloat:
		return next + 4, nil
	case tMap:
		size *= 2
		fallthrough
	case tArray:
		for i := 0; i < size; i++ {
			if next, err = d.skip(next, depth+1); err != nil {
				return 0, err
			}
		}
		return next, nil
	}
	return 0, fmt.Errorf("unsupported data type %d", typ)
}

// resolve follows a pointer at off, if there is one.
func (d *decoder) resolve(off int) (int, error) {
	typ, target, _, err := d.ctrl(off)
	if err != nil {
		return 0, err
	}
	if typ == tPointer {
		return target, nil
	}
	return off, nil
}

// str reads a string at off, following a pointer.
func (d *decoder) str(off int) (string, bool) {
	off, err := d.resolve(off)
	if err != nil {
		return "", false
	}
	typ, size, next, err := d.ctrl(off)
	if err != nil || typ != tString || next+size > len(d.buf) {
		return "", false
	}
	return string(d.buf[next : next+size]), true
}

// path walks nested maps from off by key and returns the string at the end.
func (d *decoder) path(off int, keys ...string) (string, bool) {
	off, ok := d.walk(off, keys...)
	if !ok {
		return "", false
	}
	return d.str(off)
}

// walk follows nested maps from off by key and returns the value's offset.
func (d *decoder) walk(off int, keys ...string) (int, bool) {
	for _, key := range keys {
		var err error
		if off, err = d.resolve(off); err != nil {
			return 0, false
		}
		typ, size, next, err := d.ctrl(off)
		if err != nil || typ != tMap {
			return 0, false
		}
		found := false
		for i := 0; i < size; i++ {
			k, ok := d.str(next)
			if !ok {
				return 0, false
			}
			if next, err = d.skip(next, 0); err != nil {
				return 0, false
			}
			if k == key {
				off, found = next, true
				break
			}
			if next, err = d.skip(next, 0); err != nil {
				return 0, false
			}
		}
		if !found {
			return 0, false
		}
	}
	return off, true
}

func str(v any) string { s, _ := v.(string); return s }

func num(v any) float64 { f, _ := v.(float64); return f }
