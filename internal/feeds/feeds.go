// Package feeds keeps public lists of attacking addresses (threat feeds)
// up to date, and looks addresses up in DNS blocklists.
package feeds

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Feed is a downloadable list of addresses and ranges.
type Feed struct {
	ID    string
	Name  string
	URLs  []string
	Every time.Duration // how often to download it
	Info  string        // where it comes from, for the dashboard
}

// Feeds are the lists HostWall knows. Access rules name them by ID.
var Feeds = []Feed{
	{ID: "spamhaus-drop", Name: "Spamhaus DROP", Every: 12 * time.Hour,
		URLs: []string{"https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"},
		Info: "Networks hijacked or run by spammers and criminals (Spamhaus Don't Route Or Peer list)"},
	{ID: "blocklist-de", Name: "blocklist.de", Every: 6 * time.Hour,
		URLs: []string{"https://lists.blocklist.de/lists/all.txt"},
		Info: "Addresses reported for attacks on servers in the last 48 hours (blocklist.de)"},
	{ID: "tor-exits", Name: "Tor exit nodes", Every: 6 * time.Hour,
		URLs: []string{"https://check.torproject.org/torbulkexitlist"},
		Info: "Addresses Tor traffic leaves from (Tor Project)"},
}

// FeedByID returns a feed.
func FeedByID(id string) (Feed, bool) {
	for _, f := range Feeds {
		if f.ID == id {
			return f, true
		}
	}
	return Feed{}, false
}

const (
	maxList      = 32 << 20
	downloadTime = 2 * time.Minute
	retryAfter   = 30 * time.Minute
)

// Status describes one feed, for the dashboard.
type Status struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Entries int       `json:"entries"`
	Updated time.Time `json:"updated,omitzero"`
	Error   string    `json:"error,omitempty"`
}

type state struct {
	set     *Set
	updated time.Time
	tried   time.Time
	err     string
	busy    bool
}

// Manager downloads the feeds that access rules use and answers lookups.
// Feeds nobody uses are never downloaded.
type Manager struct {
	dir    string
	log    *slog.Logger
	Client *http.Client

	mu     sync.RWMutex
	ctx    context.Context
	feeds  map[string]*state
	wanted map[string]bool
}

// New returns a Manager keeping its copies in <dataDir>/feeds.
func New(dataDir string, log *slog.Logger) *Manager {
	return &Manager{dir: filepath.Join(dataDir, "feeds"), log: log, Client: &http.Client{Timeout: downloadTime},
		feeds: map[string]*state{}, wanted: map[string]bool{}}
}

// Start refreshes the wanted feeds in the background until ctx ends.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	ids := m.wantedIDs()
	m.mu.Unlock()
	m.refresh(ids)
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.mu.RLock()
				ids := m.wantedIDs()
				m.mu.RUnlock()
				m.refresh(ids)
			}
		}
	}()
}

func (m *Manager) wantedIDs() []string {
	ids := make([]string, 0, len(m.wanted))
	for id := range m.wanted {
		ids = append(ids, id)
	}
	return ids
}

// Want sets the feeds in use: they are loaded from disk at once and
// downloaded when missing or old.
func (m *Manager) Want(ids []string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.wanted = map[string]bool{}
	for _, id := range ids {
		if _, ok := FeedByID(id); ok {
			m.wanted[id] = true
		}
	}
	ids = m.wantedIDs()
	m.mu.Unlock()
	for _, id := range ids {
		m.loadCache(id)
	}
	m.refresh(ids)
}

// Contains reports whether addr is on feed id. A feed that isn't loaded
// contains nothing.
func (m *Manager) Contains(id string, addr netip.Addr) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	st := m.feeds[id]
	m.mu.RUnlock()
	return st != nil && st.set != nil && st.set.Contains(addr)
}

// Loaded reports whether feed id has been loaded.
func (m *Manager) Loaded(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.feeds[id]
	return st != nil && st.set != nil
}

// Status lists the feeds in use.
func (m *Manager) Status() []Status {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Status
	for _, f := range Feeds {
		if !m.wanted[f.ID] {
			continue
		}
		s := Status{ID: f.ID, Name: f.Name}
		if st := m.feeds[f.ID]; st != nil {
			s.Updated, s.Error = st.updated, st.err
			if st.set != nil {
				s.Entries = st.set.Len()
			}
		}
		out = append(out, s)
	}
	return out
}

func (m *Manager) cacheFile(id string) string { return filepath.Join(m.dir, id+".txt") }

// loadCache loads the copy saved by an earlier download, if there is one
// and nothing is loaded yet.
func (m *Manager) loadCache(id string) {
	if m.Loaded(id) {
		return
	}
	data, err := os.ReadFile(m.cacheFile(id))
	if err != nil {
		return
	}
	fi, err := os.Stat(m.cacheFile(id))
	if err != nil {
		return
	}
	set := Parse(data)
	m.mu.Lock()
	st := m.state(id)
	if st.set == nil {
		st.set, st.updated = set, fi.ModTime()
	}
	m.mu.Unlock()
}

func (m *Manager) state(id string) *state {
	st := m.feeds[id]
	if st == nil {
		st = &state{}
		m.feeds[id] = st
	}
	return st
}

// refresh downloads, in the background, the feeds that are due.
func (m *Manager) refresh(ids []string) {
	now := time.Now()
	m.mu.Lock()
	ctx := m.ctx
	var due []Feed
	for _, id := range ids {
		f, _ := FeedByID(id)
		st := m.state(id)
		if ctx == nil || st.busy || now.Sub(st.updated) < f.Every || now.Sub(st.tried) < retryAfter {
			continue
		}
		st.busy, st.tried = true, now
		due = append(due, f)
	}
	m.mu.Unlock()
	for _, f := range due {
		go m.update(ctx, f)
	}
}

func (m *Manager) update(ctx context.Context, f Feed) {
	var all []byte
	var err error
	for _, u := range f.URLs {
		var b []byte
		if b, err = m.download(ctx, u); err != nil {
			break
		}
		all = append(append(all, b...), '\n')
	}
	var set *Set
	if err == nil {
		if set = Parse(all); set.Len() == 0 {
			err = fmt.Errorf("%s: the list is empty", f.Name)
		}
	}
	m.mu.Lock()
	st := m.state(f.ID)
	st.busy = false
	if err != nil {
		st.err = err.Error()
	} else {
		st.set, st.updated, st.err = set, time.Now(), ""
	}
	m.mu.Unlock()
	if err != nil {
		m.log.Warn("threat feed update failed", "feed", f.ID, "err", err)
		return
	}
	m.log.Info("threat feed updated", "feed", f.ID, "entries", set.Len())
	if err := os.MkdirAll(m.dir, 0o750); err == nil {
		tmp := m.cacheFile(f.ID) + ".tmp"
		if os.WriteFile(tmp, set.Bytes(), 0o640) == nil {
			_ = os.Rename(tmp, m.cacheFile(f.ID))
		}
	}
}

func (m *Manager) download(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "hostwall-feeds")
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxList+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(b) > maxList {
		return nil, fmt.Errorf("GET %s: larger than %d MB", url, maxList>>20)
	}
	return b, nil
}

// Set is a set of addresses and ranges.
type Set struct {
	byLen map[int]map[netip.Prefix]struct{} // prefix length -> masked prefixes
	lens  []int                             // the lengths in use, longest first
	n     int
}

// Parse reads every address and range in data, whatever the format (one per
// line, comments, CSV or JSON): anything that parses as an address or a
// range counts. Private, reserved and very wide ranges are dropped, so a
// bad list can't block your own network or most of the internet.
func Parse(data []byte) *Set {
	s := &Set{byLen: map[int]map[netip.Prefix]struct{}{}}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sc.Split(scanTokens)
	for sc.Scan() {
		tok := sc.Text()
		var p netip.Prefix
		if strings.Contains(tok, "/") {
			var err error
			if p, err = netip.ParsePrefix(tok); err != nil {
				continue
			}
		} else {
			a, err := netip.ParseAddr(tok)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		s.add(p)
	}
	for l := range s.byLen {
		s.lens = append(s.lens, l)
	}
	slices.Sort(s.lens)
	slices.Reverse(s.lens)
	return s
}

func (s *Set) add(p netip.Prefix) {
	a := p.Addr()
	if a.Is4In6() {
		a = a.Unmap()
		p = netip.PrefixFrom(a, max(p.Bits()-96, 0))
	}
	if a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() {
		return
	}
	if (a.Is4() && p.Bits() < 8) || (a.Is6() && p.Bits() < 16) {
		return
	}
	p = p.Masked()
	key := p.Bits()
	if a.Is6() {
		key += 1000 // keep IPv4 and IPv6 lengths apart
	}
	if s.byLen[key] == nil {
		s.byLen[key] = map[netip.Prefix]struct{}{}
	}
	if _, dup := s.byLen[key][p]; !dup {
		s.byLen[key][p] = struct{}{}
		s.n++
	}
}

// scanTokens splits on anything that can't be part of an address or range.
func scanTokens(data []byte, atEOF bool) (int, []byte, error) {
	isTok := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':' || c == '/'
	}
	start := 0
	for start < len(data) && !isTok(data[start]) {
		start++
	}
	for i := start; i < len(data); i++ {
		if !isTok(data[i]) {
			return i + 1, data[start:i], nil
		}
	}
	if atEOF && start < len(data) {
		return len(data), data[start:], nil
	}
	if atEOF {
		return len(data), nil, nil
	}
	return start, nil, nil
}

// Contains reports whether addr is in the set.
func (s *Set) Contains(addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	off := 0
	if addr.Is6() {
		off = 1000
	}
	for _, key := range s.lens {
		bits := key - off
		if bits < 0 || bits > addr.BitLen() {
			continue
		}
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if _, ok := s.byLen[key][p]; ok {
			return true
		}
	}
	return false
}

// Len is the number of entries.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return s.n
}

// Bytes returns the set, one entry per line.
func (s *Set) Bytes() []byte {
	var b bytes.Buffer
	for _, m := range s.byLen {
		for p := range m {
			b.WriteString(p.String())
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}
