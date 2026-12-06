package geoip

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Modes for server.geoip.
const (
	ModeAuto = "auto" // download DB-IP Lite and keep it up to date
	ModeOff  = "off"
)

// FileName is the downloaded database inside <data_dir>/geoip.
const FileName = "dbip-country-lite.mmdb"

// Attribution is the credit DB-IP's licence (CC BY 4.0) asks for.
const Attribution = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"

// DBIPURL returns the download address of the DB-IP Lite country database
// for a month ("2026-12").
func DBIPURL(month string) string {
	return "https://download.db-ip.com/free/dbip-country-lite-" + month + ".mmdb.gz"
}

// ASNFileName is the downloaded network (ASN) database inside <data_dir>/geoip.
const ASNFileName = "dbip-asn-lite.mmdb"

// ASNAttribution is the credit for DB-IP's ASN database (CC BY 4.0).
const ASNAttribution = "IP to ASN data by DB-IP (https://db-ip.com), CC BY 4.0"

// DBIPASNURL returns the download address of the DB-IP Lite ASN database
// for a month ("2026-12").
func DBIPASNURL(month string) string {
	return "https://download.db-ip.com/free/dbip-asn-lite-" + month + ".mmdb.gz"
}

// kind describes one of the databases a Manager can keep.
type kind struct {
	file        string
	url         func(month string) string
	word        string // the database type must contain it, e.g. "country"
	attribution string
}

var (
	countryKind = kind{FileName, DBIPURL, "country", Attribution}
	asnKind     = kind{ASNFileName, DBIPASNURL, "asn", ASNAttribution}
)

const (
	checkEvery   = 6 * time.Hour
	maxDownload  = 64 << 20  // compressed
	maxDatabase  = 256 << 20 // uncompressed
	downloadTime = 5 * time.Minute
)

// Status describes the loaded database, for the dashboard.
type Status struct {
	Mode        string    `json:"mode"`   // auto, off or file
	Source      string    `json:"source"` // file path
	Loaded      bool      `json:"loaded"`
	Type        string    `json:"type,omitempty"`
	BuildTime   time.Time `json:"build_time,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitempty"`
	Error       string    `json:"error,omitempty"`
	Attribution string    `json:"attribution,omitempty"`
}

// Manager holds the current database and replaces it when a newer one is
// available. Lookups are lock-free.
type Manager struct {
	mode string // auto, off or a file path
	file string
	log  *slog.Logger
	kind kind
	// lazy managers download only after Want is called.
	lazy   bool
	wanted atomic.Bool
	ctx    context.Context
	tickMu sync.Mutex

	// URL and Client can be replaced in tests.
	URL    func(month string) string
	Client *http.Client
	Now    func() time.Time

	r atomic.Pointer[Reader]

	mu     sync.Mutex
	status Status
	mod    time.Time // file's modification time when loaded
}

// New creates a manager for server.geoip (auto, off or a .mmdb path).
func New(mode, dataDir string, log *slog.Logger) *Manager {
	return newManager(countryKind, mode, dataDir, log)
}

// NewASN creates a manager for the network (ASN) database, server.asn. In
// auto mode it downloads the database only once Want is called, so it costs
// nothing until there's an ASN rule.
func NewASN(mode, dataDir string, log *slog.Logger) *Manager {
	m := newManager(asnKind, mode, dataDir, log)
	m.lazy = true
	return m
}

func newManager(k kind, mode, dataDir string, log *slog.Logger) *Manager {
	m := &Manager{mode: mode, log: log, kind: k, URL: k.url, Client: &http.Client{Timeout: downloadTime}, Now: time.Now}
	switch mode {
	case ModeAuto:
		m.file = filepath.Join(dataDir, "geoip", k.file)
		m.status = Status{Mode: ModeAuto, Source: m.file, Attribution: k.attribution}
	case ModeOff, "":
		m.mode = ModeOff
		m.status = Status{Mode: ModeOff}
	default:
		m.file = mode
		m.status = Status{Mode: "file", Source: mode}
	}
	return m
}

// Start loads the database and keeps it current until ctx ends. In auto
// mode a missing or outdated database is downloaded in the background.
func (m *Manager) Start(ctx context.Context) {
	if m.mode == ModeOff {
		return
	}
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	if err := m.load(); err != nil && !(m.mode == ModeAuto && errors.Is(err, os.ErrNotExist)) {
		m.fail(err)
	}
	go func() {
		m.tick(ctx)
		t := time.NewTicker(checkEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.tick(ctx)
			}
		}
	}()
}

// Want asks a lazy manager to fetch its database now if it hasn't one.
func (m *Manager) Want() {
	if m == nil || m.wanted.Swap(true) {
		return
	}
	m.mu.Lock()
	ctx := m.ctx
	m.mu.Unlock()
	if ctx != nil && m.r.Load() == nil {
		go m.tick(ctx)
	}
}

func (m *Manager) tick(ctx context.Context) {
	m.tickMu.Lock()
	defer m.tickMu.Unlock()
	if m.mode != ModeAuto {
		// A file you manage: reload it when it changes.
		fi, err := os.Stat(m.file)
		m.mu.Lock()
		changed := err == nil && !fi.ModTime().Equal(m.mod)
		m.mu.Unlock()
		if changed {
			if err := m.load(); err != nil {
				m.fail(err)
			}
		}
		return
	}
	if (m.lazy && !m.wanted.Load()) || !m.outdated() {
		return
	}
	if err := m.Update(ctx); err != nil {
		m.fail(fmt.Errorf("update: %w", err))
	}
}

// outdated reports whether a newer monthly release should exist. DB-IP
// publishes on the 1st; wait a day before looking for it.
func (m *Manager) outdated() bool {
	r := m.r.Load()
	if r == nil {
		return true
	}
	now := m.Now().UTC()
	b := r.meta.BuildTime
	if b.Year() == now.Year() && b.Month() == now.Month() {
		return false
	}
	return now.Day() >= 2 || now.Sub(b) > 40*24*time.Hour
}

// Update downloads this month's database (or last month's, early in the
// month), checks it and swaps it in.
func (m *Manager) Update(ctx context.Context) error {
	if m.mode != ModeAuto {
		return errors.New("updates only run with geoip: auto")
	}
	now := m.Now().UTC()
	months := []string{now.Format("2006-01"), now.AddDate(0, 0, -now.Day()).Format("2006-01")}
	var lastErr error
	for _, month := range months {
		buf, err := m.download(ctx, m.URL(month))
		if err != nil {
			lastErr = err
			continue
		}
		r, err := Open(buf)
		if err != nil {
			return fmt.Errorf("downloaded file: %w", err)
		}
		if !strings.Contains(strings.ToLower(r.meta.DatabaseType), m.kind.word) {
			return fmt.Errorf("downloaded file is a %q database, not a %s one", r.meta.DatabaseType, m.kind.word)
		}
		if old := m.r.Load(); old != nil && !r.meta.BuildTime.After(old.meta.BuildTime) {
			m.checked(nil)
			return nil // nothing newer yet
		}
		if err := writeFile(m.file, buf); err != nil {
			return err
		}
		m.swap(r)
		m.log.Info("geoip database updated", "type", r.meta.DatabaseType, "built", r.meta.BuildTime.Format("2006-01-02"))
		return nil
	}
	return lastErr
}

func (m *Manager) download(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "hostwall-geoip")
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	var body io.Reader = io.LimitReader(resp.Body, maxDownload)
	if strings.HasSuffix(url, ".gz") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, fmt.Errorf("GET %s: %w", url, err)
		}
		defer gz.Close()
		body = gz
	}
	buf, err := io.ReadAll(io.LimitReader(body, maxDatabase+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(buf) > maxDatabase {
		return nil, fmt.Errorf("GET %s: database larger than %d MB", url, maxDatabase>>20)
	}
	return buf, nil
}

func writeFile(path string, buf []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) load() error {
	fi, err := os.Stat(m.file)
	if err != nil {
		return err
	}
	if fi.Size() > maxDatabase {
		return fmt.Errorf("%s is larger than %d MB", m.file, maxDatabase>>20)
	}
	buf, err := os.ReadFile(m.file)
	if err != nil {
		return err
	}
	r, err := Open(buf)
	if err != nil {
		return fmt.Errorf("%s: %w", m.file, err)
	}
	m.mu.Lock()
	m.mod = fi.ModTime()
	m.mu.Unlock()
	m.swap(r)
	m.log.Info("geoip database loaded", "path", m.file, "type", r.meta.DatabaseType, "built", r.meta.BuildTime.Format("2006-01-02"))
	return nil
}

func (m *Manager) swap(r *Reader) {
	m.r.Store(r)
	m.mu.Lock()
	m.status.Loaded = true
	m.status.Type = r.meta.DatabaseType
	m.status.BuildTime = r.meta.BuildTime
	m.status.Error = ""
	m.status.CheckedAt = m.Now()
	m.mu.Unlock()
}

func (m *Manager) checked(err error) {
	m.mu.Lock()
	m.status.CheckedAt = m.Now()
	if err != nil {
		m.status.Error = err.Error()
	}
	m.mu.Unlock()
}

func (m *Manager) fail(err error) {
	m.checked(err)
	m.log.Warn("geoip", "err", err)
}

// Status returns the database state.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{Mode: ModeOff}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Country returns the ISO country code for ip ("DE"), or "".
func (m *Manager) Country(ip string) string {
	if m == nil {
		return ""
	}
	r := m.r.Load()
	if r == nil {
		return ""
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return r.Country(a)
}

// CountryAddr is Country for a parsed address.
func (m *Manager) CountryAddr(ip netip.Addr) string {
	if m == nil {
		return ""
	}
	return m.r.Load().Country(ip)
}

// ASN returns the network number and its organisation for ip, or 0.
func (m *Manager) ASN(ip netip.Addr) (uint32, string) {
	if m == nil {
		return 0, ""
	}
	return m.r.Load().ASN(ip)
}

// Name returns the English name of a country code, or the code itself.
func Name(code string) string {
	if n, ok := names[strings.ToUpper(code)]; ok {
		return n
	}
	return code
}

// Known reports whether code is a country code.
func Known(code string) bool {
	_, ok := names[strings.ToUpper(code)]
	return ok
}

// Codes returns every country code, sorted.
func Codes() []string {
	out := make([]string, 0, len(names))
	for c := range names {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
