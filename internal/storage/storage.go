// Package storage is hostwall's built-in SQLite database: dashboard sites,
// users and sessions, rule exceptions, security events and traffic stats.
//
// It uses a pure-Go SQLite driver, so the binary needs no C toolchain and no
// external database.
package storage

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/hostwall/hostwall/internal/config"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// DB wraps the SQLite database.
type DB struct {
	sql  *sql.DB
	Path string
}

// FileName is the database file inside the data directory.
const FileName = "hostwall.db"

const schema = `
CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id           INTEGER PRIMARY KEY,
  email        TEXT NOT NULL UNIQUE,
  pass_hash    TEXT NOT NULL,
  totp_secret  TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  must_change  INTEGER NOT NULL DEFAULT 0,
  role         TEXT NOT NULL DEFAULT 'admin'
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sites (
  domain     TEXT PRIMARY KEY,
  data       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS site_overrides (
  domain     TEXT PRIMARY KEY,
  data       TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
  id          INTEGER PRIMARY KEY,
  ts          INTEGER NOT NULL,
  request_id  TEXT NOT NULL,
  site        TEXT NOT NULL,
  client_ip   TEXT NOT NULL,
  method      TEXT NOT NULL,
  host        TEXT NOT NULL,
  uri         TEXT NOT NULL,
  status      INTEGER NOT NULL,
  bytes       INTEGER NOT NULL,
  duration_us INTEGER NOT NULL,
  waf_us      INTEGER NOT NULL,
  action      TEXT NOT NULL,
  inspected   INTEGER NOT NULL,
  user_agent  TEXT NOT NULL,
  referer     TEXT NOT NULL,
  country     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS requests_site ON requests(site, id);
CREATE INDEX IF NOT EXISTS requests_ip ON requests(client_ip, id);
CREATE TABLE IF NOT EXISTS exceptions (
  id         INTEGER PRIMARY KEY,
  site       TEXT NOT NULL,
  rule_id    INTEGER NOT NULL,
  path       TEXT NOT NULL DEFAULT '',
  target     TEXT NOT NULL DEFAULT '',
  note       TEXT NOT NULL DEFAULT '',
  event_id   INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id         INTEGER PRIMARY KEY,
  ts         INTEGER NOT NULL,
  request_id TEXT NOT NULL,
  site       TEXT NOT NULL,
  action     TEXT NOT NULL,
  status     INTEGER NOT NULL,
  client_ip  TEXT NOT NULL,
  method     TEXT NOT NULL,
  uri        TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  category   TEXT NOT NULL,
  score      INTEGER NOT NULL,
  rule_ids   TEXT NOT NULL,
  details    TEXT NOT NULL,
  country    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_site_ts ON events(site, ts);
CREATE INDEX IF NOT EXISTS events_request ON events(request_id);
CREATE TABLE IF NOT EXISTS access_rules (
  id         INTEGER PRIMARY KEY,
  site       TEXT NOT NULL DEFAULT '',
  cidr       TEXT NOT NULL,
  country    TEXT NOT NULL DEFAULT '',
  action     TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
  id      INTEGER PRIMARY KEY,
  ts      INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  ip      TEXT NOT NULL DEFAULT '',
  action  TEXT NOT NULL,
  target  TEXT NOT NULL DEFAULT '',
  details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS stats (
  minute     INTEGER NOT NULL,
  site       TEXT NOT NULL,
  requests   INTEGER NOT NULL DEFAULT 0,
  blocked    INTEGER NOT NULL DEFAULT 0,
  monitored  INTEGER NOT NULL DEFAULT 0,
  errors     INTEGER NOT NULL DEFAULT 0,
  waf_us     INTEGER NOT NULL DEFAULT 0,
  inspected  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (minute, site)
);
`

// Open opens (and creates if needed) the database in dataDir.
func Open(dataDir string) (*DB, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	path := filepath.Join(dataDir, FileName)
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(4)
	if _, err := sqlDB.Exec(schema); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	// Columns added after the first schema; "duplicate column" means done.
	for _, m := range []string{
		`ALTER TABLE users ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'`,
		`ALTER TABLE requests ADD COLUMN country TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE events ADD COLUMN country TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE access_rules ADD COLUMN country TEXT NOT NULL DEFAULT ''`,
		`DROP INDEX IF EXISTS access_rules_site_cidr`,
		`ALTER TABLE access_rules ADD COLUMN kind TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE access_rules ADD COLUMN value TEXT NOT NULL DEFAULT ''`,
		`DROP INDEX IF EXISTS access_rules_target`,
		`CREATE UNIQUE INDEX IF NOT EXISTS access_rules_match ON access_rules(site, cidr, country, kind, value)`,
	} {
		if _, err := sqlDB.Exec(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			sqlDB.Close()
			return nil, fmt.Errorf("upgrade database %s: %w", path, err)
		}
	}
	_ = os.Chmod(path, 0o600)
	return &DB{sql: sqlDB, Path: path}, nil
}

// Close closes the database.
func (d *DB) Close() error { return d.sql.Close() }

// ---------- settings ----------

// Setting returns a setting value, or "" if unset.
func (d *DB) Setting(ctx context.Context, key string) (string, error) {
	var v string
	err := d.sql.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting stores a setting.
func (d *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// DeleteSetting removes a setting.
func (d *DB) DeleteSetting(ctx context.Context, key string) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// Setting keys.
const (
	KeyConfigVersion = "config_version" // bumped on every change; running servers reload
	KeyHeartbeat     = "heartbeat"
	KeyRunning       = "running" // "<version> <start time>" of the server that last started
	// Dashboard overrides of server.request_log and server.request_log_days.
	KeyRequestLog     = "request_log"
	KeyRequestLogDays = "request_log_days"
)

// BumpConfigVersion signals running servers to reload.
func (d *DB) BumpConfigVersion(ctx context.Context) error {
	_, err := d.sql.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, '1')
		ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)`, KeyConfigVersion)
	return err
}

// ConfigVersion returns the current config version.
func (d *DB) ConfigVersion(ctx context.Context) (int64, error) {
	v, err := d.Setting(ctx, KeyConfigVersion)
	if err != nil || v == "" {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// ---------- sites ----------

// Sites returns all dashboard-managed sites.
func (d *DB) Sites(ctx context.Context) ([]config.Site, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT data FROM sites ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []config.Site
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var s config.Site
		if err := json.Unmarshal([]byte(data), &s); err != nil {
			return nil, err
		}
		s.Source = config.SourceDashboard
		out = append(out, s)
	}
	return out, rows.Err()
}

// SaveSite inserts or replaces a dashboard site.
func (d *DB) SaveSite(ctx context.Context, s config.Site) error {
	s.Source = config.SourceDashboard
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = d.sql.ExecContext(ctx, `INSERT INTO sites(domain, data, created_at, updated_at) VALUES(?, ?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		s.Domain, string(data), now, now)
	return err
}

// DeleteSite removes a dashboard site, its exceptions and its access rules.
func (d *DB) DeleteSite(ctx context.Context, domain string) error {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM sites WHERE domain = ?`, domain)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err = d.sql.ExecContext(ctx, `DELETE FROM exceptions WHERE site = ?`, domain); err != nil {
		return err
	}
	_, err = d.sql.ExecContext(ctx, `DELETE FROM access_rules WHERE site = ?`, domain)
	return err
}

// ---------- overrides for config-file sites ----------

// SiteOverrides returns the dashboard overrides for config-file sites.
func (d *DB) SiteOverrides(ctx context.Context) (map[string]config.SiteOverride, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT domain, data FROM site_overrides`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]config.SiteOverride{}
	for rows.Next() {
		var domain, data string
		if err := rows.Scan(&domain, &data); err != nil {
			return nil, err
		}
		var o config.SiteOverride
		if err := json.Unmarshal([]byte(data), &o); err != nil {
			return nil, err
		}
		out[domain] = o
	}
	return out, rows.Err()
}

// SaveSiteOverride stores the override for a config-file site. An empty
// override removes it.
func (d *DB) SaveSiteOverride(ctx context.Context, domain string, o config.SiteOverride) error {
	if o.Empty() {
		return d.DeleteSiteOverride(ctx, domain)
	}
	data, err := json.Marshal(o)
	if err != nil {
		return err
	}
	_, err = d.sql.ExecContext(ctx, `INSERT INTO site_overrides(domain, data, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		domain, string(data), time.Now().Unix())
	return err
}

// DeleteSiteOverride resets a config-file site to the file's settings.
func (d *DB) DeleteSiteOverride(ctx context.Context, domain string) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM site_overrides WHERE domain = ?`, domain)
	return err
}

// AllSites returns the sites hostwall serves: the config file's sites with
// their dashboard overrides, then the dashboard's own sites. Anything that
// would make the set invalid (a bad override, a dashboard site whose
// hostname is taken by the file) is skipped and reported as a warning: the
// file always wins.
func (d *DB) AllSites(ctx context.Context, cfg *config.Config) ([]config.Site, []string, error) {
	overrides, err := d.SiteOverrides(ctx)
	if err != nil {
		return nil, nil, err
	}
	var warnings []string
	merged := make([]config.Site, 0, len(cfg.Sites))
	for _, s := range cfg.Sites {
		s.Source = config.SourceFile
		if o, ok := overrides[s.Domain]; ok {
			t := s
			t.Aliases = append([]string(nil), s.Aliases...)
			t.Upstream = append(config.StringList(nil), s.Upstream...)
			o.Apply(&t)
			cfg.Normalize(&t)
			if err := config.ValidateSite(&t); err != nil {
				warnings = append(warnings, fmt.Sprintf("ignoring dashboard changes to %q: %v", s.Domain, err))
			} else {
				s = t
			}
		}
		merged = append(merged, s)
	}
	dbSites, err := d.Sites(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, ds := range dbSites {
		candidate := append(append([]config.Site(nil), merged...), ds)
		if err := config.ValidateSites(cfg, candidate); err != nil {
			warnings = append(warnings, fmt.Sprintf("skipping dashboard site %q: %v", ds.Domain, err))
			continue
		}
		merged = candidate
	}
	return merged, warnings, nil
}

// ---------- users and sessions ----------

// User is a dashboard account.
type User struct {
	ID         int64
	Email      string // login name: "admin" or an email address
	PassHash   string
	TOTPSecret string // empty when 2FA is off
	CreatedAt  time.Time
	MustChange bool   // the password is the generated initial one
	Role       string // RoleAdmin, RoleEditor or RoleViewer
}

// Dashboard roles. Accounts made before roles existed are admins.
const (
	RoleAdmin  = "admin"  // everything, including managing users
	RoleEditor = "editor" // change sites, rules and settings; not users
	RoleViewer = "viewer" // look only; change their own password and 2FA
)

// ValidRole reports whether r is a role.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleEditor || r == RoleViewer }

// CanEdit reports whether the user may change settings.
func (u User) CanEdit() bool { return u.Role == RoleAdmin || u.Role == RoleEditor }

// UserCount returns the number of users.
func (d *DB) UserCount(ctx context.Context) (int, error) {
	var n int
	err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CreateUser adds a user.
func (d *DB) CreateUser(ctx context.Context, u User) (int64, error) {
	res, err := d.sql.ExecContext(ctx, `INSERT INTO users(email, pass_hash, totp_secret, created_at, must_change, role) VALUES(?, ?, ?, ?, ?, ?)`,
		strings.ToLower(u.Email), u.PassHash, u.TOTPSecret, time.Now().Unix(), u.MustChange, cmp.Or(u.Role, RoleAdmin))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UserByEmail looks a user up by email.
func (d *DB) UserByEmail(ctx context.Context, email string) (User, error) {
	return d.userWhere(ctx, `email = ?`, strings.ToLower(email))
}

// UserByID looks a user up by id.
func (d *DB) UserByID(ctx context.Context, id int64) (User, error) {
	return d.userWhere(ctx, `id = ?`, id)
}

func (d *DB) userWhere(ctx context.Context, where string, arg any) (User, error) {
	var u User
	var created int64
	err := d.sql.QueryRowContext(ctx, `SELECT id, email, pass_hash, totp_secret, created_at, must_change, role FROM users WHERE `+where, arg).
		Scan(&u.ID, &u.Email, &u.PassHash, &u.TOTPSecret, &created, &u.MustChange, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	u.CreatedAt = time.Unix(created, 0)
	return u, err
}

// SetPassword changes a user's password hash and ends their other sessions.
func (d *DB) SetPassword(ctx context.Context, userID int64, hash, keepSessionHash string) error {
	if _, err := d.sql.ExecContext(ctx, `UPDATE users SET pass_hash = ?, must_change = 0 WHERE id = ?`, hash, userID); err != nil {
		return err
	}
	_, err := d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, userID, keepSessionHash)
	return err
}

// SetTOTP turns 2FA on (secret) or off ("").
func (d *DB) SetTOTP(ctx context.Context, userID int64, secret string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE users SET totp_secret = ? WHERE id = ?`, secret, userID)
	return err
}

// ResetUser gives a user a new initial password: it must be changed at the
// next sign-in, 2FA is turned off and all sessions end. The user is created
// if it doesn't exist.
func (d *DB) ResetUser(ctx context.Context, name, hash string) error {
	name = strings.ToLower(name)
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	res, err := tx.ExecContext(ctx, `UPDATE users SET pass_hash = ?, totp_secret = '', must_change = 1, role = 'admin' WHERE email = ?`, hash, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO users(email, pass_hash, totp_secret, created_at, must_change) VALUES(?, ?, '', ?, 1)`,
			name, hash, time.Now().Unix()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = ?)`, name); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateSession stores a session by the hash of its token.
func (d *DB) CreateSession(ctx context.Context, tokenHash string, userID int64, ttl time.Duration) error {
	now := time.Now()
	_, err := d.sql.ExecContext(ctx, `INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES(?, ?, ?, ?)`,
		tokenHash, userID, now.Unix(), now.Add(ttl).Unix())
	return err
}

// SessionUser returns the user for a valid, unexpired session.
func (d *DB) SessionUser(ctx context.Context, tokenHash string) (User, error) {
	var id int64
	err := d.sql.QueryRowContext(ctx, `SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		tokenHash, time.Now().Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	return d.UserByID(ctx, id)
}

// DeleteSession ends a session.
func (d *DB) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := d.sql.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// ---------- exceptions ----------

// Exception turns off one rule for a site, optionally only on a path and
// only for one request field (target), e.g. "ARGS:comment".
type Exception struct {
	ID        int64     `json:"id"`
	Site      string    `json:"site"`
	RuleID    int       `json:"rule_id"`
	Path      string    `json:"path"`
	Target    string    `json:"target"`
	Note      string    `json:"note"`
	EventID   int64     `json:"event_id"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Exceptions returns all exceptions, optionally for one site.
func (d *DB) Exceptions(ctx context.Context, site string) ([]Exception, error) {
	q := `SELECT id, site, rule_id, path, target, note, event_id, created_by, created_at FROM exceptions`
	var args []any
	if site != "" {
		q += ` WHERE site = ?`
		args = append(args, site)
	}
	rows, err := d.sql.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Exception
	for rows.Next() {
		var e Exception
		var created int64
		if err := rows.Scan(&e.ID, &e.Site, &e.RuleID, &e.Path, &e.Target, &e.Note, &e.EventID, &e.CreatedBy, &created); err != nil {
			return nil, err
		}
		e.CreatedAt = time.Unix(created, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddException stores an exception unless an identical one exists.
func (d *DB) AddException(ctx context.Context, e Exception) (int64, error) {
	var id int64
	err := d.sql.QueryRowContext(ctx, `SELECT id FROM exceptions WHERE site = ? AND rule_id = ? AND path = ? AND target = ?`,
		e.Site, e.RuleID, e.Path, e.Target).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := d.sql.ExecContext(ctx, `INSERT INTO exceptions(site, rule_id, path, target, note, event_id, created_by, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, e.Site, e.RuleID, e.Path, e.Target, e.Note, e.EventID, e.CreatedBy, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteException removes an exception.
func (d *DB) DeleteException(ctx context.Context, id int64) error {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM exceptions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- maintenance ----------

// MaxEventRows caps the security event list so an attack flood can't fill
// the disk within the retention period: about 1-2 GB at most. The oldest
// events go first.
const MaxEventRows = 1_000_000

// Prune deletes events older than eventDays (and beyond MaxEventRows),
// requests older than requestDays (and beyond MaxRequestRows), stats older
// than 90 days, audit entries older than AuditKeepDays and access rules that
// expired a day ago.
func (d *DB) Prune(ctx context.Context, eventDays, requestDays int) error {
	if err := d.PruneRequests(ctx, requestDays); err != nil {
		return err
	}
	cutoff := time.Now().AddDate(0, 0, -eventDays).UnixMilli()
	if err := d.deleteInBatches(ctx, "events", `ts < ?`, cutoff); err != nil {
		return err
	}
	if err := d.deleteInBatches(ctx, "events", `id <= (SELECT MAX(id) FROM events) - ?`, MaxEventRows); err != nil {
		return err
	}
	if _, err := d.sql.ExecContext(ctx, `DELETE FROM audit WHERE ts < ?`, time.Now().AddDate(0, 0, -AuditKeepDays).UnixMilli()); err != nil {
		return err
	}
	if _, err := d.sql.ExecContext(ctx, `DELETE FROM access_rules WHERE expires_at > 0 AND expires_at < ?`, time.Now().Add(-24*time.Hour).Unix()); err != nil {
		return err
	}
	statsCutoff := time.Now().AddDate(0, 0, -90).Unix() / 60
	_, err := d.sql.ExecContext(ctx, `DELETE FROM stats WHERE minute < ?`, statsCutoff)
	return err
}

// BackupTo writes a consistent copy of the database to path.
func (d *DB) BackupTo(ctx context.Context, path string) error {
	_ = os.Remove(path)
	_, err := d.sql.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// deleteBatch is how many rows deleteInBatches removes per statement.
const deleteBatch = 5000

// deleteInBatches deletes the rows of table matching where, a few thousand
// at a time. One huge DELETE would hold the write lock long enough to stall
// the recorder, which matters most during the flood that filled the table.
func (d *DB) deleteInBatches(ctx context.Context, table, where string, args ...any) error {
	q := `DELETE FROM ` + table + ` WHERE id IN (SELECT id FROM ` + table + ` WHERE ` + where + ` LIMIT ` + strconv.Itoa(deleteBatch) + `)`
	for {
		res, err := d.sql.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n < deleteBatch {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// Ping reports whether the database answers a query.
func (d *DB) Ping(ctx context.Context) error {
	var n int
	return d.sql.QueryRowContext(ctx, `SELECT 1`).Scan(&n)
}
