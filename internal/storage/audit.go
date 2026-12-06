package storage

import (
	"context"
	"time"
)

// AuditEntry records one change made by an administrator: who, from where,
// what and when. Shown on the dashboard's Activity page.
type AuditEntry struct {
	ID      int64     `json:"id"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`  // dashboard user name, or "cli"
	IP      string    `json:"ip"`     // client address of the dashboard request
	Action  string    `json:"action"` // e.g. "site.update", see the dashboard for labels
	Target  string    `json:"target"` // what was changed, e.g. a domain
	Details string    `json:"details"`
	Country string    `json:"country,omitempty"` // of IP, filled in by the dashboard; not stored
}

// AuditKeepDays is how long audit entries are kept.
const AuditKeepDays = 365

// AddAudit records an audit entry.
func (d *DB) AddAudit(ctx context.Context, e AuditEntry) error {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	_, err := d.sql.ExecContext(ctx, `INSERT INTO audit(ts, actor, ip, action, target, details) VALUES(?, ?, ?, ?, ?, ?)`,
		e.Time.UnixMilli(), e.Actor, e.IP, e.Action, clipText(e.Target, 300), clipText(e.Details, 1000))
	return err
}

// AuditFilter selects audit entries.
type AuditFilter struct {
	Before int64     // only entries with a smaller id (paging)
	Action string    // action prefix, e.g. "site" or "auth.login_failed"
	Actor  string    // exactly this actor: a user name, "cli" or "HostWall"
	Since  time.Time // from this time on; zero: no limit
	Until  time.Time // before this time; zero: no limit
	Q      string    // text in the target, details, actor or IP
	Limit  int
}

// where builds the WHERE clause for f, without paging.
func (f AuditFilter) where() (string, []any) {
	q := ` WHERE 1 = 1`
	var args []any
	if f.Action != "" {
		q += ` AND (action = ? OR action LIKE ? ESCAPE '\')`
		args = append(args, f.Action, escapeLike(f.Action)+".%")
	}
	if f.Actor != "" {
		q += ` AND actor = ?`
		args = append(args, f.Actor)
	}
	if !f.Since.IsZero() {
		q += ` AND ts >= ?`
		args = append(args, f.Since.UnixMilli())
	}
	if !f.Until.IsZero() {
		q += ` AND ts < ?`
		args = append(args, f.Until.UnixMilli())
	}
	if f.Q != "" {
		like := "%" + escapeLike(f.Q) + "%"
		q += ` AND (target LIKE ? ESCAPE '\' OR details LIKE ? ESCAPE '\' OR actor LIKE ? ESCAPE '\' OR ip LIKE ? ESCAPE '\')`
		args = append(args, like, like, like, like)
	}
	return q, args
}

// AuditLog returns audit entries, newest first.
func (d *DB) AuditLog(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	where, args := f.where()
	q := `SELECT id, ts, actor, ip, action, target, details FROM audit` + where
	if f.Before > 0 {
		q += ` AND id < ?`
		args = append(args, f.Before)
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 50
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := d.sql.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Details); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditCount counts the entries f selects, ignoring paging.
func (d *DB) AuditCount(ctx context.Context, f AuditFilter) (int64, error) {
	where, args := f.where()
	var n int64
	err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit`+where, args...).Scan(&n)
	return n, err
}

// AuditActors returns everyone who has an audit entry, most active first.
func (d *DB) AuditActors(ctx context.Context) ([]string, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT actor FROM audit WHERE actor != '' GROUP BY actor ORDER BY COUNT(*) DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
