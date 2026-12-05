package storage

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// MaxRequestRows caps the request log so a busy site can't fill the disk:
// the oldest rows beyond it are pruned with the rest.
const MaxRequestRows = 1_000_000

// RequestLog is one entry of the request log: every request a site
// received, clean or not.
type RequestLog struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	Site      string    `json:"site"`
	ClientIP  string    `json:"client_ip"`
	Method    string    `json:"method"`
	Host      string    `json:"host"`
	URI       string    `json:"uri"`
	Status    int       `json:"status"`
	Bytes     int64     `json:"bytes"`
	Duration  int64     `json:"duration_us"` // total time, microseconds
	WAF       int64     `json:"waf_us"`      // inspection time, microseconds
	Action    string    `json:"action"`      // allowed, blocked, monitored, error
	Inspected bool      `json:"inspected"`
	UserAgent string    `json:"user_agent"`
	Referer   string    `json:"referer"`
	Country   string    `json:"country"` // ISO code, "" if unknown
}

// Request log actions.
const (
	RequestAllowed   = "allowed"
	RequestBlocked   = "blocked"
	RequestMonitored = "monitored"
	RequestError     = "error"
	// RequestChallenged got the visitor check page instead of the site.
	RequestChallenged = "challenged"
)

// InsertRequests writes a batch of request log entries in one transaction.
func (d *DB) InsertRequests(ctx context.Context, rs []RequestLog) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO requests(ts, request_id, site, client_ip, method, host, uri, status,
		bytes, duration_us, waf_us, action, inspected, user_agent, referer, country) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rs {
		if _, err := stmt.ExecContext(ctx, r.Time.UnixMilli(), r.RequestID, r.Site, r.ClientIP, r.Method, r.Host, r.URI,
			r.Status, r.Bytes, r.Duration, r.WAF, r.Action, r.Inspected, r.UserAgent, r.Referer, r.Country); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RequestFilter selects request log entries.
type RequestFilter struct {
	Site     string
	ClientIP string
	Country  string
	Method   string
	Action   string
	Status   int    // exact status, or 2..5 for a class (2xx..5xx)
	Search   string // matched against the URL, user agent and request ID
	AfterID  int64  // newer than this (for live updates)
	BeforeID int64  // older than this (for paging)
	Limit    int
}

const requestCols = `id, ts, request_id, site, client_ip, method, host, uri, status, bytes, duration_us, waf_us,
	action, inspected, user_agent, referer, country`

// Requests returns matching entries, newest first.
func (d *DB) Requests(ctx context.Context, f RequestFilter) ([]RequestLog, error) {
	where, args := f.where()
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.sql.QueryContext(ctx, `SELECT `+requestCols+` FROM requests`+where+` ORDER BY id DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestLog
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Request returns one entry.
func (d *DB) Request(ctx context.Context, id int64) (RequestLog, error) {
	r, err := scanRequest(d.sql.QueryRowContext(ctx, `SELECT `+requestCols+` FROM requests WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

type scanner interface{ Scan(...any) error }

func scanRequest(s scanner) (RequestLog, error) {
	var r RequestLog
	var ts int64
	err := s.Scan(&r.ID, &ts, &r.RequestID, &r.Site, &r.ClientIP, &r.Method, &r.Host, &r.URI, &r.Status, &r.Bytes,
		&r.Duration, &r.WAF, &r.Action, &r.Inspected, &r.UserAgent, &r.Referer, &r.Country)
	r.Time = time.UnixMilli(ts)
	return r, err
}

func (f RequestFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(cond string, a ...any) {
		conds = append(conds, cond)
		args = append(args, a...)
	}
	if f.Site != "" {
		add("site = ?", f.Site)
	}
	if f.ClientIP != "" {
		add("client_ip = ?", f.ClientIP)
	}
	if f.Country != "" {
		add("country = ?", strings.ToUpper(f.Country))
	}
	if f.Method != "" {
		add("method = ?", strings.ToUpper(f.Method))
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	switch {
	case f.Status >= 1 && f.Status <= 5:
		add("status >= ? AND status < ?", f.Status*100, f.Status*100+100)
	case f.Status >= 100:
		add("status = ?", f.Status)
	}
	if f.Search != "" {
		like := "%" + escapeLike(f.Search) + "%"
		add(`(uri LIKE ? ESCAPE '\' OR user_agent LIKE ? ESCAPE '\' OR request_id = ? OR client_ip = ?)`, like, like, f.Search, f.Search)
	}
	if f.AfterID > 0 {
		add("id > ?", f.AfterID)
	}
	if f.BeforeID > 0 {
		add("id < ?", f.BeforeID)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// PruneRequests deletes entries older than days, and the oldest entries
// beyond MaxRequestRows.
func (d *DB) PruneRequests(ctx context.Context, days int) error {
	if days < 1 {
		days = 1
	}
	cutoff := time.Now().AddDate(0, 0, -days).UnixMilli()
	if _, err := d.sql.ExecContext(ctx, `DELETE FROM requests WHERE ts < ?`, cutoff); err != nil {
		return err
	}
	_, err := d.sql.ExecContext(ctx, `DELETE FROM requests WHERE id <= (SELECT MAX(id) FROM requests) - ?`, MaxRequestRows)
	return err
}

// EventIDForRequest returns the security event recorded for a request, or 0.
func (d *DB) EventIDForRequest(ctx context.Context, requestID string) (int64, error) {
	var id int64
	err := d.sql.QueryRowContext(ctx, `SELECT id FROM events WHERE request_id = ? ORDER BY id DESC LIMIT 1`, requestID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}
