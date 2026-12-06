package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Event actions.
const (
	ActionBlocked   = "blocked"
	ActionMonitored = "monitored" // would have been blocked; site is in monitor mode
)

// Event is one security decision worth showing in the dashboard.
type Event struct {
	ID        int64        `json:"id"`
	Time      time.Time    `json:"time"`
	RequestID string       `json:"request_id"`
	Site      string       `json:"site"`
	Action    string       `json:"action"`
	Status    int          `json:"status"`
	ClientIP  string       `json:"client_ip"`
	Method    string       `json:"method"`
	URI       string       `json:"uri"`
	UserAgent string       `json:"user_agent"`
	Category  string       `json:"category"`
	Score     int          `json:"score"`
	RuleIDs   []int        `json:"rule_ids"`
	Details   EventDetails `json:"details"`
	Country   string       `json:"country"` // ISO code, "" if unknown
}

// EventDetails holds the parts of an event only shown in the detail view.
type EventDetails struct {
	Matches     []Match           `json:"matches"`
	Headers     map[string]string `json:"headers,omitempty"` // a safe subset: no cookies or credentials
	Host        string            `json:"host"`
	Scheme      string            `json:"scheme"`
	Paranoia    int               `json:"paranoia"`
	InterruptBy int               `json:"interrupt_by"`
	// Set when an access rule (IP block list) refused the request.
	AccessRule    int64  `json:"access_rule,omitempty"`
	AccessCountry string `json:"access_country,omitempty"`
	AccessCIDR    string `json:"access_cidr,omitempty"`
	// AccessKind and AccessValue describe ASN, hostname, user agent and URL
	// rules; AccessHost is the visitor's checked hostname for hostname rules.
	AccessKind  string `json:"access_kind,omitempty"`
	AccessValue string `json:"access_value,omitempty"`
	AccessHost  string `json:"access_host,omitempty"`
	// AccessPreset is the ready-made rule that matched, if any.
	AccessPreset string `json:"access_preset,omitempty"`
	// RateLimit is the site's limit (requests a minute) for rate limit events.
	RateLimit int `json:"rate_limit,omitempty"`
	// RatePath and RatePer describe a path rate limit ("" for the site-wide one).
	RatePath string `json:"rate_path,omitempty"`
	RatePer  string `json:"rate_per,omitempty"`
	// Bot names the crawler a bot event is about, e.g. "Googlebot".
	Bot        string `json:"bot,omitempty"`
	AccessSite string `json:"access_site,omitempty"` // "" when the rule covers all sites
}

// Match is one rule that matched.
type Match struct {
	RuleID   int      `json:"rule_id"`
	Message  string   `json:"message"`
	Data     string   `json:"data,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Variable string   `json:"variable,omitempty"` // e.g. ARGS
	Key      string   `json:"key,omitempty"`      // e.g. id
	Value    string   `json:"value,omitempty"`    // matched value, truncated
}

// InsertEvents writes a batch of events in one transaction.
func (d *DB) InsertEvents(ctx context.Context, events []Event) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO events(ts, request_id, site, action, status, client_ip, method, uri,
		user_agent, category, score, rule_ids, details, country) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range events {
		details, err := json.Marshal(e.Details)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, e.Time.UnixMilli(), e.RequestID, e.Site, e.Action, e.Status, e.ClientIP,
			e.Method, e.URI, e.UserAgent, e.Category, e.Score, joinInts(e.RuleIDs), string(details), e.Country); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EventFilter selects events.
type EventFilter struct {
	Site     string
	Action   string
	ClientIP string
	Country  string
	Search   string // matched against URI, user agent and category
	Since    time.Time
	BeforeID int64
	Limit    int
}

// Events returns matching events, newest first, without details.
func (d *DB) Events(ctx context.Context, f EventFilter) ([]Event, error) {
	where, args := f.where()
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := d.sql.QueryContext(ctx, `SELECT id, ts, request_id, site, action, status, client_ip, method, uri,
		user_agent, category, score, rule_ids, country FROM events`+where+` ORDER BY id DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts int64
		var ruleIDs string
		if err := rows.Scan(&e.ID, &ts, &e.RequestID, &e.Site, &e.Action, &e.Status, &e.ClientIP, &e.Method, &e.URI,
			&e.UserAgent, &e.Category, &e.Score, &ruleIDs, &e.Country); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ts)
		e.RuleIDs = splitInts(ruleIDs)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (f EventFilter) where() (string, []any) {
	var conds []string
	var args []any
	if f.Site != "" {
		conds = append(conds, "site = ?")
		args = append(args, f.Site)
	}
	if f.Action != "" {
		conds = append(conds, "action = ?")
		args = append(args, f.Action)
	}
	if f.ClientIP != "" {
		conds = append(conds, "client_ip = ?")
		args = append(args, f.ClientIP)
	}
	if f.Country != "" {
		conds = append(conds, "country = ?")
		args = append(args, strings.ToUpper(f.Country))
	}
	if f.Search != "" {
		conds = append(conds, "(uri LIKE ? ESCAPE '\\' OR user_agent LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\' OR client_ip = ?)")
		like := "%" + escapeLike(f.Search) + "%"
		args = append(args, like, like, like, f.Search)
	}
	if !f.Since.IsZero() {
		conds = append(conds, "ts >= ?")
		args = append(args, f.Since.UnixMilli())
	}
	if f.BeforeID > 0 {
		conds = append(conds, "id < ?")
		args = append(args, f.BeforeID)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Event returns one event with details.
func (d *DB) Event(ctx context.Context, id int64) (Event, error) {
	var e Event
	var ts int64
	var ruleIDs, details string
	err := d.sql.QueryRowContext(ctx, `SELECT id, ts, request_id, site, action, status, client_ip, method, uri,
		user_agent, category, score, rule_ids, details, country FROM events WHERE id = ?`, id).
		Scan(&e.ID, &ts, &e.RequestID, &e.Site, &e.Action, &e.Status, &e.ClientIP, &e.Method, &e.URI,
			&e.UserAgent, &e.Category, &e.Score, &ruleIDs, &details, &e.Country)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}
	e.Time = time.UnixMilli(ts)
	e.RuleIDs = splitInts(ruleIDs)
	err = json.Unmarshal([]byte(details), &e.Details)
	return e, err
}

// Count is a label with a number, for top-N lists.
type Count struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// TopEvents groups events since a time by a column ("category", "client_ip",
// "country", "site" or "uri") and returns the largest groups.
func (d *DB) TopEvents(ctx context.Context, column, site string, since time.Time, limit int) ([]Count, error) {
	switch column {
	case "category", "client_ip", "country", "site", "uri":
	default:
		return nil, errors.New("invalid column")
	}
	f := EventFilter{Site: site, Since: since}
	where, args := f.where()
	rows, err := d.sql.QueryContext(ctx, `SELECT `+column+`, COUNT(*) AS n FROM events`+where+
		` GROUP BY `+column+` ORDER BY n DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Count
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Label, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func joinInts(v []int) string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}

func splitInts(s string) []int {
	if s == "" {
		return []int{}
	}
	var out []int
	for _, p := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		}
	}
	return out
}
