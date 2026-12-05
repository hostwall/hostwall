package storage

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// TrafficSummary is what the request log says about a period.
type TrafficSummary struct {
	Requests  int64   `json:"requests"`
	UniqueIPs int64   `json:"unique_ips"`
	Visitors  int64   `json:"visitors"` // distinct IP address and browser pairs
	Blocked   int64   `json:"blocked"`
	Monitored int64   `json:"monitored"`
	Errors    int64   `json:"errors"` // upstream errors and failed inspections
	Status2xx int64   `json:"status_2xx"`
	Status3xx int64   `json:"status_3xx"`
	Status4xx int64   `json:"status_4xx"`
	Status5xx int64   `json:"status_5xx"`
	Bytes     int64   `json:"bytes"`
	AvgMicros float64 `json:"avg_duration_us"`
}

func requestsSince(site string, since time.Time) (string, []any) {
	where, args := " WHERE ts >= ?", []any{since.UnixMilli()}
	if site != "" {
		where += " AND site = ?"
		args = append(args, site)
	}
	return where, args
}

// TrafficSummary totals the request log since a time.
func (d *DB) TrafficSummary(ctx context.Context, site string, since time.Time) (TrafficSummary, error) {
	where, args := requestsSince(site, since)
	var s TrafficSummary
	var avg *float64
	err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT client_ip), COUNT(DISTINCT client_ip || char(31) || user_agent),
		COALESCE(SUM(action = 'blocked'), 0), COALESCE(SUM(action = 'monitored'), 0), COALESCE(SUM(action = 'error'), 0),
		COALESCE(SUM(status BETWEEN 200 AND 299), 0), COALESCE(SUM(status BETWEEN 300 AND 399), 0),
		COALESCE(SUM(status BETWEEN 400 AND 499), 0), COALESCE(SUM(status >= 500), 0),
		COALESCE(SUM(bytes), 0), AVG(duration_us) FROM requests`+where, args...).
		Scan(&s.Requests, &s.UniqueIPs, &s.Visitors, &s.Blocked, &s.Monitored, &s.Errors,
			&s.Status2xx, &s.Status3xx, &s.Status4xx, &s.Status5xx, &s.Bytes, &avg)
	if avg != nil {
		s.AvgMicros = *avg
	}
	return s, err
}

// CountryCount is traffic from one country.
type CountryCount struct {
	Country  string `json:"country"` // ISO code; "" for unknown and private addresses
	Requests int64  `json:"requests"`
	Blocked  int64  `json:"blocked"`
}

// RequestCountries counts requests and blocked requests per country.
func (d *DB) RequestCountries(ctx context.Context, site string, since time.Time) ([]CountryCount, error) {
	where, args := requestsSince(site, since)
	rows, err := d.sql.QueryContext(ctx, `SELECT country, COUNT(*) AS n, COALESCE(SUM(action = 'blocked'), 0)
		FROM requests`+where+` GROUP BY country ORDER BY n DESC LIMIT 300`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CountryCount
	for rows.Next() {
		var c CountryCount
		if err := rows.Scan(&c.Country, &c.Requests, &c.Blocked); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// pathExpr is the request path without its query string.
const pathExpr = `CASE WHEN instr(uri, '?') > 0 THEN substr(uri, 1, instr(uri, '?') - 1) ELSE uri END`

// TopRequests groups the request log since a time and returns the largest
// groups. column is "status", "user_agent", "referer", "site" or "path"
// (paths of requests that weren't blocked).
func (d *DB) TopRequests(ctx context.Context, column, site string, since time.Time, limit int) ([]Count, error) {
	where, args := requestsSince(site, since)
	expr := column
	switch column {
	case "status", "user_agent", "site":
	case "referer":
		where += " AND referer != ''"
	case "path":
		expr = pathExpr
		where += " AND action != 'blocked'"
	default:
		return nil, errors.New("invalid column")
	}
	rows, err := d.sql.QueryContext(ctx, `SELECT CAST(`+expr+` AS TEXT) AS k, COUNT(*) AS n FROM requests`+where+
		` GROUP BY k ORDER BY n DESC LIMIT `+strconv.Itoa(limit), args...)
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
