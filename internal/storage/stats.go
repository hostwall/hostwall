package storage

import (
	"context"
	"strconv"
	"time"
)

// StatRow is the traffic for one site in one minute.
type StatRow struct {
	Minute    int64 // unix time / 60
	Site      string
	Requests  int64
	Blocked   int64
	Monitored int64
	Errors    int64
	WAFMicros int64 // total inspection time
	Inspected int64 // requests inspected by the WAF
}

// AddStats adds rows to the per-minute counters.
func (d *DB) AddStats(ctx context.Context, rows []StatRow) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO stats(minute, site, requests, blocked, monitored, errors, waf_us, inspected)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(minute, site) DO UPDATE SET
		  requests = requests + excluded.requests, blocked = blocked + excluded.blocked,
		  monitored = monitored + excluded.monitored, errors = errors + excluded.errors,
		  waf_us = waf_us + excluded.waf_us, inspected = inspected + excluded.inspected`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx, r.Minute, r.Site, r.Requests, r.Blocked, r.Monitored, r.Errors, r.WAFMicros, r.Inspected); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Totals sums traffic over a period.
type Totals struct {
	Requests  int64   `json:"requests"`
	Blocked   int64   `json:"blocked"`
	Monitored int64   `json:"monitored"`
	Errors    int64   `json:"errors"`
	AvgWAFms  float64 `json:"avg_waf_ms"`
}

// SeriesPoint is one bucket of a traffic chart.
type SeriesPoint struct {
	Time      time.Time `json:"t"`
	Requests  int64     `json:"requests"`
	Blocked   int64     `json:"blocked"`
	Monitored int64     `json:"monitored"`
}

// StatsTotals sums stats since a time, optionally for one site.
func (d *DB) StatsTotals(ctx context.Context, site string, since time.Time) (Totals, error) {
	q := `SELECT COALESCE(SUM(requests),0), COALESCE(SUM(blocked),0), COALESCE(SUM(monitored),0),
		COALESCE(SUM(errors),0), COALESCE(SUM(waf_us),0), COALESCE(SUM(inspected),0) FROM stats WHERE minute >= ?`
	args := []any{since.Unix() / 60}
	if site != "" {
		q += ` AND site = ?`
		args = append(args, site)
	}
	var t Totals
	var wafUS, inspected int64
	err := d.sql.QueryRowContext(ctx, q, args...).Scan(&t.Requests, &t.Blocked, &t.Monitored, &t.Errors, &wafUS, &inspected)
	if inspected > 0 {
		t.AvgWAFms = float64(wafUS) / float64(inspected) / 1000
	}
	return t, err
}

// StatsBySite sums stats since a time per site.
func (d *DB) StatsBySite(ctx context.Context, since time.Time) (map[string]Totals, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT site, SUM(requests), SUM(blocked), SUM(monitored), SUM(errors)
		FROM stats WHERE minute >= ? GROUP BY site`, since.Unix()/60)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Totals{}
	for rows.Next() {
		var site string
		var t Totals
		if err := rows.Scan(&site, &t.Requests, &t.Blocked, &t.Monitored, &t.Errors); err != nil {
			return nil, err
		}
		out[site] = t
	}
	return out, rows.Err()
}

// StatsSeries returns traffic in buckets of bucket length since a time.
// Empty buckets are included so charts have no gaps.
func (d *DB) StatsSeries(ctx context.Context, site string, since time.Time, bucket time.Duration) ([]SeriesPoint, error) {
	bucketMin := int64(bucket / time.Minute)
	if bucketMin < 1 {
		bucketMin = 1
	}
	start := since.Unix() / 60 / bucketMin * bucketMin
	q := `SELECT (minute / ` + strconv.FormatInt(bucketMin, 10) + `) * ` + strconv.FormatInt(bucketMin, 10) + ` AS b,
		SUM(requests), SUM(blocked), SUM(monitored) FROM stats WHERE minute >= ?`
	args := []any{start}
	if site != "" {
		q += ` AND site = ?`
		args = append(args, site)
	}
	rows, err := d.sql.QueryContext(ctx, q+` GROUP BY b ORDER BY b`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[int64]SeriesPoint{}
	for rows.Next() {
		var b int64
		var p SeriesPoint
		if err := rows.Scan(&b, &p.Requests, &p.Blocked, &p.Monitored); err != nil {
			return nil, err
		}
		got[b] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	end := time.Now().Unix() / 60
	var out []SeriesPoint
	for b := start; b <= end; b += bucketMin {
		p := got[b]
		p.Time = time.Unix(b*60, 0).UTC()
		out = append(out, p)
	}
	return out, nil
}
