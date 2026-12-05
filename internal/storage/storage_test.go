package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

func openTest(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSitesRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	s := config.Site{Domain: "example.com", Upstream: config.StringList{"localhost:3000"}, Mode: "block"}
	if err := db.SaveSite(ctx, s); err != nil {
		t.Fatal(err)
	}
	sites, err := db.Sites(ctx)
	if err != nil || len(sites) != 1 || sites[0].Source != config.SourceDashboard || sites[0].Mode != "block" {
		t.Fatalf("got %+v %v", sites, err)
	}
	if err := db.DeleteSite(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSite(ctx, "example.com"); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestConfigVersion(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	for i := 1; i <= 3; i++ {
		if err := db.BumpConfigVersion(ctx); err != nil {
			t.Fatal(err)
		}
		v, err := db.ConfigVersion(ctx)
		if err != nil || v != int64(i) {
			t.Fatalf("version %d, want %d (%v)", v, i, err)
		}
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	id, err := db.CreateUser(ctx, User{Email: "Admin@Example.com", PassHash: "h", TOTPSecret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(ctx, "tok", id, time.Hour); err != nil {
		t.Fatal(err)
	}
	u, err := db.SessionUser(ctx, "tok")
	if err != nil || u.Email != "admin@example.com" {
		t.Fatalf("got %+v %v", u, err)
	}
	if err := db.CreateSession(ctx, "old", id, -time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SessionUser(ctx, "old"); err != ErrNotFound {
		t.Fatal("expired session should not be valid")
	}
}

func TestEventsAndStats(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	now := time.Now()
	err := db.InsertEvents(ctx, []Event{
		{Time: now, RequestID: "r1", Site: "a.com", Action: ActionBlocked, Status: 403, ClientIP: "1.2.3.4",
			Method: "GET", URI: "/?id=1' or 1=1", Category: "SQL injection", Score: 10, RuleIDs: []int{942100},
			Details: EventDetails{Matches: []Match{{RuleID: 942100, Variable: "ARGS", Key: "id"}}}},
		{Time: now, RequestID: "r2", Site: "b.com", Action: ActionMonitored, Status: 200, ClientIP: "5.6.7.8",
			Method: "GET", URI: "/x", Category: "XSS", RuleIDs: []int{941100}},
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := db.Events(ctx, EventFilter{Action: ActionBlocked})
	if err != nil || len(list) != 1 || list[0].RuleIDs[0] != 942100 {
		t.Fatalf("got %+v %v", list, err)
	}
	list, _ = db.Events(ctx, EventFilter{Search: "or 1=1"})
	if len(list) != 1 {
		t.Fatalf("search found %d", len(list))
	}
	e, err := db.Event(ctx, list[0].ID)
	if err != nil || e.Details.Matches[0].Key != "id" {
		t.Fatalf("got %+v %v", e, err)
	}
	top, err := db.TopEvents(ctx, "category", "", now.Add(-time.Hour), 5)
	if err != nil || len(top) != 2 {
		t.Fatalf("top %+v %v", top, err)
	}

	minute := now.Unix() / 60
	if err := db.AddStats(ctx, []StatRow{{Minute: minute, Site: "a.com", Requests: 10, Blocked: 1, WAFMicros: 500, Inspected: 10}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddStats(ctx, []StatRow{{Minute: minute, Site: "a.com", Requests: 5}}); err != nil {
		t.Fatal(err)
	}
	tot, err := db.StatsTotals(ctx, "", now.Add(-time.Hour))
	if err != nil || tot.Requests != 15 || tot.Blocked != 1 || tot.AvgWAFms != 0.05 {
		t.Fatalf("totals %+v %v", tot, err)
	}
	series, err := db.StatsSeries(ctx, "", now.Add(-10*time.Minute), 5*time.Minute)
	if err != nil || len(series) < 2 {
		t.Fatalf("series %+v %v", series, err)
	}
	var sum int64
	for _, p := range series {
		sum += p.Requests
	}
	if sum != 15 {
		t.Fatalf("series sum %d", sum)
	}
}

func TestBackup(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	if err := db.SetSetting(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), FileName)
	if err := db.BackupTo(ctx, out); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if v, _ := db2.Setting(ctx, "k"); v != "v" {
		t.Fatalf("backup is missing data: %q", v)
	}
}
