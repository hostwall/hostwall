package storage

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func countRows(t *testing.T, d *DB, table string) int {
	t.Helper()
	var n int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Old events are removed in several batches, and recent ones are kept.
func TestPruneDeletesInBatches(t *testing.T) {
	d := openTest(t)
	ctx := context.Background()
	old := time.Now().AddDate(0, 0, -40)
	var evs []Event
	for i := 0; i < 2*deleteBatch+123; i++ {
		evs = append(evs, Event{Time: old, RequestID: "r" + strconv.Itoa(i), Site: "a.test", Action: ActionBlocked, ClientIP: "198.51.100.1"})
	}
	evs = append(evs, Event{Time: time.Now(), RequestID: "new", Site: "a.test", Action: ActionBlocked, ClientIP: "198.51.100.1"})
	if err := d.InsertEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}
	if err := d.Prune(ctx, 30, 3); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, d, "events"); n != 1 {
		t.Fatalf("%d events left, want only the recent one", n)
	}
}

// The row cap keeps only the newest rows.
func TestDeleteInBatchesKeepsNewest(t *testing.T) {
	d := openTest(t)
	ctx := context.Background()
	var evs []Event
	for i := 0; i < deleteBatch+500; i++ {
		evs = append(evs, Event{Time: time.Now(), RequestID: "r" + strconv.Itoa(i), Site: "a.test", Action: ActionBlocked, ClientIP: "198.51.100.1"})
	}
	if err := d.InsertEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}
	if err := d.deleteInBatches(ctx, "events", `id <= (SELECT MAX(id) FROM events) - ?`, 100); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, d, "events"); n != 100 {
		t.Fatalf("%d events left, want 100", n)
	}
	var minReq string
	if err := d.sql.QueryRow(`SELECT request_id FROM events ORDER BY id LIMIT 1`).Scan(&minReq); err != nil {
		t.Fatal(err)
	}
	if want := "r" + strconv.Itoa(deleteBatch+400); minReq != want {
		t.Fatalf("oldest kept event is %s, want %s", minReq, want)
	}
}
