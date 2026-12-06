package recorder

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/storage"
)

func newTest(t *testing.T) (*Recorder, *storage.DB) {
	t.Helper()
	db, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db, slog.New(slog.NewTextHandler(io.Discard, nil))), db
}

func event(i int) storage.Event {
	return storage.Event{Time: time.Now(), RequestID: "r" + strconv.Itoa(i), Site: "app.test",
		Action: storage.ActionBlocked, Status: 403, ClientIP: "198.51.100.1", Method: "GET", URI: "/?" + strconv.Itoa(i)}
}

// Everything queued before shutdown is written, even if the one-second
// flush hasn't run yet.
func TestStopFlushesEverything(t *testing.T) {
	rec, db := newTest(t)
	rec.SetRequestLog(true)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rec.Run(ctx); close(done) }()

	const n = 150 // below the batch size, so only the final flush writes them
	for i := 0; i < n; i++ {
		rec.Event(event(i))
		rec.LogRequest(storage.RequestLog{Time: time.Now(), RequestID: "r" + strconv.Itoa(i), Site: "app.test",
			ClientIP: "198.51.100.1", Method: "GET", Host: "app.test", URI: "/", Status: 200})
		rec.Request(Outcome{Site: "app.test", Blocked: true})
	}
	stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	bg := context.Background()
	evs, err := db.Events(bg, storage.EventFilter{Limit: 500})
	if err != nil || len(evs) != n {
		t.Fatalf("events written: %d (err %v), want %d", len(evs), err, n)
	}
	reqs, err := db.Requests(bg, storage.RequestFilter{Limit: 500})
	if err != nil || len(reqs) != n {
		t.Fatalf("request log entries written: %d (err %v), want %d", len(reqs), err, n)
	}
	tot, err := db.StatsTotals(bg, "app.test", time.Now().Add(-time.Hour))
	if err != nil || tot.Requests != n || tot.Blocked != n {
		t.Fatalf("stats %+v (err %v), want %d requests and blocked", tot, err, n)
	}
}

// A full queue drops events instead of blocking the request path.
func TestFullQueueNeverBlocks(t *testing.T) {
	rec, _ := newTest(t) // Run not started: nothing drains the queue
	done := make(chan struct{})
	go func() {
		for i := 0; i < cap(rec.events)+100; i++ {
			rec.Event(event(i))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Event blocked on a full queue")
	}
	if got := rec.dropped.Load(); got != 100 {
		t.Fatalf("dropped %d, want 100", got)
	}
}

func TestRequestLogOff(t *testing.T) {
	rec, _ := newTest(t)
	rec.LogRequest(storage.RequestLog{RequestID: "x"})
	if len(rec.requests) != 0 {
		t.Fatal("request logged while the request log is off")
	}
}
