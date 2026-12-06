package proxy

import (
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// Slow uploads ("slow POST", a slowloris variant) send a request body a few
// bytes at a time to hold connections open. A fixed server ReadTimeout
// would also cut off real uploads on slow links, so instead each body must
// keep up a minimum speed after a short grace period.
var (
	bodyGrace         = 30 * time.Second // variables so tests can shorten them
	bodyMinRate int64 = 1024             // bytes per second
)

// minRateBody enforces the minimum upload speed through the connection's
// read deadline: before each read, the deadline is moved to
// start + grace + bytesSoFar/minRate. The deadline is cleared once the body
// has fully arrived, so a slow response (or a long stream) isn't cut off.
type minRateBody struct {
	io.ReadCloser
	rc    *http.ResponseController
	start time.Time
	n     int64
	done  atomic.Bool // Close may run on another goroutine
}

// limitBodyRate wraps r.Body when the request has one.
func limitBodyRate(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return
	}
	b := &minRateBody{ReadCloser: r.Body, rc: http.NewResponseController(w), start: time.Now()}
	if !b.setDeadline() {
		return // the connection doesn't support deadlines
	}
	r.Body = b
}

func (b *minRateBody) setDeadline() bool {
	d := b.start.Add(bodyGrace + time.Duration(b.n/bodyMinRate)*time.Second)
	return b.rc.SetReadDeadline(d) == nil
}

func (b *minRateBody) Read(p []byte) (int, error) {
	if b.done.Load() {
		return b.ReadCloser.Read(p)
	}
	b.setDeadline()
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	if err == io.EOF {
		b.finish()
	}
	return n, err
}

func (b *minRateBody) Close() error {
	// Closed before the end (the app answered early, or the upload timed
	// out): the deadline stays, so the server can't be held while it
	// drains the rest of a slow body.
	b.done.Store(true)
	return b.ReadCloser.Close()
}

// finish clears the deadline once the whole body has arrived: the server
// sets its own again before reading the next request on the connection.
func (b *minRateBody) finish() {
	if b.done.CompareAndSwap(false, true) {
		_ = b.rc.SetReadDeadline(time.Time{})
	}
}
