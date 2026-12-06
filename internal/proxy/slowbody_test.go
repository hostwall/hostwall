package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func shortBodyLimits(t *testing.T, grace time.Duration, rate int64) {
	t.Helper()
	g, r := bodyGrace, bodyMinRate
	bodyGrace, bodyMinRate = grace, rate
	t.Cleanup(func() { bodyGrace, bodyMinRate = g, r })
}

// bodyServer reads the whole body, waits, then answers with its size.
func bodyServer(t *testing.T, wait time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limitBodyRate(w, r)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read: "+err.Error(), http.StatusRequestTimeout)
			return
		}
		time.Sleep(wait)
		fmt.Fprintf(w, "got %d", len(b))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSlowBodyIsCutOff(t *testing.T) {
	shortBodyLimits(t, 300*time.Millisecond, 1<<20)
	srv := bodyServer(t, 0)

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Promise 1000 bytes, send 1, then stall.
	fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\na")
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(conn) // returns when the server gives up on us
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("slow body held the connection for %v", el)
	}
}

func TestNormalUploadWithSlowResponse(t *testing.T) {
	shortBodyLimits(t, 200*time.Millisecond, 1024)
	// The response comes long after the grace period: the deadline must have
	// been cleared once the body was read.
	srv := bodyServer(t, 700*time.Millisecond)
	resp, err := http.Post(srv.URL, "text/plain", strings.NewReader(strings.Repeat("x", 5000)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "got 5000" {
		t.Fatalf("got %d %q", resp.StatusCode, b)
	}
}

func TestKeepAliveAfterBody(t *testing.T) {
	shortBodyLimits(t, 200*time.Millisecond, 1024)
	srv := bodyServer(t, 0)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
		time.Sleep(400 * time.Millisecond) // idle longer than the grace period
	}
}
