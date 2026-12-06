package proxy

import (
	"net/http"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// avoidMinuteEdge waits for a new minute if the current one is about to
// end, so per-minute counters don't reset halfway through a test.
func avoidMinuteEdge() {
	if s := time.Now().Second(); s >= 57 {
		time.Sleep(time.Duration(61-s) * time.Second)
	}
}

func TestAppLoginLimits(t *testing.T) {
	wp := config.Site{Domain: "wp-login.test", Mode: config.ModeBlock, App: "wordpress"}
	own := config.Site{Domain: "wp-own.test", Mode: config.ModeBlock, App: "wordpress",
		RateLimits: []config.RateLimitRule{{Path: "/wp-login.php", Requests: 3, Per: "minute", Methods: []string{"POST"}}}}
	f := setupWith(t, nil, wp, own)
	post := func(host, ip string) int {
		w := f.do("POST", "http://"+host+"/wp-login.php", "log=ana&pwd=wrong-horse", func(r *http.Request) {
			r.RemoteAddr = ip + ":5555"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		})
		if w.Code == 200 {
			<-f.seen
			<-f.body
		}
		return w.Code
	}
	avoidMinuteEdge()
	// The app's built-in limit: 10 a minute.
	for i := 1; i <= 10; i++ {
		if c := post(wp.Domain, "198.51.100.71"); c != 200 {
			t.Fatalf("login %d: %d", i, c)
		}
	}
	if c := post(wp.Domain, "198.51.100.71"); c != http.StatusTooManyRequests {
		t.Fatalf("11th login: %d", c)
	}
	// Other addresses and GETs aren't affected.
	if c := post(wp.Domain, "198.51.100.72"); c != 200 {
		t.Fatalf("other address: %d", c)
	}
	if w := f.do("GET", "http://wp-login.test/wp-login.php", "", func(r *http.Request) { r.RemoteAddr = "198.51.100.71:5555" }); w.Code != 200 {
		t.Fatalf("login page: %d", w.Code)
	} else {
		<-f.seen
		<-f.body
	}
	// The site's own limit for the path wins.
	for i := 1; i <= 3; i++ {
		if c := post(own.Domain, "198.51.100.73"); c != 200 {
			t.Fatalf("own limit, login %d: %d", i, c)
		}
	}
	if c := post(own.Domain, "198.51.100.73"); c != http.StatusTooManyRequests {
		t.Fatalf("own limit, 4th login: %d", c)
	}
}

func TestAppHardeningThroughProxy(t *testing.T) {
	f := setupWith(t, nil,
		config.Site{Domain: "wp-hard.test", Mode: config.ModeBlock, App: "wordpress"},
		config.Site{Domain: "plain-hard.test", Mode: config.ModeBlock})
	if w := f.do("GET", "http://wp-hard.test/wp-content/uploads/2026/11/x.php", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("PHP in uploads: %d", w.Code)
	}
	// Without the app, the same request reaches the app.
	if w := f.do("GET", "http://plain-hard.test/wp-content/uploads/2026/11/x.php", "", nil); w.Code != 200 {
		t.Fatalf("site without app: %d", w.Code)
	}
	<-f.seen
	events := drain(t, f)
	if len(events) != 1 || events[0].Category != "Sensitive file access" || events[0].Site != "wp-hard.test" {
		t.Fatalf("events %+v", events)
	}
}
