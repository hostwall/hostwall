package proxy

import (
	"net/http"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"golang.org/x/crypto/bcrypt"
)

func pwHash(t *testing.T, pw string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func TestPasswordGate(t *testing.T) {
	// Lockouts are recorded once a minute per address; forget earlier runs.
	botSeen.Delete("app.test|password|198.51.100.20")
	start := time.Now().Unix() / 60
	gate := &config.SitePassword{Paths: []string{"/admin"}, Users: []config.PasswordUser{{Name: "alice", Hash: pwHash(t, "correct horse")}}}
	f := setupWith(t, nil, config.Site{Domain: "app.test", Mode: config.ModeBlock, Password: gate})
	// Outside the gate: no password.
	if w := f.do("GET", "http://app.test/", "", nil); w.Code != 200 {
		t.Fatalf("open path: %d", w.Code)
	}
	<-f.seen
	// Inside: asked to sign in.
	w := f.do("GET", "http://app.test/admin/users", "", nil)
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("no credentials: %d %v", w.Code, w.Header())
	}
	// Right password: through, without the Authorization header.
	if w := f.do("GET", "http://app.test/admin;jsessionid=1", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("matrix param bypass: %d", w.Code)
	}
	w = f.do("GET", "http://app.test/ADMIN/x", "", func(r *http.Request) { r.SetBasicAuth("alice", "correct horse") })
	if w.Code != 200 {
		t.Fatalf("signed in: %d", w.Code)
	}
	if got := <-f.seen; got.Header.Get("Authorization") != "" {
		t.Fatal("password sent to the app")
	}
	// Wrong passwords, then a lockout even with the right one.
	for i := 0; i < passwordFails-1; i++ {
		if w := f.do("GET", "http://app.test/admin", "", func(r *http.Request) { r.SetBasicAuth("alice", "wrong") }); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d: %d", i, w.Code)
		}
	}
	if w := f.do("GET", "http://app.test/admin", "", func(r *http.Request) { r.SetBasicAuth("mallory", "x") }); w.Code != http.StatusTooManyRequests {
		t.Fatalf("lockout: %d", w.Code)
	}
	if w := f.do("GET", "http://app.test/admin", "", func(r *http.Request) { r.SetBasicAuth("alice", "correct horse") }); w.Code != http.StatusTooManyRequests {
		t.Fatalf("locked out but let in: %d", w.Code)
	}
	// One event, or two if the test crossed into a new minute.
	events := drain(t, f)
	maxEvents := 1
	if time.Now().Unix()/60 != start {
		maxEvents = 2
	}
	if len(events) < 1 || len(events) > maxEvents || events[0].Category != "Password guessing" {
		t.Fatalf("events %+v", events)
	}
}

func TestPasswordGateRemembers(t *testing.T) {
	g := newPasswordGate(&config.SitePassword{Users: []config.PasswordUser{{Name: "bob", Hash: pwHash(t, "secret-pass")}}})
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.SetBasicAuth("bob", "secret-pass")
	now := time.Now()
	if g.check(r, "192.0.2.1", now) != gateOpen {
		t.Fatal("first sign-in")
	}
	// Remembered: the hash isn't checked again (break it to prove it).
	g.users["bob"] = "nope"
	if g.check(r, "192.0.2.1", now.Add(time.Minute)) != gateOpen {
		t.Fatal("not remembered")
	}
	if g.check(r, "192.0.2.1", now.Add(passwordRemember+time.Second)) != gateAsk {
		t.Fatal("remembered too long")
	}
	if newPasswordGate(nil) != nil || newPasswordGate(&config.SitePassword{}) != nil {
		t.Fatal("gate without users")
	}
}
