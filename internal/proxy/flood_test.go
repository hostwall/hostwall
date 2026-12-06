package proxy

import (
	"net/http"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

func TestFloodCounter(t *testing.T) {
	f := &flood{}
	now := time.Unix(50000, 0)
	for i := 0; i < 5; i++ {
		if f.hit(now, 5) {
			t.Fatal("started under the threshold")
		}
	}
	if !f.hit(now, 5) {
		t.Fatal("did not start over the threshold")
	}
	if f.hit(now, 5) {
		t.Error("started twice")
	}
	if !f.active(now.Add(FloodHold-time.Second)) || f.active(now.Add(FloodHold)) {
		t.Error("hold time")
	}
	// A new second starts a new count.
	if f.hit(now.Add(time.Second), 5) {
		t.Error("count not reset")
	}
}

func TestFloodChecksVisitors(t *testing.T) {
	started := make(chan string, 2)
	f := setupWith(t, func(o *TableOptions) {
		o.Challenger = testChallenger(config.ChallengePoW)
		o.OnFlood = func(site string, n int) { started <- site }
	}, config.Site{Domain: "flood.test", Mode: config.ModeBlock, FloodThreshold: 10})
	t.Cleanup(func() { EndFlood("flood.test") })
	checked := 0
	for i := 0; i < 15; i++ {
		w := f.do("GET", "http://flood.test/", "", nil)
		if w.Header().Get("X-Hostwall-Challenge") == "1" {
			checked++
			continue
		}
		<-f.seen
		<-f.body
	}
	if checked == 0 {
		t.Skip("the second rolled over during the test")
	}
	select {
	case s := <-started:
		if s != "flood.test" {
			t.Errorf("flood reported for %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("flood not reported")
	}
	if _, ok := Floods(time.Now())["flood.test"]; !ok {
		t.Error("not listed in Floods")
	}
	EndFlood("flood.test")
	if w := f.do("GET", "http://flood.test/", "", nil); w.Code != http.StatusOK {
		t.Errorf("after EndFlood = %d", w.Code)
	}
}

func TestUnderAttackChecksEveryone(t *testing.T) {
	f := setupWith(t, func(o *TableOptions) {
		o.Challenger = testChallenger(config.ChallengePoW)
		o.UnderAttackUntil = time.Now().Add(time.Hour)
	}, config.Site{Domain: "ua.test", Mode: config.ModeMonitor}, config.Site{Domain: "off.ua.test", Mode: config.ModeOff})
	if w := f.do("GET", "http://ua.test/", "", nil); w.Header().Get("X-Hostwall-Challenge") != "1" {
		t.Errorf("under attack, no check: %d", w.Code)
	}
	if w := f.do("GET", "http://off.ua.test/", "", nil); w.Code != http.StatusOK {
		t.Errorf("off site checked: %d", w.Code)
	}
	past := setupWith(t, func(o *TableOptions) {
		o.Challenger = testChallenger(config.ChallengePoW)
		o.UnderAttackUntil = time.Now().Add(-time.Minute)
	}, config.Site{Domain: "ua2.test", Mode: config.ModeBlock})
	if w := past.do("GET", "http://ua2.test/", "", nil); w.Code != http.StatusOK {
		t.Errorf("expired under attack still checks: %d", w.Code)
	}
}
