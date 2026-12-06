package waf

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fillBodySlots takes every body slot until the test ends.
func fillBodySlots(t *testing.T) {
	t.Helper()
	w := bodyWait
	bodyWait = 50 * time.Millisecond
	for i := 0; i < cap(bodySlots); i++ {
		bodySlots <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < cap(bodySlots); i++ {
			<-bodySlots
		}
		bodyWait = w
	})
}

func TestBodyInspectionWhenBusy(t *testing.T) {
	e, err := New([]SiteRules{{Domain: "a.test", Paranoia: 1}}, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	fillBodySlots(t)

	// A request with a body waits, then gets ErrBusy.
	r := httptest.NewRequest("POST", "http://a.test/form", strings.NewReader("name=Ada"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, done, err := e.Inspect(r, "a.test", "203.0.113.9")
	done()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("POST while busy: err %v, want ErrBusy", err)
	}

	// A request without a body never waits for a slot.
	r = httptest.NewRequest("GET", "http://a.test/page?q=shoes", nil)
	start := time.Now()
	v, done, err := e.Inspect(r, "a.test", "203.0.113.9")
	done()
	if err != nil || v.Interrupted {
		t.Fatalf("GET while busy: %v %+v", err, v)
	}
	if el := time.Since(start); el > 40*time.Millisecond {
		t.Errorf("GET waited %v for a body slot", el)
	}
}

func TestBodySlotIsReleased(t *testing.T) {
	e, err := New([]SiteRules{{Domain: "a.test", Paranoia: 1}}, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < cap(bodySlots)+3; i++ {
		r := httptest.NewRequest("POST", "http://a.test/form", strings.NewReader("name=Ada"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, done, err := e.Inspect(r, "a.test", "203.0.113.9")
		done()
		if err != nil {
			t.Fatalf("request %d: %v (slot not released?)", i, err)
		}
	}
	if n := len(bodySlots); n != 0 {
		t.Fatalf("%d slots still taken", n)
	}
}
