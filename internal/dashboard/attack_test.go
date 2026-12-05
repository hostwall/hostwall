package dashboard

import (
	"testing"
	"time"
)

func TestUnderAttackAPI(t *testing.T) {
	c, _, be := signedIn(t)
	if st, body := c.call("GET", "/api/under-attack", nil); st != 200 || body["on"] != false {
		t.Fatalf("off at first: %d %v", st, body)
	}
	if st, _ := c.call("PUT", "/api/under-attack", map[string]any{"minutes": -1}); st != 400 {
		t.Error("negative minutes accepted")
	}
	before := be.reloads
	if st, body := c.call("PUT", "/api/under-attack", map[string]any{"minutes": 60}); st != 200 {
		t.Fatalf("on: %d %v", st, body)
	}
	if be.reloads == before {
		t.Error("no reload after turning it on")
	}
	st, body := c.call("GET", "/api/under-attack", nil)
	until, _ := time.Parse(time.RFC3339, body["until"].(string))
	if st != 200 || body["on"] != true || body["forever"] != false || time.Until(until) < 59*time.Minute {
		t.Fatalf("after on: %v", body)
	}
	c.call("PUT", "/api/under-attack", map[string]any{"minutes": 0})
	if _, body := c.call("GET", "/api/under-attack", nil); body["forever"] != true || body["until"] != nil {
		t.Fatalf("forever: %v", body)
	}
	if _, body := c.call("GET", "/api/system", nil); body["under_attack"].(map[string]any)["on"] != true {
		t.Error("system has no under_attack")
	}
	if st, _ := c.call("DELETE", "/api/under-attack", nil); st != 200 {
		t.Fatal("off")
	}
	if _, body := c.call("GET", "/api/under-attack", nil); body["on"] != false {
		t.Fatalf("still on: %v", body)
	}
	_, body = c.call("GET", "/api/audit?action=settings.under_attack", nil)
	if entries, _ := body["entries"].([]any); len(entries) != 3 {
		t.Errorf("%d audit entries, want 3", len(entries))
	}
	if st, _ := c.call("DELETE", "/api/floods/nope.test", nil); st != 404 {
		t.Error("unknown site accepted")
	}
	if st, _ := c.call("DELETE", "/api/floods/shop.test", nil); st != 200 {
		t.Error("ending a flood failed")
	}
}
