package dashboard

import (
	"context"
	"testing"
)

func TestChallengeSettingsAPI(t *testing.T) {
	c, db, _ := signedIn(t)
	st, body := c.call("GET", "/api/settings/challenge", nil)
	if st != 200 || body["provider"] != "pow" || body["source"] != "file" || body["secret_set"] != false {
		t.Fatalf("get %d %v", st, body)
	}
	for _, bad := range []map[string]any{
		{"provider": "turnstile", "site_key": "k"}, // no secret
		{"provider": "nope"},
		{"provider": "pow", "difficulty": 30},
		{"provider": "pow", "valid_for": "1m"},
	} {
		if st, body := c.call("PUT", "/api/settings/challenge", bad); st != 400 {
			t.Errorf("%v: %d %v", bad, st, body)
		}
	}
	if st, body := c.call("PUT", "/api/settings/challenge", map[string]any{"provider": "turnstile", "site_key": "0x4AAA", "secret_key": "0xsecret", "valid_for": "30m"}); st != 200 {
		t.Fatalf("save %d %v", st, body)
	}
	// Saving again without the secret keeps it.
	if st, body := c.call("PUT", "/api/settings/challenge", map[string]any{"provider": "turnstile", "site_key": "0x4BBB", "valid_for": "2h"}); st != 200 {
		t.Fatalf("save again %d %v", st, body)
	}
	saved, err := db.ChallengeSettings(context.Background())
	if err != nil || saved == nil || saved.SecretKey != "0xsecret" || saved.SiteKey != "0x4BBB" || saved.ValidFor != "2h" {
		t.Fatalf("saved %+v %v", saved, err)
	}
	st, body = c.call("GET", "/api/settings/challenge", nil)
	if st != 200 || body["source"] != "dashboard" || body["secret_set"] != true || body["secret_key"] != nil {
		t.Fatalf("get after save %d %v", st, body)
	}
	if st, _ := c.call("DELETE", "/api/settings/challenge", nil); st != 200 {
		t.Fatal("reset")
	}
	if saved, _ := db.ChallengeSettings(context.Background()); saved != nil {
		t.Fatal("still saved after reset")
	}
}

func TestChallengeAccessRuleAPI(t *testing.T) {
	c, _, _ := signedIn(t)
	if st, body := c.call("POST", "/api/access", map[string]any{"ip": "198.51.100.0/24", "action": "challenge"}); st != 200 {
		t.Fatalf("challenge rule %d %v", st, body)
	}
	if st, _ := c.call("POST", "/api/access", map[string]any{"ip": "198.51.100.1", "action": "maybe"}); st != 400 {
		t.Fatal("unknown action accepted")
	}
	st, body := c.call("GET", "/api/audit", nil)
	entries, _ := body["entries"].([]any)
	if st != 200 || len(entries) == 0 || entries[0].(map[string]any)["details"] != "check visitors on all sites" {
		t.Fatalf("audit %v", entries)
	}
}
