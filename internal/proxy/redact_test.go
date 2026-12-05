package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
)

func TestSensitiveKey(t *testing.T) {
	for _, k := range []string{"password", "user_password", "pwd", "X-Api-Key", "api_key", "data[auth][token]", "session", "PHPSESSID", "csrf_token", "Authorization", "Cookie", "card_number"} {
		if !sensitiveKey(k) {
			t.Errorf("%q should be sensitive", k)
		}
	}
	for _, k := range []string{"id", "q", "search", "comment", "name", "email", "page", ""} {
		if sensitiveKey(k) {
			t.Errorf("%q should not be sensitive", k)
		}
	}
}

func TestRedactURI(t *testing.T) {
	got := redactURI("/login?user=ana&password=1'%20OR%20'1'='1&token=abc&q=x")
	if strings.Contains(got, "OR") || strings.Contains(got, "abc") || !strings.Contains(got, "user=ana") || !strings.Contains(got, "q=x") {
		t.Fatalf("got %q", got)
	}
	if redactURI("/a?b=c") != "/a?b=c" || redactURI("/plain") != "/plain" {
		t.Fatal("changed a URI without secrets")
	}
}

func TestBlockedPasswordFieldIsRedacted(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("POST", "http://app.test/login", "user=ana&password=1'%20UNION%20SELECT%20password%20FROM%20users--", func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("got %d", w.Code)
	}
	events := drain(t, f)
	if len(events) != 1 {
		t.Fatalf("events %d", len(events))
	}
	for _, m := range events[0].Details.Matches {
		if m.Key == "password" && m.Value != redacted {
			t.Fatalf("password value stored: %+v", m)
		}
		if strings.Contains(strings.ToLower(m.Value+m.Data), "union select") {
			t.Fatalf("secret leaked: %+v", m)
		}
	}
}
