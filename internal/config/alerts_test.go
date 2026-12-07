package config

import "testing"

func TestAlertsValidate(t *testing.T) {
	good := Alerts{Channels: []AlertChannel{
		{Type: "slack", URL: "https://hooks.slack.com/services/x"},
		{Type: "telegram", BotToken: "1:abc", ChatID: "42"},
		{Type: "email", SMTPHost: "smtp.example.com:587", From: "a@example.com", To: []string{"b@example.com"}},
	}, Events: []string{AlertAttacks}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Alerts{
		{Events: []string{"nope"}},
		{Channels: []AlertChannel{{Type: "slack", URL: "ftp://x"}}},
		{Channels: []AlertChannel{{Type: "telegram"}}},
		{Channels: []AlertChannel{{Type: "email", SMTPHost: "smtp.example.com", From: "a@example.com", To: []string{"b@example.com"}}}},
		{Channels: []AlertChannel{{Type: "pager"}}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v should not validate", bad)
		}
	}
}

func TestAlertsMaskKeep(t *testing.T) {
	a := Alerts{Channels: []AlertChannel{
		{Type: "slack", URL: "https://hooks.slack.com/services/secret"},
		{Type: "ntfy", URL: "https://ntfy.sh/topic"},
		{Type: "email", SMTPPassword: "pw"},
	}}
	m := a.Masked()
	if m.Channels[0].URL != SecretMask || m.Channels[1].URL != "https://ntfy.sh/topic" || m.Channels[2].SMTPPassword != SecretMask {
		t.Fatalf("masked: %+v", m)
	}
	if a.Channels[0].URL == SecretMask {
		t.Fatal("Masked changed the original")
	}
	m.KeepSecrets(a)
	if m.Channels[0].URL != a.Channels[0].URL || m.Channels[2].SMTPPassword != "pw" {
		t.Fatalf("kept: %+v", m)
	}
	// A channel moved to a different type doesn't inherit secrets.
	n := Alerts{Channels: []AlertChannel{{Type: "discord", URL: SecretMask}}}
	n.KeepSecrets(a)
	if n.Channels[0].URL != "" {
		t.Fatalf("leaked secret: %+v", n)
	}
}
