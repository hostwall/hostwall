package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"strings"
)

// Alert events.
const (
	AlertAttacks     = "attacks"     // many blocked requests on a site in a short time
	AlertSiteDown    = "site_down"   // an app address went down or came back
	AlertCertificate = "certificate" // a certificate couldn't be obtained or is about to expire
	AlertSignIn      = "sign_in"     // someone signed in to the dashboard
	AlertFlood       = "flood"       // flood protection turned on for a site
)

// AlertEvents lists every alert event, in display order.
var AlertEvents = []string{AlertAttacks, AlertSiteDown, AlertCertificate, AlertSignIn, AlertFlood}

// Alert channel types.
var AlertChannelTypes = []string{"slack", "discord", "telegram", "ntfy", "email", "webhook"}

// Alerts says where alerts go and which ones are sent.
type Alerts struct {
	Channels []AlertChannel `yaml:"channels,omitempty" json:"channels"`
	// Events to send; empty means all of them.
	Events []string `yaml:"events,omitempty" json:"events"`
	// AttackThreshold is how many blocked requests on one site within 5
	// minutes send an "attacks" alert (default 50).
	AttackThreshold int `yaml:"attack_threshold,omitempty" json:"attack_threshold"`
}

// AlertChannel is one place alerts are sent to.
type AlertChannel struct {
	Type string `yaml:"type" json:"type"`
	Name string `yaml:"name,omitempty" json:"name"`
	// URL: the incoming webhook (slack, discord, webhook) or topic URL (ntfy).
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// Telegram.
	BotToken string `yaml:"bot_token,omitempty" json:"bot_token,omitempty"`
	ChatID   string `yaml:"chat_id,omitempty" json:"chat_id,omitempty"`
	// Email.
	SMTPHost     string   `yaml:"smtp_host,omitempty" json:"smtp_host,omitempty"` // host:port; 465 uses TLS, others STARTTLS
	SMTPUsername string   `yaml:"smtp_username,omitempty" json:"smtp_username,omitempty"`
	SMTPPassword string   `yaml:"smtp_password,omitempty" json:"smtp_password,omitempty"`
	From         string   `yaml:"from,omitempty" json:"from,omitempty"`
	To           []string `yaml:"to,omitempty" json:"to,omitempty"`
}

// Wants reports whether alerts of this event are sent.
func (a Alerts) Wants(event string) bool {
	return len(a.Channels) > 0 && (len(a.Events) == 0 || slices.Contains(a.Events, event))
}

// Threshold returns the attack threshold with its default.
func (a Alerts) Threshold() int {
	if a.AttackThreshold <= 0 {
		return 50
	}
	return a.AttackThreshold
}

// Validate checks the alert settings.
func (a Alerts) Validate() error {
	var errs []error
	for _, e := range a.Events {
		if !slices.Contains(AlertEvents, e) {
			errs = append(errs, fmt.Errorf("alerts.events: unknown event %q (use %s)", e, strings.Join(AlertEvents, ", ")))
		}
	}
	if a.AttackThreshold < 0 {
		errs = append(errs, errors.New("alerts.attack_threshold must be positive"))
	}
	for i, c := range a.Channels {
		if err := c.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("alerts.channels[%d]: %w", i, err))
		}
	}
	return errors.Join(errs...)
}

// Validate checks one channel.
func (c AlertChannel) Validate() error {
	httpURL := func() error {
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("%s needs a url starting with https://", c.Type)
		}
		return nil
	}
	switch c.Type {
	case "slack", "discord", "webhook", "ntfy":
		return httpURL()
	case "telegram":
		if c.BotToken == "" || c.ChatID == "" {
			return errors.New("telegram needs bot_token and chat_id")
		}
	case "email":
		if _, _, err := net.SplitHostPort(c.SMTPHost); err != nil {
			return errors.New("email needs smtp_host as host:port, such as smtp.example.com:587")
		}
		if _, err := mail.ParseAddress(c.From); err != nil {
			return errors.New("email needs a from address")
		}
		if len(c.To) == 0 {
			return errors.New("email needs at least one to address")
		}
		for _, t := range c.To {
			if _, err := mail.ParseAddress(t); err != nil {
				return fmt.Errorf("email: %q isn't an email address", t)
			}
		}
	default:
		return fmt.Errorf("unknown type %q (use %s)", c.Type, strings.Join(AlertChannelTypes, ", "))
	}
	return nil
}

// Target describes where a channel sends, without secrets, for display.
func (c AlertChannel) Target() string {
	switch c.Type {
	case "telegram":
		return "chat " + c.ChatID
	case "email":
		return strings.Join(c.To, ", ")
	}
	if u, err := url.Parse(c.URL); err == nil {
		if c.Type == "ntfy" {
			return u.Host + u.Path
		}
		return u.Host
	}
	return ""
}

// SecretMask stands in for a saved secret in the dashboard: sending it back
// keeps the secret.
const SecretMask = "••••••"

// Masked returns a copy with webhook URLs, bot tokens and passwords
// replaced by SecretMask.
func (a Alerts) Masked() Alerts {
	out := a
	out.Channels = make([]AlertChannel, len(a.Channels))
	for i, c := range a.Channels {
		if c.Type != "ntfy" && c.URL != "" { // an ntfy topic URL is shown; the others are secret
			c.URL = SecretMask
		}
		if c.BotToken != "" {
			c.BotToken = SecretMask
		}
		if c.SMTPPassword != "" {
			c.SMTPPassword = SecretMask
		}
		out.Channels[i] = c
	}
	return out
}

// KeepSecrets puts back the secrets of old wherever a channel still has
// SecretMask, matching channels by position and type.
func (a *Alerts) KeepSecrets(old Alerts) {
	for i := range a.Channels {
		c := &a.Channels[i]
		var o AlertChannel
		if i < len(old.Channels) && old.Channels[i].Type == c.Type {
			o = old.Channels[i]
		}
		if c.URL == SecretMask {
			c.URL = o.URL
		}
		if c.BotToken == SecretMask {
			c.BotToken = o.BotToken
		}
		if c.SMTPPassword == SecretMask {
			c.SMTPPassword = o.SMTPPassword
		}
	}
}
