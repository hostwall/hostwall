// Package alerts sends short messages about attacks, outages, certificates
// and sign-ins to Slack, Discord, Telegram, ntfy, email or a webhook.
package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// Alert is one message.
type Alert struct {
	Event    string    `json:"event"`    // config.Alert*
	Severity string    `json:"severity"` // info, warning or critical
	Site     string    `json:"site,omitempty"`
	Title    string    `json:"title"`
	Text     string    `json:"text"`
	Time     time.Time `json:"time"`
	// Key groups repeats of the same alert for the cooldown; "" means the
	// event and site.
	Key string `json:"-"`
}

const (
	cooldown     = 30 * time.Minute
	attackWindow = 5 * time.Minute
	sendTimeout  = 15 * time.Second
	queueSize    = 100
)

// Status is the last delivery result of a channel, for the dashboard.
type Status struct {
	Type   string    `json:"type"`
	Name   string    `json:"name,omitempty"`
	Target string    `json:"target"`
	SentAt time.Time `json:"sent_at,omitzero"`
	Error  string    `json:"error,omitempty"`
}

// Manager queues alerts and sends them in the background, so the request
// path never waits for Slack or a mail server.
type Manager struct {
	log    *slog.Logger
	client *http.Client
	queue  chan Alert

	mu      sync.Mutex
	cfg     config.Alerts
	last    map[string]time.Time // cooldown key -> last sent
	attacks map[string][]time.Time
	status  []Status
}

// New returns a Manager. Call Run to start sending.
func New(log *slog.Logger) *Manager {
	return &Manager{log: log, client: &http.Client{Timeout: sendTimeout}, queue: make(chan Alert, queueSize),
		last: map[string]time.Time{}, attacks: map[string][]time.Time{}}
}

// Configure sets the channels and events; called on every reload.
func (m *Manager) Configure(c config.Alerts) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = c
	old := m.status
	m.status = make([]Status, len(c.Channels))
	for i, ch := range c.Channels {
		m.status[i] = Status{Type: ch.Type, Name: ch.Name, Target: ch.Target()}
		for _, o := range old { // keep results across reloads
			if o.Type == ch.Type && o.Target == m.status[i].Target {
				m.status[i].SentAt, m.status[i].Error = o.SentAt, o.Error
			}
		}
	}
}

// Statuses returns each channel's last delivery result.
func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Status(nil), m.status...)
}

// Run sends queued alerts until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-m.queue:
			m.mu.Lock()
			chans := append([]config.AlertChannel(nil), m.cfg.Channels...)
			m.mu.Unlock()
			for i, ch := range chans {
				err := m.send(ctx, ch, a)
				m.record(i, ch, err)
			}
		}
	}
}

func (m *Manager) record(i int, ch config.AlertChannel, err error) {
	m.mu.Lock()
	if i < len(m.status) && m.status[i].Type == ch.Type {
		m.status[i].SentAt = time.Now()
		m.status[i].Error = ""
		if err != nil {
			m.status[i].Error = err.Error()
		}
	}
	m.mu.Unlock()
	if err != nil {
		m.log.Warn("alert not sent", "channel", ch.Type, "target", ch.Target(), "err", err)
	}
}

// Notify queues an alert if its event is wanted and the same alert wasn't
// sent within the cooldown. It never blocks.
func (m *Manager) Notify(a Alert) {
	if m == nil {
		return
	}
	if a.Time.IsZero() {
		a.Time = time.Now()
	}
	key := a.Key
	if key == "" {
		key = a.Event + "|" + a.Site
	}
	m.mu.Lock()
	if !m.cfg.Wants(a.Event) || a.Time.Sub(m.last[key]) < cooldown {
		m.mu.Unlock()
		return
	}
	m.last[key] = a.Time
	m.mu.Unlock()
	select {
	case m.queue <- a:
	default:
		m.log.Warn("alert dropped: too many queued", "event", a.Event)
	}
}

// Blocked counts a blocked request on site and sends an "attacks" alert
// when the site goes over the threshold within 5 minutes.
func (m *Manager) Blocked(site, category string) {
	if m == nil {
		return
	}
	now := time.Now()
	m.mu.Lock()
	if !m.cfg.Wants(config.AlertAttacks) {
		m.mu.Unlock()
		return
	}
	limit := m.cfg.Threshold()
	times := m.attacks[site]
	cut := 0
	for cut < len(times) && now.Sub(times[cut]) > attackWindow {
		cut++
	}
	times = append(times[cut:], now)
	if len(times) > limit { // only the newest matter
		times = times[len(times)-limit:]
	}
	m.attacks[site] = times
	over := len(times) >= limit
	m.mu.Unlock()
	if over {
		m.Notify(Alert{Event: config.AlertAttacks, Severity: "warning", Site: site,
			Title: fmt.Sprintf("Attack spike on %s", site),
			Text:  fmt.Sprintf("HostWall blocked %d or more requests to %s in the last 5 minutes (latest: %s). Check the Attacks page.", limit, site, category)})
	}
}

// Test sends a test message to every channel now and returns the errors.
func (m *Manager) Test(ctx context.Context, chans []config.AlertChannel) error {
	a := Alert{Event: "test", Severity: "info", Title: "Test alert from HostWall",
		Text: "If you can read this, HostWall alerts reach this channel.", Time: time.Now()}
	var errs []error
	for _, ch := range chans {
		if err := m.send(ctx, ch, a); err != nil {
			errs = append(errs, fmt.Errorf("%s (%s): %w", ch.Type, ch.Target(), err))
		}
	}
	return errors.Join(errs...)
}

// message is the alert as plain text.
func (a Alert) message() string {
	var b strings.Builder
	b.WriteString(a.Title)
	b.WriteString("\n")
	b.WriteString(a.Text)
	return b.String()
}
