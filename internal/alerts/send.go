package alerts

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// send delivers one alert to one channel.
func (m *Manager) send(ctx context.Context, ch config.AlertChannel, a Alert) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	switch ch.Type {
	case "slack":
		return m.postJSON(ctx, ch.URL, map[string]string{"text": "*" + a.Title + "*\n" + a.Text})
	case "discord":
		return m.postJSON(ctx, ch.URL, map[string]string{"content": clip("**"+a.Title+"**\n"+a.Text, 2000)})
	case "telegram":
		return m.postJSON(ctx, "https://api.telegram.org/bot"+ch.BotToken+"/sendMessage",
			map[string]string{"chat_id": ch.ChatID, "text": a.message()})
	case "webhook":
		return m.postJSON(ctx, ch.URL, a)
	case "ntfy":
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.URL, strings.NewReader(a.Text))
		if err != nil {
			return err
		}
		req.Header.Set("Title", a.Title)
		req.Header.Set("Tags", "shield")
		if a.Severity == "critical" {
			req.Header.Set("Priority", "high")
		}
		return m.do(req)
	case "email":
		return sendMail(ctx, ch, a)
	}
	return fmt.Errorf("unknown channel type %q", ch.Type)
}

func (m *Manager) postJSON(ctx context.Context, url string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return m.do(req)
}

func (m *Manager) do(req *http.Request) error {
	req.Header.Set("User-Agent", "hostwall-alerts")
	resp, err := m.client.Do(req)
	if err != nil {
		return redact(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

// redact keeps webhook URLs and bot tokens, which are secrets, out of errors.
func redact(err error) error {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) {
		if inner := ue.Unwrap(); inner != nil {
			return inner
		}
	}
	return err
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// sendMail sends the alert by SMTP: implicit TLS on port 465, STARTTLS on
// other ports when the server offers it (required when signing in).
func sendMail(ctx context.Context, ch config.AlertChannel, a Alert) error {
	host, port, err := net.SplitHostPort(ch.SMTPHost)
	if err != nil {
		return err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if port == "465" {
		conn, err = tls.DialWithDialer(&d, "tcp", ch.SMTPHost, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", ch.SMTPHost)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return err
			}
		} else if ch.SMTPUsername != "" {
			return errors.New("the mail server doesn't offer STARTTLS; refusing to send the password unencrypted")
		}
	}
	if ch.SMTPUsername != "" {
		if err := c.Auth(smtp.PlainAuth("", ch.SMTPUsername, ch.SMTPPassword, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(ch.From); err != nil {
		return err
	}
	for _, to := range ch.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	subject := strings.NewReplacer("\r", " ", "\n", " ").Replace("[HostWall] " + a.Title)
	msg := "From: " + ch.From + "\r\nTo: " + strings.Join(ch.To, ", ") + "\r\nSubject: " + subject +
		"\r\nDate: " + a.Time.Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		strings.ReplaceAll(a.Text, "\n", "\r\n") + "\r\n"
	if _, err := io.WriteString(w, msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
