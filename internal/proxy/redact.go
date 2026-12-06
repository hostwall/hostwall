package proxy

import (
	"net/url"
	"strings"

	"github.com/hostwall/hostwall/internal/storage"
)

const redacted = "[redacted]"

// Field names whose values are secrets. Matching is on the lowercased name
// with separators removed, so "user_password", "X-Api-Key" and
// "data[auth][token]" are all caught.
var sensitiveWords = []string{"password", "passwd", "pwd", "pass", "secret", "token", "apikey", "accesskey",
	"auth", "session", "sessid", "jwt", "bearer", "csrf", "xsrf", "nonce", "otp", "pin", "cvv", "cvc",
	"cardnumber", "ccnumber", "creditcard", "iban", "ssn", "privatekey", "signature", "cookie"}

func sensitiveKey(key string) bool {
	k := strings.ToLower(key)
	k = strings.NewReplacer("_", "", "-", "", ".", "", "[", "", "]", "", " ", "").Replace(k)
	if k == "" {
		return false
	}
	for _, w := range sensitiveWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// redactMatches hides matched values that come from secret fields. The
// rule, field name and location stay visible so the event still explains
// itself.
func redactMatches(ms []storage.Match) []storage.Match {
	out := make([]storage.Match, len(ms))
	var secrets []string
	for i, m := range ms {
		// Covers form/JSON fields, cookies (session, auth_token…) and headers
		// (Authorization, Cookie, X-Api-Key).
		if sensitiveKey(m.Key) {
			if len(m.Value) >= 3 {
				secrets = append(secrets, m.Value)
			}
			m.Value = redacted
			m.Data = redacted
		}
		out[i] = m
	}
	// Other rules (anomaly totals, transformed copies) can quote the same
	// secret in their own matched data.
	for i := range out {
		for _, s := range secrets {
			out[i].Data = replaceFold(out[i].Data, s, redacted)
			out[i].Value = replaceFold(out[i].Value, s, redacted)
		}
	}
	return out
}

// replaceFold replaces s in text ignoring case (CRS often lowercases the
// value before matching).
func replaceFold(text, s, with string) string {
	if text == "" || s == "" {
		return text
	}
	lt, ls := strings.ToLower(text), strings.ToLower(s)
	if len(lt) != len(text) || len(ls) != len(s) {
		return strings.ReplaceAll(text, s, with)
	}
	var b strings.Builder
	for {
		i := strings.Index(lt, ls)
		if i < 0 {
			b.WriteString(text)
			return b.String()
		}
		b.WriteString(text[:i])
		b.WriteString(with)
		text, lt = text[i+len(s):], lt[i+len(s):]
	}
}

// redactURI hides the values of secret query parameters.
func redactURI(uri string) string {
	path, query, ok := strings.Cut(uri, "?")
	if !ok || query == "" {
		return uri
	}
	parts := strings.Split(query, "&")
	changed := false
	for i, p := range parts {
		name, _, hasValue := strings.Cut(p, "=")
		if !hasValue {
			continue
		}
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			decoded = name
		}
		if sensitiveKey(decoded) {
			parts[i] = name + "=" + url.QueryEscape(redacted)
			changed = true
		}
	}
	if !changed {
		return uri
	}
	return path + "?" + strings.Join(parts, "&")
}
