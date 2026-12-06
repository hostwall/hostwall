package tlsmgr

import (
	"crypto/tls"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/testcert"
)

func TestParsePair(t *testing.T) {
	cert, key := testcert.Valid("shop.example.com", "*.shop.example.com")
	c, err := ParsePair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"shop.example.com": true, "a.shop.example.com": true, "a.b.shop.example.com": false, "example.com": false} {
		if Covers(c, host) != want {
			t.Errorf("Covers(%s) != %v", host, want)
		}
	}
	_, other := testcert.Valid("shop.example.com")
	if _, err := ParsePair([]byte(cert), []byte(other)); err == nil || !strings.Contains(err.Error(), "doesn't belong") {
		t.Errorf("mismatched key: %v", err)
	}
	if _, err := ParsePair([]byte("not a cert"), []byte(key)); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Errorf("not PEM: %v", err)
	}
	if _, err := ParsePair([]byte(cert), []byte("nope")); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Errorf("key not PEM: %v", err)
	}
}

func TestCustomCertificateServedFirst(t *testing.T) {
	m := New(t.TempDir(), config.Default().TLS, slog.New(slog.NewTextHandler(io.Discard, nil)))
	cert, key := testcert.Valid("own.example.com")
	c, err := ParsePair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	m.SetCustom(map[string]*tls.Certificate{"Own.Example.com": c})
	got, err := m.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "own.example.com"})
	if err != nil || got != c {
		t.Fatalf("got %v, %v", got, err)
	}
	st := m.Status("own.example.com")
	if !st.Custom || st.State != "valid" || st.Issuer != "own.example.com" || st.Expires.IsZero() {
		t.Fatalf("status %+v", st)
	}

	old, oldKey := testcert.New([]string{"old.example.com"}, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	oc, err := ParsePair([]byte(old), []byte(oldKey))
	if err != nil {
		t.Fatal(err)
	}
	m.SetCustom(map[string]*tls.Certificate{"old.example.com": oc})
	if st := m.Status("old.example.com"); st.State != "error" || !strings.Contains(st.Error, "expired") {
		t.Fatalf("expired status %+v", st)
	}
	if all := m.All(); len(all) != 1 || all[0].Domain != "old.example.com" || all[0].State != "error" {
		t.Fatalf("All() = %+v", all)
	}
	if m.customFor("own.example.com") != nil {
		t.Fatal("SetCustom should replace the previous certificates")
	}
}
