package dashboard

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hostwall/hostwall/internal/testcert"
)

func TestCheckCert(t *testing.T) {
	cert, key := testcert.Valid("shop.example.com")
	hosts := []string{"shop.example.com", "www.shop.example.com"}
	if _, err := checkCert(&certInput{Cert: cert, Key: key}, hosts, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := checkCert(&certInput{Cert: cert}, hosts, time.Now()); err == nil {
		t.Error("missing key accepted")
	}
	if _, err := checkCert(&certInput{Cert: cert, Key: key}, []string{"other.example.com"}, time.Now()); err == nil || !strings.Contains(err.Error(), "is for shop.example.com") {
		t.Errorf("wrong host: %v", err)
	}
	if _, err := checkCert(&certInput{Cert: cert, Key: key}, hosts, time.Now().Add(100*24*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
}

func TestSiteCertificateAPI(t *testing.T) {
	c, db, _ := signedIn(t)
	site := map[string]any{"domain": "own.example.com", "aliases": []string{"www.own.example.com"},
		"upstream": []string{"localhost:8080"}, "mode": "block", "tls": "custom"}
	// Own certificate without one.
	if st, body := c.call("POST", "/api/sites", site); st != 400 || !strings.Contains(body["error"].(string), "certificate") {
		t.Fatalf("no cert: %d %v", st, body)
	}
	// A certificate for another site.
	cert, key := testcert.Valid("other.example.com")
	site["certificate"] = map[string]string{"cert": cert, "key": key}
	if st, body := c.call("POST", "/api/sites", site); st != 400 || !strings.Contains(body["error"].(string), "other.example.com") {
		t.Fatalf("wrong cert: %d %v", st, body)
	}
	// A certificate with Let's Encrypt chosen.
	cert, key = testcert.Valid("own.example.com")
	site["certificate"] = map[string]string{"cert": cert, "key": key}
	site["tls"] = "auto"
	if st, _ := c.call("POST", "/api/sites", site); st != 400 {
		t.Fatalf("cert with auto: %d", st)
	}
	site["tls"] = "custom"
	if st, body := c.call("POST", "/api/sites", site); st != 200 {
		t.Fatalf("create: %d %v", st, body)
	}
	up, err := db.SiteCert(context.Background(), "own.example.com")
	if err != nil || up == nil || up.Key != key {
		t.Fatalf("stored %v %v", up, err)
	}
	// The site list describes it, without the key.
	_, body := c.call("GET", "/api/sites", nil)
	text := stringify(body)
	if strings.Contains(text, "PRIVATE KEY") || !strings.Contains(text, `"missing":["www.own.example.com"]`) || !strings.Contains(text, `"source":"upload"`) {
		t.Fatalf("list: %s", text)
	}
	// Saving again without a certificate keeps the saved one.
	delete(site, "certificate")
	if st, body := c.call("PUT", "/api/sites/own.example.com", site); st != 200 {
		t.Fatalf("keep: %d %v", st, body)
	}
	// Deleting the site deletes its certificate.
	if st, _ := c.call("DELETE", "/api/sites/own.example.com", nil); st != 200 {
		t.Fatal("delete")
	}
	if up, _ := db.SiteCert(context.Background(), "own.example.com"); up != nil {
		t.Fatal("certificate kept after the site was deleted")
	}
}
