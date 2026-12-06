package proxy

import (
	"net/http"
	"slices"
	"testing"

	"github.com/hostwall/hostwall/internal/config"
)

func TestOwnCertificateSites(t *testing.T) {
	sites := []config.Site{
		{Domain: "auto.example.com", Mode: config.ModeBlock},
		{Domain: "own.example.com", Aliases: []string{"www.own.example.com"}, TLS: config.TLSCustom, Mode: config.ModeBlock},
		{Domain: "intranet.corp", TLS: config.TLSCustom, Mode: config.ModeBlock},
	}
	f := setupWith(t, func(o *TableOptions) {
		o.CustomCertHosts = map[string]bool{"own.example.com": true, "intranet.corp": true}
	}, sites...)
	// Only the Let's Encrypt site asks for an automatic certificate.
	if got := f.h.Table().TLSDomains(); !slices.Equal(got, []string{"auto.example.com"}) {
		t.Fatalf("TLSDomains = %v", got)
	}
	// Hostnames your certificate covers move to HTTPS, even names Let's
	// Encrypt can't issue for; the alias it doesn't cover stays on HTTP.
	for host, want := range map[string]int{
		"auto.example.com":    http.StatusPermanentRedirect,
		"own.example.com":     http.StatusPermanentRedirect,
		"intranet.corp":       http.StatusPermanentRedirect,
		"www.own.example.com": http.StatusOK,
	} {
		if w := f.do("GET", "http://"+host+"/", "", nil); w.Code != want {
			t.Errorf("%s: got %d, want %d", host, w.Code, want)
		}
	}
}
