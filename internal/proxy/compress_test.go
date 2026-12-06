package proxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"

	"github.com/hostwall/hostwall/internal/config"
)

func resp(ct string, length int64, body string, mods ...func(*http.Response)) *http.Response {
	r := &http.Response{
		StatusCode:    200,
		Header:        http.Header{"Content-Type": {ct}, "Etag": {`"abc"`}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: length,
		Request:       &http.Request{Method: "GET"},
	}
	for _, m := range mods {
		m(r)
	}
	return r
}

func TestCompressResponse(t *testing.T) {
	big := strings.Repeat("<p>hello hostwall</p>", 200)
	r := resp("text/html; charset=utf-8", int64(len(big)), big)
	compressResponse(r, "gzip, deflate")
	if r.Header.Get("Content-Encoding") != "gzip" || r.ContentLength != -1 || r.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("headers %v len %d", r.Header, r.ContentLength)
	}
	if r.Header.Get("Etag") != `W/"abc"` {
		t.Fatalf("etag %q", r.Header.Get("Etag"))
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(zr)
	if string(out) != big {
		t.Fatal("body changed by compression")
	}
}

func TestCompressSkips(t *testing.T) {
	big := strings.Repeat("x", 4096)
	cases := map[string]struct {
		r  *http.Response
		ae string
	}{
		"client without gzip or br": {resp("text/html", 4096, big), "deflate"},
		"both refused q=0":          {resp("text/html", 4096, big), "gzip;q=0, br;q=0, *"},
		"small body":                {resp("text/html", 100, big[:100]), "gzip"},
		"image":                     {resp("image/png", 4096, big), "gzip"},
		"already encoded":           {resp("text/html", 4096, big, func(r *http.Response) { r.Header.Set("Content-Encoding", "br") }), "gzip"},
		"event stream":              {resp("text/event-stream", -1, big), "gzip"},
		"HEAD":                      {resp("text/html", 4096, big, func(r *http.Response) { r.Request.Method = "HEAD" }), "gzip"},
		"304":                       {resp("text/html", -1, "", func(r *http.Response) { r.StatusCode = 304 }), "gzip"},
		"partial":                   {resp("text/html", 4096, big, func(r *http.Response) { r.StatusCode = 206 }), "gzip"},
		"no-transform":              {resp("text/html", 4096, big, func(r *http.Response) { r.Header.Set("Cache-Control", "no-transform") }), "gzip"},
	}
	for name, c := range cases {
		before := c.r.Header.Get("Content-Encoding")
		compressResponse(c.r, c.ae)
		if got := c.r.Header.Get("Content-Encoding"); got != before {
			t.Errorf("%s: compressed", name)
		}
	}
	// Unknown length streams of JSON are compressed.
	r := resp("application/json", -1, big)
	compressResponse(r, "gzip")
	if r.Header.Get("Content-Encoding") != "gzip" {
		t.Error("json with unknown length not compressed")
	}
}

func TestCompressThroughProxy(t *testing.T) {
	f := setup(t, config.Site{Domain: "app.test", Mode: config.ModeBlock})
	w := f.do("GET", "http://app.test/", "", func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip") })
	// The fixture upstream sends a tiny text/plain body: below the size limit.
	if w.Header().Get("Content-Encoding") != "" || w.Body.String() != "hello from upstream" {
		t.Fatalf("small response altered: %v %q", w.Header(), w.Body.String())
	}
}

func TestCompressBrotli(t *testing.T) {
	big := strings.Repeat("<p>hello hostwall</p>", 200)
	r := resp("text/html; charset=utf-8", int64(len(big)), big)
	compressResponse(r, "gzip, deflate, br")
	if r.Header.Get("Content-Encoding") != "br" || r.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("headers %v", r.Header)
	}
	out, err := io.ReadAll(brotli.NewReader(r.Body))
	if err != nil || string(out) != big {
		t.Fatalf("brotli body: err %v, %d bytes", err, len(out))
	}
}

func TestChooseEncoding(t *testing.T) {
	for ae, want := range map[string]string{
		"gzip, deflate, br":   "br",
		"br;q=0.1, gzip;q=1":  "br",
		"gzip":                "gzip",
		"br;q=0, gzip":        "gzip",
		"*":                   "br",
		"*, br;q=0":           "gzip",
		"*;q=0":               "",
		"gzip;q=0, *":         "br",
		"identity":            "",
		"":                    "",
		"GZIP":                "gzip",
		"br;q=0, gzip;q=0, *": "",
	} {
		if got := chooseEncoding(ae); got != want {
			t.Errorf("%q: got %q, want %q", ae, got, want)
		}
	}
}
