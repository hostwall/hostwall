package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeRelease struct {
	srv   *httptest.Server
	files map[string][]byte
}

func newFake(t *testing.T, priv ed25519.PrivateKey, bin []byte, tamper func(map[string][]byte)) (*fakeRelease, *Client) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "README.md", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	tw.Write([]byte("hi"))
	tw.WriteHeader(&tar.Header{Name: "hostwall", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	tw.Write(bin)
	tw.Close()
	gz.Close()
	name := "hostwall_0.2.0_linux_amd64.tar.gz"
	sum := sha256.Sum256(buf.Bytes())
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n" + strings.Repeat("0", 64) + "  other.zip\n")
	f := &fakeRelease{files: map[string][]byte{
		name:                buf.Bytes(),
		"checksums.txt":     sums,
		"checksums.txt.sig": []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sums)) + "\n"),
	}}
	if tamper != nil {
		tamper(f.files)
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/hostwall/hostwall/releases/latest" || r.URL.Path == "/repos/hostwall/hostwall/releases/tags/v0.2.0" {
			var assets []map[string]string
			for n := range f.files {
				assets = append(assets, map[string]string{"name": n, "browser_download_url": f.srv.URL + "/dl/" + n})
			}
			json.NewEncoder(w).Encode(map[string]any{"tag_name": "v0.2.0", "html_url": "https://example/r", "assets": assets})
			return
		}
		if b, ok := f.files[strings.TrimPrefix(r.URL.Path, "/dl/")]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f, &Client{HTTP: f.srv.Client(), API: f.srv.URL, Repo: "hostwall/hostwall", PublicKey: priv.Public().(ed25519.PublicKey), OS: "linux", Arch: "amd64"}
}

func TestDownloadVerifies(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("#!/bin/sh\necho hostwall v0.2.0\n")
	ctx := context.Background()

	_, c := newFake(t, priv, bin, nil)
	rel, err := c.Latest(ctx, "")
	if err != nil || rel.Tag != "v0.2.0" {
		t.Fatalf("latest: %v %v", rel, err)
	}
	got, err := c.Download(ctx, rel)
	if err != nil || !bytes.Equal(got, bin) {
		t.Fatalf("download: %v", err)
	}
	if _, err := c.Latest(ctx, "0.2.0"); err != nil {
		t.Fatalf("by tag: %v", err)
	}

	cases := map[string]func(map[string][]byte){
		"tampered archive": func(f map[string][]byte) { f["hostwall_0.2.0_linux_amd64.tar.gz"][40] ^= 0xff },
		"tampered checksums": func(f map[string][]byte) {
			f["checksums.txt"] = append([]byte(nil), bytes.Replace(f["checksums.txt"], []byte("0000"), []byte("1111"), 1)...)
		},
		"missing signature": func(f map[string][]byte) { delete(f, "checksums.txt.sig") },
		"garbage signature": func(f map[string][]byte) { f["checksums.txt.sig"] = []byte("nope") },
	}
	for name, tamper := range cases {
		_, c := newFake(t, priv, bin, tamper)
		rel, err := c.Latest(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Download(ctx, rel); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Signed with a different key.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_, c2 := newFake(t, other, bin, nil)
	c2.PublicKey = priv.Public().(ed25519.PublicKey)
	rel, _ = c2.Latest(ctx, "")
	if _, err := c2.Download(ctx, rel); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("wrong key accepted: %v", err)
	}
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.0", "v0.1.0", 0},
		{"v0.2.0", "v0.1.9", 1},
		{"0.1.10", "v0.1.9", 1},
		{"v1.0.0", "v0.9.9", 1},
		{"v0.1.0-rc1", "v0.1.0", -1},
		{"v0.1.0", "v0.1.0-rc2", 1},
		{"v0.1.0-rc2", "v0.1.0-rc1", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	if _, err := ParsePublicKey(""); err == nil {
		t.Fatal("empty key accepted")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey(fmt.Sprint("abc")); err == nil {
		t.Fatal("bad key accepted")
	}
}
