// Package update downloads and verifies hostwall releases for
// `hostwall upgrade`.
//
// Trust chain: checksums.txt is signed with the project's Ed25519 release
// key (public half in key.go); every archive is listed in checksums.txt with
// its SHA-256. The download is rejected unless both checks pass.
package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Release is a published hostwall version.
type Release struct {
	Tag    string            // e.g. "v0.1.0"
	Assets map[string]string // file name -> download URL
	Notes  string
	URL    string
}

// Client talks to the release server (GitHub by default).
type Client struct {
	HTTP      *http.Client
	API       string // "https://api.github.com"
	Repo      string // "hostwall/hostwall"
	PublicKey ed25519.PublicKey
	OS, Arch  string
}

// NewClient returns a client for the official releases.
func NewClient() (*Client, error) {
	key, err := ParsePublicKey(PublicKey)
	if err != nil {
		return nil, err
	}
	return &Client{
		HTTP:      &http.Client{Timeout: 5 * time.Minute},
		API:       "https://api.github.com",
		Repo:      "hostwall/hostwall",
		PublicKey: key,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}, nil
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	if s == "" {
		return nil, errors.New("this build has no release signing key, so it can't verify upgrades; reinstall with the install script")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid release signing key in this build")
	}
	return ed25519.PublicKey(b), nil
}

// Latest returns the newest published release; tag selects a specific one.
func (c *Client) Latest(ctx context.Context, tag string) (*Release, error) {
	url := c.API + "/repos/" + c.Repo + "/releases/latest"
	if tag != "" {
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		url = c.API + "/repos/" + c.Repo + "/releases/tags/" + tag
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "hostwall-upgrade")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("checking for releases: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if tag != "" {
			return nil, fmt.Errorf("release %s not found", tag)
		}
		return nil, errors.New("no releases published yet")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("checking for releases: %s", resp.Status)
	}
	var gh struct {
		Tag    string `json:"tag_name"`
		Body   string `json:"body"`
		URL    string `json:"html_url"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&gh); err != nil {
		return nil, fmt.Errorf("reading release info: %w", err)
	}
	r := &Release{Tag: gh.Tag, Notes: gh.Body, URL: gh.URL, Assets: map[string]string{}}
	for _, a := range gh.Assets {
		r.Assets[a.Name] = a.URL
	}
	return r, nil
}

// ArchiveName is the release archive for this platform.
func (c *Client) ArchiveName(tag string) string {
	ext := "tar.gz"
	if c.OS == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("hostwall_%s_%s_%s.%s", strings.TrimPrefix(tag, "v"), c.OS, c.Arch, ext)
}

// Download fetches, verifies and extracts the hostwall binary of a release.
func (c *Client) Download(ctx context.Context, r *Release) ([]byte, error) {
	name := c.ArchiveName(r.Tag)
	need := []string{name, "checksums.txt", "checksums.txt.sig"}
	for _, n := range need {
		if r.Assets[n] == "" {
			return nil, fmt.Errorf("release %s has no %s (unsupported platform %s/%s, or an unsigned release)", r.Tag, n, c.OS, c.Arch)
		}
	}
	sums, err := c.get(ctx, r.Assets["checksums.txt"], 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := c.get(ctx, r.Assets["checksums.txt.sig"], 4<<10)
	if err != nil {
		return nil, err
	}
	if err := VerifySignature(c.PublicKey, sums, sig); err != nil {
		return nil, err
	}
	want, err := checksumFor(sums, name)
	if err != nil {
		return nil, err
	}
	archive, err := c.get(ctx, r.Assets[name], 512<<20)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(archive)
	if hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("checksum mismatch for %s: the download is corrupt or was tampered with", name)
	}
	return extractBinary(archive, c.OS)
}

// VerifySignature checks a base64 Ed25519 signature over data.
func VerifySignature(key ed25519.PublicKey, data, sigFile []byte) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigFile)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("release signature is malformed")
	}
	if !ed25519.Verify(key, data, sig) {
		return errors.New("release signature is invalid: refusing to install")
	}
	return nil
}

func checksumFor(sums []byte, name string) (string, error) {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("%s is not listed in checksums.txt", name)
}

func (c *Client) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "hostwall-upgrade")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", url, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("downloading %s: file too large", url)
	}
	return b, nil
}

func extractBinary(archive []byte, goos string) ([]byte, error) {
	want := "hostwall"
	if goos == "windows" {
		want = "hostwall.exe"
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("reading archive: %w", err)
		}
		for _, f := range zr.File {
			if f.Name == want {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 512<<20))
			}
		}
		return nil, errors.New("archive does not contain hostwall.exe")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("reading archive: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("archive does not contain the hostwall binary")
		}
		if err != nil {
			return nil, fmt.Errorf("reading archive: %w", err)
		}
		if h.Name == want && h.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, 512<<20))
		}
	}
}

// Compare compares two versions like "v0.1.2" or "0.2.0-rc1".
// It returns -1, 0 or 1. Pre-releases sort before the release.
func Compare(a, b string) int {
	pa, pra := parseVersion(a)
	pb, prb := parseVersion(b)
	for i := range 3 {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case pra == prb:
		return 0
	case pra == "":
		return 1
	case prb == "":
		return -1
	case pra < prb:
		return -1
	default:
		return 1
	}
}

func parseVersion(v string) ([3]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, pre, _ := strings.Cut(v, "-")
	v, _, _ = strings.Cut(v, "+")
	var out [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		out[i], _ = strconv.Atoi(p)
	}
	return out, pre
}
