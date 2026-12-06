package proxy

import (
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
)

// minCompressSize: smaller bodies gain little from compression.
const minCompressSize = 1024

var compressibleTypes = map[string]bool{
	"application/javascript":    true,
	"application/json":          true,
	"application/ld+json":       true,
	"application/manifest+json": true,
	"application/xml":           true,
	"application/rss+xml":       true,
	"application/atom+xml":      true,
	"application/xhtml+xml":     true,
	"application/wasm":          true,
	"image/svg+xml":             true,
	"font/ttf":                  true,
	"font/otf":                  true,
}

var gzipPool = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, 5)
	return w
}}

// Brotli level 4 compresses better than gzip level 5 at a similar speed,
// which matters for responses compressed on the fly.
var brotliPool = sync.Pool{New: func() any { return brotli.NewWriterLevel(io.Discard, 4) }}

// encoder is a pooled compressing writer.
type encoder interface {
	io.WriteCloser
	Reset(io.Writer)
}

// compressResponse compresses the upstream response with Brotli or gzip
// when the client accepts it and the upstream didn't compress it already.
func compressResponse(resp *http.Response, clientAcceptEncoding string) {
	encoding := chooseEncoding(clientAcceptEncoding)
	if encoding == "" || !shouldCompress(resp) {
		return
	}
	pool := &gzipPool
	if encoding == "br" {
		pool = &brotliPool
	}
	body := resp.Body
	pr, pw := io.Pipe()
	go func() {
		enc := pool.Get().(encoder)
		enc.Reset(pw)
		_, err := io.Copy(enc, body)
		if cerr := enc.Close(); err == nil {
			err = cerr
		}
		pool.Put(enc)
		body.Close()
		pw.CloseWithError(err)
	}()
	resp.Body = pr
	h := resp.Header
	h.Del("Content-Length")
	resp.ContentLength = -1
	h.Set("Content-Encoding", encoding)
	h.Add("Vary", "Accept-Encoding")
	if etag := h.Get("ETag"); etag != "" && !strings.HasPrefix(etag, "W/") {
		h.Set("ETag", "W/"+etag) // the bytes differ, so the tag is no longer strong
	}
}

func shouldCompress(resp *http.Response) bool {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return false
	}
	switch {
	case resp.StatusCode < 200, resp.StatusCode == http.StatusNoContent,
		resp.StatusCode == http.StatusPartialContent, resp.StatusCode == http.StatusNotModified:
		return false
	}
	h := resp.Header
	if h.Get("Content-Encoding") != "" || h.Get("Content-Range") != "" {
		return false
	}
	if strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
		return false
	}
	if resp.ContentLength >= 0 && resp.ContentLength < minCompressSize {
		return false
	}
	if n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err == nil && n < minCompressSize {
		return false
	}
	ct, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return false
	}
	if ct == "text/event-stream" { // streaming: compression would buffer events
		return false
	}
	return strings.HasPrefix(ct, "text/") || compressibleTypes[ct] || strings.HasSuffix(ct, "+json") || strings.HasSuffix(ct, "+xml")
}

// chooseEncoding picks "br" or "gzip" from Accept-Encoding ("" for neither).
// Brotli wins when both are accepted: it is smaller for text.
func chooseEncoding(ae string) string {
	switch {
	case accepts(ae, "br"):
		return "br"
	case accepts(ae, "gzip"):
		return "gzip"
	}
	return ""
}

// accepts reports whether Accept-Encoding allows enc, honouring q=0. An
// explicit entry for enc wins over "*".
func accepts(ae, enc string) bool {
	star := false
	for part := range strings.SplitSeq(ae, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name != enc && name != "*" {
			continue
		}
		ok := !zeroQ(params)
		if name == enc {
			return ok
		}
		star = ok
	}
	return star
}

// zeroQ reports whether an Accept-Encoding entry's parameters say q=0.
func zeroQ(params string) bool {
	for p := range strings.SplitSeq(params, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, "q") {
			if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
				return true
			}
		}
	}
	return false
}
