package proxy

import (
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// minCompressSize: smaller bodies gain little from gzip.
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

// compressResponse gzips the upstream response when the client accepts it
// and the upstream didn't compress it already.
func compressResponse(resp *http.Response, clientAcceptEncoding string) {
	if !acceptsGzip(clientAcceptEncoding) || !shouldCompress(resp) {
		return
	}
	body := resp.Body
	pr, pw := io.Pipe()
	go func() {
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(pw)
		_, err := io.Copy(gz, body)
		if cerr := gz.Close(); err == nil {
			err = cerr
		}
		gzipPool.Put(gz)
		body.Close()
		pw.CloseWithError(err)
	}()
	resp.Body = pr
	h := resp.Header
	h.Del("Content-Length")
	resp.ContentLength = -1
	h.Set("Content-Encoding", "gzip")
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

// acceptsGzip parses Accept-Encoding, honouring q=0.
func acceptsGzip(ae string) bool {
	for part := range strings.SplitSeq(ae, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "gzip" && name != "*" {
			continue
		}
		for p := range strings.SplitSeq(params, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(k, "q") {
				if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
					return false
				}
			}
		}
		return true
	}
	return false
}
