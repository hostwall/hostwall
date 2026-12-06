// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// Copyright 2026 hostwall contributors
// SPDX-License-Identifier: Apache-2.0

package waf

import (
	"path"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
)

// Coraza v3.8's normalizePath / normalizePathWin transformations use
// path/filepath, whose Clean turns "/" into "\" when hostwall runs on
// Windows. CRS rules then stop matching request data such as
// "/etc/passwd", silently disabling path-traversal, OS-file and
// command-injection detection on Windows hosts.
//
// Request data always uses "/" whatever OS the WAF runs on, so we register
// OS-independent versions built on package path. On Linux and macOS these
// behave exactly like the originals. The Windows-specific logic below is
// adapted from Coraza (Apache-2.0).
func init() {
	plugins.RegisterTransformation("normalizePath", normalizePath)
	plugins.RegisterTransformation("normalisePath", normalizePath)
	plugins.RegisterTransformation("normalizePathWin", normalizePathWin)
	plugins.RegisterTransformation("normalisePathWin", normalizePathWin)
}

func normalizePath(data string) (string, bool, error) {
	if len(data) < 1 {
		return data, false, nil
	}
	clean := path.Clean(data)
	if clean == "." {
		return "", true, nil
	}
	if data[len(data)-1] == '/' {
		result := clean + "/"
		return result, data != result, nil
	}
	return clean, data != clean, nil
}

func normalizePathWin(data string) (string, bool, error) {
	if len(data) < 1 {
		return data, false, nil
	}
	clean, _, _ := normalizePath(strings.ReplaceAll(data, "\\", "/"))
	stripped := stripWindowsTrailingDotsAndSpaces(stripWindowsADS(clean))
	return stripped, data != stripped, nil
}

// stripWindowsADS truncates the last path segment at its first ':', the way
// Windows resolves an Alternate Data Stream suffix. A drive letter is kept.
func stripWindowsADS(data string) string {
	prefix := ""
	if len(data) >= 2 && data[1] == ':' && isASCIILetter(data[0]) {
		prefix, data = data[:2], data[2:]
	}
	trailingSlash := ""
	if len(data) > 0 && data[len(data)-1] == '/' {
		trailingSlash, data = "/", data[:len(data)-1]
	}
	if idx := strings.LastIndexByte(data, '/'); idx >= 0 {
		if colon := strings.IndexByte(data[idx+1:], ':'); colon >= 0 {
			data = data[:idx+1+colon]
		}
	} else if colon := strings.IndexByte(data, ':'); colon >= 0 {
		data = data[:colon]
	}
	return prefix + data + trailingSlash
}

// stripWindowsTrailingDotsAndSpaces mimics Windows, which strips trailing
// '.' and ' ' from every path component before resolving it.
func stripWindowsTrailingDotsAndSpaces(data string) string {
	if !hasTrimmableComponent(data) {
		return data
	}
	var buf strings.Builder
	buf.Grow(len(data))
	start := 0
	wroteAny := false
	for i := 0; i <= len(data); i++ {
		if i != len(data) && data[i] != '/' {
			continue
		}
		seg := data[start:i]
		start = i + 1
		if !isAllDots(seg) {
			trimmed := strings.TrimRight(seg, ". ")
			if trimmed == "" {
				continue
			}
			seg = trimmed
		}
		if wroteAny {
			buf.WriteByte('/')
		}
		buf.WriteString(seg)
		wroteAny = true
	}
	return buf.String()
}

func hasTrimmableComponent(data string) bool {
	start := 0
	for i := 0; i <= len(data); i++ {
		if i != len(data) && data[i] != '/' {
			continue
		}
		seg := data[start:i]
		if !isAllDots(seg) {
			if last := seg[len(seg)-1]; last == '.' || last == ' ' {
				return true
			}
		}
		start = i + 1
	}
	return false
}

func isAllDots(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '.' {
			return false
		}
	}
	return true
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
