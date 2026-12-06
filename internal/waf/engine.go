// Package waf runs requests through the OWASP Core Rule Set using Coraza,
// and turns the results into verdicts and events.
package waf

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/hostwall/hostwall/internal/storage"
)

// Engine is a compiled WAF. It is safe for concurrent use and immutable;
// configuration changes build a new Engine.
type Engine struct {
	waf       coraza.WAF
	BuildTime time.Duration
}

// New compiles the CRS plus per-site rules and exceptions.
func New(sites []SiteRules, exceptions []storage.Exception, bodyLimit int64) (*Engine, error) {
	directives, err := buildDirectives(sites, exceptions, bodyLimit)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	w, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("compile WAF rules: %w", err)
	}
	return &Engine{waf: w, BuildTime: time.Since(start)}, nil
}

// Verdict is the result of inspecting one request.
type Verdict struct {
	Interrupted bool            // the rules say block
	RuleID      int             // rule that interrupted
	Status      int             // status the rules asked for
	Score       int             // CRS inbound anomaly score
	Category    string          // e.g. "SQL injection"
	Matches     []storage.Match // contributing rules
	Duration    time.Duration
}

// Inspect runs the request through the WAF. clientIP is the real client
// address. When Inspect consumed the request body, it replaces r.Body so
// the request can still be forwarded. The returned done func must be called
// after the request has been fully forwarded.
func (e *Engine) Inspect(r *http.Request, site, clientIP string) (v *Verdict, done func(), err error) {
	start := time.Now()
	tx := e.waf.NewTransaction()
	done = func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}
	defer func() {
		if v != nil {
			v.Duration = time.Since(start)
		}
	}()

	serverIP, serverPort := "", 0
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if h, p, err := net.SplitHostPort(a.String()); err == nil {
			serverIP = h
			serverPort, _ = strconv.Atoi(p)
		}
	}
	clientPort := 0
	if _, p, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientPort, _ = strconv.Atoi(p)
	}
	tx.ProcessConnection(clientIP, clientPort, serverIP, serverPort)

	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	tx.ProcessURI(uri, r.Method, r.Proto)
	for k, vs := range r.Header {
		if http.CanonicalHeaderKey(k) == SiteHeader {
			continue
		}
		for _, val := range vs {
			tx.AddRequestHeader(k, val)
		}
	}
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	// Go's server keeps Content-Length in r.ContentLength; make sure the
	// rules see it (CRS 920180 flags bodies without a length).
	if r.Header.Get("Content-Length") == "" && r.ContentLength > 0 {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}
	tx.AddRequestHeader(SiteHeader, site)

	if it := tx.ProcessRequestHeaders(); it != nil {
		return verdict(tx, it), done, nil
	}

	if tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
		it, _, err := tx.ReadRequestBodyFrom(r.Body)
		if err != nil {
			return nil, done, fmt.Errorf("read request body: %w", err)
		}
		// Whatever happens next, the upstream must get the full body:
		// the part the WAF buffered followed by the unread rest.
		if rbr, err := tx.RequestBodyReader(); err == nil {
			r.Body = readCloser{io.MultiReader(rbr, r.Body), r.Body}
		}
		if it != nil {
			return verdict(tx, it), done, nil
		}
	}

	// The body has been read (without holding a slot, so slow uploads can't
	// block others); checking it is the CPU-heavy part, so it takes a slot.
	if hasBody(r) {
		release, err := acquireBodySlot(r)
		if err != nil {
			return nil, done, err
		}
		defer release()
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return nil, done, fmt.Errorf("inspect request body: %w", err)
	}
	return verdict(tx, it), done, nil
}

type readCloser struct {
	io.Reader
	c io.Closer
}

func (r readCloser) Close() error { return r.c.Close() }

var scoreRe = regexp.MustCompile(`Total Score: (\d+)`)

const maxValueLen = 200

func verdict(tx types.Transaction, it *types.Interruption) *Verdict {
	v := &Verdict{}
	if it != nil {
		v.Interrupted = true
		v.RuleID = it.RuleID
		v.Status = it.Status
		if v.Status == 0 {
			v.Status = http.StatusForbidden
		}
	}
	for _, mr := range tx.MatchedRules() {
		rule := mr.Rule()
		id := rule.ID()
		if id == 949110 {
			if m := scoreRe.FindStringSubmatch(mr.Message()); m != nil {
				v.Score, _ = strconv.Atoi(m[1])
			}
			continue
		}
		if !contributing(id) || mr.Message() == "" {
			// Skip CRS bookkeeping rules (paranoia-level skips and the like).
			continue
		}
		m := storage.Match{
			RuleID:   id,
			Message:  mr.Message(),
			Data:     truncate(mr.Data(), maxValueLen),
			Severity: rule.Severity().String(),
			Tags:     usefulTags(rule.Tags()),
		}
		if md := mr.MatchedDatas(); len(md) > 0 {
			m.Variable = md[0].Variable().Name()
			m.Key = truncate(md[0].Key(), 128)
			m.Value = truncate(md[0].Value(), maxValueLen)
		}
		v.Matches = append(v.Matches, m)
	}
	v.Category = categoryOf(v.Matches, v.RuleID)
	return v
}

// contributing reports whether a rule ID is an attack-detection rule worth
// showing (not setup, scoring or hostwall's own generated rules).
func contributing(id int) bool {
	switch {
	case id == 200002 || id == 200003:
		return true
	case id >= 911000 && id < 949000:
		return true
	case id >= 10200000 && id < 10210000: // app rules (apps.go)
		return true
	}
	return false
}

func usefulTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if len(t) > 7 && (t[:7] == "attack-" || t[:7] == "paranoi") || len(t) > 9 && t[:9] == "language-" || len(t) > 9 && t[:9] == "platform-" {
			out = append(out, t)
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
