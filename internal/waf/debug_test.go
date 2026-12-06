package waf

import (
	"os"
	"testing"
)

// TestDebugTarget prints the verdict for HOSTWALL_DEBUG_URL. Handy when
// tuning rules: HOSTWALL_DEBUG_URL='http://a.test/?q=...' go test -run Debug -v ./internal/waf
func TestDebugTarget(t *testing.T) {
	target := os.Getenv("HOSTWALL_DEBUG_URL")
	if target == "" {
		t.Skip("HOSTWALL_DEBUG_URL not set")
	}
	v := inspect(t, engine(t), browserGet(target), "a.test")
	t.Logf("interrupted=%v rule=%d score=%d category=%q", v.Interrupted, v.RuleID, v.Score, v.Category)
	for _, m := range v.Matches {
		t.Logf("  %d %s | %s:%s = %q", m.RuleID, m.Message, m.Variable, m.Key, m.Value)
	}
}
