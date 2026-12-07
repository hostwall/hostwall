package storage

import (
	"context"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/hostwall/hostwall/internal/feeds"
)

// The lists must be in the form the dashboard would store, so the proxy
// matches them as written.
func TestAccessPresetsWellFormed(t *testing.T) {
	ids := map[string]bool{}
	for _, p := range AccessPresets {
		if p.ID == "" || ids[p.ID] {
			t.Errorf("preset id %q missing or repeated", p.ID)
		}
		ids[p.ID] = true
		if p.Name == "" || p.Description == "" || p.Icon == "" {
			t.Errorf("%s: name, description and icon are needed", p.ID)
		}
		seen := map[string]bool{}
		for _, r := range p.rules() {
			if r.Action != AccessBlock && r.Action != AccessChallenge {
				t.Errorf("%s: action %q", p.ID, r.Action)
			}
			if seen[r.Kind+r.Value] {
				t.Errorf("%s: %q twice", p.ID, r.Value)
			}
			seen[r.Kind+r.Value] = true
			switch r.Kind {
			case AccessKindAgent:
				if len(r.Value) < 3 || r.Value != strings.ToLower(r.Value) {
					t.Errorf("%s: user agent %q must be lower case and at least 3 characters", p.ID, r.Value)
				}
			case AccessKindPath:
				if !strings.HasPrefix(r.Value, "/") || path.Clean(r.Value) != r.Value || r.Value == "/" || r.Value != strings.ToLower(r.Value) {
					t.Errorf("%s: path %q must be clean, lower case and below /", p.ID, r.Value)
				}
			case AccessKindASN:
				if n, err := strconv.ParseUint(r.Value, 10, 32); err != nil || n == 0 {
					t.Errorf("%s: network %q", p.ID, r.Value)
				}
			case AccessKindFeed:
				if _, ok := feeds.FeedByID(r.Value); !ok {
					t.Errorf("%s: unknown feed %q", p.ID, r.Value)
				}
			case AccessKindDNSBL:
				if !feeds.ValidDNSBL(r.Value) {
					t.Errorf("%s: unknown DNS blocklist %q", p.ID, r.Value)
				}
			default:
				t.Errorf("%s: kind %q", p.ID, r.Kind)
			}
		}
	}
}

// User-agent presets must never catch ordinary browsers or search engines.
func TestAccessPresetsSpareBrowsers(t *testing.T) {
	browsers := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:133.0) Gecko/20100101 Firefox/133.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 OPR/86.0.0.0",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
	}
	for _, p := range AccessPresets {
		if p.Kind != AccessKindAgent {
			continue
		}
		for _, ua := range browsers {
			low := strings.ToLower(ua)
			for _, v := range p.Values {
				if strings.Contains(low, v) {
					t.Errorf("%s: %q matches %q", p.ID, v, ua)
				}
			}
		}
	}
}

func TestPresetStates(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	if _, err := db.SaveAccessRule(ctx, AccessRule{CIDR: "203.0.113.7/32", Action: AccessBlock}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPreset(ctx, "scanners", &PresetState{By: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPreset(ctx, "secrets", &PresetState{Site: "shop.test"}); err != nil {
		t.Fatal(err)
	}
	// An ID this version doesn't know, e.g. after a downgrade, is ignored.
	if err := db.SetPreset(ctx, "gone", &PresetState{}); err != nil {
		t.Fatal(err)
	}
	states, err := db.PresetStates(ctx)
	if err != nil || len(states) != 2 || states["secrets"].Site != "shop.test" {
		t.Fatalf("states %v %v", states, err)
	}
	all, err := db.EffectiveAccessRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scanners, _ := AccessPresetByID("scanners")
	secrets, _ := AccessPresetByID("secrets")
	if want := 1 + len(scanners.Values) + len(secrets.Values); len(all) != want {
		t.Fatalf("effective rules: %d, want %d", len(all), want)
	}
	for _, r := range all[1:] {
		switch {
		case r.ID != 0:
			t.Errorf("preset rule with an id: %+v", r)
		case r.Preset == "scanners" && (r.Site != "" || r.Kind != AccessKindAgent || r.Action != AccessBlock || r.CreatedBy != "admin"):
			t.Errorf("scanner rule %+v", r)
		case r.Preset == "secrets" && (r.Site != "shop.test" || r.Kind != AccessKindPath):
			t.Errorf("secrets rule %+v", r)
		case r.Preset != "scanners" && r.Preset != "secrets":
			t.Errorf("rule from %q", r.Preset)
		}
	}
	// Stored rules are untouched by presets.
	if stored, _ := db.AccessRules(ctx); len(stored) != 1 {
		t.Fatalf("stored %v", stored)
	}
	for _, id := range []string{"scanners", "secrets", "gone"} {
		if err := db.SetPreset(ctx, id, nil); err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := db.Setting(ctx, KeyAccessPresets); v != "" {
		t.Fatalf("setting left behind: %q", v)
	}
}
