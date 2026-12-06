package config

import "testing"

func TestDiffOverride(t *testing.T) {
	c := Default()
	base := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}}
	c.Normalize(&base)

	same := base
	if o := DiffOverride(base, same); !o.Empty() {
		t.Fatalf("no change should give an empty override: %+v", o)
	}
	want := base
	want.Mode, want.Paranoia, want.SkipPaths = "block", 2, []string{"/healthz/"}
	o := DiffOverride(base, want)
	if o.Mode == nil || *o.Mode != "block" || o.Paranoia == nil || *o.Paranoia != 2 || o.SkipPaths == nil || o.Fail != nil {
		t.Fatalf("diff %+v", o)
	}
	got := base
	o.Apply(&got)
	if got.Mode != "block" || got.Paranoia != 2 || got.SkipPaths[0] != "/healthz" || len(got.Overrides) != 3 {
		t.Fatalf("apply %+v", got)
	}
}

func TestSkipPathValidation(t *testing.T) {
	c := Default()
	for _, bad := range [][]string{{"/"}, {"/a*"}} {
		s := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}, SkipPaths: bad}
		c.Normalize(&s)
		if ValidateSite(&s) == nil {
			t.Errorf("%v should be rejected", bad)
		}
	}
	s := Site{Domain: "a.test", Upstream: StringList{"localhost:1"}, SkipPaths: []string{"healthz", "/api/up/", " /healthz "}}
	c.Normalize(&s)
	if err := ValidateSite(&s); err != nil || len(s.SkipPaths) != 2 || s.SkipPaths[0] != "/healthz" || s.SkipPaths[1] != "/api/up" {
		t.Fatalf("%v %v", s.SkipPaths, err)
	}
}
