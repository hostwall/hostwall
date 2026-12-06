package config

import "testing"

func TestDashboardWithoutHTTPSMustBeLocal(t *testing.T) {
	off, on := false, true
	cases := []struct {
		addr string
		tls  *bool
		ok   bool
	}{
		{"127.0.0.1:9443", &off, true},
		{"[::1]:9443", &off, true},
		{"localhost:9443", &off, true},
		{"0.0.0.0:9443", &off, false},
		{":9443", &off, false},
		{"203.0.113.5:9443", &off, false},
		{"0.0.0.0:9443", &on, true},
		{"off", &off, true},
	}
	for _, c := range cases {
		if err := dashboardExposure(c.addr, c.tls); (err == nil) != c.ok {
			t.Errorf("%s tls=%v: err=%v, want ok=%v", c.addr, *c.tls, err, c.ok)
		}
	}
}
