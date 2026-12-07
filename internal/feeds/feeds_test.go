package feeds

import (
	"net/netip"
	"testing"
)

func TestParseAndContains(t *testing.T) {
	data := []byte(`; Spamhaus-style comment
{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2a06:e480::/29","sblid":"SBL1"}
203.0.113.7
10.0.0.0/8
0.0.0.0/0
127.0.0.1
198.51.100.9 # reported 2026-12-07
garbage cafe 12345 1.2.3
`)
	s := Parse(data)
	for addr, want := range map[string]bool{
		"1.10.17.5": true, "1.10.32.1": false, "2a06:e481::1": true, "203.0.113.7": true, "203.0.113.8": false,
		"198.51.100.9": true, "::ffff:203.0.113.7": true,
		"10.1.2.3": false, "127.0.0.1": false, "8.8.8.8": false, // private, loopback and the dropped 0.0.0.0/0
	} {
		if got := s.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains(%s) = %v, want %v", addr, got, want)
		}
	}
	if s.Len() != 4 {
		t.Errorf("Len = %d, want 4", s.Len())
	}
	if again := Parse(s.Bytes()); again.Len() != s.Len() {
		t.Errorf("saved copy has %d entries, want %d", again.Len(), s.Len())
	}
}

func TestReverseName(t *testing.T) {
	if got := reverseName(netip.MustParseAddr("1.2.3.4")); got != "4.3.2.1" {
		t.Errorf("got %q", got)
	}
	if got := reverseName(netip.MustParseAddr("2001:db8::1")); got != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2" {
		t.Errorf("got %q", got)
	}
}
