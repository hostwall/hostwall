package auth

import (
	"testing"
	"time"
)

func TestTOTPKnownVector(t *testing.T) {
	// RFC 6238 test secret "12345678901234567890" in base32, T=59s → 287082 (6-digit SHA-1).
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := TOTPCode(secret, time.Unix(59, 0))
	if err != nil || code != "287082" {
		t.Fatalf("got %s %v", code, err)
	}
}

func TestTOTPVerifyAndReplay(t *testing.T) {
	v := NewTOTPVerifier()
	secret := NewTOTPSecret()
	code, _ := TOTPCode(secret, time.Now())
	if !v.Verify("u1", secret, code) {
		t.Fatal("valid code rejected")
	}
	if v.Verify("u1", secret, code) {
		t.Fatal("replayed code accepted")
	}
	if v.Verify("u2", secret, "000000") && code != "000000" {
		t.Fatal("wrong code accepted")
	}
}

func TestPasswords(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "wrong password!") {
		t.Fatal("password check wrong")
	}
	if CheckPasswordOrDummy("", "anything") {
		t.Fatal("dummy check passed")
	}
}

func TestInitialPassword(t *testing.T) {
	a, b := InitialPassword(), InitialPassword()
	if len(a) != 19 || a[4] != '-' || a[9] != '-' || a[14] != '-' || a == b {
		t.Fatalf("bad passwords %q %q", a, b)
	}
	if _, err := HashPassword(a); err != nil {
		t.Fatalf("initial password rejected by policy: %v", err)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(2, time.Minute)
	l.Fail("ip")
	if !l.Allowed("ip") {
		t.Fatal("blocked too early")
	}
	l.Fail("ip")
	if l.Allowed("ip") {
		t.Fatal("not blocked")
	}
	l.Reset("ip")
	if !l.Allowed("ip") {
		t.Fatal("reset failed")
	}
}
