package config

import "testing"

func TestDNSChallengeValidate(t *testing.T) {
	t.Setenv("HOSTWALL_DNS_API_TOKEN", "")
	t.Setenv("HOSTWALL_DNS_API_KEY", "")
	t.Setenv("HOSTWALL_DNS_API_SECRET", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	for _, bad := range []DNSChallenge{
		{Provider: "nope", APIToken: "x"},
		{Provider: "hetzner"},
		{Provider: "porkbun", APIKey: "k"},
		{Provider: "ovh", APIKey: "k", APISecret: "s"},
		{Provider: "namecheap", APIKey: "k"},
		{Provider: "route53"},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v should not validate", bad)
		}
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "AK")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SK")
	if err := (&DNSChallenge{Provider: "route53"}).Validate(); err != nil {
		t.Errorf("route53 with AWS_* variables: %v", err)
	}
}
