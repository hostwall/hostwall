package tlsmgr

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"

	"github.com/hostwall/hostwall/internal/config"
)

// The example from the AWS Signature Version 4 documentation.
func TestSignV4(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	now, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	signV4(req, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "iam", now)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestRoute53(t *testing.T) {
	var mu sync.Mutex
	values := []string{} // the TXT record set
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AK/") {
			http.Error(w, "unsigned", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/2013-04-01/hostedzonesbyname":
			io.WriteString(w, `<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>`)
		case r.URL.Path == "/2013-04-01/hostedzone/Z1/rrset" && r.Method == http.MethodGet:
			io.WriteString(w, `<ListResourceRecordSetsResponse><ResourceRecordSets>`)
			if len(values) > 0 {
				io.WriteString(w, `<ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>`)
				for _, v := range values {
					io.WriteString(w, "<ResourceRecord><Value>"+v+"</Value></ResourceRecord>")
				}
				io.WriteString(w, `</ResourceRecords></ResourceRecordSet>`)
			}
			io.WriteString(w, `</ResourceRecordSets></ListResourceRecordSetsResponse>`)
		case r.URL.Path == "/2013-04-01/hostedzone/Z1/rrset" && r.Method == http.MethodPost:
			var c r53Change
			if err := xml.NewDecoder(r.Body).Decode(&c); err != nil || len(c.Changes) != 1 {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			if c.Changes[0].Action == "DELETE" {
				values = nil
			} else {
				values = c.Changes[0].Set.Records
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p := newRoute53("AK", "SECRET", "")
	p.base = srv.URL
	ctx := context.Background()
	a := libdns.TXT{Name: "_acme-challenge", Text: "one", TTL: time.Minute}
	b := libdns.TXT{Name: "_acme-challenge", Text: "two", TTL: time.Minute}
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{a}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{b}); err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || values[0] != `"one"` || values[1] != `"two"` {
		t.Fatalf("after append: %q", values)
	}
	if _, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{a}); err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0] != `"two"` {
		t.Fatalf("after first delete: %q", values)
	}
	if _, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{b}); err != nil {
		t.Fatal(err)
	}
	if len(values) != 0 {
		t.Fatalf("after second delete: %q", values)
	}
}

func TestDigitalOcean(t *testing.T) {
	var mu sync.Mutex
	recs := map[int64]doRecord{}
	next := int64(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer TOKEN" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/domains/example.com/records":
			var in doRecord
			_ = json.NewDecoder(r.Body).Decode(&in)
			in.ID = next
			next++
			recs[in.ID] = in
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_record": in})
		case r.Method == http.MethodGet && r.URL.Path == "/v2/domains/example.com/records":
			if r.URL.Query().Get("name") != "_acme-challenge.example.com" {
				http.Error(w, "bad name filter", http.StatusBadRequest)
				return
			}
			var out []doRecord
			for _, rec := range recs {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"domain_records": out})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v2/domains/example.com/records/"):
			for id := range recs {
				if r.URL.Path == "/v2/domains/example.com/records/"+itoa(id) {
					delete(recs, id)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p := newDigitalOcean("TOKEN")
	p.base = srv.URL
	ctx := context.Background()
	a := libdns.TXT{Name: "_acme-challenge", Text: "one"}
	b := libdns.TXT{Name: "_acme-challenge", Text: "two"}
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{a, b}); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[1].TTL != 30 || recs[1].Name != "_acme-challenge" {
		t.Fatalf("records: %+v", recs)
	}
	if _, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{a}); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[2].Data != "two" {
		t.Fatalf("after delete: %+v", recs)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestDNSProviderForEach(t *testing.T) {
	for _, name := range config.DNSProviders {
		d := &config.DNSChallenge{Provider: name, APIToken: "t", APIKey: "k", APISecret: "s", User: "u", ConsumerKey: "c"}
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if dnsProvider(d) == nil {
			t.Errorf("%s: no provider", name)
		}
	}
}
