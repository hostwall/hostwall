package tlsmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// digitalOcean creates and deletes the TXT records of the DNS challenge
// through the DigitalOcean API. It's written here instead of using the
// libdns provider, whose SDK would add about 3 MB to the binary.
type digitalOcean struct {
	token  string
	base   string // API address; changed by tests
	client *http.Client
}

func newDigitalOcean(token string) *digitalOcean {
	return &digitalOcean{token: token, base: "https://api.digitalocean.com", client: &http.Client{Timeout: 30 * time.Second}}
}

type doRecord struct {
	ID   int64  `json:"id,omitempty"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
	TTL  int    `json:"ttl,omitempty"`
}

func (p *digitalOcean) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return fmt.Errorf("digitalocean: %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func doDomain(zone string) string { return strings.TrimSuffix(zone, ".") }

func doName(name string) string {
	if name == "" {
		return "@"
	}
	return name
}

// AppendRecords adds TXT records to the zone.
func (p *digitalOcean) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	domain := doDomain(zone)
	var added []libdns.Record
	for _, r := range recs {
		rr := r.RR()
		ttl := int(rr.TTL.Seconds())
		if ttl < 30 {
			ttl = 30 // DigitalOcean's minimum
		}
		in := doRecord{Type: rr.Type, Name: doName(rr.Name), Data: rr.Data, TTL: ttl}
		var out struct {
			Record doRecord `json:"domain_record"`
		}
		if err := p.call(ctx, http.MethodPost, "/v2/domains/"+url.PathEscape(domain)+"/records", in, &out); err != nil {
			return added, err
		}
		added = append(added, r)
	}
	return added, nil
}

// DeleteRecords removes records with the same type, name and value.
func (p *digitalOcean) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	domain := doDomain(zone)
	var deleted []libdns.Record
	for _, r := range recs {
		rr := r.RR()
		fqdn := strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), ".")
		q := url.Values{"type": {rr.Type}, "name": {fqdn}, "per_page": {"200"}}
		var out struct {
			Records []doRecord `json:"domain_records"`
		}
		if err := p.call(ctx, http.MethodGet, "/v2/domains/"+url.PathEscape(domain)+"/records?"+q.Encode(), nil, &out); err != nil {
			return deleted, err
		}
		for _, have := range out.Records {
			if have.Data != rr.Data {
				continue
			}
			if err := p.call(ctx, http.MethodDelete, fmt.Sprintf("/v2/domains/%s/records/%d", url.PathEscape(domain), have.ID), nil, nil); err != nil {
				return deleted, err
			}
			deleted = append(deleted, r)
		}
	}
	return deleted, nil
}
