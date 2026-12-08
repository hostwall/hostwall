package tlsmgr

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

// route53 creates and deletes the TXT records of the DNS challenge through
// the Amazon Route 53 API. It's written here instead of using the libdns
// provider, whose AWS SDK would add about 8 MB to the binary. It takes an
// access key; the SDK's other credential sources (~/.aws, IAM roles) aren't
// supported.
type route53 struct {
	key, secret, session string
	base                 string // API address; changed by tests
	client               *http.Client
	now                  func() time.Time

	mu    sync.Mutex // a change reads the record set, then writes it
	zones map[string]string
}

func newRoute53(key, secret, session string) *route53 {
	return &route53{key: key, secret: secret, session: session, base: "https://route53.amazonaws.com",
		client: &http.Client{Timeout: 30 * time.Second}, now: time.Now, zones: map[string]string{}}
}

const r53NS = "https://route53.amazonaws.com/doc/2013-04-01/"

type r53RRSet struct {
	Name    string   `xml:"Name"`
	Type    string   `xml:"Type"`
	TTL     int      `xml:"TTL"`
	Records []string `xml:"ResourceRecords>ResourceRecord>Value"`
}

type r53Change struct {
	XMLName xml.Name `xml:"ChangeResourceRecordSetsRequest"`
	NS      string   `xml:"xmlns,attr"`
	Changes []struct {
		Action string   `xml:"Action"`
		Set    r53RRSet `xml:"ResourceRecordSet"`
	} `xml:"ChangeBatch>Changes>Change"`
}

func (p *route53) call(ctx context.Context, method, path string, query url.Values, in, out any) error {
	var body []byte
	if in != nil {
		data, err := xml.Marshal(in)
		if err != nil {
			return err
		}
		body = append([]byte(xml.Header), data...)
	}
	u := p.base + path
	if len(query) > 0 {
		u += "?" + awsQuery(query)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/xml")
	}
	if p.session != "" {
		req.Header.Set("X-Amz-Security-Token", p.session)
	}
	signV4(req, body, p.key, p.secret, "us-east-1", "route53", p.now())
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Message string `xml:"Error>Message"`
		}
		_ = xml.Unmarshal(data, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(data))
		}
		return fmt.Errorf("route53: %s: %s", resp.Status, e.Message)
	}
	if out != nil {
		return xml.Unmarshal(data, out)
	}
	return nil
}

// zoneID finds the hosted zone for zone ("example.com.").
func (p *route53) zoneID(ctx context.Context, zone string) (string, error) {
	if id := p.zones[zone]; id != "" {
		return id, nil
	}
	var out struct {
		Zones []struct {
			ID      string `xml:"Id"`
			Name    string `xml:"Name"`
			Private bool   `xml:"Config>PrivateZone"`
		} `xml:"HostedZones>HostedZone"`
	}
	q := url.Values{"dnsname": {zone}, "maxitems": {"10"}}
	if err := p.call(ctx, http.MethodGet, "/2013-04-01/hostedzonesbyname", q, nil, &out); err != nil {
		return "", err
	}
	for _, z := range out.Zones {
		if strings.EqualFold(z.Name, zone) && !z.Private {
			id := strings.TrimPrefix(z.ID, "/hostedzone/")
			p.zones[zone] = id
			return id, nil
		}
	}
	return "", fmt.Errorf("route53: no public hosted zone named %s", zone)
}

// current returns the record set with this name and type, or nil.
func (p *route53) current(ctx context.Context, id, name, typ string) (*r53RRSet, error) {
	var out struct {
		Sets []r53RRSet `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	q := url.Values{"name": {name}, "type": {typ}, "maxitems": {"1"}}
	if err := p.call(ctx, http.MethodGet, "/2013-04-01/hostedzone/"+id+"/rrset", q, nil, &out); err != nil {
		return nil, err
	}
	for _, s := range out.Sets {
		if strings.EqualFold(s.Name, name) && s.Type == typ {
			return &s, nil
		}
	}
	return nil, nil
}

func (p *route53) change(ctx context.Context, id, action string, set r53RRSet) error {
	req := r53Change{NS: r53NS}
	req.Changes = append(req.Changes, struct {
		Action string   `xml:"Action"`
		Set    r53RRSet `xml:"ResourceRecordSet"`
	}{action, set})
	return p.call(ctx, http.MethodPost, "/2013-04-01/hostedzone/"+id+"/rrset", nil, req, nil)
}

// r53Value is a record's value as Route 53 writes it: TXT text is quoted.
func r53Value(rr libdns.RR) string {
	if rr.Type == "TXT" {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(rr.Data, `\`, `\\`), `"`, `\"`) + `"`
	}
	return rr.Data
}

// AppendRecords adds values to the zone, keeping values already there
// (the apex and wildcard names share one challenge record).
func (p *route53) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	id, err := p.zoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	var added []libdns.Record
	for _, r := range recs {
		rr := r.RR()
		name := libdns.AbsoluteName(rr.Name, zone)
		set := r53RRSet{Name: name, Type: rr.Type, TTL: max(int(rr.TTL.Seconds()), 60)}
		cur, err := p.current(ctx, id, name, rr.Type)
		if err != nil {
			return added, err
		}
		if cur != nil {
			set.Records, set.TTL = cur.Records, cur.TTL
		}
		if v := r53Value(rr); !slices.Contains(set.Records, v) {
			set.Records = append(set.Records, v)
		}
		if err := p.change(ctx, id, "UPSERT", set); err != nil {
			return added, err
		}
		added = append(added, r)
	}
	return added, nil
}

// DeleteRecords removes values from the zone, keeping any others.
func (p *route53) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	id, err := p.zoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for _, r := range recs {
		rr := r.RR()
		name := libdns.AbsoluteName(rr.Name, zone)
		cur, err := p.current(ctx, id, name, rr.Type)
		if err != nil {
			return deleted, err
		}
		v := r53Value(rr)
		if cur == nil || !slices.Contains(cur.Records, v) {
			continue
		}
		rest := *cur
		rest.Records = slices.DeleteFunc(slices.Clone(cur.Records), func(s string) bool { return s == v })
		if len(rest.Records) == 0 {
			err = p.change(ctx, id, "DELETE", *cur)
		} else {
			err = p.change(ctx, id, "UPSERT", rest)
		}
		if err != nil {
			return deleted, err
		}
		deleted = append(deleted, r)
	}
	return deleted, nil
}

// signV4 signs req with AWS Signature Version 4.
func signV4(req *http.Request, body []byte, key, secret, region, service string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	payload := sha256.Sum256(body)

	host := req.URL.Host
	names := []string{"host"}
	values := map[string]string{"host": host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			names = append(names, lk)
			values[lk] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + values[n] + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canon := strings.Join([]string{req.Method, path, awsQuery(req.URL.Query()), canonHeaders.String(), signed, hex.EncodeToString(payload[:])}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	sum := sha256.Sum256([]byte(canon))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// awsQuery encodes a query the way AWS signs it: sorted, spaces as %20.
func awsQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	esc := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	for _, k := range keys {
		vals := slices.Clone(q[k])
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, esc(k)+"="+esc(v))
		}
	}
	return strings.Join(parts, "&")
}
