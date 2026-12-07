package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Access rule actions.
const (
	AccessBlock = "block" // refuse requests from the address
	AccessAllow = "allow" // always let requests through, without WAF inspection
	// AccessChallenge asks visitors from the address or country to pass a
	// check (see config.Challenge) before they reach the site.
	AccessChallenge = "challenge"
)

// What an access rule matches. IP and country rules keep their target in
// CIDR and Country; the other kinds keep it in Value.
const (
	AccessKindIP      = "ip"
	AccessKindCountry = "country"
	AccessKindASN     = "asn"   // Value: the network's number, e.g. "13335"
	AccessKindHost    = "host"  // Value: a domain; the address's checked reverse DNS name is under it
	AccessKindAgent   = "ua"    // Value: text the user agent contains, any case
	AccessKindPath    = "path"  // Value: a path; covers everything below it
	AccessKindFeed    = "feed"  // Value: a threat feed ID, e.g. "spamhaus-drop"; only from ready-made rules
	AccessKindDNSBL   = "dnsbl" // Value: a DNS blocklist zone, e.g. "zen.spamhaus.org"; only from ready-made rules
)

// CategoryBlockedIP is the event category for requests refused by a block
// rule on the Access page.
const CategoryBlockedIP = "IP on block list"

// CategoryBlockedCountry is the event category for requests refused by a
// country block rule.
const CategoryBlockedCountry = "Country on block list"

// Event categories for the other kinds of block rule.
const (
	CategoryBlockedASN   = "Network on block list"
	CategoryBlockedHost  = "Hostname on block list"
	CategoryBlockedAgent = "User agent on block list"
	CategoryBlockedPath  = "URL on block list"
	CategoryThreatList   = "IP on threat list"
)

// Bot event categories.
const (
	CategoryFakeBot   = "Fake bot"
	CategoryAICrawler = "AI crawler blocked"
	CategorySEOBot    = "SEO crawler blocked"
)

// CategoryPasswordGuessing is the event category for an address locked
// out of a password gate after too many wrong passwords.
const CategoryPasswordGuessing = "Password guessing"

// CategoryRateLimited is the event category for requests over a site's
// per-IP rate limit.
const CategoryRateLimited = "Rate limit exceeded"

// AccessRule blocks, checks or always allows requests, for one site or for
// all sites (Site == ""). Kind says what it matches: an IP address or range
// (CIDR), a country (Country) or, for the other kinds, Value.
type AccessRule struct {
	ID        int64      `json:"id"`
	Site      string     `json:"site"`
	CIDR      string     `json:"cidr"`    // normalised prefix, e.g. "203.0.113.7/32"
	Country   string     `json:"country"` // ISO code for a country rule, e.g. "DE"
	Kind      string     `json:"kind"`
	Value     string     `json:"value"`
	Action    string     `json:"action"`
	Note      string     `json:"note"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"` // nil: never
	// Preset is the ID of the ready-made rule this comes from; such rules
	// aren't stored (see PresetRules).
	Preset string `json:"preset,omitempty"`
}

// Expired reports whether the rule has an expiry in the past.
func (a AccessRule) Expired(now time.Time) bool {
	return a.ExpiresAt != nil && !a.ExpiresAt.After(now)
}

// AccessRules returns all access rules, newest first.
func (d *DB) AccessRules(ctx context.Context) ([]AccessRule, error) {
	rows, err := d.sql.QueryContext(ctx, "SELECT "+accessCols+" FROM access_rules ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessRule
	for rows.Next() {
		a, err := scanAccessRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const accessCols = `id, site, cidr, country, kind, value, action, note, created_by, created_at, expires_at`

func scanAccessRule(r scanner) (AccessRule, error) {
	var a AccessRule
	var created, expires int64
	if err := r.Scan(&a.ID, &a.Site, &a.CIDR, &a.Country, &a.Kind, &a.Value, &a.Action, &a.Note, &a.CreatedBy, &created, &expires); err != nil {
		return a, err
	}
	if a.Kind == "" { // IP and country rules don't store their kind
		a.Kind = AccessKindIP
		if a.Country != "" {
			a.Kind = AccessKindCountry
		}
	}
	a.CreatedAt = time.Unix(created, 0)
	if expires > 0 {
		t := time.Unix(expires, 0)
		a.ExpiresAt = &t
	}
	return a, nil
}

// SaveAccessRule adds a rule. A rule for the same site and target is
// replaced, so adding an address twice updates it instead of duplicating it.
func (d *DB) SaveAccessRule(ctx context.Context, a AccessRule) (int64, error) {
	kind, value := a.Kind, a.Value
	if kind == AccessKindIP || kind == AccessKindCountry || kind == "" {
		kind, value = "", ""
	} else {
		a.CIDR, a.Country = "", ""
	}
	var expires int64
	if a.ExpiresAt != nil {
		expires = a.ExpiresAt.Unix()
	}
	now := time.Now().Unix()
	var id int64
	err := d.sql.QueryRowContext(ctx, `SELECT id FROM access_rules WHERE site = ? AND cidr = ? AND country = ? AND kind = ? AND value = ?`, a.Site, a.CIDR, a.Country, kind, value).Scan(&id)
	switch {
	case err == nil:
		_, err = d.sql.ExecContext(ctx, `UPDATE access_rules SET action = ?, note = ?, created_by = ?, created_at = ?, expires_at = ? WHERE id = ?`,
			a.Action, a.Note, a.CreatedBy, now, expires, id)
		return id, err
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	res, err := d.sql.ExecContext(ctx, `INSERT INTO access_rules(site, cidr, country, kind, value, action, note, created_by, created_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, a.Site, a.CIDR, a.Country, kind, value, a.Action, a.Note, a.CreatedBy, now, expires)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// AccessRule returns one rule.
func (d *DB) AccessRule(ctx context.Context, id int64) (AccessRule, error) {
	a, err := scanAccessRule(d.sql.QueryRowContext(ctx, "SELECT "+accessCols+" FROM access_rules WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// DeleteAccessRule removes a rule.
func (d *DB) DeleteAccessRule(ctx context.Context, id int64) error {
	res, err := d.sql.ExecContext(ctx, `DELETE FROM access_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- block pages ----------

// BlockPage is the text of the page visitors see when a request is blocked.
// Empty fields use HostWall's default text.
type BlockPage struct {
	Title   string `json:"title"`
	Message string `json:"message"`
	Contact string `json:"contact"` // an email address or an http(s) URL; optional
}

// DefaultBlockPage is the text used where no custom text is set.
var DefaultBlockPage = BlockPage{
	Title:   "Request blocked",
	Message: "This request was blocked by the website's security system because it looked like an attack.",
}

// Empty reports whether the page has no custom text.
func (b BlockPage) Empty() bool { return b.Title == "" && b.Message == "" && b.Contact == "" }

// KeyBlockPages stores custom block pages as JSON: site domain -> page, with
// "" for the page used by every site without its own.
const KeyBlockPages = "block_pages"

// BlockPages returns the custom block pages.
func (d *DB) BlockPages(ctx context.Context) (map[string]BlockPage, error) {
	out := map[string]BlockPage{}
	v, err := d.Setting(ctx, KeyBlockPages)
	if err != nil || v == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return map[string]BlockPage{}, err
	}
	return out, nil
}

// SaveBlockPage stores the block page for a site ("" for all sites). An
// empty page removes the customisation.
func (d *DB) SaveBlockPage(ctx context.Context, site string, p BlockPage) error {
	pages, err := d.BlockPages(ctx)
	if err != nil {
		return err
	}
	if p.Empty() {
		delete(pages, site)
	} else {
		pages[site] = p
	}
	if len(pages) == 0 {
		return d.DeleteSetting(ctx, KeyBlockPages)
	}
	data, err := json.Marshal(pages)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, KeyBlockPages, string(data))
}
