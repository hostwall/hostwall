package waf

import (
	"fmt"
	"strings"

	"github.com/hostwall/hostwall/internal/feeds"
	"github.com/hostwall/hostwall/internal/geoip"
	"github.com/hostwall/hostwall/internal/storage"
)

type category struct {
	name    string
	summary string
	low     int // first rule ID
	high    int // last rule ID
	rank    int // lower wins when several categories match
}

// Categories by OWASP CRS rule file. Order of rank: the most specific
// attack type is shown first.
var categories = []category{
	{"SQL injection", "The request contains SQL code that could change a database query, for example to read or delete data.", 942000, 942999, 1},
	{"Cross-site scripting (XSS)", "The request contains script or HTML that could run in other visitors' browsers.", 941000, 941999, 2},
	{"Command injection", "The request contains operating-system commands that could run on your server.", 932000, 932999, 3},
	{"PHP code injection", "The request contains PHP code or PHP functions that could run on your server.", 933000, 933999, 4},
	{"Java attack", "The request contains a Java or template-engine attack, such as Log4Shell or deserialization.", 944000, 944999, 5},
	{"Code injection", "The request contains code for Node.js, Python, Ruby or another runtime, or tries server-side request forgery.", 934000, 934999, 6},
	{"Path traversal", "The request tries to read files outside the website, for example /etc/passwd or configuration files.", 930000, 930999, 7},
	{"Remote file inclusion", "The request tries to make the application load a file or URL from another server.", 931000, 931999, 8},
	{"Session fixation", "The request tries to force a session ID onto a visitor.", 943000, 943999, 9},
	{"Scanner or attack tool", "The request came from a known security scanner or attack tool.", 913000, 913999, 10},
	{"HTTP protocol attack", "The request uses HTTP tricks such as request smuggling, header injection or response splitting.", 921000, 921999, 11},
	{"Multipart attack", "The request's file-upload format is malformed in a way used to slip past security checks.", 922000, 922999, 12},
	{"Protocol violation", "The request breaks HTTP rules in a way that real browsers don't, which is common in attacks and broken bots.", 920000, 920999, 13},
	{"Method not allowed", "The request uses an HTTP method that isn't allowed.", 911000, 911999, 14},
	{"Sensitive file access", "The request asked for a file that should never be served: a settings file with passwords, a log, a backup, an install folder, or a script in an upload folder.", 10200000, 10208999, 0},
	{"User enumeration", "The request tried to list the site's user names, which attackers use to guess passwords.", 10209000, 10209999, 0},
	{"Malformed request body", "The request body could not be parsed (invalid JSON, XML or form data).", 200002, 200003, 15},
}

func lookup(id int) (category, bool) {
	for _, c := range categories {
		if id >= c.low && id <= c.high {
			return c, true
		}
	}
	return category{}, false
}

// categoryOf names an event by the category with the most matching rules;
// ties go to the more specific attack type.
func categoryOf(matches []storage.Match, interruptRule int) string {
	counts := map[string]int{}
	byName := map[string]category{}
	for _, m := range matches {
		if c, ok := lookup(m.RuleID); ok {
			counts[c.name]++
			byName[c.name] = c
		}
	}
	best, bestCount := category{rank: 1 << 30}, 0
	for name, n := range counts {
		c := byName[name]
		if n > bestCount || (n == bestCount && c.rank < best.rank) {
			best, bestCount = c, n
		}
	}
	if best.name == "" {
		if c, ok := lookup(interruptRule); ok {
			return c.name
		}
		return "Suspicious request"
	}
	return best.name
}

// Explanation is a plain-English description of an event.
type Explanation struct {
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Details []string `json:"details"`
	Advice  string   `json:"advice"`
}

// Explain describes why a request was blocked (or would have been).
func Explain(e storage.Event) Explanation {
	ex := Explanation{Title: e.Category}
	if e.Category == storage.CategoryRateLimited {
		per := e.Details.RatePer
		if per == "" {
			per = "minute"
		}
		if e.Details.RatePath != "" {
			ex.Summary = fmt.Sprintf("The address %s sent more than %d requests a %s to %s, the limit for that path.", e.ClientIP, e.Details.RateLimit, per, e.Details.RatePath)
		} else {
			ex.Summary = fmt.Sprintf("The address %s sent more than %d requests in one minute, the limit for this site.", e.ClientIP, e.Details.RateLimit)
		}
		ex.Details = []string{fmt.Sprintf("Only the first request over the limit is recorded each %s; the rest are refused the same way.", per)}
		if e.Action == storage.ActionMonitored {
			ex.Advice = "The site is in monitor mode, so the requests were allowed. If this is a real visitor or a service you use, raise the rate limit in the site's settings or always allow the address."
		} else {
			ex.Advice = fmt.Sprintf("The address can send requests again when the next %s starts. If it's a service you trust, always allow it on the Access page or raise the rate limit.", per)
		}
		return ex
	}
	switch e.Category {
	case storage.CategoryFakeBot:
		ex.Summary = fmt.Sprintf("The request said it came from %s, but the address %s doesn't belong to it.", e.Details.Bot, e.ClientIP)
		ex.Details = []string{"Real search engine crawlers come from addresses whose reverse DNS names belong to the search engine. This one didn't, so it's someone pretending, usually a scraper or scanner hoping to be let through.", "Only the first request from the address each minute is recorded."}
		ex.Advice = "Nothing to do: real crawlers are still let in. If you need to allow such requests, set fake bots to allow in the site's settings."
		return ex
	case storage.CategoryAICrawler:
		ex.Summary = fmt.Sprintf("%s is an AI crawler, and this site blocks AI crawlers.", e.Details.Bot)
		ex.Details = []string{"Only the first request from the address each minute is recorded."}
		ex.Advice = "To let AI crawlers read the site, allow them in the site's settings."
		return ex
	case storage.CategorySEOBot:
		ex.Summary = fmt.Sprintf("%s is an SEO crawler, and this site blocks SEO crawlers.", e.Details.Bot)
		ex.Details = []string{"Only the first request from the address each minute is recorded."}
		ex.Advice = "To let SEO tools crawl the site, allow them in the site's settings."
		return ex
	}
	if e.Details.AccessRule != 0 || strings.HasSuffix(e.Category, "on block list") {
		return explainAccess(e, ex)
	}
	if c, ok := categoryByName(e.Category); ok {
		ex.Summary = c.summary
	} else {
		ex.Summary = "The request matched security rules for suspicious traffic."
	}
	seen := map[string]bool{}
	for _, m := range e.Details.Matches {
		where := describeLocation(m)
		line := m.Message
		if where != "" {
			line = fmt.Sprintf("%s — in %s", m.Message, where)
		}
		if m.Value != "" && !strings.Contains(where, m.Value) {
			line += fmt.Sprintf(": %q", m.Value)
		}
		if !seen[line] {
			seen[line] = true
			ex.Details = append(ex.Details, fmt.Sprintf("Rule %d: %s", m.RuleID, line))
		}
	}
	if e.Score > 0 {
		ex.Details = append(ex.Details, fmt.Sprintf("Anomaly score %d (blocking threshold 5).", e.Score))
	}
	switch e.Action {
	case storage.ActionMonitored:
		ex.Advice = "The site is in monitor mode, so this request was allowed. If it was a real visitor or your own app, choose \"Allow this\" so it won't be blocked when you switch to block mode."
	default:
		ex.Advice = "If this was a real visitor or your own app, choose \"Allow this\" to create a narrow exception."
	}
	return ex
}

// explainAccess describes a request refused by an IP block rule.
func explainAccess(e storage.Event, ex Explanation) Explanation {
	where := "all sites"
	if e.Details.AccessSite != "" {
		where = e.Details.AccessSite
	}
	monitored := "The site is in monitor mode, so this request was allowed. It will be refused once the site is in block mode."
	if v := e.Details.AccessValue; v != "" {
		switch e.Details.AccessKind {
		case storage.AccessKindFeed, storage.AccessKindDNSBL:
			list := v
			if f, ok := feeds.FeedByID(v); ok {
				list = f.Name
			}
			ex.Summary = fmt.Sprintf("The visitor's IP address %s is on %s, a public list of attacking addresses.", e.ClientIP, list)
			ex.Details = []string{fmt.Sprintf("Ready-made rule: threat list %s on %s.", list, where)}
			ex.Advice = "To let this visitor in, add an \"Always allow\" rule for their address, or turn the ready-made rule off on the Access page."
		case storage.AccessKindASN:
			ex.Summary = fmt.Sprintf("The visitor's IP address %s belongs to network AS%s, which is on your block list.", e.ClientIP, v)
			ex.Details = []string{fmt.Sprintf("Access rule: block network AS%s on %s.", v, where)}
			ex.Advice = "To let this visitor in, add an \"Always allow\" rule for their address, or remove the network rule on the Access page."
		case storage.AccessKindHost:
			name := e.Details.AccessHost
			if name == "" {
				name = "a name"
			}
			ex.Summary = fmt.Sprintf("The visitor's address %s has the hostname %s, which is under %s on your block list.", e.ClientIP, name, v)
			ex.Details = []string{fmt.Sprintf("Access rule: block hostname %s on %s.", v, where), "The hostname is the address's reverse DNS name, confirmed by looking the name up again, so it can't be faked."}
			ex.Advice = "To let this visitor in, add an \"Always allow\" rule for their address, or remove the hostname rule on the Access page."
		case storage.AccessKindAgent:
			ex.Summary = fmt.Sprintf("The request's user agent contains %q, which is on your block list.", v)
			ex.Details = []string{fmt.Sprintf("Access rule: block user agent %q on %s.", v, where)}
			ex.Advice = "If a real visitor or tool needs in, make the rule's text more specific, or remove it on the Access page."
		case storage.AccessKindPath:
			ex.Summary = fmt.Sprintf("Requests for %s are on your block list.", v)
			ex.Details = []string{fmt.Sprintf("Access rule: block %s and everything below it on %s.", v, where)}
			ex.Advice = "To reach this path yourself, add an \"Always allow\" rule for your address, or remove the path rule on the Access page."
		}
		if ex.Summary != "" {
			if p, ok := storage.AccessPresetByID(e.Details.AccessPreset); ok {
				ex.Details[0] = fmt.Sprintf("Ready-made rule %q, on for %s.", p.Name, where)
				ex.Advice = "To let these requests through, turn the ready-made rule off or limit it to other sites on the Access rules page, or always allow the visitor's address."
			}
			if e.Action == storage.ActionMonitored {
				ex.Advice = monitored
			}
			return ex
		}
	}
	if cc := e.Details.AccessCountry; cc != "" {
		ex.Summary = fmt.Sprintf("The visitor's IP address %s is in %s, a country on your block list.", e.ClientIP, geoip.Name(cc))
		ex.Details = []string{fmt.Sprintf("Access rule: block %s (%s) on %s.", geoip.Name(cc), cc, where)}
		if e.Action == storage.ActionMonitored {
			ex.Advice = "The site is in monitor mode, so this request was allowed. It will be refused once the site is in block mode."
		} else {
			ex.Advice = "To let this visitor in, add an \"Always allow\" rule for their address, or remove the country rule on the Access page."
		}
		return ex
	}
	ex.Summary = fmt.Sprintf("The visitor's IP address %s is on your block list.", e.ClientIP)
	if e.Details.AccessCIDR != "" {
		ex.Details = []string{fmt.Sprintf("Access rule: block %s on %s.", e.Details.AccessCIDR, where)}
	}
	if e.Action == storage.ActionMonitored {
		ex.Advice = "The site is in monitor mode, so this request was allowed. It will be refused once the site is in block mode."
	} else {
		ex.Advice = "To let this address in again, remove the rule on the Access page."
	}
	return ex
}

func categoryByName(name string) (category, bool) {
	for _, c := range categories {
		if c.name == name {
			return c, true
		}
	}
	return category{}, false
}

func describeLocation(m storage.Match) string {
	switch m.Variable {
	case "":
		return ""
	case "ARGS", "ARGS_GET", "ARGS_POST":
		if m.Key != "" {
			return fmt.Sprintf("parameter %q", m.Key)
		}
		return "a parameter"
	case "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		return "a parameter name"
	case "REQUEST_COOKIES":
		return fmt.Sprintf("cookie %q", m.Key)
	case "REQUEST_COOKIES_NAMES":
		return "a cookie name"
	case "REQUEST_HEADERS":
		return fmt.Sprintf("header %q", m.Key)
	case "REQUEST_HEADERS_NAMES":
		return "a header name"
	case "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_FILENAME", "REQUEST_BASENAME":
		return "the URL path"
	case "REQUEST_BODY":
		return "the request body"
	case "FILES", "FILES_NAMES":
		return "an uploaded file name"
	case "XML":
		return "the XML body"
	case "REQUEST_LINE":
		return "the request line"
	case "REQUEST_METHOD":
		return "the HTTP method"
	case "REQUEST_PROTOCOL":
		return "the HTTP version"
	}
	if m.Key != "" {
		return fmt.Sprintf("%s:%s", m.Variable, m.Key)
	}
	return m.Variable
}

// ExceptionScope is how wide an "allow this" exception should be.
type ExceptionScope string

// Exception scopes, from narrowest to widest.
const (
	ScopeParam    ExceptionScope = "param"     // this rule, this field, this path
	ScopeRulePath ExceptionScope = "rule_path" // this rule, this path
	ScopeRuleSite ExceptionScope = "rule_site" // this rule, whole site
)

// ExceptionsFor builds the exceptions that would allow an event's request.
// For ScopeParam, a match whose field can't be named safely falls back to
// ScopeRulePath for that rule.
func ExceptionsFor(e storage.Event, scope ExceptionScope) ([]storage.Exception, error) {
	path := e.URI
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	switch scope {
	case ScopeParam, ScopeRulePath:
		if !ValidExceptionPath(path) {
			return nil, fmt.Errorf("the path %q can't be used in an exception; use the whole-site scope", path)
		}
	case ScopeRuleSite:
		path = ""
	default:
		return nil, fmt.Errorf("unknown scope %q", scope)
	}
	seen := map[string]bool{}
	var out []storage.Exception
	for _, m := range e.Details.Matches {
		ex := storage.Exception{Site: e.Site, RuleID: m.RuleID, Path: path, EventID: e.ID}
		if scope == ScopeParam && m.Variable != "" {
			target := m.Variable
			if m.Key != "" {
				target += ":" + m.Key
			}
			if ValidExceptionTarget(target) && m.Key != "" {
				ex.Target = target
			}
		}
		k := fmt.Sprintf("%d|%s|%s", ex.RuleID, ex.Path, ex.Target)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, ex)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("this event has no rules that can be excepted")
	}
	return out, nil
}
