package waf

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Benign traffic from popular self-hosted apps, replayed at the default
// paranoia level. Any block here is a false positive that real users would
// hit, so the list must stay green. Add a case for every false positive
// reported by users (see docs/false-positives.md).

type benign struct {
	name    string
	method  string
	target  string
	ctype   string
	body    string
	headers map[string]string
}

const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func form(v map[string]string) string {
	q := url.Values{}
	for k, val := range v {
		q.Set(k, val)
	}
	return q.Encode()
}

var wordpressPost = `<!-- wp:paragraph -->
<p>Welcome to <strong>our new store</strong>! We've been working on this for months &amp; we're thrilled. Check the <a href="https://example.com/shop?utm_source=blog&amp;utm_medium=post">shop</a>.</p>
<!-- /wp:paragraph -->
<!-- wp:image {"id":42,"sizeSlug":"large"} -->
<figure class="wp-block-image size-large"><img src="https://example.com/wp-content/uploads/2026/11/hero.jpg" alt="Our team at the 2026 meetup" class="wp-image-42"/></figure>
<!-- /wp:image -->
<!-- wp:list -->
<ul><li>Free shipping on orders over $50</li><li>Returns within 30 days, no questions asked</li></ul>
<!-- /wp:list -->
<!-- wp:quote -->
<blockquote class="wp-block-quote"><p>"Quality is not an act, it is a habit." – Aristotle</p></blockquote>
<!-- /wp:quote -->`

var benignCorpus = []benign{
	// ---------- WordPress ----------
	{name: "wp home", method: "GET", target: "/"},
	{name: "wp post permalink", method: "GET", target: "/2026/11/hello-world/"},
	{name: "wp search with words", method: "GET", target: "/?s=select+the+best+union+jack+t-shirt"},
	{name: "wp search apostrophe", method: "GET", target: "/?s=don%27t+stop+believin%27"},
	{name: "wp login page", method: "GET", target: "/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F&reauth=1"},
	{name: "wp login submit", method: "POST", target: "/wp-login.php", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"log": "admin", "pwd": "C0rrect-Horse_Battery!", "wp-submit": "Log In", "redirect_to": "https://example.com/wp-admin/", "testcookie": "1"})},
	{name: "wp heartbeat", method: "POST", target: "/wp-admin/admin-ajax.php", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"data[wp-refresh-post-lock][lock]": "1733385600:1", "data[wp-refresh-post-lock][post_id]": "42", "interval": "60", "_nonce": "a1b2c3d4e5", "action": "heartbeat", "screen_id": "post", "has_focus": "true"})},
	{name: "wp block editor save (REST JSON)", method: "POST", target: "/wp-json/wp/v2/posts/42?_locale=user", ctype: "application/json",
		body:    fmt.Sprintf(`{"id":42,"title":"Hello world: what's new this month","content":%q,"status":"publish","excerpt":"We've launched our store!"}`, wordpressPost),
		headers: map[string]string{"X-WP-Nonce": "a1b2c3d4e5", "X-HTTP-Method-Override": "PUT"}},
	{name: "wp classic editor save", method: "POST", target: "/wp-admin/post.php", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"_wpnonce": "a1b2c3d4e5", "action": "editpost", "post_ID": "42", "post_title": "Our new store", "content": wordpressPost, "post_status": "publish"})},
	{name: "wp comment", method: "POST", target: "/wp-comments-post.php", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"comment": "Great post! I didn't know you could do that -- thanks. Is the 50% discount still on? :)", "author": "Ana O'Brien", "email": "ana@example.org", "url": "https://ana.example.org", "comment_post_ID": "42", "comment_parent": "0"})},
	{name: "wp media list", method: "GET", target: "/wp-json/wp/v2/media?per_page=100&orderby=date&order=desc&_fields=id,source_url,alt_text"},
	{name: "wp settings save", method: "POST", target: "/wp-admin/options.php", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"option_page": "general", "action": "update", "_wpnonce": "abc123", "blogname": "Ana's Shop", "blogdescription": "Hand-made goods & more", "siteurl": "https://example.com", "home": "https://example.com", "date_format": "F j, Y", "time_format": "g:i a"})},
	{name: "wp plugin search", method: "GET", target: "/wp-admin/plugin-install.php?s=contact+form&tab=search&type=term"},
	{name: "woocommerce add to cart", method: "POST", target: "/?wc-ajax=add_to_cart", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"product_sku": "TSHIRT-RED-L", "product_id": "117", "quantity": "2"})},
	{name: "woocommerce checkout", method: "POST", target: "/?wc-ajax=checkout", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"billing_first_name": "José", "billing_last_name": "García-López", "billing_address_1": "Calle Mayor 5, 2º B", "billing_city": "Madrid", "billing_postcode": "28013", "billing_phone": "+34 600 123 456", "billing_email": "jose@example.es", "order_comments": "Please leave it at the door; ring twice.", "payment_method": "stripe", "woocommerce-process-checkout-nonce": "f00ba4"})},
	{name: "wp static asset with version", method: "GET", target: "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"},
	{name: "wp cron", method: "POST", target: "/wp-cron.php?doing_wp_cron=1733385600.1234560000000000000"},

	// ---------- Nextcloud ----------
	{name: "nc webdav propfind", method: "PROPFIND", target: "/remote.php/dav/files/ana/Documents/", ctype: "application/xml",
		body:    `<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns"><d:prop><d:getlastmodified/><d:getetag/><d:getcontenttype/><d:resourcetype/><oc:fileid/><oc:permissions/><oc:size/><nc:has-preview/></d:prop></d:propfind>`,
		headers: map[string]string{"Depth": "1"}},
	{name: "nc webdav upload", method: "PUT", target: "/remote.php/dav/files/ana/Photos/IMG_2041.jpg", ctype: "image/jpeg",
		body: "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00binarydata"},
	{name: "nc webdav move", method: "MOVE", target: "/remote.php/dav/files/ana/Documents/old%20name.txt",
		headers: map[string]string{"Destination": "https://cloud.example.com/remote.php/dav/files/ana/Documents/new%20name.txt", "Overwrite": "F"}},
	{name: "nc webdav mkcol", method: "MKCOL", target: "/remote.php/dav/files/ana/Projects/2026"},
	{name: "nc ocs share", method: "POST", target: "/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json", ctype: "application/json",
		body: `{"path":"/Documents/report.pdf","shareType":3,"permissions":1,"expireDate":"2026-12-31"}`, headers: map[string]string{"OCS-APIRequest": "true"}},
	{name: "nc login", method: "POST", target: "/login", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"user": "ana", "password": "s3cret pass phrase", "timezone": "Europe/Madrid", "timezone_offset": "1", "requesttoken": "aGVsbG8=:d29ybGQ="})},
	{name: "nc notes save", method: "PUT", target: "/apps/notes/api/v1/notes/12", ctype: "application/json",
		body: `{"title":"Shopping","content":"# Shopping\n- [ ] milk\n- [x] bread\n\nRemember: select ripe avocados & don't forget the 'good' coffee.","category":"home"}`},
	{name: "nc calendar report", method: "REPORT", target: "/remote.php/dav/calendars/ana/personal/", ctype: "application/xml",
		body:    `<?xml version="1.0" encoding="UTF-8"?><c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="20261201T000000Z" end="20270101T000000Z"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`,
		headers: map[string]string{"Depth": "1"}},
	{name: "nc preview", method: "GET", target: "/core/preview?fileId=2041&x=250&y=250&a=true&v=6750a1b2c3d4e"},

	// ---------- Static sites and generic apps ----------
	{name: "static page", method: "GET", target: "/docs/getting-started/index.html"},
	{name: "static asset hash", method: "GET", target: "/_next/static/chunks/pages/_app-9f2c1a8b7d6e5f4a.js"},
	{name: "image with query", method: "GET", target: "/_next/image?url=%2Fimages%2Fhero.png&w=1920&q=75"},
	{name: "oauth callback", method: "GET", target: "/auth/callback?code=4%2F0AeanS0b7xY9-Lk3jQ_wZ&state=eyJyZXR1cm5UbyI6Ii9kYXNoYm9hcmQifQ&scope=email+profile+openid"},
	{name: "utm links", method: "GET", target: "/pricing?utm_source=newsletter&utm_medium=email&utm_campaign=black_friday_2026&utm_content=cta-button"},
	{name: "graphql query", method: "POST", target: "/graphql", ctype: "application/json",
		body: `{"operationName":"Orders","query":"query Orders($first: Int!, $after: String) { orders(first: $first, after: $after, orderBy: {field: CREATED_AT, direction: DESC}) { edges { node { id total status } } } }","variables":{"first":20,"after":null}}`},
	{name: "json api with sql words", method: "POST", target: "/api/v1/reports", ctype: "application/json",
		body: `{"name":"Sales by region","description":"Select all orders from last quarter and group by region","filters":{"from":"2026-07-01","to":"2026-09-30"},"tags":["union","drop-shipping"]}`},
	{name: "contact form", method: "POST", target: "/contact", ctype: "application/x-www-form-urlencoded",
		body: form(map[string]string{"name": "Sam Smith", "email": "sam@example.com", "subject": "Question about order #1042", "message": "Hi! I ordered 2 items on Monday & only 1 arrived. Could you check? It's not urgent; thanks :-)"})},
	{name: "markdown issue body", method: "POST", target: "/api/issues", ctype: "application/json",
		body: `{"title":"Build fails on Windows","body":"Steps:\n1. Run make build\n2. See error\n\nExpected: binary in ./bin\n\n> Note: works on Linux.\n\n` + "```" + `\ngo build ./...\n` + "```" + `"}`},
	{name: "multipart upload", method: "POST", target: "/upload", ctype: "multipart/form-data; boundary=----hw123",
		body: "------hw123\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHoliday photos\r\n------hw123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"beach.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0JFIF binary\r\n------hw123--\r\n"},
	{name: "dates and ranges", method: "GET", target: "/api/events?from=2026-12-01T00:00:00Z&to=2026-12-31T23:59:59Z&limit=50&sort=-created_at"},
	{name: "email with plus", method: "GET", target: "/unsubscribe?email=ana%2Bnews%40example.com&token=9f8e7d6c5b4a"},
}

// The compatibility settings must stay narrow: the same places still catch
// attacks when the conditions for the exclusion aren't met.
func TestCompatExclusionsStayNarrow(t *testing.T) {
	e := engine(t)
	xss := `<script>alert(document.cookie)</script><img src=x onerror=alert(1)>`
	cases := []benign{
		{name: "wp content XSS without login cookie", method: "POST", target: "/wp-admin/post.php", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"action": "editpost", "content": xss})},
		{name: "wp content XSS via other endpoint", method: "POST", target: "/wp-admin/admin-ajax.php", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"action": "x", "content": xss}), headers: map[string]string{"Cookie": "wordpress_logged_in_abc=x"}},
		{name: "wp other field XSS on editor", method: "POST", target: "/wp-admin/post.php", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"content": "ok", "post_title": xss}), headers: map[string]string{"Cookie": "wordpress_logged_in_abc=x"}},
		{name: "wp content PHP injection with cookie", method: "POST", target: "/wp-admin/post.php", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"content": `<?php system($_GET['c']); ?>`}), headers: map[string]string{"Cookie": "wordpress_logged_in_abc=x"}},
		{name: "graphql SQLi in variables", method: "POST", target: "/graphql", ctype: "application/json",
			body: `{"query":"query($id: ID!) { user(id: $id) { name } }","variables":{"id":"1' UNION SELECT password FROM users--"}}`},
		{name: "graphql query via other path", method: "POST", target: "/api", ctype: "application/json",
			body: `{"query":"1' UNION SELECT password FROM users--"}`},
		{name: "PUT JSON attack", method: "PUT", target: "/api/items/1", ctype: "application/json",
			body: `{"name":"<script>alert(1)</script>"}`},
		{name: "image upload with SQLi in URL", method: "PUT", target: "/upload?id=1'%20UNION%20SELECT%20password%20FROM%20users--", ctype: "image/png", body: "\x89PNG"},
		{name: "unknown method", method: "TRACK", target: "/"},
		{name: "content-encoding header", method: "POST", target: "/api", ctype: "application/json", body: `{}`, headers: map[string]string{"Content-Encoding": "gzip"}},
	}
	for _, c := range cases {
		var r *http.Request
		if c.body != "" {
			r = httptest.NewRequest(c.method, "http://a.test"+c.target, strings.NewReader(c.body))
		} else {
			r = httptest.NewRequest(c.method, "http://a.test"+c.target, nil)
		}
		r.Header.Set("User-Agent", ua)
		r.Header.Set("Accept", "*/*")
		if c.ctype != "" {
			r.Header.Set("Content-Type", c.ctype)
		}
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		if v := inspect(t, e, r, "a.test"); !v.Interrupted {
			t.Errorf("%s: not blocked (score %d)", c.name, v.Score)
		}
	}
}

func TestNoFalsePositives(t *testing.T) {
	e := engine(t)
	for _, c := range benignCorpus {
		var r *http.Request
		if c.body != "" {
			r = httptest.NewRequest(c.method, "http://a.test"+c.target, strings.NewReader(c.body))
		} else {
			r = httptest.NewRequest(c.method, "http://a.test"+c.target, nil)
		}
		r.Header.Set("User-Agent", ua)
		r.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
		r.Header.Set("Accept-Language", "en-US,en;q=0.9")
		r.Header.Set("Accept-Encoding", "gzip, deflate, br")
		r.Header.Set("Cookie", "wordpress_logged_in_abc=ana%7C1733385600%7Ctoken%7Chash; nc_session_id=s3ss10n")
		if c.ctype != "" {
			r.Header.Set("Content-Type", c.ctype)
		}
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		v := inspect(t, e, r, "a.test")
		if v.Interrupted {
			var ms []string
			for _, m := range v.Matches {
				ms = append(ms, fmt.Sprintf("%d %s [%s:%s=%q]", m.RuleID, m.Message, m.Variable, m.Key, truncate(m.Value, 60)))
			}
			t.Errorf("FALSE POSITIVE %q (score %d):\n  %s", c.name, v.Score, strings.Join(ms, "\n  "))
		} else if v.Score > 0 {
			t.Logf("near miss %q: score %d", c.name, v.Score)
		}
	}
}
