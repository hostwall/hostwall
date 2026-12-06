package dashboard

import (
	"net/http"
	"testing"
)

func TestDetectApp(t *testing.T) {
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	cases := []struct {
		want   string
		header http.Header
		body   string
	}{
		{"wordpress", h(), `<meta name="generator" content="WordPress 6.8" />`},
		{"wordpress", h("X-Redirect-By", "WordPress", "Location", "https://example.com/"), ""},
		{"wordpress", h("Link", `<https://example.com/wp-json/>; rel="https://api.w.org/"`), ""},
		{"magento", h(), `<script type="text/x-magento-init">{"*":{}}</script>`},
		{"magento", h("X-Magento-Tags", "store,cms_b"), ""},
		{"drupal", h("X-Generator", "Drupal 11 (https://www.drupal.org)"), ""},
		{"drupal", h(), `<script type="application/json" data-drupal-selector="drupal-settings-json">{}</script>`},
		{"joomla", h(), `<meta name="generator" content="Joomla! - Open Source Content Management">`},
		{"prestashop", h("Set-Cookie", "PrestaShop-a1b2=def; path=/"), ""},
		{"prestashop", h(), `<script>var prestashop = {"cart":{}};</script>`},
		{"opencart", h("Set-Cookie", "OCSESSID=abc; path=/"), ""},
		{"opencart", h(), `<link href="catalog/view/theme/default/stylesheet/stylesheet.css" rel="stylesheet">`},
		{"laravel", h("Set-Cookie", "XSRF-TOKEN=a; path=/", "Set-Cookie", "laravel_session=b; path=/; httponly"), ""},
		{"nextcloud", h("Set-Cookie", "__Host-nc_sameSiteCookielax=true; path=/"), ""},
		{"", h("Server", "nginx"), `<html><body>Plain site about laravel, nextcloud and wordpress</body></html>`},
	}
	for _, c := range cases {
		if got := detectApp(c.header, []byte(c.body)); got != c.want {
			t.Errorf("want %q, got %q for %v %q", c.want, got, c.header, c.body)
		}
	}
}
