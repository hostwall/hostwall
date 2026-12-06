package dashboard

import (
	"bytes"
	"net/http"
	"strings"
)

// appSign is one way to recognise an app from its home page.
type appSign struct {
	app    string
	header string // header name; "" checks the body
	text   string // lower-case text the header value or body contains
}

// appSigns are checked in order; the first app with a match wins. Body
// checks look for markup the app writes itself, not text a page could
// mention in passing.
var appSigns = []appSign{
	{"wordpress", "X-Redirect-By", "wordpress"},
	{"wordpress", "Link", "api.w.org"},
	{"wordpress", "", `content="wordpress`},
	{"wordpress", "", "/wp-content/"},
	{"wordpress", "", "/wp-includes/"},
	{"magento", "X-Magento-Tags", ""},
	{"magento", "X-Magento-Cache-Debug", ""},
	{"magento", "", "text/x-magento-init"},
	{"magento", "", "mage/cookies"},
	{"drupal", "X-Generator", "drupal"},
	{"drupal", "X-Drupal-Cache", ""},
	{"drupal", "X-Drupal-Dynamic-Cache", ""},
	{"drupal", "", `content="drupal`},
	{"drupal", "", "drupal-settings-json"},
	{"joomla", "", `content="joomla`},
	{"joomla", "", "/media/system/js/"},
	{"joomla", "", `"joomla-script-options`},
	{"prestashop", "Set-Cookie", "prestashop-"},
	{"prestashop", "", "var prestashop ="},
	{"prestashop", "", `content="prestashop`},
	{"opencart", "Set-Cookie", "ocsessid="},
	{"opencart", "", "catalog/view/theme/"},
	{"opencart", "", "index.php?route=common/"},
	{"nextcloud", "Set-Cookie", "nc_samesitecookie"},
	{"nextcloud", "", "data-requesttoken="},
	{"laravel", "Set-Cookie", "laravel_session="},
}

// detectApp names the app behind a response, or "".
func detectApp(h http.Header, body []byte) string {
	lower := bytes.ToLower(body)
	for _, s := range appSigns {
		if s.header == "" {
			if bytes.Contains(lower, []byte(s.text)) {
				return s.app
			}
			continue
		}
		vals := h.Values(s.header)
		if len(vals) == 0 {
			continue
		}
		if s.text == "" {
			return s.app
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), s.text) {
				return s.app
			}
		}
	}
	return ""
}
