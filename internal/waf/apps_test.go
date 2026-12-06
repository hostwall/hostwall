package waf

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

var (
	appsOnce   sync.Once
	appsEngine *Engine
	appsErr    error
)

// appSites are one test site per app, plus other.test without an app.
var appSites = map[string]string{
	"wordpress":  "wp.test",
	"magento":    "mg.test",
	"drupal":     "dr.test",
	"joomla":     "jm.test",
	"prestashop": "ps.test",
	"opencart":   "oc.test",
	"laravel":    "lv.test",
	"nextcloud":  "nc.test",
}

func appEngine(t *testing.T) *Engine {
	t.Helper()
	appsOnce.Do(func() {
		sites := []SiteRules{{Domain: "other.test", Paranoia: 1}}
		for app, d := range appSites {
			sites = append(sites, SiteRules{Domain: d, Paranoia: 1, App: app})
		}
		appsEngine, appsErr = New(sites, nil, 1<<20)
	})
	if appsErr != nil {
		t.Fatal(appsErr)
	}
	return appsEngine
}

func appRequest(site string, c benign) *http.Request {
	var r *http.Request
	if c.body != "" {
		r = httptest.NewRequest(c.method, "http://"+site+c.target, strings.NewReader(c.body))
	} else {
		r = httptest.NewRequest(c.method, "http://"+site+c.target, nil)
	}
	r.Header.Set("User-Agent", ua)
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if c.ctype != "" {
		r.Header.Set("Content-Type", c.ctype)
	}
	for k, v := range c.headers {
		r.Header.Set(k, v)
	}
	return r
}

func describe(v *Verdict) string {
	var ms []string
	for _, m := range v.Matches {
		ms = append(ms, fmt.Sprintf("%d %s [%s:%s=%q]", m.RuleID, m.Message, m.Variable, m.Key, truncate(m.Value, 60)))
	}
	return fmt.Sprintf("score %d, rule %d:\n  %s", v.Score, v.RuleID, strings.Join(ms, "\n  "))
}

func isAppRule(id int) bool { return id >= 10200000 && id < 10210000 }

func TestAppBlocksSensitiveFiles(t *testing.T) {
	e := appEngine(t)
	cases := map[string][]string{
		"wordpress": {"/wp-config.php", "/wp-config.php.bak", "/blog/wp-config.php~", "/wp-content/uploads/2026/11/shell.php",
			"/wp-content/uploads/x/shell.PHP.jpg", "/wp-content/uploads/a%2Fb.phtml", "/wp-content/debug.log", "/wp-content/uploads/wc-logs/fatal-errors.log"},
		"magento": {"/app/etc/env.php", "/var/log/system.log", "/vendor/autoload.php", "/setup/index.php", "/composer.json", "/auth.json",
			"/magento_version", "/pub/media/downloadable/files/links/a/b/file.zip", "/media/catalog/product/x.php", "/media/import/products.csv"},
		"drupal": {"/sites/default/settings.php", "/sites/default/settings.local.php", "/sites/default/files/evil.php", "/sites/default/private/a.pdf",
			"/CHANGELOG.txt", "/core/CHANGELOG.txt", "/core/modules/user/user.module", "/sites/default/default.services.yml", "/backup.sql", "/composer.lock"},
		"joomla": {"/configuration.php", "/configuration.php.old", "/installation/index.php", "/administrator/logs/error.php",
			"/administrator/manifests/files/joomla.xml", "/images/stories/x.php", "/logs/everything.php"},
		"prestashop": {"/app/config/parameters.php", "/config/settings.inc.php", "/var/logs/prod.log", "/install/index.php", "/img/p/1/shell.php", "/upload/x.phtml"},
		"opencart":   {"/config.php", "/admin/config.php", "/system/storage/logs/error.log", "/install/index.php", "/image/catalog/shell.php"},
		"laravel":    {"/.env", "/.env.backup", "/_ignition/execute-solution", "/storage/logs/laravel.log", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/artisan", "/_debugbar/open"},
		"nextcloud":  {"/data/admin/files/a.txt", "/config/config.php", "/.ocdata", "/occ", "/3rdparty/x", "/lib/base.php"},
	}
	for app, paths := range cases {
		site := appSites[app]
		for _, p := range paths {
			v := inspect(t, e, appRequest(site, benign{method: "GET", target: p}), site)
			if !v.Interrupted || !isAppRule(v.RuleID) || v.Category != "Sensitive file access" {
				t.Errorf("%s %s: want an app block, got interrupted=%v category %q %s", app, p, v.Interrupted, v.Category, describe(v))
			}
			// Only sites with the app get its rules.
			if v := inspect(t, e, appRequest("other.test", benign{method: "GET", target: p}), "other.test"); isAppRule(v.RuleID) {
				t.Errorf("%s %s: app rule on a site without the app", app, p)
			}
		}
	}
}

func TestAppRulesLeaveNormalPagesAlone(t *testing.T) {
	e := appEngine(t)
	cases := map[string][]string{
		"wordpress": {"/", "/wp-login.php", "/wp-content/uploads/2026/11/hero.jpg", "/wp-content/themes/twentytwentyfive/style.css", "/wp-json/wp/v2/posts",
			"/wp-admin/edit.php?author=1", "/?s=config", "/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js"},
		"magento": {"/", "/women/tops.html", "/catalog/product/view/id/42", "/customer/account/login/", "/static/version1733/frontend/Magento/luma/en_US/mage/calendar.css",
			"/media/catalog/product/cache/1/image/700x700/a/b/ab.jpg", "/checkout/cart/", "/rest/V1/guest-carts", "/varieties.html"},
		"drupal": {"/", "/node/12", "/user/login", "/sites/default/files/styles/large/public/2026-11/hero.jpg", "/core/misc/drupal.js",
			"/core/themes/olivero/css/base/base.css", "/blog/install-guide", "/admin/content"},
		"joomla": {"/", "/index.php/blog/12-hello", "/administrator/", "/images/headers/blue-flower.jpg", "/media/system/js/core.min.js", "/component/users/login"},
		"prestashop": {"/", "/3-clothes", "/1-1-hummingbird-printed-t-shirt.html", "/img/p/1/1-home_default.jpg", "/themes/classic/assets/css/theme.css",
			"/admin123abc/index.php?controller=AdminDashboard", "/login", "/content/1-delivery"},
		"opencart": {"/", "/index.php?route=product/product&product_id=42", "/image/catalog/demo/iphone_1.jpg", "/catalog/view/theme/default/stylesheet/stylesheet.css",
			"/admin/index.php?route=common/dashboard&user_token=abc"},
		"laravel":   {"/", "/login", "/dashboard", "/storage/avatars/1.png", "/build/assets/app-4ed993c7.js", "/artisanal-bread", "/environment-report"},
		"nextcloud": {"/", "/login", "/index.php/apps/files/", "/remote.php/dav/files/ana/Photos/", "/ocs/v2.php/apps/notifications/api/v2/notifications", "/.well-known/caldav", "/apps/files/", "/s/AbCdEf123"},
	}
	for app, paths := range cases {
		site := appSites[app]
		for _, p := range paths {
			if v := inspect(t, e, appRequest(site, benign{method: "GET", target: p}), site); v.Interrupted {
				t.Errorf("%s %s blocked: %s", app, p, describe(v))
			}
		}
	}
}

func TestWordPressUserEnumeration(t *testing.T) {
	e := appEngine(t)
	site := appSites["wordpress"]
	blocked := []benign{
		{name: "REST user list", method: "GET", target: "/wp-json/wp/v2/users"},
		{name: "REST user by id", method: "GET", target: "/wp-json/wp/v2/users/1"},
		{name: "REST user list via rest_route", method: "GET", target: "/?rest_route=/wp/v2/users"},
		{name: "REST user list via encoded rest_route", method: "GET", target: "/index.php?rest_route=%2Fwp%2Fv2%2Fusers"},
		{name: "author number", method: "GET", target: "/?author=1"},
	}
	for _, c := range blocked {
		v := inspect(t, e, appRequest(site, c), site)
		if !v.Interrupted || v.Category != "User enumeration" {
			t.Errorf("%s: want blocked as user enumeration, got %v %q %s", c.name, v.Interrupted, v.Category, describe(v))
		}
	}
	allowed := []benign{
		{name: "block editor author list", method: "GET", target: "/wp-json/wp/v2/users?context=edit&who=authors&per_page=100",
			headers: map[string]string{"Cookie": "wordpress_logged_in_abc=ana%7C1733385600%7Ctoken%7Chash"}},
		{name: "app with application password", method: "GET", target: "/wp-json/wp/v2/users/me",
			headers: map[string]string{"Authorization": "Basic YW5hOmFiY2QgZWZnaCBpamts"}},
		{name: "admin filter by author", method: "GET", target: "/wp-admin/edit.php?author=2"},
		{name: "author archive by name", method: "GET", target: "/author/ana/"},
	}
	for _, c := range allowed {
		if v := inspect(t, e, appRequest(site, c), site); v.Interrupted {
			t.Errorf("%s blocked: %s", c.name, describe(v))
		}
	}
}

// Rich text that the generic rules block: an embedded video, inline styles
// and event-free HTML that admins paste from other editors.
const richHTML = `<p style="text-align:center"><strong>New season</strong> &ndash; <a href="https://example.com/sale?utm_source=site&amp;utm_medium=banner">shop the sale</a></p>
<iframe width="560" height="315" src="https://www.youtube.com/embed/dQw4w9WgXcQ" title="Product video" frameborder="0" allowfullscreen></iframe>
<p><img src="https://example.com/media/wysiwyg/banner.jpg" alt="Banner" style="width:100%"></p>`

const magentoPageBuilder = `<div data-content-type="row" data-appearance="contained" data-element="main"><div data-enable-parallax="0" data-parallax-speed="0.5" data-background-images="{}" data-element="inner" style="justify-content: flex-start; display: flex; flex-direction: column; background-position: left top; background-size: cover; border-style: none; border-width: 1px; border-radius: 0px; margin: 0px 0px 10px; padding: 10px;"><div data-content-type="html" data-appearance="default" data-element="main">` +
	`<script type="text/x-magento-init">{"*": {"Magento_Ui/js/core/app": {}}}</script>` +
	`{{widget type="Magento\CatalogWidget\Block\Product\ProductsList" show_pager="0" products_count="5" template="Magento_CatalogWidget::product/widget/content/grid.phtml" conditions_encoded="^[` + "`" + `1` + "`" + `:^[` + "`" + `type` + "`" + `:` + "`" + `Magento||CatalogWidget||Model||Rule||Condition||Combine` + "`" + `^]^]"}}</div></div></div>` +
	richHTML

// appAdminSaves are admin editor saves with rich text, each with the app's
// admin session.
func appAdminSaves() map[string][]benign {
	f := "application/x-www-form-urlencoded"
	return map[string][]benign{
		"wordpress": {
			{name: "classic editor with excerpt", method: "POST", target: "/wp-admin/post.php", ctype: f,
				body:    form(map[string]string{"action": "editpost", "post_ID": "42", "content": richHTML, "excerpt": richHTML}),
				headers: map[string]string{"Cookie": "wordpress_logged_in_abc=ana%7C1"}},
			{name: "customizer additional CSS and HTML", method: "POST", target: "/wp-admin/admin-ajax.php", ctype: f,
				body:    form(map[string]string{"wp_customize": "on", "action": "customize_save", "customized": `{"custom_css[twentytwentyfive]":"body{background:url(\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'></svg>\")}","blogdescription":"<em>Fresh</em> coffee"}`}),
				headers: map[string]string{"Cookie": "wordpress_logged_in_abc=ana%7C1"}},
			{name: "custom HTML widget", method: "POST", target: "/wp-admin/admin-ajax.php", ctype: f,
				body:    form(map[string]string{"action": "save-widget", "widget-custom_html[2][title]": "Video", "widget-custom_html[2][content]": richHTML}),
				headers: map[string]string{"Cookie": "wordpress_logged_in_abc=ana%7C1"}},
		},
		"magento": {
			{name: "product save with Page Builder", method: "POST", target: "/admin_x7k2/catalog/product/save/id/42/type/simple/store/0/set/4/back/edit/key/0123456789abcdef0123456789abcdef/", ctype: f,
				body:    form(map[string]string{"form_key": "Ab12Cd34Ef56Gh78", "product[name]": "Linen shirt", "product[sku]": "LS-01", "product[description]": magentoPageBuilder, "product[short_description]": richHTML}),
				headers: map[string]string{"Cookie": "admin=0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"}},
			{name: "CMS page save", method: "POST", target: "/admin/cms/page/save/key/0123456789abcdef/", ctype: f,
				body:    form(map[string]string{"form_key": "Ab12Cd34Ef56Gh78", "title": "About us", "content": magentoPageBuilder}),
				headers: map[string]string{"Cookie": "admin=0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"}},
			{name: "category save", method: "POST", target: "/admin/catalog/category/save/key/0123456789abcdef/", ctype: f,
				body:    form(map[string]string{"form_key": "Ab12Cd34Ef56Gh78", "name": "Shirts", "description": richHTML}),
				headers: map[string]string{"Cookie": "admin=0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"}},
		},
		"drupal": {
			{name: "article edit", method: "POST", target: "/node/12/edit", ctype: f,
				body:    form(map[string]string{"title[0][value]": "Hello", "body[0][value]": richHTML, "body[0][summary]": richHTML, "body[0][format]": "full_html", "form_id": "node_article_edit_form"}),
				headers: map[string]string{"Cookie": "SESS0123456789abcdef0123456789abcdef=abc"}},
			{name: "custom block add", method: "POST", target: "/block/add/basic", ctype: f,
				body:    form(map[string]string{"info[0][value]": "Promo", "body[0][value]": richHTML, "form_id": "block_content_basic_form"}),
				headers: map[string]string{"Cookie": "SSESS0123456789abcdef0123456789abcdef=abc"}},
		},
		"joomla": {
			{name: "article save", method: "POST", target: "/administrator/index.php?option=com_content&layout=edit&id=12", ctype: f,
				body:    form(map[string]string{"jform[title]": "Hello", "jform[articletext]": richHTML, "task": "article.apply", "0123456789abcdef0123456789abcdef": "1"}),
				headers: map[string]string{"Cookie": "0123456789abcdef0123456789abcdef=s3ss10n"}},
			{name: "custom module save", method: "POST", target: "/administrator/index.php?option=com_modules&layout=edit&id=90", ctype: f,
				body:    form(map[string]string{"jform[title]": "Video", "jform[content]": richHTML, "task": "module.apply"}),
				headers: map[string]string{"Cookie": "0123456789abcdef0123456789abcdef=s3ss10n"}},
		},
		"prestashop": {
			{name: "product save (8.x)", method: "POST", target: "/admin123abc/index.php/sell/catalog/products/42/edit?_token=abc", ctype: f,
				body:    form(map[string]string{"product[description][description][1]": richHTML, "product[description][description_short][1]": richHTML, "product[header][name][1]": "Shirt"}),
				headers: map[string]string{"Cookie": "PrestaShop-0123456789abcdef0123456789abcdef=xyz"}},
			{name: "CMS page save", method: "POST", target: "/admin123abc/index.php/improve/design/cms-pages/7/edit?_token=abc", ctype: f,
				body:    form(map[string]string{"cms_page[content][1]": richHTML, "cms_page[title][1]": "Delivery"}),
				headers: map[string]string{"Cookie": "PrestaShop-0123456789abcdef0123456789abcdef=xyz"}},
		},
		"opencart": {
			{name: "product save", method: "POST", target: "/admin/index.php?route=catalog/product.save&user_token=0123456789abcdef0123456789abcdef", ctype: f,
				body: form(map[string]string{"product_description[1][name]": "iPhone", "product_description[1][description]": richHTML, "model": "iPhone"})},
			{name: "information page save", method: "POST", target: "/admin/index.php?route=catalog/information.save&user_token=0123456789abcdef0123456789abcdef", ctype: f,
				body: form(map[string]string{"information_description[1][title]": "About", "information_description[1][description]": richHTML})},
		},
	}
}

func TestAppAdminEditorsWork(t *testing.T) {
	e := appEngine(t)
	for app, cases := range appAdminSaves() {
		site := appSites[app]
		for _, c := range cases {
			if v := inspect(t, e, appRequest(site, c), site); v.Interrupted {
				t.Errorf("FALSE POSITIVE %s %q: %s", app, c.name, describe(v))
			}
			// Without the app's rules the same request is blocked; otherwise
			// the case proves nothing.
			if v := inspect(t, e, appRequest("other.test", c), "other.test"); !v.Interrupted {
				t.Errorf("%s %q: passes without the app rules too; make it a real test", app, c.name)
			}
		}
	}
}

func TestAppExceptionsStayNarrow(t *testing.T) {
	e := appEngine(t)
	xss := `<script>alert(document.cookie)</script><img src=x onerror=alert(1)>`
	for app, cases := range appAdminSaves() {
		site := appSites[app]
		for _, c := range cases {
			// Without the admin session.
			noSession := c
			noSession.headers = nil
			if app == "opencart" {
				noSession.target = strings.Replace(c.target, "user_token=", "token_x=", 1)
			}
			if v := inspect(t, e, appRequest(site, noSession), site); !v.Interrupted {
				t.Errorf("%s %q: passes without an admin session", app, c.name)
			}
			// An attack in a field that isn't rich text.
			other := c
			other.body = c.body + "&title_x=" + strings.ReplaceAll(form(map[string]string{"a": xss}), "a=", "")
			if v := inspect(t, e, appRequest(site, other), site); !v.Interrupted {
				t.Errorf("%s %q: XSS in another field passes", app, c.name)
			}
		}
	}
	// The same fields on a path outside the admin editors.
	outside := map[string]benign{
		"magento": {method: "POST", target: "/catalog/product/view/id/42", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"content": xss}), headers: map[string]string{"Cookie": "admin=x"}},
		"drupal": {method: "POST", target: "/comment/reply/node/12/comment", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"comment_body[0][value]": xss}), headers: map[string]string{"Cookie": "SESS0123456789abcdef0123456789abcdef=abc"}},
		"joomla": {method: "POST", target: "/index.php?option=com_content", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"jform[articletext]": xss}), headers: map[string]string{"Cookie": "0123456789abcdef0123456789abcdef=s"}},
		"prestashop": {method: "POST", target: "/module/contact/form", ctype: "application/x-www-form-urlencoded",
			body: form(map[string]string{"product[description][1]": xss}), headers: map[string]string{"Cookie": "PrestaShop-0123456789abcdef=x"}},
	}
	for app, c := range outside {
		site := appSites[app]
		if v := inspect(t, e, appRequest(site, c), site); !v.Interrupted {
			t.Errorf("%s: rich-text exception applies outside the admin (%s)", app, c.target)
		}
	}
}

func TestUnknownAppRejected(t *testing.T) {
	if _, err := buildDirectives([]SiteRules{{Domain: "x.test", Paranoia: 1, App: "wordpress\"\nSecRuleEngine Off"}}, nil, 1<<20); err == nil {
		t.Fatal("unknown app accepted")
	}
}
