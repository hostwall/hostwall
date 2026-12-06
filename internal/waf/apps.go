package waf

import (
	"fmt"
	"strings"
)

// App rules: what a site gets when it says which application it runs
// (config.Site.App). Each app has
//
//   - blocks for files that should never be fetched from the web: settings
//     files with database passwords, logs, backups, install folders, and
//     PHP files in upload folders (a common way in after a bad upload);
//   - exceptions for the rich-text fields of its admin editors, which
//     carry HTML that looks like cross-site scripting to the generic rules.
//     Like the WordPress exceptions in compat.go, these need the app's admin
//     session cookie and an admin path: the app itself still checks that the
//     session is real and that the user may post HTML.
//
// A per-site rule sets tx.hostwall_app; the rules below key on it, so they
// cost one string compare for sites without that app. Every rule is covered
// by app_test.go. IDs: 10200000-10208999 block sensitive files,
// 10209000-10209999 block user enumeration, 10250000-10259999 are
// exceptions.

// appVar is the transaction variable the per-site rule sets.
const appVar = "tx.hostwall_app"

// phpFile matches a PHP script name at the end of a path or before a
// trailing dot, slash, tilde or semicolon (shell.php.jpg, shell.php/x).
const phpFile = `\.(?:php\d?|phtml|phar|pht|phps)(?:[./;~]|$)`

// pathT are the transformations for paths: decoded, Windows separators and
// dot segments normalised, lower case.
const pathT = "t:none,t:urlDecodeUni,t:normalizePathWin,t:lowercase"

type appBlock struct {
	id    int
	app   string
	msg   string
	paths string // regular expression for REQUEST_FILENAME, lower case
}

var appBlocks = []appBlock{
	// WordPress and WooCommerce.
	{10200101, "wordpress", "WordPress configuration file", `/wp-config\.`},
	{10200102, "wordpress", "PHP file in WordPress uploads", `/wp-content/uploads/.*` + phpFile},
	{10200103, "wordpress", "WordPress log or backup file", `/wp-content/(?:debug\.log|uploads/wc-logs/|updraft/|ai1wm-backups/|backup-db/|backups-dup-lite/)`},

	// Magento 2.
	{10200201, "magento", "Magento configuration, log or code folder", `^/(?:app/etc/|var/|vendor/|generated/|setup/|update/|bin/|phpserver/|downloader/)`},
	{10200202, "magento", "Magento install file", `^/(?:composer\.(?:json|lock)|auth\.json|nginx\.conf\.sample|\.user\.ini|php\.ini\.sample|magento_version)`},
	{10200203, "magento", "Protected Magento media file", `^/(?:pub/)?media/(?:downloadable/|import/|customer_address/|.*` + phpFile + `)`},

	// Drupal.
	{10200301, "drupal", "Drupal settings or private file", `/sites/[^/]+/(?:settings(?:\.local)?\.php|services\.yml|private/)`},
	{10200302, "drupal", "PHP file in Drupal files", `/sites/[^/]+/files/.*` + phpFile},
	{10200303, "drupal", "Drupal install or version file", `^/(?:(?:core/)?(?:changelog|install(?:\.mysql|\.pgsql|\.sqlite)?|update|upgrade|maintainers|copyright|license)\.txt$|vendor/|composer\.(?:json|lock))`},
	{10200304, "drupal", "Drupal source or configuration file", `\.(?:engine|inc|install|make|module|profile|po|sh|sql|theme|twig|tpl|xtmpl|yml)(?:~|\.orig|\.save|\.bak)?$`},

	// Joomla.
	{10200401, "joomla", "Joomla configuration, log or install file", `^/(?:configuration\.php|installation/|logs/|tmp/|administrator/logs/|administrator/manifests/|cli/|htaccess\.txt|web\.config\.txt)`},
	{10200402, "joomla", "PHP file in Joomla images", `^/images/.*` + phpFile},

	// PrestaShop.
	{10200501, "prestashop", "PrestaShop configuration, log or install file", `^/(?:app/|config/(?:settings\.inc\.php|xml/)|var/|vendor/|install(?:-dev)?/|log/|docs/|translations/|download/|composer\.(?:json|lock))`},
	{10200502, "prestashop", "PHP file in PrestaShop uploads", `^/(?:img|upload)/.*` + phpFile},

	// OpenCart.
	{10200601, "opencart", "OpenCart configuration, storage or install file", `^/(?:(?:admin[a-z0-9_-]*/)?config\.php|system/|install/|storage/)`},
	{10200602, "opencart", "PHP file in OpenCart images", `^/image/.*` + phpFile},

	// Laravel.
	{10200701, "laravel", "Laravel environment, log or debug file", `^/(?:\.env|_ignition/|_debugbar/|vendor/|storage/(?:logs|framework)/|artisan$|composer\.(?:json|lock)|phpunit\.xml|server\.php$|\.phpunit\.result\.cache)`},

	// Nextcloud (the folders its own server configuration denies).
	{10200801, "nextcloud", "Nextcloud data, configuration or code folder", `^/(?:(?:build|tests|config|lib|3rdparty|templates|data)/|(?:autotest|occ|issue|indie|db_|console)|\.(?:ht|git|svn|env|user\.ini|ocdata))`},
}

type appException struct {
	id      int
	app     string
	session string // rule that must match: the admin session
	paths   string // regular expression for REQUEST_FILENAME, lower case
	fields  []string
}

// richText are the rule groups that rich-text fields trip.
var richText = []string{"attack-xss", "attack-sqli", "attack-injection-generic", "attack-rce"}

var appExceptions = []appException{
	{10250101, "wordpress", `REQUEST_COOKIES_NAMES "@rx ^wordpress_logged_in_"`,
		`/wp-admin/post\.php$`, []string{"ARGS:excerpt"}},
	{10250102, "wordpress", `REQUEST_COOKIES_NAMES "@rx ^wordpress_logged_in_"`,
		`/wp-admin/(?:admin-ajax|customize|widgets)\.php$`, []string{"ARGS:customized", `ARGS:/^widget-[a-z0-9_-]+\[\d+\]\[(?:content|text)\]$/`}},
	{10250201, "magento", `&REQUEST_COOKIES:admin "@ge 1"`,
		`/(?:catalog/product|catalog/category|cms/page|cms/block|email_template|newsletter/template|newsletter/queue|widget_instance)/(?:save|validate|preview|inlineedit)|/pagebuilder/`,
		[]string{`ARGS:/^product\[(?:description|short_description|meta_description)\]$/`, "ARGS:content", "ARGS:description", "ARGS:template_text", "ARGS:text", "ARGS:html"}},
	{10250301, "drupal", `REQUEST_COOKIES_NAMES "@rx ^S?SESS[0-9a-f]{32}"`,
		`/(?:node/add/[a-z0-9_]+|node/\d+/edit|block/add(?:/[a-z0-9_]+)?|block/\d+|admin/content/block/\d+|taxonomy/term/\d+/edit|admin/structure/taxonomy/manage/[a-z0-9_]+/add|media/add/[a-z0-9_]+|media/\d+/edit|admin/config/)`,
		[]string{`ARGS:/^[a-z0-9_]+\[\d+\]\[(?:value|summary)\]$/`, `ARGS:/^description\[value\]$/`}},
	{10250401, "joomla", `REQUEST_COOKIES_NAMES "@rx ^[0-9a-f]{32}$"`,
		`^/administrator/(?:index\.php)?$`,
		[]string{`ARGS:/^jform\[(?:articletext|introtext|fulltext|description|content|text)\]$/`}},
	{10250501, "prestashop", `REQUEST_COOKIES_NAMES "@rx (?i)^prestashop-"`,
		`^/admin[a-z0-9_-]*/`,
		[]string{`ARGS:/^(?:product|cms_page|category|root_category|manufacturer|supplier)\[.*(?:description|content)/`, `ARGS:/^(?:description|description_short|content|additional_description)_\d+$/`}},
	{10250601, "opencart", `&ARGS_GET:user_token "@ge 1"`,
		`^/admin[a-z0-9_-]*/`,
		[]string{`ARGS:/^[a-z_]+_description\[\d+\]\[description\]$/`}},
}

// appRules are the rules for all apps, keyed on tx.hostwall_app.
var appRules = buildAppRules()

func buildAppRules() string {
	var b strings.Builder
	b.WriteString("\n# ---- app rules (see internal/waf/apps.go) ----\n")
	for _, r := range appBlocks {
		fmt.Fprintf(&b, "SecRule TX:hostwall_app \"@streq %s\" \"id:%d,phase:1,deny,status:403,log,t:none,msg:'%s',logdata:'%%{MATCHED_VAR}',severity:'CRITICAL',tag:'attack-disclosure',tag:'platform-%s',chain\"\n",
			r.app, r.id, r.msg, r.app)
		fmt.Fprintf(&b, "  SecRule REQUEST_FILENAME \"@rx %s\" \"%s\"\n", r.paths, pathT)
	}

	// WordPress user enumeration: the user list in the REST API for visitors
	// who aren't signed in (the block editor and apps with an application
	// password still get it), and ?author=N, which redirects to the
	// author's page and so reveals user names.
	b.WriteString(`SecRule TX:hostwall_app "@streq wordpress" "id:10209001,phase:1,deny,status:403,log,t:none,msg:'WordPress user list for a visitor who is not signed in',logdata:'%{MATCHED_VAR}',severity:'WARNING',tag:'platform-wordpress',chain"
  SecRule REQUEST_FILENAME|ARGS_GET:rest_route "@rx /wp/v2/users" "t:none,t:urlDecodeUni,t:lowercase,chain"
  SecRule &REQUEST_COOKIES:/^wordpress_logged_in_/ "@eq 0" "t:none,chain"
  SecRule &REQUEST_HEADERS:Authorization "@eq 0" "t:none"
SecRule TX:hostwall_app "@streq wordpress" "id:10209002,phase:1,deny,status:403,log,t:none,msg:'WordPress author lookup by number',logdata:'%{MATCHED_VAR}',severity:'WARNING',tag:'platform-wordpress',chain"
  SecRule ARGS_GET:author "@rx ^\d+$" "t:none,chain"
  SecRule REQUEST_FILENAME "!@contains /wp-admin/" "t:none,t:urlDecodeUni,t:lowercase"
`)

	for _, e := range appExceptions {
		var ctl []string
		for _, f := range e.fields {
			for _, tag := range richText {
				ctl = append(ctl, fmt.Sprintf("ctl:ruleRemoveTargetByTag=%s;%s", tag, f))
			}
		}
		fmt.Fprintf(&b, "SecRule TX:hostwall_app \"@streq %s\" \"id:%d,phase:1,pass,nolog,t:none,chain\"\n", e.app, e.id)
		fmt.Fprintf(&b, "  SecRule %s \"t:none,chain\"\n", e.session)
		fmt.Fprintf(&b, "  SecRule REQUEST_FILENAME \"@rx %s\" \"%s,%s\"\n", e.paths, pathT, strings.Join(ctl, ","))
	}
	return b.String()
}
