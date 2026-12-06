package config

import (
	"fmt"
	"strings"
)

// App is a known application a site runs. Choosing one turns on rules made
// for it: exceptions for its admin editors, blocks for its sensitive files
// and limits on its login forms.
type App struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Logins are the login (and password reset) forms limited per IP
	// address when the site has no rate limit of its own for the path.
	Logins []RateLimitRule `json:"logins"`
}

func loginLimit(path string, n int) RateLimitRule {
	return RateLimitRule{Path: path, Requests: n, Per: "minute", Methods: []string{"POST"}}
}

// Apps are the applications HostWall has rules for.
var Apps = []App{
	{ID: "wordpress", Name: "WordPress / WooCommerce", Logins: []RateLimitRule{
		loginLimit("/wp-login.php", 10),
		loginLimit("/xmlrpc.php", 20),
	}},
	{ID: "magento", Name: "Magento 2 / Adobe Commerce", Logins: []RateLimitRule{
		loginLimit("/customer/account/loginPost", 10),
		loginLimit("/customer/account/createpost", 5),
		loginLimit("/customer/account/forgotpasswordpost", 5),
		loginLimit("/rest/V1/integration/admin/token", 10),
		loginLimit("/rest/V1/integration/customer/token", 10),
	}},
	{ID: "drupal", Name: "Drupal", Logins: []RateLimitRule{
		loginLimit("/user/login", 10),
		loginLimit("/user/password", 5),
	}},
	{ID: "joomla", Name: "Joomla"},
	{ID: "prestashop", Name: "PrestaShop", Logins: []RateLimitRule{
		loginLimit("/login", 10),
	}},
	{ID: "opencart", Name: "OpenCart"},
	{ID: "laravel", Name: "Laravel", Logins: []RateLimitRule{
		loginLimit("/login", 10),
		loginLimit("/forgot-password", 5),
	}},
	{ID: "nextcloud", Name: "Nextcloud", Logins: []RateLimitRule{
		loginLimit("/login", 10),
		loginLimit("/index.php/login", 10),
	}},
}

// AppByID returns the app with the given ID.
func AppByID(id string) (App, bool) {
	for _, a := range Apps {
		if a.ID == id {
			return a, true
		}
	}
	return App{}, false
}

func validateApp(id string) error {
	if id == "" {
		return nil
	}
	if _, ok := AppByID(id); ok {
		return nil
	}
	ids := make([]string, len(Apps))
	for i, a := range Apps {
		ids[i] = a.ID
	}
	return fmt.Errorf("app must be one of %s (or left out), not %q", strings.Join(ids, ", "), id)
}

// EffectiveRateLimits returns the site's path rate limits plus the login
// limits of its app for paths the site doesn't limit itself.
func (s Site) EffectiveRateLimits() []RateLimitRule {
	app, ok := AppByID(s.App)
	if !ok {
		return s.RateLimits
	}
	out := append([]RateLimitRule(nil), s.RateLimits...)
	for _, l := range app.Logins {
		covered := false
		for _, r := range s.RateLimits {
			if r.Path == l.Path {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, l)
		}
	}
	return out
}
