# Protecting WordPress, Magento and other apps

HostWall's general rules (the OWASP Core Rule Set) protect any website or API. If your site runs a well-known application, tell HostWall which one, and it adds rules made for that app:

- **Sensitive files are blocked**: settings files with database passwords, logs, backups, install folders, and PHP scripts in upload folders, a common way in after a bad upload.
- **Admin editors keep working**: rich-text fields in the app's admin (post content, product descriptions, page builders) carry HTML that looks like cross-site scripting to general rules. For signed-in admins on the editor pages, those fields skip the HTML checks; every other field and page is still checked.
- **Login forms get a rate limit**: a limit per IP address on the app's login, sign-up and password-reset forms, to slow down password guessing.

| App | `app` value |
| --- | --- |
| WordPress and WooCommerce | `wordpress` |
| Magento 2 and Adobe Commerce | `magento` |
| Drupal | `drupal` |
| Joomla | `joomla` |
| PrestaShop | `prestashop` |
| OpenCart | `opencart` |
| Laravel | `laravel` |
| Nextcloud | `nextcloud` |

## Turning it on

In the dashboard, choose the app under **What runs there** on the site page. When you add a site and run the **Connection check**, HostWall looks at your app's home page and selects the app for you if it recognises it.

In the config file:

```yaml
sites:
  - domain: shop.example.com
    upstream: localhost:8080
    app: magento
```

Your app isn't listed? Leave `app` out. The general rules still protect the site, and you can add [path rate limits](./configuration.md#sites) for its login page yourself.

Is the app already running on this server behind nginx or Apache? [Protect a site that already runs on this server](./same-server.md) walks through moving the web server to a local port, HTTPS settings and real visitor addresses.

## How the rules behave

- In **monitor mode** the app rules only record what they would block, like every other rule. Blocked requests show on the Attacks page as **Sensitive file access** or **User enumeration**.
- If a rule blocks something you need, choose **Allow this** on the event, as for any other rule (see [Handling false alarms](./false-positives.md)).
- Login limits count `POST` requests only, so visitors can always load the login page. They're per IP address and per minute. A visitor over the limit gets "Too many requests" until the next minute. To change a limit, add your own [path rate limit](./configuration.md#sites) for the same path: yours replaces the built-in one.
- The admin exceptions need the app's admin session cookie and an admin page. The app still checks that the session is real and that the user may post HTML; HostWall only stops treating that HTML as an attack.
- The rules assume the app is installed at the root of the domain (`/`), not in a subfolder such as `/shop/`. Most WordPress rules also work in a subfolder.

## WordPress and WooCommerce

**Blocked:**

- `wp-config.php` and copies of it (`wp-config.php.bak`, `wp-config.old`, ...).
- PHP files under `/wp-content/uploads/`, including tricks like `photo.php.jpg`.
- `debug.log`, WooCommerce logs (`/wp-content/uploads/wc-logs/`) and backup folders of common backup plugins (UpdraftPlus, All-in-One WP Migration, Duplicator).
- **User enumeration**: the REST API user list (`/wp-json/wp/v2/users`) for visitors who aren't signed in, and `?author=1` lookups, which reveal user names. The block editor, and apps that use an application password, still get the list.

**Editors that keep working** for signed-in users: the classic and block editors (content and excerpt), the Customizer (including Additional CSS), and Custom HTML widgets.

**Login limits:** `/wp-login.php` 10 a minute, `/xmlrpc.php` 20 a minute.

**Setup tips:**

- HostWall sends `X-Forwarded-Proto: https` to your app. For WordPress to know it's served over HTTPS, add this to `wp-config.php`, above the "That's all, stop editing!" line:

  ```php
  if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
      $_SERVER['HTTPS'] = 'on';
  }
  ```

- Security plugins that read the visitor's address should use `X-Real-IP` or `X-Forwarded-For`; HostWall sets both.
- If you don't use XML-RPC (the Jetpack plugin and the old mobile apps do), you can block `/xmlrpc.php` with a path [access rule](./dashboard.md).

## Magento 2 and Adobe Commerce

**Blocked:**

- The `app/etc`, `var`, `vendor`, `generated`, `setup`, `update`, `bin` and `phpserver` folders. These matter when the web server's document root is the Magento root rather than `pub/`.
- `composer.json`, `composer.lock`, `auth.json`, `.user.ini`, sample server configs and `/magento_version`, which tells scanners your exact version.
- Downloadable product files and import files in `media/`, and PHP files anywhere in `media/`.

**Editors that keep working** for signed-in admins: product descriptions and short descriptions, category descriptions, CMS pages and blocks, Page Builder, email and newsletter templates, and widgets. These work with any admin URL, including a custom one.

**Login limits:** customer login (`/customer/account/loginPost`) 10 a minute; account creation and password reset 5 a minute; REST token endpoints for admins and customers (`/rest/V1/integration/.../token`) 10 a minute.

**Setup tips:**

- Set **Stores → Configuration → General → Web → Base URLs (Secure)** to your `https://` address, and keep **Offloader header** as `X-Forwarded-Proto`.
- If you use Varnish, put HostWall in front of it: visitors → HostWall → Varnish → Magento.

## Drupal

**Blocked:**

- `settings.php`, `settings.local.php`, `services.yml` and the private files folder under `sites/`.
- PHP files under `sites/*/files/`.
- `CHANGELOG.txt` and the other text files that reveal your version, plus `vendor/` and `composer.json`.
- Source and configuration files that Drupal's own `.htaccess` denies (`.module`, `.inc`, `.install`, `.theme`, `.twig`, `.yml`, `.sql`, ...). This matters when Drupal runs behind nginx, which doesn't read `.htaccess`.

**Editors that keep working** for signed-in users: body, summary and other text fields when adding or editing content, custom blocks, taxonomy terms and media, and admin configuration forms. Comment forms are still fully checked.

**Login limits:** `/user/login` 10 a minute, `/user/password` 5 a minute.

**Setup tip:** in `settings.php`, set `$settings['reverse_proxy'] = TRUE;` and `$settings['reverse_proxy_addresses']` to HostWall's address, so Drupal logs real visitor addresses.

## Joomla

**Blocked:** `configuration.php` and copies of it, the `installation`, `logs`, `tmp` and `cli` folders, `administrator/logs` and `administrator/manifests` (which reveal your version), and PHP files under `images/`.

**Editors that keep working** for signed-in administrators: article text, descriptions and Custom module content in the administrator area.

**Login limits:** none built in. Joomla's login form is reached through `index.php` with query parameters, which path limits can't tell apart. Put a [password gate](./configuration.md#password-gate) on `/administrator` if you want a second lock in front of it.

## PrestaShop

**Blocked:** `app/` (including `app/config/parameters.php`), `config/settings.inc.php`, the `var`, `vendor`, `install`, `log`, `docs`, `translations` and `download` folders, and PHP files under `img/` and `upload/`.

**Editors that keep working** for signed-in admins: product, category, brand, supplier and CMS page descriptions and content, in both the new (Symfony) and legacy admin pages. Your admin folder name (`admin` followed by random characters) is recognised automatically.

**Login limits:** `/login` 10 a minute. If your shop uses language codes in addresses (`/en/login`) or a translated login address, add a path rate limit for it.

## OpenCart

**Blocked:** `config.php` and `admin/config.php`, the `system`, `storage` and `install` folders, and PHP files under `image/`.

**Editors that keep working** for signed-in admins: product, category, information and brand descriptions. A renamed admin folder is recognised if its name starts with `admin`.

**Login limits:** none built in. OpenCart's login form is reached through `index.php?route=...`, which path limits can't tell apart.

## Laravel

**Blocked:** `.env` files (and copies such as `.env.backup`), the Ignition error page's endpoints (`/_ignition/`, behind several remote-code-execution attacks), Debugbar (`/_debugbar/`), `storage/logs` and `storage/framework`, `vendor/`, `artisan`, `composer.json`, `phpunit.xml` and `server.php`.

Files you publish with `php artisan storage:link` (under `/storage/`) are still served.

**Login limits:** `/login` 10 a minute and `/forgot-password` 5 a minute, the paths used by Breeze, Jetstream and Fortify.

**Setup tip:** trust HostWall in Laravel's `TrustProxies` middleware (in Laravel 11 and later, `->withMiddleware(fn ($m) => $m->trustProxies(at: '127.0.0.1'))` in `bootstrap/app.php`), so `request()->ip()` and HTTPS URLs are right.

## Nextcloud

**Blocked:** the `data`, `config`, `lib`, `3rdparty`, `templates`, `build` and `tests` folders, `occ`, `console.php` and hidden files such as `.ocdata` and `.htaccess`: the same list Nextcloud's own server configuration denies. `/.well-known/` addresses for calendar and contacts sync keep working.

**Login limits:** `/login` and `/index.php/login` 10 a minute. Nextcloud's own brute-force protection keeps working on top.

**Setup tips:** in `config/config.php`, add HostWall's address to `trusted_proxies`, set `'overwriteprotocol' => 'https'`, and raise `max_body` on the site if you upload large files.

## Telling us about a problem

If an app rule blocks something your app needs, or misses a file that should be private, please [open an issue](https://github.com/hostwall/hostwall/issues) with the app, its version and the request (remove any private data). Every rule is covered by tests in `internal/waf/apps_test.go`, and each report becomes a new test case.
