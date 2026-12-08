# Changelog

All notable changes to hostwall are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **Viewers no longer see buttons they can't use.** For accounts with the Viewer role, the dashboard hides the buttons that change things (add site, block, allow, delete, under attack mode and so on), shows settings and site forms read-only, and says **View only** in the top bar. Viewers can now run the DNS and app check on a site.

## [1.2.0] - 2026-12-09

### Added

- **Alerts:** HostWall sends a message to Slack, Discord, Telegram, ntfy, email (SMTP) or any webhook when a site gets an attack spike, an app address goes down or comes back, a certificate fails or is about to expire, someone signs in to the dashboard, or flood protection starts. The same alert is sent at most once every 30 minutes. Set them up in the `alerts` section of the config file or in the new **Settings → Alerts** tab (admins only), which has a **Send test alert** button.
- **More DNS providers for wildcard certificates:** besides Cloudflare, `tls.dns` now works with Bunny.net, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Hetzner, Namecheap, OVH, Porkbun and Amazon Route 53. New settings `api_key` and `api_secret` (or `HOSTWALL_DNS_API_KEY` and `HOSTWALL_DNS_API_SECRET`) hold the key pair some providers use. The binary grows by less than 1 MB.

## [1.1.0] - 2026-12-08

### Added

- **Brotli compression:** responses are compressed with Brotli when the browser accepts it (every current browser does), and with gzip otherwise. Brotli makes text responses smaller than gzip at a similar CPU cost. Nothing to configure: `compress: true` covers both.
- **Threat feeds**, as three new ready-made access rules: **Known attackers** blocks addresses on the Spamhaus DROP list and blocklist.de; **Tor exit nodes** asks Tor visitors to pass a visitor check; **DNS blocklists** checks visitors listed on Spamhaus ZEN or DroneBL, looked up in the background so requests never wait. Lists are downloaded only while a rule using them is on, refreshed every 6 to 12 hours and kept in `<data_dir>/feeds` for restarts without internet.
- **Users and roles:** add dashboard users in **Settings → Users**, each with a role: **Admin** (everything, including users), **Editor** (change sites, rules and settings) or **Viewer** (look only). New users get a first password shown once and must choose their own. Admins can give a user a new password, which also turns their 2FA off. There is always at least one admin. Existing accounts become admins, and `hostwall admin reset` makes `admin` an admin again.
- **.deb and .rpm packages** for Debian, Ubuntu, Fedora and RHEL (x86-64 and ARM64) with every release: `sudo apt install ./hostwall_<version>_linux_amd64.deb`. They set up the service, user and folders like the install script. `hostwall upgrade` points package installs to their package manager.
- **HTTP/3:** HTTPS is also served over HTTP/3 (QUIC) on UDP port 443, and browsers are told with an `Alt-Svc` header; pages load faster on mobile and lossy networks. Every request goes through the same firewall checks. On by default (`server.http3: false` turns it off); open UDP 443 in your firewall, and publish `443:443/udp` in Docker.
- **Wildcard certificates and the DNS challenge:** with `tls.dns` (Cloudflare for now, token in the file or `HOSTWALL_DNS_API_TOKEN`), certificates are obtained through a DNS record instead of port 80, so `*.example.com` gets an automatic certificate and port 80 can stay closed. Wildcard-matched hostnames are now redirected to HTTPS too.
- **Windows service:** `hostwall service install` (in an Administrator PowerShell) runs HostWall as a Windows service that starts with Windows and restarts after a crash; `uninstall`, `start`, `stop` and `status` control it. The service logs to `C:\ProgramData\hostwall\hostwall.log`, and `hostwall upgrade` restarts it.
- **Fuzz tests** for the config loader, size, upstream, header and trusted-proxy parsers, the client IP logic, return addresses, rule paths, challenge tokens and compression. They run with `go test` and for five minutes each in a weekly CI job.

### Changed

- **Forms and JSON bodies are checked about twice as fast.** A rule now skips its regular expression when the text lacks a word the expression needs. A 900-field JSON body took about 590 ms of CPU before and about 290 ms now; a 100-field body 49 ms before, 28 ms now. Detection is unchanged: a test runs attacks and normal values through the rules with and without this shortcut and requires the same result.

### Fixed

- A size such as `max_body: 99999999999GB` overflowed instead of being refused.

## [1.0.1] - 2026-12-06

### Added

- **Health checks:** `GET /healthz` on the dashboard and metrics addresses answers `200 {"status":"ok"}` when HostWall is up and its database answers (`503` otherwise), with no sign-in, for uptime monitors and load balancers. `hostwall health` exits 0 when HostWall is running, and the Docker image uses it as its `HEALTHCHECK`.
- **Uninstall:** `curl -fsSL https://www.hostwall.io/install | sh -s -- uninstall` removes the service and the binary and keeps your config and data; add `--purge` to delete those and the `hostwall` user too.

### Security

- **A flood of large requests can't take the CPU away from everyone else.** Request bodies (forms, JSON) are checked a few at a time, about half the CPU cores; page views and other requests without a body never wait. A body that can't be checked within 3 seconds gets a `503` "Busy, try again" with `Retry-After`, on every site: it is never passed on unchecked, even with `fail: open`, so a flood can't switch the firewall off.

## [1.0.0] - 2026-12-06

First stable release. Everything below and in the development history is included.

### Added

- **Version and update notice** at the bottom of the sidebar: the running version with a **Latest** link to the newest release, which reads **New vX.Y.Z** when an update is out. The dashboard looks up GitHub's public release list at most twice a day while you use it, sending no version or usage data; `server.update_check: false` turns it off.
- **Activity filters:** filter the audit log by date (today, the last 24 hours, 7, 30 or 90 days, or a range of days), by who made the change (a user, the command line or HostWall itself) and by one kind of action, see how many entries match, and **Export CSV**.
- **Ready-made access rules** you turn on with one switch, for all sites or one: **Vulnerability scanners** (block), **Scripts and HTTP libraries** (check visitors), **Secret and backup files** (block), **Admin tools and exploit probes** (block) and **Cloud and hosting networks** (check visitors). Their lists come with HostWall and are updated with new releases. Blocks show on the Attacks page with the rule's name. See [Ready-made rules](docs/dashboard.md#ready-made-rules).
- **The analytics map explains when it's empty:** if every request came from local or private addresses (such as 127.0.0.1 behind a proxy that isn't trusted), or country lookup is off, the map says so instead of showing "0 countries".
- **A clearer Sites page:** one row per site with its status, HTTPS, traffic and mode, search and filters (blocking, monitoring, off, problems), and a **Needs attention** list with one-click fixes such as **Switch to block**.
- **Simpler site and settings pages.** Adding a site asks only for what a new site needs (domain, app address, what runs there, protection mode, HTTPS); everything else has safe defaults. A site's page is split into tabs (General, Firewall, Rate limits, Bots, Password, Redirects & CORS, Proxy), and a setting that can't be saved opens its tab. Settings is split into General, Visitor checks & bans, Block & error pages, and Account; the account menu links straight to password and two-factor sign-in.
- **App rules** for WordPress and WooCommerce, Magento 2, Drupal, Joomla, PrestaShop, OpenCart, Laravel and Nextcloud (`app` in the config, or **What runs there** on the site page; the connection check recognises the app and selects it). Each blocks the app's sensitive files (settings files, logs, backups, install folders, PHP in upload folders), lets signed-in admins save HTML in its editors, and limits its login forms per address unless the site has its own limit for the path. WordPress also blocks user-name lookups by visitors who aren't signed in. Blocks show as **Sensitive file access** and **User enumeration** on the Attacks page. See [docs/apps.md](docs/apps.md).
- **Visitor checks** (challenges): a short browser check before visitors reach a site. The built-in check is a proof-of-work puzzle the browser solves by itself, with no account or third party; Cloudflare Turnstile and hCaptcha are options. Turn it on for every visitor of a site (`challenge: all`, **Check every visitor** on the site page) or for some visitors with a new **Check visitors** action on access rules, for addresses, ranges and countries. Visitors who pass get a signed cookie tied to the site, their browser and network, valid for an hour by default. Set the kind of check under **Settings → Visitor check** or in the new `challenge` config section. Checked requests show as **Checked** on the Requests page.
- **Custom error pages** (`error_pages` in the config, or **Settings → Error pages** for all sites or one site, with a preview): your own HTML for the blocked, too many requests, website unavailable, request too large and couldn't-be-checked pages, with `{{request_id}}` and `{{status}}` filled in.
- **CORS** per site (`cors`, or **Let other websites call this site** on the site page): allowed origins with subdomain wildcards, paths, credentials, headers. HostWall answers preflights before the password gate and visitor checks, puts the headers on its own pages too, and replaces the app's headers where the policy applies. `*` with credentials is refused.
- **Redirects** per site (`redirects`, or **Redirects** on the site page): exact paths or `/*` prefixes, optionally for one hostname (www to the bare domain), with 301, 302, 307 or 308. Loops and open redirects are refused.
- **Health checks and failover** for app addresses: one that refuses connections is skipped for a while, and a request without a body is sent to another address at once. With `health_check` (or **Check that the app is up** on the site page), each address is asked for a page now and then and taken out of rotation after 2 failed checks. The Sites page shows each address as up or down, and the Overview page flags addresses that are down.
- **Your own HTTPS certificate** per site (`tls: custom` with `cert` and `key` files, or **Your own certificate** on the site page, pasted or chosen from files), as an alternative to Let's Encrypt. HostWall checks the key, the expiry and the names it covers, and shows them on the site page. Works for wildcard and internal names.
- **Password gate** per site or path (`password` in the config, or **Ask for a password** on the site page): HTTP basic authentication with bcrypt hashes, a lockout after 10 wrong passwords, and the password removed before the request reaches your app. `hostwall hash-password` makes hashes for the config file.
- **Automatic bans**: an address that sends too many attacks (default 20) or gets too many "not found" answers (default 100) within 10 minutes is blocked on every site for an hour. Bans apply within a second, show on the Access rules page as **Banned** and in the activity log, and can be removed early. Verified search engines are never banned. Set in `bans` or **Settings → Automatic bans**.
- **Access rules for networks, hostnames, user agents and paths**, besides addresses and countries. Each can block or check visitors; hostnames (reverse DNS, confirmed forward, so they can't be faked) can also be always allowed. Network (ASN) rules use the free DB-IP ASN Lite database, downloaded only once there's a network rule (`server.asn`). Single-address rules are looked up in a map, so long block lists cost nothing per request.
- **Bots**: well-known crawlers are recognised by user agent. Search engines whose operators document it (Google, Bing, Apple, Yandex, Baidu, Petal, Seznam, Amazon) are verified by reverse and forward DNS; verified crawlers skip visitor checks and the site-wide rate limit. **Fake bots** that claim to be a search engine from another address are blocked by default. Each site can block **AI crawlers** (GPTBot, ClaudeBot, PerplexityBot, Common Crawl and others) and **SEO crawlers** (`bots` in the config, or the site page).
- **Flood protection** per site (`flood_threshold`, requests a second): when a site gets more, every new visitor is checked for 10 minutes, extended while the flood lasts. Floods are recorded on the Activity page and shown on the Sites page and in the top bar, with **Stop checking** to end one early.
- **I'm under attack** switch in the top bar: checks every new visitor of every site for 1, 6 or 24 hours or until turned off.
- **Rate limits for paths** (`rate_limits`): stricter limits for a login page, an API or any other path, per second, minute or hour, optionally for some methods only. The most specific path wins, and each is counted per IP address on top of the site-wide limit. Edit them on the site page too.

### Security

- **Visitors can no longer fake their address to your app.** `CF-Connecting-IP` and `True-Client-IP` sent by a visitor were passed to the app unchanged, and many WordPress and Magento plugins believe them. HostWall now removes them unless they match the address it worked out. It also believes these two headers only when the request comes from Cloudflare's own addresses, not from any trusted proxy.
- **Slow uploads are cut off.** A request body must keep up at least 1 KB/s after 30 seconds, so slowly sent uploads ("slow POST" attacks) can't hold connections open. Normal uploads, slow responses and WebSockets are not affected.
- **Wrong passwords on the account page are limited:** after 5 wrong passwords in 15 minutes, changing the password or turning off two-factor sign-in is refused for a while, so a stolen session can't be used to guess the password. The attempts show on the Activity page.
- **The visitor-check cookie is HTTPS-only behind Cloudflare** and other trusted proxies that end HTTPS, not only when HostWall ends HTTPS itself.
- **A dashboard without HTTPS must listen on a loopback address.** With `dashboard_tls: false`, HostWall refuses to start if the dashboard is reachable from other machines.
- Release builds use Go 1.27.4 (Go 1.26.0 has known `net/http` and `crypto/tls` vulnerabilities).

### Changed

- **The security event list is capped at 1,000,000 entries**, like the request log, so an attack flood can't fill the disk within the retention period. Old events and request log entries are deleted a few thousand at a time, so a large clean-up doesn't hold up new events.
- The systemd unit allows 30 seconds to stop, and the Docker examples set `stop_grace_period: 30s` and log size limits, so open requests finish and events are saved on shutdown, and container logs don't grow forever.

### Fixed

- **Dashboard polish:** counts in Overview insights read "1 request", not "1 requests"; tabs on a site's page and in Settings wrap on phones instead of hiding off screen; when the HTTPS listener is off, the site list, a site's page and Settings → Certificates say so instead of showing HTTPS as on or waiting for certificates; requests refused by an access rule show "—" instead of a score of 0 or a time of 0 µs; the status pill in the top bar is shortened on phones; the error page HTML box has a label for screen readers.

## Development history (before 1.0.0, not released separately)

The first public release.

### Added

- **Geolocation** with HostWall's own MaxMind DB (`.mmdb`) reader, with no extra dependency. The free DB-IP Lite country database is downloaded and kept up to date automatically (`server.geoip: auto`), or use `off` or your own file. Countries are shown next to every IP address: attacks, requests, the overview and the activity log. Filter attacks and requests by country.
- **Block country** access rules.
- **Analytics** page: requests, visitors, unique IPs and countries, status codes, live requests per second, a world map of visitors, browsers and bots, top paths, referrers and sites.
- **Insights** on Analytics and Overview: plain-language findings with one-click actions, such as blocking an IP that keeps attacking, blocking a country that sends attacks but little real traffic, or switching a site in monitor mode to block.
- "Where attacks come from" map on the Overview.
- **Rate limiting** per IP address for each site (`rate_limit`, requests a minute). Visitors over the limit get a 429 page in block mode and are recorded as "Rate limit exceeded".
- **Reverse proxy options** for each site: the `host_header` sent to the app, `tls_skip_verify` for apps with a self-signed certificate, a response `timeout`, the largest upload (`max_body`), `load_balance: ip_hash` for sticky visitors, and `request_headers` / `response_headers` to set or remove headers. All of them are on the site page too.

- Add and edit sites on their own page, with the connection check, the site's status and links to its attacks, requests and analytics beside the settings.
- **Access rules** page: block IP addresses and CIDR ranges, or always allow trusted ones, per site or for all sites, with an optional expiry (1 hour to 90 days). **Block this IP** on attacks and requests. Blocked addresses get the block page and show up on the Attacks page as "IP on block list", with **Unblock** on the detail page. Allowed addresses skip inspection; monitor mode only records; off ignores the rules.
- **Activity** page (audit log): sign-ins and failed sign-ins, password and two-factor changes, site, exception, access rule and settings changes, from the dashboard and the `hostwall` command, with the user and IP. Filter, search, kept for 365 days.
- Custom **block page** text in **Settings**: title, message and an optional contact (email or link), for all sites or per site, with a live preview.
- Request log: every request (clean or not) is recorded in the background and shown on a new **Requests** page with live updates, filters (site, status, result, method, search), details, a cURL replay command and links to the matching attack. `server.request_log` and `server.request_log_days` (default on, 3 days, at most 1,000,000 entries); also configurable in **Settings**.
- Config-file sites can be configured in the dashboard: mode and protection settings are stored as overrides on top of the YAML file, with a reset to the file. `hostwall site mode` works on file sites too.
- Off / Monitor / Block switch on every site card.
- Site options `skip_paths` (pass health checks and trusted webhooks without inspection), `inspect_static` and `log_requests`, also in the site form.
- Project setup: Go module, Makefile, CI on Linux, Windows and macOS.
- Community files, issue templates, roadmap, feature list, architecture and launch plan.
- Reverse proxy for several sites with live reload. A bad configuration is rejected and the running one stays in place.
- Web application firewall built on Coraza and the OWASP Core Rule Set v4, with monitor, block and off modes, paranoia levels 1–4, and fail open or closed per site.
- Automatic HTTPS with Let's Encrypt (certmagic), plus HTTP to HTTPS redirects.
- Real client IP behind trusted proxies, including the built-in `private` and `cloudflare` groups.
- Security header presets (`basic`, `strict`, `off`).
- Plain-language explanation for every blocked request, and "allow this" exceptions limited to one field, one path or one site.
- Built-in SQLite storage for sites, events, statistics, users and exceptions. Old events are pruned automatically.
- Dashboard embedded in the binary, with light and dark themes: overview with a traffic chart, sites, attacks with filters, attack detail, exceptions and settings. Keyboard shortcuts, and it works on phones.
- First start creates the `admin` user with a random initial password. The password is printed in the log and saved to `initial-admin.txt` until you change it at first sign-in. Two-factor sign-in is optional; `hostwall admin reset` recovers access.
- Prometheus `/metrics` endpoint.
- CLI: `run`, `validate`, `reload`, `status`, `site list|add|mode|remove`, `logs`, `backup`, `restore`, `admin reset`, `version`.
- Install script, systemd service, multi-arch Docker image and GoReleaser configuration. CI installs every build on a real Linux machine with systemd and checks that attacks are blocked.
- `hostwall upgrade`: it verifies the release's Ed25519 signature and checksum and replaces the binary. It then restarts the service and rolls back automatically if the new version doesn't come up healthy.
- gzip compression for text responses (`compress`, on by default).
- Works out of the box with REST APIs and WebDAV (Nextcloud, CalDAV/CardDAV), the WordPress editor and GraphQL. The Core Rule Set defaults block these, so hostwall adjusts them narrowly, and a test suite of normal app traffic must pass with zero blocks.
- `hostwall status` shows the running version and uptime.
- Static files (GET requests for images, CSS, JS and fonts with no query string) skip inspection, so they are served faster.
- Wildcard aliases such as `*.example.com`.
- Passwords, tokens, session cookies and card numbers are redacted before attack events are stored.

### Fixed

- Repeated failed sign-ins for one account no longer lock that account out; the limit is per IP address.
- `X-Forwarded-Proto` is passed through from trusted proxies, so apps behind a CDN keep seeing `https`.
- Changing TLS settings now logs that a restart is needed.
- `hostwall backup` and `restore` work when run as root against a data directory owned by the service user.
- On Windows, path-traversal and command-injection rules missed attacks. Coraza's path normalization turned `/` into `\`; hostwall now uses a portable version.

[Unreleased]: https://github.com/hostwall/hostwall/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/hostwall/hostwall/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/hostwall/hostwall/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/hostwall/hostwall/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/hostwall/hostwall/releases/tag/v1.0.0
