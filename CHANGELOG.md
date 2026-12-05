# Changelog

All notable changes to hostwall are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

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
