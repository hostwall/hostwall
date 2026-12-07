# Features

Every feature HostWall plans to ship, which phase it lands in, and what the main alternatives offer. **Every HostWall feature is free.**

**Key:** ✅ included · 💰 paid edition only · ➖ not offered · ? unclear. Phase numbers refer to the [roadmap](../ROADMAP.md).

Competitor data comes from public docs and reviews as of December 2026 and may be out of date. SafeLine doesn't publish which features are Pro-only, so its column shows only whether a feature exists. ⚠️ marks features that are hard to build well.

## 1. Attack detection

| Feature | SafeLine | BunkerWeb | open-appsec | CrowdSec | HostWall |
| --- | --- | --- | --- | --- | --- |
| SQLi, XSS, command injection, CRLF, XXE, SSRF, path traversal, LDAP/XPath | ✅ semantic | ✅ CRS | ✅ ML | ✅ CRS | Phase 1: CRS + libinjection |
| Semantic analysis engine | ✅ closed | ➖ | ➖ | ➖ | Phase 3, open ⚠️ |
| Machine-learning anomaly scoring | ➖ | ➖ | ✅ | ➖ | Phase 4, optional ⚠️ |
| CVE virtual patches | ? | via CRS | ✅ | ✅ | Phase 3, open feed |
| Monitor-only / learning mode | ? | ✅ | ✅ | ✅ | Phase 1, default for new sites |
| Custom rules | ✅ | ✅ | ✅ | ✅ | Phase 1 rules, Phase 2 visual builder |
| Rule packs per application | ? | ➖ | ➖ | ✅ collections | ✅ WordPress/WooCommerce, Magento, Drupal, Joomla, PrestaShop, OpenCart, Laravel, Nextcloud, auto-detected; Next.js and API packs Phase 2 |

## 2. Bots, floods and access control

| Feature | SafeLine | BunkerWeb | open-appsec | CrowdSec | HostWall |
| --- | --- | --- | --- | --- | --- |
| Rate limiting | ✅ | ✅ | ✅ | ✅ | Per site, path and IP |
| HTTP flood (layer 7 DDoS) protection | ✅ | 💰 | ? | ✅ | Phase 2 |
| "I'm under attack" switch | ? | ➖ | ➖ | ➖ | Phase 2 |
| Bot challenge | ✅ | ✅ | 💰 | ➖ | Proof-of-work (built in), Turnstile, hCaptcha; per site or access rule |
| Verified good bots and AI-crawler control | partial | partial | ✅ | partial | DNS-verified search engines, fake-bot blocking, AI and SEO crawler controls |
| Fake-bot detection by IP | ? | ✅ rDNS | ? | ✅ | Phase 2 from published bot IP ranges |
| IP / country / ASN / rDNS / user-agent / URL lists, greylist | ✅ | ✅ | ✅ | ✅ | ✅ All six, with block, check visitors (greylist) and allow |
| Ready-made access rules (one switch) | ? | partial | ? | ✅ | ✅ Scanners, scripts, secret files, exploit probes, cloud networks, threat lists, Tor, DNS blocklists; per site or all |
| Threat-intelligence IP feeds | ✅ (better in Pro) | ✅ | ? | ✅ | ✅ Spamhaus DROP, blocklist.de, Tor exits, DNS blocklists (v1.1); CrowdSec lists later |
| Automatic ban for bad behaviour | ? | ✅ | ✅ | ✅ | ✅ After many attacks or 404s; temporary, visible, removable |
| Password gate in front of a site | ✅ | ✅ | ➖ | ➖ | ✅ Per site or path, with lockout |
| SSO (OpenID Connect) in front of a site | ? | 💰 | ➖ | ➖ | Phase 3 |
| Waiting room | ✅ | ➖ | ➖ | ➖ | Phase 4 |
| Dynamic HTML/JS protection | ✅ | ➖ | ➖ | ➖ | Phase 4, optional ⚠️ |
| Open-proxy / reverse-scan detection | ➖ | ✅ | ➖ | ➖ | Phase 4 |

## 3. API and TLS

| Feature | SafeLine | BunkerWeb | open-appsec | HostWall |
| --- | --- | --- | --- | --- |
| Automatic Let's Encrypt (HTTP challenge) | ✅ | ✅ | ➖ | Phase 1, zero config |
| DNS challenge and wildcard certificates | ? | ✅ | ➖ | ✅ Cloudflare (v1.1); more providers later |
| Custom certificates | ✅ | ✅ | ✅ | ✅ Per site, from files or the dashboard |
| Security headers (HSTS, CSP, frame options, cookie flags) | ? | ✅ | ➖ | Phase 1 presets |
| CORS | ? | ✅ | ➖ | ✅ Per site and path, preflights answered by HostWall |
| Mutual TLS (client certificates) | ? | ✅ | ? | Phase 3 |
| OpenAPI schema validation | ? | 💰 | 💰 | Phase 4 |

## 4. Proxy

| Feature | SafeLine | BunkerWeb | HostWall |
| --- | --- | --- | --- |
| Several sites, reverse proxy, WebSocket, HTTP/2 | ✅ | ✅ | Phase 1 |
| Real client IP behind CDNs and proxies | ✅ | ✅ | Phase 1 (trusts CDN ranges from cloud-ip-ranges) |
| Compression (gzip, Brotli) | ? | ✅ | Done (Brotli since v1.1) |
| Load balancing with health checks | ✅ | 💰 | ✅ Passive and active checks, failover |
| HTTP/3 | ? | ✅ | ✅ v1.1, on by default |
| Redirects, custom block and error pages | ? | ✅ (custom pages 💰) | ✅ Redirects, block page text and custom error pages |
| Caching | ? | 💰 | Phase 3 |
| TCP/UDP stream mode | ➖ | ✅ | Phase 4 |
| PHP-FPM | ➖ | ✅ | Phase 4 |

## 5. Dashboard and operations

| Feature | SafeLine | BunkerWeb | open-appsec | CrowdSec | HostWall |
| --- | --- | --- | --- | --- | --- |
| Web dashboard | ✅ | ✅ | cloud portal | cloud console | Phase 1, built in |
| Guided first sign-in (initial password, first site) | ? | ✅ | ➖ | ➖ | Phase 1 |
| "Why was this blocked?" + one-click allow | manual | manual | ? | ➖ | Phase 1 |
| 2FA for the dashboard | ? | ✅ | ✅ | ✅ | Phase 1 |
| Management API | ✅ | ✅ | ✅ | ✅ | Phase 1 |
| Config as code (YAML) + live reload | ➖ | env vars | ✅ | ✅ | Phase 1 |
| Prometheus metrics | ? | 💰 | ? | ✅ | Phase 1 |
| One-file backup and restore | ? | ✅ | ➖ | ➖ | Phase 1 |
| Signed upgrade with rollback | ➖ | ➖ | ➖ | ➖ | Phase 1 |
| Users and roles, audit log | ? | 💰 | ✅ | ✅ | ✅ Admin, editor and viewer roles (v1.1), audit log |
| Alerts (Slack, Discord, Telegram, email, webhook) | ? | ✅ webhook | ? | ✅ | Phase 3 |
| Reports (weekly email) | ? | 💰 | ? | ✅ | Phase 3 |
| S3 backup | ? | 💰 | ➖ | ➖ | Phase 3 |
| OpenTelemetry | ? | ➖ | ? | ? | Phase 3 |
| AI management (MCP server) | ✅ | ➖ | ➖ | ➖ | Phase 3 |
| Dashboard in several languages | ✅ (Chinese, English) | ✅ | ? | ✅ | Phase 3 |
| Clustering | 💰 | Redis / Swarm | Kubernetes | ✅ | Phase 4, `hostwall join` |
| Kubernetes ingress / Helm | ✅ ingress-nginx plugin | ✅ | ✅ | ✅ | Phase 4 |
| Plugins | limited | ✅ Lua | ➖ | ✅ | Phase 4, sandboxed WASM |
| Kong / Envoy / Traefik / nginx integration | Kong | ➖ | ✅ | ✅ | Phase 4 |
| ClickHouse / PostgreSQL log storage | PostgreSQL | ✅ several databases | cloud | ➖ | Phase 4 |

## 6. Platforms and packaging

| | SafeLine | BunkerWeb | HostWall |
| --- | --- | --- | --- |
| Linux x86 / ARM | ✅ / ✅ | ✅ / ✅ | Phase 1 |
| Windows, macOS | ➖ | ➖ | Phase 1 |
| Docker | required | recommended | Phase 1, optional |
| Install script / packages | script | packages | ✅ Script, .deb and .rpm (v1.1); Homebrew, Scoop, winget next |
| One-click VPS images, self-hosting templates | ? | ? | Phase 4 |

## Benchmark

The open benchmark (Phase 1 harness, Phase 3 public results) measures:

- **Detection rate** on a public attack set (SQLi, XSS, RCE, traversal, SSRF, XXE, scanners, CVE exploits).
- **False-positive rate** on clean traffic from real applications (WordPress, Magento, Laravel, APIs, file uploads, rich-text editors).
- **Added latency** (p50 / p99) and **requests per second** per core.
- **Memory** at idle and under load.

Scripts and data sets are public so anyone can rerun them against HostWall and other WAFs. Contributions of anonymised clean traffic are especially welcome.
