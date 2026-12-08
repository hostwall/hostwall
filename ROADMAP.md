# Roadmap

hostwall is built in **4 phases** over about 12 months. Each phase ends with a release and a launch. Dates are targets, not promises; progress is tracked on the [project board](https://github.com/hostwall/hostwall/projects).

```
 PHASE 1 (0–3 mo)       PHASE 2 (3–6 mo)       PHASE 3 (6–9 mo)        PHASE 4 (9–12 mo)
 Foundation + MVP  ───► Protection        ───► Intelligence       ───► Scale + v1.0
 v0.1                   v0.2                   v0.3                    v1.0
 Soft launch            BIG LAUNCH             Benchmark launch        v1.0 launch

 All the time: detection research · docs · community · sponsors and grants
```

> **Status (2026-12-09):** v1.2.0 is the latest release. v1.0 shipped Phase 1 and most of Phase 2; v1.1 and v1.2 finished Phase 2 and added alerts from Phase 3. Phase 3 becomes **v1.3** and Phase 4 becomes **v2.0**.

The full feature list, with competitor comparison, is in [docs/features.md](./docs/features.md). The launch plan is in [docs/launch-plan.md](./docs/launch-plan.md).

---

## Phase 1: Foundation + MVP (months 0–3) → v0.1

**Goal:** a stranger can install hostwall on a VPS and protect a site in under 5 minutes using only the docs.
**Main users:** self-hosters and homelab users.

### Foundation (weeks 1–2)
- [x] Repository layout, Go module, Makefile
- [x] Community files: README, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, GOVERNANCE, SUPPORT
- [x] Issue and PR templates, CI (Linux, Windows, macOS), govulncheck
- [ ] GitHub org `hostwall`, Discussions, project board, labels
- [ ] www.hostwall.io landing page and docs (Next.js + Fumadocs in the separate [hostwall/hostwall.io](https://github.com/hostwall/hostwall.io) repo; docs content comes from `docs/` here)
- [ ] Release pipeline: GoReleaser, Ed25519-signed checksums (verified by `hostwall upgrade`), build provenance, multi-arch Docker image on GHCR. *Written and tested in CI snapshots; first tagged release pending.*

### Engine (weeks 3–6)
- [x] Reverse proxy: several sites, WebSocket, HTTP/2, real client IP behind proxies and CDNs. *WebSocket isn't tested end-to-end yet.*
- [x] Automatic HTTPS with certmagic (HTTP challenge). *Not yet tested against Let's Encrypt.*
- [x] Coraza + OWASP CRS v4, paranoia levels, **monitor** and **block** modes
- [ ] ~~Quick one-pass keyword scan so clean requests skip deep inspection~~. *Moved to Phase 3: clean requests already take about 1–2 ms.*
- [x] Fail open / fail closed setting per site
- [x] YAML config, `hostwall validate`, live reload with rollback
- [x] Built-in SQLite: config, events, stats; old events pruned automatically
- [x] Security headers presets (`basic`, `strict`, `off`)
- [x] gzip compression
- [x] Prometheus metrics endpoint
- [x] CLI: `run`, `validate`, `reload`, `status`, `site`, `logs`, `backup`, `restore`, `admin reset`, `version`

### App (weeks 7–10)
- [x] Dashboard embedded in the binary, on localhost by default (plain JS, no build step)
- [x] Initial admin password printed at first start (forced change at first sign-in), optional 2FA
- [x] Guided first sign-in: new password → first site (with DNS and upstream checks) → getting-started checklist
- [x] Overview: requests, blocked, latency, top attacks, recent events
- [x] Sites: add, edit, mode switch, certificate status, upstream check
- [x] Attacks: log with filters, **"why was this blocked?"**, **"allow this"** with narrow exceptions
- [x] Install script (`curl | sh`), systemd service, Dockerfile. *Written but not yet tested on Linux or Docker.*
- [x] Windows service (`hostwall service install`)
- [x] `hostwall upgrade` with signature check and automatic rollback. *Unit-tested; the restart and rollback path needs a real release to test.*

### Polish + soft launch (weeks 11–12)
- [ ] Docs site: quickstart, install, config reference, FAQ
- [x] False-positive suite: WordPress, WooCommerce, Nextcloud, GraphQL, static sites (`internal/waf/falsepositive_test.go`)
- [ ] Benchmark harness (detection rate, latency, memory)
- [ ] README demo animation and screenshots
- [ ] Soft launch on r/selfhosted (see the launch plan)

**Exit criteria:** about 2–3 ms added for clean requests on a small VPS; under 128 MB RAM for a small site; install-to-protected under 2 minutes; no known false positives on WordPress default pages.

---

## Phase 2: Protection (months 3–6) → v0.2

**Goal:** cover every everyday protection feature that BunkerWeb and SafeLine offer, all free.
**Main users:** self-hosters and small businesses / agencies.

- [x] Rate limits per site, path and IP; HTTP flood (layer 7 DDoS) protection; "I'm under attack" switch
- [x] Proof-of-work challenge; Turnstile and hCaptcha options; cookie/JS challenge *Per site (check every visitor) and per access rule (addresses, ranges, countries).*
- [x] Verified good bots and AI-crawler controls; fake-bot detection by IP *Verified by reverse and forward DNS; bot lists are HostWall's own.*
- [x] IP, country, ASN, reverse-DNS, user-agent and URL allow / block / greylist *Greylist is "Check visitors". Own MMDB reader for DB-IP Lite country and ASN databases.*
- [x] Threat feeds: Spamhaus DROP, blocklist.de, Tor exit nodes, DNS blocklists (Spamhaus ZEN, DroneBL); cloud networks by ASN. *CrowdSec blocklist import later.*
- [x] Automatic ban for bad behaviour (many 4xx, scanners) *Attacks and 404s per address within a window; temporary block rules.*
- [x] Password gate (basic auth) per site or path
- [x] Load balancing with health checks; HTTP/3
- [x] DNS challenge and wildcard certificates (Cloudflare); custom certificates *More DNS providers later.*
- [ ] CORS settings; custom block and error pages; redirects; Brotli *All done except Brotli.*
- [x] Users and roles (admin, editor, viewer); audit log of admin actions
- [ ] Visual rule builder; rule packs: WordPress, Magento, Laravel, Next.js, API *App rules for WordPress/WooCommerce, Magento, Drupal, Joomla, PrestaShop, OpenCart, Laravel and Nextcloud are done.*
- [ ] Bots page and access-control pages in the dashboard *Access rules page is done.*
- [ ] Package repos: apt, yum, Homebrew, winget, Scoop *.deb and .rpm packages ship with every release (v1.1); Homebrew, Scoop and winget manifests are generated and wait for their repositories.*
- [ ] GitHub Sponsors and Open Collective live
- [ ] **Big launch:** Show HN, Product Hunt, Reddit

**Exit criteria:** every free BunkerWeb protection feature is covered; SafeLine's rate limiting, bot challenge and auth gate are covered.

---

## Phase 3: Intelligence (months 6–9) → v0.3

**Goal:** beat SafeLine on detection quality, and prove it publicly.
**Main users:** developers, SaaS teams, security people.

- [ ] Semantic engine: SQL, JavaScript/HTML, shell and path parsers
- [ ] **Open benchmark:** public attack and clean-traffic sets, scripts anyone can rerun, results for hostwall, SafeLine, BunkerWeb and ModSecurity
- [ ] CVE virtual patches as an open, regularly updated rule feed
- [ ] False-positive workflow: suggestions from monitor mode, one-click exceptions, exception review
- [ ] Alerts: Slack, Discord, Telegram, email, webhook; weekly email report *Alerts (plus ntfy) ship in v1.2; the weekly report is still to come.*
- [ ] SSO (OpenID Connect: Google, GitHub, any provider) in front of sites and for the dashboard
- [ ] Mutual TLS (client certificates)
- [ ] Caching
- [ ] S3-compatible backup
- [ ] OpenTelemetry export
- [ ] MCP server for AI-assisted management
- [ ] Dashboard translations (English first, then Chinese, Spanish, Portuguese, German, French, Hindi)
- [ ] Grant applications: NLnet / NGI Zero, Sovereign Tech Agency, OpenSSF
- [ ] **Benchmark launch:** blog post and comparison pages

**Exit criteria:** detection rate at least as high as SafeLine's in the open benchmark, with equal or fewer false positives.

---

## Phase 4: Scale + v1.0 (months 9–12) → v1.0

**Goal:** full feature parity and more, proven secure, ready for hosting companies and enterprises.
**Main users:** hosting providers, MSPs, enterprises.

- [ ] Clustering: `hostwall join <token>`, config sync, shared rate limits (built-in sync or Redis)
- [ ] Kubernetes: Helm chart, ingress controller
- [ ] WASM plugin system (proxy-wasm compatible), plugin SDK, marketplace on www.hostwall.io
- [ ] Waiting room for traffic spikes
- [ ] OpenAPI schema validation
- [ ] TCP/UDP stream mode; PHP-FPM
- [ ] ClickHouse and PostgreSQL log storage for large setups
- [ ] Open-proxy / reverse-scan detection
- [ ] Optional: ML anomaly scoring; dynamic HTML/JS protection
- [ ] Detection-only mode for Kong, Envoy, Traefik and nginx
- [ ] npm `hostwall` Node.js middleware and event SDK
- [ ] One-click images: DigitalOcean, Hetzner, Vultr, Linode; Coolify, CapRover, Unraid templates
- [ ] External security audit (funding via OSTIF / OpenSSF), fuzzing in CI, stable API promise
- [ ] Apply to become an OWASP project
- [ ] **v1.0 launch**

**Exit criteria:** security audit passed; every feature in [docs/features.md](./docs/features.md) shipped or explicitly dropped; 3-node cluster benchmark published.

---

## After v1.0

Releases every 2–4 weeks, quarterly benchmark updates, more maintainers from active contributors. The core stays free.
