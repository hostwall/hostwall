# User experience

How people will install, set up and use HostWall. This is the target for Phase 1 and later; commands and screens are designs, not yet implemented.

## Install (choose one)

**Linux, recommended:**

```sh
curl -fsSL https://www.hostwall.io/install | sh
```

The script detects OS and CPU, downloads the signed binary, verifies its signature, installs a system service and prints:

```
✔ hostwall v0.2.0 installed
✔ Service started (systemd)

[HostWall] Dashboard:          https://203.0.113.10:9443
[HostWall] Initial username:   admin
[HostWall] Initial password:   K7Q2-9XMP-4HRT-WN8C
```

**Docker (one container, no Compose needed):**

```sh
docker run -d --name hostwall \
  -p 80:80 -p 443:443 -p 9443:9443 \
  -v hostwall-data:/var/lib/hostwall \
  --restart unless-stopped \
  ghcr.io/hostwall/hostwall:latest
```

**Package managers (Phase 2):** `apt install hostwall`, `dnf install hostwall`, `brew install hostwall`, `winget install hostwall`, `scoop install hostwall`.

**One-click (Phase 4):** DigitalOcean, Hetzner, Vultr and Linode images; Coolify, CapRover, Unraid, TrueNAS and Portainer templates; `helm install hostwall hostwall/hostwall`.

## Set up

1. **Point DNS** for the domain to the HostWall server. The first-site step checks it and shows ✅ or what to fix.
2. **First sign-in:**

```
┌──────────────────────────── HostWall ────────────────────────────┐
│  ✓ Sign in              ② New password          ③ First site      │
│  admin / initial pw     at least 10 chars       Domain:  example.com
│                         strength meter          App URL: localhost:3000
│                                                 (•) Monitor first  │
│                                                 [ Add site → ]     │
└──────────────────────────────────────────────────────────────────┘
```

   The initial password is also in `initial-admin.txt` in the data directory until you change it. Two-factor sign-in is optional and recommended (Settings → Security).
3. **Monitor, then block.** For a few days the dashboard shows what *would* be blocked. Real attacks need no action; false positives get one click on **Allow this**. Then **Switch to Block mode**.

Total time to a protected site: about 2 minutes.

## Common setups

| Situation | How |
| --- | --- |
| App on the same server | Upstream `localhost:PORT`; close the app's port to the internet |
| App on another server | Upstream `http://10.0.0.5:8080` |
| Behind Cloudflare or another CDN | Keep it; HostWall trusts CDN ranges (from cloud-ip-ranges) for the real client IP |
| Already using nginx or Caddy | Put HostWall in front; detection-only plugin mode in Phase 4 |
| Home server | Install on a Raspberry Pi or NAS; forward ports 80/443 to it |
| Kubernetes | Helm chart and ingress controller (Phase 4) |

## Config as code

Everything in the dashboard can also be set in YAML. See [examples/hostwall.yaml](../examples/hostwall.yaml).

```sh
hostwall validate                 # check the file
hostwall reload                   # apply with no downtime; rolls back on error
```

## CLI

```sh
hostwall status                   # health, sites, certificates
hostwall logs --attacks           # live attack log
hostwall site add example.com --upstream localhost:3000
hostwall mode example.com block
hostwall upgrade                  # signed update, automatic rollback
hostwall backup                   # one file
hostwall restore backup.tar.gz    # move to a new server
hostwall join <token>             # add to a cluster (Phase 4)
hostwall uninstall
```

## Dashboard

```
hostwall
├── Overview         live traffic, blocked, top threats, health
├── Sites            sites, upstreams, HTTPS, presets, mode
├── Attacks          attack log, filters, why blocked, allow / block
├── Bots             verified bots, AI crawlers, bad bots, challenges      (Phase 2)
├── Access control   IP / geo / ASN lists, rate limits, password and SSO   (Phase 2–3)
├── Rules            CRS level, custom rules, visual builder, rule packs   (Phase 1–2)
├── Plugins          marketplace, installed plugins                        (Phase 4)
├── Reports          daily and weekly reports, export                      (Phase 3)
├── Alerts           Slack, Discord, Telegram, email, webhook              (Phase 3)
├── Nodes            cluster nodes, health, versions                       (Phase 4)
└── Settings         users and roles, 2FA, SSO, backup, updates, API keys, MCP
```

**Overview:**

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ hostwall    Overview  Sites  Attacks  Bots  Access  Rules  ⚙      🔔3  Admin │
├──────────────────────────────────────────────────────────────────────────────┤
│ Last 24h ▼                                              ● All systems normal │
│ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐   │
│ │ Requests   │ │ Blocked    │ │ Challenged │ │ Bots       │ │ Added      │   │
│ │ 1.24M  ↑8% │ │ 3,412 ↓12% │ │ 812        │ │ 18% traffic│ │ latency    │   │
│ │            │ │            │ │            │ │            │ │ 0.4 ms     │   │
│ └────────────┘ └────────────┘ └────────────┘ └────────────┘ └────────────┘   │
│ Traffic (allowed / blocked) chart            Attack map: countries, ASNs     │
│ Top attacks: SQL injection 41% · Scanners 22% · XSS 15% · Traversal 9%       │
│ Recent: SQLi blocked  /login  185.x.x.x  example.com  2s ago  [details]      │
└──────────────────────────────────────────────────────────────────────────────┘
```

**Attack details**, the screen that decides whether users trust HostWall:

```
┌─ Blocked: SQL injection ───────────────────────────────── example.com ──────┐
│ Why blocked?                                                                │
│   Parameter "id" contains SQL that changes the query:                       │
│   id = 1' UNION SELECT username,password FROM users--                       │
│   Detected by: semantic engine · also CRS 942100 · confidence: high         │
│ Visitor: 185.x.x.x · Netherlands · AS12345 HostingCo · not a known bot      │
│ Request: GET /products?id=...  ·  UA sqlmap/1.8  ·  12:04:31                │
│ [ Block IP 24h ]  [ Allow this ▼ ]  [ Copy as cURL ]                        │
│                     ├ only this parameter on this path                      │
│                     ├ this rule on this path                                │
│                     └ this IP                                               │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Key journeys

| # | Journey | Target |
| --- | --- | --- |
| 1 | Install → first protected site | under 2 minutes, no docs needed |
| 2 | "Is my site safe?" | answered by the Overview in 3 seconds |
| 3 | "Why was my customer blocked?" | find, understand and allow in under 30 seconds |
| 4 | Under attack | one "I'm under attack" switch challenges everyone instantly |
| 5 | Block AI crawlers | one toggle on the Bots page |
| 6 | Weekly check-in | weekly email report |
| 7 | Upgrade | banner → click → zero downtime, automatic rollback |
| 8 | Move server | backup → copy one file → restore |

## Quality bars

| Area | Target |
| --- | --- |
| Latency added | under 1 ms for clean requests, under 5 ms with deep inspection |
| Memory | under 128 MB for small sites |
| Dashboard | every page under 1 second |
| False positives | under 1% on the benchmark's clean traffic |
| Detection | 95%+ on the benchmark's attack set |
| Reliability | per-site fail open / fail closed; live reload with rollback |
| Security | 2FA, dashboard on localhost, signed releases, fuzzing in CI |
| Design | clean, light and dark themes, mobile friendly, accessible |
| Docs | every screen links to its doc; every error says how to fix it |
| Support | issues answered within 48 hours |
