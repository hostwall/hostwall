# Vision

> **Everything SafeLine does, fully open source, free forever, in one file.**

HostWall aims to be the **#1 open-source web application firewall**: the one people recommend first because it is the easiest to run, the most transparent, and as good as or better than the alternatives at stopping attacks.

## Principles

1. **Never hurt real visitors.** False positives and added latency are bugs.
2. **Easy first.** Two minutes from install to a protected site. A feature isn't done until it's easy from the dashboard and documented.
3. **Fully open and free.** No paid edition, no closed engine, no features held back.
4. **Secure defaults.** Monitor mode for new sites, automatic HTTPS, 2FA, dashboard on localhost.
5. **Prove it.** Every claim about detection or speed comes with a public, reproducible benchmark.
6. **Light.** One binary, no required database or Docker, runs on a $4 VPS or a Raspberry Pi.

## Who it's for

| # | Users | What they use today | Why HostWall | Target phase |
| --- | --- | --- | --- | --- |
| 1 | **Self-hosters and homelab users** (Nextcloud, Jellyfin, Home Assistant, Vaultwarden) | Nothing, Cloudflare Tunnel, CrowdSec, SafeLine | One file, Raspberry Pi friendly, free, good dashboard | 1 |
| 2 | **Small businesses and web agencies** (WordPress, Magento, WooCommerce, Laravel) | Cloudflare paid plans, Wordfence, nothing | Many sites in one dashboard, presets, no per-site fees | 2 |
| 3 | **Developers, indie makers and SaaS teams** (APIs, Next.js) | Cloudflare free, rate limits in app code | API and login protection, bot control, config as code | 3 |
| 4 | **Hosting providers and MSPs** | Imunify360, ModSecurity, BunkerWeb | Free, light, "WAF included" for every customer | 4 |
| 5 | **Companies and public sector** needing data to stay local | F5, Imperva, Cloudflare Enterprise, SafeLine Pro | Self-hosted, auditable, Kubernetes, SSO, no licence cost | 4 |
| 6 | **Security teams, students, researchers** | ModSecurity labs | Open engine to study, benchmark, contribute rules | 3 |

Early niches where HostWall can lead quickly:

- **Magento and WordPress shops:** dedicated presets that work without tuning.
- **AI-crawler control:** the best tool for choosing which AI bots may read a site.

## Better than existing players, area by area

| # | Area | Leader today | How HostWall wins | Phase |
| --- | --- | --- | --- | --- |
| 1 | Ease of install | SafeLine | One file, no Docker, 2 minutes | 1 |
| 2 | Lightweight | Caddy + Coraza | Same footprint plus a full dashboard | 1 |
| 3 | Platforms | CrowdSec | Linux, Windows, macOS, ARM, Raspberry Pi | 1 |
| 4 | Openness | BunkerWeb / Coraza | 100% open, including the semantic engine | 1 |
| 5 | Price | – | Everything free | 1 |
| 6 | Upgrade safety | – | Signed upgrades with automatic rollback, live reload | 1 |
| 7 | Dashboard UX | SafeLine | "Why blocked?", one-click allow, mobile friendly | 1–2 |
| 8 | False-positive handling | – (all weak) | Monitor mode by default, narrow automatic exceptions | 1–3 |
| 9 | Config as code | open-appsec | Dashboard, YAML, API, CLI and MCP all equal | 1–3 |
| 10 | Bot management | Cloudflare | Verified bots, AI-crawler controls, proof-of-work | 2 |
| 11 | Feature breadth | BunkerWeb | All BunkerWeb features, including its Pro ones, free | 2–4 |
| 12 | Observability | CrowdSec | Built-in stats, Prometheus, OpenTelemetry, alerts | 1–3 |
| 13 | Detection quality | SafeLine | Semantic engine + CRS + CVE patches | 3 |
| 14 | Transparency | – | Public benchmark anyone can rerun | 3 |
| 15 | Scaling | open-appsec | `hostwall join`, Helm, ingress | 4 |
| 16 | Extensibility | BunkerWeb | Sandboxed WASM plugins + marketplace | 4 |
| 17 | Integrations | open-appsec | Kong, Envoy, Traefik, nginx, npm SDK | 4 |
| 18 | Product security | – | Fuzzing, signed releases, external audit | 4 |
| 19 | Docs and community | BunkerWeb | English-first docs, translations, 48-hour PR reviews | Ongoing |
| 20 | Raw top-end speed | nginx-based WAFs | Fast path, published benchmarks, Rust/WASM hot path if needed | 3–4 |

## Honest limits

No self-hosted WAF can win these; saying so builds trust.

| Area | Who wins | HostWall's answer |
| --- | --- | --- |
| Huge network-level DDoS (100+ Gbps, layer 3/4) | Cloudflare, Akamai, AWS Shield | HostWall handles HTTP (layer 7) floods. For volumetric attacks, run it behind any CDN or DDoS service; it reads real client IPs from them. |
| Global edge caching | Cloudflare, Fastly | Caching on your own server; pair with a CDN if needed |
| Years of maturity | SafeLine, ModSecurity | Close the gap with frequent releases, benchmarks, an external audit and user stories |
