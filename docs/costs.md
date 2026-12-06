# Project costs

What it costs to run HostWall as an open-source project, and how to cover it. Prices are approximate (December 2026); check before budgeting.

## Running costs

| Item | Free option | Paid (typical) |
| --- | --- | --- |
| Domain www.hostwall.io | – | ~$40–70 / year |
| GitHub: code, issues, CI, releases | free for public repos | $0 |
| Container images | GitHub Container Registry; Docker Sponsored OSS | $0 |
| Website and docs | Cloudflare Pages, Netlify, GitHub Pages | $0 |
| Live demo server | hosting-provider credits | ~$5–12 / month |
| Benchmark and test servers | own PC, spot instances | ~$10–30 / month, or only when needed |
| Rule and IP feed hosting | GitHub releases, Cloudflare R2 free tier | $0 |
| Release signing | Ed25519 key in a GitHub secret + GitHub build provenance | $0 |
| Windows code signing | SignPath Foundation (free for OSS) | ~$200–500 / year |
| macOS signing and notarisation | – | $99 / year |
| Email (hello@, security@) | Cloudflare or ImprovMX forwarding | $0 |
| Community | Discord, GitHub Discussions | $0 |
| Translations | Weblate / Crowdin free for OSS | $0 |

## One-time or occasional

| Item | Cost | Free option |
| --- | --- | --- |
| External security audit (before v1.0) | ~$10,000–50,000+ | OSTIF, OpenSSF Alpha-Omega |
| Logo and branding | $0–500 | self-made |
| Bug bounty (after v1.0, optional) | per bug | hall of fame without cash |

## Total

| Budget | Per year | Covers |
| --- | --- | --- |
| Minimum | ~$100–150 | domain + small demo VPS |
| Recommended | ~$300–600 | domain, demo and test VPS, Apple signing |
| Comfortable | ~$1,000–2,000 | plus paid Windows certificate, branding, launch spend |
| Security audit | +$10k–50k once | usually grant-funded |

The largest cost is development time: about 3 months per phase for one developer with AI help, then 5–15 hours a week after v1.0 for reviews, releases and community. Ten sponsors at $10/month cover all running costs; grants can fund development time and the audit.
