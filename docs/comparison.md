# HostWall vs SafeLine vs BunkerWeb

SafeLine and BunkerWeb figures are approximate, from their public docs, README files and reviews as of December 2026; check them before quoting. **HostWall figures are targets**: HostWall is in development.

## Overview

| | SafeLine | BunkerWeb | HostWall |
| --- | --- | --- | --- |
| Made by | Chaitin Tech | Bunkerity | HostWall community |
| Built on | Tengine (nginx fork) + closed detector | nginx + Lua + ModSecurity | Go, one binary, Coraza + own semantic engine |
| License | Open dashboard, closed engine | AGPL-3.0 | Apache-2.0, 100% open |
| Paid edition | Pro | Pro (per service) | None |
| Main strength | Semantic detection, few false positives | Many features | Easy, fully open, everything free |
| Main weakness | Closed engine, heavy, mostly Chinese community | Complex setup, many features paid | New and unproven |

## Install and operate

| | SafeLine | BunkerWeb | HostWall |
| --- | --- | --- | --- |
| Install | Script + Docker Compose | Docker, Linux packages, Kubernetes | One command or one file |
| Docker required | Yes | Recommended | No |
| Programs to run | ~7 containers | 3–4 services | 1 |
| Database | PostgreSQL | MariaDB / MySQL / PostgreSQL / SQLite | Built-in SQLite |
| Minimum RAM | ~1 GB | ~512 MB–1 GB | ~64–128 MB |
| Disk | ~5 GB+ | ~2 GB+ | <100 MB + logs |
| OS | Linux (x86 needs SSSE3) | Linux | Linux, Windows, macOS |
| Raspberry Pi | heavy | heavy | light |
| Time to first protected site | ~10–20 min | ~15–30 min | under 2 min |
| Upgrade | script, pull images | pull images / packages | `hostwall upgrade`, signed, automatic rollback |
| Config changes | dashboard | env vars / dashboard | dashboard, YAML, API, CLI; live reload |
| Backup | database dump + files | database dump (S3 is Pro) | copy one file (S3 free) |
| Several nodes | Pro | Swarm / Kubernetes / Redis | `hostwall join` |
| Air-gapped | partial | ✅ | ✅ offline rule bundles |

## Hosting cost for users

| Setup | SafeLine / BunkerWeb | HostWall |
| --- | --- | --- |
| Smallest working server | 2 GB VPS (~$10–12/month) | 512 MB VPS (~$4–5/month), or the app's own server |
| Small business, 10 sites | 2–4 GB VPS | 1 GB VPS |
| High traffic | several large nodes + database | several small nodes, no shared database |
| vs managed WAF (Cloudflare Pro, AWS WAF) | $20+/month per site or per-request billing | $0 software cost |

## Features

The detailed feature-by-feature table, including open-appsec and CrowdSec, is in [features.md](./features.md). In short:

- **Covered by all three:** OWASP-class attack protection, rate limiting, bot challenges, IP and geo rules, automatic HTTPS, dashboard, API.
- **Paid in BunkerWeb, free in HostWall:** anti-DDoS, load balancing, caching, custom pages, SSO, OpenAPI validation, users and roles, Prometheus, reports, S3 backup, migration.
- **Only in SafeLine today:** waiting room, dynamic HTML/JS protection, semantic engine. HostWall plans all three, with the engine open.
- **Only in HostWall:** verified-bot and AI-crawler controls, Windows and macOS support, one-file backup, signed upgrades with rollback, public rerunnable benchmark.

## Scorecard

| | SafeLine | BunkerWeb | HostWall (target) |
| --- | --- | --- | --- |
| Ease of use | ⭐⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| Detection quality | ⭐⭐⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ after Phase 3 |
| Feature breadth | ⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ after Phase 4 |
| Openness | ⭐⭐ | ⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| Lightweight | ⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| Free features | ⭐⭐⭐ | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| Maturity today | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐ | ⭐ |

## Sources

- [SafeLine on GitHub](https://github.com/chaitin/SafeLine)
- [SafeLine Free vs Pro (DEV)](https://dev.to/carrie_luo1/safeline-waf-freecommunity-vs-pro-4fd8)
- [BunkerWeb features (docs 1.6.8)](https://docs.bunkerweb.io/1.6.8/features/)
- [BunkerWeb pricing](https://www.bunkerweb.io/?p=73)
- [open-appsec docs](https://docs.openappsec.io/what-is-open-appsec)
- [CrowdSec AppSec docs](https://docs.crowdsec.net/docs/appsec/intro)
