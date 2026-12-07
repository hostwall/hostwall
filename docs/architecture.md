# Architecture

## Stack

| Part | Choice | Why |
| --- | --- | --- |
| Language | Go | Fast enough, one static binary for every OS, large contributor pool, stable since 2012 |
| Proxy | Go standard library reverse proxy, tuned | Full control of the request path; HTTP/1.1, HTTP/2, WebSocket; HTTP/3 in Phase 2 |
| HTTPS | [certmagic](https://github.com/caddyserver/certmagic) | Automatic Let's Encrypt / ZeroSSL, DNS challenge, wildcards |
| Rule engine | [Coraza](https://github.com/corazawaf/coraza) + [OWASP CRS](https://coreruleset.org) | Mature, CRS-compatible, Apache-2.0, an OWASP project |
| Smart detection | Own semantic engine (Phase 3) | SQL, JS/HTML, shell and path parsers; low false positives |
| Bots and IPs | [cloud-ip-ranges](https://github.com/ip-ranges/cloud-ip-ranges) | Verified bots, AI crawlers, cloud and CDN ranges |
| Storage | Built-in SQLite; optional ClickHouse / PostgreSQL (Phase 4) | Nothing to install; scales when needed |
| Dashboard | Plain JavaScript modules, embedded in the binary | One file to ship, no build step, small and easy to audit |
| Plugins | WASM, proxy-wasm compatible (Phase 4) | Sandboxed, any language |

**Why Go and not Rust?** Coraza and certmagic exist and are mature in Go; nothing equivalent exists in Rust. Go gives a v0.1 in weeks, not months. The semantic engine sits behind a narrow interface (bytes in, verdict out), so it can be rewritten in Rust and compiled to WASM later if benchmarks show the need. A WASM build would also run inside Envoy, nginx and Kong.

## One binary, two planes

```
                 ┌──────────────────────── hostwall (one Go binary) ────────────────────────┐
                 │                                                                          │
  Visitors       │  DATA PLANE  :80 / :443                                                  │   Your apps
 ──────────────► │  ┌──────────┐   ┌─────────────────┐   ┌──────────────┐   ┌────────────┐   │
                 │  │ TLS      │──►│ Security        │──►│ Reverse      │──►│ Load       │───┼──► app1:3000
                 │  │ certmagic│   │ pipeline        │   │ proxy        │   │ balancer   │───┼──► app2:8080
                 │  └──────────┘   └───────┬─────────┘   └──────────────┘   └────────────┘   │
                 │                         │ events                                         │
                 │                         ▼                                                │
                 │        ┌────────────────────────────────────────┐                        │
                 │        │ Storage: SQLite                        │───► optional ClickHouse │
                 │        │ config · events · stats · users        │     / PostgreSQL        │
                 │        └────────────────────────────────────────┘                        │
                 │                         ▲                                                │
  Admins         │  CONTROL PLANE  127.0.0.1:9443 by default                                │
 ──────────────► │  ┌───────────┐ ┌──────────┐ ┌───────────┐ ┌────────────────────────┐     │
  browser, CLI,  │  │ Dashboard │ │ REST API │ │ MCP (AI)  │ │ Updater: CRS, bot and  │◄────┼── bot lists,
  AI assistants  │  │ (web UI)  │ │ + YAML   │ │ Phase 3   │ │ IP feeds, releases     │     │   cloud-ip-ranges,
                 │  └───────────┘ └──────────┘ └───────────┘ └────────────────────────┘     │   CRS releases
                 └──────────────────────────────────────────────────────────────────────────┘
                        alerts ▼ (Slack, Discord, email, webhook)     metrics ▼ (Prometheus, OpenTelemetry)
```

- The **dashboard listens on localhost by default** and requires a password you choose at first sign-in; 2FA is optional and recommended. It can be disabled, or run as a separate process (`hostwall ui` / `hostwall proxy`) for strict setups.
- Config changes from any source (dashboard, YAML, API, CLI) go through the same validation and are applied with **live reload**; a failed reload rolls back.

## Request pipeline (fast path first)

```
 Request
   │
   ▼
 1. Allow / block lists ─ IP, country, ASN, user-agent, URL ──────────► BLOCK (403)
   │ pass
   ▼
 2. Bot intelligence ─ verified bot ─────────────────────────────────► FAST ALLOW ─► app
   │                 └ known bad bot ───────────────────────────────► CHALLENGE / BLOCK
   │ unknown
   ▼
 3. Rate limit / flood ─ over limit ─────────────────────────────────► 429 / PoW challenge
   │ ok
   ▼
 4. Quick keyword scan (one pass, microseconds)
   │ └ nothing suspicious, static file ────────────────────────────► app   (most traffic)
   │ suspicious
   ▼
 5. Deep inspection ─ semantic engine → OWASP CRS (Coraza) → CVE virtual patches
   │ score
   ▼
 ALLOW ─► app       MONITOR ─► log, allow       BLOCK ─► block page
   │
   └──► event ─► storage ─► dashboard · alerts · metrics
```

Performance targets: about 2–3 ms added for clean requests on a small VPS, more for large form or JSON bodies (every field is checked), under 128 MB RAM for a small site. Measured on a 2-core laptop CPU (2026-12-06): 2.7 ms added per clean GET, about 1,200 clean requests a second, 65 MB idle. Since v1.1 the rules skip a regular expression when the text lacks a word that the expression needs (Coraza's regex prefilter), which halves the time for form and JSON bodies: a JSON body with about 900 fields went from about 590 ms to about 290 ms of CPU on the same laptop, a 100-field body from 49 ms to 28 ms. A test checks that the same rules match with and without the prefilter.

Failure handling: each site chooses **fail open** (serve traffic if inspection errors or times out) or **fail closed** (block). Inspection has per-request time and body-size limits.

## Admin flow

```
 Install ──► First sign-in ────────────► Monitor mode ─────────────► Block mode
 curl|sh     1. admin + new password         see "would block"            one click
 docker      2. domain + app address      "allow this" on false        alerts on
 .exe        3. HTTPS automatic ✓          positives                    attacks
```

## Scaling (Phase 4)

```
                    ┌──────────────────────┐
  Internet ────────►│ Load balancer / DNS  │
                    └────┬─────────┬───────┘
                         ▼         ▼        ▼
                    ┌────────┐ ┌────────┐ ┌────────┐
                    │ node 1 │ │ node 2 │ │ node 3 │   each node is a full WAF
                    └───┬────┘ └───┬────┘ └───┬────┘
                        └── config push + shared rate limits (built-in sync or Redis)
                                   ▼
                        ┌───────────────────────┐
                        │ primary (dashboard)   │──► optional ClickHouse for large logs
                        └───────────────────────┘
  Add a node: hostwall join <token>
```

## Plugins (Phase 4)

Core security features are **built in, never plugins**, so nothing is held back. Plugins extend HostWall:

| Kind | Use | Phase |
| --- | --- | --- |
| Rule packs (YAML / CRS rules) | Application presets, extra CVE rules | 2 |
| Webhooks / external services | Alerts, log export (Splunk, Elastic, Loki, Datadog) | 3 |
| WASM plugins (proxy-wasm) | Custom request logic in any language, sandboxed | 4 |

Plugins are signed, versioned and declare permissions (read request, modify response, network access). Go native plugins and embedded Lua are not used: native plugins are fragile across versions, and Lua isn't sandboxed.

## Repository layout

```
cmd/hostwall/       binary and CLI
internal/           packages, created per phase (see internal/README.md)
internal/dashboard/web/   dashboard UI (plain JavaScript, no build step)
packaging/          systemd unit
scripts/            install script
rules/              rule packs and presets (Phase 2)
bench/              benchmark harness and data sets (planned)
docs/               planning docs
examples/           example configuration
```
