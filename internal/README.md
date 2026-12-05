# internal/

Go packages that make up the hostwall binary. They are internal so the API can change freely before v1.0.

## Packages in v0.1

| Package | Purpose |
| --- | --- |
| `version` | Build information (`hostwall version`) |
| `config` | YAML config loading and strict validation, trusted proxy lists |
| `server` | Wires everything together: listeners, live reload with rollback, watcher, shutdown |
| `proxy` | Reverse proxy: routing table, real client IP, IP access rules, block and error pages, security headers |
| `waf` | Coraza + OWASP CRS integration, per-site settings, exceptions, plain-language explanations |
| `tlsmgr` | Automatic HTTPS with certmagic, certificate status |
| `storage` | Built-in SQLite: settings, users, sessions, sites, exceptions, access rules, audit log, events, stats, request log |
| `recorder` | Buffers events and stats off the request path; Prometheus metrics |
| `auth` | Passwords, sessions, setup codes, TOTP 2FA, sign-in rate limits |
| `dashboard` | JSON API and the embedded web UI (`dashboard/web`, plain JavaScript, no build step) |

## Planned

| Package | Phase | Purpose |
| --- | --- | --- |
| `ratelimit` | 2 | Rate limits and HTTP flood protection |
| `challenge` | 2 | Proof-of-work challenge, Turnstile/hCaptcha |
| `bots` | 2 | Verified bots and AI crawlers |
| `iprep` | 2 | IP, geo and ASN lists, cloud-ip-ranges, threat feeds |
| `prefilter` | 3 | One-pass keyword scan that lets most clean requests skip deep inspection |
| `semantic` | 3 | Semantic engine: SQL, JS, shell and path parsers |
| `alerts` | 3 | Slack, Discord, email, webhook notifications |
| `mcp` | 3 | MCP server for AI-assisted management |
| `cluster` | 4 | `hostwall join`, config sync, shared rate limits |
| `plugins` | 4 | WASM plugin host (proxy-wasm compatible) |

Packages are created when their phase starts. See [ROADMAP.md](../ROADMAP.md) and [docs/architecture.md](../docs/architecture.md).
