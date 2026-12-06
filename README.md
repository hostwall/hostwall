<div align="center">

<h1>HostWall</h1>

**The open-source web application firewall that takes two minutes to set up.**

Blocks attacks in front of any website or API.<br>
One file to install. Automatic HTTPS. Built-in dashboard. Everything free, with no paid edition.

[![CI](https://github.com/hostwall/hostwall/actions/workflows/ci.yml/badge.svg)](https://github.com/hostwall/hostwall/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/hostwall/hostwall)](https://goreportcard.com/report/github.com/hostwall/hostwall)
[![license](https://img.shields.io/badge/license-open%20source-blue)](./LICENSE)
[![status](https://img.shields.io/badge/status-v1.0%20stable-green)](./ROADMAP.md)
[![Discussions](https://img.shields.io/github/discussions/hostwall/hostwall?label=discussions)](https://github.com/hostwall/hostwall/discussions)

[Quick start](#quick-start) · [Docs](#documentation) · [Why HostWall](#why-hostwall) · [Roadmap](./ROADMAP.md) · [Comparison](./docs/comparison.md) · [Contribute](#-get-involved) · [Sponsor](#-sponsors)

⭐ [Star this repo](https://github.com/hostwall/hostwall) to follow progress · 💬 [Discussions](https://github.com/hostwall/hostwall/discussions) · 💖 [Sponsor](https://github.com/sponsors/ckgiri)

</div>

---

> [!WARNING]
> **HostWall v1.0 is the first stable release.** It hasn't had an external security audit yet. Start every site in **monitor mode** (the default), check what it would block, and only then switch to block mode. Feedback is very welcome.

## Quick start

On a Linux server with systemd:

```sh
curl -fsSL https://www.hostwall.io/install | sh
```

Then open the dashboard through an SSH tunnel (`ssh -L 9443:127.0.0.1:9443 you@your-server`, then https://localhost:9443), sign in as `admin` with the initial password the installer printed, choose your own password, and add your domain and your app's address. HTTPS is automatic. New sites start in **monitor mode**, so you can see what would be blocked before anything is.

👉 **[Quickstart: from a fresh VPS to a protected site in 5 minutes](./docs/quickstart.md)**

Docker, manual install, Windows and macOS: see the [install guide](./docs/install.md).

## Screenshots

<p align="center">
  <img src="./docs/images/overview-dark.png" alt="hostwall dashboard overview: requests, blocked attacks, top attack types and recent events" width="880">
</p>
<p align="center">
  <img src="./docs/images/attack-detail-dark.png" alt="Attack detail page explaining in plain language why a SQL injection request was blocked, with Allow this options" width="880">
</p>

## Why HostWall?

Self-hosted WAFs today are either **heavy** (several containers, a database, a gigabyte of RAM), **partly closed** (the detection engine is a binary you can't read), or **split into free and paid editions**. HostWall is built to fix all three.

|                                    | SafeLine           | BunkerWeb               | **HostWall**                    |
| ---------------------------------- | ------------------ | ----------------------- | ------------------------------- |
| Install                            | Docker, ~7 containers | Docker, 3–4 services | **One binary, Docker optional** |
| Database                           | PostgreSQL         | MariaDB / MySQL / PostgreSQL / SQLite | **Built in (SQLite)** |
| Minimum RAM                        | ~1 GB              | ~512 MB–1 GB            | **~64–128 MB** (target)         |
| Detection engine                   | Closed binary      | Open (ModSecurity + CRS) | **Open (Coraza + OWASP CRS v4)**; open semantic engine planned |
| Paid edition                       | Pro                | Pro                     | **None, everything free**       |
| Linux / Windows / macOS            | Linux              | Linux                   | **All three, x86 and ARM**      |
| Backup / move server               | Database dump      | Database dump           | **One file (`hostwall backup`)** |
| Rate limits                        | ✅                 | ✅                      | ✅ Per IP, per site              |
| Bot challenges                     | ✅                 | ✅                      | Planned                         |
| Country blocking                   | ✅                 | ✅                      | ✅ Built-in geolocation          |

Figures for other products are approximate, from their public docs. HostWall's RAM figure is a target. SafeLine and BunkerWeb are mature and have many more features today. See the [full comparison](./docs/comparison.md).

## What's in v1.0

- 🛡️ **Attack protection** with the OWASP Core Rule Set v4 on [Coraza](https://coraza.io/): SQL injection, XSS, command injection, path traversal, PHP and Java attacks, scanners and protocol abuse. Paranoia levels 1–4 per site.
- 👀 **Monitor mode** by default, then **block** when you're ready. Fail open or fail closed per site.
- 💬 **"Why was this blocked?"** in plain language for every event, and **"Allow this"** exceptions limited to one field, one path or one site.
- 🔒 **Automatic HTTPS** with Let's Encrypt and HTTP-to-HTTPS redirects.
- 🌐 **Reverse proxy** for several sites, with WebSocket, HTTP/2, gzip compression, security header presets, load balancing (round robin or sticky), custom host and request/response headers, timeouts, upload limits, and the real client IP behind Cloudflare and other proxies.
- 🚦 **Access control:** block IP addresses, ranges and whole countries, always allow trusted addresses, and limit requests per IP address.
- 🌍 **Geolocation** with a built-in reader and the free DB-IP country database, updated automatically. No visitor data leaves your server.
- 📊 **Built-in dashboard** with optional 2FA, light and dark themes: overview, **traffic analytics** with a world map, **insights** with one-click fixes, sites, attacks, a request log, access rules, exceptions and an activity log.
- ⚙️ **Config as code:** the same sites in the dashboard, a YAML file or the CLI. Live reload that keeps the running config if the new one is invalid.
- 🧰 **CLI:** `status`, `site`, `logs`, `backup`, `restore`, `admin reset` and signed `upgrade` with automatic rollback.
- 📈 **Prometheus** metrics endpoint. No telemetry.

### Coming next

Alerts (email, Slack, webhooks), flood protection and an "I'm under attack" switch, proof-of-work bot challenges, verified good bots and AI-crawler controls, app health checks, wildcard certificates, then an open semantic engine and a public benchmark. Full list: [docs/features.md](./docs/features.md).

## Documentation

The full docs are at **[www.hostwall.io/docs](https://www.hostwall.io/docs/)**. They are built from the Markdown in [`docs/`](./docs/), so the links below work on GitHub too.

| | |
| --- | --- |
| [Quickstart](./docs/quickstart.md) | Fresh VPS to protected site in 5 minutes |
| [Install](./docs/install.md) | Script, Docker, manual, from source, Windows, macOS |
| [Configuration](./docs/configuration.md) | Every YAML key and its default |
| [CLI](./docs/cli.md) | Every command and flag |
| [Behind Cloudflare](./docs/cloudflare.md) | CDNs, proxies and the real client IP |
| [False alarms](./docs/false-positives.md) | Monitor mode and "Allow this" |
| [FAQ](./docs/faq.md) | Performance, privacy, backups, comparisons |
| [Troubleshooting](./docs/troubleshooting.md) | Ports, certificates, 502s, lockouts |

## Roadmap

| Phase | Version | Focus |
| ----- | ------- | ----- |
| **1. Foundation + MVP** | v1.0 ✅ | Proxy, automatic HTTPS, OWASP CRS, monitor mode, dashboard, install script |
| **2. Protection** | v1.0 ✅, rest in v1.1 | Bots, rate limits, flood protection, access control, load balancing, users |
| **3. Intelligence** | v1.2 | Semantic engine, public benchmark, CVE patches, SSO, alerts |
| **4. Scale** | v2.0 | Clustering, Kubernetes, plugins, security audit |

Details in [ROADMAP.md](./ROADMAP.md).

## Building from source

Requires Go 1.27.4 or newer.

```sh
git clone https://github.com/hostwall/hostwall.git
cd hostwall
make build      # or: go build ./cmd/hostwall
./bin/hostwall version
```

To try it locally without a domain, see [examples/local](./examples/local/hostwall.yaml).

## 🙌 Get involved

HostWall is built in the open from day one. Good ways to help right now:

- ⭐ Star the repo and share it with people who run their own servers.
- 🧪 Try it and tell us what was confusing in [Discussions](https://github.com/hostwall/hostwall/discussions).
- 🚦 Report [false positives](./docs/false-positives.md#report-false-positives): they improve detection for everyone.
- 🛠️ Pick a [good first issue](https://github.com/hostwall/hostwall/labels/good%20first%20issue). See [CONTRIBUTING.md](./CONTRIBUTING.md).

## 💖 Sponsors

HostWall is free and will stay free, with no paid edition. Sponsorship pays for test servers, a security audit and development time.

[Become a sponsor](https://github.com/sponsors/ckgiri)

## Family

HostWall is part of a family of open projects:

- [cloud-ip-ranges](https://github.com/ip-ranges/cloud-ip-ranges): IP ranges of cloud and hosting providers.
- [ai-bot-guard](https://github.com/ai-bot-guard/ai-bot-guard): AI bot control as middleware for Node.js apps.

## License

Open source and free. See [LICENSE](./LICENSE).
