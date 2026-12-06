# Good first issues

Starter issues, ready to paste into GitHub. Each one is small, has a clear result, and points at the files to read. Labels refer to [.github/labels.yml](../.github/labels.yml).

Before you start, read [CONTRIBUTING.md](../CONTRIBUTING.md) and run `make check`.

---

## 1. Translate the block page

**Labels:** `good first issue`, `enhancement`, `area: proxy`, `area: i18n`

**Context.** When HostWall blocks a request, the visitor sees a short page ("Request blocked", "Website unavailable", "Site not found"). It is English only, but visitors come from everywhere.

**What to do.**
- Add translations for the four pages in `internal/proxy/pages.go` (title, message, the "give the site owner this reference" sentence, and "Protected by HostWall").
- Pick the language from the request's `Accept-Language` header (`golang.org/x/text/language` is fine, or a small parser; discuss new dependencies first). Fall back to English.
- Set the page's `<html lang>` to the chosen language.
- Start with two or three languages you know well; others can follow in separate PRs.

**Files.** `internal/proxy/pages.go`, `internal/proxy/proxy_test.go`.

**How to test.** Table test: `Accept-Language: de-DE,de;q=0.9` returns German, `xx` returns English, and the JSON variant (`Accept: application/json`) still works. Manually: `curl -H 'Accept-Language: es' "http://localhost:8080/?id=1%27%20OR%20%271%27%3D%271"` with the [local setup](../examples/local/hostwall.yaml).

---

## 2. Add `--json` output to `hostwall status` and `hostwall site list`

**Labels:** `good first issue`, `enhancement`, `area: cli`

**Context.** `status` and `site list` print tables for humans. Scripts and monitoring need something they can parse.

**What to do.**
- Add a `--json` flag to both commands. Print one JSON object (status: running, version, uptime, data dir, config path, whether the initial password is still in use, sites with 24 h stats) or an array of sites.
- Never print the initial password in JSON output.
- Keep the table output unchanged.

**Files.** `cmd/hostwall/commands.go` (`cmdStatus`, `cmdSite`), `cmd/hostwall/main_test.go`, `docs/cli.md`.

**How to test.** Add tests that run the command against a temporary data directory and `json.Unmarshal` the output. `hostwall status --json | jq .`.

---

## 3. Add `--json` and `--since` to `hostwall logs`

**Labels:** `good first issue`, `enhancement`, `area: cli`

**Context.** `hostwall logs` prints one line per event. It accepts an `--attacks` flag that does nothing, and there's no way to ask for "the last hour".

**What to do.**
- `--json`: print one JSON object per line (JSON Lines), including rule IDs, so it works with `-f` and `jq`.
- `--since 1h` (a Go duration): only events newer than that. `storage.EventFilter` already has a `Since` field.
- Document both in `docs/cli.md`.

**Files.** `cmd/hostwall/commands.go` (`cmdLogs`, `printEvent`), `internal/storage/events.go`.

**How to test.** Unit test with a few events inserted into a temporary database. Manually: `hostwall logs --json -n 5 | jq .category`.

---

## 4. Tests for `internal/recorder`

**Labels:** `good first issue`, `tests`, `area: storage`

**Context.** The recorder buffers events and per-minute statistics off the request path, drops events when its queue is full, and serves the Prometheus `/metrics` output. It has no tests.

**What to do.** Add `internal/recorder/recorder_test.go` covering:
- requests and events end up in the database after `Flush`;
- a full queue drops events and counts them instead of blocking;
- `WriteMetrics` output is valid Prometheus text format and contains `hostwall_requests_total` with the right labels (escape-check a site name with a quote in it).

**Files.** `internal/recorder/recorder.go`, `internal/storage/storage_test.go` (for how to open a temporary database).

**How to test.** `go test -race ./internal/recorder/`.

---

## 5. Tests for `internal/server` helpers

**Labels:** `good first issue`, `tests`, `area: config`

**Context.** `internal/server` has no tests. Several helpers are pure functions and easy to test.

**What to do.** Add tests for:
- `mergeSites`: a dashboard site that clashes with a file site is skipped with a warning (the file wins);
- `listenersChanged`;
- `dashboardURL`: `0.0.0.0` becomes `<this-server-ip>`, `dashboard_tls: false` gives `http://`, `"off"` is handled.

**Files.** `internal/server/server.go`.

**How to test.** `go test -race ./internal/server/`.

---

## 6. Tests for certificate status in `internal/tlsmgr`

**Labels:** `good first issue`, `tests`, `area: tls`

**Context.** `tlsmgr` turns certmagic events into the certificate status shown on the Sites page. It has no tests, and `proxy.CanUseACME` decides which hostnames get certificates.

**What to do.**
- Test `onEvent`: `cert_obtaining` → `pending`, `cert_obtained` → `valid`, `cert_failed` → `error` with the message.
- Test `Status` for an unknown domain (`none`).
- Add table cases for `CanUseACME` in `internal/proxy/proxy_test.go` (IP, `localhost`, `.local`, `.home.arpa`, wildcard, a name without a dot, a normal domain).

**Files.** `internal/tlsmgr/tlsmgr.go`, `internal/proxy/proxy.go`.

**How to test.** `go test -race ./internal/tlsmgr/ ./internal/proxy/`. No network access needed.

---

## 7. Add `--fail`, `--headers` and `--compress` to `hostwall site add`

**Labels:** `good first issue`, `enhancement`, `area: cli`

**Context.** The dashboard can set every site option, but `hostwall site add` only supports upstream, aliases, mode, paranoia and TLS. Every feature should be usable from the dashboard, YAML and CLI.

**What to do.** Add `--fail open|closed`, `--headers basic|strict|off` and `--compress true|false` to `site add`. The dashboard's site form doesn't offer `compress` yet either; adding it there (under Advanced settings) is a good companion PR. Consider a `hostwall site set <domain> --key value` command for existing dashboard sites (discuss in the issue first).

**Files.** `cmd/hostwall/commands.go` (`cmdSite`, `siteUsage`), `docs/cli.md`.

**How to test.** Add a site with each flag, then check `hostwall site list` and the dashboard. Invalid values must fail with the validation message from `internal/config`.

---

## 8. Dark and light favicon for the dashboard

**Labels:** `good first issue`, `enhancement`, `area: dashboard`

**Context.** The dashboard favicon (`internal/dashboard/web/favicon.svg`) is one indigo tile. Browser tabs can be light or dark.

**What to do.** Add a `<style>` block with `@media (prefers-color-scheme: dark)` inside the SVG so the tile and stroke colors adapt, keeping it readable at 16×16 px. Optionally add a small monochrome `mask-icon` variant. Keep it a single small SVG with no external references (the dashboard's Content-Security-Policy forbids them).

**Files.** `internal/dashboard/web/favicon.svg`, `internal/dashboard/web/index.html`.

**How to test.** Run the [local setup](../examples/local/hostwall.yaml) with `HOSTWALL_DEV_WEB=internal/dashboard/web` so UI changes show on reload, and check the tab icon in light and dark system themes in Chrome and Firefox.

---

## 9. OpenRC service for Alpine Linux

**Labels:** `good first issue`, `enhancement`, `area: packaging`, `docs`

**Context.** The install script only sets up a service on systemd. Alpine (popular for small VPSs and containers) uses OpenRC, so users must run `hostwall run` by hand.

**What to do.** Add `packaging/openrc/hostwall` (an `openrc-run` script) that runs as the `hostwall` user with `--config /etc/hostwall/hostwall.yaml --data /var/lib/hostwall`, logs to syslog or `/var/log/hostwall.log`, and can bind ports 80 and 443 (for example with `setcap` or OpenRC's `capabilities`). Document it in `docs/install.md`. Hooking it into the install script can be a follow-up.

**Files.** `packaging/systemd/hostwall.service` (for reference), `scripts/install.sh`, `docs/install.md`.

**How to test.** On an Alpine VM: `rc-service hostwall start`, `rc-update add hostwall`, reboot, and `hostwall status`.

---

## 10. Docs: install guide for Raspberry Pi

**Labels:** `good first issue`, `docs`

**Context.** HostWall builds for ARM64 and is light enough for a Raspberry Pi, a popular home-server choice. There's no guide yet.

**What to do.** Write `docs/raspberry-pi.md`: which Pi models and OS images work (64-bit Raspberry Pi OS is needed for the `arm64` build), install with the script, forwarding ports 80 and 443 on a home router, dynamic DNS, and measured memory use. Link it from `docs/install.md` and `docs/README.md`.

**Files.** `docs/install.md`, `docs/quickstart.md`.

**How to test.** Follow your own guide on a real Pi from a fresh SD card, and include what you measured.
