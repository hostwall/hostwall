# Configuration reference

HostWall works without a config file: the defaults are safe, and you can add sites in the dashboard or with the CLI. Use a YAML file when you want settings as code, or to change server-wide settings such as ports, trusted proxies or the HTTPS email.

- [Where the file lives and how changes apply](#where-the-file-lives)
- [`server`](#server): listeners, dashboard, data, trusted proxies, limits
- [`tls`](#tls): automatic HTTPS
- [`defaults`](#defaults): values for sites that don't set their own
- [`challenge`](#challenge) and [`bans`](#bans): visitor checks and automatic bans
- [`alerts`](#alerts): messages to Slack, Discord, Telegram, ntfy, email or a webhook
- [`sites`](#sites): the websites and APIs you protect
- [Modes](#modes), [paranoia levels](#paranoia-levels), [fail open or closed](#fail-open-or-closed), [security header presets](#security-header-presets), [trusted proxies](#trusted-proxies)
- [File sites and dashboard sites](#file-sites-and-dashboard-sites)
- [Full example](#full-example)

## Where the file lives

| OS | Default path |
| --- | --- |
| Linux | `/etc/hostwall/hostwall.yaml` |
| macOS | `/usr/local/etc/hostwall/hostwall.yaml` |
| Windows | `C:\ProgramData\hostwall\hostwall.yaml` |

Change it with `--config <file>` or the `HOSTWALL_CONFIG` environment variable. A missing file is not an error: HostWall uses the defaults.

**Unknown keys are rejected.** A typo such as `upstrem:` fails loudly instead of silently weakening protection. Check the file before applying it:

```sh
sudo hostwall validate
```

### How changes apply

HostWall watches the config file. When the file changes, the running server reloads it within about 2 seconds, with no downtime. `sudo hostwall reload` asks for a reload explicitly (it also picks up dashboard sites changed by the CLI).

If the new configuration is invalid, **the running configuration stays in place**. The error is written to the log (`reload failed; keeping the previous configuration`) and shown on the dashboard's Overview page.

Some settings are only read at startup. Restart HostWall (`sudo systemctl restart hostwall`) after changing:

- `server.http`, `server.https`, `server.dashboard`, `server.dashboard_tls`, `server.metrics` (the log warns: `listener settings changed; restart hostwall to apply them`)
- `server.data_dir` (a reload with a different data directory is refused)
- everything under `tls`

## Value types

| Type | Format |
| --- | --- |
| address | `host:port`. `":80"` means every interface; `"127.0.0.1:9443"` means localhost only. Quote it in YAML. |
| size | A number of bytes, or a number with `B`, `KB`, `MB` or `GB` (1 KB = 1024 bytes). For example `512KB`, `1MB`. |
| upstream | `localhost:3000`, `http://10.0.0.5:8080` or `https://app.internal`. No scheme means `http`. No query, fragment or credentials. |

Tip: quote values like `"off"` and `"on"`. Some YAML tools treat them as booleans.

---

## server

```yaml
server:
  http: ":80"
  https: ":443"
  dashboard: "127.0.0.1:9443"
  dashboard_tls: true
  metrics: ""
  data_dir: /var/lib/hostwall
  trusted_proxies: []
  body_inspect_limit: 1MB
  event_retention_days: 30
  geoip: auto
  asn: auto
  update_check: true
```

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `http` | address or `"off"` | `":80"` | Plain HTTP listener. Redirects HTTPS sites to `https://` and answers Let's Encrypt HTTP challenges. Restart to apply. |
| `https` | address or `"off"` | `":443"` | HTTPS listener with automatic certificates. `"off"` disables HTTPS for every site. Restart to apply. |
| `dashboard` | address or `"off"` | `"127.0.0.1:9443"`, or `HOSTWALL_DASHBOARD` if set | Dashboard and its JSON API. See [Dashboard access](#dashboard-access). Restart to apply. |
| `dashboard_tls` | bool | `true` | Serve the dashboard over HTTPS with a self-signed certificate (created in the data directory, valid 5 years, renewed automatically). Set `false` only for local testing: session cookies are then sent without the `Secure` flag. With `false`, `dashboard` must be a loopback address (`127.0.0.1`, `[::1]` or `localhost`); HostWall refuses to start otherwise, so a password never crosses the network unencrypted. Restart to apply. |
| `metrics` | address | `""` (off) | Prometheus endpoint at `/metrics`, for example `"127.0.0.1:9180"`. No authentication: keep it on localhost or a private network. Restart to apply. |
| `data_dir` | path | `/var/lib/hostwall` (Linux) | Database, certificates and the initial admin password file. **The systemd service passes `--data /var/lib/hostwall`, which overrides this key.** Restart to apply. |
| `trusted_proxies` | list | `[]` | Proxies and CDNs allowed to tell HostWall the real client IP. CIDRs, single IPs, `private` or `cloudflare`. See [Trusted proxies](#trusted-proxies). |
| `body_inspect_limit` | size | `1MB` | How much of each request body the WAF inspects. See [Body inspection limit](#body-inspection-limit). |
| `event_retention_days` | integer | `30` | Security events older than this are deleted (checked every hour). Use a positive number; `0` means the default. Per-minute traffic statistics are kept for 90 days. |
| `request_log` | bool | `true` | Record every request (clean or not) for the dashboard's **Requests** page. See [Request log](#request-log). Can be changed in **Settings**. |
| `request_log_days` | integer | `3` | How long the request log is kept, `1` to `90` days. |
| `geoip` | `auto`, `off` or path | `auto` | Where countries come from. See [Geolocation](#geolocation). Restart to apply. |
| `asn` | `auto`, `off` or path | `auto` | Where network numbers come from, for network access rules. See [Networks (ASN)](#networks-asn). Restart to apply. |
| `update_check` | bool | `true` | Let the dashboard look up the latest release on GitHub, at most twice a day while you use it, to show **New vX.Y.Z** in the sidebar. Sends no version, ID or usage data. `false` turns it off; the sidebar still shows your version and a **Latest** link. Restart to apply. |
| `http3` | bool | `true` | Also serve HTTPS over **HTTP/3** (QUIC) on the UDP side of `https`, and tell browsers about it with an `Alt-Svc` header. Browsers that can't reach UDP fall back to HTTPS over TCP by themselves. Open UDP port 443 in your firewall to use it. Restart to apply. |
| `http3` | bool | `true` | Also serve HTTPS over **HTTP/3** (QUIC) on the UDP side of `https`, and tell browsers with an `Alt-Svc` header. Browsers that can't reach UDP fall back to HTTPS over TCP by themselves. Open UDP port 443 in your firewall to use it. Restart to apply. |

### Dashboard access

By default the dashboard listens on `127.0.0.1:9443`, so it can't be reached from the internet. Use an SSH tunnel from your computer:

```sh
ssh -L 9443:127.0.0.1:9443 you@your-server
# then open https://localhost:9443
```

To reach it directly, listen on all interfaces and restart:

```yaml
server:
  dashboard: "0.0.0.0:9443"
```

If you do this, limit who can connect with your firewall (for example `sudo ufw allow from 203.0.113.7 to any port 9443`). Turn on two-factor sign-in first (**Settings → Account**). Sign-in is limited to 5 failed attempts per 15 minutes, but the fewer people who can reach it, the better. The certificate is self-signed, so browsers show a warning.

In Docker, the image already makes the dashboard listen on `0.0.0.0:9443` inside the container (through `HOSTWALL_DASHBOARD`). Publish it as `-p 127.0.0.1:9443:9443` and use a tunnel. See [Install: Docker](./install.md#docker).

`"off"` disables the dashboard entirely. You can still manage sites with the CLI and the config file.

### Request log

With `request_log: true` (the default), HostWall records one line per request: time, site, client IP, method, host, path and query, status, response size, total and inspection time, result (allowed, blocked, would block, error), user agent and referer. Bodies and other headers are never stored. Secret values in query strings (such as `token=` or `password=`) are redacted.

Entries are written in batches in the background, so logging never slows down traffic: if the disk can't keep up, entries are dropped and a warning is logged. Entries older than `request_log_days` are deleted every hour, and at most 1,000,000 entries are kept, so a busy site can't fill the disk. As a rough guide, each entry takes 200 to 400 bytes.

Turn the log off for one site with its `log_requests` option, or for every site with `request_log: false`. Attacks are always recorded on the **Attacks** page either way. The **Settings → General** tab can change both global values; a value set there takes precedence over the file until you click **Use config file**.

### Geolocation

HostWall shows the country of each visitor and lets you block whole countries. It looks addresses up in a local database, with its own reader built into the binary. No address is ever sent anywhere.

- `auto` (the default): HostWall downloads the free [DB-IP Lite](https://db-ip.com/db/lite.php) country database (about 8 MB) from `download.db-ip.com` into `<data_dir>/geoip/`. It checks for the monthly update every 6 hours. If the download fails, it keeps the copy it has, and without a copy countries are simply left blank.
- `off`: no download and no countries. Country rules can't be created and existing ones don't apply.
- A path to your own `.mmdb` country database, for example `/etc/hostwall/country.mmdb`. Any database in the MaxMind DB format with a `country` or `registered_country` ISO code works. HostWall reloads it when the file changes and never downloads anything.

Countries are looked up in the background when a request is recorded, so they cost nothing on the request path. The one exception is a country rule, which costs well under a microsecond per request. Private and unknown addresses have no country.

The DB-IP Lite database is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The dashboard credits it on the Analytics page.

### Networks (ASN)

Access rules can block or check a whole network by its number (ASN), such as a hosting provider that keeps sending scans. HostWall finds an address's network in a second local database, with the same built-in reader.

- `auto` (the default): nothing is downloaded until you add the first network rule. Then HostWall downloads the free [DB-IP ASN Lite](https://db-ip.com/db/lite.php) database (about 8 MB) into `<data_dir>/geoip/` and keeps it up to date like the country database. Network rules start working once it's there, usually within a minute.
- `off`: network rules can't be created and existing ones don't apply.
- A path to your own `.mmdb` ASN database, such as GeoLite2 ASN. HostWall reloads it when the file changes.

The DB-IP ASN Lite database is also licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

### Body inspection limit

`body_inspect_limit` sets how many bytes of a request body the WAF reads. Requests with larger bodies are **not rejected**: HostWall inspects the first part and forwards the whole body to your app. There is no maximum upload size in HostWall itself.

- Raise it (for example `8MB`) if attacks could hide deep inside large form posts or JSON.
- Lower it if you handle many large uploads and want to save memory and CPU.

Bodies up to 1 MB are inspected in memory. A body that is cut off by the limit isn't treated as malformed, so a large JSON upload won't be blocked just for being truncated.

### Prometheus metrics

When `metrics` is set, `GET /metrics` returns:

| Metric | Type | Labels |
| --- | --- | --- |
| `hostwall_build_info` | gauge | `version` |
| `hostwall_requests_total` | counter | `site`, `result` |
| `hostwall_upstream_errors_total` | counter | `site` |
| `hostwall_waf_seconds` | summary (`_sum`, `_count`) | `site` |

---

## tls

Automatic HTTPS with [Let's Encrypt](https://letsencrypt.org/), using the HTTP challenge on port 80. Certificates are stored in `<data_dir>/certs` and renewed automatically. **All `tls` settings are read at startup**: restart after changing them.

```yaml
tls:
  email: admin@example.com
  staging: false
  ca: ""
```

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `email` | string | `""` | Your email for the ACME account. Let's Encrypt may use it for important account notices. Optional but recommended. |
| `staging` | bool | `false` | Use the Let's Encrypt **staging** server. Its certificates aren't trusted by browsers, but its rate limits are much higher. Use it while testing a new setup, then set it back to `false` and restart. |
| `ca` | URL | `""` | A custom ACME directory URL, for another ACME CA (for example a private [step-ca](https://smallstep.com/docs/step-ca/)). Overrides `staging`. |
| `dns.provider` | string | none | Use the **DNS challenge** with this DNS provider instead of the HTTP challenge: `cloudflare`, `bunny`, `desec`, `digitalocean`, `duckdns`, `gandi`, `godaddy`, `hetzner`, `namecheap`, `ovh`, `porkbun` or `route53`. See [Wildcard certificates](#wildcard-certificates-and-the-dns-challenge). |
| `dns.api_token` | string | `""` | The provider's API token, for providers that use one. Empty reads `HOSTWALL_DNS_API_TOKEN`. |
| `dns.api_key`, `dns.api_secret` | string | `""` | The key pair, for providers that use one. Empty reads `HOSTWALL_DNS_API_KEY` and `HOSTWALL_DNS_API_SECRET`. |
| `dns.user`, `dns.consumer_key`, `dns.endpoint` | string | `""` | Extra settings for Namecheap (`user`) and OVH (`consumer_key`, `endpoint`). |

A site gets a certificate when **all** of these are true:

- `server.https` isn't `"off"`;
- the site's `tls` is `auto` (the default);
- the hostname is a public name: it contains a dot, isn't an IP address (or a wildcard, unless the DNS challenge is set up), and doesn't end in `.localhost`, `.local`, `.test`, `.internal`, `.lan`, `.home.arpa`, `.example`, `.invalid`, `.intranet` or `.corp`.

Sites that don't meet these conditions are served over plain HTTP, without a redirect. A site with `tls: custom` uses your own certificate instead and isn't limited to public names: see [Using your own certificate](./https.md#using-your-own-certificate).

### Wildcard certificates and the DNS challenge

With `tls.dns` set, HostWall proves it controls your domains by creating a temporary DNS record through your DNS provider's API, instead of answering on port 80. That is the only way to get a **wildcard certificate** (`*.example.com`), and it also works when port 80 is closed or HostWall runs behind another proxy.

```yaml
tls:
  email: admin@example.com
  dns:
    provider: cloudflare
    api_token: ""   # or set HOSTWALL_DNS_API_TOKEN

sites:
  - domain: example.com
    aliases: ["*.example.com"]
    upstream: localhost:3000
```

What each provider needs:

| `provider` | Settings | Where to get them |
| --- | --- | --- |
| `cloudflare` | `api_token` | *My Profile → API Tokens*, with the **Zone → DNS → Edit** permission for your zone (the *Edit zone DNS* template). |
| `bunny` | `api_token` | Your Bunny.net account API key (*Account settings → API*). |
| `desec` | `api_token` | A token from *Token management* on desec.io. |
| `digitalocean` | `api_token` | A personal access token with write access (*API → Tokens*). |
| `duckdns` | `api_token` | The token on your DuckDNS page. |
| `gandi` | `api_token` | A personal access token with *Manage domain technical configurations*. |
| `godaddy` | `api_key`, `api_secret` | A production key at developer.godaddy.com. |
| `hetzner` | `api_token` | An API token from the Hetzner DNS Console. |
| `namecheap` | `api_key`, `user` | *Profile → Tools → API Access*; add the server's IP address to the allowed list. |
| `ovh` | `api_key`, `api_secret`, `consumer_key`, optional `endpoint` | An application key, secret and consumer key with access to `/domain/zone/*`. `endpoint` is `ovh-eu` (default), `ovh-ca` or `ovh-us`. |
| `porkbun` | `api_key`, `api_secret` | *Account → API Access*; also turn on **API Access** for the domain. |
| `route53` | `api_key`, `api_secret` | An IAM access key ID and secret key allowed `route53:ListHostedZonesByName`, `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets`. `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` work too. Instance roles and `~/.aws` aren't read. |

- With the DNS challenge set up, **every** automatic certificate uses it, not only wildcards.
- `*.example.com` covers `shop.example.com` but not `example.com` itself or `a.b.example.com`, so list `example.com` too, as above.
- Changing `tls.dns` needs a restart; `hostwall reload` doesn't apply it.
- Keep secrets out of the config file if you share or back it up: set `HOSTWALL_DNS_API_TOKEN` (or `HOSTWALL_DNS_API_KEY` and `HOSTWALL_DNS_API_SECRET`) in the service's environment instead (for systemd, `sudo systemctl edit hostwall` and add `Environment=HOSTWALL_DNS_API_TOKEN=...`).

Need another provider? Ask in [Discussions](https://github.com/hostwall/hostwall/discussions).

---

## defaults

Values used by every site that doesn't set its own.

```yaml
defaults:
  mode: monitor
  paranoia: 1
  fail: open
  headers: basic
  compress: true
```

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `mode` | `monitor`, `block`, `off` | `monitor` | See [Modes](#modes). |
| `paranoia` | `1` to `4` | `1` | See [Paranoia levels](#paranoia-levels). |
| `fail` | `open`, `closed` | `open` | See [Fail open or closed](#fail-open-or-closed). |
| `headers` | `basic`, `strict`, `off` | `basic` | See [Security header presets](#security-header-presets). |
| `compress` | bool | `true` | Compress responses with Brotli or gzip. See [Compression](#compression). |

Write these values in lowercase: `open`, not `Open`.

---

## challenge

How visitors are checked when a site has `challenge: all` or an [access rule](./dashboard.md#access-rules) asks for a check. See [Visitor checks](#visitor-checks).

```yaml
challenge:
  provider: pow        # pow (built in), turnstile or hcaptcha
  difficulty: 18       # pow only
  valid_for: 1h        # how long a visitor who passed isn't asked again
  # site_key: ...      # turnstile and hcaptcha
  # secret_key: ...
```

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `provider` | `pow`, `turnstile`, `hcaptcha` | `pow` | `pow` is built in and needs no account: the browser solves a small proof-of-work puzzle by itself. `turnstile` uses [Cloudflare Turnstile](https://www.cloudflare.com/products/turnstile/) and `hcaptcha` uses [hCaptcha](https://www.hcaptcha.com/); both need a site key and secret key from that service. |
| `difficulty` | `12` to `24` | `18` | How much work the built-in puzzle takes. Each step up doubles it: `18` takes a fraction of a second on a laptop and about a second on an older phone. |
| `valid_for` | duration, `5m` to `168h` | `1h` | How long a visitor who passed isn't asked again, written like `30m`, `1h` or `24h`. |
| `site_key`, `secret_key` | text | | For `turnstile` and `hcaptcha`. Keep the secret key out of version control, or set it in the dashboard instead. |

**Settings → Visitor checks & bans** in the dashboard can change all of these. A value saved there takes precedence over the file, and **Use config file** goes back to it.

---

## bans

HostWall bans an address by itself when it misbehaves: it adds a temporary block rule for the address on every site. Bans are on by default.

```yaml
bans:
  attacks: 20       # blocked attacks within the window; 0 is off
  not_found: 100    # "not found" answers within the window; 0 is off
  window: 10m
  duration: 1h      # how long a ban lasts
```

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `attacks` | `0`, or `3` to `10000` | `20` | Requests from one address blocked as attacks (by the attack rules) within `window`. |
| `not_found` | `0`, or `10` to `100000` | `100` | Answers of 404 or 410 to one address within `window`: scanners probing for files get many. |
| `window` | duration, `1m` to `24h` | `10m` | The time the counts cover. |
| `duration` | duration, `1m` to `720h` | `1h` | How long a ban lasts. |

Without a `bans` section the defaults apply. With one, a limit you leave out is off, so `bans: {attacks: 10}` bans only for attacks. Set both limits to `0` to turn bans off.

- Only sites in **block** mode count. Monitor mode never bans anyone.
- [Verified search engines](#bots) and always-allowed addresses are never counted, so a crawler following old links isn't banned for its 404s.
- If an address already has a rule for all sites (say, one you made to check its visitors), HostWall leaves it alone.
- A ban applies within a second, without reloading anything else. It appears on the Access rules page as **Banned**, with the reason in the note, and on the Activity page as **Banned an address**. Deleting the rule ends the ban early, and the address is counted afresh.
- Requests from a banned address appear on the Attacks page as **IP on block list**.

**Settings → Visitor checks & bans** in the dashboard can change all of these. A value saved there takes precedence over the file, and **Use config file** goes back to it.

---

## alerts

HostWall can send a short message when something needs you: to Slack, Discord, Telegram, [ntfy](https://ntfy.sh), email or any webhook. Alerts are off until you add a channel.

```yaml
alerts:
  channels:
    - type: slack
      url: https://hooks.slack.com/services/T000/B000/XXXX
    - type: telegram
      bot_token: "123456:ABC..."   # from @BotFather
      chat_id: "-1001234567890"
    - type: email
      smtp_host: smtp.example.com:587
      smtp_username: hostwall@example.com
      smtp_password: "..."
      from: hostwall@example.com
      to: [you@example.com]
  events: [attacks, site_down, certificate]   # leave out for all of them
  attack_threshold: 50
```

| Event | Sent when |
| --- | --- |
| `attacks` | One site gets `attack_threshold` (default 50) blocked requests within 5 minutes. |
| `site_down` | An app address stops answering, and again when it's back. See [Health checks](#health-checks-and-failover). |
| `certificate` | A certificate can't be obtained or renewed, or expires within 14 days (checked daily). |
| `sign_in` | Someone signs in to the dashboard. |
| `flood` | [Flood protection](#flood-protection) starts checking every visitor of a site. |

| Channel `type` | Keys |
| --- | --- |
| `slack` | `url`: an [incoming webhook](https://api.slack.com/messaging/webhooks). |
| `discord` | `url`: a channel webhook (Channel settings → Integrations → Webhooks). |
| `telegram` | `bot_token` and `chat_id`. Add the bot to the chat first. |
| `ntfy` | `url`: the topic, such as `https://ntfy.sh/a-long-secret-name`, or your own ntfy server. |
| `email` | `smtp_host` as `host:port`, `from`, `to` (a list), and `smtp_username` / `smtp_password` if the server needs a sign-in. Port 465 uses TLS; other ports use STARTTLS, and HostWall won't send a password without it. |
| `webhook` | `url`: receives a JSON `POST` with `event`, `severity`, `site`, `title`, `text` and `time`. |

Every channel also takes a `name`, shown in the dashboard.

- The same alert (the same event on the same site) is sent at most once every 30 minutes, so a long attack or an app that keeps failing doesn't flood your phone.
- Alerts are sent in the background; a slow mail server never slows requests.
- Webhook URLs, bot tokens and passwords are secrets: keep the config file readable only by HostWall (the install script does this).

**Settings → Alerts** in the dashboard can change all of these and has a **Send test alert** button. A value saved there takes precedence over the file, and **Use config file** goes back to it. Only admins see this tab.

---

## sites

A list of sites. Each site is one website or API, reached by one or more hostnames.

```yaml
sites:
  - domain: example.com
    aliases: [www.example.com]
    upstream: http://localhost:3000
    mode: block
    paranoia: 1
    fail: open
    tls: auto
    headers: basic
    compress: true
    rate_limit: 600          # requests a minute per IP address; 0 = off
    challenge: "off"         # "all" checks every visitor first
    flood_threshold: 1000    # requests a second; over it, check every visitor
    bots:
      ai_crawlers: block     # allow (default) or block
      seo_tools: allow       # allow (default) or block
      fake_bots: block       # block (default) or allow
    rate_limits:             # stricter limits for some paths
      - { path: /login, requests: 10, per: minute, methods: [POST] }
      - { path: /api, requests: 50, per: second }
    # Reverse proxy
    host_header: ""          # "" = the visitor's host, "upstream", or a hostname
    timeout: 60              # seconds to wait for the app; 0 = no limit
    max_body: 50MB           # largest request body; "" = no limit
    load_balance: round_robin  # or ip_hash
    request_headers: ["X-Served-By: hostwall", "-Cookie2"]
    response_headers: ["-X-Powered-By"]
```

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `domain` | hostname | required | The site's main hostname. Lowercased; a trailing dot is removed. Each hostname can belong to only one site. |
| `aliases` | list of hostnames | `[]` | More hostnames for the same site, such as `www.example.com`. Each gets its own certificate. |
| `upstream` | upstream, or a list | required | Where your app listens: `localhost:3000`, `http://10.0.0.5:8080` or `https://app.internal`. With several upstreams, requests are shared between them (see `load_balance`), and one that stops answering is skipped (see [Health checks and failover](#health-checks-and-failover)). |
| `mode` | `monitor`, `block`, `off` | `defaults.mode` | See [Modes](#modes). |
| `paranoia` | `1` to `4` | `defaults.paranoia` | See [Paranoia levels](#paranoia-levels). |
| `app` | `wordpress`, `magento`, `drupal`, `joomla`, `prestashop`, `opencart`, `laravel`, `nextcloud` | none | Rules made for the app the site runs: blocks for its sensitive files, exceptions for its admin editors and login rate limits. See [Protecting WordPress, Magento and other apps](./apps.md). |
| `fail` | `open`, `closed` | `defaults.fail` | See [Fail open or closed](#fail-open-or-closed). |
| `tls` | `auto`, `custom`, `off` | `auto` | `auto`: get a certificate from Let's Encrypt and redirect HTTP to HTTPS. `custom`: use your own certificate (from `cert` and `key`, or uploaded in the dashboard) and redirect the names it covers. `off`: plain HTTP only, for example behind another proxy that handles TLS. |
| `cert`, `key` | paths | none | Your own certificate (PEM, with intermediates) and its private key, for `tls: custom`; setting them implies it. Relative to the config file. Read at startup and on reload. See [Using your own certificate](./https.md#using-your-own-certificate). |
| `headers` | `basic`, `strict`, `off` | `defaults.headers` | See [Security header presets](#security-header-presets). |
| `compress` | bool | `defaults.compress` | See [Compression](#compression). |
| `skip_paths` | list of paths | `[]` | Paths passed to your app **without inspection**, such as a health check or a webhook from a service you trust. A path matches itself and everything below it: `/healthz` matches `/healthz` and `/healthz/deep` but not `/healthzX`. The request path is normalised first, so `/healthz/../admin` is still inspected. At most 50 paths; `/` isn't allowed (use `mode: off`). |
| `inspect_static` | bool | `false` | Also inspect static files. By default, simple `GET` and `HEAD` requests for files such as `.css`, `.js`, `.png` or `.woff2`, with no query string and no body, skip the WAF to save CPU. Turn this on if your app generates responses under such extensions. |
| `log_requests` | bool | `true` | Record this site's requests in the [request log](#request-log). |
| `rate_limit` | integer | `0` (off) | The most requests one IP address may make per minute, `10` to `1000000`. See [Rate limiting](#rate-limiting). |
| `challenge` | `off`, `all` | `off` | `all` asks every visitor to pass a short browser check before they reach the site. See [Visitor checks](#visitor-checks). |
| `flood_threshold` | integer | `0` (off) | Flood protection: when the whole site gets more requests than this in one second, every new visitor is checked for 10 minutes. `10` to `10000000`. See [Flood protection](#flood-protection). |
| `password` | map | none | Ask for a user name and password before visitors reach the site or some of its paths. See [Password gate](#password-gate). |
| `bots` | map | see notes | What to do with well-known crawlers: `ai_crawlers` (`allow` or `block`, default `allow`), `seo_tools` (`allow` or `block`, default `allow`) and `fake_bots` (`block` or `allow`, default `block`). See [Bots](#bots). |
| `rate_limits` | list | `[]` | Stricter limits for paths, such as a login page. Each has a `path`, `requests` (`1` to `1000000`), `per` (`second`, `minute` or `hour`, default `minute`) and optional `methods` such as `[POST]`. At most 20. See [Limits for paths](#limits-for-paths). |
| `host_header` | `""`, `upstream` or hostname | `""` | The `Host` header sent to your app. `""` sends the visitor's host (what most apps expect). `upstream` sends the host of the upstream address, for hosted services that only answer to their own name. Any other value, such as `internal.example.com`, is sent as written. |
| `tls_skip_verify` | bool | `false` | Accept any certificate from an `https://` upstream, for an app on your own network with a self-signed certificate. Traffic is still encrypted, but not protected against someone in the middle, so only use it on a network you trust. |
| `timeout` | seconds | `0` (no limit) | How long to wait for your app to start answering, `0` to `3600`. After that the visitor gets a `502` "Website unavailable" page. Long downloads and WebSockets are not cut off once the answer has started. |
| `max_body` | size | `""` (no limit) | The largest request body accepted, such as `10MB`. Bigger requests get a `413` "Request too large" page and never reach your app. At least `1KB`. This is separate from `server.body_inspect_limit`, which only limits how much of the body the WAF reads. |
| `load_balance` | `round_robin`, `ip_hash` | `round_robin` | How requests are shared between several upstreams. `round_robin` takes turns. `ip_hash` always sends the same visitor (IP address) to the same upstream, for apps that keep sessions in memory. |
| `error_pages` | map | none | Your own HTML files in place of HostWall's pages (blocked, too many requests, website unavailable, ...). See [Error pages](#error-pages). |
| `cors` | map | none | Let web pages on other sites call this one from the browser. See [CORS](#cors). |
| `redirects` | list | none | Send visitors from one address to another before the request reaches your app. See [Redirects](#redirects). |
| `health_check` | map | none | Ask each upstream for a page now and then (`path`, and `interval` in seconds, default 10) and send no traffic to one that stops answering. See [Health checks and failover](#health-checks-and-failover). |
| `request_headers` | list | `[]` | Headers changed on the way to your app: `"Name: value"` sets a header, `"-Name"` removes one. At most 30. `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade` and other hop-by-hop headers can't be changed. |
| `response_headers` | list | `[]` | The same, on the way back to the visitor, for example `"-X-Powered-By"` to hide what your app runs on. Applied after the [security header preset](#security-header-presets), so a rule here wins. |

Notes:

- A site's `domain` can be an IP address. It is then served over plain HTTP.
- Requests for a hostname that no site uses get a `404` "Site not found" page. That includes requests to the server's bare IP address.
- A wildcard hostname such as `*.example.com` matches one level of subdomain (`shop.example.com`, not `example.com` or `a.b.example.com`). A hostname listed exactly wins over a wildcard. Wildcards get an automatic certificate only with the [DNS challenge](#wildcard-certificates-and-the-dns-challenge).
- An `https://` upstream must have a certificate that is valid for its hostname, unless `tls_skip_verify` is on.
- WebSockets and HTTP/2 work without any setting.
- For sites from the config file, the dashboard can change `rate_limit`, `rate_limits`, `challenge`, `flood_threshold`, `bots` and `password` (they're protection settings) but not the reverse proxy settings, which stay in the file like `upstream`.

### What HostWall sends to your app

HostWall forwards the request with the original `Host` header and sets:

| Header | Value |
| --- | --- |
| `X-Forwarded-For` | The real client IP (replaces any value the client sent) |
| `X-Real-IP` | The real client IP |
| `X-Forwarded-Proto` | `https` or `http`, as the request reached HostWall |
| `X-Forwarded-Host` | The original `Host` |
| `X-Request-Id` | A random ID for this request. It is shown on block pages and in events. |

Configure your app to trust these headers from HostWall's address (often `127.0.0.1`) so it logs real client IPs.

### Compression

With `compress: true` (the default), HostWall compresses responses with Brotli (or gzip, for clients without Brotli) when:

- the client sends `Accept-Encoding` with `br` or `gzip` (every current browser sends both; Brotli is used when both are accepted);
- your app didn't compress the response already;
- the content is text-like (`text/*`, JSON, JavaScript, XML, SVG, WebAssembly and some fonts);
- the body is at least 1 KB;
- it isn't a `HEAD`, `204`, `206` or `304` response, or a server-sent event stream (`text/event-stream`);
- the response doesn't carry `Cache-Control: no-transform`.

Compressed responses get `Vary: Accept-Encoding`, and a strong `ETag` becomes a weak one (`W/"..."`) because the bytes are no longer identical.

Set `compress: false` for a site whose app already compresses everything, or if you need byte-identical responses.

---

## Rate limiting

With `rate_limit` set, HostWall counts the requests each IP address makes to the site in each clock minute. Once an address goes over the limit:

- In **block** mode it gets a `429` "Too many requests" page, with a `Retry-After` header, until the next minute starts.
- In **monitor** mode its requests go through and are only recorded.

The first request over the limit each minute is recorded on the Attacks page as **Rate limit exceeded**; the rest are refused the same way without filling the log. Addresses with an "Always allow" [access rule](./dashboard.md#access-rules) are never limited, and a site that is `off` isn't limited either. The limit applies to every request, including static files, so leave room for pages that load many images or scripts: 600 a minute (10 a second) is a reasonable start for a website, less for a login page or an API.

### Limits for paths

`rate_limits` adds stricter limits for parts of a site, to slow down password guessing on a login page or scraping of an API:

```yaml
rate_limits:
  - path: /login
    requests: 10
    per: minute
    methods: [POST]      # only count form submissions; leave out for all methods
  - path: /wp-login.php
    requests: 5
    per: minute
  - path: /api
    requests: 20
    per: second
```

- A path covers itself and everything below it, like `skip_paths`: `/api` matches `/api` and `/api/orders` but not `/apidocs`. The request path is normalised first, so `/api/../login` counts as `/login`.
- When several rules match, only the most specific counts the request: the longest path, and a rule for some methods before a rule for all of them.
- Each rule is counted on its own, per IP address, in clock seconds, minutes or hours. A request also counts towards the site-wide `rate_limit`, and going over either one refuses it.
- In block mode a visitor over the limit gets the `429` page with a `Retry-After` header until the window ends. The Attacks page shows which path's limit was hit.

## Visitor checks

A visitor check (a challenge) makes sure a visitor is a person using a real browser before they reach the site. Turn it on for every visitor of a site with `challenge: all` (or **Check every visitor** on the site page), or for some visitors with an access rule that **checks** an address, a range or a country instead of blocking it.

1. A visitor without a pass gets the check page, with status `403` and an `X-Hostwall-Challenge: 1` header.
2. With the built-in check, their browser solves a small puzzle by itself and continues, usually within a second. With Turnstile or hCaptcha, they complete the widget (often without clicking).
3. HostWall sets the `hw_clear` cookie and sends them back to the page they asked for. The cookie is signed, lasts for `valid_for`, and only works for that site, the same browser and the same network (the same IPv4 /24 or IPv6 /64). HostWall removes it before the request reaches your app.

Things to know:

- **Scripts and API clients can't pass a check**, because they don't run JavaScript. Don't turn on `challenge: all` for an API, or add its paths to `skip_paths`, which also skip the check. Always-allowed addresses are never checked.
- Checks apply in **monitor** and **block** mode. A site that is `off` never checks.
- A form sent without a pass loses its data: the visitor is checked and then sent to the site's home page. They normally pass when they first open the page with the form.
- Search engines can't pass a check either. Verified good bots skip the check in a later version; until then, avoid `challenge: all` on pages you want indexed, except during an attack.
- The answer goes to `/.hostwall/challenge` on the site itself. That path never reaches your app.
- Requests that got the check page show as **Checked** on the Requests page.
- The key that signs passes is created on first start and stored in the database, so passes survive restarts and work on every server that shares the database.

### Flood protection

With `flood_threshold` set, HostWall counts all of a site's requests each second. When a second goes over the threshold, the site checks every new visitor for 10 minutes, and each second over the threshold extends that. Visitors who already passed a check keep using the site. The bots behind the flood, which can't pass, get the small check page instead of reaching your app.

- Choose a threshold well above your busiest real traffic: a site that normally peaks at 50 requests a second might use `500`.
- Each flood is recorded on the **Activity** page, the site is marked on the **Sites** page, and the top bar shows **Flood on** the site. **Stop checking** on the site page, or in the top bar, ends it early.
- The count is kept by each HostWall server on its own.

Per-address [rate limits](#rate-limiting) still apply first, so a single address sending too much gets `429` either way.

### Under attack mode

**I'm under attack** in the dashboard's top bar checks every new visitor of every site, for 1 hour, 6 hours, 24 hours or until you turn it off. Use it when a flood hits sites without flood protection, or when attacks keep getting through. The top bar shows that it's on and how long is left; click it to turn it off. Turning it on or off is recorded on the Activity page, and it applies to every server that shares the database.

## Health checks and failover

With several upstreams, HostWall keeps traffic away from one that's down.

**Always on:** when an upstream refuses the connection or can't be reached, it gets no traffic for 5 seconds, then 10, 20 and so on up to a minute while it keeps failing, and is tried again after each pause. A request that has no body (a page view, say) is sent to another upstream straight away, so the visitor doesn't notice; nothing had reached the failed upstream. A request with a body (a form, an upload) gets "Website unavailable", because its body can't be sent twice.

**Health checks** also notice an app that accepts connections but has stopped working:

```yaml
sites:
  - domain: shop.example.com
    upstream: [10.0.0.5:3000, 10.0.0.6:3000]
    health_check:
      path: /healthz     # any page; an answer below 500 counts as up
      interval: 10       # seconds between checks, 2 to 3600
```

- Each upstream is asked for `path` every `interval` seconds, with the site's host header and the user agent `HostWall health check`. It has 5 seconds to answer (or the interval, if shorter).
- An answer below 500 means up, so a redirect to a login page or a 404 is fine. An error from 500 up, a refused connection or no answer counts as a failure.
- After 2 failures in a row the upstream gets no traffic; one good answer brings it back.
- With a health check, only a good check brings an upstream back, not the pause above.

When every upstream is down, requests still go to the usual one, in case it's back, and visitors get "Website unavailable" (502) otherwise.

The Sites page shows each upstream with a green or red dot and the reason it's down, and the Overview page shows **Needs attention**. The log says `app address is down` and `app address is back up`. Health checks also help with a single upstream: you see that the app is down before your visitors tell you.

`health_check` is a proxy setting: dashboard sites change it on the site page, config-file sites in the file.

## Redirects

`redirects` sends visitors from old addresses to new ones, without your app being involved.

```yaml
sites:
  - domain: example.com
    aliases: [www.example.com]
    upstream: localhost:3000
    redirects:
      - from: /old-page
        to: /new-page                         # 301 (permanent) by default
      - from: /blog/*
        to: https://blog.example.com/*        # carries the rest of the path
        status: 302
      - from: www.example.com/*
        to: https://example.com/*             # www to the bare domain
```

- **from** is a path (`/old-page`, matched exactly) or a prefix ending in `/*` (`/blog/*` matches everything below `/blog/`). Start it with one of the site's hostnames (`www.example.com/*`) to redirect only that name.
- **to** is a path on the same site or a full address starting with `https://` or `http://`. A `*` at its end is replaced by what the `*` in `from` matched.
- **status** is 301 (permanent, the default), 302 (temporary), 307 or 308 (like 302 and 301, but the browser keeps the method and body of a form).
- The query string is kept (`/old-page?ref=x` goes to `/new-page?ref=x`) unless `to` has its own.
- When several rules match, the ones for the visitor's hostname win over the others, then an exact path wins over a prefix, then the longest prefix wins.
- Rules that would send visitors in circles (`/* → /new/*`, or a `to` the same `from` matches) are refused, and so are targets like `//other.site`. What a `*` matched can't change the host of the target.
- Redirects apply after access rules, rate limits and visitor checks, so a blocked visitor is still blocked. Up to 1,000 per site.

`redirects` is a proxy setting: dashboard sites change it on the site page (one per line: from, to and an optional status), config-file sites in the file.

## CORS

`cors` lets a web page on another site call this one from the browser, for example a single-page app on `app.example.com` that uses an API on `api.example.com`. HostWall answers the browser's preflight checks itself and sets the `Access-Control-*` headers, so your app doesn't need to.

```yaml
sites:
  - domain: api.example.com
    upstream: localhost:8080
    cors:
      origins: [https://app.example.com, https://*.example.com]
      paths: [/api]               # leave out for the whole site
      credentials: true           # allow cookies and HTTP authentication
      headers: [Content-Type, Authorization]   # leave out to allow what the page asks for
      expose: [X-Total-Count]     # response headers the page may read
      methods: [GET, POST]        # default: GET, HEAD, POST, PUT, PATCH, DELETE
      max_age: 600                # seconds the browser may remember a preflight
```

- **origins:** `https://app.example.com` (scheme and hostname, with a port if it isn't the usual one), `https://*.example.com` (every subdomain, not `example.com` itself) or `*` (any site). `*` can't be combined with `credentials`, which would let every website on the internet act as the signed-in visitor.
- On the paths it covers, HostWall replaces your app's own `Access-Control-*` headers, so the policy is in one place. Elsewhere your app's headers are left alone.
- Preflight requests (`OPTIONS` with `Access-Control-Request-Method`) are answered with 204 and never reach your app. They're answered after access rules and rate limits, but before the [password gate](#password-gate) and visitor checks, which browsers can't pass in a preflight.
- HostWall's own pages (blocked, too many requests, website unavailable) carry the headers too, so the page on the other site can read the status instead of getting a CORS error.
- A site that isn't allowed gets no `Access-Control-*` headers, and the browser stops the call.

`cors` is a proxy setting: dashboard sites change it on the site page (**Let other websites call this site**), config-file sites in the file.

## Error pages

HostWall shows its own pages when it answers instead of your app. Replace them with your own HTML to match your site:

| Page | Status | Shown when |
| --- | --- | --- |
| `blocked` | 403 | An attack rule, access rule, bot rule or ban stops the request. |
| `rate_limited` | 429 | The visitor goes over a rate limit. |
| `unavailable` | 502 | Your app isn't answering, or took longer than `timeout`. |
| `too_large` | 413 | An upload goes over `max_body`. |
| `error` | 503 | Inspection failed and the site has `fail: closed`. |

```yaml
sites:
  - domain: shop.example.com
    upstream: localhost:3000
    error_pages:
      blocked: pages/blocked.html       # relative to the config file
      unavailable: pages/maintenance.html
```

- Each file is a whole HTML page, up to 256 KB. `{{request_id}}` is replaced by the reference visitors can give you (search for it on the Attacks page), and `{{status}}` by the status code.
- Put styles and images inline (`<style>`, `data:` images) or load them from another host: the page is shown when the request doesn't reach your app.
- API clients that ask for JSON (`Accept: application/json`) still get HostWall's JSON answer.
- Files are read at startup and on reload; if one can't be read, the reload fails and the running configuration stays.
- In the dashboard, **Settings → Block & error pages** sets pages for all sites or one site, with a preview. The most specific page wins: one set for the site in the dashboard, then the config file's, then one set for all sites, then the built-in page (with your [block page text](./dashboard.md)).

## Password gate

`password` puts a user name and password in front of a site, or only some of its paths: a staging site, an admin area, a tool only your team uses. The browser shows its own sign-in box (HTTP basic authentication).

```yaml
sites:
  - domain: staging.example.com
    upstream: localhost:3000
    password:
      paths: [/admin]          # leave out to protect the whole site
      users:
        - name: alice
          hash: $2a$12$...      # from: hostwall hash-password
```

- **paths:** each path covers everything below it, in any case, so `/admin` also covers `/Admin/users` and `/admin;x=1`. Without paths, the whole site asks for a password.
- **users:** up to 100. The hash is a bcrypt hash: run `hostwall hash-password` and type the password (10 characters or more), or add users in the dashboard, which hashes the password for you. Passwords themselves are never stored.
- The gate applies to every visitor, including always-allowed addresses, and to every mode but off.
- After 10 wrong passwords in 15 minutes an address gets "Too many sign-in attempts" (429) until the 15 minutes pass, and the Attacks page records **Password guessing**.
- A correct sign-in is remembered in memory for 10 minutes, so the slow password check doesn't run on every request.
- The `Authorization` header is removed before the request reaches your app. If your app uses basic authentication itself, don't put a HostWall password on the same paths.
- Use HTTPS: with plain HTTP the password crosses the network readable.

The dashboard can change `password` for every site (it's a protection setting).

## Bots

HostWall recognises well-known crawlers by their user agent: search engines (Googlebot, Bingbot, Applebot, Yandex, Baidu, DuckDuckBot and others), AI crawlers and assistants (GPTBot, ChatGPT, ClaudeBot, PerplexityBot, Common Crawl, Bytespider, Amazonbot, Meta and others), SEO crawlers (AhrefsBot, SemrushBot, Majestic, Moz and others), link previews and uptime monitors.

**Verified search engines.** Anyone can put "Googlebot" in a user agent, so HostWall checks the address of crawlers whose operators document how: Google, Bing, Apple, Yandex, Baidu, Petal, Seznam and Amazon. The address's reverse DNS name must be under the operator's domain (such as `googlebot.com`) and that name must point back to the same address. Answers are cached for a day. A verified crawler:

- skips [visitor checks](#visitor-checks), flood protection and under attack mode, so your pages stay in search results;
- skips the site-wide `rate_limit`, but not limits for paths;
- is still inspected for attacks like any other request.

**Fake bots.** A request that claims to be one of those crawlers but comes from another address is a fake bot, usually a scraper or scanner hoping to be let through. With `fake_bots: block` (the default) it gets the block page and appears on the Attacks page as **Fake bot**. If DNS can't be reached, HostWall never counts a crawler as fake; it just doesn't verify it.

**AI and SEO crawlers.** `ai_crawlers: block` refuses AI crawlers and assistants, and `seo_tools: block` refuses SEO crawlers. They get the block page and appear as **AI crawler blocked** or **SEO crawler blocked**. This only stops crawlers that say who they are; most do.

In monitor mode these requests are only recorded. Only the first refused request from a bot and address each minute is recorded, so a busy crawler doesn't fill the Attacks page. Always-allowed addresses skip all of this.

## Modes

| Mode | What happens |
| --- | --- |
| `monitor` | Every request is inspected. Attacks are **logged but allowed through**. In the dashboard they show as "Would block". |
| `block` | Every request is inspected. Attacks are stopped with a `403` "Request blocked" page (or a JSON error if the client asked for JSON). |
| `off` | No inspection. HostWall is only a reverse proxy with HTTPS. |

New sites start in `monitor` mode. Leave a site in monitor mode for a few days of normal traffic, check the Attacks page for false alarms, then switch to `block`. See [Handling false alarms](./false-positives.md).

## Paranoia levels

HostWall uses the [OWASP Core Rule Set](https://coreruleset.org/) (CRS) v4. The paranoia level decides how many of its rules are active. Higher levels catch more unusual attacks but also flag more normal traffic.

| Level | What changes | Good for |
| --- | --- | --- |
| **1** (default) | Core rules with very few false positives: clear SQL injection, XSS, command injection, path traversal, known scanners and protocol abuse. | Almost every site. Start here. |
| **2** | Adds rules for more obfuscated attacks and more SQL and XSS patterns. Expect some false alarms on rich text, search boxes and APIs. | Sites holding sensitive data, after a monitor period. |
| **3** | Adds stricter checks, for example on special characters and lengths in parameters. Needs exceptions on most real apps. | High-security sites with a team to tune them. |
| **4** | Very strict, close to an allowlist of plain characters. Many false alarms. | Small, well-known APIs and experiments. |

A request is blocked when its **anomaly score** reaches 5. A single critical match (score 5) is enough; lesser matches add up. The score is shown for each event.

Raising the level on a site already in block mode can block real users. Switch the site to `monitor` first, raise the level, watch for a while, then switch back.

## Fail open or closed

What happens when the WAF **can't** inspect a request because of an internal error (not because it found an attack):

| Value | Behaviour |
| --- | --- |
| `open` (default) | The request is forwarded to your app anyway, and the error is logged. Your site stays up. |
| `closed` | The request is refused with a `503` "Temporarily unavailable" page. Nothing uninspected reaches your app. |

Choose `closed` for sites where letting an uninspected request through is worse than a brief error, such as admin panels or payment APIs.

**When HostWall is too busy.** Checking a request body (a form or JSON) costs far more than checking a page view, so bodies are checked a few at a time (about half the CPU cores). A request with a body that can't be checked within 3 seconds gets a `503` "Busy, try again" page with `Retry-After: 5`, **on every site, whatever `fail` says**: otherwise a flood of large requests could switch the firewall off. Page views and other requests without a body never wait. The log says `request bodies refused: every inspection slot was busy`.

## Security header presets

HostWall can add security headers to your app's responses. **A header your app already sets is never replaced**, so your own values always win.

| Header | `basic` | `strict` |
| --- | --- | --- |
| `X-Content-Type-Options: nosniff` | ✅ | ✅ |
| `X-Frame-Options: SAMEORIGIN` | ✅ | ✅ |
| `Referrer-Policy: strict-origin-when-cross-origin` | ✅ | ✅ |
| `Strict-Transport-Security: max-age=31536000; includeSubDomains` | | ✅ (HTTPS responses only) |
| `Permissions-Policy: camera=(), microphone=(), geolocation=()` | | ✅ |
| `Cross-Origin-Opener-Policy: same-origin` | | ✅ |
| Removes `X-Powered-By` | | ✅ |

`off` adds nothing.

Be careful with `strict`: its HSTS header includes `includeSubDomains`, so browsers will insist on HTTPS for **every** subdomain of the site's domain for a year. Use it only when all your subdomains have HTTPS. `strict` also blocks camera, microphone and location access, which breaks video-call or map features.

HostWall's own pages (block, error and "site not found" pages) always send their own strict headers.

## Trusted proxies

When a CDN or load balancer sits in front of HostWall, every connection comes from that proxy's address. The visitor's real IP is in a header such as `X-Forwarded-For`. But anyone can send that header, so HostWall only believes it when the connection comes from a **trusted proxy**.

```yaml
server:
  trusted_proxies:
    - cloudflare          # Cloudflare's published IP ranges
    - private             # 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ::1, fc00::/7
    - 203.0.113.10        # a single proxy
    - 198.51.100.0/24     # a range
```

How the client IP is found:

1. If the direct peer isn't trusted, its address is the client IP. Headers are ignored.
2. If it is trusted, HostWall reads `X-Forwarded-For` from right to left and takes the first address that isn't a trusted proxy.
3. If that gives nothing, it tries `CF-Connecting-IP`, `True-Client-IP` and `X-Real-IP`, in that order.
4. Otherwise it uses the peer address.

The real client IP appears in events, is used by the WAF rules, and is passed to your app. The `cloudflare` list is a snapshot of Cloudflare's ranges built into this release. See [Running behind Cloudflare and other proxies](./cloudflare.md).

## File sites and dashboard sites

Sites come from two places:

| | File sites | Dashboard sites |
| --- | --- | --- |
| Defined in | `sites:` in the YAML file | The dashboard, or `hostwall site add` |
| Stored in | The YAML file | The database in the data directory |
| Editable in the dashboard and CLI | Protection settings only (see below) | Yes, everything |
| "Allow this" exceptions | Yes | Yes |

Both kinds run side by side. If a dashboard site uses a hostname that a file site already uses, **the file wins**: the dashboard site is skipped and the log says `skipping dashboard site "...": ...`.

For a file site, the dashboard and `hostwall site mode` can change the **protection settings**: `mode`, `paranoia`, `fail`, `headers`, `compress`, `skip_paths`, `inspect_static` and `log_requests`. These changes are stored in the database as *overrides* layered on top of the file; the YAML file is never rewritten. The domain, aliases, upstream and `tls` can only be changed in the file.

The dashboard marks such a site **Changed here**, and `hostwall site list` shows `file (changed: mode,...)`. Click the reset button on the site's card to remove the overrides and go back to what the file says. Setting a value back to the file's value also removes its override. An override that would make the site invalid is ignored, with a warning in the log.

`hostwall site remove` refuses to remove a file site: delete it from the file.

Exceptions created with **Allow this** are stored in the database for both kinds of site. They aren't in the YAML file yet.

## Environment variables

Settings in the config file and command-line flags take precedence over these variables.

### HostWall

| Variable | Default | Effect |
| --- | --- | --- |
| `HOSTWALL_CONFIG` | `/etc/hostwall/hostwall.yaml` (Linux) | Config file path, for every command. `--config` overrides it. |
| `HOSTWALL_DATA` | `/var/lib/hostwall` (Linux) | Data directory when `server.data_dir` isn't set. `--data` overrides both. |
| `HOSTWALL_DASHBOARD` | unset (`127.0.0.1:9443`) | Dashboard address when `server.dashboard` isn't set. The Docker image sets it to `0.0.0.0:9443`. |
| `HOSTWALL_DEV_WEB` | unset | For developers: serve the dashboard UI from this directory instead of the copy built into the binary, so UI edits show on reload. Don't use it in production. |

The Docker image sets `HOSTWALL_CONFIG=/etc/hostwall/hostwall.yaml`, `HOSTWALL_DATA=/var/lib/hostwall` and `HOSTWALL_DASHBOARD=0.0.0.0:9443`.

### Install script

| Variable | Example | Effect |
| --- | --- | --- |
| `HOSTWALL_VERSION` | `v1.0.0` | Install this version instead of the latest |
| `HOSTWALL_NO_SERVICE` | `1` | Only install the binary; no user, directories or systemd service |
| `HOSTWALL_BASE_URL` | `https://mirror.example.com/hostwall/v1.0.0` | Download release files from this URL instead of GitHub. Requires `HOSTWALL_VERSION`. |

Pass them to `sh`: `curl -fsSL https://www.hostwall.io/install | HOSTWALL_VERSION=v1.0.0 sh`.

## Full example

```yaml
server:
  http: ":80"
  https: ":443"
  dashboard: "127.0.0.1:9443"
  metrics: "127.0.0.1:9180"
  trusted_proxies: [cloudflare]
  body_inspect_limit: 1MB
  event_retention_days: 30

tls:
  email: admin@example.com

defaults:
  mode: monitor
  paranoia: 1
  fail: open
  headers: basic

sites:
  - domain: example.com
    aliases: [www.example.com]
    upstream: http://localhost:3000
    mode: block

  - domain: api.example.com
    upstream:
      - http://10.0.0.5:8080
      - http://10.0.0.6:8080
    paranoia: 2
    headers: strict
    fail: closed

  - domain: internal.example.com
    upstream: localhost:9000
    tls: "off"          # TLS is handled by another proxy in front
    mode: "off"         # proxy only, no inspection
```

The repository also has a commented [example file](../examples/hostwall.yaml) and a [local test setup](../examples/local/hostwall.yaml).
