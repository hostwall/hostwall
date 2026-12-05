# The dashboard

The dashboard is built into HostWall: there's nothing extra to install. It listens on `127.0.0.1:9443` with a self-signed certificate. Open it through an SSH tunnel:

```sh
ssh -L 9443:127.0.0.1:9443 you@your-server
# then browse to https://localhost:9443
```

The first time, sign in as `admin` with the initial password. See [First sign-in](./first-sign-in.md).

The sidebar has five pages: **Overview**, **Sites**, **Attacks**, **Exceptions** and **Settings**. The dashboard follows your system's light or dark theme; the theme switch (System, Light, Dark) lets you pick one. Press `?` to see keyboard shortcuts.

Everything you change in the dashboard applies immediately, without a restart. Sites from the config file are shown with a **Config file** tag and can only be changed in the file.

## Overview

The Overview page shows how your sites are doing at a glance. Choose the time range at the top: 1 hour, 24 hours, 7 days or 30 days.

- **Needs attention:** a banner appears when something is wrong, such as a failed certificate or a configuration change that couldn't be applied.
- **Getting started:** until you've finished, a checklist walks you through adding a site, pointing your domain, getting HTTPS, sending a test attack and switching to block mode. You can hide it.
- **Key numbers:** requests, blocked attacks, attacks that would be blocked in monitor mode, and the attack rate, each with a small trend chart and the change from the previous period.
- **Traffic:** a chart of allowed, would-block and blocked requests over time. Switch to **Attacks only** to zoom in on attacks.
- **Attack types:** the most common categories, such as SQL injection or path traversal.
- **Top attacking IPs** and **Most attacked paths:** click one to see its attacks.
- **Recent attacks:** a live feed of the newest blocked and flagged requests.

## Sites

The Sites page lists every protected site with its domain and aliases, its upstream, its mode, its HTTPS certificate state and its traffic over the last 24 hours (requests, blocked, would block).

- **Add site:** domain, app address, a connection check (DNS and app reachability) and the protection mode. **Advanced settings** has HTTPS, security headers, the paranoia level and what to do if inspection fails. See [Add a site](./add-a-site.md).
- **Off / Monitor / Block switch:** changes the site's mode immediately, on every site. **Monitor** logs attacks without blocking them; **Off** stops inspection (it asks you to confirm). See [Monitor vs block mode](./monitor-mode.md).
- **Edit:** change the upstream, aliases or advanced settings: HTTPS, security headers, paranoia level, what to do if inspection fails, **paths to skip**, **log every request**, **inspect static files** and **compress responses**. See the [site options](./configuration.md#sites). A site's domain can't be changed; add a new site instead.
- **Sites from the config file** can be edited too, except their domain, aliases, app address and HTTPS, which stay in the file. Your changes are layered on top of the file and the card shows **Changed here**; the reset button goes back to the file's settings. See [File sites and dashboard sites](./configuration.md#file-sites-and-dashboard-sites).
- **Delete:** removes a dashboard site. HostWall stops answering for its hostnames. Sites from the config file are removed by deleting them from the file.

A status badge flags problems such as an HTTPS certificate error, or inspection being off.

## Attacks

The Attacks page lists security events, newest first: every request that was blocked, or would have been blocked in monitor mode.

**Filters:** site, action (**Blocked** or **Would block**), attack type, time range, and a search box for path, user agent, type or IP. Click an IP to filter by it. **Load more** fetches older events.

**Click an event** to open its details:

- **What it detected:** the attack type and a plain-language explanation of why the request was (or would be) blocked.
- **Matched rules:** each OWASP CRS rule that matched, where it matched (for example parameter `id` or header `User-Agent`), the matched value and the anomaly score.
- **Visitor:** client IP, user agent, request ID and event ID, with copy buttons and a link to all attacks from the same IP.
- **Request:** method, URL with decoded query parameters, the recorded request headers, and **Copy as cURL** to reproduce it.
- **Allow this:** create an exception if the request was legitimate. Choose **Only this field on this path** (safest), **These rules on this path**, or **These rules on the whole site** (widest). See [Handling false positives](./false-positives.md).

## Requests

The Requests page shows every request your sites received, newest first: time, status, method and path, result (**Allowed**, **Blocked**, **Would block** or **Error**), time taken, site and client IP.

- **Live:** new requests appear at the top every few seconds. Click **Live** to pause.
- **Filters:** site, status class (2xx to 5xx), result and method, and a search box that matches the path, user agent, request ID or an exact IP. Filters are kept in the URL, so you can bookmark or share a view.
- **Details:** click a row for the full URL, timings (total and WAF), response size, user agent, referer and request ID, a **cURL** command to replay it, **Requests from this IP**, and a link to the attack if the request was flagged.

The attack detail page links to **All requests from this IP**, to see what else a client did. Whether requests are recorded, and for how long, is set under **Settings → Request log** or in the [config file](./configuration.md#request-log).

## Exceptions

The Exceptions page lists every "Allow this" exception, grouped by site. Each one shows the rule ID, the path and field it applies to, your note, who created it, when, and a link to the event it came from.

Delete an exception to turn those rules back on. The change applies within a couple of seconds.

Exceptions are stored in the database and included in [backups](./backups.md).

## Settings and security

The Settings page shows the system's status and your account.

- **Account:** your username and **Change password**. Changing your password signs out your other sessions. The password must be at least 10 characters.
- **Request log:** turn recording of every request on or off and choose how long it is kept (1 to 90 days). A value set here takes precedence over the config file; **Use config file** goes back to it.
- **Two-factor sign-in:** click **Turn on two-factor sign-in**, scan the QR code with an authenticator app (or type the setup key), and enter the 6-digit code. Once it's on, every sign-in asks for a code. Turning it off needs your password and a current code.
- **System:** version, uptime, memory use, database size, when the configuration last changed, and any error from the last change.
- **Listeners:** the HTTP, HTTPS, dashboard and metrics addresses, defaults for new sites, and trusted proxies.
- **Certificates:** every HTTPS certificate with its issuer, expiry date and state.

### Keeping the dashboard safe

- Keep it on `127.0.0.1` and use an SSH tunnel. That's the default.
- Turn on two-factor sign-in.
- If you must expose it, allow only your own IP in the firewall. See [Dashboard access](./configuration.md#dashboard-access).
- After 5 failed sign-ins within 15 minutes from one IP address, sign-in from that address is blocked for 15 minutes. Each account also has a much higher limit (100 failures in 15 minutes) that slows down guessing spread over many addresses, without letting one attacker lock you out.
- Lost your password or phone? Run `sudo hostwall admin reset` on the server. See [First sign-in](./first-sign-in.md#lost-your-password-or-phone).
