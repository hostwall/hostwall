# The dashboard

The dashboard is built into HostWall: there's nothing extra to install. It listens on `127.0.0.1:9443` with a self-signed certificate. Open it through an SSH tunnel:

```sh
ssh -L 9443:127.0.0.1:9443 you@your-server
# then browse to https://localhost:9443
```

The first time, sign in as `admin` with the initial password. See [First sign-in](./first-sign-in.md).

The sidebar has the pages **Overview**, **Analytics**, **Sites**, **Attacks** and **Requests**, then **Access rules**, **Exceptions**, **Activity** and **Settings**. At the bottom are **Docs**, **Collapse** and the version you're running, with a **Latest** link to the newest release on GitHub. When a newer release is out, the link reads **New vX.Y.Z** and the dot turns amber; upgrade with `sudo hostwall upgrade` (see [Upgrading](./upgrading.md)). Turn the check off with [`server.update_check: false`](./configuration.md#server). The dashboard follows your system's light or dark theme; the theme switch (System, Light, Dark) lets you pick one. Press `?` to see keyboard shortcuts.

Everything you change in the dashboard applies immediately, without a restart. Sites from the config file are shown with a **Config file** tag and can only be changed in the file.

## Overview

The Overview page shows how your sites are doing at a glance. Choose the time range at the top: 1 hour, 24 hours, 7 days or 30 days.

- **Needs attention:** a banner appears when something is wrong, such as a failed certificate or a configuration change that couldn't be applied.
- **Getting started:** until you've finished, a checklist walks you through adding a site, pointing your domain, getting HTTPS, sending a test attack and switching to block mode. You can hide it.
- **Insights:** once you're set up, what HostWall noticed in plain language, with a button to act on it. See [Insights](#insights).
- **Key numbers:** requests, blocked attacks, attacks that would be blocked in monitor mode, and the attack rate, each with a small trend chart and the change from the previous period.
- **Traffic:** a chart of allowed, would-block and blocked requests over time. Switch to **Attacks only** to zoom in on attacks.
- **Where attacks come from:** a world map shaded by the number of attacks from each country, with the top countries beside it. Click a country to see its attacks.
- **Attack types:** the most common categories, such as SQL injection or path traversal.
- **Top attacking IPs** (with their country) and **Most attacked paths:** click one to see its attacks.
- **Recent attacks:** a live feed of the newest blocked and flagged requests.

## Analytics

The Analytics page shows who visits your sites, from where, and what needs your attention. It's built from the [request log](./configuration.md#request-log), so it covers the last `request_log_days` (3 days by default). Choose a site and a time range at the top.

- **Insights** (see below).
- **Key numbers:** requests, visitors (distinct address and browser pairs), unique IP addresses and countries, the share blocked, 4xx and 5xx responses, average response time and data served.
- **Live requests:** requests per second over the last minute, updated every 2 seconds. Blocked requests are the red line.
- **Status codes** your sites answered. Click one to see those requests.
- **Where visitors come from:** a world map of requests or blocked requests per country, with the top 10 listed. Click a country to see its requests. Requests from local and private addresses (127.0.0.1, 10.x, 192.168.x) have no country and aren't on the map; if every request came from one, the map says so. Behind a load balancer or CDN, add it to `server.trusted_proxies` so HostWall sees the visitor's real address (see [Trusted proxies](./configuration.md#trusted-proxies)).
- **Browsers and bots:** browsers, search engine bots, scripts (such as curl) and security scanners, recognised from the user agent.
- **Most requested paths** (blocked requests left out), **Referrers** (other sites that send you visitors) and **Sites**.

### Insights

Insights are short findings in plain language, each with a button to act on. They appear at the top of Analytics and Overview. HostWall looks for:

- one address behind many attacks (**Block this IP**);
- most attacks coming from a country you get little real traffic from (**Block country**);
- sites in monitor mode that would have blocked attacks;
- attacks rising or falling sharply compared with the period before;
- many server errors (5xx) or client errors (4xx) from your app;
- security scanners, and a large share of bot traffic;
- slow responses;
- the request log or geolocation being off.

When nothing needs attention, Insights says so.

## Sites

The Sites page lists every protected site in one row: its domain, the app it runs and its app address, its status, its HTTPS state, its traffic over the last 24 hours (requests, blocked, would block, and a chart) and its mode. Click a row to open the site.

- **Needs attention** at the top lists what to look at, with a fix for each: a site that only records attacks (**Switch to block**, after checking what it would have blocked), a site with inspection off (**Turn on monitoring**), an app that isn't answering, a certificate problem or a flood.
- **Search** by domain, other name, app or app address, and **filter** by All, Blocking, Monitoring, Off or Problems. The search and filter are kept in the address, so you can bookmark them.

- **Add site** opens a short form: domain, app address, what runs there, protection mode and HTTPS, with a connection check (DNS and app reachability) beside it. Everything else has safe defaults; **More settings** shows the other tabs. See [Add a site](./add-a-site.md).
- **A site's page** has tabs, with the site's status, the connection check and **Delete site** beside them:
  - **General:** domain, other names, app address, **What runs there** (WordPress, Magento, Drupal and other apps get [rules made for them](./apps.md); the connection check selects the app when it recognises it), the protection mode (monitor, block or off) and HTTPS (Let's Encrypt, [your own certificate](./https.md#using-your-own-certificate) pasted or uploaded from files, or off).
  - **Firewall:** paranoia level, what to do if inspection fails, paths to skip and static file inspection.
  - **Rate limits:** a **rate limit per IP address** for the whole site, **stricter limits for paths** (add a row for each path, for example `/login`, 10 a minute, POST only), **Flood protection** (check every visitor while the site gets more than a number of requests a second, see [Flood protection](./configuration.md#flood-protection)) and **Check every visitor**, which asks every visitor to pass a short browser check first (see [Visitor checks](./configuration.md#visitor-checks)). While a flood is going on, the site's card and page say so, and **Stop checking** ends it early.
  - **Bots:** **AI crawlers** and **SEO crawlers** (allow or block), and **Block fake search engine bots** (see [Bots](./configuration.md#bots)).
  - **Password:** **Ask for a password** for the whole site or some paths (a saved password shows as *Saved* and stays unless you type a new one, see [Password gate](./configuration.md#password-gate)).
  - **Redirects & CORS:** [redirects](./configuration.md#redirects) and [CORS](./configuration.md#cors).
  - **Proxy:** load balancing (when there are several app addresses), the host header sent to the app, **Check that the app is up** ([health checks](./configuration.md#health-checks-and-failover)), verifying an `https://` app's certificate, response timeout, largest upload, security headers, headers sent to your app and to visitors, compression and the request log.

  **Save changes** saves every tab at once. If a setting can't be saved, the page opens the tab it's on. A tab can be linked to directly, for example `#/sites/shop.example.com?tab=limits`.
  See the [site options](./configuration.md#sites) for what each one does.
- **Off / Monitor / Block switch:** changes the site's mode immediately, from its row. **Monitor** logs attacks without blocking them; **Off** stops inspection (it asks you to confirm). See [Monitor vs block mode](./monitor-mode.md).
- **Edit** opens the site's page (see above), which also shows its status and traffic for the last 24 hours and links to its attacks, requests and analytics. A site's domain can't be changed; add a new site instead.
- **Sites from the config file** can be edited too (including **What runs there**), except their domain, aliases, app address and HTTPS, which stay in the file. A file site with `tls: custom` and no `cert` file takes its certificate from here. Your changes are layered on top of the file and the row shows **Changed here**; the reset button goes back to the file's settings. See [File sites and dashboard sites](./configuration.md#file-sites-and-dashboard-sites).
- **Delete:** removes a dashboard site. HostWall stops answering for its hostnames. Sites from the config file are removed by deleting them from the file.

The status column flags problems such as an app that isn't answering, an HTTPS certificate error, or inspection being off.

## Attacks

The Attacks page lists security events, newest first: every request that was blocked, or would have been blocked in monitor mode.

**Filters:** site, action (**Blocked** or **Would block**), attack type, time range, and a search box for path, user agent, type or IP. Click an IP to filter by it. **Load more** fetches older events.

**Click an event** to open its details:

- **What it detected:** the attack type and a plain-language explanation of why the request was (or would be) blocked.
- **Matched rules:** each OWASP CRS rule that matched, where it matched (for example parameter `id` or header `User-Agent`), the matched value and the anomaly score.
- **Visitor:** client IP, user agent, request ID and event ID, with copy buttons, a link to all attacks from the same IP, and **Block this IP** (see [Access rules](#access-rules)).
- **Request:** method, URL with decoded query parameters, the recorded request headers, and **Copy as cURL** to reproduce it.
- **Allow this:** create an exception if the request was legitimate. Choose **Only this field on this path** (safest), **These rules on this path**, or **These rules on the whole site** (widest). See [Handling false positives](./false-positives.md).

Requests refused because the address is on your block list show **IP on block list** as the type. Their detail page shows the rule instead of matched attack rules, and **Unblock** removes it.

## Requests

The Requests page shows every request your sites received, newest first: time, status, method and path, result (**Allowed**, **Blocked**, **Would block**, **Checked** or **Error**), time taken, site and client IP.

- **Live:** new requests appear at the top every few seconds. Click **Live** to pause.
- **Filters:** site, status class (2xx to 5xx), result and method, and a search box that matches the path, user agent, request ID or an exact IP. Filters are kept in the URL, so you can bookmark or share a view.
- **Details:** click a row for the full URL, timings (total and WAF), response size, user agent, referer and request ID, a **cURL** command to replay it, **Block this IP**, **Requests from this IP**, and a link to the attack if the request was flagged.

The attack detail page links to **All requests from this IP**, to see what else a client did. Whether requests are recorded, and for how long, is set under **Settings → General → Request log** or in the [config file](./configuration.md#request-log).

## Access rules

The Access rules page blocks or checks visitors, or always lets trusted ones through. Click **Add rule**, choose what it matches and what happens (**Block**, **Check visitors** or **Always allow**), or use **Block this IP** on an attack or a request. A rule can match:

- **IP address or range:** a single IPv4 or IPv6 address, or a range in CIDR form such as `203.0.113.0/24`. Ranges can't be wider than /8 for IPv4 or /16 for IPv6.
- **Country:** every visitor whose address is in the country. Search engines crawling from there are blocked too, so block only countries you don't serve. Needs [geolocation](./configuration.md#geolocation).
- **Network (ASN):** every address of a network, by its number such as `AS64500`. Handy for a hosting provider that bots keep coming from. Needs the [network database](./configuration.md#networks-asn), which is downloaded when you add the first network rule.
- **Hostname:** visitors whose address has this reverse DNS name, or a name under it (`crawler.example.com` also covers `a.crawler.example.com`). The name must point back to the address, so it can't be faked. Each address is looked up once a day.
- **User agent:** requests whose User-Agent contains the text, in any case, such as `sqlmap`. At least 3 characters.
- **URL path:** the path and everything below it, in any case: `/wp-admin` covers `/wp-admin/setup.php` but not `/wp-admin-old`.

What happens:

- **Block:** matching requests get the [block page](#block-page) with status 403, and appear on the Attacks page as **IP on block list**, **Country on block list**, **Network on block list**, **Hostname on block list**, **User agent on block list** or **URL on block list**.
- **Check visitors:** matching visitors get a short browser check before they reach the site, and aren't asked again for a while. People pass without doing anything; most bots and scripts don't. Use it for a country you rarely see real visitors from, a hosting network bots come from, or a login page bots hammer. See [Visitor checks](./configuration.md#visitor-checks).
- **Always allow:** matching requests skip every other rule and attack inspection. Only addresses and hostnames can be always allowed, because anyone can send any user agent or ask for any path. Use it only for visitors you trust, such as your office or an uptime monitor.

Every rule also has:

- **Applies to:** one site, or all sites.
- **Expires:** never, or after 1 hour to 90 days. Expired rules stop applying at once, stay listed (dimmed) for a day, then are deleted.

"Always allow" wins over "block", which wins over "check", so an allowed address gets in even from a blocked country or network. Cheap checks run first: addresses, paths, user agents, countries, networks, then hostnames, which need a DNS lookup only when a hostname rule exists. A site in monitor mode only records what would be blocked and lets it through; a site that is off ignores access rules. The dashboard itself is never blocked, but if a rule covers your own address you are warned, because you may be locked out of your sites.

Rules are stored in the database, included in [backups](./backups.md), and apply within a couple of seconds.

### Ready-made rules

The top of the Access rules page lists **ready-made rules**: common protections made of the same kinds of rule, each turned on and off with one switch. **Applies to** sets all sites or one site. Click a rule's count (for example *36 user agents*) to see everything it matches. The lists come with HostWall and are updated with new releases; only whether a rule is on, and where, is stored. Your own **Always allow** rules still win over them.

| Ready-made rule | Matches | What happens |
|---|---|---|
| **Vulnerability scanners** | User agents of attack and scanning tools that say who they are (sqlmap, Nikto, Nuclei, WPScan, directory brute-forcers) and internet-wide scanners | Block |
| **Scripts and HTTP libraries** | User agents of command-line tools, HTTP libraries and headless browsers (curl, wget, python-requests, Go, Java, headless Chrome) | Check visitors |
| **Secret and backup files** | Paths such as `/.git`, `/.env`, `/.aws`, `/.ssh`, `/.htpasswd`, `/backup.sql` and `/backup.zip` | Block |
| **Admin tools and exploit probes** | Paths bots try on every site, such as `/phpmyadmin`, `/adminer.php`, `/server-status`, `/cgi-bin`, `/vendor/phpunit`, `/actuator` and router exploits | Block |
| **Cloud and hosting networks** | Networks of large cloud and hosting providers (AWS, Azure, Google Cloud, DigitalOcean, OVH, Hetzner and others) | Check visitors |
| **Known attackers** | Addresses on the Spamhaus DROP list and blocklist.de (reported for attacking servers in the last 48 hours), downloaded and kept up to date | Block |
| **Tor exit nodes** | Addresses Tor traffic leaves from, from the Tor Project's list | Check visitors |
| **DNS blocklists** | Addresses listed on Spamhaus ZEN or DroneBL, looked up in DNS in the background | Check visitors |

Things to know before turning one on:

- **Scripts and HTTP libraries** stops anything that isn't a browser, so don't use it for an API, a site that receives webhooks, or a site your own scripts call. Choose the sites it applies to instead.
- **Admin tools and exploit probes** blocks `/phpmyadmin`, `/adminer` and `/actuator`. If you run one of them behind HostWall, leave it off or always allow your own address.
- **Cloud and hosting networks** also checks uptime monitors, payment webhooks and other services that run in those networks; always allow their addresses. Verified search engines aren't affected. It needs the [network database](./configuration.md#networks-asn).
- **Known attackers** and **Tor exit nodes** download their lists only while they're on (from spamhaus.org, blocklist.de and torproject.org), refresh them every 6 to 12 hours and keep a copy in `<data_dir>/feeds`, so a restart without internet still works. The rule shows how many entries each list has and when it was last updated. Private and reserved addresses are never taken from a list.
- **DNS blocklists** sends each new visitor address to Spamhaus and DroneBL as a DNS query, so leave it off if that matters for your privacy policy. Answers are remembered for an hour and requests never wait for them: the first request from a new address isn't checked. Spamhaus doesn't answer through public resolvers such as 8.8.8.8 or 1.1.1.1, and its free use is limited to low-traffic sites; Spamhaus's list of home and mobile addresses (PBL) is ignored.

Requests a ready-made rule blocks show on the Attacks page like other access rule blocks, and the attack's page names the ready-made rule. Turning one on or off is recorded on the Activity page.

## Exceptions

The Exceptions page lists every "Allow this" exception, grouped by site. Each one shows the rule ID, the path and field it applies to, your note, who created it, when, and a link to the event it came from.

Delete an exception to turn those rules back on. The change applies within a couple of seconds.

Exceptions are stored in the database and included in [backups](./backups.md).

## Activity

The Activity page is the audit log: who changed what, and when, grouped by day. It records:

- sign-ins, failed sign-ins and sign-outs, password changes, and turning two-factor sign-in on or off
- sites added, changed (with what changed, for example `mode block → monitor`), reset to the config file or deleted
- exceptions and access rules added or deleted, ready-made rules turned on or off, and addresses banned automatically
- changes to the request log, visitor check and block page settings, and turning under attack mode on or off
- floods that flood protection detected and automatic bans, shown as **HostWall (automatic)**
- changes made with the `hostwall` command (`site add`, `site mode`, `site remove`, `admin reset`), shown as **Command line**

Each entry shows the user and their IP address. To find entries:

- **Kind:** **Sign-ins**, **Sites**, **Access**, **Exceptions**, **Settings** or **Account**.
- **When:** any time, today, the last 24 hours, 7, 30 or 90 days, or **Choose dates…** for a range of days (both days included, in your browser's time zone).
- **Who:** one user, **Command line** or **HostWall (automatic)**.
- **Action:** one kind of change, such as **Failed sign-in** or **Deleted site**.
- **Search:** by site, IP, user or details.

The page shows how many entries match. **Export CSV** downloads them (up to 10,000; narrow the dates for more), with the time, action, target, details, user, IP address and country. **Clear filters** shows everything again. Filters are kept in the address, so a filtered view can be bookmarked or shared, for example `#/activity?action=auth.login_failed&range=7d`. Entries are kept for 365 days.

## Under attack mode

**I'm under attack** in the top bar checks every new visitor of every site before they reach it. Choose how long (1 hour, 6 hours, 24 hours or until you turn it off) and click **Turn on**. While it's on, the button turns red and shows the time left; click it to turn it off. When a site's [flood protection](./configuration.md#flood-protection) is checking visitors, the button shows **Flood on** the site, with **Stop checking**. See [Under attack mode](./configuration.md#under-attack-mode).

## Settings and security

The Settings page has six tabs. Each can be linked to directly, for example `#/settings?tab=account`.

**General**

- **System:** version, uptime, memory use, database size, when the configuration last changed, and any error from the last change.
- **Listeners:** the HTTP, HTTPS, dashboard and metrics addresses, defaults for new sites, and trusted proxies.
- **Certificates:** every HTTPS certificate with its issuer, expiry date and state.
- **Request log:** turn recording of every request on or off and choose how long it is kept (1 to 90 days). A value set here takes precedence over the config file; **Use config file** goes back to it.

**Visitor checks & bans**

- **Automatic bans:** when HostWall blocks an address by itself: after a number of attacks, or of pages not found, within a time, and for how long. See [bans](./configuration.md#bans). A value set here takes precedence over the config file.
- **Visitor check:** the kind of check visitors get when a site checks every visitor or an access rule checks them: **Built in** (a proof-of-work puzzle the browser solves by itself, with a difficulty), **Cloudflare Turnstile** or **hCaptcha** (paste the site key and secret key), and how long a visitor who passed is trusted. The secret key is never shown again; leave it empty to keep it. A value set here takes precedence over the [config file](./configuration.md#challenge).

**Block & error pages:** see [Block page](#block-page) and [Error pages](#error-pages) below.

**Alerts** (admins only): channels to send alerts to (Slack, Discord, Telegram, ntfy, email or a webhook), which events to send, and the attack spike threshold. **Send test alert** sends a message to the channels in the form, saved or not. Each channel shows when it last sent and the last error. Saved secrets (webhook URLs, bot tokens, passwords) are never shown again; leave them as they are to keep them. See [alerts](./configuration.md#alerts).

**Account** (also in the account menu, top right, as **Password and two-factor**)

- **Change password:** changing your password signs out your other sessions. The password must be at least 10 characters.
- **Two-factor sign-in:** click **Turn on two-factor sign-in**, scan the QR code with an authenticator app (or type the setup key), and enter the 6-digit code. Once it's on, every sign-in asks for a code. Turning it off needs your password and a current code.
- **Sign out.**

**Users**

Everyone who signs in to the dashboard has their own account and one of three roles:

| Role | Can |
|---|---|
| **Admin** | Everything, including adding, changing and removing users |
| **Editor** | Change sites, access rules, exceptions and settings, and use Under attack mode; not manage users |
| **Viewer** | See every page; change only their own password and two-factor sign-in. Buttons that change things are hidden, settings are shown read-only, and the top bar says **View only** |

- **Add a user:** enter a user name (such as `alex` or an email address) and a role. HostWall shows a first password once; give it to the person, who must choose their own at the first sign-in.
- **Role:** change it in the list. There is always at least one admin: the last one can't be changed or removed.
- **New password:** for someone who lost their password or phone. Their old password and two-factor sign-in stop working and they are signed out everywhere; HostWall shows a new first password.
- **Remove:** signs the user out and deletes the account. You can't remove yourself.

Every change is recorded on the Activity page. Accounts from before v1.1 are admins. If no admin can sign in, `hostwall admin reset` on the server gives `admin` a new password and the admin role (see [CLI](./cli.md#admin-reset)).

### Block page

**Settings → Block & error pages → Block page** sets the text visitors see when a request is blocked, by an attack rule or by an access rule:

- **Title** (up to 80 characters) and **Message** (up to 600 characters).
- **Contact** (optional): an email address or an `http(s)` link, shown as "Think this is a mistake?".

Choose **All sites** or one site under **Applies to**. A site's text takes precedence over the all-sites text, field by field, and empty fields fall back to the built-in text. The preview updates as you type. **Use default text** removes the customisation. Every block page also shows a reference you can search for on the Attacks page.

### Error pages

**Settings → Block & error pages → Error pages** replaces HostWall's own pages (blocked, too many requests, website unavailable, request too large, couldn't be checked) with your own HTML, for all sites or one site. Paste the HTML or choose a file; the preview shows it in a sandbox, without scripts. `{{request_id}}` and `{{status}}` are filled in. **Use the built-in page** removes yours. Your HTML replaces the block page text. See [Error pages](./configuration.md#error-pages) for the config file and which page wins.

### Keeping the dashboard safe

- Keep it on `127.0.0.1` and use an SSH tunnel. That's the default.
- Turn on two-factor sign-in.
- Check the [Activity](#activity) page for sign-ins you don't recognise.
- If you must expose it, allow only your own IP in the firewall. See [Dashboard access](./configuration.md#dashboard-access).
- After 5 failed sign-ins within 15 minutes from one IP address, sign-in from that address is blocked for 15 minutes. Each account also has a much higher limit (100 failures in 15 minutes) that slows down guessing spread over many addresses, without letting one attacker lock you out.
- Lost your password or phone? Run `sudo hostwall admin reset` on the server. See [First sign-in](./first-sign-in.md#lost-your-password-or-phone).
