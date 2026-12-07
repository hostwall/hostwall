# Protect a site that already runs on this server

Your WordPress, Magento or other PHP site already runs on this server behind nginx or Apache, which listens on ports 80 and 443. To put HostWall in front:

1. Move the web server to a local port (here `127.0.0.1:8080`).
2. Let HostWall take ports 80 and 443.
3. Make the app treat HostWall's HTTPS as its own.

```
before:  visitors ──▶ nginx/Apache :80/:443 ──▶ PHP
after:   visitors ──▶ HostWall :80/:443 ──▶ nginx/Apache 127.0.0.1:8080 ──▶ PHP
```

The site is down for about a minute, between steps 2 and 4 below. Do it at a quiet time.

## 1. Before you start

- Make a backup of the site and its database.
- Check that the domain's DNS already points at this server. HostWall needs that to get a Let's Encrypt certificate.
- If the site is behind Cloudflare, read [Behind Cloudflare and CDNs](./cloudflare.md) as well.

## 2. Move the web server to 127.0.0.1:8080

The web server keeps serving the site exactly as before, but only on a local port, without HTTPS. HostWall takes over HTTPS.

**nginx.** In each `server` block of the site (usually in `/etc/nginx/sites-enabled/` or `/etc/nginx/conf.d/`):

- Replace `listen 80;` and `listen [::]:80;` with `listen 127.0.0.1:8080;`.
- Remove the `listen 443 ssl ...` lines, the `ssl_certificate` lines and any `server` block that only redirects HTTP to HTTPS (HostWall does that now). Certbot adds these, marked `# managed by Certbot`.

```nginx
server {
    listen 127.0.0.1:8080;
    server_name shop.example.com www.shop.example.com;
    root /var/www/shop;
    # ... the rest of your configuration stays the same
}
```

Check and reload:

```sh
sudo nginx -t && sudo systemctl reload nginx
```

**Apache.** In `/etc/apache2/ports.conf` (Debian, Ubuntu) or `/etc/httpd/conf/httpd.conf` (Rocky, Alma, RHEL), replace `Listen 80` and `Listen 443` with:

```apache
Listen 127.0.0.1:8080
```

Change the site's `<VirtualHost *:80>` to `<VirtualHost 127.0.0.1:8080>`, and turn off its HTTPS virtual host (`sudo a2dissite shop-le-ssl` on Debian and Ubuntu). Then:

```sh
sudo apachectl configtest && sudo systemctl reload apache2   # or httpd
```

Check that the site answers locally:

```sh
curl -sI -H 'Host: shop.example.com' http://127.0.0.1:8080/ | head -n 1
```

A `200`, or a `301`/`302` to `https://`, is fine. The site is offline for visitors from now until step 3 is done.

## 3. Install HostWall and add the site

```sh
curl -fsSL https://www.hostwall.io/install | sh
sudo hostwall site add shop.example.com --alias www.shop.example.com \
  --upstream 127.0.0.1:8080 --app wordpress
```

Use `--app magento` for Magento, or see [the list of apps](./apps.md). The site starts in **monitor mode**: HostWall records attacks but blocks nothing yet. It gets a certificate within a minute; `sudo hostwall logs` shows progress.

You can also add the site in the dashboard: see [First sign-in](./first-sign-in.md) and [Add a site](./add-a-site.md).

## 4. Tell the app it's served over HTTPS

The app now gets plain HTTP from HostWall, with `X-Forwarded-Proto: https`. Without this step, WordPress and Magento may send visitors round in a redirect loop, or load styles over `http://`.

**WordPress.** Add this to `wp-config.php`, above the line `/* That's all, stop editing! */`:

```php
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
```

Check that **Settings → General** has `https://` in both addresses.

**Magento.** Under **Stores → Configuration → General → Web**, check that **Base URLs (Secure)** use `https://` and **Offloader header** is `X-Forwarded-Proto` (the default). Then flush the cache:

```sh
bin/magento cache:flush
```

**Other PHP apps** usually have a "trusted proxies" or "behind a load balancer" setting. Trust `127.0.0.1`.

## 5. Show visitors' real addresses in the web server's logs

Without this step, every request in the web server's logs, and in apps that read `REMOTE_ADDR`, comes from `127.0.0.1`. HostWall sends the visitor's address in `X-Real-IP` and `X-Forwarded-For`.

**nginx.** In the `http` block (for example `/etc/nginx/conf.d/real-ip.conf`):

```nginx
set_real_ip_from 127.0.0.1;
real_ip_header X-Real-IP;
```

**Apache.** Turn on `mod_remoteip` (`sudo a2enmod remoteip`) and add:

```apache
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy 127.0.0.1
```

Reload the web server. Security plugins such as Wordfence have their own setting: choose `X-Real-IP` or "behind a proxy".

## 6. Check everything works

Go through the site as a visitor and as an admin while it is still in monitor mode:

- [ ] Home page, product or post pages, search.
- [ ] Sign in and sign out, as a customer and as an admin.
- [ ] Add to cart and check out (use a test payment if you can).
- [ ] Edit and save a post or product in the admin, with images and formatting.
- [ ] Upload an image.
- [ ] Plugins that call the site from outside: payment callbacks, webhooks, Jetpack.

Then look at the **Attacks** page in the dashboard. Anything from your own testing is a false alarm: open it and choose **Allow this** (see [Handling false alarms](./false-positives.md)). After a few quiet days, switch to block mode:

```sh
sudo hostwall site mode shop.example.com block
```

## 7. Clean up

- **Certbot:** HostWall renews its own certificates. Certbot renewals will now fail, because HostWall answers on port 80, so turn them off: `sudo systemctl disable --now certbot.timer` (or remove certbot's cron job).
- **Firewall:** only ports 80 and 443 need to be open, and port 22 for SSH. Port 8080 is local only. With ufw: `sudo ufw allow 80,443/tcp`, plus `sudo ufw allow 443/udp` for HTTP/3.
- **Server caches:** a Varnish cache goes between HostWall and the web server (HostWall → Varnish → nginx or Apache), with HostWall's upstream set to Varnish's port.

## Undo it

```sh
sudo systemctl disable --now hostwall
```

Then put the web server's `listen` lines and HTTPS virtual hosts back, and reload it. The `wp-config.php` snippet and the real-IP settings do no harm without HostWall.
