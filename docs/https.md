# HTTPS certificates

HostWall gets and renews HTTPS certificates for your sites automatically, from [Let's Encrypt](https://letsencrypt.org/), at no cost. There's nothing to configure for a normal setup. A site can also use [your own certificate](#using-your-own-certificate) instead.

## How it works

1. When you add a site, HostWall asks Let's Encrypt for a certificate for its domain and every alias.
2. Let's Encrypt checks that you control the domain by requesting `http://<domain>/.well-known/acme-challenge/...` on **port 80**. HostWall answers that request itself (the HTTP challenge).
3. The certificate is stored in `<data_dir>/certs` and used on port 443. Plain `http://` requests are then redirected to `https://` with a `308` redirect.
4. Certificates are renewed automatically about 30 days before they expire.

A site gets a certificate when its `tls` setting is `auto` (the default), HTTPS isn't turned off server-wide, and its domain is a public name. IP addresses, `localhost` and names ending in `.local`, `.lan`, `.internal`, `.test`, `.home.arpa` and similar are served over plain HTTP. Full rules: [tls](./configuration.md#tls).

## Checking the status

- **Sites** page: each site shows its certificate state.
- **Overview** page: a "Needs attention" banner appears when a certificate fails.
- **Settings** page: lists every certificate with its expiry date.
- Log: `sudo journalctl -u hostwall | grep -i certificate` shows `certificate ready` or `certificate failed` with the reason.

## Your email address

Optionally, give Let's Encrypt an email address for important notices about your account:

```yaml
tls:
  email: you@example.com
```

`tls` settings are read at startup: restart HostWall after changing them (`sudo systemctl restart hostwall`).

## Testing with the staging server

Let's Encrypt limits how often you can fail validation or request duplicate certificates. While you try out a new setup, use its staging server, which has much higher limits:

```yaml
tls:
  staging: true
```

Staging certificates aren't trusted by browsers. When everything works, remove `staging` and restart.

## Another ACME server

To use another ACME certificate authority (for example a private [step-ca](https://smallstep.com/docs/step-ca/) on your network), set its directory URL:

```yaml
tls:
  ca: https://ca.internal:9000/acme/acme/directory
```

## Using your own certificate

Each site chooses where its certificate comes from: **Let's Encrypt** (`tls: auto`, the default) or **your own** (`tls: custom`). Use your own for a certificate you bought, one from your company's certificate authority, or a name Let's Encrypt can't issue for, such as `intranet.corp`.

**In the dashboard:** open the site, go to **Advanced**, choose **Your own certificate** under HTTPS, then paste the certificate and its private key or choose the files. HostWall checks them before saving:

- the key belongs to the certificate;
- the certificate hasn't expired;
- it covers at least one of the site's names. Names it doesn't cover (an alias, say) stay on plain HTTP, and the site page lists them.

The site page then shows who the certificate is for, who issued it and when it expires. The private key is stored in HostWall's database (so it's in your [backups](./backups.md)) and is never shown again. To change it, click **Replace certificate**.

**In the config file:** point `cert` and `key` at PEM files. Relative paths are relative to the config file.

```yaml
sites:
  - domain: shop.example.com
    upstream: localhost:3000
    cert: /etc/hostwall/certs/shop.example.com/fullchain.pem
    key: /etc/hostwall/certs/shop.example.com/privkey.pem
```

Setting `cert` implies `tls: custom`. To change the certificate, replace the files and run `sudo hostwall reload`. HostWall watches the config file, not the certificate files, so this step is needed. If a file can't be read or doesn't match its key, the reload fails and the running configuration stays. A config-file site with `tls: custom` and no `cert` uses a certificate uploaded in the dashboard instead.

Notes:

- The certificate file should hold your certificate followed by the intermediate certificates (often called `fullchain.pem`). The key must not be protected by a passphrase.
- HostWall doesn't renew your own certificate. The site's status turns red when it expires, and **Needs attention** appears on the Overview page. Replace it before then.
- Your own certificate works for any name, including wildcards (`*.example.com`) and internal names.
- Deleting a dashboard site deletes its uploaded certificate.

## Serving a site without HTTPS

Set `tls: "off"` on the site, for example when another proxy or Cloudflare Tunnel in front of HostWall handles HTTPS. To turn HTTPS off for every site, set `server.https: "off"`.

## Wildcard certificates

Automatic wildcard certificates (`*.example.com`) need the DNS challenge, through your DNS provider's API (Cloudflare, Route 53, DigitalOcean, Hetzner, Porkbun, OVH and others). See [Wildcard certificates and the DNS challenge](./configuration.md#wildcard-certificates-and-the-dns-challenge). A wildcard certificate you bring yourself works without it.

## When a certificate isn't issued

The usual causes are DNS not pointing at the server, port 80 blocked by a firewall (use the DNS challenge if it must stay closed), Cloudflare redirecting the challenge, or rate limits. See [Certificate not issued](./troubleshooting.md#certificate-not-issued) and [Running behind Cloudflare](./cloudflare.md#2-get-the-certificate).
