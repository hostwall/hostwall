# Requirements

HostWall is light, so a small server is enough. Check these before you install.

## Server

| | Minimum | Recommended |
| --- | --- | --- |
| CPU | 1 vCPU, x86-64 (`amd64`) or ARM64 (`arm64`) | 2 vCPU for busy sites |
| Memory | 512 MB | 1 GB, or more for many sites or high paranoia levels |
| Disk | 100 MB plus room for events | 1 GB |
| Operating system | Linux with systemd for the install script | Ubuntu 22.04 or 24.04, Debian 12 |

HostWall also runs on Linux without systemd, macOS and Windows, but only the install script on Linux sets up a service for you. See [Installation](./install.md).

32-bit systems aren't supported. On a Raspberry Pi, use a 64-bit OS.

## Network

- **Ports 80 and 443** free on the server and open to the internet. If nginx, Apache or Caddy uses them now, stop it or move it to another port and use it as HostWall's upstream.
- **Port 80 stays open** even when everything uses HTTPS: Let's Encrypt uses it to issue and renew certificates.
- **Port 9443** (the dashboard) stays closed. You reach it through an SSH tunnel.
- If your provider has its own firewall (AWS security groups, Hetzner Cloud firewall and so on), open ports 80 and 443 there too.

Details: [Ports and files](./install.md#ports-and-firewall).

## Domain and DNS

- A domain or subdomain you control, for example `shop.example.com`.
- An `A` record (and `AAAA` if the server has IPv6) pointing at the server's public IP.

Without a public domain, HostWall still works over plain HTTP (for example on a LAN), but it can't get a certificate.

## Your app

- Your app runs on the same server (for example on `localhost:3000`) or somewhere HostWall can reach it (for example `http://10.0.0.5:8080`).
- Visitors shouldn't be able to reach the app directly. Make it listen on `127.0.0.1`, or firewall its port.

## Access

- SSH access to the server with `sudo` (or root).
- A computer with an SSH client and a web browser, for the dashboard.
- Optional: an authenticator app (1Password, Bitwarden, Google Authenticator, Authy) for two-factor sign-in.
