# Install HostWall

HostWall is a single binary. Pick the method that suits you:

| Method | Best for |
| --- | --- |
| [Install script](#install-script-linux-and-macos) | Linux servers with systemd (recommended) |
| [.deb and .rpm packages](#debian-ubuntu-fedora-and-rhel-packages) | Debian, Ubuntu, Fedora and RHEL, if you prefer your package manager |
| [Docker](#docker) | Hosts that already run everything in containers |
| [Manual binary](#manual-binary-install) | Linux without systemd, or if you prefer to see every step |
| [Build from source](#build-from-source) | Development, or platforms without a release build |
| [Windows](#windows) | Windows servers, as a Windows service |
| [macOS](#macos) | Testing and small setups (no service yet) |

Release builds exist for Linux, macOS and Windows on x86-64 (`amd64`) and ARM64 (`arm64`).

After installing, follow the [quickstart](./quickstart.md) from step 3 to set up the dashboard and your first site.

---

## Install script (Linux and macOS)

```sh
curl -fsSL https://www.hostwall.io/install | sh
```

Run it as a normal user with `sudo`, or as root. You can read the script first: it is [`scripts/install.sh`](../scripts/install.sh) in this repository.

### What it does

1. Detects your OS (`linux` or `darwin`) and CPU (`amd64` or `arm64`).
2. Finds the latest release on GitHub (or uses `HOSTWALL_VERSION`).
3. Downloads `hostwall_<version>_<os>_<arch>.tar.gz` and `checksums.txt` from the GitHub release (or from `HOSTWALL_BASE_URL`), and checks the archive's SHA-256 checksum. It stops if the checksum doesn't match.
4. Installs the binary to `/usr/local/bin/hostwall`.

Then, **on Linux with systemd only** (and unless `HOSTWALL_NO_SERVICE=1`):

5. Creates a `hostwall` system user with no login shell.
6. Creates `/etc/hostwall` and `/var/lib/hostwall` (owned by `hostwall`, mode `0700`).
7. Writes a minimal `/etc/hostwall/hostwall.yaml` if none exists. An existing file is never touched.
8. Installs the systemd unit from the release archive to `/etc/systemd/system/hostwall.service`, then enables and starts the service (or restarts it if it was already running).
9. Waits for HostWall to create the dashboard user **admin**, then prints the SSH tunnel command and the initial password.

On macOS, or on Linux without systemd, the script stops after step 4 and tells you to start HostWall with `sudo hostwall run`.

> [!NOTE]
> The script checks the SHA-256 checksum from the release. It does not check the release signature. To verify the signature yourself, use the [manual install](#manual-binary-install). `hostwall upgrade` always checks the signature.

### Environment variables

| Variable | Example | Effect |
| --- | --- | --- |
| `HOSTWALL_VERSION` | `v1.0.0` | Install this version instead of the latest |
| `HOSTWALL_NO_SERVICE` | `1` | Only install the binary; don't create the user, directories or service |
| `HOSTWALL_BASE_URL` | `https://mirror.example.com/hostwall/v1.0.0` | Download the archive and `checksums.txt` from this URL instead of GitHub (mirrors, CI). Requires `HOSTWALL_VERSION`. |

Pass them to `sh`, not to `curl`:

```sh
curl -fsSL https://www.hostwall.io/install | HOSTWALL_VERSION=v1.0.0 sh
curl -fsSL https://www.hostwall.io/install | HOSTWALL_NO_SERVICE=1 sh
```

### Upgrading

The easiest way is the built-in upgrade command:

```sh
sudo hostwall upgrade
```

It downloads the latest release, verifies its signature and checksum, replaces the binary (keeping the old one as `hostwall.old`), restarts the service, and rolls back to the previous binary if the new version doesn't come up healthy within 45 seconds. Use `sudo hostwall upgrade --check` to only check for a new version. See the [CLI reference](./cli.md#upgrade).

Re-running the install script also upgrades: it replaces the binary and restarts the service. It keeps your config and data, but it does overwrite `/etc/systemd/system/hostwall.service` with the unit file from the release. Put local changes to the unit in a drop-in (`sudo systemctl edit hostwall`) so they survive.

### Uninstall

Remove the service and the binary, and keep your config and data (sites, certificates, accounts) for a later reinstall:

```sh
curl -fsSL https://www.hostwall.io/install | sh -s -- uninstall
```

Remove everything, including `/etc/hostwall`, `/var/lib/hostwall` and the `hostwall` user. Take a backup first if you might want your data back (`sudo hostwall backup --out /tmp/hostwall-backup.tar.gz`):

```sh
curl -fsSL https://www.hostwall.io/install | sh -s -- uninstall --purge
```

Or by hand: `sudo systemctl disable --now hostwall`, remove `/etc/systemd/system/hostwall.service` and `/usr/local/bin/hostwall`, then (for a full removal) `/etc/hostwall`, `/var/lib/hostwall` and the `hostwall` user.

---

## Debian, Ubuntu, Fedora and RHEL packages

Each release has `.deb` and `.rpm` packages for x86-64 and ARM64 on the [releases page](https://github.com/hostwall/hostwall/releases). They set up the same service, user and folders as the install script, with the binary in `/usr/bin/hostwall`.

```sh
# Debian, Ubuntu
curl -fLO https://github.com/hostwall/hostwall/releases/download/v<version>/hostwall_<version>_linux_amd64.deb
sudo apt install ./hostwall_<version>_linux_amd64.deb

# Fedora, RHEL, Rocky, Alma
sudo dnf install https://github.com/hostwall/hostwall/releases/download/v<version>/hostwall_<version>_linux_amd64.rpm
```

The package starts HostWall and prints where the initial admin password is. To upgrade, install the newer package the same way; `hostwall upgrade` points you to it instead of replacing the binary. Removing the package (`sudo apt remove hostwall`) keeps your config and data; `sudo apt purge hostwall` deletes them. An apt and dnf repository, for updates with `apt upgrade`, is planned.

## Docker

The image is `ghcr.io/hostwall/hostwall`, built for `linux/amd64` and `linux/arm64`. Tags are the release version without the `v` (`1.0.0`), the minor version (`1.0`), and `latest` (stable releases only, not pre-releases).

The image is based on distroless and runs as a non-root user (UID `65532`). There is no shell inside it.

### How configuration gets in

Inside the container, HostWall reads:

| Path | What | How to provide it |
| --- | --- | --- |
| `/etc/hostwall/hostwall.yaml` | Config file (`HOSTWALL_CONFIG`). **Optional**: without it, add sites in the dashboard. | Mount it read-only |
| `/var/lib/hostwall` | Database, certificates, initial admin password (`HOSTWALL_DATA`) | A named volume or a host directory |

**The dashboard listens on `0.0.0.0:9443` inside the container.** The image sets `HOSTWALL_DASHBOARD=0.0.0.0:9443`, which is used whenever the config file doesn't set `server.dashboard`. (The usual default, `127.0.0.1`, would only be reachable from inside the container.) If your config file sets `server.dashboard`, it must use `0.0.0.0` too.

So that the dashboard isn't exposed to the internet, publish port 9443 on the host's loopback only (`-p 127.0.0.1:9443:9443`) and use an SSH tunnel, as in the [quickstart](./quickstart.md#3-open-the-dashboard-through-an-ssh-tunnel).

If you use a config file, consider mounting its **directory** (`./config:/etc/hostwall:ro`) rather than the single file. Many editors save a file by replacing it, and a single-file bind mount keeps pointing at the old copy, so HostWall wouldn't see your changes until the container restarts.

### docker run

```sh
docker run -d --name hostwall \
  --restart unless-stopped --stop-timeout 30 \
  --log-opt max-size=10m --log-opt max-file=3 \
  -p 80:80 -p 443:443 -p 443:443/udp \
  -p 127.0.0.1:9443:9443 \
  -v hostwall-data:/var/lib/hostwall \
  ghcr.io/hostwall/hostwall:latest
```

With a config file, add `-v "$PWD/config:/etc/hostwall:ro"` (a directory that contains `hostwall.yaml`).

Always mount a volume at `/var/lib/hostwall`. Without it, your sites, accounts and certificates disappear when the container is removed, and you could hit Let's Encrypt rate limits by requesting new certificates on every start.

### docker compose

```yaml
# compose.yaml
services:
  hostwall:
    image: ghcr.io/hostwall/hostwall:latest
    container_name: hostwall
    restart: unless-stopped
    stop_grace_period: 30s          # time to finish open requests and save events
    logging:                        # keep container logs from filling the disk
      options:
        max-size: "10m"
        max-file: "3"
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp"           # HTTP/3
      - "127.0.0.1:9443:9443"   # dashboard: reach it through an SSH tunnel
    volumes:
      - hostwall-data:/var/lib/hostwall
      - ./config:/etc/hostwall:ro    # optional: a directory with hostwall.yaml
    # Uncomment to reach an app that runs on the Docker host itself
    # (then use upstream: http://host.docker.internal:3000).
    # extra_hosts:
    #   - "host.docker.internal:host-gateway"

  # Example app on the same network: use upstream: http://app:3000
  # app:
  #   image: your/app
  #   expose: ["3000"]

volumes:
  hostwall-data:
```

```sh
docker compose up -d
docker compose logs -f hostwall
```

### Initial password and CLI in Docker

On first start, HostWall creates the dashboard user `admin` with a random password. It is printed in the container log on every start until you change it, and written to `/var/lib/hostwall/initial-admin.txt` in the volume:

```sh
docker logs hostwall
docker logs hostwall 2>&1 | grep "Initial password"
```

Every CLI command works through `docker exec`, for example:

```sh
docker exec hostwall hostwall logs -n 50
docker exec hostwall hostwall site mode example.com block
```

### Docker notes

- **Upstreams.** Inside the container, `localhost` is the container itself. Use a service name on the same Docker network (`http://app:3000`) or `host.docker.internal` as shown above.
- **Using a host directory instead of a named volume?** It must be writable by UID 65532: `sudo chown -R 65532:65532 ./data`.
- **Ports 80 and 443 as a non-root user.** This works with normal port publishing (`-p`) on Docker 20.10 and later. With `--network host` the container can't bind ports below 1024 as non-root.
- **Client IPs.** With normal IPv4 port publishing, HostWall sees the real client IP. In some setups (IPv6 published through Docker's userland proxy, some rootless Docker setups) every request appears to come from a Docker gateway address. See [Troubleshooting](./troubleshooting.md#all-requests-come-from-the-same-ip).
- **Upgrading.** Pull the new image and recreate the container: `docker compose pull && docker compose up -d`. `hostwall upgrade` is meant for binary installs, not containers.

---

## Manual binary install

1. Download the archive for your platform, the checksum file and its signature from the [releases page](https://github.com/hostwall/hostwall/releases):

   ```sh
   VERSION=v1.0.0
   ARCH=amd64     # or arm64
   BASE="https://github.com/hostwall/hostwall/releases/download/$VERSION"
   curl -fLO "$BASE/hostwall_${VERSION#v}_linux_${ARCH}.tar.gz"
   curl -fLO "$BASE/checksums.txt"
   curl -fLO "$BASE/checksums.txt.sig"
   ```

2. Verify the signature on `checksums.txt`. Releases are signed with the project's Ed25519 release key, whose public half is `jxTCWQHoP2KGk/tVpa3V/1V3d7Dg4dyn7itVe8XuMKY=` (also built into HostWall, in `internal/update/key.go`). From a clone of the repository (needs Go):

   ```sh
   go run ./tools/release-sign verify jxTCWQHoP2KGk/tVpa3V/1V3d7Dg4dyn7itVe8XuMKY= /path/to/checksums.txt
   ```

   Releases also carry GitHub build-provenance attestations, so with the GitHub CLI you can check any file instead:

   ```sh
   gh attestation verify "hostwall_${VERSION#v}_linux_${ARCH}.tar.gz" --repo hostwall/hostwall
   ```

3. Check the archive against the signed checksums:

   ```sh
   sha256sum -c checksums.txt --ignore-missing
   ```

4. Unpack and install:

   ```sh
   tar -xzf "hostwall_${VERSION#v}_linux_${ARCH}.tar.gz"
   sudo install -m 0755 hostwall /usr/local/bin/hostwall
   hostwall version
   ```

5. To run it as a service, create the user and directories, and install the systemd unit that ships in the archive:

   ```sh
   sudo useradd --system --home-dir /var/lib/hostwall --shell /usr/sbin/nologin hostwall
   sudo mkdir -p /etc/hostwall /var/lib/hostwall
   sudo chown hostwall:hostwall /var/lib/hostwall
   sudo chmod 0700 /var/lib/hostwall
   sudo install -m 0644 packaging/systemd/hostwall.service /etc/systemd/system/hostwall.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now hostwall
   ```

   A config file is optional. To start from the example, copy `examples/hostwall.yaml` from the archive to `/etc/hostwall/hostwall.yaml` and edit it (see the [configuration reference](./configuration.md)).

Without systemd (for example Alpine with OpenRC), run `sudo hostwall run` under your init system or a process supervisor. There is no OpenRC script yet; contributions are welcome.

---

## Build from source

Requires **Go 1.27.4 or newer**. No C compiler is needed.

```sh
git clone https://github.com/hostwall/hostwall.git
cd hostwall
make build          # or: CGO_ENABLED=0 go build -trimpath -o bin/hostwall ./cmd/hostwall
./bin/hostwall version
```

`make build` puts the version from `git describe` into the binary. A plain `go build` reports the version as `dev`.

To cross-compile, set `GOOS` and `GOARCH`, for example `GOOS=linux GOARCH=arm64 make build`.

Then install the binary as in the [manual install](#manual-binary-install), from step 4.

### Try it locally without a domain

The repository has a local test setup that needs no admin rights, domain or certificates:

```sh
node examples/local/app.js                                  # a tiny test app on port 3000
./bin/hostwall run --config examples/local/hostwall.yaml    # prints the initial admin password
```

Open the dashboard at http://127.0.0.1:9443 and the protected test app at http://localhost:8080. The test app has links that send sample attacks.

---

## Windows

HostWall runs on Windows as a Windows service, or in a terminal window for a quick try.

1. Download `hostwall_<version>_windows_amd64.zip` (or `arm64`) from the [releases page](https://github.com/hostwall/hostwall/releases) and unzip it, for example to `C:\hostwall`.
2. Open PowerShell **as Administrator** and install the service:

   ```powershell
   cd C:\hostwall
   .\hostwall.exe service install
   ```

   It starts at once, starts with Windows and restarts if it stops unexpectedly. To try HostWall without a service, run `.\hostwall.exe run` instead; it stops when you close the window.

3. Let visitors reach ports 80 and 443 through Windows Defender Firewall:

   ```powershell
   New-NetFirewallRule -DisplayName "HostWall" -Direction Inbound -Protocol TCP -LocalPort 80,443 -Action Allow
   New-NetFirewallRule -DisplayName "HostWall HTTP/3" -Direction Inbound -Protocol UDP -LocalPort 443 -Action Allow
   ```

4. The initial username (`admin`) and password are written to `C:\ProgramData\hostwall\data\initial-admin.txt` (and to the log, or the window with `run`). The dashboard is at https://127.0.0.1:9443.

| | Default path on Windows |
| --- | --- |
| Config file | `C:\ProgramData\hostwall\hostwall.yaml` |
| Data directory | `C:\ProgramData\hostwall\data` |
| Service log | `C:\ProgramData\hostwall\hostwall.log` |

Control the service with `hostwall service start`, `stop`, `status` and `uninstall`, or from the Services app (`services.msc`). After editing the config, run `hostwall reload` or restart the service. `hostwall upgrade` restarts the service for you. See the [CLI reference](./cli.md#service).

## macOS

The install script works on macOS and installs only the binary:

```sh
curl -fsSL https://www.hostwall.io/install | sh
sudo hostwall run
```

Or download the `darwin` archive from the releases page. There is no launchd service yet.

| | Default path on macOS |
| --- | --- |
| Config file | `/usr/local/etc/hostwall/hostwall.yaml` |
| Data directory | `/usr/local/var/hostwall` |

---

## Ports and firewall

| Port | Used for | Open to the internet? |
| --- | --- | --- |
| 80/tcp | HTTP: redirects to HTTPS and answers Let's Encrypt HTTP challenges | **Yes** |
| 443/tcp | HTTPS for your sites | **Yes** |
| 9443/tcp | Dashboard (`127.0.0.1` only by default) | **No.** Use an SSH tunnel |
| 9180/tcp | Prometheus metrics, only if you set `server.metrics` | No, unless your monitoring server needs it |

Port 80 must stay open even if all your sites use HTTPS: Let's Encrypt uses it to issue and renew certificates.

With `ufw`:

```sh
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 443/udp   # HTTP/3
sudo ufw enable
```

With `firewalld`:

```sh
sudo firewall-cmd --permanent --add-service=http --add-service=https
sudo firewall-cmd --reload
```

Also make sure your app's own port (for example 3000) isn't reachable from the internet, so nobody can skip HostWall.

Many cloud providers (AWS, GCP, Azure, Oracle, Hetzner Cloud firewalls) have their own firewall in front of the server. Open ports 80 and 443 there too.

## File locations

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Binary | `/usr/local/bin/hostwall` | `/usr/local/bin/hostwall` | where you unzipped it |
| Config file | `/etc/hostwall/hostwall.yaml` | `/usr/local/etc/hostwall/hostwall.yaml` | `C:\ProgramData\hostwall\hostwall.yaml` |
| Data directory | `/var/lib/hostwall` | `/usr/local/var/hostwall` | `C:\ProgramData\hostwall\data` |
| systemd unit | `/etc/systemd/system/hostwall.service` | | |
| Logs | `journalctl -u hostwall` | terminal output | terminal output |

Override the config path with `--config` or the `HOSTWALL_CONFIG` environment variable, and the data directory with `--data`, `server.data_dir` or `HOSTWALL_DATA`. `HOSTWALL_DASHBOARD` sets the dashboard address when the config file doesn't.

Inside the data directory:

| File | What it is |
| --- | --- |
| `hostwall.db` (plus `-wal` and `-shm`) | SQLite database: dashboard sites, accounts, sessions, exceptions, events and statistics |
| `certs/` | Let's Encrypt certificates and keys, and the ACME account |
| `dashboard.crt`, `dashboard.key` | The dashboard's self-signed certificate |
| `initial-admin.txt` | The initial `admin` password (mode `0600`); deleted when you choose your own password |

To back all of this up in one file, use [`hostwall backup`](./cli.md#backup).
