# CLI reference

Everything HostWall does goes through one binary, `hostwall`.

```
hostwall <command> [flags]
```

| Command | What it does |
| --- | --- |
| [`run`](#run) | Start the proxy, WAF and dashboard |
| [`validate`](#validate) | Check the configuration file |
| [`reload`](#reload) | Apply configuration changes to a running HostWall |
| [`status`](#status) | Show whether HostWall is running, its sites and recent traffic |
| [`health`](#health) | Exit 0 if HostWall is running (for Docker and scripts); see also `GET /healthz` |
| [`site`](#site) | Add, list, remove or change protected sites |
| [`logs`](#logs) | Show security events (blocked and monitored requests) |
| [`backup`](#backup) | Write config, data and certificates to one file |
| [`restore`](#restore) | Restore from a backup file |
| [`admin reset`](#admin-reset) | Give `admin` a new random password and turn 2FA off, for example after losing your phone |
| [`hash-password`](#hash-password) | Hash a password for a site's password gate |
| [`service`](#service) | Install and control the Windows service |
| [`upgrade`](#upgrade) | Upgrade to the latest signed release |
| [`version`](#version) | Print version information |
| `help` | Show the command list |

Run `hostwall <command> --help` to see a command's flags.

## Common flags

Every command except `version` and `help` accepts:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config <file>` | `/etc/hostwall/hostwall.yaml` on Linux (see [file locations](./install.md#file-locations)) | Config file. Also settable with `HOSTWALL_CONFIG`. |
| `--data <dir>` | `server.data_dir`, else `/var/lib/hostwall` on Linux | Data directory. Overrides `server.data_dir`. |

Flags can be written as `--flag value`, `--flag=value` or `-flag value`.

## Running commands as root

On Linux, the data directory belongs to the `hostwall` user and isn't readable by others. Run CLI commands with `sudo`:

```sh
sudo hostwall status
```

When run as root, the CLI switches to the owner of the data directory (the `hostwall` user) before it opens the database, so files it creates stay usable by the service. Without `sudo`, commands that read the database fail with `no hostwall database in /var/lib/hostwall`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (also for `--help`) |
| `1` | The command failed. The error is printed as `hostwall <command>: <error>`. |
| `2` | Wrong usage, or an unknown command. Usage help is printed. |

---

## run

Start HostWall in the foreground: the HTTP and HTTPS listeners, the WAF, the dashboard and (if configured) the metrics endpoint. Stop it with `Ctrl+C` or `SIGTERM`; it finishes in-flight requests for up to 15 seconds.

| Flag | Meaning |
| --- | --- |
| `--debug` | Verbose logging |

```sh
sudo hostwall run
hostwall run --config examples/local/hostwall.yaml
```

On Linux with the install script, systemd runs this for you as `hostwall run --config /etc/hostwall/hostwall.yaml --data /var/lib/hostwall`. Use `sudo systemctl start|stop|restart hostwall` instead of running it by hand.

All ports are opened before anything starts, so problems such as a port already in use are reported straight away, for example:

```
hostwall run: http listener on :80: listen tcp :80: bind: address already in use
```

On first start, `run` creates the dashboard user `admin` with a random password, writes it to `<data_dir>/initial-admin.txt` (mode `0600`) and prints it. It prints it again on every start until you choose your own password:

```
[HostWall] Dashboard:          https://127.0.0.1:9443
[HostWall] Initial username:   admin
[HostWall] Initial password:   K7Q2-9XMP-HD4W-3VZT
[HostWall] You'll choose a new password when you first sign in.
```

## validate

Check the config file without touching the running server.

```sh
sudo hostwall validate
sudo hostwall validate --config ./new-hostwall.yaml
```

Output:

```
✔ /etc/hostwall/hostwall.yaml is valid (2 site(s) in the file)
```

If there is no file at the path, it says so and exits with `0`: HostWall runs fine with defaults. Errors name the key and the problem, for example:

```
hostwall validate: /etc/hostwall/hostwall.yaml: site "example.com": mode must be monitor, block or off, not "blok"
```

## reload

Ask a running HostWall to re-read its config file and dashboard sites.

```sh
sudo hostwall reload
```

```
Reload requested. A running hostwall applies it within 2 seconds (no downtime).
```

`reload` first validates the config file. If it's invalid, nothing is reloaded:

```
hostwall reload: config is invalid, nothing reloaded: ...
```

You often don't need `reload`: HostWall notices changes to the config file by itself within about 2 seconds, and changes made in the dashboard or with `hostwall site` apply immediately. Listener and `tls` changes need a restart; see [How changes apply](./configuration.md#how-changes-apply).

## status

Show whether HostWall is running, where its data is, and each site's traffic over the last 24 hours.

```sh
sudo hostwall status
```

```
● hostwall v1.0.0 is running (up 3m12s)
  data: /var/lib/hostwall
  config: /etc/hostwall/hostwall.yaml

SITE             MODE     UPSTREAM               SOURCE     REQUESTS 24H  BLOCKED  MONITORED
example.com      block    http://localhost:3000  file       18204         37       0
api.example.com  monitor  localhost:8080         dashboard  5120          0        12
```

"Running" means the server wrote a heartbeat to the database in the last 30 seconds. Until the initial admin password is changed, `status` also prints:

```
  dashboard: initial password not changed yet (see /var/lib/hostwall/initial-admin.txt)
```

## health

Exit `0` if HostWall is running (it wrote a heartbeat in the last 30 seconds), `1` if not. Meant for scripts and the Docker image's health check, which has no curl.

```sh
sudo hostwall health && echo up
```

For uptime monitors and load balancers, HostWall also answers `GET /healthz` on the dashboard address and, when it is on, the metrics address: `200 {"status":"ok","version":"v1.0.0"}` when it is up and its database answers, `503` otherwise. It needs no sign-in. Example: `curl -k https://127.0.0.1:9443/healthz`.

## site

Manage sites stored in the database (dashboard sites). Sites in the config file are listed, and `site mode` can change their mode; everything else about them is changed in the file.

```
hostwall site list
hostwall site add <domain> --upstream <address> [--alias a.com,b.com] [--app wordpress|magento|...] [--mode monitor|block|off] [--paranoia 1-4] [--tls auto|off]
hostwall site mode <domain> monitor|block|off
hostwall site remove <domain>
```

Changes are applied to a running HostWall within about 2 seconds. Flags may come before or after the domain.

### site list

```sh
sudo hostwall site list
```

```
SITE         ALIASES          UPSTREAM               MODE     PARANOIA  TLS   SOURCE
example.com  www.example.com  http://localhost:3000  block    1         auto  file
```

A config-file site with settings changed in the dashboard or with `site mode` shows `file (changed: mode,...)`.

### site add

| Flag | Default | Meaning |
| --- | --- | --- |
| `--upstream` | required | Your app's address. Comma-separate several for round-robin. |
| `--alias` | none | Extra hostnames, comma-separated |
| `--app` | none | App rules: `wordpress`, `magento`, `drupal`, `joomla`, `prestashop`, `opencart`, `laravel` or `nextcloud`. See [Protecting your app](./apps.md). |
| `--mode` | `defaults.mode` (`monitor`) | `monitor`, `block` or `off` |
| `--paranoia` | `defaults.paranoia` (`1`) | `1` to `4` |
| `--tls` | `auto` | `auto` or `off` |

`fail` and `headers` come from `defaults`; change them in the dashboard.

```sh
sudo hostwall site add example.com --upstream localhost:3000 --alias www.example.com
```

```
✔ Added example.com → localhost:3000
```

### site mode

```sh
sudo hostwall site mode example.com block
```

```
✔ example.com is now in block mode
```

For a site in the config file, the mode is stored as an override on top of the file (the file isn't rewritten):

```
✔ example.com is now in monitor mode (overrides /etc/hostwall/hostwall.yaml; reset it in the dashboard)
```

The override stays until you reset the site in the dashboard, or set the mode back to the file's value. See [File sites and dashboard sites](./configuration.md#file-sites-and-dashboard-sites).

### site remove

```sh
sudo hostwall site remove example.com
```

```
✔ Removed example.com
```

## logs

Print recent security events: requests that were blocked, or would have been blocked in monitor mode. Oldest first.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-n` | `20` | How many recent events to show |
| `--site <domain>` | all | Only this site |
| `--action <action>` | all | `blocked` or `monitored` |
| `-f`, `--follow` | off | Keep printing new events (checks every second) until `Ctrl+C` |
| `--attacks` | on | Accepted for compatibility; security events are the only kind of log for now |

```sh
sudo hostwall logs
sudo hostwall logs -n 100 --site example.com --action blocked
sudo hostwall logs -f
```

```
2026-12-05 14:03:11  BLOCKED    SQL injection               203.0.113.7      example.com  GET /?id=1%27%20OR%20%271%27%3D%271  (score 5, id 1042)
```

Columns: local time, action, attack type, client IP, site, method and URL (cut at 100 characters), anomaly score and event ID. Open the event in the dashboard for the full explanation.

For HostWall's own log (startup, reloads, certificates, errors), use `journalctl -u hostwall`.

## backup

Write a consistent snapshot of the database, the certificates, the dashboard certificate and the config file into one `.tar.gz`. HostWall can keep running.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--out <file>` | `hostwall-backup-YYYYMMDD-HHMMSS.tar.gz` in the current directory | Output file |

```sh
sudo hostwall backup --out /tmp/hostwall-backup.tar.gz
```

```
✔ Backup written to /tmp/hostwall-backup.tar.gz
  It contains certificate private keys: keep it safe.
```

The file is created with mode `0600`. It contains certificate keys, the admin password hash and the 2FA secret: store it like a password.

> [!NOTE]
> When run with `sudo`, the CLI writes the file as the `hostwall` user, which can't write to most home directories. Write to a directory it can write to, such as `/tmp`, then move the file.

## restore

Restore a backup into the data directory, and its config file to the config path.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--force` | off | Overwrite existing data and config |

Put flags **before** the file name:

```sh
sudo systemctl stop hostwall
sudo hostwall restore --force /tmp/hostwall-backup.tar.gz
sudo systemctl start hostwall
```

```
✔ Restored data to /var/lib/hostwall
✔ Restored config to /etc/hostwall/hostwall.yaml
Start hostwall with `hostwall run`.
```

Without `--force`, `restore` refuses to overwrite an existing database. If a config file already exists, the backup's config is written to `<data_dir>/hostwall.restored.yaml` instead, so you can compare them. Restored files are handed to the owner of the data directory.

Moving to a new server: install HostWall there, stop the service, restore, start the service, then point DNS at the new server.

## admin reset

Give the dashboard user `admin` a new random password, turn its two-factor sign-in off, make it an admin again (or create it) and sign it out everywhere. Other users are not changed. Use it when you forget your password or lose your 2FA device. Sites, exceptions and events are kept.

| Flag | Meaning |
| --- | --- |
| `--yes` | Don't ask for confirmation |

```sh
sudo hostwall admin reset
```

```
This resets the admin password, turns 2FA off and signs everyone out. Type 'reset' to continue: reset
✔ Admin access reset (2FA is off; everyone was signed out).

  Username: admin
  Password: H3TQ-8WZK-M2PD-7XRA

You'll choose a new password when you sign in.
```

The new password is also written to `/var/lib/hostwall/initial-admin.txt`. Sign in with it, choose your own password, and turn 2FA back on in **Settings → Account**.

## hash-password

Read a password from standard input and print its bcrypt hash, for a site's `password.users[].hash` in the config file (see [Password gate](./configuration.md#password-gate)). The password is read from input, not the command line, so it stays out of your shell history. It must be 10 to 72 characters.

```sh
hostwall hash-password
```

```
Password (10 or more characters, then Enter): my staging password
$2a$12$Vq0m2y...
```

What you type is shown on screen; to keep it hidden, read it from a file: `hostwall hash-password < password.txt`.

## upgrade

Upgrade a binary install to the latest release. It needs `sudo` to replace `/usr/local/bin/hostwall`.

```sh
sudo hostwall upgrade
```

What it does:

1. Downloads the release archive for your platform, `checksums.txt` and `checksums.txt.sig` from GitHub releases.
2. Verifies the Ed25519 signature on `checksums.txt` with the release public key built into the binary, then the archive's SHA-256. If either check fails, nothing is changed.
3. Runs the new binary's `version` as a sanity check.
4. Replaces the binary, keeping the old one next to it as `hostwall.old`.
5. If the systemd service is running, restarts it and waits up to 45 seconds for the new version to report a fresh heartbeat. If it doesn't, HostWall **puts the old binary back** and restarts the service again. Otherwise it prints `Restart hostwall to start using the new version.` On Windows, a running HostWall service is stopped and started again (from an Administrator PowerShell).

| Flag | Meaning |
| --- | --- |
| `--check` | Only report whether a newer version is available |
| `--version <tag>` | Install this version instead of the latest, for example `v1.0.1` |
| `--yes` | Don't ask for confirmation |
| `--force` | Install even if the version isn't newer. Also needed to replace a development (`dev`) build. |

```sh
sudo hostwall upgrade --check
```

```
Installed: v1.0.0
Available: v1.0.1
A new version is available: run `sudo hostwall upgrade`. Notes: https://github.com/hostwall/hostwall/releases/tag/v1.0.1
```

In Docker, pull the new image instead (see [Install: Docker](./install.md#docker)).

## service

Windows only. Installs HostWall as a Windows service that starts with Windows and restarts if it stops unexpectedly. Run it in an **Administrator PowerShell**; `status` works in any PowerShell.

```powershell
.hostwall.exe service install
.hostwall.exe service status
```

| Subcommand | What it does |
| --- | --- |
| `install` | Checks that the config loads, registers the `HostWall` service to run `hostwall run` with the `--config` and `--data` you give, and starts it |
| `uninstall` | Stops and removes the service. The program, config and data stay. |
| `start` / `stop` | Starts or stops the service |
| `status` | Shows whether the service is running |

The service has no console, so it logs to `C:ProgramDatahostwallhostwall.log` (moved to `hostwall.log.old` at 20 MB). It runs as the LocalSystem account. To change its `--config` or `--data`, run `uninstall`, then `install` with the new flags.

On Linux the [install script](./install.md#install-script-linux-and-macos) sets up a systemd service instead.

## version

```sh
hostwall version
```

```
hostwall v1.0.0 (commit 1a2b3c4, built 2026-12-01T10:00:00Z, linux/amd64, go1.27.4)
```

`-v` and `--version` work too. Include this line in bug reports.
