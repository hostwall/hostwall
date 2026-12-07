# Packaging

What each release publishes, and what is still switched off.

## Published with every release

| Package | How it's built | Install |
| --- | --- | --- |
| `.deb` (Debian, Ubuntu) | goreleaser `nfpms`, files in `packaging/nfpm/` | `sudo apt install ./hostwall_<version>_linux_<arch>.deb` |
| `.rpm` (Fedora, RHEL, Rocky, Alma) | same | `sudo dnf install ./hostwall_<version>_linux_<arch>.rpm` |

The packages put the binary in `/usr/bin/hostwall`, the systemd unit in `/usr/lib/systemd/system/hostwall.service`, a default config in `/etc/hostwall/hostwall.yaml` (kept on upgrade if you changed it), and create the `hostwall` user and `/var/lib/hostwall`. Removing the package keeps config and data; `apt purge` deletes them. `hostwall upgrade` refuses to replace a packaged binary.

They are listed in `checksums.txt`, so the release signature covers them.

## Generated but not published yet

goreleaser writes these into `dist/` on every release (`skip_upload: true` in `.goreleaser.yaml`). To publish one:

1. **Homebrew** (`brew install hostwall/tap/hostwall`): create the public repository `hostwall/homebrew-tap` (empty, with a README).
2. **Scoop** (`scoop bucket add hostwall https://github.com/hostwall/scoop-bucket`): create the public repository `hostwall/scoop-bucket`.
3. **winget** (`winget install HostWall.HostWall`): fork `microsoft/winget-pkgs` into the `hostwall` organization as `hostwall/winget-pkgs`. Each release opens a pull request to Microsoft's repository; the first one is reviewed by hand and can take a few days.
4. Create a fine-grained token with **Contents: read and write** and **Pull requests: read and write** on those repositories, and add it to this repository's Actions secrets as `HOSTWALL_TAP_TOKEN`.
5. Add `HOSTWALL_TAP_TOKEN: ${{ secrets.HOSTWALL_TAP_TOKEN }}` to the goreleaser step's `env` in `.github/workflows/release.yml`.
6. Set `skip_upload: false` for each one you set up.

## An apt or dnf repository

Installing with plain `apt install hostwall` (and getting updates with `apt upgrade`) needs a hosted, GPG-signed package repository. Options: Cloudsmith or packagecloud (free for open source), or a repository on GitHub Pages signed with a key kept in Actions secrets. Not set up yet.
