# Packaging

What each release publishes, and what is still switched off.

## Published with every release

| Package | How it's built | Install |
| --- | --- | --- |
| `.deb` (Debian, Ubuntu) | goreleaser `nfpms`, files in `packaging/nfpm/` | `sudo apt install ./hostwall_<version>_linux_<arch>.deb` |
| `.rpm` (Fedora, RHEL, Rocky, Alma) | same | `sudo dnf install ./hostwall_<version>_linux_<arch>.rpm` |

The packages put the binary in `/usr/bin/hostwall`, the systemd unit in `/usr/lib/systemd/system/hostwall.service`, a default config in `/etc/hostwall/hostwall.yaml` (kept on upgrade if you changed it), and create the `hostwall` user and `/var/lib/hostwall`. Removing the package keeps config and data; `apt purge` deletes them. `hostwall upgrade` refuses to replace a packaged binary.

They are listed in `checksums.txt`, so the release signature covers them.

## Homebrew, Scoop and winget

goreleaser builds these on every release, and publishes them as soon as the `HOSTWALL_TAP_TOKEN` secret exists. Until then they're skipped and releases work as before. To turn them on, do all of these first, then add the secret:

1. **Homebrew** (`brew install --cask hostwall/tap/hostwall`): create the public repository `hostwall/homebrew-tap`, with a README so it isn't empty.
2. **Scoop** (`scoop bucket add hostwall https://github.com/hostwall/scoop-bucket`, then `scoop install hostwall`): create the public repository `hostwall/scoop-bucket`, with a README.
3. **winget** (`winget install HostWall.HostWall`): fork `microsoft/winget-pkgs` into the `hostwall` organization (it must be named `hostwall/winget-pkgs`). Each release then opens a pull request to Microsoft's repository. Microsoft reviews the first one by hand, which can take a few days; later versions are usually merged automatically.
4. Create a **fine-grained personal access token** (GitHub → Settings → Developer settings → Fine-grained tokens):
   - Resource owner: `hostwall`
   - Repository access: only `homebrew-tap`, `scoop-bucket` and `winget-pkgs`
   - Permissions: **Contents: Read and write**, **Pull requests: Read and write**
   - Expiration: up to a year; put a reminder in your calendar to renew it
5. Add it to `hostwall/hostwall` → Settings → Secrets and variables → Actions as **`HOSTWALL_TAP_TOKEN`**.

The next tag publishes all three. If one of the repositories is missing, the release fails at that step; the GitHub release itself is created before that, so re-run the job once the repository exists.

The Homebrew cask clears macOS's quarantine flag after installing, because the binary isn't notarized by Apple.

## An apt or dnf repository

Installing with plain `apt install hostwall` (and getting updates with `apt upgrade`) needs a hosted, GPG-signed package repository. Options: Cloudsmith or packagecloud (free for open source), or a repository on GitHub Pages signed with a key kept in Actions secrets. Not set up yet.
