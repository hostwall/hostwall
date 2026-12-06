#!/bin/sh
# HostWall installer: https://www.hostwall.io/install
#
#   curl -fsSL https://www.hostwall.io/install | sh
#
# Installs the latest release to /usr/local/bin, creates a "hostwall" system
# user, and on systemd hosts starts the service. Re-running it upgrades.
#
#   curl -fsSL https://www.hostwall.io/install | sh -s -- uninstall [--purge]
#
# removes it again (--purge also deletes the config and data).
# Environment:
#   HOSTWALL_VERSION=v1.0.0   install a specific version
#   HOSTWALL_NO_SERVICE=1     only install the binary
#   HOSTWALL_BASE_URL=...     download release files from this URL instead of GitHub (mirrors, CI tests)
set -eu

REPO="hostwall/hostwall"
BIN_DIR="/usr/local/bin"
CONF_DIR="/etc/hostwall"
DATA_DIR="/var/lib/hostwall"
UNIT="/etc/systemd/system/hostwall.service"

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
fail() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required"; }

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || fail "run as root or install sudo"
  SUDO="sudo"
fi

# ---------- uninstall ----------
# curl -fsSL https://www.hostwall.io/install | sh -s -- uninstall [--purge]
# Stops and removes the service and the binary. Your config and data (sites,
# certificates, accounts, events) stay unless --purge is given.
uninstall() {
  purge="$1"
  if command -v systemctl >/dev/null 2>&1 && [ -f "$UNIT" ]; then
    say "Stopping and removing the hostwall service"
    $SUDO systemctl disable --now hostwall >/dev/null 2>&1 || true
    $SUDO rm -f "$UNIT"
    $SUDO systemctl daemon-reload
  fi
  if [ -f "$BIN_DIR/hostwall" ]; then
    say "Removing $BIN_DIR/hostwall"
    $SUDO rm -f "$BIN_DIR/hostwall" "$BIN_DIR/hostwall.old"
  fi
  if [ "$purge" = "1" ]; then
    say "Deleting $CONF_DIR and $DATA_DIR (config, data, certificates)"
    $SUDO rm -rf "$CONF_DIR" "$DATA_DIR"
    if id hostwall >/dev/null 2>&1; then
      say "Removing the hostwall system user"
      if command -v userdel >/dev/null 2>&1; then
        $SUDO userdel hostwall || true
      else
        $SUDO deluser hostwall || true
      fi
    fi
    echo
    echo "[HostWall] Removed completely."
  else
    echo
    echo "[HostWall] Removed. Your config and data were kept:"
    echo "           $CONF_DIR and $DATA_DIR"
    echo "           Re-running the installer picks them up again. To delete them too:"
    echo "           curl -fsSL https://www.hostwall.io/install | sh -s -- uninstall --purge"
  fi
  exit 0
}

case "${1:-}" in
  uninstall)
    case "${2:-}" in
      --purge) uninstall 1 ;;
      "") uninstall 0 ;;
      *) fail "unknown option: $2 (use: uninstall [--purge])" ;;
    esac ;;
  "") ;;
  *) fail "unknown command: $1 (use: uninstall [--purge])" ;;
esac

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin) ;;
  *) fail "unsupported OS: $os (on Windows, download the .zip from https://github.com/$REPO/releases)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail "unsupported CPU: $(uname -m)" ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
  fetch_stdout() { curl -fsSL "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -qO "$2" "$1"; }
  fetch_stdout() { wget -qO- "$1"; }
else
  fail "curl or wget is required"
fi
need tar

version="${HOSTWALL_VERSION:-}"
if [ -z "$version" ] && [ -n "${HOSTWALL_BASE_URL:-}" ]; then
  fail "HOSTWALL_BASE_URL needs HOSTWALL_VERSION"
fi
if [ -z "$version" ]; then
  version=$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$version" ] || fail "could not find the latest release"
fi
plain="${version#v}"
archive="hostwall_${plain}_${os}_${arch}.tar.gz"
base="${HOSTWALL_BASE_URL:-https://github.com/$REPO/releases/download/$version}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading hostwall $version ($os/$arch)"
fetch "$base/$archive" "$tmp/$archive"
fetch "$base/checksums.txt" "$tmp/checksums.txt"

expected=$(grep " $archive\$" "$tmp/checksums.txt" | cut -d' ' -f1)
[ -n "$expected" ] || fail "no checksum for $archive"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$archive" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$tmp/$archive" | cut -d' ' -f1)
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch for $archive"

tar -xzf "$tmp/$archive" -C "$tmp" hostwall
$SUDO install -m 0755 "$tmp/hostwall" "$BIN_DIR/hostwall"
say "Installed $("$BIN_DIR/hostwall" version)"

if [ "${HOSTWALL_NO_SERVICE:-}" = "1" ] || [ "$os" != "linux" ] || ! command -v systemctl >/dev/null 2>&1; then
  echo
  echo "Start it with:  sudo hostwall run"
  exit 0
fi

if ! id hostwall >/dev/null 2>&1; then
  say "Creating the hostwall system user"
  if command -v useradd >/dev/null 2>&1; then
    $SUDO useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin hostwall
  else
    $SUDO adduser -S -H -h "$DATA_DIR" -s /sbin/nologin hostwall
  fi
fi
$SUDO mkdir -p "$CONF_DIR" "$DATA_DIR"
$SUDO chown hostwall:hostwall "$DATA_DIR"
$SUDO chmod 0700 "$DATA_DIR"
if [ ! -f "$CONF_DIR/hostwall.yaml" ]; then
  $SUDO sh -c "cat > '$CONF_DIR/hostwall.yaml'" <<'EOF'
# HostWall configuration. Sites can also be added in the dashboard.
# Reference: https://www.hostwall.io/docs/v1/configuration/
server:
  dashboard: "127.0.0.1:9443"
sites: []
EOF
fi

if tar -tzf "$tmp/$archive" packaging/systemd/hostwall.service >/dev/null 2>&1; then
  tar -xzf "$tmp/$archive" -C "$tmp" packaging/systemd/hostwall.service
  mv "$tmp/packaging/systemd/hostwall.service" "$tmp/hostwall.service"
else
  fetch "https://raw.githubusercontent.com/$REPO/$version/packaging/systemd/hostwall.service" "$tmp/hostwall.service"
fi
$SUDO install -m 0644 "$tmp/hostwall.service" "$UNIT"
$SUDO systemctl daemon-reload
if $SUDO systemctl is-active --quiet hostwall; then
  say "Restarting hostwall"
  $SUDO systemctl restart hostwall
else
  say "Starting hostwall"
  $SUDO systemctl enable --now hostwall
fi

# Wait for the service to create the admin account (first install only).
password=""
i=0
while [ $i -lt 30 ]; do
  if $SUDO test -f "$DATA_DIR/initial-admin.txt"; then
    password=$($SUDO sed -n 's/^password: //p' "$DATA_DIR/initial-admin.txt" 2>/dev/null || true)
    [ -n "$password" ] && break
  fi
  if $SUDO test -f "$DATA_DIR/hostwall.db" && [ $i -ge 5 ]; then
    break # existing install: the password was already changed
  fi
  i=$((i + 1))
  sleep 1
done
if ! $SUDO systemctl is-active --quiet hostwall; then
  fail "hostwall didn't start; see: journalctl -u hostwall -n 50"
fi

echo
echo "[HostWall] Done. HostWall is running."
echo
echo "[HostWall] Dashboard (localhost only):  https://127.0.0.1:9443"
echo "           From your computer:  ssh -L 9443:127.0.0.1:9443 you@this-server"
echo "           then open https://localhost:9443"
if [ -n "$password" ]; then
  echo "[HostWall] Initial username:  admin"
  echo "[HostWall] Initial password:  $password"
  echo "           You'll choose a new password when you first sign in."
fi
echo
echo "Logs:    journalctl -u hostwall -f"
echo "Status:  sudo hostwall status"
echo "Docs:    https://www.hostwall.io/docs/"
