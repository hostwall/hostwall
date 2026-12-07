#!/bin/sh
# Stop the service when the package is removed (not on upgrade).
set -e
case "$1" in
  remove|purge|0)
    if [ -d /run/systemd/system ]; then
      systemctl disable --now hostwall >/dev/null 2>&1 || true
    fi
    ;;
esac
