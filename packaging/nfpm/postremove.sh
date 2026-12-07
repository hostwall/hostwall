#!/bin/sh
# Config and data are kept on remove; "apt purge" deletes them and the user.
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
  rm -rf /var/lib/hostwall /etc/hostwall
  if id hostwall >/dev/null 2>&1; then
    userdel hostwall >/dev/null 2>&1 || true
  fi
fi
