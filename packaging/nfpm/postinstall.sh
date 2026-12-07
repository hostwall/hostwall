#!/bin/sh
# Set up the data directory and start (or restart) the service.
set -e
mkdir -p /var/lib/hostwall
chown hostwall:hostwall /var/lib/hostwall
chmod 0700 /var/lib/hostwall
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if systemctl is-active --quiet hostwall; then
    systemctl restart hostwall
  else
    systemctl enable --now hostwall
    i=0
    while [ $i -lt 20 ] && [ ! -f /var/lib/hostwall/initial-admin.txt ] && [ ! -f /var/lib/hostwall/hostwall.db ]; do
      i=$((i + 1)); sleep 1
    done
  fi
fi
echo
echo "HostWall is installed."
if [ -f /var/lib/hostwall/initial-admin.txt ]; then
  echo "  Initial admin login: sudo cat /var/lib/hostwall/initial-admin.txt"
fi
echo "  Dashboard: ssh -L 9443:127.0.0.1:9443 you@this-server, then https://localhost:9443"
echo "  Docs: https://www.hostwall.io/docs/v1/quickstart/"
