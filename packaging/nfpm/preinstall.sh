#!/bin/sh
# Create the hostwall system user before the files are unpacked.
set -e
if ! id hostwall >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/hostwall --shell /usr/sbin/nologin hostwall
  else
    adduser --system --no-create-home --home /var/lib/hostwall --shell /usr/sbin/nologin --group hostwall
  fi
fi
