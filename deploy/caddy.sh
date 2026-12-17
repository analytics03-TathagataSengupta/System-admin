#!/bin/bash
# Makes the dashboard the front page of system-admin.alcoverealty.in. Run after install.sh, on the same server:
#   sudo bash deploy/caddy.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
cd "$(dirname "$0")"
live=/etc/caddy/Caddyfile
base=024963f24c0137b85420e85a00de8cd7cdbc5922dd8e4b7c35c07fecda1b1d5a   # the live file deploy/Caddyfile was made from

if cmp -s Caddyfile "$live"; then echo "Already in place."; exit 0; fi
[ "$(sha256sum < "$live" | cut -d' ' -f1)" = "$base" ] || {
  echo "$live has changed since deploy/Caddyfile was made. Nothing was touched."
  echo "Compare them with: diff $live deploy/Caddyfile"; exit 1; }
curl -fsS -m 5 -o /dev/null http://127.0.0.1:8088/infra/healthz || { echo "The dashboard is not running. Run install.sh first."; exit 1; }

backup="$live.pre-infradash-$(date +%Y%m%d-%H%M%S)"
cp -p "$live" "$backup"
# Validate as the caddy user, so that a log file it creates is not left owned by root.
install -m 644 Caddyfile "$live.new"
if ! runuser -u caddy -- env HOME=/var/lib/caddy caddy validate --config "$live.new" --adapter caddyfile; then
  rm -f "$live.new"; echo "The new file is not valid. Nothing was changed."; exit 1
fi
mv "$live.new" "$live"
if ! systemctl reload caddy; then
  cp -p "$backup" "$live"; systemctl reload caddy || true
  echo "Caddy did not accept the new file. The old one is back."; exit 1
fi
echo "Done. Open https://system-admin.alcoverealty.in (old file: $backup)"
