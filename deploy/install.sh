#!/bin/bash
# Installs or updates the dashboard on the server that runs Caddy. Run from the copied project folder:
#   sudo bash deploy/install.sh
# It listens on 127.0.0.1:8088 and Caddy serves it at /infra/ (see deploy/Caddyfile).
# This script does not touch Caddy.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
free=$(df --output=avail -BM /opt | tail -1 | tr -dc 0-9)
[ "$free" -ge 2000 ] || { echo "Only $free MB free on this disk. Make room first: filling it stops the databases."; exit 1; }
cd "$(dirname "$0")/.."
app=/opt/infradash home=/var/lib/infradash

apt-get install -y -q python3-venv openssh-client iputils-ping
id infradash >/dev/null 2>&1 || useradd --system --home-dir "$home" --create-home --shell /usr/sbin/nologin infradash
# Reading containers and logs on this server. Note that the docker group is as powerful as root.
for g in docker systemd-journal adm; do getent group "$g" >/dev/null && usermod -aG "$g" infradash; done

install -d -m 755 "$app"
rm -rf "$app/infradash"
cp -r infradash manage.py config.yaml requirements.txt "$app/"
chown -R root:root "$app"; chmod -R go-w "$app"; chmod 755 "$app/infradash/askpass.sh"
if [ -f .env ]; then install -m 640 -o root -g infradash .env "$app/.env"; fi
[ -f "$app/.env" ] || { echo "No .env found. Copy .env.example to .env, fill it in and run this again."; exit 1; }
[ -x "$app/venv/bin/python" ] || python3 -m venv "$app/venv"
"$app/venv/bin/pip" install -q -r "$app/requirements.txt"

install -d -m 700 -o infradash -g infradash "$home" "$home/.ssh" "$home/data"
install -m 600 -o infradash -g infradash deploy/known_hosts "$home/.ssh/known_hosts"
key="$home/.ssh/id_ed25519"
[ -f "$key" ] || sudo -u infradash ssh-keygen -q -t ed25519 -N '' -C "infradash@$(hostname)" -f "$key"
grep -q '^SSH_KEY_FILE=' "$app/.env" || printf '\nSSH_KEY_FILE=%s\n' "$key" >> "$app/.env"

# Never start with a key that the other servers refuse: repeated refused logins can get this
# server banned by fail2ban, and 10.10.0.2 and 10.10.0.7 are what it has to reach.
if [ ! -f "$home/key-added" ]; then
  if [ "${1:-}" != key-added ]; then
    cat <<MSG

Installed, not started. Add this key to ~/.ssh/authorized_keys for tathagata on 10.10.0.2 and 10.10.0.7:
from="10.10.0.1" $(cat "$key.pub")

Then run: sudo bash deploy/install.sh key-added
MSG
    exit 0
  fi
  touch "$home/key-added"
fi

install -m 644 deploy/infradash.service /etc/systemd/system/infradash.service
systemctl daemon-reload
systemctl enable -q infradash
systemctl restart infradash

cat <<MSG

Running. Two steps are left:

1. Create your login:
   cd $app && sudo -u infradash INFRADASH_DATA=$home/data venv/bin/python manage.py user YOURNAME

2. Make it the front page of system-admin.alcoverealty.in:
   sudo bash deploy/caddy.sh
MSG
