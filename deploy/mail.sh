#!/bin/bash
# Mails critical alerts through this server's alcove-notify, to the people listed in /etc/alcove/notify.json.
#   sudo bash deploy/mail.sh on | off | test
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
dir=/etc/systemd/system/infradash.service.d conf=/etc/alcove/notify.json
to() { python3 -c 'import json,sys; print(", ".join(json.load(open(sys.argv[1]))["to"]))' "$conf"; }
muted() { [ ! -e /etc/alcove/notify-muted ] || echo "Note: mail from this server is muted. To unmute: rm /etc/alcove/notify-muted"; }
case "${1:-}" in
  on)
    [ -x /usr/local/bin/alcove-notify ] && [ -f "$conf" ] || { echo "alcove-notify is not set up on this server."; exit 1; }
    install -d -m 755 "$dir"
    # systemd hands the service its own copy, so the mail account's file stays closed to the infradash user.
    cat > "$dir/mail.conf" <<UNIT
[Service]
LoadCredential=notify.json:$conf
Environment=ALERT_MAILER=/usr/local/bin/alcove-notify
Environment=ALCOVE_NOTIFY_CONF=%d/notify.json
UNIT
    systemctl daemon-reload; systemctl restart infradash
    echo "On. Critical alerts go to: $(to)"; muted ;;
  off)
    rm -f "$dir/mail.conf"; systemctl daemon-reload; systemctl restart infradash; echo "Off." ;;
  test)
    echo "Test from the Infra dashboard." | /usr/local/bin/alcove-notify --strict --subject "Infra dashboard: test" --level info
    echo "Sent to: $(to)"; muted ;;
  *) sed -n 2,3p "$0"; exit 1 ;;
esac
