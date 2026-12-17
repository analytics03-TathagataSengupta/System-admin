"""Fixed, read-only questions to ask a server. Nothing typed by a user reaches the shell.

Process lists show program names only: full command lines often contain passwords.
"""
from . import remote

# Root sees everything, but these still answer in part without it.
PRE = "export LC_ALL=C; sudo -n true 2>/dev/null && root=1; s() { ${root:+sudo -n} \"$@\" 2>/dev/null; }; h() { printf '\\n== %s ==\\n' \"$1\"; }\n"

# For slow searches: says so when the list is not complete.
SLOW = ("part() { [ $1 = 124 ] && echo '(Stopped after 45 seconds, so this list is incomplete.)';"
        " [ \"$root\" ] || echo '(Without root, folders this login cannot read are missing.)'; }; set -o pipefail; ")

# id: (button, worth re-running every few seconds, script)
CHECKS = {
    "cpu": ("Top processes by CPU", True,
            "uptime; top -b -d 1 -n 2 -w 160 -o %CPU | awk '/^top -/{n++} n==2' | sed -n '2,32p'"),
    "memory": ("Top processes by memory", True,
               "free -h; h 'By program'; ps -eo rss=,comm= | awk '{r=$1; $1=\"\"; m[$0]+=r; c[$0]++}"
               " END{for(k in m) printf \"%9.0f MB %5d x %s\\n\", m[k]/1024, c[k], k}' | sort -rn | head -20;"
               " h 'By process'; ps -eo pid,user:16,rss:10,%mem,etime,comm --sort=-rss | head -26"),
    "containers": ("Container CPU and memory", True,
                   "timeout 25 docker stats --no-stream --format"
                   " 'table {{.Name}}\\t{{.CPUPerc}}\\t{{.MemUsage}}\\t{{.MemPerc}}\\t{{.NetIO}}\\t{{.BlockIO}}' 2>&1"
                   " | { read -r first; echo \"$first\"; sort -k2 -rn; }"),
    "folders": ("Biggest folders", False,
                SLOW + "df -h -x tmpfs -x overlay -x squashfs -x efivarfs; h 'Folders on / over 500 MB';"
                " s timeout -k 2 45 nice ionice -c3 du -x -m -d 4 -t 500M / | sort -rn | sed -n 1,50p; part $?"),
    "files": ("Biggest files", False,
              SLOW + "h 'Files on / over 200 MB'; s timeout -k 2 45 nice ionice -c3 stdbuf -oL find / -xdev -type f -size +200M"
              " -printf '%s %TY-%Tm-%Td %p\\n' | sort -rn | sed -n 1,50p | awk '{z=$1; $1=\"\"; printf \"%8.0f MB %s\\n\", z/1e6, $0}'; part $?;"
              " h 'Deleted but still taking space'; s timeout -k 2 8 lsof -nP +L1 | awk 'NR==1||$7>1e7' | head -20"),
    "docker": ("Docker disk use", False, "timeout -k 2 60 docker system df 2>&1 || echo '(No answer within a minute.)'"),
    "ports": ("Listening ports", False, "s ss -tulnp | sed 's/users:((//; s/))$//'"),
    "connections": ("Connections", True,
                    "ss -s; h 'Established, by remote address'; ss -Htn state established | awk '{print $4}'"
                    " | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -25;"
                    " h 'Established, by local port'; ss -Htn state established | awk '{print $3}'"
                    " | sed 's/.*://' | sort -n | uniq -c | sort -rn | head -25"),
    "errors": ("Errors in the last day", False,
               "h 'Most repeated'; s journalctl -q -p err --since -24h --no-pager -o cat -n 20000 | cut -c1-160"
               " | sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -20;"
               " h 'Latest'; s journalctl -q -p err --since -24h --no-pager -o short-iso -n 200 | cut -c1-400"),
    "logins": ("Logins", False,
               "h 'Signed in now'; who; h 'Recent'; last -w -n 40; h 'Recent failures'; s lastb -w -n 40"),
    "restarts": ("Restarts and failed units", False,
                 "h 'Starts of this server'; last -x -w -n 15 reboot shutdown; h 'Failed units';"
                 " systemctl list-units --failed --no-legend --plain --no-pager; h 'Next timers';"
                 " systemctl list-timers --no-pager | head -30"),
    "network": ("Network and VPN", False,
                "ip -br address | grep -vE '^(veth|br-)'; h 'Routes'; ip route | grep -vE 'dev (veth|br-|docker)';"
                " h 'DNS'; grep -v '^#' /etc/resolv.conf; h 'WireGuard'; s wg show | grep -vi 'key:'"),
}


def menu():
    return [{"id": k, "title": t, "live": live} for k, (t, live, _) in CHECKS.items()]


def run(alias, check):
    """Returns the text. Raises remote.RemoteError when the server cannot be asked."""
    _, out, err = remote.run(alias, PRE + CHECKS[check][2] + "\n", 90)
    return (out or err).lstrip("\n")[-300000:]
