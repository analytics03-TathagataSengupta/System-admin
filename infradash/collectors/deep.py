"""What only shows from inside a server: containers, services, crashes and break-in signs.

One SSH login every two minutes runs one read-only script.
"""
import ipaddress
import re
import shlex
import time
from collections import Counter

from .. import remote
from . import event, problem, worst

# Health is missing on containers without a health check, so it must go through index.
INSPECT = ('{{printf "%.12s" .Id}}|{{.Name}}|{{.State.Status}}|{{.State.OOMKilled}}|{{.RestartCount}}|'
           '{{.State.ExitCode}}|{{$h := index .State "Health"}}{{if $h}}{{index $h "Status"}}{{end}}|'
           '{{.HostConfig.RestartPolicy.Name}}|{{.State.FinishedAt}}|{{.Config.Image}}')
KERNEL = [
    ("oom", "critical", re.compile(r"Killed process \d+ \(([^)]+)\)"), "ran out of memory and killed {0}"),
    ("readonly", "critical", re.compile(r"Remounting filesystem read-only"), "switched a disk to read-only after errors"),
    ("ioerror", "critical", re.compile(r"I/O error, dev (\w+)"), "has read or write errors on disk {0}"),
    ("fserror", "critical", re.compile(r"EXT4-fs error \(device ([^)]+)\)"), "has file system errors on {0}"),
    ("segfault", "warning", re.compile(r"(\S+)\[\d+\]: segfault"), "had {0} crash (segmentation fault)"),
]
SSH_FAIL = re.compile(r"(?:Failed \w+ for(?: invalid user)? \S+|Invalid user \S*|authenticating user \S+) (?:from )?([0-9a-fA-F.:]+) port")
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+) port")
COLOUR = re.compile(r"[-_](blue|green)$")


def script(host, since):
    q = shlex.quote
    # The kernel log is small. Reading a day of everything else can take minutes, so an hour at most.
    kernel = f"@{int(since)}" if since else "-24h"
    since = f"@{int(max(since or 0, time.time() - (3600 if since else 1800)))}"
    lines = [
        "echo '@@now'; date +%s",
        "echo '@@groups'; id -nG; id -u",
        "echo '@@units'; systemctl show '*.service' -p Id -p ActiveState -p SubState -p NRestarts -p Result -p UnitFileState",
        "echo '@@docker'; if command -v docker >/dev/null; then if ids=$(docker ps -aq 2>&1); then echo ok; "
        f"[ -z \"$ids\" ] || docker inspect --format {q(INSPECT)} $ids 2>/dev/null; else echo denied; fi; else echo none; fi",
        f"echo '@@kernel'; journalctl -q -k --since {q(kernel)} --no-pager -o cat 2>/dev/null | "
        "grep -E 'Killed process|read-only|I/O error, dev|EXT4-fs error|segfault' | tail -n 200",
        f"echo '@@diskfull'; journalctl -q --since {q(since)} --no-pager -o short 2>/dev/null | "
        "grep -F 'No space left on device' | awk '{sub(/\\[.*/,\"\",$5); print $5}' | sort | uniq -c | sort -rn | head -n 5",
        f"echo '@@killed'; journalctl -q _PID=1 --since {q(since)} --no-pager -o cat 2>/dev/null | "
        "grep -E \"Failed with result '(oom-kill|signal|core-dump|watchdog)'\" | sort | uniq -c",
        f"echo '@@ssh'; journalctl -q -t sshd -t sshd-session --since {q(since)} --no-pager -o cat 2>/dev/null | "
        "grep -E 'Failed |Invalid user|authenticating user|Accepted ' | tail -n 5000",
        "echo '@@accounts'; getent passwd | awk -F: '$3==0 || ($3>=1000 && $7 !~ /(nologin|false)$/) {print $1\":\"$3}' | sort",
        "echo '@@keys'; cat ~/.ssh/authorized_keys 2>/dev/null | grep -v '^ *#' | awk 'NF{print $NF}' | sort",
    ]
    # A detached volume stays mounted and still reports its size, so only reading it shows it is gone.
    lines.append("echo '@@mounts'; awk '$1 ~ /^\\/dev\\// && $1 !~ /loop/ {print $1, $2, $4}' /proc/mounts | while read -r dev dir opts; do "
                 "if [[ \",$opts,\" == *,shutdown,* ]] || LC_ALL=C timeout 5 stat -f \"$dir\" 2>&1 >/dev/null | grep -q 'Input/output' || "
                 "LC_ALL=C timeout 5 ls \"$dir\" 2>&1 >/dev/null | grep -q 'Input/output'; then echo \"$dir\"; fi; done")
    if host.get("vms"):
        lines.append("echo '@@vms'; VBoxManage list runningvms 2>&1")
    return "\n".join(lines) + "\n"


def sections(text):
    out = {}
    for chunk in re.split(r"^@@", text, flags=re.M)[1:]:
        head, _, body = chunk.partition("\n")
        out[head.strip()] = body.strip("\n")
    return out


def containers(text, before, ignore):
    """Returns (apps, problems, restart counts). Blue/green pairs are one app: one side is off on purpose."""
    groups, counts, problems = {}, {}, []
    for line in text.splitlines():
        p = line.split("|")
        if len(p) != 10:
            continue
        cid, name = p[0], p[1].lstrip("/")
        c = {"id": cid, "name": name or f"unnamed ({p[9]})", "state": p[2], "oom": p[3] == "true", "restarts": int(p[4]),
             "exit": int(p[5]), "health": p[6], "policy": p[7], "finished": p[8], "image": p[9]}
        counts[cid] = [c["restarts"], c["finished"]]
        groups.setdefault(COLOUR.sub("", c["name"]), []).append(c)
    apps = []
    for name, members in sorted(groups.items()):
        live = [c for c in members if c["state"] in ("running", "restarting")]
        # Nothing running: judge whichever stopped last.
        main = live or [max(members, key=lambda c: c["finished"])]
        was = {c["id"]: before.get(c["id"]) for c in main}
        restarts = sum(c["restarts"] - was[c["id"]][0] for c in main if was[c["id"]] and c["restarts"] > was[c["id"]][0])
        looping = restarts >= 3 or any(c["state"] == "restarting" for c in main)
        a = {"name": name, "id": main[0]["id"], "image": main[0]["image"], "restarts": sum(c["restarts"] for c in main), "state": "running"}
        found = []
        if looping:
            a["state"] = "crash loop"
            found.append(problem(f"container:{name}", "critical",
                                 f"container {name} keeps crashing ({a['restarts']:,} restarts so far)"))
        elif not live:
            c = main[0]
            # No restart policy means it was never meant to stay up.
            wanted = c["policy"] not in ("no", "")
            a["state"] = "down" if wanted else "stopped"
            if wanted:
                found.append(problem(f"container:{name}", "critical", f"container {name} is down (exit code {c['exit']})"))
        elif any(c["health"] == "unhealthy" for c in live):
            a["state"] = "unhealthy"
            found.append(problem(f"container:{name}", "warning", f"container {name} runs but fails its health check"))
        elif restarts:
            found.append(event(f"container-crash:{name}", "critical", f"container {name} crashed and restarted"))
        if any(c["oom"] and was[c["id"]] and was[c["id"]][1] != c["finished"] for c in main):
            found.append(event(f"container-oom:{name}", "critical", f"container {name} was killed for using too much memory"))
        a["ignored"] = name in ignore
        if not a["ignored"]:
            problems += found
        apps.append(a)
    order = {"crash loop": 0, "down": 1, "unhealthy": 2, "running": 3, "stopped": 4}
    return sorted(apps, key=lambda a: (order[a["state"]], a["name"])), problems, counts


def units(text, host, before):
    """Returns (rows, problems, restart counts)."""
    known, counts, rows, problems = {}, {}, [], []
    for block in text.split("\n\n"):
        u = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if u.get("Id"):
            known[u["Id"].removesuffix(".service")] = u
    control, watch = host.get("services") or [], host.get("watch") or []
    ignore = set(host.get("ignore_failed") or [])
    for name, u in known.items():
        counts[name] = int(u.get("NRestarts") or 0)
    for name in dict.fromkeys([*control, *watch, *sorted(known)]):
        listed, u = name in control or name in watch, known.get(name)
        if name in ignore and not listed:
            continue
        if not u:
            rows.append({"name": name, "state": "not found", "ok": False, "control": name in control, "restarts": 0})
            problems.append(problem(f"service:{name}", "critical", f"service {name} does not exist"))
            continue
        new = counts[name] - before[name] if name in before and counts[name] > before[name] else 0
        looping = u.get("SubState") == "auto-restart" or new >= 3
        state = u.get("ActiveState")
        found = None
        if looping:
            state = "crash loop"
            found = problem(f"service:{name}", "critical", f"service {name} keeps crashing ({counts[name]:,} restarts so far)")
        elif state == "failed" or (listed and state not in ("active", "activating", "reloading")):
            found = problem(f"service:{name}", "critical" if listed else "warning", f"service {name} is {state}")
        elif new:
            found = event(f"service-crash:{name}", "critical", f"service {name} crashed and restarted")
        if found:
            problems.append(found)
        if listed or found:
            rows.append({"name": name, "state": state, "ok": state in ("active", "activating", "reloading"),
                         "control": name in control, "restarts": counts[name]})
    return sorted(rows, key=lambda r: r["ok"]), problems, counts


def intrusion(text, trusted, limit):
    """Password guessing, and successful logins from addresses outside trusted_networks."""
    nets = [ipaddress.ip_network(n) for n in trusted]
    fails, problems, logins = Counter(), [], Counter()
    for line in text.splitlines():
        if m := SSH_FAIL.search(line):
            fails[m[1]] += 1
        elif m := SSH_OK.search(line):
            try:
                known = any(ipaddress.ip_address(m[3]) in n for n in nets)
            except ValueError:
                known = False
            if not known:
                logins[m[2], m[3]] += 1
    for ip, n in fails.most_common(5):
        if n >= limit:
            problems.append(event(f"ssh-attack:{ip}", "critical", f"{ip} failed to log in {n} times over SSH"))
    for (user, ip), _ in logins.items():
        problems.append(event(f"ssh-login:{user}@{ip}", "critical",
                              f"{user} logged in over SSH from {ip}, outside your trusted networks"))
    return sum(fails.values()), problems


class DeepCollector:
    def __init__(self, host, cfg, facts):
        self.host, self.facts = host, facts
        self.security = cfg["security"]
        self.key = f"deep:{host['id']}"

    def collect(self):
        old = self.facts.get(self.key) or {}
        _, out, err = remote.run(self.host["ssh"], script(self.host, old.get("now")), timeout=100)
        s = sections(out)
        if not s.get("now", "").isdigit() or "keys" not in s:
            raise RuntimeError(f"The check returned nothing usable: {err.strip()[-160:]}")
        snap, new = self.judge(s, old)
        self.facts.set(self.key, new)
        return snap

    def judge(self, s, old):
        h, notes, problems = self.host, [], []
        new = {"now": int(s["now"])}
        rows, found, new["units"] = units(s["units"], h, old.get("units", {}))
        problems += found

        state, _, body = s["docker"].partition("\n")
        apps = None
        if state == "ok":
            apps, found, new["containers"] = containers(body, old.get("containers", {}), h.get("ignore_containers") or [])
            problems += found
        elif state == "denied":
            notes.append("Containers are hidden: the SSH user may not use Docker on this server.")

        groups, uid = s["groups"].split("\n")
        if uid != "0" and not {"adm", "systemd-journal"} & set(groups.split()):
            notes.append("Crashes and break-in attempts are hidden: the SSH user may not read the system log.")
        for key, level, pattern, text in KERNEL:
            hits = Counter(m.groups() for line in s["kernel"].splitlines() if (m := pattern.search(line)))
            for groups_, n in hits.items():
                what = groups_[0] if groups_ else ""
                problems.append(event(f"{key}:{what}", level, text.format(what) + (f", {n} times" if n > 1 else "")))
        for path in s["mounts"].splitlines():
            problems.append(problem(f"mount:{path}", "critical", f"disk {path} cannot be read; it failed or was detached"))
        for line in s["diskfull"].splitlines():
            n, who = line.split(None, 1)
            problems.append(event(f"nospace:{who}", "critical", f"{who} could not write because a disk is full ({n} errors)"))
        for line in s["killed"].splitlines():
            m = re.match(r"\s*(\d+) (\S+?)(?:\.service)?: Failed with result '([\w-]+)'", line)
            if m:
                why = {"oom-kill": "killed because memory ran out", "signal": "killed", "core-dump": "crashed",
                       "watchdog": "stopped because it hung"}[m[3]]
                problems.append(event(f"unit-killed:{m[2]}", "critical" if m[3] != "signal" else "warning",
                                      f"service {m[2]} was {why}" if m[3] != "core-dump" else f"service {m[2]} crashed"))

        fails, found = intrusion(s["ssh"], self.security["trusted_networks"], self.security["ssh_failures"])
        problems += found
        for part, what in (("accounts", "login account"), ("keys", "SSH key")):
            new[part] = s[part].splitlines()
            if part in old:
                for x in sorted(set(new[part]) - set(old[part])):
                    problems.append(event(f"{part}-added:{x}", "critical", f"new {what} added: {x.split(':')[0]}"))
                for x in sorted(set(old[part]) - set(new[part])):
                    problems.append(event(f"{part}-removed:{x}", "warning", f"{what} removed: {x.split(':')[0]}"))

        vms = None
        if h.get("vms"):
            running = set(re.findall(r'^"(.+)" \{', s.get("vms", ""), re.M))
            vms = [{"name": v, "ok": v in running} for v in h["vms"]]
            problems += [problem(f"vm:{v['name']}", "critical", f"virtual machine {v['name']} is not running")
                         for v in vms if not v["ok"]]
        for p in problems:
            p["message"] = f"{h['name']}: {p['message']}"
        metrics = {"ssh_failures": fails}
        if apps is not None:
            metrics["containers"] = sum(a["state"] == "running" for a in apps)
        return {"status": worst(problems), "problems": problems, "services": rows, "apps": apps, "vms": vms, "notes": notes,
                "summary": problems[0]["message"] if problems else "Nothing wrong found", "metrics": metrics}, new
