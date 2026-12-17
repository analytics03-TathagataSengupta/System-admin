import shlex
import time
from concurrent.futures import ThreadPoolExecutor

from .. import remote
from . import problem, worst

SETUP = "List your backup jobs under backups.jobs in config.yaml."


def script(jobs):
    """A job is a systemd unit (its last result) or a path (its newest file)."""
    lines = ["echo \"@@up $(cut -d. -f1 /proc/uptime)\""]
    for n, j in jobs:
        lines.append(f"echo '@@{n}'")
        if j.get("unit"):
            lines.append(f"systemctl show --timestamp=unix -p LoadState -p ActiveState -p Result"
                         f" -p ExecMainStartTimestamp -p ExecMainExitTimestamp -- {shlex.quote(j['unit'])}")
        else:
            p = shlex.quote(j["path"])
            lines.append(f"if [ ! -e {p} ]; then echo missing; elif [ ! -r {p} ]; then echo unreadable; "
                         f"else find {p} -type f -printf '%T@ %s %p\\n' 2>/dev/null | sort -n | tail -n 1; fi")
    return "\n".join(lines) + "\n"


def judge_unit(j, body, now, uptime):
    v = dict(l.split("=", 1) for l in body.splitlines() if "=" in l)
    at = {k: float(v[f"ExecMain{k}Timestamp"].lstrip("@")) if v.get(f"ExecMain{k}Timestamp", "").startswith("@") else None
          for k in ("Start", "Exit")}
    row = {"at": at["Exit"], "took": at["Exit"] - at["Start"] if at["Exit"] and at["Start"] else None}
    if v.get("LoadState") != "loaded":
        return row, False, f"systemd does not know {j['unit']}"
    if v.get("ActiveState") == "activating":
        return row | {"at": at["Start"]}, True, "Running now"
    if v.get("Result") != "success":
        return row, False, f"last run failed ({v.get('Result')})"
    if not at["Exit"]:
        # systemd forgets past runs at boot; only call it late once it has had time to run.
        if uptime > j["max_age_hours"] * 3600:
            return row, False, f"has not run in {uptime / 3600:.0f} h"
        return row, None, "Not run since the server restarted"
    age = (now - at["Exit"]) / 3600
    if age > j["max_age_hours"]:
        return row, False, f"last finished {age:.0f} h ago, limit {j['max_age_hours']} h"
    return row, True, None


def judge_path(j, body, now):
    row = {"at": None, "size": None, "file": None}
    if body in ("missing", "unreadable", ""):
        return row, False, {"missing": "the path does not exist", "unreadable": "the SSH user cannot read the path",
                            "": "there are no files"}[body]
    at, size, path = body.split(" ", 2)
    row = {"at": float(at), "size": int(size), "file": path}
    age = (now - row["at"]) / 3600
    if age > j["max_age_hours"]:
        return row, False, f"newest file is {age:.0f} h old, limit {j['max_age_hours']} h"
    if row["size"] < j.get("min_size_mb", 0) * 1e6:
        return row, False, f"newest file is only {row['size'] / 1e6:.1f} MB"
    return row, True, None


def parse(jobs, text, now):
    blocks = {}
    for chunk in text.split("@@")[1:]:
        head, _, body = chunk.partition("\n")
        blocks[head] = body.strip()
    uptime = next((int(k[3:]) for k in blocks if k.startswith("up ")), 0)
    out = {}
    for n, j in jobs:
        body = blocks.get(str(n), "")
        row, ok, note = judge_unit(j, body, now, uptime) if j.get("unit") else judge_path(j, body, now)
        out[n] = row | {"ok": ok, "note": note}
    return out


class BackupCollector:
    def __init__(self, cfg):
        self.cfg = cfg

    def collect(self):
        jobs = list(enumerate(self.cfg["jobs"]))
        if not jobs:
            return {"status": "setup", "summary": SETUP, "problems": [], "metrics": {}, "jobs": []}
        by_server = {}
        for n, j in jobs:
            by_server.setdefault(j["ssh"], []).append((n, j))

        def read(item):
            alias, mine = item
            try:
                return parse(mine, remote.run(alias, script(mine), timeout=90)[1], time.time()), None
            except remote.RemoteError as e:
                return {n: {"ok": None, "note": str(e)} for n, _ in mine}, (alias, e)
        results, problems = {}, []
        with ThreadPoolExecutor(4) as pool:
            for found, error in pool.map(read, by_server.items()):
                results |= found
                if error and not isinstance(error[1], remote.NotSetUp):
                    problems.append(problem(f"server:{error[0]}", "warning", f"Backups on {error[0]} could not be checked"))
        rows = []
        for n, j in jobs:
            rows.append({"name": j["name"], "where": j["ssh"], "what": j.get("unit") or j["path"],
                         "max_age_hours": j["max_age_hours"]} | results[n])
            if results[n]["ok"] is False:
                problems.append(problem(f"job:{j['name']}", "critical", f"{j['name']}: {results[n]['note']}"))
        return {"status": worst(problems), "problems": problems, "metrics": {}, "jobs": rows,
                "summary": f"{sum(r['ok'] is True for r in rows)} of {len(rows)} jobs are current"}
