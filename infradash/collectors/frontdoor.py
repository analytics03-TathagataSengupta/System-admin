"""The Caddy front door: which app servers are in service, whether every site answers, and recent deploys.

Reads the files that the front door's own controllers write (alcove-lb-members, the watchdog and
alcove-pipeline-collect), and requests each site once, as a visitor would.
Never force a name onto this Caddy with --resolve: for a name whose DNS points elsewhere, Caddy would
ask for a certificate that cannot be issued, and repeating that uses up Let's Encrypt's limits.
"""
import json
import shlex
from email.utils import parsedate_to_datetime

from .. import remote
from . import problem, worst

SETUP = "Set frontdoor.via_ssh in config.yaml to the server that runs Caddy."
STALE = 180  # seconds; the controllers write every few seconds
SCRIPT = r"""
echo "@@now $(date +%s)"
f() { echo "@@$1 $(stat -c %Y "$2" 2>/dev/null)"; cat "$2" 2>/dev/null; echo; }
f lb /var/lib/alcove-lb/status.json
f prod /var/lib/alcove-watchdog/prod-status
f builder /var/lib/alcove-builder/builder-status
f result /var/lib/alcove-builder/status
f pipeline /srv/alcove-pipeline/state.json
echo "@@caddy"; systemctl is-active caddy
probe() {
  curl -s -o /dev/null -m 10 -w '%{http_code} %{time_total} %{ssl_verify_result}\n%{certs}' "https://$1$2" \
    | awk -v n="$1" -v p="$2" -v m="$3" 'NR==1{a=$0} /^Expire date:/ && !e{e=substr($0,13)} END{print "site|" n "|" p "|" m "|" a "|" e}'
}
echo "@@sites"
{ printf '%s\n' @EXTRA@
  awk -F= '/^\[/{if(h)print h, (p?p:"/"), (m?m:"balanced"); h=p=m=""} $1=="APP_HOSTNAME"{h=$2}
    $1=="APP_HEALTH"{split($2,a,","); p=a[1]} $1=="APP_LB"{m=$2} END{if(h)print h, (p?p:"/"), (m?m:"balanced")}' /var/lib/alcove-builder/apps-registry 2>/dev/null
} | awk '$1 ~ /^[A-Za-z0-9.-]+$/ && $2 ~ /^\/[A-Za-z0-9._\/-]*$/ && !seen[$1]++' | while read -r host path mode; do probe "$host" "$path" "$mode" & done; wait
"""


def script(extra):
    lines = [shlex.quote(f"{s['host']} {s.get('path', '/')} {s.get('mode', 'balanced')}") for s in extra]
    return SCRIPT.replace("@EXTRA@", " ".join(lines) or "''")


def _json(text):
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def parse(text):
    out = {}
    for chunk in ("\n" + text).split("\n@@")[1:]:
        head, _, body = chunk.partition("\n")
        name, _, at = head.partition(" ")
        out[name] = (int(at) if at.strip().isdigit() else None, body.strip())
    return out


def sites(body, now):
    rows = []
    for line in body.splitlines():
        if not line.startswith("site|"):
            continue
        _, host, path, mode, answer, expires = line.split("|", 5)
        code, seconds, verify = (answer.split() + ["000", "0", "0"])[:3]
        try:
            days = (parsedate_to_datetime(expires).timestamp() - now) / 86400
        except (ValueError, TypeError):
            days = None
        rows.append({"host": host, "path": path, "mode": mode, "code": int(code), "ms": float(seconds) * 1000,
                     "trusted": verify == "0" or code == "000", "cert_days": days,
                     "ok": 200 <= int(code) < 500 and code != "404" and verify == "0"})
    return sorted(rows, key=lambda r: r["host"])


def judge(got):
    now = got["now"][0]
    out, p = {}, []

    def read(name, what):
        at, body = got.get(name, (None, ""))
        if at is None:
            p.append(problem(f"missing:{name}", "warning", f"Front door: {what} cannot be read"))
        elif now - at > STALE:
            p.append(problem(f"stale:{name}", "warning", f"Front door: {what} has not been updated for {(now - at) / 60:.0f} min"))
        return body

    if got.get("caddy", (None, ""))[1] != "active":
        p.append(problem("caddy", "critical", "Caddy is not running, so no site can be reached"))
    lb = _json(read("lb", "the load balancer's status"))
    out["servers"] = [{"name": s.get("name"), "address": s.get("address"), "in_service": bool(s.get("in_service")),
                       "drained": bool(s.get("drained")), "weight": s.get("weight"), "lease": bool(s.get("edp_holder"))}
                      for s in lb.get("servers") or []]
    out["prod"] = read("prod", "the production watchdog").strip()
    if out["prod"] == "down":
        p.append(problem("prod", "critical", "The front door's watchdog says production is down"))
    if out["servers"] and not any(s["in_service"] for s in out["servers"]):
        p.append(problem("none", "critical", "No app server is in service behind the load balancer"))
    elif out["servers"] and not out["servers"][0]["in_service"]:
        first = out["servers"][0]
        why = "drained on purpose" if first["drained"] else "failing its readiness check"
        p.append(problem("first", "warning", f"App server {first['name']} ({first['address']}) is out of service: {why}"))

    if (got.get("builder", (None, ""))[1] or "up") != "up":
        p.append(problem("builder", "warning", "The image builder (Jenkins on the front door) is not running"))
    result = got.get("result", (None, ""))[1].split()
    out["build"] = {"ok": result[0] == "OK", "sha": result[1] if len(result) > 1 else ""} if result else None
    if result and result[0] != "OK":
        p.append(problem("build", "warning", f"The last image build failed ({out['build']['sha']})"))

    out["sites"] = sites(got.get("sites", (None, ""))[1], now)
    for s in out["sites"]:
        if not s["ok"]:
            why = "its certificate is not trusted" if not s["trusted"] else f"error {s['code']}" if s["code"] else "no answer"
            p.append(problem(f"site:{s['host']}", "critical", f"{s['host']} is failing: {why}"))
        elif s["cert_days"] is not None and s["cert_days"] < 10:
            p.append(problem(f"cert:{s['host']}", "warning", f"{s['host']}: the certificate expires in {s['cert_days']:.0f} days and was not renewed"))

    flow = _json(read("pipeline", "the pipeline page's data"))
    out["gate"] = flow.get("gate_mode")
    out["commits"] = [{k: c.get(k) for k in ("short", "subject", "author", "at", "overall", "summary")}
                      | {"url": c["url"] if str(c.get("url", "")).startswith("https://") else None,
                         "stages": [{k: s.get(k) for k in ("state", "title", "detail", "at")} for s in c.get("stages") or []]}
                      for c in (flow.get("commits") or [])[:25]]
    up = sum(s["ok"] for s in out["sites"])
    live = [s["name"] for s in out["servers"] if s["in_service"]]
    times = [s["ms"] for s in out["sites"] if s["ok"]]
    return out | {"problems": p, "status": worst(p),
                  "summary": f"{up} of {len(out['sites'])} sites answer. In service: {', '.join(live) or 'none'}",
                  "metrics": {"sites_up": up, "site_ms": sum(times) / len(times) if times else None}}


class FrontDoorCollector:
    def __init__(self, cfg):
        self.cfg = cfg

    def collect(self):
        if not self.cfg.get("via_ssh"):
            return {"status": "setup", "summary": SETUP, "problems": [], "metrics": {}}
        got = parse(remote.run(self.cfg["via_ssh"], script(self.cfg.get("extra_sites") or []), 60)[1])
        if "sites" not in got:
            raise RuntimeError("The front door gave an incomplete answer")
        return judge(got)
