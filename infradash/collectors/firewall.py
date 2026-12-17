"""FortiGate rules and security log. Shares one signed-in session with the internet check."""
import ipaddress
import json
import time
from collections import Counter

from . import event, worst

KEEP = ("policyid", "name", "status", "action", "srcintf", "dstintf", "srcaddr", "dstaddr", "service", "logtraffic",
        "utm-status", "ips-sensor", "av-profile", "nat", "schedule")
BLOCKED = {"dropped", "blocked", "block", "reset", "reset_client", "reset_server", "clear_session", "deny", "quarantine",
           "drop_session"}


def names(v):
    return ", ".join(i["name"] for i in v) if isinstance(v, list) else v


def private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def rule(p, hits, wan):
    r = {k: names(p.get(k)) for k in KEEP}
    r["hits"] = hits.get(p["policyid"])
    on = p.get("status") == "enable" and p.get("action") == "accept"
    from_wan = {i["name"] for i in p.get("srcintf", [])} & wan
    everything = all(r[k] == "all" for k in ("srcaddr", "dstaddr")) and r["service"] == "ALL"
    r["risk"] = ("Open to the internet" if on and from_wan and r["srcaddr"] == "all" else
                 "Allows everything" if on and everything and not
                 {i["name"] for i in p.get("dstintf", [])} & wan else
                 "Not fully logged" if on and p.get("logtraffic") != "all" else None)
    return r


def changes(old, new, kind):
    """Compare {id: {field: value}} and describe each difference."""
    out = []
    for k in new.keys() - old.keys():
        out.append(event(f"{kind}-added:{k}", "warning", f"Firewall {kind} added: {new[k]['name'] or k}"))
    for k in old.keys() - new.keys():
        out.append(event(f"{kind}-removed:{k}", "warning", f"Firewall {kind} removed: {old[k]['name'] or k}"))
    for k in new.keys() & old.keys():
        diff = [f"{f} {old[k].get(f) or 'none'} → {new[k].get(f) or 'none'}" for f in new[k] if old[k].get(f) != new[k].get(f)]
        if diff:
            out.append(event(f"{kind}-changed:{k}", "warning",
                             f"Firewall {kind} {new[k]['name'] or k} changed: {'; '.join(diff)[:200]}"))
    return out


def threats(logs, trusted, burst):
    """Internet scans never stop, so a blocked one is only counted. Alert on what got through,
    on anything starting inside the network, and on bursts."""
    rows, problems, count = {}, [], Counter()
    for e in logs:
        if e.get("eventtype") in ("scanerror", "analytics", "filename"):
            continue  # an unscannable file, not a threat
        src, what = e.get("srcip", "?"), e.get("attack") or e.get("virus") or e.get("msg", "unknown")
        blocked = e.get("action") in BLOCKED
        n = int(e.get("count") or 1)
        row = rows.setdefault((src, what, blocked), {"source": src, "what": what, "blocked": blocked, "count": 0,
                                                     "country": e.get("srccountry"), "target": e.get("dstip"),
                                                     "severity": e.get("severity") or e.get("crlevel"), "at": 0})
        row["count"] += n
        row["at"] = max(row["at"], int(e.get("eventtime", 0)) / 1e9)
        count[src] += n
    for (src, what, blocked), r in rows.items():
        if private(src) and r["severity"] in ("high", "critical"):
            problems.append(event(f"inside:{src}:{what}", "critical",
                                  f"{src} inside your network may be compromised: {what} towards {r['target']}"))
        elif not blocked:
            problems.append(event(f"passed:{src}:{what}", "critical", f"Firewall saw {what} from {src} and did not block it"))
    for src, n in count.items():
        if n >= burst and not private(src):
            problems.append(event(f"burst:{src}", "warning", f"Heavy attack on the firewall from {src}: {n:,} hits, blocked"))
    return sorted(rows.values(), key=lambda r: -r["at"]), problems


def admin(logs, trusted, limit):
    nets, fails, problems = [ipaddress.ip_network(n) for n in trusted], Counter(), []
    for e in logs:
        what, ip = e.get("logdesc", ""), e.get("srcip", "")
        try:
            known = any(ipaddress.ip_address(ip) in n for n in nets)
        except ValueError:
            known = True  # console
        if what == "Admin login failed":
            fails[ip] += 1
        elif what == "Admin login successful" and not known:
            problems.append(event(f"admin:{e.get('user')}@{ip}", "critical",
                                  f"{e.get('user')} signed in to the FortiGate from {ip}, outside your trusted networks"))
        elif what == "Configuration changed":
            problems.append(event(f"config:{e.get('user')}:{e.get('ui')}", "warning",
                                  f"{e.get('user')} changed the FortiGate's settings through {e.get('ui') or 'an unknown session'}"))
        elif e.get("level") in ("alert", "emergency") or "conserve" in (what + e.get("msg", "")).lower():
            problems.append(event(f"system:{e.get('logid')}", "critical", f"FortiGate: {e.get('msg') or what}"[:200]))
    for ip, n in fails.items():
        if n >= limit:
            problems.append(event(f"admin-fail:{ip}", "critical", f"{ip} failed to sign in to the FortiGate {n} times"))
    return problems


class FirewallCollector:
    def __init__(self, cfg, forti, facts):
        self.cfg, self.forti, self.facts = cfg, forti, facts

    def collect(self):
        if not self.forti.configured():
            return {"status": "setup", "summary": "Add FORTIGATE_TOKEN or FORTIGATE_USER to .env.", "problems": [], "metrics": {}}
        old = self.facts.get("firewall") or {}
        logs = {}
        with self.forti.open() as get:
            policies, vips = get("cmdb/firewall/policy"), get("cmdb/firewall/vip")
            hits = {p["policyid"]: p.get("hit_count") for p in get("monitor/firewall/policy")}
            for kind in ("ips", "virus", "anomaly", "event/system"):
                logs[kind] = get(f"log/memory/{kind}?rows=500")
        snap, new = self.judge(old, policies, vips, hits, logs)
        self.facts.set("firewall", new)
        return snap

    def judge(self, old, policies, vips, hits, logs):
        sec = self.cfg["security"]
        since = old.get("since") or int((time.time() - 86400) * 1e9)  # first run: the last day
        wan = set(self.cfg["internet"]["fortigate"].get("wan_interfaces") or []) | {"virtual-wan-link"}
        rules = [rule(p, hits, wan) for p in policies]
        new = {"rules": {str(r["policyid"]): {k: r[k] for k in KEEP} for r in rules},
               "vips": {v["name"]: {"name": v["name"], "outside": f"{v.get('extip')}:{v.get('extport')}",
                                    "inside": f"{json.dumps(names_of_range(v))}:{v.get('mappedport')}"} for v in vips}}
        problems = []
        if "rules" in old:
            problems += changes(old["rules"], new["rules"], "rule") + changes(old["vips"], new["vips"], "port forward")
        stamps = [int(e.get("eventtime", 0)) for l in logs.values() for e in l]
        new["since"] = max([since, *stamps])
        attack_logs = [e for k in ("ips", "virus", "anomaly") for e in logs[k]]
        recent, _ = threats(attack_logs, sec["trusted_networks"], sec["attack_burst"])
        fresh = [e for e in attack_logs if int(e.get("eventtime", 0)) > since]
        problems += threats(fresh, sec["trusted_networks"], sec["attack_burst"])[1]
        problems += admin([e for e in logs["event/system"] if int(e.get("eventtime", 0)) > since],
                          sec["trusted_networks"], sec["ssh_failures"])
        active = sum(r["status"] == "enable" for r in rules)
        return {"status": worst(problems), "problems": problems, "rules": rules, "threats": recent[:50],
                "forwards": [{"name": v["name"], "outside": v["outside"], "inside": v["inside"].replace('"', "")}
                             for v in new["vips"].values()],
                "summary": f"{active} of {len(rules)} rules active, {sum(r['count'] for r in recent):,} attack events in the "
                           "firewall's log", "metrics": {"attacks": sum(int(e.get("count") or 1) for e in fresh)}}, new


def names_of_range(v):
    m = v.get("mappedip") or []
    return ", ".join(i.get("range", "") for i in m) if isinstance(m, list) else str(m)
