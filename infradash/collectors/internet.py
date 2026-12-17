import contextlib
import os
import shlex
import threading
import time

import requests

from .. import remote
from . import problem, worst
from .host import parse_ping



def probe_script(cfg):
    """Pings run in parallel; each block starts with an @@ line."""
    q = shlex.quote
    targets = [cfg["gateway"], *cfg["ping_targets"]]
    lines = ["t=$(mktemp -d) || exit 1", "trap 'rm -rf \"$t\"' EXIT"]
    lines += [f"ping -n -c 5 -i 0.3 -W 2 {q(a)} >\"$t/{i}\" 2>&1 &" for i, a in enumerate(targets)]
    lines += ["wait"]
    lines += [f"echo '@@ping {a}'; cat \"$t/{i}\"" for i, a in enumerate(targets)]
    # One retry: a single lost DNS packet is not an outage.
    lines += ["echo '@@dns'", "for try in 1 2; do",
              f"s=$(date +%s%N); if timeout 6 getent ahostsv4 {q(cfg['dns_name'])} >/dev/null; then"
              " echo $(( ($(date +%s%N) - s) / 1000000 )); break; fi; sleep 1", "done"]
    return "\n".join(lines) + "\n"


def parse_probe(text):
    pings, dns, block = {}, None, None
    for chunk in text.split("@@")[1:]:
        head, _, body = chunk.partition("\n")
        kind, _, block = head.partition(" ")
        if kind == "ping":
            ms, loss = parse_ping(body)
            pings[block] = {"ms": ms, "loss": loss}
        elif kind == "dns" and body.strip().isdigit():
            dns = int(body.strip())
    return pings, dns


class FortiGate:
    def __init__(self, cfg, alias):
        self.cfg, self.alias, self.prev = cfg, alias, {}
        self.session, self.blocked_until, self.lock = None, 0, threading.Lock()

    @staticmethod
    def configured():
        return bool(os.environ.get("FORTIGATE_TOKEN") or os.environ.get("FORTIGATE_USER"))

    def login(self, base):
        """A token needs no login. A user name signs in once and keeps its session."""
        s = requests.Session()
        s.trust_env = False
        s.verify = self.cfg["fortigate"].get("verify_tls", False)
        if os.environ.get("FORTIGATE_TOKEN"):
            s.headers["Authorization"] = "Bearer " + os.environ["FORTIGATE_TOKEN"]
            return s
        if time.time() < self.blocked_until:
            raise RuntimeError("FortiGate refused the sign-in. Trying again later, so the account is not locked.")
        r = s.post(f"{base}/logincheck", timeout=12, data={
            "username": os.environ["FORTIGATE_USER"], "secretkey": os.environ.get("FORTIGATE_PASSWORD", ""), "ajax": 1})
        r.raise_for_status()
        if not any(c.name.startswith("ccsrf") and c.value for c in s.cookies):
            self.blocked_until = time.time() + 1800
            raise RuntimeError("FortiGate refused the sign-in. Check FORTIGATE_USER and FORTIGATE_PASSWORD, "
                               "and whether the account needs a second factor or a trusted host.")
        return s

    @contextlib.contextmanager
    def open(self):
        """Yield get(path), which returns the API's results. One caller at a time."""
        with self.lock, remote.tunnel(self.alias, self.cfg["gateway"], self.cfg["fortigate"]["port"]) as (host, port):
            base = f"https://{host}:{port}"
            fresh = self.session is None
            if fresh:
                self.session = self.login(base)

            def get(path, whole=False):
                nonlocal fresh
                r = self.session.get(f"{base}/api/v2/{path}", timeout=25)
                if r.status_code == 401 and not fresh:  # the session expired
                    self.session, fresh = None, True
                    self.session = self.login(base)
                    r = self.session.get(f"{base}/api/v2/{path}", timeout=25)
                if r.status_code in (401, 403):
                    self.session = None
                    raise RuntimeError(f"FortiGate refused {path} (HTTP {r.status_code}). "
                                       "Check the account's profile and trusted hosts.")
                r.raise_for_status()
                return r.json() if whole else r.json().get("results", {})
            yield get

    def collect(self, now):
        with self.open() as get:
            status = get("monitor/system/status", whole=True)
            ifaces = get("monitor/system/interface?include_vlan=true")
            usage = get("monitor/system/resource/usage?interval=1-min")
            try:
                sdwan = get("monitor/virtual-wan/health-check")
            except (requests.RequestException, RuntimeError):
                sdwan = {}  # SD-WAN is optional
        return self.parse(now, status, ifaces, usage, sdwan)

    def parse(self, now, status, ifaces, usage, sdwan):
        wanted = self.cfg["fortigate"].get("wan_interfaces") or []
        links = []
        for name in wanted or sorted(ifaces):
            i = ifaces.get(name)
            if i is None or (not wanted and not i.get("link")):
                if name in wanted:
                    links.append({"name": name, "up": False, "rx": None, "tx": None, "ip": None})
                continue
            rx, tx = i.get("rx_bytes"), i.get("tx_bytes")
            was = self.prev.get(name)
            rate = [None, None]
            if was and None not in (rx, tx) and rx >= was[1] and tx >= was[2] and now > was[0]:
                rate = [(rx - was[1]) / (now - was[0]), (tx - was[2]) / (now - was[0])]
            if None not in (rx, tx):
                self.prev[name] = (now, rx, tx)
            links.append({"name": name, "alias": (i.get("alias") or "").strip("() "), "up": bool(i.get("link")),
                          "ip": i.get("ip"), "rx": rate[0], "tx": rate[1]})

        def current(key):
            v = usage.get(key)
            return v[0].get("current") if isinstance(v, list) and v else None
        sla = [{"check": c, "link": l, "up": v.get("status") == "up", "latency": v.get("latency"),
                "loss": v.get("packet_loss")}
               for c, links_ in sdwan.items() if isinstance(links_, dict)
               for l, v in links_.items() if isinstance(v, dict)]
        return {"version": status.get("version"), "serial": status.get("serial"),
                "cpu": current("cpu"), "memory": current("mem"), "sessions": current("session"),
                "links": links, "sla": sla}


class InternetCollector:
    def __init__(self, cfg, forti=None):
        self.cfg = cfg
        self.alias = cfg.get("via_ssh") if cfg["mode"] == "ssh" else None
        self.forti = forti or FortiGate(cfg, self.alias)

    def collect(self, now=None):
        c = self.cfg
        try:
            _, out, err = remote.run(self.alias, probe_script(c))
        except remote.NotSetUp as e:
            return {"status": "setup", "summary": str(e), "problems": [], "metrics": {}}
        pings, dns = parse_probe(out)
        if not pings:
            raise RuntimeError(f"The probe returned nothing: {err.strip()[:160]}")
        gateway = pings.pop(c["gateway"])
        answered = [p for p in pings.values() if p["ms"] is not None]
        online = bool(answered)
        # Best target: one slow or filtered test address is not a slow line.
        latency = min((p["ms"] for p in answered), default=None)
        loss = min((p["loss"] for p in pings.values()), default=100.0)
        problems = []
        if not online:
            why = "the firewall answers, so the fault is likely the ISP line" if gateway["ms"] is not None \
                else "the firewall does not answer either"
            problems.append(problem("down", "critical", f"Internet is down: {why}"))
        else:
            if gateway["ms"] is None:
                problems.append(problem("gateway", "warning", f"Firewall {c['gateway']} does not answer ping"))
            if loss >= c["loss_warning_percent"]:
                problems.append(problem("loss", "warning", f"Internet is losing {loss:.0f}% of packets"))
            if latency >= c["latency_warning_ms"]:
                problems.append(problem("latency", "warning", f"Internet is slow: {latency:.0f} ms"))
            if dns is None:
                problems.append(problem("dns", "critical", f"DNS cannot resolve {c['dns_name']}"))
        forti, note, traffic = None, None, {}
        if self.forti.configured():
            try:
                forti = self.forti.collect(now or time.time())
                label = {l["name"]: f"{l['alias']} ({l['name']})" if l.get("alias") else l["name"] for l in forti["links"]}
                failing = {l["name"] for l in forti["links"] if not l["up"]}
                failing |= {s["link"] for s in forti["sla"] if not s["up"]}
                for name in sorted(failing):
                    problems.append(problem(f"link:{name}", "critical", f"Internet line {label.get(name, name)} is down"))
                for k in ("rx", "tx"):
                    got = [l[k] for l in forti["links"] if l[k] is not None]
                    traffic[k] = sum(got) if got and c["fortigate"].get("wan_interfaces") else None
            except Exception as e:
                note = str(e)[:240]
                problems.append(problem("fortigate", "warning", "FortiGate details could not be read"))
        else:
            note = "Add FORTIGATE_USER or FORTIGATE_TOKEN to .env for WAN links, traffic and firewall load."
        status = "down" if not online else worst(problems)
        return {"status": status, "problems": problems, "online": online, "gateway": gateway,
                "latency": latency, "loss": loss, "dns_ms": dns, "fortigate": forti, "note": note,
                "targets": [{"address": a, **p} for a, p in pings.items()],
                "summary": problems[0]["message"] if problems else "Online",
                "metrics": {"up": int(online), "latency": latency, "loss": loss} | traffic}
