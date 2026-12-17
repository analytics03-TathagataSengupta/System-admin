import logging
import os
import subprocess
import threading
import time

import requests

from . import remote
from .collectors import problem
from .collectors.aws import AwsCollector
from .collectors.backups import BackupCollector
from .collectors.deep import DeepCollector
from .collectors.firewall import FirewallCollector
from .collectors.frontdoor import FrontDoorCollector
from .collectors.host import HostCollector
from .collectors.internet import FortiGate, InternetCollector

log = logging.getLogger("infradash")
POLLS_TO_CHANGE = 2  # a problem must be seen, or be gone, this many polls in a row


class Source:
    def __init__(self, name, title, interval, collect):
        self.name, self.title, self.interval, self.collect = name, title, interval, collect
        self.wake = threading.Event()
        self.snapshot = {"status": "pending", "summary": "First check is running", "problems": []}
        self.checked_at = None


class Monitor:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        remote.configure(cfg["ssh"])
        every = cfg["poll_seconds"]
        self.sources = {}
        for h in cfg["hosts"]:
            self._add(f"host:{h['id']}", h["name"], every["hosts"], HostCollector(h, cfg["thresholds"], store))
            if h.get("ssh"):
                self._add(f"deep:{h['id']}", f"{h['name']} (services and containers)", every["deep"],
                          DeepCollector(h, cfg, store))
        net = cfg["internet"]
        forti = FortiGate(net, net.get("via_ssh") if net["mode"] == "ssh" else None)
        self._add("internet", "Internet", every["internet"], InternetCollector(net, forti))
        self._add("firewall", "Firewall", every["deep"], FirewallCollector(cfg, forti, store))
        self._add("frontdoor", "Sites", every.get("frontdoor", 120), FrontDoorCollector(cfg.get("frontdoor") or {}))
        self._add("aws", "AWS", every["aws"], AwsCollector(cfg["aws"]))
        self._add("backups", "Backups", every["backups"], BackupCollector(cfg["backups"]))
        self.seen, self.gone = {}, {}
        self.mailer, self.mail, self.mail_lock = os.environ.get("ALERT_MAILER"), [], threading.Lock()
        for a in store.open_alerts():  # sources removed from the config
            if a["source"] not in self.sources:
                store.close_alert(a["key"])

    def _add(self, name, title, interval, collector):
        self.sources[name] = Source(name, title, interval, collector.collect)

    def start(self):
        for s in self.sources.values():
            threading.Thread(target=self._loop, args=(s,), name=s.name, daemon=True).start()
        threading.Thread(target=self._prune, name="prune", daemon=True).start()
        if self.mailer:
            threading.Thread(target=self._mail, name="mail", daemon=True).start()

    def _loop(self, s):
        while True:
            s.wake.clear()
            try:
                self.poll(s)
            except Exception:
                log.exception("poll of %s failed", s.name)
            # Confirm a suspected problem soon instead of a full interval later.
            unsure = any(k.startswith(s.name + "/") for k in [*self.seen, *self.gone])
            s.wake.wait(min(s.interval, 60) if unsure else s.interval)

    def _prune(self):
        while True:
            self.store.prune(self.cfg["retention_days"])
            time.sleep(6 * 3600)

    def _mail(self):
        """At most one mail every ten minutes, so that one fault does not become thirty mails."""
        while True:
            time.sleep(60)
            if self.send_mail():
                time.sleep(540)

    def send_mail(self):
        with self.mail_lock:
            lines, self.mail = self.mail, []
        if not lines:
            return False
        new = [l for l in lines if l.startswith("CRITICAL")]
        first = (new or lines)[0].split(": ", 1)[1]
        subject = f"{first}{f' and {len(new) - 1} more' if len(new) > 1 else ''}" if new else f"Resolved: {first}"
        try:
            subprocess.run([self.mailer, "--subject", f"Infra dashboard: {subject}"[:180], "--level", "alert" if new else "ok"],
                           input="\n".join(lines) + "\n\nhttps://system-admin.alcoverealty.in\n", text=True, timeout=60, capture_output=True)
        except (OSError, subprocess.SubprocessError) as e:
            log.error("alert mail failed: %s", type(e).__name__)
        return True

    def check_now(self):
        remote.retry_now()
        for s in self.sources.values():
            s.wake.set()

    def standby(self, s, snap):
        """A standby server is meant to be off while the server it covers is up."""
        host = next((h for h in self.cfg["hosts"] if s.name == f"host:{h['id']}"), {})
        if not host.get("standby_for") or snap["status"] != "down":
            return snap
        main = self.sources[f"host:{host['standby_for']}"]
        if main.snapshot["status"] == "down":
            text = f"{main.title} is down and its failover {host['name']} ({host['address']}) has not started"
            return snap | {"summary": "Needed now, but not running", "problems": [problem("down", "critical", text)]}
        return snap | {"status": "standby", "problems": [], "metrics": {},
                       "summary": f"Off, as it should be while {main.title} is up"}

    def poll(self, s):
        host = self.sources.get(s.name.replace("deep:", "host:"), s)
        if s is not host and host.snapshot["status"] == "standby":
            s.snapshot, s.checked_at = {"status": "standby", "summary": "The server is off", "problems": []}, time.time()
            return self.reconcile(s, s.snapshot)
        try:
            snap = self.standby(s, s.collect())
        except remote.NotSetUp as e:
            snap = {"status": "setup", "summary": str(e), "metrics": {}, "problems": []}
        except Exception as e:
            log.warning("%s: %s", s.name, e)
            # Not knowing is its own state. Never leave the last good reading on show.
            snap = {"status": "unknown", "summary": str(e)[:240] or type(e).__name__, "metrics": {},
                    "problems": [{"key": "collector", "severity": "warning",
                                  "message": f"{s.title} could not be checked: {str(e)[:200]}"}]}
            if s.name.startswith("deep:") and host.snapshot["status"] in ("down", "pending"):
                snap["problems"] = []  # one alert for a dead server is enough
        s.snapshot, s.checked_at = snap, time.time()
        self.store.add_samples(s.name, s.checked_at, snap.get("metrics", {}))
        self.reconcile(s, snap)

    def reconcile(self, s, snap):
        current = {f"{s.name}/{p['key']}": p for p in snap["problems"]}
        opened = {a["key"]: a for a in self.store.open_alerts() if a["source"] == s.name}
        for key in [k for k in self.seen if k.startswith(s.name + "/") and k not in current]:
            del self.seen[key]
        for key, p in current.items():
            self.gone.pop(key, None)
            if key in opened:
                old = opened[key]
                if (old["severity"], old["message"]) != (p["severity"], p["message"]):
                    worse = p["severity"] == "critical" and old["severity"] == "warning"
                    self.store.update_alert(key, p["severity"], p["message"], worse)
                    if worse:
                        self.notify(f"CRITICAL: {p['message']}", True)
                continue
            self.seen[key] = self.seen.get(key, 0) + 1
            if self.seen[key] >= POLLS_TO_CHANGE or p.get("sticky"):  # events are seen only once
                del self.seen[key]
                self.store.open_alert(key, s.name, p["severity"], p["message"], p.get("sticky", False))
                self.notify(f"{p['severity'].upper()}: {p['message']}", p["severity"] == "critical")
        # A host that is down, or a failed check, says nothing about its other problems.
        blind = snap["status"] in ("unknown", "down")
        for key, a in opened.items():
            if key in current or blind or a["sticky"]:
                continue
            self.gone[key] = self.gone.get(key, 0) + 1
            if self.gone[key] >= POLLS_TO_CHANGE:
                del self.gone[key]
                self.store.close_alert(key)
                self.notify(f"RESOLVED: {a['message']}", a["severity"] == "critical")

    def notify(self, text, mail=False):
        if mail and self.mailer:
            with self.mail_lock:
                self.mail.append(text)
        url = os.environ.get("ALERT_WEBHOOK_URL")
        if not url:
            return

        def send():
            try:
                requests.post(url, json={"text": text}, timeout=10).raise_for_status()
            except requests.RequestException as e:
                log.error("alert webhook failed: %s", type(e).__name__)  # the URL is a secret
        threading.Thread(target=send, daemon=True).start()

    def state(self):
        def view(s):
            snap = {k: v for k, v in s.snapshot.items() if k != "metrics"}
            return snap | {"source": s.name, "checked_at": s.checked_at, "interval": s.interval}
        hosts = []
        for h in self.cfg["hosts"]:
            s = self.sources[f"host:{h['id']}"]
            hosts.append({k: h[k] for k in ("id", "name", "address", "role")} | view(s)
                         | {"trend": self.store.history(s.name, ("cpu", "memory", "disk"), 21600, 900)["series"],
                            "availability": self.store.availability(s.name, 86400), "deep": view(self.sources[f"deep:{h['id']}"])
                            if h.get("ssh") else None})
        return {"now": time.time(), "hosts": hosts, "thresholds": self.cfg["thresholds"],
                "alerts": self.store.open_alerts(),
                **{n: view(self.sources[n]) for n in ("internet", "firewall", "frontdoor", "aws", "backups")}}
