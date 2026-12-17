import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

import requests
import urllib3

from .. import remote
from . import event, problem, worst

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

LINE = re.compile(r'^([a-zA-Z_:][\w:]*)(?:\{(.*)\})?\s+(\S+)')
LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')
PSEUDO_FS = {"tmpfs", "ramfs", "overlay", "squashfs", "nsfs", "iso9660", "fuse.lxcfs", "devtmpfs", "efivarfs"}
VIRTUAL_NIC = re.compile(r"^(lo|veth|br-|docker|virbr|vboxnet|vnet|tap|tun|wg|cali|flannel|cni)")
WANTED = ("node_cpu_seconds_total", "node_memory_", "node_filesystem_", "node_network_receive_bytes",
          "node_network_transmit_bytes", "node_load1", "node_load5", "node_load15", "node_boot_time",
          "node_time_seconds", "node_vmstat_oom_kill", "node_nf_conntrack", "node_uname_info", "node_os_info", "node_hwmon_temp_celsius")


# The same readings in node_exporter's format, for servers that only offer SSH.
SSH_METRICS = r"""
awk '/^cpu[0-9]/{c=substr($1,4); split("user nice system idle iowait irq softirq steal",m," ");
  for(i=1;i<=8;i++) printf "node_cpu_seconds_total{cpu=\"%s\",mode=\"%s\"} %.2f\n",c,m[i],$(i+1)/100}
  /^btime/{print "node_boot_time_seconds " $2}' /proc/stat
awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree):/{sub(":","",$1); printf "node_memory_%s_bytes %.0f\n",$1,$2*1024}' /proc/meminfo
awk '{print "node_load1 " $1 "\nnode_load5 " $2 "\nnode_load15 " $3}' /proc/loadavg
awk -F'[: ]+' 'NR>2{sub(/^ +/,""); printf "node_network_receive_bytes_total{device=\"%s\"} %s\nnode_network_transmit_bytes_total{device=\"%s\"} %s\n",$1,$2,$1,$10}' /proc/net/dev
df -PT -B1 2>/dev/null | awk 'NR>1{l="{device=\"" $1 "\",fstype=\"" $2 "\",mountpoint=\"" $7 "\"} ";
  print "node_filesystem_size_bytes" l $3; print "node_filesystem_free_bytes" l $3-$4; print "node_filesystem_avail_bytes" l $5}'
awk '/^oom_kill /{print "node_vmstat_oom_kill " $2}' /proc/vmstat
echo "node_time_seconds $(date +%s)"
echo "node_uname_info{nodename=\"$(uname -n)\",release=\"$(uname -r)\"} 1"
. /etc/os-release; echo "node_os_info{pretty_name=\"$PRETTY_NAME\"} 1"
"""


def ping(address, count=3):
    """Returns (average ms or None, loss percent)."""
    try:
        p = subprocess.run(["ping", "-n", "-c", str(count), "-i", "0.3", "-W", "2", address],
                           capture_output=True, text=True, timeout=count * 3 + 4)
    except subprocess.TimeoutExpired:
        return None, 100.0
    return parse_ping(p.stdout)


def parse_ping(text):
    loss = re.search(r"([\d.]+)% packet loss", text)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", text)
    return (float(rtt[1]) if rtt else None), (float(loss[1]) if loss else 100.0)


def parse_metrics(text, wanted=WANTED):
    out = {}
    for line in text.splitlines():
        if not line.startswith(wanted):
            continue
        m = LINE.match(line)
        if m:
            out.setdefault(m[1], []).append((dict(LABEL.findall(m[2] or "")), float(m[3])))
    return out


def first(m, name):
    return m[name][0][1] if m.get(name) else None


def cpu_counters(m):
    idle = total = 0.0
    cores = set()
    for labels, v in m.get("node_cpu_seconds_total", []):
        if labels["mode"] in ("guest", "guest_nice"):  # already counted in user/nice
            continue
        cores.add(labels["cpu"])
        total += v
        if labels["mode"] in ("idle", "iowait"):
            idle += v
    return idle, total, len(cores)


def nic_counters(m):
    def add(name):
        return sum(v for l, v in m.get(name, []) if not VIRTUAL_NIC.match(l["device"]))
    return add("node_network_receive_bytes_total"), add("node_network_transmit_bytes_total")


def disks(m):
    def table(name):
        return {(l["device"], l["mountpoint"]): v for l, v in m.get(name, [])
                if l["fstype"] not in PSEUDO_FS}
    size, free, avail = (table(f"node_filesystem_{n}_bytes") for n in ("size", "free", "avail"))
    found = {}
    for (dev, mount), total in size.items():
        if not total or (dev, mount) not in avail:
            continue
        used = total - free.get((dev, mount), avail[dev, mount])
        a = avail[dev, mount]
        row = {"device": dev, "mount": mount, "size": total, "avail": a,
               "percent": used / (used + a) * 100 if used + a else 0}  # same sum as df
        # One device mounted in several places is one disk; keep its shortest path.
        if dev not in found or len(mount) < len(found[dev]["mount"]):
            found[dev] = row
    return sorted(found.values(), key=lambda d: -d["percent"])


def hours_until_full(samples):
    """samples: [(time, bytes available)], oldest first. None unless it is clearly filling."""
    (t0, a0), (t1, a1) = samples[0], samples[-1]
    if t1 - t0 < 1200 or a1 >= a0:
        return None
    return a1 / ((a0 - a1) / (t1 - t0)) / 3600


def run_check(address, c):
    start = time.time()
    r = {"name": c["name"], "type": c["type"], "port": c["port"], "ok": None, "detail": ""}
    try:
        if c["type"] == "tcp":
            socket.create_connection((address, c["port"]), 5).close()
            r["detail"] = "Accepting connections"
        elif c["type"] == "http":
            scheme = "https" if c.get("tls") else "http"
            host = {"Host": c["host"]} if c.get("host") else {}
            resp = requests.get(f"{scheme}://{address}:{c['port']}{c.get('path', '/')}", timeout=8,
                                headers=host, verify=False, allow_redirects=False, stream=True)
            resp.close()
            r["detail"] = f"Answered with HTTP {resp.status_code}"
            if resp.status_code >= 500:
                r["ok"] = False
                return r
        elif c["type"] == "mysql_exporter":
            # Never probe 3306 with a bare connect: MySQL counts those as broken handshakes
            # and blocks the client after max_connect_errors of them.
            m = parse_metrics(requests.get(f"http://{address}:{c['port']}/metrics", timeout=10).text,
                              ("mysql_up", "mysql_global_status_", "mysql_global_variables_max_connections"))
            if first(m, "mysql_up") != 1:
                r["ok"], r["detail"] = False, "The exporter cannot log in to MySQL"
                return r
            g = "mysql_global_status_"
            refused = sum(v for l, v in m.get(g + "connection_errors_total", []) if l.get("error") == "max_connections")
            my = {"used": first(m, g + "threads_connected"), "limit": first(m, "mysql_global_variables_max_connections"),
                  "uptime": first(m, g + "uptime"), "aborted": first(m, g + "aborted_connects"),
                  "peak": first(m, g + "max_used_connections"), "refused": refused}
            if None in my.values():
                raise ValueError("The exporter left out some readings")
            r["mysql"] = my
            r["detail"] = (f"{my['used']:.0f} of {my['limit']:.0f} connections in use, peak {my['peak']:.0f}, "
                           f"{refused:.0f} refused since it started")
        elif c["type"] == "mssql":
            r["detail"] = f"SQL Server {mssql_version(address, c['port'])}"
        else:
            r["detail"] = f"Unknown check type {c['type']}"
            return r
        r["ok"] = True
        r["ms"] = (time.time() - start) * 1000
    except Exception as e:
        r["ok"] = False
        r["detail"] = "Timed out" if "timed out" in str(e) else "Refused" if "refused" in str(e) \
            else f"{type(e).__name__}: {e}"[:160]
    return r


# SQL Server's version handshake (TDS PRELOGIN). It needs no login and leaves no failed-login entry.
_OPTIONS = [(0, bytes(6)), (1, b"\x02"), (2, b"\0"), (3, bytes(4)), (4, b"\0")]


def prelogin():
    head, data, start = b"", b"", 5 * len(_OPTIONS) + 1
    for token, value in _OPTIONS:
        head += bytes([token]) + (start + len(data)).to_bytes(2, "big") + len(value).to_bytes(2, "big")
        data += value
    body = head + b"\xff" + data
    return b"\x12\x01" + (8 + len(body)).to_bytes(2, "big") + b"\0\0\1\0" + body


def mssql_version(address, port):
    with socket.create_connection((address, port), 6) as s:
        s.settimeout(8)
        s.sendall(prelogin())
        r = s.recv(512)
    if len(r) < 14 or r[0] != 4:
        raise ValueError("The answer did not come from SQL Server")
    at = int.from_bytes(r[9:11], "big") + 8
    return f"{r[at]}.{r[at + 1]}.{int.from_bytes(r[at + 2:at + 4], 'big')}"


class HostCollector:
    def __init__(self, host, thresholds, facts):
        self.host, self.limits, self.facts = host, thresholds, facts
        self.prev = None
        self.system, self.measured_at = None, 0

    def scrape(self):
        if not self.host.get("node_exporter"):
            _, out, _ = remote.run(self.host["ssh"], SSH_METRICS)
            m = parse_metrics(out)
            if not m.get("node_cpu_seconds_total"):
                raise remote.RemoteError("The server returned no readings")
            return time.time(), m
        r = requests.get(f"http://{self.host['address']}:{self.host['node_exporter']}/metrics",
                         timeout=10)
        r.raise_for_status()
        return time.time(), parse_metrics(r.text)

    def measure(self):
        if not self.host.get("node_exporter") and self.system and time.time() - self.measured_at < 115:
            return self.system  # over SSH, every two minutes is enough
        at, m = self.scrape()
        if self.prev is None:  # rates need two readings
            self.prev = (at, cpu_counters(m), nic_counters(m))
            time.sleep(2)
            at, m = self.scrape()
        was, cpu0, nic0 = self.prev
        cpu1, nic1 = cpu_counters(m), nic_counters(m)
        self.prev = (at, cpu1, nic1)
        total, secs = cpu1[1] - cpu0[1], at - was
        # Counters restart at zero on reboot: no rate for that one poll.
        cpu = (1 - (cpu1[0] - cpu0[0]) / total) * 100 if total > 0 else None
        rx, tx = ((b - a) / secs if secs > 0 and b >= a else None for a, b in zip(nic0, nic1))
        mem_total = first(m, "node_memory_MemTotal_bytes")
        mem_avail = first(m, "node_memory_MemAvailable_bytes")
        swap_total = first(m, "node_memory_SwapTotal_bytes")
        boot, now = first(m, "node_boot_time_seconds"), first(m, "node_time_seconds")
        # Drives without a sensor report absolute zero.
        temps = [v for _, v in m.get("node_hwmon_temp_celsius", []) if v > 0]
        uname = m["node_uname_info"][0][0] if m.get("node_uname_info") else {}
        osinfo = m["node_os_info"][0][0] if m.get("node_os_info") else {}
        tracked, limit = first(m, "node_nf_conntrack_entries"), first(m, "node_nf_conntrack_entries_limit")
        self.measured_at = at
        self.system = {
            "cpu": cpu, "cores": cpu1[2],
            "load": [first(m, f"node_load{n}") for n in (1, 5, 15)],
            "memory": (1 - mem_avail / mem_total) * 100 if mem_total and mem_avail is not None else None,
            "memory_total": mem_total, "memory_available": mem_avail,
            "swap": (1 - first(m, "node_memory_SwapFree_bytes") / swap_total) * 100 if swap_total else None,
            "disks": disks(m), "rx": rx, "tx": tx,
            "boot": boot, "oom_kills": first(m, "node_vmstat_oom_kill"),
            "connections_tracked": tracked / limit * 100 if tracked is not None and limit else None,
            "uptime": now - boot if now and boot else None,
            "temperature": max(temps) if temps else None,
            "os": osinfo.get("pretty_name"), "kernel": uname.get("release"),
            "hostname": uname.get("nodename"),
        }
        return self.system

    def changes(self, system, checks):
        """Crashes seen as counters that moved since the last poll."""
        key, name, found = f"host:{self.host['id']}", self.host["name"], []
        old = self.facts.get(key) or {}
        new = dict(old)
        if system:
            boot, oom = system["boot"], system["oom_kills"]
            rebooted = boot and old.get("boot") and boot - old["boot"] > 60
            if rebooted:
                found.append(event("reboot", "critical", f"{name}: the server restarted"))
            if oom and oom > (0 if rebooted else old.get("oom", oom)):
                found.append(event("oom", "critical", f"{name}: memory ran out and the system killed a process"))
            new |= {"boot": boot, "oom": oom, "disks": {}}
            now = time.time()
            for d in system["disks"]:
                past = [x for x in old.get("disks", {}).get(d["device"], []) if now - x[0] < 7200]
                if not past or now - past[-1][0] >= 300:
                    past = past + [[now, d["avail"]]]
                new["disks"][d["device"]] = past
                left = hours_until_full([*past, [now, d["avail"]]]) if d["percent"] >= 60 else None
                if left is not None and left < 24:
                    found.append(problem(f"filling:{d['device']}", "critical" if left < 8 else "warning",
                                         f"{name}: disk {d['mount']} will be full in about {max(1, round(left))} h at the current rate"))
            full = system["connections_tracked"]
            if full and full >= 80:
                found.append(problem("conntrack", "critical" if full >= 95 else "warning",
                                     f"{name}: network connection table is {full:.0f}% full"))
        my = next((c["mysql"] for c in checks if c.get("mysql")), None)
        if my:
            was = old.get("mysql") or {}
            restarted = my["uptime"] < was.get("uptime", 0)
            if restarted:
                found.append(event("mysql-restart", "critical", f"{name}: MySQL crashed or was restarted"))
            refused = my["refused"] - (0 if restarted else was.get("refused", my["refused"]))
            if refused > 0:
                found.append(event("mysql-refused", "critical",
                                   f"{name}: MySQL refused {refused:.0f} connections, its limit of {my['limit']:.0f} was reached"))
            share = my["used"] / my["limit"] * 100
            if share >= 80:
                found.append(problem("mysql-load", "critical" if share >= 95 else "warning",
                                     f"{name}: MySQL uses {my['used']:.0f} of {my['limit']:.0f} connections"))
            bad, mins = my["aborted"] - was.get("aborted", my["aborted"]), (my["uptime"] - was.get("uptime", my["uptime"])) / 60
            if not restarted and mins > 0 and bad / mins >= 60:
                found.append(problem("mysql-logins", "warning", f"{name}: MySQL rejects {bad / mins:.0f} logins a minute"))
            new["mysql"] = my
        if new != old:
            self.facts.set(key, new)
        return found

    def collect(self):
        h, problems, notes = self.host, [], []
        with ThreadPoolExecutor(8) as pool:
            f_ping = pool.submit(ping, h["address"])
            f_sys = pool.submit(self.measure) if h.get("node_exporter") or h.get("ssh") else None
            f_checks = [pool.submit(run_check, h["address"], c) for c in h["checks"]]
            ms, loss = f_ping.result()
            checks = [f.result() for f in f_checks]
            system = None
            try:
                system = f_sys.result() if f_sys else None
            except Exception as e:
                self.system = None
                system_error = str(e) if isinstance(e, remote.RemoteError) else f"node_exporter: {type(e).__name__}"
            else:
                system_error = None
        up = ms is not None or system is not None or any(c["ok"] for c in checks)
        snap = {"up": up, "latency": ms, "loss": loss, "checks": checks, "system": system,
                "notes": notes,
                "metrics": {"up": int(up), "latency": ms} | {
                    "mysql_connections": c["mysql"]["used"] for c in checks if c.get("mysql")}}
        if not up:
            msg = f"{h['name']} ({h['address']}) is not answering"
            return snap | {"notes": [], "status": "down", "summary": "Not answering ping or any check",
                           "problems": [problem("down", "critical", msg)]}

        name = h["name"]
        if ms is not None and loss >= 34:
            problems.append(problem("loss", "warning", f"{name}: {loss:.0f}% of pings are lost"))
        for c in checks:
            if c["ok"] is False:
                problems.append(problem(f"check:{c['name']}", "critical",
                                        f"{name}: {c['name']} on port {c['port']} failed. {c['detail']}"))
        problems += self.changes(system, checks)
        if system:
            snap["metrics"] |= {k: system[k] for k in ("cpu", "memory", "rx", "tx")}
            readings = [("cpu", "CPU", system["cpu"], "cpu"), ("memory", "memory", system["memory"], "memory")]
            readings += [(f"disk:{d['device']}", f"disk {d['mount']}", d["percent"], "disk")
                         for d in system["disks"]]
            if system["disks"]:
                snap["metrics"]["disk"] = system["disks"][0]["percent"]
            for key, label, value, kind in readings:
                for level in ("critical", "warning"):
                    if value is not None and value >= self.limits[kind][level]:
                        problems.append(problem(key, level, f"{name}: {label} is {value:.0f}% used"))
                        break
        elif system_error:
            notes.append(f"No CPU, memory or disk readings. {system_error}")
            # It worked before, so losing it is news. Never having it is a setup step.
            if self.prev:
                problems.append(problem("metrics", "warning", f"{name}: CPU, memory and disk readings stopped"))
        status = worst(problems)
        if status == "ok" and not system:
            status = "limited"
        n = len(problems)
        summary = problems[0]["message"].removeprefix(name + ": ") + (f" (+{n - 1} more)" if n > 1 else "") \
            if n else "Answers ping; no system readings" if status == "limited" else "All checks pass"
        return snap | {"status": status, "summary": summary[0].upper() + summary[1:], "problems": problems}
