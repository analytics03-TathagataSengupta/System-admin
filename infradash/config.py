import ipaddress
import os
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]*$")


class ConfigError(Exception):
    pass


def load_env(path):
    """Read KEY=value lines into the environment; real variables win."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def _name(value, what):
    """Names reach ssh/systemctl argument lists, so they must never look like options."""
    if not NAME.match(str(value)):
        raise ConfigError(f"{what}: {value!r} is not a valid name")


def load(path=None):
    load_env(ROOT / ".env")
    path = Path(path or os.environ.get("INFRADASH_CONFIG") or ROOT / "config.yaml")
    cfg = yaml.safe_load(path.read_text())
    cfg["ssh"] = {k: v or {} for k, v in (cfg.get("ssh") or {}).items()}
    for alias, a in cfg["ssh"].items():
        _name(alias, "ssh")
        for field in ("user", "host"):
            if a.get(field):
                _name(a[field], f"ssh {field}")
    ids = set()
    for h in cfg["hosts"]:
        _name(h["id"], "host id")
        _name(h["address"], "host address")
        if h["id"] in ids:
            raise ConfigError(f"duplicate host id {h['id']}")
        ids.add(h["id"])
        h.setdefault("checks", [])
        for field in ("services", "watch", "vms", "ignore_failed", "ignore_containers"):
            h[field] = h.get(field) or []
        for s in h["services"] + h["watch"]:
            _name(s, "service")
        if h.get("ssh"):
            _name(h["ssh"], "ssh")
        elif h["services"] or h["watch"] or h["vms"]:
            raise ConfigError(f"{h['id']}: services, watch and vms need ssh to be set")
    for h in cfg["hosts"]:
        if h.get("standby_for") and (h["standby_for"] not in ids or h["standby_for"] == h["id"]):
            raise ConfigError(f"{h['id']}: standby_for must be the id of another host")
    net = cfg["internet"]
    if net["mode"] not in ("ssh", "local"):
        raise ConfigError("internet.mode must be ssh or local")
    for t in [net["gateway"], net["dns_name"], *net["ping_targets"]]:
        _name(t, "internet target")
    if net["mode"] == "ssh":
        _name(net["via_ssh"], "internet.via_ssh")
    cfg["backups"]["jobs"] = cfg["backups"].get("jobs") or []
    for j in cfg["backups"]["jobs"]:
        _name(j["ssh"], "backup ssh")
        if bool(j.get("unit")) == bool(j.get("path")):
            raise ConfigError(f"backup {j['name']}: give either unit or path")
        if j.get("unit"):
            _name(j["unit"], "backup unit")
    if cfg["aws"].get("via_ssh"):
        _name(cfg["aws"]["via_ssh"], "aws.via_ssh")
    cfg["aws"]["managed_instances"] = cfg["aws"].get("managed_instances") or []
    for n in cfg["security"]["trusted_networks"]:
        ipaddress.ip_network(n)
    door = cfg["frontdoor"] = cfg.get("frontdoor") or {}
    if door.get("via_ssh"):
        _name(door["via_ssh"], "frontdoor.via_ssh")
    for s in door.get("extra_sites") or []:
        _name(s["host"], "frontdoor site")
    base = os.environ.get("INFRADASH_BASE_PATH", cfg["server"].get("base_path") or "")
    if base and not re.fullmatch(r"(/[A-Za-z0-9_-]+)+", base):
        raise ConfigError("server.base_path must look like /infra")
    cfg["server"]["base_path"] = base
    cfg["server"]["host"] = os.environ.get("INFRADASH_HOST") or cfg["server"]["host"]
    cfg["data_dir"] = Path(os.environ.get("INFRADASH_DATA") or ROOT / "data")
    return cfg
