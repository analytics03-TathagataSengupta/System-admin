"""Changes to real machines. Only targets listed in config.yaml are possible."""
import shlex

from . import awscli, remote
from .collectors.aws import change_instance


class ActionError(Exception):
    pass


def restart_service(cfg, host_id, service):
    host = next((h for h in cfg["hosts"] if h["id"] == host_id), None)
    if not host or service not in host["services"]:
        raise ActionError("That service is not listed in config.yaml")
    unit = shlex.quote(service)
    try:
        code, _, err = remote.run(
            host["ssh"], f"sudo -n systemctl restart -- {unit} && systemctl is-active -- {unit}\n", 90)
    except remote.RemoteError as e:
        raise ActionError(str(e))
    if code:
        raise ActionError(f"{service} did not restart: {err.strip()[-200:] or f'exit code {code}'}")
    return f"{service} restarted on {host['name']}"


def ec2(cfg, instance_id, op):
    if op not in ("start", "stop", "reboot"):
        raise ActionError("Unknown operation")
    if instance_id not in cfg["aws"]["managed_instances"]:
        raise ActionError("That instance is not listed under aws.managed_instances")
    try:
        change_instance(cfg["aws"], instance_id, op)
    except (RuntimeError, awscli.AwsError, remote.RemoteError) as e:
        raise ActionError(str(e))
    return f"AWS accepted the {op} request for {instance_id}"


def logs(cfg, snapshot, host_id, kind, name, lines):
    """Recent log text of a container or service that the last check saw on that server."""
    host = next((h for h in cfg["hosts"] if h["id"] == host_id), None)
    if not host or not host.get("ssh") or not snapshot:
        raise ActionError("No logs are available for that server")
    if kind == "container":
        found = next((a for a in snapshot.get("apps") or [] if a["name"] == name), None)
        script = found and f"docker logs --timestamps --tail {lines} {shlex.quote(found['id'])} 2>&1"
    else:
        found = next((s for s in snapshot.get("services") or [] if s["name"] == name), None)
        script = found and f"journalctl -q -u {shlex.quote(name + '.service')} -n {lines} --no-pager -o short-iso 2>&1"
    if not found:
        raise ActionError("That is not in the latest check")
    try:
        return remote.run(host["ssh"], script + " | tail -c 400000\n", 40)[1]
    except remote.RemoteError as e:
        raise ActionError(str(e))
