"""Runs commands through the system ssh client, using the keys in ~/.ssh/config."""
import contextlib
import os
import socket
import subprocess
import threading
import time

OPTIONS = ["-o", "StrictHostKeyChecking=yes", "-o", "NumberOfPasswordPrompts=1",
           "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=10",
           "-o", "ServerAliveCountMax=2"]
BACKOFF = 1800

ASKPASS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "askpass.sh")

_aliases = {}
_blocked = {}
_lock = threading.Lock()


class RemoteError(Exception):
    pass


class NotSetUp(RemoteError):
    """A credential is missing, so no login was attempted."""


def is_this_machine(address):
    """True when the address belongs to this machine, so checks on it need no SSH."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((address, 0))
        return True
    except OSError:
        return False


def configure(aliases):
    _aliases.clear()
    for name, a in aliases.items():
        _aliases[name] = a | {"local": is_this_machine(a.get("host") or name)}


def _is_local(alias):
    return not alias or (_aliases.get(alias) or {}).get("local", False)


def _command(alias, *extra):
    """ssh command line. Anything config.yaml leaves out comes from ~/.ssh/config."""
    a = _aliases.get(alias) or {}
    cmd = ["ssh", *OPTIONS, *extra]
    if a.get("user"):
        cmd += ["-l", a["user"]]
    if a.get("port"):
        cmd += ["-p", str(int(a["port"]))]
    key = os.environ.get("SSH_KEY_FILE") or a.get("key")
    if key:
        cmd += ["-i", os.path.expanduser(key), "-o", "IdentitiesOnly=yes"]
    return cmd + [a.get("host") or alias]


def _environment(alias):
    """ssh asks askpass.sh for the password; it never appears in a command line."""
    env = dict(os.environ)
    for secret in ("FORTIGATE_TOKEN", "AWS_SECRET_ACCESS_KEY", "FORTIGATE_PASSWORD"):
        env.pop(secret, None)
    var = (_aliases.get(alias) or {}).get("password_env")
    if var and not os.environ.get(var):
        raise NotSetUp(f"Add {var} to .env: {alias} asks for a password after your key.")
    env["INFRADASH_SSH_PASSWORD"] = os.environ.get(var, "") if var else ""
    env["SSH_ASKPASS"], env["SSH_ASKPASS_REQUIRE"] = ASKPASS, "force"
    return env


def _guard(alias):
    with _lock:
        until, why = _blocked.get(alias, (0, ""))
    if until > time.time():
        raise RemoteError(f"{why} Trying again in {int((until - time.time()) / 60) + 1} min,"
                          " or when you press Check now.")


def _failed(alias, stderr):
    last = (stderr.strip().splitlines() or ["no output"])[-1]
    if "Permission denied" in stderr or "Host key verification failed" in stderr:
        # Repeated refused logins can get this machine banned by fail2ban, so stop asking.
        why = f"SSH to {alias} was refused: {last}."
        with _lock:
            _blocked[alias] = (time.time() + BACKOFF, why)
        raise RemoteError(why)
    raise RemoteError(f"SSH to {alias} failed: {last}")


def retry_now():
    with _lock:
        _blocked.clear()


def run(alias, script, timeout=40):
    """Run a bash script. An alias for this machine runs it directly. Returns (exit code, stdout, stderr)."""
    env, local = None, _is_local(alias)
    if not local:
        env = _environment(alias)
        _guard(alias)
        cmd = [*_command(alias), "bash -s"]
    else:
        cmd = ["bash", "-s"]
    try:
        p = subprocess.run(cmd, input=script, capture_output=True, text=True, errors="replace",
                           timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise RemoteError(f"Command on {alias or 'this machine'} took longer than {timeout}s")
    if not local and p.returncode == 255:
        _failed(alias, p.stderr)
    return p.returncode, p.stdout, p.stderr


@contextlib.contextmanager
def tunnel(alias, host, port):
    """Yield a (host, port) that reaches host:port from alias. Connects directly from this machine."""
    if _is_local(alias):
        yield host, port
        return
    env = _environment(alias)
    _guard(alias)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        local = s.getsockname()[1]
    p = subprocess.Popen(_command(alias, "-o", "ExitOnForwardFailure=yes", "-N",
                                  "-L", f"127.0.0.1:{local}:{host}:{port}"),
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE, text=True, env=env)
    try:
        deadline = time.time() + 12
        while True:
            if p.poll() is not None:
                _failed(alias, p.stderr.read())
            try:
                socket.create_connection(("127.0.0.1", local), 1).close()
                break
            except OSError:
                if time.time() > deadline:
                    raise RemoteError(f"SSH tunnel through {alias} did not open")
                time.sleep(0.2)
        yield "127.0.0.1", local
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
