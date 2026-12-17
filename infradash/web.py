import hmac
import json
import os
import secrets
import threading
import time
from datetime import timedelta
from functools import wraps

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from . import actions, awscli, config, diag, remote
from .monitor import Monitor
from .prom import PromError, Prometheus
from .store import Store

RANGES = {"1h": (3600, 60), "6h": (21600, 300), "24h": (86400, 900), "7d": (604800, 3600)}
METRICS = ("cpu", "memory", "disk", "rx", "tx", "latency", "loss", "mysql_connections", "ssh_failures", "attacks",
           "sites_up", "site_ms")
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def private_write(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


class Throttle:
    """Five wrong passwords from one address lock it out for five minutes."""
    LIMIT, WINDOW = 5, 300

    def __init__(self):
        self.fails, self.lock = {}, threading.Lock()

    def _recent(self, ip):
        return [t for t in self.fails.get(ip, []) if t > time.time() - self.WINDOW]

    def blocked(self, ip):
        with self.lock:
            return len(self._recent(ip)) >= self.LIMIT

    def fail(self, ip):
        with self.lock:
            self.fails = {k: r for k in self.fails if (r := self._recent(k))}
            self.fails[ip] = self._recent(ip) + [time.time()]

    def clear(self, ip):
        with self.lock:
            self.fails.pop(ip, None)


class Under:
    """Serve the app under a path such as /infra, behind a proxy that keeps the path."""

    def __init__(self, app, base):
        self.app, self.base = app, base

    def __call__(self, env, start_response):
        path = env.get("PATH_INFO", "")
        if path == self.base or path.startswith(self.base + "/"):
            env["SCRIPT_NAME"], env["PATH_INFO"] = self.base, path[len(self.base):] or "/"
        return self.app(env, start_response)


def create_app(cfg=None, start=True):
    cfg = cfg or config.load()
    data = cfg["data_dir"]
    data.mkdir(parents=True, exist_ok=True)
    data.chmod(0o700)
    secret = data / "secret_key"
    if not secret.exists():
        private_write(secret, secrets.token_hex(32))
    store = Store(data / "infradash.db")
    monitor = Monitor(cfg, store)
    throttle = Throttle()
    prom = Prometheus(cfg.get("prometheus"))

    app = Flask(__name__)
    app.config.update(SECRET_KEY=secret.read_text(), SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_NAME="infradash", SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=12), MAX_CONTENT_LENGTH=64 * 1024)
    base = cfg.get("server", {}).get("base_path", "")
    if base:
        # The proxy is the only client, so its word on the visitor's address is taken.
        app.config.update(SESSION_COOKIE_PATH=base + "/", SESSION_COOKIE_SECURE=True)
        app.wsgi_app = ProxyFix(Under(app.wsgi_app, base), x_for=1, x_proto=1)
    app.monitor, app.store = monitor, store

    def users():
        path = data / "users.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def stamp(password_hash):
        return password_hash[-16:]  # changing a password ends its sessions

    def login_required(view):
        @wraps(view)
        def inner(*a, **kw):
            g.user = session.get("user")
            known = users().get(g.user or "")
            if not known or session.get("stamp") != stamp(known):
                session.clear()
                if request.path.startswith("/api/"):
                    return jsonify(error="Signed out"), 401
                return redirect(url_for("login"))
            if request.method == "POST" and not hmac.compare_digest(
                    request.headers.get("X-CSRF-Token", "").encode(), session["csrf"].encode()):
                return jsonify(error="This page is out of date. Reload it."), 403
            return view(*a, **kw)
        return inner

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
            " frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        if not request.path.startswith("/static/"):
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.route("/login", methods=["GET", "POST"])
    def login():
        known, error, code = users(), None, 200
        if request.method == "POST":
            ip, name = request.remote_addr, request.form.get("user", "")
            if throttle.blocked(ip):
                error, code = "Too many wrong passwords. Wait five minutes.", 429
            else:
                # Hash even for unknown names so timing does not reveal which exist.
                good = check_password_hash(known.get(name, DUMMY_HASH), request.form.get("password", ""))
                if good and name in known:
                    throttle.clear(ip)
                    session.clear()
                    session.permanent = True
                    session.update(user=name, stamp=stamp(known[name]), csrf=secrets.token_hex(16))
                    store.audit(name, ip, "Signed in", "", True)
                    return redirect(url_for("index"))
                throttle.fail(ip)
                store.audit(name[:60], ip, "Sign-in failed", "", False)
                error, code = "Wrong user name or password.", 401
        return render_template("login.html", error=error, no_users=not known), code

    @app.post("/api/logout")
    @login_required
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/")
    @login_required
    def index():
        return render_template("index.html", csrf=session["csrf"], user=g.user,
                               gateway=cfg["internet"]["gateway"],
                               relay=next((h["id"] for h in cfg["hosts"] if h.get("ssh") and
                                           h["ssh"] == cfg["internet"].get("via_ssh")), ""), region=cfg["aws"]["region"],
                               checks=diag.menu(), door=cfg.get("frontdoor") or {}, base=request.script_root, prometheus=next(iter(prom.urls), ""),
                               servers=(cfg.get("prometheus") or {}).get("servers") or {})

    @app.get("/healthz")
    def healthz():
        return jsonify(ok=True)

    @app.get("/api/state")
    @login_required
    def state():
        return jsonify(monitor.state())

    @app.get("/api/history")
    @login_required
    def history():
        source, span = request.args.get("source"), request.args.get("range", "24h")
        metrics = request.args.get("metrics", "").split(",")
        if source not in monitor.sources or span not in RANGES or not set(metrics) <= set(METRICS):
            abort(400)
        return jsonify(store.history(source, metrics, *RANGES[span]))

    @app.get("/api/activity")
    @login_required
    def activity():
        return jsonify(alerts=store.recent_alerts(), audit=store.audit_log())

    @app.get("/api/prom/<what>")
    @login_required
    def prometheus(what):
        q = request.args.get("query", "").strip()
        try:
            if what in ("metrics", "targets", "rules", "status"):
                return jsonify(getattr(prom, what)())
            if what not in ("instant", "range") or not q or len(q) > 4000:
                abort(400)
            if what == "instant":
                return jsonify(prom.instant(q))
            start, end = (request.args.get(k, type=float) for k in ("start", "end"))
            if start is None or end is None or not 60 <= end - start <= 90 * 86400:
                abort(400)
            return jsonify(prom.range(q, start, end, request.args.get("server", "")))
        except PromError as e:
            return jsonify(error=str(e)), 502

    @app.post("/api/aws")
    @login_required
    def aws_command():
        body = request.get_json(silent=True)
        command = str(body.get("command", ""))[:4000] if isinstance(body, dict) else ""
        try:
            result = awscli.run(cfg["aws"], awscli.parse(command))
        except awscli.Refused as e:
            return jsonify(error=str(e)), 400
        except (awscli.AwsError, remote.RemoteError, RuntimeError) as e:
            store.audit(g.user, request.remote_addr, "AWS command", command[:200], False, str(e))
            return jsonify(error=str(e)), 502
        store.audit(g.user, request.remote_addr, "AWS command", command[:200], True)
        return jsonify(result=result)

    @app.get("/api/logs")
    @login_required
    def logs():
        host, kind, name = (request.args.get(k, "") for k in ("host", "kind", "name"))
        source = monitor.sources.get(f"deep:{host}")
        lines = min(max(request.args.get("lines", 200, type=int), 10), 2000)
        if not source or kind not in ("container", "service"):
            abort(400)
        try:
            return jsonify(text=actions.logs(cfg, source.snapshot, host, kind, name, lines))
        except actions.ActionError as e:
            return jsonify(error=str(e)), 502

    @app.get("/api/diag")
    @login_required
    def diagnose():
        host = next((h for h in cfg["hosts"] if h["id"] == request.args.get("host") and h.get("ssh")), None)
        if not host or request.args.get("check") not in diag.CHECKS:
            abort(400)
        try:
            return jsonify(text=diag.run(host["ssh"], request.args["check"]))
        except remote.RemoteError as e:
            return jsonify(error=str(e)), 502

    @app.post("/api/check")
    @login_required
    def check():
        monitor.check_now()
        return jsonify(ok=True)

    @app.post("/api/alerts/<int:alert_id>/ack")
    @login_required
    def ack(alert_id):
        if not store.ack_alert(alert_id, g.user):
            return jsonify(error="That alert is already closed or acknowledged"), 409
        store.audit(g.user, request.remote_addr, "Acknowledged alert", str(alert_id), True)
        return jsonify(ok=True)

    @app.post("/api/actions")
    @login_required
    def act():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            abort(400)
        kind, target, op = (str(body.get(k, ""))[:120] for k in ("kind", "target", "op"))
        if not target or body.get("confirm") != target:
            return jsonify(error="The typed name does not match"), 400
        host = str(body.get("host", ""))[:120]
        where = f"{target} on {host}" if kind == "service" else target
        try:
            if kind == "service" and op == "restart":
                message = actions.restart_service(cfg, host, target)
            elif kind == "ec2":
                message = actions.ec2(cfg, target, op)
            else:
                abort(400)
        except actions.ActionError as e:
            store.audit(g.user, request.remote_addr, f"{kind} {op}", where, False, str(e))
            return jsonify(error=str(e)), 502
        store.audit(g.user, request.remote_addr, f"{kind} {op}", where, True, message)
        monitor.check_now()
        return jsonify(message=message)

    if start:
        monitor.start()
    return app
