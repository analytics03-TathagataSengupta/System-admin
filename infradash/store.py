import json
import sqlite3
import threading
import time


SCHEMA = """
CREATE TABLE IF NOT EXISTS samples(source TEXT, metric TEXT, ts INTEGER, value REAL);
CREATE INDEX IF NOT EXISTS samples_i ON samples(source, metric, ts);
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, key TEXT, source TEXT, severity TEXT, message TEXT,
  opened_at INTEGER, closed_at INTEGER, acked_at INTEGER, acked_by TEXT, sticky INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS facts(key TEXT PRIMARY KEY, value TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS alerts_open ON alerts(key) WHERE closed_at IS NULL;
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts INTEGER, user TEXT, ip TEXT, action TEXT, target TEXT,
  ok INTEGER, detail TEXT);
"""


class Store:
    """One SQLite connection behind a lock: a few writes a second at most."""

    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def _rows(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def _write(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args)

    def add_samples(self, source, ts, metrics):
        rows = [(source, m, int(ts), float(v)) for m, v in metrics.items() if v is not None]
        with self.lock, self.db:
            self.db.executemany("INSERT INTO samples VALUES(?,?,?,?)", rows)

    def history(self, source, metrics, seconds, bucket, now=None):
        """Averages per bucket. Buckets with no samples are None, so outages show as gaps."""
        end = int(now or time.time()) // bucket * bucket
        start = end - seconds
        times = list(range(start, end + 1, bucket))
        out = {"times": times, "series": {}}
        for m in metrics:
            got = {r["b"]: r["v"] for r in self._rows(
                "SELECT ts/?*? AS b, AVG(value) AS v FROM samples"
                " WHERE source=? AND metric=? AND ts>=? GROUP BY b",
                (bucket, bucket, source, m, start))}
            out["series"][m] = [got.get(t) for t in times]
        return out

    def availability(self, source, seconds):
        r = self._rows("SELECT AVG(value) v, COUNT(*) n FROM samples"
                       " WHERE source=? AND metric='up' AND ts>=?",
                       (source, int(time.time()) - seconds))[0]
        return {"percent": None if r["v"] is None else r["v"] * 100, "checks": r["n"]}

    def prune(self, days):
        cutoff = int(time.time()) - days * 86400
        self._write("DELETE FROM samples WHERE ts<?", (cutoff,))
        self._write("DELETE FROM alerts WHERE closed_at<?", (cutoff - 76 * 86400,))

    # alerts
    def open_alerts(self):
        return self._rows("SELECT * FROM alerts WHERE closed_at IS NULL"
                          " ORDER BY severity='critical' DESC, opened_at DESC")

    def recent_alerts(self, limit=50):
        return self._rows("SELECT * FROM alerts WHERE closed_at IS NOT NULL"
                          " ORDER BY closed_at DESC LIMIT ?", (limit,))

    def open_alert(self, key, source, severity, message, sticky=False):
        self._write("INSERT INTO alerts(key,source,severity,message,opened_at,sticky)"
                    " VALUES(?,?,?,?,?,?)", (key, source, severity, message, int(time.time()), int(sticky)))

    def update_alert(self, key, severity, message, escalated):
        # A worsening problem needs looking at again, so it drops its acknowledgement.
        clear = ", acked_at=NULL, acked_by=NULL" if escalated else ""
        self._write(f"UPDATE alerts SET severity=?, message=?{clear}"
                    " WHERE key=? AND closed_at IS NULL", (severity, message, key))

    def close_alert(self, key):
        self._write("UPDATE alerts SET closed_at=? WHERE key=? AND closed_at IS NULL",
                    (int(time.time()), key))

    def ack_alert(self, alert_id, user):
        """An event is over already, so acknowledging it also closes it."""
        now = int(time.time())
        return self._write("UPDATE alerts SET acked_at=?, acked_by=?, closed_at=CASE WHEN sticky THEN ? END"
                           " WHERE id=? AND closed_at IS NULL AND acked_at IS NULL",
                           (now, user, now, alert_id)).rowcount > 0

    # facts: what the last check saw, so a restart of the dashboard misses nothing
    def get(self, key):
        r = self._rows("SELECT value FROM facts WHERE key=?", (key,))
        return json.loads(r[0]["value"]) if r else None

    def set(self, key, value):
        self._write("INSERT INTO facts VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, json.dumps(value)))

    # audit
    def audit(self, user, ip, action, target, ok, detail=""):
        self._write("INSERT INTO audit(ts,user,ip,action,target,ok,detail) VALUES(?,?,?,?,?,?,?)",
                    (int(time.time()), user, ip, action, target, int(ok), detail[:500]))

    def audit_log(self, limit=100):
        return self._rows("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
