"""Read-only access to the Prometheus API. Addresses are built here, never taken from the browser."""
import math
import time

import requests

MAX_SERIES, POINTS = 60, 300


class PromError(Exception):
    pass


class Prometheus:
    def __init__(self, cfg):
        self.urls = [u.rstrip("/") for u in (cfg or {}).get("urls") or []]
        self.down = {}  # address: when to try it again

    def reply(self, path, params):
        """The first server in the list that answers. Later ones are for when the earlier ones are down."""
        waiting = [u for u in self.urls if self.down.get(u, 0) > time.time()]
        for url in [u for u in self.urls if u not in waiting] or waiting:
            try:
                return requests.get(f"{url}/api/v1/{path}", params=params, timeout=(4, 30))
            except requests.ConnectionError:  # includes a connection that times out
                self.down[url] = time.time() + 60
            except requests.RequestException as e:
                raise PromError(f"Prometheus did not answer ({type(e).__name__})")
        raise PromError("Prometheus does not answer on " + " or ".join(u.split("//")[-1] for u in self.urls))

    def get(self, path, **params):
        if not self.urls:
            raise PromError("Set prometheus.urls in config.yaml")
        r = self.reply(path, params)
        try:
            body = r.json()
        except ValueError:
            raise PromError(f"Prometheus answered with error {r.status_code}")
        if body.get("status") != "success":
            raise PromError(body.get("error", f"Prometheus answered with error {r.status_code}")[:400])
        return body["data"]

    def instant(self, query):
        d = self.get("query", query=query, timeout="20s")
        if d["resultType"] in ("scalar", "string"):
            return {"series": [{"labels": {}, "value": number(d["result"][1])}], "total": 1}
        if d["resultType"] == "matrix":
            raise PromError("This query returns a range. Wrap it in rate(), avg_over_time() or similar.")
        return {"series": [{"labels": s["metric"], "value": number(s["value"][1])} for s in d["result"][:500]],
                "total": len(d["result"])}

    def range(self, query, start, end, server=""):
        step = max(15, math.ceil((end - start) / POINTS / 15) * 15)
        start = start // step * step
        times = list(range(int(start), int(end) + 1, step))
        d = self.get("query_range", query=query, start=times[0], end=times[-1], step=step, timeout="20s")
        place, series = {t: i for i, t in enumerate(times)}, []
        for s in d["result"]:
            if server and s["metric"].get("server") != server:
                continue
            values = [None] * len(times)
            for t, v in s["values"]:
                if int(t) in place:
                    values[place[int(t)]] = number(v)
            series.append({"labels": s["metric"], "values": values})
        # Largest latest value first: the series people usually look for.
        series.sort(key=lambda s: -(next((v for v in reversed(s["values"]) if v is not None), None) or 0))
        return {"times": times, "step": step, "series": series[:MAX_SERIES], "total": len(series)}

    def metrics(self):
        about = self.get("metadata")
        return [{"name": n, "help": about.get(n, [{}])[0].get("help", ""), "type": about.get(n, [{}])[0].get("type", "")}
                for n in self.get("label/__name__/values")]

    def targets(self):
        return [{"job": t["labels"].get("job"), "server": t["labels"].get("server"), "url": t["scrapeUrl"], "health": t["health"], "error": t["lastError"][:300],
                 "seconds": t["lastScrapeDuration"], "last": t["lastScrape"]} for t in self.get("targets", state="active")["activeTargets"]]

    def rules(self):
        return [{"group": g["name"], "name": r["name"], "type": r["type"], "state": r.get("state"), "query": r["query"],
                 "health": r.get("health")} for g in self.get("rules")["groups"] for r in g["rules"]]

    def status(self):
        build, run, tsdb = self.get("status/buildinfo"), self.get("status/runtimeinfo"), self.get("status/tsdb")
        return {"version": build["version"], "retention": run["storageRetention"], "started": run["startTime"],
                "series": tsdb["headStats"]["numSeries"], "biggest": tsdb["seriesCountByMetricName"]}


def number(v):
    v = float(v)
    return v if math.isfinite(v) else None
