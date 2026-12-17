"""Each collector returns a snapshot dict:

status    ok | warning | critical | down | limited | setup
summary   one sentence for people
problems  [{key, severity, message}] -> alerts
metrics   {name: number} -> history
plus whatever its part of the page needs.

"limited" means reachable but not measured; "setup" means credentials are missing.
"""


def problem(key, severity, message):
    return {"key": key, "severity": severity, "message": message}


def worst(problems):
    levels = {p["severity"] for p in problems}
    return "critical" if "critical" in levels else "warning" if levels else "ok"


def event(key, severity, message):
    """Something that happened and is over, such as a crash. Its alert stays until someone handles it."""
    return problem(key, severity, message) | {"sticky": True}
