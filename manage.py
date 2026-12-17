#!/usr/bin/env python3
"""python3 manage.py run            start the dashboard
python3 manage.py user NAME      add a user or change their password
python3 manage.py remove NAME    remove a user"""
import getpass
import json
import os
import sys

from werkzeug.security import generate_password_hash

from infradash import config
from infradash.web import private_write


def main(args):
    if args not in (["run"],) and not (len(args) == 2 and args[0] in ("user", "remove")):
        sys.exit(__doc__)
    cfg = config.load()
    data = cfg["data_dir"]
    data.mkdir(parents=True, exist_ok=True)
    if args[0] == "run":
        s = cfg["server"]
        # One worker: the poller lives inside it, and a second would poll everything twice.
        os.execvp(sys.executable, [sys.executable, "-m", "gunicorn", "--workers", "1", "--threads", "8",
                                   "--bind", f"{s['host']}:{s['port']}", "infradash.web:create_app()"])
    path = data / "users.json"
    users = json.loads(path.read_text()) if path.exists() else {}
    if args[0] == "remove":
        if not users.pop(args[1], None):
            sys.exit("No such user")
    else:
        password = getpass.getpass("New password (12 characters or more): ")
        if len(password) < 12:
            sys.exit("Too short, nothing changed")
        if password != getpass.getpass("Again: "):
            sys.exit("They differ, nothing changed")
        users[args[1]] = generate_password_hash(password)
    private_write(path, json.dumps(users, indent=1))
    print("Saved")


if __name__ == "__main__":
    os.chdir(config.ROOT)
    main(sys.argv[1:])
