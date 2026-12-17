import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from werkzeug.security import generate_password_hash

from infradash import actions, awscli, diag, prom, remote
from infradash.collectors import aws, backups, deep, event, firewall, frontdoor, host, internet, problem
from infradash.monitor import Monitor
from infradash.store import Store
from infradash.web import create_app


def config(data):
    return {
        "data_dir": Path(data), "retention_days": 1, "ssh": {"box": {"password_env": "TEST_UNSET"}},
        "poll_seconds": {"hosts": 30, "deep": 120, "internet": 60, "aws": 300, "backups": 600},
        "thresholds": {k: {"warning": 80, "critical": 90} for k in ("cpu", "memory", "disk")},
        "hosts": [{"id": "a", "name": "A", "address": "192.0.2.1", "role": "r", "checks": [],
                   "ssh": "box", "services": ["nginx"], "watch": [], "vms": []}],
        "internet": {"mode": "ssh", "via_ssh": "box", "gateway": "192.0.2.9", "ping_targets": ["1.1.1.1"],
                     "dns_name": "example.com", "latency_warning_ms": 150, "loss_warning_percent": 10,
                     "fortigate": {"port": 443, "wan_interfaces": ["wan1"]}},
        "security": {"trusted_networks": ["10.0.0.0/8"], "ssh_failures": 5, "attack_burst": 1000},
        "aws": {"region": "ap-south-1", "via_ssh": None, "managed_instances": ["i-1"]}, "backups": {"jobs": []}}


class Collectors(unittest.TestCase):
    def test_disks_match_df_and_merge_bind_mounts(self):
        row = 'node_filesystem_%s_bytes{device="/dev/x",fstype="ext4",mountpoint="%s"} %s'
        text = "\n".join(row % (k, m, v) for m in ("/var/lib/docker", "/data")
                         for k, v in (("size", 100), ("free", 30), ("avail", 20)))
        d = host.disks(host.parse_metrics(text))
        self.assertEqual([(x["mount"], round(x["percent"], 1)) for x in d], [("/data", 77.8)])

    def test_disk_forecast(self):
        self.assertAlmostEqual(host.hours_until_full([(0, 10e9), (3600, 8e9)]), 4)
        self.assertIsNone(host.hours_until_full([(0, 10e9), (600, 8e9)]))
        self.assertIsNone(host.hours_until_full([(0, 8e9), (3600, 9e9)]))

    def test_ping_total_loss(self):
        self.assertEqual(host.parse_ping("3 packets transmitted, 0 received, 100% packet loss"), (None, 100.0))

    def test_ssh_metrics_script_runs_here(self):
        m = host.parse_metrics(remote.run(None, host.SSH_METRICS)[1])
        for name in ("node_cpu_seconds_total", "node_memory_MemAvailable_bytes", "node_filesystem_avail_bytes",
                     "node_network_transmit_bytes_total", "node_load15", "node_os_info"):
            self.assertIn(name, m)

    def test_probe_parsing_without_dns(self):
        text = "@@ping 1.1.1.1\n5 packets, 0% packet loss\nrtt = 1/20.5/30/1 ms\n@@dns\n"
        self.assertEqual(internet.parse_probe(text), ({"1.1.1.1": {"ms": 20.5, "loss": 0.0}}, None))

    def test_failed_sdwan_check_marks_the_line_down(self):
        with tempfile.TemporaryDirectory() as d:
            c = internet.InternetCollector(config(d)["internet"])
        out = "@@ping 192.0.2.9\n0% packet loss\n= 1/1/1/1 ms\n@@ping 1.1.1.1\n0% packet loss\n= 1/9/1/1 ms\n@@dns\n5\n"
        forti = c.forti.parse(1, {}, {"wan1": {"link": True, "alias": "(JIO)"}}, {}, {"g": {"wan1": {"status": "down"}}})
        with mock.patch.object(remote, "run", return_value=(0, out, "")), \
                mock.patch.object(c.forti, "collect", return_value=forti), \
                mock.patch.dict("os.environ", {"FORTIGATE_USER": "x"}):
            r = c.collect()
        self.assertEqual(r["problems"][0]["message"], "Internet line JIO (wan1) is down")

    def unit(self, body, uptime=10 ** 6):
        job = {"name": "n", "unit": "u.service", "max_age_hours": 2}
        return backups.judge_unit(job, "LoadState=loaded\n" + body, 100000, uptime)[1:]

    def test_backup_units(self):
        done = "ActiveState=inactive\nResult={}\nExecMainStartTimestamp=@{}\nExecMainExitTimestamp=@{}"
        self.assertEqual(self.unit(done.format("success", 98900, 99000)), (True, None))
        self.assertIs(self.unit(done.format("exit-code", 98900, 99000))[0], False)
        self.assertIs(self.unit(done.format("success", 100, 200))[0], False)
        never = "ActiveState=inactive\nResult=success\nExecMainExitTimestamp="
        self.assertIs(self.unit(never, 60)[0], None)
        self.assertIs(self.unit(never)[0], False)

    def test_backup_paths(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "it's a dump.sql").write_text("x" * 50)
            jobs = [(0, {"name": "a", "path": d, "max_age_hours": 1}),
                    (1, {"name": "b", "path": d, "max_age_hours": 1, "min_size_mb": 1}),
                    (2, {"name": "c", "path": d + "/none", "max_age_hours": 1})]
            r = backups.parse(jobs, remote.run(None, backups.script(jobs))[1], time.time())
        self.assertEqual([r[n]["ok"] for n in range(3)], [True, False, False])

    def aws(self, *answers):
        with mock.patch.object(awscli, "batch", side_effect=[list(answers[:3]), list(answers[3:])]):
            return aws.AwsCollector({"region": "x", "managed_instances": []}).collect()

    INSTANCES = {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "State": {"Name": "running"}, "Tags": [{"Key": "Name", "Value": "web"}]},
        {"InstanceId": "i-2", "State": {"Name": "stopped"}}]}]}

    def test_aws(self):
        r = self.aws(self.INSTANCES, {"InstanceStatuses": [{"InstanceId": "i-1", "InstanceStatus": {"Status": "impaired"},
                                                            "SystemStatus": {"Status": "ok"}}]},
                     {"MetricAlarms": [{"AlarmName": "hot", "StateValue": "ALARM",
                                        "StateUpdatedTimestamp": "2026-01-01T00:00:00+00:00"}]},
                     {"MetricDataResults": [{"Id": "q0", "Values": [42.0]}]})
        self.assertEqual({p["key"] for p in r["problems"]}, {"ec2:i-1", "alarm:hot"})
        self.assertEqual([i["cpu"] for i in r["instances"]], [42.0, None])

    def test_aws_with_few_permissions_still_lists_instances(self):
        no = awscli.AwsError("An error occurred (AccessDenied) when calling the DescribeAlarms operation: no")
        r = self.aws(self.INSTANCES, no, no, no)
        self.assertEqual((r["status"], len(r["instances"]), r["missing"][0]), ("ok", 2, "DescribeAlarms"))


class FrontDoor(unittest.TestCase):
    def answer(self, **change):
        lb = {"servers": [{"name": "prod", "address": "10.0.0.2", "in_service": True, "drained": False},
                          {"name": "standby", "address": "10.0.0.6", "in_service": False, "drained": False}]}
        parts = {"now": (1000, ""), "lb": (995, json.dumps(lb)), "prod": (990, "up"), "builder": (990, "up"),
                 "result": (1, "OK abc"), "pipeline": (990, '{"commits": [{"short": "a", "url": "javascript:x"}]}'),
                 "caddy": ("", "active"), "sites": ("", "site|a.example|/|prod|200 0.2 0|Jan  1 00:00:00 2027 GMT")} | change
        return frontdoor.judge(frontdoor.parse("\n".join(f"@@{k} {at}\n{body}" for k, (at, body) in parts.items())))

    def keys(self, **change):
        return [(p["key"], p["severity"]) for p in self.answer(**change)["problems"]]

    def test_healthy(self):
        r = self.answer()
        self.assertEqual((r["problems"], r["sites"][0]["ok"], r["commits"][0]["url"]), ([], True, None))

    def test_failures(self):
        self.assertEqual(self.keys(sites=("", "site|a.example|/|prod|502 0.2 0|")), [("site:a.example", "critical")])
        self.assertIn("no answer", self.answer(sites=("", "site|a.example|/|prod|000 10 1|"))["problems"][0]["message"])
        self.assertIn("not trusted", self.answer(sites=("", "site|a.example|/|prod|200 1 10|"))["problems"][0]["message"])
        self.assertEqual(self.keys(prod=(990, "down")), [("prod", "critical")])
        self.assertEqual(self.keys(result=(1, "FAILED abc")), [("build", "warning")])
        self.assertEqual(self.keys(lb=(100, '{"servers": [{"name": "p"}]}')), [("stale:lb", "warning"), ("none", "critical")])

    def test_script_is_valid_and_never_forces_a_name_onto_caddy(self):
        s = frontdoor.script([{"host": "a.example"}])
        self.assertEqual(remote.run(None, f"bash -n <<'END_OF_IT'\n{s}\nEND_OF_IT\n")[0::2], (0, ""))
        self.assertNotIn("--resolve", s)


class AwsCommands(unittest.TestCase):
    def test_reading_is_allowed(self):
        for c in ("aws ec2 describe-volumes", "ec2 describe-instances --instance-ids i-1 i-2 --query 'Reservations[]'",
                  "s3 ls s3://bucket/x", "sts get-caller-identity", "ec2 describe-vpcs --region=ap-south-1",
                  "cloudwatch get-metric-statistics --namespace AWS/EC2 --dimensions Name=InstanceId,Value=i-1"):
            awscli.parse(c)

    def test_everything_else_is_refused(self):
        for c in ("ec2 terminate-instances --instance-ids i-1", "s3 rm s3://b/x", "s3 cp s3://b/x /tmp/y", "ec2",
                  "s3api get-object --bucket b --key k out", "secretsmanager get-secret-value --secret-id x",
                  "ssm get-parameter --name x", "sts get-session-token", "lambda list-functions", "configure list",
                  "ec2 describe-instances --endpoint-url http://evil", "ec2 describe-instances --endp http://evil",
                  "ec2 describe-instances --profile x", "ec2 describe-instances --filters file:///etc/passwd",
                  "ec2 describe-instances --cli-input-json=file://x", "--debug ec2 describe-instances",
                  "ec2 describe-instances out.txt", "ec2 describe-volumes --output text", "ec2 'describe-x; id'", "ec2 'unclosed"):
            with self.assertRaises(awscli.Refused, msg=c):
                awscli.parse(c)

    def test_shell_characters_stay_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d, "aws")
            fake.write_text("#!/bin/sh\nprintf '{\"q\": \"%s\"}' \"$4\"\n")
            fake.chmod(0o755)
            with mock.patch.dict("os.environ", {"PATH": f"{d}:/usr/bin:/bin"}):
                r = awscli.run({"region": "r"}, awscli.parse("ec2 describe-volumes --query '$(id);`id`'"))
        self.assertEqual(r, {"q": "$(id);`id`"})


class Prom(unittest.TestCase):
    def test_range_fills_gaps_and_orders(self):
        p = prom.Prometheus({"urls": ["http://x"]})
        data = {"result": [{"metric": {"a": "1"}, "values": [[0, "1"], [30, "NaN"]]}, {"metric": {"a": "2"}, "values": [[60, "5"]]}]}
        with mock.patch.object(p, "get", return_value=data):
            r = p.range("q", 0, 60)
        self.assertEqual([s["values"] for s in r["series"]], [[None] * 4 + [5.0], [1.0] + [None] * 4])


    def test_one_server_only(self):
        p = prom.Prometheus({"urls": ["http://x"]})
        data = {"result": [{"metric": {"server": s}, "values": [[0, "1"]]} for s in ("db", "app")]}
        with mock.patch.object(p, "get", return_value=data):
            self.assertEqual([s["labels"]["server"] for s in p.range("q", 0, 60, "db")["series"]], ["db"])

    def test_next_address_when_the_first_is_down(self):
        p = prom.Prometheus({"urls": ["http://a", "http://b"]})
        asked = []

        def get(url, **kw):
            asked.append(url[:8])
            if url.startswith("http://a"):
                raise prom.requests.ConnectTimeout()
            return mock.Mock(json=lambda: {"status": "success", "data": 1})
        with mock.patch.object(prom.requests, "get", side_effect=get):
            self.assertEqual([p.get("x"), p.get("x")], [1, 1])
        self.assertEqual(asked, ["http://a", "http://b", "http://b"])


class Deep(unittest.TestCase):
    def line(self, cid, name, state, restarts=0, code=0, health="", policy="always", oom="false", fin="t1"):
        return f"{cid}|/{name}|{state}|{oom}|{restarts}|{code}|{health}|{policy}|{fin}|img"

    def apps(self, *lines, before=None):
        apps, problems, counts = deep.containers("\n".join(lines), before or {}, [])
        return {a["name"]: a["state"] for a in apps}, [p["message"] for p in problems], counts

    def test_blue_green(self):
        states, problems, _ = self.apps(self.line("1", "a-blue", "exited", code=137), self.line("2", "a-green", "running"),
                                        self.line("3", "b-blue", "exited", code=1), self.line("4", "b-green", "exited", code=1),
                                        self.line("5", "job", "exited", policy="no"))
        self.assertEqual(states, {"a": "running", "b": "down", "job": "stopped"})
        self.assertEqual(problems, ["container b is down (exit code 1)"])

    def test_container_crash_loop_and_single_crash(self):
        _, _, counts = self.apps(self.line("1", "a", "running", 10), self.line("2", "b", "running", 1))
        states, problems, _ = self.apps(self.line("1", "a", "running", 14), self.line("2", "b", "running", 2), before=counts)
        self.assertEqual(states["a"], "crash loop")
        self.assertEqual(problems, ["container a keeps crashing (14 restarts so far)", "container b crashed and restarted"])

    def test_container_out_of_memory_reported_once(self):
        _, _, counts = self.apps(self.line("1", "a", "running"))
        dead = self.line("1", "a", "running", oom="true", fin="t2")
        _, problems, counts = self.apps(dead, before=counts)
        self.assertIn("container a was killed for using too much memory", problems)
        self.assertEqual(self.apps(dead, before=counts)[1], [])

    def unit(self, name, active, sub="running", n=0):
        return f"Id={name}.service\nActiveState={active}\nSubState={sub}\nNRestarts={n}\nResult=success\nUnitFileState=enabled"

    def test_units(self):
        h = {"services": ["mysql"], "watch": ["gone"], "ignore_failed": ["noise"]}
        text = "\n\n".join([self.unit("mysql", "active", n=5), self.unit("loop", "activating", "auto-restart", 900),
                            self.unit("noise", "failed"), self.unit("fine", "active")])
        rows, problems, _ = deep.units(text, h, {"mysql": 4})
        self.assertEqual({p["key"]: p["severity"] for p in problems},
                         {"service-crash:mysql": "critical", "service:gone": "critical", "service:loop": "critical"})
        self.assertEqual({r["name"] for r in rows}, {"mysql", "gone", "loop"})

    def test_intrusion(self):
        log = ["Failed password for invalid user admin from 203.0.113.5 port 22 ssh2"] * 5 + [
            "Connection closed by authenticating user root 203.0.113.6 port 1 [preauth]",
            "Accepted password for me from 10.1.1.1 port 5 ssh2", "Accepted publickey for me from 198.51.100.7 port 5 ssh2"]
        n, problems = deep.intrusion("\n".join(log), ["10.0.0.0/8"], 5)
        self.assertEqual((n, [p["key"] for p in problems]), (6, ["ssh-attack:203.0.113.5", "ssh-login:me@198.51.100.7"]))

    def test_whole_script_runs_here_and_spots_a_new_account(self):
        h = {"id": "a", "name": "A", "services": [], "watch": [], "ssh": None}
        s = deep.sections(remote.run(None, deep.script(h, None), 60)[1])
        c = deep.DeepCollector(h, config("/tmp"), None)
        _, new = c.judge(s, {})
        s |= {"accounts": s["accounts"] + "\nintruder:0", "kernel": "Out of memory: Killed process 7 (mysqld) total-vm:1",
              "diskfull": "   3 mysqld", "mounts": "/mnt/gone", "killed": "  1 app.service: Failed with result 'core-dump'."}
        keys = {p["key"] for p in c.judge(s, new)[0]["problems"]}
        self.assertLessEqual({"accounts-added:intruder:0", "oom:mysqld", "nospace:mysqld", "mount:/mnt/gone", "unit-killed:app"}, keys)


class Databases(unittest.TestCase):
    def test_mysql_restart_and_refusals(self):
        with tempfile.TemporaryDirectory() as d:
            c = host.HostCollector({"id": "a", "name": "A"}, {}, Store(Path(d, "t.db")))
            my = {"used": 10, "limit": 100, "uptime": 1000, "aborted": 5, "peak": 20, "refused": 1}

            def keys(**change):
                return [p["key"] for p in c.changes(None, [{"mysql": my | change}])]
            self.assertEqual(keys(), [])
            self.assertEqual(keys(uptime=1030, refused=4, used=96), ["mysql-refused", "mysql-load"])
            self.assertEqual(keys(uptime=20, refused=0), ["mysql-restart"])

    def test_mssql_handshake(self):
        import socket, threading
        srv = socket.create_server(("127.0.0.1", 0))
        got = []

        def serve():
            s, _ = srv.accept()
            got.append(s.recv(512))
            s.sendall(bytes([4, 1, 0, 20, 0, 0, 1, 0, 0, 0, 6, 0, 6, 0xff, 15, 0, 0x07, 0xd0, 0, 0]))
            s.close()
        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(host.mssql_version(*srv.getsockname()), "15.0.2000")
        self.assertEqual(int.from_bytes(got[0][2:4], "big"), len(got[0]))
        srv.close()


class Firewall(unittest.TestCase):
    def test_threats(self):
        e = {"eventtime": 5e9, "srccountry": "X", "dstip": "1.1.1.1", "severity": "critical"}
        logs = [e | {"srcip": "8.8.8.1", "attack": "scan", "action": "clear_session", "count": 1500},
                e | {"srcip": "8.8.8.2", "attack": "worm", "action": "detected"},
                e | {"srcip": "192.168.1.5", "attack": "botnet", "action": "dropped"},
                e | {"srcip": "192.168.1.6", "eventtype": "scanerror", "action": "passthrough"}]
        rows, problems = firewall.threats(logs, [], 1000)
        self.assertEqual(len(rows), 3)
        self.assertEqual({p["key"] for p in problems}, {"burst:8.8.8.1", "passed:8.8.8.2:worm", "inside:192.168.1.5:botnet"})

    def test_settings_change_names_who_and_where(self):
        p = firewall.admin([{"logdesc": "Configuration changed", "level": "alert", "user": "system", "ui": "ssh(10.0.0.5)"}], [], 5)
        self.assertEqual([(x["severity"], x["message"]) for x in p],
                         [("warning", "system changed the FortiGate's settings through ssh(10.0.0.5)")])

    def test_rule_change_is_described(self):
        a = {"1": {"name": "web", "status": "disable"}}
        p = firewall.changes(a, {"1": {"name": "web", "status": "enable"}, "2": {"name": "new", "status": "enable"}}, "rule")
        self.assertEqual(sorted(x["message"] for x in p), ["Firewall rule added: new", "Firewall rule web changed: status disable → enable"])


class Alerts(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.store = Store(Path(self.dir.name, "t.db"))
        self.m = Monitor(config(self.dir.name), self.store)
        self.s = self.m.sources["host:a"]

    def poll(self, *problems, status="ok"):
        self.s.collect = lambda: {"status": status, "summary": "", "metrics": {"up": 1}, "problems": list(problems)}
        self.m.poll(self.s)
        return [(a["severity"], a["acked_by"]) for a in self.store.open_alerts()]

    def test_needs_two_polls_to_open_and_to_close(self):
        p = problem("cpu", "warning", "hot")
        self.assertEqual(self.poll(p), [])
        self.assertEqual(self.poll(), [])
        self.assertEqual(self.poll(p), [])
        self.assertEqual(len(self.poll(p)), 1)
        self.assertEqual(len(self.poll()), 1)
        self.assertEqual(self.poll(), [])

    def test_getting_worse_drops_the_acknowledgement(self):
        self.poll(problem("cpu", "warning", "hot")); self.poll(problem("cpu", "warning", "hot"))
        self.store.ack_alert(1, "me")
        self.assertEqual(self.poll(problem("cpu", "warning", "hotter")), [("warning", "me")])
        self.assertEqual(self.poll(problem("cpu", "critical", "hottest")), [("critical", None)])

    def test_other_alerts_stay_open_while_blind(self):
        p = problem("disk", "critical", "full")
        self.poll(p); self.poll(p)
        down = problem("down", "critical", "gone")
        for _ in range(3):
            n = len(self.poll(down, status="down"))
        self.assertEqual(n, 2)

    def test_an_event_alerts_at_once_and_stays_until_handled(self):
        self.assertEqual(len(self.poll(event("crash", "critical", "x"))), 1)
        for _ in range(4):
            self.assertEqual(len(self.poll()), 1)
        self.store.ack_alert(1, "me")
        self.assertEqual(self.poll(), [])
        self.assertEqual(len(self.poll(event("crash", "critical", "again"))), 1)

    def test_collector_crash_is_unknown_not_ok(self):
        self.s.collect = mock.Mock(side_effect=RuntimeError("boom"))
        self.m.poll(self.s)
        self.assertEqual(self.s.snapshot["status"], "unknown")

    def test_mail_groups_critical_alerts_only(self):
        m = self.m
        m.mailer = "/bin/mailer"
        m.notify("WARNING: w"), m.notify("CRITICAL: disk full", True), m.notify("CRITICAL: mysql down", True)
        with mock.patch("infradash.monitor.subprocess.run") as run:
            self.assertTrue(m.send_mail())
            self.assertFalse(m.send_mail())
        run.assert_called_once()
        self.assertIn("Infra dashboard: disk full and 1 more", run.call_args[0][0])
        self.assertNotIn("WARNING", run.call_args[1]["input"])

    def test_standby_is_fine_until_it_is_needed(self):
        c = config(self.dir.name)
        c["hosts"].append(c["hosts"][0] | {"id": "b", "name": "B", "standby_for": "a", "ssh": None})
        m = Monitor(c, self.store)
        main, spare = m.sources["host:a"], m.sources["host:b"]
        down = {"status": "down", "summary": "", "metrics": {"up": 0}, "problems": [problem("down", "critical", "x")]}
        spare.collect = lambda: dict(down)
        main.snapshot = {"status": "ok"}
        m.poll(spare); m.poll(spare)
        self.assertEqual((spare.snapshot["status"], self.store.open_alerts()), ("standby", []))
        main.snapshot = {"status": "down"}
        m.poll(spare); m.poll(spare)
        self.assertIn("has not started", self.store.open_alerts()[0]["message"])

    def test_history_gap(self):
        self.store.add_samples("s", 1000, {"up": 1}); self.store.add_samples("s", 1180, {"up": 0})
        self.assertEqual(self.store.history("s", ["up"], 180, 60, now=1180)["series"]["up"], [1, None, None, 0])


class Web(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        Path(self.dir.name, "users.json").write_text(json.dumps({"me": generate_password_hash("correct horse")}))
        self.app = create_app(config(self.dir.name), start=False)
        self.c = self.app.test_client()

    def login(self, password="correct horse"):
        return self.c.post("/login", data={"user": "me", "password": password})

    def post(self, path, body, token=None):
        if token is None:
            with self.c.session_transaction() as s:
                token = s["csrf"]
        return self.c.post(path, json=body, headers={"X-CSRF-Token": token})

    def test_everything_needs_login(self):
        for path in ("/api/state", "/api/history", "/api/activity"):
            self.assertEqual(self.c.get(path).status_code, 401)
        for path in ("/api/prom/metrics", "/api/logs", "/api/diag"):
            self.assertEqual(self.c.get(path).status_code, 401)
        for path in ("/api/actions", "/api/aws", "/api/check"):
            self.assertEqual(self.c.post(path, json={}).status_code, 401)
        self.assertEqual(self.c.get("/").status_code, 302)

    def test_under_a_path_behind_the_proxy(self):
        self.app = create_app(config(self.dir.name) | {"server": {"base_path": "/infra"}}, start=False)
        c = self.app.test_client()
        self.assertEqual(c.get("/infra/").headers["Location"], "/infra/login")
        r = c.post("/infra/login", data={"user": "me", "password": "correct horse"},
                   headers={"X-Forwarded-For": "10.0.0.9", "X-Forwarded-Proto": "https"})
        self.assertEqual(r.headers["Location"], "/infra/")
        self.assertIn("Path=/infra/", r.headers["Set-Cookie"])
        self.assertIn("Secure", r.headers["Set-Cookie"])
        self.assertEqual(self.app.store.audit_log()[0]["ip"], "10.0.0.9")

    def test_lockout(self):
        self.assertEqual([self.login("no").status_code for _ in range(6)], [401] * 5 + [429])
        self.assertEqual(self.login().status_code, 429)

    def test_password_change_ends_sessions(self):
        self.login()
        self.assertEqual(self.c.get("/api/state").status_code, 200)
        Path(self.dir.name, "users.json").write_text(json.dumps({"me": generate_password_hash("another one")}))
        self.assertEqual(self.c.get("/api/state").status_code, 401)

    def test_actions_are_guarded(self):
        self.login()
        ok = {"kind": "service", "op": "restart", "host": "a", "target": "nginx", "confirm": "nginx"}
        with mock.patch.object(remote, "run", return_value=(0, "active", "")) as run:
            self.assertEqual(self.post("/api/actions", ok, "wrong").status_code, 403)
            self.assertEqual(self.post("/api/actions", ok | {"confirm": "x"}).status_code, 400)
            self.assertEqual(self.post("/api/actions", ok | {"target": "ssh", "confirm": "ssh"}).status_code, 502)
            run.assert_not_called()
            self.assertEqual(self.post("/api/actions", ok).status_code, 200)
            run.assert_called_once()
        self.assertEqual([a["ok"] for a in self.app.store.audit_log()][:2], [1, 0])

    def test_logs_only_for_names_the_check_saw(self):
        snap = {"apps": [{"name": "web", "id": "abc"}], "services": []}
        with mock.patch.object(remote, "run", return_value=(0, "line", "")) as run:
            self.assertEqual(actions.logs(config(self.dir.name), snap, "a", "container", "web", 50), "line")
            with self.assertRaises(actions.ActionError):
                actions.logs(config(self.dir.name), snap, "a", "service", "x; id", 50)
            run.assert_called_once()

    def test_diagnostics_run_only_known_checks(self):
        self.login()
        with mock.patch.object(remote, "run", return_value=(0, "ok", "")) as run:
            for q in ("host=a&check=rm", "host=b&check=cpu", "host=a"):
                self.assertEqual(self.c.get("/api/diag?" + q).status_code, 400)
            run.assert_not_called()
            self.assertEqual(self.c.get("/api/diag?host=a&check=cpu").json, {"text": "ok"})

    def test_diagnostic_scripts_are_valid_shell(self):
        for name, (_, _, script) in diag.CHECKS.items():
            code, _, err = remote.run(None, f"bash -n <<'END_OF_CHECK'\n{diag.PRE}{script}\nEND_OF_CHECK\n")
            self.assertEqual((name, code, err), (name, 0, ""))

    def test_unlisted_instance_is_refused(self):
        with mock.patch.object(actions, "change_instance") as change:
            with self.assertRaises(actions.ActionError):
                actions.ec2(config(self.dir.name), "i-999", "stop")
            change.assert_not_called()

    def test_no_password_means_no_ssh_attempt(self):
        with mock.patch("subprocess.run") as run, self.assertRaises(remote.NotSetUp):
            remote.run("box", "true")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
