import json
from datetime import datetime, timedelta, timezone

from .. import awscli
from . import problem, worst


class AwsCollector:
    def __init__(self, cfg):
        self.cfg = cfg

    def collect(self):
        base = {"region": self.cfg["region"], "problems": [], "metrics": {}}
        inst, health, alarms = awscli.batch(self.cfg, [
            ["ec2", "describe-instances"], ["ec2", "describe-instance-status"], ["cloudwatch", "describe-alarms"]])
        if isinstance(inst, awscli.AwsError):
            if inst.setup or inst.denied:
                return base | {"status": "setup", "summary": str(inst)}
            raise inst
        raw = [i for r in inst["Reservations"] for i in r["Instances"] if i["State"]["Name"] != "terminated"]
        running = [i["InstanceId"] for i in raw if i["State"]["Name"] == "running"]
        cpu = self.cpu(running) if running else {}
        missing = [x.call for x in (health, alarms, cpu) if isinstance(x, awscli.AwsError) and x.denied]
        for x in (health, alarms, cpu):
            if isinstance(x, awscli.AwsError) and not x.denied:
                raise x
        return base | self.judge(raw, {} if isinstance(health, Exception) else health,
                                 None if isinstance(alarms, Exception) else alarms,
                                 {} if isinstance(cpu, Exception) else cpu, missing)

    def cpu(self, ids):
        """Latest 5-minute average CPU per instance, or the AwsError."""
        end = datetime.now(timezone.utc).replace(microsecond=0)
        ids = ids[:400]
        queries = [{"Id": f"q{n}", "MetricStat": {"Metric": {
            "Namespace": "AWS/EC2", "MetricName": "CPUUtilization", "Dimensions": [{"Name": "InstanceId", "Value": i}]},
            "Period": 300, "Stat": "Average"}} for n, i in enumerate(ids)]
        r = awscli.batch(self.cfg, [["cloudwatch", "get-metric-data", "--metric-data-queries", json.dumps(queries),
                                     "--start-time", (end - timedelta(minutes=20)).isoformat(), "--end-time", end.isoformat(),
                                     "--scan-by", "TimestampDescending"]])[0]
        if isinstance(r, awscli.AwsError):
            return r
        return {ids[int(q["Id"][1:])]: q["Values"][0] for q in r["MetricDataResults"] if q["Values"]}

    def judge(self, raw, health, alarms, cpu, missing):
        checks = {s["InstanceId"]: s for s in health.get("InstanceStatuses", [])}
        problems, instances, rows = [], [], []
        for i in raw:
            iid, state = i["InstanceId"], i["State"]["Name"]
            name = next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), "") or iid
            s, verdict = checks.get(iid), None
            if s and state == "running":
                got = {s["InstanceStatus"]["Status"], s["SystemStatus"]["Status"]}
                verdict = "impaired" if "impaired" in got else "ok" if got == {"ok"} else "initializing"
                if verdict == "impaired":
                    problems.append(problem(f"ec2:{iid}", "critical", f"EC2 {name} fails its AWS status check"))
            instances.append({"id": iid, "name": name, "type": i.get("InstanceType"), "state": state, "health": verdict,
                              "cpu": cpu.get(iid), "private_ip": i.get("PrivateIpAddress"), "public_ip": i.get("PublicIpAddress"),
                              "launched": i.get("LaunchTime"), "managed": iid in self.cfg["managed_instances"]})
        for a in (alarms or {}).get("MetricAlarms", []) + (alarms or {}).get("CompositeAlarms", []):
            if a["StateValue"] == "ALARM":
                problems.append(problem(f"alarm:{a['AlarmName']}", "critical", f"CloudWatch alarm {a['AlarmName']} is firing"))
            rows.append({"name": a["AlarmName"], "state": a["StateValue"], "reason": a.get("StateReason", "")[:300],
                         "since": datetime.fromisoformat(a["StateUpdatedTimestamp"]).timestamp()})
        rows.sort(key=lambda a: ({"ALARM": 0, "INSUFFICIENT_DATA": 1}.get(a["state"], 2), a["name"]))
        instances.sort(key=lambda i: (i["state"] != "running", i["name"].lower()))
        up, firing = sum(i["state"] == "running" for i in instances), sum(a["state"] == "ALARM" for a in rows)
        summary = f"{up} of {len(instances)} instances running"
        if alarms is not None:
            summary += f", {firing} of {len(rows)} alarms firing"
        return {"status": worst(problems), "problems": problems, "instances": instances, "alarms": rows,
                "missing": missing, "summary": summary}


def change_instance(cfg, instance_id, op):
    awscli.run(cfg, ["ec2", f"{op}-instances", "--instance-ids", instance_id])
