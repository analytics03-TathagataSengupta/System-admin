"""Runs the AWS CLI on the machine that holds AWS access. Typed commands are limited to reading."""
import json
import re
import shlex

from . import remote

# Reading from these services is useful here. Others are refused rather than guessed at.
SERVICES = set("""acm autoscaling backup budgets ce cloudformation cloudfront cloudtrail cloudwatch compute-optimizer dynamodb
ec2 ecr ecs efs eks elasticache elb elbv2 events guardduty health iam inspector2 kms lambda logs rds route53 s3 s3api
secretsmanager securityhub service-quotas sns sqs ssm sts wafv2""".split())
GET = {
    "backup": {"get-backup-plan"},
    "ce": {"get-cost-and-usage", "get-cost-forecast"},
    "cloudtrail": {"get-trail-status", "lookup-events"},
    "cloudwatch": {"get-metric-data", "get-metric-statistics", "get-dashboard"},
    "ec2": {"get-console-output"},
    "guardduty": {"get-findings", "get-detector"},
    "iam": {"get-account-summary", "get-role", "get-policy", "get-policy-version", "get-role-policy", "get-user"},
    "logs": {"get-log-events", "filter-log-events"},
    "route53": {"get-hosted-zone", "get-health-check-status"},
    "s3": {"ls"},
    "s3api": {"get-bucket-acl", "get-bucket-encryption", "get-bucket-lifecycle-configuration", "get-bucket-location",
              "get-bucket-policy", "get-bucket-policy-status", "get-bucket-versioning", "get-public-access-block"},
    "securityhub": {"get-findings"},
    "sts": {"get-caller-identity"},
}
# These "list" and "describe" calls hand back passwords, start-up scripts or command output.
SECRETS = {("ec2", "describe-instance-attribute"), ("ec2", "describe-launch-template-versions"),
           ("ec2", "describe-spot-instance-requests"), ("ec2", "describe-spot-fleet-requests"),
           ("ec2", "describe-vpn-connections"), ("ecs", "describe-task-definition"), ("ecs", "describe-tasks"),
           ("lambda", "list-functions"), ("lambda", "list-versions-by-function"), ("ssm", "list-commands"),
           ("ssm", "list-command-invocations"), ("autoscaling", "describe-launch-configurations"),
           ("cloudformation", "describe-stacks")}
BANNED = ("--endpoint-url", "--profile", "--debug", "--ca-bundle", "--no-verify-ssl", "--no-sign-request",
          "--cli-input-json", "--cli-input-yaml", "--cli-auto-prompt", "--cli-binary-format", "--output")
OUTPUT_LIMIT = 2_000_000


class Refused(Exception):
    pass


class AwsError(Exception):
    """code is AWS's error name, such as AccessDenied; call is the API call."""

    def __init__(self, text):
        m = re.search(r"\((\w+)\) when calling the (\w+) operation", text)
        self.code, self.call = (m[1], m[2]) if m else (None, None)
        self.setup = any(s in text for s in ("Unable to locate credentials", "aws: command not found", "No module named"))
        self.denied = bool(self.code and re.search("AccessDenied|Unauthorized", self.code))
        if self.denied:
            text = f"Not permitted. The AWS role needs permission for {self.call}."
        elif self.setup:
            text = "The AWS CLI or its credentials are missing on that machine."
        super().__init__(text.replace("aws: [ERROR]: ", "").strip()[:600])


def parse(command):
    """Turn typed text into arguments, or raise Refused."""
    try:
        args = shlex.split(command)
    except ValueError as e:
        raise Refused(f"Check the quotes: {e}")
    if args[:1] == ["aws"]:
        args = args[1:]
    if len(args) < 2:
        raise Refused("Type a service and a command, such as: ec2 describe-volumes")
    service, op, rest = args[0], args[1], args[2:]
    if service not in SERVICES:
        raise Refused(f"{service} is not one of the services available here")
    if (service, op) in SECRETS:
        raise Refused(f"{service} {op} can reveal secrets, so it is not available here")
    if not (re.fullmatch(r"(describe|list)-[a-z0-9-]+", op) or op in GET.get(service, ())):
        raise Refused(f"Only commands that read are available here, and {service} {op} is not one of them")
    expects_value = False
    for a in rest:
        if "file://" in a or "fileb://" in a:
            raise Refused("Reading files from the server is not available here")
        if a.startswith("--"):
            name = a.split("=", 1)[0]
            # The CLI may accept shortened options, so refuse anything that could grow into a banned one.
            if len(name) < 4 or any(b.startswith(name) for b in BANNED):
                raise Refused(f"The option {name} is not available here")
            expects_value = "=" not in a
        elif not expects_value and not (service == "s3" and a.startswith("s3://")):
            # Some commands take lists after an option, but a stray word could be an output file.
            if not last_is_list(rest, a):
                raise Refused(f"Unexpected word: {a}")
    return args


def last_is_list(rest, word):
    """True when the word follows an option somewhere before it, as in --instance-ids i-1 i-2."""
    return any(x.startswith("--") and "=" not in x for x in rest[:rest.index(word)])


def batch(cfg, commands, timeout=70):
    """Run several commands in one go. Returns a list of parsed JSON results or AwsError."""
    lines = ["export AWS_PAGER= AWS_MAX_ATTEMPTS=2"]
    for args in commands:
        region = [] if any(a.split("=")[0] == "--region" for a in args) else ["--region", cfg["region"]]
        line = shlex.join(["aws", *args, *region, "--output", "json", "--cli-read-timeout", "25", "--cli-connect-timeout", "8"])
        lines.append(f"o=$({line} 2>&1 </dev/null | head -c {OUTPUT_LIMIT}; exit ${{PIPESTATUS[0]}}); c=$?; "
                     "printf '\\036%s\\n%s' \"$c\" \"$o\"")
    _, out, err = remote.run(cfg.get("via_ssh"), "\n".join(lines) + "\n", timeout)
    parts = out.split("\x1e")[1:]
    if len(parts) != len(commands):
        raise RuntimeError(f"The AWS CLI gave no usable answer: {err.strip()[-200:]}")
    return [_result(p) for p in parts]


def _result(part):
    code, _, text = part.partition("\n")
    if code != "0":
        # 141 is our own cut at OUTPUT_LIMIT
        return AwsError("The answer is too long. Narrow it with --query or --max-items." if code == "141" else text)
    try:
        return json.loads(text) if text.strip() else {}
    except ValueError:
        return {"Output": text.splitlines()}  # s3 ls prints plain text


def run(cfg, args, timeout=70):
    r = batch(cfg, [args], timeout)[0]
    if isinstance(r, AwsError):
        raise r
    return r
