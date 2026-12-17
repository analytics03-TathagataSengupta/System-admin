# Infra Dashboard

Flask app that watches the servers, sites, deploys, internet lines, AWS account and backups, raises alerts, and can restart listed services and EC2 instances.

## What is where

| Page | Use it to |
|---|---|
| Overview | see every open problem, the servers with their last 6 hours, and any charts you pinned |
| A server | read its history, open container and service logs, and ask it 12 ready-made questions (top processes, biggest folders, open ports, recent errors and so on) |
| Sites | check every public site, its certificate, which app servers are in service, and each commit from push to live. Links to Grafana, Jenkins, SonarQube and the other admin tools |
| Metrics | chart anything in Prometheus, from 19 ready-made charts or your own PromQL, for all servers or one. Drag to zoom, pin to Overview |
| AWS | run AWS CLI commands that read, from buttons or by typing |
| Activity | see resolved problems and who did what |

**Ctrl+K** jumps to any server, container, service, site, chart or tool.

## Try it on your own machine

```bash
python3 manage.py user yourname     # asks for a password
python3 manage.py run               # http://127.0.0.1:8088
```

On a new machine: `pip install -r requirements.txt`, copy `.env.example` to `.env`, then `chmod 600 .env`.

## Install on 10.10.0.1

Enlarge its disk first: the installer stops if less than 2 GB is free. `10.10.0.1` can reach every other server and stays up when `10.10.0.2` fails. `10.10.0.6` is off until then, and `10.10.0.7` cannot reach the others.

The repository is cloned at `/srv/System-admin` on that server, with its own `.env` (mode 600, never committed).

```bash
cd /srv/System-admin && sudo git pull
sudo bash deploy/install.sh              # prints an SSH key to add on 10.10.0.2 and 10.10.0.7
sudo bash deploy/install.sh key-added    # starts it, once the key is there
```

It runs as its own `infradash` user from `/opt/infradash`, on `127.0.0.1:8088`. To update later, pull and run `deploy/install.sh` again.

**Caddy** then makes it the front page of `https://system-admin.alcoverealty.in`, from the office lines and the VPN only:

```bash
cd /srv/System-admin && sudo bash deploy/caddy.sh
```

That address opens the dashboard at `/infra/`. Grafana, Jenkins, SonarQube and the other tools keep their addresses, and the old list of links moves to `/tools`. The script stops if the live Caddyfile differs from the one `deploy/Caddyfile` was made from, keeps a backup, and puts it back if the new file does not load.

The original Caddyfile lives in the together-we-can repository as `deploy/db/Caddyfile`. Make the same change there, or the next deploy of that file removes it.

A VPN device needs the line `10.10.0.1 system-admin.alcoverealty.in` in its hosts file.

The dashboard cannot report its own server going down. Have Prometheus on `10.10.0.2` or an outside uptime service watch that server.

## What it reads

| Part | Source |
|---|---|
| CPU, memory, disk, network | node_exporter on 9100; SSH for `10.10.0.7` |
| Containers, systemd services, virtual machines | SSH, every two minutes |
| Crashes, out of memory, disk errors, break-in signs | system logs and restart counters, over SSH |
| MySQL on `10.10.0.1` | mysqld_exporter on 9104 |
| SQL Server | version handshake on 1433, without a login |
| Internet | ping and DNS run on `10.10.0.2` |
| FortiGate lines, rules and security log | its web API at `192.168.8.1`, through `10.10.0.2` |
| AWS | the AWS CLI on `10.10.0.1`, with that server's role |
| Sites | one ordinary request to each every two minutes, from `10.10.0.1` |
| Load balancer, builds, commits | the status files that the front door's own controllers write |
| Metrics page | Prometheus on `10.10.0.2`, which collects from `10.10.0.1`, `10.10.0.2` and `10.10.0.6`. If it is down, the one on `10.10.0.6`, when there is one |
| Backups | result and finish time of each systemd job |

## What raises an alert

- **Servers:** down, restarted, CPU, memory or disk over its limit, a disk that will fill within 24 hours, memory ran out, disk errors, connection table nearly full.
- **Containers and services:** down, unhealthy, crashed, crash loop, killed for memory. A blue and green pair is one app, and is down only when neither runs.
- **MySQL:** down, restarted, over 80% of its connections, connections refused, many rejected logins.
- **SQL Server:** not answering.
- **Security:** repeated failed SSH or FortiGate logins, a login from outside `trusted_networks`, a new login account or SSH key, a changed firewall rule or port forward, an attack the firewall did not block, and an attack coming from inside the network. Blocked attacks are listed but only alert in bulk.
- **Sites:** a site that gives an error or no answer, a certificate close to expiry, Caddy stopped, no app server in service, a failed image build.
- **Internet, AWS and backups:** a line down, loss or slowness, a CloudWatch alarm, a failed EC2 check, a late or failed backup.

Not covered: SQL Server's connection count and error log, which need a database login, and the log text of each app.

A lasting problem becomes an alert after two polls in a row and closes by itself. An event, such as a crash, alerts at once and stays until you mark it as handled. History is kept for 14 days in `data/infradash.db`.

## Settings

`config.yaml` holds hosts, thresholds, polling and backup jobs. `.env` holds secrets. Restart after changing either.

**SSH** details are under `ssh` in `config.yaml`. The machine running the dashboard is checked without SSH. A new host key is never accepted, so connect once by hand first. After a refused login it waits 30 minutes before trying again, to avoid a fail2ban lockout.

The SSH user must be allowed to read containers and logs, or those parts say they are hidden. On `10.10.0.7`: `sudo usermod -aG docker,adm tathagata`. The `docker` group is as powerful as root.

**AWS:** attach `deploy/aws-readonly-policy.json` to the role `alcove-db-builder`. Without it the page lists the instances and little else. To control instances, also allow `ec2:StartInstances`, `ec2:StopInstances` and `ec2:RebootInstances` for those instances only, and list their IDs in `aws.managed_instances`.

**Restarting services** works for units listed under a host's `services`. The SSH user needs passwordless sudo for them:

```
tathagata ALL=(root) NOPASSWD: /usr/bin/systemctl restart -- caddy
```

**Alert messages** go to `ALERT_WEBHOOK_URL` as `{"text": "..."}`.

## Security

- It listens on this machine only. Caddy is the way in, and it refuses everyone outside the office and the VPN.
- The questions and logs are read-only, and a user cannot type a server command. Process lists leave out command lines, which often contain passwords. Logs are shown as they are.
- Use a read-only FortiGate API token (`FORTIGATE_TOKEN`) rather than an administrator's password.
- Anyone who can sign in can use every action. Each action needs the target's name typed and is recorded under Activity.
- `.env` contains server passwords in plain text. Keep it at mode 600 and out of git and backups that others can read.

## Tests

```bash
python3 -m unittest discover -s tests
```
