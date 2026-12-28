#!/usr/bin/env python3
# Copyright 2026 The radiusward Authors
# SPDX-License-Identifier: Apache-2.0
"""Benchmark harness (ADR 0066, docs/testing/benchmarks.md).

Starts the compose stack (or uses a running one), climbs a ladder of request rates for accounting, authentication
and a mix with radclient load generators in containers until p99 latency passes the limit, a request goes unanswered or the
target rate no longer arrives, samples every container's CPU and memory, kills the leader at 70 % of the accounting
ceiling, optionally runs the JMH suite, and writes one JSON result. The RadSec workloads (accounting and authentication
over TLS, RFC 6614), and accounting over plain TCP (tcp, RFC 6613) and DTLS (dtls, RFC 7360), run against
compose.radsec.yaml with throwaway certificates; RadSec is followed by a reconnect storm:
every RadSec connection closed and opened again at once under load. The EAP workloads (EAP-TLS, PEAP, TTLS, TEAP and
PEAP resuming its sessions) run against compose.eap.yaml with the same certificates, in logins per second.
The accounting-vendor workload is the accounting load with a Cisco BNG's vendor attributes on every record.

  scripts/bench.py                          # full ladder on this machine
  scripts/bench.py --quick                  # short steps, for a first look
  scripts/bench.py --steps 1000,2000 --workloads accounting --external   # against a stack that already runs
  scripts/bench.py --target nlb-a,nlb-b --ecs-cluster c --generator-hosts local,i-0abc --secret s --where aws-small
                                            # against the ECS stack, from inside its VPC (scripts/bench-aws.sh)
"""

import shlex

import argparse
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPOSE_FILE = os.path.join(ROOT, "deploy/compose/compose.yaml")
RADSEC_FILE = os.path.join(ROOT, "deploy/compose/compose.radsec.yaml")
# the workloads against compose.radsec.yaml: RadSec (RFC 6614), plain TCP (RFC 6613) and DTLS (RFC 7360) links
RADSEC_WORKLOADS = ("radsec", "radsec-access", "tcp", "dtls")
# per link workload: radclient load's transport, the RADIUS servers' port, and whether it needs the certificates
LINKS = {"radsec": ("radsec", 2083, True), "radsec-access": ("radsec", 2083, True), "tcp": ("tcp", 1813, False),
         "dtls": ("dtls", 2083, True)}
EAP_FILE = os.path.join(ROOT, "deploy/compose/compose.eap.yaml")
# EAP logins over UDP: the method radclient load runs, and whether the sessions are resumed
EAP_WORKLOADS = {"eap-tls": ("eap-tls", False), "peap": ("peap", False), "ttls": ("ttls", False),
                 "teap": ("teap", False), "peap-resumed": ("peap", True)}
# session ids are 32-bit: each accounting workload its own 320M (up to 19 probes of PROBE_SESSIONS, generators 2M
# within), the failover 2000M; the workloads without accounting (authentication, EAP) number no sessions
GENERATOR_SESSIONS = 2_000_000
MAX_GENERATORS = 8
PROBE_SESSIONS = GENERATOR_SESSIONS * MAX_GENERATORS
FIRST_SESSION = {"accounting": 0, "accounting-vendor": 320_000_000, "mix": 640_000_000, "radsec": 960_000_000,
                 "tcp": 1_280_000_000, "dtls": 1_600_000_000,
                 **{w: 0 for w in ("access", "radsec-access", *EAP_WORKLOADS)}}
# accounting whose every NAS adds the attributes a Cisco BNG sends (radclient load --vendor): realistic packet sizes
VENDOR_WORKLOADS = {"accounting-vendor": "cisco-bng"}
STORM_FIRST_SESSION = 2_100_000_000
STORM_WARMUP_FIRST_SESSION = STORM_FIRST_SESSION + PROBE_SESSIONS
RESTART_LOG_LINES = 40  # kept per restarted container: enough for a stack trace's head
EXTRA_FILES = []                           # compose.radsec.yaml once a RadSec workload runs
# the compose plugin (GitHub runners, Docker Desktop) or the standalone docker-compose (e.g. Colima)
COMPOSE = (["docker", "compose"] if subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0
           else ["docker-compose"]) + ["-f", COMPOSE_FILE]
NETWORK = "radiusward_radius"
SERVERS = ["172.28.0.20", "172.28.0.21"]
MEMBER_PORTS = [9090, 9091, 9092]          # published management ports of node-0..2
SERVER_PORTS = [9190, 9191]
STACK = None                               # LocalStack or EcsStack, set by main()
ARGS = None
MAX_PROBES = 19                            # per workload: 20M session ids each within the workload's 400M
# The load generators' retransmissions (--retries): a request is given up after this many more attempts, as a NAS does
# after its own. "Unanswered" means that: no Accounting-Response after them all, which radiusward allows (it does not
# answer before the commit) -- not a record that was acknowledged and then went missing; this harness cannot see that.
RETRIES = 3
ATTEMPTS = RETRIES + 1
TIMEOUT_S = 3  # per attempt (--timeout)
# over a stream a request is not sent again on its connection (RFC 6613 2.6.1): one attempt, given up after TIMEOUT_S
STREAM_WORKLOADS = ("radsec", "tcp")

LOAD = re.compile(r"^load: sent (\d+), acked (\d+), failed (\d+), retransmissions (\d+) in ([\d.]+)s \(([\d.]+) req/s\);"
                  r" latency p50 ([\d.]+) ms, p99 ([\d.]+) ms, max ([\d.]+) ms")
STORM = re.compile(r"^load: every connection open again after ([\d.]+) ms")
STORM_FAILED = re.compile(r"^load: given up before the reconnect (\d+), after it (\d+)")
EAP = re.compile(r"^eap: started (\d+), accepted (\d+), rejected (\d+), failed (\d+) in ([\d.]+)s \(([\d.]+) logins/s,"
                 r" (\d+) resumed, (\d+) rounds on average\); latency p50 ([\d.]+) ms, p99 ([\d.]+) ms")
EAP_SPREAD = re.compile(r"^eap: latency p90 ([\d.]+) ms, p99\.9 ([\d.]+) ms, max ([\d.]+) ms; over (\d+) ms (\d+)"
                        r" \((\d+) in the first (\d+) s, (\d+) waited for a resend\)")
# the p99 of the logins started after the generator's first seconds: a fresh generator's own JVM and first handshakes
# are cold, so a step is judged by this one (the full p99 and the early slow logins are kept beside it)
EAP_STEADY = re.compile(r"^eap: after the first (\d+) s: p99 ([\d.]+) ms over (\d+) logins")
ACCESS = re.compile(r"^access: sent (\d+) \((\d+) with a wrong password\), accepted (\d+), rejected (\d+), challenged (\d+),"
                    r" timeouts (\d+), unexpected (\d+); latency p50 ([\d.]+) ms, p99 ([\d.]+) ms")


def log(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def compose(*args, profiles=()):
    cmd = list(COMPOSE)
    for f in EXTRA_FILES:
        cmd += ["-f", f]
    for p in profiles:
        cmd += ["--profile", p]
    return run(cmd + list(args))


DD_LINE = re.compile(r"^(\d+) bytes .* copied, ([\d.]+) s")
FSYNC_WRITES = 500


def fsync_ms(dd_output):
    """Milliseconds per synchronous 4 KiB write from dd's summary line, None if there is none."""
    for line in dd_output.splitlines():
        m = DD_LINE.match(line.strip())
        if m and int(m.group(1)) > 0:
            writes = int(m.group(1)) // 4096
            return round(float(m.group(2)) * 1000 / writes, 3) if writes else None
    return None


def probe_fsync(image):
    """How long the disk under Docker's volumes takes to make a small write durable: the cluster waits for this
    before every Accounting-Response, and shared runners differ in it from run to run. None when it cannot run."""
    if STACK.remote:
        return None
    volume = "radiusward-bench-fsync-probe"
    run(["docker", "volume", "create", volume])
    try:
        r = run(["docker", "run", "--rm", "--user", "0", "-v", f"{volume}:/probe", "--entrypoint", "sh", image, "-c",
                 f"dd if=/dev/zero of=/probe/f bs=4k count={FSYNC_WRITES} oflag=dsync 2>&1; rm -f /probe/f"])
        return fsync_ms(r.stdout) if r.returncode == 0 else None
    finally:
        run(["docker", "volume", "rm", "-f", volume])


def environment(args, image):
    def cmd(c):
        r = run(c)
        return r.stdout.strip() if r.returncode == 0 else ""
    docker = cmd(["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}} {{.Architecture}} {{.OperatingSystem}}"]).split(" ", 3)
    java = run(["docker", "run", "--rm", "--entrypoint", "java", image, "-version"])
    # shared runners differ from run to run (2026-12-06: the same code 2-4x apart): the CPU explains a result
    cpu = run(["docker", "run", "--rm", "--entrypoint", "sh", image, "-c",
               "grep -m1 -E '^(model name|Model)' /proc/cpuinfo | cut -d: -f2-"])
    return {
        "where": args.where,
        "shared_host": not (args.external_generators or STACK.remote),
        "labels": dict(label.split("=", 1) for label in args.label),
        "host": {"system": platform.system(), "machine": platform.machine(), "cpus": os.cpu_count()},
        "docker": {"cpus": int(docker[0]) if docker and docker[0].isdigit() else None,
                   "memory_bytes": int(docker[1]) if len(docker) > 1 and docker[1].isdigit() else None,
                   "arch": docker[2] if len(docker) > 2 else None, "os": docker[3] if len(docker) > 3 else None},
        "image": image,
        "image_revision": cmd(["docker", "image", "inspect", image, "--format",
                               '{{index .Config.Labels "org.opencontainers.image.revision"}}']),
        "commit": cmd(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA", ""),
        "profile": os.environ.get("RADIUSWARD_PROFILE", "small"),
        "java": next((l for l in java.stderr.splitlines() if "version" in l), ""),
        "cpu_model": cpu.stdout.strip() if cpu.returncode == 0 else "",
        "fsync_ms": probe_fsync(image),
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


class Sampler:
    """docker stats every few seconds while a step runs: CPU % and memory per container."""

    def __init__(self, interval=3, enabled=True):
        self.interval, self.samples, self._stop, self.enabled = interval, {}, threading.Event(), enabled
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.is_set():
            r = run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"])
            for line in r.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) != 3 or not parts[0].startswith(("radiusward", "bench-gen")):
                    continue
                cpu = float(parts[1].rstrip("%") or 0)
                mem = parse_size(parts[2].split("/")[0].strip())
                self.samples.setdefault(parts[0], []).append((cpu, mem))
            self._stop.wait(self.interval)

    def __enter__(self):
        if self.enabled:
            self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        if self.enabled:
            self._thread.join()

    def summary(self):
        out = {}
        for name, s in sorted(self.samples.items()):
            name = re.sub(r"^radiusward-(.*?)-1$", r"\1", name)
            out[name] = {"cpu_avg_pct": round(statistics.mean(c for c, _ in s), 1),
                         "cpu_max_pct": round(max(c for c, _ in s), 1),
                         "mem_max_bytes": max(m for _, m in s)}
        return out


def parse_size(text):
    m = re.match(r"([\d.]+)\s*([kKMGT]?i?B)", text)
    if not m:
        return 0
    unit = {"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40,
            "kB": 1000, "KB": 1000, "MB": 10 ** 6, "GB": 10 ** 9}.get(m.group(2), 1)
    return int(float(m.group(1)) * unit)


def scrape(url):
    if not url:
        return {}
    try:
        import urllib.request
        with urllib.request.urlopen(f"{url}/metrics", timeout=5) as r:
            text = r.read().decode()
    except Exception:
        return {}
    values = {}
    for line in text.splitlines():
        for key, pattern in (("heap_used_bytes", r'^radiusward_jvm_memory_used_bytes\{area="heap"\} (\S+)'),
                             ("direct_bytes", r'^radiusward_jvm_buffer_used_bytes\{pool="direct"\} (\S+)'),
                             ("gc_pause_seconds_total", r'^radiusward_jvm_gc_pause_seconds_total\{[^}]*\} (\S+)'),
                             ("log_position_bytes", r'^radiusward_cluster_log_position_bytes\{[^}]*\} (\S+)'),
                             ("sessions_active", r'^radiusward_sessions\{[^}]*state="active"\} (\S+)'),
                             ("cpu_seconds_total", r'^radiusward_process_cpu_seconds_total (\S+)')):
            m = re.match(pattern, line)
            if m:
                values[key] = values.get(key, 0) + float(m.group(1))
    return values


class LocalStack:
    """The compose stack on this machine: generators on its network, metrics on the published ports."""

    remote = False

    def __init__(self, args):
        self.args = args

    def servers(self):
        return SERVERS

    def member_urls(self):
        return [f"http://127.0.0.1:{p}" for p in MEMBER_PORTS]

    def server_urls(self):
        return [f"http://127.0.0.1:{p}" for p in SERVER_PORTS]

    def kill_member(self, n):
        run(["docker", "kill", f"radiusward-node-{n}-1"])

    def recover(self):
        compose("up", "-d", "--wait", profiles=["monitoring"] if self.args.monitoring else ())

    def reset(self):
        """A fresh stack: new volumes, so neither a backlog nor the disk a previous step filled carries over."""
        log("  fresh stack")
        profiles = ["monitoring"] if self.args.monitoring else ()
        compose("down", "-v", profiles=profiles)
        r = compose("up", "-d", "--wait", profiles=profiles)
        if r.returncode != 0:
            sys.exit("compose up failed:\n" + r.stdout + r.stderr)

    def disk_free(self):
        """Free bytes where Docker keeps the volumes (inside the VM on macOS), None if unknown."""
        r = run(["docker", "run", "--rm", "--entrypoint", "df", self.args.image, "-Pk", "/"])
        rows = r.stdout.split("\n")[1:2] if r.returncode == 0 else []
        fields = rows[0].split() if rows else []
        return int(fields[3]) * 1024 if len(fields) > 3 and fields[3].isdigit() else None

    def restarts(self):
        """Restarts of each member and RADIUS server since the stack started (killed for memory, crashed)."""
        names = [f"radiusward-node-{n}-1" for n in range(3)] + ["radiusward-server-a-1", "radiusward-server-b-1"]
        r = run(["docker", "inspect", "-f", "{{.Name}} {{.RestartCount}}"] + names)
        counts = {}
        for line in r.stdout.splitlines():
            name, _, count = line.strip().lstrip("/").partition(" ")
            if count.isdigit():
                counts[name.replace("radiusward-", "").removesuffix("-1")] = int(count)
        return counts

    def restart_details(self, names, since):
        """Why containers restarted since `since` (a Unix time): their exit codes and whether the kernel killed them for
        memory, from Docker's events, and their last log lines (the run that ended included)."""
        details = {}
        for name in names:
            container = f"radiusward-{name}-1"
            r = run(["docker", "events", "--since", str(int(since)), "--until", str(int(time.time()) + 1),
                     "--filter", f"container={container}", "--filter", "event=die", "--filter", "event=oom",
                     "--format", "{{json .}}"])
            exits, oom = [], False
            for line in r.stdout.splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                action = event.get("Action") or event.get("status")
                if action == "oom":
                    oom = True
                elif action == "die":
                    code = (event.get("Actor", {}).get("Attributes", {}) or {}).get("exitCode")
                    if code is not None and str(code).lstrip("-").isdigit():
                        exits.append(int(code))
            # stdout and stderr come back apart: their timestamps put the lines back in order, then go
            logs = run(["docker", "logs", "--timestamps", "--since", str(int(since)), "--tail", str(RESTART_LOG_LINES),
                        container])
            stamped = sorted((l for l in (logs.stdout + "\n" + logs.stderr).splitlines() if l.strip()), key=log_time)
            tail = [l.split(" ", 1)[1] if " " in l else l for l in stamped][-RESTART_LOG_LINES:]
            details[name] = {"exit_codes": exits, "oom_killed": oom, "log_tail": tail}
        return details

    def cpu_stats(self):
        """Each member's and RADIUS server's cgroup CPU counters (cpu.stat): how often its CPU limit paused it."""
        stats = {}
        for name in [f"node-{n}" for n in range(3)] + ["server-a", "server-b"]:
            r = run(["docker", "exec", f"radiusward-{name}-1", "cat", "/sys/fs/cgroup/cpu.stat"])
            if r.returncode == 0:
                stats[name] = parse_cpu_stat(r.stdout)
        return stats


class EcsStack:
    """A stack on Amazon ECS (deploy/aws): the servers' load balancers from --target, the tasks' addresses from the
    ECS cluster (they change when a task is replaced), a member killed by stopping its task. Runs inside the VPC."""

    remote = True

    def __init__(self, args):
        self.args, self.cluster = args, args.ecs_cluster

    def servers(self):
        return self.args.target.split(",")

    def _tasks(self, service):
        r = run(["aws", "ecs", "list-tasks", "--cluster", self.cluster, "--service-name", service,
                 "--desired-status", "RUNNING", "--query", "taskArns", "--output", "json"])
        arns = json.loads(r.stdout or "[]") if r.returncode == 0 else []
        if not arns:
            return []
        r = run(["aws", "ecs", "describe-tasks", "--cluster", self.cluster, "--tasks", *arns, "--output", "json"])
        tasks = json.loads(r.stdout)["tasks"] if r.returncode == 0 else []
        out = []
        for t in tasks:
            ip = next((d["value"] for a in t.get("attachments", []) for d in a.get("details", [])
                       if d.get("name") == "privateIPv4Address"), None)
            out.append((t["taskArn"], ip))
        return out

    def _urls(self, prefix, count):
        urls = []
        for n in range(count):
            tasks = self._tasks(f"{prefix}-{n}")
            urls.append(f"http://{tasks[0][1]}:9090" if tasks and tasks[0][1] else None)
        return urls

    def member_urls(self):
        return self._urls("node", 3)

    def server_urls(self):
        return self._urls("server", 2)

    def kill_member(self, n):
        for arn, _ in self._tasks(f"node-{n}"):
            run(["aws", "ecs", "stop-task", "--cluster", self.cluster, "--task", arn,
                 "--reason", "benchmark: leader killed under load"])

    def recover(self):
        """Waits until every member answers /ready again: ECS replaces the stopped task, which seeds itself."""
        deadline = time.time() + 600
        while time.time() < deadline:
            urls = self.member_urls()
            if all(u and ready(u) for u in urls):
                return
            time.sleep(10)
        log("  not every member is ready again after 10 min")

    def reset(self):
        """A remote stack is not recreated: wait until every member is ready instead."""
        self.recover()

    def disk_free(self):
        return None

    def restarts(self):
        return {}

    def restart_details(self, names, since):
        return {}

    def cpu_stats(self):
        return {}


def ready(url):
    try:
        import urllib.request
        with urllib.request.urlopen(f"{url}/ready", timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


def ssm_run(instance, command, timeout):
    """Runs a shell command on an EC2 instance through SSM and returns its output (the tail; SSM keeps 24,000
    characters)."""
    r = run(["aws", "ssm", "send-command", "--instance-ids", instance, "--document-name", "AWS-RunShellScript",
             "--parameters", json.dumps({"commands": [command], "executionTimeout": [str(timeout)]}),
             "--query", "Command.CommandId", "--output", "text"])
    if r.returncode != 0:
        return f"ssm send-command failed: {r.stderr.strip()}"
    command_id = r.stdout.strip()
    deadline = time.time() + timeout + 120
    while time.time() < deadline:
        time.sleep(5)
        g = run(["aws", "ssm", "get-command-invocation", "--command-id", command_id, "--instance-id", instance,
                 "--output", "json"])
        if g.returncode != 0:
            continue  # the invocation is not registered yet
        d = json.loads(g.stdout)
        if d["Status"] in ("Success", "Failed", "Cancelled", "TimedOut"):
            return d.get("StandardOutputContent", "") + d.get("StandardErrorContent", "")
    return "ssm: no result in time"


def expires_within(directory, seconds):
    """Whether the servers' certificate in `directory` is missing or expires within `seconds`."""
    pem = os.path.join(directory, "server.pem")
    return not os.path.exists(pem) or run(["openssl", "x509", "-checkend", str(seconds), "-noout", "-in", pem]).returncode != 0


def certificates_dir(out):
    """Where a run makes its throwaway certificates: beside the results, never in them, since CI uploads the results
    directory as an artifact and a private key, even a throwaway one, has no place there."""
    return os.path.abspath(out).rstrip(os.sep) + "-certificates"


def certificates(directory):
    """A throwaway CA, the RADIUS servers' certificate and a NAS client certificate (P-256, two days), PEM, the keys
    PKCS#8 and readable by the containers' user. Returns the directory."""
    os.makedirs(directory, exist_ok=True)
    conf = os.path.join(directory, "openssl.cnf")
    with open(conf, "w") as f:
        f.write("[req]\ndistinguished_name=dn\n[dn]\n"
                "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                f"[server]\nsubjectAltName={','.join('IP:' + s for s in SERVERS)}\nextendedKeyUsage=serverAuth\n"
                "[client]\nextendedKeyUsage=clientAuth\n")

    def openssl(*a):
        r = run(["openssl", *a])
        if r.returncode != 0:
            sys.exit(f"openssl {' '.join(a)} failed:\n{r.stdout}{r.stderr}")

    def key(name):
        path = os.path.join(directory, name + ".key")
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)
        return path

    ca_key, ca = key("ca"), os.path.join(directory, "ca.pem")
    openssl("req", "-x509", "-new", "-key", ca_key, "-out", ca, "-days", "2", "-subj", "/CN=radiusward benchmark CA",
            "-config", conf, "-extensions", "ca")
    for name, cn in (("server", "radiusward benchmark server"), ("client", "nas.benchmark")):
        csr = os.path.join(directory, name + ".csr")
        openssl("req", "-new", "-key", key(name), "-out", csr, "-subj", f"/CN={cn}", "-config", conf)
        openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "2",
                "-out", os.path.join(directory, name + ".pem"), "-extfile", conf, "-extensions", name)
    for f in os.listdir(directory):
        os.chmod(os.path.join(directory, f), 0o644)
    return directory


def generators(workload, rate, seconds, count, image, first_session, interim, connections=None, reconnect_at=None):
    """Starts `count` load containers sharing `rate` requests/s; returns their outputs. The RadSec workloads keep
    `connections` (default --radsec-connections) TLS connections per generator and server; `reconnect_at` closes and
    reopens them all at once that many seconds in."""
    per = max(1, rate // count)
    procs = []
    radsec = workload in RADSEC_WORKLOADS
    eap = workload in EAP_WORKLOADS
    for g in range(count):
        if radsec:
            transport, port, tls = LINKS[workload]
            args = ["radclient", "load", "--server", ",".join(f"{gw}:{port}" for gw in STACK.servers()),
                    "--transport", transport, "--connections", str(connections or ARGS.radsec_connections)]
            args += (["--tls-cert", "/radsec/client.pem", "--tls-key", "/radsec/client.key", "--tls-ca", "/radsec/ca.pem",
                      "--secret", "radsec"] if tls else ["--secret", ARGS.secret])
            if reconnect_at:
                args += ["--reconnect-at", f"{reconnect_at}s"]
        else:
            args = ["radclient", "load", "--server", ",".join(f"{gw}:1813" for gw in STACK.servers()),
                    "--retry-other-server", "--secret", ARGS.secret]
        args += ["--nas", "20", "--duration", f"{seconds}s", "--timeout", f"{TIMEOUT_S}s",
                 "--retries", str(RETRIES), "--first-session", str(first_session + g * GENERATOR_SESSIONS)]
        if eap:  # logins instead of accounting, over UDP to the RADIUS servers' port 1812
            method, resume = EAP_WORKLOADS[workload]
            args += ["--sessions", "0", "--access-rate", str(per), "--auth-methods", method, "--tls-ca", "/eap/ca.pem",
                     "--tls-cert", "/eap/client.pem", "--tls-key", "/eap/client.key", "--eap-threads", "32"]
            if resume:
                args += ["--eap-resume"]
        elif workload in ("accounting", "radsec", "tcp", "dtls", *VENDOR_WORKLOADS):
            args += ["--sessions", str(per * interim), "--rate", str(per), "--interim", f"{interim}s", "--no-stop"]
            if workload in VENDOR_WORKLOADS:
                args += ["--vendor", VENDOR_WORKLOADS[workload]]
        elif workload in ("access", "radsec-access"):
            # no wrong passwords: rejects are held back auth.reject.delay (1 s) on purpose and would set the p99
            args += ["--sessions", "0", "--access-rate", str(per), "--auth-methods", "pap,chap,mschapv2",
                     "--reject-ratio", "0"]
        else:  # mix: 70 % accounting, 30 % authentication
            acct, auth = max(1, per * 7 // 10), max(1, per * 3 // 10)
            args += ["--sessions", str(acct * interim), "--rate", str(acct), "--interim", f"{interim}s", "--no-stop",
                     "--access-rate", str(auth), "--auth-methods", "pap,chap,mschapv2", "--reject-ratio", "0"]
        name = f"bench-gen-{g}"
        host = ARGS.generator_hosts[g % len(ARGS.generator_hosts)] if ARGS.generator_hosts else "local"
        network = "host" if STACK.remote else NETWORK
        mounts = (["-v", f"{ARGS.radsec_certs}:/radsec:ro"] if radsec and LINKS[workload][2]
                  else ["-v", f"{ARGS.radsec_certs}:/eap:ro"] if eap else [])
        docker = ["docker", "run", "--rm", "--name", name, "--network", network] + mounts + [image] + args
        if host == "local":
            run(["docker", "rm", "-f", name])
            procs.append(subprocess.Popen(docker, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        else:  # an EC2 instance, through SSM
            command = f"docker rm -f {name} >/dev/null 2>&1; {shlex.join(docker)} 2>&1 | tail -n 20"
            procs.append(Remote(host, command, seconds + 180))
    return [p.communicate()[0] for p in procs]


class Remote(threading.Thread):
    """A generator on another instance, with the interface of Popen that generators() uses."""

    def __init__(self, instance, command, timeout):
        super().__init__(daemon=True)
        self.args, self.output = (instance, command, timeout), ""
        self.start()

    def run(self):
        self.output = ssm_run(*self.args)

    def communicate(self):
        self.join()
        return self.output, None


def combine(outputs, target, workload, seconds):
    """The generators' summaries as one step; the achieved rate counts answered requests over the step's length."""
    loads, accesses, storms, eaps, spreads, steadies, given_up = [], [], [], [], [], [], []
    for out in outputs:
        for line in out.splitlines():
            if (m := STORM.match(line)):
                storms.append(float(m.group(1)))
            if (m := STORM_FAILED.match(line)):
                given_up.append((int(m.group(1)), int(m.group(2))))
            if (m := LOAD.match(line)):
                loads.append([float(x) for x in m.groups()])
            if (m := ACCESS.match(line)):
                accesses.append([float(x) for x in m.groups()])
            if (m := EAP.match(line)):
                eaps.append([float(x) for x in m.groups()])
            if (m := EAP_SPREAD.match(line)):
                spreads.append([float(x) for x in m.groups()])
            if (m := EAP_STEADY.match(line)):
                steadies.append([float(x) for x in m.groups()])
    step = {"target_rps": target, "generators": len(outputs)}
    rps = 0.0
    p99s, p50s = [], []
    if loads:
        step["accounting"] = {
            "sent": int(sum(l[0] for l in loads)), "acked": int(sum(l[1] for l in loads)),
            "failed": int(sum(l[2] for l in loads)), "retransmissions": int(sum(l[3] for l in loads)),
            "rps": round(sum(l[1] for l in loads) / seconds, 1),
            "p50_ms": round(statistics.median(l[6] for l in loads), 1), "p99_ms": round(max(l[7] for l in loads), 1),
            "max_ms": round(max(l[8] for l in loads), 1)}
        if workload in STREAM_WORKLOADS:
            step["accounting"]["attempts"] = 1
        rps += step["accounting"]["rps"]
        p99s.append(step["accounting"]["p99_ms"])
        p50s.append(step["accounting"]["p50_ms"])
    if accesses:
        sent = int(sum(a[0] for a in accesses))
        answered = int(sum(a[2] + a[3] + a[4] for a in accesses))
        step["access"] = {
            "sent": sent, "accepted": int(sum(a[2] for a in accesses)), "rejected": int(sum(a[3] for a in accesses)),
            "timeouts": int(sum(a[5] for a in accesses)), "unexpected": int(sum(a[6] for a in accesses)),
            "p50_ms": round(statistics.median(a[7] for a in accesses), 1),
            "p99_ms": round(max(a[8] for a in accesses), 1)}
        step["access"]["rps"] = round(answered / seconds, 1)
        rps += step["access"]["rps"]
        p99s.append(step["access"]["p99_ms"])
    if eaps:  # rps counts logins (each a whole exchange of several requests)
        answered = int(sum(e[1] + e[2] for e in eaps))
        step["eap"] = {
            "started": int(sum(e[0] for e in eaps)), "accepted": int(sum(e[1] for e in eaps)),
            "rejected": int(sum(e[2] for e in eaps)), "failed": int(sum(e[3] for e in eaps)),
            "resumed": int(sum(e[6] for e in eaps)), "rounds": round(statistics.median(e[7] for e in eaps)),
            "p50_ms": round(statistics.median(e[8] for e in eaps), 1), "p99_ms": round(max(e[9] for e in eaps), 1),
            "rps": round(answered / seconds, 1)}
        if spreads:  # why a p99 is high: slow logins at the start (a cold server) or ones that waited for a resend
            step["eap"].update({
                "p90_ms": round(max(s[0] for s in spreads), 1), "p999_ms": round(max(s[1] for s in spreads), 1),
                "max_ms": round(max(s[2] for s in spreads), 1), "slow_over_ms": int(spreads[0][3]),
                "slow": int(sum(s[4] for s in spreads)), "slow_early": int(sum(s[5] for s in spreads)),
                "early_s": int(spreads[0][6]), "slow_resent": int(sum(s[7] for s in spreads))})
        rps += step["eap"]["rps"]
        if steadies and sum(s[2] for s in steadies) > 0:  # judged after each generator's own warm-up
            step["eap"]["steady_after_s"] = int(steadies[0][0])
            step["eap"]["steady_p99_ms"] = round(max(s[1] for s in steadies), 1)
            p99s.append(step["eap"]["steady_p99_ms"])
        else:  # an older radclient, or a step too short to have a steady part
            p99s.append(step["eap"]["p99_ms"])
    step["rps"] = round(rps, 1)
    step["p99_ms"] = max(p99s) if p99s else None
    if storms:  # each generator: from closing its connections until every one of them was open again
        step["reconnect_ms"] = {"max": round(max(storms)), "median": round(statistics.median(storms)),
                                "generators": len(storms)}
    if given_up:  # before: a stack not keeping up with the rate; after: the reconnect's own doing
        step["given_up"] = {"before_reconnect": sum(g[0] for g in given_up), "after_reconnect": sum(g[1] for g in given_up)}
    if not loads and not accesses and not eaps:
        step["error"] = "no generator summary: " + " | ".join(o.strip().splitlines()[-1] if o.strip() else "" for o in outputs)
    return step


def parse_cpu_stat(text):
    """cgroup v2 cpu.stat as numbers: nr_periods, nr_throttled, throttled_usec and the rest."""
    values = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if value.strip().isdigit():
            values[key] = int(value)
    return values


def throttling(before, after):
    """Per container over a step: CFS periods, how many of them the CPU limit cut short, and the time it paused it.
    A container held at its limit waits out the rest of each 100 ms period: tail latency, not lower throughput."""
    result = {}
    for name, a in after.items():
        b = before.get(name, {})
        periods = a.get("nr_periods", 0) - b.get("nr_periods", 0)
        throttled = a.get("nr_throttled", 0) - b.get("nr_throttled", 0)
        result[name] = {"periods": periods, "throttled_periods": throttled,
                        "throttled_ms": round((a.get("throttled_usec", 0) - b.get("throttled_usec", 0)) / 1000),
                        "throttled_pct": round(100 * throttled / periods, 1) if periods else 0.0}
    return result


def throttle_summary(t):
    """'node-1 34%, server-a 2%': the containers the CPU limit paused in a step, worst first."""
    hit = sorted(((v["throttled_pct"], n) for n, v in t.items() if v["throttled_periods"]), reverse=True)
    return ", ".join(f"{n} {pct:g}%" for pct, n in hit)


RADSEC = re.compile(r'^radiusward_server_radsec_total\{[^}]*result="([a-z_]+)"[^}]*\} (\S+)')


def radsec_counters(urls):
    """The RADIUS servers' RadSec counters, summed: requests, replies, dropped, paused, connections..."""
    totals = {}
    for url in urls:
        try:
            text = subprocess.run(["curl", "-s", "--max-time", "5", f"{url}/metrics"],
                                  capture_output=True, text=True).stdout
        except OSError:
            continue
        for line in text.splitlines():
            m = RADSEC.match(line)
            if m:
                totals[m.group(1)] = totals.get(m.group(1), 0) + int(float(m.group(2)))
    return totals


LOW_DISK = 2 << 30  # below this, members and PostgreSQL may soon be unable to write: a step's result says so


def verdict(step, limit_ms):
    """Why a step failed: (reasons, load_limited). A step that is short of its target rate while every request was answered and
    p99 stayed within the limit was limited by the load generators or the host, not by radiusward."""
    reasons, server = [], False
    if "error" in step:
        reasons.append(step["error"])
        server = True
    if step.get("disk_free_bytes") is not None and step["disk_free_bytes"] < LOW_DISK:
        reasons.append(f"disk nearly full ({step['disk_free_bytes'] / (1 << 30):.1f} GiB free): the cluster cannot "
                       f"make records durable, so it stops answering")
        server = True
    restarted = {n: c for n, c in step.get("restarts", {}).items() if c}
    if restarted:
        causes = step.get("restart_details", {})
        reasons.append("restarted during the step: " + ", ".join(
            f"{n} ×{c}" + restart_cause(causes.get(n)) for n, c in sorted(restarted.items())))
        server = True
    a, x = step.get("accounting", {}), step.get("access", {})
    if a.get("failed"):
        g = step.get("given_up")
        reasons.append(f"{a['failed']} accounting requests unanswered "
                       + (f"within {TIMEOUT_S} s" if a.get("attempts") == 1 else f"after {ATTEMPTS} attempts")
                       + (f" ({g['before_reconnect']} before the reconnect, {g['after_reconnect']} after it)" if g else ""))
        server = True
    if x.get("timeouts") or x.get("unexpected"):
        reasons.append(f"{x.get('timeouts', 0)} Access-Request timeouts, {x.get('unexpected', 0)} wrong answers")
        server = True
    e = step.get("eap", {})
    if e.get("failed") or e.get("rejected"):
        reasons.append(f"{e.get('failed', 0)} EAP logins failed, {e.get('rejected', 0)} rejected")
        server = True
    if step.get("p99_ms") is not None and step["p99_ms"] > limit_ms:
        slow = e.get("slow")
        steady = " after the first {} s".format(e["steady_after_s"]) if "steady_p99_ms" in e else ""
        reasons.append(f"p99{steady} {step['p99_ms']} ms > {limit_ms} ms" + (
            f" ({slow} logins over {e['slow_over_ms']} ms: {e['slow_early']} in the first {e['early_s']} s,"
            f" {e['slow_resent']} waited for a resend)" if slow else ""))
        server = True
    short = step.get("rps") is not None and step["rps"] < 0.9 * step["target_rps"]
    if short:
        reasons.append(f"only {step['rps']} of {step['target_rps']} requests/s arrived")
    return reasons, short and not server


def log_time(line):
    """A `docker logs --timestamps` line's time as a sortable string: Docker drops the fraction's trailing zeros, so
    2026-12-13T19:24:01.5Z would sort after …01.123456789Z as text; the fraction is padded to nine digits first."""
    stamp = line.split(" ", 1)[0]
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(.*)$", stamp)
    return (m.group(1) + "." + (m.group(2) or "").ljust(9, "0")) if m else stamp


def restart_cause(details):
    """" (exit code 3, killed for memory: java.lang.OutOfMemoryError …)" from a container's restart details."""
    if not details:
        return ""
    parts = []
    if details.get("exit_codes"):
        parts.append("exit code " + ", ".join(str(c) for c in details["exit_codes"]))
    if details.get("oom_killed"):
        parts.append("killed for memory")
    tail = details.get("log_tail") or []
    telling = [l for l in tail if re.search(r"OutOfMemoryError|Exception|Error|FATAL|SIGKILL", l)]
    if telling or tail:
        parts.append((telling or tail)[-1].strip()[:160])
    return f" ({'; '.join(parts)})" if parts else ""


def only_slow(step):
    """Whether latency was the step's only problem: every request answered, nothing restarted. Such a step may have
    met a noisy moment on a shared host and is worth one more try; a lost request or a crash is not noise."""
    return bool(step["problems"]) and not step["load_limited"] and all(p.startswith("p99 ") for p in step["problems"])


def host_cpus():
    """The CPUs of the host the generators run on when they share it with the stack."""
    return os.cpu_count() or 1


def generator_cap(args, shared, cpus):
    """How many generators a step may grow to. On a host shared with the stack, at most its CPUs: more would take CPU
    from radiusward and measure the host instead (a 4-CPU runner with 8 generators overloads and does not recover).
    External or remote generators have their own machines: --max-generators."""
    if not shared:
        return args.max_generators
    return max(args.generators, min(args.max_generators, cpus or 1))


def ladder(workload, steps, args, image, first):
    """Climbs `steps` until one fails, then bisects between the last good and the failed rate down to --resolution.
    A step that only misses its rate while latency is fine is run again with twice the generators (up to
    --max-generators); if it still misses, the ladder stops there and the ceiling is a lower bound (load_limited)."""
    log(f"{workload}: ladder {steps}")
    results = []
    probes = 0
    dirty = False  # the last step overloaded the stack: what it left behind would decide the next one
    warm = False  # an EAP ladder warms a fresh stack up first (JIT, first handshakes), unrecorded
    warmup = args.eap_warmup if workload in EAP_WORKLOADS else 0

    def probe(rate, count):
        nonlocal probes, dirty, warm
        if dirty and args.reset:
            STACK.reset()
            warm = False
        if warmup and not warm:
            log(f"  warm-up: {warmup} s at {rate}/s, not recorded")
            generators(workload, rate, warmup, count, image, first + probes * PROBE_SESSIONS, args.interim)
            warm = True
        restarts_before = STACK.restarts()
        cpu_before = STACK.cpu_stats()
        # session ids are 32-bit: workloads 320M apart, probes PROBE_SESSIONS, generators GENERATOR_SESSIONS
        urls = {f"node-{n}": u for n, u in enumerate(STACK.member_urls())}
        urls.update({f"server-{n}": u for n, u in enumerate(STACK.server_urls())})
        before, started = {name: scrape(u) for name, u in urls.items()}, time.time()
        with Sampler(enabled=not STACK.remote) as sampler:
            outputs = generators(workload, rate, args.duration, count, image, first + probes * PROBE_SESSIONS,
                                 args.interim)
        probes += 1
        after, elapsed = {name: scrape(u) for name, u in urls.items()}, time.time() - started
        for name, values in after.items():  # cores in use over the step, from the process's own CPU time
            if "cpu_seconds_total" in values and "cpu_seconds_total" in before.get(name, {}):
                values["cpu_cores"] = round(
                    (values["cpu_seconds_total"] - before[name]["cpu_seconds_total"]) / elapsed, 2)
        step = combine(outputs, rate, workload, args.duration)
        step["generators"] = count
        step["containers"] = sampler.summary() or {
            name: {"cpu_avg_pct": v["cpu_cores"] * 100, "cpu_max_pct": v["cpu_cores"] * 100,
                   "mem_max_bytes": int(v.get("heap_used_bytes", 0) + v.get("direct_bytes", 0))}
            for name, v in after.items() if "cpu_cores" in v}
        step["members"] = {n: v for n, v in after.items() if n.startswith("node-")}
        step["servers"] = {n: v for n, v in after.items() if n.startswith("server-")}
        step["disk_free_bytes"] = STACK.disk_free()
        step["restarts"] = {n: c - restarts_before.get(n, 0) for n, c in STACK.restarts().items()}
        restarted = sorted(n for n, c in step["restarts"].items() if c)
        if restarted:  # why: exit code, killed for memory, the last log lines
            step["restart_details"] = STACK.restart_details(restarted, started)
        step["throttling"] = throttling(cpu_before, STACK.cpu_stats())
        step["problems"], step["load_limited"] = verdict(step, args.p99_limit)
        dirty = bool(step["problems"]) and not step["load_limited"]
        results.append(step)
        throttled = throttle_summary(step["throttling"])
        log(f"  {rate:>6}/s ×{count} → {step['rps']:>8}/s, p99 {step['p99_ms']} ms"
            + (f" [throttled: {throttled}]" if throttled else "")
            + ((f"  ✗ {'; '.join(step['problems'])}" + (" (load-limited)" if step["load_limited"] else ""))
               if step["problems"] else "  ✓"))
        time.sleep(args.pause)
        return step

    count = args.generators
    shared = not (getattr(args, "external_generators", False) or getattr(STACK, "remote", False))
    cap = generator_cap(args, shared, host_cpus())

    def step_at(rate):
        nonlocal count  # once more generators were needed, the higher rates keep them
        step = probe(rate, count)
        retries = args.step_retries
        while only_slow(step) and retries > 0 and probes < MAX_PROBES:
            retries -= 1
            step["repeated"] = True  # kept in the result, but the try after it decides the step
            log("  only latency failed: once more, to rule out a noisy moment")
            step = probe(rate, count)
        while step["load_limited"] and count * 2 <= cap and probes < MAX_PROBES:
            count *= 2
            log(f"  short of the rate with latency fine: again with {count} generators")
            step = probe(rate, count)
        if step["load_limited"] and count * 2 > cap and cap < args.max_generators:
            step["generator_cap"] = cap
            log(f"  not more generators: this host has {cap} CPUs, shared with radiusward; the ceiling is a lower bound")
        return step

    good, failed = None, None
    for rate in steps:
        if probes >= MAX_PROBES:
            break
        step = step_at(rate)
        if step["problems"]:
            failed = step
            break
        good = step
    if failed is not None and not failed["load_limited"]:
        low = good["target_rps"] if good else 0
        high = failed["target_rps"]
        while low and high - low > max(args.resolution * low, 100) and probes < MAX_PROBES:
            mid = int(round((low + high) / 2 / 50) * 50)
            step = step_at(mid)
            if step["problems"]:
                failed = step
                high = mid
                if step["load_limited"]:
                    break
            else:
                good = step
                low = mid
    passed = [r["rps"] for r in results if not r["problems"]]
    load_limited = failed is not None and failed["load_limited"]
    if load_limited:
        passed.append(failed["rps"])  # every request answered, latency fine: radiusward carried what arrived
    return {"steps": results, "ceiling_rps": max(passed, default=0), "load_limited": load_limited,
            "stopped_by": "; ".join(failed["problems"]) if failed else None}


def leader():
    for n, url in enumerate(STACK.member_urls()):
        if not url:
            continue
        try:
            import urllib.request
            with urllib.request.urlopen(f"{url}/ready", timeout=3) as r:
                if '"LEADER' in r.read().decode():
                    return n
        except Exception:
            continue
    return None


def failover(ceiling, args, image):
    rate = int(ceiling * 0.7)
    if rate < 50:
        return {"skipped": "no accounting ceiling"}
    log(f"failover: {rate}/s of accounting, the leader killed after 30 s")
    victim = {}

    def kill():
        time.sleep(30)
        n = leader()
        victim["member"] = n
        if n is not None:
            STACK.kill_member(n)
            log(f"  killed member {n}")

    killer = threading.Thread(target=kill)
    killer.start()
    with Sampler(enabled=not STACK.remote):
        outputs = generators("accounting", rate, max(90, args.duration), args.generators, image, 2_000_000_000,
                             args.interim)
    killer.join()
    step = combine(outputs, rate, "accounting", max(90, args.duration))
    step["killed_member"] = victim.get("member")
    step["problems"] = verdict(step, 10_000)[0]  # a failover is allowed its gap, not requests left unanswered
    log(f"  {step['rps']}/s, max {step.get('accounting', {}).get('max_ms')} ms, "
        f"{step.get('accounting', {}).get('retransmissions')} retransmissions"
        + (f"  ✗ {'; '.join(step['problems'])}" if step["problems"] else "  ✓ every request answered"))
    STACK.recover()
    return step


def storm(ceiling, args, image):
    """A reconnect storm: RadSec accounting at half its ceiling over many connections, every one of them closed and
    opened again at once halfway through, as when every NAS reconnects after a RADIUS server restart. Measures how long
    until each generator's connections were all open again, and whether a request went unanswered. A fresh stack is
    warmed up first, unrecorded: at half the ceiling from its first second a cold one falls seconds behind, which would
    be counted as the reconnect's."""
    rate = int(ceiling * 0.5)
    if rate < 50:
        return {"skipped": "no RadSec accounting ceiling"}
    seconds = 30 if args.quick else max(60, args.duration)
    connections = args.storm_connections * args.generators * len(STACK.servers())
    log(f"reconnect storm: {rate}/s of RadSec accounting over {connections} connections, all reconnected after "
        f"{seconds // 2} s")
    if args.reset and args.storm_warmup:
        log(f"  warm-up: {args.storm_warmup} s at {rate}/s, not recorded")
        generators("radsec", rate, args.storm_warmup, args.generators, image, STORM_WARMUP_FIRST_SESSION, args.interim)
        time.sleep(args.pause)
    counters_before, cpu_before = radsec_counters(STACK.server_urls()), STACK.cpu_stats()
    with Sampler(enabled=not STACK.remote):
        outputs = generators("radsec", rate, seconds, args.generators, image, STORM_FIRST_SESSION, args.interim,
                             connections=args.storm_connections, reconnect_at=seconds // 2)
    step = combine(outputs, rate, "radsec", seconds)
    step["connections"] = connections
    # what the RADIUS servers saw: a request they answered late is not one they dropped
    after = radsec_counters(STACK.server_urls())
    step["radsec_server"] = {k: after[k] - counters_before.get(k, 0) for k in after}
    step["throttling"] = throttling(cpu_before, STACK.cpu_stats())
    step["problems"] = verdict(step, 10_000)[0]  # the storm is allowed its gap, not requests left unanswered
    if "reconnect_ms" not in step:
        step["problems"].append("no generator reported its connections open again")
    r = step.get("reconnect_ms", {})
    srv = step["radsec_server"]
    if srv:
        log(f"  RADIUS servers: {srv.get('requests', 0)} requests, {srv.get('replies', 0)} replies, "
            f"{srv.get('dropped', 0)} dropped, {srv.get('paused', 0)} paused, {srv.get('replies_stale', 0)} replies "
            f"to closed connections")
    log(f"  every connection open again after {r.get('max')} ms (median {r.get('median')} ms), "
        f"max latency {step.get('accounting', {}).get('max_ms')} ms"
        + (f"  ✗ {'; '.join(step['problems'])}" if step["problems"] else "  ✓ every request answered"))
    return step


def jmh(args):
    jar = os.path.join(ROOT, "testing/benchmarks/target/benchmarks.jar")
    if not os.path.exists(jar):
        log("jmh: building testing/benchmarks")
        r = run([os.path.join(ROOT, "mvnw"), "-B", "-q", "-Pbench", "-pl", "testing/benchmarks", "-am", "package",
                 "-DskipTests", "-Djacoco.skip=true"], cwd=ROOT)
        if r.returncode != 0:
            return {"error": "build failed: " + r.stdout[-500:]}
    out = os.path.join(args.out, "jmh.json")
    r = run(["java", "--add-exports", "java.base/jdk.internal.misc=ALL-UNNAMED", "-jar", jar, "-wi", "2", "-i", "3",
             "-f", "1", "-w", "2s", "-r", "3s", "-rf", "json", "-rff", out])
    if r.returncode != 0:
        return {"error": r.stdout[-500:]}
    data = json.load(open(out))
    return [{"benchmark": b["benchmark"], "mode": b["mode"], "score": round(b["primaryMetric"]["score"], 3),
             "error": round(b["primaryMetric"]["scoreError"], 3), "unit": b["primaryMetric"]["scoreUnit"]}
            for b in data]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--steps", default="500,1000,2000,4000,8000,16000,32000,64000", help="request rates per second")
    p.add_argument("--duration", type=int, default=60, help="seconds per step")
    p.add_argument("--interim", type=int, default=10, help="interim interval of the accounting sessions")
    p.add_argument("--generators", type=int, default=4, help="load containers per step")
    p.add_argument("--max-generators", type=int, default=8,
                   help="a step short of its rate with latency fine is repeated with up to this many")
    p.add_argument("--resolution", type=float, default=0.1,
                   help="bisect between the last good and the failed step down to this share of the rate")
    p.add_argument("--workloads", default="accounting,accounting-vendor,access,mix,radsec,radsec-access,tcp,dtls,eap-tls,peap,ttls,teap,peap-resumed",
                   help="of accounting, access, mix, radsec, radsec-access, eap-tls, peap, ttls, teap, peap-resumed")
    p.add_argument("--eap-steps", default="50,100,200,400,800,1600",
                   help="EAP workloads: logins per second (a login is several round trips and a TLS handshake)")
    p.add_argument("--radsec-connections", type=int, default=4,
                   help="RadSec, TCP and DTLS workloads: links per generator and RADIUS server")
    p.add_argument("--storm-connections", type=int, default=16,
                   help="reconnect storm: TLS connections per generator and RADIUS server")
    p.add_argument("--storm-warmup", type=int, default=20,
                   help="seconds of RadSec accounting before the reconnect storm on a fresh stack, not recorded; 0: none")
    p.add_argument("--no-storm", action="store_true", help="skip the RadSec reconnect storm")
    p.add_argument("--p99-limit", type=float, default=500.0, help="ms; above it a step fails")
    p.add_argument("--step-retries", type=int, default=1,
                   help="a step that failed on latency alone (every request answered) is run again this often")
    p.add_argument("--eap-warmup", type=int, default=20,
                   help="seconds of EAP logins before an EAP ladder's first step on a fresh stack, not recorded; 0: none")
    p.add_argument("--pause", type=int, default=10, help="seconds between steps")
    p.add_argument("--image", default=os.environ.get("RADIUSWARD_IMAGE", "radiusward:dev"))
    p.add_argument("--where", default=os.environ.get("BENCH_WHERE", "local"), help="label of the environment")
    p.add_argument("--out", default=os.path.join(ROOT, "testing/benchmarks/target/bench"))
    p.add_argument("--external", action="store_true", help="use the running compose stack, leave it running")
    p.add_argument("--external-generators", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--monitoring", action="store_true", help="also start Prometheus and Grafana")
    p.add_argument("--no-failover", action="store_true")
    p.add_argument("--no-reset", action="store_true",
                   help="keep one stack for the whole run instead of a fresh one per workload and after a failed step")
    p.add_argument("--jmh", action="store_true", help="also run the JMH micro-benchmarks")
    p.add_argument("--quick", action="store_true", help="20 s steps, 250 → 4000/s, no failover")
    p.add_argument("--secret", default="testing123", help="the NAS entry's shared secret")
    p.add_argument("--target", help="server addresses of a remote stack (the ECS load balancers); implies --external")
    p.add_argument("--ecs-cluster", help="with --target: the ECS cluster, for the tasks' metrics and the failover")
    p.add_argument("--generator-hosts", type=lambda v: v.split(","), default=None,
                   help="where the generators run, round robin: 'local' or EC2 instance ids (through SSM)")
    p.add_argument("--label", action="append", default=[], help="key=value recorded in the environment")
    p.add_argument("--certificates", metavar="DIR",
                   help="only write fresh throwaway certificates (valid two days) into DIR, for RADSEC_CERTS or EAP_CERTS")
    args = p.parse_args()
    if args.certificates:
        directory = os.path.abspath(certificates(args.certificates))
        print(f"throwaway certificates in {directory} (valid two days):\n"
              f"  export RADSEC_CERTS={directory} EAP_CERTS={directory}")
        return
    global STACK, ARGS
    ARGS = args
    if args.target:
        if not args.ecs_cluster:
            sys.exit("--target needs --ecs-cluster")
        args.external = True
        STACK = EcsStack(args)
    else:
        STACK = LocalStack(args)
    if args.quick:
        args.steps, args.duration, args.pause, args.no_failover = "250,500,1000,2000,4000", 20, 5, True
        args.eap_steps = "50,200,800"
    steps = [int(s) for s in args.steps.split(",")]
    workloads = args.workloads.split(",")
    if args.max_generators > MAX_GENERATORS:
        sys.exit(f"--max-generators: at most {MAX_GENERATORS} (each generator numbers {GENERATOR_SESSIONS} sessions)")
    unknown = [w for w in workloads if w not in FIRST_SESSION]
    if unknown:
        sys.exit(f"unknown workloads: {', '.join(unknown)}")
    if STACK.remote and any(w in RADSEC_WORKLOADS or w in EAP_WORKLOADS for w in workloads):
        log("the RadSec, TCP, DTLS and EAP workloads need the compose stack: skipped")
        workloads = [w for w in workloads if w not in RADSEC_WORKLOADS and w not in EAP_WORKLOADS]
    os.makedirs(args.out, exist_ok=True)
    os.environ["RADIUSWARD_IMAGE"] = args.image
    # a stack this harness started is recreated between workloads; one it was given (--external, ECS) is not
    args.reset = not args.external and not args.no_reset
    args.radsec_certs = None
    if any(w in RADSEC_WORKLOADS or w in EAP_WORKLOADS for w in workloads):
        # absolute: compose resolves a relative path from deploy/compose, not from here
        given = os.environ.get("RADSEC_CERTS")
        if given and expires_within(given, 86_400):  # the throwaway ones last two days: a stale one fails every TLS step
            sys.exit(f"RADSEC_CERTS={given}: the servers' certificate is missing or expires within a day; make new ones"
                     f" with scripts/bench.py --certificates {given}")
        args.radsec_certs = os.path.abspath(given or certificates(certificates_dir(args.out)))
        os.environ["RADSEC_CERTS"] = args.radsec_certs
        if any(w in RADSEC_WORKLOADS for w in workloads):
            EXTRA_FILES.append(RADSEC_FILE)
    if any(w in EAP_WORKLOADS for w in workloads):
        os.environ["EAP_CERTS"] = args.radsec_certs  # the same CA, server and client certificates
        EXTRA_FILES.append(EAP_FILE)
    eap_steps = [int(x) for x in args.eap_steps.split(",")]

    if not args.external:
        log(f"starting the compose stack ({args.image})")
        compose("down", "-v", profiles=["monitoring", "backup"])
        r = compose("up", "-d", "--wait", profiles=["monitoring"] if args.monitoring else ())
        if r.returncode != 0:
            sys.exit("compose up failed:\n" + r.stdout + r.stderr)
    result = {"schema": 2, "environment": environment(args, args.image),
              "settings": {"steps": steps, "eap_steps": eap_steps, "duration_s": args.duration, "generators": args.generators,
                           "max_generators": args.max_generators, "resolution": args.resolution,
                           "p99_limit_ms": args.p99_limit, "interim_s": args.interim,
                           "radsec_connections": args.radsec_connections, "fresh_stack_per_workload": args.reset},
              "workloads": {}}
    try:
        for i, w in enumerate(workloads):
            if i > 0 and args.reset:  # a ladder ends by overloading the stack: the next one starts on a fresh one
                STACK.reset()
            result["workloads"][w] = ladder(w, eap_steps if w in EAP_WORKLOADS else steps, args, args.image,
                                            FIRST_SESSION[w])
        ceiling = result["workloads"].get("accounting", {}).get("ceiling_rps", 0)
        if not args.no_failover:
            if args.reset:
                STACK.reset()
            result["failover"] = failover(ceiling, args, args.image)
        if "radsec" in result["workloads"] and not args.no_storm:
            if args.reset:
                STACK.reset()
            result["storm"] = storm(result["workloads"]["radsec"]["ceiling_rps"], args, args.image)
        if args.jmh:
            result["jmh"] = jmh(args)
    finally:
        name = os.path.join(args.out, f"bench-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json")
        json.dump(result, open(name, "w"), indent=2)
        log(f"result: {name}")
        for w, r in result["workloads"].items():
            log(f"  {w:<10} ceiling {'≥ ' if r.get('load_limited') else ''}{r['ceiling_rps']}/s"
                + (" (load-limited: the generators or the host, not radiusward)" if r.get("load_limited") else ""))
        if not args.external:
            compose("down", "-v", profiles=["monitoring", "backup"])


if __name__ == "__main__":
    main()
