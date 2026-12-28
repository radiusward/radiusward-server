# Benchmarks

How much radiusward carries, measured the same way everywhere ([ADR 0066](../adr/0066-benchmarks.md),
[plan](../plans/benchmarks.md)).

```bash
scripts/bench.py                      # the full ladder against a fresh compose stack, then failover, one JSON file
scripts/bench.py --quick              # 20 s steps up to 4000/s, no failover: a first look
scripts/bench.py --jmh                # also the JMH micro-benchmarks (testing/benchmarks)
scripts/bench.py --external --workloads accounting --steps 1000,2000   # against a stack that already runs
scripts/bench.py --workloads radsec,radsec-access --no-failover        # RadSec only, with the reconnect storm
scripts/bench.py --workloads tcp,dtls --no-failover                    # accounting over plain TCP and DTLS
scripts/bench.py --workloads peap,eap-tls,peap-resumed --no-failover   # EAP logins only
```

The image is `radiusward:dev` (`--image` or `RADIUSWARD_IMAGE` for another). Results land in
`testing/benchmarks/target/bench/` (`--out`).

| Option | Default | |
|---|---|---|
| `--steps` | `500,1000,2000,4000,8000,16000,32000,64000` | target request rates per second; 64,000 since 2026-11-30, when a fast runner passed every step up to 32,000 and the ceilings were only lower bounds |
| `--duration` | `60` | seconds per step |
| `--generators` | `4` | radclient containers per step |
| `--max-generators` | `8` | a step short of its rate with latency fine is repeated with up to this many; generators that share the host with the stack, never more than its CPUs |
| `--resolution` | `0.1` | bisect between the last good and the failed step down to this share of the rate |
| `--workloads` | `accounting,accounting-vendor,access,mix,radsec,radsec-access,tcp,dtls,eap-tls,peap,ttls,teap,peap-resumed` | which ladders; the RadSec, TCP, DTLS and EAP ones only against the compose stack |
| `--certificates DIR` | | only write fresh throwaway certificates (valid two days) into `DIR` for `RADSEC_CERTS` / `EAP_CERTS`, then exit; a given `RADSEC_CERTS` that expires within a day stops a run |
| `--eap-steps` | `50,100,200,400,800,1600` | EAP workloads: target logins per second (`--quick`: `50,200,800`) |
| `--radsec-connections` | `4` | RadSec, TCP and DTLS workloads: links per generator and RADIUS server |
| `--storm-connections` | `16` | reconnect storm: TLS connections per generator and RADIUS server (with 4 generators and 2 servers: 128) |
| `--storm-warmup` | `20` | seconds of RadSec accounting before the reconnect storm on a fresh stack, not recorded; `0`: none |
| `--no-storm` | | skip the reconnect storm |
| `--p99-limit` | `500` | ms; above it a step fails |
| `--step-retries` | `1` | a step that failed on latency alone (every request answered, nothing restarted) runs again this often; the try after it decides |
| `--eap-warmup` | `20` | seconds of EAP logins before an EAP ladder's first step on a fresh stack, not recorded; `0`: none |
| `--interim` | `10` | interim interval of the accounting sessions, seconds |
| `--pause` | `10` | seconds between steps |
| `--where` | `local` (`BENCH_WHERE`) | the environment's label in the result and on the pages |
| `--external` | | use the running compose stack and leave it running |
| `--monitoring` | | also start Prometheus and Grafana, to watch a run |
| `--no-failover` | | skip the leader kill |
| `--no-reset` | | keep one stack for the whole run; by default a stack the harness started is recreated before each workload, before the failover and the storm, and after a step that left requests unanswered |
| `--jmh` | | also run the JMH suite |
| `--quick` | | 20 s steps, 250 → 4000/s, no failover |
| `--secret` | `testing123` | the NAS entry's shared secret |
| `--target` | | RADIUS server addresses of a remote stack (the ECS load balancers); no compose stack |
| `--ecs-cluster` | | with `--target`: the ECS cluster, to find the tasks' metrics and stop the leader's task |
| `--generator-hosts` | `local` | where the generators run, round robin: `local` or EC2 instance ids (started through SSM) |
| `--label` | | `key=value` recorded in the result's environment (region, instance types) |

Against a remote stack the CPU per process comes from `radiusward_process_cpu_seconds_total` on each `/metrics`
(cores in use over the step) instead of `docker stats`, and the failover stops the leader's ECS task; ECS replaces it
and the harness waits until every member is ready again.

## What it measures

- **Ladders** for `accounting` (Start and Interim records of fresh sessions through both RADIUS servers),
  `accounting-vendor` (the same with the 16 attributes of a Cisco BNG on every record, `radclient load --vendor
  cisco-bng`: about 2.6 times the log and 2.9 times the JSON per event of plain records, as NAS devices send them),
  `access` (Access-Requests with PAP, CHAP and MS-CHAPv2, all correct: rejects are held back `auth.reject.delay` on
  purpose and would set the p99) and `mix` (70 % accounting, 30 % authentication). Each step runs `--generators` radclient
  containers on the stack's network for `--duration` seconds at a share of the target rate.
- A step **fails** when an accounting request goes unanswered (no Accounting-Response after the load generator's
  4 attempts, which radiusward allows since it never answers before the commit; whether acknowledged records survive is
  what the [fault-injection tests](strategy.md) check), an Access-Request times out or is answered wrongly, the p99
  latency passes `--p99-limit` (500 ms), or less than 90 % of the target rate is answered (the achieved rate counts
  answers over the step's length, not requests sent).
- A step that failed **on latency alone** (p99 over the limit while every request was answered, the rate arrived and
  nothing restarted) runs **once more** (`--step-retries`) before it counts: on a shared runner one noisy minute
  otherwise sets the ceiling, as on 2026-12-13 when RadSec accounting failed at 8,000/s with p99 587 ms after holding
  16,000/s a week before. Both tries stay in the result (the first marked `repeated`); a lost request or a restart is
  never tried again.
- After the first failed step the harness **bisects** between the last good and the failed rate until they are
  `--resolution` (10 %) apart; the highest rate that passed is the **ceiling**.
- A step that only misses its rate while every request was answered and p99 stayed within the limit was held back by the load
  generators or the host, not by radiusward: it runs again with twice the generators (up to `--max-generators`).
  If it still misses, the ladder stops and the ceiling is a **lower bound**, shown as "≥" and marked `load_limited`.
  Generators that share the host with the stack (not `--external`, not ECS) never outnumber its CPUs: on 2026-12-20 a
  4-CPU runner retried RadSec Access-Requests with 8 generators, the host was overloaded, and the ladder recorded half
  the rate the 4 had just carried. Such a step says so (`generator_cap`) and its ceiling is a lower bound.
- **A fresh stack** before each workload, the failover and the storm, and after a step that left requests unanswered
  (a stack the harness started; not `--external` or ECS, and not with `--no-reset`). A ladder ends by overloading the
  stack, and what an overload leaves behind would otherwise decide the steps after it: on 2026-12-06 the 64,000/s
  accounting step filled the runner's 14 GB disk (every member keeps the log until the next snapshot, PostgreSQL its
  copy of every record), the cluster rightly stopped answering, and every later workload and the failover failed.
- Per step the **free disk** where Docker keeps the volumes and the **restarts** of each member and RADIUS server; less
  than 2 GiB free or a restart fails the step and says so. For a restart it also keeps **why** (`restart_details`): the
  container's exit codes and whether the kernel killed it for memory (Docker's `die` and `oom` events during the step)
  and its last 40 log lines; the step's reason names the cause, e.g. "server-a ×1 (exit code 3; …OutOfMemoryError…)".
  On 2026-12-13 a RADIUS server restarted at 32,000/s accounting with nothing kept to say why. The weekly job first
  deletes the runner's unused toolchains for more room.
- The **CPU model** and the disk's **fsync time** (milliseconds per synchronous 4 KiB write, `dd oflag=dsync` on a
  volume on the disk Docker keeps the stack's volumes on) in the result's environment and in each run's header on the
  pages. GitHub's shared runners differ in both from run to run (on 2026-12-06 the same server code reached 60,601 and
  15,187 Access-Requests/s in two runs, and accounting p99 at 500/s was 25 ms in one and 237 ms in another while
  authentication stayed fast): the cluster waits for the fsync before every Accounting-Response, so a slow disk shows
  in accounting latency only. Compare runs on similar machines, and judge a change by the trend, not by one run. The
  pages draw one trend line per environment and CPU model: GitHub's shared runners come with different CPUs (an AMD
  EPYC on 2026-12-13, an Intel Xeon a week later, every JMH score 8–21 % apart with no change to the code they run).
- Per step the **CPU throttling** of each member and RADIUS server from its cgroup `cpu.stat`: the share of 100 ms
  periods its CPU limit cut short and the time it was paused (`throttling`, also in the step's log line and, at each
  ceiling, on the pages). A container held at its limit waits out the rest of the period, which shows as tail latency
  at rates far below the ceiling.
- In the reconnect storm, the RADIUS servers' **RadSec counters** (`radsec_server`: requests, replies, dropped,
  paused, replies to closed connections), so a request answered after the generator's timeout is told apart from one
  the server dropped.
- `radclient load` catches up after a stall of up to 100 ms (a GC pause, a busy host) by sending faster for a moment,
  so short stalls do not lower the delivered rate.
- Per step: throughput, p50/p99/max latency, retransmissions, every container's average and peak CPU and peak memory
  (`docker stats`, generators included, so a saturated generator shows), and the members' heap, direct memory, GC
  time, sessions and log position (`/metrics`).
- **Failover**: accounting at 70 % of its ceiling for 90 s with the leader killed after 30 s; losses fail it, the
  gap shows as the maximum latency.
- **RadSec** (`radsec`, `radsec-access`): the accounting and authentication ladders over long-lived TLS connections
  (RFC 6614, `radclient load --transport radsec`), against the stack with
  [`compose.radsec.yaml`](../../deploy/compose/compose.radsec.yaml) and throwaway certificates (a CA, the servers'
  and a NAS certificate, made with `openssl` in `<out>-certificates`, beside the results and never uploaded with
  them, or `RADSEC_CERTS`). A request is not resent on its connection (RFC 6613 §2.6.1): one without an answer within
  the timeout fails the step. The RADIUS server's RadSec
  agent does its record encryption on one thread, so its ceiling may lie below UDP's; these ladders say where.
- **TCP and DTLS** (`tcp`, `dtls`): the accounting ladder over long-lived plain TCP connections to ports 1813 (RFC 6613,
  `--transport tcp`, the NAS's secret) and over DTLS 1.2 associations to UDP port 2083 (RFC 7360, `--transport dtls`,
  the RadSec certificates, the secret `radsec`), against the same overlay. Over TCP a request is not resent on its
  connection, as over RadSec; over DTLS it is, on its association, like UDP. Each accounting workload numbers its
  sessions in a range of its own (320 million: 19 probes of up to 8 generators), so a stack that is not recreated
  between workloads never sees one workload's sessions in another's.
- **EAP** (`eap-tls`, `peap`, `ttls`, `teap`, `peap-resumed`): ladders of whole EAP logins per second over UDP
  (`radclient load --auth-methods`, 32 logins at a time per generator), against the stack with
  [`compose.eap.yaml`](../../deploy/compose/compose.eap.yaml) and the RadSec certificates. A login is a TLS handshake
  and several round trips (7–9), so these ceilings are logins, not requests, and lie far below the others. A failed or
  rejected login fails the step. On a fresh stack a ladder first logs in for `--eap-warmup` seconds, unrecorded: the
  first handshakes of a cold JVM are slow, and on 2026-12-13, without a warm-up, every EAP ladder failed its first step
  (p99 2–3 s at 48 logins/s, p50 under 10 ms). Each step also keeps the latencies' spread (`p90_ms`, `p999_ms`,
  `max_ms`) and the logins over 500 ms: how many began in the step's first 10 s (`slow_early`, a cold server) and how
  many took the 3 s timeout or more (`slow_resent`, a request sent again); a failed step's reason says both. An EAP step
  is judged by the p99 of the logins started after each generator's first 10 s (`steady_p99_ms`; the full `p99_ms` is
  kept beside it): every step starts fresh generators, whose own JVM and first handshakes are cold, and on 2026-12-20,
  warm-up or not, every EAP ladder failed its first step on 86–110 such logins, all in the first 10 s. `peap-resumed` makes each generator thread a device that roams back: its later logins
  resume its own session and skip the key exchange and the inner MS-CHAPv2. The load generators are JDK clients and offer the
  post-quantum hybrid key exchange (X25519MLKEM768) that JDK 25 prefers; devices that do not cost the server less.
- **Reconnect storm**: RadSec accounting at half its ceiling over `--storm-connections` connections per generator and
  server, every one closed and opened again at once halfway through (`--reconnect-at`), as when every NAS reconnects
  after a RADIUS server restart. It records how long until each generator's connections were all open again (the
  longest and the median, `reconnect_ms`), the gap as the maximum latency, and fails on requests left unanswered;
  requests in flight on a closed connection are sent again on the new one. Over RadSec and TCP a request has one
  attempt of 3 s, since it is not sent again on its connection (RFC 6613 §2.6.1); one answered later counts as
  unanswered too. `given_up` tells those given up before the reconnect from those after it: only the latter can be the
  reconnect's. On a fresh stack accounting runs for `--storm-warmup` seconds first, unrecorded: at half the ceiling from
  its first second, a cold stack falls seconds behind.
- **JMH** (`--jmh`): the codec and hot-path micro-benchmarks, as scores with their error. The pages show the RADIUS
  packet path (`CodecBenchmark`); the TACACS+ codec's scores (`TacacsCodecBenchmark`) are in the JSON only.

## Where it runs

| Where | How | Read the numbers as |
|---|---|---|
| any machine | `scripts/bench.py` | a lower bound: members, RADIUS servers and generators share the CPUs (`environment.shared_host`) |
| GitHub runner | `bench.yml`, Sundays and on demand; artifact `results-bench` | a weekly trend on a 4-vCPU runner |
| AWS | `scripts/bench-aws.sh` or `bench-aws.yml` on demand: the ECS stack with generators on their own instances ([below](#on-amazon-ecs)) | the ceiling per profile |

On a MacBook (Colima, 8 vCPU) the first runs carried accounting at 1,000/s (p99 61 ms), authentication at 2,000/s
(p99 29 ms) and the mix at 2,000/s with every step passing; a leader kill at 700/s left nothing unanswered and caused no
retransmission (longest wait 2.2 s).

On a GitHub runner (4 vCPU shared by three members, two RADIUS servers, PostgreSQL and the generators), the run of
2026-11-11 with the refined ladder carried:

| Workload | Ceiling | Stopped by | CPU at the ceiling |
|---|---|---|---|
| accounting | **3,731/s** | p99 609 ms at 4,000/s | members 0.5–0.7 cores each, RADIUS servers 0.6 each: the runner's 4 cores busy |
| authentication | **≥ 15,053/s** | nothing: every step up to 16,000/s passed, p99 200 ms | RADIUS servers 0.7 each, members 0.2 |
| mix (70/30) | **6,821/s** | p99 708 ms at 7,500/s | |

A leader killed at 2,611/s left nothing unanswered and caused no retransmission (longest wait 2.5 s). JMH: the full receive
path at 1.3 operations/µs, about 1.3 million packets per second on one core. Accounting is bounded by replication
and fsync on three members sharing four cores; authentication runs on the RADIUS servers and stays far from its limit. The
numbers of one shared runner vary from run to run (the mix carried more accounting than the accounting ladder
alone), so the pages show the trend. The first run, before the ladder was refined, reported 3,788 / 3,701 /
1,929 per second: its authentication and mix figures were limits of the coarse steps and the load generators
([findings](../plans/benchmarks.md#findings-from-the-first-github-run)). Every run is on the
[published pages](https://radiusward.github.io/radiusward-server/benchmarks/).

## On Amazon ECS

`scripts/bench-aws.sh` runs the same harness against the ECS stack ([aws-ecs.md](../operations/aws-ecs.md)) with the
load generators on their own Graviton instances, so the result is radiusward's ceiling on that profile, not a
shared machine's:

```bash
aws sso login --profile <aws profile>
AWS_PROFILE=<aws profile> scripts/bench-aws.sh --profile small --region eu-central-1   # then --profile standard
```

1. Deploys `deploy/aws/bench/generators.yaml` (test only: a VPC with public and private subnets, one NAT gateway, a
   results bucket, two to four c7g.xlarge generators reachable only through SSM) and the radiusward stack in its
   private subnets with internal load balancers.
2. Configures the RADIUS servers for the benchmark: a fresh NAS secret, a NAS entry for the VPC, the `load` user in the
   users file secret, authentication on.
3. Runs `scripts/bench.py` on the first generator through SSM (`--target`, `--ecs-cluster`, `--generator-hosts`):
   generators on every instance, CPU per process from `/metrics`, the failover by stopping the leader's task.
4. Copies the result to `testing/benchmarks/target/bench/` and **deletes both stacks**, also after a failure or
   Ctrl-C (`--keep` leaves them, `--delete-only` removes them later).

It takes about an hour per profile and costs a few dollars. Credentials are short-lived (IAM Identity Center); the
account needs room for about 16 vCPUs of on-demand standard instances. From GitHub Actions, `bench-aws.yml` runs it
on demand with OpenID Connect: deploy `deploy/aws/bench/github-oidc.yaml` once (a role only this repository's
`main` may assume, limited to `radiusward-bench-*` stacks and roles), store its `RoleArn` as the repository variable
`AWS_BENCH_ROLE_ARN` and the region as `AWS_BENCH_REGION`; `reports.yml` publishes the results as `aws-small` and
`aws-standard`.

## Published results

After every `bench` and `bench-aws` run on `main`, `reports.yml` publishes the
[Benchmarks pages](https://radiusward.github.io/radiusward-server/benchmarks/) next to the test reports, written for
readers who do not know the harness: what radiusward is and how a result is measured, then per environment
(dedicated machines first) the result cards — the three ceilings with their p99 and p50, and the leader killed under
load — what ran on the machine, the peak memory, each ladder as two charts with a caption (target against answered
rate, p99 against the 500 ms limit), CPU and memory per process at the ceiling, every step sorted by rate with its run
order, the RADIUS server's packet path from JMH in nanoseconds per packet and packets per second on one core, the trend over
all runs, and links to the other reports and to reproducing the numbers. The summary, the landing card and the badge
show the newest run on dedicated machines once there is one. Claims stay with what was measured: no extrapolation to
other machines, no comparisons with other products. The runs are kept inside the site's state (`benchmarks/runs/`), like the reports'
history; the landing page has a card and the README a badge (`badges/bench.json`). A result made elsewhere is
published by attaching it to a run as `results-bench` and running `reports.yml` by hand with that run's id; without
one it publishes the latest successful `bench` run. Locally:

```bash
python3 scripts/bench-pages.py testing/benchmarks/target/bench site    # → site/benchmarks/index.html
```
