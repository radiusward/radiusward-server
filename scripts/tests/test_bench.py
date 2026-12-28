# Copyright 2026 The radiusward Authors
# SPDX-License-Identifier: Apache-2.0
"""Unit tests of the benchmark harness's decisions (scripts/bench.py): parsing the generators' summaries, the verdict
of a step, and the ladder's climb, bisection and load-limited retries, with fake generators instead of containers.

  python3 -m unittest discover -s scripts/tests
"""

import importlib.util
import os
import subprocess
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "..", file))
    module = importlib.util.module_from_spec(spec)
    # the harness asks docker which compose it has when imported; no docker is needed here
    with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
        spec.loader.exec_module(module)
    return module


bench = load("bench", "bench.py")


def load_line(sent, acked, failed, seconds, p50, p99):
    return (f"load: sent {sent}, acked {acked}, failed {failed}, retransmissions 0 in {seconds}s "
            f"({acked / seconds:.1f} req/s); latency p50 {p50} ms, p99 {p99} ms, max {p99 * 2} ms")


def access_line(sent, accepted, rejected, timeouts, p50, p99):
    return (f"access: sent {sent} ({rejected} with a wrong password), accepted {accepted}, rejected {rejected}, "
            f"challenged 0, timeouts {timeouts}, unexpected 0; latency p50 {p50} ms, p99 {p99} ms")


class ParsingTest(unittest.TestCase):

    def test_sizes_from_docker_stats(self):
        self.assertEqual(bench.parse_size("512MiB"), 512 << 20)
        self.assertEqual(bench.parse_size("1.5GiB"), int(1.5 * (1 << 30)))
        self.assertEqual(bench.parse_size("20kB"), 20_000)
        self.assertEqual(bench.parse_size("—"), 0)

    def test_generator_summaries_are_combined_into_one_step(self):
        outputs = ["noise\n" + load_line(6000, 6000, 0, 60, 2.0, 9.0), load_line(6000, 5900, 2, 60, 4.0, 30.0)]
        step = bench.combine(outputs, 200, "accounting", 60)
        self.assertEqual(step["accounting"]["sent"], 12000)
        self.assertEqual(step["accounting"]["acked"], 11900)
        self.assertEqual(step["accounting"]["failed"], 2)
        self.assertEqual(step["accounting"]["rps"], round(11900 / 60, 1), "answered requests over the step's length")
        self.assertEqual(step["accounting"]["p50_ms"], 3.0, "median of the generators")
        self.assertEqual(step["p99_ms"], 30.0, "the worst generator")
        self.assertEqual(step["generators"], 2)

    def test_access_answers_count_accepted_rejected_and_challenged(self):
        step = bench.combine([access_line(1000, 900, 100, 0, 1.0, 4.0)], 20, "access", 50)
        self.assertEqual(step["access"]["rps"], 20.0)
        self.assertEqual(step["rps"], 20.0)
        mixed = bench.combine([load_line(700, 700, 0, 10, 1.0, 5.0) + "\n" + access_line(300, 300, 0, 0, 1.0, 7.0)],
                              100, "mix", 10)
        self.assertEqual(mixed["rps"], 100.0)
        self.assertEqual(mixed["p99_ms"], 7.0)

    def test_an_eap_step_is_judged_after_the_generators_first_seconds(self):
        eap = ("eap: started 600, accepted 600, rejected 0, failed 0 in 10.0s (60 logins/s, 0 resumed, 9 rounds on"
               " average); latency p50 40.0 ms, p99 1967.7 ms")
        spread = ("eap: latency p90 80.0 ms, p99.9 2100.0 ms, max 2200.0 ms; over 500 ms 86 (86 in the first 10 s,"
                  " 0 waited for a resend)")
        steady = "eap: after the first 10 s: p99 120.5 ms over 480 logins"
        step = bench.combine([eap + "\n" + spread + "\n" + steady], 60, "eap-tls", 10)
        self.assertEqual(step["eap"]["p99_ms"], 1967.7, "the full p99 is kept")
        self.assertEqual(step["eap"]["steady_p99_ms"], 120.5)
        self.assertEqual(step["p99_ms"], 120.5, "the step is judged by the warm part")
        self.assertEqual(bench.verdict(step, 500.0), ([], False))
        cold = bench.combine([eap + "\n" + spread], 60, "eap-tls", 10)
        self.assertEqual(cold["p99_ms"], 1967.7, "an older radclient: the full p99, as before")
        slow = bench.combine([eap + "\n" + spread + "\neap: after the first 10 s: p99 700.0 ms over 480 logins"],
                             60, "eap-tls", 10)
        self.assertIn("p99 after the first 10 s 700.0 ms > 500.0 ms", bench.verdict(slow, 500.0)[0][0])

    def test_a_step_without_summary_is_an_error(self):
        step = bench.combine(["Error: no such image\n", ""], 100, "accounting", 10)
        self.assertIn("no generator summary: Error: no such image", step["error"])
        self.assertIsNone(step["p99_ms"])


class VerdictTest(unittest.TestCase):

    def step(self, **kw):
        s = {"target_rps": 1000, "rps": 1000.0, "p99_ms": 10.0}
        s.update(kw)
        return s

    def test_a_good_step_passes(self):
        self.assertEqual(bench.verdict(self.step(), 500), ([], False))

    def test_unanswered_requests_latency_and_errors_are_the_servers(self):
        for step, text in ((self.step(accounting={"failed": 3}), "3 accounting requests unanswered after 4 attempts"),
                           (self.step(accounting={"failed": 3, "attempts": 1}),
                            "3 accounting requests unanswered within 3 s"),
                           (self.step(accounting={"failed": 3, "attempts": 1},
                                      given_up={"before_reconnect": 1, "after_reconnect": 2}),
                            "3 accounting requests unanswered within 3 s (1 before the reconnect, 2 after it)"),
                           (self.step(access={"timeouts": 2}), "2 Access-Request timeouts"),
                           (self.step(p99_ms=900.0), "p99 900.0 ms > 500 ms"),
                           (self.step(error="no generator summary"), "no generator summary")):
            reasons, load_limited = bench.verdict(step, 500)
            self.assertTrue(any(text in r for r in reasons), reasons)
            self.assertFalse(load_limited)

    def test_short_of_the_rate_with_latency_fine_is_load_limited(self):
        reasons, load_limited = bench.verdict(self.step(rps=600.0), 500)
        self.assertEqual(reasons, ["only 600.0 of 1000 requests/s arrived"])
        self.assertTrue(load_limited)
        self.assertEqual(bench.verdict(self.step(rps=950.0), 500), ([], False), "within 10 %")

    def test_short_of_the_rate_and_slow_is_not_load_limited(self):
        reasons, load_limited = bench.verdict(self.step(rps=600.0, p99_ms=800.0), 500)
        self.assertEqual(len(reasons), 2)
        self.assertFalse(load_limited)


class FakeStack:
    remote = True

    def __init__(self):
        self.resets = 0

    def member_urls(self):
        return []

    def server_urls(self):
        return []

    def reset(self):
        self.resets += 1

    def disk_free(self):
        return None

    def restarts(self):
        return {}

    def restart_details(self, names, since):
        return {}

    def cpu_stats(self):
        return {}


class LadderTest(unittest.TestCase):
    """The ladder against a fake system: radiusward carries `capacity` requests/s, each generator sends at most
    `per_generator` requests/s."""

    def run_ladder(self, steps, capacity, per_generator, generators=1, max_generators=4, resolution=0.1, reset=False,
                   step_retries=0, eap_warmup=0, workload="accounting", noisy=(), shared_cpus=None):
        """`shared_cpus`: the generators share a host of that many CPUs with the stack (else they have their own)."""
        """`noisy`: rates whose first try meets a noisy moment (p99 over the limit, every request answered)."""
        calls = []
        self.warmups = []
        tried = set()

        def fake_generators(workload, rate, seconds, count, image, first_session, interim):
            if seconds == eap_warmup and eap_warmup and seconds != 10:
                self.warmups.append(rate)
                return []
            calls.append((rate, count, first_session))
            if rate in noisy and rate not in tried:
                tried.add(rate)
                return [load_line(int(rate * seconds / count), int(rate * seconds / count), 0, seconds, 2.0, 900.0)
                        for _ in range(count)]
            arrived = min(rate, count * per_generator)
            answered = min(arrived, capacity)
            p99 = 20.0 if arrived <= capacity else 2000.0
            return [load_line(int(arrived * seconds / count), int(answered * seconds / count), 0, seconds, 2.0, p99)
                    for _ in range(count)]

        args = types.SimpleNamespace(duration=10, interim=60, generators=generators, max_generators=max_generators,
                                     resolution=resolution, p99_limit=500.0, pause=0, reset=reset,
                                     step_retries=step_retries, eap_warmup=eap_warmup)
        self.stack = FakeStack()
        if shared_cpus is not None:
            self.stack.remote = False
        with mock.patch.object(bench, "STACK", self.stack), \
                mock.patch.object(bench, "host_cpus", lambda: shared_cpus or 64), \
                mock.patch.object(bench, "generators", fake_generators), \
                mock.patch.object(bench, "scrape", lambda url: {}), \
                mock.patch.object(bench, "log", lambda msg: None), \
                mock.patch.object(bench.time, "sleep", lambda s: None):
            result = bench.ladder(workload, steps, args, "image", 400_000_000)
        return result, calls

    def test_climbs_until_a_step_fails_then_bisects_to_the_resolution(self):
        result, calls = self.run_ladder([1000, 2000, 4000, 8000], capacity=5000, per_generator=100_000)
        self.assertFalse(result["load_limited"])
        self.assertGreaterEqual(result["ceiling_rps"], 4500, "within 10 % of the capacity")
        self.assertLessEqual(result["ceiling_rps"], 5000)
        self.assertIn("p99", result["stopped_by"])
        rates = [r for r, _, _ in calls]
        self.assertEqual(rates[:4], [1000, 2000, 4000, 8000])
        self.assertTrue(all(r % 50 == 0 for r in rates), "bisection rates are rounded to 50/s")
        self.assertEqual(len({s for _, _, s in calls}), len(calls), "every probe uses its own session ids")

    def test_every_step_passing_leaves_the_ceiling_open(self):
        result, calls = self.run_ladder([1000, 2000], capacity=10_000, per_generator=100_000)
        self.assertEqual(result["ceiling_rps"], 2000.0)
        self.assertIsNone(result["stopped_by"])
        self.assertEqual(len(calls), 2)

    def test_a_rate_the_generators_cannot_send_is_retried_with_twice_as_many(self):
        result, calls = self.run_ladder([1000, 2000, 4000], capacity=100_000, per_generator=1500)
        self.assertEqual([(r, c) for r, c, _ in calls], [(1000, 1), (2000, 1), (2000, 2), (4000, 2), (4000, 4)])
        self.assertFalse(result["load_limited"], "four generators send 4000/s")
        self.assertEqual(result["ceiling_rps"], 4000.0)

    def test_still_short_with_the_most_generators_stops_with_a_lower_bound(self):
        result, calls = self.run_ladder([1000, 4000, 8000], capacity=100_000, per_generator=1500, max_generators=2)
        self.assertTrue(result["load_limited"])
        self.assertEqual(result["ceiling_rps"], 3000.0, "what arrived and was answered: a lower bound")
        self.assertIn("only 3000.0 of 4000", result["stopped_by"])
        self.assertNotIn(8000, [r for r, _, _ in calls], "no higher rate after a load-limited step")

    def test_generators_sharing_the_host_never_outnumber_its_cpus(self):
        # 4 CPUs shared with radiusward: no step with 8 generators, which would measure the host, not radiusward
        result, calls = self.run_ladder([1000, 4000, 8000], capacity=100_000, per_generator=1500, generators=4,
                                        max_generators=8, shared_cpus=4)
        self.assertEqual({c for _, c, _ in calls}, {4}, "never more than the host's 4 CPUs")
        self.assertTrue(result["load_limited"], "a lower bound: the generators, not radiusward, ran out")
        self.assertEqual(result["ceiling_rps"], 6000.0)
        self.assertEqual(result["steps"][-1]["generator_cap"], 4)
        result, calls = self.run_ladder([1000, 4000, 8000], capacity=100_000, per_generator=1500, generators=4,
                                        max_generators=8, shared_cpus=8)
        self.assertIn(8, {c for _, c, _ in calls}, "a host with 8 CPUs may take 8")

    def test_generators_on_their_own_machines_go_up_to_the_most(self):
        args = types.SimpleNamespace(generators=4, max_generators=8)
        self.assertEqual(bench.generator_cap(args, shared=False, cpus=2), 8)
        self.assertEqual(bench.generator_cap(args, shared=True, cpus=2), 4, "never below the generators asked for")

    def test_a_step_slow_only_once_is_tried_again_and_the_ladder_goes_on(self):
        result, calls = self.run_ladder([1000, 2000, 4000], capacity=10_000, per_generator=100_000, step_retries=1,
                                        noisy={2000})
        self.assertEqual([r for r, _, _ in calls], [1000, 2000, 2000, 4000], "2000/s twice, then on")
        self.assertIsNone(result["stopped_by"])
        self.assertEqual(result["ceiling_rps"], 4000.0)
        first = [s for s in result["steps"] if s["target_rps"] == 2000][0]
        self.assertTrue(first.get("repeated"), "the noisy try stays in the result, marked")

    def test_without_retries_a_noisy_step_stops_the_climb(self):
        result, calls = self.run_ladder([1000, 2000, 4000], capacity=10_000, per_generator=100_000, step_retries=0,
                                        noisy={2000})
        self.assertNotIn(4000, [r for r, _, _ in calls])

    def test_a_step_that_lost_requests_is_not_tried_again(self):
        result, calls = self.run_ladder([1000, 2000, 4000], capacity=3000, per_generator=100_000, step_retries=1)
        rates = [r for r, _, _ in calls]
        self.assertEqual(rates.count(4000), 1, "only 3000 of 4000/s arrived, slowly: saturation, not noise")
        step = bench.combine([load_line(6000, 5900, 100, 60, 2.0, 900.0)], 100, "accounting", 60)
        step["problems"], step["load_limited"] = bench.verdict(step, 500.0)
        self.assertFalse(bench.only_slow(step), "unanswered requests are not noise")
        step = bench.combine([load_line(6000, 6000, 0, 60, 2.0, 900.0)], 100, "accounting", 60)
        step["restarts"] = {"server-a": 1}
        step["problems"], step["load_limited"] = bench.verdict(step, 500.0)
        self.assertFalse(bench.only_slow(step), "a restart is not noise")

    def test_an_eap_ladder_warms_a_fresh_stack_up_first_unrecorded(self):
        result, calls = self.run_ladder([50, 100], capacity=10_000, per_generator=100_000, eap_warmup=20,
                                        workload="eap-tls")
        self.assertEqual(self.warmups, [50], "once, at the first rate, before measuring")
        self.assertEqual([r for r, _, _ in calls], [50, 100])
        self.run_ladder([50, 100], capacity=10_000, per_generator=100_000, eap_warmup=20, workload="accounting")
        self.assertEqual(self.warmups, [], "only EAP ladders")
        self.run_ladder([500, 1000, 2000], capacity=1200, per_generator=100_000, eap_warmup=20, workload="peap", reset=True)
        self.assertEqual(self.stack.resets, len(self.warmups) - 1, "after each fresh stack, once more")
        self.assertGreaterEqual(len(self.warmups), 2)

    def test_the_number_of_probes_is_capped(self):
        result, calls = self.run_ladder(list(range(100, 10_000, 100)), capacity=100_000, per_generator=100_000)
        self.assertEqual(len(calls), bench.MAX_PROBES)


class FsyncTest(unittest.TestCase):
    """The disk's fsync time from dd: the cluster waits for it before every Accounting-Response."""

    def test_milliseconds_per_synchronous_write(self):
        out = "500+0 records in\n500+0 records out\n2048000 bytes (2.0 MB, 2.0 MiB) copied, 0.210516 s, 9.7 MB/s\n"
        self.assertEqual(bench.fsync_ms(out), 0.421)
        self.assertEqual(bench.fsync_ms("2048000 bytes (2.0 MB, 2.0 MiB) copied, 2.5 s, 819 kB/s"), 5.0)

    def test_no_summary_is_no_number(self):
        self.assertIsNone(bench.fsync_ms("dd: failed to open '/probe/f': Permission denied"))
        self.assertIsNone(bench.fsync_ms(""))

    def test_a_remote_stack_is_not_probed(self):
        with mock.patch.object(bench, "STACK", types.SimpleNamespace(remote=True)), \
                mock.patch.object(bench, "run", side_effect=AssertionError("no docker for a remote stack")):
            self.assertIsNone(bench.probe_fsync("image"))


class ThrottlingTest(unittest.TestCase):
    """How often a container's CPU limit paused it during a step, from cgroup v2 cpu.stat."""

    STAT = "usage_usec 2302601\nuser_usec 1986922\nnr_periods 58\nnr_throttled 12\nthrottled_usec 1104507\n"

    def test_cpu_stat_is_read_as_numbers(self):
        self.assertEqual(bench.parse_cpu_stat(self.STAT)["nr_throttled"], 12)
        self.assertEqual(bench.parse_cpu_stat(self.STAT)["throttled_usec"], 1104507)
        self.assertEqual(bench.parse_cpu_stat("garbage\n"), {})

    def test_a_step_counts_the_periods_cut_short_and_the_time_lost(self):
        before = {"node-1": {"nr_periods": 100, "nr_throttled": 10, "throttled_usec": 500_000},
                  "server-a": {"nr_periods": 100, "nr_throttled": 0, "throttled_usec": 0}}
        after = {"node-1": {"nr_periods": 700, "nr_throttled": 160, "throttled_usec": 9_500_000},
                 "server-a": {"nr_periods": 700, "nr_throttled": 0, "throttled_usec": 0}}
        t = bench.throttling(before, after)
        self.assertEqual(t["node-1"], {"periods": 600, "throttled_periods": 150, "throttled_ms": 9000,
                                       "throttled_pct": 25.0})
        self.assertEqual(t["server-a"]["throttled_pct"], 0.0)
        self.assertEqual(bench.throttle_summary(t), "node-1 25%", "only the ones it paused, worst first")


class StormCountersTest(unittest.TestCase):
    """The RADIUS servers' RadSec counters around the storm: late answers are not drops."""

    METRICS = ('# TYPE radiusward_server_radsec_total counter\n'
               'radiusward_server_radsec_total{server="1",result="requests"} 1000\n'
               'radiusward_server_radsec_total{server="1",result="replies"} 998\n'
               'radiusward_server_radsec_total{server="1",result="paused"} 3\n')

    def test_the_counters_of_every_server_are_summed(self):
        done = subprocess.CompletedProcess([], 0, self.METRICS, "")
        with mock.patch.object(bench.subprocess, "run", return_value=done):
            self.assertEqual(bench.radsec_counters(["http://a", "http://b"]),
                             {"requests": 2000, "replies": 1996, "paused": 6})


class OverloadTest(unittest.TestCase):
    """An overloaded step must not decide the next one: a fresh stack after it, and low disk or restarts named."""

    def test_a_failed_step_is_followed_by_a_fresh_stack(self):
        t = LadderTest()
        t.run_ladder([1000, 2000, 4000], capacity=2500, per_generator=10_000, reset=True)
        self.assertGreaterEqual(t.stack.resets, 1, "after the failed 4000/s step, before bisecting")
        t.run_ladder([1000, 2000], capacity=10_000, per_generator=10_000, reset=True)
        self.assertEqual(t.stack.resets, 0, "every step passed: nothing to reset")

    def test_no_reset_keeps_the_stack(self):
        t = LadderTest()
        t.run_ladder([1000, 2000, 4000], capacity=2500, per_generator=10_000, reset=False)
        self.assertEqual(t.stack.resets, 0)

    def test_a_nearly_full_disk_and_restarts_fail_a_step(self):
        step = bench.combine([load_line(6000, 6000, 0, 60, 2.0, 9.0)], 100, "accounting", 60)
        step["disk_free_bytes"] = 1 << 30
        step["restarts"] = {"node-1": 1, "node-0": 0}
        reasons, load_limited = bench.verdict(step, 500.0)
        self.assertTrue(any("disk nearly full (1.0 GiB free)" in r for r in reasons), reasons)
        self.assertIn("restarted during the step: node-1 ×1", reasons)
        self.assertFalse(load_limited)
        step["disk_free_bytes"], step["restarts"] = 20 << 30, {"node-1": 0}
        self.assertEqual(bench.verdict(step, 500.0)[0], [])

    def test_a_restart_names_its_cause_from_the_exit_code_memory_kill_and_log(self):
        step = bench.combine([load_line(6000, 6000, 0, 60, 2.0, 9.0)], 100, "accounting", 60)
        step["restarts"] = {"server-a": 1}
        step["restart_details"] = {"server-a": {"exit_codes": [3], "oom_killed": False, "log_tail": [
            "12:00:01 INFO accepted", "Exception in thread \"main\" java.lang.OutOfMemoryError: Java heap space",
            "\tat io.radiusward.server.Ring.offer(Ring.java:42)"]}}
        reasons = bench.verdict(step, 500.0)[0]
        self.assertIn("restarted during the step: server-a ×1 (exit code 3; Exception in thread \"main\" "
                      "java.lang.OutOfMemoryError: Java heap space)", reasons)
        step["restart_details"] = {"server-a": {"exit_codes": [137], "oom_killed": True, "log_tail": ["last words"]}}
        self.assertIn("restarted during the step: server-a ×1 (exit code 137; killed for memory; last words)",
                      bench.verdict(step, 500.0)[0])
        step["restart_details"] = {}
        self.assertIn("restarted during the step: server-a ×1", bench.verdict(step, 500.0)[0])

    def test_restart_details_come_from_docker_events_and_logs(self):
        events = "\n".join([
            '{"status":"oom","Action":"oom","Actor":{"Attributes":{"name":"radiusward-server-a-1"}}}',
            '{"status":"die","Action":"die","Actor":{"Attributes":{"exitCode":"137","name":"radiusward-server-a-1"}}}',
            "not json"])
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            if cmd[:2] == ["docker", "events"]:
                return subprocess.CompletedProcess(cmd, 0, events, "")
            return subprocess.CompletedProcess(
                cmd, 0, "2026-12-13T19:24:01.1Z line 1\n\n2026-12-13T19:24:01.5Z line 2\n",
                "2026-12-13T19:24:01.123456789Z java.lang.OutOfMemoryError\n")

        with mock.patch.object(bench, "run", fake_run):
            details = bench.LocalStack(types.SimpleNamespace()).restart_details(["server-a"], 1_700_000_000)
        self.assertEqual(details["server-a"], {"exit_codes": [137], "oom_killed": True,
                                               "log_tail": ["line 1", "java.lang.OutOfMemoryError", "line 2"]},
                         "stdout and stderr back in the order they were written")
        self.assertIn("container=radiusward-server-a-1", calls[0])
        self.assertIn("1700000000", calls[0])
        self.assertEqual(calls[1][:4], ["docker", "logs", "--timestamps", "--since"])


class RadsecTest(unittest.TestCase):
    """The RadSec workloads: the generators' command lines, the certificates and the reconnect storm."""

    def generator_commands(self, workload, **kw):
        started = []

        class Proc:
            def __init__(self, cmd, **_):
                started.append(cmd)

            def communicate(self):
                return "", None

        args = types.SimpleNamespace(secret="testing123", generator_hosts=None, radsec_connections=4,
                                     radsec_certs="/tmp/certs")
        stack = types.SimpleNamespace(remote=False, servers=lambda: ["172.28.0.20", "172.28.0.21"])
        with mock.patch.object(bench, "ARGS", args), mock.patch.object(bench, "STACK", stack), \
                mock.patch.object(bench, "run", lambda c, **k: None), \
                mock.patch.object(bench.subprocess, "Popen", Proc):
            bench.generators(workload, 1000, 30, 2, "image", 1_200_000_000, 10, **kw)
        return started

    def test_radsec_generators_speak_tls_to_port_2083_with_the_certificates(self):
        cmd = self.generator_commands("radsec")
        self.assertEqual(len(cmd), 2)
        line = " ".join(cmd[0])
        self.assertIn("-v /tmp/certs:/radsec:ro", line)
        self.assertIn("--server 172.28.0.20:2083,172.28.0.21:2083", line)
        self.assertIn("--transport radsec --connections 4", line)
        self.assertIn("--tls-cert /radsec/client.pem --tls-key /radsec/client.key --tls-ca /radsec/ca.pem", line)
        self.assertIn("--secret radsec", line, "RFC 6614 section 2.3")
        self.assertIn("--interim 10s", line)
        self.assertNotIn("--retry-other-server", line)
        self.assertNotIn("--reconnect-at", line)

    def test_radsec_access_and_the_storm(self):
        line = " ".join(self.generator_commands("radsec-access")[0])
        self.assertIn("--sessions 0 --access-rate 500", line)
        line = " ".join(self.generator_commands("radsec", connections=16, reconnect_at=30)[0])
        self.assertIn("--connections 16", line)
        self.assertIn("--reconnect-at 30s", line)

    def test_eap_generators_log_in_over_udp_with_the_certificates(self):
        line = " ".join(self.generator_commands("eap-tls")[0])
        self.assertIn("-v /tmp/certs:/eap:ro", line)
        self.assertIn("--server 172.28.0.20:1813,172.28.0.21:1813", line, "the logins go to port 1812 of these hosts")
        self.assertIn("--sessions 0 --access-rate 500 --auth-methods eap-tls --tls-ca /eap/ca.pem", line)
        self.assertIn("--tls-cert /eap/client.pem --tls-key /eap/client.key --eap-threads 32", line)
        self.assertNotIn("--transport", line)
        self.assertNotIn("--eap-resume", line)
        line = " ".join(self.generator_commands("peap-resumed")[0])
        self.assertIn("--auth-methods peap", line)
        self.assertIn("--eap-resume", line)

    def test_eap_logins_are_combined_and_a_failed_one_fails_the_step(self):
        def eap(accepted, failed, p99):
            return (f"eap: started {accepted + failed}, accepted {accepted}, rejected 0, failed {failed} in 60.0s "
                    f"({accepted / 60:.0f} logins/s, 0 resumed, 9 rounds on average); latency p50 3.5 ms, "
                    f"p99 {p99} ms")
        step = bench.combine([eap(6000, 0, 120.0), eap(6000, 0, 140.0)], 200, "peap", 60)
        self.assertEqual(step["eap"], {"started": 12000, "accepted": 12000, "rejected": 0, "failed": 0, "resumed": 0, "rounds": 9,
                                       "p50_ms": 3.5, "p99_ms": 140.0, "rps": 200.0})
        self.assertEqual(step["rps"], 200.0)
        self.assertEqual(bench.verdict(step, 500.0), ([], False))
        spread = ("eap: latency p90 12.0 ms, p99.9 2900.0 ms, max 3100.0 ms; over 500 ms 29 (25 in the first 10 s,"
                  " 3 waited for a resend)")
        slow = bench.combine([eap(2870, 0, 2242.4), spread], 50, "eap-tls", 60)
        self.assertEqual({k: slow["eap"][k] for k in ("p90_ms", "p999_ms", "max_ms", "slow", "slow_early", "slow_resent")},
                         {"p90_ms": 12.0, "p999_ms": 2900.0, "max_ms": 3100.0, "slow": 29, "slow_early": 25, "slow_resent": 3})
        self.assertIn("p99 2242.4 ms > 500.0 ms (29 logins over 500 ms: 25 in the first 10 s, 3 waited for a resend)",
                      bench.verdict(slow, 500.0)[0])
        failed = bench.combine([eap(5990, 10, 120.0)], 100, "peap", 60)
        reasons, limited = bench.verdict(failed, 500.0)
        self.assertIn("10 EAP logins failed, 0 rejected", reasons)
        self.assertFalse(limited)

    @unittest.skipUnless(subprocess.run(["openssl", "version"], capture_output=True).returncode == 0, "no openssl")
    def test_the_certificates_are_made_beside_the_results_not_in_them(self):
        out = os.path.join("testing", "benchmarks", "target", "bench")
        made = bench.certificates_dir(out)
        self.assertEqual(made, os.path.abspath(out) + "-certificates")
        self.assertFalse(os.path.commonpath([made, os.path.abspath(out)]) == os.path.abspath(out),
                         "the results directory is uploaded as an artifact: no key may be under it")
        self.assertEqual(bench.certificates_dir(out + os.sep), made)

    def test_throwaway_certificates_last_two_days_and_a_stale_directory_is_recognised(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(bench.expires_within(d, 60), "no certificate at all")
            bench.certificates(d)
            self.assertFalse(bench.expires_within(d, 86_400), "valid for another day")
            self.assertTrue(bench.expires_within(d, 3 * 86_400), "but not for three")

    def test_udp_generators_are_unchanged(self):
        line = " ".join(self.generator_commands("accounting")[0])
        self.assertIn("--server 172.28.0.20:1813,172.28.0.21:1813 --retry-other-server --secret testing123", line)
        self.assertNotIn("/radsec", line)
        self.assertNotIn("--vendor", line)

    def test_the_vendor_workload_is_accounting_with_vendor_attributes_in_its_own_session_range(self):
        line = " ".join(self.generator_commands("accounting-vendor")[0])
        self.assertIn("--retry-other-server --secret testing123", line)
        self.assertIn("--no-stop --vendor cisco-bng", line)
        accounting = sorted(v for w, v in bench.FIRST_SESSION.items() if w in ("accounting", "mix", "radsec", "tcp", "dtls")
                            or w in bench.VENDOR_WORKLOADS)
        self.assertEqual(len(set(accounting)), len(accounting), "no two accounting workloads share sessions")
        self.assertTrue(all(b - a >= 19 * bench.PROBE_SESSIONS for a, b in zip(accounting, accounting[1:])))
        self.assertLessEqual(max(bench.FIRST_SESSION.values()) + 19 * bench.PROBE_SESSIONS, 2_000_000_000,
                             "below the failover")
        self.assertEqual(bench.PROBE_SESSIONS, bench.MAX_GENERATORS * bench.GENERATOR_SESSIONS)

    def test_tcp_and_dtls_are_accounting_over_their_links(self):
        tcp = " ".join(self.generator_commands("tcp")[0])
        self.assertIn("--server 172.28.0.20:1813,172.28.0.21:1813 --transport tcp --connections 4 --secret testing123", tcp)
        self.assertNotIn("/radsec", tcp)
        self.assertIn("--no-stop", tcp)
        dtls = " ".join(self.generator_commands("dtls")[0])
        self.assertIn("--server 172.28.0.20:2083,172.28.0.21:2083 --transport dtls --connections 4", dtls)
        self.assertIn("--tls-ca /radsec/ca.pem --secret radsec", dtls)
        self.assertIn("-v /tmp/certs:/radsec:ro", dtls)

    def test_the_reconnect_times_are_combined(self):
        outputs = ["load: every connection open again after 412 ms\n" + load_line(6000, 6000, 0, 60, 2.0, 900.0),
                   "load: every connection open again after 1250 ms\n" + load_line(6000, 6000, 0, 60, 2.0, 1200.0)]
        step = bench.combine(outputs, 200, "radsec", 60)
        self.assertEqual(step["reconnect_ms"], {"max": 1250, "median": 831, "generators": 2})
        self.assertNotIn("reconnect_ms", bench.combine([load_line(1, 1, 0, 1, 1.0, 1.0)], 1, "radsec", 1))
        self.assertNotIn("given_up", step)

    def test_what_was_given_up_before_and_after_the_reconnect_is_added_up(self):
        step = bench.combine(["load: given up before the reconnect 40, after it 2\n" + load_line(9, 9, 0, 1, 1.0, 1.0),
                              "load: given up before the reconnect 2, after it 0\n" + load_line(9, 9, 0, 1, 1.0, 1.0)],
                             18, "radsec", 1)
        self.assertEqual(step["given_up"], {"before_reconnect": 42, "after_reconnect": 2})

    def test_only_a_stream_gives_a_request_one_attempt(self):
        for workload, attempts in (("radsec", 1), ("tcp", 1), ("dtls", None), ("accounting", None)):
            step = bench.combine([load_line(1, 1, 0, 1, 1.0, 1.0)], 1, workload, 1)
            self.assertEqual(step["accounting"].get("attempts"), attempts, workload)

    def test_the_storm_runs_at_half_the_ceiling_and_fails_without_reconnect_times(self):
        calls = []

        def fake(workload, rate, seconds, count, image, first, interim, connections=None, reconnect_at=None):
            calls.append((workload, rate, seconds, connections, reconnect_at))
            return [load_line(rate * seconds, rate * seconds, 0, seconds, 2.0, 50.0)]

        args = types.SimpleNamespace(quick=False, duration=60, generators=1, storm_connections=16, interim=10,
                                     storm_warmup=20, pause=0, reset=False)
        stack = types.SimpleNamespace(remote=True, servers=lambda: ["a", "b"], server_urls=lambda: [],
                                      cpu_stats=lambda: {})
        with mock.patch.object(bench, "STACK", stack), mock.patch.object(bench, "generators", fake), \
                mock.patch.object(bench, "log", lambda m: None):
            step = bench.storm(4000, args, "image")
            self.assertEqual(calls, [("radsec", 2000, 60, 16, 30)])
            args.reset = True
            bench.storm(4000, args, "image")
            self.assertEqual(calls[1:], [("radsec", 2000, 20, None, None), ("radsec", 2000, 60, 16, 30)],
                             "a fresh stack is warmed up first")
            self.assertLess(bench.STORM_WARMUP_FIRST_SESSION + bench.PROBE_SESSIONS, 1 << 31)
            self.assertEqual(step["connections"], 32)
            self.assertIn("no generator reported its connections open again", step["problems"])
            self.assertEqual(bench.storm(0, args, "image"), {"skipped": "no RadSec accounting ceiling"})

    @unittest.skipUnless(subprocess.run(["openssl", "version"], capture_output=True).returncode == 0, "no openssl")
    def test_throwaway_certificates_chain_to_their_ca(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            bench.certificates(d)
            for name in ("ca.pem", "server.pem", "server.key", "client.pem", "client.key"):
                self.assertTrue(os.path.exists(os.path.join(d, name)), name)
            for name in ("server", "client"):
                r = subprocess.run(["openssl", "verify", "-CAfile", os.path.join(d, "ca.pem"),
                                    os.path.join(d, name + ".pem")], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(d, "server.key")) as f:
                self.assertIn("BEGIN PRIVATE KEY", f.read(), "PKCS#8, as the RADIUS server reads it")
            text = subprocess.run(["openssl", "x509", "-in", os.path.join(d, "server.pem"), "-noout", "-text"],
                                  capture_output=True, text=True).stdout
            self.assertIn("IP Address:172.28.0.20", text)


if __name__ == "__main__":
    unittest.main()
