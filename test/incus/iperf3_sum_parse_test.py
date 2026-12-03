import json
import os
import subprocess
import sys
import tempfile
import types
import unittest

from iperf3_sum_parse import (
    failover_interval_verdict,
    failover_stream_verdict,
    parse_interval_line,
    parse_sum_bps,
    parse_sum_line,
)


class ParseSumLineTests(unittest.TestCase):
    def test_per_second_mbits(self):
        line = "[SUM]   3.00-4.00   sec  118 MBytes  990 Mbits/sec                  "
        self.assertEqual(parse_sum_bps(line), 990_000_000)

    def test_per_second_gbits(self):
        line = "[SUM]   0.00-1.00   sec  1.16 GBytes  9.95 Gbits/sec"
        rate_v, rate_bps = parse_sum_line(line)
        self.assertEqual(rate_v, 9.95)
        self.assertEqual(rate_bps, 9_950_000_000)

    def test_per_second_kbits(self):
        line = "[SUM]   1.00-2.00   sec  20.0 KBytes  164 Kbits/sec"
        self.assertEqual(parse_sum_bps(line), 164_000)

    def test_final_summary_receiver(self):
        line = "[SUM]   0.00-60.00  sec  6.96 GBytes   996 Mbits/sec                  receiver"
        self.assertEqual(parse_sum_bps(line), 996_000_000)

    def test_final_summary_sender(self):
        line = "[SUM]   0.00-60.00  sec  6.96 GBytes   996 Mbits/sec    1234             sender"
        self.assertEqual(parse_sum_bps(line), 996_000_000)

    def test_per_stream_does_not_match(self):
        line = "[  5]   3.00-4.00   sec  118 MBytes  990 Mbits/sec"
        self.assertIsNone(parse_sum_bps(line))

    def test_empty_line(self):
        self.assertIsNone(parse_sum_bps(""))

    def test_non_sum_text(self):
        self.assertIsNone(parse_sum_bps("Connecting to host 172.16.80.200, port 5201"))

    def test_partial_sum_line(self):
        # Truncated mid-line should not produce garbage.
        self.assertIsNone(parse_sum_bps("[SUM]   3.00-4.00   sec  118 MBytes"))

    def test_unit_prefix_lowercase(self):
        line = "[SUM]   1.00-2.00   sec  118 mbytes  990 mbits/sec"
        # Regex is case-insensitive on the keyword, but unit prefix
        # is uppercased internally — verify lowercase-m is treated
        # as Mega.
        self.assertEqual(parse_sum_bps(line), 990_000_000)

    def test_bare_bits_per_sec(self):
        # No unit prefix at all (bits/sec exact).
        line = "[SUM]   1.00-2.00   sec  100 Bytes  800 bits/sec"
        self.assertEqual(parse_sum_bps(line), 800)

    def test_fractional_rate_value(self):
        line = "[SUM]   1.00-2.00   sec  118 MBytes  9.95 Gbits/sec"
        self.assertEqual(parse_sum_bps(line), 9_950_000_000)


class FailoverTelemetryTests(unittest.TestCase):
    @staticmethod
    def log(
        streams=range(5, 13),
        dead_after_crash=(),
        dead_after_failback=(),
        delayed_streams=(),
        outage=(),
        duration=32,
        failback_at=20,
        failback_dip=True,
    ):
        lines = []
        streams = tuple(streams)
        dead_after_crash = set(dead_after_crash)
        delayed_streams = set(delayed_streams)
        outage = set(outage)
        dead_after_failback = set(dead_after_failback)
        sum_rates = []
        for second in range(duration):
            live_streams = [
                stream for stream in streams
                if not (stream in dead_after_crash and second >= 10)
                and not (
                    stream in dead_after_failback
                    and second >= failback_at + 2
                )
                and not (stream in delayed_streams and 12 <= second < 15)
            ]
            interval_dipped = second in outage or second in (10, 11) or (
                failback_dip and second in (20, 21)
            )
            sum_gbps = (
                0.0 if interval_dipped
                else 23.4 * len(live_streams) / 8
            )
            sum_rates.append(sum_gbps)
            sum_rate = (
                "0.00 bits/sec"
                if sum_gbps == 0
                else f"{sum_gbps:.2f} Gbits/sec"
            )
            sum_amount = (
                "0.00 Bytes" if sum_gbps == 0 else f"{sum_gbps / 8:.3f} GBytes"
            )
            lines.append(
                f"[SUM] {second:.2f}-{second + 1:.2f} sec {sum_amount} {sum_rate}"
            )
            for stream in streams:
                live = not interval_dipped
                if stream in dead_after_crash and second >= 10:
                    live = False
                if (
                    stream in dead_after_failback
                    and second >= failback_at + 2
                ):
                    live = False
                if stream in delayed_streams and 12 <= second < 15:
                    live = False
                rate = "2.925 Gbits/sec" if live else "0.00 bits/sec"
                lines.append(
                    f"[{stream:3d}] {second:.2f}-{second + 1:.2f} sec "
                    f"{'365.625 MBytes' if live else '0.00 Bytes'} {rate}"
                )
        average_gbps = sum(sum_rates) / duration
        lines.append(
            f"[SUM] 0.00-{duration:.2f} sec {average_gbps * duration / 8:.2f} GBytes "
            f"{average_gbps:.2f} Gbits/sec sender"
        )
        return "\n".join(lines)

    @staticmethod
    def json_stream(text):
        intervals = {}
        for line in text.splitlines():
            row = parse_interval_line(line)
            if row is None:
                continue
            stream, start, end, bps = row
            key = (start, end)
            data = intervals.setdefault(key, {"streams": []})
            entry = {"start": start, "end": end, "bits_per_second": bps}
            if stream is None:
                data["sum"] = entry
            else:
                data["streams"].append({"socket": stream, **entry})
        events = [
            {"event": "interval", "data": intervals[key]}
            for key in sorted(intervals)
        ]
        events.append({"event": "end", "data": {}})
        return "\n".join(json.dumps(event, separators=(",", ":")) for event in events)

    def assert_json_twins(self, text):
        json_text = self.json_stream(text)
        self.assertEqual(
            failover_interval_verdict(json_text, json_stream=True)[0],
            failover_interval_verdict(text)[0],
        )
        self.assertEqual(
            failover_stream_verdict(json_text, 10, 8, json_stream=True)[0],
            failover_stream_verdict(text, 10, 8)[0],
        )

    def test_interval_parser_reads_aggregate_and_stream_id(self):
        self.assertEqual(
            parse_interval_line("[SUM] 3.00-4.00 sec 118 MBytes 990 Mbits/sec"),
            (None, 3.0, 4.0, 990_000_000),
        )
        self.assertEqual(
            parse_interval_line("[  5] 3.00-4.00 sec 118 MBytes 990 Mbits/sec"),
            (5, 3.0, 4.0, 990_000_000),
        )

    def test_short_failover_interval_dips_are_allowed(self):
        text = self.log(outage=(10, 11, 20, 21))
        ok, _ = failover_interval_verdict(text)
        self.assertTrue(ok)
        self.assert_json_twins(text)

    def test_final_aggregate_without_interval_rows_fails_closed(self):
        text = "[SUM] 0.00-120.00 sec 350 GBytes 23.4 Gbits/sec sender"
        ok, reason = failover_interval_verdict(text)
        self.assertFalse(ok)
        self.assertIn("no per-second", reason)
        self.assert_json_twins(text)

    def test_interval_telemetry_gap_fails_closed(self):
        text = (
            "[SUM] 0.00-1.00 sec 2.93 GBytes 23.4 Gbits/sec\n"
            "[SUM] 2.00-3.00 sec 2.93 GBytes 23.4 Gbits/sec"
        )
        ok, reason = failover_interval_verdict(text)
        self.assertFalse(ok)
        self.assertIn("missing [SUM] interval telemetry", reason)
        self.assert_json_twins(text)

    def test_sixty_second_blackhole_fails_despite_good_run_average(self):
        text = self.log(outage=range(10, 70), duration=120)
        self.assertEqual(parse_sum_bps(text.splitlines()[-1]), 11_700_000_000)
        ok, reason = failover_interval_verdict(text)
        self.assertFalse(ok)
        self.assertIn("60 consecutive", reason)
        self.assert_json_twins(text)

    def test_each_established_stream_must_resume_after_failover(self):
        text = self.log()
        self.assertTrue(failover_stream_verdict(text, 10, 8)[0])
        self.assert_json_twins(text)

    def test_stream_recovery_after_three_seconds_fails(self):
        text = self.log(delayed_streams=(5,))
        ok, reason = failover_stream_verdict(text, 10, 8)
        self.assertFalse(ok)
        self.assertIn("streams 5", reason)
        self.assert_json_twins(text)

    def test_lost_streams_fail_even_when_other_streams_survive(self):
        text = self.log(dead_after_crash=(9, 10, 11, 12))
        ok, reason = failover_stream_verdict(text, 10, 8)
        self.assertFalse(ok)
        self.assertIn("9, 10, 11, 12", reason)
        self.assert_json_twins(text)

    def test_insufficient_pre_failover_stream_baseline_fails_closed(self):
        text = self.log(streams=range(5, 9))
        ok, reason = failover_stream_verdict(text, 10, 8)
        self.assertFalse(ok)
        self.assertIn("expected 8 active streams", reason)
        self.assert_json_twins(text)

    def test_failback_stream_loss_is_detected_after_crash_oracle_passes(self):
        text = self.log(
            dead_after_failback=range(6, 13),
            duration=32,
            failback_at=20,
        )
        self.assertTrue(failover_interval_verdict(text)[0])
        self.assertTrue(failover_stream_verdict(text, 10, 8)[0])

        json_text = self.json_stream(text)
        ok, reason = failover_stream_verdict(
            json_text, 20, 8, json_stream=True, event_label="failback"
        )
        self.assertFalse(ok)
        self.assertIn("streams 6, 7, 8, 9, 10, 11, 12", reason)

        parser = os.path.join(os.path.dirname(__file__), "iperf3_sum_parse.py")
        command = [
            sys.executable,
            parser,
            "--failover-check",
            "--json-stream",
            "--streams",
            "8",
            "--min-throughput-gbps",
            "1.0",
            "--crash-at",
            "10",
            "--failback-at",
            "20",
        ]
        result = subprocess.run(
            command, input=json_text, capture_output=True, text=True, check=True
        )
        self.assertEqual(len(result.stdout.splitlines()), 3)
        self.assertTrue(result.stdout.splitlines()[0].startswith("PASS "))
        self.assertTrue(result.stdout.splitlines()[1].startswith("PASS "))
        self.assertIn("FAIL streams 6, 7, 8, 9, 10, 11, 12", result.stdout)

    def test_client_ending_before_failback_is_void_not_pass(self):
        text = self.json_stream(self.log(duration=32))
        parser = os.path.join(os.path.dirname(__file__), "iperf3_sum_parse.py")
        result = subprocess.run(
            [
                sys.executable,
                parser,
                "--failover-check",
                "--json-stream",
                "--streams",
                "8",
                "--min-throughput-gbps",
                "1.0",
                "--crash-at",
                "10",
                "--failback-at",
                "40",
            ],
            input=text,
            capture_output=True,
            text=True,
            check=True,
        )
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[2].split(" ", 1)[0], "VOID")
        self.assertIn("before the failback event", lines[2])


    def test_failback_boundary_requires_a_post_event_interval(self):
        for duration, expected in ((21, None), (22, True)):
            text = self.log(duration=duration, failback_dip=False)
            for payload, json_stream in (
                (text, False),
                (self.json_stream(text), True),
            ):
                with self.subTest(duration=duration, json_stream=json_stream):
                    ok, reason = failover_stream_verdict(
                        payload,
                        20,
                        8,
                        json_stream=json_stream,
                        event_label="failback",
                    )
                    self.assertIs(ok, expected)
                    if expected is None:
                        self.assertIn("no per-stream interval", reason)

    def test_client_ending_before_crash_is_fail_not_void(self):
        for duration in (8, 10):
            text = self.log(duration=duration, failback_dip=False)
            for payload, json_stream in (
                (text, False),
                (self.json_stream(text), True),
            ):
                with self.subTest(duration=duration, json_stream=json_stream):
                    ok, reason = failover_stream_verdict(
                        payload,
                        10,
                        8,
                        json_stream=json_stream,
                        event_label="crash",
                    )
                    self.assertIs(ok, False)
                    self.assertIn("before the crash event", reason)

    def test_failover_cli_emits_interval_and_stream_verdicts(self):
        parser = os.path.join(os.path.dirname(__file__), "iperf3_sum_parse.py")
        text = self.log(dead_after_crash=(9, 10, 11, 12))
        command = [
            sys.executable,
            parser,
            "--failover-check",
            "--streams",
            "8",
            "--min-throughput-gbps",
            "1.0",
            "--crash-at",
            "10",
        ]
        result = subprocess.run(
            command, input=text, capture_output=True, text=True, check=True
        )
        json_result = subprocess.run(
            command + ["--json-stream"],
            input=self.json_stream(text),
            capture_output=True,
            text=True,
            check=True,
        )
        auto_json_result = subprocess.run(
            command,
            input=self.json_stream(text),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(len(result.stdout.splitlines()), 2)
        self.assertTrue(result.stdout.splitlines()[0].startswith("PASS "))
        self.assertIn("FAIL streams 9, 10, 11, 12", result.stdout)
        expected_statuses = [
            line.split(" ", 1)[0] for line in result.stdout.splitlines()
        ]
        self.assertEqual(
            [line.split(" ", 1)[0] for line in json_result.stdout.splitlines()],
            expected_statuses,
        )
        self.assertEqual(
            [line.split(" ", 1)[0] for line in auto_json_result.stdout.splitlines()],
            expected_statuses,
        )

    def test_json_stream_auto_detection_and_gap_boundary(self):
        contiguous = (
            "[SUM] 0.00-1.00 sec 2.93 GBytes 23.4 Gbits/sec\n"
            "[SUM] 1.25-2.25 sec 2.93 GBytes 23.4 Gbits/sec"
        )
        gap = contiguous.replace("1.25-2.25", "1.251-2.251")
        for text, expected in ((contiguous, True), (gap, False)):
            with self.subTest(text=text):
                json_text = "\n " + self.json_stream(text)
                self.assertEqual(failover_interval_verdict(text)[0], expected)
                self.assertEqual(
                    failover_interval_verdict(json_text)[0],
                    failover_interval_verdict(text)[0],
                )

    def test_json_interval_duration_filter_keeps_half_to_one_and_half_seconds(self):
        events = []
        for start, end in ((0, 0.5), (0.5, 2.0), (2.0, 3.51)):
            events.append({
                "event": "interval",
                "data": {
                    "sum": {
                        "start": start,
                        "end": end,
                        "bits_per_second": 2_000_000_000,
                    },
                },
            })
        text = "\n".join(json.dumps(event) for event in events)
        self.assertTrue(failover_interval_verdict(text)[0])
    def test_json_oracle_uses_per_stream_times_without_aggregate_sum(self):
        events = []
        for second in range(15):
            streams = [
                {
                    "socket": stream,
                    "start": second,
                    "end": second + 1,
                    "bits_per_second": 1_000_000_000,
                }
                for stream in range(1, 9)
            ]
            events.append({"event": "interval", "data": {"streams": streams}})
        text = "\n".join(json.dumps(event) for event in events)
        self.assertTrue(failover_interval_verdict(text, json_stream=True)[0])
        self.assertTrue(failover_stream_verdict(text, 10, 8, json_stream=True)[0])

    def test_json_interval_malformed_evidence_fails_closed(self):
        valid = (
            '{"event":"interval","data":{"sum":{"start":0,"end":1,'
            '"bits_per_second":8000000000}}}'
        )
        valid_stream = (
            '{"start":0,"end":1,"bits_per_second":8000000000,"socket":1}'
        )
        bad_events = {
            "malformed JSON line": '{"event":"interval",',
            "non-object event": "[]",
            "missing event name": "{}",
            "missing interval data": '{"event":"interval"}',
            "non-list streams": (
                '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                '"bits_per_second":8000000000},"streams":{}}}'
            ),
            "non-object stream": (
                '{"event":"interval","data":{"streams":["bad"]}}'
            ),
            "malformed stream fields": (
                '{"event":"interval","data":{"streams":[{"start":0}]}}'
            ),
            "malformed stream id": (
                '{"event":"interval","data":{"streams":[{"start":0,"end":1,'
                '"bits_per_second":8000000000,"socket":"1"}]}}'
            ),
            "boolean rate": (
                '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                '"bits_per_second":true}}}'
            ),
            "string rate": (
                '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                '"bits_per_second":"8000000000"}}}'
            ),
            "non-standard NaN": (
                '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                '"bits_per_second":NaN}}}'
            ),
            "overflowed float": (
                '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                '"bits_per_second":1e999}}}'
            ),
            "overflowed integer": (
                '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                '"bits_per_second":' + "9" * 400 + "}}}"
            ),
            "malformed sum despite stream rows": (
                '{"event":"interval","data":{"sum":null,"streams":['
                + valid_stream
                + "]}}"
            ),
            "reversed sum interval": (
                '{"event":"interval","data":{"sum":{"start":2,"end":1,'
                '"bits_per_second":8000000000}}}'
            ),
            "reversed stream interval": (
                '{"event":"interval","data":{"streams":[{"socket":1,'
                '"start":2,"end":1,"bits_per_second":8000000000}]}}'
            ),
        }
        for label, malformed in bad_events.items():
            with self.subTest(label=label):
                ok, reason = failover_interval_verdict(
                    malformed + "\n" + valid, json_stream=True
                )
                self.assertFalse(ok)
                self.assertIn("invalid JSON-stream interval telemetry", reason)



class FailoverClientProcessTests(unittest.TestCase):
    def test_pid_tracking_does_not_accept_the_pool_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            incus = os.path.join(bin_dir, "incus")
            iperf = os.path.join(bin_dir, "iperf3")
            with open(incus, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    '[[ "$1" == exec && "$3" == -- ]] || exit 90\n'
                    "shift 3\n"
                    'exec "$@"\n'
                )
            with open(iperf, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    '[[ " $* " == *" --json-stream "* && " $* " == *" --forceflush "* && " $* " != *" -i "* ]] || exit 55\n'
                    "sleep 60 &\n"
                    "child=$!\n"
                    "trap 'kill \"$child\" 2>/dev/null || true' EXIT TERM\n"
                    "wait \"$child\"\n"
                )
            os.chmod(incus, 0o755)
            os.chmod(iperf, 0o755)
            env = os.environ.copy()
            env["PATH"] = bin_dir + os.pathsep + env["PATH"]
            script = r'''
source "$1"
CLUSTER_LAN_HOST=mock-lan
main_pidfile="$2/main.pid"
pool_pidfile="$2/pool.pid"
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
failover_start_main_iperf 30 192.0.2.1 5211 8 "$2/main.log" "$main_pidfile"
main_pid=$(cat "$main_pidfile")
[[ "$main_pid" =~ ^[0-9]+$ ]] || exit 11
pids+=("$main_pid")
failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8 || exit 12
failover_start_main_iperf 30 192.0.2.1 5210 2 "$2/pool.log" "$pool_pidfile"
pool_pid=$(cat "$pool_pidfile")
[[ "$pool_pid" =~ ^[0-9]+$ ]] || exit 13
pids+=("$pool_pid")
if failover_main_iperf_running "$pool_pidfile" 192.0.2.1 5211 8; then exit 14; fi
kill "$main_pid"
for _ in {1..20}; do
    if ! failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8; then break; fi
    sleep 0.05
done
if failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8; then exit 15; fi
kill -0 "$pool_pid" 2>/dev/null || exit 16
'''
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    script,
                    "test",
                    os.path.join(os.path.dirname(__file__), "failover-client-lib.sh"),
                    tmp,
                ],
                text=True,
                env=env,
                timeout=10,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_timeout_kills_hung_final_exchange_and_cleanup_uses_pidfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            incus = os.path.join(bin_dir, "incus")
            iperf = os.path.join(bin_dir, "iperf3")
            with open(incus, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env bash\n"
                    '[[ "$1" == exec && "$3" == -- ]] || exit 90\n'
                    "shift 3\n"
                    'exec "$@"\n'
                )
            with open(iperf, "w", encoding="utf-8") as f:
                f.write(
                    "#!/usr/bin/env python3\n"
                    "import os, signal, sys, time\n"
                    "args = sys.argv[1:]\n"
                    "if '--json-stream' not in args or '--forceflush' not in args or '-i' in args: sys.exit(55)\n"
                    "port = args[args.index('-p') + 1]\n"
                    "duration = args[args.index('-t') + 1]\n"
                    "with open(os.path.join(os.environ['TEST_CHILD_PID_DIR'], port), 'w') as out:\n"
                    "    out.write(str(os.getpid()))\n"
                    "print('{\"event\":\"interval\",\"data\":{\"sum\":{\"start\":118.0,\"end\":119.0,\"bits_per_second\":8000000000}}}', flush=True)\n"
                    "if port == '5210' or duration != '1':\n"
                    "    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                    "else:\n"
                    "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                    "while True:\n"
                    "    time.sleep(1)\n"
                )
            os.chmod(incus, 0o755)
            os.chmod(iperf, 0o755)
            env = os.environ.copy()
            env["PATH"] = bin_dir + os.pathsep + env["PATH"]
            env["TEST_CHILD_PID_DIR"] = tmp
            script = r'''
source "$1"
CLUSTER_LAN_HOST=mock-lan
export FAILOVER_IPERF_TIMEOUT_MARGIN=0
test_dir="$2"
main_pidfile="$test_dir/main.pid"
cleanup_clients() {
    if declare -F failover_stop_main_iperf >/dev/null; then
        failover_stop_main_iperf "$main_pidfile" 192.0.2.1 5211 8
        failover_stop_main_iperf "$test_dir/main-cleanup.pid" 192.0.2.1 5211 8
        failover_stop_main_iperf "$test_dir/pool.pid" 192.0.2.1 5210 2
    else
        for pidfile in "$main_pidfile" "$test_dir/main-cleanup.pid" "$test_dir/pool.pid"; do
            pid=$(cat "$pidfile" 2>/dev/null || true)
            [[ "$pid" =~ ^[0-9]+$ ]] && kill -KILL "$pid" 2>/dev/null || true
        done
    fi
}
trap cleanup_clients EXIT
failover_start_main_iperf 1 192.0.2.1 5211 8 "$2/hung.log" "$main_pidfile"
main_pid=$(cat "$main_pidfile")
[[ "$main_pid" =~ ^[0-9]+$ ]] || exit 31
failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8 || exit 32
for _ in {1..100}; do
    if ! failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8; then break; fi
    sleep 0.1
done
if failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8; then exit 33; fi
grep -q '"start":118.0' "$2/hung.log" || exit 34
if grep -q '"event":"end"' "$2/hung.log"; then exit 35; fi
hung_child=$(cat "$TEST_CHILD_PID_DIR/5211")
if kill -0 "$hung_child" 2>/dev/null; then exit 36; fi

export FAILOVER_IPERF_TIMEOUT_MARGIN=30
main_pidfile="$2/main-cleanup.pid"
pool_pidfile="$2/pool.pid"
failover_start_main_iperf 60 192.0.2.1 5211 8 "$2/main-cleanup.log" "$main_pidfile"
main_pid=$(cat "$main_pidfile")
failover_start_main_iperf 60 192.0.2.1 5210 2 "$2/pool.log" "$pool_pidfile"
pool_pid=$(cat "$pool_pidfile")
failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8 || exit 37
failover_main_iperf_running "$pool_pidfile" 192.0.2.1 5210 2 || exit 38
failover_stop_main_iperf "$main_pidfile" 192.0.2.1 5211 8
if failover_main_iperf_running "$main_pidfile" 192.0.2.1 5211 8; then exit 39; fi
failover_main_iperf_running "$pool_pidfile" 192.0.2.1 5210 2 || exit 40
failover_stop_main_iperf "$pool_pidfile" 192.0.2.1 5210 2
if kill -0 "$main_pid" 2>/dev/null || kill -0 "$pool_pid" 2>/dev/null; then exit 41; fi
'''
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    script,
                    "test",
                    os.path.join(os.path.dirname(__file__), "failover-client-lib.sh"),
                    tmp,
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
            )
        self.assertEqual(result.returncode, 0, result.stderr)





class FailoverClientCompletionTests(unittest.TestCase):
    @staticmethod
    def install_mock_incus(tmp):
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir)
        incus = os.path.join(bin_dir, "incus")
        with open(incus, "w", encoding="utf-8") as f:
            f.write(
                "#!/usr/bin/env bash\n"
                '[[ "$1" == exec && "$3" == -- ]] || exit 90\n'
                "shift 3\n"
                'exec "$@"\n'
            )
        os.chmod(incus, 0o755)
        env = os.environ.copy()
        env["PATH"] = bin_dir + os.pathsep + env["PATH"]
        return env

    def test_stream_without_end_event_does_not_claim_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "iperf.log")
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(
                    '{"event":"interval","data":{"sum":{"start":0,"end":1,'
                    '"bits_per_second":8000000000}}}\n'
                )
            script = r'''
source "$1"
if failover_json_stream_completed "$2"; then exit 11; fi
'''
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    script,
                    "test",
                    os.path.join(os.path.dirname(__file__), "failover-client-lib.sh"),
                    log_path,
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wait_polls_for_json_completion_before_sampling(self):
        markers = (
            '{"event":"end","data":{}}',
            '{"completed":true,"observed_end_sec":120}',
        )
        for marker in markers:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                env = self.install_mock_incus(tmp)
                log_path = os.path.join(tmp, "iperf.log")
                with open(log_path, "w", encoding="utf-8") as f:
                    f.write(
                        '{"event":"interval","data":{"sum":{"start":118,'
                        '"end":119,"bits_per_second":8000000000}}}\n'
                    )
                writer = subprocess.Popen(
                    [
                        "bash",
                        "-c",
                        'sleep 0.1; printf "%s\\n" "$1" >>"$2"',
                        "test",
                        marker,
                        log_path,
                    ]
                )
                script = r'''
source "$1"
CLUSTER_LAN_HOST=mock-lan
failover_wait_main_iperf_result "$2" 3 || exit 31
grep -Fq "$3" "$2" || exit 32
'''
                try:
                    result = subprocess.run(
                        [
                            "bash",
                            "-c",
                            script,
                            "test",
                            os.path.join(
                                os.path.dirname(__file__), "failover-client-lib.sh"
                            ),
                            log_path,
                            marker,
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=5,
                    )
                finally:
                    writer.wait(timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_wait_rejects_malformed_line_even_with_end_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = self.install_mock_incus(tmp)
            log_path = os.path.join(tmp, "iperf.log")
            with open(log_path, "w", encoding="utf-8") as f:
                f.write('{"event":"end" broken}\n')
            script = r'''
source "$1"
CLUSTER_LAN_HOST=mock-lan
if failover_wait_main_iperf_result "$2" 0; then exit 41; fi
'''
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    script,
                    "test",
                    os.path.join(os.path.dirname(__file__), "failover-client-lib.sh"),
                    log_path,
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
            )
        self.assertEqual(result.returncode, 0, result.stderr)


_HERE = os.path.dirname(os.path.abspath(__file__))
_PARSER_PATH = os.path.join(_HERE, "iperf3_sum_parse.py")
# Two REAL iperf3 --json-stream logs from loss test-failover crash runs, cut to
# the start event plus the intervals from 10 s before the crash to 20 s after
# it (lines verbatim). Each has one straggler, stream 11:
#   2s91: r-18598/failover-dbg2-025351 (client pid 611806). The aggregate
#         stops at 57.603 s; s11 resumes 2.91 s later, INSIDE the 3 s deadline.
#   4s05: r-18598/failover-master2-012401 (client pid 430760). The aggregate
#         stops at 53.938 s; s11 resumes 4.05 s later, OUTSIDE it.
# The integer anchor mis-scores both: an in-phase 57 FAILs 2s91 and a
# one-late 55 PASSes 4s05 (#18692).
# A third, from the #18703 live run (/var/worktrees/.cache/fwd-goal/r-18692/
# live-133312, 0.0.29546+g8fae8c163179, client pid 3981748): a fast takeover
# in which three streams resumed inside the interval after the crash, so the
# AGGREGATE never emptied (8 % there) while five streams stopped together.
_FAST = os.path.join(_HERE, "failover-crash-fast-takeover.jsonl")
_FAST_UDP = os.path.join(_HERE, "failover-crash-fast-takeover-udp.jsonl")
_FAST_EPOCHS = (1793540088.881948012, 1793540103.885568244, 0.005, 0.197)
_INSIDE = os.path.join(_HERE, "failover-crash-straggler-2s91.jsonl")
_OUTSIDE = os.path.join(_HERE, "failover-crash-straggler-4s05.jsonl")


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _mutant(anchor, replacement):
    """The parser with ONE exact textual replacement, as a fresh namespace."""
    source = _read(_PARSER_PATH)
    if source.count(anchor) != 1:
        raise AssertionError(f"mutant anchor occurs {source.count(anchor)} times: {anchor!r}")
    namespace = {"__name__": "iperf3_sum_parse_mutant", "__file__": _PARSER_PATH}
    exec(compile(source.replace(anchor, replacement), _PARSER_PATH, "exec"), namespace)
    return namespace


def _with_stream_held(text, stream, start_from, until):
    """``text`` with one stream's bytes zeroed for intervals starting in
    ``[start_from, until)`` (the sum reduced to match): a REAL log made to
    hold that stream down longer. Every other byte is the run's own."""
    out = []
    for line in text.splitlines():
        event = json.loads(line)
        if event.get("event") == "interval":
            data = event["data"]
            for row in data["streams"]:
                if row["socket"] == stream and start_from <= row["start"] < until:
                    data["sum"]["bits_per_second"] -= row["bits_per_second"]
                    data["sum"]["bytes"] -= row["bytes"]
                    row["bits_per_second"] = 0
                    row["bytes"] = 0
            line = json.dumps(event, separators=(",", ":"))
        out.append(line)
    return "\n".join(out) + "\n"


class PreciseCrashAnchorTests(unittest.TestCase):
    """#18692: the crash cell in real seconds, on real straggler logs."""

    INSIDE_STOP = 57.603
    OUTSIDE_STOP = 53.938

    @staticmethod
    def crash_anchor(module, text, before=-0.2, after=10.0, rtt=0.2):
        """The harness's anchor: epochs ``before``/``after`` s from the
        fixture's real stop (the sysrq exec brackets it), offset 0."""
        start = module.json_stream_start_epoch(text)
        stop = module.data_stop_anchor(text, 30.0, 90.0)
        return module.event_anchor(
            text, before=start + stop.seconds + before, after=start + stop.seconds + after,
            offset=0.0, rtt=rtt, label="crash", data_stop=True,
        )

    @staticmethod
    def cell(module, text, anchor):
        return module.precise_stream_cell(text, anchor, 8, json_stream=True)

    @staticmethod
    def fast_takeover_with_late_group_pause(text, pause_start=55, pause_resume=65):
        """Keep only two streams stopped after fast takeover, then pause an
        unrelated three-stream group until ``pause_resume``.
        """
        resumed_fast = {5, 9, 11}
        pre_crash_rates = {}
        events = []
        for line in text.splitlines():
            event = json.loads(line)
            if event.get("event") == "interval":
                data = event["data"]
                second = int(float(data["sum"]["start"]) + 0.05)
                pause_interval = pause_start < second < pause_resume
                for stream in data["streams"]:
                    stream_id = stream["socket"]
                    if second == 53:
                        pre_crash_rates[stream_id] = stream["bits_per_second"]
                    elif second == 54 and stream_id in resumed_fast:
                        stream["bits_per_second"] = pre_crash_rates[stream_id]
                    elif pause_interval and stream_id in resumed_fast:
                        stream["bits_per_second"] = 0
                    if second == 54 and stream_id in resumed_fast:
                        stream["bytes"] = int(
                            stream["bits_per_second"] * (stream["end"] - stream["start"]) / 8
                        )
                    elif pause_interval and stream_id in resumed_fast:
                        stream["bytes"] = 0
                data["sum"]["bits_per_second"] = sum(
                    stream["bits_per_second"] for stream in data["streams"]
                )
                if "bytes" in data["sum"]:
                    data["sum"]["bytes"] = sum(
                        stream.get("bytes", 0) for stream in data["streams"]
                    )
            events.append(json.dumps(event, separators=(",", ":")))
        return "\n".join(events) + "\n"

    def setUp(self):
        import iperf3_sum_parse as module

        self.module = module
        self.inside = _read(_INSIDE)
        self.outside = _read(_OUTSIDE)
        self.fast = _read(_FAST)
        # Stream 11 of the 4s05 log held down past its real resume: through
        # the interval starting 62.0 s (resumes c+9.06 s), through 63.0 s
        # (c+10.06 s), and for the rest of the log (never).
        self.held_9s = _with_stream_held(self.outside, 11, 54.0, 63.0)
        self.held_10s = _with_stream_held(self.outside, 11, 54.0, 64.0)
        self.dead = _with_stream_held(self.outside, 11, 54.0, 1e9)

    def test_start_timestamp_uses_milliseconds(self):
        self.assertEqual(self.module.json_stream_start_epoch(self.outside), 1793496391.493)
        self.assertIsNone(self.module.json_stream_start_epoch('{"event":"start","data":{}}\n'))

    def test_aggregate_stop_inside_the_sysrq_window_is_the_anchor(self):
        for text, expected in ((self.inside, self.INSIDE_STOP), (self.outside, self.OUTSIDE_STOP)):
            anchor = self.crash_anchor(self.module, text)
            self.assertAlmostEqual(anchor.seconds, expected, delta=0.002)
            self.assertAlmostEqual(anchor.uncertainty, 0.05)
            self.assertAlmostEqual(anchor.after_epoch, 0.2, delta=0.002)
            self.assertIn("aggregate stop", anchor.source)

    def fast_anchor(self, module):
        before, after, offset, rtt = _FAST_EPOCHS
        return module.resolve_anchor(
            self.fast, 53, before=before, after=after, offset=offset, rtt=rtt, crash=True
        )

    def test_fast_takeover_anchors_on_the_streams_that_stopped_together(self):
        # The live run's own epochs and clock reading.
        anchor = self.fast_anchor(self.module)
        self.assertAlmostEqual(anchor.seconds, 53.242, delta=0.002)
        self.assertIn("stop of 5 streams together", anchor.source)
        self.assertAlmostEqual(anchor.after_epoch, 0.117, delta=0.002)
        status, reason = self.cell(self.module, self.fast, anchor)
        self.assertEqual(status, "PASS", reason)
        self.assertIn("data max 2.39s", reason)


    def test_delayed_fast_takeover_stop_four_seconds_after_lo_anchors(self):
        # The event is at 53.242 s, more than four seconds after this clock
        # window opens. No delivery-time cap may discard the real stop.
        anchor = self.module.data_stop_anchor(self.fast, 49.0, 65.0)
        self.assertIsNotNone(anchor)
        self.assertAlmostEqual(anchor.seconds, 53.242, delta=0.002)
        status, reason = self.cell(self.module, self.fast, anchor)
        self.assertEqual(status, "PASS", reason)

    def test_partial_group_pause_does_not_replace_fallback_cell_verdict(self):
        text = self.fast_takeover_with_late_group_pause(
            self.fast, pause_start=55, pause_resume=65
        )
        lo = 54.1
        # Candidate k starts at lo+0.9; its stop estimate is lo+1.9, inside
        # the former two-second bound. Aggregate throughput in k+1 stays above
        # half its pre-event rate, so this unrelated group pause cannot anchor.
        self.assertAlmostEqual(55.0 - lo, 0.9, delta=1e-9)
        self.assertAlmostEqual(56.0 - lo, 1.9, delta=1e-9)
        self.assertIsNone(self.module.data_stop_anchor(text, lo, 70.0))

        def judge(module):
            anchor = module.data_stop_anchor(text, lo, 70.0)
            if anchor is not None:
                return module.precise_stream_cell(text, anchor, 8, json_stream=True)
            return module.integer_stream_cell(text, 53, 8, json_stream=True)

        status, reason = judge(self.module)
        self.assertEqual(status, "VOID", reason)
        self.assertIn("52s COST, 53s PASS, 54s PASS", reason)
        # Without aggregate confirmation, the later pause makes a false COST
        # anchor instead of preserving the fallback's conservative VOID.
        self.assert_flips(
            "_STREAMS_STOP_AGGREGATE_FRACTION = 0.5",
            '_STREAMS_STOP_AGGREGATE_FRACTION = float("inf")',
            judge,
            "VOID",
        )


    def test_no_stop_in_a_wide_window_is_no_precise_anchor(self):
        # The window opens after the stop: no stop, and seconds wide.
        self.assertIsNone(self.crash_anchor(self.module, self.inside, before=1.0, after=11.0))
        # A narrow window off the stop stands as a clock anchor.
        anchor = self.crash_anchor(self.module, self.inside, before=1.95, after=2.05, rtt=0.1)
        self.assertTrue(anchor.source.startswith("crash: orchestrator clock"), anchor.source)
        self.assertAlmostEqual(anchor.seconds, self.INSIDE_STOP + 2.0, delta=0.002)
        self.assertAlmostEqual(anchor.uncertainty, 0.1, delta=1e-6)

    def test_resume_inside_three_seconds_passes_and_names_the_straddle(self):
        status, reason = self.cell(self.module, self.inside, self.crash_anchor(self.module, self.inside))
        self.assertEqual(status, "PASS", reason)
        self.assertIn("s11=2.91/", reason)
        # s11's first data interval [60.0, 61.0) holds the 3 s line (60.603).
        self.assertIn("the 3s line falls inside the interval streams 11 resumed in", reason)
        # The defect, on the same bytes: floor(57.603) = 57 FAILs s11.
        ok, reason = failover_stream_verdict(self.inside, 57, 8, json_stream=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "streams 11 carried data before failover but did not resume within 3s")

    def test_resume_at_four_seconds_is_a_cost(self):
        status, reason = self.cell(self.module, self.outside, self.crash_anchor(self.module, self.outside))
        self.assertEqual(status, "COST", reason)
        self.assertTrue(reason.startswith(
            "streams 11 resumed after failover but later than 3s (s11 4.05s): stragglers"), reason)
        self.assertIn("data max 4.05s", reason)
        # The defect: an integer anchor one second late (55) PASSes s11.
        self.assertTrue(failover_stream_verdict(self.outside, 55, 8, json_stream=True)[0])

    def test_ten_second_line_each_side(self):
        status, reason = self.cell(self.module, self.held_9s, self.crash_anchor(self.module, self.held_9s))
        self.assertEqual(status, "COST", reason)
        self.assertRegex(reason, r"s11 9\.\d\ds")
        status, reason = self.cell(self.module, self.held_10s, self.crash_anchor(self.module, self.held_10s))
        self.assertEqual(status, "FAIL", reason)
        self.assertTrue(reason.startswith(
            "streams 11 carried data before failover but did not resume within 10s ["), reason)
        self.assertRegex(reason, r"s11=10\.\d\d/")

    def test_dead_stream_fails(self):
        status, reason = self.cell(self.module, self.dead, self.crash_anchor(self.module, self.dead))
        self.assertEqual(status, "FAIL", reason)
        self.assertIn("did not resume within 10s", reason)
        self.assertIn("s11=never/never", reason)

    def test_late_clock_anchor_reads_inside_the_resume_interval(self):
        # A clock-only anchor 0.1 s late inside its ±0.2 s: s11's first data
        # interval STARTS 2.96 s after it, but its bytes arrive at the very
        # end, 3.95 s after.
        anchor = self.module.EventAnchor(self.OUTSIDE_STOP + 0.1, 0.2, "clock only")
        status, reason = self.cell(self.module, self.outside, anchor)
        self.assertEqual(status, "COST", reason)
        self.assertIn("s11=3.95/", reason)

    def test_fallback_finds_the_stop_within_one_second_of_the_integer_anchor(self):
        # No clock reading: the aggregate's stop within ±1 s of the integer
        # anchor is still on iperf3's own clock.
        for at in (53, 54):
            status, reason = self.module.integer_stream_cell(self.dead, at, 8, json_stream=True)
            self.assertEqual(status, "FAIL", reason)
            self.assertIn("event at 53.938s", reason)
            self.assertIn("the integer anchor", reason)
        status, reason = self.module.integer_stream_cell(self.outside, 54, 8, json_stream=True)
        self.assertEqual(status, "COST", reason)

    def test_three_anchor_fallback_keeps_an_agreed_verdict_and_voids_a_split_one(self):
        # The anchor-53 dead row (#18703 review): the true stop is 53.938, so
        # the 53.0 interval holds it and its PRE-crash bytes must not read as
        # a resume at the 52 s candidate.
        status, reason = self.module.integer_three_anchor_cell(self.dead, 53, 8, json_stream=True)
        self.assertEqual(status, "FAIL", reason)
        self.assertIn("52s FAIL, 53s FAIL, 54s FAIL", reason)
        status, reason = self.module.integer_three_anchor_cell(self.outside, 54, 8, json_stream=True)
        self.assertEqual(status, "VOID", reason)
        self.assertIn("53s COST, 54s COST, 55s PASS", reason)

    def run_cli(self, text, *extra):
        command = [
            sys.executable, _PARSER_PATH, "--failover-check", "--json-stream",
            "--streams", "8", "--min-throughput-gbps", "1", "--crash-at", "54", *extra,
        ]
        return subprocess.run(command, input=text, capture_output=True, text=True)

    def test_cli_precise_cost_and_metrics(self):
        start = self.module.json_stream_start_epoch(self.outside)
        result = self.run_cli(
            self.outside, "--straggler-cost",
            "--crash-epoch", f"{start + self.OUTSIDE_STOP - 0.2:.6f}",
            "--crash-epoch-after", f"{start + self.OUTSIDE_STOP + 10:.6f}",
            "--client-clock-offset", "0", "--client-clock-rtt", "0.2", "--emit-metrics",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertTrue(lines[1].startswith("COST streams 11 resumed after failover"), lines[1])
        metrics = dict(line[len("METRIC "):].split("=", 1) for line in lines[2:])
        self.assertEqual(metrics["crash_anchor_precise"], "1")
        self.assertEqual(metrics["crash_at_s"], "53.938")
        self.assertEqual(metrics["crash_stop_after_epoch_s"], "0.200")
        self.assertEqual(metrics["crash_resume_data_max_s"], "4.055")
        self.assertEqual(metrics["crash_resume_straggler_streams"], "1")
        for value in metrics.values():
            float(value)  # harness-result.sh records numeric metrics only

    def test_cli_without_straggler_cost_is_the_old_verdict(self):
        result = self.run_cli(self.outside)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines()[1],
            "FAIL " + failover_stream_verdict(self.outside, 54, 8, json_stream=True)[1],
        )
        self.assertEqual(len(result.stdout.splitlines()), 2)
        refused = self.run_cli(self.outside, "--crash-epoch", "1")
        self.assertEqual(refused.returncode, 2)
        self.assertIn("need --straggler-cost", refused.stderr)

    def test_cli_with_no_clock_reading(self):
        # The stop within ±1 s of --crash-at 54 still anchors the cell.
        result = self.run_cli(self.outside, "--straggler-cost", "--emit-metrics")
        lines = result.stdout.splitlines()
        self.assertTrue(lines[1].startswith("COST streams 11 resumed after failover"), lines[1])
        self.assertIn("METRIC crash_anchor_precise=1", lines)
        self.assertFalse(any(line.startswith("METRIC crash_stop_after_epoch_s=") for line in lines))
        # An integer anchor with no stop within ±1 s: the three-anchor cell.
        far = subprocess.run(
            [sys.executable, _PARSER_PATH, "--failover-check", "--json-stream", "--streams", "8",
             "--min-throughput-gbps", "1", "--crash-at", "60", "--straggler-cost", "--emit-metrics"],
            input=self.outside, capture_output=True, text=True,
        ).stdout.splitlines()
        self.assertIn("integer anchor 60s (harness SECONDS) and ±1 s", far[1])
        self.assertIn("METRIC crash_anchor_precise=0", far)

    def test_print_crash_anchor(self):
        def anchor(*extra):
            return subprocess.run(
                [sys.executable, _PARSER_PATH, "--print-crash-anchor", *extra],
                input=self.outside, capture_output=True, text=True, check=True,
            ).stdout.strip()

        start = self.module.json_stream_start_epoch(self.outside)
        self.assertEqual(anchor(
            "--crash-at", "54", "--crash-epoch", f"{start + self.OUTSIDE_STOP - 0.2:.6f}",
            "--crash-epoch-after", f"{start + self.OUTSIDE_STOP + 10:.6f}",
            "--client-clock-offset", "0", "--client-clock-rtt", "0.2",
        ), "53.938 0.050 precise")
        self.assertEqual(anchor("--crash-at", "54"), "53.938 0.050 precise")
        self.assertEqual(anchor("--crash-at", "60"), "60 1 integer")
        # A clock window that opens after the stop rules out a stop before it.
        self.assertEqual(anchor(
            "--crash-at", "54", "--crash-epoch", f"{start + self.OUTSIDE_STOP + 0.5:.6f}",
            "--crash-epoch-after", f"{start + self.OUTSIDE_STOP + 10:.6f}",
            "--client-clock-offset", "0", "--client-clock-rtt", "0.2",
        ), "54 1 integer")

    def test_precise_failback_without_post_event_interval_is_void(self):
        anchor = self.module.EventAnchor(83.0, 0.1, "observed")
        status, reason = self.module.precise_stream_cell(
            self.inside, anchor, 8, json_stream=True, event_label="failback"
        )
        self.assertEqual(status, "VOID", reason)
        self.assertIn("before the failback event", reason)

    # Executable mutants: each removes one piece of the fix and must flip the
    # row it names. A mutant that flips nothing would mean the row cannot see
    # the piece it claims to pin.
    def assert_flips(self, anchor, replacement, judge, expected):
        self.assertEqual(judge(self.module)[0], expected)
        # No-op control through the same exec path: the mechanism alone must
        # not move the row, so a flip below is the replacement's doing.
        control = types.SimpleNamespace(**_mutant(anchor, anchor))
        self.assertEqual(judge(control)[0], expected, "no-op control moved the row")
        mutant = types.SimpleNamespace(**_mutant(anchor, replacement))
        status, reason = judge(mutant)
        self.assertNotEqual(status, expected, f"mutant did not flip the row: {reason}")

    def precise(self, text, **anchor_args):
        return lambda module: self.cell(module, text, self.crash_anchor(module, text, **anchor_args))

    def test_mutant_integer_anchor_flips_the_inside_row(self):
        self.assert_flips(
            "            return EventAnchor(\n                stop,",
            "            return EventAnchor(\n                math.floor(stop),",
            self.precise(self.inside), "PASS",
        )

    def test_mutant_counting_the_crash_interval_flips_the_four_second_row(self):
        self.assert_flips(
            "after = [row for row in intervals if row[0] >= anchor.latest]",
            "after = [row for row in intervals if row[1] > anchor.seconds]",
            self.precise(self.outside), "COST",
        )

    def test_mutant_resume_at_interval_start_flips_the_late_clock_row(self):
        late = lambda module: self.cell(  # noqa: E731
            module, self.outside, module.EventAnchor(self.OUTSIDE_STOP + 0.1, 0.2, "clock only")
        )
        self.assert_flips(
            "resume = end - (end - start) * min(1.0, bps / following)",
            "resume = start",
            late, "COST",
        )

    def test_mutant_resume_at_interval_end_flips_the_inside_row(self):
        self.assert_flips(
            "resume = end - (end - start) * min(1.0, bps / following)",
            "resume = end",
            self.precise(self.inside), "PASS",
        )

    def test_mutant_without_the_stop_refinement_flips_the_early_clock_row(self):
        # A narrow clock window whose midpoint is 0.15 s early: only the
        # aggregate-stop refinement puts s11 back inside 3 s.
        self.assert_flips(
            "    if data_stop:\n", "    if False:\n",
            self.precise(self.inside, before=-0.25, after=-0.05, rtt=0.2), "PASS",
        )

    def test_mutant_aggregate_stop_only_flips_the_fast_takeover_row(self):
        self.assert_flips(
            "    return _streams_stop_anchor(rows, lo, hi)\n", "    return None\n",
            lambda module: ("precise" if self.fast_anchor(module) else "none", ""),
            "precise",
        )

    def test_mutant_no_cost_line_flips_the_four_second_row(self):
        self.assert_flips(
            "RESUME_COST_SECONDS = 3.0", "RESUME_COST_SECONDS = 10.0",
            self.precise(self.outside), "COST",
        )

    def test_mutant_no_fail_line_flips_the_ten_second_row(self):
        self.assert_flips(
            "RESUME_FAIL_SECONDS = 10.0", "RESUME_FAIL_SECONDS = 1e9",
            self.precise(self.held_10s), "FAIL",
        )

    def test_mutant_fallback_trusting_one_anchor_flips_the_split_row(self):
        self.assert_flips(
            "    if len(set(statuses.values())) == 1:\n", "    if True:\n",
            lambda module: module.integer_three_anchor_cell(self.outside, 54, 8, json_stream=True),
            "VOID",
        )

    def test_mutant_crash_interval_as_resume_evidence_flips_the_anchor_53_dead_row(self):
        # Reproduces the review's "52s PASS" for a stream that never resumes.
        self.assert_flips(
            "    lower = max(candidate + 1, at + 1)\n", "    lower = candidate + 1\n",
            lambda module: module.integer_three_anchor_cell(self.dead, 53, 8, json_stream=True),
            "FAIL",
        )

    def test_mutant_fallback_without_the_stop_flips_the_four_second_row(self):
        self.assert_flips(
            "        stop = data_stop_anchor(text, at - 1, at + 1)\n",
            "        stop = None\n",
            lambda module: module.integer_stream_cell(self.outside, 54, 8, json_stream=True),
            "COST",
        )


def _synth_iperf_json(
    start_ms=1794699657069,
    duration=30,
    start_sec=48,
    crash_sec=58,
    streams=(5, 7, 9, 11, 13, 15, 17, 19),
    collapse_fraction=0.25,
    held_streams=None,
    flicker_streams=None,
    pre_bps=3_500_000_000,
):
    """Synthesize a clean iperf3 JSON-stream log for #19123 v4 tests.

    ``held_streams`` maps ``stream_id -> resume_start_sec`` (or ``None`` for dead).
    ``flicker_streams`` maps ``stream_id -> (first_start_sec, drop_start_sec)``
    where the stream carries data at ``first_start_sec`` then drops to 0 at
    ``drop_start_sec``.
    """
    held_streams = held_streams or {}
    flicker_streams = flicker_streams or {}
    lines = [
        json.dumps(
            {
                "event": "start",
                "data": {
                    "timestamp": {
                        "timesecs": start_ms // 1000,
                        "timemillisecs": start_ms,
                    },
                    "test_start": {"num_streams": len(streams), "interval": 1},
                },
            },
            separators=(",", ":"),
        )
    ]
    for sec in range(start_sec, start_sec + duration):
        s_rows = []
        for sid in streams:
            bps = pre_bps
            if sec == crash_sec:
                bps = int(pre_bps * collapse_fraction)
            if sid in held_streams:
                resume_at = held_streams[sid]
                if sec >= crash_sec + 1 and (resume_at is None or sec < resume_at):
                    bps = 0
            if sid in flicker_streams:
                first_s, drop_s = flicker_streams[sid]
                if sec >= crash_sec + 1:
                    if sec < first_s or sec >= drop_s:
                        bps = 0
            s_rows.append(
                {
                    "socket": sid,
                    "start": float(sec),
                    "end": float(sec + 1),
                    "seconds": 1.0,
                    "bytes": bps // 8,
                    "bits_per_second": float(bps),
                }
            )
        total_bps = sum(r["bits_per_second"] for r in s_rows)
        lines.append(
            json.dumps(
                {
                    "event": "interval",
                    "data": {
                        "streams": s_rows,
                        "sum": {
                            "start": float(sec),
                            "end": float(sec + 1),
                            "seconds": 1.0,
                            "bytes": int(total_bps // 8),
                            "bits_per_second": float(total_bps),
                        },
                    },
                },
                separators=(",", ":"),
            )
        )
    return "\n".join(lines) + "\n"


def _synth_prober_capture(
    start_epoch,
    *,
    last_fw0_s=58.250,
    first_unanswered_s=58.255,
    rtt_s=0.001,
    nonce="0123456789abcdef0123456789abcdef",
    fw0_mac="02:bf:72:18:02:02",
    fw1_mac="02:bf:72:18:02:03",
    version=1,
    initialized_empty=True,
    clock_step_s=0.0,
    send_step_s=0.0,
    include_marker=True,
    marker_offset_from_t_hi=-0.001,
    transient_drop_seq=None,
    fw1_takeover_offset_s=0.400,
    tail_s=1.0,
    include_fw0_replies=True,
    include_post_sends=True,
    include_arrivals=True,
    startup_gap_s=0.0,
    arrival_backward_s=0.0,
    bad_send_nonce=None,
    bad_reply_nonce=None,
    bad_marker_nonce=None,
    bad_arrival_nonce=None,
    socket_errors=0,
    boot_crash="boot-aaa",
    truncated_tail=False,
):
    """Build a synthetic LAN-host ICMP/MAC prober JSONL capture."""
    mono_base = 5000.0
    boot_start = "boot-aaa"
    recs = [
        {
            "type": "header",
            "version": version,
            "nonce": nonce,
            "vip": "10.0.63.1",
            "fw0_mac": fw0_mac,
            "fw1_mac": fw1_mac,
            "interval_ms": 5,
            "initialized_empty": initialized_empty,
            "capture_path": f"/tmp/failover-crash-probe-test-{nonce}.jsonl",
        },
        {
            "type": "clock",
            "stage": "start",
            "rt": round(start_epoch, 6),
            "mono": round(mono_base, 6),
            "boot_id": boot_start,
        },
        {
            "type": "clock",
            "stage": "probe_start",
            "rt": round(start_epoch + last_fw0_s - 0.5, 6),
            "mono": round(mono_base + last_fw0_s - 0.5, 6),
            "boot_id": boot_start,
        },
    ]
    if include_arrivals:
        arr_nonce = bad_arrival_nonce if bad_arrival_nonce is not None else nonce
        arr_end = max(1.0, float(int(last_fw0_s) - 1))
        recs.append(
            {
                "type": "interval_arrival",
                "rt": round(start_epoch + startup_gap_s - arrival_backward_s + arr_end, 6),
                "mono": round(mono_base + startup_gap_s - arrival_backward_s + arr_end, 6),
                "end": arr_end,
                "nonce": arr_nonce,
            }
        )

    # Pre-crash sends (every 5 ms leading up to last_fw0_s).
    seq = 0
    for step_idx in range(20):
        seq += 1
        offset_s = last_fw0_s - (19 - step_idx) * 0.005
        rt = start_epoch + offset_s + (send_step_s if step_idx == 10 else 0.0)
        mono = mono_base + offset_s
        s_nonce = bad_send_nonce if (bad_send_nonce is not None and step_idx == 5) else nonce
        recs.append(
            {
                "type": "send",
                "seq": seq,
                "rt": round(rt, 6),
                "rt_after": round(rt, 6),
                "mono": round(mono, 6),
                "mono_after": round(mono, 6),
                "nonce": s_nonce,
            }
        )
        if include_fw0_replies and seq != transient_drop_seq:
            r_nonce = bad_reply_nonce if (bad_reply_nonce is not None and step_idx == 10) else nonce
            recs.append(
                {
                    "type": "reply",
                    "seq": seq,
                    "rt": round(rt + rtt_s, 6),
                    "mono": round(mono + rtt_s, 6),
                    "src_mac": fw0_mac,
                    "nonce": r_nonce,
                }
            )

    if include_post_sends:
        # First probe after which fw0 never answers again.
        seq += 1
        rt_u = start_epoch + first_unanswered_s + (clock_step_s if clock_step_s < 0 else 0.0)
        mono_u = mono_base + first_unanswered_s
        recs.append(
            {
                "type": "send",
                "seq": seq,
                "rt": round(rt_u, 6),
                "rt_after": round(rt_u, 6),
                "mono": round(mono_u, 6),
                "mono_after": round(mono_u, 6),
                "nonce": nonce,
            }
        )
        # Follow-up probes through tail_s; fw1 starts answering after takeover.
        n_tail = max(0, int(round(tail_s / 0.005)))
        for j in range(1, n_tail + 1):
            seq += 1
            off = first_unanswered_s + j * 0.005
            rt_j = start_epoch + off + (clock_step_s if clock_step_s < 0 else 0.0)
            mono_j = mono_base + off
            recs.append(
                {
                    "type": "send",
                    "seq": seq,
                    "rt": round(rt_j, 6),
                    "rt_after": round(rt_j, 6),
                    "mono": round(mono_j, 6),
                    "mono_after": round(mono_j, 6),
                    "nonce": nonce,
                }
            )
            if fw1_takeover_offset_s is not None and j * 0.005 >= fw1_takeover_offset_s:
                recs.append(
                    {
                        "type": "reply",
                        "seq": seq,
                        "rt": round(rt_j + rtt_s, 6),
                        "mono": round(mono_j + rtt_s, 6),
                        "src_mac": fw1_mac,
                        "nonce": nonce,
                    }
                )

    t_hi_rt = start_epoch + first_unanswered_s + (clock_step_s if clock_step_s < 0 else 0.0) + 2.0 * rtt_s
    t_hi_mono = mono_base + first_unanswered_s + 2.0 * rtt_s
    if include_marker and marker_offset_from_t_hi is not None:
        m_nonce = bad_marker_nonce if bad_marker_nonce is not None else nonce
        recs.append(
            {
                "type": "marker",
                "rt": round(t_hi_rt + marker_offset_from_t_hi, 6),
                "mono": round(t_hi_mono + marker_offset_from_t_hi, 6),
                "nonce": m_nonce,
            }
        )

    crash_off = first_unanswered_s + max(0.0, tail_s)
    recs.append(
        {
            "type": "clock",
            "stage": "crash",
            "rt": round(start_epoch + crash_off + clock_step_s, 6),
            "mono": round(mono_base + crash_off, 6),
            "boot_id": boot_crash,
            "socket_errors": socket_errors,
        }
    )
    out = "\n".join(json.dumps(r, separators=(",", ":")) for r in recs) + "\n"
    if truncated_tail:
        out += '{"type":"send","seq":99999,"rt":179469'
    return out


class ProberBoundedCrashWindowTests(unittest.TestCase):
    """#19123 Revisit Plan v4: LAN-host-only ICMP/MAC prober bounds, gates,
    two-ended judging, and executable mutant-killing cells."""

    NONCE = "0123456789abcdef0123456789abcdef"

    def setUp(self):
        import iperf3_sum_parse as module

        self.module = module
        self.fast_udp = _read(_FAST_UDP)
        self.fast_udp_start = module.json_stream_start_epoch(self.fast_udp)
        self.outside = _read(_OUTSIDE)
        self.outside_start = module.json_stream_start_epoch(self.outside)

    def assert_flips(self, anchor, replacement, judge, expected):
        self.assertEqual(judge(self.module)[0], expected)
        control = types.SimpleNamespace(**_mutant(anchor, anchor))
        self.assertEqual(judge(control)[0], expected, "no-op control moved the row")
        mutant = types.SimpleNamespace(**_mutant(anchor, replacement))
        status, reason = judge(mutant)
        self.assertNotEqual(status, expected, f"mutant did not flip the row: {reason}")

    def run_cli_with_probe(self, text, probe_text, *, crash_at=58, nonce=NONCE, extra=()):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as fh:
            if probe_text is not None:
                fh.write(probe_text)
            probe_path = fh.name
        try:
            cmd = [
                sys.executable,
                _PARSER_PATH,
                "--failover-check",
                "--json-stream",
                "--streams",
                "8",
                "--min-throughput-gbps",
                "1",
                "--crash-at",
                str(crash_at),
                "--straggler-cost",
                "--crash-probe",
                probe_path,
                *(() if nonce is None else ("--crash-probe-nonce", nonce)),
                *extra,
            ]
            return subprocess.run(cmd, input=text, capture_output=True, text=True)
        finally:
            os.unlink(probe_path)

    def test_real_fast_takeover_udp_void_becomes_bounded_pass(self):
        # On master (no prober), the real #19034 UDP fast-takeover log VOIDs
        # with the exact N-1 COST / N PASS / N+1 PASS signature.
        status_master, msg_master = self.module.integer_three_anchor_cell(
            self.fast_udp, 58, 8, json_stream=True
        )
        self.assertEqual(status_master, "VOID", msg_master)
        self.assertIn("57s COST, 58s PASS, 59s PASS", msg_master)
        self.assertIsNone(
            self.module.resolve_anchor(
                self.fast_udp, 58, before=None, after=None, offset=None, rtt=None, crash=True
            )
        )

        # With the LAN-host prober capture around 58.250..58.257 s, both ends
        # agree PASS, end-of-interval <= 3 s holds, and sustained coverage holds.
        probe = _synth_prober_capture(
            self.fast_udp_start,
            last_fw0_s=58.250,
            first_unanswered_s=58.255,
            rtt_s=0.001,
            nonce=self.NONCE,
            marker_offset_from_t_hi=-0.001,
        )
        res = self.run_cli_with_probe(
            self.fast_udp, probe, crash_at=58, extra=("--emit-metrics",)
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.splitlines()
        self.assertTrue(lines[1].startswith("PASS all 8 pre-failover streams"), lines[1])
        self.assertIn("judged at both ends: PASS at the earliest, PASS at the latest", lines[1])
        metrics = dict(line[len("METRIC "):].split("=", 1) for line in lines[2:])
        self.assertEqual(metrics["crash_anchor_precise"], "0")
        self.assertEqual(metrics["crash_anchor_bounded"], "1")
        self.assertEqual(metrics["prober_valid"], "1")
        self.assertAlmostEqual(float(metrics["prober_t_lo"]), 58.250, delta=0.001)
        self.assertAlmostEqual(float(metrics["prober_t_hi"]), 58.257, delta=0.001)
        self.assertAlmostEqual(float(metrics["prober_width_s"]), 0.007, delta=0.001)
        for v in metrics.values():
            float(v)

        # --print-crash-anchor prints "<T_lo> <width> bounded".
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as fh:
            fh.write(probe)
            probe_path = fh.name
        try:
            out = subprocess.run(
                [
                    sys.executable,
                    _PARSER_PATH,
                    "--print-crash-anchor",
                    "--crash-at",
                    "58",
                    "--crash-probe",
                    probe_path,
                    "--crash-probe-nonce",
                    self.NONCE,
                ],
                input=self.fast_udp,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(out, "58.250 0.007 bounded")
        finally:
            os.unlink(probe_path)

    def test_precise_stop_is_unchanged_and_emits_observe_only_prober_metrics(self):
        probe = _synth_prober_capture(
            self.outside_start,
            last_fw0_s=53.920,
            first_unanswered_s=53.950,
            rtt_s=0.002,
            nonce=self.NONCE,
            marker_offset_from_t_hi=-0.002,
        )
        res = self.run_cli_with_probe(
            self.outside, probe, crash_at=54, extra=("--emit-metrics",)
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.splitlines()
        self.assertTrue(lines[1].startswith("COST streams 11 resumed after failover"), lines[1])
        metrics = dict(line[len("METRIC "):].split("=", 1) for line in lines[2:])
        self.assertEqual(metrics["crash_anchor_precise"], "1")
        self.assertEqual(metrics["crash_anchor_bounded"], "0")
        self.assertEqual(metrics["prober_valid"], "1")
        self.assertEqual(metrics["prober_stop_in_bounds"], "1")

    def test_transient_pre_crash_drop_does_not_pull_t_hi_early(self):
        # Seq 10 dropped while fw0 is alive; seq 11..20 still answered by fw0.
        probe = _synth_prober_capture(
            self.fast_udp_start,
            last_fw0_s=58.250,
            first_unanswered_s=58.255,
            rtt_s=0.001,
            nonce=self.NONCE,
            transient_drop_seq=10,
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        self.assertAlmostEqual(anchor.seconds, 58.250, delta=0.001)
        self.assertAlmostEqual(anchor.latest, 58.257, delta=0.001)

    def test_startup_gap_interval_arrival_shifts_t_lo_earlier_conservatively(self):
        probe = _synth_prober_capture(
            self.fast_udp_start,
            last_fw0_s=58.250,
            first_unanswered_s=58.255,
            rtt_s=0.001,
            nonce=self.NONCE,
            startup_gap_s=0.250,
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        self.assertAlmostEqual(anchor.seconds, 58.000, delta=0.001)
        self.assertAlmostEqual(anchor.latest, 58.257, delta=0.001)

    def test_bounded_cost_fail_void_disagreement_and_dead_stream_rows(self):
        # COST: stream 11 held until 62 (resumes > 3 s after T_hi = 58.257).
        cost_log = _with_stream_held(self.fast_udp, 11, 59.0, 62.0)
        probe = _synth_prober_capture(
            self.fast_udp_start,
            last_fw0_s=58.250,
            first_unanswered_s=58.255,
            rtt_s=0.001,
            nonce=self.NONCE,
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            cost_log, probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        status, msg = self.module.bounded_stream_cell(cost_log, anchor, 8)
        self.assertEqual(status, "COST", msg)

        # FAIL: stream 11 never resumes after crash.
        dead_log = _with_stream_held(self.fast_udp, 11, 59.0, 1e9)
        anchor, reason, _ = self.module.prober_bounded_anchor(
            dead_log, probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        status, msg = self.module.bounded_stream_cell(dead_log, anchor, 8)
        self.assertEqual(status, "FAIL", msg)

        # VOID on disagreement between T_lo and T_hi: stream 11 resumes in
        # [61.0, 62.0) with T_lo = 57.90, T_hi = 58.40 -> T_lo reads COST
        # (61.0 - 57.90 = 3.10 > 3.0) while T_hi reads PASS (61.0 - 58.40 = 2.60 <= 3.0).
        ambig_log = _synth_iperf_json(
            start_ms=1794699657069,
            crash_sec=58,
            held_streams={11: 61},
        )
        ambig_probe = _synth_prober_capture(
            1794699657.069,
            last_fw0_s=57.900,
            first_unanswered_s=58.396,
            rtt_s=0.002,
            nonce=self.NONCE,
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            ambig_log, ambig_probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        status, msg = self.module.bounded_stream_cell(ambig_log, anchor, 8)
        self.assertEqual(status, "VOID", msg)
        self.assertIn("COST at the earliest, PASS at the latest", msg)

        # Dead stream with pre-crash bytes in [58.0, 59.0) where T_lo = 57.90
        # and T_hi = 58.40: evidence MUST start only at T_hi (interval [59, 60)),
        # so the dead stream stays FAIL (never reads PASS from [58, 59)!).
        dead_pre_log = _synth_iperf_json(
            start_ms=1794699657069,
            crash_sec=58,
            held_streams={11: None},
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            dead_pre_log, ambig_probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        status, msg = self.module.bounded_stream_cell(dead_pre_log, anchor, 8)
        self.assertEqual(status, "FAIL", msg)

    def test_all_decline_gates_fall_back_to_integer_cell_unchanged(self):
        # 1. Missing / empty capture
        self.assertIsNone(self.module.prober_bounded_anchor(self.fast_udp, None)[0])
        self.assertIsNone(self.module.prober_bounded_anchor(self.fast_udp, "")[0])

        # 2. Stale / unverified capture path (initialized_empty=False)
        stale = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, initialized_empty=False
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, stale, expected_nonce=self.NONCE
        )
        self.assertIsNone(anchor)
        self.assertIn("not verified empty", reason)

        # 3. Nonce mismatch (header, send, reply)
        wrong_hdr = _synth_prober_capture(
            self.fast_udp_start, nonce="fedcba9876543210fedcba9876543210"
        )
        self.assertIsNone(
            self.module.prober_bounded_anchor(
                self.fast_udp, wrong_hdr, expected_nonce=self.NONCE
            )[0]
        )
        wrong_send = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, bad_send_nonce="deadbeefdeadbeefdeadbeefdeadbeef"
        )
        self.assertIsNone(
            self.module.prober_bounded_anchor(
                self.fast_udp, wrong_send, expected_nonce=self.NONCE
            )[0]
        )
        wrong_reply = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, bad_reply_nonce="deadbeefdeadbeefdeadbeefdeadbeef"
        )
        self.assertIsNone(
            self.module.prober_bounded_anchor(
                self.fast_udp, wrong_reply, expected_nonce=self.NONCE
            )[0]
        )

        # 4. LAN host realtime - monotonic clock step > 1 ms
        stepped = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, clock_step_s=0.002
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, stepped, expected_nonce=self.NONCE
        )
        self.assertIsNone(anchor)
        self.assertIn("stepped", reason)
        # Sub-1ms drift is accepted.
        tiny_drift = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, clock_step_s=0.0005
        )
        self.assertIsNotNone(
            self.module.prober_bounded_anchor(
                self.fast_udp, tiny_drift, expected_nonce=self.NONCE
            )[0]
        )

        # 5. Pre-sysrq UDP marker arrived AFTER T_hi
        late_marker = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, marker_offset_from_t_hi=0.005
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, late_marker, expected_nonce=self.NONCE
        )
        self.assertIsNone(anchor)
        self.assertIn("marker arrived", reason)

        # 6. No >= 50% aggregate collapse inside [T_lo, T_hi + 1 s]
        no_drop_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, collapse_fraction=0.75
        )
        probe = _synth_prober_capture(1794699657.069, nonce=self.NONCE)
        anchor, reason, _ = self.module.prober_bounded_anchor(
            no_drop_log, probe, expected_nonce=self.NONCE
        )
        self.assertIsNone(anchor)
        self.assertIn("50% aggregate collapse", reason)

        # 7. Empty fw0 replies, no post-crash sends, short silence, missing fw1
        # replies, missing arrivals, missing marker, bad marker/arrival nonce,
        # socket_errors, boolean version, truncated JSONL tail, mid-capture
        # send clock step, backward arrival > 3ms, boot mismatch, non-RETH or
        # node1 fw0_mac, capture ending before T_hi.
        for kwargs in (
            {"include_fw0_replies": False},
            {"include_post_sends": False},
            {"tail_s": 0.02, "fw1_takeover_offset_s": 0.01},
            {"fw1_takeover_offset_s": None},
            {"include_arrivals": False},
            {"include_marker": False},
            {"bad_marker_nonce": "deadbeefdeadbeefdeadbeefdeadbeef"},
            {"bad_arrival_nonce": "deadbeefdeadbeefdeadbeefdeadbeef"},
            {"socket_errors": 1},
            {"version": True},
            {"truncated_tail": True},
            {"send_step_s": 0.002},
            {"arrival_backward_s": 0.010},
            {"boot_crash": "boot-bbb"},
            {"fw0_mac": "02:bf:72:18:02:03"},  # odd = node1, invalid for fw0
            {"fw0_mac": "aa:bb:cc:dd:ee:ff"},  # non-RETH MAC
            {"tail_s": 0.10, "fw1_takeover_offset_s": 0.05, "rtt_s": 0.15, "marker_offset_from_t_hi": -0.10},  # capture ends before T_hi
        ):
            bad_probe = _synth_prober_capture(self.fast_udp_start, nonce=self.NONCE, **kwargs)
            self.assertIsNone(
                self.module.prober_bounded_anchor(
                    self.fast_udp, bad_probe, expected_nonce=self.NONCE
                )[0],
                f"expected decline for {kwargs}",
            )

        # 8. Cross-check against #18692 clock_window[0]: T_hi before dispatch declines.
        good_probe = _synth_prober_capture(self.fast_udp_start, nonce=self.NONCE)
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, good_probe, expected_nonce=self.NONCE, clock_window_lo=59.0
        )
        self.assertIsNone(anchor)
        self.assertIn("predates #18692 clock_window[0]", reason)

        # 9. Backward 0.5 ms NTP slew: t_lo stays purely monotonic while t_hi
        # widens by + clock_step so true T_hi is never pulled early.
        slew_probe = _synth_prober_capture(
            self.fast_udp_start,
            last_fw0_s=58.250,
            first_unanswered_s=58.255,
            rtt_s=0.001,
            nonce=self.NONCE,
            clock_step_s=-0.0005,
        )
        anchor, reason, _ = self.module.prober_bounded_anchor(
            self.fast_udp, slew_probe, expected_nonce=self.NONCE
        )
        self.assertIsNotNone(anchor, reason)
        self.assertAlmostEqual(anchor.seconds, 58.250, delta=1e-6)
        self.assertAlmostEqual(anchor.latest, 58.257, delta=1e-6)

        # CLI decline falls back to integer three-anchor cell unchanged (VOID on fast_udp).
        res = self.run_cli_with_probe(
            self.fast_udp, stepped, crash_at=58, extra=("--emit-metrics",)
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.splitlines()
        self.assertTrue(lines[1].startswith("VOID the integer failover anchor"), lines[1])
        self.assertIn("METRIC prober_valid=0", lines)
        self.assertIn("METRIC crash_anchor_bounded=0", lines)

    # ── Explicit mutant-killing cells for EVERY gate ─────────────────────

    def test_mutant_t_hi_only_judging_flips_ambiguous_row(self):
        # Ambiguous row: T_lo reads COST (3.10 s), T_hi reads PASS (2.60 s) -> VOID.
        ambig_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, held_streams={11: 61}
        )
        ambig_probe = _synth_prober_capture(
            1794699657.069, last_fw0_s=57.900, first_unanswered_s=58.396, rtt_s=0.002, nonce=self.NONCE
        )

        def judge(module):
            anchor, _, _ = module.prober_bounded_anchor(
                ambig_log, ambig_probe, expected_nonce=self.NONCE
            )
            return module.bounded_stream_cell(ambig_log, anchor, 8)

        # Mutant 1: judging at T_hi only turns ambiguous VOID into PASS.
        self.assert_flips(
            "    status_lo, message_lo = precise_stream_cell(\n"
            "        text, earliest, expected_streams, json_stream=True, event_label=event_label\n"
            "    )\n",
            "    return precise_stream_cell(\n"
            "        text, latest, expected_streams, json_stream=True, event_label=event_label\n"
            "    )\n",
            judge,
            "VOID",
        )

        # Mutant 2: dropping the status_lo != status_hi disagreement guard flips
        # a FAIL/COST straddle row (VOID -> FAIL).
        fail_cost_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, held_streams={11: 68}
        )

        def judge_fc(module):
            anchor, _, _ = module.prober_bounded_anchor(
                fail_cost_log, ambig_probe, expected_nonce=self.NONCE
            )
            return module.bounded_stream_cell(fail_cost_log, anchor, 8)

        self.assert_flips(
            "    if status_lo != status_hi:\n",
            "    if False:\n",
            judge_fc,
            "VOID",
        )

    def test_mutant_evidence_from_t_lo_flips_dead_stream_row(self):
        # Dead stream 11 has pre-crash bytes in [58.0, 59.0) where T_lo = 57.90
        # and T_hi = 58.40. Accepting resume evidence from T_lo turns FAIL into PASS/VOID!
        dead_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, held_streams={11: None}
        )
        probe = _synth_prober_capture(
            1794699657.069, last_fw0_s=57.900, first_unanswered_s=58.396, rtt_s=0.002, nonce=self.NONCE
        )

        def judge(module):
            anchor, _, _ = module.prober_bounded_anchor(
                dead_log, probe, expected_nonce=self.NONCE
            )
            return module.bounded_stream_cell(dead_log, anchor, 8)

        self.assert_flips(
            "    earliest = EventAnchor(anchor.seconds, anchor.uncertainty, anchor.source)\n",
            "    earliest = EventAnchor(anchor.seconds, 0.0, anchor.source)\n",
            judge,
            "FAIL",
        )

    def test_mutant_missing_clock_step_check_flips_stepped_capture(self):
        stepped = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, clock_step_s=0.005
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, stepped, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if clock_step > _PROBER_MAX_CLOCK_STEP_S:\n",
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_missing_nonce_check_flips_mismatched_capture(self):
        wrong_hdr = _synth_prober_capture(
            self.fast_udp_start, nonce="fedcba9876543210fedcba9876543210"
        )

        def judge_hdr(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, wrong_hdr, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if expected_nonce is not None and nonce != expected_nonce:\n",
            "    if False:\n",
            judge_hdr,
            "declined",
        )

        wrong_reply = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, bad_reply_nonce="deadbeefdeadbeefdeadbeefdeadbeef"
        )

        def judge_reply(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, wrong_reply, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            '            if not isinstance(rec_nonce, str) or rec_nonce != header.get("nonce"):\n'
            '                return None, f"prober reply record at line {lineno} missing or mismatched nonce", None\n',
            "            if False:\n"
            '                return None, f"prober reply record at line {lineno} missing or mismatched nonce", None\n',
            judge_reply,
            "declined",
        )

    def test_mutant_ignored_pre_sysrq_udp_marker_flips_late_marker_capture(self):
        late_marker = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, marker_offset_from_t_hi=0.050
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, late_marker, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    for marker in markers:\n",
            "    for marker in ():\n",
            judge,
            "declined",
        )

    def test_mutant_missing_aggregate_collapse_gate_flips_no_collapse_capture(self):
        no_drop_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, collapse_fraction=0.75
        )
        probe = _synth_prober_capture(1794699657.069, nonce=self.NONCE)

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                no_drop_log, probe, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    collapsed, collapse_reason = _has_aggregate_collapse(text, t_lo, t_hi)\n",
            '    collapsed, collapse_reason = True, "ok"\n',
            judge,
            "declined",
        )

    def test_mutant_stale_capture_path_gate_flips_uninitialized_capture(self):
        stale = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, initialized_empty=False
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, stale, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            '    if header.get("initialized_empty") is not True:\n',
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_end_of_interval_check_flips_straddling_pass_row(self):
        # Stream 11 resumes in [61.0, 62.0) with T_lo = 58.60, T_hi = 58.61:
        # in-interval read is 61.0 (2.40 s <= 3.0 s) at both ends, but interval
        # ends at 62.0 (3.40 s > 3.0 s), so end-of-interval check MUST VOID.
        straddle_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, held_streams={11: 61}
        )
        probe = _synth_prober_capture(
            1794699657.069, last_fw0_s=58.600, first_unanswered_s=58.605, rtt_s=0.001, nonce=self.NONCE
        )

        def judge(module):
            anchor, _, _ = module.prober_bounded_anchor(
                straddle_log, probe, expected_nonce=self.NONCE
            )
            return module.bounded_stream_cell(straddle_log, anchor, 8)

        self.assert_flips(
            "            if first is None or first[1] - anchor.seconds > line\n",
            "            if False\n",
            judge,
            "VOID",
        )

    def test_mutant_sustained_coverage_check_flips_flicker_stream_row(self):
        # Stream 11 sends in [59.0, 60.0) then drops back to 0 at 61.0 (within 3 s).
        flicker_log = _synth_iperf_json(
            start_ms=1794699657069, crash_sec=58, flicker_streams={11: (59, 61)}
        )
        probe = _synth_prober_capture(
            1794699657.069, last_fw0_s=58.250, first_unanswered_s=58.255, rtt_s=0.001, nonce=self.NONCE
        )

        def judge(module):
            anchor, _, _ = module.prober_bounded_anchor(
                flicker_log, probe, expected_nonce=self.NONCE
            )
            return module.bounded_stream_cell(flicker_log, anchor, 8)

        self.assert_flips(
            "        uncovered = _uncovered_resumes(rows, firsts)\n",
            "        uncovered = []\n",
            judge,
            "VOID",
        )

    def test_mutant_capture_end_before_t_hi_flips_truncated_capture(self):
        truncated = _synth_prober_capture(
            self.fast_udp_start,
            nonce=self.NONCE,
            tail_s=0.10,
            fw1_takeover_offset_s=0.05,
            rtt_s=0.15,
            marker_offset_from_t_hi=-0.10,
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, truncated, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if capture_end_rt < t_hi_rt:\n",
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_empty_arrivals_gate_flips_missing_arrival_capture(self):
        no_arr = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, include_arrivals=False
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, no_arr, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if not arrivals:\n"
            '        return None, "prober capture missing interval_arrival records (cannot bound interval clock zero)", None\n',
            "    if not arrivals:\n"
            "        arrivals = [(start_epoch + 57.0, start_mono + 57.0, 57.0)]\n",
            judge,
            "declined",
        )

    def test_mutant_missing_udp_marker_gate_flips_no_marker_capture(self):
        no_marker = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, include_marker=False
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, no_marker, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if not markers:\n",
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_fw1_liveness_gate_flips_no_fw1_reply_capture(self):
        no_fw1 = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, fw1_takeover_offset_s=None
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, no_fw1, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if fw1_reply_count < 1:\n",
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_post_crash_silence_gate_flips_short_silence_capture(self):
        short_silence = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, tail_s=0.02, fw1_takeover_offset_s=0.01
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, short_silence, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if len(post_sends) < _PROBER_MIN_POST_SENDS:\n"
            "        return None, (\n"
            '            f"fewer than {_PROBER_MIN_POST_SENDS} post-crash unanswered probes "\n'
            '            f"({len(post_sends)} observed)"\n'
            "        ), None\n"
            "\n"
            "    last_fw0_send = sends[last_fw0_idx]\n"
            "    first_unanswered = post_sends[0]\n"
            "    if post_sends[-1].mono - first_unanswered.mono < _PROBER_MIN_SILENCE_S:\n",
            "    last_fw0_send = sends[last_fw0_idx]\n"
            "    first_unanswered = post_sends[0]\n"
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_socket_errors_gate_flips_error_capture(self):
        errored = _synth_prober_capture(
            self.fast_udp_start, nonce=self.NONCE, socket_errors=1
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, errored, expected_nonce=self.NONCE
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if socket_errors > 0:\n",
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_clock_window_lo_crosscheck_flips_early_t_hi_capture(self):
        probe = _synth_prober_capture(self.fast_udp_start, nonce=self.NONCE)

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, probe, expected_nonce=self.NONCE, clock_window_lo=59.0
            )
            return ("declined" if anchor is None else "bounded"), reason

        self.assert_flips(
            "    if clock_window_lo is not None and t_hi < clock_window_lo - clock_step - 0.05:\n",
            "    if False:\n",
            judge,
            "declined",
        )

    def test_mutant_t_hi_clock_step_widening_flips_backward_slew_bound(self):
        slew_probe = _synth_prober_capture(
            self.fast_udp_start,
            last_fw0_s=58.250,
            first_unanswered_s=58.255,
            rtt_s=0.001,
            nonce=self.NONCE,
            clock_step_s=-0.0005,
        )

        def judge(module):
            anchor, reason, _ = module.prober_bounded_anchor(
                self.fast_udp, slew_probe, expected_nonce=self.NONCE
            )
            return ("safe" if anchor is not None and anchor.latest >= 58.257 - 1e-9 else "early"), reason

        self.assert_flips(
            "    t_hi = (t_hi_rt - start_epoch) + clock_step\n",
            "    t_hi = t_hi_rt - start_epoch\n",
            judge,
            "safe",
        )


if __name__ == "__main__":
    unittest.main()
