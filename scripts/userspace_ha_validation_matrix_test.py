#!/usr/bin/env python3
"""Dry-run tests for the userspace HA validation smoke matrix."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = PROJECT_ROOT / "scripts" / "userspace-ha-validation.sh"
IPERF_METRICS = PROJECT_ROOT / "scripts" / "iperf-json-metrics.py"
INCUS_DIR = PROJECT_ROOT / "test" / "incus"

CLEAN_LOCK_ENV_KEYS = (
    "BPFRX_CLUSTER_ENV",
    "XPF_CLUSTER_LOCK",
    "XPF_CLUSTER_OWNER",
    "XPF_CLUSTER_EPOCH",
    "XPF_CLUSTER_LOCK_HELD",
    "XPF_CLUSTER_CELL_LOCK_CHECKED",
    "XPF_CLUSTER_SETUP_LOCK_CHECKED",
    "XPF_APPLY_COS_LOCK_CHECKED",
    "XPF_CLUSTER_BUILD_BASELINE",
    "XPF_CLUSTER_BUILD_BIN",
    "XPF_CLUSTER_BUILD_PROBE",
    "XPF_CLUSTER_WRAPPER_TARGETS",
    "XPF_CLUSTER_APT_QUIET",
    "XPF_CLUSTER_LOCK_TIMEOUT",
    "XPF_WITH_CLUSTER_TEST_MODE",
    "XPF_WITH_CLUSTER_TEST_ROOT",
    "V4_TEST_TARGET",
    "V6_TEST_TARGET",
    "WAN_TEST_IFACE",
    "IPERF_TARGET_V4_V6_SAME_HOST",
    "PREFERRED_ACTIVE_NODE",
    "PREFERRED_ACTIVE_RGS",
    "ALLOW_LEGACY_EBPF_HA_VALIDATION",
    "FAST_IPERF_PORT",
    "MATRIX_COS_OFF_IPERF_PORT",
    "MATRIX_COS_ON_IPERF_PORT",
    "PERF_IPERF_PORT",
    "IPERF_TIMEOUT",
    "SMOKE_MODE",
    "MTR_V4_TARGET",
    "MTR_V6_TARGET",
)

NEIGH_MUTATION_RE = re.compile(
    r"\bip(?:\s+-[46])?\s+n(?:eigh(?:bor|bour)?)?\s+(?:replace|add|change|del|delete|flush)\b"
    r"|\bnud\s+permanent\b",
    re.IGNORECASE,
)


def _write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class UserspaceHASmokeMatrixTests(unittest.TestCase):
    def run_validator(
        self,
        *args: str,
        check: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "loss-userspace-cluster.env"
            env_file.write_text(
                textwrap.dedent(
                    """\
                    INCUS_REMOTE=loss
                    VM0=xpf-userspace-fw0
                    VM1=xpf-userspace-fw1
                    IPERF_TARGET4=192.0.2.44
                    LAN_HOST=cluster-userspace-host
                    """
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["TMPDIR"] = tmp
            env.update(
                {
                    "RUNS": "1",
                    "DURATION": "1",
                    "PARALLEL": "1",
                    "MIN_GBPS_V4": "1.0",
                    "MIN_GBPS_V6": "1.0",
                }
            )
            if extra_env:
                env.update(extra_env)
            result = subprocess.run(
                [str(VALIDATOR), "--env", str(env_file), "--dry-run-matrix", *args],
                cwd=PROJECT_ROOT,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        if check and result.returncode != 0:
            self.fail(
                "validator exited "
                f"{result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return result

    def run_iperf_metrics(self, payload: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "iperf.json"
            json_path.write_text(json.dumps(payload), encoding="utf-8")
            result = subprocess.run(
                ["python3", str(IPERF_METRICS), str(json_path)],
                cwd=PROJECT_ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        if result.returncode != 0:
            self.fail(
                "iperf metrics exited "
                f"{result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return json.loads(result.stdout)

    def test_full_matrix_lists_all_cos_direction_cells(self) -> None:
        result = self.run_validator("--smoke-matrix")
        plan = [line for line in result.stdout.splitlines() if line.startswith("matrix plan: ")]
        self.assertEqual(
            plan,
            [
                "matrix plan: cos-off-ipv4-push cos=off family=ipv4 direction=push "
                "target=192.0.2.44 port=5201 min_gbps=1.0",
                "matrix plan: cos-off-ipv4-reverse cos=off family=ipv4 direction=reverse "
                "target=192.0.2.44 port=5201 min_gbps=1.0",
                "matrix plan: cos-off-ipv6-push cos=off family=ipv6 direction=push "
                "target=2001:559:8585:80::200 port=5201 min_gbps=1.0",
                "matrix plan: cos-off-ipv6-reverse cos=off family=ipv6 direction=reverse "
                "target=2001:559:8585:80::200 port=5201 min_gbps=1.0",
                "matrix plan: cos-on-ipv4-push cos=on family=ipv4 direction=push "
                "target=192.0.2.44 port=5211 min_gbps=1.0",
                "matrix plan: cos-on-ipv4-reverse cos=on family=ipv4 direction=reverse "
                "target=192.0.2.44 port=5211 min_gbps=1.0",
                "matrix plan: cos-on-ipv6-push cos=on family=ipv6 direction=push "
                "target=2001:559:8585:80::200 port=5211 min_gbps=1.0",
                "matrix plan: cos-on-ipv6-reverse cos=on family=ipv6 direction=reverse "
                "target=2001:559:8585:80::200 port=5211 min_gbps=1.0",
            ],
        )
        self.assertIn(
            "cos-on-ipv4-push run 1: dry-run direction=push port=5211",
            result.stdout,
        )
        self.assertIn("smoke matrix complete: 8/8 cells passed", result.stdout)

    def test_default_fast_mode_is_not_reported_as_full_matrix(self) -> None:
        result = self.run_validator()
        plan = [line for line in result.stdout.splitlines() if line.startswith("matrix plan: ")]
        self.assertEqual(
            plan,
            [
                "matrix plan: fast-current-cos-ipv4-push cos=current-cos family=ipv4 "
                "direction=push target=192.0.2.44 port=5201 min_gbps=1.0",
                "matrix plan: fast-current-cos-ipv6-push cos=current-cos family=ipv6 "
                "direction=push target=2001:559:8585:80::200 port=5201 min_gbps=1.0",
            ],
        )
        self.assertIn(
            "smoke matrix: fast mode runs current-CoS IPv4/IPv6 push only",
            result.stdout,
        )
        self.assertIn("smoke fast complete: 2/2 cells passed", result.stdout)
        self.assertNotIn("smoke matrix complete:", result.stdout)

    def test_dry_run_cell_failure_exits_without_complete_summary(self) -> None:
        result = self.run_validator(
            "--smoke-matrix",
            "--dry-run-fail-cell",
            "cos-on-ipv6-reverse",
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dry-run injected failure for cos-on-ipv6-reverse", result.stderr)
        self.assertNotIn("smoke matrix complete:", result.stdout)
        self.assertIn("smoke cell pass: cos-on-ipv6-push", result.stdout)
        self.assertNotIn("smoke cell pass: cos-on-ipv6-reverse", result.stdout)

    def test_matrix_perf_runs_before_cos_on_state(self) -> None:
        result = self.run_validator("--smoke-matrix", "--perf")
        self.assertIn(
            "perf order: before smoke matrix to keep CoS-off baseline clean",
            result.stdout,
        )
        self.assertLess(
            result.stdout.index("cos-off precheck: dry-run"),
            result.stdout.index("perf order: before smoke matrix"),
        )
        self.assertLess(
            result.stdout.index("perf order: before smoke matrix"),
            result.stdout.index("smoke cell start: cos-on-ipv4-push"),
        )
        # Once from the live dry-run stream and once from the final summary.
        self.assertEqual(result.stdout.count("cos-off precheck: dry-run"), 2)

    def test_duration_cli_updates_default_iperf_timeout(self) -> None:
        result = self.run_validator("--smoke-matrix", "--duration", "17")
        self.assertIn(
            "iperf runtime: runs=1 duration=17 parallel=1 timeout=32",
            result.stdout,
        )

    def test_explicit_iperf_timeout_overrides_duration_default(self) -> None:
        result = self.run_validator(
            "--smoke-matrix",
            "--duration",
            "17",
            extra_env={"IPERF_TIMEOUT": "99"},
        )
        self.assertIn(
            "iperf runtime: runs=1 duration=17 parallel=1 timeout=99",
            result.stdout,
        )

    def test_matrix_port_overrides_are_reflected_in_plan(self) -> None:
        result = self.run_validator(
            "--smoke-matrix",
            extra_env={
                "MATRIX_COS_OFF_IPERF_PORT": "5202",
                "MATRIX_COS_ON_IPERF_PORT": "5210",
            },
        )
        self.assertIn(
            "matrix plan: cos-off-ipv4-push cos=off family=ipv4 direction=push "
            "target=192.0.2.44 port=5202 min_gbps=1.0",
            result.stdout,
        )
        self.assertIn(
            "matrix plan: cos-on-ipv4-push cos=on family=ipv4 direction=push "
            "target=192.0.2.44 port=5210 min_gbps=1.0",
            result.stdout,
        )

    def test_rejects_invalid_iperf_port_overrides(self) -> None:
        port_vars = (
            "FAST_IPERF_PORT",
            "MATRIX_COS_OFF_IPERF_PORT",
            "MATRIX_COS_ON_IPERF_PORT",
            "PERF_IPERF_PORT",
        )
        bad_values = ("", "0", "65536", "5211;echo bad")
        for var_name in port_vars:
            for bad_value in bad_values:
                with self.subTest(var_name=var_name, bad_value=bad_value):
                    result = self.run_validator(
                        "--smoke-matrix",
                        check=False,
                        extra_env={var_name: bad_value},
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(
                        f"{var_name} must be a numeric port",
                        result.stderr,
                    )

    def test_rejects_invalid_iperf_runtime_overrides(self) -> None:
        bad_cases = (
            ("DURATION", ""),
            ("DURATION", "5;echo bad"),
            ("PARALLEL", "0"),
            ("PARALLEL", "6;echo bad"),
            ("IPERF_TIMEOUT", "0"),
            ("IPERF_TIMEOUT", "20;echo bad"),
        )
        for var_name, bad_value in bad_cases:
            with self.subTest(var_name=var_name, bad_value=bad_value):
                result = self.run_validator(
                    "--smoke-matrix",
                    check=False,
                    extra_env={var_name: bad_value},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    f"{var_name} must be a positive integer",
                    result.stderr,
                )

    def test_run_iperf_json_requires_explicit_escaped_port(self) -> None:
        script = VALIDATOR.read_text(encoding="utf-8")
        self.assertNotIn('port="${5:-5201}"', script)
        self.assertIn("run_iperf_json requires an explicit iperf port", script)
        self.assertIn("printf -v port_arg '%q' \"$port\"", script)
        self.assertIn("printf -v target_arg '%q' \"$target\"", script)
        self.assertIn("printf -v outfile_arg '%q' \"$outfile\"", script)
        self.assertIn("printf -v outfile_err_arg '%q' \"${outfile}.err\"", script)
        self.assertIn("printf -v tmpfile_arg '%q' \"$tmpfile\"", script)
        self.assertIn("printf -v timeout_sec_arg '%q' \"$timeout_sec\"", script)
        self.assertIn("printf -v parallel_arg '%q' \"$PARALLEL\"", script)
        self.assertIn("printf -v duration_arg '%q' \"$DURATION\"", script)

    def test_iperf_metrics_prefers_receiver_summary(self) -> None:
        metrics = self.run_iperf_metrics(
            {
                "start": {"test_start": {"protocol": "TCP"}},
                "end": {
                    "sum_sent": {
                        "bits_per_second": 1_000_000,
                        "retransmits": 7,
                        "end": 1.0,
                    },
                    "sum_received": {
                        "bits_per_second": 22_000_000_000,
                        "end": 5.0,
                    },
                },
            }
        )
        self.assertEqual(metrics["avg_gbps"], 22.0)
        self.assertEqual(metrics["retransmits"], 7)
        self.assertEqual(metrics["observed_end_sec"], 5.0)


class UserspaceHANeighborNoPermanentArpTests(unittest.TestCase):
    """Hermetic mocked-incus regression tests for #19433."""

    def _run_live_validator(
        self,
        env_file: Path,
        *,
        v4_target: str,
        v6_target: str,
        v4_neigh_line: str,
        v6_neigh_line: str,
        wan_iface: str = "ge-0-0-2.80",
        wan_iface_v4: str | None = None,
        wan_iface_v6: str | None = None,
        v4_via: str | None = None,
        v6_via: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        iface_v4 = wan_iface_v4 or wan_iface
        iface_v6 = wan_iface_v6 or wan_iface
        fw_v4_route = (
            f"{v4_target} via {v4_via} dev {iface_v4} src 172.16.50.8 uid 0"
            if v4_via
            else f"{v4_target} dev {iface_v4} src 172.16.80.8 uid 0"
        )
        fw_v6_route = (
            f"{v6_target} via {v6_via} dev {iface_v6} src 2001:559:8585:50::8 metric 256"
            if v6_via
            else f"{v6_target} dev {iface_v6} src 2001:559:8585:80::8 metric 256"
        )
        iperf_payload = json.dumps(
            {
                "start": {"test_start": {"protocol": "TCP", "duration": 1}},
                "intervals": [
                    {
                        "sum": {
                            "start": 0.0,
                            "end": 1.0,
                            "bits_per_second": 22_000_000_000,
                        }
                    }
                ],
                "end": {
                    "sum_sent": {
                        "bits_per_second": 22_000_000_000,
                        "retransmits": 0,
                        "end": 1.0,
                    },
                    "sum_received": {
                        "bits_per_second": 22_000_000_000,
                        "end": 1.0,
                    },
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            lock_dir = tmp_path / "locks"
            bin_dir.mkdir()
            lock_dir.mkdir()
            log_file = tmp_path / "incus-calls.log"
            iperf_json_file = tmp_path / "iperf.json"
            iperf_json_file.write_text(iperf_payload, encoding="utf-8")

            _write_executable(bin_dir / "getent", "#!/bin/sh\nexit 2\n")
            _write_executable(
                bin_dir / "sg",
                textwrap.dedent(
                    """\
                    #!/bin/sh
                    if [ "${2:-}" = "-c" ]; then
                        exec /bin/sh -c "$3"
                    fi
                    exec "$@"
                    """
                ),
            )
            mock_incus = textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s\\n' "$*" >> {shlex.quote(str(log_file))}
                if [[ "${{1:-}}" == "list" ]]; then
                    if [[ "${{2:-}}" == *: ]]; then name="${{3:-}}"; else name="${{2#*:}}"; fi
                    printf '[{{"name":"%s","type":"virtual-machine"}}]\\n' "$name"
                    exit 0
                fi
                if [[ "$*" == *"/proc/sys/kernel/random/boot_id"* ]]; then
                    printf '00000000-0000-0000-0000-000000000001\\n'
                    exit 0
                fi
                if [[ "$*" == *"sha256sum /usr/local/sbin/xpfd"* ]]; then
                    printf '{"1" * 64}  /usr/local/sbin/xpfd\\n'
                    exit 0
                fi
                if [[ "${{1:-}}" == "file" ]]; then
                    exit 0
                fi
                target="${{2:-}}"
                cmd="${{6:-}}"
                case "$cmd" in
                *'ip -details link show dev ge-0-0-1'*)
                    printf '2: ge-0-0-1: <BROADCAST,UP> prog/xdp id 10 name xdp_userspace_p\\n'
                    ;;
                *'show chassis cluster data-plane statistics'*)
                    if [[ "$target" == *fw0 ]]; then
                        printf 'Forwarding supported: true\\nEnabled: true\\nReady bindings: 6/6\\nHA groups: rg1 active=true watchdog=0; rg2 active=true watchdog=0\\n'
                    else
                        printf 'Forwarding supported: true\\nEnabled: true\\nReady bindings: 6/6\\nHA groups: rg1 active=false watchdog=0; rg2 active=false watchdog=0\\n'
                    fi
                    ;;
                *'show chassis cluster status'*)
                    printf 'Redundancy group: 1 , Fail over count: 0\\nnode0  200  primary\\nnode1  100  secondary\\n'
                    printf 'Redundancy group: 2 , Fail over count: 0\\nnode0  200  primary\\nnode1  100  secondary\\n'
                    ;;
                *'ip -6 route show default'*)
                    printf 'default via fe80::1 dev eth0 proto ra metric 1024\\n'
                    ;;
                *'ip -6 route get '*'sed -n'*)
                    printf '%s\\n' {iface_v6!r}
                    ;;
                *'ip -6 route get '*)
                    if [[ "$target" == *host ]]; then
                        printf '%s from :: via 2001:559:8585:ef00::1 dev eth0 metric 1024\\n' {v6_target!r}
                    else
                        printf '%s\\n' {fw_v6_route!r}
                    fi
                    ;;
                *'ip -4 route get '*|*'ip route get '*)
                    if [[ "$target" == *host ]]; then
                        printf '%s via 10.0.61.1 dev eth0 src 10.0.61.102 uid 0\\n' {v4_target!r}
                    else
                        printf '%s\\n' {fw_v4_route!r}
                    fi
                    ;;
                *'ip -6 neigh show '*'sed -n'*)
                    awk '{{for (i = 1; i < NF; i++) if ($i == "lladdr") {{ print $(i + 1); exit }}}}' <<< {v6_neigh_line!r}
                    ;;
                *'ip -6 neigh show '*)
                    printf '%s\\n' {v6_neigh_line!r}
                    ;;
                *'ip -4 neigh show '*|*'ip neigh show '*)
                    printf '%s\\n' {v4_neigh_line!r}
                    ;;
                'cat /tmp/userspace-ping-'*)
                    printf '2 packets transmitted, 2 received, 0%% packet loss, time 1001ms\\n'
                    ;;
                'cat /tmp/userspace-ttl-v4.txt')
                    printf 'From 10.0.61.1 icmp_seq=1 Time to live exceeded\\n'
                    ;;
                'cat /tmp/userspace-ttl-v6.txt')
                    printf 'From 2001:559:8585:ef00::1 icmp_seq=1 Time exceeded: Hop limit\\n'
                    ;;
                'cat /tmp/userspace-mtr-v4.txt')
                    printf 'HOST: host  Loss%%  Snt  Last  Avg  Best  Wrst StDev\\n'
                    printf '  1.|-- 10.0.61.1   0.0%%    1   0.2  0.2   0.2   0.2   0.0\\n'
                    printf '  2.|-- 1.1.1.1     0.0%%    1   1.2  1.2   1.2   1.2   0.0\\n'
                    ;;
                'cat /tmp/userspace-mtr-v6.txt')
                    printf 'HOST: host  Loss%%  Snt  Last  Avg  Best  Wrst StDev\\n'
                    printf '  1.|-- 2001:559:8585:ef00::1    0.0%%    1   0.2  0.2   0.2   0.2   0.0\\n'
                    printf '  2.|-- 2607:f8b0:4005:814::200e 0.0%%    1   1.2  1.2   1.2   1.2   0.0\\n'
                    ;;
                '[ -s /tmp/'*'.json ]')
                    exit 0
                    ;;
                'cat /tmp/'*'.json')
                    cat {shlex.quote(str(iperf_json_file))}
                    ;;
                *)
                    ;;
                esac
                exit 0
                """
            )
            _write_executable(bin_dir / "incus", mock_incus)

            env = os.environ.copy()
            for key in CLEAN_LOCK_ENV_KEYS:
                env.pop(key, None)
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
            env["TMPDIR"] = str(tmp_path)
            env["XPF_CLUSTER_LOCK"] = str(lock_dir / "cluster.lock")
            env["XPF_CLUSTER_OWNER"] = str(lock_dir / "cluster.owner")
            env["XPF_CLUSTER_EPOCH"] = str(lock_dir / "cluster.epoch")
            env["XPF_WITH_CLUSTER_TEST_MODE"] = "1"
            env.update(
                {
                    "RUNS": "1",
                    "DURATION": "1",
                    "PARALLEL": "1",
                    "MIN_GBPS_V4": "1.0",
                    "MIN_GBPS_V6": "1.0",
                }
            )
            if extra_env:
                env.update(extra_env)

            result = subprocess.run(
                ["bash", str(VALIDATOR), "--env", str(env_file), "--fast"],
                cwd=PROJECT_ROOT,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            calls = (
                log_file.read_text(encoding="utf-8").splitlines()
                if log_file.exists()
                else []
            )
            return result, calls

    def _assert_no_neighbor_mutations(self, calls: list[str]) -> None:
        bad = [c for c in calls if NEIGH_MUTATION_RE.search(c)]
        self.assertEqual(
            bad,
            [],
            "validator emitted forbidden neighbor mutation / nud permanent command(s):\n"
            + "\n".join(bad),
        )

    def test_loss_split_host_never_pins_permanent_arp_or_cross_family_mac(self) -> None:
        v6_external_mac = "f6:f0:06:10:77:d5"
        v4_mouse_mac = "10:66:6a:8b:91:a4"
        res, calls = self._run_live_validator(
            INCUS_DIR / "loss-userspace-cluster.env",
            v4_target="172.16.80.202",
            v6_target="2001:559:8585:80::200",
            v4_neigh_line=f"172.16.80.202 lladdr {v4_mouse_mac} REACHABLE",
            v6_neigh_line=f"2001:559:8585:80::200 lladdr {v6_external_mac} REACHABLE",
        )
        self.assertEqual(
            res.returncode,
            0,
            f"loss validator failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
        )
        self._assert_no_neighbor_mutations(calls)
        self.assertFalse(
            any(v6_external_mac in c.lower() for c in calls),
            f"v6 MAC {v6_external_mac} must never be passed into any remote command:\n"
            + "\n".join(calls),
        )
        self.assertTrue(
            any(
                "loss:xpf-userspace-fw0" in c
                and "ping -4 -c 1 -W 1 172.16.80.202" in c
                for c in calls
            ),
            f"expected read-only v4 warm-up ping on loss:xpf-userspace-fw0:\n{calls}",
        )
        self.assertTrue(
            any(
                "loss:xpf-userspace-fw0" in c
                and "ping -6 -c 1 -W 1 2001:559:8585:80::200" in c
                for c in calls
            ),
            f"expected read-only v6 warm-up ping on loss:xpf-userspace-fw0:\n{calls}",
        )
        self.assertTrue(
            any(
                "loss:xpf-userspace-fw0" in c
                and "ip -4 neigh show dev ge-0-0-2.80 172.16.80.202" in c
                for c in calls
            ),
            f"expected read-only v4 neigh show on loss:xpf-userspace-fw0:\n{calls}",
        )
        self.assertTrue(
            any(
                "loss:xpf-userspace-fw0" in c
                and "ip -6 neigh show dev ge-0-0-2.80 2001:559:8585:80::200" in c
                for c in calls
            ),
            f"expected read-only v6 neigh show on loss:xpf-userspace-fw0:\n{calls}",
        )

    def test_tcp_and_udp_same_host_never_pin_permanent_arp(self) -> None:
        cases = (
            (
                INCUS_DIR / "tcp-userspace-cluster.env",
                "tcp:xpf-tcp-fw0",
                "172.16.80.210",
                "2001:559:8585:80::210",
                "10:66:6a:00:02:10",
            ),
            (
                INCUS_DIR / "udp-userspace-cluster.env",
                "udp:xpf-udp-fw0",
                "172.16.80.211",
                "2001:559:8585:80::211",
                "10:66:6a:00:02:11",
            ),
        )
        for env_file, fw0, v4_target, v6_target, shared_mac in cases:
            with self.subTest(cluster=env_file.name):
                res, calls = self._run_live_validator(
                    env_file,
                    v4_target=v4_target,
                    v6_target=v6_target,
                    v4_neigh_line=f"{v4_target} lladdr {shared_mac} REACHABLE",
                    v6_neigh_line=f"{v6_target} lladdr {shared_mac} REACHABLE",
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"{env_file.name} validator failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
                )
                self._assert_no_neighbor_mutations(calls)
                self.assertFalse(
                    any(shared_mac in c.lower() for c in calls),
                    f"target MAC {shared_mac} must never be written via remote command:\n"
                    + "\n".join(calls),
                )
                self.assertTrue(
                    any(
                        fw0 in c and f"ping -4 -c 1 -W 1 {v4_target}" in c
                        for c in calls
                    ),
                    f"expected v4 warm-up ping on {fw0}:\n{calls}",
                )
                self.assertTrue(
                    any(
                        fw0 in c and f"ping -6 -c 1 -W 1 {v6_target}" in c
                        for c in calls
                    ),
                    f"expected v6 warm-up ping on {fw0}:\n{calls}",
                )

    def test_loss_split_host_rejects_dynamic_colliding_same_mac_case_insensitively(self) -> None:
        v6_external_mac = "f6:f0:06:10:77:d5"
        res, calls = self._run_live_validator(
            INCUS_DIR / "loss-userspace-cluster.env",
            v4_target="172.16.80.202",
            v6_target="2001:559:8585:80::200",
            v4_neigh_line=f"172.16.80.202 lladdr {v6_external_mac.upper()} REACHABLE",
            v6_neigh_line=f"2001:559:8585:80::200 lladdr {v6_external_mac} REACHABLE",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("IPERF_TARGET_V4_V6_SAME_HOST=no", res.stderr)
        self.assertIn(v6_external_mac, res.stderr)
        self._assert_no_neighbor_mutations(calls)
        self.assertFalse(
            any("iperf3 " in c for c in calls),
            f"must abort before iperf3 when split-host v4/v6 MACs collide:\n{calls}",
        )

    def test_preexisting_nud_permanent_rejected_across_split_and_same_host_clusters(self) -> None:
        cases = (
            (
                "loss-v4-permanent-non-colliding",
                INCUS_DIR / "loss-userspace-cluster.env",
                "172.16.80.202",
                "2001:559:8585:80::200",
                "172.16.80.202 lladdr 10:66:6a:8b:91:a4 PERMANENT",
                "2001:559:8585:80::200 lladdr f6:f0:06:10:77:d5 REACHABLE",
            ),
            (
                "loss-v4-permanent-colliding",
                INCUS_DIR / "loss-userspace-cluster.env",
                "172.16.80.202",
                "2001:559:8585:80::200",
                "172.16.80.202 lladdr f6:f0:06:10:77:d5 PERMANENT",
                "2001:559:8585:80::200 lladdr f6:f0:06:10:77:d5 REACHABLE",
            ),
            (
                "tcp-v4-permanent-same-host",
                INCUS_DIR / "tcp-userspace-cluster.env",
                "172.16.80.210",
                "2001:559:8585:80::210",
                "172.16.80.210 lladdr 10:66:6a:00:02:10 PERMANENT",
                "2001:559:8585:80::210 lladdr 10:66:6a:00:02:10 REACHABLE",
            ),
            (
                "udp-v6-permanent-same-host",
                INCUS_DIR / "udp-userspace-cluster.env",
                "172.16.80.211",
                "2001:559:8585:80::211",
                "172.16.80.211 lladdr 10:66:6a:00:02:11 REACHABLE",
                "2001:559:8585:80::211 lladdr 10:66:6a:00:02:11 router PERMANENT",
            ),
        )
        for label, env_file, v4_target, v6_target, v4_neigh, v6_neigh in cases:
            with self.subTest(case=label):
                res, calls = self._run_live_validator(
                    env_file,
                    v4_target=v4_target,
                    v6_target=v6_target,
                    v4_neigh_line=v4_neigh,
                    v6_neigh_line=v6_neigh,
                )
                self.assertNotEqual(res.returncode, 0, f"{label} must reject NUD_PERMANENT")
                self.assertIn("NUD_PERMANENT", res.stderr)
                self._assert_no_neighbor_mutations(calls)
                self.assertFalse(
                    any("iperf3 " in c for c in calls),
                    f"{label} must abort before iperf3:\n{calls}",
                )

    def test_same_host_yes_rejects_mismatched_onlink_mac_and_interface(self) -> None:
        # Mismatched on-link MACs on tcp (IPERF_TARGET_V4_V6_SAME_HOST=yes).
        res_mac, calls_mac = self._run_live_validator(
            INCUS_DIR / "tcp-userspace-cluster.env",
            v4_target="172.16.80.210",
            v6_target="2001:559:8585:80::210",
            v4_neigh_line="172.16.80.210 lladdr 10:66:6a:00:02:10 REACHABLE",
            v6_neigh_line="2001:559:8585:80::210 lladdr 10:66:6a:00:02:99 REACHABLE",
        )
        self.assertNotEqual(res_mac.returncode, 0)
        self.assertIn("IPERF_TARGET_V4_V6_SAME_HOST=yes", res_mac.stderr)
        self.assertIn("different MACs", res_mac.stderr)
        self._assert_no_neighbor_mutations(calls_mac)
        self.assertFalse(any("iperf3 " in c for c in calls_mac))

        # Mismatched on-link interfaces on udp (IPERF_TARGET_V4_V6_SAME_HOST=yes).
        res_if, calls_if = self._run_live_validator(
            INCUS_DIR / "udp-userspace-cluster.env",
            v4_target="172.16.80.211",
            v6_target="2001:559:8585:80::211",
            wan_iface_v4="ge-0-0-2.80",
            wan_iface_v6="ge-0-0-2.81",
            v4_neigh_line="172.16.80.211 lladdr 10:66:6a:00:02:11 REACHABLE",
            v6_neigh_line="2001:559:8585:80::211 lladdr 10:66:6a:00:02:11 REACHABLE",
        )
        self.assertNotEqual(res_if.returncode, 0)
        self.assertIn("IPERF_TARGET_V4_V6_SAME_HOST=yes", res_if.stderr)
        self.assertIn("different interfaces", res_if.stderr)
        self._assert_no_neighbor_mutations(calls_if)
        self.assertFalse(any("iperf3 " in c for c in calls_if))

    def test_routed_via_gateway_queries_nexthop_and_allows_shared_router_mac(self) -> None:
        router_mac = "00:11:22:33:44:55"
        res, calls = self._run_live_validator(
            INCUS_DIR / "loss-userspace-cluster.env",
            v4_target="172.16.80.202",
            v6_target="2001:559:8585:80::200",
            wan_iface="ge-0-0-2.50",
            v4_via="172.16.50.1",
            v6_via="fe80::1",
            v4_neigh_line=f"172.16.50.1 lladdr {router_mac} REACHABLE",
            v6_neigh_line=f"fe80::1 lladdr {router_mac} router STALE",
        )
        self.assertEqual(
            res.returncode,
            0,
            f"routed-via-gateway run failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
        )
        self._assert_no_neighbor_mutations(calls)
        self.assertTrue(
            any(
                "loss:xpf-userspace-fw0" in c
                and "ip -4 neigh show dev ge-0-0-2.50 172.16.50.1" in c
                for c in calls
            ),
            f"expected gateway v4 neigh query:\n{calls}",
        )
        self.assertTrue(
            any(
                "loss:xpf-userspace-fw0" in c
                and "ip -6 neigh show dev ge-0-0-2.50 fe80::1" in c
                for c in calls
            ),
            f"expected gateway v6 neigh query:\n{calls}",
        )
        self.assertFalse(
            any("ip -4 neigh show dev ge-0-0-2.50 172.16.80.202" in c for c in calls),
            f"must query v4 gateway, not routed target:\n{calls}",
        )
        self.assertFalse(
            any(
                "ip -6 neigh show dev ge-0-0-2.50 2001:559:8585:80::200" in c
                for c in calls
            ),
            f"must query v6 gateway, not routed target:\n{calls}",
        )

    def test_dynamic_nud_states_and_case_insensitive_mac_pass(self) -> None:
        cases = (
            (
                "stale-and-router-probe",
                "172.16.80.210 lladdr 10:66:6A:00:02:10 STALE",
                "2001:559:8585:80::210 lladdr 10:66:6a:00:02:10 router PROBE",
            ),
            (
                "delay-and-router-stale",
                "172.16.80.210 lladdr 10:66:6a:00:02:10 DELAY",
                "2001:559:8585:80::210 lladdr 10:66:6A:00:02:10 router STALE",
            ),
        )
        for label, v4_neigh, v6_neigh in cases:
            with self.subTest(case=label):
                res, calls = self._run_live_validator(
                    INCUS_DIR / "tcp-userspace-cluster.env",
                    v4_target="172.16.80.210",
                    v6_target="2001:559:8585:80::210",
                    v4_neigh_line=v4_neigh,
                    v6_neigh_line=v6_neigh,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"{label} failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
                )
                self._assert_no_neighbor_mutations(calls)

    def test_unusable_nud_states_with_lladdr_unresolved_v6_and_invalid_same_host_fail(self) -> None:
        bad_v4_lines = (
            ("failed-no-lladdr", "172.16.80.202 FAILED"),
            ("failed-with-lladdr", "172.16.80.202 lladdr 10:66:6a:8b:91:a4 FAILED"),
            ("incomplete-with-lladdr", "172.16.80.202 lladdr 10:66:6a:8b:91:a4 INCOMPLETE"),
            ("noarp-with-lladdr", "172.16.80.202 lladdr 10:66:6a:8b:91:a4 NOARP"),
            ("none-with-lladdr", "172.16.80.202 lladdr 10:66:6a:8b:91:a4 NONE"),
            ("missing-nud-state", "172.16.80.202 lladdr 10:66:6a:8b:91:a4"),
            ("malformed-lladdr", "172.16.80.202 lladdr not-a-mac REACHABLE"),
        )
        for label, v4_neigh in bad_v4_lines:
            with self.subTest(v4_case=label):
                res, calls = self._run_live_validator(
                    INCUS_DIR / "loss-userspace-cluster.env",
                    v4_target="172.16.80.202",
                    v6_target="2001:559:8585:80::200",
                    v4_neigh_line=v4_neigh,
                    v6_neigh_line="2001:559:8585:80::200 lladdr f6:f0:06:10:77:d5 REACHABLE",
                )
                self.assertNotEqual(res.returncode, 0, f"{label} must fail")
                self.assertIn("unable to learn dynamic IPv4 neighbor MAC", res.stderr)
                self._assert_no_neighbor_mutations(calls)
                self.assertFalse(any("iperf3 " in c for c in calls))

        for label, v6_neigh in (
            ("v6-failed-no-lladdr", "2001:559:8585:80::200 FAILED"),
            ("v6-failed-with-lladdr", "2001:559:8585:80::200 lladdr f6:f0:06:10:77:d5 FAILED"),
        ):
            with self.subTest(v6_case=label):
                res, calls = self._run_live_validator(
                    INCUS_DIR / "loss-userspace-cluster.env",
                    v4_target="172.16.80.202",
                    v6_target="2001:559:8585:80::200",
                    v4_neigh_line="172.16.80.202 lladdr 10:66:6a:8b:91:a4 REACHABLE",
                    v6_neigh_line=v6_neigh,
                )
                self.assertNotEqual(res.returncode, 0, f"{label} must fail")
                self.assertIn("unable to learn dynamic IPv6 neighbor MAC", res.stderr)
                self._assert_no_neighbor_mutations(calls)
                self.assertFalse(any("iperf3 " in c for c in calls))

        # Invalid IPERF_TARGET_V4_V6_SAME_HOST fails closed.
        res_bad, calls_bad = self._run_live_validator(
            INCUS_DIR / "tcp-userspace-cluster.env",
            v4_target="172.16.80.210",
            v6_target="2001:559:8585:80::210",
            v4_neigh_line="172.16.80.210 lladdr 10:66:6a:00:02:10 REACHABLE",
            v6_neigh_line="2001:559:8585:80::210 lladdr 10:66:6a:00:02:10 REACHABLE",
            extra_env={"IPERF_TARGET_V4_V6_SAME_HOST": "maybe"},
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("IPERF_TARGET_V4_V6_SAME_HOST must be yes or no", res_bad.stderr)
        self._assert_no_neighbor_mutations(calls_bad)
        self.assertFalse(any("iperf3 " in c for c in calls_bad))

    def test_validator_source_has_no_permanent_neighbor_mutation(self) -> None:
        # Positive controls for NEIGH_MUTATION_RE including iproute2's short `ip n` form.
        for sample in (
            "ip neigh replace 172.16.80.202 lladdr aa:bb:cc:dd:ee:ff nud permanent dev eth0",
            "ip -4 n replace 172.16.80.202 lladdr aa:bb:cc:dd:ee:ff dev eth0",
            "ip -6 n add 2001:db8::1 lladdr aa:bb:cc:dd:ee:ff dev eth0",
            "ip n del 172.16.80.202 dev eth0",
        ):
            self.assertIsNotNone(
                NEIGH_MUTATION_RE.search(sample),
                f"NEIGH_MUTATION_RE failed to match forbidden command: {sample}",
            )
        code_lines = [
            line
            for line in VALIDATOR.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        ]
        self.assertIsNone(
            NEIGH_MUTATION_RE.search("\n".join(code_lines)),
            "scripts/userspace-ha-validation.sh must not contain neighbor mutation or nud permanent",
        )

    def test_validate_cell_enforces_floor_after_marginal_retry_20401(self) -> None:
        src = VALIDATOR.read_text(encoding="utf-8")
        # Extract validate_threshold and validate_cell verbatim from the validator.
        fn_blocks = []
        for fn_name in ("validate_threshold", "validate_cell"):
            m = re.search(rf"^{fn_name}\(\) \{{.*?\n\}}", src, re.M | re.S)
            self.assertIsNotNone(m, f"{fn_name} not found in {VALIDATOR}")
            fn_blocks.append(m.group(0))
        funcs = "\n\n".join(fn_blocks)

        def run_sequence(seq: list[float], minimum: float = 18.0) -> tuple[subprocess.CompletedProcess[str], int]:
            with tempfile.TemporaryDirectory() as tmp:
                seq_file = Path(tmp) / "seq.txt"
                idx_file = Path(tmp) / "idx.txt"
                summary = Path(tmp) / "summary.txt"
                seq_file.write_text("\n".join(f"{v:.3f}" for v in seq) + "\n", encoding="utf-8")
                idx_file.write_text("0\n", encoding="utf-8")
                harness = textwrap.dedent(
                    f"""\
                    set -euo pipefail
                    RUNS=1
                    MARGINAL_GBPS_EPSILON=0.25
                    summary_file={shlex.quote(str(summary))}
                    : > "$summary_file"
                    info() {{ :; }}
                    die() {{ echo "$*" >&2; exit 1; }}
                    run_iperf_json() {{
                        local n
                        n=$(cat {shlex.quote(str(idx_file))})
                        n=$((n + 1))
                        echo "$n" > {shlex.quote(str(idx_file))}
                    }}
                    iperf_metrics() {{
                        local n val
                        n=$(cat {shlex.quote(str(idx_file))})
                        val=$(sed -n "${{n}}p" {shlex.quote(str(seq_file))})
                        echo "$val"
                    }}
                    parse_gbps() {{ echo "$1"; }}
                    format_metrics_line() {{ echo "avg=$1"; }}
                    validate_sustained_iperf() {{ :; }}
                    {funcs}
                    validate_cell "ipv4-push" "192.0.2.1" "4" "push" "{minimum}" "5201"
                    """
                )
                res = subprocess.run(
                    ["bash", "-c", harness],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                attempts = int(idx_file.read_text(encoding="utf-8").strip())
                return res, attempts

        # 17.9 twice against 18.0 floor must FAIL after 2 attempts (#20401).
        res_fail2, att_fail2 = run_sequence([17.9, 17.9])
        self.assertNotEqual(res_fail2.returncode, 0, "two marginal 17.9 Gbps attempts must fail")
        self.assertEqual(att_fail2, 2)
        self.assertIn("below threshold: 17.900 < 18.000 Gbps", res_fail2.stderr)

        # 17.9 then 18.0 passes on the permitted retry.
        res_ok2, att_ok2 = run_sequence([17.9, 18.0])
        self.assertEqual(res_ok2.returncode, 0, res_ok2.stderr)
        self.assertEqual(att_ok2, 2)

        # 17.7 (below 18.0 - 0.25) fails immediately on attempt 1 with no retry.
        res_fail1, att_fail1 = run_sequence([17.7, 18.5])
        self.assertNotEqual(res_fail1.returncode, 0)
        self.assertEqual(att_fail1, 1)
        self.assertIn("below threshold: 17.700 < 18.000 Gbps", res_fail1.stderr)

        # 18.0 passes immediately on attempt 1.
        res_ok1, att_ok1 = run_sequence([18.0])
        self.assertEqual(res_ok1.returncode, 0, res_ok1.stderr)
        self.assertEqual(att_ok1, 1)


if __name__ == "__main__":
    unittest.main()
