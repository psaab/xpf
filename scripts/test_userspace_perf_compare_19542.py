#!/usr/bin/env python3
"""Hermetic behavioral + fixture tests for scripts/userspace-perf-compare.sh (#19542).

#19542 (unfixed sibling of #9691): userspace-perf-compare.sh invoked bare
`iperf3` without `-p`, defaulting to TCP port 5201. Under the standard CoS
fixture `test/incus/cos-iperf-config.set` on reth0.80, destination-port 5201
maps to `iperf-100m` (`transmit-rate 100m exact`), silently profiling a
~96 Mb/s shaper while `summary.md` printed `steady` (because peak < 2.0 Gbps
skipped collapse evaluation) and recorded neither port nor CoS state.

These tests execute `scripts/userspace-perf-compare.sh` end-to-end against a
hermetic mock `incus` executable (no live cluster required) and verify:
  1. Default invocation passes `-p 5211` to both IPv4 and IPv6 iperf3 calls,
     agrees with `test/incus/cos-iperf-config.set` on both `inet` and `inet6`
     as unshaped, works from a non-repo cwd, records port/class/CoS state in
     `summary.md`, and saves `cos.txt`.
  2. Real `FormatCoSInterfaceSummary` output shapes (`active`, `inactive`,
     `Dataplane: not applied`, `Scheduler map: -` / `Shaping rate: -`,
     empty output, `"No active configuration"`, and non-zero CLI rc) are
     classified accurately without false `active` or false `inactive`.
  3. All 20 exact-shaped canonical CoS ports (`5201..5210`, `6201..6210`),
     leading-zero `05201`, `--port=5201`, ambient `IPERF_PORT=5201`, and
     env-file `IPERF_PORT=05201` fail closed (exit 2) before any `incus` call
     unless `--allow-shaped-port` / `ALLOW_SHAPED_PORT=1` is supplied; CLI
     `--port 5211` / `--port=5211` overrides an env-file `IPERF_PORT=05201`.
  4. Explicit opt-in runs with `-p <port>`, records the override and active
     CoS state in `summary.md`, and `format_sustain` accurately distinguishes
     `error`, `no-intervals`, `collapse`, `below-collapse-floor` (without
     lossy `.1f` rounding on e.g. `0.25`), and `steady` (including floor `0`).
  5. Invalid port/runtime/env arguments fail closed (exit 2) before any remote
     `incus` call.
"""

from __future__ import annotations

import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "scripts" / "userspace-perf-compare.sh"
COS_SET = PROJECT_ROOT / "test" / "incus" / "cos-iperf-config.set"

AMBIENT_ENV_KEYS = (
    "IPERF_PORT",
    "ALLOW_SHAPED_PORT",
    "IPERF_DURATION",
    "IPERF_PARALLEL",
    "IPERF_MIN_PEAK_GBPS",
    "V4_TARGET",
    "V6_TARGET",
    "BPFRX_CLUSTER_ENV",
    "XPF_CLUSTER_LOCK",
    "XPF_CLUSTER_OWNER",
    "XPF_CLUSTER_EPOCH",
    "XPF_CLUSTER_LOCK_HELD",
    "XPF_CLUSTER_LOCK_TIMEOUT",
    "XPF_CLUSTER_CELL_LOCK_CHECKED",
    "XPF_CLUSTER_BUILD_BASELINE",
    "XPF_CLUSTER_BUILD_BIN",
    "XPF_CLUSTER_BUILD_PROBE",
    "XPF_CLUSTER_WRAPPER_TARGETS",
    "XPF_CLUSTER_APT_QUIET",
    "XPF_WITH_CLUSTER_TEST_MODE",
    "XPF_WITH_CLUSTER_TEST_ROOT",
)

# Realistic FormatCoSInterfaceSummary output matching
# pkg/dataplane/userspace/format/testdata/cos_summary.golden.
GOLDEN_COS_ACTIVE = textwrap.dedent(
    """\
    Interface: reth0.80
      Scheduler map:            bandwidth-limit
      DSCP classifier:          -
      IEEE 802.1 classifier:    -
      IP precedence classifier: -
      DSCP rewrite-rule:        -
      Shaping rate:             25.00 Gb/s
      Burst size:               -
      Output filter (inet):     bandwidth-output
      Output filter (inet6):    bandwidth-output
      Owner worker:             0
      Runtime workers:          6
    """
)


def _make_iperf_json(interval_gbps: list[float]) -> dict:
    intervals = []
    for idx, gbps in enumerate(interval_gbps):
        bps = gbps * 1e9
        intervals.append(
            {
                "streams": [
                    {
                        "socket": 5,
                        "start": float(idx),
                        "end": float(idx + 1),
                        "seconds": 1.0,
                        "bits_per_second": bps,
                    }
                ],
                "sum": {
                    "start": float(idx),
                    "end": float(idx + 1),
                    "seconds": 1.0,
                    "bits_per_second": bps,
                },
            }
        )
    mean_bps = (
        sum(interval_gbps) / len(interval_gbps) * 1e9 if interval_gbps else 0.0
    )
    return {
        "intervals": intervals,
        "end": {
            "sum_sent": {"bits_per_second": mean_bps, "retransmits": 0},
            "sum_received": {"bits_per_second": mean_bps},
        },
    }


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class UserspacePerfCompare19542Tests(unittest.TestCase):
    def _run_compare(
        self,
        *args: str,
        extra_env: dict[str, str] | None = None,
        env_file_extra: str = "",
        v4_gbps: list[float] | None = None,
        v6_gbps: list[float] | None = None,
        v4_raw_json: dict | None = None,
        v6_raw_json: dict | None = None,
        cos_output: str = GOLDEN_COS_ACTIVE,
        cos_rc: int = 0,
        use_tmp_cwd: bool = False,
        expect_no_lock: bool = False,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], dict[str, str]]:
        """Run userspace-perf-compare.sh with hermetic mock incus/getent/sleep."""
        v4_obj = (
            v4_raw_json
            if v4_raw_json is not None
            else _make_iperf_json(v4_gbps if v4_gbps is not None else [18.5, 19.0, 18.8, 19.1])
        )
        v6_obj = (
            v6_raw_json
            if v6_raw_json is not None
            else _make_iperf_json(v6_gbps if v6_gbps is not None else [17.4, 17.8, 17.6, 17.9])
        )
        v4_payload = json.dumps(v4_obj)
        v6_payload = json.dumps(v6_obj)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            out_dir = tmp_path / "out"
            bin_dir.mkdir()
            log_file = tmp_path / "incus.log"
            v4_file = tmp_path / "v4.json"
            v6_file = tmp_path / "v6.json"
            cos_file = tmp_path / "cos_mock.txt"
            v4_file.write_text(v4_payload, encoding="utf-8")
            v6_file.write_text(v6_payload, encoding="utf-8")
            cos_file.write_text(cos_output, encoding="utf-8")

            env_file = tmp_path / "cluster.env"
            env_file.write_text(
                textwrap.dedent(
                    """\
                    INCUS_REMOTE=loss
                    VM0=xpf-userspace-fw0
                    VM1=xpf-userspace-fw1
                    LAN_HOST=cluster-userspace-host
                    IPERF_TARGET4=172.16.80.202
                    IPERF_TARGET6=2001:559:8585:80::200
                    """
                )
                + env_file_extra,
                encoding="utf-8",
            )

            # Stub getent to fail for incus-admin so cos-apply-lib's incus_run
            # invokes our stub `incus` directly without needing sg privileges.
            _write_executable(
                bin_dir / "getent",
                "#!/bin/sh\nexit 2\n",
            )
            # Fast sleep stub so the 1s perf lead-in does not slow the test.
            _write_executable(
                bin_dir / "sleep",
                "#!/bin/sh\nexit 0\n",
            )
            _write_executable(
                bin_dir / "incus",
                textwrap.dedent(
                    f"""\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    printf '%s\\n' "$*" >> "{log_file}"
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
                        printf '1111111111111111111111111111111111111111111111111111111111111111  /usr/local/sbin/xpfd\\n'
                        exit 0
                    fi
                    if [[ "${{1:-}}" == "file" ]]; then
                        exit 0
                    fi
                    # Expect: exec <target> -- <shell> -lc <cmd>
                    target="${{2:-}}"
                    cmd="${{6:-}}"
                    case "$cmd" in
                    *"show chassis cluster data-plane statistics"*)
                        if [[ "$target" == *fw0 ]]; then
                            printf 'Forwarding armed: true\\nHA groups: rg1 active=true rg2 active=true\\n'
                        else
                            printf 'Forwarding armed: true\\nHA groups: rg1 active=false rg2 active=false\\n'
                        fi
                        ;;
                    *"show class-of-service interface"*)
                        cat "{cos_file}"
                        exit {cos_rc}
                        ;;
                    *"iperf3 -J -6 "*)
                        cat "{v6_file}"
                        ;;
                    *"iperf3 -J -c "*)
                        cat "{v4_file}"
                        ;;
                    *"perf report"*)
                        printf '  12.34%%  xpf-userspace-dp  [.] poll_binding\\n'
                        ;;
                    *"ping "*)
                        printf '2 packets transmitted, 2 received, 0%% packet loss\\n'
                        ;;
                    *)
                        ;;
                    esac
                    """
                ),
            )

            env = os.environ.copy()
            for key in AMBIENT_ENV_KEYS:
                env.pop(key, None)
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
            env["OUTPUT_DIR"] = str(out_dir)
            # #1875/#19559: hermetic private lock tuple so tests exercise the
            # real cluster-cell/with-cluster lock without touching the shared lock.
            env["XPF_CLUSTER_LOCK"] = str(tmp_path / "cluster.lock")
            env["XPF_CLUSTER_OWNER"] = str(tmp_path / "cluster.owner")
            env["XPF_CLUSTER_EPOCH"] = str(tmp_path / "cluster.epoch")
            env["XPF_WITH_CLUSTER_TEST_MODE"] = "1"
            if extra_env:
                env.update(extra_env)

            res = subprocess.run(
                ["bash", str(SCRIPT), "--env", str(env_file), "--duration", "4", *args],
                cwd=tmp_path if use_tmp_cwd else PROJECT_ROOT,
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
            if expect_no_lock:
                self.assertFalse(
                    (tmp_path / "cluster.epoch").exists(),
                    "preflight refusal must exit before acquiring cluster lock",
                )
                self.assertFalse(
                    (tmp_path / "cluster.lock").exists(),
                    "preflight refusal must exit before creating cluster lock",
                )
            artifacts: dict[str, str] = {}
            if out_dir.exists():
                for p in out_dir.iterdir():
                    if p.is_file():
                        artifacts[p.name] = p.read_text(encoding="utf-8")
            return res, calls, artifacts

    def test_default_port_is_unshaped_on_both_inet_and_inet6_in_fixture(self) -> None:
        src = SCRIPT.read_text(encoding="utf-8")
        m = re.search(r'^IPERF_PORT="\$\{IPERF_PORT:-(\d+)\}"$', src, re.M)
        self.assertIsNotNone(m, "scripts/userspace-perf-compare.sh must define IPERF_PORT default")
        port = m.group(1)
        self.assertEqual(port, "5211", "default port must be canonical unshaped port 5211")

        fixture = COS_SET.read_text(encoding="utf-8")
        for family in ("inet", "inet6"):
            term_m = re.search(
                rf"^set firewall family {family} filter bandwidth-output term (\d+) "
                rf"from destination-port {port}$",
                fixture,
                re.M,
            )
            self.assertIsNotNone(
                term_m,
                f"default port {port} missing from {family} bandwidth-output filter",
            )
            term = term_m.group(1)
            fc_m = re.search(
                rf"^set firewall family {family} filter bandwidth-output term {term} "
                r"then forwarding-class (\S+)$",
                fixture,
                re.M,
            )
            self.assertIsNotNone(fc_m)
            fc = fc_m.group(1)
            sched_m = re.search(
                rf"^set class-of-service scheduler-maps \S+ forwarding-class {re.escape(fc)} "
                r"scheduler (\S+)$",
                fixture,
                re.M,
            )
            self.assertIsNotNone(sched_m)
            sched = sched_m.group(1)
            self.assertIsNone(
                re.search(
                    rf"^set class-of-service schedulers {re.escape(sched)} transmit-rate\b",
                    fixture,
                    re.M,
                ),
                f"{family} default port {port} resolves to shaped scheduler {sched}",
            )

    def test_no_bare_iperf3_invocation_without_port_flag(self) -> None:
        src = SCRIPT.read_text(encoding="utf-8")
        iperf_lines = [
            line
            for line in src.splitlines()
            if not line.lstrip().startswith("#")
            and re.search(r'(^|[\s"])iperf3\s+-', line)
        ]
        self.assertGreaterEqual(len(iperf_lines), 2, "expected both IPv4 and IPv6 iperf3 calls")
        for line in iperf_lines:
            self.assertIn(
                "-p ${IPERF_PORT}",
                line,
                f"bare iperf3 invocation without -p ${{IPERF_PORT}}: {line!r}",
            )

    def test_default_run_uses_port_5211_for_v4_and_v6_and_records_cos_state(self) -> None:
        for use_tmp_cwd in (False, True):
            with self.subTest(use_tmp_cwd=use_tmp_cwd):
                res, calls, artifacts = self._run_compare(use_tmp_cwd=use_tmp_cwd)
                self.assertEqual(
                    res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
                )

                iperf_calls = [c for c in calls if "iperf3 " in c]
                self.assertEqual(
                    len(iperf_calls), 2, f"expected 2 iperf3 calls, got: {iperf_calls}"
                )
                self.assertIn("-c 172.16.80.202 -p 5211 ", iperf_calls[0])
                self.assertIn("-6 -c 2001:559:8585:80::200 -p 5211 ", iperf_calls[1])
                self.assertTrue(
                    any("show class-of-service interface" in c for c in calls),
                    "script must capture active firewall CoS interface state",
                )

                self.assertEqual(artifacts.get("cos.txt"), GOLDEN_COS_ACTIVE)
                self.assertIn("summary.md", artifacts)
                summary = artifacts["summary.md"]
                self.assertIn(
                    "- iperf3 port: `5211` (canonical CoS class: `iperf-uncapped`, exact-shaped: `no`)",
                    summary,
                )
                self.assertIn("- Active firewall CoS state: `active`", summary)
                self.assertIn("- IPv4 sustain: `steady; peak=19.100 ", summary)
                self.assertIn("- IPv6 sustain: `steady; peak=17.900 ", summary)
                self.assertIn("/cos.txt", summary)

    def test_cos_state_parsing_against_real_format_cos_interface_summary_shapes(self) -> None:
        not_applied_block = textwrap.dedent(
            """\
            Interface: reth0.80
              Dataplane:                not applied (interfaces reth0 unit 80 is not configured, so none of the bindings below reach the dataplane)
              Scheduler map:            bandwidth-limit
              Shaping rate:             25.00 Gb/s
            """
        )
        dash_only_block = textwrap.dedent(
            """\
            Interface: reth0.80
              Scheduler map:            -
              DSCP classifier:          wan-classifier
              Shaping rate:             -
              Burst size:               -
            """
        )
        cases = [
            ("configured-none", "No class-of-service interfaces configured\n", 0, "inactive"),
            ("dataplane-not-applied", not_applied_block, 0, "inactive"),
            ("scheduler-and-shaper-dash", dash_only_block, 0, "inactive"),
            ("empty-output", "", 0, "unknown"),
            ("no-active-config", "No active configuration\n", 0, "unknown"),
            ("unrecognized-banner", "unexpected cli warning\n", 0, "unknown"),
            ("cli-nonzero", "error: daemon unreachable\n", 1, "unknown"),
        ]
        for label, cos_out, cos_rc, expected in cases:
            with self.subTest(case=label):
                res, _, artifacts = self._run_compare(cos_output=cos_out, cos_rc=cos_rc)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(artifacts.get("cos.txt"), cos_out)
                self.assertIn(
                    f"- Active firewall CoS state: `{expected}`",
                    artifacts["summary.md"],
                )

    def test_all_exact_shaped_ports_refused_before_any_remote_incus_call(self) -> None:
        # Every exact-shaped port in the canonical CoS grid (5201..5210 and
        # 6201..6210) plus leading-zero, --port=, and env forms must fail closed
        # before any remote incus invocation.
        exact_classes = {
            1: "iperf-100m",
            2: "iperf-1g",
            3: "iperf-3g",
            4: "iperf-6g",
            5: "iperf-9g",
            6: "iperf-12g",
            7: "iperf-15g",
            8: "iperf-18g",
            9: "iperf-21g",
            10: "iperf-24g",
        }
        cases: list[tuple[list[str], dict[str, str] | None, str]] = []
        for base in (5200, 6200):
            for offset, expected_class in exact_classes.items():
                cases.append((["--port", str(base + offset)], None, expected_class))
        cases.extend(
            [
                (["--port=5201"], None, "iperf-100m"),
                (["--port", "05201"], None, "iperf-100m"),
                ([], {"IPERF_PORT": "5201"}, "iperf-100m"),
            ]
        )
        for args, env_over, expected_class in cases:
            with self.subTest(args=args, env=env_over):
                res, calls, _ = self._run_compare(
                    *args, extra_env=env_over, expect_no_lock=True
                )
                self.assertEqual(res.returncode, 2, f"expected exit 2, got {res.returncode}")
                self.assertEqual(
                    calls,
                    [],
                    f"preflight guard must refuse before any incus call, got: {calls}",
                )
                self.assertIn(expected_class, res.stderr)
                self.assertIn("transmit-rate exact", res.stderr)
                self.assertIn("--allow-shaped-port", res.stderr)

    def test_env_file_shaped_port_is_guarded_and_cli_port_overrides_env_file(self) -> None:
        # ENV_FILE setting IPERF_PORT=05201 must be normalized and refused when
        # no CLI --port override is given.
        res, calls, _ = self._run_compare(
            env_file_extra="IPERF_PORT=05201\n", expect_no_lock=True
        )
        self.assertEqual(res.returncode, 2, f"expected exit 2, got {res.returncode}")
        self.assertEqual(calls, [])
        self.assertIn("iperf-100m", res.stderr)
        self.assertIn("transmit-rate exact", res.stderr)

        # Explicit CLI --port / --port= must win over ENV_FILE's IPERF_PORT=05201.
        for port_args in (["--port", "5211"], ["--port=5211"]):
            with self.subTest(port_args=port_args):
                res_ok, calls_ok, artifacts = self._run_compare(
                    *port_args,
                    env_file_extra="IPERF_PORT=05201\n",
                )
                self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
                iperf_calls = [c for c in calls_ok if "iperf3 " in c]
                self.assertEqual(len(iperf_calls), 2)
                self.assertIn("-p 5211 ", iperf_calls[0])
                self.assertIn("-p 5211 ", iperf_calls[1])
                self.assertIn(
                    "- iperf3 port: `5211` (canonical CoS class: `iperf-uncapped`, exact-shaped: `no`)",
                    artifacts["summary.md"],
                )

    def test_allow_shaped_port_override_runs_and_never_labels_96mbps_as_steady(self) -> None:
        # Simulate the exact #19542 failure symptom (~96 Mb/s shaper cap) under
        # explicit opt-in: script must record the shaped-port override + active
        # CoS state and report below-collapse-floor rather than `steady`.
        for args, env_over in (
            (["--port", "5201", "--allow-shaped-port"], None),
            ([], {"IPERF_PORT": "5201", "ALLOW_SHAPED_PORT": "1"}),
        ):
            with self.subTest(args=args, env=env_over):
                res, calls, artifacts = self._run_compare(
                    *args,
                    extra_env=env_over,
                    v4_gbps=[0.096, 0.096, 0.096, 0.096],
                    v6_gbps=[0.095, 0.096, 0.096, 0.095],
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                iperf_calls = [c for c in calls if "iperf3 " in c]
                self.assertEqual(len(iperf_calls), 2)
                self.assertIn("-p 5201 ", iperf_calls[0])
                self.assertIn("-p 5201 ", iperf_calls[1])

                summary = artifacts["summary.md"]
                self.assertIn(
                    "- iperf3 port: `5201` (canonical CoS class: `iperf-100m`, exact-shaped: `yes`)",
                    summary,
                )
                self.assertIn(
                    "- Shaped-port override: `ALLOW_SHAPED_PORT=1` (canonical cap: `100000000 bps`)",
                    summary,
                )
                self.assertIn("- Active firewall CoS state: `active`", summary)
                self.assertIn(
                    "- IPv4 sustain: `below-collapse-floor (<2.0 Gbps); peak=0.096 ",
                    summary,
                )
                self.assertIn(
                    "- IPv6 sustain: `below-collapse-floor (<2.0 Gbps); peak=0.096 ",
                    summary,
                )
                self.assertNotIn("IPv4 sustain: `steady", summary)
                self.assertNotIn("IPv6 sustain: `steady", summary)

    def test_sustain_handles_error_empty_intervals_zero_and_fractional_floors(self) -> None:
        # 1. ok=false / iperf3 connection-refused error must emit error, never
        # steady or below-collapse-floor; empty intervals must emit no-intervals.
        res_err, _, artifacts_err = self._run_compare(
            v4_raw_json={"error": "unable to connect to server: Connection refused"},
            v6_raw_json={"intervals": [], "end": {}},
        )
        self.assertEqual(res_err.returncode, 0, res_err.stderr)
        summary_err = artifacts_err["summary.md"]
        self.assertIn(
            "- IPv4 sustain: `error (unable to connect to server: Connection refused); peak=0.000 ",
            summary_err,
        )
        self.assertNotIn("IPv4 sustain: `steady", summary_err)
        self.assertNotIn("IPv4 sustain: `below-collapse-floor", summary_err)
        self.assertIn("- IPv6 sustain: `no-intervals; peak=0.000 ", summary_err)
        self.assertNotIn("IPv6 sustain: `steady", summary_err)
        self.assertNotIn("IPv6 sustain: `below-collapse-floor", summary_err)

        # 2. IPERF_MIN_PEAK_GBPS=0 disables the low-peak floor and enables
        # collapse evaluation in iperf-json-metrics.py (where default
        # --stall-gbps is 0.25): 0.5 Gbps reads steady, 0.096 Gbps collapses.
        res_zero, _, artifacts_zero = self._run_compare(
            extra_env={"IPERF_MIN_PEAK_GBPS": "0"},
            v4_gbps=[0.5, 0.5, 0.5, 0.5],
            v6_gbps=[0.096, 0.096, 0.096, 0.096],
        )
        self.assertEqual(res_zero.returncode, 0, res_zero.stderr)
        summary_zero = artifacts_zero["summary.md"]
        self.assertIn("- IPv4 sustain: `steady; peak=0.500 ", summary_zero)
        self.assertIn("- IPv6 sustain: `collapse; peak=0.096 ", summary_zero)

        # 3. Fractional floor 0.25 must render `<0.25 Gbps`, not rounded `<0.2 Gbps`.
        res_frac, _, artifacts_frac = self._run_compare(
            extra_env={"IPERF_MIN_PEAK_GBPS": "0.25"},
            v4_gbps=[0.096, 0.096, 0.096, 0.096],
            v6_gbps=[0.5, 0.5, 0.5, 0.5],
        )
        self.assertEqual(res_frac.returncode, 0, res_frac.stderr)
        summary_frac = artifacts_frac["summary.md"]
        self.assertIn(
            "- IPv4 sustain: `below-collapse-floor (<0.25 Gbps); peak=0.096 ",
            summary_frac,
        )
        self.assertIn("- IPv6 sustain: `steady; peak=0.500 ", summary_frac)

    def test_collapse_above_floor_still_reports_collapse(self) -> None:
        res, _, artifacts = self._run_compare(
            v4_gbps=[18.0, 17.5, 0.10, 0.05],
            v6_gbps=[16.0, 15.8, 16.1, 15.9],
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = artifacts["summary.md"]
        self.assertIn("- IPv4 sustain: `collapse; peak=18.000 ", summary)
        self.assertIn("- IPv6 sustain: `steady; peak=16.100 ", summary)

    def test_unshaped_and_unclassified_port_overrides_succeed(self) -> None:
        for port, expected_class in (("5200", "best-effort"), ("5300", "unclassified")):
            with self.subTest(port=port):
                res, calls, artifacts = self._run_compare("--port", port)
                self.assertEqual(res.returncode, 0, res.stderr)
                iperf_calls = [c for c in calls if "iperf3 " in c]
                self.assertEqual(len(iperf_calls), 2)
                self.assertIn(f"-p {port} ", iperf_calls[0])
                self.assertIn(f"-p {port} ", iperf_calls[1])
                self.assertIn(
                    f"- iperf3 port: `{port}` (canonical CoS class: `{expected_class}`, exact-shaped: `no`)",
                    artifacts["summary.md"],
                )

    def test_sigterm_during_ipv4_exits_nonzero_and_skips_ipv6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            out_dir = tmp_path / "out"
            bin_dir.mkdir()
            log_file = tmp_path / "incus.log"
            started_marker = tmp_path / "ipv4_started"
            perf_pid_file = tmp_path / "perf.pid"

            env_file = tmp_path / "cluster.env"
            env_file.write_text(
                textwrap.dedent(
                    """\
                    INCUS_REMOTE=loss
                    VM0=xpf-userspace-fw0
                    VM1=xpf-userspace-fw1
                    LAN_HOST=cluster-userspace-host
                    IPERF_TARGET4=172.16.80.202
                    IPERF_TARGET6=2001:559:8585:80::200
                    """
                ),
                encoding="utf-8",
            )
            _write_executable(bin_dir / "getent", "#!/bin/sh\nexit 2\n")
            _write_executable(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")
            _write_executable(
                bin_dir / "incus",
                textwrap.dedent(
                    f"""\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    printf '%s\\n' "$*" >> "{log_file}"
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
                        printf '1111111111111111111111111111111111111111111111111111111111111111  /usr/local/sbin/xpfd\\n'
                        exit 0
                    fi
                    if [[ "${{1:-}}" == "file" ]]; then
                        exit 0
                    fi
                    target="${{2:-}}"
                    cmd="${{6:-}}"
                    case "$cmd" in
                    *"show chassis cluster data-plane statistics"*)
                        if [[ "$target" == *fw0 ]]; then
                            printf 'Forwarding armed: true\\nHA groups: rg1 active=true rg2 active=true\\n'
                        else
                            printf 'Forwarding armed: true\\nHA groups: rg1 active=false rg2 active=false\\n'
                        fi
                        ;;
                    *"show class-of-service interface"*)
                        printf 'No class-of-service interfaces configured\\n'
                        ;;
                    *"perf record"*)
                        printf '%s\\n' "$$" > "{perf_pid_file}"
                        exec python3 -c 'import time; time.sleep(30)'
                        ;;
                    *"iperf3 -J -c "*)
                        printf 'started\\n' > "{started_marker}"
                        exec python3 -c 'import time; time.sleep(0.4)'
                        ;;
                    *"ping "*)
                        printf '2 packets transmitted, 2 received, 0%% packet loss\\n'
                        ;;
                    *)
                        ;;
                    esac
                    """
                ),
            )

            lock_path = tmp_path / "cluster.lock"
            owner_path = tmp_path / "cluster.owner"
            env = os.environ.copy()
            for key in AMBIENT_ENV_KEYS:
                env.pop(key, None)
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
            env["OUTPUT_DIR"] = str(out_dir)
            # Standalone execution (no XPF_CLUSTER_LOCK_HELD): userspace-perf-compare.sh
            # re-execs through with-cluster.sh, which forwards SIGTERM to the child,
            # waits for cleanup_perf while holding the lock, cleans owner metadata,
            # and exits 143 (#19542/#19559).
            env["XPF_CLUSTER_LOCK"] = str(lock_path)
            env["XPF_CLUSTER_OWNER"] = str(owner_path)
            env["XPF_CLUSTER_EPOCH"] = str(tmp_path / "cluster.epoch")
            env["XPF_WITH_CLUSTER_TEST_MODE"] = "1"

            proc = subprocess.Popen(
                ["bash", str(SCRIPT), "--env", str(env_file), "--duration", "4"],
                cwd=PROJECT_ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 10.0
                while not started_marker.exists() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(
                    started_marker.exists(),
                    f"script did not reach IPv4 iperf3 before timeout (rc={proc.poll()})",
                )
                proc.terminate()
                stdout, stderr = proc.communicate(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            self.assertIn(
                proc.returncode,
                (143, -signal.SIGTERM),
                f"SIGTERM must exit 143/-SIGTERM, got {proc.returncode}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            )
            calls = (
                log_file.read_text(encoding="utf-8").splitlines()
                if log_file.exists()
                else []
            )
            self.assertFalse(
                any("iperf3 -J -6 " in c for c in calls),
                f"SIGTERM during IPv4 must not continue into IPv6: {calls}",
            )
            self.assertFalse(
                owner_path.exists(),
                "with-cluster.sh must clean cluster.owner after standalone SIGTERM",
            )
            if perf_pid_file.exists():
                perf_pid = int(perf_pid_file.read_text(encoding="utf-8").strip())
                # Give kernel a brief moment to reap the killed child.
                reap_deadline = time.monotonic() + 2.0
                alive = True
                while time.monotonic() < reap_deadline:
                    try:
                        os.kill(perf_pid, 0)
                    except ProcessLookupError:
                        alive = False
                        break
                    time.sleep(0.05)
                self.assertFalse(alive, f"background perf recorder pid {perf_pid} leaked after SIGTERM")

    def test_invalid_arguments_fail_closed_before_remote_calls(self) -> None:
        invalid_cases = [
            (["--port", "0"], None),
            (["--port", "65536"], None),
            (["--port", "abc"], None),
            (["--port"], None),
            (["--port="], None),
            (["--duration="], None),
            (["--parallel", "0"], None),
            ([], {"ALLOW_SHAPED_PORT": "yes"}),
            ([], {"IPERF_MIN_PEAK_GBPS": "nope"}),
            ([], {"IPERF_MIN_PEAK_GBPS": "9" * 400}),
        ]
        for args, env_over in invalid_cases:
            with self.subTest(args=args, env=env_over):
                res, calls, _ = self._run_compare(
                    *args, extra_env=env_over, expect_no_lock=True
                )
                self.assertEqual(res.returncode, 2, f"expected exit 2, got {res.returncode}")
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
