#!/usr/bin/env python3
"""Hermetic regression tests for scripts/userspace-ha-failover-validation.sh (#20576)."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = PROJECT_ROOT / "scripts" / "userspace-ha-failover-validation.sh"
ENV_FILE = PROJECT_ROOT / "test" / "incus" / "loss-userspace-cluster.env"


def _run_bash(script: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HA_ASSURANCE_SOURCE_ONLY"] = "1"
    return subprocess.run(
        ["bash", "-c", script],
        cwd=PROJECT_ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


class UserspaceFailoverPreTransitionTests20576(unittest.TestCase):
    def test_single_cycle_duration_guard_includes_pre_transition_budget(self) -> None:
        res = _run_bash(
            textwrap.dedent(
                f"""\
                set -euo pipefail
                ENV_FILE={shlex.quote(str(ENV_FILE))}
                source {shlex.quote(str(VALIDATOR))}
                d_default=$(required_iperf_duration 1 10)
                PRE_FAILOVER_OBSERVE=20
                d_longer=$(required_iperf_duration 1 10)
                printf 'default=%s longer=%s\\n' "$d_default" "$d_longer"
                """
            )
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        m = re.search(r"default=(\d+)\s+longer=(\d+)", res.stdout)
        self.assertIsNotNone(m, res.stdout)
        d_default, d_longer = int(m.group(1)), int(m.group(2))
        self.assertGreaterEqual(d_default, 60, "single-cycle floor must include full pre-transition budget")
        self.assertEqual(d_longer, d_default + 10, "single-cycle floor must scale with PRE_FAILOVER_OBSERVE")

    def test_cycle_sleep_and_validate_cycle_health_reject_pre_move_completion(self) -> None:
        res = _run_bash(
            textwrap.dedent(
                f"""\
                set -euo pipefail
                ENV_FILE={shlex.quote(str(ENV_FILE))}
                source {shlex.quote(str(VALIDATOR))}
                iperf_alive() {{ return 1; }}
                iperf_completed() {{ return 0; }}
                iperf_effectively_completed_remote() {{ return 0; }}
                iperf_reached_expected_duration_remote() {{ return 0; }}
                validate_recent_dead_streams() {{ :; }}

                PHASE_TRAFFIC_CROSSED_MOVE=0
                if cycle_sleep 1 0; then echo "BUG:cycle_sleep_0_passed"; exit 1; fi
                if cycle_sleep 1 1; then echo "BUG:cycle_sleep_1_premature_passed"; exit 1; fi

                FAILED=0
                validate_cycle_health 1 "failover" "$FW1" "node1" 1
                echo "PRE_MOVE_FAILED=$FAILED"

                PHASE_TRAFFIC_CROSSED_MOVE=1
                if ! cycle_sleep 1 1; then echo "BUG:cycle_sleep_1_crossed_failed"; exit 1; fi
                FAILED=0
                validate_cycle_health 1 "failover" "$FW1" "node1" 1
                echo "POST_MOVE_FAILED=$FAILED"
                """
            )
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("PRE_MOVE_FAILED=1", res.stdout)
        self.assertIn("completed before RG1 transition", res.stderr)
        self.assertIn("POST_MOVE_FAILED=0", res.stdout)

    def test_run_failover_phase_fails_when_iperf_ends_before_move_and_passes_when_crossing(self) -> None:
        src = VALIDATOR.read_text(encoding="utf-8")
        m = re.search(r"^run_failover_phase\(\) \{.*?\n\}", src, re.M | re.S)
        self.assertIsNotNone(m, "run_failover_phase not found")
        phase_fn = m.group(0)

        def invoke_phase(alive_before_move: bool, alive_after_move: bool) -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory() as tmp:
                moved_flag = Path(tmp) / "moved"
                return _run_bash(
                    textwrap.dedent(
                        f"""\
                        set -euo pipefail
                        ENV_FILE={shlex.quote(str(ENV_FILE))}
                        source {shlex.quote(str(VALIDATOR))}
                        TRANSITION_SAMPLE_SECONDS=0
                        CYCLE_INTERVAL=1
                        CHECK_KERNEL_SESSION_TABLE=0
                        capture_cycle_state() {{ :; }}
                        run_vm() {{ :; }}
                        wait_for_rg_owner() {{ : > {shlex.quote(str(moved_flag))}; return 0; }}
                        wait_for_userspace_rg_owner() {{ echo "$2"; return 0; }}
                        validate_target_connectivity() {{ :; }}
                        validate_external_connectivity() {{ :; }}
                        validate_recent_dead_streams() {{ :; }}
                        validate_phase_fabric_path() {{ :; }}
                        iperf_completed() {{ return 0; }}
                        iperf_effectively_completed_remote() {{ return 0; }}
                        iperf_reached_expected_duration_remote() {{ return 0; }}
                        iperf_alive() {{
                            if [[ ! -f {shlex.quote(str(moved_flag))} ]]; then
                                return {0 if alive_before_move else 1}
                            fi
                            return {0 if alive_after_move else 1}
                        }}
                        {phase_fn}
                        FAILED=0
                        VOIDS=0
                        run_failover_phase 1 0 1 "failover" 1
                        echo "FINAL_FAILED=$FAILED FINAL_CROSSED=$PHASE_TRAFFIC_CROSSED_MOVE"
                        """
                    )
                )

        # Completed before RG move -> MUST FAIL (no vacuous PASS).
        res_pre = invoke_phase(False, False)
        self.assertEqual(res_pre.returncode, 0, res_pre.stderr)
        self.assertIn("FINAL_FAILED=1 FINAL_CROSSED=0", res_pre.stdout)
        self.assertIn("already ended before RG1 transition", res_pre.stderr)

        # Alive across confirmed RG move -> PASSES with traffic crossed flag set.
        res_ok = invoke_phase(True, True)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertIn("FINAL_FAILED=0 FINAL_CROSSED=1", res_ok.stdout)

    def test_standby_userspace_ready_vm_tristate_and_caller_mapping_20578(self) -> None:
        valid_snap = textwrap.dedent(
            """\
            Enabled: true
            Forwarding armed: true
            Ready bindings: 4/4
            HA groups: rg0 active=true watchdog=1; rg1 active=false watchdog=1
            """
        )
        not_ready_snap = textwrap.dedent(
            """\
            Enabled: true
            Forwarding armed: false
            Ready bindings: 4/4
            HA groups: rg0 active=true watchdog=1; rg1 active=false watchdog=1
            """
        )
        dup_contradictory_snap = textwrap.dedent(
            """\
            Enabled: true
            Enabled: false
            Forwarding armed: true
            Ready bindings: 4/4
            HA groups: rg0 active=true watchdog=1; rg1 active=false watchdog=1
            """
        )
        cases = [
            ("cli-failure", 1, "", 2, 77),
            ("blank-capture", 0, "", 2, 77),
            ("duplicate-contradictory", 0, dup_contradictory_snap, 2, 77),
            ("measured-not-ready", 0, not_ready_snap, 1, 1),
            ("valid-ready-standby", 0, valid_snap, 0, 0),
        ]
        for label, vm_rc, payload, want_fn_rc, want_verdict_rc in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    snap_file = Path(tmp) / "snap.txt"
                    snap_file.write_text(payload, encoding="utf-8")
                    res = _run_bash(
                        textwrap.dedent(
                            f"""\
                            set -euo pipefail
                            ENV_FILE={shlex.quote(str(ENV_FILE))}
                            source {shlex.quote(str(VALIDATOR))}
                            run_vm() {{
                                cat {shlex.quote(str(snap_file))}
                                return {vm_rc}
                            }}
                            fn_rc=0
                            standby_userspace_ready_vm "$FW0" "1" >/dev/null 2>&1 || fn_rc=$?
                            FAILED=0
                            VOIDS=0
                            s_rc=0
                            s_diag="$(standby_userspace_ready_vm "$FW0" "1" 2>&1)" || s_rc=$?
                            if (( s_rc == 0 )); then pass "ok"
                            elif (( s_rc == 1 )); then fail "$s_diag"
                            else void "$s_diag"
                            fi
                            v_rc=0
                            legacy_verdict_status || v_rc=$?
                            printf 'fn_rc=%s verdict_rc=%s FAILED=%s VOIDS=%s\\n' "$fn_rc" "$v_rc" "$FAILED" "$VOIDS"
                            """
                        )
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertIn(f"fn_rc={want_fn_rc} verdict_rc={want_verdict_rc}", res.stdout, res.stdout)

        # Also exercise the real validate_phase_fabric_path caller end-to-end
        # so reverting its tri-state mapping fails this test.
        for label, vm_rc, payload, want_verdict_rc in (
            ("caller-cli-fail-void", 1, "", 77),
            ("caller-not-ready-fail", 0, not_ready_snap, 1),
            ("caller-valid-pass", 0, valid_snap, 0),
        ):
            with self.subTest(caller_case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    snap_file = Path(tmp) / "snap.txt"
                    snap_file.write_text(payload, encoding="utf-8")
                    res = _run_bash(
                        textwrap.dedent(
                            f"""\
                            set -euo pipefail
                            ENV_FILE={shlex.quote(str(ENV_FILE))}
                            source {shlex.quote(str(VALIDATOR))}
                            REQUIRE_STANDBY_READY=1
                            REQUIRE_FABRIC_ACTIVITY=0
                            phase_helper_identity_check() {{ return 0; }}
                            ha_status_fabric_tx_packets() {{ echo 100; }}
                            ha_nondecreasing_delta() {{ echo 0; }}
                            ha_interface_packets_value() {{ echo 0; }}
                            status_summary_delta() {{ echo 0; }}
                            phase_status_delta() {{ printf -v "$1" '0'; return 0; }}
                            run_vm() {{
                                cat {shlex.quote(str(snap_file))}
                                return {vm_rc}
                            }}
                            FAILED=0
                            VOIDS=0
                            validate_phase_fabric_path 1 "failover" "$FW0" "node0" "$FW1" "node1" >/dev/null 2>&1
                            v_rc=0
                            legacy_verdict_status || v_rc=$?
                            printf 'caller_verdict_rc=%s FAILED=%s VOIDS=%s\\n' "$v_rc" "$FAILED" "$VOIDS"
                            """
                        )
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertIn(f"caller_verdict_rc={want_verdict_rc}", res.stdout, res.stdout)


if __name__ == "__main__":
    unittest.main()
