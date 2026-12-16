#!/usr/bin/env python3
"""Regression tests for pnat diagnostic verdicts (#20505)."""

from __future__ import annotations

import pathlib
import subprocess
import unittest


PNAT_LIB = pathlib.Path(__file__).resolve().parent / "pnat-lib.sh"


class PnatDiagnosticsVerdictTest(unittest.TestCase):
    def _run_8447(self, *args: str) -> str:
        quoted = " ".join(f'"{a}"' for a in args)
        cmd = f'set -euo pipefail; source "{PNAT_LIB}"; pnat_counter_read_8447_verdict {quoted}'
        proc = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=True)
        return proc.stdout

    def _run_8341(self, *args: str) -> str:
        quoted = " ".join(f'"{a}"' for a in args)
        cmd = f'set -euo pipefail; source "{PNAT_LIB}"; pnat_mint_observability_8341_verdict {quoted}'
        proc = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=True)
        return proc.stdout

    def test_8447_commit_failed_persistent_arm_is_void_never_answer(self) -> None:
        out = self._run_8447(
            "2", "2", "0", "0", "4", "4", "0", "0",
            "COMMIT-FAILED", "0", "0", "0", "", "", "", "",
        )
        self.assertIn("VOID:", out)
        self.assertNotIn("ANSWER:", out)
        self.assertNotIn("not a NAT bug", out)

    def test_8447_commit_failed_control_arm_is_void(self) -> None:
        out = self._run_8447(
            "COMMIT-FAILED", "0", "ERR", "ERR", "ABSENT", "ABSENT", "ABSENT", "ABSENT",
            "0", "0", "0", "0", "0", "0", "0", "0",
        )
        self.assertIn("VOID:", out)
        self.assertNotIn("ANSWER:", out)

    def test_8447_consulted_zero_requires_positive_control_consulted(self) -> None:
        out_zero_ctrl = self._run_8447(
            "2", "2", "0", "0", "0", "0", "0", "0",
            "0", "0", "0", "0", "0", "0", "0", "0",
        )
        self.assertIn("VOID (upstream sub-verdict)", out_zero_ctrl)
        self.assertNotIn("not a NAT bug", out_zero_ctrl)

        out_absent_ctrl = self._run_8447(
            "2", "2", "0", "0", "ABSENT", "ABSENT", "ABSENT", "ABSENT",
            "0", "0", "0", "0", "0", "0", "0", "0",
        )
        self.assertIn("VOID (upstream sub-verdict)", out_absent_ctrl)
        self.assertNotIn("not a NAT bug", out_absent_ctrl)

        out_pos_ctrl = self._run_8447(
            "2", "2", "0", "0", "6", "6", "0", "0",
            "0", "0", "0", "0", "0", "0", "0", "0",
        )
        self.assertIn("ANSWER: NEITHER", out_pos_ctrl)
        self.assertIn("control arm saw 6", out_pos_ctrl)
        self.assertIn("not a NAT bug", out_pos_ctrl)

    def test_8447_valid_declined_and_admitted_answers_preserved(self) -> None:
        declined = self._run_8447(
            "2", "2", "0", "0", "4", "4", "0", "0",
            "0", "0", "0", "3", "3", "3", "0", "0",
        )
        self.assertIn("ANSWER: DECLINED AT ADMISSION", declined)

        admitted = self._run_8447(
            "2", "2", "0", "0", "4", "4", "0", "0",
            "2", "2", "2", "0", "2", "2", "0", "0",
        )
        self.assertIn("ANSWER: ADMITTED, THEN TORN DOWN", admitted)

    def test_8341_failed_or_empty_cli_reads_are_void_never_verdict_a(self) -> None:
        out_no_sess = self._run_8341("", "", "0", "0", "0", "5", "10.0.61.102", "172.16.80.7", "")
        self.assertIn("VOID:", out_no_sess)
        self.assertNotIn("VERDICT A:", out_no_sess)

        out_no_tbl = self._run_8341("", "", "0", "0", "5", "0", "10.0.61.102", "172.16.80.7", "")
        self.assertIn("VOID:", out_no_tbl)
        self.assertNotIn("VERDICT A:", out_no_tbl)

    def test_8341_interface_translated_session_is_void_never_verdict_b(self) -> None:
        out = self._run_8341(
            "", "", "1", "0", "5", "5", "10.0.61.102", "172.16.80.7", "172.16.80.8/45678",
        )
        self.assertIn("VOID:", out)
        self.assertIn("172.16.80.8/45678", out)
        self.assertNotIn("VERDICT B:", out)

    def test_8341_valid_pool_translated_verdicts_a_b_c(self) -> None:
        va = self._run_8341("", "", "0", "0", "5", "5", "10.0.61.102", "172.16.80.7", "")
        self.assertIn("VERDICT A:", va)

        vb = self._run_8341(
            "", "", "1", "1", "5", "5", "10.0.61.102", "172.16.80.7", "172.16.80.7/51200",
        )
        self.assertIn("VERDICT B:", vb)

        vc = self._run_8341(
            "2", "10", "1", "1", "5", "5", "10.0.61.102", "172.16.80.7", "172.16.80.7/51200",
        )
        self.assertIn("VERDICT C:", vc)


if __name__ == "__main__":
    unittest.main()
