#!/usr/bin/env python3
"""Regression tests for step2-sched-switch-capture.sh artifact reset and diag summary (#20512)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent / "step2-sched-switch-capture.sh"


class Step2SchedSwitchCaptureTest(unittest.TestCase):
    def test_reset_clears_stale_artifacts_for_both_rerun_directions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step2-cap-reset-") as td:
            outdir = Path(td)
            # Simulate a directory with leftover failure AND prior success artifacts
            stale_files = [
                "verdict.txt",
                "correlation-report.md",
                "correlation-report.meta.json",
                "correlation-report.diag.json",
                "off-cpu-hist-by-block.jsonl",
                "perf-script.txt",
            ]
            for name in stale_files:
                (outdir / name).write_text("stale\n", encoding="utf-8")
            # Non-owned file should stay untouched
            keep = outdir / "README.notes"
            keep.write_text("keep\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'set -euo pipefail; source "{SCRIPT}"; reset_step2_verdict_artifacts "{outdir}"',
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(proc.returncode, 0)
            for name in stale_files:
                self.assertFalse((outdir / name).exists(), f"stale {name} was not removed")
            self.assertTrue(keep.exists())

    def test_summary_reads_suspect_reason_from_diag_json_not_meta_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step2-cap-diag-") as td:
            outdir = Path(td)
            # Classifier LOW-5 R4 contract: meta.json has ONLY 5 keys (no suspect_reason)
            (outdir / "correlation-report.meta.json").write_text(
                json.dumps(
                    {
                        "verdict": "SUSPECT",
                        "rho": 0.9,
                        "pvalue": 0.001,
                        "duty_cycle_pct": 10.0,
                        "warn_blocks": [],
                    }
                ),
                encoding="utf-8",
            )
            (outdir / "correlation-report.diag.json").write_text(
                json.dumps(
                    {
                        "cell": "p5201-fwd-with-cos",
                        "reason": "clock drift exceeded 5s",
                        "suspect_reason": "drift_ge_5s",
                    }
                ),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'set -euo pipefail; source "{SCRIPT}"; render_step2_summary_line "{outdir}" "p5201-fwd-with-cos"',
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("verdict=SUSPECT", proc.stdout)
            self.assertIn("suspect_reason=drift_ge_5s", proc.stdout)

    def test_summary_omits_suspect_reason_when_diag_suspect_reason_is_null(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step2-cap-clean-") as td:
            outdir = Path(td)
            (outdir / "correlation-report.meta.json").write_text(
                json.dumps(
                    {
                        "verdict": "OUT",
                        "rho": 0.1,
                        "pvalue": 0.5,
                        "duty_cycle_pct": 0.2,
                        "warn_blocks": [],
                    }
                ),
                encoding="utf-8",
            )
            (outdir / "correlation-report.diag.json").write_text(
                json.dumps(
                    {
                        "cell": "p5201-fwd-with-cos",
                        "reason": "low duty",
                        "suspect_reason": None,
                    }
                ),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    f'set -euo pipefail; source "{SCRIPT}"; render_step2_summary_line "{outdir}" "p5201-fwd-with-cos"',
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("verdict=OUT", proc.stdout)
            self.assertNotIn("suspect_reason=", proc.stdout)


if __name__ == "__main__":
    unittest.main()
