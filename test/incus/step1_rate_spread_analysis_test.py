#!/usr/bin/env python3
"""Tests for step1-rate-spread-analysis.py (#4907 / C175-HC-128).

Guards the evidence-completeness checks: Threshold Y must not be derived
from a cell with the wrong stream count, from a cell with malformed
sender rates, or from a run where some requested cells are missing.

Run:
    python3 test/incus/step1-rate-spread-analysis_test.py
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "lib"))
from load_subject import load_subject  # noqa: E402


_HERE = Path(__file__).resolve().parent
_MOD_PATH = _HERE / "step1-rate-spread-analysis.py"



RS = load_subject("step1_rate_spread_analysis", str(_MOD_PATH))


def _iperf3_json(rates: list) -> dict:
    return {"end": {"streams": [{"sender": {"bits_per_second": r}} for r in rates]}}


def _write_cell(d: Path, name: str, rates: list) -> Path:
    p = d / f"{name}.json"
    p.write_text(json.dumps(_iperf3_json(rates)))
    return p


class LoadPerFlowRatesTests(unittest.TestCase):
    def test_exact_16_loads(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            p = _write_cell(d, "p5201-fwd", [1e9] * 16)
            rates = RS.load_per_flow_rates(p)
            self.assertEqual(len(rates), 16)

    def test_partial_stream_count_raises(self):
        # C175-HC-128 fail-on-revert: a truncated cell (2 of 16 streams)
        # previously computed a ratio; now it must raise.
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            p = _write_cell(d, "p5201-fwd", [1e9, 2e9])
            with self.assertRaises(RS.RateSpreadError):
                RS.load_per_flow_rates(p)

    def test_malformed_sender_bps_raises(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            # 16 streams but one has a zero/None sender rate (partly failed).
            rates = [1e9] * 15 + [0]
            p = _write_cell(d, "p5201-fwd", rates)
            with self.assertRaises(RS.RateSpreadError):
                RS.load_per_flow_rates(p)

    def test_expected_streams_none_disables_count_check(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            p = _write_cell(d, "p5201-fwd", [1e9, 2e9, 3e9])
            rates = RS.load_per_flow_rates(p, expected_streams=None)
            self.assertEqual(len(rates), 3)


class MainTests(unittest.TestCase):
    def _run(self, cells: list, evidence_dir: Path) -> int:
        argv = [
            "--evidence-dir",
            str(evidence_dir),
            "--cells",
            *cells,
            "--bootstrap-trials",
            "0",
        ]
        return RS.main(argv)

    def test_missing_cell_fails(self):
        # C175-HC-128 fail-on-revert: a missing requested cell previously
        # WARN'd and Y was derived from whichever cells existed. Now the
        # run must exit non-zero.
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            _write_cell(d, "p5201-fwd", [1e9] * 16)
            _write_cell(d, "p5202-fwd", [1e9] * 16)
            # p5203-fwd and p5204-fwd are absent.
            err = io.StringIO()
            with redirect_stderr(err):
                rc = self._run(
                    ["p5201-fwd", "p5202-fwd", "p5203-fwd", "p5204-fwd"], d
                )
            self.assertEqual(rc, 2)
            self.assertIn("missing cell file", err.getvalue())

    def test_partial_cell_fails(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            _write_cell(d, "p5201-fwd", [1e9] * 16)
            _write_cell(d, "p5202-fwd", [1e9] * 2)  # truncated
            err = io.StringIO()
            with redirect_stderr(err):
                rc = self._run(["p5201-fwd", "p5202-fwd"], d)
            self.assertEqual(rc, 2)

    def test_all_present_and_complete_succeeds(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            _write_cell(d, "p5201-fwd", [1e9 + i * 1e8 for i in range(16)])
            _write_cell(d, "p5202-fwd", [1e9 + i * 1e8 for i in range(16)])
            buf = io.StringIO()
            with redirect_stderr(buf):
                # Suppress stdout chatter by redirecting it too.
                real = sys.stdout
                sys.stdout = io.StringIO()
                try:
                    rc = self._run(["p5201-fwd", "p5202-fwd"], d)
                finally:
                    sys.stdout = real
            self.assertEqual(rc, 0)


class SingleCellAndClassifyParityTests(unittest.TestCase):
    CLASSIFY_SH = _HERE / "step1-classify.sh"

    def _make_cell_dir(self, ev_root: Path, rates: list, *, parks_post: int = 100000) -> Path:
        cell_dir = ev_root / "with-cos" / "p5201-fwd"
        cell_dir.mkdir(parents=True, exist_ok=True)
        iperf = {
            "end": {
                "sum_received": {"bits_per_second": sum(r for r in rates if isinstance(r, (int, float)))},
                "sum_sent": {"bits_per_second": 1e9, "retransmits": 0},
                "streams": [
                    ({"sender": {}} if r is None else {"sender": {"bits_per_second": r}})
                    for r in rates
                ],
            }
        }
        cold = {
            "status": {
                "bindings": [{"worker_id": w, "rx_packets": 1000} for w in range(4)],
                "cos_interfaces": [{"queues": [{"queue_token_starvation_parks": 0}]}],
            }
        }
        post = {
            "status": {
                "bindings": [{"worker_id": w, "rx_packets": 5000} for w in range(4)],
                "cos_interfaces": [{"queues": [{"queue_token_starvation_parks": parks_post}]}],
            }
        }
        (cell_dir / "iperf3.json").write_text(json.dumps(iperf), encoding="utf-8")
        (cell_dir / "flow_steer_cold.json").write_text(json.dumps(cold), encoding="utf-8")
        (cell_dir / "flow_steer_post.json").write_text(json.dumps(post), encoding="utf-8")
        (cell_dir / "ping-small.txt").write_text("rtt min/avg/max/mdev = 0.1/0.2/0.5/0.1 ms\n", encoding="utf-8")
        (cell_dir / "ping-large.txt").write_text("rtt min/avg/max/mdev = 0.2/0.4/0.8/0.1 ms\n", encoding="utf-8")
        return cell_dir

    def test_even_stream_median_parity_between_derivation_and_classify(self) -> None:
        import os
        import subprocess

        # 16 streams: sorted[7]=100, sorted[8]=300.
        # statistics.median = 200 -> 0.5*med = 100 -> keeps 100, ratio = 300/100 = 3.000.
        # Old jq upper-element sorted[8]=300 -> 0.5*300 = 150 -> dropped 100 -> ratio = 1.000!
        rates = [100.0] * 8 + [300.0] * 8
        expected_ratio, _, _, _ = RS.cell_spread(rates)
        self.assertAlmostEqual(expected_ratio, 3.0, places=6)

        with tempfile.TemporaryDirectory(prefix="step1-spread-parity-") as td:
            ev_root = Path(td)
            cell_dir = self._make_cell_dir(ev_root, rates)

            out = io.StringIO()
            real_stdout = sys.stdout
            sys.stdout = out
            try:
                rc = RS.main(["--single-cell", str(cell_dir / "iperf3.json")])
            finally:
                sys.stdout = real_stdout
            self.assertEqual(rc, 0)
            self.assertAlmostEqual(float(out.getvalue().strip()), expected_ratio, places=6)

            env = os.environ.copy()
            env["EVIDENCE"] = str(ev_root)
            proc = subprocess.run(
                ["bash", str(self.CLASSIFY_SH)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            verdict = (cell_dir / "verdict.txt").read_text(encoding="utf-8")
            self.assertIn(": B ", verdict, verdict)
            self.assertIn("rate_spread=3.000", verdict, verdict)

    def test_15_stream_partial_cell_and_missing_rate_refused_by_both(self) -> None:
        import os
        import subprocess

        for label, bad_rates in [
            ("15-stream", [1e9] * 15),
            ("missing-rate", [1e9] * 15 + [None]),
        ]:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="step1-spread-bad-") as td:
                ev_root = Path(td)
                cell_dir = self._make_cell_dir(ev_root, bad_rates)

                err = io.StringIO()
                with redirect_stderr(err):
                    rc = RS.main(["--single-cell", str(cell_dir / "iperf3.json")])
                self.assertEqual(rc, 2)

                env = os.environ.copy()
                env["EVIDENCE"] = str(ev_root)
                proc = subprocess.run(
                    ["bash", str(self.CLASSIFY_SH)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                verdict = (cell_dir / "verdict.txt").read_text(encoding="utf-8")
                self.assertTrue(verdict.startswith("SUSPECT: rate-spread admission failed"), verdict)

    def test_huge_spread_ratio_emits_fixed_point_for_bc_20510(self) -> None:
        import os
        import subprocess

        # 15 streams at 1.0 bps + 1 stream at 1e13 bps -> ratio = 1e13.
        # `:.12g` would emit `1e+13`, which causes GNU `bc -l` in step1-classify.sh to fail.
        rates = [1.0] * 15 + [1e13]
        with tempfile.TemporaryDirectory(prefix="step1-spread-huge-") as td:
            ev_root = Path(td)
            cell_dir = self._make_cell_dir(ev_root, rates)

            out = io.StringIO()
            real_stdout = sys.stdout
            sys.stdout = out
            try:
                rc = RS.main(["--single-cell", str(cell_dir / "iperf3.json")])
            finally:
                sys.stdout = real_stdout
            self.assertEqual(rc, 0)
            rendered = out.getvalue().strip()
            self.assertNotIn("e", rendered.lower(), f"scientific notation breaks bc: {rendered}")
            self.assertAlmostEqual(float(rendered), 1e13, delta=1.0)

            env = os.environ.copy()
            env["EVIDENCE"] = str(ev_root)
            proc = subprocess.run(
                ["bash", str(self.CLASSIFY_SH)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
            verdict = (cell_dir / "verdict.txt").read_text(encoding="utf-8")
            self.assertIn(": B ", verdict, verdict)


if __name__ == "__main__":
    unittest.main()
