#!/usr/bin/env python3
"""Regression tests for Step 1 SUSPECT/HALT consumer handling (#20509)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "lib"))
from load_subject import load_subject  # noqa: E402


INCUS_DIR = Path(__file__).resolve().parent
ORCH_SCRIPT = INCUS_DIR / "step1-baseline-and-matrix.sh"
CLASSIFY_SCRIPT = INCUS_DIR / "step1-classify.sh"
HIST_SCRIPT = INCUS_DIR / "step1-histogram-classify.py"

HIST = load_subject("step1_histogram_20509", HIST_SCRIPT)


def _write_valid_samples_jsonl(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    snaps = []
    for i in range(13):
        hist = [0] * 16
        hist[0] = 100 * i
        snap = {
            "status": {
                "per_binding": [
                    {
                        "tx_submit_latency_hist": hist,
                        "tx_submit_latency_count": 100 * i,
                        "tx_submit_latency_sum_ns": 1000 * i,
                        "tx_packets": 100 * i,
                        "tx_kick_latency_hist": hist,
                        "tx_kick_latency_count": 100 * i,
                        "tx_kick_latency_sum_ns": 1000 * i,
                        "tx_kick_retry_count": 0,
                    }
                ]
            }
        }
        snaps.append(snap)
    (run_dir / "flow_steer_cold.json").write_text(json.dumps(snaps[0]), encoding="utf-8")
    (run_dir / "flow_steer_samples.jsonl").write_text(
        "\n".join(json.dumps(s) for s in snaps[1:]) + "\n", encoding="utf-8"
    )


def _write_valid_step1_cell_files(cell_dir: Path) -> None:
    cell_dir.mkdir(parents=True, exist_ok=True)
    iperf = {
        "end": {
            "sum_received": {"bits_per_second": 1e9},
            "sum_sent": {"bits_per_second": 1e9, "retransmits": 0},
            "streams": [{"sender": {"bits_per_second": 62.5e6}} for _ in range(16)],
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
            "cos_interfaces": [{"queues": [{"queue_token_starvation_parks": 0}]}],
        }
    }
    (cell_dir / "iperf3.json").write_text(json.dumps(iperf), encoding="utf-8")
    (cell_dir / "flow_steer_cold.json").write_text(json.dumps(cold), encoding="utf-8")
    (cell_dir / "flow_steer_post.json").write_text(json.dumps(post), encoding="utf-8")
    _write_valid_samples_jsonl(cell_dir)


class Step1SuspectConsumersTest(unittest.TestCase):
    def test_orchestrator_retries_and_excludes_suspect_cell(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step1-orch-suspect-") as td:
            td_path = Path(td)
            src_ev = td_path / "src"
            dst_ev = td_path / "dst"
            attempts_log = td_path / "attempts.log"
            fake_capture = td_path / "fake-capture.sh"
            fake_capture.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'port="$1" dir="$2" cos="$3"\n'
                f'echo "$port $dir $cos" >> "{attempts_log}"\n'
                f'out="{src_ev}/$cos/p${{port}}-${{dir}}"\n'
                'mkdir -p "$out"\n'
                'echo "{}" > "$out/iperf3.json"\n'
                'echo "SUSPECT: I10 filter_term_counters delta is zero" > "$out/verdict.txt"\n'
                "exit 1\n",
                encoding="utf-8",
            )
            fake_capture.chmod(fake_capture.stat().st_mode | stat.S_IXUSR)

            env = os.environ.copy()
            env["CAPTURE_SCRIPT"] = str(fake_capture)
            env["SRC_EVIDENCE"] = str(src_ev)
            env["DST_EVIDENCE"] = str(dst_ev)
            env["MAX_RETRIES"] = "2"

            proc = subprocess.run(
                ["bash", str(ORCH_SCRIPT), "matrix", "with-cos/p5201-fwd"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            attempts = attempts_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(attempts), 3, "expected 1 initial attempt + 2 retries")
            self.assertFalse(
                (dst_ev / "with-cos" / "p5201-fwd").exists(),
                "SUSPECT cell must not be copied into active evidence pool",
            )
            self.assertTrue(
                (dst_ev / "suspect" / "with-cos" / "p5201-fwd" / "verdict.txt").is_file(),
                "SUSPECT cell should be quarantined under suspect/",
            )

    def test_orchestrator_halts_immediately_on_halt_exit_without_retry(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step1-orch-halt-") as td:
            td_path = Path(td)
            src_ev = td_path / "src"
            dst_ev = td_path / "dst"
            attempts_log = td_path / "attempts.log"
            fake_capture = td_path / "fake-capture.sh"
            fake_capture.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'port="$1" dir="$2" cos="$3"\n'
                f'echo "$port $dir $cos" >> "{attempts_log}"\n'
                f'out="{src_ev}/$cos/p${{port}}-${{dir}}"\n'
                'mkdir -p "$out"\n'
                'echo "HALT(cos-transition-failed) — dump=/tmp/halt" > "$out/verdict.txt"\n'
                "exit 3\n",
                encoding="utf-8",
            )
            fake_capture.chmod(fake_capture.stat().st_mode | stat.S_IXUSR)

            env = os.environ.copy()
            env["CAPTURE_SCRIPT"] = str(fake_capture)
            env["SRC_EVIDENCE"] = str(src_ev)
            env["DST_EVIDENCE"] = str(dst_ev)
            env["MAX_RETRIES"] = "2"

            proc = subprocess.run(
                ["bash", str(ORCH_SCRIPT), "matrix", "with-cos/p5201-fwd"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 3)
            attempts = attempts_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(attempts), 1, "HALT must hard-stop without retrying")
            self.assertFalse((dst_ev / "with-cos" / "p5201-fwd").exists())

    def test_histogram_classifier_excludes_suspect_baseline_and_cell(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step1-hist-suspect-") as td:
            ev_root = Path(td)
            # 1 valid baseline run + 1 parseable SUSPECT baseline run + 1 HALT run
            run1 = ev_root / "baseline" / "fwd-with-cos" / "run1"
            _write_valid_samples_jsonl(run1)
            (run1 / "verdict.txt").write_text("PENDING: ok\n", encoding="utf-8")

            run2 = ev_root / "baseline" / "fwd-with-cos" / "run2"
            _write_valid_samples_jsonl(run2)
            (run2 / "verdict.txt").write_text("SUSPECT: I4 worker skew\n", encoding="utf-8")

            run3 = ev_root / "baseline" / "fwd-with-cos" / "run3"
            _write_valid_samples_jsonl(run3)
            (run3 / "verdict.txt").write_text("HALT(cos) — dump=x\n", encoding="utf-8")

            blocks = HIST.gather_baseline(ev_root, "fwd-with-cos")
            self.assertEqual(len(blocks), 12, "only the 1 non-SUSPECT baseline run should contribute 12 blocks")

            # --only-cell must refuse a parseable SUSPECT cell and not write hist-blocks.jsonl
            cell_dir = ev_root / "with-cos" / "p5201-fwd"
            _write_valid_samples_jsonl(cell_dir)
            (cell_dir / "verdict.txt").write_text("SUSPECT: I10 zero filter delta\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(HIST_SCRIPT), "--evidence-root", str(ev_root), "--only-cell", "with-cos/p5201-fwd"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertFalse((cell_dir / "hist-blocks.jsonl").exists())
            self.assertTrue((cell_dir / "verdict.txt").read_text(encoding="utf-8").startswith("SUSPECT: I10"))

    def test_step1_classify_preserves_suspect_and_halt_verdict_txt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="step1-classify-suspect-") as td:
            ev_root = Path(td)
            suspect_cell = ev_root / "with-cos" / "p5201-fwd"
            _write_valid_step1_cell_files(suspect_cell)
            orig_suspect = "SUSPECT: I10 filter_term_counters delta is zero\n"
            (suspect_cell / "verdict.txt").write_text(orig_suspect, encoding="utf-8")

            halt_cell = ev_root / "with-cos" / "p5202-fwd"
            _write_valid_step1_cell_files(halt_cell)
            orig_halt = "HALT(cos-transition) — dump=/tmp/halt\n"
            (halt_cell / "verdict.txt").write_text(orig_halt, encoding="utf-8")

            env = os.environ.copy()
            env["EVIDENCE"] = str(ev_root)
            proc = subprocess.run(
                ["bash", str(CLASSIFY_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            self.assertEqual((suspect_cell / "verdict.txt").read_text(encoding="utf-8"), orig_suspect)
            self.assertEqual((halt_cell / "verdict.txt").read_text(encoding="utf-8"), orig_halt)


if __name__ == "__main__":
    unittest.main()
