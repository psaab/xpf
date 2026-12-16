#!/usr/bin/env python3
"""Hermetic tests for cos-simul-load-smoke.sh deferred gate_2 removal (#20587)."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import textwrap
import unittest


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
SMOKE_SCRIPT = SCRIPT_DIR / "cos-simul-load-smoke.sh"


def _default_port_specs() -> dict[str, dict[str, float]]:
    return {
        "5201": {"bps": 85_000_000.0, "retrans": 0},       # 100m >= 60%
        "5202": {"bps": 600_000_000.0, "retrans": 0},      # 1g >= 40%
        "5203": {"bps": 1_200_000_000.0, "retrans": 0},    # 3g >= 25%
        "5204": {"bps": 2_400_000_000.0, "retrans": 0},    # 6g >= 25%
        "5205": {"bps": 3_000_000_000.0, "retrans": 0},    # 9g
        "5206": {"bps": 3_000_000_000.0, "retrans": 0},    # 12g
        "5207": {"bps": 3_000_000_000.0, "retrans": 0},    # 15g
        "5208": {"bps": 2_000_000_000.0, "retrans": 0},    # 18g
        "5209": {"bps": 2_000_000_000.0, "retrans": 0},    # 21g
        "5210": {"bps": 2_000_000_000.0, "retrans": 0},    # 24g
        "5211": {"bps": 100_000_000.0, "retrans": 0},      # priority-low: 0.1 G (< 0.9 G)
    }


class CosSimulLoadSmokeTests(unittest.TestCase):
    def _run_smoke(
        self, port_specs: dict[str, dict[str, float]]
    ) -> tuple[subprocess.CompletedProcess[str], dict]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            art_dir = tmp_path / "art"
            specs_file = tmp_path / "specs.json"
            specs_file.write_text(json.dumps(port_specs), encoding="utf-8")

            fake_incus = bin_dir / "incus"
            fake_incus.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env python3
                    import json, os, pathlib, sys
                    args = sys.argv[1:]
                    if "iperf3" in args:
                        port = args[args.index("-p") + 1]
                        spec = json.loads(pathlib.Path(os.environ["SPECS_FILE"]).read_text())[port]
                        print(json.dumps({
                            "end": {
                                "streams": [
                                    {"sender": {"bits_per_second": spec["bps"]}},
                                ],
                                "sum_received": {"bits_per_second": spec["bps"]},
                                "sum_sent": {"bits_per_second": spec["bps"], "retransmits": spec["retrans"]},
                            }
                        }))
                    sys.exit(0)
                    """
                ),
                encoding="utf-8",
            )
            fake_incus.chmod(0o755)

            fake_id = bin_dir / "id"
            fake_id.write_text("#!/usr/bin/env bash\necho incus-admin\n", encoding="utf-8")
            fake_id.chmod(0o755)

            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "ART": str(art_dir),
                "DURATION": "1",
                "SPECS_FILE": str(specs_file),
            }
            proc = subprocess.run(
                ["bash", str(SMOKE_SCRIPT), "push"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            verdict = json.loads((art_dir / "verdict.json").read_text(encoding="utf-8"))
            return proc, verdict

    def test_low_priority_low_throughput_does_not_fail_smoke(self) -> None:
        """#20587: deferred priority-low min-share must be informational, never FAIL."""
        specs = _default_port_specs()
        specs["5211"]["bps"] = 100_000_000.0  # 0.1 Gbit/s (well below old 0.9 G gate_2)
        proc, verdict = self._run_smoke(specs)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("COS_GATE cos-simul-load-smoke PASS reason=-- aggregate_gbps=", proc.stdout)
        self.assertNotIn("gate_2_priority_low_min_share", verdict["gates"])
        info = verdict["informational"]["priority_low_min_share"]
        self.assertEqual(info["status"], "deferred-not-implemented")
        self.assertAlmostEqual(info["actual_gbps"], 0.1, places=3)

    def test_gate1_small_class_collapse_still_fails_and_names_gate(self) -> None:
        """#20587: Gate 1 divided-ceiling collapse still fails and names the tripped gate."""
        specs = _default_port_specs()
        specs["5201"]["bps"] = 10_000_000.0  # 10% < 60% floor
        proc, verdict = self._run_smoke(specs)
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertFalse(verdict["gates"]["gate_1_small_class_divided_ceiling_floor"]["pass"])
        self.assertIn("Failed gates: gate_1_small_class_divided_ceiling_floor", proc.stdout)
        self.assertIn("COS_GATE cos-simul-load-smoke FAIL reason=-- aggregate_gbps=", proc.stdout)

    def test_gate3_retrans_floor_still_fails_and_names_gate(self) -> None:
        """#20587: Gate 3 retransmit spike still fails and names the tripped gate."""
        specs = _default_port_specs()
        specs["5202"]["retrans"] = 250
        proc, verdict = self._run_smoke(specs)
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertFalse(verdict["gates"]["gate_3_retrans_floor"]["pass"])
        self.assertIn("Failed gates: gate_3_retrans_floor", proc.stdout)
        self.assertIn("COS_GATE cos-simul-load-smoke FAIL reason=-- aggregate_gbps=", proc.stdout)


if __name__ == "__main__":
    unittest.main()
