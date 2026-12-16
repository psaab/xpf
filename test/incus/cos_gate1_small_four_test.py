#!/usr/bin/env python3
"""Hermetic tests for cos-gate1-small-four-alone.sh (#20585)."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import textwrap
import unittest


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
GATE1_SCRIPT = SCRIPT_DIR / "cos-gate1-small-four-alone.sh"


class CosGate1SmallFourTests(unittest.TestCase):
    def _run_gate1(
        self,
        *,
        bps_by_port: dict[int, float],
        dp_json: dict,
        args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], int]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            art_dir = tmp_path / "art"
            trace_file = tmp_path / "trace.log"
            max_conc_file = tmp_path / "max_conc.txt"
            active_file = tmp_path / "active.txt"
            active_file.write_text("0\n", encoding="utf-8")
            max_conc_file.write_text("0\n", encoding="utf-8")
            dp_file = tmp_path / "dp.json"
            dp_file.write_text(json.dumps(dp_json), encoding="utf-8")
            bps_file = tmp_path / "bps.json"
            bps_file.write_text(json.dumps({str(k): v for k, v in bps_by_port.items()}), encoding="utf-8")

            fake_incus = bin_dir / "incus"
            fake_incus.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env python3
                    import fcntl, json, os, pathlib, sys, time

                    args = sys.argv[1:]
                    cmd = " ".join(args)
                    trace = pathlib.Path(os.environ["TRACE_FILE"])
                    with trace.open("a", encoding="utf-8") as fh:
                        fh.write(cmd + "\\n")

                    if "show chassis cluster data-plane statistics" in cmd:
                        if "fw0" in cmd:
                            print("Enabled: true")
                            print("Forwarding supported: true")
                            print("HA groups: rg1 active=true")
                        else:
                            print("Enabled: true")
                            print("Forwarding supported: false")
                            print("HA groups: rg1 active=false")
                        sys.exit(0)

                    if "cat /run/xpf/userspace-dp.json" in cmd:
                        print(pathlib.Path(os.environ["DP_FILE"]).read_text(encoding="utf-8"))
                        sys.exit(0)

                    if "iperf3" in args:
                        p_idx = args.index("-p") + 1
                        port = args[p_idx]
                        lock_path = pathlib.Path(os.environ["ACTIVE_FILE"] + ".lock")
                        active_path = pathlib.Path(os.environ["ACTIVE_FILE"])
                        max_path = pathlib.Path(os.environ["MAX_CONC_FILE"])
                        with lock_path.open("a+") as lf:
                            fcntl.flock(lf, fcntl.LOCK_EX)
                            cur = int(active_path.read_text().strip()) + 1
                            active_path.write_text(f"{cur}\\n")
                            mx = max(int(max_path.read_text().strip()), cur)
                            max_path.write_text(f"{mx}\\n")
                        time.sleep(0.08)
                        with lock_path.open("a+") as lf:
                            fcntl.flock(lf, fcntl.LOCK_EX)
                            cur = int(active_path.read_text().strip()) - 1
                            active_path.write_text(f"{cur}\\n")
                        bps = json.loads(pathlib.Path(os.environ["BPS_FILE"]).read_text())[port]
                        print(json.dumps({"end": {"sum_received": {"bits_per_second": bps}}}))
                        sys.exit(0)

                    sys.exit(0)
                    """
                ),
                encoding="utf-8",
            )
            fake_incus.chmod(0o755)

            # Force direct incus path in cos-apply-lib.sh regardless of user groups.
            fake_id = bin_dir / "id"
            fake_id.write_text("#!/usr/bin/env bash\necho incus-admin\n", encoding="utf-8")
            fake_id.chmod(0o755)

            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "ART": str(art_dir),
                "DURATION": "1",
                "TRACE_FILE": str(trace_file),
                "DP_FILE": str(dp_file),
                "BPS_FILE": str(bps_file),
                "ACTIVE_FILE": str(active_file),
                "MAX_CONC_FILE": str(max_conc_file),
            }
            if extra_env:
                env.update(extra_env)

            proc = subprocess.run(
                ["bash", str(GATE1_SCRIPT), *(args or [])],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            calls = trace_file.read_text(encoding="utf-8").splitlines() if trace_file.exists() else []
            max_conc = int(max_conc_file.read_text(encoding="utf-8").strip())
            return proc, calls, max_conc

    @staticmethod
    def _dp_with_cos(configured: bool) -> dict:
        iface = {"name": "reth0.80", "ifindex": 14}
        if configured:
            iface["cos_scheduler_map"] = "iperf-sched-map"
        return {
            "snapshot": {"interfaces": [iface]},
        }

    def test_solo_default_passes_documented_bar_and_reports_mid_rate_as_info(self) -> None:
        """#20585: 100m/1g >=95% SOLO PASSes even when 3g/6g sit on the 92% physics floor."""
        proc, _calls, max_conc = self._run_gate1(
            bps_by_port={
                5201: 95_500_000.0,      # 95.5% of 100m (gated)
                5202: 960_000_000.0,     # 96.0% of 1g (gated)
                5203: 2_760_000_000.0,   # 92.0% of 3g (reported INFO)
                5204: 5_460_000_000.0,   # 91.0% of 6g (reported INFO)
            },
            dp_json=self._dp_with_cos(True),
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertEqual(max_conc, 1, "default SOLO mode must run one class at a time")
        self.assertIn("COS_GATE cos-gate1-small-four-alone PASS reason=-- min_shape_pct=95.5", proc.stdout)

    def test_solo_fails_when_small_class_drops_below_95_pct(self) -> None:
        """#20585: 100m or 1g below 95% SOLO still FAILs."""
        proc, _calls, max_conc = self._run_gate1(
            bps_by_port={
                5201: 94_000_000.0,      # 94.0% < 95% -> FAIL
                5202: 980_000_000.0,
                5203: 2_900_000_000.0,
                5204: 5_800_000_000.0,
            },
            dp_json=self._dp_with_cos(True),
        )
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertEqual(max_conc, 1)
        self.assertIn("COS_GATE cos-gate1-small-four-alone FAIL reason=-- min_shape_pct=94.0", proc.stdout)

    def test_unshaped_exact_class_exceeding_ceiling_fails(self) -> None:
        """#20585: unshaped exact class blasting above 115% cap must FAIL, never PASS."""
        proc, _calls, _max_conc = self._run_gate1(
            bps_by_port={
                5201: 500_000_000.0,     # 500% of 100m -> unshaped FAIL!
                5202: 980_000_000.0,
                5203: 2_900_000_000.0,
                5204: 5_800_000_000.0,
            },
            dp_json=self._dp_with_cos(True),
        )
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("exceeds 115% exact cap", proc.stdout)
        self.assertIn("COS_GATE cos-gate1-small-four-alone FAIL reason=--", proc.stdout)

    def test_missing_cos_config_voids_before_launching_iperf(self) -> None:
        """#20585: CoS absent on egress must VOID cos-not-configured and launch zero traffic."""
        proc, calls, _max_conc = self._run_gate1(
            bps_by_port={
                5201: 98_000_000.0,
                5202: 980_000_000.0,
                5203: 2_900_000_000.0,
                5204: 5_800_000_000.0,
            },
            dp_json=self._dp_with_cos(False),
        )
        self.assertEqual(proc.returncode, 2, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("COS_GATE cos-gate1-small-four-alone VOID reason=cos-not-configured", proc.stdout)
        self.assertFalse(any("iperf3" in c for c in calls), f"unexpected iperf3 calls: {calls}")

    def test_parallel_mode_is_informational_for_floor_but_enforces_cap(self) -> None:
        """#20585: --parallel runs concurrently, does not falsely FAIL on 92% floor, still enforces cap."""
        proc, _calls, max_conc = self._run_gate1(
            bps_by_port={
                5201: 92_000_000.0,
                5202: 930_000_000.0,
                5203: 2_760_000_000.0,
                5204: 5_460_000_000.0,
            },
            dp_json=self._dp_with_cos(True),
            args=["--parallel"],
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertGreater(max_conc, 1, "--parallel must run classes concurrently")
        self.assertIn("COS_GATE cos-gate1-small-four-alone PASS reason=-- min_shape_pct=92.0", proc.stdout)

        proc_cap, _calls, _max_conc = self._run_gate1(
            bps_by_port={
                5201: 98_000_000.0,
                5202: 980_000_000.0,
                5203: 5_000_000_000.0,   # 166.7% of 3g -> exceeds cap!
                5204: 5_800_000_000.0,
            },
            dp_json=self._dp_with_cos(True),
            args=["--parallel"],
        )
        self.assertEqual(proc_cap.returncode, 1)
        self.assertIn("exceeds 115% exact cap", proc_cap.stdout)


if __name__ == "__main__":
    unittest.main()
