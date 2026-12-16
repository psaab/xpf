#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import math
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "lib"))
from load_subject import load_subject  # noqa: E402


MODULE_PATH = Path(__file__).with_name("fairness_multi_sample.py")
EQUAL_FLOW_CAPTURE_PATH = Path(__file__).with_name("fairness_equal_flow_capture.py")
HARNESS_PATH = Path(__file__).with_name("fairness-harness.sh")
CLASS_SWEEP_PATH = Path(__file__).with_name("fairness-cos-class-sweep.sh")
fairness_multi_sample = load_subject("fairness_multi_sample", MODULE_PATH)
fairness_equal_flow_capture = load_subject("fairness_equal_flow_capture", EQUAL_FLOW_CAPTURE_PATH)


class FairnessMultiSampleTest(unittest.TestCase):
    def test_extract_json_objects_skips_non_json_logs(self) -> None:
        text = 'log {not json}\n{"verdict":"PASS","observed_cov":0.1}\n'
        objects = fairness_multi_sample.extract_json_objects(text)
        self.assertEqual(objects, [{"verdict": "PASS", "observed_cov": 0.1}])

    def test_extract_verdict_objects_ignores_log_json(self) -> None:
        verdict = {
            "verdict": "PASS",
            "observed_cov": 0.1,
            "cstruct": 0.0,
            "gap": 0.0,
            "aggregate_mbps": 1.0,
            "starved_flow_count": 0,
            "failure_reasons": [],
            "distribution_a_i": [1],
            "n_active": 1,
            "saturated": True,
            "a_i_sum_check_ok": True,
        }
        text = (
            'log {"event":"progress","observed_cov":999}\n'
            + json.dumps(verdict)
            + "\n"
        )
        objects = fairness_multi_sample.extract_verdict_objects(text)
        self.assertEqual(objects, [verdict])

    def test_extract_verdict_objects_rejects_schema_incomplete_object(self) -> None:
        # A log object that looks verdict-like but lacks the full fairness-eval
        # schema must not be accepted as a measurement result.
        text = '{"verdict":"PASS","observed_cov":0.01,"failure_reasons":[]}\n'
        objects = fairness_multi_sample.extract_verdict_objects(text)
        self.assertEqual(objects, [])

    def test_numeric_field_rejects_non_finite_negative_and_bool_by_default(self) -> None:
        for value in [True, False, math.nan, math.inf, -math.inf, -0.1, "0.1"]:
            with self.subTest(value=value):
                with self.assertRaises(fairness_multi_sample.MultiSampleError):
                    fairness_multi_sample.numeric_field({"observed_cov": value}, "observed_cov")

    def test_numeric_field_allows_negative_gap_when_requested(self) -> None:
        self.assertEqual(
            fairness_multi_sample.numeric_field(
                {"gap": -0.25},
                "gap",
                allow_negative=True,
            ),
            -0.25,
        )

    def test_sample_record_validates_numeric_summary_fields(self) -> None:
        base_verdict = {
            "verdict": "PASS",
            "observed_cov": 0.1,
            "cstruct": 0.0,
            "gap": 0.0,
            "aggregate_mbps": 1.0,
            "starved_flow_count": 0,
            "failure_reasons": [],
            "distribution_a_i": [1],
            "n_active": 1,
            "saturated": True,
            "a_i_sum_check_ok": True,
        }
        for key, value in [
            ("cstruct", -0.1),
            ("gap", math.nan),
            ("aggregate_mbps", math.inf),
            ("starved_flow_count", -1),
            ("starved_flow_count", 1.5),
            ("starved_flow_count", True),
        ]:
            verdict = dict(base_verdict)
            verdict[key] = value
            with self.subTest(key=key, value=value):
                with self.assertRaises(fairness_multi_sample.MultiSampleError):
                    fairness_multi_sample.sample_record(1, Path("sample-1"), 0, verdict)

    def test_sample_record_accepts_negative_gap(self) -> None:
        verdict = {
            "verdict": "PASS",
            "observed_cov": 0.01,
            "cstruct": 0.5,
            "gap": -0.49,
            "aggregate_mbps": 1.0,
            "starved_flow_count": 0,
            "failure_reasons": [],
            "distribution_a_i": [1],
            "n_active": 1,
            "saturated": True,
            "a_i_sum_check_ok": True,
        }

        record = fairness_multi_sample.sample_record(1, Path("sample-1"), 0, verdict)

        self.assertEqual(record["gap"], -0.49)

    def test_summary_defaults_to_cstruct_aware_gap_contract(self) -> None:
        summary = fairness_multi_sample.summarize(
            [
                {
                    "sample": 1,
                    "verdict": "PASS",
                    "observed_cov": 0.30,
                    "cstruct": 0.60,
                    "gap": -0.30,
                    "exit_code": 0,
                },
                {
                    "sample": 2,
                    "verdict": "PASS",
                    "observed_cov": 0.40,
                    "cstruct": 0.50,
                    "gap": -0.10,
                    "exit_code": 0,
                },
            ],
            max_mean_gap=0.05,
            max_run_gap=0.05,
            max_mean_cov=None,
            max_stdev_cov=None,
            max_run_cov=None,
        )
        self.assertEqual(summary["verdict"], "PASS")
        self.assertAlmostEqual(summary["gap"]["mean"], -0.20)
        self.assertAlmostEqual(summary["cstruct"]["mean"], 0.55)
        self.assertIsNone(summary["aggregate_mbps"])

    def test_summary_reports_aggregate_mbps_stats_when_present(self) -> None:
        summary = fairness_multi_sample.summarize(
            [
                {
                    "sample": 1,
                    "verdict": "PASS",
                    "observed_cov": 0.10,
                    "cstruct": 0.50,
                    "gap": -0.40,
                    "aggregate_mbps": 900.0,
                    "exit_code": 0,
                },
                {
                    "sample": 2,
                    "verdict": "PASS",
                    "observed_cov": 0.20,
                    "cstruct": 0.50,
                    "gap": -0.30,
                    "aggregate_mbps": 1100.0,
                    "exit_code": 0,
                },
            ],
            max_mean_gap=0.05,
            max_run_gap=0.05,
            max_mean_cov=None,
            max_stdev_cov=None,
            max_run_cov=None,
        )

        self.assertEqual(summary["verdict"], "PASS")
        self.assertEqual(summary["aggregate_mbps"]["mean"], 1000.0)
        self.assertEqual(summary["aggregate_mbps"]["min"], 900.0)
        self.assertEqual(summary["aggregate_mbps"]["max"], 1100.0)

    def test_summary_fails_when_sample_exit_code_nonzero_despite_pass_json(self) -> None:
        # C175-HC-084 fail-on-revert: the sub-harness exited 1 (measured
        # FAIL) but printed a PASS verdict object. The aggregate MUST be
        # FAIL — the process exit status wins over the JSON verdict.
        summary = fairness_multi_sample.summarize(
            [
                {
                    "sample": 1,
                    "verdict": "PASS",
                    "observed_cov": 0.10,
                    "cstruct": 0.50,
                    "gap": -0.40,
                    "exit_code": 0,
                },
                {
                    "sample": 2,
                    "verdict": "PASS",
                    "observed_cov": 0.11,
                    "cstruct": 0.50,
                    "gap": -0.39,
                    "exit_code": 1,
                },
            ],
            max_mean_gap=0.05,
            max_run_gap=0.05,
            max_mean_cov=None,
            max_stdev_cov=None,
            max_run_cov=None,
        )
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertTrue(
            any("non-zero harness exit" in r for r in summary["failure_reasons"]),
            summary["failure_reasons"],
        )

    def test_summary_passes_when_all_exit_codes_zero(self) -> None:
        # Guard the positive path: PASS verdicts + exit_code 0 aggregate PASS.
        summary = fairness_multi_sample.summarize(
            [
                {
                    "sample": 1,
                    "verdict": "PASS",
                    "observed_cov": 0.10,
                    "cstruct": 0.50,
                    "gap": -0.40,
                    "exit_code": 0,
                },
                {
                    "sample": 2,
                    "verdict": "PASS",
                    "observed_cov": 0.11,
                    "cstruct": 0.50,
                    "gap": -0.39,
                    "exit_code": 0,
                },
            ],
            max_mean_gap=0.05,
            max_run_gap=0.05,
            max_mean_cov=None,
            max_stdev_cov=None,
            max_run_cov=None,
        )
        self.assertEqual(summary["verdict"], "PASS")

    def test_summary_fails_gap_thresholds(self) -> None:
        summary = fairness_multi_sample.summarize(
            [
                {
                    "sample": 1,
                    "verdict": "PASS",
                    "observed_cov": 0.20,
                    "cstruct": 0.12,
                    "gap": 0.08,
                    "exit_code": 0,
                },
                {
                    "sample": 2,
                    "verdict": "PASS",
                    "observed_cov": 0.19,
                    "cstruct": 0.12,
                    "gap": 0.07,
                    "exit_code": 0,
                },
            ],
            max_mean_gap=0.05,
            max_run_gap=0.05,
            max_mean_cov=None,
            max_stdev_cov=None,
            max_run_cov=None,
        )
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertGreater(summary["gap"]["mean"], 0.05)
        self.assertGreater(summary["gap"]["max"], 0.05)

    def test_summary_optional_cov_thresholds_fail_when_enabled(self) -> None:
        summary = fairness_multi_sample.summarize(
            [
                {
                    "sample": 1,
                    "verdict": "PASS",
                    "observed_cov": 0.10,
                    "cstruct": 0.50,
                    "gap": -0.40,
                    "exit_code": 0,
                },
                {
                    "sample": 2,
                    "verdict": "PASS",
                    "observed_cov": 0.30,
                    "cstruct": 0.50,
                    "gap": -0.20,
                    "exit_code": 0,
                },
            ],
            max_mean_gap=0.05,
            max_run_gap=0.05,
            max_mean_cov=0.15,
            max_stdev_cov=0.03,
            max_run_cov=0.25,
        )
        self.assertEqual(summary["verdict"], "FAIL")
        self.assertGreater(summary["observed_cov"]["mean"], 0.15)
        self.assertGreater(summary["observed_cov"]["sample_stdev"], 0.03)
        self.assertGreater(summary["observed_cov"]["max"], 0.25)

    def test_cli_runs_fake_harness_and_writes_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    sample=$(basename "$(dirname "${ARTIFACT_DIR}")")
                    case "$sample" in
                      sample-1) cov=0.10 ;;
                      sample-2) cov=0.12 ;;
                      *) cov=0.11 ;;
                    esac
                    echo "harness log line"
                    echo '{"event":"progress","observed_cov":99}'
                    printf '{"verdict":"PASS","observed_cov":%s,"cstruct":0.0,"gap":0.0,"aggregate_mbps":1.0,"starved_flow_count":0,"failure_reasons":[],"distribution_a_i":[1],"n_active":1,"saturated":true,"a_i_sum_check_ok":true}\\n' "$cov"
                    """
                ),
                encoding="utf-8",
            )
            harness.chmod(0o755)
            out_dir = tmp_path / "out"

            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                    "--",
                    "target.example",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["verdict"], "PASS")
            self.assertAlmostEqual(summary["observed_cov"]["mean"], 0.11)
            self.assertTrue((out_dir / "sample-1" / "verdict.json").exists())
            self.assertTrue((out_dir / "sample-2" / "artifacts").is_dir())

    def test_run_samples_sleeps_between_samples_when_cooldown_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    printf '{"verdict":"PASS","observed_cov":0.1,"cstruct":0.0,"gap":0.0,"aggregate_mbps":1.0,"starved_flow_count":0,"failure_reasons":[],"distribution_a_i":[1],"n_active":1,"saturated":true,"a_i_sum_check_ok":true}\\n'
                    """
                ),
                encoding="utf-8",
            )
            harness.chmod(0o755)
            out_dir = tmp_path / "out"
            args = fairness_multi_sample.parse_args(
                [
                    "--samples",
                    "3",
                    "--sample-cooldown-sec",
                    "0.25",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                ]
            )

            with mock.patch.object(fairness_multi_sample.time, "sleep") as sleep:
                summary = fairness_multi_sample.run_samples(args)

            self.assertEqual(summary["verdict"], "PASS")
            # #8136: count the COOLDOWN sleeps, not every sleep in the process.
            # mock.patch.object(fairness_multi_sample.time, "sleep") patches the
            # attribute on the SHARED stdlib time module, so `call_count` counts
            # sleeps from anything else running inside the with-block too. The
            # module itself has exactly one time.sleep — the cooldown — so a
            # total of 178-230 (it varies per run, which is the tell) is other
            # code, and pinning any of those numbers would be pinning noise.
            # The property under test is "one cooldown between each pair of
            # samples", which is what this asserts.
            cooldowns = [c for c in sleep.call_args_list if c == mock.call(0.25)]
            self.assertEqual(
                len(cooldowns),
                2,
                f"3 samples must be separated by 2 cooldowns of 0.25s; got {cooldowns}",
            )
            command = json.loads((out_dir / "sample-2" / "command.json").read_text(encoding="utf-8"))
            self.assertEqual(command["sample_cooldown_sec"], 0.25)

    def test_cli_rejects_nan_observed_cov(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    printf '{"verdict":"PASS","observed_cov":NaN,"cstruct":0.0,"gap":0.0,"aggregate_mbps":1.0,"starved_flow_count":0,"failure_reasons":[],"distribution_a_i":[1],"n_active":1,"saturated":true,"a_i_sum_check_ok":true}\\n'
                    """
                ),
                encoding="utf-8",
            )
            harness.chmod(0o755)
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--out-dir",
                    str(tmp_path / "out"),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("not finite", result.stderr)

    def test_fairness_harness_accepts_scrape_rows_matching_iface_and_cos_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            metrics = tmp_path / "metrics.prom"
            metrics.write_text(
                textwrap.dedent(
                    """\
                    xpf_userspace_binding_active_flow_count{binding_slot="0",iface="ge-0-0-2",queue_id="6",worker_id="0"} 1
                    xpf_userspace_cos_active_flow_count{ifindex="5",queue_id="6",worker_id="0"} 1
                    """
                ),
                encoding="utf-8",
            )
            result = self.run_fake_harness_with_metrics(tmp_path, metrics)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('"verdict":"PASS"', result.stdout)
            self.assertTrue((tmp_path / "eval-called").exists())

    def test_fairness_harness_empty_reverse_arg_means_forward(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            metrics = tmp_path / "metrics.prom"
            metrics.write_text(
                textwrap.dedent(
                    """\
                    xpf_userspace_binding_active_flow_count{binding_slot="0",iface="ge-0-0-2",queue_id="6",worker_id="0"} 1
                    xpf_userspace_cos_active_flow_count{ifindex="5",queue_id="6",worker_id="0"} 1
                    """
                ),
                encoding="utf-8",
            )
            result = self.run_fake_harness_with_metrics(tmp_path, metrics)

            self.assertEqual(result.returncode, 0, result.stderr)
            iperf_args = (tmp_path / "iperf-argv.txt").read_text(encoding="utf-8").splitlines()
            self.assertNotIn("-R", iperf_args)

    def test_fairness_harness_preserves_raw_sample_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            metrics = tmp_path / "metrics.prom"
            metrics.write_text(
                textwrap.dedent(
                    """\
                    xpf_userspace_binding_active_flow_count{binding_slot="0",iface="ge-0-0-2",queue_id="6",worker_id="0"} 1
                    xpf_userspace_cos_active_flow_count{ifindex="5",queue_id="6",worker_id="0"} 1
                    """
                ),
                encoding="utf-8",
            )
            result = self.run_fake_harness_with_metrics(tmp_path, metrics)

            self.assertEqual(result.returncode, 0, result.stderr)
            artifact_dir = tmp_path / "artifacts"
            self.assertEqual((artifact_dir / "iperf-single.json").read_text(encoding="utf-8"), "{}\n")
            self.assertIn(
                'ge-0-0-2\t1',
                (artifact_dir / "binding-flows.tsv").read_text(encoding="utf-8"),
            )
            self.assertIn(
                '5\t6\t0\t1',
                (artifact_dir / "cos-flows.tsv").read_text(encoding="utf-8"),
            )

    def test_fairness_harness_omitted_reverse_arg_defaults_to_reverse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            metrics = tmp_path / "metrics.prom"
            metrics.write_text(
                textwrap.dedent(
                    """\
                    xpf_userspace_binding_active_flow_count{binding_slot="0",iface="ge-0-0-2",queue_id="6",worker_id="0"} 1
                    xpf_userspace_cos_active_flow_count{ifindex="5",queue_id="6",worker_id="0"} 1
                    """
                ),
                encoding="utf-8",
            )
            result = self.run_fake_harness_with_metrics(
                tmp_path,
                metrics,
                harness_args=["127.0.0.1", "5203", "1", "1"],
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            iperf_args = (tmp_path / "iperf-argv.txt").read_text(encoding="utf-8").splitlines()
            self.assertIn("-R", iperf_args)

    def test_fairness_harness_rejects_scrape_rows_for_wrong_cos_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            metrics = tmp_path / "metrics.prom"
            metrics.write_text(
                textwrap.dedent(
                    """\
                    xpf_userspace_binding_active_flow_count{binding_slot="0",iface="ge-0-0-2",queue_id="6",worker_id="0"} 1
                    xpf_userspace_cos_active_flow_count{ifindex="5",queue_id="4",worker_id="0"} 1
                    """
                ),
                encoding="utf-8",
            )
            result = self.run_fake_harness_with_metrics(tmp_path, metrics)

            self.assertEqual(result.returncode, 2)
            self.assertIn(
                "no CoS active-flow metric rows for ifindex 5 queue 6",
                result.stderr,
            )
            self.assertFalse((tmp_path / "eval-called").exists())

    def test_class_sweep_filter_and_rate_utilization_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_wrapper = tmp_path / "fake-wrapper.sh"
            fake_harness = tmp_path / "fake-harness.sh"
            fake_eval = tmp_path / "fake-eval"
            fake_curl = tmp_path / "curl"
            out_root = tmp_path / "sweep"
            fake_wrapper.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    out_dir=
                    while [[ $# -gt 0 ]]; do
                        case "$1" in
                            --out-dir) out_dir=$2; shift 2 ;;
                            --) shift; break ;;
                            *) shift ;;
                        esac
                    done
                    capture_file="$(dirname "$out_dir")/equal-flow/metrics-raw.prom"
                    for _ in {1..100}; do
                        if grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file" 2>/dev/null; then
                            break
                        fi
                        sleep 0.02
                    done
                    if ! grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file"; then
                        echo "class-sweep fixture did not observe a complete equal-flow scrape" >&2
                        exit 1
                    fi
                    ts=$(($(date +%s) - 5))
                    for sample in 1 2; do
                        sample_dir="$out_dir/sample-$sample"
                        mkdir -p "$sample_dir/artifacts"
                        cat > "$sample_dir/artifacts/iperf-single.json" <<JSON
                    {"start":{"timestamp":{"timesecs":$ts},"test_start":{"duration":120}}}
                    JSON
                    done
                    cat > "$out_dir/summary.json" <<JSON
                    {
                      "verdict": "PASS",
                      "observed_cov": {"mean": 0.1, "max": 0.2, "sample_stdev": 0.01},
                      "cstruct": {"mean": 0.3},
                      "gap": {"mean": -0.2, "max": -0.1},
                      "samples": [
                        {"sample": 1, "sample_dir": "$out_dir/sample-1", "verdict": "PASS", "aggregate_mbps": 500.0, "starved_flow_count": 0},
                        {"sample": 2, "sample_dir": "$out_dir/sample-2", "verdict": "PASS", "aggregate_mbps": 500.0, "starved_flow_count": 0}
                      ]
                    }
                    JSON
                    """
                ),
                encoding="utf-8",
            )
            fake_harness.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            fake_eval.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            fake_curl.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    cat <<'PROM'
                    xpf_userspace_cos_no_owner_binding_drops_total 0
                    xpf_fairness_cos_active_flow_counts_truncated 0
                    xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="2"} 1
                    xpf_fairness_equal_flow_estimate_valid{ifindex="14",queue_id="2"} 1
                    xpf_fairness_equal_flow_sampled_active_workers{ifindex="14",queue_id="2"} 2
                    xpf_fairness_equal_flow_unsampled_active_workers{ifindex="14",queue_id="2"} 0
                    xpf_fairness_equal_flow_target_per_flow_bps{ifindex="14",queue_id="2"} 1000
                    xpf_fairness_equal_flow_observed_bps{ifindex="14",queue_id="2"} 3000
                    xpf_fairness_equal_flow_capped_bps{ifindex="14",queue_id="2"} 2000
                    xpf_fairness_equal_flow_suppressed_bps{ifindex="14",queue_id="2"} 1000
                    xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="14",queue_id="2"} 0.3333333333
                    xpf_fairness_equal_flow_worker_observed_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                    xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                    xpf_fairness_equal_flow_worker_cap_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                    xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="14",queue_id="2",worker_id="0"} 0
                    xpf_fairness_equal_flow_worker_observed_bps{ifindex="14",queue_id="2",worker_id="1"} 2000
                    xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="14",queue_id="2",worker_id="1"} 2000
                    xpf_fairness_equal_flow_worker_cap_bps{ifindex="14",queue_id="2",worker_id="1"} 1000
                    xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="14",queue_id="2",worker_id="1"} 1000
                    PROM
                    """
                ),
                encoding="utf-8",
            )
            for path in (fake_wrapper, fake_harness, fake_eval, fake_curl):
                path.chmod(0o755)

            env = {
                **os.environ,
                # #8136: this invokes the REAL harness against a FAKE target, so
                # #8040's live target-service precheck is inapplicable by
                # construction — it probes for listeners on the CoS ports and an
                # incus handle for the target, neither of which a fixture has.
                # The harness defines SKIP_TARGET_PRECHECK for exactly this; the
                # test predates the precheck and had been failing invisibly
                # since, because nothing ran this file.
                # #11769 added a preflight that confirms the sourced cluster
                # LAN generator and active-flow metric before sweeping.
                "SKIP_TARGET_PRECHECK": "1",
                "IPERF_LAUNCH_ARG_2": "loss:cluster-userspace-host",
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "ARTIFACT_ROOT": str(out_root),
                "CAPTURE_DATAPLANE": "0",
                "CLASS_FILTER": "q2",
                "COS_IFINDEX": "14",
                "WRAPPER": str(fake_wrapper),
                "HARNESS": str(fake_harness),
                "FAIRNESS_EVAL": str(fake_eval),
                "WARMUP": "0",
                "EQUAL_FLOW_ESTIMATOR_WINDOW_SECS": "0",
                "FINAL_BURST": "0",
            }
            result = subprocess.run(
                [str(CLASS_SWEEP_PATH)],
                capture_output=True,
                text=True,
                check=False,
                env=env,
                timeout=5,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            summary_lines = (out_root / "summary.tsv").read_text(encoding="utf-8").splitlines()
            self.assertIn("avg_rate_utilization", summary_lines[0])
            self.assertEqual(len(summary_lines), 2)
            row = summary_lines[1].split("\t")
            self.assertEqual(row[0], "q2-iperf-1g")
            self.assertEqual(row[10], "0.5")
            equal_flow_lines = (
                out_root / "equal-flow-summary.tsv"
            ).read_text(encoding="utf-8").splitlines()
            self.assertIn("target_per_flow_bps_mean", equal_flow_lines[0])
            equal_flow_row = equal_flow_lines[1].split("\t")
            self.assertEqual(equal_flow_row[0], "q2-iperf-1g")
            self.assertEqual(equal_flow_row[6], "1")
            self.assertEqual(equal_flow_row[7], "1000.0")
            self.assertTrue((out_root / "q2-iperf-1g" / "equal-flow" / "metrics-raw.prom").exists())
            self.assertTrue((out_root / "q2-iperf-1g" / "equal-flow" / "summary.tsv").exists())

    def test_class_sweep_equal_flow_failure_reports_infra_exit_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_wrapper = tmp_path / "fake-wrapper.sh"
            fake_harness = tmp_path / "fake-harness.sh"
            fake_eval = tmp_path / "fake-eval"
            fake_curl = tmp_path / "curl"
            out_root = tmp_path / "sweep"
            fake_wrapper.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    out_dir=
                    while [[ $# -gt 0 ]]; do
                        case "$1" in
                            --out-dir) out_dir=$2; shift 2 ;;
                            --) shift; break ;;
                            *) shift ;;
                        esac
                    done
                    capture_file="$(dirname "$out_dir")/equal-flow/metrics-raw.prom"
                    for _ in {1..100}; do
                        if grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file" 2>/dev/null; then
                            break
                        fi
                        sleep 0.02
                    done
                    if ! grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file"; then
                        echo "class-sweep fixture did not observe a complete equal-flow scrape" >&2
                        exit 1
                    fi
                    ts=$(($(date +%s) - 5))
                    sample_dir="$out_dir/sample-1"
                    mkdir -p "$sample_dir/artifacts"
                    cat > "$sample_dir/artifacts/iperf-single.json" <<JSON
                    {"start":{"timestamp":{"timesecs":$ts},"test_start":{"duration":120}}}
                    JSON
                    cat > "$out_dir/summary.json" <<JSON
                    {
                      "verdict": "PASS",
                      "observed_cov": {"mean": 0.1, "max": 0.2, "sample_stdev": 0.01},
                      "cstruct": {"mean": 0.3},
                      "gap": {"mean": -0.2, "max": -0.1},
                      "samples": [
                        {"sample": 1, "sample_dir": "$sample_dir", "verdict": "PASS", "aggregate_mbps": 8000.0, "starved_flow_count": 0}
                      ]
                    }
                    JSON
                    exit 0
                    """
                ),
                encoding="utf-8",
            )
            fake_harness.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            fake_eval.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            fake_curl.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    set -euo pipefail
                    cat <<'PROM'
                    xpf_userspace_cos_no_owner_binding_drops_total 0
                    xpf_fairness_cos_active_flow_counts_truncated 0
                    xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="2"} 1
                    xpf_fairness_equal_flow_estimate_valid{ifindex="14",queue_id="2"} 1
                    xpf_fairness_equal_flow_sampled_active_workers{ifindex="14",queue_id="2"} 1.5
                    xpf_fairness_equal_flow_unsampled_active_workers{ifindex="14",queue_id="2"} 0
                    xpf_fairness_equal_flow_target_per_flow_bps{ifindex="14",queue_id="2"} 1000
                    xpf_fairness_equal_flow_observed_bps{ifindex="14",queue_id="2"} 3000
                    xpf_fairness_equal_flow_capped_bps{ifindex="14",queue_id="2"} 2000
                    xpf_fairness_equal_flow_suppressed_bps{ifindex="14",queue_id="2"} 1000
                    xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="14",queue_id="2"} 0.3333333333
                    PROM
                    """
                ),
                encoding="utf-8",
            )
            for path in (fake_wrapper, fake_harness, fake_eval, fake_curl):
                path.chmod(0o755)

            env = {
                **os.environ,
                # #8136: this invokes the REAL harness against a FAKE target, so
                # #8040's live target-service precheck is inapplicable by
                # construction — it probes for listeners on the CoS ports and an
                # incus handle for the target, neither of which a fixture has.
                # The harness defines SKIP_TARGET_PRECHECK for exactly this; the
                # test predates the precheck and had been failing invisibly
                # since, because nothing ran this file.
                "IPERF_LAUNCH_ARG_2": "loss:cluster-userspace-host",
                "SKIP_TARGET_PRECHECK": "1",
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "ARTIFACT_ROOT": str(out_root),
                "CAPTURE_DATAPLANE": "0",
                "CLASS_FILTER": "q2",
                "COS_IFINDEX": "14",
                "WRAPPER": str(fake_wrapper),
                "HARNESS": str(fake_harness),
                "FAIRNESS_EVAL": str(fake_eval),
                "WARMUP": "0",
                "EQUAL_FLOW_ESTIMATOR_WINDOW_SECS": "0",
                "FINAL_BURST": "0",
            }
            result = subprocess.run(
                [str(CLASS_SWEEP_PATH)],
                capture_output=True,
                text=True,
                check=False,
                env=env,
                timeout=5,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("sampled_active_workers must be a non-negative integer", result.stderr)
            summary_lines = (out_root / "summary.tsv").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(summary_lines), 2)
            row = summary_lines[1].split("\t")
            self.assertEqual(row[0], "q2-iperf-1g")
            self.assertEqual(row[4], "2")
            self.assertEqual(row[5], "ERROR")

    def _run_class_sweep_fixture(
        self,
        tmp_path: Path,
        fake_curl_body: str,
        *,
        wrapper_sentinel: Path | None = None,
        wrapper_body: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path]:
        fake_wrapper = tmp_path / "fake-wrapper.sh"
        fake_harness = tmp_path / "fake-harness.sh"
        fake_eval = tmp_path / "fake-eval"
        fake_curl = tmp_path / "curl"
        out_root = tmp_path / "sweep"
        if wrapper_body is None:
            sentinel_line = f'touch "{wrapper_sentinel}"\n' if wrapper_sentinel is not None else ""
            wrapper_body = textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                set -euo pipefail
                {sentinel_line}out_dir=
                while [[ $# -gt 0 ]]; do
                    case "$1" in
                        --out-dir) out_dir=$2; shift 2 ;;
                        --) shift; break ;;
                        *) shift ;;
                    esac
                done
                capture_file="$(dirname "$out_dir")/equal-flow/metrics-raw.prom"
                for _ in {{1..100}}; do
                    if grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file" 2>/dev/null; then
                        break
                    fi
                    sleep 0.02
                done
                ts=$(($(date +%s) - 5))
                sample_dir="$out_dir/sample-1"
                mkdir -p "$sample_dir/artifacts"
                cat > "$sample_dir/artifacts/iperf-single.json" <<JSON
                {{"start":{{"timestamp":{{"timesecs":$ts}},"test_start":{{"duration":120}}}}}}
                JSON
                cat > "$out_dir/summary.json" <<JSON
                {{
                  "verdict": "PASS",
                  "observed_cov": {{"mean": 0.1, "max": 0.2, "sample_stdev": 0.01}},
                  "cstruct": {{"mean": 0.3}},
                  "gap": {{"mean": -0.2, "max": -0.1}},
                  "samples": [
                    {{"sample": 1, "sample_dir": "$sample_dir", "verdict": "PASS", "aggregate_mbps": 500.0, "starved_flow_count": 0}}
                  ]
                }}
                JSON
                exit 0
                """
            )
        fake_wrapper.write_text(wrapper_body, encoding="utf-8")
        fake_harness.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        fake_eval.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        fake_curl.write_text(fake_curl_body, encoding="utf-8")
        for path in (fake_wrapper, fake_harness, fake_eval, fake_curl):
            path.chmod(0o755)
        env = {
            **os.environ,
            "SKIP_TARGET_PRECHECK": "1",
            "IPERF_LAUNCH_ARG_2": "loss:cluster-userspace-host",
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "ARTIFACT_ROOT": str(out_root),
            "CAPTURE_DATAPLANE": "0",
            "CLASS_FILTER": "q2",
            "COS_IFINDEX": "14",
            "WRAPPER": str(fake_wrapper),
            "HARNESS": str(fake_harness),
            "FAIRNESS_EVAL": str(fake_eval),
            "WARMUP": "0",
            "EQUAL_FLOW_ESTIMATOR_WINDOW_SECS": "0",
            "FINAL_BURST": "0",
        }
        # #19004 parity: never inherit caller cluster-env pins into hermetic sweep fixtures.
        env.pop("BPFRX_CLUSTER_ENV", None)
        env.pop("_XPF_CLUSTER_ENV_FILE", None)
        result = subprocess.run(
            [str(CLASS_SWEEP_PATH)],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=10,
        )
        return result, out_root

    def test_class_sweep_idle_preflight_passes_without_active_flow_rows_19113(self) -> None:
        # #19113: on a real 0-packet idle cluster (including right after
        # apply-cos-config.sh), status.CoSInterfaces is [] and
        # status.CoSActiveFlowCounts is [], so preflight sees ZERO per-ifindex
        # rows — only the two unconditionally-emitted userspace-dp CoS/fairness
        # collector series. Per-ifindex CoS and active_flow_count rows appear
        # only once sweep traffic starts.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            call_count = tmp_path / "curl-calls"
            fake_curl_body = textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                set -euo pipefail
                n=0
                [[ -f "{call_count}" ]] && n=$(<"{call_count}")
                n=$((n + 1))
                printf '%s' "$n" >"{call_count}"
                cat <<'PROM'
                # HELP xpf_userspace_cos_no_owner_binding_drops_total Cross-worker CoS drops
                xpf_userspace_cos_no_owner_binding_drops_total 0
                # HELP xpf_fairness_cos_active_flow_counts_truncated Truncation gauge
                xpf_fairness_cos_active_flow_counts_truncated 0
                PROM
                if (( n > 1 )); then
                    cat <<'PROM'
                xpf_userspace_cos_waterfill_epochs_total{{ifindex="14"}} 1
                xpf_userspace_cos_flow_fair_flows_active{{ifindex="14",queue_id="2"}} 12
                xpf_userspace_cos_active_flow_count{{ifindex="14",queue_id="2",worker_id="0"}} 12
                xpf_fairness_equal_flow_estimate_valid{{ifindex="14",queue_id="2"}} 1
                xpf_fairness_equal_flow_sampled_active_workers{{ifindex="14",queue_id="2"}} 1
                xpf_fairness_equal_flow_unsampled_active_workers{{ifindex="14",queue_id="2"}} 0
                xpf_fairness_equal_flow_target_per_flow_bps{{ifindex="14",queue_id="2"}} 1000
                xpf_fairness_equal_flow_observed_bps{{ifindex="14",queue_id="2"}} 1000
                xpf_fairness_equal_flow_capped_bps{{ifindex="14",queue_id="2"}} 1000
                xpf_fairness_equal_flow_suppressed_bps{{ifindex="14",queue_id="2"}} 0
                xpf_fairness_equal_flow_throughput_loss_ratio{{ifindex="14",queue_id="2"}} 0
                xpf_fairness_equal_flow_worker_observed_bps{{ifindex="14",queue_id="2",worker_id="0"}} 1000
                xpf_fairness_equal_flow_worker_observed_per_flow_bps{{ifindex="14",queue_id="2",worker_id="0"}} 1000
                xpf_fairness_equal_flow_worker_cap_bps{{ifindex="14",queue_id="2",worker_id="0"}} 1000
                xpf_fairness_equal_flow_worker_suppressed_bps{{ifindex="14",queue_id="2",worker_id="0"}} 0
                PROM
                fi
                """
            )
            result, _ = self._run_class_sweep_fixture(tmp_path, fake_curl_body)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("COS_GATE fairness-cos-class-sweep PASS reason=--", result.stdout)
            self.assertGreaterEqual(int(call_count.read_text(encoding="utf-8")), 2)

    def test_class_sweep_preflight_voids_on_unreachable_metrics_endpoint_19113(self) -> None:
        for label, body in (
            ("curl-error", "#!/usr/bin/env bash\nexit 7\n"),
            ("empty-body", "#!/usr/bin/env bash\nexit 0\n"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                sentinel = tmp_path / "wrapper-ran"
                result, _ = self._run_class_sweep_fixture(
                    tmp_path, body, wrapper_sentinel=sentinel
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(
                    "COS_GATE fairness-cos-class-sweep VOID reason=metrics-endpoint-unreachable",
                    result.stdout,
                )
                self.assertFalse(sentinel.exists(), "wrapper ran despite unreachable metrics endpoint")

    def test_class_sweep_preflight_voids_when_cos_collector_metrics_absent_19113(self) -> None:
        # Both unconditional userspace-dp CoS/fairness collector series are
        # required; missing either (e.g. helper down or non-userspace build)
        # must VOID preflight with reason=cos-metrics-absent before traffic.
        for label, prom_body in (
            ("helper-down-only-go", "go_goroutines 42\n"),
            ("missing-trunc-gauge", "xpf_userspace_cos_no_owner_binding_drops_total 0\n"),
            ("missing-drops-counter", "xpf_fairness_cos_active_flow_counts_truncated 0\n"),
            (
                "help-comments-only",
                "# HELP xpf_userspace_cos_no_owner_binding_drops_total x\n"
                "# HELP xpf_fairness_cos_active_flow_counts_truncated x\n",
            ),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                sentinel = tmp_path / "wrapper-ran"
                fake_curl_body = (
                    "#!/usr/bin/env bash\nset -euo pipefail\ncat <<'PROM'\n"
                    f"{prom_body}PROM\n"
                )
                result, _ = self._run_class_sweep_fixture(
                    tmp_path, fake_curl_body, wrapper_sentinel=sentinel
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(
                    "COS_GATE fairness-cos-class-sweep VOID reason=cos-metrics-absent",
                    result.stdout,
                )
                self.assertFalse(sentinel.exists(), "wrapper ran despite absent CoS collector metrics")

    def test_class_sweep_voids_when_cos_ifindex_absent_under_traffic_19113(self) -> None:
        # Preflight passes on unconditional idle metrics, traffic runs, yet live
        # scrapes carry per-ifindex CoS metrics ONLY for wrong ifindex="140"
        # (decoy for ifindex="14"). Post-traffic check must VOID cos-metrics-absent.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_curl_body = textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                cat <<'PROM'
                xpf_userspace_cos_no_owner_binding_drops_total 0
                xpf_fairness_cos_active_flow_counts_truncated 0
                xpf_userspace_cos_waterfill_epochs_total{ifindex="140"} 1
                xpf_userspace_cos_active_flow_count{ifindex="140",queue_id="2",worker_id="0"} 12
                xpf_fairness_equal_flow_estimate_valid{ifindex="14",queue_id="2"} 1
                xpf_fairness_equal_flow_sampled_active_workers{ifindex="14",queue_id="2"} 1
                xpf_fairness_equal_flow_unsampled_active_workers{ifindex="14",queue_id="2"} 0
                xpf_fairness_equal_flow_target_per_flow_bps{ifindex="14",queue_id="2"} 1000
                xpf_fairness_equal_flow_observed_bps{ifindex="14",queue_id="2"} 1000
                xpf_fairness_equal_flow_capped_bps{ifindex="14",queue_id="2"} 1000
                xpf_fairness_equal_flow_suppressed_bps{ifindex="14",queue_id="2"} 0
                xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="14",queue_id="2"} 0
                xpf_fairness_equal_flow_worker_observed_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                xpf_fairness_equal_flow_worker_cap_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="14",queue_id="2",worker_id="0"} 0
                PROM
                """
            )
            result, _ = self._run_class_sweep_fixture(tmp_path, fake_curl_body)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("CoS metric family absent under traffic", result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep VOID reason=cos-metrics-absent",
                result.stdout,
            )

    def test_class_sweep_voids_when_active_flow_rows_missing_under_traffic_19113(self) -> None:
        # Preflight passes, traffic runs, per-ifindex CoS telemetry is present
        # for ifindex=14, yet live scrapes have NO valid xpf_userspace_cos_active_flow_count
        # for exact (ifindex=14, queue_id=2) — decoys for ifindex=140, queue_id=20,
        # queue_id=6, and malformed/value-less sample lines must all be rejected.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_curl_body = textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                cat <<'PROM'
                xpf_userspace_cos_no_owner_binding_drops_total 0
                xpf_fairness_cos_active_flow_counts_truncated 0
                xpf_userspace_cos_waterfill_epochs_total{ifindex="14"} 1
                xpf_userspace_cos_flow_fair_flows_active{ifindex="14",queue_id="2"} 0
                xpf_userspace_cos_active_flow_count{ifindex="140",queue_id="2",worker_id="0"} 4
                xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="20",worker_id="0"} 4
                xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="6",worker_id="0"} 4
                xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="2"} notanumber
                xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="2"
                xpf_fairness_equal_flow_estimate_valid{ifindex="14",queue_id="2"} 1
                xpf_fairness_equal_flow_sampled_active_workers{ifindex="14",queue_id="2"} 1
                xpf_fairness_equal_flow_unsampled_active_workers{ifindex="14",queue_id="2"} 0
                xpf_fairness_equal_flow_target_per_flow_bps{ifindex="14",queue_id="2"} 1000
                xpf_fairness_equal_flow_observed_bps{ifindex="14",queue_id="2"} 1000
                xpf_fairness_equal_flow_capped_bps{ifindex="14",queue_id="2"} 1000
                xpf_fairness_equal_flow_suppressed_bps{ifindex="14",queue_id="2"} 0
                xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="14",queue_id="2"} 0
                xpf_fairness_equal_flow_worker_observed_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                xpf_fairness_equal_flow_worker_cap_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
                xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="14",queue_id="2",worker_id="0"} 0
                PROM
                """
            )
            result, out_root = self._run_class_sweep_fixture(tmp_path, fake_curl_body)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("no active-flow metric rows observed under traffic", result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep VOID reason=no-active-flow-rows-under-traffic",
                result.stdout,
            )
            summary_lines = (out_root / "summary.tsv").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(summary_lines), 2)
            row = summary_lines[1].split("\t")
            self.assertEqual(row[0], "q2-iperf-1g")
            self.assertEqual(row[4], "2")
            self.assertEqual(row[5], "ERROR")

    def test_class_sweep_wrapper_failure_attribution_19113(self) -> None:
        # 1. Pre-traffic wrapper infra error (e.g. dead iperf3 target) must NOT
        #    be masked as reason=no-active-flow-rows-under-traffic.
        # 2. Live fairness-harness exit-2 reporting missing CoS active-flow rows
        #    alongside a populated scrape MUST surface no-active-flow-rows-under-traffic.
        idle_curl = textwrap.dedent(
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            cat <<'PROM'
            xpf_userspace_cos_no_owner_binding_drops_total 0
            xpf_fairness_cos_active_flow_counts_truncated 0
            xpf_userspace_cos_waterfill_epochs_total{ifindex="14"} 1
            PROM
            """
        )
        with self.subTest(case="pretraffic-target-error"), tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            failing_wrapper = textwrap.dedent(
                """\
                #!/usr/bin/env bash
                echo "iperf3: unable to connect to server: Connection refused" >&2
                exit 2
                """
            )
            result, _ = self._run_class_sweep_fixture(
                tmp_path, idle_curl, wrapper_body=failing_wrapper
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("iperf3: unable to connect", result.stderr)
            self.assertNotIn("reason=no-active-flow-rows-under-traffic", result.stdout)
            self.assertIn("COS_GATE fairness-cos-class-sweep VOID reason=", result.stdout)

        with self.subTest(case="live-harness-missing-active-flow-rows"), tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness_void_wrapper = textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                out_dir=
                while [[ $# -gt 0 ]]; do
                    case "$1" in
                        --out-dir) out_dir=$2; shift 2 ;;
                        --) shift; break ;;
                        *) shift ;;
                    esac
                done
                capture_file="$(dirname "$out_dir")/equal-flow/metrics-raw.prom"
                for _ in {1..100}; do
                    if grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file" 2>/dev/null; then
                        break
                    fi
                    sleep 0.02
                done
                mkdir -p "$out_dir/sample-1"
                echo "fairness-harness: no CoS active-flow metric rows for ifindex 14 queue 2 from http://127.0.0.1:8080/metrics" \
                    > "$out_dir/sample-1/stderr.log"
                echo "fairness-multi-sample: sample 1 harness exited 2; see $out_dir/sample-1" >&2
                exit 2
                """
            )
            result, _ = self._run_class_sweep_fixture(
                tmp_path, idle_curl, wrapper_body=harness_void_wrapper
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep VOID reason=no-active-flow-rows-under-traffic",
                result.stdout,
            )

    def test_equal_flow_capture_reduces_complete_target_rows(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 2
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_target_per_flow_bps{ifindex="5",queue_id="6"} 100
            xpf_fairness_equal_flow_observed_bps{ifindex="5",queue_id="6"} 300
            xpf_fairness_equal_flow_capped_bps{ifindex="5",queue_id="6"} 200
            xpf_fairness_equal_flow_suppressed_bps{ifindex="5",queue_id="6"} 100
            xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="5",queue_id="6"} 0.333333
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="0"} 100
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="0"} 100
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="0"} 100
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="0"} 0
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="1"} 200
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="1"} 200
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="1"} 100
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="1"} 100
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, empty, errors = fairness_equal_flow_capture.split_scrapes(raw)
        self.assertEqual(empty, [])
        self.assertEqual(errors, [])
        reduced = fairness_equal_flow_capture.reduce_scrapes(scrapes, "5", "6")
        self.assertEqual(reduced["complete_scrape_count"], 1)
        self.assertEqual(reduced["latest"]["worker_count"], 2)
        self.assertEqual(reduced["series"]["suppressed_bps"]["mean"], 100)

    def test_equal_flow_capture_filters_to_sample_steady_windows(self) -> None:
        def metric_block(timestamp: int, observed_bps: int) -> str:
            return textwrap.dedent(
                f"""\
                # xpf_fairness_scrape_begin timestamp={timestamp}
                xpf_fairness_equal_flow_estimate_valid{{ifindex="5",queue_id="6"}} 1
                xpf_fairness_equal_flow_sampled_active_workers{{ifindex="5",queue_id="6"}} 1
                xpf_fairness_equal_flow_unsampled_active_workers{{ifindex="5",queue_id="6"}} 0
                xpf_fairness_equal_flow_target_per_flow_bps{{ifindex="5",queue_id="6"}} 100
                xpf_fairness_equal_flow_observed_bps{{ifindex="5",queue_id="6"}} {observed_bps}
                xpf_fairness_equal_flow_capped_bps{{ifindex="5",queue_id="6"}} 100
                xpf_fairness_equal_flow_suppressed_bps{{ifindex="5",queue_id="6"}} {observed_bps - 100}
                xpf_fairness_equal_flow_throughput_loss_ratio{{ifindex="5",queue_id="6"}} 0.5
                xpf_fairness_equal_flow_worker_observed_bps{{ifindex="5",queue_id="6",worker_id="0"}} {observed_bps}
                xpf_fairness_equal_flow_worker_observed_per_flow_bps{{ifindex="5",queue_id="6",worker_id="0"}} {observed_bps}
                xpf_fairness_equal_flow_worker_cap_bps{{ifindex="5",queue_id="6",worker_id="0"}} 100
                xpf_fairness_equal_flow_worker_suppressed_bps{{ifindex="5",queue_id="6",worker_id="0"}} {observed_bps - 100}
                # xpf_fairness_scrape_end timestamp={timestamp}
                """
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample-1"
            artifact_dir = sample_dir / "artifacts"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "iperf-single.json").write_text(
                json.dumps(
                    {
                        "start": {
                            "timestamp": {"timesecs": 100},
                            "test_start": {"duration": 20},
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary_path = tmp_path / "summary.json"
            summary_path.write_text(
                json.dumps({"samples": [{"sample": 1, "sample_dir": str(sample_dir)}]}) + "\n",
                encoding="utf-8",
            )
            raw = metric_block(103, 1000) + metric_block(106, 3000) + metric_block(119, 9000)

            scrapes, empty, errors = fairness_equal_flow_capture.split_scrapes(raw)
            self.assertEqual(empty, [])
            self.assertEqual(errors, [])
            windows = fairness_equal_flow_capture.load_steady_windows(
                summary_path,
                warmup_secs=5,
                estimator_window_secs=0,
                final_burst_secs=1,
            )
            filtered = fairness_equal_flow_capture.filter_scrapes_to_steady_windows(
                scrapes,
                windows,
            )
            self.assertEqual([row["timestamp"] for row in filtered], ["106"])
            reduced = fairness_equal_flow_capture.reduce_scrapes(filtered, "5", "6")
            self.assertEqual(reduced["series"]["observed_bps"]["mean"], 3000)

    def test_equal_flow_capture_applies_estimator_window_flush(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample-1"
            artifact_dir = sample_dir / "artifacts"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "iperf-single.json").write_text(
                json.dumps(
                    {
                        "start": {
                            "timestamp": {"timesecs": 100},
                            "test_start": {"duration": 75},
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary_path = tmp_path / "summary.json"
            summary_path.write_text(
                json.dumps({"samples": [{"sample": 1, "sample_dir": str(sample_dir)}]}) + "\n",
                encoding="utf-8",
            )

            windows = fairness_equal_flow_capture.load_steady_windows(
                summary_path,
                warmup_secs=5,
                estimator_window_secs=30,
                final_burst_secs=1,
            )
            self.assertEqual(windows[0]["start_epoch"], 135)
            self.assertEqual(windows[0]["end_epoch"], 174)

            raw = (
                "# xpf_fairness_scrape_begin timestamp=134\n"
                "# xpf_fairness_scrape_end timestamp=134\n"
                "# xpf_fairness_scrape_begin timestamp=135\n"
                "# xpf_fairness_scrape_end timestamp=135\n"
                "# xpf_fairness_scrape_begin timestamp=174\n"
                "# xpf_fairness_scrape_end timestamp=174\n"
            )
            scrapes, _, _ = fairness_equal_flow_capture.split_scrapes(raw)
            filtered = fairness_equal_flow_capture.filter_scrapes_to_steady_windows(
                scrapes,
                windows,
            )
            self.assertEqual([row["timestamp"] for row in filtered], ["135"])

    def test_equal_flow_capture_rejects_too_short_for_estimator_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample-1"
            artifact_dir = sample_dir / "artifacts"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "iperf-single.json").write_text(
                json.dumps(
                    {
                        "start": {
                            "timestamp": {"timesecs": 100},
                            "test_start": {"duration": 36},
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary_path = tmp_path / "summary.json"
            summary_path.write_text(
                json.dumps({"samples": [{"sample": 1, "sample_dir": str(sample_dir)}]}) + "\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                fairness_equal_flow_capture.CaptureError,
                r"duration 36s <= warmup 5s \+ estimator-window 30s \+ final-burst 1s",
            ):
                fairness_equal_flow_capture.load_steady_windows(
                    summary_path,
                    warmup_secs=5,
                    estimator_window_secs=30,
                    final_burst_secs=1,
                )

    def test_equal_flow_capture_includes_exact_steady_start_boundary(self) -> None:
        def metric_block(timestamp: int, observed_bps: int) -> str:
            return textwrap.dedent(
                f"""\
                # xpf_fairness_scrape_begin timestamp={timestamp}
                xpf_fairness_equal_flow_estimate_valid{{ifindex="5",queue_id="6"}} 1
                xpf_fairness_equal_flow_sampled_active_workers{{ifindex="5",queue_id="6"}} 1
                xpf_fairness_equal_flow_unsampled_active_workers{{ifindex="5",queue_id="6"}} 0
                xpf_fairness_equal_flow_target_per_flow_bps{{ifindex="5",queue_id="6"}} 100
                xpf_fairness_equal_flow_observed_bps{{ifindex="5",queue_id="6"}} {observed_bps}
                xpf_fairness_equal_flow_capped_bps{{ifindex="5",queue_id="6"}} 100
                xpf_fairness_equal_flow_suppressed_bps{{ifindex="5",queue_id="6"}} {observed_bps - 100}
                xpf_fairness_equal_flow_throughput_loss_ratio{{ifindex="5",queue_id="6"}} 0.5
                xpf_fairness_equal_flow_worker_observed_bps{{ifindex="5",queue_id="6",worker_id="0"}} {observed_bps}
                xpf_fairness_equal_flow_worker_observed_per_flow_bps{{ifindex="5",queue_id="6",worker_id="0"}} {observed_bps}
                xpf_fairness_equal_flow_worker_cap_bps{{ifindex="5",queue_id="6",worker_id="0"}} 100
                xpf_fairness_equal_flow_worker_suppressed_bps{{ifindex="5",queue_id="6",worker_id="0"}} {observed_bps - 100}
                # xpf_fairness_scrape_end timestamp={timestamp}
                """
            )

        raw = metric_block(104, 1000) + metric_block(105, 2000) + metric_block(119, 9000)
        scrapes, _, _ = fairness_equal_flow_capture.split_scrapes(raw)
        filtered = fairness_equal_flow_capture.filter_scrapes_to_steady_windows(
            scrapes,
            [{"start_epoch": 105, "end_epoch": 119}],
        )
        self.assertEqual([row["timestamp"] for row in filtered], ["105"])

    def test_equal_flow_capture_rejects_fractional_second_args(self) -> None:
        with self.assertRaises(argparse.ArgumentTypeError):
            fairness_equal_flow_capture.parse_nonnegative_seconds_arg("0.5")

    def test_equal_flow_capture_selects_mixed_artifact_role_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample-1"
            artifact_dir = sample_dir / "artifacts"
            artifact_dir.mkdir(parents=True)
            for name, start in (("iperf-primary.json", 100), ("iperf-mixed.json", 200)):
                (artifact_dir / name).write_text(
                    json.dumps(
                        {
                            "start": {
                                "timestamp": {"timesecs": start},
                                "test_start": {"duration": 20},
                            }
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
            summary_path = tmp_path / "summary.json"
            summary_path.write_text(
                json.dumps({"samples": [{"sample": 1, "sample_dir": str(sample_dir)}]}) + "\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(fairness_equal_flow_capture.CaptureError, "multiple iperf JSON artifacts"):
                fairness_equal_flow_capture.load_steady_windows(
                    summary_path,
                    warmup_secs=5,
                    estimator_window_secs=0,
                    final_burst_secs=1,
                )
            windows = fairness_equal_flow_capture.load_steady_windows(
                summary_path,
                warmup_secs=5,
                estimator_window_secs=0,
                final_burst_secs=1,
                iperf_artifact_role="mixed",
            )
            self.assertEqual(windows[0]["iperf_json"], str(artifact_dir / "iperf-mixed.json"))
            self.assertEqual(windows[0]["start_epoch"], 205)

    def test_equal_flow_capture_single_role_rejects_primary_only_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample-1"
            artifact_dir = sample_dir / "artifacts"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "iperf-primary.json").write_text(
                json.dumps(
                    {
                        "start": {
                            "timestamp": {"timesecs": 100},
                            "test_start": {"duration": 20},
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary_path = tmp_path / "summary.json"
            summary_path.write_text(
                json.dumps({"samples": [{"sample": 1, "sample_dir": str(sample_dir)}]}) + "\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                fairness_equal_flow_capture.CaptureError,
                "missing iperf-single.json for --iperf-artifact-role single",
            ):
                fairness_equal_flow_capture.load_steady_windows(
                    summary_path,
                    warmup_secs=5,
                    estimator_window_secs=0,
                    final_burst_secs=1,
                    iperf_artifact_role="single",
                )

    def test_equal_flow_capture_fails_when_target_class_rows_missing(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="4"} 1
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, _, _ = fairness_equal_flow_capture.split_scrapes(raw)
        with self.assertRaisesRegex(
            fairness_equal_flow_capture.CaptureError,
            "no equal-flow estimator rows for ifindex 5 queue 6",
        ):
            fairness_equal_flow_capture.reduce_scrapes(scrapes, "5", "6")

    def test_equal_flow_capture_fails_when_worker_rows_are_partial(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 2
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_target_per_flow_bps{ifindex="5",queue_id="6"} 100
            xpf_fairness_equal_flow_observed_bps{ifindex="5",queue_id="6"} 300
            xpf_fairness_equal_flow_capped_bps{ifindex="5",queue_id="6"} 200
            xpf_fairness_equal_flow_suppressed_bps{ifindex="5",queue_id="6"} 100
            xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="5",queue_id="6"} 0.333333
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="0"} 100
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="0"} 100
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="0"} 100
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="0"} 0
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, _, _ = fairness_equal_flow_capture.split_scrapes(raw)
        with self.assertRaisesRegex(
            fairness_equal_flow_capture.CaptureError,
            r"worker row count 1 != active workers 2 \(sampled=2, unsampled=0\)",
        ):
            fairness_equal_flow_capture.reduce_scrapes(scrapes, "5", "6")

    def test_equal_flow_capture_fails_on_truncated_marked_scrape(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            """
        )
        with self.assertRaisesRegex(
            fairness_equal_flow_capture.CaptureError,
            "scrape 100 missing end marker",
        ):
            fairness_equal_flow_capture.split_scrapes(raw)

    def test_equal_flow_capture_fails_on_nested_begin_marker(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            # xpf_fairness_scrape_begin timestamp=101
            # xpf_fairness_scrape_end timestamp=101
            """
        )
        with self.assertRaisesRegex(
            fairness_equal_flow_capture.CaptureError,
            "scrape 100 missing end marker before scrape 101",
        ):
            fairness_equal_flow_capture.split_scrapes(raw)

    def test_equal_flow_capture_fails_on_end_without_begin_marker(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        with self.assertRaisesRegex(
            fairness_equal_flow_capture.CaptureError,
            "scrape end marker without begin marker at 100",
        ):
            fairness_equal_flow_capture.split_scrapes(raw)

    def test_equal_flow_capture_fails_when_sampled_workers_is_fractional(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 1.5
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_target_per_flow_bps{ifindex="5",queue_id="6"} 100
            xpf_fairness_equal_flow_observed_bps{ifindex="5",queue_id="6"} 300
            xpf_fairness_equal_flow_capped_bps{ifindex="5",queue_id="6"} 200
            xpf_fairness_equal_flow_suppressed_bps{ifindex="5",queue_id="6"} 100
            xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="5",queue_id="6"} 0.333333
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, _, _ = fairness_equal_flow_capture.split_scrapes(raw)
        with self.assertRaisesRegex(
            fairness_equal_flow_capture.CaptureError,
            "sampled_active_workers must be a non-negative integer",
        ):
            fairness_equal_flow_capture.reduce_scrapes(scrapes, "5", "6")

    def test_equal_flow_capture_reports_empty_scrape_marker(self) -> None:
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            # xpf_fairness_scrape_empty timestamp=100
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        _scrapes, empty, errors = fairness_equal_flow_capture.split_scrapes(raw)
        self.assertEqual(empty, ["100"])
        self.assertEqual(errors, [])

    def run_fake_harness_with_metrics(
        self,
        tmp_path: Path,
        metrics: Path,
        harness_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        sentinel = tmp_path / "curl-called"
        fake_curl = tmp_path / "curl"
        fake_iperf = tmp_path / "fake-iperf"
        fake_eval = tmp_path / "fake-eval"
        fake_curl.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                touch "$CURL_SENTINEL"
                cat "$FAKE_METRICS"
                """
            ),
            encoding="utf-8",
        )
        fake_iperf.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s\\n' "$@" > "$IPERF_ARGV_PATH"
                for _ in {1..100}; do
                    [[ -e "$CURL_SENTINEL" ]] && break
                    sleep 0.02
                done
                sleep 0.1
                printf '{}\\n'
                """
            ),
            encoding="utf-8",
        )
        fake_eval.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                touch "$EVAL_SENTINEL"
                printf '{"verdict":"PASS","observed_cov":0.1,"cstruct":0.2,"gap":-0.1,"aggregate_mbps":1.0,"starved_flow_count":0,"failure_reasons":[],"distribution_a_i":[1],"n_active":1,"saturated":true,"a_i_sum_check_ok":true}\\n'
                """
            ),
            encoding="utf-8",
        )
        for path in (fake_curl, fake_iperf, fake_eval):
            path.chmod(0o755)

        env = {
            **os.environ,
            # #8136: real harness, fake target — see the note above.
            "SKIP_TARGET_PRECHECK": "1",
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "IPERF_BIN": str(fake_iperf),
            "FAIRNESS_EVAL": str(fake_eval),
            "COS_IFINDEX": "5",
            "COS_QUEUE_ID": "6",
            "CURL_SENTINEL": str(sentinel),
            "EVAL_SENTINEL": str(tmp_path / "eval-called"),
            "FAKE_METRICS": str(metrics),
            "IPERF_ARGV_PATH": str(tmp_path / "iperf-argv.txt"),
            "ARTIFACT_DIR": str(tmp_path / "artifacts"),
        }
        if harness_args is None:
            harness_args = [
                "127.0.0.1",
                "5203",
                "1",
                "1",
                "",
                "http://example.invalid/metrics",
            ]
        return subprocess.run(
            [str(HARNESS_PATH), *harness_args],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=5,
        )

    def test_cli_times_out_harness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    sleep 2
                    """
                ),
                encoding="utf-8",
            )
            harness.chmod(0o755)
            out_dir = tmp_path / "out"
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--per-run-timeout-sec",
                    "1",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("timed out", result.stderr)
            command = json.loads((out_dir / "sample-1" / "command.json").read_text(encoding="utf-8"))
            self.assertTrue(command["timed_out"])

    def test_cli_timeout_kills_process_group(self) -> None:
        # Verify that process-group kill cleans up descendant processes, not just the shell.
        # The harness spawns a background child that writes a sentinel file after 3 s.
        # With a 1-second timeout the wrapper should kill the whole group before
        # the sentinel is written; the sentinel must be absent after the run.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sentinel = tmp_path / "child_ran"
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                textwrap.dedent(
                    f"""\
                    #!/usr/bin/env bash
                    (sleep 3 && touch {sentinel}) &
                    sleep 3
                    """
                ),
                encoding="utf-8",
            )
            harness.chmod(0o755)
            out_dir = tmp_path / "out"
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--per-run-timeout-sec",
                    "1",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("timed out", result.stderr)
            # Poll for up to 2s to confirm the sentinel is never written.
            # SIGKILL is unblockable so it cannot appear after killpg completes,
            # but poll briefly to catch any kernel-scheduling latency.
            sentinel_written = False
            for _ in range(4):
                if sentinel.exists():
                    sentinel_written = True
                    break
                time.sleep(0.5)
            self.assertFalse(sentinel_written, "descendant child was not killed by process-group kill")

    def test_cli_timeout_after_leader_exit_does_not_hang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    (sleep 10 && echo child-still-running) &
                    exit 0
                    """
                ),
                encoding="utf-8",
            )
            harness.chmod(0o755)
            out_dir = tmp_path / "out"
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--per-run-timeout-sec",
                    "1",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=4,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("timed out", result.stderr)
            command = json.loads((out_dir / "sample-1" / "command.json").read_text(encoding="utf-8"))
            self.assertTrue(command["timed_out"])

    def test_cli_rejects_samples_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            harness.chmod(0o755)
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "1",
                    "--out-dir",
                    str(tmp_path / "out"),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("--samples must be >= 2", result.stderr)

    def test_cli_rejects_harness_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text(
                "#!/usr/bin/env bash\necho before-error\nexit 2\n",
                encoding="utf-8",
            )
            harness.chmod(0o755)
            out_dir = tmp_path / "out"
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("harness exited 2", result.stderr)
            self.assertIn(
                "before-error",
                (out_dir / "sample-1" / "stdout.log").read_text(encoding="utf-8"),
            )

    def test_cli_rejects_existing_out_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            harness = tmp_path / "fake-harness.sh"
            harness.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            harness.chmod(0o755)
            out_dir = tmp_path / "out"
            out_dir.mkdir()
            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--samples",
                    "2",
                    "--out-dir",
                    str(out_dir),
                    "--harness",
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(result.returncode, 2)
            self.assertIn("--out-dir already exists", result.stderr)

    def _run_harness_precheck_with_stub(
        self,
        tmp_path: Path,
        harness_args: list[str],
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path]:
        # #13068 (D10-13): exercise the real #8040 precheck hermetically.
        # fairness-harness.sh resolves target-services.sh next to its own
        # file, so a temp-dir copy of the harness with a recording stub
        # aborts at the gate without touching the network or the lab
        # target. The stub fails the check, so the harness must exit 1
        # right there, before any traffic or lock is taken.
        harness_copy = tmp_path / "fairness-harness.sh"
        harness_copy.write_text(HARNESS_PATH.read_text(encoding="utf-8"), encoding="utf-8")
        harness_copy.chmod(0o755)
        # #13070 made the harness source its sibling cos-apply-lib.sh (the
        # shared CoS port grid) at startup. Without the sibling the copy dies
        # on the `source` line before the precheck, so the stub log is never
        # written and the cell reports FileNotFoundError instead of its verdict.
        cos_lib = HARNESS_PATH.with_name("cos-apply-lib.sh")
        (tmp_path / cos_lib.name).write_text(cos_lib.read_text(encoding="utf-8"), encoding="utf-8")
        # #11769 made the harness also source its sibling cluster-env.sh
        # (TARGET defaults to IPERF_TARGET4). Without that sibling the
        # copy dies on the `source` line before the precheck, so the stub
        # log is never written. Copy it beside the harness like cos_lib.
        cluster_env = HARNESS_PATH.with_name("cluster-env.sh")
        (tmp_path / cluster_env.name).write_text(
            cluster_env.read_text(encoding="utf-8"), encoding="utf-8"
        )
        stub_log = tmp_path / "precheck.log"
        stub = tmp_path / "target-services.sh"
        stub.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                printf '%s\\n' "$@" >> "$PRECHECK_LOG"
                exit 1
                """
            ),
            encoding="utf-8",
        )
        stub.chmod(0o755)
        # A recording iperf3 first on PATH (AE on #18738): the gate must stop
        # the harness BEFORE any traffic. A precheck that fails open (`|| true`)
        # still exits 1 later, so the exit code alone cannot see it; this does.
        bindir = tmp_path / "bin"
        bindir.mkdir()
        self.iperf3_log = tmp_path / "iperf3-calls.log"
        iperf3 = bindir / "iperf3"
        iperf3.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                printf '%s\\n' "$*" >> "$IPERF3_LOG"
                exit 1
                """
            ),
            encoding="utf-8",
        )
        iperf3.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k != "SKIP_TARGET_PRECHECK"}
        env["PROJECT_ROOT"] = str(HARNESS_PATH.parents[2])
        env["PRECHECK_LOG"] = str(stub_log)
        env["IPERF3_LOG"] = str(self.iperf3_log)
        env["PATH"] = f"{bindir}{os.pathsep}{env.get('PATH', '')}"
        if extra_env:
            env.update(extra_env)
        result = subprocess.run(
            [str(harness_copy), *harness_args],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=30,
        )
        return result, stub_log

    # L on #18738: without COS_IFINDEX a mixed run exits 2 on the missing
    # interface right after the gate. A fail-open precheck then still reds the
    # mixed cells, but on `2 != 1`, and never reaches iperf3, so the traffic
    # assertion could not see it. With COS_IFINDEX set, a fail-open gate runs
    # on to traffic, and the traffic assertion (checked first) names it.
    _MIXED_PAST_THE_GATE_ENV = {"COS_IFINDEX": "14"}

    def _assert_no_traffic(self) -> None:
        calls = self.iperf3_log.read_text(encoding="utf-8") if self.iperf3_log.exists() else ""
        self.assertEqual(calls, "", f"the precheck gate let the harness launch iperf3: {calls!r}")

    def test_fairness_harness_mixed_cos_precheck_includes_mixed_port(self) -> None:
        # #13068 (D10-13): --mixed-cos drives BOTH the primary port and
        # MIXED_PORT, so the preflight gate must probe both before any
        # traffic is generated. Master probed only PORT, so a dead
        # MIXED_PORT listener was discovered only after the full run window.
        with tempfile.TemporaryDirectory() as tmp:
            result, stub_log = self._run_harness_precheck_with_stub(
                Path(tmp),
                ["--mixed-cos", "127.0.0.1", "5202", "1", "1"],
                extra_env=self._MIXED_PAST_THE_GATE_ENV,
            )
            self._assert_no_traffic()
            self.assertEqual(result.returncode, 1)
            self.assertEqual(
                stub_log.read_text(encoding="utf-8").splitlines(),
                ["check", "5202", "5205"],
            )

    def test_fairness_harness_precheck_honors_mixed_port_override(self) -> None:
        # The probe must see the MIXED_PORT the run will actually use, not
        # just the 5205 default.
        with tempfile.TemporaryDirectory() as tmp:
            result, stub_log = self._run_harness_precheck_with_stub(
                Path(tmp),
                ["--mixed-cos", "127.0.0.1", "5202", "1", "1"],
                extra_env={**self._MIXED_PAST_THE_GATE_ENV, "MIXED_PORT": "6205"},
            )
            self._assert_no_traffic()
            self.assertEqual(result.returncode, 1)
            self.assertEqual(
                stub_log.read_text(encoding="utf-8").splitlines(),
                ["check", "5202", "6205"],
            )

    def test_fairness_harness_single_class_precheck_checks_only_primary_port(self) -> None:
        # The mixed gate must not over-reject: a single-class run sends to
        # one port, and that port alone is the predicate (target-services.sh
        # keeps the diagnosis wide either way).
        with tempfile.TemporaryDirectory() as tmp:
            result, stub_log = self._run_harness_precheck_with_stub(
                Path(tmp), ["127.0.0.1", "5210", "1", "1"]
            )
            self._assert_no_traffic()
            self.assertEqual(result.returncode, 1)
            self.assertEqual(
                stub_log.read_text(encoding="utf-8").splitlines(),
                ["check", "5210"],
            )

    def _kill_group_if_alive(self, pgid: int) -> None:
        # Keep a RED run of the #13068 abort tests from leaking the fake
        # harness group the defect leaves behind.
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def _assert_process_group_dead(self, pgid: int, timeout_sec: float = 3.0) -> None:
        deadline = time.monotonic() + timeout_sec
        while True:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return
            if time.monotonic() >= deadline:
                self.fail(f"harness process group {pgid} survived the wrapper abort")
            time.sleep(0.05)

    def _spawn_wrapper_with_leaky_harness(
        self, tmp_path: Path
    ) -> tuple[subprocess.Popen[str], int, Path]:
        # A fake harness whose whole process group must die with the
        # wrapper: it records its pgid (start_new_session=True makes the
        # harness the session/group leader, so $$ is the pgid) and leaves a
        # sentinel-writing descendant behind, mirroring the iperf3 loads
        # and /metrics scraper the real harness orphans.
        pgid_file = tmp_path / "harness-pgid"
        sentinel = tmp_path / "child_ran"
        harness = tmp_path / "fake-harness.sh"
        harness.write_text(
            textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                echo $$ > {pgid_file}
                (sleep 10 && touch {sentinel}) &
                sleep 60
                """
            ),
            encoding="utf-8",
        )
        harness.chmod(0o755)
        wrapper = subprocess.Popen(
            [
                sys.executable,
                str(MODULE_PATH),
                "--samples",
                "2",
                "--per-run-timeout-sec",
                "60",
                "--out-dir",
                str(tmp_path / "out"),
                "--harness",
                str(harness),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 10
        while not pgid_file.exists():
            if wrapper.poll() is not None:
                _, stderr = wrapper.communicate(timeout=5)
                self.fail(
                    f"wrapper exited before the harness started: rc={wrapper.returncode}\n"
                    f"wrapper stderr:\n{stderr}"
                )
            if time.monotonic() >= deadline:
                wrapper.kill()
                self.fail("fake harness never started (pgid file missing)")
            time.sleep(0.05)
        pgid = int(pgid_file.read_text(encoding="utf-8").strip())
        self.addCleanup(self._kill_group_if_alive, pgid)
        return wrapper, pgid, sentinel

    def test_cli_sigint_kills_harness_process_group(self) -> None:
        # #13068 (D10-13): SIGINT (Ctrl-C) raises KeyboardInterrupt inside
        # communicate(). Without cleanup-on-unwind the wrapper died and left
        # the start_new_session=True harness group running as orphans.
        with tempfile.TemporaryDirectory() as tmp:
            wrapper, pgid, sentinel = self._spawn_wrapper_with_leaky_harness(Path(tmp))
            wrapper.send_signal(signal.SIGINT)
            wrapper.wait(timeout=15)
            wrapper.communicate(timeout=5)
            self.assertNotEqual(wrapper.returncode, 0)
            self._assert_process_group_dead(pgid)
            self.assertFalse(sentinel.exists(), "harness descendant outlived the SIGINT abort")

    def test_cli_sigterm_exits_143_and_kills_harness_process_group(self) -> None:
        # #13068 (D10-13): SIGTERM's default disposition kills the wrapper
        # without unwinding, orphaning the harness group and losing the
        # 128+signal exit status operators rely on to tell an abort from a
        # verdict.
        with tempfile.TemporaryDirectory() as tmp:
            wrapper, pgid, sentinel = self._spawn_wrapper_with_leaky_harness(Path(tmp))
            wrapper.send_signal(signal.SIGTERM)
            wrapper.wait(timeout=15)
            _, stderr = wrapper.communicate(timeout=5)
            self.assertEqual(wrapper.returncode, 128 + signal.SIGTERM)
            self.assertNotIn("Traceback", stderr)
            self._assert_process_group_dead(pgid)
            self.assertFalse(sentinel.exists(), "harness descendant outlived the SIGTERM abort")


if __name__ == "__main__":
    unittest.main()
