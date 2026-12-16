#!/usr/bin/env python3

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "lib"))
from load_subject import load_subject  # noqa: E402


MODULE_PATH = Path(__file__).with_name("cos_be_contention_validate.py")
cos_validate = load_subject("cos_be_contention_validate", MODULE_PATH)


def _iperf_json(bps: float) -> dict:
    return {"end": {"sum_received": {"bits_per_second": bps}}}


def _status(*, q0: int = 0, q2: int = 0, q10: int = 0, q11: int = 0) -> dict:
    queues = [
        {
            "queue_id": 0,
            "forwarding_class": "best-effort",
            "drain_sent_bytes": q0,
            "drain_park_root_tokens": 1,
            "drain_park_queue_tokens": 2,
        },
        {
            "queue_id": 2,
            "forwarding_class": "iperf-1g",
            "drain_sent_bytes": q2,
            "drain_park_root_tokens": 3,
            "drain_park_queue_tokens": 4,
        },
        {
            "queue_id": 10,
            "forwarding_class": "iperf-24g",
            "drain_sent_bytes": q10,
            "drain_park_root_tokens": 5,
            "drain_park_queue_tokens": 6,
        },
        {
            "queue_id": 11,
            "forwarding_class": "iperf-uncapped",
            "drain_sent_bytes": q11,
            "drain_park_root_tokens": 7,
            "drain_park_queue_tokens": 8,
        },
    ]
    return {
        "status": {
            "cos_interfaces": [
                {
                    "ifindex": 14,
                    "interface_name": "reth0.80",
                    "queues": queues,
                }
            ]
        }
    }


def _status_with_q2_park(*, q0: int = 0, q2: int = 0, q2_park_root: int) -> dict:
    """Status fixture where queue 2's park_root tokens vary per snapshot."""
    status = _status(q0=q0, q2=q2)
    for iface in status["status"]["cos_interfaces"]:
        for queue in iface["queues"]:
            if queue["queue_id"] == 2:
                queue["drain_park_root_tokens"] = q2_park_root
    return status


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


def _write_phase(
    phase_dir: Path,
    *,
    before: dict,
    during: dict,
    after: dict,
    exact_bps: float,
    contender_bps: float | None = None,
    exact_rc: int = 0,
    contender_rc: int = 0,
) -> None:
    phase_dir.mkdir(parents=True)
    _write_json(phase_dir / "status-before.json", before)
    _write_json(phase_dir / "status-during.json", during)
    _write_json(phase_dir / "status-after.json", after)
    for phase in ("before", "during", "after"):
        (phase_dir / f"status-{phase}.rc").write_text("0\n", encoding="utf-8")
    _write_json(phase_dir / "exact-iperf.json", _iperf_json(exact_bps))
    (phase_dir / "exact-iperf.rc").write_text(f"{exact_rc}\n", encoding="utf-8")
    if contender_bps is not None:
        _write_json(phase_dir / "contender-iperf.json", _iperf_json(contender_bps))
        (phase_dir / "contender-iperf.rc").write_text(f"{contender_rc}\n", encoding="utf-8")


def _write_manifest(root: Path, cell: dict | None = None) -> None:
    if cell is None:
        cell = {
            "label": "exact5202-vs-5200",
            "exact_port": 5202,
            "exact_queue": 2,
            "exact_forwarding_class": "iperf-1g",
            "contender_port": 5200,
            "contender_queue": 0,
            "contender_forwarding_class": "best-effort",
            "baseline_dir": "cell/baseline",
            "contended_dir": "cell/contended",
        }
    _write_json(
        root / "manifest.json",
        {
            "cos_interface_name": "reth0.80",
            "cells": [cell],
        },
    )


def _validate(root: Path, **overrides) -> dict:
    kwargs = {
        "max_exact_drop_ratio": 0.15,
        "wrong_queue_sent_bytes_tolerance": 0,
        "min_expected_sent_bytes": 1,
        "min_contender_bps": 100_000_000.0,
        "min_exact_baseline_cap_ratio": 0.70,
        "min_contended_root_pressure_ratio": 0.90,
    }
    kwargs.update(overrides)
    return cos_validate.validate_artifacts(root, **kwargs)


class CoSBEContentionValidateTests(unittest.TestCase):
    def test_passes_expected_exact_and_contender_drain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=100),
                during=_status(q2=600),
                after=_status(q2=1100),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=200, q2=1100),
                during=_status(q0=800, q2=1600),
                after=_status(q0=1200, q2=1950),
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "PASS")
            self.assertEqual(summary["failure_reasons"], [])
            throughput = summary["cells"][0]["throughput"]
            self.assertEqual(throughput["exact_cap_mbps"], 1000.0)
            self.assertEqual(throughput["minimum_baseline_exact_mbps"], 700.0)
            self.assertEqual(throughput["minimum_contender_mbps"], 500.0)
            self.assertEqual(throughput["contended_total_mbps"], 24920.0)
            self.assertEqual(throughput["minimum_contended_total_mbps"], 22500.0)
            self.assertEqual(summary["cells"][0]["contended"]["dataplane"]["verdict"], "PASS")

    def test_default_contender_threshold_math_for_canonical_cells(self) -> None:
        root_shape = 25_000_000_000.0

        self.assertEqual(
            cos_validate._default_min_contender_bps(1_000_000_000.0, root_shape),
            500_000_000.0,
        )
        self.assertEqual(
            cos_validate._default_min_contender_bps(24_000_000_000.0, root_shape),
            1_000_000_000.0,
        )

    def test_nonzero_iperf_exit_is_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=10),
                after=_status(q2=20),
                exact_bps=1_000_000_000,
                exact_rc=1,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=20),
                during=_status(q0=10, q2=30),
                after=_status(q0=20, q2=40),
                exact_bps=1_000_000_000,
                contender_bps=1_000_000_000,
            )

            with self.assertRaises(cos_validate.ValidationError):
                _validate(root)
    def test_fails_when_expected_queue_does_not_drain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=100),
                during=_status(q2=100),
                after=_status(q2=100),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=100),
                during=_status(q0=10, q2=110),
                after=_status(q0=20, q2=120),
                exact_bps=1_000_000_000,
                contender_bps=1_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("expected queue 2" in reason for reason in summary["failure_reasons"]))

    def test_fails_when_unexpected_queue_drains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=100, q10=10),
                during=_status(q2=500, q10=20),
                after=_status(q2=900, q10=30),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=900),
                during=_status(q0=10, q2=910),
                after=_status(q0=20, q2=920),
                exact_bps=1_000_000_000,
                contender_bps=1_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("unexpected queue drain" in reason for reason in summary["failure_reasons"]))

    def test_fails_material_exact_throughput_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=250),
                after=_status(q0=200, q2=300),
                exact_bps=800_000_000,
                contender_bps=1_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("exact throughput dropped" in reason for reason in summary["failure_reasons"]))

    def test_fails_when_contender_has_no_material_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=1, q2=300),
                after=_status(q0=1, q2=400),
                exact_bps=1_000_000_000,
                contender_bps=1.0,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("contention pressure is too low" in reason for reason in summary["failure_reasons"]))

    def test_fails_negative_drain_shape_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=200),
                during=_status(q2=150),
                after=_status(q2=100),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=100),
                during=_status(q0=100, q2=200),
                after=_status(q0=200, q2=300),
                exact_bps=1_000_000_000,
                contender_bps=1_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("negative DrainShape delta" in reason for reason in summary["failure_reasons"]))

    def test_rejects_forwarding_class_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(
                root,
                {
                    "label": "exact5202-vs-5200",
                    "exact_port": 5202,
                    "exact_queue": 2,
                    "exact_forwarding_class": "not-iperf-1g",
                    "contender_port": 5200,
                    "contender_queue": 0,
                    "contender_forwarding_class": "best-effort",
                    "baseline_dir": "cell/baseline",
                    "contended_dir": "cell/contended",
                },
            )
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=300),
                after=_status(q0=200, q2=400),
                exact_bps=1_000_000_000,
                contender_bps=1_000_000_000,
            )

            with self.assertRaisesRegex(cos_validate.ValidationError, "does not match canonical class"):
                _validate(root)

    def test_fails_when_baseline_does_not_prove_exact_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=500_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=300),
                after=_status(q0=200, q2=400),
                exact_bps=500_000_000,
                contender_bps=1_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("exact-alone baseline" in reason for reason in summary["failure_reasons"]))

    def test_fails_when_contended_total_does_not_prove_root_pressure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(
                root,
                {
                    "label": "exact5210-vs-5200",
                    "exact_port": 5210,
                    "exact_queue": 10,
                    "exact_forwarding_class": "iperf-24g",
                    "contender_port": 5200,
                    "contender_queue": 0,
                    "contender_forwarding_class": "best-effort",
                    "baseline_dir": "cell/baseline",
                    "contended_dir": "cell/contended",
                },
            )
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q10=0),
                during=_status(q10=100),
                after=_status(q10=200),
                exact_bps=16_800_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q10=200),
                during=_status(q0=100, q10=300),
                after=_status(q0=200, q10=400),
                exact_bps=14_280_000_000,
                contender_bps=1_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("root pressure is too low" in reason for reason in summary["failure_reasons"]))

    def test_fails_cell_specific_contender_pressure_for_24g_exact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(
                root,
                {
                    "label": "exact5210-vs-5200",
                    "exact_port": 5210,
                    "exact_queue": 10,
                    "exact_forwarding_class": "iperf-24g",
                    "exact_cap_bps": 24_000_000_000,
                    "contender_port": 5200,
                    "contender_queue": 0,
                    "contender_forwarding_class": "best-effort",
                    "min_contender_bps": 1_000_000_000,
                    "baseline_dir": "cell/baseline",
                    "contended_dir": "cell/contended",
                },
            )
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q10=0),
                during=_status(q10=100),
                after=_status(q10=200),
                exact_bps=22_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q10=200),
                during=_status(q0=100, q10=300),
                after=_status(q0=200, q10=400),
                exact_bps=21_000_000_000,
                contender_bps=500_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(any("below 1000.000 Mbps" in reason for reason in summary["failure_reasons"]))

    def test_iperf_parser_prefers_sum_received(self) -> None:
        artifact = {
            "end": {
                "sum_sent": {"bits_per_second": 999},
                "sum_received": {"bits_per_second": 123},
            }
        }
        self.assertEqual(cos_validate.iperf_bps(artifact), 123)

    def test_iperf_parser_accepts_zero_throughput_measurement(self) -> None:
        artifact = {"end": {"sum_received": {"bits_per_second": 0}}}
        self.assertEqual(cos_validate.iperf_bps(artifact), 0)

    def test_missing_status_json_is_validation_error(self) -> None:
        """A run without complete dataplane status evidence is VOID."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            # Write baseline with a missing status-before.json (only iperf JSON provided).
            baseline_dir = root / "cell" / "baseline"
            baseline_dir.mkdir(parents=True)
            _write_json(baseline_dir / "status-during.json", _status(q2=100))
            _write_json(baseline_dir / "status-after.json", _status(q2=200))
            for phase in ("before", "during", "after"):
                (baseline_dir / f"status-{phase}.rc").write_text("0\n", encoding="utf-8")
            _write_json(baseline_dir / "exact-iperf.json", _iperf_json(1_000_000_000))
            (baseline_dir / "exact-iperf.rc").write_text("0\n", encoding="utf-8")
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=300),
                after=_status(q0=200, q2=400),
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            with self.assertRaisesRegex(cos_validate.ValidationError, "missing JSON artifact"):
                _validate(root)

    def test_missing_iperf_json_is_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            (root / "cell" / "baseline" / "exact-iperf.json").unlink()
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=300),
                after=_status(q0=200, q2=400),
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            with self.assertRaisesRegex(cos_validate.ValidationError, "missing JSON artifact"):
                _validate(root)

    def test_nonzero_status_capture_is_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            baseline = root / "cell" / "baseline"
            _write_phase(
                baseline,
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            (baseline / "status-during.rc").write_text("1\n", encoding="utf-8")
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=300),
                after=_status(q0=200, q2=400),
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            with self.assertRaises(cos_validate.ValidationError):
                _validate(root)

    def test_fails_during_snapshot_shows_no_traffic_in_expected_queue(self) -> None:
        """During snapshot that matches before (zero delta) triggers the during gate."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=100),
                during=_status(q2=100),  # no delta from before
                after=_status(q2=200),   # after gate passes
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=300),
                after=_status(q0=200, q2=400),
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(
                any("during-snapshot" in reason for reason in summary["failure_reasons"])
            )

    def test_fails_dataplane_counter_reset_between_during_and_after(self) -> None:
        """#13067 (D10-07): after resetting below during must FAIL, not PASS."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=0),
                during=_status(q0=100, q2=500_000_000),
                after=_status(q0=200, q2=1),  # dataplane restarted after during
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(
                any(
                    "negative during->after DrainShape delta" in reason
                    for reason in summary["failure_reasons"]
                )
            )

    def test_fails_complete_stall_between_during_and_after(self) -> None:
        """#13067 (D10-07): traffic wedging after during must FAIL, not PASS."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=0),
                during=_status(q0=100, q2=500_000_000),
                after=_status(q0=200, q2=500_000_000),  # queue wedged at t=2s
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(
                any(
                    "during->after" in reason for reason in summary["failure_reasons"]
                )
            )

    def test_fails_park_token_regression_between_during_and_after(self) -> None:
        """#13067 (D10-07): park tokens dropping after during must FAIL."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status_with_q2_park(q0=0, q2=200, q2_park_root=3),
                during=_status_with_q2_park(q0=100, q2=400, q2_park_root=5),
                after=_status_with_q2_park(q0=200, q2=600, q2_park_root=3),
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(
                any(
                    "negative during->after DrainShape delta" in reason
                    for reason in summary["failure_reasons"]
                )
            )

    def test_fails_unexpected_queue_counter_dip_between_before_and_during(self) -> None:
        """#13067 (D10-07): a net-zero dip on any queue must FAIL, not PASS."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200, q11=100),
                during=_status(q0=100, q2=400, q11=50),  # non-expected dip
                after=_status(q0=200, q2=600, q11=100),  # recovered: net 0
                exact_bps=920_000_000,
                contender_bps=24_000_000_000,
            )

            summary = _validate(root)

            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(
                any(
                    "negative before->during DrainShape delta" in reason
                    for reason in summary["failure_reasons"]
                )
            )


    def test_rejects_invalid_max_exact_drop_ratio_overrides(self) -> None:
        """#20498: NaN, +/-inf, negative, and >=1.0 ratios must fail closed (rc 2)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Validation runs before reading manifest.json; missing manifest proves
            # threshold rejection happens upfront rather than falling through.
            for bad in (float("nan"), float("inf"), float("-inf"), -0.01, 1.0, 15.0, True):
                with self.subTest(max_exact_drop_ratio=bad):
                    with self.assertRaisesRegex(
                        cos_validate.ValidationError, "max_exact_drop_ratio"
                    ):
                        _validate(root, max_exact_drop_ratio=bad)
            for raw in ("nan", "inf", "-inf", "-0.1", "1.0", "15"):
                with self.subTest(cli_max_exact_drop_ratio=raw):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        rc = cos_validate.main([str(root), f"--max-exact-drop-ratio={raw}"])
                    self.assertEqual(rc, 2)
                    self.assertIn("max_exact_drop_ratio", err.getvalue())
                    self.assertFalse((root / "summary.json").exists())

    def test_zero_max_exact_drop_ratio_remains_valid_strict_bound(self) -> None:
        """#20498: 0.0 is the valid zero-drop strict bound (not disabled)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_manifest(root)
            _write_phase(
                root / "cell" / "baseline",
                before=_status(q2=0),
                during=_status(q2=100),
                after=_status(q2=200),
                exact_bps=1_000_000_000,
            )
            _write_phase(
                root / "cell" / "contended",
                before=_status(q0=0, q2=200),
                during=_status(q0=100, q2=400),
                after=_status(q0=200, q2=600),
                exact_bps=999_000_000,
                contender_bps=24_000_000_000,
            )
            summary = _validate(root, max_exact_drop_ratio=0.0)
            self.assertEqual(summary["verdict"], "FAIL")
            self.assertTrue(
                any("exact throughput dropped" in r for r in summary["failure_reasons"])
            )

    def test_rejects_nonpositive_min_expected_sent_bytes_and_negative_tolerance(
        self,
    ) -> None:
        """#20498: min_expected_sent_bytes <= 0 or negative tolerance must fail closed."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad in (0, -1, True, 1.5):
                with self.subTest(min_expected_sent_bytes=bad):
                    with self.assertRaisesRegex(
                        cos_validate.ValidationError, "min_expected_sent_bytes"
                    ):
                        _validate(root, min_expected_sent_bytes=bad)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cos_validate.main([str(root), "--min-expected-sent-bytes=0"])
            self.assertEqual(rc, 2)
            self.assertIn("min_expected_sent_bytes", err.getvalue())
            for bad in (-1, True, 1.5):
                with self.subTest(wrong_queue_sent_bytes_tolerance=bad):
                    with self.assertRaisesRegex(
                        cos_validate.ValidationError, "wrong_queue_sent_bytes_tolerance"
                    ):
                        _validate(root, wrong_queue_sent_bytes_tolerance=bad)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cos_validate.main([str(root), "--wrong-queue-sent-bytes-tolerance=-1"])
            self.assertEqual(rc, 2)
            self.assertIn("wrong_queue_sent_bytes_tolerance", err.getvalue())


if __name__ == "__main__":
    unittest.main()
