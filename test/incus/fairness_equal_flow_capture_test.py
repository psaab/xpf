#!/usr/bin/env python3
"""Unit tests for fairness_equal_flow_capture.py partial-sample reduction (#20500)."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "lib"))
from load_subject import load_subject  # noqa: E402


MODULE_PATH = Path(__file__).with_name("fairness_equal_flow_capture.py")
capture = load_subject("fairness_equal_flow_capture", MODULE_PATH)


class FairnessEqualFlowCapturePartialSampleTests(unittest.TestCase):
    def test_accepts_valid_partial_sample_with_unsampled_worker_row(self) -> None:
        """#20500: exporter emits rows for sampled + unsampled active workers."""
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 2
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 1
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
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="2"} 0
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="2"} 0
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="2"} 100
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="2"} 0
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, empty, errors = capture.split_scrapes(raw)
        self.assertEqual((empty, errors), ([], []))
        reduced = capture.reduce_scrapes(scrapes, "5", "6")
        self.assertEqual(reduced["complete_scrape_count"], 1)
        self.assertEqual(reduced["latest"]["worker_count"], 3)
        self.assertEqual(reduced["series"]["unsampled_active_workers"]["max"], 1.0)
        self.assertEqual(reduced["series"]["sampled_active_workers"]["latest"], 2.0)

        with tempfile.TemporaryDirectory() as tmp:
            worker_tsv = Path(tmp) / "workers.tsv"
            capture.write_worker_tsv(worker_tsv, reduced)
            lines = worker_tsv.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[3].split("\t")[3], "2")
            self.assertEqual(lines[3].split("\t")[4], "0.0")

    def test_rejects_missing_unsampled_worker_row(self) -> None:
        """#20500: missing an advertised unsampled worker row still fails closed."""
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 2
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 1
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
        scrapes, _, _ = capture.split_scrapes(raw)
        with self.assertRaisesRegex(
            capture.CaptureError,
            r"worker row count 2 != active workers 3 \(sampled=2, unsampled=1\)",
        ):
            capture.reduce_scrapes(scrapes, "5", "6")

    def test_rejects_all_unsampled_window(self) -> None:
        """#20500: all-unsampled window (even if estimate_valid=1 is forged) fails closed."""
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 2
            xpf_fairness_equal_flow_target_per_flow_bps{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_observed_bps{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_capped_bps{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_suppressed_bps{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="5",queue_id="6"} 0
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="0"} 0
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="0"} 0
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="0"} 0
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="0"} 0
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="1"} 0
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="1"} 0
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="1"} 0
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="1"} 0
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, _, _ = capture.split_scrapes(raw)
        with self.assertRaisesRegex(
            capture.CaptureError,
            "estimate_valid=1 with sampled_active_workers 0",
        ):
            capture.reduce_scrapes(scrapes, "5", "6")

    def test_rejects_mismatched_sampled_unsampled_worker_split(self) -> None:
        """#20500: total worker rows match, but sampled/unsampled split disagrees."""
        raw = textwrap.dedent(
            """\
            # xpf_fairness_scrape_begin timestamp=100
            xpf_fairness_equal_flow_estimate_valid{ifindex="5",queue_id="6"} 1
            xpf_fairness_equal_flow_sampled_active_workers{ifindex="5",queue_id="6"} 2
            xpf_fairness_equal_flow_unsampled_active_workers{ifindex="5",queue_id="6"} 1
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
            xpf_fairness_equal_flow_worker_observed_bps{ifindex="5",queue_id="6",worker_id="2"} 150
            xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="5",queue_id="6",worker_id="2"} 150
            xpf_fairness_equal_flow_worker_cap_bps{ifindex="5",queue_id="6",worker_id="2"} 100
            xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="5",queue_id="6",worker_id="2"} 50
            # xpf_fairness_scrape_end timestamp=100
            """
        )
        scrapes, _, _ = capture.split_scrapes(raw)
        with self.assertRaisesRegex(
            capture.CaptureError,
            "worker row split sampled=3 unsampled=0 != aggregate sampled=2 unsampled=1",
        ):
            capture.reduce_scrapes(scrapes, "5", "6")


if __name__ == "__main__":
    unittest.main()
