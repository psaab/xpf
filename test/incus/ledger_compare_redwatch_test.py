#!/usr/bin/env python3
"""Tests for ledger_compare.py red-watch semantics (#20501, #20502)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger_compare as lc  # noqa: E402


def _row(
    ts: str,
    *,
    gate: str = "test-failover",
    env: str = "udp-userspace-cluster",
    verdict: str = "PASS",
    value: float = 100.0,
    scope: str = "cluster",
    void_reason: str = "",
) -> dict:
    doc = {
        "schema": 2,
        "run_id": f"{gate}-{ts}",
        "ts": ts,
        "gate": gate,
        "env": env,
        "verdict": verdict,
        "void_reason": void_reason,
        "headline_metric": "throughput_gbps",
        "headline_direction": "higher-better",
        "metrics": {} if verdict == "VOID" else {"throughput_gbps": value},
        "measurement_scope": scope,
        "exe_check": "MATCH",
    }
    return doc


class RedWatchFailToVoidTests(unittest.TestCase):
    def test_fail_followed_by_same_scope_void_stays_red_and_keeps_waiver_live(self) -> None:
        """#20501: FAIL -> VOID must stay RED, fail undeclared, and not STALE its waiver."""
        rows = [
            _row("2026-12-10T01:00:00Z", verdict="FAIL", value=10.0),
            _row("2026-12-10T02:00:00Z", verdict="VOID", void_reason="precheck-failed"),
        ]
        res = lc.compare(rows, "test-failover", "udp-userspace-cluster")
        self.assertEqual(res["outcome"], lc.VOID)
        self.assertTrue(res["prior_unresolved_fail"])
        self.assertEqual(res["prior_unresolved_fail_ts"], "2026-12-10T01:00:00Z")

        agg = lc.compare_all(rows)
        pair = ("test-failover", "udp-userspace-cluster")
        self.assertIn(pair, agg["red"])
        self.assertNotIn(pair, agg["undetermined"])
        self.assertEqual(lc.all_exit_status(agg), 1)
        rendered = lc.render_all(agg)
        self.assertIn("unresolved prior FAIL @ 2026-12-10T01:00:00Z", rendered)

        declared, problems = lc.parse_expected_red(
            "test-failover udp-userspace-cluster expires=2027-01-01 tracked #20501\n",
            today=date(2026, 12, 16),
        )
        self.assertEqual(problems, [])
        self.assertEqual(lc.all_exit_status(agg, declared), 0)
        rendered_declared = lc.render_all(agg, declared)
        self.assertIn("[expected-red: still red]", rendered_declared)
        self.assertNotIn("STALE", rendered_declared)

    def test_void_only_history_remains_undetermined(self) -> None:
        """#20501: VOID-only history has no prior FAIL and stays undetermined."""
        rows = [
            _row("2026-12-10T01:00:00Z", verdict="VOID", void_reason="a"),
            _row("2026-12-10T02:00:00Z", verdict="VOID", void_reason="b"),
        ]
        agg = lc.compare_all(rows)
        pair = ("test-failover", "udp-userspace-cluster")
        self.assertNotIn(pair, agg["red"])
        self.assertIn(pair, agg["undetermined"])
        self.assertEqual(lc.all_exit_status(agg), 0)

    def test_intervening_measured_pass_clears_prior_fail_before_void(self) -> None:
        """#20501: FAIL -> PASS -> VOID resolves the FAIL; trailing VOID is undetermined."""
        rows = [
            _row("2026-12-10T01:00:00Z", verdict="FAIL", value=10.0),
            _row("2026-12-10T02:00:00Z", verdict="PASS", value=100.0),
            _row("2026-12-10T03:00:00Z", verdict="VOID", void_reason="lock-timeout"),
        ]
        agg = lc.compare_all(rows)
        pair = ("test-failover", "udp-userspace-cluster")
        self.assertNotIn(pair, agg["red"])
        self.assertIn(pair, agg["undetermined"])
        self.assertEqual(lc.all_exit_status(agg), 0)


if __name__ == "__main__":
    unittest.main()
