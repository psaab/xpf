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


class OneShotPrGateRedWatchTests(unittest.TestCase):
    def test_oneshot_pr_and_gate_ids_are_archived_and_do_not_permanently_red_all(self) -> None:
        """#20502: historical pr<N>-*/gate<N>-* FAILs archive out of red-watch while new recurring FAILs flip rc 0 -> 1."""
        rows = [
            _row("2026-12-01T01:00:00Z", gate="pr18930-loss-throughput", env="loss-userspace-cluster", verdict="FAIL", value=10.0),
            _row("2026-12-01T02:00:00Z", gate="gate18866-loss-throughput", env="loss-userspace-cluster", verdict="FAIL", value=12.0),
            _row("2026-12-01T03:00:00Z", gate="test-failover", env="loss-userspace-cluster", verdict="PASS", value=100.0),
        ]
        agg = lc.compare_all(rows)
        self.assertEqual(agg["red"], {})
        self.assertEqual(
            sorted(agg["archived_oneshot"]),
            [
                ("gate18866-loss-throughput", "loss-userspace-cluster"),
                ("pr18930-loss-throughput", "loss-userspace-cluster"),
            ],
        )
        self.assertEqual(lc.all_exit_status(agg), 0)
        self.assertIn("2 archived one-shot", lc.render_all(agg))

        # Historical one-shot rows remain directly readable via single-gate compare()
        # and via opt-in include_oneshot=True.
        single = lc.compare(rows, "pr18930-loss-throughput", "loss-userspace-cluster")
        self.assertEqual(single["verdict"], "FAIL")
        agg_inc = lc.compare_all(rows, include_oneshot=True)
        self.assertEqual(len(agg_inc["red"]), 2)
        self.assertEqual(lc.all_exit_status(agg_inc), 1)

        # Adding a new recurring-gate FAIL immediately flips exit status from 0 to 1.
        rows_with_new_red = rows + [
            _row("2026-12-02T01:00:00Z", gate="test-failover", env="loss-userspace-cluster", verdict="FAIL", value=5.0),
        ]
        agg_new_red = lc.compare_all(rows_with_new_red)
        self.assertEqual(sorted(agg_new_red["red"]), [("test-failover", "loss-userspace-cluster")])
        self.assertEqual(lc.all_exit_status(agg_new_red), 1)

    def test_tracked_ledger_archives_oneshot_pairs_and_keeps_recurring_gates_active(self) -> None:
        """#20502: durable invariants on tracked ledger — archive one-shot IDs, keep recurring gates in pairs."""
        ledger_dir = Path(__file__).resolve().parents[1] / "results" / "ledger.d"
        rows = lc.parse_ledger(lc.load_ledger_text(str(ledger_dir)))
        agg = lc.compare_all(rows)
        self.assertGreaterEqual(len(agg["archived_oneshot"]), 33)
        self.assertFalse(any(lc.is_oneshot_pr_gate(g) for g, _ in agg["red"]))
        self.assertFalse(any(lc.is_oneshot_pr_gate(g) for g, _ in agg["pairs"]))
        # Recurring gates stay in agg["pairs"] (never archived), regardless of
        # whether their latest live verdict is red or green.
        for recurring in (
            ("cos-be-contention-harness", "loss-userspace-cluster"),
            ("wire_zone_matrix", "loss-userspace-cluster"),
        ):
            self.assertIn(recurring, agg["pairs"])
            self.assertNotIn(recurring, agg["archived_oneshot"])


if __name__ == "__main__":
    unittest.main()
