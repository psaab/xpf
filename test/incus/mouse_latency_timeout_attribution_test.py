#!/usr/bin/env python3
"""Regression tests for timeout-starved coroutine attribution (#20257)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mouse_latency_aggregate as agg  # noqa: E402
import mouse_latency_probe as probe  # noqa: E402


class _FakeClock:
    def __init__(self, start_ns: int = 1_000_000_000) -> None:
        self._now_ns = start_ns

    def monotonic_ns(self) -> int:
        return self._now_ns

    def monotonic(self) -> float:
        return self._now_ns / 1_000_000_000.0

    def advance_us(self, us: int) -> None:
        self._now_ns += us * 1000


class _FakeWriter:
    def __init__(self) -> None:
        self.last_payload = b""
        self._closed = False
        self.transport = SimpleNamespace(abort=self._abort)

    def _abort(self) -> None:
        self._closed = True

    def is_closing(self) -> bool:
        return self._closed

    def write(self, data: bytes) -> None:
        self.last_payload = data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self._closed = True

    async def wait_closed(self) -> None:
        return None


class TimeoutStarvationAttributionTests20257(unittest.IsolatedAsyncioTestCase):
    def test_partial_completion_timeout_starved_attributes_server_side_and_stays_valid(self) -> None:
        # 18 healthy coroutines (500 attempts each) + 2 timeout-starved coroutines
        # (20 attempts: 2 fast 300us reads, 18 5s read timeouts; 4100us sleep jitter).
        # Total attempted = 9040 >= 5000; total errors = 36 -> error_rate = 0.398% (< 1%, >= 0.1%).
        attempts = [500] * 18 + [20, 20]
        diags = [
            probe.coroutine_diagnostic_record(
                i,
                attempted=500,
                completed=500,
                errors=0,
                rtts_us=[300] * 500,
                phases={"drain_us": [50], "read_us": [300], "sleep_overshoot_us": [2000], "censored_read_us": []},
            )
            for i in range(18)
        ] + [
            probe.coroutine_diagnostic_record(
                i,
                attempted=20,
                completed=2,
                errors=18,
                rtts_us=[300, 300],
                phases={
                    "drain_us": [50, 50],
                    "read_us": [300, 300],
                    "sleep_overshoot_us": [4100, 4000],
                    "censored_read_us": [5_000_000] * 18,
                },
            )
            for i in (18, 19)
        ]
        self.assertEqual(probe.attribute_starvation(diags[18]), "read_us")
        self.assertEqual(probe.attribute_starvation(diags[19]), "read_us")

        v = probe.compute_validity(
            concurrency=20,
            attempts_per_coroutine=attempts,
            completed=sum(attempts) - 36,
            errors=36,
            coroutine_diagnostics=diags,
        )
        self.assertTrue(v["ok"], v["reasons"])
        self.assertEqual(v["starvation"]["verdict"], "concentrated-tail-is-a-result")

    def test_zero_completion_blackhole_stays_unattributable_even_with_censored_reads(self) -> None:
        diag = probe.coroutine_diagnostic_record(
            0,
            attempted=12,
            completed=0,
            errors=12,
            rtts_us=[],
            phases={"drain_us": [50] * 12, "read_us": [], "censored_read_us": [5_000_000] * 12, "sleep_overshoot_us": []},
        )
        self.assertIsNone(diag["max_read_us"])
        self.assertIsNone(diag["max_censored_read_us"])
        self.assertIsNone(probe.attribute_starvation(diag))

        attempts = [600] * 9 + [12]
        diags = [
            probe.coroutine_diagnostic_record(
                i, 600, 600, 0, [300] * 600,
                {"drain_us": [50], "read_us": [300], "sleep_overshoot_us": [100], "censored_read_us": []},
            )
            for i in range(9)
        ] + [diag]
        v = probe.compute_validity(10, attempts, sum(attempts) - 12, 12, diags)
        self.assertFalse(v["ok"])
        self.assertIn("unattributable=[9]", v["reasons"][0])

    def test_client_timer_starvation_without_read_timeouts_still_invalidates(self) -> None:
        attempts = [600] * 9 + [100]
        diags = [
            probe.coroutine_diagnostic_record(
                i, 600, 600, 0, [300] * 600,
                {"drain_us": [50], "read_us": [300], "sleep_overshoot_us": [100], "censored_read_us": []},
            )
            for i in range(9)
        ] + [
            probe.coroutine_diagnostic_record(
                9, 100, 100, 0, [300] * 100,
                {"drain_us": [50], "read_us": [300], "sleep_overshoot_us": [50_000], "censored_read_us": []},
            )
        ]
        self.assertEqual(probe.attribute_starvation(diags[9]), "sleep_overshoot_us")
        v = probe.compute_validity(10, attempts, sum(attempts), 0, diags)
        self.assertFalse(v["ok"])
        self.assertIn("client-side=[9]", v["reasons"][0])

    async def _run_paced_concentrated_timeout_case(self, *, connection_mode: str) -> dict:
        # 10 coroutines, paced with min_interval_ms=0.5 (500us) and 4000us simulated sleep overshoot.
        # Coroutines 0..7 are healthy (~680 fast attempts each); coroutines 8..9 complete 3 fast reads
        # and then time out on reads (starved < 0.5 * median, total error rate in [0.1%, 1%)).
        coro_indices: dict[int, int] = {}
        task_indices: dict[object, int] = {}
        per_coro_calls = [0] * 10
        clock = _FakeClock(start_ns=1_000_000_000)

        original_open = probe.asyncio.open_connection
        original_sleep = probe.asyncio.sleep
        original_time = probe.time
        coro_name = (
            "_run_persistent_probe_coro"
            if connection_mode == "persistent"
            else "_run_per_attempt_probe_coro"
        )
        original_probe_coro = getattr(probe, coro_name)

        class PacedReader:
            def __init__(self, writer: _FakeWriter, idx: int) -> None:
                self._writer = writer
                self._idx = idx

            async def readexactly(self, n: int) -> bytes:
                await original_sleep(0)
                per_coro_calls[self._idx] += 1
                if self._idx in (8, 9) and per_coro_calls[self._idx] > 3:
                    # Simulate 5s read timeout: yield across many healthy-coro
                    # iterations so starved coroutines have < 0.5*median attempts
                    # and total error rate lands cleanly in [0.1%, 1%).
                    for _ in range(50):
                        await original_sleep(0)
                    raise asyncio.TimeoutError("simulated 5 s read timeout")
                clock.advance_us(200)
                return self._writer.last_payload[:n]

        async def fake_open(_target: str, _port: int):
            idx = task_indices.get(asyncio.current_task(), 0)
            w = _FakeWriter()
            return PacedReader(w, idx), w

        async def fake_sleep(delay: float) -> None:
            await original_sleep(0)
            if delay > 0:
                # Ordinary timer jitter (~4ms overshoot) on every paced sleep
                clock.advance_us(int(delay * 1_000_000) + 4000)

        async def tagged_probe_coro(*args, **kwargs):
            attempt_counter = args[6]
            idx = coro_indices.setdefault(id(attempt_counter), len(coro_indices))
            task_indices[asyncio.current_task()] = idx
            return await original_probe_coro(*args, **kwargs)

        probe.time = clock
        probe.asyncio.open_connection = fake_open
        probe.asyncio.sleep = fake_sleep
        setattr(probe, coro_name, tagged_probe_coro)
        try:
            args = SimpleNamespace(
                target="127.0.0.1",
                port=6200,
                concurrency=10,
                duration=5.0,
                payload_bytes=16,
                connection_mode=connection_mode,
                min_interval_ms=0.5,
            )
            return await probe._run(args)
        finally:
            probe.time = original_time
            probe.asyncio.open_connection = original_open
            probe.asyncio.sleep = original_sleep
            setattr(probe, coro_name, original_probe_coro)

    async def test_paced_concentrated_timeouts_produce_valid_rep_and_aggregate_fail(self) -> None:
        for mode in ("persistent", "per-attempt"):
            with self.subTest(mode=mode):
                rep = await self._run_paced_concentrated_timeout_case(connection_mode=mode)
                self.assertTrue(rep["validity"]["ok"], rep["validity"])
                self.assertEqual(
                    rep["validity"].get("starvation", {}).get("verdict"),
                    "concentrated-tail-is-a-result",
                )
                # Success-only read_us contract (#19429) remains intact
                self.assertEqual(rep["phase_us"]["read_us"]["count"], rep["totals"]["completed"])
                self.assertGreaterEqual(rep["rtt_us"]["p999"], 5_000_000)
                self.assertGreaterEqual(rep["totals"]["error_rate"], 0.001)
                self.assertLess(rep["totals"]["error_rate"], 0.01)

                # Feed 10 loaded reps + 10 clean idle reps into aggregator -> MUST FAIL, not INSUFFICIENT-DATA
                idle_rep = {
                    "config": {"connection_mode": mode, "min_interval_ms": 0.5},
                    "validity": {"ok": True, "reasons": []},
                    "rtt_us": {"p50": 200, "p95": 250, "p99": 300, "p999": 400},
                    "totals": {"attempted": 6000, "completed": 6000, "errors": 0, "error_rate": 0.0, "achieved_rps_total": 100.0},
                }
                idle_sum = agg.summarize_cell([idle_rep] * 10, representative_percentile="p999")
                loaded_sum = agg.summarize_cell([rep] * 10, representative_percentile="p999")
                verdict = agg.decide(
                    {(0, 10): idle_sum, (128, 10): loaded_sum},
                    gate_elephants=128,
                    gate_mice=10,
                    threshold_ratio=2.0,
                    gate_percentile="p999_us",
                )
                self.assertEqual(verdict["verdict"], "FAIL", verdict)
                self.assertEqual(agg.exit_status_for_verdict(verdict["verdict"]), 1)

    async def test_drain_dominated_residual_read_timeout_still_attributes_drain_us(self) -> None:
        """#20257: a 4.9 s client drain stall + 0.1 s residual read timeout must stay client-side."""
        for mode in ("persistent", "per-attempt"):
            with self.subTest(mode=mode):
                clock = _FakeClock(start_ns=1_000_000_000)
                original_open = probe.asyncio.open_connection
                original_sleep = probe.asyncio.sleep
                original_time = probe.time
                coro_name = (
                    "_run_persistent_probe_coro"
                    if mode == "persistent"
                    else "_run_per_attempt_probe_coro"
                )
                original_probe_coro = getattr(probe, coro_name)
                calls = [0]

                class SlowDrainWriter(_FakeWriter):
                    async def drain(self) -> None:
                        await original_sleep(0)
                        calls[0] += 1
                        if calls[0] > 1:
                            # Burn 4.9 s of the 5.0 s attempt budget in drain()
                            clock.advance_us(4_900_000)

                class ResidualTimeoutReader:
                    def __init__(self, writer: SlowDrainWriter) -> None:
                        self._writer = writer

                    async def readexactly(self, n: int) -> bytes:
                        await original_sleep(0)
                        if calls[0] > 1:
                            # Residual read_timeout (~0.1 s) expires in readexactly
                            clock.advance_us(100_000)
                            raise asyncio.TimeoutError("residual 0.1 s read timeout")
                        clock.advance_us(200)
                        return self._writer.last_payload[:n]

                async def fake_open(_target: str, _port: int):
                    w = SlowDrainWriter()
                    return ResidualTimeoutReader(w), w

                probe.time = clock
                probe.asyncio.open_connection = fake_open
                try:
                    rtts: list[int] = []
                    attempted = [0]
                    errors = [0]
                    phases = {
                        "connect_us": [],
                        "drain_us": [],
                        "read_us": [],
                        "censored_read_us": [],
                        "start_gap_us": [],
                        "sleep_overshoot_us": [],
                    }
                    censored: list[int] = []
                    # Deadline 1.0 s: attempt 1 completes fast at t=0.0002 s,
                    # attempt 2 burns 4.9 s in drain + 0.1 s in read timeout -> ends loop.
                    deadline = clock.monotonic() + 1.0
                    await original_probe_coro(
                        "127.0.0.1",
                        6200,
                        16,
                        0.0,
                        deadline,
                        rtts,
                        attempted,
                        errors,
                        phases,
                        censored,
                        per_attempt_timeout_s=5.0,
                    )
                finally:
                    probe.time = original_time
                    probe.asyncio.open_connection = original_open

                self.assertEqual(len(rtts), 1)
                self.assertEqual(errors[0], 1)
                diag = probe.coroutine_diagnostic_record(
                    9, attempted[0], len(rtts), errors[0], rtts, phases
                )
                self.assertGreaterEqual(diag["max_drain_us"], 4_900_000)
                self.assertIsNotNone(diag["max_censored_read_us"])
                self.assertLess(diag["max_censored_read_us"], 200_000)
                self.assertEqual(probe.attribute_starvation(diag), "drain_us")

                # Verify compute_validity invalidates this coroutine as client-side.
                attempts = [600] * 9 + [attempted[0]]
                diags = [
                    probe.coroutine_diagnostic_record(
                        i, 600, 600, 0, [300] * 600,
                        {"drain_us": [50], "read_us": [300], "sleep_overshoot_us": [100], "censored_read_us": []},
                    )
                    for i in range(9)
                ] + [diag]
                v = probe.compute_validity(10, attempts, sum(attempts) - 1, 1, diags)
                self.assertFalse(v["ok"])
                self.assertIn("client-side=[9]", v["reasons"][0])


if __name__ == "__main__":
    unittest.main()
