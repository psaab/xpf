#!/usr/bin/env python3
"""
step1-rate-spread-analysis.py — derive Verdict B Threshold Y from the
8-matrix per-flow rate captures.

Reads `docs/pr/line-rate-investigation/evidence-8matrix/p<port>-<dir>.json`
files (iperf3 -J output, 16 streams each), extracts per-flow
sender.bits_per_second, and computes the within-cell spread statistics
the Step 1 plan needs to set Y quantitatively.

We treat the 4 forward shaped cells (`p5201-fwd`, `p5202-fwd`,
`p5203-fwd`, `p5204-fwd`) as the empirical "healthy-ish" reference for
in-cell flow-rate spread under a working CoS pipeline. Y is set to
`mean + 2*stddev` of the observed within-cell `max/min` ratios across
those cells (per the round-2 review's "mean + 2 stddev of observed
spread" rule).

Round-3 finding #2 (HIGH) addition: a 4-cell stddev is a noisy
estimator of the population stddev and the earlier revision published
Y=2.72 as a point estimate without a confidence interval. This script
now emits a nonparametric bootstrap 95% CI for Y so reviewers can see
how wide the uncertainty around 2.72 really is.

Reverse cells are excluded because §2 of the Step 1 plan already
documents that reverse traffic is unshaped — those rates are not bound
by a per-flow byte-rate-fair shaper, so their spread is not the right
empirical reference.

Slow-start tails: per the plan's existing B-indirect rule, flows whose
rate is < 0.5x median are dropped before computing min — they're
slow-start stragglers, not steady-state shaper output.

Usage:
    python3 step1-rate-spread-analysis.py
    python3 step1-rate-spread-analysis.py --evidence-dir docs/pr/...
    python3 step1-rate-spread-analysis.py --bootstrap-trials 100000
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from pathlib import Path
from typing import List, Tuple


DEFAULT_STREAMS = 16


class RateSpreadError(Exception):
    """A cell's iperf3 JSON is incomplete/malformed for spread analysis."""


def load_per_flow_rates(
    path: Path, expected_streams: int | None = DEFAULT_STREAMS
) -> List[float]:
    """Extract per-flow sender rates, validating input completeness.

    C175-HC-128: the prior loader silently dropped any stream whose
    sender.bits_per_second was missing/zero and never checked the stream
    count. A cell that captured only a couple of valid streams (a
    truncated or partly-failed iperf3 run) still produced a max/min ratio
    that fed the Verdict-B threshold Y — a threshold derived from partial
    evidence. Require exactly `expected_streams` streams (16 by default),
    each with a positive finite sender rate; anything else raises so the
    caller fails loud instead of computing Y from a fragment.
    """
    with path.open() as f:
        data = json.load(f)
    streams = data.get("end", {}).get("streams", [])
    if expected_streams is not None and len(streams) != expected_streams:
        raise RateSpreadError(
            f"{path.name}: expected {expected_streams} streams, "
            f"found {len(streams)}"
        )
    rates: List[float] = []
    for i, s in enumerate(streams):
        sender = s.get("sender") or {}
        bps = sender.get("bits_per_second")
        if (
            isinstance(bps, bool)
            or not isinstance(bps, (int, float))
            or not math.isfinite(bps)
            or bps <= 0
        ):
            raise RateSpreadError(
                f"{path.name}: stream {i} has invalid "
                f"sender.bits_per_second={bps!r}"
            )
        rates.append(float(bps))
    return rates


def trimmed_min(rates: List[float], floor_ratio: float = 0.5) -> float:
    """Drop slow-start tails (< floor_ratio * median) before taking min."""
    if not rates:
        return 0.0
    med = statistics.median(rates)
    kept = [r for r in rates if r >= floor_ratio * med]
    return min(kept) if kept else min(rates)


def cell_spread(
    rates: List[float], floor_ratio: float = 0.5
) -> Tuple[float, float, float, int]:
    """Return (max/min ratio, max bps, trimmed_min bps, n_streams)."""
    if not rates:
        return (math.nan, math.nan, math.nan, 0)
    mx = max(rates)
    mn = trimmed_min(rates, floor_ratio=floor_ratio)
    ratio = mx / mn if mn > 0 else math.inf
    return (ratio, mx, mn, len(rates))


def main(argv: List[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2]
        / "docs"
        / "pr"
        / "line-rate-investigation"
        / "evidence-8matrix",
    )
    p.add_argument(
        "--cells",
        nargs="*",
        default=["p5201-fwd", "p5202-fwd", "p5203-fwd", "p5204-fwd"],
        help="Cell basenames to analyze (default: 4 forward shaped cells).",
    )
    p.add_argument(
        "--single-cell",
        type=Path,
        default=None,
        help=(
            "Compute and print the validated max/min spread ratio for one "
            "iperf3.json file using the exact same admission and median rules "
            "as threshold-Y derivation (used by step1-classify.sh, #20510)."
        ),
    )
    p.add_argument("--floor-ratio", type=float, default=0.5)
    p.add_argument(
        "--expected-streams",
        type=int,
        default=DEFAULT_STREAMS,
        help=(
            "Exact per-cell iperf3 stream count to require (default 16). "
            "A cell with a different count is rejected as partial evidence. "
            "Pass 0 to disable the exact-count check."
        ),
    )
    p.add_argument(
        "--bootstrap-trials",
        type=int,
        default=10000,
        help=(
            "Nonparametric bootstrap resample count for the "
            "Y = mean + 2*stddev 95%% CI (round-3 finding #2). "
            "Pass 0 to skip."
        ),
    )
    p.add_argument(
        "--bootstrap-seed",
        type=int,
        default=42,
        help="Deterministic RNG seed for the bootstrap.",
    )
    args = p.parse_args(argv)
    expected_streams = args.expected_streams if args.expected_streams > 0 else None

    if args.single_cell is not None:
        try:
            rates = load_per_flow_rates(
                args.single_cell, expected_streams=expected_streams
            )
        except (RateSpreadError, OSError, json.JSONDecodeError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        ratio, _mx, _mn, _n = cell_spread(rates, floor_ratio=args.floor_ratio)
        # Fixed-point decimal (never scientific notation) so GNU `bc -l` in
        # step1-classify.sh can compare arbitrarily large spread ratios (#20510).
        print(f"{ratio:.12f}")
        return 0

    if not args.evidence_dir.is_dir():
        print(f"error: {args.evidence_dir} is not a directory", file=sys.stderr)
        return 2

    print(f"# Evidence dir: {args.evidence_dir}")
    print(f"# Cells: {args.cells}")
    print(f"# Slow-start floor: < {args.floor_ratio}x median dropped before min()")
    print()

    # C175-HC-128: every requested cell must be present. Silently
    # skipping a missing cell let Y be derived from whichever cells
    # happened to exist (as few as two), i.e. from partial evidence.
    missing = [
        name
        for name in args.cells
        if not (args.evidence_dir / f"{name}.json").is_file()
    ]
    if missing:
        print(
            f"error: missing cell file(s): {missing} in {args.evidence_dir}; "
            "refusing to derive Y from partial evidence",
            file=sys.stderr,
        )
        return 2

    print(f"{'cell':<12}  {'n':>3}  {'max_gbps':>10}  "
          f"{'min_gbps':>10}  {'ratio':>7}")
    ratios: List[float] = []
    for name in args.cells:
        path = args.evidence_dir / f"{name}.json"
        try:
            rates = load_per_flow_rates(path, expected_streams=expected_streams)
        except RateSpreadError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        ratio, mx, mn, n = cell_spread(rates, floor_ratio=args.floor_ratio)
        print(f"{name:<12}  {n:>3}  {mx/1e9:>10.4f}  {mn/1e9:>10.4f}  {ratio:>7.4f}")
        ratios.append(ratio)

    if len(ratios) < 2:
        print("# error: need >= 2 cells to compute mean + stddev", file=sys.stderr)
        return 2

    mean = statistics.mean(ratios)
    stdev = statistics.stdev(ratios)
    y_2sigma = mean + 2.0 * stdev
    print()
    print("# Verdict B — Threshold Y derivation (max/min ratio per cell)")
    print(f"  mean across {len(ratios)} cells:  {mean:0.4f}")
    print(f"  stddev:                          {stdev:0.4f}")
    print(f"  Y = mean + 2*stddev:             {y_2sigma:0.4f}")
    print(f"  Y rounded for plan:              {math.ceil(y_2sigma * 100) / 100:0.2f}")

    # Bootstrap 95% CI for Y (round-3 finding #2 HIGH).
    if args.bootstrap_trials > 0 and len(ratios) >= 2:
        rng = random.Random(args.bootstrap_seed)
        ys: List[float] = []
        n = len(ratios)
        for _ in range(args.bootstrap_trials):
            resample = [ratios[rng.randrange(n)] for _ in range(n)]
            m = statistics.mean(resample)
            # With resampling, stdev can be 0 if all n picks are equal.
            try:
                s = statistics.stdev(resample)
            except statistics.StatisticsError:
                s = 0.0
            ys.append(m + 2.0 * s)
        ys.sort()

        def pct(p: float) -> float:
            idx = int(round(p * (len(ys) - 1)))
            return ys[idx]

        lo = pct(0.025)
        hi = pct(0.975)
        median = pct(0.5)
        print()
        print(
            f"# Bootstrap 95% CI for Y (trials={args.bootstrap_trials}, "
            f"seed={args.bootstrap_seed})"
        )
        print(f"  Y median (bootstrap): {median:0.4f}")
        print(f"  Y 95% CI:             [{lo:0.4f}, {hi:0.4f}]")
        print(
            "  NOTE: CI is wide because n=4. Threshold Y=2.72 is near the"
        )
        print(
            "  upper end of this CI; true mean+2*sigma over a larger"
        )
        print(
            "  sample could be materially different. Plan §4 commits to"
        )
        print(
            "  re-running this script (with an expanded --cells list) if"
        )
        print(
            "  Step 1 produces new baseline cells and refreshing Y before"
        )
        print("  applying Verdict B to the new cells.")

    print()
    print("# Citation: docs/pr/line-rate-investigation/evidence-8matrix/")
    print(f"#   {', '.join(name + '.json' for name in args.cells)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
