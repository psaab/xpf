"""Mouse-latency probe driver — closed-loop TCP echo probes.

Spawns M asyncio coroutines, each looping echo transactions until
--duration expires. The default `per-attempt` mode preserves the original
connect → send → recv-echo → close transaction shape. The `persistent`
mode keeps one TCP connection per coroutine and measures send →
recv-echo transactions; this avoids turning high-concurrency 100E100M
preflights into an echo-server accept/close benchmark. Both modes are
closed-loop by default. When --min-interval-ms is non-zero, each coroutine
sleeps only long enough to enforce a minimum start-to-start interval; it
does not issue open-loop requests. Writes a JSON file with
histogram, percentiles, per-coroutine attempt counts, and a validity
verdict.

Connect, write-drain, and echo-read phases share a single per-attempt
deadline so TCP backpressure cannot stall a probe more than one
per-attempt timeout beyond --duration while healthy in-flight attempts
at end-of-duration complete cleanly.

Validity model (plan §4.2):
- error_rate < 0.01.
- min(attempts_per_coroutine) >= 0.5 × median(attempts) (only when M >= 2).
- Min-attempts floor:
    - M == 1:  total attempts >= 500.
    - 2 <= M < 10:  total attempts >= 1000 (intermediate-concurrency
      cells are not in the matrix; the 1000 floor is a defensive default
      so a manual smoke run at e.g. M=5 still has a meaningful gate).
    - M >= 10: total attempts >= 5000.
"""

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
from typing import List, Optional


# Histogram bucket upper bounds in microseconds (plan §4.3).
HISTOGRAM_BUCKETS_US = [
    10, 20, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 100000,
]

# Per-phase / per-attempt timeout ceiling in seconds (#19429).
# Timed-out or errored transactions are right-censored at least at this
# duration (and never below any completed RTT) so >=5 s stalls enter the
# upper tail instead of dropping out and scoring better than 4.9 s completions.
PER_ATTEMPT_TIMEOUT_S = 5.0


def _per_attempt_timeout_us(timeout_s: float = PER_ATTEMPT_TIMEOUT_S) -> int:
    return int(round(timeout_s * 1_000_000))


def _record_censored_us(
    censored_rtts_us: Optional[List[int]],
    started_ns: int,
    *,
    timeout_s: float = PER_ATTEMPT_TIMEOUT_S,
) -> None:
    if censored_rtts_us is None:
        return
    elapsed_us = max(0, (time.monotonic_ns() - started_ns) // 1000)
    censored_rtts_us.append(max(elapsed_us, _per_attempt_timeout_us(timeout_s)))


def _abort_writer(writer: asyncio.StreamWriter) -> None:
    transport = getattr(writer, "transport", None)
    if transport is not None:
        transport.abort()


def _phase_bucket(phase_samples: Optional[dict], name: str) -> Optional[List[int]]:
    if phase_samples is None:
        return None
    return phase_samples.setdefault(name, [])


def _record_phase_us(
    phase_samples: Optional[dict],
    name: str,
    started_ns: int,
) -> None:
    bucket = _phase_bucket(phase_samples, name)
    if bucket is not None:
        bucket.append((time.monotonic_ns() - started_ns) // 1000)


def _record_start_gap_us(
    phase_samples: Optional[dict],
    previous_started_ns: Optional[int],
    started_ns: int,
) -> None:
    if previous_started_ns is None:
        return
    bucket = _phase_bucket(phase_samples, "start_gap_us")
    if bucket is not None:
        bucket.append((started_ns - previous_started_ns) // 1000)


async def _close_writer(
    writer: Optional[asyncio.StreamWriter],
    deadline: float,
    *,
    abort: bool = False,
) -> None:
    if writer is None:
        return
    if abort:
        _abort_writer(writer)
        return
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        _abort_writer(writer)
        return
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=remaining)
    except asyncio.TimeoutError:
        _abort_writer(writer)
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass


async def _respect_min_interval(
    attempt_started_ns: int,
    min_interval_ms: float,
    deadline: float,
    sleep_overshoot_us: Optional[List[int]] = None,
) -> None:
    if min_interval_ms <= 0:
        return
    elapsed_s = (time.monotonic_ns() - attempt_started_ns) / 1_000_000_000
    sleep_s = (min_interval_ms / 1000.0) - elapsed_s
    remaining_s = deadline - time.monotonic()
    if sleep_s > 0 and remaining_s > 0:
        requested_s = min(sleep_s, remaining_s)
        sleep_started_ns = time.monotonic_ns()
        await asyncio.sleep(requested_s)
        actual_s = (time.monotonic_ns() - sleep_started_ns) / 1_000_000_000
        if sleep_overshoot_us is not None:
            sleep_overshoot_us.append(max(0, int((actual_s - requested_s) * 1_000_000)))


async def _drain_with_deadline(
    writer: asyncio.StreamWriter,
    attempt_deadline: float,
) -> None:
    remaining = attempt_deadline - time.monotonic()
    if remaining <= 0:
        raise asyncio.TimeoutError("attempt deadline expired before drain")
    await asyncio.wait_for(writer.drain(), timeout=remaining)


async def _run_per_attempt_probe_coro(
    target: str,
    port: int,
    payload_bytes: int,
    min_interval_ms: float,
    deadline: float,
    rtts_us: List[int],
    attempt_counter: List[int],
    error_counter: List[int],
    phase_samples: Optional[dict] = None,
    censored_rtts_us: Optional[List[int]] = None,
    *,
    per_attempt_timeout_s: float = PER_ATTEMPT_TIMEOUT_S,
) -> None:
    """One coroutine: closed-loop probe loop until launch deadline.

    Copilot R3 #2: payload is generated once per coroutine — the
    echo server is byte-stateless and we don't need uniqueness
    across attempts; per-attempt `os.urandom` was avoidable CPU on
    the source.

    Issue #19429: stop launching new attempts once `time.monotonic() >=
    deadline`, and give each launched attempt one shared `attempt_deadline =
    t0_s + per_attempt_timeout_s` across connect + drain + read + close.
    Healthy in-flight attempts near end-of-duration complete cleanly instead
    of being administratively truncated into fabricated 5 s errors, while
    worst-case probe runtime stays <= duration + per_attempt_timeout_s.
    """
    payload = os.urandom(payload_bytes)
    last_attempt_started_ns: Optional[int] = None
    sleep_overshoot = _phase_bucket(phase_samples, "sleep_overshoot_us")
    while True:
        now = time.monotonic()
        if now >= deadline:
            break
        attempt_counter[0] += 1
        t0 = time.monotonic_ns()
        attempt_deadline = now + per_attempt_timeout_s
        _record_start_gap_us(phase_samples, last_attempt_started_ns, t0)
        last_attempt_started_ns = t0
        try:
            connect_started_ns = time.monotonic_ns()
            try:
                connect_timeout = attempt_deadline - time.monotonic()
                if connect_timeout <= 0:
                    raise asyncio.TimeoutError("attempt deadline expired before connect")
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port),
                    timeout=connect_timeout,
                )
            finally:
                _record_phase_us(phase_samples, "connect_us", connect_started_ns)
            abort_close = True
            try:
                writer.write(payload)
                drain_started_ns = time.monotonic_ns()
                try:
                    await _drain_with_deadline(writer, attempt_deadline)
                finally:
                    _record_phase_us(phase_samples, "drain_us", drain_started_ns)
                read_timeout = attempt_deadline - time.monotonic()
                if read_timeout <= 0:
                    raise asyncio.TimeoutError("attempt deadline expired before read")
                read_started_ns = time.monotonic_ns()
                try:
                    data = await asyncio.wait_for(
                        reader.readexactly(payload_bytes),
                        timeout=read_timeout,
                    )
                except asyncio.TimeoutError:
                    # #20257: record censored echo-read wait separately from
                    # completed read_us, floored at this phase's actual residual
                    # `read_timeout` (not the full attempt timeout) so a long
                    # client-side `drain_us` stall followed by a short residual
                    # read timeout is never inflated above `drain_us`.
                    elapsed_read_us = max(0, (time.monotonic_ns() - read_started_ns) // 1000)
                    read_floor_us = int(round(max(0.0, read_timeout) * 1_000_000))
                    bucket = _phase_bucket(phase_samples, "censored_read_us")
                    if bucket is not None:
                        bucket.append(max(elapsed_read_us, read_floor_us))
                    raise
                if data != payload:
                    error_counter[0] += 1
                    _record_censored_us(
                        censored_rtts_us, t0, timeout_s=per_attempt_timeout_s
                    )
                    await _respect_min_interval(
                        t0, min_interval_ms, deadline, sleep_overshoot
                    )
                    continue
                # #19429: only record read_us for a completed echo read, never
                # inside finally on timeout/error, so a 0-completion coroutine
                # cannot fabricate max_read_us and slip past #8277 attribution.
                _record_phase_us(phase_samples, "read_us", read_started_ns)
                abort_close = False
            finally:
                await _close_writer(writer, attempt_deadline, abort=abort_close)
        except (
            asyncio.TimeoutError,
            ConnectionRefusedError,
            ConnectionResetError,
            BrokenPipeError,
            asyncio.IncompleteReadError,
            OSError,
        ):
            error_counter[0] += 1
            _record_censored_us(
                censored_rtts_us, t0, timeout_s=per_attempt_timeout_s
            )
            await _respect_min_interval(
                t0, min_interval_ms, deadline, sleep_overshoot
            )
            continue
        t1 = time.monotonic_ns()
        rtts_us.append((t1 - t0) // 1000)
        await _respect_min_interval(t0, min_interval_ms, deadline, sleep_overshoot)


async def _run_persistent_probe_coro(
    target: str,
    port: int,
    payload_bytes: int,
    min_interval_ms: float,
    deadline: float,
    rtts_us: List[int],
    attempt_counter: List[int],
    error_counter: List[int],
    phase_samples: Optional[dict] = None,
    censored_rtts_us: Optional[List[int]] = None,
    *,
    per_attempt_timeout_s: float = PER_ATTEMPT_TIMEOUT_S,
) -> None:
    """One coroutine using one long-lived echo connection.

    Each counted attempt is an echo transaction. If the connection cannot
    be established, that failed transaction is counted as an error so the
    completed + errors == attempted validity invariant remains meaningful.
    No new connects or echo attempts are launched once `time.monotonic() >=
    deadline`; every launched operation shares one `per_attempt_timeout_s`
    deadline so healthy end-of-duration transactions are never truncated
    into fabricated timeout errors (#19429).
    """
    payload = os.urandom(payload_bytes)
    reader: Optional[asyncio.StreamReader] = None
    writer: Optional[asyncio.StreamWriter] = None
    last_attempt_started_ns: Optional[int] = None
    sleep_overshoot = _phase_bucket(phase_samples, "sleep_overshoot_us")

    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                break

            if writer is None or writer.is_closing():
                t0 = time.monotonic_ns()
                attempt_deadline = now + per_attempt_timeout_s
                try:
                    connect_started_ns = time.monotonic_ns()
                    try:
                        connect_timeout = attempt_deadline - time.monotonic()
                        if connect_timeout <= 0:
                            raise asyncio.TimeoutError(
                                "attempt deadline expired before connect"
                            )
                        reader, writer = await asyncio.wait_for(
                            asyncio.open_connection(target, port),
                            timeout=connect_timeout,
                        )
                    finally:
                        _record_phase_us(
                            phase_samples, "connect_us", connect_started_ns
                        )
                except (
                    asyncio.TimeoutError,
                    ConnectionRefusedError,
                    ConnectionResetError,
                    BrokenPipeError,
                    OSError,
                ):
                    _record_start_gap_us(phase_samples, last_attempt_started_ns, t0)
                    last_attempt_started_ns = t0
                    attempt_counter[0] += 1
                    error_counter[0] += 1
                    _record_censored_us(
                        censored_rtts_us, t0, timeout_s=per_attempt_timeout_s
                    )
                    reader = None
                    writer = None
                    await _respect_min_interval(
                        t0, min_interval_ms, deadline, sleep_overshoot
                    )
                    continue
                # Connection setup is not a latency sample in persistent
                # mode; it is only a prerequisite for later echo samples.
                continue

            t0 = time.monotonic_ns()
            attempt_deadline = now + per_attempt_timeout_s
            _record_start_gap_us(phase_samples, last_attempt_started_ns, t0)
            last_attempt_started_ns = t0
            attempt_counter[0] += 1
            try:
                writer.write(payload)
                drain_started_ns = time.monotonic_ns()
                try:
                    await _drain_with_deadline(writer, attempt_deadline)
                finally:
                    _record_phase_us(phase_samples, "drain_us", drain_started_ns)
                read_timeout = attempt_deadline - time.monotonic()
                if read_timeout <= 0:
                    raise asyncio.TimeoutError("attempt deadline expired before read")
                assert reader is not None
                read_started_ns = time.monotonic_ns()
                try:
                    data = await asyncio.wait_for(
                        reader.readexactly(payload_bytes),
                        timeout=read_timeout,
                    )
                except asyncio.TimeoutError:
                    # #20257: record censored echo-read wait separately from
                    # completed read_us, floored at this phase's actual residual
                    # `read_timeout` (not the full attempt timeout) so a long
                    # client-side `drain_us` stall followed by a short residual
                    # read timeout is never inflated above `drain_us`.
                    elapsed_read_us = max(0, (time.monotonic_ns() - read_started_ns) // 1000)
                    read_floor_us = int(round(max(0.0, read_timeout) * 1_000_000))
                    bucket = _phase_bucket(phase_samples, "censored_read_us")
                    if bucket is not None:
                        bucket.append(max(elapsed_read_us, read_floor_us))
                    raise
                if data != payload:
                    error_counter[0] += 1
                    _record_censored_us(
                        censored_rtts_us, t0, timeout_s=per_attempt_timeout_s
                    )
                    await _close_writer(writer, attempt_deadline, abort=True)
                    reader = None
                    writer = None
                    await _respect_min_interval(
                        t0, min_interval_ms, deadline, sleep_overshoot
                    )
                    continue
                # #19429: record read_us only on a completed echo read, never
                # in finally on timeout/error.
                _record_phase_us(phase_samples, "read_us", read_started_ns)
            except (
                asyncio.TimeoutError,
                ConnectionRefusedError,
                ConnectionResetError,
                BrokenPipeError,
                asyncio.IncompleteReadError,
                OSError,
            ):
                error_counter[0] += 1
                _record_censored_us(
                    censored_rtts_us, t0, timeout_s=per_attempt_timeout_s
                )
                await _close_writer(writer, attempt_deadline, abort=True)
                reader = None
                writer = None
                await _respect_min_interval(
                    t0, min_interval_ms, deadline, sleep_overshoot
                )
                continue
            t1 = time.monotonic_ns()
            rtts_us.append((t1 - t0) // 1000)
            await _respect_min_interval(t0, min_interval_ms, deadline, sleep_overshoot)
    finally:
        await _close_writer(writer, deadline)


def _compute_histogram(rtts_us: List[int]) -> List[int]:
    counts = [0] * len(HISTOGRAM_BUCKETS_US)
    for rtt in rtts_us:
        placed = False
        for i, upper in enumerate(HISTOGRAM_BUCKETS_US):
            if rtt <= upper:
                counts[i] += 1
                placed = True
                break
        if not placed:
            counts[-1] += 1  # > 100 ms goes into the top bucket.
    return counts


def _combine_completed_and_censored(
    rtts_us: List[int],
    *,
    censored_rtts_us: Optional[List[int]] = None,
    errors: int = 0,
    censor_floor_us: Optional[int] = None,
) -> List[int]:
    """Combine completed RTTs with right-censored errored attempts (#19429).

    Timed-out or errored transactions never completed within the per-attempt
    timeout; placing them at `max(elapsed_us, PER_ATTEMPT_TIMEOUT_S,
    max(rtts) + 1)` preserves strict monotonicity (a timed-out attempt is
    strictly greater than every completed RTT, even if scheduling jitter
    pushes a completion past 5 s) while leaving error-free runs bit-identical.
    """
    if not censored_rtts_us and errors <= 0:
        return list(rtts_us)
    base_floor = (
        _per_attempt_timeout_us() if censor_floor_us is None else censor_floor_us
    )
    floor = max(base_floor, (max(rtts_us) + 1) if rtts_us else 0)
    combined = list(rtts_us)
    recorded = list(censored_rtts_us) if censored_rtts_us else []
    for value in recorded:
        combined.append(max(value, floor))
    remaining_errors = max(0, errors - len(recorded))
    if remaining_errors:
        combined.extend([floor] * remaining_errors)
    return combined


def _compute_percentiles(
    rtts_us: List[int],
    *,
    censored_rtts_us: Optional[List[int]] = None,
    errors: int = 0,
    censor_floor_us: Optional[int] = None,
) -> dict:
    """Compute p50/p95/p99/p99.9 + IQR via stdlib `statistics.quantiles`.

    R1 MED 3: the plan calls for `statistics.quantiles` output, so
    the implementation and the unit tests share an estimator. With
    n=100 cut points (method="inclusive") we get p50=q[49], p95=q[94],
    p99=q[98] (the 99 cut points between 100 quantiles, zero-indexed).
    Issue #1321's 100E100M contract also needs p99.9, computed the
    same way with n=1000 and q[998].

    Issue #19429: when `censored_rtts_us` or `errors > 0` are supplied,
    right-censored failed attempts enter the sorted sample at least at
    `PER_ATTEMPT_TIMEOUT_S` so timed-out transactions cannot be silently
    dropped from gated quantiles.
    """
    samples = _combine_completed_and_censored(
        rtts_us,
        censored_rtts_us=censored_rtts_us,
        errors=errors,
        censor_floor_us=censor_floor_us,
    )
    if not samples:
        return {
            "p50": None, "p95": None, "p99": None, "p999": None,
            "min": None, "max": None, "mean": None, "iqr": None,
        }
    s = sorted(samples)
    if len(s) < 2:
        v = s[0]
        return {
            "p50": v, "p95": v, "p99": v, "p999": v,
            "min": v, "max": v, "mean": v, "iqr": 0,
        }
    cuts_100 = statistics.quantiles(s, n=100, method="inclusive")
    cuts_1000 = statistics.quantiles(s, n=1000, method="inclusive")
    cuts_4 = statistics.quantiles(s, n=4, method="inclusive")
    return {
        "p50": int(round(cuts_100[49])),
        "p95": int(round(cuts_100[94])),
        "p99": int(round(cuts_100[98])),
        "p999": int(round(cuts_1000[998])),
        "min": s[0],
        "max": s[-1],
        "mean": int(statistics.fmean(s)),
        "iqr": int(round(cuts_4[2] - cuts_4[0])),
    }


def _compute_phase_percentiles(values_us: List[int]) -> dict:
    p = _compute_percentiles(values_us)
    return {
        "count": len(values_us),
        "p50": p["p50"],
        "p95": p["p95"],
        "p99": p["p99"],
        "p999": p["p999"],
        "max": p["max"],
        "mean": p["mean"],
    }


def _max_or_none(values: List[int]) -> Optional[int]:
    return max(values) if values else None


# The three phases a starved coroutine's time can be attributed to, and the
# ONE place their names are written. `coroutine_diagnostic_record` builds the
# `max_<phase>` keys from this tuple and `attribute_starvation` reads them back
# through the same tuple, so a rename cannot desync producer from consumer.
#
# That desync is not hypothetical bookkeeping: if the consumer's lookup missed,
# it would find no attribution, fall through to "cannot attribute", and
# invalidate the rep — restoring #8277's defect silently while every test that
# does not exercise the attribution stays green.
ATTRIBUTION_PHASES = ("read_us", "sleep_overshoot_us", "drain_us")

# Of those, the one that is the SERVER-SIDE echo path. Time here is the thing
# the gate exists to measure. The other two are client-side: `sleep_overshoot_us`
# is timer wake delay in the probe's own event loop, `drain_us` is local socket
# backpressure. See attribute_starvation.
SERVER_SIDE_PHASE = "read_us"


def phase_max_key(phase: str) -> str:
    """The `coroutines[]` diagnostic key holding the per-coroutine max of `phase`."""
    return f"max_{phase}"


def attribute_starvation(diag: dict) -> Optional[str]:
    """Which phase dominates this coroutine's worst transaction.

    Returns the phase name, or None when the record cannot support an
    attribution (a coroutine that completed nothing records no phase maxima).

    #8277. The degenerate-coroutine rule invalidates any rep in which a
    coroutine completed fewer than half the median number of transactions. It
    was written against a CLIENT-SIDE artifact — a coroutine starved by the
    probe's own event loop is measuring the probe, not the firewall — and for
    that it is correct.

    But it was applied as a VALIDITY predicate while being a FAIRNESS predicate,
    and a mouse-latency gate under elephant load exists to detect a tail. When
    the tail is CONCENTRATED — a minority of flows starved while the rest are
    fine — the starved flows necessarily complete far fewer transactions, so the
    rule fires on exactly the reps that demonstrate the phenomenon. A UNIFORM
    slowdown still FAILs correctly (median moves with the min), so it is
    specifically the concentrated shape that was unreachable, and the gate could
    emit PASS and INSUFFICIENT-DATA but never FAIL.

    The distinction is made from evidence the probe ALREADY records rather than
    by deleting the rule — deleting it would re-admit the client-side artifact
    it was written for. Comparing the three phase maxima is threshold-free on
    purpose: an arbitrary cutoff is what got this instrument into trouble, and
    the measured separation is not marginal (#8277 recorded read_us p99.9 of
    740-1349 ms against sleep_overshoot 3.1-3.6 ms and drain 53-69 us — two
    orders of magnitude, not a judgement call).
    """
    completed = diag.get("completed")
    if isinstance(completed, int) and not isinstance(completed, bool) and completed <= 0:
        # #19429: match docs/fairness-regimes.md ("A coroutine that completed
        # nothing records no phase maxima and is therefore unattributable,
        # not admitted"). Never admit a 0-completion coroutine even if a
        # caller passes a record containing stale phase maxima.
        return None
    maxima = {
        phase: diag.get(phase_max_key(phase))
        for phase in ATTRIBUTION_PHASES
    }
    censored_read_max = diag.get("max_censored_read_us")
    if (
        isinstance(censored_read_max, int)
        and not isinstance(censored_read_max, bool)
        and censored_read_max > 0
    ):
        existing_read = maxima.get(SERVER_SIDE_PHASE)
        if isinstance(existing_read, int) and not isinstance(existing_read, bool):
            maxima[SERVER_SIDE_PHASE] = max(existing_read, censored_read_max)
        else:
            maxima[SERVER_SIDE_PHASE] = censored_read_max
    present = {
        p: v for p, v in maxima.items()
        if isinstance(v, int) and not isinstance(v, bool)
    }
    if not present:
        return None
    return max(present, key=lambda p: present[p])


def coroutine_diagnostic_record(
    index: int,
    attempted: int,
    completed: int,
    errors: int,
    rtts_us: List[int],
    phases: dict,
) -> dict:
    """One entry of the `coroutines[]` block.

    Extracted from `_run` so a test can build a record the way production does
    (#8277). The three ATTRIBUTION_PHASES keys are generated through
    `phase_max_key`, which is also how `attribute_starvation` reads them: the
    producer and the consumer of these names cannot drift apart, because there
    is only one spelling of them.

    Issue #19429: a coroutine with `completed <= 0` records no phase maxima
    (`None`), matching docs/fairness-regimes.md so it stays unattributable
    rather than being admitted as `concentrated-tail-is-a-result`.
    """
    has_completions = completed > 0
    record = {
        "id": index,
        "attempted": attempted,
        "completed": completed,
        "errors": errors,
        "max_rtt_us": _max_or_none(rtts_us) if has_completions else None,
        "max_connect_us": (
            _max_or_none(phases.get("connect_us", [])) if has_completions else None
        ),
        "max_start_gap_us": (
            _max_or_none(phases.get("start_gap_us", [])) if has_completions else None
        ),
    }
    for phase in ATTRIBUTION_PHASES:
        record[phase_max_key(phase)] = (
            _max_or_none(phases.get(phase, [])) if has_completions else None
        )
    record["max_censored_read_us"] = (
        _max_or_none(phases.get("censored_read_us", [])) if has_completions else None
    )
    return record


def compute_validity(
    concurrency: int,
    attempts_per_coroutine: List[int],
    completed: int,
    errors: int,
    coroutine_diagnostics: Optional[List[dict]],
) -> dict:
    """Apply the §4.2 validity gates. Pure function — easy to unit-test.

    `coroutine_diagnostics` is the `coroutines[]` block from the same run. It
    has NO default: a caller that cannot supply it must pass None explicitly and
    thereby choose the pre-#8277 behaviour, because a default would let a new
    call site silently reinstate the defect this function was changed to fix.
    """
    reasons: List[str] = []
    attempted = sum(attempts_per_coroutine)
    # Internal consistency: each attempt is either completed or errored.
    # Copilot R1: surface the bookkeeping invariant rather than letting
    # `completed` go unused.
    if completed > attempted:
        reasons.append(
            f"inconsistent-counts: completed={completed} > attempted={attempted}"
        )
    if completed + errors != attempted:
        reasons.append(
            "inconsistent-counts: "
            f"completed+errors={completed + errors} != attempted={attempted}"
        )
    error_rate = errors / max(1, attempted)
    if error_rate >= 0.01:
        reasons.append(f"error_rate={error_rate:.4f} >= 0.01")
    starvation: dict = {}
    if concurrency >= 2:
        median_a = statistics.median(attempts_per_coroutine) if attempts_per_coroutine else 0
        min_a = min(attempts_per_coroutine) if attempts_per_coroutine else 0
        if median_a > 0 and min_a < 0.5 * median_a:
            # #8277: starvation is established. WHY it happened decides whether
            # this rep is evidence or an artifact.
            starved = [
                i for i, a in enumerate(attempts_per_coroutine)
                if a < 0.5 * median_a
            ]
            diags = coroutine_diagnostics or []
            by_phase: dict = {}
            unattributable: List[int] = []
            for i in starved:
                diag = diags[i] if i < len(diags) else None
                phase = attribute_starvation(diag) if isinstance(diag, dict) else None
                if phase is None:
                    unattributable.append(i)
                else:
                    by_phase.setdefault(phase, []).append(i)
            client_side = sorted(
                i
                for phase, ids in by_phase.items()
                if phase != SERVER_SIDE_PHASE
                for i in ids
            )
            starvation = {
                "starved_coroutines": starved,
                "median_attempts": median_a,
                "min_attempts": min_a,
                "attribution": {p: ids for p, ids in sorted(by_phase.items())},
                "unattributable": unattributable,
            }
            if client_side or unattributable:
                # ANY client-attributable or unattributable starved coroutine
                # invalidates. That is the conservative direction and it keeps
                # the original rule's full power over the artifact it was
                # written for: a rep is only admitted when EVERY starved
                # coroutine is demonstrably starved on the echo path.
                detail = []
                if client_side:
                    detail.append(f"client-side={client_side}")
                if unattributable:
                    detail.append(f"unattributable={unattributable}")
                reasons.append(
                    f"degenerate-coroutine: min={min_a} < 0.5 * median={median_a}"
                    f" ({', '.join(detail)})"
                )
            else:
                # Every starved coroutine is dominated by the echo path. This
                # is the concentrated tail the gate exists to detect, so the rep
                # is VALID and the tail reaches the verdict.
                starvation["verdict"] = "concentrated-tail-is-a-result"
    floor = 5000 if concurrency >= 10 else 500 if concurrency == 1 else 1000
    if attempted < floor:
        reasons.append(f"min-attempts: attempted={attempted} < floor={floor}")
    out = {"ok": not reasons, "reasons": reasons}
    if starvation:
        # Recorded whichever way it went, so a run that was ADMITTED despite
        # starvation says so in probe.json rather than being indistinguishable
        # from a run with no starvation at all.
        out["starvation"] = starvation
    return out


async def _run(args: argparse.Namespace) -> dict:
    rtts_per_coro: List[List[int]] = [[] for _ in range(args.concurrency)]
    censored_rtts_per_coro: List[List[int]] = [[] for _ in range(args.concurrency)]
    attempts_per_coro: List[List[int]] = [[0] for _ in range(args.concurrency)]
    errors_per_coro: List[List[int]] = [[0] for _ in range(args.concurrency)]
    phase_per_coro = [
        {
            "connect_us": [],
            "drain_us": [],
            "read_us": [],
            "censored_read_us": [],
            "start_gap_us": [],
            "sleep_overshoot_us": [],
        }
        for _ in range(args.concurrency)
    ]
    per_attempt_timeout_s = getattr(
        args, "per_attempt_timeout_s", PER_ATTEMPT_TIMEOUT_S
    )
    censor_floor_us = _per_attempt_timeout_us(per_attempt_timeout_s)
    deadline = time.monotonic() + args.duration
    probe_coro = (
        _run_persistent_probe_coro
        if args.connection_mode == "persistent"
        else _run_per_attempt_probe_coro
    )
    coros = [
        probe_coro(
            args.target, args.port, args.payload_bytes, args.min_interval_ms, deadline,
            rtts_per_coro[i], attempts_per_coro[i], errors_per_coro[i],
            phase_per_coro[i], censored_rtts_per_coro[i],
            per_attempt_timeout_s=per_attempt_timeout_s,
        )
        for i in range(args.concurrency)
    ]
    await asyncio.gather(*coros)

    rtts_us: List[int] = []
    for sublist in rtts_per_coro:
        rtts_us.extend(sublist)
    censored_rtts_us: List[int] = []
    for sublist in censored_rtts_per_coro:
        censored_rtts_us.extend(sublist)
    attempts = [c[0] for c in attempts_per_coro]
    errors = sum(c[0] for c in errors_per_coro)

    completed = len(rtts_us)
    attempted = sum(attempts)
    combined_rtts_us = _combine_completed_and_censored(
        rtts_us,
        censored_rtts_us=censored_rtts_us,
        errors=errors,
        censor_floor_us=censor_floor_us,
    )
    achieved_rps_total = completed / max(0.001, args.duration)

    # R1 MED 4: report the distribution of achieved attempt-rate
    # across coroutines so closed-loop overload diagnosis can
    # distinguish client-side saturation (uniform low rate) from
    # probe-path asymmetry (one slow coroutine).
    #
    # Copilot R1: name the field `attempts_per_second` so it doesn't
    # get conflated with the completion-rate `achieved_rps_total`.
    # An attempt counts whether or not the echo round-trip completed,
    # so this is a workload-offered metric, not a completion metric.
    per_coro_aps = [a / max(0.001, args.duration) for a in attempts]
    if len(per_coro_aps) >= 2:
        cuts4 = statistics.quantiles(per_coro_aps, n=4, method="inclusive")
        per_coro_iqr = cuts4[2] - cuts4[0]
        per_coro_median = statistics.median(per_coro_aps)
    elif per_coro_aps:
        per_coro_iqr = 0.0
        per_coro_median = per_coro_aps[0]
    else:
        per_coro_iqr = 0.0
        per_coro_median = 0.0

    phase_names = [
        "connect_us",
        "drain_us",
        "read_us",
        "start_gap_us",
        "sleep_overshoot_us",
    ]
    phase_samples = {
        name: [
            value
            for coro_phases in phase_per_coro
            for value in coro_phases.get(name, [])
        ]
        for name in phase_names
    }
    coroutine_diagnostics = [
        coroutine_diagnostic_record(
            i,
            attempts[i],
            len(rtts_per_coro[i]),
            errors_per_coro[i][0],
            rtts_per_coro[i],
            phase_per_coro[i],
        )
        for i in range(args.concurrency)
    ]

    return {
        "config": {
            "target": args.target, "port": args.port,
            "concurrency": args.concurrency,
            "duration_s": args.duration,
            "payload_bytes": args.payload_bytes,
            "connection_mode": args.connection_mode,
            "min_interval_ms": args.min_interval_ms,
        },
        "totals": {
            "attempted": attempted,
            "completed": completed,
            "errors": errors,
            "error_rate": errors / max(1, attempted),
            "attempts_per_coroutine": attempts,
            "achieved_rps_total": achieved_rps_total,
            "attempts_per_second_per_coroutine_median": per_coro_median,
            "attempts_per_second_per_coroutine_iqr": per_coro_iqr,
        },
        "phase_us": {
            name: _compute_phase_percentiles(values)
            for name, values in phase_samples.items()
        },
        "coroutines": coroutine_diagnostics,
        "rtt_us": _compute_percentiles(combined_rtts_us),
        "completed_rtt_us": _compute_percentiles(rtts_us),
        "histogram_us": {
            "buckets": HISTOGRAM_BUCKETS_US,
            "counts": _compute_histogram(combined_rtts_us),
        },
        "validity": compute_validity(
            args.concurrency, attempts, completed, errors,
            coroutine_diagnostics,
        ),
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--concurrency", type=int, required=True)
    p.add_argument("--duration", type=float, required=True)
    p.add_argument("--payload-bytes", type=int, default=64)
    p.add_argument(
        "--connection-mode",
        choices=("per-attempt", "persistent"),
        default="per-attempt",
        help=(
            "per-attempt opens a new TCP connection per echo transaction; "
            "persistent keeps one connection per coroutine"
        ),
    )
    p.add_argument(
        "--min-interval-ms",
        type=float,
        default=0.0,
        help="minimum start-to-start interval per coroutine in milliseconds",
    )
    p.add_argument("--out", required=True)
    args = p.parse_args()
    result = asyncio.run(_run(args))
    with open(args.out, "w") as f:
        json.dump(result, f, indent=2)
    return 0 if result["validity"]["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
