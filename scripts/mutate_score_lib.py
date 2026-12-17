#!/usr/bin/env python3
"""Canonical verdict scorer shared by scripts/mutate-9*.py (#20494).

Matches scripts/mutate-lib.sh verdict semantics across Go (`go test -json`),
Rust (`cargo test`), and Python (`unittest`) historical mutation matrices:
  - Infrastructure invalidation (real ENOSPC excluding `injected:`, OOM,
    SIGKILL) -> VOID(infrastructure: ...)
  - Build break -> VOID(build)
  - Hang (outer TimeoutExpired or inner `panic: test timed out` / wrapper VOID
    banner) -> VOID(hang)
  - Non-zero test exit without any named test failure (binary crash, TestMain
    panic, package-only fail) -> VOID(crash: nonzero exit without test failure)
  - Under-collection or skipped target cells -> VOID(...)
  - Target test failed -> KILLED
  - Only non-target (collateral) tests failed -> ESCAPED(other tests failed: ...)
  - Clean green pass -> ESCAPED
"""

import json
import re

_ANSI_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text):
    return _ANSI_RE.sub("", text)


def has_real_infra_error(blob, *, check_sigkill=False):
    for raw in _strip_ansi(blob).splitlines():
        low = raw.lower()
        if "injected:" in low:
            continue
        if "no space left on device" in low or "cannot allocate memory" in low:
            return True
        if check_sigkill and "process didn't exit successfully:" in low and "signal: 9, sigkill" in low:
            return True
    return False


def has_go_timeout(blob):
    return (
        "panic: test timed out" in blob
        or "go-test VOID: go test hit its -timeout in " in blob
    )


def score_go_test_json(
    stdout,
    stderr,
    returncode,
    target_pattern,
    *,
    min_tests=1,
    anchor_target=False,
    require_no_target_skips=False,
    timed_out=False,
):
    blob = (stdout or "") + (stderr or "")
    if has_real_infra_error(blob):
        return "VOID(infrastructure: disk or memory)", [], []

    ran, failed, skipped = set(), set(), set()
    build_fail = "[build failed]" in blob or "build failed" in (stderr or "")
    for line in (stdout or "").splitlines():
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if not isinstance(ev, dict):
            continue
        t = ev.get("Test")
        a = ev.get("Action")
        if t:
            if a == "run":
                ran.add(t)
            elif a == "fail":
                failed.add(t)
            elif a == "skip":
                skipped.add(t)
        elif a == "output" and "build failed" in (ev.get("Output") or ""):
            build_fail = True

    if build_fail:
        return "VOID(build)", [], []
    if timed_out or has_go_timeout(blob):
        return "VOID(hang)", [], []
    if returncode != 0 and not failed:
        return "VOID(crash: nonzero exit without test failure)", [], []
    if len(ran) < min_tests:
        return f"VOID(collected {len(ran)})", [], []

    pat = (r"^(?:" + target_pattern + r")$") if anchor_target else target_pattern
    tgt = re.compile(pat)
    tran = {t for t in ran if tgt.search(t)}
    tskip = {t for t in skipped if tgt.search(t)}
    texec = tran - tskip
    if not texec:
        return f"VOID(no target cell executed; skipped={sorted(tskip)[:3]})", [], []
    if require_no_target_skips and tskip:
        return f"VOID(target cells skipped: {sorted(tskip)[:3]})", [], []

    killers = sorted(t for t in failed if tgt.search(t))
    others = sorted(t for t in failed if not tgt.search(t))
    if killers:
        return "KILLED", killers, others
    if others:
        return f"ESCAPED(other tests failed: {' '.join(others)})", [], others
    return "ESCAPED", [], []


def score_rust_cargo_outputs(runs, target_pattern, *, timed_out=False):
    if timed_out:
        return "VOID(hang)", [], []
    tgt = re.compile(target_pattern)
    executed = set()
    failed_all = set()
    for stdout, stderr, returncode in runs:
        blob = _strip_ansi((stdout or "") + (stderr or ""))
        if has_real_infra_error(blob, check_sigkill=True):
            return "VOID(infrastructure: disk or memory)", [], []
        if "could not compile" in blob or re.search(r"^error\[E\d+\]", blob, re.M):
            return "VOID(build)", [], []
        run_failed = set()
        for m in re.finditer(r"^test (\S+) \.\.\. (ok|FAILED)$", blob, re.M):
            name, res = m.group(1), m.group(2)
            executed.add(name)
            if res == "FAILED":
                run_failed.add(name)
                failed_all.add(name)
        if returncode != 0 and not run_failed:
            return "VOID(crash: nonzero exit without test failure)", [], []

    if not any(tgt.search(t) for t in executed):
        return "VOID(target cells did not execute)", [], []
    killers = sorted(t for t in failed_all if tgt.search(t))
    others = sorted(t for t in failed_all if not tgt.search(t))
    if killers:
        return "KILLED", killers, others
    if others:
        return f"ESCAPED(other tests failed: {' '.join(others)})", [], others
    return "ESCAPED", [], []


def _parse_python_unittest_verbose(out):
    """Extract observed executed and skipped test names from `unittest -v` output (#20913).

    Handles both single-line (`test_x (mod.Cls.test_x) ... ok`) and multi-line
    docstring (`test_x (mod.Cls.test_x)\\nDocstring ... ok`) records. Names are
    normalized to `Cls.test_x` (last two dot-separated components) to match
    `FAIL:`/`ERROR:` headings and `expect_test`.
    """
    executed = set()
    skipped = set()
    pending_name = None
    re_single = re.compile(
        r"^\w+ \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$"
    )
    re_header = re.compile(r"^\w+ \(([\w.]+)\)\s*$")
    re_doc_outcome = re.compile(
        r"^.* \.\.\. (ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)\s*$"
    )

    def _record(qual, outcome):
        short = ".".join(qual.split(".")[-2:])
        if outcome.startswith("skipped"):
            skipped.add(short)
        else:
            executed.add(short)

    for line in out.splitlines():
        m = re_single.match(line)
        if m:
            _record(m.group(1), m.group(2))
            pending_name = None
            continue
        if pending_name is not None:
            dm = re_doc_outcome.match(line)
            if dm:
                _record(pending_name, dm.group(1))
                pending_name = None
                continue
        hm = re_header.match(line)
        if hm:
            pending_name = hm.group(1)
        else:
            pending_name = None
    return executed, skipped


def score_python_unittest_output(
    stdout,
    stderr,
    returncode,
    expect_test=None,
    *,
    min_tests=50,
    timed_out=False,
):
    if timed_out:
        return "VOID(hang)", [], 0
    out = (stdout or "") + (stderr or "")
    if has_real_infra_error(out):
        return "VOID(infrastructure: disk or memory)", [], 0
    m = re.search(r"^Ran (\d+) tests?", out, re.M)
    ran = int(m.group(1)) if m else 0
    failed = sorted({
        ".".join(q.split(".")[-2:])
        for q in re.findall(r"^(?:FAIL|ERROR): \w+ \(([\w.]+)\)", out, re.M)
    })
    observed_executed, observed_skipped = _parse_python_unittest_verbose(out)
    observed_executed.update(failed)
    skip_m = re.search(r"^(?:OK|FAILED) \([^)]*skipped=(\d+)[^)]*\)", out, re.M)
    summary_skipped = int(skip_m.group(1)) if skip_m else 0
    skipped_count = max(summary_skipped, len(observed_skipped))
    executed_count = max(0, ran - skipped_count)
    if "_FailedTest" in out or executed_count < min_tests:
        return (
            f"VOID(executed={executed_count} ran={ran} skipped={skipped_count} or load failure)",
            failed,
            executed_count,
        )
    if returncode != 0 and not failed:
        return "VOID(crash: nonzero exit without test failure)", [], executed_count
    if expect_test is not None:
        if expect_test in observed_skipped:
            return f"VOID(target cell skipped: {expect_test})", failed, executed_count
        if expect_test in failed:
            return "KILLED", failed, executed_count
        if expect_test not in observed_executed:
            return f"VOID(target cell did not execute: {expect_test})", failed, executed_count
        if failed:
            return f"ESCAPED(other tests failed: {' '.join(failed)})", failed, executed_count
        return "ESCAPED", [], executed_count
    return ("KILLED" if failed else "ESCAPED"), failed, executed_count


def aggregate_final_verdict(verdicts):
    if any(v in ("KILLED", "KILLED(compile)") for v in verdicts):
        return "KILLED"
    if any(v.startswith("VOID") for v in verdicts):
        return "VOID"
    return "ESCAPED"
