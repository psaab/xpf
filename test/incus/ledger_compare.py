#!/usr/bin/env python3
"""Compare the newest gate run against a band over the last K green runs.

Reads ``test/results/ledger.d/`` (written by ``test/incus/harness-result.sh``)
and answers ONE question about one gate at one env: is the newest headline
metric inside the distribution of the runs we already trust?

Storage: one file per run (#8346)
---------------------------------
The ledger is a DIRECTORY of ``<run_id>.json`` shards, not one appended file.
Dozens of lanes run gates concurrently here, and every one of them appending to
a single tracked file made a merge conflict on ordinary operation. Every row is
a real record, so those conflicts were always union-resolvable -- which is
precisely the problem: a hand resolve on a data file, on every rebase, is where
a row gets dropped by accident, and one did.

One file per run removes the decision instead of adding a rule to remember
under merge pressure: two writers never touch the same path, because ``run_id``
is already unique per run and already in the row. No merge driver is involved
at all, which matters because this repo's ``.git/config`` shadowed git's
built-in ``union`` driver with a no-op for months (#8348) and silently dropped
three real rows.

A legacy single-file ``ledger.jsonl`` is still READ wherever one is named --
:func:`load_ledger_text` accepts either -- because history is full of them and
:func:`run_ids_at_rev` has to see across the migration. Nothing WRITES one.

Why a band and not "compare against the previous run"
-----------------------------------------------------
A single prior value cannot tell a regression from a flake, so a comparator
built on it either cries wolf or is tuned until it says nothing. The band is a
robust interval over the last ``MIN_BASELINE_RUNS`` **green** runs at the same
env and measurement scope; a run outside it is reported, a run inside it is
not, and the number of runs that went into the band is printed so a thin
baseline is visible rather than implied.

Three rules carry the whole design, and each one is a mutation cell in
``ledger_compare_test.py`` because a comparator with a broken band is
INDISTINGUISHABLE from a healthy one on every green run -- and a loop is green
almost all the time by construction:

1. **VOID rows never enter the band.** A void is not a data point. It is the
   record of a run that did not measure what it claims to, and letting one into
   a baseline is the direct generalisation of the failure
   ``newflow_ceiling_analyze.py`` documents at length -- a missing input
   degrading into a value that then skips the gate reading it.
2. **``NO-BASELINE`` is not ``PASS``.** "We have no grounds to judge this" and
   "this is fine" are different answers. Collapsing them is how a loop stops
   being able to say anything, and it is the collapse that a green history
   hides best.
3. **Fewer than K green rows is NO-BASELINE, full stop.** K is 3. Two points
   have no dispersion to speak of and a band drawn through them is a number
   with the shape of evidence.

Drift is IN scope, beside the rolling window rather than inside it (#9922
F-088). The rolling band judges each step against the last K greens and so
absorbs a slow decay one step at a time; the pinned baseline (the FIRST K
greens) judges the newest run against genesis and the result carries the
cumulative displacement plus a drift flag. Drift is reported, not failed:
attribution needs a human.

Flake vs. regression without re-running blindly
-----------------------------------------------
Every row carries invariant metrics beside its headline. When the headline
leaves the band, each invariant that has its own baseline is banded too:

* headline moved, every invariant held        -> ``flake-candidate``
* headline moved, some invariant moved too    -> ``regression-candidate``
* headline moved, NO invariant has a baseline -> ``undetermined``

The third is deliberately not folded into the first. "Every invariant held" and
"there were no invariants to check" are the same sentence only if you do not
look, and the empty set is exactly where a check fails to a value
indistinguishable from healthy.

Falsifiability of this module
-----------------------------
If the property is FALSE (the metric really regressed): ``REGRESSION``, with
the value, the band, the K that produced it, and the build sha of the newest
row and of the baseline.
If the measurement did not happen: ``VOID`` (the newest row is void) or
``NO-BASELINE`` (too few greens). Never ``WITHIN-BAND``.
On an empty set (no rows for this gate/env at all): ``NO-BASELINE``, never a
pass.
If the ledger itself is damaged (an unparseable line, a committed conflict
marker): ``LEDGER-CORRUPT`` naming the first bad line -- never a silent skip,
because a skipped row does not count toward K while looking like it does.

Exit status
-----------
Deliberately mirrors ``mouse_latency_aggregate.py``, the one tool in the tree
that got this right, and NOT ``newflow_ceiling_analyze.py``, whose exit 1 means
the opposite:

    0  WITHIN-BAND or IMPROVED, and the newest row is a PASS
    1  REGRESSION, or the newest row is a FAIL -- measured, and bad
    2  VOID / NO-BASELINE / LEDGER-CORRUPT -- undetermined, NOT a pass

The verdict a caller should act on is the ``outcome`` STRING, not this integer;
the integer exists because a shell caller needs one and defaulting it would
repeat the confusion this whole layer was built to end.
"""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
import math
import re

import statistics
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

#: Green runs required before a REGRESSION may be claimed at all. Below this the
#: answer is NO-BASELINE. Three is the floor, not a target: two points have no
#: dispersion and a band through them is a number wearing the shape of evidence.
MIN_BASELINE_RUNS = 3

#: Half-width of the band, in robust standard deviations. 1.4826 * MAD is the
#: consistency constant that makes the median absolute deviation an estimator of
#: sigma for normal data; the median/MAD pair is used rather than mean/stddev so
#: that ONE bad run inside the baseline cannot widen the band enough to hide the
#: next one.
BAND_Z = 3.0

#: Minimum half-width as a fraction of |median|, applied when the baseline is
#: tighter than this. Without it a perfectly repeatable gate gets a zero-width
#: band and every run after it reports REGRESSION on ordinary jitter. With it
#: too large, a real regression fits inside the band and is never reported --
#: which is why "widen the band" is one of the required mutation cells.
BAND_REL_FLOOR = 0.05

VERDICTS = ("PASS", "FAIL", "VOID")
EXE_CHECKS = ("MATCH", "MISMATCH", "UNAVAILABLE", "NOT-APPLICABLE")
MEASUREMENT_SCOPES = ("cluster", "hermetic")
REQUIRED_KEYS = (
    "schema",
    "run_id",
    "ts",
    "gate",
    "env",
    "verdict",
    "void_reason",
    "headline_metric",
    "headline_direction",
    "metrics",
    "build_git_sha",
    "exe_check",
)

#: #19126: rows committed WITHOUT ``exe_check``, although REQUIRED_KEYS has
#: required it, and run-selftests.sh has linted for it, since b3f5b06807
#: (2026-09-02). These three are hand-written parent-judged FAIL rows from
#: 2026-11-04 (deb_version null): the binary they judged was never checked, so
#: no exe_check value can be recorded for them without fabricating one. Each is
#: exempt from THAT ONE key, and only while its content is exactly the content
#: committed then: the value is the sha256 of the row's canonical JSON
#: (``_canonical``). A new row, an edited row, or another row reusing one of
#: these run_ids still fails. Never add to this list to make a new row pass.
EXE_CHECK_GRANDFATHERED: Dict[str, str] = {
    # ae181ba784 test: record #18949 final cluster gate ledger rows (#18881)
    "18949parentjudged1": "942c2fd13895fb04ddeeeedf85236e4d482e7a972a94e32918bf7cbd6b17640d",
    # dd5576e664 test: record #18967 final loss gate ledger rows (#17244)
    "18967parentjudged1": "34418dd53a222dbea87e31e7f6deb3fcad3b4818a09c138fc517e0c130eef854",
    # 9c5ac2b5de test: record #18970 loss cluster gate ledger rows (#18964)
    "18970parentjudged1": "bac5b59bd42a2ab66dfe7c8ffdf257be61d28766ff12efaa2ce2580bff69459f",
}

# Outcomes.
REGRESSION = "REGRESSION"
WITHIN_BAND = "WITHIN-BAND"
IMPROVED = "IMPROVED"
NO_BASELINE = "NO-BASELINE"
VOID = "VOID"
LEDGER_CORRUPT = "LEDGER-CORRUPT"


class LedgerError(Exception):
    """The ledger could not be read as a ledger. Never a comparison result."""


# ---------------------------------------------------------------------------
# Storage: a directory of <run_id>.json shards, or a legacy single .jsonl
# ---------------------------------------------------------------------------

#: Directory name under test/results/ holding one JSON object per run.
LEDGER_DIR_NAME = "ledger.d"

#: The pre-#8346 single-file ledger. Never written any more; still read, because
#: every merge parent from before the migration has one and the merge-
#: completeness guard must see across that boundary.
LEGACY_LEDGER_NAME = "ledger.jsonl"


def default_ledger_path() -> str:
    """The repo's ledger: the shard directory, or the legacy file if that is
    all this checkout has."""
    import pathlib

    results = pathlib.Path(__file__).resolve().parents[2] / "test" / "results"
    shards = results / LEDGER_DIR_NAME
    if shards.is_dir():
        return str(shards)
    legacy = results / LEGACY_LEDGER_NAME
    if legacy.exists():
        return str(legacy)
    return str(shards)


def shard_paths(directory: str) -> List[str]:
    """Every shard in a ledger directory, in a deterministic order.

    Sorted so two runs of the comparator over one directory read the rows in
    the same order. Order does not change a verdict -- :func:`compare` sorts by
    the ``ts`` FIELD -- but a non-deterministic read order would make a
    difference between two runs impossible to attribute.
    """
    import pathlib

    d = pathlib.Path(directory)
    if not d.is_dir():
        return []
    return [str(p) for p in sorted(d.glob("*.json"))]


def load_ledger_text(path: str) -> str:
    """Read a ledger -- a shard DIRECTORY or a legacy single file -- as JSONL.

    Returning text rather than rows is deliberate. Every check below
    (:func:`lint_ledger`, :func:`parse_ledger`, :func:`run_ids`) was written
    against JSONL text and is exercised by cells against JSONL text; making the
    storage change produce the SAME text keeps the storage change from touching
    the band arithmetic at all. ``ledger_compare_test.py`` pins that as an
    equivalence rather than asserting it here: the band over the sharded rows
    must equal the band over the same rows as one file.

    Each shard is emitted as ONE line, so a hand-edited pretty-printed shard is
    re-compacted rather than producing a stream of unparseable fragments. A
    shard that does not parse is passed through verbatim so the linter reports
    it by name instead of this function swallowing it.

    A missing path returns "" -- the caller decides whether "no ledger" is a
    read error or the empty-ledger FAIL, and those are different answers.
    """
    import pathlib

    p = pathlib.Path(path)
    if p.is_dir():
        out = []
        for shard in shard_paths(path):
            raw = pathlib.Path(shard).read_text(encoding="utf-8").strip()
            if not raw:
                continue
            try:
                out.append(json.dumps(json.loads(raw), separators=(",", ":"), ensure_ascii=False))
            except ValueError:
                # Not parseable: hand it to the linter as-is, flattened so it
                # stays one "line" and is reported once rather than N times.
                out.append(raw.replace("\n", " "))
        return "\n".join(out)
    if p.exists():
        return p.read_text(encoding="utf-8")
    return ""


def lint_shard_names(directory: str) -> List[str]:
    """Each shard's FILENAME must equal the ``run_id`` it contains.

    Under one-file-per-run the filename IS the identity: it is what makes two
    concurrent writers conflict-free, and it is what
    :func:`run_ids_at_rev` reads out of a git tree WITHOUT parsing the file. A
    shard whose name and payload disagree breaks both properties silently --
    the tree-level run-id set would name a run the file does not describe.

    Empty on a legacy single-file ledger: there are no filenames to check, and
    reporting a problem for a layout that has none would make the legacy path
    permanently red.
    """
    import pathlib

    problems: List[str] = []
    if not pathlib.Path(directory).is_dir():
        return problems
    for shard in shard_paths(directory):
        name = pathlib.Path(shard).stem
        try:
            row = json.loads(pathlib.Path(shard).read_text(encoding="utf-8"))
        except ValueError as exc:
            problems.append(f"{shard}: not parseable as JSON ({exc})")
            continue
        if not isinstance(row, dict):
            problems.append(f"{shard}: not a JSON object")
            continue
        if row.get("run_id") != name:
            problems.append(
                f"{shard}: filename says run_id {name!r} but the row says "
                f"{row.get('run_id')!r} — the filename IS the identity under "
                "one-file-per-run"
            )
    return problems


# ---------------------------------------------------------------------------
# Parsing and linting
# ---------------------------------------------------------------------------


def lint_row(row: object, lineno: int) -> List[str]:
    """Return the list of contract violations in one row (empty == clean).

    This is the SAME contract ``harness_result_emit`` enforces at write time.
    Checking it again at read time is not redundant: the ledger is a tracked
    file that a merge, a hand edit, or a committed conflict marker can damage
    after the emitter is done with it.
    """
    errs: List[str] = []
    if not isinstance(row, dict):
        return [f"line {lineno}: not a JSON object"]
    grandfathered = _exe_check_grandfathered(row)
    for k in REQUIRED_KEYS:
        if k not in row and not (k == "exe_check" and grandfathered):
            errs.append(f"line {lineno}: missing required key {k!r}")
    if errs:
        return errs
    verdict = row["verdict"]
    if verdict not in VERDICTS:
        errs.append(f"line {lineno}: verdict {verdict!r} is not one of {VERDICTS}")
    if not grandfathered and row["exe_check"] not in EXE_CHECKS:
        errs.append(f"line {lineno}: exe_check {row['exe_check']!r} is not one of {EXE_CHECKS}")
    measurement_scope = row.get("measurement_scope")
    if measurement_scope is not None and measurement_scope not in MEASUREMENT_SCOPES:
        errs.append(
            f"line {lineno}: measurement_scope {measurement_scope!r} "
            f"is not one of {MEASUREMENT_SCOPES}"
        )
    reason = row.get("void_reason") or ""
    if verdict == "VOID" and not reason:
        errs.append(f"line {lineno}: VOID row with an empty void_reason")
    if verdict in ("PASS", "FAIL") and reason:
        errs.append(f"line {lineno}: {verdict} row carries a void_reason {reason!r}")
    if verdict in ("PASS", "FAIL") and row.get("exe_check") in ("MISMATCH", "UNAVAILABLE"):
        errs.append(
            f"line {lineno}: {verdict} row with exe_check={row['exe_check']} — a "
            "measurement of a binary that cannot be named is a VOID (#2176)"
        )
    metrics = row.get("metrics")
    if not isinstance(metrics, dict):
        errs.append(f"line {lineno}: metrics is not an object")
        return errs
    for k, v in metrics.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            errs.append(f"line {lineno}: metric {k!r} has non-numeric or non-finite value {v!r}")
    duration_s = row.get("duration_s")
    if duration_s is not None and (
        isinstance(duration_s, bool)
        or not isinstance(duration_s, (int, float))
        or not math.isfinite(duration_s)
    ):
        errs.append(f"line {lineno}: duration_s has non-numeric or non-finite value {duration_s!r}")
    if verdict in ("PASS", "FAIL"):
        if not metrics:
            errs.append(f"line {lineno}: {verdict} row with an empty metrics map")
        headline = row.get("headline_metric") or ""
        if headline not in metrics:
            errs.append(
                f"line {lineno}: headline_metric {headline!r} is absent from the row's "
                f"own metrics {sorted(metrics)}"
            )
        if row.get("headline_direction") not in ("higher-better", "lower-better", "neither"):
            errs.append(
                f"line {lineno}: headline_direction {row.get('headline_direction')!r} is "
                "not one of higher-better / lower-better / neither"
            )
    return errs


def _canonical(row: Dict) -> str:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _reject_nonfinite_json_constant(token: str) -> None:
    raise ValueError(f"non-finite JSON constant {token!r} is forbidden (#20886)")


def _exe_check_grandfathered(row: Dict) -> bool:
    """#19126: the row lacks ``exe_check`` and is, byte for byte, one of the
    rows EXE_CHECK_GRANDFATHERED names."""
    if "exe_check" in row:
        return False
    want = EXE_CHECK_GRANDFATHERED.get(row.get("run_id"))
    return want is not None and hashlib.sha256(_canonical(row).encode()).hexdigest() == want


def lint_ledger(text: str) -> List[str]:
    """Lint a whole ledger. Returns the list of problems; empty == clean.

    An EMPTY ledger is a problem, not a clean sweep: linting zero rows and
    reporting success is the empty-set pass that ``run-selftests.sh`` already
    guards against in three other places.

    A repeated ``run_id`` whose payload is IDENTICAL is not a problem -- it is
    the benign `merge=union` artifact of both branches carrying the same row,
    and :func:`parse_ledger` dedupes it. A repeat whose payload DIFFERS is
    corruption: two different runs claiming one identity, which would put a
    foreign measurement into a band.

    WHAT THIS CANNOT SEE (#8346): a row that is simply MISSING. Every check
    here is over the rows that are present, so a dropped row leaves a
    well-formed, internally consistent, lint-clean file. Three real gate
    records were lost to a no-op ``merge.union.driver`` and this leg stayed
    green throughout. :func:`lint_merge_completeness` is the check that can
    see it, because it compares against the merge parents rather than against
    the file alone.
    """
    problems: List[str] = []
    seen = 0
    by_run_id: Dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        seen += 1
        try:
            row = json.loads(line, parse_constant=_reject_nonfinite_json_constant)
        except ValueError as exc:
            problems.append(f"line {lineno}: not parseable as JSON ({exc})")
            continue
        row_errs = lint_row(row, lineno)
        problems.extend(row_errs)
        if row_errs or not isinstance(row, dict):
            continue
        run_id = row.get("run_id")
        canon = _canonical(row)
        if run_id in by_run_id and by_run_id[run_id] != canon:
            problems.append(
                f"line {lineno}: run_id {run_id!r} repeats with DIFFERENT content — "
                "two runs claiming one identity"
            )
        by_run_id.setdefault(run_id, canon)
    if seen == 0:
        problems.append("the ledger has zero rows — linting an empty ledger is not a pass")
    return problems


def run_ids(text: str) -> set:
    """The set of ``run_id`` values in a ledger, ignoring damaged lines.

    Deliberately tolerant where :func:`parse_ledger` refuses: this is used by
    :func:`lint_merge_completeness`, whose job is to answer "did a row go
    MISSING", and a parent that also has a damaged line should not mask that.
    """
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("run_id"), str):
            out.add(row["run_id"])
    return out


def lint_merge_completeness(merged: str, parents: Sequence[str]) -> List[str]:
    """A merge result must retain every ``run_id`` present in EITHER parent.

    #8346: this is the check :func:`lint_ledger` structurally cannot make, and
    the distinction is the whole point. ``lint_ledger`` keys on a repeated
    ``run_id`` whose payload DIFFERS -- corruption. A row that is simply GONE
    leaves a well-formed, internally consistent, perfectly lint-clean file. It
    is the "fails to a value indistinguishable from healthy" shape: nothing in
    the surviving rows says anything is missing.

    That is not hypothetical. `merge.union.driver = true` in this repo's
    ``.git/config`` shadowed git's BUILT-IN union driver with a no-op, so every
    ``merge=union`` file silently resolved to "ours" -- no conflict, no warning,
    not even a line in the merge summary, while ``git check-attr`` reported
    ``merge: union`` throughout. Three real gate records were lost that way
    before anyone noticed, and they were noticed by hand.

    A SET check, not a count. Counting rows would pass a merge that dropped one
    row and added another, which is exactly the coincidence a count cannot see.

    Mechanism-independent by design: it does not care WHY a row vanished, so it
    survives the config being fixed, the storage moving to one-file-per-run, or
    a future driver regressing again.
    """
    # #8346 note: the SET LOGIC moved to lint_merge_completeness_ids so a caller
    # that already has the ids -- read off shard FILENAMES in a git tree,
    # without parsing anything -- can use it directly. This text-taking
    # signature is kept as the public door rather than replaced, because
    # #8349's cells drive the guard through it; retiring it would leave the
    # logic tested only through the newer path and quietly decommission the
    # tests that were written against the real incident.
    return lint_merge_completeness_ids(run_ids(merged), [run_ids(p_) for p_ in parents])


def lint_merge_completeness_ids(merged: set, parents: Sequence[set]) -> List[str]:
    """The set check itself, over run-id SETS rather than ledger text.

    Same rule, same message, one layer down: a commit (single-parent or merge)
    must retain every ``run_id`` present in any parent. A SET check and not a
    count -- a count is satisfied by a commit that dropped one row and added
    another, which is exactly the coincidence a count cannot see.
    """
    kind = "merge" if len(parents) >= 2 else "commit"
    problems: List[str] = []
    for idx, parent in enumerate(parents):
        missing = set(parent) - set(merged)
        if missing:
            problems.append(
                f"{kind} dropped {len(missing)} run_id(s) present in parent {idx}: "
                + ", ".join(sorted(missing))
                + " — the ledger is append-only and nothing prunes it, so a "
                "shrink is never legitimate"
            )
    return problems


def run_ids_at_rev(rev: str, *, run=None) -> set:
    """Every ``run_id`` recorded at a git revision, across BOTH layouts.

    This is the transition-safety of the #8349 guard, and it is the one place
    the storage change could have silently disarmed it.

    ``lint_merge_completeness`` compares the merge result's run-id set against
    each PARENT's. After #8346 a parent that predates the migration has no
    ``ledger.d/`` at all -- so a source that read only the new layout would
    return the EMPTY SET for it, ``missing`` would be empty, and the guard would
    pass vacuously. It would pass loudest on exactly the merge most likely to
    drop rows: the migration's own, whose other parent is legacy-only. A
    detector that reports "none dropped" because it looked in the wrong place
    is worse than no detector, which is the lesson #8348 already cost us.

    So both sources are read at every rev and unioned:

    * ``git show <rev>:test/results/ledger.jsonl`` -- ids parsed out of the
      legacy file, if it exists at that rev;
    * ``git ls-tree --full-tree --name-only <rev> test/results/ledger.d/`` --
      ids read straight off the FILENAMES, with no parsing at all, because
      under one-file-per-run the filename is the identity.

    The second source is strictly more robust than the first: a shard whose
    CONTENT was damaged still contributes its id, so a merge that damaged a row
    is reported by the linter rather than being invisible to the guard because
    the guard could not parse it. ``lint_shard_names`` is what keeps that
    trustworthy by pinning filename == payload id.

    Returns the empty set for a rev that has neither -- correct, and the reason
    the guard is only meaningful when at least one parent is non-empty. Raises
    :class:`LedgerError` if ``git ls-tree`` exits non-zero (fail-closed on
    missing/corrupt git objects).
    """
    import subprocess

    if run is None:
        run = lambda cmd: subprocess.run(  # noqa: E731
            cmd, capture_output=True, text=True, errors="surrogateescape"
        )

    out = set()

    legacy = run(["git", "show", f"{rev}:test/results/{LEGACY_LEDGER_NAME}"])
    if legacy.returncode == 0:
        out |= run_ids(legacy.stdout)

    tree = run(
        [
            "git",
            "ls-tree",
            "--full-tree",
            "--name-only",
            rev,
            f"test/results/{LEDGER_DIR_NAME}/",
        ]
    )
    if tree.returncode != 0:
        err = _safe_stderr(tree) or f"exit {tree.returncode}"
        raise LedgerError(f"git ls-tree failed at {rev[:12]} ({err})")
    for line in tree.stdout.splitlines():
        name = line.strip().rsplit("/", 1)[-1]
        if name.endswith(".json"):
            out.add(name[: -len(".json")])
    return out


def _safe_stderr(res) -> str:
    """UTF-8-safe stripped stderr from a subprocess-like result."""
    raw = getattr(res, "stderr", "") or ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace").strip()
    return raw.encode("utf-8", "replace").decode("utf-8").strip()


def _ledger_layout_at_rev(rev: str, *, run) -> Tuple[set, set, bool]:
    """Read ``(shard_ids, legacy_ids, has_legacy)`` at ``rev``, failing closed on git errors.

    Uses ``git ls-tree --full-tree --name-only`` so subdirectory CWDs never
    collapse to empty sets. Only invokes ``git show`` on ``ledger.jsonl`` when
    ``ls-tree`` proves that path exists at ``rev``, and raises :class:`LedgerError`
    on any non-zero exit from ``git ls-tree`` or ``git show``.
    """
    legacy_path = f"test/results/{LEGACY_LEDGER_NAME}"
    shard_prefix = f"test/results/{LEDGER_DIR_NAME}/"
    tree = run(
        [
            "git",
            "ls-tree",
            "--full-tree",
            "--name-only",
            rev,
            legacy_path,
            shard_prefix,
        ]
    )
    if tree.returncode != 0:
        err = _safe_stderr(tree) or f"exit {tree.returncode}"
        raise LedgerError(f"git ls-tree failed at {rev[:12]} ({err})")

    shard_ids = set()
    has_legacy = False
    for line in tree.stdout.splitlines():
        path = line.strip()
        if path == legacy_path:
            has_legacy = True
        elif path.startswith(shard_prefix):
            name = path.rsplit("/", 1)[-1]
            if name.endswith(".json"):
                shard_ids.add(name[: -len(".json")])

    legacy_ids = set()
    if has_legacy:
        legacy_res = run(["git", "show", f"{rev}:{legacy_path}"])
        if legacy_res.returncode != 0:
            err = _safe_stderr(legacy_res) or f"exit {legacy_res.returncode}"
            raise LedgerError(f"git show failed for {rev[:12]}:{legacy_path} ({err})")
        legacy_ids = run_ids(legacy_res.stdout)

    return shard_ids, legacy_ids, has_legacy


def _row_fingerprint_at_rev(
    rev: str,
    run_id: str,
    *,
    run,
    has_shard: bool,
    has_legacy: bool,
    allow_legacy: bool,
) -> Optional[Tuple[str, str]]:
    """Canonical identity of ``run_id`` at ``rev`` for restore verification.

    Returns ``("json", canonical_json)`` when the row parses as a JSON object,
    ``("raw", text)`` for an unparseable shard file, or ``None`` if absent or
    ambiguous. Raises :class:`LedgerError` if ``git show`` fails on a path
    that ``git ls-tree`` reported present.
    """
    if has_shard:
        shard_path = f"test/results/{LEDGER_DIR_NAME}/{run_id}.json"
        shard = run(["git", "show", f"{rev}:{shard_path}"])
        if shard.returncode != 0:
            err = _safe_stderr(shard) or f"exit {shard.returncode}"
            raise LedgerError(f"git show failed for {rev[:12]}:{shard_path} ({err})")
        try:
            row = json.loads(shard.stdout)
        except ValueError:
            return ("raw", shard.stdout)
        if isinstance(row, dict):
            return ("json", _canonical(row))
        return ("raw", shard.stdout)

    if allow_legacy and has_legacy:
        legacy_path = f"test/results/{LEGACY_LEDGER_NAME}"
        legacy_blob = run(["git", "show", f"{rev}:{legacy_path}"])
        if legacy_blob.returncode != 0:
            err = _safe_stderr(legacy_blob) or f"exit {legacy_blob.returncode}"
            raise LedgerError(f"git show failed for {rev[:12]}:{legacy_path} ({err})")
        matches = set()
        for line in legacy_blob.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and row.get("run_id") == run_id:
                matches.add(_canonical(row))
        if len(matches) == 1:
            return ("json", next(iter(matches)))
    return None


def _restored_verbatim(
    parent_rev: str,
    head_rev: str,
    run_id: str,
    *,
    run,
    parent_layout: Tuple[set, set, bool],
    head_layout: Tuple[set, set, bool],
) -> bool:
    """True iff ``run_id`` at ``head_rev`` matches its canonical content at ``parent_rev``
    in the active storage layout (blocking ``ledger.d/`` -> ``ledger.jsonl`` smuggling).
    """
    p_shards, _p_legacy, p_has_legacy = parent_layout
    h_shards, _h_legacy, h_has_legacy = head_layout
    require_head_shard = bool(p_shards) or bool(h_shards)
    p_fp = _row_fingerprint_at_rev(
        parent_rev,
        run_id,
        run=run,
        has_shard=run_id in p_shards,
        has_legacy=p_has_legacy,
        allow_legacy=run_id not in p_shards,
    )
    h_fp = _row_fingerprint_at_rev(
        head_rev,
        run_id,
        run=run,
        has_shard=run_id in h_shards,
        has_legacy=h_has_legacy,
        allow_legacy=not require_head_shard,
    )
    return p_fp is not None and h_fp is not None and p_fp == h_fp


def lint_commit_completeness(
    count: int = 25,
    *,
    head: str = "HEAD",
    run=None,
) -> Tuple[int, str]:
    """Check the last ``count`` first-parent commits for dropped ledger ``run_id``s.

    #8346 / #9046 / #19545: plain ``lint_ledger`` only inspects rows that are
    PRESENT, so a deleted shard leaves a lint-clean directory. Previously
    ``--lint-merge`` walked ``git rev-list --merges -n N HEAD``: under direct
    cherry-pick landing (no new merge commits), that froze forever on
    historical merges and was completely blind to single-parent shard deletions.

    This walks the last ``count`` first-parent commits from ``head`` (covering
    both single-parent direct landings and multi-parent merges) and verifies
    every commit retained every ``run_id`` from every parent in the active
    layout (enforcing the one-way #8346 ``ledger.jsonl -> ledger.d/`` migration
    so shards cannot be smuggled back into ``ledger.jsonl``). If an earlier
    commit in the window dropped a row that a subsequent commit restored
    verbatim at ``head`` (canonical content match in the active layout), the
    restore is disclosed rather than permanently bricking an append-only
    mainline; a still-missing, smuggled, or altered row fails closed (exit 1).

    Exit codes:
      0 — checked >= 1 parented commit(s), no un-restored drops
      1 — at least one commit dropped a run_id still missing, smuggled, or
          altered at ``head``
      2 — invalid count or unexpected git/object error (fail-closed)
      3 — nothing to check (git unavailable, not in a git work tree, or zero
          parented commits in the window)
    """
    import subprocess

    if run is None:
        run = lambda cmd: subprocess.run(  # noqa: E731
            cmd, capture_output=True, text=True, errors="surrogateescape"
        )

    if count < 1:
        return 2, f"lint-merge: invalid commit count {count} (must be >= 1)"

    try:
        wt = run(["git", "rev-parse", "--is-inside-work-tree"])
    except FileNotFoundError:
        return 3, "lint-merge: git not installed — nothing to check"
    if wt.returncode == 0:
        if wt.stdout.strip() != "true":
            return 3, "lint-merge: not a git work tree — nothing to check"
    else:
        err = _safe_stderr(wt)
        if "not a git repository" in err.lower():
            return 3, "lint-merge: not a git work tree — nothing to check"
        return 2, f"lint-merge: git rev-parse failed ({err or f'exit {wt.returncode}'})"

    rev_list = run(
        ["git", "rev-list", "--first-parent", "--parents", "-n", str(count), head]
    )
    if rev_list.returncode != 0:
        err = _safe_stderr(rev_list) or f"exit {rev_list.returncode}"
        return 2, f"lint-merge: git rev-list failed ({err})"

    entries = [line.split() for line in rev_list.stdout.splitlines() if line.strip()]
    if not entries:
        return 3, f"lint-merge: no commits in the last {count} — nothing to check"

    head_rev = entries[0][0]
    layout_cache: Dict[str, Tuple[set, set, bool]] = {}

    def layout_of(rev: str) -> Tuple[set, set, bool]:
        if rev not in layout_cache:
            layout_cache[rev] = _ledger_layout_at_rev(rev, run=run)
        return layout_cache[rev]

    try:
        head_layout = layout_of(head_rev)
        head_shards, head_legacy, _ = head_layout
        checked = 0
        merges = 0
        total_ids = len(head_shards if head_shards else head_legacy)
        restored_ids = set()
        failures: List[str] = []

        for parts in entries:
            rev, parents = parts[0], parts[1:]
            if not parents:
                continue
            is_merge = len(parents) >= 2
            kind = "merge" if is_merge else "commit"
            rev_shards, rev_legacy, _ = layout_of(rev)
            parent_layouts = [layout_of(p_) for p_ in parents]

            # Active-layout enforcement (#8346 one-way migration): once either
            # a parent or this commit holds shards in ledger.d/, ledger.jsonl
            # is ignored by --lint/--all/--coverage and cannot satisfy a
            # parent's run_id.
            commit_unresolved: List[str] = []
            for idx, (p_rev, p_layout) in enumerate(zip(parents, parent_layouts)):
                p_shards, p_legacy, _ = p_layout
                p_ids = p_shards | p_legacy
                effective_rev_ids = (
                    rev_shards if (p_shards or rev_shards) else rev_legacy
                )
                probs = lint_merge_completeness_ids(effective_rev_ids, [p_ids])
                if not probs:
                    continue
                missing = sorted(p_ids - effective_rev_ids)
                if rev == head_rev:
                    commit_unresolved.append(
                        f"{kind} dropped {len(missing)} run_id(s) present in parent {idx}: "
                        + ", ".join(missing)
                        + " — the ledger is append-only and nothing prunes it, so a "
                        "shrink is never legitimate"
                    )
                    continue
                still_bad: List[str] = []
                altered: List[str] = []
                head_active = (
                    head_shards if (p_shards or head_shards) else head_legacy
                )
                for rid in missing:
                    if rid in head_active:
                        if _restored_verbatim(
                            p_rev,
                            head_rev,
                            rid,
                            run=run,
                            parent_layout=p_layout,
                            head_layout=head_layout,
                        ):
                            restored_ids.add(rid)
                            continue
                        altered.append(rid)
                    else:
                        still_bad.append(rid)
                if still_bad:
                    commit_unresolved.append(
                        f"{kind} dropped {len(still_bad)} run_id(s) present in parent {idx}: "
                        + ", ".join(still_bad)
                        + " — the ledger is append-only and nothing prunes it, so a "
                        "shrink is never legitimate"
                    )
                if altered:
                    commit_unresolved.append(
                        f"{kind} dropped {len(altered)} run_id(s) present in parent {idx} "
                        f"whose content at {head} no longer matches: "
                        + ", ".join(altered)
                    )
            if commit_unresolved:
                failures.append(f"lint-merge: at {kind} {rev[:12]}:")
                failures.extend(f"  {pr}" for pr in commit_unresolved)
            checked += 1
            if is_merge:
                merges += 1
            active_count = len(rev_shards if rev_shards else rev_legacy)
            total_ids = max(total_ids, active_count)
    except LedgerError as exc:
        return 2, f"lint-merge: {exc}"

    if failures:
        return 1, "\n".join(failures)

    if checked == 0:
        return (
            3,
            f"lint-merge: no commits with parents in the last {count} — nothing to check",
        )

    if restored_ids:
        return (
            0,
            f"lint-merge: OK — {checked} commit(s) checked ({merges} merge(s)), "
            f"{total_ids} run_id(s), none missing "
            f"({len(restored_ids)} dropped earlier and restored verbatim at {head})",
        )
    return (
        0,
        f"lint-merge: OK — {checked} commit(s) checked ({merges} merge(s)), "
        f"{total_ids} run_id(s), none dropped",
    )


def parse_ledger(text: str) -> List[Dict]:
    """Parse a ledger into rows, REFUSING on the first damaged line.

    Skipping a bad line would be the worse failure: the skipped row does not
    count toward K, so a corrupt ledger silently produces a thinner baseline
    that still reports WITHIN-BAND.

    A byte-identical repeat of a ``run_id`` IS dropped -- that is the benign
    `merge=union` artifact of both branches carrying one row, and a baseline is
    a count of runs, so counting it twice inflates one. A repeat whose payload
    differs is refused.
    """
    rows: List[Dict] = []
    by_run_id: Dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line, parse_constant=_reject_nonfinite_json_constant)
        except ValueError as exc:
            raise LedgerError(f"line {lineno}: not parseable as JSON ({exc})") from exc
        errs = lint_row(row, lineno)
        if errs:
            raise LedgerError(errs[0])
        run_id = row["run_id"]
        canon = _canonical(row)
        if run_id in by_run_id:
            if by_run_id[run_id] != canon:
                raise LedgerError(
                    f"line {lineno}: run_id {run_id!r} repeats with DIFFERENT content — "
                    "two runs claiming one identity"
                )
            # A byte-identical repeat is the `merge=union` artifact of both
            # branches carrying the same row. Dropping it is the whole reason
            # rows carry an identity: counted twice it would inflate a
            # baseline, and a baseline is a count of RUNS.
            continue
        by_run_id[run_id] = canon
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# The band
# ---------------------------------------------------------------------------


def band(values: Sequence[float]) -> Tuple[float, float, float]:
    """Return (median, lo, hi) for a baseline. Requires a non-empty sequence."""
    if not values:
        raise ValueError("band() over an empty baseline")
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values])
    half = max(BAND_Z * 1.4826 * mad, BAND_REL_FLOOR * abs(med))
    return med, med - half, med + half


def classify(value: float, lo: float, hi: float, direction: str) -> str:
    """Place a value against a band, in the metric's own direction."""
    if lo <= value <= hi:
        return WITHIN_BAND
    if direction == "higher-better":
        return IMPROVED if value > hi else REGRESSION
    if direction == "lower-better":
        return IMPROVED if value < lo else REGRESSION
    # direction "neither": a move in either direction is reported, never
    # celebrated. Calling an unattributed move an improvement is a claim the
    # row does not support.
    return REGRESSION


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


def _sorted_rows(rows: Iterable[Dict]) -> List[Dict]:
    """Chronological order, with a tie-break that does not depend on storage.

    The tie-break is ``run_id``, NOT the order the rows were loaded in, and the
    #8346 storage change is why. Under the old single appended file, load order
    WAS write order, so ties resolved chronologically by accident. Under one
    file per run the load order is the sorted filename order -- random hex --
    so a load-order tie-break makes "which row is newest" depend on which
    random id sorted first. Two runs finishing in the same second would then
    get a verdict that is not a function of the data, and a nondeterministic
    comparator makes every disagreement unattributable.

    ``run_id`` does not recover the true order within a second -- ``ts`` carries
    milliseconds since #8346 so that real runs do not tie at all -- but it makes
    the answer DETERMINISTIC, which is the property a comparator owes: identical
    input, identical verdict, whatever the storage.
    """
    return sorted(rows, key=lambda r: (r["ts"], r.get("run_id", "")))


def _measurement_scope(row: Dict) -> str:
    """Return the measurement class, preserving scope for pre-field rows.

    Hermetic rows written before this field existed used exe_scope=n/a (or
    exe_check=NOT-APPLICABLE). Other legacy rows are cluster measurements;
    known fixture records that predate the field are explicitly corrected in
    the ledger rather than inferred from their binary-attestation metadata.
    """
    scope = row.get("measurement_scope")
    if scope in MEASUREMENT_SCOPES:
        return scope
    if row.get("exe_scope") == "n/a" or row.get("exe_check") == "NOT-APPLICABLE":
        return "hermetic"
    return "cluster"


def compare(
    rows: Sequence[Dict],
    gate: str,
    env: Optional[str] = None,
    k: int = MIN_BASELINE_RUNS,
    measurement_scope: Optional[str] = None,
) -> Dict:
    """Compare the newest row for ``gate`` (at ``env``) against its band."""
    matching = [r for r in rows if r.get("gate") == gate]
    if env is not None:
        matching = [r for r in matching if r.get("env") == env]
    matching = _sorted_rows(matching)

    if not matching:
        return {
            "outcome": NO_BASELINE,
            "gate": gate,
            "env": env,
            "k_required": k,
            "baseline_n": 0,
            "note": (
                f"no rows for gate {gate!r}"
                + (f" at env {env!r}" if env is not None else "")
                + " — nothing has been measured, which is not a pass"
            ),
        }

    measurement_scope = (
        measurement_scope
        if measurement_scope is not None
        else _measurement_scope(matching[-1])
    )
    matching = [
        r for r in matching if _measurement_scope(r) == measurement_scope
    ]
    if not matching:
        return {
            "outcome": NO_BASELINE,
            "gate": gate,
            "env": env,
            "k_required": k,
            "measurement_scope": measurement_scope,
            "baseline_n": 0,
            "note": (
                f"no {measurement_scope} measurement rows for gate {gate!r}"
                + (f" at env {env!r}" if env is not None else "")
                + " — nothing has been measured, which is not a pass"
            ),
        }
    newest = matching[-1]
    # An env was not given: judge the newest row against its OWN env only.
    # Mixing envs into one band is how a comparator reports a clean history for
    # a gate whose runs never actually compared to each other.
    resolved_env = newest.get("env")
    prior = [r for r in matching[:-1] if r.get("env") == resolved_env]

    result = {
        "outcome": None,
        "gate": gate,
        "env": resolved_env,
        "k_required": k,
        "measurement_scope": measurement_scope,
        "ts": newest.get("ts"),
        "verdict": newest.get("verdict"),
        "build_git_sha": newest.get("build_git_sha"),
        "running_exe_sha256": newest.get("running_exe_sha256"),
        "exe_check": newest.get("exe_check"),
        "headline_metric": newest.get("headline_metric"),
        "baseline_n": 0,
    }

    if newest.get("verdict") == "VOID":
        result["outcome"] = VOID
        result["void_reason"] = newest.get("void_reason")
        # #20501: a same-scope VOID measured nothing, so it must not clear an
        # earlier measured FAIL that has no intervening measured PASS.
        last_measured = next(
            (r for r in reversed(prior) if r.get("verdict") in ("PASS", "FAIL")),
            None,
        )
        if last_measured is not None and last_measured.get("verdict") == "FAIL":
            result["prior_unresolved_fail"] = True
            result["prior_unresolved_fail_ts"] = last_measured.get("ts")
            result["note"] = (
                "the newest row is VOID — nothing was measured, so the prior "
                f"measured FAIL at {last_measured.get('ts')} remains unresolved"
            )
        else:
            result["prior_unresolved_fail"] = False
            result["note"] = "the newest row is VOID — nothing was measured, so there is nothing to compare"
        return result

    headline = newest.get("headline_metric")
    direction = newest.get("headline_direction")
    value = newest["metrics"][headline]
    result["value"] = value
    result["headline_direction"] = direction

    # The baseline: GREEN rows only (PASS -- never FAIL, never VOID), at the
    # same env, carrying the SAME headline metric (#20880: headline_metric
    # equality, never secondary-metric membership). A row whose headline was
    # something else does not enter this headline's baseline.
    greens = [
        r
        for r in prior
        if r.get("verdict") == "PASS"
        and r.get("headline_metric") == headline
        and headline in (r.get("metrics") or {})
    ]
    baseline = greens[-k:] if k > 0 else []
    result["baseline_n"] = len(baseline)
    result["baseline_ts"] = [r.get("ts") for r in baseline]

    # #9922 F-086 / #20814: FAIL rows inside the baseline window. They never
    # ENTER the band, but surface every FAIL at this gate/env/scope regardless
    # of whether the failed run recorded the current headline metric (e.g.
    # rate-less early aborts). Apply the oldest-green boundary only once K
    # eligible greens establish a window; below K, count the whole prior history.
    window_start = baseline[0].get("ts") if (len(baseline) >= k and baseline) else None
    wfails = [
        r
        for r in prior
        if r.get("verdict") == "FAIL"
        and r.get("env") == resolved_env
        and (window_start is None or r.get("ts", "") >= window_start)
    ]
    result["window_fails"] = len(wfails)
    result["window_fail_ts"] = [r.get("ts") for r in wfails]

    if len(baseline) < k:
        result["outcome"] = NO_BASELINE
        result["note"] = (
            f"only {len(baseline)} green run(s) with metric {headline!r} at env "
            f"{resolved_env!r} precede this one; {k} are required before a "
            "regression may be claimed. NO-BASELINE is not a PASS."
        )
        return result

    values = [r["metrics"][headline] for r in baseline]
    med, lo, hi = band(values)
    result.update(
        {
            "baseline_values": values,
            "band_median": med,
            "band_lo": lo,
            "band_hi": hi,
            "outcome": classify(value, lo, hi, direction),
        }
    )

    # #9922 F-088: the PINNED baseline. The rolling band above re-trusts every
    # small step, so a slow geometric decay reads WITHIN-BAND at every step
    # while the total displacement grows unboundedly. The pin is the FIRST K
    # greens at this env (prior-only, so it is stable once K+1 greens exist),
    # judged with the same band arithmetic. `drift` is newest-inside-rolling
    # but outside-pinned: the step the rolling window just absorbed.
    #
    # Informational only: drift attribution needs a human (an intentional
    # change and a regression have the same shape here). The layer's job is to
    # surface the displacement, which today is invisible. A zero pinned median
    # (e.g. cells_failed pinned at 0) carries no ratio: displacement is None
    # and drift stays False rather than crashing — the rolling band still
    # judges the step (0 -> 1 on a zero-width band is a REGRESSION there).
    genesis = greens[:k]
    pvals = [r["metrics"][headline] for r in genesis]
    pmed, plo, phi = band(pvals)
    result.update(
        {
            "pinned_values": pvals,
            "pinned_median": pmed,
            "pinned_lo": plo,
            "pinned_hi": phi,
            "pinned_n": len(genesis),
            "pinned_ts": [r.get("ts") for r in genesis],
            "displacement": (value - pmed) / abs(pmed) if pmed != 0 else None,
            "drift": bool(
                pmed != 0
                and result["outcome"] == WITHIN_BAND
                and not (plo <= value <= phi)
            ),
        }
    )

    # Invariants: every other metric the newest row carries that also has a
    # baseline of its own.
    invariants: Dict[str, Dict] = {}
    for name, mvalue in sorted((newest.get("metrics") or {}).items()):
        if name == headline:
            continue
        ivals = [
            r["metrics"][name]
            for r in prior
            if r.get("verdict") == "PASS" and name in (r.get("metrics") or {})
        ][-k:]
        if len(ivals) < k:
            continue
        imed, ilo, ihi = band(ivals)
        invariants[name] = {
            "value": mvalue,
            "band_lo": ilo,
            "band_hi": ihi,
            "held": ilo <= mvalue <= ihi,
            "baseline_n": len(ivals),
        }
    result["invariants"] = invariants

    if result["outcome"] in (REGRESSION, IMPROVED):
        if not invariants:
            # "Every invariant held" and "there were no invariants to check"
            # are the same sentence only if you do not look.
            result["signal"] = "undetermined"
            result["signal_note"] = (
                "no invariant metric has a baseline of its own, so this move cannot "
                "be told from a flake without re-running"
            )
        elif all(i["held"] for i in invariants.values()):
            result["signal"] = "flake-candidate"
            result["signal_note"] = (
                "the headline moved and every invariant with a baseline held — "
                "re-run THIS gate before bisecting"
            )
        else:
            moved = [n for n, i in invariants.items() if not i["held"]]
            result["signal"] = "regression-candidate"
            result["signal_note"] = (
                "the headline moved and so did " + ", ".join(moved) + " — the move came "
                "with a behaviour change"
            )
    return result


# #20502: one-shot per-PR / per-issue comparison gate IDs (e.g.
# `pr18930-loss-throughput`, `gate18866-loss-throughput`) never receive a
# superseding run under the same key. Keeping immutable shards intact while
# archiving them out of the recurring red-watch prevents them from permanently
# redding `--all` and masking new recurring-gate regressions.
_ONESHOT_PR_GATE_RE = re.compile(r"^(?:pr|gate)[0-9]+-")


def is_oneshot_pr_gate(gate: str) -> bool:
    return bool(_ONESHOT_PR_GATE_RE.match(gate))


def compare_all(
    rows: Sequence[Dict],
    k: int = MIN_BASELINE_RUNS,
    *,
    include_oneshot: bool = False,
) -> Dict:
    """Compare every recurring (gate, env) pair in a stable measurement scope.

    When a pair has cluster rows, the red-watch uses that live cluster series;
    a later hermetic fixture must not hide a cluster FAIL. Pairs with only
    hermetic rows remain visible as hermetic comparisons. One-shot per-PR /
    per-gate IDs (`pr<N>-*`, `gate<N>-*`) are evaluated into ``archived_oneshot``
    unless ``include_oneshot=True`` so historical killed-PR comparisons stay
    readable without permanently redding the recurring red-watch (#20502).
    """
    rows_by_pair: Dict[Tuple[str, str], List[Dict]] = {}
    for row in rows:
        gate = row.get("gate")
        if gate is not None:
            rows_by_pair.setdefault((gate, row.get("env")), []).append(row)
    pairs = sorted(rows_by_pair)
    results = {}
    archived_oneshot = {}
    for pair in pairs:
        scopes = {_measurement_scope(r) for r in rows_by_pair[pair]}
        scope = "cluster" if "cluster" in scopes else "hermetic"
        res = compare(rows_by_pair[pair], pair[0], pair[1], k, measurement_scope=scope)
        if not include_oneshot and is_oneshot_pr_gate(pair[0]):
            archived_oneshot[pair] = res
        else:
            results[pair] = res
    red = {
        pair: res
        for pair, res in results.items()
        if res.get("outcome") == REGRESSION
        or res.get("verdict") == "FAIL"
        or res.get("prior_unresolved_fail")
    }
    undetermined = {
        pair: res
        for pair, res in results.items()
        if pair not in red and res.get("outcome") in (VOID, NO_BASELINE)
    }
    green = {
        pair: res for pair, res in results.items() if pair not in red and pair not in undetermined
    }
    return {
        "pairs": results,
        "red": red,
        "undetermined": undetermined,
        "green": green,
        "archived_oneshot": archived_oneshot,
        "k_required": k,
    }


def parse_expected_red(
    text: str, *, today: Optional[date] = None
) -> Tuple[Dict[Tuple[str, str], str], List[str]]:
    """Parse time-bounded expected-red declarations (#11056).

    One pair per line: ``gate env expires=YYYY-MM-DD reason...``. The
    declaration expires at the START of that date in UTC. Blank lines and
    ``#`` comments are skipped. Malformed or expired lines are problems,
    never waivers. ``today`` allows deterministic boundary checks.
    """
    if today is None:
        today = datetime.now(timezone.utc).date()
    declared: Dict[Tuple[str, str], str] = {}
    problems: List[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 3)
        if len(parts) < 4:
            problems.append(
                f"line {lineno}: expected `gate env expires=YYYY-MM-DD reason...`, "
                f"got {stripped!r}"
            )
            continue
        expiry = re.fullmatch(r"expires=([0-9]{4}-[0-9]{2}-[0-9]{2})", parts[2])
        if expiry is None:
            problems.append(f"line {lineno}: invalid expiry {parts[2]!r}")
            continue
        try:
            expires = date.fromisoformat(expiry.group(1))
        except ValueError:
            problems.append(f"line {lineno}: invalid expiry {parts[2]!r}")
            continue
        if today >= expires:
            problems.append(
                f"line {lineno}: EXPIRED {parts[0]} @ {parts[1]}: "
                f"{parts[2]} (UTC today {today.isoformat()})"
            )
            continue
        declared[(parts[0], parts[1])] = parts[3]
    return declared, problems


def render_all(agg: Dict, declared: Optional[Dict[Tuple[str, str], str]] = None) -> str:
    """Render the aggregate: every pair's full verdict, then the summary.

    Each pair prints its complete single-gate render (band, pinned baseline,
    window FAILs, invariants) — a one-line-per-pair summary would leave the
    FAILs-inside-the-window and the drift flag automation-invisible again,
    which is the defect being fixed.
    """
    declared = declared or {}
    out: List[str] = []
    pairs = agg.get("pairs") or {}
    archived = agg.get("archived_oneshot") or {}
    if not pairs and not archived:
        return "ledger-compare-all: no (gate, env) pairs in the ledger"
    for pair in sorted(pairs):
        res = pairs[pair]
        mark = (
            "RED"
            if pair in (agg.get("red") or {})
            else ("UNDETERMINED" if pair in (agg.get("undetermined") or {}) else "green")
        )
        annotation = ""
        if pair in declared:
            annotation = (
                "  [expected-red: still red]"
                if pair in (agg.get("red") or {})
                else "  [expected-red: STALE — no longer red, remove the declaration]"
            )
        out.append(f"=== {pair[0]} @ {pair[1]} [{mark}]{annotation}")
        out.append(render(res))
        out.append("")
    red = agg.get("red") or {}
    undet = agg.get("undetermined") or {}
    green = agg.get("green") or {}
    undeclared_red = sorted(p for p in red if p not in declared)
    stale = sorted(p for p in declared if p not in red)
    warn_window = sum(1 for res in pairs.values() if res.get("window_fails"))
    warn_drift = sum(1 for res in pairs.values() if res.get("drift"))
    archived_suffix = f", {len(archived)} archived one-shot" if archived else ""
    out.append(
        f"summary: {len(red)} red ({len(undeclared_red)} undeclared), "
        f"{len(undet)} undetermined, {len(green)} green, "
        f"{len(stale)} stale declaration(s), "
        f"{warn_window} with window FAILs, {warn_drift} DRIFT-flagged{archived_suffix}"
    )
    for pair in undeclared_red:
        r = red[pair]
        extra = (
            f" (unresolved prior FAIL @ {r.get('prior_unresolved_fail_ts')})"
            if r.get("prior_unresolved_fail")
            else ""
        )
        out.append(f"  RED: {pair[0]} @ {pair[1]} — {r.get('outcome')}/{r.get('verdict')}{extra}")
    for pair in stale:
        out.append(f"  STALE: {pair[0]} @ {pair[1]} — declared red but no longer red ({declared[pair][:80]})")
    return "\n".join(out)


def all_exit_status(agg: Dict, declared: Optional[Dict[Tuple[str, str], str]] = None) -> int:
    """1 = an undeclared red pair or a stale declaration, else 0.

    Undetermined pairs never fail the aggregate (see compare_all): the
    aggregate watches for red. A stale declaration fails so the file can only
    shrink — a tolerated red that went green must be un-declared, loudly.
    """
    declared = declared or {}
    red = agg.get("red") or {}
    if any(p not in declared for p in red):
        return 1
    if any(p not in red for p in declared):
        return 1
    return 0


def _jsonable_agg(agg: Dict, declared: Dict[Tuple[str, str], str]) -> Dict:
    """The aggregate with string keys, for --json (JSON has no tuples)."""
    def keyed(d: Dict) -> Dict:
        return {f"{pair[0]} @ {pair[1]}": res for pair, res in d.items()}
    return {
        "pairs": keyed(agg.get("pairs") or {}),
        "red": sorted(f"{p[0]} @ {p[1]}" for p in (agg.get("red") or {})),
        "undetermined": sorted(f"{p[0]} @ {p[1]}" for p in (agg.get("undetermined") or {})),
        "green": sorted(f"{p[0]} @ {p[1]}" for p in (agg.get("green") or {})),
        "archived_oneshot": sorted(
            f"{p[0]} @ {p[1]}" for p in (agg.get("archived_oneshot") or {})
        ),
        "declared": {f"{p[0]} @ {p[1]}": reason for p, reason in declared.items()},
        "k_required": agg.get("k_required"),
    }


#: A ledger-wrapped Makefile recipe names its gate `--gate <name>` on a
#: TAB-indented recipe line. The tab requirement is load-bearing: prose
#: (comments, help text) mentions `--gate <word>` too, and without it the
#: census would adopt comment words as wrapped gates. Values containing
#: `$` are make expansions (the `harness-compare` recipe's `$(GATE)`)
#: rather than gates and are excluded by coverage().
WRAPPED_GATE_RE = re.compile(r"--gate (\S+)")

# Wrapper invocations are scoped by the actual harness mode before the child
# command separator. Flags after `--` belong to the child and cannot declare
# the measurement mode.
WRAPPED_RUN_RE = re.compile(
    r"harness-result\.sh run(?P<args>.*?)(?:\s)--\s",
    re.S,
)


def _gate_measurement_scopes(makefile_text: str) -> Dict[str, set[str]]:
    recipe_text = "\n".join(
        ln for ln in makefile_text.splitlines() if ln.startswith("\t")
    )
    scopes: Dict[str, set[str]] = {}
    for match in WRAPPED_RUN_RE.finditer(recipe_text):
        args = match.group("args")
        gate_match = WRAPPED_GATE_RE.search(args)
        if not gate_match or "$" in gate_match.group(1):
            continue
        scope = (
            "hermetic"
            if re.search(r"(?:^|\s)--hermetic(?:\s|$)", args)
            else "cluster"
        )
        scopes.setdefault(gate_match.group(1), set()).add(scope)
    return scopes

#: Trailing ledger-relative window for coverage(): reached needs a measured
#: row in the gate's newest env among its last COVERAGE_WINDOW rows.
COVERAGE_WINDOW = 5

#: The positive control: this gate is wrapped AND has measured rows, so a
#: coverage matcher that never reports REACHED trips here by name instead of
#: reporting a clean board over an inverted world.
COVERAGE_POSITIVE_CONTROL = "test-failover"


def parse_coverage_declared(text: str) -> Tuple[Dict[str, str], List[str]]:
    """Parse a coverage-declaration file: `gate reason...` per line.

    Coverage is per gate over any env; unlike expected-red waivers, these
    declarations do not suppress measured failures and have no expiry field.
    """
    declared: Dict[str, str] = {}
    problems: List[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) < 2:
            problems.append(
                f"line {lineno}: expected `gate reason...`, got {stripped!r}"
            )
            continue
        declared[parts[0]] = parts[1]
    return declared, problems


def coverage(
    makefile_text: str,
    rows: Sequence[Dict],
    declared_text: str,
) -> Dict:
    """Census: every ledger-wrapped gate measured, or declared unreached.

    #9922 F-087: emitter refusal (rc 2, NO row) is the design's falsifiability
    backstop, and its reader was never built — 12 of 18 wrapped gates have
    ZERO rows while every aggregate stays green. This is that reader: the
    wrapped set comes from the Makefile's `--gate` recipes, and anything
    unreached must be declared with a reason.

    Reached means a PASS or FAIL row in the gate's NEWEST env inside the
    trailing COVERAGE_WINDOW ledger rows — not merely "measured once, ever".

    Only rows matching the Makefile wrapper's expected measurement scope enter
    the census; a hermetic fixture cannot satisfy a cluster recipe.
    Per-gate-any-env would let one old measurement in a retired env satisfy
    coverage forever while every current run VOIDs; the window is ledger-
    relative (last K rows), never wall-clock, so the census is deterministic
    and fixtures need no frozen time.

    VOID rows do NOT count as coverage: a gate whose rows are all VOID never
    measured anything, and counting them would let it read green in both this
    census and the red-watch aggregate (which surfaces undetermined pairs
    without failing). Such gates report as void-only, distinctly from zero-row;
    gates measured only outside the window/env report as stale.
    """
    recipe_text = "\n".join(
        ln for ln in makefile_text.splitlines() if ln.startswith("\t")
    )
    wrapped = sorted(
        {
            m.group(1)
            for m in WRAPPED_GATE_RE.finditer(recipe_text)
            if "$" not in m.group(1)
        }
    )
    declared, problems = parse_coverage_declared(declared_text)
    problems = list(problems)
    by_gate: Dict[str, List[Dict]] = {}
    for r in rows:
        by_gate.setdefault(r.get("gate", ""), []).append(r)
    per_gate = {}
    gate_scopes = _gate_measurement_scopes(makefile_text)
    for gate in wrapped:
        all_grows = by_gate.get(gate, [])
        expected_scopes = gate_scopes.get(gate, {"cluster"})
        grows = [
            r for r in all_grows if _measurement_scope(r) in expected_scopes
        ]
        scope_mismatch_rows = [
            r for r in all_grows if _measurement_scope(r) not in expected_scopes
        ]
        ordered = sorted(grows, key=lambda r: (r.get("ts", ""), r.get("run_id", "")))
        newest_env = ordered[-1].get("env") if ordered else None
        window = ordered[-COVERAGE_WINDOW:]
        measured_ever = [r for r in grows if r.get("verdict") in ("PASS", "FAIL")]
        measured = [
            r for r in window
            if r.get("verdict") in ("PASS", "FAIL") and r.get("env") == newest_env
        ]
        per_gate[gate] = {
            "rows": len(grows),
            "all_rows": len(all_grows),
            "expected_scopes": sorted(expected_scopes),
            "scope_mismatch_rows": len(scope_mismatch_rows),
            "measured_rows": len(measured),
            "measured_ever": len(measured_ever),
            "newest_env": newest_env,
            "envs": sorted({str(r.get("env")) for r in grows}),
            "newest_ts": max((r.get("ts", "") for r in grows), default=None),
            "last_measured_ts": max((r.get("ts", "") for r in measured_ever), default=None),
        }
    reached = sorted(g for g in wrapped if per_gate[g]["measured_rows"] > 0)
    void_only = sorted(
        g for g in wrapped if per_gate[g]["rows"] > 0 and per_gate[g]["measured_ever"] == 0
    )
    window_stale = sorted(
        g for g in wrapped if per_gate[g]["rows"] > 0 and per_gate[g]["measured_ever"] > 0 and per_gate[g]["measured_rows"] == 0
    )
    zero_row = sorted(g for g in wrapped if per_gate[g]["rows"] == 0)
    scope_mismatch = sorted(
        g for g in wrapped if per_gate[g]["scope_mismatch_rows"] > 0
    )
    unreached = sorted(set(wrapped) - set(reached))
    missing = sorted(g for g in unreached if g not in declared)
    stale = sorted(g for g in declared if g not in unreached)
    if not wrapped:
        problems.append("no --gate recipes found in the Makefile text — the parse is wrong")
    control_ok = COVERAGE_POSITIVE_CONTROL in reached
    if COVERAGE_POSITIVE_CONTROL in wrapped and not control_ok:
        problems.append(
            f"positive control: {COVERAGE_POSITIVE_CONTROL} is wrapped but unreached"
        )
    if COVERAGE_POSITIVE_CONTROL not in wrapped:
        problems.append(
            f"positive control: {COVERAGE_POSITIVE_CONTROL} is not wrapped anymore"
        )
    return {
        "wrapped": wrapped,
        "reached": reached,
        "void_only": void_only,
        "scope_mismatch": scope_mismatch,
        "window_stale": window_stale,
        "zero_row": zero_row,
        "declared": declared,
        "missing": missing,
        "stale": stale,
        "problems": problems,
        "per_gate": per_gate,
        "ok": not missing and not stale and not problems,
    }


def render_coverage(cov: Dict) -> str:
    """Render the coverage census: every wrapped gate, then the verdict."""
    out = [f"ledger-coverage: {len(cov.get('reached', []))} of {len(cov.get('wrapped', []))} wrapped gates measured"]
    for gate in cov.get("wrapped", []):
        pg = (cov.get("per_gate") or {}).get(gate, {})
        expected = ",".join(pg.get("expected_scopes") or []) or "cluster"
        mismatch_rows = pg.get("scope_mismatch_rows", 0)
        if gate in (cov.get("reached") or []):
            state = f"REACHED ({pg.get('measured_rows')} measured / {pg.get('rows')} rows)"
        elif gate in (cov.get("void_only") or []):
            state = f"VOID-ONLY ({pg.get('rows')} rows, none measured)"
        elif gate in (cov.get("window_stale") or []):
            state = f"STALE ({pg.get('measured_ever')} measured ever, none in the newest-env window)"
        elif mismatch_rows:
            state = f"SCOPE-MISMATCH ({mismatch_rows} wrong-scope row(s); expected {expected})"
        else:
            state = "ZERO ROWS"
        extra = ""
        if mismatch_rows and gate in (cov.get("reached") or []):
            extra = f"  [ignored {mismatch_rows} wrong-scope row(s)]"
        if gate in (cov.get("declared") or {}):
            extra += (
                "  [declared: still unreached]"
                if gate not in (cov.get("reached") or [])
                else "  [declared: STALE — measured now, remove the declaration]"
            )
        envs = ",".join(pg.get("envs") or []) or "-"
        out.append(f"  {gate:<32} {state:<34} scope={expected} envs={envs}{extra}")
    for gate in cov.get("missing", []):
        out.append(f"  MISSING: {gate} — unreached and undeclared (add rows or declare it)")
    for gate in cov.get("stale", []):
        out.append(f"  STALE: {gate} — declared but measured now (remove the declaration)")
    for prob in cov.get("problems", []):
        out.append(f"  PROBLEM: {prob}")
    out.append("coverage: OK" if cov.get("ok") else "coverage: FAIL")
    return "\n".join(out)


def render(result: Dict) -> str:
    out = [f"outcome: {result['outcome']}"]
    out.append(f"gate: {result['gate']}   env: {result['env']}")
    if result.get("measurement_scope"):
        out.append(f"measurement_scope: {result['measurement_scope']}")
    if result.get("ts"):
        out.append(f"newest run: {result['ts']}   verdict: {result.get('verdict')}")
        out.append(
            f"  build_git_sha={result.get('build_git_sha')}  "
            f"exe_check={result.get('exe_check')}  "
            f"running_exe_sha256={result.get('running_exe_sha256') or '-'}"
        )
    if result.get("void_reason"):
        out.append(f"  void reason: {result['void_reason']}")
    if "value" in result:
        out.append(
            f"headline {result['headline_metric']} = {result['value']} "
            f"({result.get('headline_direction')})"
        )
    if result.get("baseline_n") and "band_lo" in result:
        out.append(
            f"band over the last {result['baseline_n']} green run(s): "
            f"[{result['band_lo']:.6g}, {result['band_hi']:.6g}] "
            f"median {result['band_median']:.6g}"
        )
    elif result.get("baseline_n"):
        # Below the K floor there IS no band. Printing a "band over the last N
        # green run(s)" line with a placeholder invites reading a number that
        # was never computed; the note below says what happened instead.
        out.append(f"green runs available: {result['baseline_n']} (below the K floor)")
    if "pinned_median" in result:
        disp = result.get("displacement")
        disp_s = f"{disp:+.1%}" if disp is not None else "n/a (pinned median is 0)"
        flag = "  DRIFT — inside the rolling band, outside the pinned one" if result.get("drift") else ""
        out.append(
            f"pinned baseline over the first {result['pinned_n']} green run(s): "
            f"[{result['pinned_lo']:.6g}, {result['pinned_hi']:.6g}] "
            f"median {result['pinned_median']:.6g}  "
            f"cumulative displacement {disp_s}{flag}"
        )
    if result.get("window_fails"):
        out.append(
            f"FAIL rows inside the baseline window: {result['window_fails']} "
            f"({', '.join(result.get('window_fail_ts') or [])})"
        )
    if result.get("note"):
        out.append(f"note: {result['note']}")
    inv = result.get("invariants") or {}
    if inv:
        out.append("invariants:")
        for name, i in inv.items():
            mark = "held" if i["held"] else "MOVED"
            out.append(
                f"  {name:<24} {i['value']:<14} [{i['band_lo']:.6g}, {i['band_hi']:.6g}]  {mark}"
            )
    if result.get("signal"):
        out.append(f"signal: {result['signal']} — {result['signal_note']}")
    return "\n".join(out)


def exit_status(result: Dict) -> int:
    """0 = within band / improved and green, 1 = measured bad, 2 = undetermined.

    Mirrors mouse_latency_aggregate.py's mapping on purpose. A FAIL row exits 1
    even when its headline sits inside the band: the band says the metric did
    not move, and the row says the gate was violated, and the second one wins.
    The same win applies below the K floor (#9922 F-086): a FAIL newest with
    a thin baseline is still a measured FAIL, not an undetermined one.
    """
    outcome = result.get("outcome")
    if result.get("verdict") == "FAIL":
        return 1
    if outcome in (VOID, NO_BASELINE, LEDGER_CORRUPT):
        return 2
    if outcome == REGRESSION:
        return 1
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Compare the newest gate run against its band.")
    p.add_argument(
        "--ledger",
        default=None,
        help="path to the ledger: a ledger.d/ shard directory, or a legacy .jsonl file",
    )
    p.add_argument("--gate", help="gate name to compare")
    p.add_argument("--env", default=None, help="restrict to this env")
    p.add_argument("--k", type=int, default=MIN_BASELINE_RUNS, help="green runs required")
    p.add_argument("--json", action="store_true", help="emit JSON instead of text")
    p.add_argument(
        "--all",
        action="store_true",
        help=(
            "compare EVERY (gate, env) pair in the ledger (#9922 F-086); exit 1 "
            "on any REGRESSION or newest-FAIL. Undetermined pairs are surfaced, "
            "not failed. Mutually exclusive with --gate/--env."
        ),
    )
    p.add_argument(
        "--include-oneshot",
        action="store_true",
        help="include archived one-shot pr<N>-*/gate<N>-* pairs in --all red-watch (#20502)",
    )
    p.add_argument(
        "--expected-red",
        default=None,
        metavar="FILE",
        help=(
            "declaration file of tolerated-red pairs for --all, one `gate env "
            "expires=YYYY-MM-DD reason...` per line; UTC expiry, undeclared red "
            "and stale declarations fail"
        ),
    )
    p.add_argument(
        "--coverage",
        action="store_true",
        help=(
            "census every Makefile --gate recipe against the ledger (#9922 "
            "F-087); exit 1 unless each wrapped gate is measured or declared"
        ),
    )
    p.add_argument(
        "--makefile",
        default="Makefile",
        help="Makefile to read --gate recipes from (default: Makefile)",
    )
    p.add_argument(
        "--coverage-declared",
        default="test/incus/LEDGER_COVERAGE.unreached",
        metavar="FILE",
        help="declaration file of unreached gates, one `gate reason...` per line",
    )
    p.add_argument("--lint", action="store_true", help="lint the ledger and exit")
    p.add_argument(
        "--lint-merge",
        action="store_true",
        help=(
            "verify the ledger retained every run_id from all parents across "
            "the last --lint-merge-count first-parent commits — both "
            "single-parent direct landings and merges (#8346, #9046, #19545); "
            "exit 3 when no parented commits can be checked"
        ),
    )
    p.add_argument(
        "--lint-merge-count",
        type=int,
        default=25,
        help=(
            "how many recent first-parent commits --lint-merge inspects "
            "(default 25; covers both single-parent and merge commits)."
        ),
    )
    args = p.parse_args(argv)

    import pathlib

    if args.lint_merge:
        incompatible = [
            flag
            for flag, present in (
                ("--ledger", args.ledger is not None),
                ("--lint", args.lint),
                ("--all", args.all),
                ("--coverage", args.coverage),
                ("--gate", args.gate is not None),
                ("--env", args.env is not None),
                ("--json", args.json),
                ("--expected-red", args.expected_red is not None),
            )
            if present
        ]
        if incompatible:
            p.error(
                f"--lint-merge cannot be combined with {', '.join(incompatible)}"
            )
        if args.lint_merge_count < 1:
            p.error("--lint-merge-count must be >= 1")
        rc, msg = lint_commit_completeness(args.lint_merge_count)
        print(msg, file=sys.stderr if rc == 2 else sys.stdout)
        return rc

    ledger = args.ledger if args.ledger is not None else default_ledger_path()

    # A MISSING ledger and an EMPTY one are different answers and must not
    # collapse. Missing is a read error (exit 2, "we could not look"); empty is
    # the zero-row FAIL that lint_ledger reports (exit 1, "we looked and there
    # is nothing"). Collapsing them would make a fresh checkout with no ledger
    # indistinguishable from a directory whose shards were all deleted.
    if not pathlib.Path(ledger).exists():
        print(f"LEDGER-CORRUPT: cannot read {ledger}: no such path", file=sys.stderr)
        return 2
    try:
        text = load_ledger_text(ledger)
    except OSError as exc:
        print(f"LEDGER-CORRUPT: cannot read {ledger}: {exc}", file=sys.stderr)
        return 2

    if args.lint:
        problems = lint_ledger(text) + lint_shard_names(ledger)
        if problems:
            print(f"ledger-lint: {len(problems)} problem(s) in {ledger}", file=sys.stderr)
            for prob in problems:
                print(f"  {prob}", file=sys.stderr)
            return 1
        rows = len([ln for ln in text.splitlines() if ln.strip()])
        print(f"ledger-lint: OK — {rows} row(s) in {ledger}")
        return 0

    if args.all:
        if args.gate or args.env:
            p.error("--all is mutually exclusive with --gate/--env")
        declared: Dict[Tuple[str, str], str] = {}
        if args.expected_red:
            try:
                with open(args.expected_red, encoding="utf-8") as fh:
                    declared_text = fh.read()
            except OSError as exc:
                print(
                    f"LEDGER-CORRUPT: cannot read --expected-red "
                    f"{args.expected_red}: {exc}",
                    file=sys.stderr,
                )
                return 2
            declared, decl_problems = parse_expected_red(declared_text)
            if decl_problems:
                print(
                    f"ledger-compare-all: {len(decl_problems)} problem(s) in "
                    f"{args.expected_red}:",
                    file=sys.stderr,
                )
                for prob in decl_problems:
                    print(f"  {prob}", file=sys.stderr)
                return 1
        try:
            rows = parse_ledger(text)
        except LedgerError as exc:
            result = {"outcome": LEDGER_CORRUPT, "gate": None, "env": None, "note": str(exc)}
            print(json.dumps(result, indent=2) if args.json else render(result))
            return 2
        agg = compare_all(rows, args.k, include_oneshot=args.include_oneshot)
        if args.json:
            print(json.dumps(_jsonable_agg(agg, declared), indent=2))
        else:
            print(render_all(agg, declared))
        return all_exit_status(agg, declared)

    if args.coverage:
        if args.gate or args.env or args.all:
            p.error("--coverage is mutually exclusive with --gate/--env/--all")
        try:
            with open(args.makefile, encoding="utf-8") as fh:
                makefile_text = fh.read()
        except OSError as exc:
            print(f"LEDGER-CORRUPT: cannot read {args.makefile}: {exc}", file=sys.stderr)
            return 2
        try:
            with open(args.coverage_declared, encoding="utf-8") as fh:
                declared_text = fh.read()
        except OSError as exc:
            print(
                f"LEDGER-CORRUPT: cannot read --coverage-declared "
                f"{args.coverage_declared}: {exc}",
                file=sys.stderr,
            )
            return 2
        try:
            rows = parse_ledger(text)
        except LedgerError as exc:
            result = {"outcome": LEDGER_CORRUPT, "gate": None, "env": None, "note": str(exc)}
            print(json.dumps(result, indent=2) if args.json else render(result))
            return 2
        cov = coverage(makefile_text, rows, declared_text)
        if args.json:
            print(json.dumps(cov, indent=2))
        else:
            print(render_coverage(cov))
        return 0 if cov.get("ok") else 1

    if not args.gate:
        p.error("--gate is required unless --lint, --lint-merge, --all or --coverage is given")

    try:
        rows = parse_ledger(text)
    except LedgerError as exc:
        result = {"outcome": LEDGER_CORRUPT, "gate": args.gate, "env": args.env, "note": str(exc)}
        print(json.dumps(result, indent=2) if args.json else render(result))
        return 2

    result = compare(rows, args.gate, args.env, args.k)
    print(json.dumps(result, indent=2) if args.json else render(result))
    return exit_status(result)


if __name__ == "__main__":
    sys.exit(main())
