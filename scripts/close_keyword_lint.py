#!/usr/bin/env python3
"""Refuse a NEGATED, scope-disclaimed, or hyphen-compound GitHub close keyword (#9551, #19534).

GitHub's close-keyword parser does not read negation, and treats `-` as a word
boundary. A sentence that says an issue stays open, or a hyphenated adjective
like `fail-closed #N` or `half-fixed: #N`, closes that issue when it reaches
the default branch, exactly like `Closes #N`. It happened repeatedly: via a
PR-body scope heading (#9016), via a commit-message negation (#9412), and via
hyphen compounds (`half-fixed: #6728` closed #6728). Prose did not prevent it,
so this is a mechanical refusal.

The predicate: what GitHub acts on (`close_pairs`)
--------------------------------------------------
Documented in docs.github.com/en/issues/tracking-your-work-with-issues/
using-issues/linking-a-pull-request-to-an-issue ("Linking a pull request to an
issue using a keyword"):

  * the keywords are close, closes, closed, fix, fixes, fixed, resolve,
    resolves and resolved;
  * the forms are "KEYWORD #ISSUE-NUMBER" and
    "KEYWORD OWNER/REPOSITORY#ISSUE-NUMBER";
  * "The keywords can be followed by colons or in uppercase", as in
    `Closes: #10`, `CLOSES #10` and `CLOSES: #10`;
  * several issues need "the full syntax for each issue", so a keyword acts
    on the FIRST reference after it and no other;
  * a keyword is honoured in the description of a PR that targets the default
    branch, and in a commit message "when you merge the commit into the
    default branch".

Measured in this repo, from recovered wrong closes (docs/engineering-style.md,
"A closing keyword cannot be negated"):

  * markdown emphasis and code spans do not break the token, so
    `**fix #N**` still closes;
  * a heading that ENDS in the keyword, followed by a paragraph that STARTS
    with the reference, closes across the blank line between them;
  * hyphenated compounds ending in a close keyword (`fail-closed #N`,
    `already-fixed #N`, `half-fixed: #N`) still close because GitHub treats
    `-` as a word boundary (unlike `_` in `snake_fix #N`).

The predicate is a deliberate SUPERSET of the documented forms. Whitespace is
optional around the colon, and the issue and pull URL form is matched. An
over-match can only cost a rewording inside a sentence that is already
negated. A miss costs a closed issue.

The refusal (`refusals`)
------------------------
A pair is refused in three cases:
  * its keyword is preceded, within its own clause, by a negation cue
    (NEGATION_CUES);
  * its keyword sits on a markdown heading line carrying a scoping cue
    (SCOPING_HEADING_CUES) before it;
  * its keyword is the tail of a hyphenated compound (`[A-Za-z0-9]-KEYWORD`,
    such as `fail-closed #N`, `already-fixed #N`, `required-fix #N`, or
    `half-fixed: #N`).
An author who wants the close does not negate it or hyphen-compound it.

The clause runs back from the keyword to the nearest blank line (paragraph
break), table-cell pipe, or sentence terminator. A terminator is `.`, `!`, `?`
or `;`, and only counts when whitespace follows it.
  * A single newline inside an unterminated prose line is NOT a boundary, so
    72-column soft-wrapped negations (`... it does not\nfix #19100: ...`,
    `does not, as assumed,\nclose #5`) are caught (#19534 M5-R4-F1).
  * A standalone close-trailer line (`Closes #N`, `Fixes: #N`) after a full
    line that does not end with dangling punctuation or a negation cue starts
    its own clause, so `Closes #N` alone on a line does not inherit a "not"
    from an unrelated line above.
  * A terminator needs trailing whitespace so a filename, as in
    `pkg/x.go or fix #N`, cannot cut a negation off from its keyword.
  * Commas, dashes and parentheses are deliberately NOT boundaries, so
    "it does not, as the review assumed, fix #N" is caught. The price is that
    "this is not cosmetic, it fixes #N" is refused as well. The failure text
    names the spelling that passes.

Verdicts are PER PAIR, never per body. In "Fixes #1 ... does not close #2",
only #2 is refused and named, so a legitimate close in the same body goes
through.

Where it runs: `make selftest` runs `make close-keyword-lint` first and reaches
the lint's cells through `scripts/run-selftests.sh`, and
`make test-close-keyword-lint-lib` runs them directly. `make close-keyword-lint`
checks this branch's commit messages (`origin/master..HEAD`) and is part of the
Step 4 direct-landing checklist, while `scripts/close_keyword_lint_ci.sh` is
the CI wrapper called by `.github/workflows/close-keyword-lint.yml`
(commit range on `push` to `master` and `workflow_dispatch`; PR title, PR body,
and commit range on `pull_request`; advisory).
The opt-in `commit-msg` and `pre-push` hooks are installed by
`make install-git-hooks` (`pre-push` covers `git cherry-pick` + `git push`,
since `cherry-pick` does not invoke `commit-msg`).

Exit status: 0 nothing refused; 1 at least one refusal; 2 usage, read, git or
gh failure. A lint that cannot read its input must not pass.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass

KEYWORD = r"\b(?P<kw>close[sd]?|fix(?:e[sd])?|resolve[sd]?)\b"
REF = (
    r"(?:(?P<slug>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)?#(?P<num>[0-9]+)"
    r"|https?://github\.com/(?P<uslug>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)"
    r"/(?:issues|pull)/(?P<unum>[0-9]+))"
)
# `\s` spans line breaks: the heading-then-paragraph shape closes across them.
PAIR_RE = re.compile(KEYWORD + r"\s*:?\s*" + REF, re.IGNORECASE)

# Emphasis and code-span markers are removed before matching. An underscore
# counts only at a word edge (`_fix_`), so snake_case survives. None of these
# markers is a line break, so line numbers are preserved.
EMPHASIS_RE = re.compile(r"[*`]|(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")

# One cue per line, and no cue matches inside another. A mutation that deletes
# exactly one cue is therefore killed by a cell that uses that cue alone.
NEGATION_CUES = (
    ("not", r"\bnot\b"),
    ("n't", r"n['’]t\b"),
    ("cannot", r"\bcannot\b"),
    ("never", r"\bnever\b"),
    ("no longer", r"\bno\s+longer\b"),
    ("rather than", r"\brather\s+than\b"),
    ("instead of", r"\binstead\s+of\b"),
    ("without", r"\bwithout\b"),
    ("unlike", r"\bunlike\b"),
    ("neither/nor", r"\b(?:neither|nor)\b"),
    ("partial", r"\bpartial(?:ly)?\b"),
    ("partly", r"\bpartly\b"),
)

SCOPING_HEADING_CUES = (
    ("scope", r"\bscope\b"),
    ("non-goal", r"\bnon-?goals?\b"),
    ("deferred", r"\bdeferred\b"),
    ("follow-up", r"\bfollow[- ]?ups?\b"),
)

REF_UNGROUPED = (
    r"(?:(?:[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)?#[0-9]+"
    r"|https?://github\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+"
    r"/(?:issues|pull)/[0-9]+)"
)
HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}[ \t]")
CLAUSE_BOUNDARY_RE = re.compile(
    r"\n[ \t\r]*\n"
    r"|(?:^|\n)[ \t]*-{3,}[ \t\r]*(?=\n)"
    r"|\n(?=[ ]{0,3}#{1,6}[ \t])"
    r"|\|"
    r"|[.!?;](?=\s)"
)
BULLET_PREFIX_RE = re.compile(r"^[-*+][ \t]+")
STANDALONE_TRAILER_RE = re.compile(
    r"^(?:Close[sd]?|Fix(?:e[sd])?|Resolve[sd]?|CLOSE[SD]?|FIX(?:E[SD])?|RESOLVE[SD]?)"
    r"[ \t]*:?[ \t]*"
    + REF_UNGROUPED
    + r"(?:[ \t]*,[ \t]*(?:(?:[Cc]lose[sd]?|[Ff]ix(?:e[sd])?|[Rr]esolve[sd]?|CLOSE[SD]?|FIX(?:E[SD])?|RESOLVE[SD]?)[ \t]*:?[ \t]*)?"
    + REF_UNGROUPED
    + r")*\.?[ \t\r]*$"
)
DANGLING_PUNCT_RE = re.compile(r"[,:\-\u2013\u2014]\Z")
HYPHEN_COMPOUND_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9\-\u2010\u2011\u2013]*)[\-\u2010\u2011\u2013](?:\r?\n[ \t]*)?\Z"
)
SHA_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")


@dataclass(frozen=True)
class Pair:
    """One (keyword, reference) that GitHub will act on."""

    keyword: str
    ref: str
    number: int
    start: int
    line: int
    phrase: str


@dataclass(frozen=True)
class Refusal:
    pair: Pair
    cue: str
    why: str  # "negated", "scoping heading", or "hyphen compound"


def normalize(text: str) -> str:
    return EMPHASIS_RE.sub("", text)


def close_pairs(text: str) -> list[Pair]:
    """Every (keyword, reference) pair GitHub would act on, in order."""
    norm = normalize(text)
    pairs = []
    for m in PAIR_RE.finditer(norm):
        num = m.group("num") or m.group("unum")
        slug = m.group("slug") or m.group("uslug")
        start = m.start("kw")
        pairs.append(
            Pair(
                keyword=m.group("kw"),
                ref=f"{slug}#{num}" if slug else f"#{num}",
                number=int(num),
                start=start,
                line=norm.count("\n", 0, start) + 1,
                phrase=" ".join(m.group(0).split()),
            )
        )
    return pairs


def _compiled(cues):
    return [(name, re.compile(rx, re.IGNORECASE)) for name, rx in cues]


def _first_cue(cues, text: str) -> str | None:
    for name, rx in _compiled(cues):
        if rx.search(text):
            return name
    return None


def _raw_clause_before(norm: str, pos: int) -> str:
    cut = 0
    for b in CLAUSE_BOUNDARY_RE.finditer(norm, 0, pos):
        cut = b.end()
    clause = norm[cut:pos]
    if "\n" in clause:
        first_line, rest = clause.split("\n", 1)
        if HEADING_RE.match(first_line) and not _clause_ends_dangling(first_line):
            return rest
    return clause


def _clause_ends_dangling(clause: str) -> bool:
    stripped = clause.rstrip(" \t\r\n\"'~\u201d\u2019")
    if not stripped:
        return False
    if DANGLING_PUNCT_RE.search(stripped):
        return True
    for _, rx in NEGATION_CUES:
        if re.search(r"(?:" + rx + r")\Z", stripped, re.IGNORECASE):
            return True
    return False


def _is_standalone_trailer_line(norm: str, start: int, raw_line: str) -> bool:
    body = BULLET_PREFIX_RE.sub("", raw_line, count=1)
    if not STANDALONE_TRAILER_RE.match(normalize(body)):
        return False
    line_start = norm.rfind("\n", 0, start) + 1
    if line_start == 0:
        return True
    return not _clause_ends_dangling(_raw_clause_before(norm, line_start))


def _clause_before(norm: str, start: int, raw_line: str = "") -> str:
    if _is_standalone_trailer_line(norm, start, raw_line):
        return _line_prefix(norm, start)
    return _raw_clause_before(norm, start)


def _line_prefix(norm: str, start: int) -> str:
    return norm[norm.rfind("\n", 0, start) + 1 : start]


def refusals(text: str) -> tuple[list[Pair], list[Refusal]]:
    """All pairs, and the subset refused. Decided per pair."""
    norm = normalize(text)
    raw_lines = text.split("\n")
    pairs = close_pairs(text)
    refused = []
    for p in pairs:
        raw_line = raw_lines[p.line - 1]
        cue = _first_cue(NEGATION_CUES, _clause_before(norm, p.start, raw_line))
        if cue:
            refused.append(Refusal(p, cue, "negated"))
            continue
        prefix = _line_prefix(norm, p.start)
        if HEADING_RE.match(prefix):
            cue = _first_cue(SCOPING_HEADING_CUES, prefix)
            if cue:
                refused.append(Refusal(p, cue, "scoping heading"))
                continue
        hm = HYPHEN_COMPOUND_RE.search(norm[:p.start])
        if hm:
            refused.append(Refusal(p, f"{hm.group(1)}-{p.keyword}", "hyphen compound"))
    return pairs, refused


def format_refusal(source: str, r: Refusal) -> str:
    p = r.pair
    if r.why == "hyphen compound":
        detail = (
            f"  GitHub's close-keyword parser treats '-' as a word boundary, so "
            f'the hyphen compound "{r.cue}" triggers an unintended close.\n'
        )
    else:
        what = "a negation" if r.why == "negated" else "a scoping heading"
        detail = (
            f"  GitHub's close-keyword parser does not read negation, and this "
            f'keyword follows {what} ("{r.cue}").\n'
        )
    return (
        f'REFUSED {source}:{p.line}: "{p.phrase}" CLOSES {p.ref} when this '
        f"reaches the default branch.\n"
        f"{detail}"
        f"  Name the issue with no close verb in front of the number, e.g.:\n"
        f"    Refs {p.ref}\n"
        f"    {p.ref} remains open; this change is narrower\n"
        f"    or link the issue by its URL, with no close verb before it\n"
    )


def lint_text(source: str, text: str, out, notes) -> int:
    pairs, refused = refusals(text)
    refused_starts = {r.pair.start for r in refused}
    for r in refused:
        out.write(format_refusal(source, r))
    for p in pairs:
        if p.start not in refused_starts:
            notes.write(f"will close {p.ref}: {source}:{p.line}: \"{p.phrase}\"\n")
    return len(refused)


def _parse_git_log_records(stdout: str) -> list[tuple[str, str]]:
    out = []
    for rec in stdout.split("\x1e"):
        rec = rec.lstrip("\n")
        if not rec:
            continue
        sha, _, body = rec.partition("\x00")
        out.append((sha, body))
    return out


def commit_messages(rev_range: str, cwd: str | None = None) -> list[tuple[str, str]]:
    """(sha, full message) for every commit in `rev_range`, oldest last."""
    res = subprocess.run(
        ["git", "log", "--format=%H%x00%B%x1e", rev_range],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git log {rev_range} failed: {res.stderr.strip()}")
    return _parse_git_log_records(res.stdout)


def commit_messages_for_shas(shas: list[str], cwd: str | None = None) -> list[tuple[str, str]]:
    """(sha, full message) for each explicit commit SHA (handles root commits)."""
    clean = [s.strip() for s in shas if s.strip()]
    if not clean:
        return []
    for s in clean:
        if not SHA_RE.match(s):
            raise ValueError(f"invalid commit SHA: {s!r}")
    check = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objecttype) %(objectname)"],
        input="\n".join(clean) + "\n",
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if check.returncode != 0:
        raise RuntimeError(f"git cat-file --batch-check failed: {check.stderr.strip()}")
    check_lines = check.stdout.splitlines()
    if len(check_lines) != len(clean):
        raise RuntimeError(
            f"git cat-file returned {len(check_lines)} lines for {len(clean)} SHA(s)"
        )
    resolved: list[str] = []
    seen: set[str] = set()
    for raw_sha, line in zip(clean, check_lines):
        parts = line.split()
        if len(parts) != 2 or parts[0] != "commit" or not SHA_RE.match(parts[1]):
            raise RuntimeError(f"not a commit SHA: {raw_sha!r} ({line})")
        oid = parts[1]
        if oid not in seen:
            seen.add(oid)
            resolved.append(oid)
    res = subprocess.run(
        ["git", "log", "--no-walk", "--stdin", "--format=%H%x00%B%x1e"],
        input="\n".join(resolved) + "\n",
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git log --no-walk --stdin failed: {res.stderr.strip()}")
    records = _parse_git_log_records(res.stdout)
    if {sha for sha, _ in records} != seen:
        raise RuntimeError(
            f"git log returned {len(records)} commit(s) for {len(seen)} resolved SHA(s)"
        )
    return records


def pr_sources(number: str) -> list[tuple[str, str]]:
    res = subprocess.run(
        ["gh", "pr", "view", number, "--json", "body,commits"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"gh pr view {number} failed: {res.stderr.strip()}")
    data = json.loads(res.stdout)
    sources = [(f"PR {number} body", data.get("body") or "")]
    for c in data.get("commits") or []:
        msg = (c.get("messageHeadline") or "") + "\n\n" + (c.get("messageBody") or "")
        sources.append((f"commit {c.get('oid', '?')[:12]}", msg))
    return sources


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Refuse negated, scope-disclaimed, or hyphen-compound GitHub close keywords (#9551, #19534)."
    )
    ap.add_argument("files", nargs="*", help="text files to lint; '-' reads stdin")
    ap.add_argument("--source", help="label for a single file or stdin")
    ap.add_argument("--commits", metavar="RANGE", help="lint every commit message in RANGE")
    ap.add_argument(
        "--commit-shas",
        metavar="FILE",
        help="lint commit messages for SHAs listed in FILE ('-' reads stdin)",
    )
    ap.add_argument("--pr", metavar="N", help="lint PR N's body and commit messages (gh)")
    args = ap.parse_args(argv)
    if not (args.files or args.commits or args.commit_shas or args.pr):
        ap.print_usage(sys.stderr)
        return 2
    if "-" in args.files and args.commit_shas == "-":
        print(
            "close-keyword lint: cannot read both files and --commit-shas from stdin",
            file=sys.stderr,
        )
        return 2

    sources: list[tuple[str, str]] = []
    try:
        for f in args.files:
            label = args.source or ("stdin" if f == "-" else f)
            text = sys.stdin.read() if f == "-" else open(f, encoding="utf-8").read()
            sources.append((label, text))
        if args.commits:
            for sha, body in commit_messages(args.commits):
                sources.append((f"commit {sha[:12]}", body))
        if args.commit_shas:
            raw = (
                sys.stdin.read()
                if args.commit_shas == "-"
                else open(args.commit_shas, encoding="utf-8").read()
            )
            for sha, body in commit_messages_for_shas(raw.splitlines()):
                sources.append((f"commit {sha[:12]}", body))
        if args.pr:
            sources.extend(pr_sources(args.pr))
    except (OSError, RuntimeError, ValueError, UnicodeDecodeError) as e:
        print(f"close-keyword lint: cannot read input: {e}", file=sys.stderr)
        return 2

    refused = sum(lint_text(label, text, sys.stdout, sys.stderr) for label, text in sources)
    print(
        f"close-keyword lint: {len(sources)} source(s) checked, {refused} refused",
        file=sys.stderr,
    )
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
