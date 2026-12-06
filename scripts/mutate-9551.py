#!/usr/bin/env python3
"""Mutation matrix for the #9551 close-keyword lint and its wiring.

Discipline:
  * every mutant is proven APPLIED by count; a removal is counted 1 -> 0;
  * every file is restored from `git show HEAD:`, never from a private backup,
    and each restore is verified with `git diff --quiet`;
  * each run is bounded, and a hang is VOID;
  * a run with fewer than 50 executed tests, or a module that failed to load,
    is VOID, never a kill;
  * kills are scored by the failing test's QUALIFIED NAME, and a kill that
    misses the mutant's expected cell is flagged. A mutation caught by the
    wrong cell reads as a working guard.
The tree must be committed and clean before it runs.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST = "scripts/test_close_keyword_lint.py"
L = "scripts/close_keyword_lint.py"
CI = "scripts/close_keyword_lint_ci.sh"
HOOK = "scripts/git-hooks/commit-msg"
PRE_PUSH = "scripts/git-hooks/pre-push"
INST = "scripts/git-hooks/install.sh"

CUE_CELLS = {
    "not": "NegationCueTest.test_not", "n't": "NegationCueTest.test_contraction",
    "cannot": "NegationCueTest.test_cannot", "never": "NegationCueTest.test_never",
    "no longer": "NegationCueTest.test_no_longer", "rather than": "NegationCueTest.test_rather_than",
    "instead of": "NegationCueTest.test_instead_of", "without": "NegationCueTest.test_without",
    "unlike": "NegationCueTest.test_unlike", "neither/nor": "NegationCueTest.test_neither_nor",
    "partial": "NegationCueTest.test_partial", "partly": "NegationCueTest.test_partly",
    "scope": "ScopingHeadingTest.test_scope", "non-goal": "ScopingHeadingTest.test_non_goal",
    "deferred": "ScopingHeadingTest.test_deferred", "follow-up": "ScopingHeadingTest.test_follow_up",
}


def cue_line(name: str) -> str:
    src = (ROOT / L).read_text()
    lines = [ln + "\n" for ln in src.splitlines() if ln.lstrip().startswith(f'("{name}", ')]
    assert len(lines) == 1, f"cue line for {name!r}: {lines}"
    return lines[0]


MUTANTS = [(f"cue:{c}", L, cue_line(c), "", cell) for c, cell in CUE_CELLS.items()] + [
    ("boundary: blank line removed", L, '    r"\\n[ \\t\\r]*\\n"\n', '    r"(?!)"\n',
     "AcceptedRowsTest.test_a_blank_line_ends_the_clause"),
    ("boundary: single newline treated as boundary (M5-R4-F1)", L,
     '    r"\\n[ \\t\\r]*\\n"\n', '    r"\\n"\n',
     "ClauseBoundaryTest.test_soft_wrapped_negation_across_newline_is_refused"),
    ("boundary: horizontal rule removed", L,
     '    r"|(?:^|\\n)[ \\t]*-{3,}[ \\t\\r]*(?=\\n)"\n', "",
     "AcceptedRowsTest.test_column_zero_bullet_hr_and_heading_boundaries_do_not_leak"),
    ("boundary: heading start removed", L,
     '    r"|\\n(?=[ ]{0,3}#{1,6}[ \\t])"\n', "",
     "AcceptedRowsTest.test_column_zero_bullet_hr_and_heading_boundaries_do_not_leak"),
    ("boundary: completed heading boundary removed", L,
     "        if HEADING_RE.match(first_line) and not _clause_ends_dangling(first_line):\n",
     "        if False:\n",
     "AcceptedRowsTest.test_column_zero_bullet_hr_and_heading_boundaries_do_not_leak"),
    ("boundary: dangling heading allowed to cut clause", L,
     "        if HEADING_RE.match(first_line) and not _clause_ends_dangling(first_line):\n",
     "        if HEADING_RE.match(first_line):\n",
     "ClauseBoundaryTest.test_dangling_heading_before_close_is_refused"),
    ("boundary: standalone trailer guard dropped", L,
     "    if _is_standalone_trailer_line(norm, start, raw_line):\n", "    if False:\n",
     "AcceptedRowsTest.test_a_standalone_trailer_after_a_full_line_does_not_leak"),
    ("boundary: indented continuation treated as trailer", L,
     '    r"^(?:Close[sd]?|Fix(?:e[sd])?|Resolve[sd]?|CLOSE[SD]?|FIX(?:E[SD])?|RESOLVE[SD]?)"\n',
     '    r"^[ \\t]*(?:Close[sd]?|Fix(?:e[sd])?|Resolve[sd]?|CLOSE[SD]?|FIX(?:E[SD])?|RESOLVE[SD]?)"\n',
     "ClauseBoundaryTest.test_indented_continuation_with_capitalized_close_is_refused"),
    ("boundary: dangling line guard dropped", L,
     "    return not _clause_ends_dangling(_raw_clause_before(norm, line_start))\n", "    return True\n",
     "ClauseBoundaryTest.test_dangling_line_before_capitalized_close_is_refused"),
    ("boundary: terminator without trailing whitespace", L, '    r"|[.!?;](?=\\s)"\n', '    r"|[.!?;]"\n',
     "ClauseBoundaryTest.test_a_filename_dot_is_not_a_terminator"),
    ("boundary: sentence terminators removed", L, '    r"|[.!?;](?=\\s)"\n', "",
     "AcceptedRowsTest.test_a_sentence_terminator_ends_the_clause"),
    ("boundary: table pipe removed", L, '    r"|\\|"\n', "",
     "AcceptedRowsTest.test_a_table_cell_is_its_own_clause"),
    ("boundary: comma added (the plausible wrong fix)", L, '    r"|\\|"\n', '    r"|\\||,"\n',
     "ClauseBoundaryTest.test_a_parenthetical_comma_does_not_hide_the_negation"),
    ("predicate: emphasis not stripped", L, '    return EMPHASIS_RE.sub("", text)\n', "    return text\n",
     "IncidentShapesTest.test_emphasis_between_the_keyword_and_the_number"),
    ("predicate: no line-break span", L, r'KEYWORD + r"\s*:?\s*" + REF', r'KEYWORD + r"[ \t]*:?[ \t]*" + REF',
     "PredicateTest.test_heading_then_paragraph_closes_across_the_blank_line"),
    ("predicate: colon form dropped", L, r'KEYWORD + r"\s*:?\s*" + REF', r'KEYWORD + r"\s+" + REF',
     "PredicateTest.test_documented_forms"),
    ("predicate: URL form dropped", L, r'|https?://github\.com/(?P<uslug>', r'|NEVERMATCH(?P<uslug>',
     "PredicateTest.test_url_form_is_matched"),
    ("predicate: owner/repo form dropped", L, r'(?P<slug>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)?#', r'(?P<slug>\b\B)?#',
     "PredicateTest.test_documented_forms"),
    ("predicate: no leading word boundary", L, r'KEYWORD = r"\b(?P<kw>', r'KEYWORD = r"(?P<kw>',
     "PredicateTest.test_words_that_are_not_keywords"),
    ("verdict: whole-body instead of per-pair", L, "    return pairs, refused\n",
     "    return pairs, ([Refusal(p, refused[0].cue, refused[0].why) for p in pairs] if refused else refused)\n",
     "AcceptedRowsTest.test_a_mixed_body_refuses_only_the_negated_pair"),
    ("verdict: negation read after the keyword too", L,
     "cue = _first_cue(NEGATION_CUES, _clause_before(norm, p.start, raw_line))",
     "cue = _first_cue(NEGATION_CUES, _clause_before(norm, p.start, raw_line) + norm[p.start:p.start + 200])",
     "AcceptedRowsTest.test_a_negation_after_the_pair"),
    ("verdict: heading rule applied to every line", L, "        if HEADING_RE.match(prefix):\n", "        if True:\n",
     "ScopingHeadingTest.test_a_scoping_word_outside_a_heading_is_accepted"),
    ("verdict: heading cue read to end of line", L, "        prefix = _line_prefix(norm, p.start)\n",
     "        prefix = _line_prefix(norm, p.start) + norm[p.start:].split('\\n', 1)[0]\n",
     "ScopingHeadingTest.test_a_scoping_word_after_the_keyword_on_a_heading_is_accepted"),
    ("verdict: hyphen compound check dropped (E12-R7-F2)", L,
     "        hm = HYPHEN_COMPOUND_RE.search(norm[:p.start])\n", "        hm = None\n",
     "HyphenCompoundTest.test_hyphen_compounds_are_matched_and_refused"),
    ("verdict: hyphen compound checked on same line only", L,
     "        hm = HYPHEN_COMPOUND_RE.search(norm[:p.start])\n",
     "        hm = HYPHEN_COMPOUND_RE.search(prefix)\n",
     "HyphenCompoundTest.test_soft_wrapped_and_unicode_hyphen_compounds_are_refused"),
    ("cli: commit-shas skips SHA validation", L,
     "        if not SHA_RE.match(s):\n", "        if False:\n",
     "CliTest.test_commit_shas_rejects_unvalidated_input_and_non_commits"),
    ("cli: refusal exits 0", L, "    return 1 if refused else 0\n", "    return 0\n",
     "CliTest.test_exit_status_for_files_stdin_and_usage"),
    ("cli: unreadable input fails open", L,
     '        print(f"close-keyword lint: cannot read input: {e}", file=sys.stderr)\n        return 2\n',
     '        print(f"close-keyword lint: cannot read input: {e}", file=sys.stderr)\n        return 0\n',
     "CliTest.test_an_unreadable_range_fails_closed"),
    ("ci: body leg dropped", CI,
     'printf \'%s\' "${PR_BODY-}" | python3 "$lint" --source "PR ${PR_NUMBER:-?} body" -\nbody_rc=$?\n',
     "body_rc=0\n", "CiLegsTest.test_the_body_leg_refuses_a_negated_body"),
    ("ci: title leg dropped", CI,
     'printf \'%s\' "${PR_TITLE-}" | python3 "$lint" --source "PR ${PR_NUMBER:-?} title" -\ntitle_rc=$?\n',
     "title_rc=0\n", "CiLegsTest.test_the_title_leg_refuses_a_negated_title"),
    ("ci: commit leg dropped", CI, 'python3 "$lint" --commits "${BASE_SHA}..${HEAD_SHA}"\ncommits_rc=$?\n',
     "commits_rc=0\n", "CiLegsTest.test_the_commit_leg_refuses_a_negated_commit_message"),
    ("ci: verdict is the better leg", CI,
     'if [ "$title_rc" -ne 0 ] || [ "$body_rc" -ne 0 ] || [ "$commits_rc" -ne 0 ]; then',
     'if [ "$title_rc" -ne 0 ] && [ "$body_rc" -ne 0 ] && [ "$commits_rc" -ne 0 ]; then',
     "CiLegsTest.test_the_body_leg_refuses_a_negated_body"),
    ("ci: missing range fails open", CI, "required\" >&2\n\texit 2\n", "required\" >&2\n\texit 0\n",
     "CiLegsTest.test_a_missing_range_fails_closed"),
    ("ci: body shell-evaluated", CI, 'printf \'%s\' "${PR_BODY-}" |', 'eval "printf \'%s\' \\"${PR_BODY-}\\"" |',
     "CiLegsTest.test_the_body_is_never_shell_evaluated"),
    ("hook: lint not run", HOOK, 'exec python3 "$lint" --source "commit message" "$1"\n', "exit 0\n",
     "CommitHookTest.test_refuses_a_negated_message_and_admits_a_real_close"),
    ("hook: fails closed without the lint", HOOK, '[ -f "$lint" ] || exit 0\n', '[ -f "$lint" ] || exit 1\n',
     "CommitHookTest.test_fails_open_where_the_worktree_predates_the_linter"),
    ("pre-push: lint not run", PRE_PUSH,
     'printf \'%s\' "$shas" | python3 "$lint" --commit-shas -\n', "exit 0\n",
     "PrePushHookTest.test_refuses_pushing_cherry_picked_bad_commit_and_admits_clean"),
    ("pre-push: fails closed without the lint", PRE_PUSH, '[ -f "$lint" ] || exit 0\n', '[ -f "$lint" ] || exit 1\n',
     "PrePushHookTest.test_fails_open_where_the_worktree_predates_the_linter"),
    ("pre-push: existing non-default branch walks legacy default history", PRE_PUSH,
     'revs=$(git rev-list "$local_commit" --not "$remote_commit" --remotes="$remote_name") || exit 2\n',
     'revs=$(git rev-list "${remote_commit}..${local_commit}") || exit 2\n',
     "PrePushHookTest.test_rebase_and_merge_of_existing_feature_branch_ignores_legacy_default_history"),
    ("pre-push: default branch skips commits already on feature remote", PRE_PUSH,
     'if [ -n "$remote_commit" ] && [ "$is_default" -eq 1 ]; then\n',
     "if false; then\n",
     "PrePushHookTest.test_bad_commit_on_feature_branch_is_still_refused_when_pushed_to_default_branch"),
    ("pre-push: new branch ignores remote tracking refs", PRE_PUSH,
     'revs=$(git rev-list "$local_commit" --not --remotes="$remote_name") || exit 2\n',
     'revs=$(git rev-list "$local_commit") || exit 2\n',
     "PrePushHookTest.test_new_branch_push_checks_only_new_commits"),
    ("install: overwrites an existing hook", INST, 'if [ -e "$target" ] || [ -L "$target" ]; then\n', "if false; then\n",
     "CommitHookTest.test_the_installer_refuses_to_replace_a_different_hook"),
    ("install: pre-push hook omitted", INST,
     "for hook_name in commit-msg pre-push; do\n", "for hook_name in commit-msg; do\n",
     "PrePushHookTest.test_refuses_pushing_cherry_picked_bad_commit_and_admits_clean"),
    ("install: ignores core.hooksPath", INST, "hooks=$(git rev-parse --git-path hooks)\n",
     "hooks=$(git rev-parse --git-dir)/hooks\n",
     "CommitHookTest.test_refuses_a_negated_message_and_admits_a_real_close"),
]


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def restore(path):
    head = git("show", f"HEAD:{path}").stdout
    (ROOT / path).write_text(head)
    if git("diff", "--quiet", "--", path).returncode != 0:
        raise SystemExit(f"RESTORE FAILED for {path}")


def run_cells(timeout=240):
    try:
        p = subprocess.run([sys.executable, "-m", "unittest", "-v", TEST], cwd=ROOT,
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "VOID(hang)", [], 0
    out = p.stdout + p.stderr
    m = re.search(r"^Ran (\d+) tests?", out, re.M)
    ran = int(m.group(1)) if m else 0
    # Normalise to Class.test. unittest qualifies names by how the file was
    # loaded (`scripts.test_close_keyword_lint.X.y` under `-m unittest <path>`).
    # v1 stripped only the module name, left a `scripts.` prefix, and so scored
    # all 45 real kills as KILLED-BY-OTHER-CELL.
    failed = sorted({".".join(q.split(".")[-2:])
                     for q in re.findall(r"^(?:FAIL|ERROR): \w+ \(([\w.]+)\)", out, re.M)})
    if "_FailedTest" in out or ran < 50:
        return f"VOID(ran={ran} or load failure)", failed, ran
    return ("KILLED" if failed else "SURVIVED"), failed, ran


def main():
    if git("status", "--porcelain").stdout.strip():
        raise SystemExit("ABORT: commit before running the matrix (tree is dirty)")
    v, failed, ran = run_cells()
    print(f"BASELINE: {v} ran={ran} failed={failed}")
    if v != "SURVIVED":
        raise SystemExit("ABORT: baseline is not clean")
    rows = []
    for name, path, old, new, expect in MUTANTS:
        src = (ROOT / path).read_text()
        before = src.count(old)
        mutated = src.replace(old, new, 1)
        after = mutated.count(old)
        applied = before == 1 and (after == 0 or (old in new and mutated != src))
        if not applied:
            rows.append((name, f"VOID(not applied: {before}->{after})", [], expect))
            print(f"{name}: VOID not applied {before}->{after}")
            continue
        (ROOT / path).write_text(mutated)
        try:
            v, failed, ran = run_cells()
        finally:
            restore(path)
        verdict = v
        if v == "KILLED" and expect not in failed:
            verdict = "KILLED-BY-OTHER-CELL"
        rows.append((name, verdict, failed, expect))
        print(f"{name}: applied {before}->{after}; {verdict} ran={ran}; expected={expect}; failed={failed}")
    if git("status", "--porcelain").stdout.strip():
        raise SystemExit("POSTCONDITION FAILED: tree not clean after matrix")
    print("\n=== MATRIX ===")
    for name, verdict, failed, expect in rows:
        print(f"{verdict:22} {name}")
    bad = [r for r in rows if r[1] != "KILLED"]
    print(f"\n{len(rows) - len(bad)}/{len(rows)} KILLED by their expected cell; not clean: {[r[0] for r in bad]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
