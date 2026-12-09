#!/usr/bin/env python3
"""Cells for scripts/close_keyword_lint.py (#9551).

The load-bearing rows are the ACCEPTED ones. A lint that refuses every `#N`
passes every refusal cell in this file, and it would be worse than the defect,
because it blocks the `Closes #N` a real fix is required to carry. So each
accept row is the control for one specific clause boundary.

Mutation shape: every negation cue and every scoping-heading cue has a cell in
which it is the ONLY cue. Deleting one cue from its table therefore reds a
distinct, named cell. A single mutant that deletes the whole table would show
only that the table matters as a unit, not which cue is load-bearing.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from load_subject import load_subject  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LINT = ROOT / "scripts" / "close_keyword_lint.py"
ckl = load_subject("close_keyword_lint", LINT)


def pair_refs(text):
    return [p.ref for p in ckl.close_pairs(text)]


def refused_refs(text):
    return [r.pair.ref for r in ckl.refusals(text)[1]]


def only_cue(test, text):
    refused = ckl.refusals(text)[1]
    test.assertEqual(len(refused), 1, f"expected exactly one refusal for {text!r}, got {refused}")
    return refused[0].cue


class PredicateTest(unittest.TestCase):
    """What GitHub acts on: the documented forms plus the measured shapes."""

    def test_documented_forms(self):
        self.assertEqual(pair_refs("Closes #10"), ["#10"])
        self.assertEqual(pair_refs("Fixes octo-org/octo-repo#100"), ["octo-org/octo-repo#100"])
        for text in ("Closes: #10", "CLOSES #10", "CLOSES: #10"):
            self.assertEqual(pair_refs(text), ["#10"], text)

    def test_every_documented_keyword(self):
        for kw in ("close", "closes", "closed", "fix", "fixes", "fixed",
                   "resolve", "resolves", "resolved"):
            self.assertEqual(pair_refs(f"{kw} #7"), ["#7"], kw)
            self.assertEqual(pair_refs(f"{kw.capitalize()} #7"), ["#7"], kw)

    def test_a_keyword_acts_on_the_first_reference_only(self):
        self.assertEqual(pair_refs("Resolves #10, #11"), ["#10"])
        self.assertEqual(pair_refs("Resolves #10, resolves #123"), ["#10", "#123"])

    def test_emphasis_and_code_spans_do_not_break_the_token(self):
        self.assertEqual(pair_refs("It does not **fix #9412**"), ["#9412"])
        self.assertEqual(pair_refs("it would fix `#9412`"), ["#9412"])
        self.assertEqual(pair_refs("_closes_ #3"), ["#3"])

    def test_heading_then_paragraph_closes_across_the_blank_line(self):
        self.assertEqual(pair_refs("## What this does NOT close\n\n`#7406` is out of scope."), ["#7406"])

    def test_url_form_is_matched(self):
        self.assertEqual(pair_refs("fixes https://github.com/psaab/xpf/issues/12"), ["psaab/xpf#12"])

    def test_words_that_are_not_keywords(self):
        for text in ("enclosed #5", "prefix #5", "fixing #5", "closer #5", "Refs #5",
                     "#5 remains open", "a fix for #5", "snake_fix #5"):
            self.assertEqual(pair_refs(text), [], text)

    def test_line_numbers_survive_normalization(self):
        (p,) = ckl.close_pairs("a\n**b**\ncloses #3")
        self.assertEqual(p.line, 3)


class IncidentShapesTest(unittest.TestCase):
    """The recorded wrong closes, in the shape each one actually took."""

    def test_scope_heading_in_a_pr_body(self):
        self.assertEqual(refused_refs("## Scope — this does not close #9016"), ["#9016"])

    def test_negated_sentence_in_a_commit_message(self):
        self.assertEqual(refused_refs("It does not fix #9412, which stays OPEN."), ["#9412"])

    def test_bold_around_the_phrase(self):
        # The markers sit OUTSIDE the pair, so this passes with or without
        # stripping. It pins the incident's real shape, not the stripping.
        self.assertEqual(refused_refs("It does not **fix #9412**."), ["#9412"])

    def test_emphasis_between_the_keyword_and_the_number(self):
        # Only stripping can join these: `**` sits between keyword and number.
        self.assertEqual(refused_refs("It does not **fix** #9412."), ["#9412"])

    def test_heading_ending_in_the_keyword_across_a_blank_line(self):
        self.assertEqual(refused_refs("## What this does NOT close\n\n`#7406` is out of scope."), ["#7406"])


class NegationCueTest(unittest.TestCase):
    """One cell per NEGATION_CUES entry; each text carries that cue alone."""

    def test_not(self):
        self.assertEqual(only_cue(self, "This change does not close #1"), "not")

    def test_contraction(self):
        self.assertEqual(only_cue(self, "This change doesn't close #1"), "n't")

    def test_contraction_with_a_typographic_apostrophe(self):
        self.assertEqual(only_cue(self, "This change doesn’t close #1"), "n't")

    def test_cannot(self):
        self.assertEqual(only_cue(self, "The sweep cannot fix #1"), "cannot")

    def test_never(self):
        self.assertEqual(only_cue(self, "This never fixed #1"), "never")

    def test_no_longer(self):
        self.assertEqual(only_cue(self, "The guard no longer closes #1"), "no longer")

    def test_rather_than(self):
        self.assertEqual(only_cue(self, "Pin the value rather than fix #1"), "rather than")

    def test_instead_of(self):
        self.assertEqual(only_cue(self, "Add a guard instead of fix #1"), "instead of")

    def test_without(self):
        self.assertEqual(only_cue(self, "Lands the comment without fix #1"), "without")

    def test_unlike(self):
        self.assertEqual(only_cue(self, "Unlike the fix #1 there is no wire change"), "unlike")

    def test_neither_nor(self):
        self.assertEqual(only_cue(self, "It neither closes #1"), "neither/nor")

    def test_partial(self):
        self.assertEqual(only_cue(self, "A partial fix #1"), "partial")

    def test_partly(self):
        self.assertEqual(only_cue(self, "This partly resolves #1"), "partly")


class ScopingHeadingTest(unittest.TestCase):
    """One cell per SCOPING_HEADING_CUES entry, plus the two controls."""

    def test_scope(self):
        self.assertEqual(only_cue(self, "## Scope: closes #7 for the v4 half"), "scope")

    def test_non_goal(self):
        self.assertEqual(only_cue(self, "## Non-goals — fixes #7"), "non-goal")

    def test_deferred(self):
        self.assertEqual(only_cue(self, "## Deferred: resolves #7"), "deferred")

    def test_follow_up(self):
        self.assertEqual(only_cue(self, "## Follow-ups: closes #7"), "follow-up")

    def test_a_scoping_word_outside_a_heading_is_accepted(self):
        self.assertEqual(refused_refs("Scope: closes #7 for the v4 half"), [])

    def test_a_heading_without_a_scoping_cue_is_accepted(self):
        self.assertEqual(refused_refs("## Fixes #12: carry the domain"), [])

    def test_a_scoping_word_after_the_keyword_on_a_heading_is_accepted(self):
        self.assertEqual(refused_refs("## Fixes #12: follow-ups listed below"), [])


class AcceptedRowsTest(unittest.TestCase):
    """The load-bearing rows. A refuse-everything lint reds every one."""

    def test_closes_alone_on_a_line(self):
        self.assertEqual(pair_refs("Closes #9546"), ["#9546"])
        self.assertEqual(refused_refs("Closes #9546"), [])

    def test_refs_is_not_a_close(self):
        self.assertEqual(pair_refs("Refs #9016"), [])

    def test_prose_reference_without_a_close_verb(self):
        self.assertEqual(pair_refs("#9016 remains open; this change is narrower."), [])

    def test_a_terminated_sentence_before_newline_does_not_leak(self):
        self.assertEqual(refused_refs("This does not touch the helper.\nCloses #12"), [])
        self.assertEqual(refused_refs("This does not touch the helper.\nIt fixes #12."), [])

    def test_a_blank_line_ends_the_clause(self):
        self.assertEqual(refused_refs("This does not touch the helper\n\nCloses #12"), [])
        self.assertEqual(refused_refs("This does not touch the helper\n\nIt fixes #12."), [])
        self.assertEqual(refused_refs("This does not touch the helper\r\n\r\nIt fixes #12."), [])

    def test_a_standalone_trailer_after_a_full_line_does_not_leak(self):
        self.assertEqual(refused_refs("This does not touch the helper\nCloses #12"), [])
        self.assertEqual(refused_refs("This does not touch the helper\nFixes: #12, closes #13"), [])

    def test_column_zero_bullet_hr_and_heading_boundaries_do_not_leak(self):
        self.assertEqual(refused_refs("- Does not touch wire format\n- Fixes #12"), [])
        self.assertEqual(refused_refs("* Does not touch wire format\n* Fixes #12"), [])
        self.assertEqual(refused_refs("This does not touch foo\n---\nFixes #12"), [])
        self.assertEqual(refused_refs("This does not touch foo\n## Fixes #12"), [])
        self.assertEqual(refused_refs("## Does not touch foo\nIt fixes #12."), [])

    def test_a_sentence_terminator_ends_the_clause(self):
        self.assertEqual(refused_refs("It does not regress anything. Fixes #12."), [])

    def test_a_negation_after_the_pair(self):
        self.assertEqual(refused_refs("Fixes #12, not a refactor."), [])

    def test_a_table_cell_is_its_own_clause(self):
        self.assertEqual(refused_refs("| not planned | Closes #12 |"), [])

    def test_a_mixed_body_refuses_only_the_negated_pair(self):
        body = "Fixes #1\n\nThis does not close #2."
        self.assertEqual(pair_refs(body), ["#1", "#2"])
        self.assertEqual(refused_refs(body), ["#2"])
        out, notes = io.StringIO(), io.StringIO()
        self.assertEqual(ckl.lint_text("body", body, out, notes), 1)
        self.assertIn("CLOSES #2", out.getvalue())
        self.assertNotIn("#1", out.getvalue())
        self.assertIn("will close #1", notes.getvalue())


class ClauseBoundaryTest(unittest.TestCase):
    """Where the clause deliberately does NOT end."""

    def test_a_filename_dot_is_not_a_terminator(self):
        self.assertEqual(refused_refs("This does not touch pkg/x.go or fix #3"), ["#3"])

    def test_a_parenthetical_comma_does_not_hide_the_negation(self):
        self.assertEqual(refused_refs("It does not, as the review assumed, fix #5"), ["#5"])

    def test_the_documented_price_of_comma_blindness(self):
        # Refused on purpose. See the module doc: a comma boundary would lose
        # the parenthetical case above, and this author has a spelling that passes.
        self.assertEqual(refused_refs("This is not cosmetic, it fixes #4"), ["#4"])

    def test_soft_wrapped_negation_across_newline_is_refused(self):
        # (#19534 M5-R4-F1) 72-column soft wrapping splits a negation cue from
        # its close keyword across a single newline; it must still be refused.
        self.assertEqual(refused_refs("... it does not\nfix #19100: keeps the old check"), ["#19100"])
        self.assertEqual(refused_refs("It does not, as assumed,\nclose #5"), ["#5"])
        self.assertEqual(refused_refs("This change does not\nreally fix #19100."), ["#19100"])
        self.assertEqual(refused_refs("Pin the value rather\nthan fix #7"), ["#7"])

    def test_dangling_line_before_capitalized_close_is_refused(self):
        # A capitalized close verb cannot bypass refusal when the previous line
        # ends mid-clause with a comma, colon, or dangling negation cue.
        self.assertEqual(refused_refs("This does not\nClose #5"), ["#5"])
        self.assertEqual(refused_refs("It does not, as assumed,\nClose #5"), ["#5"])
        self.assertEqual(refused_refs("Does not:\nCloses #12"), ["#12"])
        self.assertEqual(refused_refs("- Does not:\n- Fix #12"), ["#12"])
        self.assertEqual(refused_refs("- Does not\n- Fix #12"), ["#12"])

    def test_indented_continuation_with_capitalized_close_is_refused(self):
        # Indented lines continue the bullet/paragraph above and are never
        # standalone trailers, even when the close verb is capitalized.
        self.assertEqual(refused_refs("- It does not really\n  Fix #12"), ["#12"])
        self.assertEqual(refused_refs("- It does not really\n Fix #12"), ["#12"])

    def test_multiline_cue_and_trailing_quote_or_tilde_before_capitalized_close_is_refused(self):
        self.assertEqual(refused_refs("This change no\nlonger\nFix #12"), ["#12"])
        self.assertEqual(refused_refs("Pin the value rather\nthan\nFix #12"), ["#12"])
        self.assertEqual(refused_refs("Add a guard instead\nof\nFix #12"), ["#12"])
        self.assertEqual(refused_refs('It does "not"\nFix #12'), ["#12"])
        self.assertEqual(refused_refs("It does ~~not~~\nFix #12"), ["#12"])

    def test_dangling_heading_before_close_is_refused(self):
        self.assertEqual(refused_refs("## Does not:\n- fix #12"), ["#12"])
        self.assertEqual(refused_refs("## Does not\nfix #12"), ["#12"])
        self.assertEqual(refused_refs("## Scope: does not\nCloses #12"), ["#12"])


class HyphenCompoundTest(unittest.TestCase):
    """Hyphen-compound close keywords (#19534 E12-R7-F2)."""

    def test_hyphen_compounds_are_matched_and_refused(self):
        cases = (
            ("fail-closed #9", "fail-closed"),
            ("already-fixed #9", "already-fixed"),
            ("required-fix #9", "required-fix"),
            ("half-fixed: #9", "half-fixed"),
            ("**fail-closed** #9", "fail-closed"),
        )
        for text, want_cue in cases:
            self.assertEqual(pair_refs(text), ["#9"], text)
            refused = ckl.refusals(text)[1]
            self.assertEqual(len(refused), 1, f"expected 1 refusal for {text!r}, got {refused}")
            self.assertEqual(refused[0].pair.ref, "#9", text)
            self.assertEqual(refused[0].why, "hyphen compound", text)
            self.assertEqual(refused[0].cue, want_cue, text)

    def test_soft_wrapped_and_unicode_hyphen_compounds_are_refused(self):
        for text in (
            "fail-\nclosed #9",
            "fail-\r\nclosed #9",
            "fail-\n  closed #9",
            "non-\nfix #9",
            "fail\u2010closed #9",
            "fail\u2011closed #9",
            "fail\u2013closed #9",
        ):
            refused = ckl.refusals(text)[1]
            self.assertEqual(len(refused), 1, f"expected 1 refusal for {text!r}, got {refused}")
            self.assertEqual(refused[0].pair.ref, "#9", text)
            self.assertEqual(refused[0].why, "hyphen compound", text)
        # Em-dash (\u2014) is punctuation, not a hyphen compound.
        self.assertEqual(refused_refs("scope\u2014Fixes #9"), [])

    def test_legitimate_close_and_snake_case_remain_unchanged(self):
        for text in ("Fixes #9", "Closes #9", "- Fixes #9"):
            self.assertEqual(pair_refs(text), ["#9"], text)
            self.assertEqual(refused_refs(text), [], text)
        self.assertEqual(pair_refs("snake_fix #9"), [])
        self.assertEqual(refused_refs("snake_fix #9"), [])

    def test_hyphen_compound_failure_text_names_compound_and_safe_spellings(self):
        out, notes = io.StringIO(), io.StringIO()
        self.assertEqual(ckl.lint_text("src", "keep fail-closed #9 behavior", out, notes), 1)
        text = out.getvalue()
        for want in ("REFUSED src:1", "CLOSES #9", "fail-closed", "Refs #9", "#9 remains open"):
            self.assertIn(want, text)


class FailureTextTest(unittest.TestCase):
    def test_names_the_issue_and_the_safe_spellings(self):
        out, notes = io.StringIO(), io.StringIO()
        ckl.lint_text("src", "This does not close #42", out, notes)
        text = out.getvalue()
        for want in ("REFUSED src:1", "CLOSES #42", "Refs #42", "#42 remains open", "URL"):
            self.assertIn(want, text)


def run_lint(*args, stdin=None, cwd=None):
    return subprocess.run([sys.executable, str(LINT), *args], input=stdin,
                          capture_output=True, text=True, cwd=cwd)


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "core.hooksPath=/dev/null", *args],
                   cwd=repo, check=True, capture_output=True, text=True)


class CliTest(unittest.TestCase):
    def test_exit_status_for_files_stdin_and_usage(self):
        with tempfile.TemporaryDirectory() as d:
            clean, bad = Path(d, "clean.md"), Path(d, "bad.md")
            clean.write_text("Closes #1\nRefs #2\n")
            bad.write_text("This does not close #2\n")
            self.assertEqual(run_lint(str(clean)).returncode, 0)
            self.assertEqual(run_lint(str(bad)).returncode, 1)
            self.assertEqual(run_lint("-", stdin="It does not fix #3").returncode, 1)
            self.assertEqual(run_lint(str(Path(d, "missing.md"))).returncode, 2)
            self.assertEqual(run_lint().returncode, 2)

    def test_commits_lints_every_commit_message_in_the_range(self):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            git(repo, "commit", "-q", "--allow-empty", "-m", "base")
            git(repo, "tag", "base")
            git(repo, "commit", "-q", "--allow-empty", "-m", "subject\n\nCloses #1")
            git(repo, "commit", "-q", "--allow-empty", "-m", "subject\n\nIt does not fix #2.")
            res = run_lint("--commits", "base..HEAD", cwd=repo)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("CLOSES #2", res.stdout)
            self.assertNotIn("CLOSES #1", res.stdout)
            self.assertIn("will close #1", res.stderr)
            self.assertIn("2 source(s) checked", res.stderr)

    def test_an_unreadable_range_fails_closed(self):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            git(repo, "commit", "-q", "--allow-empty", "-m", "base")
            self.assertEqual(run_lint("--commits", "no-such-ref..HEAD", cwd=repo).returncode, 2)

    def test_commit_shas_lints_explicit_shas_including_root_commit(self):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            git(repo, "commit", "-q", "--allow-empty", "-m", "root\n\nIt does not fix #1.")
            root_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            git(repo, "commit", "-q", "--allow-empty", "-m", "child\n\nCloses #2")
            child_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            res = run_lint("--commit-shas", "-", stdin=f"{root_sha}\n{child_sha}\n", cwd=repo)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("CLOSES #1", res.stdout)
            self.assertNotIn("CLOSES #2", res.stdout)
            self.assertIn("will close #2", res.stderr)
            self.assertIn("2 source(s) checked", res.stderr)
            self.assertEqual(
                run_lint("--commit-shas", "-", stdin="deadbeefdeadbeef\n", cwd=repo).returncode, 2
            )

    def test_commit_shas_rejects_unvalidated_input_and_non_commits(self):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            Path(repo, "f.txt").write_text("hello\n")
            git(repo, "add", "f.txt")
            git(repo, "commit", "-q", "-m", "clean\n\nCloses #1")
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            tree = subprocess.run(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            blob = subprocess.run(
                ["git", "rev-parse", "HEAD:f.txt"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            for bad in ("--not", f"^{head}", "HEAD", "HEAD~1..HEAD", tree, blob, "deadbeefdeadbeef"):
                res = run_lint("--commit-shas", "-", stdin=f"{bad}\n", cwd=repo)
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad!r}: {res.stdout + res.stderr}")
            # Simultaneous '-' file and '--commit-shas -' must fail closed.
            res = run_lint("-", "--commit-shas", "-", stdin=f"{head}\n", cwd=repo)
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            # Duplicate valid commit SHAs are deduplicated and accepted.
            res = run_lint("--commit-shas", "-", stdin=f"{head}\n{head}\n", cwd=repo)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("1 source(s) checked", res.stderr)


CI = ROOT / "scripts" / "close_keyword_lint_ci.sh"
HOOK = ROOT / "scripts" / "git-hooks" / "commit-msg"
PRE_PUSH_HOOK = ROOT / "scripts" / "git-hooks" / "pre-push"
INSTALL = ROOT / "scripts" / "git-hooks" / "install.sh"
MAKEFILE = ROOT / "Makefile"


class SelftestWiringTest(unittest.TestCase):
    """The repository selftest must run the branch commit-message lint."""

    def test_make_selftest_runs_close_keyword_lint(self):
        makefile = MAKEFILE.read_text()
        self.assertRegex(
            makefile,
            r"(?m)^selftest: close-keyword-lint\n\tsh scripts/run-selftests\.sh$",
        )


def clean_env(**extra):
    """The environment for a temp repo, with every GIT_* variable removed.

    A GIT_DIR inherited from an enclosing git process would point these
    commands at the REAL repository.
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(extra)
    return env


def git_in(repo, *args, check=True):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=repo, env=clean_env(), capture_output=True, text=True, check=check)


def new_repo(d):
    git_in(d, "init", "-q")
    git_in(d, "config", "core.hooksPath", str(Path(d, ".testhooks")))
    git_in(d, "commit", "-q", "--allow-empty", "-m", "base")
    return git_in(d, "rev-parse", "HEAD").stdout.strip()


def run_ci(repo, body, base, head, title="", event_name=None):
    extra = dict(PR_TITLE=title, PR_BODY=body, PR_NUMBER="7", BASE_SHA=base, HEAD_SHA=head)
    env = clean_env(**extra)
    if event_name is None:
        env.pop("EVENT_NAME", None)
    else:
        env["EVENT_NAME"] = event_name
    return subprocess.run(["bash", str(CI)], cwd=repo, env=env, capture_output=True, text=True)


class CiLegsTest(unittest.TestCase):
    """Both legs of the pull-request check, each able to refuse on its own."""

    def _repo(self, d, *messages):
        base = new_repo(d)
        for m in messages:
            git_in(d, "commit", "-q", "--allow-empty", "-m", m)
        return base, git_in(d, "rev-parse", "HEAD").stdout.strip()

    def test_the_body_leg_refuses_a_negated_body(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject\n\nCloses #1")
            res = run_ci(d, "## Scope — this does not close #2", base, head)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("REFUSED PR 7 body:1", res.stdout)
            self.assertIn("CLOSES #2", res.stdout)

    def test_the_commit_leg_refuses_a_negated_commit_message(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject\n\nIt does not fix #3.")
            res = run_ci(d, "Closes #1", base, head)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("REFUSED commit ", res.stdout)
            self.assertIn("CLOSES #3", res.stdout)

    def test_the_title_leg_refuses_a_negated_title(self):
        # (#15241 A58-02) The title becomes the squash-landed master
        # commit's subject; body and commits clean must not admit it.
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject\n\nCloses #1")
            res = run_ci(d, "Closes #1", base, head,
                         title="docs: this does not close #42 (docs only)")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("REFUSED PR 7 title:1", res.stdout)
            self.assertIn("CLOSES #42", res.stdout)

    def test_a_clean_title_passes(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject\n\nCloses #1")
            res = run_ci(d, "Closes #1", base, head,
                         title="ci: refuse negated close keywords (#9551)")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_the_title_is_never_shell_evaluated(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject")
            title = "$(touch pwned-t) `touch pwned-u`"
            res = run_ci(d, "Closes #1", base, head, title=title)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(Path(d, "pwned-t").exists())
            self.assertFalse(Path(d, "pwned-u").exists())

    def test_a_clean_pull_request_passes(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject\n\nCloses #1")
            res = run_ci(d, "Closes #1\nRefs #2", base, head)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_a_missing_range_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d)
            self.assertEqual(run_ci(d, "Closes #1", "", head).returncode, 2)

    def test_the_body_is_never_shell_evaluated(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject")
            body = "$(touch pwned-a) `touch pwned-b` ${PATH:+x}"
            res = run_ci(d, body, base, head)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(Path(d, "pwned-a").exists())
            self.assertFalse(Path(d, "pwned-b").exists())

    def test_push_and_workflow_dispatch_check_commits_only(self):
        # (#19290) push and workflow_dispatch have no PR title/body; they must
        # still refuse a bad commit message and ignore PR-only inputs.
        for ev in ("push", "workflow_dispatch"):
            with self.subTest(event_name=ev), tempfile.TemporaryDirectory() as d:
                base, head = self._repo(d, "subject\n\nIt does not fix #33.")
                res = run_ci(d, "", base, head, title="", event_name=ev)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("REFUSED commit ", res.stdout)
                self.assertIn("CLOSES #33", res.stdout)

            with self.subTest(event_name=ev, clean=True), tempfile.TemporaryDirectory() as d:
                base, head = self._repo(d, "subject\n\nRefs #33")
                # Even if stray PR_TITLE/PR_BODY env vars held negated text,
                # push/workflow_dispatch must skip the PR-only legs.
                res = run_ci(
                    d,
                    "This does not close #99",
                    base,
                    head,
                    title="does not fix #98",
                    event_name=ev,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_unknown_and_empty_event_name_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self._repo(d, "subject")
            for bad in ("schedule", ""):
                with self.subTest(event_name=bad):
                    res = run_ci(d, "", base, head, event_name=bad)
                    self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                    self.assertIn("unsupported EVENT_NAME", res.stderr)


class CommitHookTest(unittest.TestCase):
    """The commit path: the installed hook refuses at `git commit` time."""

    def _checkout(self, d, with_hook=True, with_lint=True):
        new_repo(d)
        if with_hook:
            Path(d, "scripts", "git-hooks").mkdir(parents=True)
            Path(d, "scripts", "git-hooks", "commit-msg").write_text(HOOK.read_text())
        if with_lint:
            Path(d, "scripts").mkdir(exist_ok=True)
            Path(d, "scripts", "close_keyword_lint.py").write_text(LINT.read_text())
        res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(Path(d, ".testhooks", "commit-msg").exists())
        self.assertTrue(Path(d, ".testhooks", "pre-push").exists())

    def test_refuses_a_negated_message_and_admits_a_real_close(self):
        with tempfile.TemporaryDirectory() as d:
            self._checkout(d)
            before = git_in(d, "rev-parse", "HEAD").stdout
            res = git_in(d, "commit", "--allow-empty", "-m", "subject\n\nIt does not fix #9.",
                         check=False)
            self.assertNotEqual(res.returncode, 0, "the hook admitted a negated close")
            self.assertIn("CLOSES #9", res.stdout + res.stderr)
            self.assertEqual(git_in(d, "rev-parse", "HEAD").stdout, before)
            res = git_in(d, "commit", "--allow-empty", "-m", "subject\n\nCloses #9", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_fails_open_where_the_worktree_predates_the_linter(self):
        with tempfile.TemporaryDirectory() as d:
            self._checkout(d, with_hook=True, with_lint=False)
            res = git_in(d, "commit", "--allow-empty", "-m", "It does not fix #9.", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with tempfile.TemporaryDirectory() as d:
            self._checkout(d, with_hook=False, with_lint=False)
            res = git_in(d, "commit", "--allow-empty", "-m", "It does not fix #9.", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_the_installer_refuses_to_replace_a_different_hook(self):
        with tempfile.TemporaryDirectory() as d:
            new_repo(d)
            hooks = Path(d, ".testhooks")
            hooks.mkdir()
            theirs = "#!/bin/sh\nexit 0\n"
            Path(hooks, "commit-msg").write_text(theirs)
            res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("REFUSING", res.stderr)
            self.assertEqual(Path(hooks, "commit-msg").read_text(), theirs)

    def test_the_installer_refuses_to_replace_a_different_pre_push_hook(self):
        with tempfile.TemporaryDirectory() as d:
            new_repo(d)
            hooks = Path(d, ".testhooks")
            hooks.mkdir()
            theirs = "#!/bin/sh\nexit 0\n"
            Path(hooks, "pre-push").write_text(theirs)
            res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("REFUSING", res.stderr)
            self.assertIn("refs=$(cat)", res.stderr)
            self.assertEqual(Path(hooks, "pre-push").read_text(), theirs)

    def test_the_installer_refuses_dangling_symlink_and_repairs_mode(self):
        with tempfile.TemporaryDirectory() as d:
            new_repo(d)
            hooks = Path(d, ".testhooks")
            hooks.mkdir()
            os.symlink("/nonexistent/hook", hooks / "pre-push")
            res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("REFUSING", res.stderr)
            self.assertTrue(os.path.islink(hooks / "pre-push"))
            os.unlink(hooks / "pre-push")
            res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            os.chmod(hooks / "pre-push", 0o644)
            res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertTrue(os.access(hooks / "pre-push", os.X_OK))

    def test_the_installer_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            new_repo(d)
            for want in ("installed", "already installed"):
                res = subprocess.run(["bash", str(INSTALL)], cwd=d, env=clean_env(),
                                     capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn(want, res.stdout)


class PrePushHookTest(unittest.TestCase):
    """The direct-push path (#19534 E12-R7-F1): pre-push catches cherry-picked commits."""

    def _setup_pair(self, d, with_hook=True, with_lint=True):
        remote = Path(d, "remote.git")
        local = Path(d, "local")
        remote.mkdir()
        local.mkdir()
        git_in(remote, "init", "--bare", "-q")
        git_in(local, "init", "-q", "-b", "master")
        git_in(local, "config", "core.hooksPath", str(local / ".testhooks"))
        git_in(local, "remote", "add", "origin", str(remote))
        git_in(local, "commit", "-q", "--allow-empty", "-m", "base")
        git_in(local, "push", "-q", "-u", "origin", "master")
        if with_hook:
            (local / "scripts" / "git-hooks").mkdir(parents=True)
            (local / "scripts" / "git-hooks" / "commit-msg").write_text(HOOK.read_text())
            (local / "scripts" / "git-hooks" / "pre-push").write_text(PRE_PUSH_HOOK.read_text())
        if with_lint:
            (local / "scripts").mkdir(exist_ok=True)
            (local / "scripts" / "close_keyword_lint.py").write_text(LINT.read_text())
        res = subprocess.run(["bash", str(INSTALL)], cwd=local, env=clean_env(),
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue((local / ".testhooks" / "pre-push").exists())
        return remote, local

    def test_refuses_pushing_cherry_picked_bad_commit_and_admits_clean(self):
        with tempfile.TemporaryDirectory() as d:
            remote, local = self._setup_pair(d)
            base = git_in(local, "rev-parse", "master").stdout.strip()

            # Build three bad commits on side branches with --no-verify (as if
            # created in a worktree without commit-msg) plus one clean commit.
            bad_cases = (
                ("negated", "subject\n\nIt does not fix #9.", "CLOSES #9"),
                ("softwrap", "subject\n\n... it does not\nfix #19100: keeps check", "CLOSES #19100"),
                ("hyphen", "subject\n\nkeep fail-closed #9 path", "fail-closed"),
            )
            shas = {}
            for name, msg, _ in bad_cases:
                git_in(local, "checkout", "-q", "-b", f"side-{name}", base)
                git_in(local, "commit", "-q", "--no-verify", "--allow-empty", "-m", msg)
                shas[name] = git_in(local, "rev-parse", "HEAD").stdout.strip()

            git_in(local, "checkout", "-q", "-b", "side-clean", base)
            git_in(local, "commit", "-q", "--allow-empty", "-m", "subject\n\nCloses #9")
            clean_sha = git_in(local, "rev-parse", "HEAD").stdout.strip()

            git_in(local, "checkout", "-q", "master")
            for name, _, want in bad_cases:
                git_in(local, "reset", "-q", "--hard", base)
                # git cherry-pick does NOT invoke commit-msg, so this succeeds locally.
                git_in(local, "cherry-pick", "--allow-empty", shas[name])
                res = git_in(local, "push", "origin", "master", check=False)
                self.assertNotEqual(res.returncode, 0, f"pre-push admitted {name}")
                self.assertIn(want, res.stdout + res.stderr)
                remote_master = git_in(remote, "rev-parse", "refs/heads/master").stdout.strip()
                self.assertEqual(remote_master, base)

            git_in(local, "reset", "-q", "--hard", base)
            git_in(local, "cherry-pick", "--allow-empty", clean_sha)
            res = git_in(local, "push", "origin", "master", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            remote_master = git_in(remote, "rev-parse", "refs/heads/master").stdout.strip()
            self.assertEqual(remote_master, git_in(local, "rev-parse", "master").stdout.strip())

    def test_new_branch_push_checks_only_new_commits(self):
        with tempfile.TemporaryDirectory() as d:
            remote, local = self._setup_pair(d)
            # Seed a historical bad commit already on origin/master (--no-verify).
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "old\n\nhalf-fixed: #6728")
            git_in(local, "push", "-q", "--no-verify", "origin", "master")

            # A new clean branch off origin/master must succeed without failing
            # on the historical commit already on origin/master.
            git_in(local, "checkout", "-q", "-b", "fix/clean")
            git_in(local, "commit", "-q", "--allow-empty", "-m", "new\n\nCloses #10")
            res = git_in(local, "push", "origin", "fix/clean", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            # A new branch with a bad commit must be refused.
            git_in(local, "checkout", "-q", "-b", "fix/bad", "master")
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "bad\n\nIt does not fix #44.")
            res = git_in(local, "push", "origin", "fix/bad", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted bad new branch")
            self.assertIn("CLOSES #44", res.stdout + res.stderr)

    def test_branch_deletion_is_admitted(self):
        with tempfile.TemporaryDirectory() as d:
            remote, local = self._setup_pair(d)
            git_in(local, "checkout", "-q", "-b", "fix/tmp")
            git_in(local, "commit", "-q", "--allow-empty", "-m", "tmp\n\nCloses #11")
            git_in(local, "push", "-q", "origin", "fix/tmp")
            res = git_in(local, "push", "origin", "--delete", "fix/tmp", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_push_all_refuses_when_any_branch_has_a_bad_commit(self):
        with tempfile.TemporaryDirectory() as d:
            remote, local = self._setup_pair(d)
            base = git_in(local, "rev-parse", "master").stdout.strip()
            git_in(local, "commit", "-q", "--allow-empty", "-m", "clean\n\nCloses #12")
            git_in(local, "checkout", "-q", "-b", "fix/side", base)
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "side\n\nIt does not close #55.")
            res = git_in(local, "push", "--all", "origin", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted --all with bad branch")
            self.assertIn("CLOSES #55", res.stdout + res.stderr)
            self.assertEqual(git_in(remote, "rev-parse", "refs/heads/master").stdout.strip(), base)

    def test_rebase_and_merge_of_existing_feature_branch_ignores_legacy_default_history(self):
        with tempfile.TemporaryDirectory() as d:
            _, local = self._setup_pair(d)
            base = git_in(local, "rev-parse", "master").stdout.strip()
            # Push two clean feature branches off base.
            for br in ("fix/rebase", "fix/merge"):
                git_in(local, "checkout", "-q", "-b", br, base)
                git_in(local, "commit", "-q", "--allow-empty", "-m", f"{br}\n\nCloses #20")
                git_in(local, "push", "-q", "origin", br)
            # Advance origin/master with a legacy bad commit (--no-verify).
            git_in(local, "checkout", "-q", "master")
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "legacy\n\nhalf-fixed: #6728")
            git_in(local, "push", "-q", "--no-verify", "origin", "master")

            # Rebase fix/rebase onto origin/master and force-push: must succeed
            # without re-linting the immutable legacy commit on origin/master.
            git_in(local, "checkout", "-q", "fix/rebase")
            git_in(local, "rebase", "-q", "origin/master")
            res = git_in(local, "push", "--force", "origin", "fix/rebase", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            # Merge origin/master into fix/merge and push: must succeed too.
            git_in(local, "checkout", "-q", "fix/merge")
            git_in(local, "merge", "-q", "--no-edit", "origin/master")
            res = git_in(local, "push", "origin", "fix/merge", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            # A genuinely new bad commit on fix/rebase is still refused.
            git_in(local, "checkout", "-q", "fix/rebase")
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "bad\n\nIt does not close #66.")
            res = git_in(local, "push", "origin", "fix/rebase", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted new bad commit on feature branch")
            self.assertIn("CLOSES #66", res.stdout + res.stderr)

    def test_bad_commit_on_feature_branch_is_still_refused_when_pushed_to_default_branch(self):
        with tempfile.TemporaryDirectory() as d:
            remote, local = self._setup_pair(d)
            base = git_in(local, "rev-parse", "master").stdout.strip()
            git_in(local, "checkout", "-q", "-b", "fix/bad", base)
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "bad\n\nIt does not fix #77.")
            git_in(local, "push", "-q", "--no-verify", "origin", "fix/bad")
            # Now try to land that same commit onto refs/heads/master.
            git_in(local, "checkout", "-q", "master")
            git_in(local, "merge", "-q", "--ff-only", "fix/bad")
            res = git_in(local, "push", "origin", "master", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted bad feature commit to master")
            self.assertIn("CLOSES #77", res.stdout + res.stderr)
            self.assertEqual(git_in(remote, "rev-parse", "refs/heads/master").stdout.strip(), base)

    def test_detached_head_tags_and_orphan_branch(self):
        with tempfile.TemporaryDirectory() as d:
            _, local = self._setup_pair(d)
            base = git_in(local, "rev-parse", "master").stdout.strip()
            # Detached HEAD push to master: bad refused, clean admitted.
            git_in(local, "checkout", "-q", "--detach", base)
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "detached\n\nIt does not fix #88.")
            res = git_in(local, "push", "origin", "HEAD:refs/heads/master", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted bad detached HEAD")
            self.assertIn("CLOSES #88", res.stdout + res.stderr)
            # Annotated tag pointing to the bad commit is also refused.
            git_in(local, "tag", "-a", "v-bad", "-m", "annotated bad")
            res = git_in(local, "push", "origin", "refs/tags/v-bad", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted annotated tag to bad commit")
            # Blob tag (non-commit object) is skipped cleanly.
            blob = subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=local, env=clean_env(), input="payload\n",
                capture_output=True, text=True, check=True,
            ).stdout.strip()
            git_in(local, "tag", "blob-tag", blob)
            res = git_in(local, "push", "origin", "refs/tags/blob-tag", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            # Orphan branch with bad root commit refused; clean root commit admitted.
            git_in(local, "checkout", "-q", "--orphan", "fix/orphan-bad")
            git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                   "-m", "orphan\n\nIt does not fix #89.")
            res = git_in(local, "push", "origin", "fix/orphan-bad", check=False)
            self.assertNotEqual(res.returncode, 0, "pre-push admitted bad orphan branch")
            self.assertIn("CLOSES #89", res.stdout + res.stderr)
            git_in(local, "checkout", "-q", "--orphan", "fix/orphan-clean")
            git_in(local, "commit", "-q", "--allow-empty", "-m", "orphan\n\nCloses #90")
            res = git_in(local, "push", "origin", "fix/orphan-clean", check=False)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_fails_open_where_the_worktree_predates_the_linter(self):
        for with_hook in (True, False):
            with tempfile.TemporaryDirectory() as d:
                _, local = self._setup_pair(d, with_hook=with_hook, with_lint=False)
                git_in(local, "commit", "-q", "--no-verify", "--allow-empty",
                       "-m", "old\n\nIt does not fix #9.")
                res = git_in(local, "push", "origin", "master", check=False)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
