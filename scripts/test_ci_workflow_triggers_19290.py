#!/usr/bin/env python3
"""Regression tests for #19290: CI push-to-master + workflow_dispatch triggers.

Verifies:
  1. `.github/workflows/test.yml` triggers on `push` to `master`,
     `workflow_dispatch` (with `base_ref` defaulting to `HEAD~1`), and
     `pull_request`.
  2. Every job in `.github/workflows/test.yml` resolves diff ranges via
     `scripts/ci_resolve_range.sh`, sets `XPF_AUDIT_BASE_REF` and
     `XPF_REQUIRE_GIT` on affected Go tests, and guards every remaining
     `github.event.pull_request.*` reference.
  3. `.github/workflows/close-keyword-lint.yml` triggers on `push` to `master`,
     `workflow_dispatch`, and `pull_request`, resolves its diff range via
     `scripts/ci_resolve_range.sh`, and passes `EVENT_NAME` to
     `scripts/close_keyword_lint_ci.sh`.
  4. `scripts/ci_resolve_range.sh` resolves `BASE_SHA`/`HEAD_SHA` accurately
     across `pull_request`, `push` (normal, multi-commit, all-zeros initial
     push, empty before, missing before commit), and `workflow_dispatch`
     (default and explicit `base_ref`), failing closed on invalid inputs.
  5. `docs/ci-gate-contract.md`, `docs/engineering-style.md`,
     `.github/workflows/test.yml` header, and `scripts/docs/check-no-ci-claims.sh`
     accurately reflect push-to-master CI under direct-commit landing.

Uses Python stdlib only so it runs hermetically in the `tooling` CI job.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_WORKFLOW = ROOT / ".github" / "workflows" / "test.yml"
CLOSE_WORKFLOW = ROOT / ".github" / "workflows" / "close-keyword-lint.yml"
RESOLVE_RANGE = ROOT / "scripts" / "ci_resolve_range.sh"
CI_CONTRACT = ROOT / "docs" / "ci-gate-contract.md"
ENG_STYLE = ROOT / "docs" / "engineering-style.md"
NO_CI_GUARD = ROOT / "scripts" / "docs" / "check-no-ci-claims.sh"


def extract_top_level_block(text: str, key: str) -> str:
    """Extract a top-level YAML block (`key:`) through the next column-0 key."""
    lines = text.splitlines()
    collecting = False
    out: list[str] = []
    prefix = f"{key}:"
    for line in lines:
        if not collecting:
            if line == prefix or line.startswith(prefix + " "):
                collecting = True
                out.append(line)
        else:
            if line and not line[0].isspace() and not line.startswith("#"):
                break
            out.append(line)
    return "\n".join(out)


def extract_job_block(text: str, job_id: str) -> str:
    """Extract a two-space-indented job block under `jobs:`."""
    jobs_block = extract_top_level_block(text, "jobs")
    lines = jobs_block.splitlines()
    collecting = False
    out: list[str] = []
    target = f"  {job_id}:"
    for line in lines[1:]:
        if not collecting:
            if line == target:
                collecting = True
                out.append(line)
        else:
            if re.match(r"^  [A-Za-z0-9_.-]+:", line):
                break
            out.append(line)
    return "\n".join(out)


def clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    for key in ("GITHUB_OUTPUT", "DOCS_CHECK_ROOT", "EVENT_NAME", "HEAD_SHA",
                "PR_BASE_SHA", "PR_HEAD_SHA", "PUSH_BEFORE", "DISPATCH_BASE_REF"):
        env.pop(key, None)
    env.update(extra)
    return env


def git_in(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=repo,
        env=clean_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def run_resolve(repo: Path, *args: str, **env_vars: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(RESOLVE_RANGE), *args],
        cwd=repo,
        env=clean_env(**env_vars),
        capture_output=True,
        text=True,
    )


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class WorkflowTriggersTest19290(unittest.TestCase):
    def test_test_yml_triggers_push_master_workflow_dispatch_and_pull_request(self):
        src = TEST_WORKFLOW.read_text(encoding="utf-8")
        on_block = extract_top_level_block(src, "on")
        self.assertIn("  push:\n", on_block)
        self.assertRegex(on_block, r"(?m)^    branches:\n      - master$")
        self.assertIn("  pull_request:\n", on_block)
        self.assertIn("  workflow_dispatch:\n", on_block)
        self.assertIn("      base_ref:\n", on_block)
        self.assertIn('default: "HEAD~1"', on_block)

        # If PyYAML is available, also validate strict YAML structure.
        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None
        if yaml is not None:
            doc = yaml.safe_load(src)
            triggers = doc.get("on", doc.get(True))
            self.assertIsInstance(triggers, dict)
            self.assertIn("push", triggers)
            self.assertIn("master", triggers["push"]["branches"])
            self.assertIn("pull_request", triggers)
            self.assertIn("workflow_dispatch", triggers)
            self.assertEqual(
                triggers["workflow_dispatch"]["inputs"]["base_ref"]["default"],
                "HEAD~1",
            )

    def test_test_yml_uses_resolved_range_and_guards_pull_request_refs(self):
        src = TEST_WORKFLOW.read_text(encoding="utf-8")
        census = extract_job_block(src, "census")
        go_job = extract_job_block(src, "go")

        # Census job resolves range via ci_resolve_range.sh and feeds base_sha
        # into instructions-census.py.
        self.assertIn("id: range", census)
        self.assertIn("run: bash scripts/ci_resolve_range.sh --github-output", census)
        self.assertIn("BASE_SHA: ${{ steps.range.outputs.base_sha }}", census)
        self.assertNotRegex(census, r"(?m)^\s+BASE_SHA: \$\{\{ github\.event\.pull_request\.base\.sha \}\}$")

        # Go job resolves range via ci_resolve_range.sh (with !cancelled() so
        # outputs are populated even if a later step fails), wires BASE_SHA/
        # HEAD_SHA, sets XPF_AUDIT_BASE_REF and XPF_REQUIRE_GIT for non-vacuous
        # push CI, and gates #16723 on steps.range.outcome == 'success' plus
        # both guarded PR-body and full-range has_16723 checks.
        self.assertRegex(
            go_job,
            r"- name: Resolve diff range\n\s+id: range\n\s+if: \$\{\{ !cancelled\(\) \}\}",
        )
        self.assertIn("run: bash scripts/ci_resolve_range.sh --github-output", go_job)
        self.assertIn("BASE_SHA: ${{ steps.range.outputs.base_sha }}", go_job)
        self.assertIn("HEAD_SHA: ${{ steps.range.outputs.head_sha }}", go_job)
        self.assertIn("XPF_AUDIT_BASE_REF: ${{ steps.range.outputs.base_sha }}", go_job)
        self.assertIn('XPF_REQUIRE_GIT: "1"', go_job)
        self.assertNotRegex(go_job, r"(?m)^\s+BASE_SHA: \$\{\{ github\.event\.pull_request\.base\.sha \}\}$")
        self.assertNotRegex(go_job, r"(?m)^\s+HEAD_SHA: \$\{\{ github\.event\.pull_request\.head\.sha \}\}$")
        self.assertIn("steps.range.outcome == 'success'", go_job)
        self.assertIn("github.event_name == 'pull_request' && contains(github.event.pull_request.body, '#16723')", go_job)
        self.assertIn("steps.range.outputs.has_16723 == 'true'", go_job)

        # Every non-comment reference to github.event.pull_request.* in test.yml
        # must be either a PR_*_SHA input to ci_resolve_range.sh or the guarded
        # #16723 if: expression.
        allowed_pr_lines = (
            "PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}",
            "PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
            "github.event_name == 'pull_request' && contains(github.event.pull_request.body, '#16723')",
        )
        for lineno, line in enumerate(src.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "github.event.pull_request." in stripped:
                self.assertTrue(
                    any(tok in stripped for tok in allowed_pr_lines),
                    f"unguarded github.event.pull_request.* at test.yml:{lineno}: {stripped}",
                )

    def test_close_keyword_lint_yml_triggers_push_master_and_workflow_dispatch(self):
        src = CLOSE_WORKFLOW.read_text(encoding="utf-8")
        on_block = extract_top_level_block(src, "on")
        self.assertIn("  push:\n", on_block)
        self.assertRegex(on_block, r"(?m)^    branches:\n      - master$")
        self.assertIn("  pull_request:\n", on_block)
        self.assertIn("types: [opened, edited, synchronize, reopened]", on_block)
        self.assertIn("  workflow_dispatch:\n", on_block)
        self.assertIn("      base_ref:\n", on_block)
        self.assertIn('default: "HEAD~1"', on_block)

        self.assertIn("id: range", src)
        self.assertIn("run: bash scripts/ci_resolve_range.sh --github-output", src)
        self.assertIn("EVENT_NAME: ${{ github.event_name }}", src)
        self.assertIn("BASE_SHA: ${{ steps.range.outputs.base_sha }}", src)
        self.assertIn("HEAD_SHA: ${{ steps.range.outputs.head_sha }}", src)
        self.assertNotRegex(src, r"(?m)^\s+BASE_SHA: \$\{\{ github\.event\.pull_request\.base\.sha \}\}$")
        self.assertNotRegex(src, r"(?m)^\s+HEAD_SHA: \$\{\{ github\.event\.pull_request\.head\.sha \}\}$")

        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None
        if yaml is not None:
            doc = yaml.safe_load(src)
            triggers = doc.get("on", doc.get(True))
            self.assertIn("master", triggers["push"]["branches"])
            self.assertIn("workflow_dispatch", triggers)
            self.assertIn("pull_request", triggers)


class ResolveRangeScriptTest19290(unittest.TestCase):
    def _make_repo(self, d: Path, n_commits: int = 3) -> list[str]:
        git_in(d, "init", "-q")
        shas: list[str] = []
        for i in range(n_commits):
            (d / f"f{i}.txt").write_text(f"commit {i}\n", encoding="utf-8")
            git_in(d, "add", f"f{i}.txt")
            git_in(d, "commit", "-q", "-m", f"commit {i}")
            shas.append(git_in(d, "rev-parse", "HEAD"))
        return shas

    def test_pull_request_resolves_base_and_head(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            c0, _, c2 = self._make_repo(repo, 3)
            out_file = repo / "gh_out"
            res = run_resolve(
                repo,
                "--github-output",
                EVENT_NAME="pull_request",
                PR_BASE_SHA=c0,
                PR_HEAD_SHA=c2,
                GITHUB_OUTPUT=str(out_file),
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            kv = parse_kv(out_file.read_text(encoding="utf-8"))
            self.assertEqual(kv["base_sha"], c0)
            self.assertEqual(kv["head_sha"], c2)

    def test_push_normal_and_multi_commit(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            c0, c1, c2 = self._make_repo(repo, 3)
            res = run_resolve(repo, EVENT_NAME="push", PUSH_BEFORE=c0, HEAD_SHA=c2)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            kv = parse_kv(res.stdout)
            self.assertEqual(kv["BASE_SHA"], c0)
            self.assertEqual(kv["HEAD_SHA"], c2)

            res1 = run_resolve(repo, EVENT_NAME="push", PUSH_BEFORE=c1, HEAD_SHA=c2)
            self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)
            kv1 = parse_kv(res1.stdout)
            self.assertEqual(kv1["BASE_SHA"], c1)
            self.assertEqual(kv1["HEAD_SHA"], c2)

    def test_push_initial_all_zeros_and_missing_before_fall_back_to_head_tilde_1(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _, c1, c2 = self._make_repo(repo, 3)
            for label, before in (
                ("all-zeros", "0" * 40),
                ("empty", ""),
                ("missing-sha", "deadbeef" * 5),
            ):
                with self.subTest(label=label):
                    res = run_resolve(
                        repo,
                        EVENT_NAME="push",
                        PUSH_BEFORE=before,
                        HEAD_SHA=c2,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    kv = parse_kv(res.stdout)
                    self.assertEqual(kv["BASE_SHA"], c1)
                    self.assertEqual(kv["HEAD_SHA"], c2)

    def test_workflow_dispatch_default_and_explicit_base_ref(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            c0, c1, c2 = self._make_repo(repo, 3)
            # Empty DISPATCH_BASE_REF + unset HEAD_SHA (exercises HEAD fallback).
            res_default = run_resolve(
                repo,
                EVENT_NAME="workflow_dispatch",
                DISPATCH_BASE_REF="",
            )
            self.assertEqual(res_default.returncode, 0, res_default.stdout + res_default.stderr)
            kv = parse_kv(res_default.stdout)
            self.assertEqual(kv["BASE_SHA"], c1)
            self.assertEqual(kv["HEAD_SHA"], c2)
            self.assertEqual(kv["HAS_16723"], "false")

            # Literal workflow default "HEAD~1".
            res_head1 = run_resolve(
                repo,
                EVENT_NAME="workflow_dispatch",
                DISPATCH_BASE_REF="HEAD~1",
                HEAD_SHA=c2,
            )
            self.assertEqual(res_head1.returncode, 0, res_head1.stdout + res_head1.stderr)
            kv1 = parse_kv(res_head1.stdout)
            self.assertEqual(kv1["BASE_SHA"], c1)
            self.assertEqual(kv1["HEAD_SHA"], c2)

            res_explicit = run_resolve(
                repo,
                EVENT_NAME="workflow_dispatch",
                DISPATCH_BASE_REF="HEAD~2",
                HEAD_SHA=c2,
            )
            self.assertEqual(res_explicit.returncode, 0, res_explicit.stdout + res_explicit.stderr)
            kv2 = parse_kv(res_explicit.stdout)
            self.assertEqual(kv2["BASE_SHA"], c0)
            self.assertEqual(kv2["HEAD_SHA"], c2)

    def test_push_unset_head_sha_defaults_to_head_and_detects_16723_in_range(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            c0, _, _ = self._make_repo(repo, 3)
            (repo / "cohort.txt").write_text("cohort\n", encoding="utf-8")
            git_in(repo, "add", "cohort.txt")
            git_in(repo, "commit", "-q", "-m", "tests: cohort update (#16723)")
            c3 = git_in(repo, "rev-parse", "HEAD")
            (repo / "follow.txt").write_text("follow\n", encoding="utf-8")
            git_in(repo, "add", "follow.txt")
            git_in(repo, "commit", "-q", "-m", "tests: follow-up commit")
            c4 = git_in(repo, "rev-parse", "HEAD")

            out_file = repo / "gh_out"
            res = run_resolve(
                repo,
                "--github-output",
                EVENT_NAME="push",
                PUSH_BEFORE=c0,
                GITHUB_OUTPUT=str(out_file),
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            kv = parse_kv(out_file.read_text(encoding="utf-8"))
            self.assertEqual(kv["base_sha"], c0)
            self.assertEqual(kv["head_sha"], c4)
            self.assertEqual(kv["has_16723"], "true")

            # Range excluding the #16723 commit reports has_16723=false.
            res2 = run_resolve(repo, EVENT_NAME="push", PUSH_BEFORE=c3, HEAD_SHA=c4)
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertEqual(parse_kv(res2.stdout)["HAS_16723"], "false")

    def test_fail_closed_on_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            c0, _, c2 = self._make_repo(repo, 3)
            cases = [
                ("missing-event", dict(EVENT_NAME="")),
                ("unknown-event", dict(EVENT_NAME="schedule")),
                ("pr-missing-base", dict(EVENT_NAME="pull_request", PR_BASE_SHA="", PR_HEAD_SHA=c2)),
                ("leading-dash-dispatch", dict(EVENT_NAME="workflow_dispatch", DISPATCH_BASE_REF="--all", HEAD_SHA=c2)),
                ("leading-dash-push-before", dict(EVENT_NAME="push", PUSH_BEFORE="--all", HEAD_SHA=c2)),
                ("rev-negation-dispatch", dict(EVENT_NAME="workflow_dispatch", DISPATCH_BASE_REF="^HEAD~1", HEAD_SHA=c2)),
                ("rev-negation-push-before", dict(EVENT_NAME="push", PUSH_BEFORE="^HEAD~1", HEAD_SHA=c2)),
                ("rev-negation-pr-base", dict(EVENT_NAME="pull_request", PR_BASE_SHA="^HEAD~1", PR_HEAD_SHA=c2)),
                ("bad-dispatch-ref", dict(EVENT_NAME="workflow_dispatch", DISPATCH_BASE_REF="no-such-ref", HEAD_SHA=c2)),
                ("missing-github-output", dict(EVENT_NAME="push", PUSH_BEFORE=c0, HEAD_SHA=c2)),
            ]
            for label, env in cases:
                with self.subTest(label=label):
                    args = ("--github-output",) if label == "missing-github-output" else ()
                    res = run_resolve(repo, *args, **env)
                    self.assertEqual(res.returncode, 2, res.stdout + res.stderr)

    def test_single_commit_repo_initial_push_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (c0,) = self._make_repo(repo, 1)
            res = run_resolve(
                repo,
                EVENT_NAME="push",
                PUSH_BEFORE="0" * 40,
                HEAD_SHA=c0,
            )
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)


class DocsAndNoCiGuardContractTest19290(unittest.TestCase):
    def test_test_yml_header_documents_push_to_master(self):
        header = "\n".join(TEST_WORKFLOW.read_text(encoding="utf-8").splitlines()[:15])
        self.assertIn("push", header.lower())
        self.assertIn("master", header)
        self.assertNotIn("report on every PR", header)

    def test_ci_gate_contract_documents_push_master_and_workflow_dispatch(self):
        text = CI_CONTRACT.read_text(encoding="utf-8")
        self.assertNotIn("runs on every PR", text)
        self.assertIn("push", text)
        self.assertIn("workflow_dispatch", text)
        self.assertIn("ci_resolve_range.sh", text)

    def test_engineering_style_reflects_direct_commit_landing_and_push_ci(self):
        text = ENG_STYLE.read_text(encoding="utf-8")
        self.assertNotIn("**All code changes go through a PR.**", text)
        self.assertNotIn("No direct pushes to `master`", text)
        self.assertNotIn("on every PR", text)
        self.assertNotIn("does not run\n  on direct pushes to `master`", text)
        self.assertNotIn("also runs on\n  every PR;", text)

    def test_no_ci_claims_guard_reflects_push_ci_and_passes(self):
        text = NO_CI_GUARD.read_text(encoding="utf-8")
        self.assertNotIn("on every PR", text)
        self.assertIn("master", text)
        res = subprocess.run(
            ["bash", str(NO_CI_GUARD)],
            cwd=ROOT,
            env=clean_env(),
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
