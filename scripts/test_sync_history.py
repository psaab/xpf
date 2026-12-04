#!/usr/bin/env python3
"""Hermetic unit tests for scripts/sync-history.py (#17318).

Exercises the paginated GitHub history generator against a fake `gh` binary:
- 5,001-item paginated pass (exceeds the retired 5,000 cap);
- 5,001-live vs 5,000-returned truncation failure on issues and on PRs
  (asserts non-zero exit and that pre-existing snapshots are untouched);
- body truncation, untruncated mode, and merge-conflict marker escaping;
- non-zero `gh` CLI error propagation.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
_SYNC_SCRIPT = _SCRIPTS_DIR / "sync-history.py"


def _write_fake_gh(directory: Path, config: dict) -> Path:
    """Create an executable fake `gh` binary driven by a JSON config file."""
    cfg_path = directory / "fake_gh_cfg.json"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    gh_path = directory / "gh"
    script = textwrap.dedent(
        f"""\
        #!{sys.executable}
        import json, sys

        cfg = json.load(open({str(cfg_path)!r}, encoding="utf-8"))
        args = sys.argv[1:]

        if cfg.get("fail_rc"):
            sys.stderr.write(cfg.get("fail_msg", "simulated gh failure") + "\\n")
            raise SystemExit(int(cfg["fail_rc"]))

        if args[:2] == ["repo", "view"]:
            print(cfg.get("repo", "psaab/xpf"))
            raise SystemExit(0)

        if args[:2] == ["api", "graphql"]:
            if "graphql_payload" in cfg:
                print(json.dumps(cfg["graphql_payload"]))
                raise SystemExit(0)
            out = {{
                "data": {{
                    "repository": {{
                        "issues": {{"totalCount": cfg["live_issues"]}},
                        "pullRequests": {{"totalCount": cfg["live_prs"]}},
                    }}
                }}
            }}
            print(json.dumps(out))
            raise SystemExit(0)

        if args[:3] == ["api", "--paginate", "--slurp"] and len(args) == 4:
            endpoint = args[3]
            page_size = int(cfg.get("page_size", 100))
            if "/issues?" in endpoint:
                n = int(cfg["returned_issues"])
                custom = cfg.get("custom_issues")
                if custom is not None:
                    items = list(custom)
                else:
                    items = [
                        {{
                            "number": i,
                            "title": f"Issue {{i}}",
                            "state": "closed" if i % 2 == 0 else "open",
                            "closed_at": "2026-10-28T00:00:00Z" if i % 2 == 0 else None,
                            "body": f"Body for issue {{i}}",
                        }}
                        for i in range(1, n + 1)
                    ]
                # Interleave PR stubs on /issues just like GitHub's REST API does.
                if cfg.get("interleave_pr_stubs", False):
                    items.append({{
                        "number": n + 999,
                        "title": "PR stub on /issues",
                        "state": "closed",
                        "pull_request": {{"url": "https://api.github.com/repos/x/y/pulls/1"}},
                        "body": "should be filtered out",
                    }})
                pages = [items[i:i + page_size] for i in range(0, len(items), page_size)] or [[]]
                print(json.dumps(pages))
                raise SystemExit(0)

            if "/pulls?" in endpoint:
                n = int(cfg["returned_prs"])
                custom = cfg.get("custom_prs")
                if custom is not None:
                    items = list(custom)
                else:
                    items = [
                        {{
                            "number": i,
                            "title": f"PR {{i}}",
                            "state": "closed" if i % 3 != 0 else "open",
                            "merged_at": "2026-10-28T00:00:00Z" if i % 3 == 1 else None,
                            "closed_at": "2026-10-28T00:00:00Z" if i % 3 != 0 else None,
                            "head": {{"ref": f"fix/pr-{{i}}"}},
                            "body": f"Body for PR {{i}}",
                        }}
                        for i in range(1, n + 1)
                    ]
                pages = [items[i:i + page_size] for i in range(0, len(items), page_size)] or [[]]
                print(json.dumps(pages))
                raise SystemExit(0)

        sys.stderr.write(f"unexpected fake gh invocation: {{args!r}}\\n")
        raise SystemExit(2)
        """
    )
    gh_path.write_text(script, encoding="utf-8")
    gh_path.chmod(gh_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return gh_path


class SyncHistoryTests(unittest.TestCase):
    def _run_sync(self, gh_path: Path, out_dir: Path, extra_args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(_SYNC_SCRIPT),
            "--gh-bin",
            str(gh_path),
            "--out-dir",
            str(out_dir),
            "--now",
            "2026-10-28T17:20:51Z",
            *(extra_args or []),
        ]
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_paginated_5001_items_succeeds_without_cap(self):
        """A repo with 5,001 issues and 5,001 PRs must write all 5,001 records."""
        with tempfile.TemporaryDirectory(prefix="sync-history-5001-") as tmp:
            root = Path(tmp)
            out_dir = root / "docs" / "issues"
            gh_path = _write_fake_gh(
                root,
                {
                    "live_issues": 5001,
                    "returned_issues": 5001,
                    "live_prs": 5001,
                    "returned_prs": 5001,
                    "page_size": 100,
                    "interleave_pr_stubs": True,
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertEqual(res.returncode, 0, msg=f"stderr={res.stderr}\nstdout={res.stdout}")
            self.assertIn("Issues: 5001", res.stdout)
            self.assertIn("PRs: 5001", res.stdout)

            issue_md = (out_dir / "issue-history.md").read_text(encoding="utf-8")
            pr_md = (out_dir / "pr-history.md").read_text(encoding="utf-8")

            issue_head = "\n".join(issue_md.splitlines()[:4])
            pr_head = "\n".join(pr_md.splitlines()[:4])

            self.assertIn("Snapshot as of 2026-10-28 (UTC 2026-10-28T17:20:51Z)", issue_head)
            self.assertIn("≤ #5001", issue_head)
            self.assertIn("bodies truncated to 40 lines", issue_head)
            self.assertIn("Total: 5001 issues", issue_head)
            self.assertNotIn("Complete record", issue_head)
            self.assertNotIn("full bodies", issue_head)

            self.assertIn("Snapshot as of 2026-10-28 (UTC 2026-10-28T17:20:51Z)", pr_head)
            self.assertIn("≤ #5001", pr_head)
            self.assertIn("bodies truncated to 50 lines", pr_head)
            self.assertIn("Total: 5001 PRs", pr_head)
            self.assertNotIn("Complete record", pr_head)
            self.assertNotIn("full bodies", pr_head)

            issue_headings = re.findall(r"^## #\d+ — ", issue_md, flags=re.M)
            pr_headings = re.findall(r"^## PR #\d+ — ", pr_md, flags=re.M)
            self.assertEqual(len(issue_headings), 5001)
            self.assertEqual(len(pr_headings), 5001)
            self.assertNotIn("PR stub on /issues", issue_md)

    def test_issue_truncation_5000_of_5001_fails_count_assertion(self):
        """5,001 live issues with only 5,000 returned must fail non-zero without clobbering."""
        with tempfile.TemporaryDirectory(prefix="sync-history-trunc-issue-") as tmp:
            root = Path(tmp)
            out_dir = root / "docs" / "issues"
            out_dir.mkdir(parents=True)
            sentinel_issue = "EXISTING ISSUE SNAPSHOT\n"
            sentinel_pr = "EXISTING PR SNAPSHOT\n"
            (out_dir / "issue-history.md").write_text(sentinel_issue, encoding="utf-8")
            (out_dir / "pr-history.md").write_text(sentinel_pr, encoding="utf-8")

            gh_path = _write_fake_gh(
                root,
                {
                    "live_issues": 5001,
                    "returned_issues": 5000,
                    "live_prs": 5001,
                    "returned_prs": 5001,
                    "page_size": 500,
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertNotEqual(res.returncode, 0, msg="expected count-mismatch failure")
            self.assertIn("issue count mismatch", res.stderr)
            self.assertIn("5000", res.stderr)
            self.assertIn("5001", res.stderr)
            self.assertEqual((out_dir / "issue-history.md").read_text(encoding="utf-8"), sentinel_issue)
            self.assertEqual((out_dir / "pr-history.md").read_text(encoding="utf-8"), sentinel_pr)

    def test_pr_truncation_5000_of_5001_fails_count_assertion(self):
        """5,001 live PRs with only 5,000 returned must fail non-zero without clobbering."""
        with tempfile.TemporaryDirectory(prefix="sync-history-trunc-pr-") as tmp:
            root = Path(tmp)
            out_dir = root / "docs" / "issues"
            out_dir.mkdir(parents=True)
            sentinel_issue = "EXISTING ISSUE SNAPSHOT\n"
            sentinel_pr = "EXISTING PR SNAPSHOT\n"
            (out_dir / "issue-history.md").write_text(sentinel_issue, encoding="utf-8")
            (out_dir / "pr-history.md").write_text(sentinel_pr, encoding="utf-8")

            gh_path = _write_fake_gh(
                root,
                {
                    "live_issues": 3,
                    "returned_issues": 3,
                    "live_prs": 5001,
                    "returned_prs": 5000,
                    "page_size": 500,
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertNotEqual(res.returncode, 0, msg="expected PR count-mismatch failure")
            self.assertIn("PR count mismatch", res.stderr)
            self.assertIn("5000", res.stderr)
            self.assertIn("5001", res.stderr)
            self.assertEqual((out_dir / "issue-history.md").read_text(encoding="utf-8"), sentinel_issue)
            self.assertEqual((out_dir / "pr-history.md").read_text(encoding="utf-8"), sentinel_pr)

    def test_conflict_marker_escaping_and_truncation_modes(self):
        """Conflict markers in bodies are escaped; truncation honors line caps and 0=untruncated."""
        body_with_markers = "\n".join(
            [
                "line 1",
                "<<<<<<< HEAD",
                "ours",
                "=======",
                "theirs",
                ">>>>>>> master",
                *[f"extra {i}" for i in range(60)],
            ]
        )
        custom_issue = [
            {
                "number": 7608,
                "title": "Quoted conflict markers",
                "state": "closed",
                "closed_at": "2026-09-01T12:00:00Z",
                "body": body_with_markers,
            }
        ]
        custom_pr = [
            {
                "number": 7609,
                "title": "Long PR body",
                "state": "closed",
                "merged_at": "2026-09-02T12:00:00Z",
                "closed_at": "2026-09-02T12:00:00Z",
                "head": {"ref": "fix/7608"},
                "body": body_with_markers,
            }
        ]
        with tempfile.TemporaryDirectory(prefix="sync-history-format-") as tmp:
            root = Path(tmp)
            out_dir = root / "capped"
            gh_path = _write_fake_gh(
                root,
                {
                    "live_issues": 1,
                    "returned_issues": 1,
                    "live_prs": 1,
                    "returned_prs": 1,
                    "custom_issues": custom_issue,
                    "custom_prs": custom_pr,
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

            issue_md = (out_dir / "issue-history.md").read_text(encoding="utf-8")
            pr_md = (out_dir / "pr-history.md").read_text(encoding="utf-8")

            # Zero unescaped line-start conflict markers in either generated file.
            marker_re = re.compile(r"^(<<<<<<< |=======$|>>>>>>> )", flags=re.M)
            self.assertIsNone(marker_re.search(issue_md))
            self.assertIsNone(marker_re.search(pr_md))
            self.assertIn("> <<<<<<< HEAD", issue_md)
            self.assertIn("> =======", issue_md)
            self.assertIn("> >>>>>>> master", issue_md)
            self.assertIn("*(truncated — 66 lines total)*", issue_md)
            self.assertIn("*(truncated — 66 lines total)*", pr_md)

            # Untruncated mode writes full body and advertises "untruncated bodies".
            full_dir = root / "full"
            res_full = self._run_sync(
                gh_path,
                full_dir,
                ["--issue-body-max-lines", "0", "--pr-body-max-lines", "0"],
            )
            self.assertEqual(res_full.returncode, 0, msg=res_full.stderr)
            full_issue = (full_dir / "issue-history.md").read_text(encoding="utf-8")
            self.assertIn("untruncated bodies", "\n".join(full_issue.splitlines()[:4]))
            self.assertIn("extra 59", full_issue)
            self.assertNotIn("*(truncated", full_issue)

    def test_gh_failure_exits_nonzero_without_writing(self):
        """Non-zero exit from gh must fail cleanly without creating output files."""
        with tempfile.TemporaryDirectory(prefix="sync-history-err-") as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            gh_path = _write_fake_gh(
                root,
                {
                    "fail_rc": 1,
                    "fail_msg": "gh: authentication required",
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("authentication required", res.stderr)
            self.assertFalse((out_dir / "issue-history.md").exists())
            self.assertFalse((out_dir / "pr-history.md").exists())

    def test_crlf_conflict_markers_and_null_pull_request_key(self):
        """CRLF bodies from GitHub web forms normalize and escape conflict markers cleanly."""
        crlf_body = "intro\r\n<<<<<<< HEAD\r\nours\r\n=======\r\ntheirs\r\n>>>>>>> master\r\nend\r\n"
        custom_issue = [
            {
                "number": 42,
                "title": "CRLF conflict markers",
                "state": "open",
                "closed_at": None,
                "pull_request": None,  # explicit null must still be treated as an issue
                "body": crlf_body,
            }
        ]
        custom_pr = [
            {
                "number": 43,
                "title": "CRLF PR",
                "state": "open",
                "merged_at": None,
                "closed_at": None,
                "head": {"ref": "fix/crlf"},
                "body": crlf_body,
            }
        ]
        with tempfile.TemporaryDirectory(prefix="sync-history-crlf-") as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            gh_path = _write_fake_gh(
                root,
                {
                    "live_issues": 1,
                    "returned_issues": 1,
                    "live_prs": 1,
                    "returned_prs": 1,
                    "custom_issues": custom_issue,
                    "custom_prs": custom_pr,
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

            marker_re = re.compile(r"^(<<<<<<< |=======$|>>>>>>> )", flags=re.M)
            for fname in ("issue-history.md", "pr-history.md"):
                text = (out_dir / fname).read_text(encoding="utf-8")
                self.assertNotIn("\r", text)
                self.assertIsNone(marker_re.search(text))
                self.assertIn("> <<<<<<< HEAD\n", text)
                self.assertIn("> =======\n", text)
                self.assertIn("> >>>>>>> master\n", text)

    def test_graphql_errors_and_null_repository_fail_cleanly(self):
        """GraphQL errors array or null repository must fail non-zero without clobbering."""
        cases = [
            (
                "graphql-errors",
                {
                    "graphql_payload": {
                        "data": {"repository": {"issues": {"totalCount": 0}, "pullRequests": {"totalCount": 0}}},
                        "errors": [{"message": "API rate limit exceeded"}],
                    },
                },
                "GraphQL totals query returned errors",
            ),
            (
                "graphql-null-repo",
                {
                    "graphql_payload": {"data": {"repository": None}},
                },
                "returned no repository",
            ),
        ]
        for label, cfg, expected_err in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"sync-history-{label}-") as tmp:
                    root = Path(tmp)
                    out_dir = root / "out"
                    out_dir.mkdir()
                    sentinel = "KEEP EXISTING\n"
                    (out_dir / "issue-history.md").write_text(sentinel, encoding="utf-8")
                    gh_path = _write_fake_gh(root, cfg)
                    res = self._run_sync(gh_path, out_dir)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn(expected_err, res.stderr)
                    self.assertEqual((out_dir / "issue-history.md").read_text(encoding="utf-8"), sentinel)

    def test_empty_repo_and_file_permissions_preserved(self):
        """Empty repo (0 issues, 0 PRs) writes valid 0644 snapshots and preserves existing mode."""
        with tempfile.TemporaryDirectory(prefix="sync-history-empty-") as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            gh_path = _write_fake_gh(
                root,
                {
                    "live_issues": 0,
                    "returned_issues": 0,
                    "live_prs": 0,
                    "returned_prs": 0,
                },
            )
            res = self._run_sync(gh_path, out_dir)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            issue_path = out_dir / "issue-history.md"
            pr_path = out_dir / "pr-history.md"
            self.assertIn("no issues (bodies truncated to 40 lines)", issue_path.read_text(encoding="utf-8"))
            self.assertIn("Total: 0 issues (0 closed, 0 open)", issue_path.read_text(encoding="utf-8"))
            self.assertIn("no PRs (bodies truncated to 50 lines)", pr_path.read_text(encoding="utf-8"))
            self.assertIn("Total: 0 PRs (0 merged, 0 closed, 0 open)", pr_path.read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE(issue_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(pr_path.stat().st_mode), 0o644)

            # Re-run overwriting existing 0644 files; mode must remain 0644 (not 0600 from mkstemp).
            res2 = self._run_sync(gh_path, out_dir)
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            self.assertEqual(stat.S_IMODE(issue_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(pr_path.stat().st_mode), 0o644)

    def test_missing_gh_binary_and_invalid_now_return_clean_error(self):
        """Missing gh binary (OSError) and invalid --now exit 1 cleanly without traceback."""
        with tempfile.TemporaryDirectory(prefix="sync-history-clierr-") as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            missing_gh = root / "does-not-exist-gh"
            res_missing = self._run_sync(missing_gh, out_dir)
            self.assertEqual(res_missing.returncode, 1)
            self.assertIn("sync-history: error:", res_missing.stderr)
            self.assertNotIn("Traceback", res_missing.stderr)

            gh_path = _write_fake_gh(
                root,
                {"live_issues": 0, "returned_issues": 0, "live_prs": 0, "returned_prs": 0},
            )
            cmd = [
                sys.executable,
                str(_SYNC_SCRIPT),
                "--gh-bin",
                str(gh_path),
                "--out-dir",
                str(out_dir),
                "--now",
                "not-a-timestamp",
            ]
            res_now = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res_now.returncode, 1)
            self.assertIn("invalid --now UTC timestamp", res_now.stderr)
            self.assertNotIn("Traceback", res_now.stderr)


if __name__ == "__main__":
    unittest.main()
