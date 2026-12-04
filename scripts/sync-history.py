#!/usr/bin/env python3
"""Regenerate docs/issues/issue-history.md and docs/issues/pr-history.md from GitHub.

Uses paginated REST fetches (`gh api --paginate --slurp`) with no fixed record
cap and checks fetched counts against live GraphQL totals before atomically
replacing the output files. Fails non-zero on any count mismatch or API error
without modifying existing snapshots.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_ISSUE_BODY_MAX_LINES = 40
DEFAULT_PR_BODY_MAX_LINES = 50

_CONFLICT_MARKER_RE = re.compile(r"^(<<<<<<< |=======$|>>>>>>> )")
_GRAPHQL_TOTALS_QUERY = (
    "query($owner:String!,$name:String!){"
    "repository(owner:$owner,name:$name){"
    "issues{totalCount} pullRequests{totalCount}"
    "}}"
)


class SyncHistoryError(RuntimeError):
    """Raised when GitHub queries fail or fetched counts diverge from live totals."""


def run_gh(gh_bin: str, args: list[str]) -> str:
    """Run a `gh` subcommand and return stdout, raising SyncHistoryError on failure."""
    cmd = [gh_bin, *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise SyncHistoryError(f"failed to execute {gh_bin!r}: {exc}") from exc
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        raise SyncHistoryError(
            f"command failed (exit {proc.returncode}): {' '.join(cmd)}"
            + (f": {stderr}" if stderr else "")
        )
    return proc.stdout


def resolve_repo(gh_bin: str, explicit_repo: str | None) -> tuple[str, str]:
    """Return (owner, name) from --repo or `gh repo view`."""
    raw = explicit_repo
    if not raw:
        raw = run_gh(
            gh_bin,
            ["repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
        ).strip()
    if "/" not in raw:
        raise SyncHistoryError(f"invalid repository slug {raw!r}; expected OWNER/NAME")
    owner, name = raw.split("/", 1)
    if not owner or not name or "/" in name:
        raise SyncHistoryError(f"invalid repository slug {raw!r}; expected OWNER/NAME")
    return owner, name


def fetch_live_totals(gh_bin: str, owner: str, name: str) -> tuple[int, int]:
    """Query live GitHub issue and PR totals via GraphQL."""
    out = run_gh(
        gh_bin,
        [
            "api",
            "graphql",
            "-f",
            f"query={_GRAPHQL_TOTALS_QUERY}",
            "-f",
            f"owner={owner}",
            "-f",
            f"name={name}",
        ],
    )
    try:
        payload = json.loads(out)
    except ValueError as exc:
        raise SyncHistoryError(f"invalid GraphQL JSON payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise SyncHistoryError(
            f"unexpected GraphQL totals payload: expected object, got {type(payload).__name__}"
        )
    errors = payload.get("errors")
    if errors:
        raise SyncHistoryError(f"GraphQL totals query returned errors: {errors}")
    data = payload.get("data")
    repo = data.get("repository") if isinstance(data, dict) else None
    if not isinstance(repo, dict):
        raise SyncHistoryError(
            f"GraphQL totals query returned no repository for {owner}/{name}"
        )
    try:
        issue_total = int(repo["issues"]["totalCount"])
        pr_total = int(repo["pullRequests"]["totalCount"])
    except (ValueError, KeyError, TypeError) as exc:
        raise SyncHistoryError(f"unexpected GraphQL totals payload: {exc}") from exc
    return issue_total, pr_total


def _flatten_slurped_json(raw: str) -> list[dict[str, Any]]:
    """Parse output of `gh api --paginate --slurp` (list of pages or flat list)."""
    if not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise SyncHistoryError(f"invalid JSON from gh api: {exc}") from exc
    if not isinstance(parsed, list):
        raise SyncHistoryError(f"expected JSON array from gh api, got {type(parsed).__name__}")
    items: list[dict[str, Any]] = []
    for entry in parsed:
        if isinstance(entry, list):
            for sub in entry:
                if not isinstance(sub, dict):
                    raise SyncHistoryError("expected JSON object inside paginated page")
                items.append(sub)
        elif isinstance(entry, dict):
            items.append(entry)
        else:
            raise SyncHistoryError(f"unexpected entry type in gh api output: {type(entry).__name__}")
    return items


def fetch_paginated(gh_bin: str, endpoint: str) -> list[dict[str, Any]]:
    """Fetch all pages of a GitHub REST collection endpoint via `gh api --paginate --slurp`."""
    raw = run_gh(gh_bin, ["api", "--paginate", "--slurp", endpoint])
    return _flatten_slurped_json(raw)


def fetch_all_issues(gh_bin: str, owner: str, name: str) -> list[dict[str, Any]]:
    """Fetch all repository issues (excluding PRs) sorted ascending by number."""
    raw_items = fetch_paginated(
        gh_bin,
        f"repos/{owner}/{name}/issues?state=all&per_page=100&sort=created&direction=asc",
    )
    by_num: dict[int, dict[str, Any]] = {}
    for item in raw_items:
        # GitHub's REST /issues endpoint returns both issues and PRs; PRs carry a non-null "pull_request".
        if item.get("pull_request") is not None:
            continue
        by_num[int(item["number"])] = item
    return [by_num[n] for n in sorted(by_num)]


def fetch_all_prs(gh_bin: str, owner: str, name: str) -> list[dict[str, Any]]:
    """Fetch all repository pull requests sorted ascending by number."""
    raw_items = fetch_paginated(
        gh_bin,
        f"repos/{owner}/{name}/pulls?state=all&per_page=100&sort=created&direction=asc",
    )
    by_num: dict[int, dict[str, Any]] = {}
    for item in raw_items:
        by_num[int(item["number"])] = item
    return [by_num[n] for n in sorted(by_num)]


def escape_conflict_markers(text: str) -> str:
    """Normalize line endings and prefix raw git conflict-marker lines with `> `."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    escaped = [
        f"> {line}" if _CONFLICT_MARKER_RE.match(line) else line
        for line in lines
    ]
    return "\n".join(escaped)


def format_body(raw_body: str | None, max_lines: int) -> str:
    """Format an issue/PR body with optional line cap and conflict-marker escaping."""
    body = raw_body or "(no description)"
    body = escape_conflict_markers(body)
    if max_lines > 0:
        lines = body.split("\n")
        if len(lines) > max_lines:
            kept = "\n".join(lines[:max_lines])
            return f"{kept}\n\n*(truncated — {len(lines)} lines total)*"
    return body


def _body_policy_note(max_lines: int) -> str:
    if max_lines > 0:
        return f"bodies truncated to {max_lines} lines"
    return "untruncated bodies"


def render_issue_history(
    issues: list[dict[str, Any]],
    generated_at: dt.datetime,
    max_lines: int,
) -> tuple[str, int]:
    """Render issue-history.md and return (content, section_count)."""
    utc = generated_at.astimezone(dt.timezone.utc)
    date_str = utc.strftime("%Y-%m-%d")
    utc_iso = utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    closed_count = sum(1 for i in issues if str(i.get("state", "")).upper() == "CLOSED")
    open_count = sum(1 for i in issues if str(i.get("state", "")).upper() == "OPEN")
    if issues:
        min_num = issues[0]["number"]
        max_num = issues[-1]["number"]
        range_desc = f"issues #{min_num}–#{max_num} (≤ #{max_num}; {_body_policy_note(max_lines)})"
    else:
        range_desc = f"no issues ({_body_policy_note(max_lines)})"

    parts: list[str] = [
        "# xpf Issue History\n\n",
        f"Snapshot as of {date_str} (UTC {utc_iso}), {range_desc}.\n",
        f"Total: {len(issues)} issues ({closed_count} closed, {open_count} open)\n\n---\n\n",
    ]
    written = 0
    for issue in issues:
        state_upper = str(issue.get("state", "")).upper()
        status = "OPEN" if state_upper == "OPEN" else "CLOSED"
        closed_at = issue.get("closed_at") or issue.get("closedAt") or ""
        closed_note = f" (closed {str(closed_at)[:10]})" if closed_at else ""
        parts.append(f"## #{issue['number']} — {issue['title']} [{status}]{closed_note}\n\n")
        parts.append(format_body(issue.get("body"), max_lines))
        parts.append("\n\n---\n\n")
        written += 1
    return "".join(parts), written


def render_pr_history(
    prs: list[dict[str, Any]],
    generated_at: dt.datetime,
    max_lines: int,
) -> tuple[str, int]:
    """Render pr-history.md and return (content, section_count)."""
    utc = generated_at.astimezone(dt.timezone.utc)
    date_str = utc.strftime("%Y-%m-%d")
    utc_iso = utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    merged_count = sum(1 for p in prs if p.get("merged_at") or p.get("mergedAt"))
    open_count = sum(
        1
        for p in prs
        if not (p.get("merged_at") or p.get("mergedAt"))
        and str(p.get("state", "")).upper() == "OPEN"
    )
    closed_count = len(prs) - merged_count - open_count
    if prs:
        min_num = prs[0]["number"]
        max_num = prs[-1]["number"]
        range_desc = f"PRs #{min_num}–#{max_num} (≤ #{max_num}; {_body_policy_note(max_lines)})"
    else:
        range_desc = f"no PRs ({_body_policy_note(max_lines)})"

    parts: list[str] = [
        "# xpf Pull Request History\n\n",
        f"Snapshot as of {date_str} (UTC {utc_iso}), {range_desc}.\n",
        f"Total: {len(prs)} PRs ({merged_count} merged, {closed_count} closed, {open_count} open)\n\n---\n\n",
    ]
    written = 0
    for pr in prs:
        merged_at = pr.get("merged_at") or pr.get("mergedAt") or ""
        closed_at = pr.get("closed_at") or pr.get("closedAt") or ""
        status = "MERGED" if merged_at else str(pr.get("state", "UNKNOWN")).upper()
        date_note = ""
        if merged_at:
            date_note = f" (merged {str(merged_at)[:10]})"
        elif closed_at:
            date_note = f" (closed {str(closed_at)[:10]})"
        head = pr.get("head")
        branch = (
            head.get("ref", "") if isinstance(head, dict) else pr.get("headRefName", "")
        )
        parts.append(f"## PR #{pr['number']} — {pr['title']} [{status}]{date_note}\n\n")
        if branch:
            parts.append(f"Branch: `{branch}`\n\n")
        parts.append(format_body(pr.get("body"), max_lines))
        parts.append("\n\n---\n\n")
        written += 1
    return "".join(parts), written


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        mode = 0o644
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def sync_history(
    *,
    gh_bin: str = "gh",
    repo: str | None = None,
    out_dir: Path = Path("docs/issues"),
    issue_body_max_lines: int = DEFAULT_ISSUE_BODY_MAX_LINES,
    pr_body_max_lines: int = DEFAULT_PR_BODY_MAX_LINES,
    generated_at: dt.datetime | None = None,
) -> tuple[int, int]:
    """Fetch all issues & PRs, assert parity with live totals, and write snapshots."""
    if issue_body_max_lines < 0 or pr_body_max_lines < 0:
        raise SyncHistoryError("body max-lines values must be >= 0")

    owner, name = resolve_repo(gh_bin, repo)
    live_issues, live_prs = fetch_live_totals(gh_bin, owner, name)
    issues = fetch_all_issues(gh_bin, owner, name)
    prs = fetch_all_prs(gh_bin, owner, name)

    if len(issues) != live_issues:
        raise SyncHistoryError(
            f"issue count mismatch (possible truncation): fetched {len(issues)}, "
            f"live GitHub total is {live_issues}"
        )
    if len(prs) != live_prs:
        raise SyncHistoryError(
            f"PR count mismatch (possible truncation): fetched {len(prs)}, "
            f"live GitHub total is {live_prs}"
        )

    now = generated_at or dt.datetime.now(dt.timezone.utc)
    issue_md, written_issues = render_issue_history(issues, now, issue_body_max_lines)
    pr_md, written_prs = render_pr_history(prs, now, pr_body_max_lines)

    if written_issues != live_issues:
        raise SyncHistoryError(
            f"written issue count mismatch: rendered {written_issues}, live total is {live_issues}"
        )
    if written_prs != live_prs:
        raise SyncHistoryError(
            f"written PR count mismatch: rendered {written_prs}, live total is {live_prs}"
        )

    _atomic_write(out_dir / "issue-history.md", issue_md)
    _atomic_write(out_dir / "pr-history.md", pr_md)
    return written_issues, written_prs


def _parse_utc(raw: str) -> dt.datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise SyncHistoryError(f"invalid --now UTC timestamp {raw!r}: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate docs/issues/{issue,pr}-history.md from GitHub with live-total assertions."
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="GitHub repository in OWNER/NAME form (defaults to `gh repo view`).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("docs/issues"),
        help="Output directory (default: docs/issues).",
    )
    parser.add_argument(
        "--issue-body-max-lines",
        type=int,
        default=DEFAULT_ISSUE_BODY_MAX_LINES,
        help=f"Max body lines per issue (0 = untruncated; default: {DEFAULT_ISSUE_BODY_MAX_LINES}).",
    )
    parser.add_argument(
        "--pr-body-max-lines",
        type=int,
        default=DEFAULT_PR_BODY_MAX_LINES,
        help=f"Max body lines per PR (0 = untruncated; default: {DEFAULT_PR_BODY_MAX_LINES}).",
    )
    parser.add_argument(
        "--gh-bin",
        default="gh",
        help="Path to the gh CLI binary (default: gh).",
    )
    parser.add_argument(
        "--now",
        default=None,
        help="Optional UTC ISO-8601 timestamp override (e.g. 2026-10-28T17:20:51Z).",
    )
    args = parser.parse_args(argv)

    try:
        generated_at = _parse_utc(args.now) if args.now else None
        written_issues, written_prs = sync_history(
            gh_bin=args.gh_bin,
            repo=args.repo,
            out_dir=args.out_dir,
            issue_body_max_lines=args.issue_body_max_lines,
            pr_body_max_lines=args.pr_body_max_lines,
            generated_at=generated_at,
        )
    except SyncHistoryError as exc:
        print(f"sync-history: error: {exc}", file=sys.stderr)
        return 1

    print(f"Issues: {written_issues}")
    print(f"PRs: {written_prs}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
