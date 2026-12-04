---
name: sync-history
description: Regenerate docs/issues/issue-history.md and docs/issues/pr-history.md from GitHub
user_invocable: true
---

# Sync GitHub Issue and PR History

Regenerate the offline history snapshots from GitHub data. Run this after
significant issue/PR activity to refresh the local archives.

## Steps

1. Run `scripts/sync-history.py` to generate `docs/issues/issue-history.md`
   (all open and closed issues, bodies truncated to 40 lines by default) and
   `docs/issues/pr-history.md` (all merged, closed, and open PRs, bodies
   truncated to 50 lines by default). Pass `--issue-body-max-lines 0` /
   `--pr-body-max-lines 0` if untruncated bodies are required.
2. The generator paginates via `gh api --paginate --slurp` (no fixed 5,000-item
   cap), asserts exact count parity against live GitHub GraphQL totals before
   atomically writing either file, stamps the UTC generation timestamp and
   highest issue/PR number in each header, and escapes raw git merge-conflict
   marker lines (`<<<<<<< `, `=======`, `>>>>>>> `) with `> `.
3. Commit the regenerated snapshots on a dedicated branch in a worktree and
   land via the repository's current landing policy (PR or parent cherry-pick
   onto `master` — never `git push origin master` directly).

## Implementation

Run the canonical generator script:

```bash
python3 scripts/sync-history.py
```

Verify the generated headers and counts:

```bash
head -4 docs/issues/issue-history.md
head -4 docs/issues/pr-history.md
```

Then commit on a branch (never push directly to `master`):

```bash
git checkout -b docs/sync-history-$(date -u +%Y%m%d)
git add docs/issues/issue-history.md docs/issues/pr-history.md
git commit -m "docs: sync issue and PR history from GitHub"
```
