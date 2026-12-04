# `docs/pr/` — PR-scoped review and measurement records

Each subdirectory holds plans, reviews, measurement evidence, and
post-mortems for one PR or closely-related PR series. Contents are
durable artifacts of the adversarial review cycle — NOT working
specs (those live at the repo root `docs/` level).

## Discovery and tracking contract

Subdirectories under `docs/pr/` are tracked directly in git and discovered
from the tree rather than via a hand-maintained index table:

- List subdirectories: `ls docs/pr/`
- List all tracked artifacts: `git ls-files docs/pr`
- Search plans and reviews: `rg --files docs/pr` / `rg <pattern> docs/pr`

Tracking and ignore rules (#17315):

- **Plans and durable artifacts ship.** Reviewed plans
  (`docs/pr/<N>-<name>/plan.md`), review records, and durable measurement
  evidence are committed under `docs/pr/` (matching
  `docs/engineering-style.md` step 2 and
  `.claude/skills/triple-review/SKILL.md`), remain visible to `git add` and
  `rg`, and are citation-gated by `pkg/docsref/docsref_test.go`.
- **Only ephemeral working files are ignored.** `.gitignore` ignores only
  unshippable working files under `docs/pr/` (`docs/pr/**/*.draft.md`,
  `docs/pr/**/followups/`, and `docs/pr/**/scratch/`).
- **No tracked-and-ignored drift.** `pkg/docsref/gitignore_tracked_17315_test.go`
  fails if any tracked file under `docs/pr/` is matched by `.gitignore` or if
  `docs/pr/<N>-<name>/plan.md` becomes ignored.

## Conventions

- Plans live as `plan.md`. For file-split or file-move plans, include a
  mandatory closeout step: `git grep -n '<file>' -- '*.md'` and update
  every hit in the same change (`pkg/docsref/source_path_citations_test.go`
  enforces that live READMEs and top-level docs do not keep dangling source
  citations).
- Reviewer docs: `codex-review.md`, `rust-review.md`, `go-review.md`,
  `systems-plan-review.md` — one per reviewer angle. Append
  `## Round N verification` sections in place; don't fork new files.
- Measurement evidence: `validation.md` (narrative) + `evidence/`
  directory for captured JSON or reduced TSV/text summaries.
- **Tracked artefact size and type ceiling (#17317).** Enforced across the
  whole repo by `scripts/tracked-artefact-census.sh` (`make selftest`,
  `make tracked-artefact-census`, and `.github/workflows/test.yml`):
  - **Size limit:** tracked files must be `<= 1 MiB` (`1,048,576` bytes).
  - **Banned artefact types:** raw `perf.data` / `*.perf.data`, packet
    captures (`*.pcap`, `*.pcapng`), compiled objects (`*.o`), and build/cache
    trees (`.gocache/`, `target/`) must not be committed. Reduce raw captures
    on the guest before pulling into the tree (e.g., `perf script` reduced
    text rather than raw `perf.data`, `tshark`/`tcpdump` text summaries
    rather than raw `.pcap`).
  - **No duplicate cross-step copies:** follow-up probes (such as step2
    evidence under `docs/pr/819-step2-discriminator-design/`) must reference
    step1 files via a short pointer file rather than copying step1 artefacts
    verbatim.
  - **Deliberate exceptions:** any justified exception must be listed by exact
    repo-relative path with a reason in `scripts/tracked-artefact-allowlist.txt`
    (two-way ratchet: stale rows fail the census and must be removed when the
    file is deleted or shrunk).
- Post-investigation gap analysis: `remaining-gaps.md` (see
  `line-rate-investigation/`).

## When to add a subdirectory

- The work opens a PR that warrants multi-round adversarial review.
- The work is an investigation that may or may not become a PR.
- The work generates measurement artifacts that the author needs to
  cite back from the PR body or from a follow-up issue.

## When NOT to

- Single-commit cleanups or doc typo fixes.
- Feature design docs that live alongside the feature — those stay
  at `docs/` root (e.g. `docs/cos-traffic-shaping.md`).
- Operator-facing references (runbooks, CLI references) — root.

## Convention note (2026-04-21)

Numbered issue/PR plans that previously lived at the `docs/`
root as `docs/<N>-<name>.md` have been migrated under
`docs/pr/<N>-<name>/` with the original filename as a subfile
(plan.md, recipe.md, etc.). This keeps ALL issue-scoped artifacts
discoverable under one directory tree. Non-issue-scoped docs (architecture,
operator guides, feature designs) stay at the root.
