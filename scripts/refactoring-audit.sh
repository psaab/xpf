#!/usr/bin/env bash
# Modularity audit (#1208): list files >=1500 LOC, sorted desc with
# category tags ([REFACTOR] for >=2000, [WATCH] for 1500-1999).
#
# Covers: Go (pkg/, cmd/), Rust (userspace-dp/src/, userspace-xdp/src/),
# and BPF C programs (bpf/xdp/*.c, bpf/tc/*.c — NOT headers; header
# size is an include-time artifact, not a per-program refactor unit).
#
# BPF C files have unique verifier constraints (512-byte stack, no
# unbounded loops) so "refactor" means tail-call decomposition or
# moving helpers to shared headers, not ordinary function extraction.
# They are audited separately to make that context visible.
#
# Test files and generated code are excluded by name pattern. We
# deliberately do NOT try to strip inline `#[cfg(test)] mod tests`
# blocks — that approach is fragile (awk range patterns silently
# erase production code that follows the test block, per Gemini
# round-1 finding). The #1034 colocated-tests refactor moved most
# inline test blocks to `tests.rs` siblings anyway; remaining inline
# test blocks are rare and accepting the modest over-count is
# simpler than a brittle stripper.
#
#
# Output is committed to docs/refactoring-audit-current.txt by the refresh
# job (scripts/refactoring-audit-refresh.sh / `make audit-refresh`), not
# by PR authors. NOTHING fails a build when that artifact lags the tree:
# it is a repo-GLOBAL snapshot, so any file crossing a threshold anywhere
# invalidated it for everyone, and #7235/#7252/#7254 each regenerated it
# inside one hour (#7252 was already stale when it merged). The gate that
# does fail is pkg/refactoraudit's touched-file gate, which measures a
# branch's own diff — see docs/refactoring-audit.md "The two gates".
#
# Output must still be byte-reproducible run to run, which
# TestGeneratorDeterministic pins, and internally coherent, which
# TestHeatmapArtifactWellFormed pins.
#
# Run from repo root or anywhere — uses `git rev-parse` to anchor.
set -euo pipefail

nul_output=no
if [ "$#" -gt 0 ] && [ "$1" = "-z" ]; then
    nul_output=yes
    shift
fi

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

# Classifier (exclusion regex) and LOC measurement live in the shared
# library so the generator, the `make audit-check` diff, and the
# enforcement fixtures (pkg/refactoraudit) classify every path the same
# way. Sourcing defines $AUDIT_SKIP_RE, the $AUDIT_ROOTS_* root lists,
# the $AUDIT_FLOOR / $AUDIT_REFACTOR_FLOOR thresholds, audit_loc() and
# audit_is_audited_path() with no side effects. See
# scripts/refactoring-audit-lib.sh for the full skip list
# (target/vendor, generated code, Go/Rust test filename shapes — #6232
# added the tests_*.rs / test_*.rs sibling-test-module shapes — retired
# plan retrospectives, findings docs, lockfiles).
# shellcheck source=scripts/refactoring-audit-lib.sh
. "$ROOT/scripts/refactoring-audit-lib.sh"

categorize() {
    local loc=$1
    if [ "$loc" -ge "$AUDIT_REFACTOR_FLOOR" ]; then echo "[REFACTOR]"; else echo "[WATCH]   "; fi
}

categorize_tag() {
    local loc=$1
    if [ "$loc" -ge "$AUDIT_REFACTOR_FLOOR" ]; then echo "[REFACTOR]"; else echo "[WATCH]"; fi
}

# Echo the subset of the given paths that are existing directories, one
# per line. Used to avoid feeding a deleted root (e.g. bpf/xdp / bpf/tc
# after #1476) to `find`: under `set -euo pipefail` a `find` on a missing
# path exits non-zero and aborts the script — silencing stderr with
# `2>/dev/null` does NOT suppress the exit status. This was the #1661
# item 8 drift root cause. The audit roots are fixed literal names with
# no whitespace, so the caller can safely word-split the result.
#
# Do NOT rewrite a caller as `find ... || true | while ...`: `|` binds
# tighter than `||`, so that parses as `find || (true | while ...)` and
# the loop never runs on the success path.
audit_existing_dirs() {
    local d
    for d in "$@"; do
        [ -d "$d" ] && printf '%s\n' "$d"
    done
    # Always succeed. The loop's last `[ -d "$d" ] && printf` leaves a
    # non-zero status when the final path is absent; with `set -e` a
    # caller's `dirs=$(audit_existing_dirs ...)` assignment would inherit
    # that status and abort the script — the same class of bug this
    # helper exists to prevent.
    return 0
}

# audit_lang <ext> <root>...
# Walk existing roots for *.<ext> using NUL-delimited output and filter
# excluded files inside the loop via audit_is_excluded rather than piping
# through `grep -vE`. An existing root with zero eligible files (empty or
# excluded-only) therefore returns 0 without aborting subsequent language
# auditors, while real `find` traversal errors and `audit_loc` measurement
# failures remain fatal under `set -euo pipefail` (#19834, #19835).
audit_lang() {
    local ext="$1"
    shift
    local dirs f loc
    dirs=$(audit_existing_dirs "$@")
    [ -z "$dirs" ] && return 0
    # shellcheck disable=SC2086 # word-split intentional: $dirs is a
    # newline/space-separated list of validated directory paths.
    find $dirs -name "*.${ext}" -print0 | while IFS= read -r -d '' f; do
        audit_is_excluded "$f" && continue
        [ -f "$f" ] || continue
        loc=$(audit_loc "$f")
        if [ "$loc" -ge "$AUDIT_FLOOR" ]; then
            if [ "$nul_output" = yes ]; then
                printf '%s\t%d\t%s\0' "$(categorize_tag "$loc")" "$loc" "$f"
            else
                printf "%s  %5d  %s\n" "$(categorize "$loc")" "$loc" "$f"
            fi
        fi
    done
}

audit_rust() {
    # userspace-xdp/src: Aya/eBPF Rust programs (lib.rs is the sole entry point,
    # currently 1373 L but grows with each new protocol handler).
    #
    # Build the dir list defensively (see audit_existing_dirs): a missing
    # root would make `find` exit non-zero and abort the whole script under
    # `set -e`, which is exactly the drift bug #1661 item 8 fixed.
    # shellcheck disable=SC2086 # word-split intentional: AUDIT_ROOTS_RS
    # is a space-separated list of whitespace-free root names.
    audit_lang rs $AUDIT_ROOTS_RS
}

audit_go() {
    # shellcheck disable=SC2086 # see audit_rust.
    audit_lang go $AUDIT_ROOTS_GO
}

# BPF C programs only (not headers — shared headers are include-time artifacts,
# not per-program refactor units). bpf/tc/*.c and bpf/xdp/*.c are each
# loaded as separate BPF programs; >2000 L in one program file is a verifier
# complexity hazard on top of a modularity smell.
#
# #1476 deleted the bpf/xdp and bpf/tc source trees; only bpf/headers
# remains. audit_existing_dirs drops the absent roots so this is a no-op
# instead of a `set -e` abort (the #1661 item 8 drift root cause: the old
# `find bpf/xdp bpf/tc ... 2>/dev/null` silenced the stderr message but
# NOT the non-zero exit, which aborted the script after it had already
# printed correct output — so regeneration was skipped and the committed
# heatmap drifted).
audit_bpf() {
    # shellcheck disable=SC2086 # see audit_rust.
    audit_lang c $AUDIT_ROOTS_C
}

# LC_ALL=C + multi-key sort: descending LOC (col 2), ascending path (col 3).
# Both reviewers flagged that bare `sort -rn` yields locale-dependent
# tie-breakers — explicit multi-key + LC_ALL=C is reproducible.
if [ "$nul_output" = yes ]; then
    (audit_rust; audit_go; audit_bpf) | LC_ALL=C sort -z -t $'\t' -k2,2nr -k3
else
    (audit_rust; audit_go; audit_bpf) | LC_ALL=C sort -k2,2nr -k3
fi
