#!/usr/bin/env bash
# Changed-set modularity probe (#7253).
#
# Prints one record per audit-eligible file THIS BRANCH changed:
#
#     <base-LOC|-> <head-LOC> <path>
#
# With `-z`, prints unambiguous NUL-terminated tab-separated tuples
# (`<base-LOC|->\t<head-LOC>\t<path>\0`) for machine consumers such as
# pkg/refactoraudit (#19834), preserving spaces and arbitrary path bytes.
#
# base-LOC is the file's line count at the branch's merge base with the
# base ref; `-` means the file did not exist there (a file the branch
# added). head-LOC is the line count in the WORKING TREE, which is what
# scripts/refactoring-audit.sh measures.
#
# The consumer is pkg/refactoraudit's touched-file gate, which reds when
# one of these files crossed $AUDIT_FLOOR or $AUDIT_REFACTOR_FLOOR
# between the two columns. That gate replaces the freshness half of the
# old TestHeatmapNotStale, which fused two different properties:
#
#   modularity — "a file is growing past the point where it should be
#   split", aimed at the author of the growth and worth interrupting
#   them for; and
#
#   freshness — "the committed global snapshot disagrees with the tree",
#   aimed at whoever merges next, NOT worth interrupting them for, and
#   unable to stay true from authoring to merge on a board that lands
#   several PRs an hour (#7235, #7252, #7254 — #7252 was already stale
#   when it merged).
#
# Nothing here reads docs/refactoring-audit-current.txt. The verdict is a
# function of (changed set, base content, working tree) only, so it is
# reproducible from the branch's own diff and cannot be invalidated by an
# unrelated file growing elsewhere in the tree. Global freshness is the
# refresh job's problem (scripts/refactoring-audit-refresh.sh).
#
# CHANGED-SET MECHANISM AND ITS FAILURE MODE
#
# The changed set is `git diff -z --name-only <merge-base> --` (plus
# `git ls-files -z --others --exclude-standard`), where <merge-base> =
# `git merge-base <base-ref> HEAD` and base-ref defaults to origin/master.
# For tracked renames, the probe also reads
# `git diff -z --name-status --find-renames=100%` and carries the old path
# into the merge-base lookup; `--name-only` alone would lose that ancestry
# and measure a pure rename as a new file. Using `-z` keeps raw path bytes
# lossless regardless of Git's `core.quotePath` setting (#19834).
# Diffing against the MERGE BASE rather than the base ref tip is what
# keeps master's own commits out of the set: a file master grew after
# this branch forked is not in HEAD, so it is not in the diff, however
# far behind the branch is.
#
# What it gets wrong:
#
#   * A STACKED branch inherits its parent PR's changed set, because the
#     merge base against master is the parent's fork point, not the
#     parent's tip. A crossing caused by the parent reds the child too.
#     Point the child at its parent with XPF_AUDIT_BASE_REF=<parent> (or
#     argv[1]) to get the child's own diff.
#   * After the branch merges origin/master into itself (this project
#     merges rather than rebases), the merge base moves forward, so a
#     crossing MASTER caused is correctly attributed to master and this
#     branch goes silent on it. That is intended — the branch did not
#     cause it — but it means a crossing can be announced to nobody if it
#     first appears in a merge. The refresh job is what records it.
#   * It is a whole-branch view, not a last-commit view: every file the
#     branch ever touched is in the set. That is deliberate. The rejected
#     alternative, diffing HEAD~..HEAD, misses every crossing introduced
#     before the last commit, which is most of them on a multi-commit
#     branch.
#
# When the changed set cannot be determined — no git, no such base ref,
# no common ancestor (a shallow or grafted clone) — this exits non-zero
# with the reason rather than printing an empty set. An empty set reads
# as "nothing crossed", which is the one answer a broken probe must never
# give. Same posture as the rest of pkg/refactoraudit's fixtures, which
# t.Fatal when their source is unreadable.
set -euo pipefail
shopt -s assoc_expand_once 2>/dev/null || true

prog="$(basename "$0")"
die() {
    echo "$prog: $*" >&2
    exit 3
}

nul_output=no
if [ "$#" -gt 0 ] && [ "$1" = "-z" ]; then
    nul_output=yes
    shift
fi

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" ||
    die "not inside a git work tree; the changed set is undeterminable"
cd "$ROOT"

# shellcheck source=scripts/refactoring-audit-lib.sh
. "$ROOT/scripts/refactoring-audit-lib.sh"

# Base ref precedence: argv[1], then $XPF_AUDIT_BASE_REF, then
# origin/master. The override exists for push-to-master CI (#19290),
# stacked branches, and checkouts whose remote is not named origin.
# An explicitly empty argv[1] or XPF_AUDIT_BASE_REF fails closed rather
# than falling back to origin/master (which would be vacuous on master).
if [ "$#" -gt 0 ]; then
    base_ref="$1"
elif [ "${XPF_AUDIT_BASE_REF+set}" = "set" ]; then
    base_ref="$XPF_AUDIT_BASE_REF"
else
    base_ref="origin/master"
fi

if [ -z "$base_ref" ]; then
    die "base ref is empty; pass a valid commit ref or unset XPF_AUDIT_BASE_REF
  to default to origin/master. Refusing to fall back to origin/master or
  print an empty changed set."
fi

case "$base_ref" in
-* | ^*)
    die "base ref '${base_ref}' is invalid (starts with '-' or '^'); pass a
  valid commit ref or SHA in XPF_AUDIT_BASE_REF."
    ;;
esac

base_commit="$(git rev-parse --verify --quiet "${base_ref}^{commit}" 2>/dev/null)" ||
    die "base ref '${base_ref}' does not resolve to a commit; fetch it
  (git fetch origin master) or name another with XPF_AUDIT_BASE_REF=<ref>.
  Refusing to print an empty changed set, which would read as 'nothing
  crossed a modularity threshold'."

merge_base="$(git merge-base "$base_commit" HEAD 2>/dev/null)" ||
    die "no common ancestor between '${base_ref}' and HEAD; a shallow or
  grafted clone cannot produce a changed set. Deepen it
  (git fetch --unshallow) or name a reachable base with
  XPF_AUDIT_BASE_REF=<ref>."

# Tracked changes (merge base vs WORKING TREE, so uncommitted growth
# counts too; --diff-filter=d drops deletions, which cannot cross a floor
# upward) plus untracked files, which the generator already measures
# because it walks the working tree. Use NUL-delimited Git streams (-z)
# so default core.quotePath=true never C-quotes non-ASCII paths and
# spaces/special bytes stay lossless through rename and base-blob lookup
# (#19834).
declare -A rename_sources=()
while IFS= read -r -d '' status; do
    case "$status" in
    R* | C*)
        IFS= read -r -d '' old || break
        IFS= read -r -d '' new || break
        case "$status" in
        R100*) rename_sources["$new"]="$old" ;;
        esac
        ;;
    *)
        IFS= read -r -d '' _path || break
        ;;
    esac
done < <(git diff -z --name-status --find-renames=100% --diff-filter=d "$merge_base" --)
wait "$!"

{
    git diff -z --name-only --diff-filter=d "$merge_base" --
    git ls-files -z --others --exclude-standard
} | LC_ALL=C sort -zu | while IFS= read -r -d '' p; do
    audit_is_audited_path "$p" || continue
    [ -f "$p" ] || continue
    base_path="$p"
    if [ "$(git cat-file -t "${merge_base}:${base_path}" 2>/dev/null || true)" = "blob" ]; then
        base_loc="$(git cat-file blob "${merge_base}:${base_path}" | wc -l)"
    else
        base_path="${rename_sources["$p"]-}"
        if [ -n "$base_path" ] &&
            [ "$(git cat-file -t "${merge_base}:${base_path}" 2>/dev/null || true)" = "blob" ]; then
            base_loc="$(git cat-file blob "${merge_base}:${base_path}" | wc -l)"
        else
            base_loc='-'
        fi
    fi
    head_loc="$(audit_loc "$p")"
    if [ "$nul_output" = yes ]; then
        printf '%s\t%s\t%s\0' "$base_loc" "$head_loc" "$p"
    else
        printf '%s %s %s\n' "$base_loc" "$head_loc" "$p"
    fi
done
