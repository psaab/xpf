#!/bin/sh
# #19427: print a deterministic per-worktree directory ID (<slug>-<hash16>)
# derived from the canonicalized checkout root path. Single source of truth
# shared by Makefile, scripts/run-selftests.sh, and scratch-pinning-selftest.sh
# so sibling worktrees default to distinct CARGO_TARGET_DIR paths under
# /var/worktrees/.cache/wt-cargo/ instead of sharing one box-wide target dir.
set -eu

fail() {
    echo "dp-target-dir-id.sh (#19427): $*" >&2
    exit 1
}

[ "$#" -eq 1 ] && [ -n "$1" ] || fail "usage: dp-target-dir-id.sh <checkout-root>"
root=$1
if [ -d "$root" ]; then
    # shellcheck disable=SC1007
    canon=$(CDPATH= cd -- "$root" && pwd -P) || fail "cannot resolve directory $root"
else
    canon=$root
fi

base=$(basename -- "$canon")
slug=$(printf '%s' "$base" | tr -cs 'A-Za-z0-9._-' '-' | sed 's/^-*//;s/-*$//' | cut -c1-32)
[ -n "$slug" ] || slug=wt

sum=$(printf '%s' "$canon" | sha256sum) || fail "sha256sum failed"
hash=$(printf '%.16s' "$sum")
case $hash in
*[!0-9a-f]*) fail "sha256sum printed no digest: $sum" ;;
esac
[ "${#hash}" -eq 16 ] || fail "sha256sum printed no digest: $sum"

printf '%s-%s\n' "$slug" "$hash"
