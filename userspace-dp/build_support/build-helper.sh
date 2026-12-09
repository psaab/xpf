#!/bin/sh
# #19427: locked, source-identity-verified build/install/verify wrapper for
# xpf-userspace-dp.
#
# Usage:
#   build-helper.sh <target-dir> <output-binary>
#   build-helper.sh --verify <binary>
#
# Why this exists:
#   1. Even though Makefile defaults CARGO_TARGET_DIR per worktree, an operator
#      or CI lane can explicitly share one CARGO_TARGET_DIR across checkouts.
#   2. Without an exclusive lock spanning `cargo build` + `install`, concurrent
#      builds race on `<target-dir>/release/xpf-userspace-dp`.
#   3. Even when serialized, Cargo's package-root-relative dep-info causes a
#      worktree whose mtimes are older than another worktree's build to skip
#      recompiling xpf-userspace-dp (or its build-script-build). Tracking the
#      last worktree owner in `<target-dir>/.xpf-userspace-dp-owner` and running
#      `cargo clean -p xpf-userspace-dp --release` on owner switch (leaving all
#      dependency crates in deps/ warm), combined with XPF_DP_SOURCE_STAMP in
#      build.rs, forces a clean rebuild of the helper crate from THIS worktree.
#   4. Before moving the staged binary into place (and again via `--verify`
#      in debian/rules before .deb staging), verify `<bin> --version` reports
#      the exact `source-stamp=<expected>` computed from THIS checkout.
set -eu

# shellcheck disable=SC1007
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1007
DP_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)
CARGO_BIN=${CARGO:-cargo}

fail() {
    echo "build-helper.sh (#19427): $*" >&2
    exit 1
}

verify_binary() {
    bin=$1
    # Normalize bare filenames so `--verify xpf-userspace-dp` never resolves
    # a different binary via $PATH (e.g. /usr/local/sbin/xpf-userspace-dp).
    case $bin in
        */*) ;;
        *) bin="./$bin" ;;
    esac
    [ -f "$bin" ] && [ -x "$bin" ] || fail "helper binary is missing or not executable: $bin"
    expected_stamp=$(sh "$SCRIPT_DIR/dp-source-stamp.sh" "$DP_DIR")
    ver_out=$("$bin" --version 2>&1) || fail "'$bin --version' failed: $ver_out"
    got_stamp=$(printf '%s\n' "$ver_out" | sed -nE 's/.*source-stamp=([0-9a-f]{32})([[:space:]]|$).*/\1/p' | head -n 1)
    [ -n "$got_stamp" ] || fail "'$bin --version' reported no valid 32-hex source-stamp (got: $ver_out)"
    if [ "$got_stamp" != "$expected_stamp" ]; then
        fail "source-stamp mismatch for $bin: binary reports '$got_stamp', checkout '$DP_DIR' expects '$expected_stamp' (refusing contaminated/stale helper)"
    fi
}

if [ "$#" -eq 2 ] && [ "$1" = "--verify" ]; then
    verify_binary "$2"
    exit 0
fi

[ "$#" -eq 2 ] || fail "usage: build-helper.sh <target-dir> <output-binary> | --verify <binary>"
target_dir=$1
out_path=$2

[ -n "$target_dir" ] || fail "target-dir must not be empty"
case $target_dir in
*[[:space:]]*) fail "target-dir must not contain whitespace: '$target_dir'" ;;
esac
[ -n "$out_path" ] || fail "output-binary must not be empty"

command -v flock >/dev/null 2>&1 || fail "flock is required to serialize shared CARGO_TARGET_DIR helper builds"

mkdir -p "$target_dir"
out_dir=$(dirname -- "$out_path")
out_base=$(basename -- "$out_path")
mkdir -p "$out_dir"

lock_file="$target_dir/.xpf-userspace-dp-build.lock"
owner_file="$target_dir/.xpf-userspace-dp-owner"
owner_tmp="$owner_file.tmp.$$"
tmp_out="$out_dir/${out_base}.tmp.$$"

cleanup_tmp() {
    rm -f "$tmp_out" "$owner_tmp"
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; trap - INT; kill -INT $$' INT
trap 'cleanup_tmp; trap - TERM; kill -TERM $$' TERM

# Hold an exclusive lock on the target dir for the entire owner-check +
# cargo build + install + --version verify + atomic mv critical section.
exec 9>"$lock_file"
flock -x 9

need_clean=0
if [ -f "$owner_file" ]; then
    prev_owner=$(cat "$owner_file" 2>/dev/null || true)
    if [ "$prev_owner" != "$DP_DIR" ]; then
        need_clean=1
    fi
elif [ -d "$target_dir/release" ]; then
    # Pre-existing release artifacts with no owner record (e.g. legacy shared
    # cache or orphaned release/{build,.fingerprint}).
    need_clean=1
fi

if [ "$need_clean" -eq 1 ]; then
    echo "build-helper.sh (#19427): target dir $target_dir last built a different/unknown worktree; cleaning xpf-userspace-dp release artifacts (deps stay warm)" >&2
    CARGO="$CARGO_BIN" CARGO_TARGET_DIR="$target_dir" \
        sh "$SCRIPT_DIR/dp-cargo.sh" clean --manifest-path "$DP_DIR/Cargo.toml" -p xpf-userspace-dp --release
fi

printf '%s\n' "$DP_DIR" >"$owner_tmp"
mv -f "$owner_tmp" "$owner_file"

CARGO="$CARGO_BIN" CARGO_TARGET_DIR="$target_dir" \
    sh "$SCRIPT_DIR/dp-cargo.sh" build --manifest-path "$DP_DIR/Cargo.toml" --release

install -m 0755 "$target_dir/release/xpf-userspace-dp" "$tmp_out"
verify_binary "$tmp_out"
mv -f "$tmp_out" "$out_path"
