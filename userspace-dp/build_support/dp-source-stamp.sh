#!/bin/sh
# #19427: print XPF_DP_SOURCE_STAMP, the first 32 hex digits of the sha256
# over a canonical manifest of every userspace-dp build input (Cargo.toml,
# Cargo.lock, rust-toolchain.toml, build.rs, ../.cargo/config.toml when
# present, and all regular files under src/, csrc/, and build_support/).
#
# Fails loudly on any missing or unreadable input so a partial digest can never
# pass as a valid helper source identity.
set -eu

# shellcheck disable=SC1007
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ge 1 ]; then
    # shellcheck disable=SC1007
    DP_DIR=$(CDPATH= cd -- "$1" && pwd -P)
else
    # shellcheck disable=SC1007
    DP_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)
fi

fail() {
    echo "dp-source-stamp.sh (#19427): $*" >&2
    exit 1
}

for req in Cargo.toml Cargo.lock rust-toolchain.toml build.rs; do
    [ -f "$DP_DIR/$req" ] && [ -r "$DP_DIR/$req" ] || fail "missing or unreadable $DP_DIR/$req"
done
for dir in src csrc build_support; do
    [ -d "$DP_DIR/$dir" ] || fail "missing directory $DP_DIR/$dir"
done

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/dp-source-stamp.XXXXXX") \
    || fail "could not create temporary directory"
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM

manifest_file="$tmp_dir/manifest.txt"
list_file="$tmp_dir/list.txt"
sorted_file="$tmp_dir/sorted.txt"
nul_file="$tmp_dir/sorted.nul"

(
    cd "$DP_DIR"
    sha256sum -- Cargo.toml Cargo.lock rust-toolchain.toml build.rs >"$manifest_file" \
        || fail "could not hash mandatory root files under $DP_DIR"
    if [ -f ../.cargo/config.toml ]; then
        sha256sum -- ../.cargo/config.toml >>"$manifest_file" \
            || fail "could not hash ../.cargo/config.toml under $DP_DIR"
    fi
    # Refuse symlinks under source dirs so symlinked inputs cannot escape the stamp.
    symlinks=$(LC_ALL=C find src csrc build_support -type l) \
        || fail "could not scan symlinks under $DP_DIR"
    if [ -n "$symlinks" ]; then
        fail "refusing symlinked source input(s): $symlinks"
    fi
    # #20854: stage find -> sort -> tr -> xargs through status-checked temp
    # files (dash has no pipefail) so a partial prefix from any failing stage
    # can NEVER pass as a valid helper source stamp.
    LC_ALL=C find src csrc build_support -type f >"$list_file" \
        || fail "could not enumerate source inputs under $DP_DIR"
    [ -s "$list_file" ] || fail "no source inputs found under $DP_DIR"
    LC_ALL=C sort <"$list_file" >"$sorted_file" \
        || fail "could not sort source inputs under $DP_DIR"
    [ -s "$sorted_file" ] || fail "sorted source list is empty under $DP_DIR"
    tr '\n' '\0' <"$sorted_file" >"$nul_file" \
        || fail "could not NUL-delimit sorted source inputs under $DP_DIR"
    xargs -0 sha256sum -- <"$nul_file" >>"$manifest_file" \
        || fail "could not hash enumerated source inputs under $DP_DIR"
) || exit 1

sum=$(sha256sum <"$manifest_file") || fail "sha256sum failed"
stamp=$(printf '%.32s' "$sum")
case $stamp in
*[!0-9a-f]*) fail "sha256sum printed no digest: $sum" ;;
esac
[ "${#stamp}" -eq 32 ] || fail "sha256sum printed no digest: $sum"
printf '%s\n' "$stamp"
