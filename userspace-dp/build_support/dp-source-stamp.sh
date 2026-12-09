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

manifest=$(
    cd "$DP_DIR"
    sha256sum -- Cargo.toml Cargo.lock rust-toolchain.toml build.rs
    if [ -f ../.cargo/config.toml ]; then
        sha256sum -- ../.cargo/config.toml
    fi
    # Refuse symlinks under source dirs so symlinked inputs cannot escape the stamp.
    symlinks=$(LC_ALL=C find src csrc build_support -type l)
    if [ -n "$symlinks" ]; then
        echo "dp-source-stamp.sh (#19427): refusing symlinked source input(s): $symlinks" >&2
        exit 1
    fi
    # Check find exit status separately because dash has no pipefail.
    list=$(LC_ALL=C find src csrc build_support -type f)
    [ -n "$list" ] || exit 1
    printf '%s\n' "$list" | LC_ALL=C sort | tr '\n' '\0' | xargs -0 sha256sum --
) || fail "could not hash userspace-dp source inputs under $DP_DIR"

sum=$(printf '%s\n' "$manifest" | sha256sum) || fail "sha256sum failed"
stamp=$(printf '%.32s' "$sum")
case $stamp in
*[!0-9a-f]*) fail "sha256sum printed no digest: $sum" ;;
esac
[ "${#stamp}" -eq 32 ] || fail "sha256sum printed no digest: $sum"
printf '%s\n' "$stamp"
