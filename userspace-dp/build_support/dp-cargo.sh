#!/bin/sh
# #17300 (#9920 F-148 + #9726): single owner for every userspace-dp cargo
# invocation from the Makefile. Resolves the exact toolchain pin from
# userspace-dp/rust-toolchain.toml via dp-toolchain.sh, computes and exports
# XPF_LINKED_LIBS_STAMP via linked-libs-stamp.sh, and then either:
#   - default: execs `"$CARGO" "+$pin" "$@"` (CARGO defaults to cargo)
#   - `--exec <cmd> [args...]`: exports CARGO, RUSTUP_TOOLCHAIN="$pin", and
#     XPF_RUST_TOOLCHAIN="$pin" (alongside XPF_LINKED_LIBS_STAMP) and execs
#     `<cmd> [args...]` for helper runners (debug-leg-census.py,
#     rust-lint-baseline.py) that invoke cargo themselves.
#
# There is intentionally no unpinned override: both dp-toolchain.sh and
# linked-libs-stamp.sh fail loudly on any error before exec.
set -eu

# shellcheck disable=SC1007
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1007
DP_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
TOML="$DP_DIR/rust-toolchain.toml"
CARGO_BIN=${CARGO:-cargo}

fail() {
    echo "dp-cargo.sh (#17300): $*" >&2
    exit 1
}

[ "$#" -ge 1 ] || fail "usage: dp-cargo.sh [--exec CMD [ARGS...] | CARGO_ARGS...]"
if [ "$1" = "--exec" ] && [ "$#" -lt 2 ]; then
    fail "--exec requires a command"
fi

pin=$(sh "$SCRIPT_DIR/dp-toolchain.sh" "$TOML" "$CARGO_BIN")
stamp=$(sh "$SCRIPT_DIR/linked-libs-stamp.sh")
source_stamp=$(sh "$SCRIPT_DIR/dp-source-stamp.sh" "$DP_DIR")

export XPF_LINKED_LIBS_STAMP="$stamp"
export XPF_DP_SOURCE_STAMP="$source_stamp"

if [ "$1" = "--exec" ]; then
    shift
    export CARGO="$CARGO_BIN"
    export RUSTUP_TOOLCHAIN="$pin"
    export XPF_RUST_TOOLCHAIN="$pin"
    exec "$@"
fi

exec "$CARGO_BIN" "+$pin" "$@"
