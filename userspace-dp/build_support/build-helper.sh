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
#      in debian/rules before .deb staging), verify the binary's ELF target
#      architecture (`e_machine`) and exact `source-stamp=<expected>` computed
#      from THIS checkout (executing `--version` for native binaries and
#      inspecting ELF sections directly for foreign-arch cross binaries so
#      cross builds never hit `Exec format error` or stage a stale native
#      artifact, #19678).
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

validate_build_target() {
    t=$1
    case $t in
        "" ) return 0 ;;
        *[!A-Za-z0-9._-]*|*..*|.*|-*)
            fail "invalid CARGO_BUILD_TARGET '$t'"
            ;;
    esac
}

elf_machine_for_target() {
    case $1 in
        x86_64-*)  printf '62\n' ;;
        aarch64-*) printf '183\n' ;;
        *) fail "unsupported CARGO_BUILD_TARGET '$1' (expected x86_64-* or aarch64-*)" ;;
    esac
}

elf_machine_for_deb_arch() {
    case $1 in
        amd64) printf '62\n' ;;
        arm64) printf '183\n' ;;
        *) fail "unsupported DEB_HOST_ARCH '$1' (expected amd64 or arm64)" ;;
    esac
}

elf_machine_for_uname() {
    case $1 in
        x86_64)        printf '62\n' ;;
        aarch64|arm64) printf '183\n' ;;
        *) fail "unsupported host architecture '$1'" ;;
    esac
}

resolve_expected_elf_machine() {
    target_em=""
    deb_em=""
    if [ -n "${CARGO_BUILD_TARGET:-}" ]; then
        validate_build_target "$CARGO_BUILD_TARGET"
        target_em=$(elf_machine_for_target "$CARGO_BUILD_TARGET")
    fi
    if [ -n "${DEB_HOST_ARCH:-}" ]; then
        deb_em=$(elf_machine_for_deb_arch "$DEB_HOST_ARCH")
    fi
    if [ -n "$target_em" ] && [ -n "$deb_em" ] && [ "$target_em" != "$deb_em" ]; then
        fail "architecture mismatch: CARGO_BUILD_TARGET='$CARGO_BUILD_TARGET' (e_machine=$target_em) != DEB_HOST_ARCH='$DEB_HOST_ARCH' (e_machine=$deb_em)"
    fi
    if [ -n "$target_em" ]; then
        printf '%s\n' "$target_em"
    elif [ -n "$deb_em" ]; then
        printf '%s\n' "$deb_em"
    else
        elf_machine_for_uname "$(uname -m)"
    fi
}

inspect_elf_and_stamp() {
    bin=$1
    expected_em=$2
    host_em=$3
    expected_stamp=$4
    command -v python3 >/dev/null 2>&1 || fail "python3 is required to inspect ELF architecture and source-stamp"
    python3 - "$bin" "$expected_em" "$host_em" "$expected_stamp" <<'PY'
import struct
import sys

path, expected_em_s, host_em_s, expected_stamp = sys.argv[1:5]
expected_em = int(expected_em_s)
host_em = int(host_em_s)

with open(path, "rb") as f:
    data = f.read()

if len(data) < 64 or data[:4] != b"\x7fELF":
    sys.stderr.write(f"not a 64-bit ELF binary: {path}\n")
    sys.exit(2)

ei_class, ei_data = data[4], data[5]
if ei_class != 2 or ei_data != 1:
    sys.stderr.write(
        f"unsupported ELF format (class={ei_class}, data={ei_data}; expected ELF64 little-endian): {path}\n"
    )
    sys.exit(2)

e_type, got_em = struct.unpack_from("<HH", data, 16)
if e_type not in (2, 3):
    sys.stderr.write(
        f"unsupported ELF e_type={e_type} for {path} (expected ET_EXEC=2 or ET_DYN=3)\n"
    )
    sys.exit(2)

if got_em != expected_em:
    sys.stderr.write(
        f"ELF e_machine mismatch for {path}: got {got_em}, expected {expected_em}\n"
    )
    sys.exit(3)

if got_em != host_em:
    # Foreign-arch cross binary: verify embedded marker + source stamp in
    # SHF_ALLOC SHT_PROGBITS sections (or PT_LOAD segments when section headers
    # are stripped) without executing the binary; fail closed on malformed tables.
    marker = b"xpf-userspace-dp source-stamp="
    stamp_bytes = expected_stamp.encode("ascii")
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
    chunks = []
    if e_shoff != 0:
        if e_shentsize < 64 or e_shoff + e_shentsize > len(data):
            sys.stderr.write(f"truncated or malformed ELF section header table in {path}\n")
            sys.exit(2)
        if e_shnum == 0:
            # Extended ELF section count lives in section header 0's sh_size.
            e_shnum = struct.unpack_from("<Q", data, e_shoff + 32)[0]
        if e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(data):
            sys.stderr.write(f"out-of-bounds ELF section header table in {path}\n")
            sys.exit(2)
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_type, sh_flags, _, sh_offset, sh_size = struct.unpack_from(
                "<IQQQQ", data, off + 4
            )
            if sh_type == 1 and (sh_flags & 2):
                if sh_offset + sh_size > len(data):
                    sys.stderr.write(f"out-of-bounds ELF PROGBITS section {i} in {path}\n")
                    sys.exit(2)
                chunks.append(data[sh_offset : sh_offset + sh_size])
    elif e_phoff != 0:
        if e_phentsize < 56 or e_phnum == 0 or e_phoff + e_phentsize * e_phnum > len(data):
            sys.stderr.write(f"truncated or malformed ELF program header table in {path}\n")
            sys.exit(2)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, _, p_offset, _, _, p_filesz = struct.unpack_from("<IIQQQQ", data, off)
            if p_type == 1:
                if p_offset + p_filesz > len(data):
                    sys.stderr.write(f"out-of-bounds ELF PT_LOAD segment {i} in {path}\n")
                    sys.exit(2)
                chunks.append(data[p_offset : p_offset + p_filesz])
    if not chunks:
        sys.stderr.write(f"foreign ELF {path} contains no readable PROGBITS/PT_LOAD payload\n")
        sys.exit(2)
    haystack = b"\x00".join(chunks)
    if marker not in haystack:
        sys.stderr.write(
            f"foreign ELF {path} missing embedded xpf-userspace-dp version marker\n"
        )
        sys.exit(4)
    if stamp_bytes not in haystack:
        sys.stderr.write(
            f"foreign ELF {path} missing expected source-stamp '{expected_stamp}'\n"
        )
        sys.exit(5)
    print("foreign-ok")
else:
    print("native")
PY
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
    expected_em=$(resolve_expected_elf_machine)
    host_em=$(elf_machine_for_uname "$(uname -m)")
    elf_mode=$(inspect_elf_and_stamp "$bin" "$expected_em" "$host_em" "$expected_stamp") || \
        fail "ELF/stamp verification failed for $bin"
    if [ "$elf_mode" = "foreign-ok" ]; then
        return 0
    fi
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

build_target=${CARGO_BUILD_TARGET:-}
validate_build_target "$build_target"
# Validate target/DEB_HOST_ARCH parity BEFORE compiling (including catching
# cross DEB_HOST_ARCH with empty CARGO_BUILD_TARGET).
expected_build_em=$(resolve_expected_elf_machine)
host_build_em=$(elf_machine_for_uname "$(uname -m)")
if [ -n "$build_target" ]; then
    artifact_dir="$target_dir/$build_target/release"
    owner_file="$target_dir/.xpf-userspace-dp-owner.$build_target"
else
    if [ "$expected_build_em" != "$host_build_em" ]; then
        fail "DEB_HOST_ARCH='${DEB_HOST_ARCH:-}' (e_machine=$expected_build_em) disagrees with native host (e_machine=$host_build_em) while CARGO_BUILD_TARGET is unset"
    fi
    artifact_dir="$target_dir/release"
    owner_file="$target_dir/.xpf-userspace-dp-owner"
fi
built_bin="$artifact_dir/xpf-userspace-dp"

lock_file="$target_dir/.xpf-userspace-dp-build.lock"
owner_tmp="$owner_file.tmp.$$"
tmp_out="$out_dir/${out_base}.tmp.$$"

cleanup_tmp() {
    rm -f "$tmp_out" "$owner_tmp"
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; trap - INT; kill -INT $$' INT
trap 'cleanup_tmp; trap - TERM; kill -TERM $$' TERM

# Hold an exclusive lock on the target dir for the entire owner-check +
# cargo build + install + verify + atomic mv critical section.
exec 9>"$lock_file"
flock -x 9

need_clean=0
if [ -f "$owner_file" ]; then
    prev_owner=$(cat "$owner_file" 2>/dev/null || true)
    if [ "$prev_owner" != "$DP_DIR" ]; then
        need_clean=1
    fi
elif [ -d "$artifact_dir" ]; then
    # Pre-existing release artifacts with no owner record (e.g. legacy shared
    # cache or orphaned release/{build,.fingerprint}).
    need_clean=1
fi

if [ -n "$build_target" ]; then
    set -- --target "$build_target"
else
    set --
fi

if [ "$need_clean" -eq 1 ]; then
    echo "build-helper.sh (#19427): target dir $target_dir last built a different/unknown worktree; cleaning xpf-userspace-dp release artifacts (deps stay warm)" >&2
    CARGO="$CARGO_BIN" CARGO_TARGET_DIR="$target_dir" \
        sh "$SCRIPT_DIR/dp-cargo.sh" clean --manifest-path "$DP_DIR/Cargo.toml" -p xpf-userspace-dp --release "$@"
fi

printf '%s\n' "$DP_DIR" >"$owner_tmp"
mv -f "$owner_tmp" "$owner_file"

CARGO="$CARGO_BIN" CARGO_TARGET_DIR="$target_dir" \
    sh "$SCRIPT_DIR/dp-cargo.sh" build --manifest-path "$DP_DIR/Cargo.toml" --release "$@"

[ -f "$built_bin" ] || fail "expected Cargo artifact missing at '$built_bin' (refusing fallback to unqualified release path)"
install -m 0755 "$built_bin" "$tmp_out"
verify_binary "$tmp_out"
mv -f "$tmp_out" "$out_path"
