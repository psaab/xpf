#!/usr/bin/env bash
# Builds the retained Rust AF_XDP shim object and — only after the
# kernel BPF verifier accepts the candidate — installs it over the
# git-tracked pkg/dataplane/userspace_xdp_bpfel.o.
#
# #1864 hardening (2026-06-10 incident: an unpinned `nightly` rebuild
# produced an object that blew the verifier's 1M processed-insn cap
# and took both HA cluster dataplanes down):
#   - The Rust toolchain is PINNED via userspace-xdp/rust-toolchain.toml
#     (single source of truth; parsed below). Override with
#     RUST_BPF_TOOLCHAIN=... for bisects, but unpinned builds refuse to
#     install unless XPF_SHIM_ALLOW_UNPINNED_INSTALL=1 is also set.
#   - bpf-linker is version-pinned (it embeds its own LLVM and is as
#     much a codegen input as rustc).
#   - VERIFY-THEN-INSTALL: the candidate is loaded through the real
#     kernel verifier (cmd/shimverify, anonymous maps, no pins, no
#     attach) BEFORE the tracked .o is touched. No verified PASS ⇒ no
#     install, exit nonzero. There is no unverified-install path.
#
# Recovery if a bad object ever lands anyway:
#   git checkout -- pkg/dataplane/userspace_xdp_bpfel.o && make build
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CRATE_DIR="${REPO_ROOT}/userspace-xdp"
OUT_FILE="${SCRIPT_DIR}/userspace_xdp_bpfel.o"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${CRATE_DIR}/target}"
if [[ "${CARGO_TARGET_DIR}" != /* ]]; then
	CARGO_TARGET_DIR="${CRATE_DIR}/${CARGO_TARGET_DIR}"
fi
export CARGO_TARGET_DIR
CANDIDATE="${CARGO_TARGET_DIR}/bpfel-unknown-none/release/libxpf_userspace_xdp.so"
CARGO_BIN="${CARGO:-${HOME}/.cargo/bin/cargo}"
RUSTUP_BIN="${RUSTUP:-${HOME}/.cargo/bin/rustup}"
GO_BIN="${GO:-go}"

# bpf-linker pin. Bump together with the rust-toolchain.toml pin, and
# only after the verifier gate below passes with the new pair.
PINNED_BPF_LINKER_VERSION="0.10.2"

fail() {
	echo "build-userspace-xdp.sh: $*" >&2
	exit 1
}

# --- Toolchain pin (single source of truth: rust-toolchain.toml) ---
TOOLCHAIN_TOML="${CRATE_DIR}/rust-toolchain.toml"
[[ -f "${TOOLCHAIN_TOML}" ]] || fail "missing ${TOOLCHAIN_TOML} (toolchain pin SSOT)"
# Tolerant of quote style, spacing, and trailing comments; scoped to
# the [toolchain] table; requires EXACTLY ONE channel key; strict
# format check afterwards. A garbled, missing, duplicated, or
# wrong-table parse fails loudly and can never fall back to an
# unpinned toolchain.
CHANNEL_LINES="$(awk '
	/^[[:space:]]*\[/ { in_tc = ($0 ~ /^[[:space:]]*\[toolchain\][[:space:]]*$/) }
	in_tc && /^[[:space:]]*channel[[:space:]]*=/ {
		v=$0; sub(/^[^=]*=/, "", v); sub(/#.*/, "", v)
		gsub(/[[:space:]"'"'"']/, "", v); print v
	}' "${TOOLCHAIN_TOML}")"
[[ "$(wc -l <<<"${CHANNEL_LINES}")" -eq 1 && -n "${CHANNEL_LINES}" ]] || \
	fail "expected exactly one 'channel' key in the [toolchain] table of ${TOOLCHAIN_TOML}; got: '${CHANNEL_LINES}'"
PINNED_TOOLCHAIN="${CHANNEL_LINES}"
[[ "${PINNED_TOOLCHAIN}" =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || \
	fail "could not parse a nightly-YYYY-MM-DD channel pin from ${TOOLCHAIN_TOML} (got '${PINNED_TOOLCHAIN}')"

TOOLCHAIN="${RUST_BPF_TOOLCHAIN:-${PINNED_TOOLCHAIN}}"
UNPINNED=0
PINNED_BIT=1
if [[ "${TOOLCHAIN}" != "${PINNED_TOOLCHAIN}" ]]; then
	UNPINNED=1
	PINNED_BIT=0
	echo "build-userspace-xdp.sh: WARNING: building with UNPINNED toolchain '${TOOLCHAIN}' (pin is '${PINNED_TOOLCHAIN}')" >&2
fi

[[ -x "${CARGO_BIN}" ]] || fail "cargo not found at ${CARGO_BIN}"

if ! "${CARGO_BIN}" "+${TOOLCHAIN}" --version >/dev/null 2>&1; then
	fail "Rust toolchain '${TOOLCHAIN}' is not installed.
  Install the pinned BPF toolchain with:
    rustup toolchain install ${PINNED_TOOLCHAIN} --profile minimal --component rust-src"
fi
if [[ -x "${RUSTUP_BIN}" ]]; then
	"${RUSTUP_BIN}" component add rust-src --toolchain "${TOOLCHAIN}-x86_64-unknown-linux-gnu" >/dev/null 2>&1 || \
	"${RUSTUP_BIN}" component add rust-src --toolchain "${TOOLCHAIN}" >/dev/null 2>&1 || true
fi

# --- bpf-linker pin: check the exact binary cargo will execute (#20655). ---
# .cargo/config.toml sets `linker = "bpf-linker"` (PATH-resolved);
# prepend ~/.cargo/bin deterministically, canonicalize the resolved binary
# once, and symlink that exact file into SCRUBBED_CARGO_HOME/bin/bpf-linker
# (first on CARGO_ENV's PATH) so preflight, Cargo, and provenance always
# refer to the identical executable even when bpf-linker lives in a custom
# PATH directory or a competing version exists in a standard directory.
export PATH="${HOME}/.cargo/bin:${PATH}"
BPF_LINKER_BIN="$(command -v bpf-linker || true)"
[[ -n "${BPF_LINKER_BIN}" ]] || fail "bpf-linker not found on PATH.
  Install the pinned linker with:
    cargo install bpf-linker --version ${PINNED_BPF_LINKER_VERSION} --locked"
BPF_LINKER_REAL="$(readlink -f -- "${BPF_LINKER_BIN}" 2>/dev/null || true)"
if [[ -z "${BPF_LINKER_REAL}" ]]; then
	BPF_LINKER_REAL="$(cd "$(dirname -- "${BPF_LINKER_BIN}")" && printf '%s/%s\n' "$(pwd -P)" "$(basename -- "${BPF_LINKER_BIN}")")"
fi
[[ -n "${BPF_LINKER_REAL}" && -x "${BPF_LINKER_REAL}" ]] || fail "resolved bpf-linker is not executable: ${BPF_LINKER_BIN}"
BPF_LINKER_BIN="${BPF_LINKER_REAL}"
BPF_LINKER_VERSION="$("${BPF_LINKER_BIN}" --version 2>/dev/null | awk '{print $2; exit}')"
if [[ "${BPF_LINKER_VERSION}" != "${PINNED_BPF_LINKER_VERSION}" ]]; then
	fail "bpf-linker version drift: ${BPF_LINKER_BIN} is '${BPF_LINKER_VERSION}', pin is '${PINNED_BPF_LINKER_VERSION}'.
  Install the pinned linker with:
    cargo install bpf-linker --version ${PINNED_BPF_LINKER_VERSION} --locked --force"
fi

# Thread MAX_INTERFACES from the C header into the Rust build so
# BINDING_ARRAY_MAX_ENTRIES (and userspace_ingress_ifaces max_entries)
# stay locked to the same value as tx_ports' MAX_INTERFACES. Drift
# between these constants is the exact failure mode #814 is fixing.
MAX_INTERFACES="$(awk '/^#define MAX_INTERFACES /{print $3; exit}' "${REPO_ROOT}/bpf/headers/xpf_common.h")"
[[ -n "${MAX_INTERFACES}" ]] || fail "failed to parse MAX_INTERFACES from ${REPO_ROOT}/bpf/headers/xpf_common.h"
export MAX_INTERFACES
SHIM_BUILD_DIGEST="$("${GO_BIN}" -C "${REPO_ROOT}" run ./cmd/shim-manifest -repo-root "${REPO_ROOT}" -print-build-digest)" || \
	fail "failed to hash the shim build inputs"
[[ "${SHIM_BUILD_DIGEST}" =~ ^[0-9a-f]{64}$ ]] || fail "invalid shim build-input digest"

# --- Codegen-env scrub + provenance (#15218, residual #16657, #17729) ---
# Cargo honours far more than RUSTFLAGS: CARGO_* config/profile/target
# overrides, RUSTC/RUSTC_WRAPPER/RUSTDOC*, RUSTFLAGS, target-triple
# variables, and $CARGO_HOME config.toml/profile/linked config discovered
# from ancestors. Scrubbing two names therefore cannot make the ambient
# environment empty. Run cargo under env -i with an explicit allowlist,
# point CARGO_HOME at a recipe-owned empty directory (fresh mktemp: no
# config.toml), and force every repo-owned release profile/build target/
# linker setting with --config.
#
# #17729: Cargo discovers .cargo/config.toml from the current directory
# and its ancestors, independently of CARGO_HOME. Running from CRATE_DIR
# therefore let an unowned ancestor select rustc, wrappers, or rustflags
# without changing this digest. --config cannot robustly neutralize this:
# rustflags are merged arrays, and blanking build.rustc makes Cargo try to
# execute an empty compiler path (verified with real Cargo).
# Run from a fresh isolated directory with --manifest-path instead.
# Cargo's hierarchy is anchored at that cwd,
# not the manifest's directory. Canonicalize the cwd and reject any
# .cargo/config.toml or legacy .cargo/config from that directory to `/`;
# this proves Cargo cannot discover ambient hierarchical configuration
# even when TMPDIR is customized or contains Cargo config.
# We explicitly pass the crate-local build.target, build-std, and linker
# settings below because that config is intentionally not discovered.
# The codegen inputs are therefore exactly the command-line config and
# env -i allowlist already represented by the canonical digest; no
# untracked ancestor config input remains.
CODEGEN_ENV_DIGEST="$(printf 'CARGO_HOME=<repo-controlled-empty>\nCARGO_ENCODED_RUSTFLAGS=\nCARGO_PROFILE_RELEASE_CODEGEN_UNITS=\nCARGO_PROFILE_RELEASE_DEBUG=\nCARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=\nCARGO_PROFILE_RELEASE_INCREMENTAL=\nCARGO_PROFILE_RELEASE_LTO=\nCARGO_PROFILE_RELEASE_OPT_LEVEL=\nCARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=\nCARGO_PROFILE_RELEASE_PANIC=\nCARGO_PROFILE_RELEASE_STRIP=\nCARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER=\nCARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS=\nMAX_INTERFACES=%s\nRUSTC=\nRUSTC_WRAPPER=\nRUSTC_WORKSPACE_WRAPPER=\nRUSTDOCFLAGS=\nRUSTFLAGS=\nRUSTUP_TOOLCHAIN=%s\n' "${MAX_INTERFACES}" "${TOOLCHAIN}" | sha256sum | awk '{print $1}')"
[[ "${CODEGEN_ENV_DIGEST}" =~ ^[0-9a-f]{64}$ ]] || fail "failed to compute the codegen-env digest"
SCRUBBED_CARGO_HOME="$(mktemp -d -t xpf-cargo-home.XXXXXX)" || fail "failed to create scrubbed CARGO_HOME"
CARGO_BUILD_CWD=""
SHIMVERIFY=""
SHIMVERIFY_ATTESTATION=""
cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "${SHIMVERIFY}" ]]; then rm -f "${SHIMVERIFY}" || true; fi
    rm -rf "${SCRUBBED_CARGO_HOME:-}" "${CARGO_BUILD_CWD:-}" || true
    if [[ -n "${SHIMVERIFY_ATTESTATION}" ]]; then
        if [[ "$(id -u)" -eq 0 ]]; then
            rm -f "${SHIMVERIFY_ATTESTATION}" || true
        else
            sudo -n rm -f "${SHIMVERIFY_ATTESTATION}" 2>/dev/null || true
        fi
    fi
    return "${status}"
}
# Register cleanup before any further setup or cargo invocation, so an
# early failure cannot leak either fresh temporary directory.
trap cleanup EXIT
CARGO_BUILD_CWD="$(mktemp -d -t xpf-cargo-cwd.XXXXXX)" || fail "failed to create isolated cargo cwd"
CARGO_BUILD_CWD_REAL="$(cd "${CARGO_BUILD_CWD}" && pwd -P)" || fail "failed to canonicalize isolated cargo cwd"
CARGO_CONFIG_SCAN="${CARGO_BUILD_CWD_REAL}"
while :; do
    [[ ! -e "${CARGO_CONFIG_SCAN}/.cargo/config.toml" && ! -e "${CARGO_CONFIG_SCAN}/.cargo/config" ]] || \
        fail "isolated cargo cwd has an ancestor Cargo config: ${CARGO_CONFIG_SCAN}/.cargo"
    [[ "${CARGO_CONFIG_SCAN}" == "/" ]] && break
    CARGO_CONFIG_SCAN="${CARGO_CONFIG_SCAN%/*}"
    [[ -n "${CARGO_CONFIG_SCAN}" ]] || CARGO_CONFIG_SCAN="/"
done
CARGO_BUILD_CWD="${CARGO_BUILD_CWD_REAL}"
mkdir -p "${SCRUBBED_CARGO_HOME}/bin"
[[ -x "${SCRUBBED_CARGO_HOME}/bin/cargo" ]] || ln -s "${HOME}/.cargo/bin/cargo" "${SCRUBBED_CARGO_HOME}/bin/cargo" 2>/dev/null || true
[[ -x "${SCRUBBED_CARGO_HOME}/bin/rustc" ]] || ln -s "${HOME}/.rustup/toolchains/${TOOLCHAIN}-x86_64-unknown-linux-gnu/bin/rustc" "${SCRUBBED_CARGO_HOME}/bin/rustc" 2>/dev/null || true
[[ -x "${SCRUBBED_CARGO_HOME}/bin/rustdoc" ]] || ln -s "${HOME}/.rustup/toolchains/${TOOLCHAIN}-x86_64-unknown-linux-gnu/bin/rustdoc" "${SCRUBBED_CARGO_HOME}/bin/rustdoc" 2>/dev/null || true
ln -sf "${BPF_LINKER_BIN}" "${SCRUBBED_CARGO_HOME}/bin/bpf-linker"
SCRUBBED_CARGO_HOME_BIN="${SCRUBBED_CARGO_HOME}/bin"

CARGO_ENV=(env -i "PATH=${SCRUBBED_CARGO_HOME_BIN}:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin" "HOME=${HOME}" "CARGO_HOME=${SCRUBBED_CARGO_HOME}" "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" "MAX_INTERFACES=${MAX_INTERFACES}" "RUSTUP_HOME=${HOME}/.rustup" "RUSTUP_TOOLCHAIN=${TOOLCHAIN}" "TERM=${TERM:-dumb}")
SCRUBBED_BPF_LINKER_BIN="$("${CARGO_ENV[@]}" bash -c 'command -v bpf-linker' || true)"
SCRUBBED_BPF_LINKER_REAL="$(readlink -f -- "${SCRUBBED_BPF_LINKER_BIN}" 2>/dev/null || true)"
[[ -n "${SCRUBBED_BPF_LINKER_BIN}" && "${SCRUBBED_BPF_LINKER_REAL}" == "${BPF_LINKER_BIN}" ]] || \
	fail "scrubbed Cargo PATH resolved bpf-linker to '${SCRUBBED_BPF_LINKER_BIN}' (real '${SCRUBBED_BPF_LINKER_REAL}'), expected '${BPF_LINKER_BIN}'"
BPF_LINKER_VERSION="$("${CARGO_ENV[@]}" "${SCRUBBED_BPF_LINKER_BIN}" --version 2>/dev/null | awk '{print $2; exit}')"
if [[ "${BPF_LINKER_VERSION}" != "${PINNED_BPF_LINKER_VERSION}" ]]; then
	fail "bpf-linker version drift under scrubbed build env: ${SCRUBBED_BPF_LINKER_BIN} (${BPF_LINKER_BIN}) is '${BPF_LINKER_VERSION}', pin is '${PINNED_BPF_LINKER_VERSION}'.
  Install the pinned linker with:
    cargo install bpf-linker --version ${PINNED_BPF_LINKER_VERSION} --locked --force"
fi
(
    cd "${CARGO_BUILD_CWD}"
    "${CARGO_ENV[@]}" "${CARGO_BIN}" "+${TOOLCHAIN}" build --release -Z trim-paths --manifest-path "${CRATE_DIR}/Cargo.toml" --config 'build.target="bpfel-unknown-none"' --config 'unstable.build-std=["core"]' --config 'profile.release.codegen-units=1' --config 'profile.release.debug=2' --config 'profile.release.debug-assertions=false' --config 'profile.release.incremental=false' --config 'profile.release.lto=false' --config 'profile.release.opt-level=3' --config 'profile.release.overflow-checks=false' --config 'profile.release.panic="unwind"' --config 'profile.release.strip=false' --config 'profile.release.trim-paths="all"' --config 'target.bpfel-unknown-none.linker="bpf-linker"' --config 'target.bpfel-unknown-none.rustflags=["-C","link-arg=--btf","-C","link-arg=--disable-memory-builtins","-C","link-arg=--disable-expand-memcpy-in-order"]'
)
[[ -f "${CANDIDATE}" ]] || fail "cargo build did not produce ${CANDIDATE}"
# #18324: strip unused .debug_* / .rel.debug_* DWARF sections before verifier
# hashing while keeping .BTF / .BTF.ext intact. Guarded on ELF magic so stub
# non-ELF candidates in build-recipe unit tests still exercise run_verifier.
if [[ "$(head -c 4 "${CANDIDATE}" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]]; then
    OBJCOPY_BIN="$(command -v llvm-objcopy || command -v objcopy || true)"
    [[ -n "${OBJCOPY_BIN}" ]] || fail "llvm-objcopy (or objcopy) not found on PATH; required to strip unused .debug_* sections"
    "${OBJCOPY_BIN}" --remove-section='.debug_*' --remove-section='.rel.debug_*' "${CANDIDATE}" || \
        fail "failed to strip .debug_* DWARF sections from ${CANDIDATE}"
fi

# --- VERIFY-THEN-INSTALL: the kernel verifier gates the install. ---
# Static checks cannot substitute: the 2026-06-10 incident objects
# differed by 7 static insns; the blowup was the verifier state walk.
SHIMVERIFY="$(mktemp -t shimverify.XXXXXX)"
(
	cd "${REPO_ROOT}"
	"${GO_BIN}" build -o "${SHIMVERIFY}" ./cmd/shimverify
) || fail "failed to build cmd/shimverify"

# #18966: capture the attestation directory BEFORE the sudo hop, the
# same explicit threading the XPF_SHIM_* provenance vars use below.
# sudo scrubs TMPDIR from the environment, so a bare `mktemp -t` in the
# sudo arm always resolved the template against /tmp no matter what the
# Makefile exported (#14833 pins TMPDIR to /var/worktrees/.cache/tmpdir
# precisely so build scratch never lands on /tmp). On a /tmp-full box
# the attestation was created there and shimverify's verdict write
# failed with ENOSPC, so `make generate-userspace-xdp` died at the
# verifier gate. Both arms now pass this directory to mktemp explicitly
# (`-p` carries it across the sudo hop as argv, not env). Default to
# /tmp per the old `mktemp -t` semantics only when the caller exports
# no TMPDIR.
ATTESTATION_TMPDIR="${TMPDIR:-/tmp}"

run_verifier() {
	# XPF_SHIM_ALLOW_LOW_HEADROOM (#4555) must survive the sudo hop —
	# sudo scrubs the environment, so pass it explicitly via `env` or the
	# documented override silently does nothing.
	local allow_low="${XPF_SHIM_ALLOW_LOW_HEADROOM:-0}"
	if [[ "$(id -u)" -eq 0 ]]; then
		SHIMVERIFY_ATTESTATION="$(mktemp -p "${ATTESTATION_TMPDIR}" shimverify-attestation.XXXXXX)" || return 1
		XPF_SHIM_ALLOW_LOW_HEADROOM="${allow_low}" XPF_SHIM_BUILD_DIGEST="${SHIM_BUILD_DIGEST}" XPF_SHIM_TOOLCHAIN="${TOOLCHAIN}" XPF_SHIM_PINNED="${PINNED_BIT}" XPF_SHIM_BPF_LINKER="${BPF_LINKER_VERSION}" XPF_SHIM_CODEGEN_ENV_DIGEST="${CODEGEN_ENV_DIGEST}" "${SHIMVERIFY}" "${CANDIDATE}" --gate-verdict "${SHIMVERIFY_ATTESTATION}"
	elif sudo -n true 2>/dev/null; then
		SHIMVERIFY_ATTESTATION="$(sudo -n mktemp -p "${ATTESTATION_TMPDIR}" shimverify-attestation.XXXXXX)" || return 99
		sudo -n chmod 0644 "${SHIMVERIFY_ATTESTATION}" || return 99
		sudo -n env "XPF_SHIM_ALLOW_LOW_HEADROOM=${allow_low}" "XPF_SHIM_BUILD_DIGEST=${SHIM_BUILD_DIGEST}" "XPF_SHIM_TOOLCHAIN=${TOOLCHAIN}" "XPF_SHIM_PINNED=${PINNED_BIT}" "XPF_SHIM_BPF_LINKER=${BPF_LINKER_VERSION}" "XPF_SHIM_CODEGEN_ENV_DIGEST=${CODEGEN_ENV_DIGEST}" "${SHIMVERIFY}" "${CANDIDATE}" --gate-verdict "${SHIMVERIFY_ATTESTATION}"
	else
		return 99
	fi
}

set +e
run_verifier
VERIFY_RC=$?
set -e
# #4555/#6923: how the install line below describes the gate. Only rc=0 is a
# measured PASS; rc=6 installed because the operator suppressed the floor, and
# saying "PASS" for it prints the one word an operator greps for to confirm the
# gate was satisfied. The warning on stderr is not enough: stdout and stderr are
# routinely read apart (CI log panes, `2>/dev/null`), so the verdict has to be
# correct in the line that carries it.
VERIFY_VERDICT="verifier PASS"
case "${VERIFY_RC}" in
0) ;;
6)
	VERIFY_VERDICT="verifier headroom gate OVERRIDDEN (XPF_SHIM_ALLOW_LOW_HEADROOM=1), NOT a measured pass"
	# #4555: the headroom gate was OVERRIDDEN. Install (the operator asked
	# for it) but never silently: a distinct code exists so this is
	# distinguishable from a measured PASS without reading stderr.
	echo "build-userspace-xdp.sh: WARNING: installing ${OUT_FILE} with the #4555 headroom gate
  OVERRIDDEN via XPF_SHIM_ALLOW_LOW_HEADROOM=1. See the shimverify banner above for which
  condition was suppressed. This object ships without a satisfied headroom check." >&2 ;;
99)
	fail "cannot run the BPF verifier gate (need root or passwordless sudo).
  The candidate object was built at:
    ${CANDIDATE}
  None of the three lockstep shim artifacts were updated:
    - ${OUT_FILE}
    - ${SCRIPT_DIR}/userspace_xdp_gate_verdict.json
    - ${SCRIPT_DIR}/userspace_xdp_manifest.json
  Do NOT copy ${CANDIDATE} over ${OUT_FILE} manually: an object-only install
  leaves the gate verdict and freshness manifest out of lockstep and fails
  TestUserspaceXDPShimObjectMatchesSourceManifest.
  Re-run 'make generate-userspace-xdp' (or 'pkg/dataplane/build-userspace-xdp.sh')
  in an environment with root or passwordless sudo so verification, verdict
  attestation, object install, and manifest refresh all run together." ;;
3)
	fail "kernel verifier REJECTED the candidate object — the tracked ${OUT_FILE} was NOT updated.
  This is the #1864 failure mode (toolchain codegen drift). Do not commit or deploy.
  Pinned toolchain: ${PINNED_TOOLCHAIN}; this build used: ${TOOLCHAIN}." ;;
4)
	fail "the candidate LOADS but is below the #4555 verifier-headroom floor — the tracked
  ${OUT_FILE} was NOT updated. See the shimverify message above for the measured
  numbers. This is the early-warning tripwire, not a kernel rejection: the shim
  previously reached 0.92% headroom with every gate green, and the next edit to its
  parsing paths then hit the 1M processed-insn wall. Reduce verifier cost, or re-run
  with XPF_SHIM_ALLOW_LOW_HEADROOM=1 to install anyway with the risk understood." ;;
5)
	fail "the candidate LOADS but its verifier headroom could NOT be measured — the tracked
  ${OUT_FILE} was NOT updated. This kernel's verifier log carried no
  'processed N insns (limit M)' line, so the #4555 floor could not be applied and how
  close this object sits to the 1M wall is UNKNOWN. Unmeasurable is refused on purpose:
  a gate that switches itself off when the log format changes is exactly how the shim
  crept to 0.92% headroom unnoticed in the first place. If this kernel genuinely reports
  differently, re-run with XPF_SHIM_ALLOW_LOW_HEADROOM=1 — an explicit acknowledgement
  that the object shipped unmeasured." ;;
*)
	fail "shimverify failed (rc=${VERIFY_RC}) — the tracked ${OUT_FILE} was NOT updated." ;;
esac

if [[ "${UNPINNED}" -eq 1 && "${XPF_SHIM_ALLOW_UNPINNED_INSTALL:-0}" != "1" ]]; then
	fail "refusing to install an object built with unpinned toolchain '${TOOLCHAIN}' (pin: '${PINNED_TOOLCHAIN}').
  The verified candidate remains at ${CANDIDATE}.
  Set XPF_SHIM_ALLOW_UNPINNED_INSTALL=1 to install anyway (do NOT commit such an object:
  its verdict records pinned=false, so the freshness gate
  (TestUserspaceXDPShimObjectMatchesSourceManifest) and the release
  retention gate (scripts/dist/retain_shim_verdict.py) reject it)."
fi

if [[ "${UNPINNED}" -eq 1 ]]; then
	echo "build-userspace-xdp.sh: WARNING: installing ${OUT_FILE} with UNPINNED toolchain '${TOOLCHAIN}' (pin: '${PINNED_TOOLCHAIN}').
  The gate verdict records pinned=false: the freshness gate and the release
  retention gate will reject this object. Do NOT commit it." >&2
	VERIFY_VERDICT="${VERIFY_VERDICT}, provenance UNPINNED (toolchain ${TOOLCHAIN}, NOT the pin) — NOT a pinned build"
fi

# Install the verifier's attestation beside the candidate object. Its hash
# binds the verdict to the object bytes installed immediately after it.
install -m 0644 "${CANDIDATE}" "${OUT_FILE}"
install -m 0644 "${SHIMVERIFY_ATTESTATION}" "${SCRIPT_DIR}/userspace_xdp_gate_verdict.json"
echo "build-userspace-xdp.sh: ${VERIFY_VERDICT} — installed ${OUT_FILE} (toolchain ${TOOLCHAIN}, bpf-linker ${BPF_LINKER_VERSION})"

# --- Refresh the source→object freshness manifest (#4977). ---
# `make build` never runs `make generate`, and `make test` never
# rebuilds the shim, so a logic-only edit to userspace-xdp/** that is
# not regenerated would ship this now-stale object silently. Immediately
# after the verified install (so it stays in LOCKSTEP with the object it
# describes), re-hash every freshness-relevant build input plus the
# tracked object into pkg/dataplane/userspace_xdp_manifest.json;
# TestUserspaceXDPShimObjectMatchesSourceManifest fails when the working
# tree drifts from this manifest, directing the operator back to
# `make generate`.
(
	cd "${REPO_ROOT}"
	"${GO_BIN}" run ./cmd/shim-manifest -repo-root .
) || fail "failed to refresh the shim freshness manifest (cmd/shim-manifest)"
echo "build-userspace-xdp.sh: refreshed pkg/dataplane/userspace_xdp_manifest.json (#4977)"
