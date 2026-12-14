#!/usr/bin/env bash
# #19427: hermetic regression selftest for cross-worktree xpf-userspace-dp
# isolation and source-identity binding across Makefile, dp-cargo.sh,
# build-helper.sh, userspace-dp/build.rs, debian/rules, deploy-lib.sh,
# and scripts/dist/build-apt-repo.sh.
#
# Cells:
#   1. Makefile default CARGO_TARGET_DIR isolates sibling worktrees under
#      /var/worktrees/.cache/wt-cargo/<id> while honoring explicit overrides.
#   2. userspace-dp/build.rs emits relative Cargo.lock rerun-if-changed and
#      embeds XPF_DP_SOURCE_STAMP via rerun-if-env-changed.
#   3. dp-source-stamp.sh detects content edits even with older mtimes and
#      fails closed on unreadable inputs.
#   4. Real Cargo 1.98.1 2-worktree sequential older-mtime test:
#      - 4P positive control: raw cargo sharing CARGO_TARGET_DIR contaminates A
#        with B's binary.
#      - 4F fixed path: build-helper.sh + dp-cargo.sh sharing CARGO_TARGET_DIR
#        produces distinct, verified A and B binaries.
#      - 4I warm incremental rebuild in same worktree does not recompile.
#      - 4M same-worktree edit with older mtime forces rebuild and updates stamp.
#   5. Real Cargo 1.98.1 2-worktree CONCURRENT builds sharing CARGO_TARGET_DIR
#      never clobber or cross-contaminate either worktree's installed binary.
#   6. build-helper.sh --verify rejects a foreign binary and accepts own binary.
#   7. Packaging/deploy/repo gates: debian/rules verifies helper stamp and
#      records X-Xpf-Helper-Source-Stamp; deploy_select_deb_for_checkout and
#      scripts/dist/build-apt-repo.sh refuse missing or mismatched stamps.
#   8. #19678 cross-target builds: CARGO_BUILD_TARGET stages from
#      <target-dir>/<triple>/release/xpf-userspace-dp without falling back to
#      native release/, passes --target on owner-switch clean, and verifies
#      ELF e_machine + embedded source-stamp without executing foreign binaries.
set -uo pipefail

# shellcheck disable=SC1007
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1007
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

if [[ -z "${TMPDIR:-}" ]]; then mkdir -p /var/worktrees/.cache/tmpdir; fi
WORK=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-deb-cargo-isolation-19427.XXXXXX") \
	|| { echo "FATAL: cannot create work dir under ${TMPDIR:-/var/worktrees/.cache/tmpdir}" >&2; exit 2; }
[[ -n "$WORK" && -d "$WORK" ]] || { echo "FATAL: work dir not created: '$WORK'" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

# ── Cell 1: per-worktree default CARGO_TARGET_DIR ────────────────────────────
cell1_default_target_dir() {
	local shim="$WORK/c1-shim" wtA="$WORK/c1-wtA" wtB="$WORK/c1-wtB"
	mkdir -p "$shim" "$wtA/userspace-dp" "$wtB/userspace-dp" "$wtA/scripts/image" "$wtB/scripts/image"
	printf '#!/bin/sh\nexit 0\n' >"$shim/mkdir"
	chmod +x "$shim/mkdir"
	cp "$ROOT/Makefile" "$wtA/Makefile"
	cp "$ROOT/Makefile" "$wtB/Makefile"
	cp -a "$ROOT/userspace-dp/build_support" "$wtA/userspace-dp/build_support"
	cp -a "$ROOT/userspace-dp/build_support" "$wtB/userspace-dp/build_support"
	cp "$ROOT/scripts/image/validate-build-metadata.py" "$wtA/scripts/image/validate-build-metadata.py"
	cp "$ROOT/scripts/image/validate-build-metadata.py" "$wtB/scripts/image/validate-build-metadata.py"

	local ctd_a ctd_b ctd_custom
	ctd_a=$(cd "$wtA" && env -u CARGO_TARGET_DIR -u MAKEFLAGS -u MFLAGS \
		PATH="$shim:$PATH" TMPDIR="$shim" GOCACHE="$shim" GOTMPDIR="$shim" \
		make -s --no-print-directory --eval 'xpf-print-ctd: ; @echo $(CARGO_TARGET_DIR)' xpf-print-ctd 2>/dev/null || true)
	ctd_b=$(cd "$wtB" && env -u CARGO_TARGET_DIR -u MAKEFLAGS -u MFLAGS \
		PATH="$shim:$PATH" TMPDIR="$shim" GOCACHE="$shim" GOTMPDIR="$shim" \
		make -s --no-print-directory --eval 'xpf-print-ctd: ; @echo $(CARGO_TARGET_DIR)' xpf-print-ctd 2>/dev/null || true)
	ctd_custom=$(cd "$wtA" && env -u MAKEFLAGS -u MFLAGS \
		CARGO_TARGET_DIR="$WORK/custom-target" \
		PATH="$shim:$PATH" TMPDIR="$shim" GOCACHE="$shim" GOTMPDIR="$shim" \
		make -s --no-print-directory --eval 'xpf-print-ctd: ; @echo $(CARGO_TARGET_DIR)' xpf-print-ctd 2>/dev/null || true)

	if [[ "$ctd_a" == /var/worktrees/.cache/wt-cargo/* && "$ctd_b" == /var/worktrees/.cache/wt-cargo/* && \
		"$ctd_a" != "$ctd_b" && "$ctd_a" != "/var/worktrees/.cache/cargo" ]]; then
		ok "1a per-worktree default CARGO_TARGET_DIR isolates wtA ($ctd_a) from wtB ($ctd_b)"
	else
		bad "1a per-worktree default CARGO_TARGET_DIR not isolated: wtA='$ctd_a' wtB='$ctd_b'"
	fi

	if [[ "$ctd_custom" == "$WORK/custom-target" ]]; then
		ok "1b explicit caller CARGO_TARGET_DIR override wins"
	else
		bad "1b explicit caller CARGO_TARGET_DIR override failed: got '$ctd_custom'"
	fi
}

# ── Cell 2: userspace-dp/build.rs static invariants ──────────────────────────
cell2_build_rs_invariants() {
	local brs="$ROOT/userspace-dp/build.rs"
	if grep -qF 'println!("cargo:rerun-if-changed=Cargo.lock");' "$brs" && \
		! grep -qF 'println!("cargo:rerun-if-changed={}", lock_path.display());' "$brs"; then
		ok "2a userspace-dp/build.rs emits package-relative cargo:rerun-if-changed=Cargo.lock"
	else
		bad "2a userspace-dp/build.rs still emits absolute Cargo.lock rerun-if-changed path"
	fi

	if grep -qF 'println!("cargo:rerun-if-env-changed=XPF_DP_SOURCE_STAMP");' "$brs" && \
		grep -qF 'println!("cargo:rustc-env=XPF_DP_SOURCE_STAMP=' "$brs"; then
		ok "2b userspace-dp/build.rs tracks and embeds XPF_DP_SOURCE_STAMP"
	else
		bad "2b userspace-dp/build.rs missing XPF_DP_SOURCE_STAMP tracking/embedding"
	fi
}

# ── Helper: create minimal fixture worktree for dp-source-stamp / cargo cells ─
make_dp_fixture() {
	local dir="$1" label="$2"
	mkdir -p "$dir/userspace-dp/src" "$dir/userspace-dp/csrc" "$dir/userspace-dp/build_support"
	cp -a "$ROOT/userspace-dp/build_support/." "$dir/userspace-dp/build_support/"
	cp "$ROOT/userspace-dp/rust-toolchain.toml" "$dir/userspace-dp/rust-toolchain.toml"
	# Hermetic linked-libs-stamp.sh stub so offline fixture needs no host libxdp.a
	cat >"$dir/userspace-dp/build_support/linked-libs-stamp.sh" <<'EOF'
#!/bin/sh
printf '0123456789abcdef0123456789abcdef\n'
EOF
	chmod +x "$dir/userspace-dp/build_support/linked-libs-stamp.sh"

	cat >"$dir/userspace-dp/Cargo.toml" <<'EOF'
[package]
name = "xpf-userspace-dp"
version = "0.1.0"
edition = "2024"
EOF
	cat >"$dir/userspace-dp/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "xpf-userspace-dp"
version = "0.1.0"
EOF
	cat >"$dir/userspace-dp/csrc/xsk_bridge.c" <<EOF
/* fixture csrc $label */
int xpf_fixture_dummy(void) { return 0; }
EOF
	cat >"$dir/userspace-dp/build.rs" <<'EOF'
use std::env;
fn main() {
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=csrc/xsk_bridge.c");
    println!("cargo:rerun-if-env-changed=XPF_DP_SOURCE_STAMP");
    let stamp = env::var("XPF_DP_SOURCE_STAMP")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unverified-direct-cargo".to_string());
    println!("cargo:rustc-env=XPF_DP_SOURCE_STAMP={stamp}");
}
EOF
	cat >"$dir/userspace-dp/src/main.rs" <<EOF
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version" {
        println!(
            "xpf-userspace-dp source-stamp={} fixture={}",
            env!("XPF_DP_SOURCE_STAMP"),
            "$label"
        );
        return;
    }
    println!("$label");
}
EOF
}

# ── Cell 3: dp-source-stamp.sh content sensitivity & fail-closed behavior ────
cell3_source_stamp() {
	local helper="$ROOT/userspace-dp/build_support/dp-source-stamp.sh"
	if [[ ! -x "$helper" ]]; then
		bad "3 dp-source-stamp.sh missing or not executable: $helper"
		return
	fi
	local f1="$WORK/c3-a" f2="$WORK/c3-b"
	make_dp_fixture "$f1" "SAME"
	make_dp_fixture "$f2" "SAME"

	local s1 s2 s3 s4 s5
	s1=$(sh "$helper" "$f1/userspace-dp" 2>&1) || { bad "3a stamp f1 failed: $s1"; return; }
	s2=$(sh "$helper" "$f2/userspace-dp" 2>&1) || { bad "3a stamp f2 failed: $s2"; return; }
	if [[ "$s1" =~ ^[0-9a-f]{32}$ && "$s1" == "$s2" ]]; then
		ok "3a dp-source-stamp.sh produces deterministic 32-hex stamp ($s1)"
	else
		bad "3a dp-source-stamp.sh mismatch or bad format: s1='$s1' s2='$s2'"
	fi

	# Edit src/main.rs with an OLDER mtime -> stamp must change.
	printf '// older-mtime edit\n' >>"$f1/userspace-dp/src/main.rs"
	touch -d "2020-01-01 00:00:00 UTC" "$f1/userspace-dp/src/main.rs"
	s3=$(sh "$helper" "$f1/userspace-dp")
	if [[ "$s3" != "$s1" ]]; then
		ok "3b dp-source-stamp.sh changes on src edit even with older mtime"
	else
		bad "3b dp-source-stamp.sh did not change on older-mtime src edit"
	fi

	# Edit csrc/ -> stamp must change.
	printf '/* edit */\n' >>"$f1/userspace-dp/csrc/xsk_bridge.c"
	s4=$(sh "$helper" "$f1/userspace-dp")
	if [[ "$s4" != "$s3" ]]; then
		ok "3c dp-source-stamp.sh changes on csrc edit"
	else
		bad "3c dp-source-stamp.sh did not change on csrc edit"
	fi

	# Edit build.rs -> stamp must change.
	printf '// build.rs edit\n' >>"$f1/userspace-dp/build.rs"
	s5=$(sh "$helper" "$f1/userspace-dp")
	if [[ "$s5" != "$s4" ]]; then
		ok "3d dp-source-stamp.sh changes on build.rs edit"
	else
		bad "3d dp-source-stamp.sh did not change on build.rs edit"
	fi

	# Missing required file -> fails closed.
	rm -f "$f2/userspace-dp/Cargo.lock"
	if sh "$helper" "$f2/userspace-dp" >/dev/null 2>&1; then
		bad "3e dp-source-stamp.sh succeeded despite missing Cargo.lock"
	else
		ok "3e dp-source-stamp.sh fails closed on missing Cargo.lock"
	fi

	# Symlink under src/ -> fails closed (cannot escape hashing).
	ln -s /etc/hosts "$f1/userspace-dp/src/linked.rs"
	if sh "$helper" "$f1/userspace-dp" >/dev/null 2>&1; then
		bad "3f dp-source-stamp.sh succeeded despite symlinked source under src/"
	else
		ok "3f dp-source-stamp.sh fails closed on symlink under src/"
	fi
	rm -f "$f1/userspace-dp/src/linked.rs"
}

# ── Cells 4, 5, 6: Real Cargo 1.98.1 2-worktree sequential & concurrent tests ─
cells456_real_cargo() {
	local cargo_bin="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"
	local pin
	if [[ ! -x "$cargo_bin" ]]; then
		echo "SKIP: cells 4-6 (cargo not found at $cargo_bin)"
		return
	fi
	pin=$(sh "$ROOT/userspace-dp/build_support/dp-toolchain.sh" "$ROOT/userspace-dp/rust-toolchain.toml" "$cargo_bin" 2>/dev/null || true)
	if [[ -z "$pin" ]]; then
		echo "SKIP: cells 4-6 (pinned rustup toolchain not usable via $cargo_bin)"
		return
	fi
	if [[ ! -x "$ROOT/userspace-dp/build_support/build-helper.sh" ]]; then
		bad "4-6 build-helper.sh missing or not executable"
		return
	fi

	local wtA="$WORK/c4-wtA" wtB="$WORK/c4-wtB"
	make_dp_fixture "$wtA" "WORKTREE_A"
	make_dp_fixture "$wtB" "WORKTREE_B"

	# Age wtA's files well before wtB's build time.
	find "$wtA/userspace-dp" -type f -exec touch -d "2025-01-01 00:00:00 UTC" {} +

	# 4P: positive control — raw cargo +pin sharing one target dir contaminates wtA.
	local raw_target="$WORK/c4-raw-target"
	mkdir -p "$raw_target"
	if ! CARGO_TARGET_DIR="$raw_target" "$cargo_bin" "+$pin" build --offline --locked --manifest-path "$wtB/userspace-dp/Cargo.toml" --release >/dev/null 2>&1; then
		bad "4P positive control: raw cargo build of wtB failed"
		return
	fi
	cp "$raw_target/release/xpf-userspace-dp" "$WORK/raw-binB"
	if ! CARGO_TARGET_DIR="$raw_target" "$cargo_bin" "+$pin" build --offline --locked --manifest-path "$wtA/userspace-dp/Cargo.toml" --release >/dev/null 2>&1; then
		bad "4P positive control: raw cargo build of wtA failed"
		return
	fi
	cp "$raw_target/release/xpf-userspace-dp" "$WORK/raw-binA"
	local raw_out_a raw_sha_a raw_sha_b
	raw_out_a=$("$WORK/raw-binA")
	raw_sha_a=$(sha256sum "$WORK/raw-binA" | awk '{print $1}')
	raw_sha_b=$(sha256sum "$WORK/raw-binB" | awk '{print $1}')
	if [[ "$raw_out_a" == "WORKTREE_B" && "$raw_sha_a" == "$raw_sha_b" ]]; then
		ok "4P positive control: raw cargo +$pin sharing CARGO_TARGET_DIR contaminates older-mtime wtA with wtB ($raw_sha_a)"
	else
		bad "4P positive control did not reproduce Cargo cross-worktree contamination: raw_out_a='$raw_out_a' shaA='$raw_sha_a' shaB='$raw_sha_b'"
	fi

	# 4F: fixed path — build-helper.sh sharing ONE target dir produces distinct, verified binaries.
	local shared_target="$WORK/c4-shared-target"
	mkdir -p "$shared_target"
	local stampA stampB
	stampA=$(sh "$wtA/userspace-dp/build_support/dp-source-stamp.sh" "$wtA/userspace-dp")
	stampB=$(sh "$wtB/userspace-dp/build_support/dp-source-stamp.sh" "$wtB/userspace-dp")

	if ! CARGO="$cargo_bin" CARGO_NET_OFFLINE=true sh "$wtB/userspace-dp/build_support/build-helper.sh" "$shared_target" "$wtB/xpf-userspace-dp" >"$WORK/c4-b.log" 2>&1; then
		bad "4F build-helper.sh failed for wtB: $(tail -10 "$WORK/c4-b.log")"
		return
	fi
	# Ensure wtA mtimes remain older than wtB's build!
	find "$wtA/userspace-dp" -type f -exec touch -d "2025-01-01 00:00:00 UTC" {} +
	if ! CARGO="$cargo_bin" CARGO_NET_OFFLINE=true sh "$wtA/userspace-dp/build_support/build-helper.sh" "$shared_target" "$wtA/xpf-userspace-dp" >"$WORK/c4-a.log" 2>&1; then
		bad "4F build-helper.sh failed for wtA: $(tail -10 "$WORK/c4-a.log")"
		return
	fi

	local outA outB verA verB shaA shaB
	outA=$("$wtA/xpf-userspace-dp")
	outB=$("$wtB/xpf-userspace-dp")
	verA=$("$wtA/xpf-userspace-dp" --version)
	verB=$("$wtB/xpf-userspace-dp" --version)
	shaA=$(sha256sum "$wtA/xpf-userspace-dp" | awk '{print $1}')
	shaB=$(sha256sum "$wtB/xpf-userspace-dp" | awk '{print $1}')
	if [[ "$outA" == "WORKTREE_A" && "$outB" == "WORKTREE_B" && "$shaA" != "$shaB" && \
		"$verA" == *"source-stamp=$stampA"* && "$verB" == *"source-stamp=$stampB"* ]]; then
		ok "4F sequential older-mtime wtA after wtB in shared CARGO_TARGET_DIR builds clean wtA ($stampA) != wtB ($stampB)"
	else
		bad "4F sequential shared-target build failed: outA='$outA' outB='$outB' verA='$verA' verB='$verB'"
	fi

	# 4I: warm incremental rebuild in same worktree (wtA) must NOT recompile xpf-userspace-dp.
	if CARGO="$cargo_bin" CARGO_NET_OFFLINE=true sh "$wtA/userspace-dp/build_support/build-helper.sh" "$shared_target" "$wtA/xpf-userspace-dp" >"$WORK/c4-inc.log" 2>&1 && \
		! grep -q 'Compiling xpf-userspace-dp' "$WORK/c4-inc.log"; then
		ok "4I warm same-worktree rebuild skips recompilation"
	else
		bad "4I warm same-worktree rebuild unexpectedly recompiled: $(cat "$WORK/c4-inc.log")"
	fi

	# 4M: same-worktree source edit with OLDER mtime forces rebuild and updates embedded stamp.
	sed -i 's/WORKTREE_A/WORKTREE_A_V2/g' "$wtA/userspace-dp/src/main.rs"
	touch -d "2024-01-01 00:00:00 UTC" "$wtA/userspace-dp/src/main.rs"
	local stampA2
	stampA2=$(sh "$wtA/userspace-dp/build_support/dp-source-stamp.sh" "$wtA/userspace-dp")
	if CARGO="$cargo_bin" CARGO_NET_OFFLINE=true sh "$wtA/userspace-dp/build_support/build-helper.sh" "$shared_target" "$wtA/xpf-userspace-dp" >"$WORK/c4-m.log" 2>&1 && \
		[[ "$("$wtA/xpf-userspace-dp")" == "WORKTREE_A_V2" && "$("$wtA/xpf-userspace-dp" --version)" == *"source-stamp=$stampA2"* ]]; then
		ok "4M same-worktree edit with older mtime forces rebuild and updates stamp ($stampA2)"
	else
		bad "4M same-worktree older-mtime edit failed: out='$("$wtA/xpf-userspace-dp" 2>/dev/null)' ver='$("$wtA/xpf-userspace-dp" --version 2>/dev/null)'"
	fi

	# 5: CONCURRENT builds from wtA and wtB sharing ONE CARGO_TARGET_DIR (3 rounds).
	local conc_target="$WORK/c5-conc-target"
	mkdir -p "$conc_target"
	local round conc_ok=1
	for round in 1 2 3; do
		CARGO="$cargo_bin" CARGO_NET_OFFLINE=true sh "$wtA/userspace-dp/build_support/build-helper.sh" "$conc_target" "$wtA/xpf-userspace-dp" >"$WORK/c5-a-$round.log" 2>&1 &
		local pidA=$!
		CARGO="$cargo_bin" CARGO_NET_OFFLINE=true sh "$wtB/userspace-dp/build_support/build-helper.sh" "$conc_target" "$wtB/xpf-userspace-dp" >"$WORK/c5-b-$round.log" 2>&1 &
		local pidB=$!
		local rcA=0 rcB=0
		wait "$pidA" || rcA=$?
		wait "$pidB" || rcB=$?
		if (( rcA != 0 || rcB != 0 )) || \
			[[ "$("$wtA/xpf-userspace-dp")" != "WORKTREE_A_V2" ]] || \
			[[ "$("$wtB/xpf-userspace-dp")" != "WORKTREE_B" ]] || \
			[[ "$("$wtA/xpf-userspace-dp" --version)" != *"source-stamp=$stampA2"* ]] || \
			[[ "$("$wtB/xpf-userspace-dp" --version)" != *"source-stamp=$stampB"* ]]; then
			bad "5 concurrent round $round failed (rcA=$rcA rcB=$rcB outA='$("$wtA/xpf-userspace-dp" 2>/dev/null)' outB='$("$wtB/xpf-userspace-dp" 2>/dev/null)')"
			conc_ok=0
			break
		fi
	done
	if (( conc_ok )); then
		ok "5 concurrent 2-worktree builds sharing CARGO_TARGET_DIR (3 rounds) produced clean, verified A and B binaries"
	fi

	# 6: build-helper.sh --verify accepts own binary, rejects foreign binary,
	#    and normalizes bare filenames (never resolves a Trojan binary via $PATH).
	if sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$wtA/xpf-userspace-dp" >/dev/null 2>&1; then
		ok "6a build-helper.sh --verify accepts matching helper binary"
	else
		bad "6a build-helper.sh --verify rejected matching helper binary"
	fi
	if sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$wtB/xpf-userspace-dp" >"$WORK/c6-bad.log" 2>&1; then
		bad "6b build-helper.sh --verify accepted foreign helper binary"
	else
		ok "6b build-helper.sh --verify refuses foreign helper binary"
	fi
	local path_trap="$WORK/c6-path-trap"
	mkdir -p "$path_trap"
	cp "$wtA/xpf-userspace-dp" "$path_trap/xpf-userspace-dp"
	# In wtB's dir (which holds wtB's binary), `--verify xpf-userspace-dp` from
	# wtA's script MUST inspect ./xpf-userspace-dp (wtB's -> mismatch) and NEVER
	# resolve $path_trap/xpf-userspace-dp (wtA's -> false pass) via PATH.
	if (cd "$wtB" && PATH="$path_trap:$PATH" sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify xpf-userspace-dp >/dev/null 2>&1); then
		bad "6c build-helper.sh --verify resolved bare filename via PATH instead of ./"
	else
		ok "6c build-helper.sh --verify normalizes bare filename to ./ (no PATH lookup)"
	fi
}

# ── Cell 7: debian/rules + deploy-lib.sh + build-apt-repo.sh gates ───────────
cell7_packaging_and_deploy_gates() {
	if grep -q 'build-helper.sh --verify ./xpf-userspace-dp' "$ROOT/debian/rules" && \
		grep -q 'build-helper.sh --verify debian/xpf\$(STAGED)/xpf-userspace-dp' "$ROOT/debian/rules" && \
		grep -q 'X-Xpf-Helper-Source-Stamp=' "$ROOT/debian/rules"; then
		ok "7a debian/rules verifies helper stamp at install + pre-gencontrol and records X-Xpf-Helper-Source-Stamp"
	else
		bad "7a debian/rules missing helper verification or X-Xpf-Helper-Source-Stamp gencontrol field"
	fi

	if ! command -v dpkg-deb >/dev/null 2>&1; then
		echo "SKIP: cells 7b-7c (dpkg-deb unavailable)"
		return
	fi

	make_test_deb() {
		local out="$1" ver="$2" stamp="$3" pkg="${4:-xpf}"
		local stage
		stage="$WORK/debstage-$(basename "$out")"
		mkdir -p "$stage/DEBIAN" "$stage/usr/local/share/xpf/staged"
		chmod 0755 "$stage" "$stage/DEBIAN"
		printf 'xpfd\n' >"$stage/usr/local/share/xpf/staged/xpfd"
		printf 'cli\n' >"$stage/usr/local/share/xpf/staged/cli"
		printf 'helper\n' >"$stage/usr/local/share/xpf/staged/xpf-userspace-dp"
		{
			printf 'Package: %s\n' "$pkg"
			printf 'Version: %s\n' "$ver"
			printf 'Architecture: amd64\n'
			printf 'Maintainer: test <test@example.com>\n'
			if [[ -n "$stamp" ]]; then
				printf 'X-Xpf-Helper-Source-Stamp: %s\n' "$stamp"
			fi
			printf 'Description: test fixture\n'
		} >"$stage/DEBIAN/control"
		dpkg-deb --root-owner-group --build "$stage" "$out" >/dev/null 2>&1
	}

	local good_stamp="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	local wrong_stamp="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	local stock="0.0.29999+g1234567890ab"

	local d_bad="$WORK/c7-bad" d_missing="$WORK/c7-missing" d_good="$WORK/c7-good"
	mkdir -p "$d_bad" "$d_missing" "$d_good"
	make_test_deb "$d_bad/xpf_${stock}_amd64.deb" "$stock" "$wrong_stamp" xpf
	make_test_deb "$d_missing/xpf_${stock}_amd64.deb" "$stock" "" xpf
	make_test_deb "$d_good/xpf_${stock}_amd64.deb" "$stock" "$good_stamp" xpf
	make_test_deb "$d_good/xpf-appliance_${stock}_amd64.deb" "$stock" "" xpf-appliance

	# 7b: deploy_select_deb_for_checkout must refuse wrong or missing helper stamp.
	local rc=0 err="$WORK/c7-err" got=""
	got=$(bash -c 'source "$1/test/incus/deploy-lib.sh"; deploy_select_deb_for_checkout "$2" "$3" "$4"' \
		_ "$ROOT" "$d_bad" "$stock" "$good_stamp" 2>"$err") || rc=$?
	if (( rc == 1 )) && [[ -z "$got" && "$(<"$err")" == *"rule=rebuild"* && "$(<"$err")" == *"stale_helper_stamp=1"* ]]; then
		ok "7b1 deploy_select_deb_for_checkout refuses exact-stock deb with wrong helper stamp"
	else
		bad "7b1 wrong helper stamp not refused: rc=$rc got='$got' err='$(<"$err")'"
	fi

	rc=0
	got=$(bash -c 'source "$1/test/incus/deploy-lib.sh"; deploy_select_deb_for_checkout "$2" "$3" "$4"' \
		_ "$ROOT" "$d_missing" "$stock" "$good_stamp" 2>"$err") || rc=$?
	if (( rc == 1 )) && [[ -z "$got" && "$(<"$err")" == *"rule=rebuild"* && "$(<"$err")" == *"stale_helper_stamp=1"* ]]; then
		ok "7b2 deploy_select_deb_for_checkout refuses exact-stock deb with missing helper stamp"
	else
		bad "7b2 missing helper stamp not refused: rc=$rc got='$got' err='$(<"$err")'"
	fi

	rc=0
	got=$(bash -c 'source "$1/test/incus/deploy-lib.sh"; deploy_select_deb_for_checkout "$2" "$3" "$4"' \
		_ "$ROOT" "$d_good" "$stock" "$good_stamp" 2>"$err") || rc=$?
	if (( rc == 0 )) && [[ "$got" == "$d_good/xpf_${stock}_amd64.deb" && "$(<"$err")" == *"rule=reuse-exact"* ]]; then
		ok "7b3 deploy_select_deb_for_checkout reuses exact-stock deb with matching helper stamp"
	else
		bad "7b3 matching helper stamp not reused: rc=$rc got='$got' err='$(<"$err")'"
	fi

	# 7c: scripts/dist/build-apt-repo.sh refuses wrong/missing helper stamp when XPF_DP_SOURCE_STAMP is set.
	local repo_out="$WORK/c7-repo-out"
	if XPF_DP_SOURCE_STAMP="$good_stamp" sh "$ROOT/scripts/dist/build-apt-repo.sh" \
		--out "$repo_out" --suite edge --debs "$d_bad/xpf_${stock}_amd64.deb" >"$WORK/c7-repo-bad.log" 2>&1; then
		bad "7c1 build-apt-repo.sh accepted deb with wrong X-Xpf-Helper-Source-Stamp"
	elif grep -q 'X-Xpf-Helper-Source-Stamp' "$WORK/c7-repo-bad.log"; then
		ok "7c1 build-apt-repo.sh refuses deb with wrong X-Xpf-Helper-Source-Stamp"
	else
		bad "7c1 build-apt-repo.sh failed for unexpected reason: $(cat "$WORK/c7-repo-bad.log")"
	fi

	if XPF_DP_SOURCE_STAMP="$good_stamp" sh "$ROOT/scripts/dist/build-apt-repo.sh" \
		--out "$repo_out" --suite edge --debs "$d_missing/xpf_${stock}_amd64.deb" >"$WORK/c7-repo-miss.log" 2>&1; then
		bad "7c2 build-apt-repo.sh accepted deb with missing X-Xpf-Helper-Source-Stamp"
	elif grep -q 'X-Xpf-Helper-Source-Stamp' "$WORK/c7-repo-miss.log"; then
		ok "7c2 build-apt-repo.sh refuses deb with missing X-Xpf-Helper-Source-Stamp"
	else
		bad "7c2 build-apt-repo.sh failed for unexpected reason: $(cat "$WORK/c7-repo-miss.log")"
	fi

	# 7c3: flat positive control — matching xpf + unstamped xpf-appliance succeeds.
	if command -v apt-ftparchive >/dev/null 2>&1; then
		local repo_good="$WORK/c7-repo-good"
		if XPF_DP_SOURCE_STAMP="$good_stamp" sh "$ROOT/scripts/dist/build-apt-repo.sh" \
			--out "$repo_good" --suite edge \
			--debs "$d_good/xpf_${stock}_amd64.deb" "$d_good/xpf-appliance_${stock}_amd64.deb" >"$WORK/c7-repo-good.log" 2>&1; then
			ok "7c3 flat build-apt-repo.sh accepts matching xpf + unstamped xpf-appliance"
		else
			bad "7c3 flat build-apt-repo.sh rejected valid stamped xpf + xpf-appliance: $(cat "$WORK/c7-repo-good.log")"
		fi
	else
		echo "SKIP: 7c3 (apt-ftparchive unavailable)"
	fi

	# 7c4/7c5: reprepro pre-loop refusal (ZERO includedeb calls on bad xpf even
	# when unstamped xpf-appliance precedes it) + positive control + missing dpkg-deb refusal.
	local fakebin="$WORK/c7-fakebin" rp_log="$WORK/c7-reprepro.calls"
	mkdir -p "$fakebin"
	cat >"$fakebin/reprepro" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_REPREPRO_LOG"
# Create a minimal valid Release so the positive control succeeds.
b=""
suite=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -b) b=$2; shift 2 ;;
        includedeb) suite=$2; shift 3 ;;
        *) shift ;;
    esac
done
if [ -n "$b" ] && [ -n "$suite" ]; then
    mkdir -p "$b/dists/$suite"
    now=$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')
    vu=$(LC_ALL=C date -u -d "+30 days" '+%a, %d %b %Y %H:%M:%S UTC')
    printf 'Date: %s\nValid-Until: %s\n' "$now" "$vu" >"$b/dists/$suite/Release"
fi
exit 0
EOF
	chmod +x "$fakebin/reprepro"

	: >"$rp_log"
	if FAKE_REPREPRO_LOG="$rp_log" PATH="$fakebin:$PATH" XPF_APT_TOOL=reprepro XPF_GPG_KEY=TESTKEY \
		XPF_DP_SOURCE_STAMP="$good_stamp" sh "$ROOT/scripts/dist/build-apt-repo.sh" \
		--out "$WORK/c7-rp-bad" --suite edge \
		--debs "$d_good/xpf-appliance_${stock}_amd64.deb" "$d_bad/xpf_${stock}_amd64.deb" >"$WORK/c7-rp-bad.log" 2>&1; then
		bad "7c4 reprepro build-apt-repo.sh accepted bad xpf deb"
	elif grep -q 'X-Xpf-Helper-Source-Stamp' "$WORK/c7-rp-bad.log" && [[ ! -s "$rp_log" ]]; then
		ok "7c4 reprepro build-apt-repo.sh refuses bad xpf BEFORE calling reprepro includedeb on xpf-appliance"
	else
		bad "7c4 reprepro pre-loop check failed: log='$(cat "$WORK/c7-rp-bad.log")' calls='$(cat "$rp_log")'"
	fi

	: >"$rp_log"
	if FAKE_REPREPRO_LOG="$rp_log" PATH="$fakebin:$PATH" XPF_APT_TOOL=reprepro XPF_GPG_KEY=TESTKEY \
		XPF_DP_SOURCE_STAMP="$good_stamp" sh "$ROOT/scripts/dist/build-apt-repo.sh" \
		--out "$WORK/c7-rp-good" --suite edge \
		--debs "$d_good/xpf-appliance_${stock}_amd64.deb" "$d_good/xpf_${stock}_amd64.deb" >"$WORK/c7-rp-good.log" 2>&1 && \
		[[ "$(wc -l < "$rp_log")" -eq 2 ]]; then
		ok "7c5 reprepro build-apt-repo.sh accepts matching xpf + unstamped xpf-appliance"
	else
		bad "7c5 reprepro positive control failed: log='$(cat "$WORK/c7-rp-good.log")' calls='$(cat "$rp_log")'"
	fi
}

cell1_default_target_dir
cell2_build_rs_invariants
cell3_source_stamp
cells456_real_cargo
cell7_packaging_and_deploy_gates

# ── Cell 8: #19678 cross-target Cargo path, --target clean & ELF verify ──────
make_synthetic_elf() {
	local out="$1" em="$2" stamp="$3"
	python3 - "$out" "$em" "$stamp" <<'PY'
import struct, sys
out, em_s, stamp = sys.argv[1:4]
em = int(em_s)
payload = b"xpf-userspace-dp source-stamp=" + stamp.encode("ascii") + b"\x00"
# Minimal ELF64 little-endian header (64B) + 2 section headers (null + .rodata)
e_shoff = 64 + len(payload)
pad = (8 - (e_shoff % 8)) % 8
e_shoff += pad
hdr = bytearray(64)
hdr[0:4] = b"\x7fELF"
hdr[4] = 2   # ELFCLASS64
hdr[5] = 1   # ELFDATA2LSB
hdr[6] = 1   # EV_CURRENT
struct.pack_into("<HHI", hdr, 16, 2, em, 1)  # ET_EXEC, e_machine, EV_CURRENT
struct.pack_into("<Q", hdr, 40, e_shoff)     # e_shoff
struct.pack_into("<HHHHHH", hdr, 52, 64, 0, 0, 64, 2, 0)
sh_null = bytes(64)
sh_rodata = bytearray(64)
# sh_type=SHT_PROGBITS(1), sh_flags=SHF_ALLOC(2), sh_offset=64, sh_size=len(payload)
struct.pack_into("<IQQQQ", sh_rodata, 4, 1, 2, 0, 64, len(payload))
with open(out, "wb") as f:
    f.write(hdr)
    f.write(payload)
    f.write(b"\x00" * pad)
    f.write(sh_null)
    f.write(sh_rodata)
PY
	chmod 0755 "$out"
}

cell8_cross_target_build_and_verify() {
	local cargo_bin="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"
	local wtA="$WORK/c8-wtA" wtB="$WORK/c8-wtB"
	make_dp_fixture "$wtA" "CROSS_A"
	make_dp_fixture "$wtB" "CROSS_B"
	local stampA stampB
	stampA=$(sh "$wtA/userspace-dp/build_support/dp-source-stamp.sh" "$wtA/userspace-dp")
	stampB=$(sh "$wtB/userspace-dp/build_support/dp-source-stamp.sh" "$wtB/userspace-dp")

	# 8a: real Cargo explicit target on host triple stages from <target-dir>/<triple>/release/.
	local host_triple="x86_64-unknown-linux-gnu" foreign_triple="aarch64-unknown-linux-gnu" foreign_em="183" foreign_deb="arm64"
	if [[ "$(uname -m)" == "aarch64" || "$(uname -m)" == "arm64" ]]; then
		host_triple="aarch64-unknown-linux-gnu"
		foreign_triple="x86_64-unknown-linux-gnu"
		foreign_em="62"
		foreign_deb="amd64"
	fi
	local pin=""
	if [[ -x "$cargo_bin" ]]; then
		pin=$(sh "$ROOT/userspace-dp/build_support/dp-toolchain.sh" "$ROOT/userspace-dp/rust-toolchain.toml" "$cargo_bin" 2>/dev/null || true)
	fi
	if [[ -n "$pin" ]]; then
		local t8a="$WORK/c8a-target"
		mkdir -p "$t8a"
		if CARGO="$cargo_bin" CARGO_NET_OFFLINE=true CARGO_BUILD_TARGET="$host_triple" \
			sh "$wtA/userspace-dp/build_support/build-helper.sh" "$t8a" "$wtA/xpf-userspace-dp" >"$WORK/c8a.log" 2>&1 && \
			[[ -f "$t8a/$host_triple/release/xpf-userspace-dp" && ! -e "$t8a/release/xpf-userspace-dp" ]]; then
			ok "8a fresh explicit CARGO_BUILD_TARGET=$host_triple stages from target-qualified release dir"
		else
			bad "8a explicit-target build failed: $(tail -10 "$WORK/c8a.log")"
		fi
	else
		echo "SKIP: 8a (pinned cargo toolchain unavailable)"
	fi

	# Synthetic fake cargo shim for deterministic foreign-arch cross-build cells (8b-8f).
	local fake_cargo="$WORK/c8-fake-cargo" cargo_log="$WORK/c8-cargo.log"
	cat >"$fake_cargo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CARGO_LOG"
# Handle toolchain check: cargo +pin --version
for a in "$@"; do
    if [ "$a" = "--version" ]; then
        echo "cargo 1.98.1-fixture"
        exit 0
    fi
done
shift # drop +pin
sub=$1
shift
if [ "$sub" = "build" ] && [ "${FAKE_CARGO_SKIP_EMIT:-0}" != "1" ]; then
    t="${CARGO_BUILD_TARGET:-}"
    if [ -n "$t" ]; then
        out_dir="$CARGO_TARGET_DIR/$t/release"
    else
        out_dir="$CARGO_TARGET_DIR/release"
    fi
    mkdir -p "$out_dir"
    python3 - "$out_dir/xpf-userspace-dp" "$FAKE_ELF_EM" "$XPF_DP_SOURCE_STAMP" <<'PY'
import struct, sys
out, em_s, stamp = sys.argv[1:4]
em = int(em_s)
payload = b"xpf-userspace-dp source-stamp=" + stamp.encode("ascii") + b"\x00"
e_shoff = 64 + len(payload)
pad = (8 - (e_shoff % 8)) % 8
e_shoff += pad
hdr = bytearray(64)
hdr[0:4] = b"\x7fELF"
hdr[4] = 2
hdr[5] = 1
hdr[6] = 1
struct.pack_into("<HHI", hdr, 16, 2, em, 1)
struct.pack_into("<Q", hdr, 40, e_shoff)
struct.pack_into("<HHHHHH", hdr, 52, 64, 0, 0, 64, 2, 0)
sh_null = bytes(64)
sh_rodata = bytearray(64)
struct.pack_into("<IQQQQ", sh_rodata, 4, 1, 2, 0, 64, len(payload))
with open(out, "wb") as f:
    f.write(hdr)
    f.write(payload)
    f.write(b"\x00" * pad)
    f.write(sh_null)
    f.write(sh_rodata)
PY
    chmod 0755 "$out_dir/xpf-userspace-dp"
fi
exit 0
EOF
	chmod 0755 "$fake_cargo"

	# 8b: Seed native release/ with a matching-stamp native binary; cross build MUST stage
	# the foreign target-qualified ELF and verify it without executing it.
	local t8b="$WORK/c8b-target"
	mkdir -p "$t8b/release"
	local native_em="62"
	[[ "$(uname -m)" == "aarch64" || "$(uname -m)" == "arm64" ]] && native_em="183"
	make_synthetic_elf "$t8b/release/xpf-userspace-dp" "$native_em" "$stampA"
	: >"$cargo_log"
	if FAKE_CARGO_LOG="$cargo_log" FAKE_ELF_EM="$foreign_em" \
		CARGO="$fake_cargo" CARGO_BUILD_TARGET="$foreign_triple" DEB_HOST_ARCH="$foreign_deb" \
		sh "$wtA/userspace-dp/build_support/build-helper.sh" "$t8b" "$wtA/cross-bin" >"$WORK/c8b.log" 2>&1; then
		local got_em
		got_em=$(python3 -c 'import struct,sys; d=open(sys.argv[1],"rb").read(); print(struct.unpack("<H",d[18:20])[0])' "$wtA/cross-bin")
		if [[ "$got_em" == "$foreign_em" ]] && \
			CARGO_BUILD_TARGET="$foreign_triple" DEB_HOST_ARCH="$foreign_deb" \
				sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$wtA/cross-bin" >/dev/null 2>&1; then
			ok "8b foreign-target build stages target-qualified e_machine=$foreign_em ELF (ignoring seeded native) and --verify passes without executing"
		else
			bad "8b cross build staged wrong e_machine='$got_em' or --verify failed"
		fi
	else
		bad "8b foreign-target build-helper.sh failed: $(cat "$WORK/c8b.log")"
	fi

	# 8c: Real runnable native binary with matching stamp MUST pass native --verify
	# (positive control) and MUST be refused with "ELF e_machine mismatch" under
	# CARGO_BUILD_TARGET=<foreign> or DEB_HOST_ARCH=<foreign>.
	local native_real_bin="$wtA/xpf-userspace-dp"
	if [[ -x "$native_real_bin" ]]; then
		if ! sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$native_real_bin" >"$WORK/c8c-pos.log" 2>&1; then
			bad "8c0 positive control: native --verify rejected real native binary: $(cat "$WORK/c8c-pos.log")"
		elif CARGO_BUILD_TARGET="$foreign_triple" \
			sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$native_real_bin" >"$WORK/c8c1.log" 2>&1; then
			bad "8c1 --verify accepted real native binary under CARGO_BUILD_TARGET=$foreign_triple"
		elif ! grep -q 'ELF e_machine mismatch' "$WORK/c8c1.log"; then
			bad "8c1 --verify failed without expected 'ELF e_machine mismatch' diagnostic: $(cat "$WORK/c8c1.log")"
		elif DEB_HOST_ARCH="$foreign_deb" \
			sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$native_real_bin" >"$WORK/c8c2.log" 2>&1; then
			bad "8c2 --verify accepted real native binary under DEB_HOST_ARCH=$foreign_deb"
		elif ! grep -q 'ELF e_machine mismatch' "$WORK/c8c2.log"; then
			bad "8c2 --verify failed without expected 'ELF e_machine mismatch' diagnostic: $(cat "$WORK/c8c2.log")"
		else
			ok "8c real native binary passes native --verify and fails with 'ELF e_machine mismatch' under foreign CARGO_BUILD_TARGET and DEB_HOST_ARCH"
		fi
	else
		echo "SKIP: 8c (real native binary from 8a unavailable)"
	fi

	# 8d: Foreign ELF with wrong source-stamp MUST be refused with exact diagnostic.
	make_synthetic_elf "$WORK/c8d-bad-foreign" "$foreign_em" "$stampB"
	if CARGO_BUILD_TARGET="$foreign_triple" \
		sh "$wtA/userspace-dp/build_support/build-helper.sh" --verify "$WORK/c8d-bad-foreign" >"$WORK/c8d.log" 2>&1; then
		bad "8d --verify accepted foreign ELF with wrong source-stamp"
	elif grep -q 'missing expected source-stamp' "$WORK/c8d.log"; then
		ok "8d --verify refuses foreign ELF with 'missing expected source-stamp'"
	else
		bad "8d --verify failed for unexpected reason: $(cat "$WORK/c8d.log")"
	fi

	# 8e: Missing target-qualified artifact MUST FAIL with exact diagnostic and NEVER
	# fall back to a seeded real runnable native binary in $target_dir/release/.
	local t8e="$WORK/c8e-target"
	mkdir -p "$t8e/release"
	if [[ -x "$native_real_bin" ]]; then
		cp "$native_real_bin" "$t8e/release/xpf-userspace-dp"
	else
		make_synthetic_elf "$t8e/release/xpf-userspace-dp" "$native_em" "$stampA"
	fi
	if FAKE_CARGO_LOG="$cargo_log" FAKE_CARGO_SKIP_EMIT=1 FAKE_ELF_EM="$foreign_em" \
		CARGO="$fake_cargo" CARGO_BUILD_TARGET="$foreign_triple" \
		sh "$wtA/userspace-dp/build_support/build-helper.sh" "$t8e" "$wtA/no-fallback-bin" >"$WORK/c8e.log" 2>&1; then
		bad "8e build-helper.sh fell back to unqualified release/ when target-qualified artifact was missing"
	elif grep -q "expected Cargo artifact missing at '$t8e/$foreign_triple/release/xpf-userspace-dp'" "$WORK/c8e.log"; then
		ok "8e missing target-qualified artifact fails closed with exact missing-path diagnostic (no fallback to native release/)"
	else
		bad "8e missing target-qualified artifact failed for unexpected reason: $(cat "$WORK/c8e.log")"
	fi

	# 8f: Owner-switch clean passes --target "$CARGO_BUILD_TARGET".
	: >"$cargo_log"
	if FAKE_CARGO_LOG="$cargo_log" FAKE_ELF_EM="$foreign_em" \
		CARGO="$fake_cargo" CARGO_BUILD_TARGET="$foreign_triple" \
		sh "$wtB/userspace-dp/build_support/build-helper.sh" "$t8b" "$wtB/cross-bin" >"$WORK/c8f.log" 2>&1 && \
		grep -qE "clean .*--target ${foreign_triple}" "$cargo_log"; then
		ok "8f owner-switch clean passes --target $foreign_triple to dp-cargo.sh"
	else
		bad "8f owner-switch clean did not pass --target $foreign_triple: log='$(cat "$cargo_log")' err='$(cat "$WORK/c8f.log")'"
	fi

	# 8g: Executing debian/rules override_dh_auto_build with cross DEB_HOST_ARCH +
	# XPF_ALLOW_CROSS_DEB=1 and empty CARGO_BUILD_TARGET MUST fail closed.
	if env -u MAKEFLAGS -u MFLAGS -u CARGO_BUILD_TARGET \
		DEB_BUILD_ARCH=amd64 DEB_HOST_ARCH=arm64 XPF_ALLOW_CROSS_DEB=1 \
		make -C "$ROOT" -f debian/rules override_dh_auto_build >"$WORK/c8g.log" 2>&1; then
		bad "8g debian/rules override_dh_auto_build succeeded under XPF_ALLOW_CROSS_DEB=1 without CARGO_BUILD_TARGET"
	elif grep -q '^export DEB_HOST_ARCH$' "$ROOT/debian/rules" && \
		grep -q 'requires CARGO_BUILD_TARGET to be set' "$WORK/c8g.log"; then
		ok "8g debian/rules exports DEB_HOST_ARCH and fails closed at runtime under XPF_ALLOW_CROSS_DEB=1 without CARGO_BUILD_TARGET"
	else
		bad "8g debian/rules cross guard failed for unexpected reason: $(cat "$WORK/c8g.log")"
	fi
}

cell8_cross_target_build_and_verify

echo "deb-cargo-isolation-selftest: passed=$PASS failed=$FAIL"
[[ "$FAIL" -eq 0 ]]
