CLANG ?= clang
GO ?= go
CARGO ?= $(HOME)/.cargo/bin/cargo
BINARY := xpfd
PREFIX ?= /usr/local

# Version info embedded at build time. `make deb` passes its own VERSION to
# the package build (marker bound to DEB_VERSION, #12158; see the deb recipe).
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
# #12698: validate caller-provided environment data without interpolating it
# into shell source. A VERSION space otherwise starts another -X flag. Make
# already exports environment-origin variables to `$(shell ...)`; do not
# explicitly export make's git-derived default, which would look like an
# operator override to the deb recipe's dirty-version handoff.
ifneq ($(origin VERSION),file)
export VERSION
endif
ifneq ($(origin COMMIT),file)
export COMMIT
endif
ifneq ($(origin BUILD_TIME),file)
export BUILD_TIME
endif
ifneq ($(shell python3 scripts/image/validate-build-metadata.py),ok)
$(error unsafe VERSION, COMMIT, or BUILD_TIME; see validator diagnostic (#12698))
endif
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)
# Scratch pin (#14833): all build/test scratch under /var/worktrees only.
# These are defaults (:?=) — an explicit caller TMPDIR/GOCACHE/GOTMPDIR/
# CARGO_TARGET_DIR wins. They exist so Go/Python/cargo subprocesses spawned
# by any recipe cannot fall back to /tmp, /dev/shm, or /var/tmp.
# #16494 + #19552: Go test TempDir must stay SHORT, not under
# /var/worktrees/.cache. go.mod (and runners/CI) runs Go 1.24.9, where
# testing.T.TempDir() roots in TMPDIR (ignoring GOTMPDIR) with uncapped
# test names; Go >=1.26 reads GOTMPDIR and caps names at 64 bytes. Under
# either toolchain, a 28-char root (/var/worktrees/.cache/tmpdir) pushes
# a 64-byte test name + 10-digit random + /001/control.sock to 120 octets,
# past the 107-octet Linux AF_UNIX sun_path limit ("bind: invalid argument"),
# while /wtgt (5 chars) keeps it at 97 octets. So GOTMPDIR defaults to /wtgt
# AND Go test targets (GO_TEST_TMPDIR_TARGETS below) export
# TMPDIR := $(GOTMPDIR) so the short pin is active on Go 1.24.9 as well as
# Go >=1.26 without moving non-Go Makefile scratch out of
# /var/worktrees/.cache/tmpdir. /wtgt is created below (and by
# scratch-pinning-selftest) when missing; if it cannot be created, go test
# legs fail loudly at TempDir instead of silently falling back to a long
# root. The executed `go test` canary in scripts/sunpath-canary (run by
# scripts/scratch-pinning-selftest.sh against Makefile's effective test-go
# env and the Go 1.24.9 mismatch) pins this bound in both directions.
TMPDIR ?= /var/worktrees/.cache/tmpdir
ifeq ($(strip $(TMPDIR)),)
override TMPDIR := /var/worktrees/.cache/tmpdir
endif
GOCACHE ?= /var/worktrees/.cache/go-build
GOTMPDIR ?= /wtgt
ifeq ($(strip $(GOTMPDIR)),)
override GOTMPDIR := /wtgt
endif
# #18839 + #19427: CARGO_TARGET_DIR_SHARED is the legacy box-wide shared cargo
# dir; `make clean` still protects it (and its parent/children) if a caller
# explicitly points CARGO_TARGET_DIR at it.
# By default, however, each worktree gets its OWN target dir under
# /var/worktrees/.cache/wt-cargo/<slug>-<hash16> keyed by the canonicalized
# checkout path, so concurrent or sequential builds in sibling worktrees never
# share release/xpf-userspace-dp or hit Cargo's cross-worktree mtime freshness
# reuse (#19427). An explicit caller CARGO_TARGET_DIR still wins (and an
# explicit empty CARGO_TARGET_DIR= still triggers clean's refusal).
CARGO_TARGET_DIR_SHARED := /var/worktrees/.cache/cargo
CARGO_TARGET_DIR_WT_ROOT := /var/worktrees/.cache/wt-cargo
ifeq ($(origin CARGO_TARGET_DIR),undefined)
CARGO_WORKTREE_ROOT := $(or $(realpath $(CURDIR)),$(abspath $(CURDIR)))
CARGO_WORKTREE_ID := $(strip $(if $(wildcard $(CURDIR)/userspace-dp/build_support/dp-target-dir-id.sh),$(shell sh '$(subst ','\'',$(CURDIR))/userspace-dp/build_support/dp-target-dir-id.sh' '$(subst ','\'',$(CARGO_WORKTREE_ROOT))'),$(shell sum=$$(printf '%s' '$(subst ','\'',$(CARGO_WORKTREE_ROOT))' | sha256sum | cut -c1-16); [ "$${#sum}" -eq 16 ] && printf 'wt-%s' "$$sum")))
ifeq ($(CARGO_WORKTREE_ID),)
$(error failed to compute per-worktree CARGO_TARGET_DIR ID for $(CARGO_WORKTREE_ROOT) (#19427))
endif
CARGO_TARGET_DIR := $(CARGO_TARGET_DIR_WT_ROOT)/$(CARGO_WORKTREE_ID)
endif
export TMPDIR GOCACHE GOTMPDIR CARGO_TARGET_DIR

# #18038: test recipes that invoke Go get the fail-closed shims without
# changing PATH for packaging/build targets such as `make deb`.
HOST_BIN_SHIMS := $(CURDIR)/test/support/host-bin-shims
TEST_COMMAND_TARGETS := test-go test-race-dp test-shim-run test-memlock-guards test-frrconf-root
$(TEST_COMMAND_TARGETS): export PATH := $(HOST_BIN_SHIMS):$(PATH)
# #19552: align TMPDIR to $(GOTMPDIR) on Go test targets so Go 1.24.9's
# testing.T.TempDir() (which reads TMPDIR and ignores GOTMPDIR) uses the
# short /wtgt root (#16494) while non-Go recipes keep TMPDIR under
# /var/worktrees/.cache/tmpdir (or caller TMPDIR).
GO_TEST_TMPDIR_TARGETS := $(TEST_COMMAND_TARGETS) test-git-leg test-mutate-lib \
	test-routing-kernel test-routing-kernel-lib \
	test-daemon-kernel test-daemon-kernel-lib \
	test-fabricsegment-kernel test-fabricsegment-kernel-lib \
	test-nftables-kernel test-nftables-kernel-lib \
	test-rule-dscp-lib test-cos-apply-lib test-fbf-steering-lib \
	go-fortest-seam-rule test-go-fortest-seam-rule-lib
$(GO_TEST_TMPDIR_TARGETS): export TMPDIR := $(GOTMPDIR)
$(shell mkdir -p $(TMPDIR) $(GOCACHE) $(GOTMPDIR) $(CARGO_TARGET_DIR))
# #18839: what `make clean` may do with CARGO_TARGET_DIR, decided here by make
# on the resolved path (realpath when it exists, so a symlink or a trailing
# slash cannot hide the shared dir). One verdict, used by `clean:`:
#   remove        a per-worktree dir with no overlap with the shared dir
#   shared        exactly the shared dir: kept unless CLEAN_SHARED_CARGO=1
#   empty         set but empty: nothing names a dir, refuse
#   words         more than one word: rm would delete each word, refuse
#   root          `/`: the parent of everything, refuse
#   overlap       a parent or a child of the shared dir, refuse
clean_cargo_abs := $(if $(filter 1,$(words $(CARGO_TARGET_DIR))),$(or $(realpath $(CARGO_TARGET_DIR)),$(shell readlink -m -- '$(subst ','\'',$(CARGO_TARGET_DIR))' 2>/dev/null),$(abspath $(CARGO_TARGET_DIR))))
clean_shared_abs := $(or $(realpath $(CARGO_TARGET_DIR_SHARED)),$(shell readlink -m -- '$(CARGO_TARGET_DIR_SHARED)' 2>/dev/null),$(abspath $(CARGO_TARGET_DIR_SHARED)))
clean_wt_root_abs := $(or $(realpath $(CARGO_TARGET_DIR_WT_ROOT)),$(shell readlink -m -- '$(CARGO_TARGET_DIR_WT_ROOT)' 2>/dev/null),$(abspath $(CARGO_TARGET_DIR_WT_ROOT)))
clean_cargo_verdict := $(strip \
  $(if $(strip $(CARGO_TARGET_DIR)),,empty) \
  $(if $(filter-out 0 1,$(words $(CARGO_TARGET_DIR))),words) \
  $(if $(filter /,$(clean_cargo_abs)),root) \
  $(if $(filter $(clean_shared_abs),$(clean_cargo_abs)),shared) \
  $(if $(filter $(clean_wt_root_abs),$(clean_cargo_abs)),overlap) \
  $(if $(filter $(clean_shared_abs)/%,$(clean_cargo_abs))$(if $(clean_cargo_abs),$(filter $(clean_cargo_abs)/%,$(clean_shared_abs))$(filter $(clean_cargo_abs)/%,$(clean_wt_root_abs))),overlap))
clean_cargo_verdict := $(or $(firstword $(clean_cargo_verdict)),remove)

# eBPF compilation flags
.PHONY: test-git-leg
.PHONY: all generate generate-userspace-xdp build-userspace-xdp build build-ctl build-cni build-userspace-dp build-userspace-dp-debug-log check-userspace-dt-needed proto install clean test test-go test-rust test-miri miri-census test-miri-census-lib test-race-dp audit-check test-connectivity test-connectivity-mtr-selftest test-wire-properties test-wire-properties-lib test-failover test-rolling-upgrade test-double-failover test-active-active test-stress-failover test-ha-crash test-member-shim-loss test-chained-crash test-private-rg test-restart-connectivity test-harness-ledger-lib harness-compare harness-compare-all harness-coverage harness-ledger-lint test-wire-routing-separation test-wire-routing-separation-lib test-failover-clock-lib test-ha-assurance-lib test-failover-client-lib clippy-rust

all: generate build build-ctl

# Generate dataplane artifacts. After the #1476 source-removal phase of
# the #1373 eBPF retirement umbrella, the only generator step here is the
# retained Rust AF_XDP shim object embedded by userspace_xdp_rust.go.
generate:
	$(GO) generate ./pkg/dataplane/...

# Generate only the retained Rust userspace XDP shim object. The
# `generate` target above runs the same single directive; this alias
# stays for callers wired to the older name (e.g. build scripts that
# only need the shim and not full code-gen). Originally introduced as
# the #1473 source-removal canary that must not invoke legacy
# xdp_main/tc bpf2go (now permanently true post-#1476).
generate-userspace-xdp:
	$(GO) generate -run '^//go:generate bash build-userspace-xdp\.sh$$' ./pkg/dataplane

build-userspace-xdp: generate-userspace-xdp

# Build the daemon binary
build:
	CGO_ENABLED=0 $(GO) build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/xpfd

# Build the remote CLI client. Pin empty linker flags so GOFLAGS cannot inject
# linker options into the cli binary.
build-ctl:
	CGO_ENABLED=0 $(GO) build -ldflags "" -o cli ./cmd/cli

# Build the Kubernetes CNI plugin binary (#19590).
build-cni:
	CGO_ENABLED=0 $(GO) build -ldflags "" -o xpf-cni ./cmd/xpf-cni

# #9726 + #9920 F-148 + #17300: every userspace-dp cargo run from this Makefile
# goes through the single wrapper `userspace-dp/build_support/dp-cargo.sh`:
#   - #9920 F-148: resolves the exact helper toolchain pin from
#     `userspace-dp/rust-toolchain.toml` (cargo runs from the repo root with
#     --manifest-path, so it never discovers the pin by CWD) and invokes
#     `"$(CARGO)" +<pin>` explicitly, failing loudly on a garbled pin, missing
#     toolchain, or non-rustup cargo. There is intentionally no unpinned
#     override (unlike the BPF shim's RUST_BPF_TOOLCHAIN): a bisect needing
#     another toolchain invokes cargo directly; the Makefile stays pinned.
#   - #9726: computes and exports `XPF_LINKED_LIBS_STAMP` (the content hash of
#     libxdp.a, libxdp.pc, and libbpf.pc) so `build.rs` re-runs and relinks
#     even when a replaced library carries an older mtime. Fails loudly before
#     invoking cargo if any library file cannot be resolved or read.
#   - `--exec <cmd>` exports `CARGO`, `RUSTUP_TOOLCHAIN`, `XPF_RUST_TOOLCHAIN`,
#     and `XPF_LINKED_LIBS_STAMP` for helper runners (`debug-leg-census.py`,
#     `rust-lint-baseline.py`) that invoke cargo themselves.

# Build the userspace dataplane helper (#19427: locked, owner-checked, and
# source-stamp-verified via build-helper.sh so even an explicitly shared
# CARGO_TARGET_DIR cannot cross-contaminate sibling worktrees).
build-userspace-dp:
	CARGO="$(CARGO)" sh userspace-dp/build_support/build-helper.sh "$(CARGO_TARGET_DIR)" ./xpf-userspace-dp

# Manual build check for the diagnostic `debug-log` feature (#1678).
# The debug-log build is not the production target and is deliberately
# NOT wired into `all`/`build`, mirroring the opt-in `audit-check`
# precedent. The pull-request workflows do not invoke this opt-in
# build. Compile-only; does not install. The executed regression
# cells that exist only under this feature are gated separately by
# Leg 3 of `test-rust` (#16439), which does not make this build
# target part of `all`/`build`.
build-userspace-dp-debug-log:
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh build --manifest-path userspace-dp/Cargo.toml --release --features debug-log

# Generate protobuf/gRPC code
proto:
	protoc --proto_path=proto/xpf/v1 \
		--go_out=pkg/grpcapi/xpfv1 --go_opt=paths=source_relative \
		--go-grpc_out=pkg/grpcapi/xpfv1 --go-grpc_opt=paths=source_relative \
		proto/xpf/v1/xpf.proto

# #16195: hermetic generated-header check. Compares the protoc /
# protoc-gen-go / protoc-gen-go-grpc stamps in the checked-in headers
# against the constants in proto/README.md and the protobuf version in
# go.mod. File reads only -- no network, no protoc, no toolchain fetch.
.PHONY: proto-check
proto-check:
	python3 scripts/proto_header_check.py

# #16195: CI-only regen-diff. Regenerates with the pinned protoc/plugins
# recorded in proto/README.md and fails on any diff, catching a .proto
# edited without regeneration (invisible to proto-check). Needs the
# pinned toolchain/network; CI only, never a local prerequisite.
.PHONY: proto-regen-check
proto-regen-check:
	sh scripts/proto_regen_check.sh

# #16197: decoupled ADVISORY tooling leg (pinned shellcheck +
# hermetic scripts/ Python subset, published ran/skipped
# denominators, ran==0 red). Advisory per docs/ci-gate-contract.md:
# never a local prerequisite and not a merge gate without the
# recorded baseline-green period.
.PHONY: tooling-check
tooling-check:
	sh scripts/ci_tooling_check.sh

install: build build-ctl
	install -m 0755 $(BINARY) $(PREFIX)/sbin/$(BINARY)
	install -m 0755 scripts/image/xpf-boot-fence $(PREFIX)/sbin/xpf-boot-fence
	install -m 0755 cli $(PREFIX)/bin/cli

# The single pre-commit gate. `test` runs BOTH the Go suite AND the Rust
# userspace-dp cargo suite (#4006), then runs the real-kernel routing leg
# (#11418), the shell-harness census and the Go-skip census. The Rust AF_XDP
# dataplane is the only runtime forwarding path after the #1373/#1476 eBPF
# retirement, so a forwarding / CoS / NAT / session-correctness regression there
# must fail `make test`. The censuses are separate file-scan gates: they make
# harness reachability and skipped Go cells visible in the same default run as
# the code suites.
#
# Aggregate semantics (#10496): all five legs run unconditionally in one serial
# recipe, and the target fails if any leg failed. A serial prerequisite list
# would stop at the first failure and never reach the remaining legs — exactly
# when the aggregate signal matters most — so the legs are invoked via
# $(MAKE) with their failure statuses captured, and a trailing exit replays any
# nonzero status. Under `make -j` this serializes (prereqs would parallelize);
# GNU make may normalize a failed submake to exit status 2.
test:
	@status=0; \
	$(MAKE) test-go || status=$$?; \
	$(MAKE) rust-source-census-13961 || status=$$?; \
	$(MAKE) test-rust || status=$$?; \
	$(MAKE) harness-census || status=$$?; \
	$(MAKE) test-routing-kernel || status=$$?; \
	$(MAKE) test-daemon-kernel || status=$$?; \
	$(MAKE) test-fabricsegment-kernel || status=$$?; \
	$(MAKE) test-nftables-kernel || status=$$?; \
	$(MAKE) go-skip-census || status=$$?; \
	echo ""; \
	echo "make test: NOT EXAMINED by this run — the XDP shim's BPF_PROG_TEST_RUN"; \
	echo "  behavioural suites under pkg/dataplane/userspace/ SKIP unprivileged,"; \
	echo "  and the #1864 verifier gate does not substitute: wrong control-flow"; \
	echo "  fixes can still pass verification. Run 'make vm-test-root' in the"; \
	echo "  disposable VM leg to execute test-shim-run and test-memlock-guards (#9052, #17308)."; \
	echo "  XFRM lifecycle tests also SKIP if NETLINK_XFRM is unavailable;"; \
	echo "  vm-test-root runs them with XPF_REQUIRE_XFRM_LIFECYCLE=1 (#10868)."; \
	exit $$status

rust-source-census-13961:
	python3 scripts/rust-source-census-13961.py --self-test
	python3 scripts/rust-source-census-13961.py userspace-dp/src

# #9052 item 1: the VM-only aggregate. `test-shim-run` was a prerequisite
# of NOTHING — not of `test`, not of `selftest`, not of any ledger row — so the
# only behavioural coverage of the shim was reachable solely by someone
# remembering its name. That is the #7766 shape (a harness wired into no gate),
# and silence was the worst available option: a green `make test` looked
# identical whether the shim was covered or not.
#
# It is NOT a prerequisite of `test`, deliberately: `make test` must stay
# runnable unprivileged, and a target that requires VM-only privileges would
# make the ordinary gate unusable. The remedy is the ANNOUNCEMENT above plus
# this named aggregate — the gate now says what it did not examine instead of
# implying it examined everything.

# #10868: unprivileged `make test` deliberately preserves SKIP=PASS for the
# XFRM-dependent lifecycle cells. This root-capable gate sets the must-run
# environment flag and runs the full Rust test targets: every existing gated
# cell must either execute with NETLINK_XFRM or fail the suite instead of
# returning PASS after SKIP.
.PHONY: test-xfrm-lifecycle
test-xfrm-lifecycle:
	XPF_REQUIRE_XFRM_LIFECYCLE=1 CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release \
		--bins --tests -- --test-threads=1

# #19084: a root run under testguard-run.sh executes in a throwaway
# copy-on-write view of the whole root filesystem
# (scripts/testguard-root-view.sh), so a test cannot change host state outside
# the pass-through allowlist and still reads back its own writes. Root only
# (refuses otherwise) and VM only (the selftest refuses on a non-VM before
# touching anything). It never touches the runner's VM proof: the
# user-namespace path is exercised through XPF_TESTGUARD_NO_VM_PROOF=1, and
# the VM-proof path when the runner is marked, which vm-test-root does first.
.PHONY: test-testguard-overlay
test-testguard-overlay:
	@[ "$$(id -u)" = 0 ] || { echo "test-testguard-overlay: needs root (make vm-test-root)" >&2; exit 1; }
	@bash scripts/testguard-overlay-selftest.sh

.PHONY: vm-test-root
vm-test-root:
	@scripts/mark-test-vm.sh
	@XPF_SACRIFICIAL_HOST=1 $(MAKE) --no-print-directory test-shim-run
	@XPF_SACRIFICIAL_HOST=1 $(MAKE) --no-print-directory test-memlock-guards
	@XPF_SACRIFICIAL_HOST=1 $(MAKE) --no-print-directory test-xfrm-lifecycle
	@XPF_SACRIFICIAL_HOST=1 $(MAKE) --no-print-directory test-ctrl-row-root
	@XPF_SACRIFICIAL_HOST=1 $(MAKE) --no-print-directory test-heartbeat-array-root
	@XPF_SACRIFICIAL_HOST=1 $(MAKE) --no-print-directory test-frrconf-root
	@$(MAKE) --no-print-directory test-testguard-overlay
	@echo "make vm-test-root: the privilege-gated VM legs ran."
	@echo "  NOTE: some cells skip BECAUSE you are root (10 at last census)."
	@echo "  No single run examines every cell; see 'make go-skip-census'."

# #18603, #20565: the helper-only `userspace_ctrl_gen` map against a real pinned
# BPF array (open with 16B/flags=0 shape check, single-syscall BPF_EXIST update,
# wrong-shape refusal). The cell needs CAP_BPF and bpffs; unprivileged it SKIPs
# (like the #10868 XFRM lifecycle cells), and this leg sets
# XPF_REQUIRE_CTRL_ROW_ROOT=1 so a missing privilege fails it instead.
# List-before-exact (#20565, mirroring test-rust Leg 3): require each expected
# full test path exactly once in `--list` before running, then require both
# per-cell `ok` lines and the exact executed pass count so a rename or silent
# 0-passed run cannot exit 0.
CTRL_ROW_ROOT_CELLS_18603 := afxdp::bpf_map::ctrl_row::ctrl_gen_root_tests::ctrl_gen_root_18603
.PHONY: test-ctrl-row-root
test-ctrl-row-root:
	XPF_REQUIRE_CTRL_ROW_ROOT=1 CARGO="$(CARGO)" sh -c 'set -eu; listed="$$(userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp -- --list)"; want=0; for cell in $(CTRL_ROW_ROOT_CELLS_18603); do want=$$((want + 1)); count=$$(printf "%s\n" "$$listed" | grep -c -F -x "$$cell: test" || true); if [ "$$count" != "1" ]; then echo "test-ctrl-row-root (#20565): expected exactly one listed cell $$cell, found $$count" >&2; exit 1; fi; done; rc=0; out="$$(userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp -- --test-threads=1 --exact $(CTRL_ROW_ROOT_CELLS_18603) 2>&1)" || rc=$$?; printf "%s\n" "$$out"; if [ "$$rc" -ne 0 ]; then exit "$$rc"; fi; for cell in $(CTRL_ROW_ROOT_CELLS_18603); do if ! printf "%s\n" "$$out" | grep -q -F -x "test $$cell ... ok"; then echo "test-ctrl-row-root (#20565): expected PASS witness for $$cell" >&2; exit 1; fi; done; if ! printf "%s\n" "$$out" | grep -q -E "^test result: ok\. $${want} passed; 0 failed; 0 ignored;"; then echo "test-ctrl-row-root (#20565): expected $${want} passed, 0 failed, 0 ignored" >&2; exit 1; fi'

# #19469, #20565: real BPF_MAP_TYPE_ARRAY verification for userspace_heartbeat
# slot zeroing (`clear_heartbeat_slot`, `BindingWorker::drop` / bind rollback,
# and `WorkerManager::stop_and_clear`). Unprivileged runs SKIP cleanly; this
# root leg sets XPF_REQUIRE_HEARTBEAT_ARRAY_ROOT=1 so missing CAP_BPF fails it,
# and verifies `--list` plus exact executed PASS witnesses before passing.
HEARTBEAT_ARRAY_ROOT_CELLS_19469 := afxdp::bpf_map::ha::heartbeat_clear_19469_tests::clear_heartbeat_slot_writes_zero_on_real_bpf_array_19469 afxdp::coordinator::worker_manager::heartbeat_teardown_19469_tests::stop_and_clear_zeroes_heartbeat_array_slots_after_joining_workers_19469 afxdp::worker::heartbeat_drop_19469_tests::binding_worker_drop_and_bind_rollback_zero_real_bpf_array_19469
.PHONY: test-heartbeat-array-root
test-heartbeat-array-root:
	XPF_REQUIRE_HEARTBEAT_ARRAY_ROOT=1 CARGO="$(CARGO)" sh -c 'set -eu; listed="$$(userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp -- --list)"; want=0; for cell in $(HEARTBEAT_ARRAY_ROOT_CELLS_19469); do want=$$((want + 1)); count=$$(printf "%s\n" "$$listed" | grep -c -F -x "$$cell: test" || true); if [ "$$count" != "1" ]; then echo "test-heartbeat-array-root (#20565): expected exactly one listed cell $$cell, found $$count" >&2; exit 1; fi; done; rc=0; out="$$(userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp -- --test-threads=1 --exact $(HEARTBEAT_ARRAY_ROOT_CELLS_19469) 2>&1)" || rc=$$?; printf "%s\n" "$$out"; if [ "$$rc" -ne 0 ]; then exit "$$rc"; fi; for cell in $(HEARTBEAT_ARRAY_ROOT_CELLS_19469); do if ! printf "%s\n" "$$out" | grep -q -F -x "test $$cell ... ok"; then echo "test-heartbeat-array-root (#20565): expected PASS witness for $$cell" >&2; exit 1; fi; done; if ! printf "%s\n" "$$out" | grep -q -E "^test result: ok\. $${want} passed; 0 failed; 0 ignored;"; then echo "test-heartbeat-array-root (#20565): expected $${want} passed, 0 failed, 0 ignored" >&2; exit 1; fi'

# #19077: 4484 Case 1 (`frr.conf` group migration from root:root 0644 to
# root:<frr-gid> 0640) needs a gid the process can fchown its own file to.
# Under unprivileged testguard (`unshare -Urp`, only gid 0 mapped) it SKIPs;
# this real-root leg sets XPF_REQUIRE_FRRCONF_ROOT=1 so a missing gid fails
# it instead. Pin -json=false (#12599) and require the exact Case 1 subtest
# to appear as both `=== RUN` and `--- PASS` so a rename or silent skip
# cannot exit 0.
.PHONY: test-frrconf-root
test-frrconf-root:
	@out=$$(XPF_REQUIRE_FRRCONF_ROOT=1 $(GO) test -json=false -count=1 -v -run '^TestFRRConfRootRoot0644MigratesToServiceGroup$$' ./pkg/frr/ 2>&1); \
	status=$$?; \
	echo "$$out"; \
	if [ $$status -ne 0 ]; then exit $$status; fi; \
	if ! printf '%s\n' "$$out" | grep -q '^=== RUN   TestFRRConfRootRoot0644MigratesToServiceGroup/group_resolves:_migrate_and_tighten$$'; then \
		echo "test-frrconf-root: Case 1 subtest did not run (the -run predicate or subtest name drifted)."; \
		exit 1; \
	fi; \
	if ! printf '%s\n' "$$out" | grep -q '^    --- PASS: TestFRRConfRootRoot0644MigratesToServiceGroup/group_resolves:_migrate_and_tighten ('; then \
		echo "test-frrconf-root: Case 1 subtest did not report PASS (skipped or missing)."; \
		exit 1; \
	fi

# #9337: the leg the 42 memlock-gated guards defer to.
#
# pkg/memlockcensus enumerates every test that goes inert without the privilege
# to create a BPF map and defers enforcement to "a privileged CI leg, gated on
# XPF_REQUIRE_MEMLOCK_GUARDS=1". THAT LEG DID NOT EXIST. The current
# pull-request workflows run on GitHub-hosted runners without CAP_BPF, and
# none sets XPF_REQUIRE_MEMLOCK_GUARDS=1. 42 guards had been deferring to a name.
#
# CAP_BPF, not CAP_SYS_RESOURCE. Measured (#9337): with only the memlock rlimit
# raised, the census reported "memlock is available here — all 42 registered
# guards execute" and every guard then failed at `map create: operation not
# permitted`. A leg built to the old remedy text would have gone red with 42
# map-creation errors that look nothing like the defects the guards catch. The
# census now probes a trivial map create, so a run in that state is refused up
# front rather than mistaken for a regression.
#
# BY NAME, for the reason test-shim-run records: a `-run` predicate is a claim
# about names, and it fails silently in the only direction that matters — a
# guard whose name stops matching is not skipped-and-reported, it is invisible.
# Every registry row naming a `Test...` function must appear as a `=== RUN`
# line, and the package set is DERIVED from the registry rather than written
# down, so adding a guard in a new package cannot leave it unrun.
#
# Scratch pin (#14833, #16494, #19552): all build/test scratch lives under
# /var/worktrees, except Go test temp (GOTMPDIR and Go test targets' TMPDIR,
# see the pin at the top of this file). Several of these guards bind an
# AF_UNIX control socket under t.TempDir(), and on Go 1.24.9 (which reads
# TMPDIR and ignores GOTMPDIR) a long TMPDIR pushes the path past the
# 107-octet sun_path limit — "bind: invalid argument", which reads like a
# dataplane defect and is not one. /wtgt is 5 chars, so a Go test temp dir
# (<root>/Test<Name><random>/001/control.sock) stays under 107 octets; the
# executed `go test` canary in scripts/sunpath-canary (checked by
# scripts/scratch-pinning-selftest.sh) proves it.
MEMLOCK_REGISTRY ?= pkg/memlockcensus/registry.go
.PHONY: test-memlock-guards
test-memlock-guards:
	@if [ "$$(id -u)" != "0" ]; then \
		echo "test-memlock-guards: runs only in the disposable VM lane (make vm-test-root); the workstation lane strips privileges via unshare and sudo cannot substitute."; \
		exit 1; \
	fi
# This leg scans plain-text RUN and terminal PASS records per package; pin text
# output against GOFLAGS=-json and pin short mode off against GOFLAGS=-short (#12599, #20867).
	@pkgs=$$(sed -n 's/.*File: "\([^"]*\)".*/\1/p' "$(MEMLOCK_REGISTRY)" \
		| xargs -n1 dirname | sort -u | sed 's#^#./#'); \
	if [ -z "$$pkgs" ]; then \
		echo "test-memlock-guards: derived NO packages from $(MEMLOCK_REGISTRY)."; \
		echo "  The row format changed and this target would have run nothing while"; \
		echo "  reporting success."; \
		exit 1; \
	fi; \
	pairs=$$(sed -n 's/.*File: "\([^"]*\)", Test: "\([^"]*\)".*/\1:\2/p' "$(MEMLOCK_REGISTRY)"); \
	if [ -z "$$pairs" ]; then \
		echo "test-memlock-guards: derived NO registry rows from $(MEMLOCK_REGISTRY)."; \
		exit 1; \
	fi; \
	helper_rows=''; helper_count=0; test_count=0; \
	for pair in $$pairs; do \
		t=$${pair#*:}; \
		case "$$t" in \
			Test*) test_count=$$((test_count + 1)) ;; \
			*) helper_count=$$((helper_count + 1)); helper_rows="$$helper_rows $$pair" ;; \
		esac; \
	done; \
	if [ "$$test_count" -eq 0 ]; then \
		echo "test-memlock-guards: derived NO Test* guards from $(MEMLOCK_REGISTRY)."; \
		exit 1; \
	fi; \
	echo "test-memlock-guards: packages $$pkgs"; \
	mkdir -p /wtgt; \
	status=0; missing=''; not_passed=''; passed_count=0; \
	for pkg in $$pkgs; do \
		pkg_dir=$${pkg#./}; \
		out=$$(TMPDIR=/wtgt GOTMPDIR=/wtgt XPF_REQUIRE_MEMLOCK_GUARDS=1 $(GO) test -json=false -short=false -count=1 -v "$$pkg" 2>&1); \
		rc=$$?; \
		printf '%s\n' "$$out"; \
		if [ "$$rc" -ne 0 ] && [ "$$status" -eq 0 ]; then status=$$rc; fi; \
		pkg_tests=''; \
		for pair in $$pairs; do \
			f=$${pair%%:*}; t=$${pair#*:}; \
			case "$$t" in Test*) ;; *) continue ;; esac; \
			if [ "$${f%/*}" = "$$pkg_dir" ]; then \
				pkg_tests="$$pkg_tests $$t"; \
			fi; \
		done; \
		pkg_tests=$$(printf '%s\n' $$pkg_tests | sort -u); \
		for n in $$pkg_tests; do \
			if ! printf '%s\n' "$$out" | grep -q "^=== RUN   $$n$$"; then \
				missing="$$missing $$pkg:$$n"; \
			elif printf '%s\n' "$$out" | grep -qE "^[[:space:]]*--- SKIP: $$n( \(|/)" || ! printf '%s\n' "$$out" | grep -q "^--- PASS: $$n ("; then \
				not_passed="$$not_passed $$pkg:$$n"; \
			else \
				passed_count=$$((passed_count + 1)); \
			fi; \
		done; \
	done; \
	census_out=$$(TMPDIR=/wtgt GOTMPDIR=/wtgt XPF_REQUIRE_MEMLOCK_GUARDS=1 $(GO) test -json=false -short=false -count=1 -v ./pkg/memlockcensus/ 2>&1); \
	census_rc=$$?; \
	printf '%s\n' "$$census_out"; \
	if [ "$$census_rc" -ne 0 ] && [ "$$status" -eq 0 ]; then status=$$census_rc; fi; \
	if [ "$$helper_count" -gt 0 ]; then \
		echo "test-memlock-guards: helper-only registry rows ($$helper_count, exercised via package callers):$$helper_rows"; \
	fi; \
	if [ -n "$$missing" ]; then \
		echo "test-memlock-guards: these REGISTERED guards did not run:$$missing"; \
		echo "  A guard that cannot run is indistinguishable from a guard that passes."; \
		exit 1; \
	fi; \
	if [ -n "$$not_passed" ]; then \
		echo "test-memlock-guards: these REGISTERED guards did not PASS (skipped or incomplete):$$not_passed"; \
		echo "  A skipped or incomplete guard is not a passing guard (#20867)."; \
		exit 1; \
	fi; \
	if [ "$$status" -ne 0 ]; then exit "$$status"; fi; \
	echo "test-memlock-guards: every registered guard executed ($$passed_count Test guards passed; $$helper_count helper-only rows reported separately)."

# Go suite. Invocation preserved exactly from the pre-#4006 `test` target.
# #7494: behavioural coverage for the shim's own control flow, via
# BPF_PROG_TEST_RUN against the tracked object. Loading a BPF program needs
# privilege, so these cells SKIP under `make test-go` and only really run here.
# They exist because the #1864 verifier gate is a HEADROOM instrument, not a
# correctness one: two distinct WRONG implementations of the #7494 fragment fix
# both pass it, and nothing else in the tree can tell them apart.
#
# #7494/#6743-r2-N3/#17308: a hand-kept `-run` predicate or file list drifts
# silently — new shim test files landed outside both while the leg stayed green.
# Derive the shim test file set dynamically from `$(SHIM_TEST_DIR)/*_test.go`
# files that call the BPF_PROG_TEST_RUN helpers (loadUserspaceXDPTestCollection,
# runUserspaceXDPTestPacket) or ebpf.NewCollection / ebpf.NewCollectionWithOptions
# directly (fragment_disposition_7494_test.go), build the exact anchored `-run`
# regex from their `func Test...(*testing.T)` definitions (excluding TestMain),
# fail closed if zero files or tests match, and verify every discovered test
# appears as a plain-text `=== RUN` line (#12599 pins -json=false against
# GOFLAGS=-json).
SHIM_TEST_DIR ?= ./pkg/dataplane/userspace
.PHONY: test-shim-run
test-shim-run:
	@if [ "$$(id -u)" != "0" ]; then \
		echo "test-shim-run: runs only in the disposable VM lane (make vm-test-root); sudo cannot substitute."; \
		exit 1; \
	fi
	@files=$$(awk '{ line = $$0; sub(/\/\/.*/, "", line); if (!seen[FILENAME] && line ~ /(loadUserspaceXDPTestCollection|runUserspaceXDPTestPacket|ebpf\.NewCollection(WithOptions)?)\(/) { seen[FILENAME]=1; print FILENAME } }' "$(SHIM_TEST_DIR)"/*_test.go 2>/dev/null | sort); \
	if [ -z "$$files" ]; then \
		echo "test-shim-run: derived NO shim test files from $(SHIM_TEST_DIR)/*_test.go."; \
		exit 1; \
	fi; \
	names=$$(printf '%s\n' "$$files" | while IFS= read -r f; do \
		grep -oE '^func Test[A-Za-z0-9_]+\([^)]*\*testing\.T\)' "$$f" | sed -e 's/^func //' -e 's/(.*//'; \
	done | sort -u); \
	if [ -z "$$names" ]; then \
		echo "test-shim-run: derived NO Test functions from shim test files."; \
		exit 1; \
	fi; \
	run_re=$$(printf '%s\n' "$$names" | awk 'NR==1{printf "^(%s", $$0} NR>1{printf "|%s", $$0} END{printf ")$$"}'); \
	out=$$($(GO) test -json=false "$(SHIM_TEST_DIR)" -run "$$run_re" -v -count=1 2>&1); \
	status=$$?; \
	echo "$$out"; \
	missing=''; \
	for n in $$names; do \
		echo "$$out" | grep -q "^=== RUN   $$n$$" || missing="$$missing $$n"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "test-shim-run: these cells exist but did NOT run:$$missing"; \
		echo "test-shim-run: the derived -run predicate failed to execute them."; \
		exit 1; \
	fi; \
	exit $$status

# #8231: opt-in machine-readable side channel for the Go gate legs. Empty by
# default, which keeps `make test-go` byte-identical to what it ran before.
GOTESTJSON ?=

# #16467: every test-go leg runs unconditionally in one recipe and a
# trailing `exit $$status` replays any failure — the same #10496 aggregate
# semantics as `test`. Previously each leg was its own recipe line, so a
# red `go vet` or build-tag census (run before the test legs) aborted the
# recipe and `go test ./...` never ran: one tagged-file rot removed the
# whole Go suite's signal instead of reddening one leg beside it. The
# census now runs last, after the test legs, with its status captured
# like every other leg — no leg is weakened or skipped, and a failure in
# any leg still fails test-go.
# go vet gate, tree-wide (#9590): the tree is vet-clean, so any new
# diagnostic in any package fails make test-go. It catches the #2224
# atomic.Uint64-copy class wherever it reappears, not only in
# pkg/flowexport. An exception must be a named, reasoned carve-out,
# never a quiet re-narrowing of this scope.
# #9922 F-159: build-tag census — every *_test.go with a pre-package
# //go:build constraint gets a `go vet -tags` compile leg, so a tagged
# file (today: functional1944) cannot rot outside the default gate.
# No 77-guard needed: `go vet` above already requires go.
# #8231: GOTESTJSON=<path> truncates the side file ONCE per invocation,
# before the first test leg (the initializer line below, inside the one
# recipe). The legs APPEND (test-go has two), so without this a second
# `make test-go GOTESTJSON=x` would attribute over the union of both
# runs — a stale name from the previous run reads exactly like a
# current failure. scripts/mutate.sh truncates per CELL for the same
# reason. GOTESTJSON additionally APPENDS the `go test -json` event
# stream to that file, so the mutation driver can attribute a KILLED
# verdict to a NAME without bypassing this target and losing the vet
# and -race legs it carries. Unset (the default) execs `go test ./...`
# unchanged — the shared gate must not acquire a jq dependency or a
# new failure mode.
# #6626 + #14649: the tree-reading census packages MUST run uncached.
#
# pkg/refactoraudit's hard gate measures the branch's own diff against
# its merge base by shelling out to scripts/refactoring-audit-touched.sh.
# pkg/docsref (#6615) and pkg/memlockcensus (#8371) shell out to
# `git grep` and read only the files it lists. None of those inputs --
# the working tree, the index, the script, the git grep output -- is a
# `go test` cache input, so a REAL threshold crossing changes
# nothing the cache hashes and `./...` above returns "ok (cached)" — the
# gate passes without running. Reproduced: a new 2004-LOC production file
# (a genuine [REFACTOR] crossing, exactly the event this gate exists to
# catch) returned "ok (cached)" and FAILED under -count=1.
# Reproduced for docsref (#14649) in a linked worktree: a warm cache
# plus a new dangling citation in a tracked doc returned "ok (cached)"
# even after `git add`, and FAILED under -count=1. In a primary clone
# an intervening git op busts the cache by accident (docsref Stats
# .git, which is a directory there); in a linked worktree .git is a
# gitdir pointer file ordinary git ops do not rewrite, so masking is
# reliable in the standard worktree workflow.
#
# #6623 widened the window rather than creating it: under the old
# byte-exact artifact compare the tracked artifact churned constantly and
# busted the cache by accident, so a stale pass survived one commit instead
# of many.
#
# Scoped to these packages, not the whole suite: the original set measured
# ~10.7s uncached against ~0.1s cached (pre-#19002 membership; the leg now
# also carries pkg/config, whose added cost is unmeasured), which is noise on
# a suite that already runs
# minutes, whereas -count=1 on ./... would forfeit caching everywhere.
# Deliberately NOT narrowed further with -run: a name predicate silently
# stops covering the next tree-reading test added here, which is the
# #6743 r2-N3 lesson recorded in pkg/refactoraudit's own doc.go.
# Any future package whose tests read the tree outside the compiled
# sources (git grep, git ls-files, subprocess census) MUST be added
# to this leg, not given a cached-only gate. pkg/docsref's #15255 census
# derives the set (every package whose tests exec git) and fails until
# the leg matches; #18642 added pkg/upgrade/manifest (its drift canary
# runs `git ls-files`); #19002 added pkg/config's cluster-key census
# (it runs `git ls-files` over tracked *.conf, *.set, and *.md files);
# #19080 added internal/testguard (RequireGitCheckout and its tests exec
# `git`).
# #18778: an explicit, generous per-package -timeout, on the test-go legs and
# the test-race-dp legs alike. go test's 10m default is reached by pkg/daemon
# at high host load, and a timeout aborts the package mid-run exactly like a
# panic; scripts/go-test-json.sh / go-test-watch.sh VOID such a leg (exit 3).
# `keep` makes VOID sticky: a later failing leg cannot overwrite status 3, so
# the recipe ends "Error 3" (make itself exits 2 on any recipe failure).
# #19410: test-race-dp runs via the shared TEST_RACE_DP_RECIPE variable
# directly inside test-go's shell rather than as a hard Make prerequisite or
# via $(MAKE). Avoiding a prerequisite prevents a race-leg failure from
# aborting Make before go vet, go test ./..., GOTESTJSON, and the censuses
# run; avoiding $(MAKE) keeps `make -n test-go` / `make -n test` a true
# dry-run (no implicit `+` recursive execution) and preserves sticky exit 3
# (VOID timeout) from go-test-watch.sh without GNU Make normalizing it to 2.
GOTEST_TIMEOUT ?= 60m
test-go:
	@status=0; \
	keep() { [ "$$status" -eq 3 ] || status=$$1; }; \
	( $(TEST_RACE_DP_RECIPE) ) || keep $$?; \
	$(GO) vet ./... || keep $$?; \
	[ -z "$(GOTESTJSON)" ] || : > "$(GOTESTJSON)"; \
	bash ./scripts/go-test-json.sh "$(GOTESTJSON)" "$(GO)" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \
	bash ./scripts/go-test-json.sh "$(GOTESTJSON)" "$(GO)" -timeout $(GOTEST_TIMEOUT) -count=1 ./internal/testguard/ ./pkg/refactoraudit/ ./pkg/docsref/ ./pkg/memlockcensus/ ./pkg/dataplane/ ./pkg/config/ ./pkg/upgrade/manifest/ || keep $$?; \
	sh scripts/go-buildtag-census.sh || keep $$?; \
	sh scripts/go-deadcode-gate.sh; dc=$$?; if [ $$dc -eq 77 ]; then echo "test-go: go-deadcode-gate SKIPPED (no go1.26 toolchain; see script header)"; elif [ $$dc -ne 0 ] && [ $$status -eq 0 ]; then status=$$dc; fi; \
	exit $$status

# #17008/#18753: keep this scoped reachability gate on the analyser version
# measured by #17154 and on a resolver-selected toolchain that can run its SSA
# builder. The x/tools version in go.mod's tool directive may drift separately.
.PHONY: check-nft-deadcode
check-nft-deadcode:
	@DEADCODE_VERSION=$$(sed -n 's/^DEADCODE_VERSION=//p' scripts/go-deadcode-gate.sh | head -n 1); if [ -z "$$DEADCODE_VERSION" ]; then echo "check-nft-deadcode: FAIL: DEADCODE_VERSION not found in scripts/go-deadcode-gate.sh" >&2; exit 2; fi; \
	if GO_BIN=$$(GO="$(GO)" sh scripts/resolve-deadcode-go.sh); then \
		out=$$("$$GO_BIN" run "golang.org/x/tools/cmd/deadcode@$$DEADCODE_VERSION" -test -filter 'pkg/(daemon|nftables)' ./cmd/xpfd ./pkg/daemon ./pkg/nftables 2>&1); status=$$?; \
		if [ $$status -ne 0 ]; then printf '%s\n' "$$out"; echo "check-nft-deadcode: FAIL: analyser crashed (deadcode $$DEADCODE_VERSION exited $$status)" >&2; exit 2; fi; \
		findings=$$(printf '%s\n' "$$out" | grep -E '^pkg/nftables/|^pkg/daemon/daemon_nft[^/]*\.go:' || true); \
		if [ -n "$$findings" ]; then printf '%s\n' "$$findings"; echo "check-nft-deadcode: unreachable code found" >&2; exit 1; fi; \
	else \
		status=$$?; exit $$status; \
	fi


# #2114 scoped race gate: the dataplane-cell publication races
# (bootstrap-exit clear vs sampler/watcher/confirm-timer readers) and the
# A3 armed-gate registry races are only visible under -race — a plain
# `go test ./...` has no race teeth, and a full-repo -race run stays out
# of scope. The named patterns cover the daemon cell tests (incl. the
# #2116 NAT pool-alarm regressions and the forwarding-status adapter) and
# the pkg/dataplane armed-gate legs.
#
# #6743 r2-N3: the pkg/daemon pattern used to be just
# 'DataplaneCell|NATPoolAlarm|ForwardingStatus|BootstrapExit', which matched
# 19 of 1118 tests and EXCLUDED every test that runs a loop goroutine
# against a concurrently emptied cell — the event-stream binders, the
# capability probes, the escape binders. A -run filter is a NAME predicate
# over a PROPERTY-defined set, so widening it once is not the whole fix:
# pkg/daemon's TestRaceGateCoversTheConcurrencyBinders parses THIS recipe
# and fails if any test in the declared concurrency-binder files stops
# matching. Keep the `-run '<pattern>'` single-quoted spelling — that canary
# reads it.
#
# #6550: the pkg/cluster leg. Before it, NO make target ran ./pkg/cluster
# under -race at all, so the cluster Monitor's concurrent-map fatal (poll
# goroutine vs UpdateGroups) and the #7257 heartbeat start/stop race were
# not races CI had failed to catch — they were races CI had no path to
# observe. The selection is the two packages' race PROBES only (they are
# ~2s combined at -count=2); pkg/cluster's non-race tests stay on the
# plain `go test ./...` leg. Keep the `-run '<pattern>'` single-quoted
# spelling here too: pkg/cluster's TestRaceGateCoversTheClusterProbes6550
# parses this line, and pkg/daemon's canary reads the FIRST -run line in
# this recipe, so this leg must stay BELOW the pkg/daemon one.
define TEST_RACE_DP_RECIPE
race_status=0; \
race_keep() { [ "$$race_status" -eq 3 ] || race_status=$$1; }; \
for alt in DataplaneCell NATPoolAlarm ForwardingStatus BootstrapExit RuntimeDataplaneNeverBareRootManager EventStreamFallbackLoop ConnectedDrain RunUserspaceEventStream LiveDataPlane_ GRPCShowBuffers_ SystemAction_ GRPCServer_ RESTServer_ ManagementProbe ConsoleCLIProbeWiring FullResync ReconcilePassUsesOneDataplaneSnapshot ReconcileBlackholeWrappersStillReloadPerCall MTUWarningsCrossCommitRace ReappliesRSSKey; do \
  $(GO) test -list "^Test.*($$alt)" ./pkg/daemon/ | grep -q '^Test' || { echo "test-race-dp: pkg/daemon -run alternative $$alt matches no test" >&2; race_keep 1; }; \
done; \
bash ./scripts/go-test-watch.sh $(GO) test -race -timeout $(GOTEST_TIMEOUT) ./pkg/daemon/ -run 'DataplaneCell|NATPoolAlarm|ForwardingStatus|BootstrapExit|RuntimeDataplaneNeverBareRootManager|EventStreamFallbackLoop|ConnectedDrain|RunUserspaceEventStream|LiveDataPlane_|GRPCShowBuffers_|SystemAction_|GRPCServer_|RESTServer_|ManagementProbe|ConsoleCLIProbeWiring|FullResync|ReconcilePassUsesOneDataplaneSnapshot|ReconcileBlackholeWrappersStillReloadPerCall|MTUWarningsCrossCommitRace|ReappliesRSSKey' -count=2 || race_keep $$?; \
for alt in ArmedGate PreArm AllConcurrentSaveNoRace StatusPathReadRacesCompileWrite DetachXDPIsSerializedWithFenceLease RSSBootKeyFIFOAtThePathNeverBlocks RSSKeyReapply HungProbeIsBoundedByTheDiagnosticBudget19110 NeverDetachesALinkRegisteredMeanwhile19110 AtMostOneOccupantProbeInFlight19110; do \
  $(GO) test -list "^Test.*($$alt)" ./pkg/dataplane/ | grep -q '^Test' || { echo "test-race-dp: pkg/dataplane -run alternative $$alt matches no test" >&2; race_keep 1; }; \
done; \
bash ./scripts/go-test-watch.sh $(GO) test -race -timeout $(GOTEST_TIMEOUT) ./pkg/dataplane/ -run 'ArmedGate|PreArm|AllConcurrentSaveNoRace|StatusPathReadRacesCompileWrite|DetachXDPIsSerializedWithFenceLease|RSSBootKeyFIFOAtThePathNeverBlocks|RSSKeyReapply|HungProbeIsBoundedByTheDiagnosticBudget19110|NeverDetachesALinkRegisteredMeanwhile19110|AtMostOneOccupantProbeInFlight19110' -count=2 || race_keep $$?; \
for alt in DoesNotRaceUpdateGroups6550 DoesNotHoldMuAcrossManagerCallback6550 DoesNotRaceStopHeartbeat7257 StartHeartbeatSupersededByStopDoesNotPublish7257; do \
  $(GO) test -list "^Test.*($$alt)" ./pkg/cluster/ | grep -q '^Test' || { echo "test-race-dp: pkg/cluster -run alternative $$alt matches no test" >&2; race_keep 1; }; \
done; \
bash ./scripts/go-test-watch.sh $(GO) test -race -timeout $(GOTEST_TIMEOUT) ./pkg/cluster/ -run 'DoesNotRaceUpdateGroups6550|DoesNotHoldMuAcrossManagerCallback6550|DoesNotRaceStopHeartbeat7257|StartHeartbeatSupersededByStopDoesNotPublish7257' -count=2 || race_keep $$?; \
for alt in 17175 18760 9051; do \
  $(GO) test -list "^Test.*($$alt)" ./pkg/grpcapi/ | grep -q '^Test' || { echo "test-race-dp: pkg/grpcapi -run alternative $$alt matches no test" >&2; race_keep 1; }; \
done; \
bash ./scripts/go-test-watch.sh $(GO) test -race -timeout $(GOTEST_TIMEOUT) ./pkg/grpcapi/ -run '17175|18760|9051' -count=2 || race_keep $$?; \
bash ./scripts/go-test-watch.sh $(GO) test -race -timeout $(GOTEST_TIMEOUT) -run 'Race|Concurrent' -count=1 $$($(GO) list ./pkg/... ./cmd/...) || race_keep $$?; \
(exit $$race_status)
endef

test-race-dp:
	@$(TEST_RACE_DP_RECIPE)

# #16715: the property leg above races every Race/Concurrent-named test
# in pkg/ and cmd/ by property, not by a hand-kept package list, so the
# SNMP #13127 and syslog #9916 cells (and the next race-named cell in
# any package) run under -race in `make test-go` via the test-race-dp
# leg. It deliberately has no per-package -list pre-check:
# -run 'Race|Concurrent' matching zero tests in a package is a
# legitimate empty result, and pkg/docsref's
# TestRaceGateCoversAllRaceNamedTests16715 census fails if any
# race-named test falls outside every -race leg. Packages with no
# such test still compile under -race, so a build-tag or vet-class
# rot in a race build is not hidden. The three name-filtered legs
# above keep their -count=2/-list pinning unchanged.
#
# #15241 (A58-04): each alternative of every test-race-dp -run pattern is
# selected with `go test -list` before the race run, so renaming a
# race-leg test (or mistyping an alternative, as HeartbeatStartSuperseded
# was mistyped for TestStartHeartbeatSupersededByStopDoesNotPublish7257)
# fails the leg instead of silently losing its -race run.

# Rust userspace-dp correctness suite (#4006). userspace-dp is a
# binary-only crate (no [lib] target), so its unit tests live in the bin
# and are reached via --bins; --tests adds any tests/ integration tests.
# Run in --release, matching build-userspace-dp so compiled artifacts are
# shared rather than rebuilt.
#
#   --bins --tests         select the correctness suite. Benches are
#                          deliberately excluded: criterion's harness
#                          (harness = false) rejects libtest's
#                          --test-threads flag, so running them here would
#                          break the run. #5190: benches are NOT run by any
#                          make target or CI job, and only two of them
#                          (prefix_set_lookup, runtime_view_refresh) even
#                          emit a failing verdict — the rest print numbers
#                          for a human and always exit 0. Do not treat a
#                          `cargo bench` exit status as a perf gate.
#   -- --test-threads=1    serialize the harness. Some dataplane socket
#                          tests can wedge in __skb_wait_for_more_packets
#                          when run concurrently; single-threaded execution
#                          avoids the intermittent hang. Runtime for the
#                          full suite is a few minutes (thousands of tests)
#                          — slower than the Go suite but a real gate.
#
# A non-zero cargo exit propagates: this is a plain recipe line, so Make
# fails the target on any command that exits non-zero (no `-` prefix / no
# `|| true` swallows the failure).
#
# #6610: a `cargo check --benches` leg runs FIRST. Benches are still never
# RUN here (criterion's harness = false rejects --test-threads, and the
# numbers are for a human), but they must at least COMPILE, and compiling
# them is what evaluates their `const _: () = assert!(...)` invariants.
# That distinction is the whole point: #6610 was a runtime `attempt to add
# with overflow` in benches/snat_allocator.rs that a compile-only check
# could NOT have caught, so the fix made the invariant it violated a CONST
# assert. A compile check now catches a reintroduction of that class,
# rather than only catching a bench that stopped compiling.
#
# Cheap: cold ~2.5 min (shared with the --release artifacts below only
# partially, since this is a dev-profile check), warm ~0s.
#
# #9499 member 1: a THIRD leg makes integer overflow an executed failure
# oracle. The --release leg is the only other leg that runs tests, and a
# release build has overflow-checks OFF, so a wrap was caught only when a
# test happened to assert the exact wrapped value. This leg runs the exact
# target-qualified paths recorded in debug-leg.tests; the live validator
# compares every target's `--list` and `--list --ignored` output before Cargo
# executes the registry-derived exact argv. Registry additions/removals
# therefore fail closed instead of silently widening or shrinking the oracle.
#
# It is not decoration: with `parsed.seq.wrapping_add(seg_len)` in
# afxdp/frame/tcp.rs mutated to `parsed.seq + seg_len`, the --release leg
# stays green and this leg fails
# reject_rst_v4_for_syn_at_seq_max_wraps_ack_to_zero_9499 with "attempt to
# add with overflow" (docs/log/9499.md). Measured on a loaded host: ~3.5 min
# cold build, ~65 s run (2489 tests).
#
# #16439 Leg 3: the `debug-log`-only regression cells run in no other
# leg. `accumulate_carries_policy_revoked_sessions_10021` lives in a
# module gated `#[cfg(feature = "debug-log")]`, so it is absent from
# every default-feature test binary; the discriminating assertions of
# `direct_tx_tuple_mismatch_recycles_frame_exactly_once` (#4041) and
# of the two #9782 no-false-mismatch cells sit inside
# `if cfg!(feature = "debug-log")`, so they are dead without the
# feature. This leg runs exactly those four cells with the feature
# enabled, using `--exact` so a rename or deletion matches nothing —
# and 0 passed is a failure, because the leg first greps Cargo's
# `--list` output for the four full paths and requires each exactly
# once before executing any of them. Deleting
# `interval.policy_revoked_sessions` from `accumulate` or restoring
# the #4041 duplicate `push_front` reds this leg. Profile is dev
# (matching Leg 2), not `--release`: the feature, not the profile,
# is what gates these cells, and a second release-feature build
# would double the cold cost for no additional oracle.
DEBUG_LOG_CELLS_16439 := afxdp::worker::loop_body::debug_report::policy_revoked_sessions_fold_tests::accumulate_carries_policy_revoked_sessions_10021 afxdp::tx::dispatch::tests::enqueue_failure::direct_tx_tuple_mismatch_recycles_frame_exactly_once afxdp::tx::dispatch::tests::enqueue_failure::direct_tx_pat_translation_is_not_a_tuple_mismatch_9782 afxdp::tx::dispatch::tests::segmentation::segmentation_pat_translation_survives_expected_ports_9782 afxdp::worker::loop_body::debug_report::shared_umem_debug_report_19419_tests::shared_umem_idle_and_cross_nic_emit_no_false_frame_leak_19419 afxdp::worker::loop_body::debug_report::shared_umem_debug_report_19419_tests::shared_umem_and_private_real_leak_emit_exact_frame_leak_19419 afxdp::worker::loop_body::debug_report::rx_wake_diag_19854_tests::rx_wake_poll_classifier_and_rendered_diag_cover_all_outcomes_19854
# #19133, #20188: one file per `make` run (each recipe line is its own `sh -c`
# whose parent is make, so $PPID names the run) where each failed leg records
# itself. `lint-rust-baseline` and `check-userspace-dt-needed` are recorded
# recipe legs (Legs 4 and 5) rather than Make prerequisites so a lint-baseline
# failure can never suppress Legs 0-3.
TEST_RUST_LEGS_FAILED = "$${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-test-rust-failed-legs.$$PPID"
test-rust:
	# #19133, #20188: EVERY leg runs. A failed leg records itself instead of
	# stopping make, so a red leg (including lint-rust-baseline) can no longer
	# hide the legs after it, and the last line exits nonzero naming every
	# failed leg.
	# scripts/test-rust-leg1-selftest.sh pins this (make test-rust-leg1-lib).
	@rm -f $(TEST_RUST_LEGS_FAILED)
	# Leg 0: compile bench invariants only; benches are never executed.
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh check --manifest-path userspace-dp/Cargo.toml --benches \
		|| echo "Leg 0: cargo check --benches" >>$(TEST_RUST_LEGS_FAILED)
	# Leg 1: full release suite; overflow checks remain off by design.
	# --no-fail-fast (#19133): without it cargo stops at the first red test
	# binary, so a red unit cell hid every userspace-dp/tests/* target.
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release \
		--bins --tests --no-fail-fast -- --test-threads=1 \
		|| echo "Leg 1: release suite (--bins --tests)" >>$(TEST_RUST_LEGS_FAILED)
	# Leg 2: validate the exact target-qualified oracle, then run one debug argv.
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/debug-leg-census.py --manifest userspace-dp/Cargo.toml \
		|| echo "Leg 2: debug-leg census" >>$(TEST_RUST_LEGS_FAILED)
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml \
		--bins --tests -- --test-threads=1 --exact $$(cut -f2 userspace-dp/debug-leg.tests | tr '\n' ' ') \
		|| echo "Leg 2: debug argv" >>$(TEST_RUST_LEGS_FAILED)
	# Leg 3 (#16439): debug-log-only cells, exact-named and listed first.
	CARGO="$(CARGO)" sh -c 'set -eu; listed="$$(userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --features debug-log --bin xpf-userspace-dp -- --list)"; for cell in $(DEBUG_LOG_CELLS_16439); do count=$$(printf "%s\n" "$$listed" | grep -c -F -x "$$cell: test" || true); if [ "$$count" != "1" ]; then echo "test-rust Leg 3 (#16439): expected exactly one listed debug-log cell $$cell, found $$count" >&2; exit 1; fi; done; userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --features debug-log --bin xpf-userspace-dp -- --test-threads=1 --exact $(DEBUG_LOG_CELLS_16439)' \
		|| echo "Leg 3: debug-log cells" >>$(TEST_RUST_LEGS_FAILED)
	# Leg 4 (#20188): rustc lint baseline ratchet (recorded leg so a new
	# diagnostic does not stop make before Legs 0-3 run).
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/rust-lint-baseline.py \
		|| echo "Leg 4: lint-rust-baseline" >>$(TEST_RUST_LEGS_FAILED)
	# Leg 5 (#20188): static snapshot provenance and DT_NEEDED boundary.
	make --no-print-directory CARGO="$(CARGO)" check-userspace-dt-needed \
		|| echo "Leg 5: check-userspace-dt-needed" >>$(TEST_RUST_LEGS_FAILED)
	@if [ -s $(TEST_RUST_LEGS_FAILED) ]; then echo "test-rust: FAILED legs:" >&2; sed 's/^/  /' $(TEST_RUST_LEGS_FAILED) >&2; rm -f $(TEST_RUST_LEGS_FAILED); exit 1; fi; rm -f $(TEST_RUST_LEGS_FAILED); echo "test-rust: every leg passed"


# #17200: clippy gate for the userspace dataplane. Clippy could not
# complete on this crate until #17200 (deny-by-default
# `clippy::mut_from_ref` at umem/mmap.rs and `clippy::never_loop` in a
# #15950 test), so the 246 `#[expect(clippy::…)]` attributes were
# unfalsifiable ceremony. This target makes them falsifiable: leg 1
# runs the full `--all-targets` clippy with
# `-D unfulfilled_lint_expectations`, so a stale `#[expect]` (a
# suppressed lint that no longer fires) reds the gate instead of
# staying a warn-level diagnostic among ~2.7k warn-level warnings.
# `-D warnings` is deliberately NOT used: leg 1 is not warning-clean
# enough for it. Leg 2 denies `clippy::correctness` and
# `clippy::suspicious`, the two groups that must never regress. The
# shim-parity tests deliberately load the same `userspace-xdp/src/*.rs`
# file as a module from several test modules (each executes the real
# shim source on the host), so `clippy::duplicate_mod` is allowed for
# the deny pass only — that intentional multi-load is the parity
# harness, not a duplicate production module. NOT wired into
# `make test` (heavy cold clippy build); CI runs it in the Rust job
# beside the all-targets compile check.
.PHONY: clippy-rust
clippy-rust:
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh clippy --manifest-path userspace-dp/Cargo.toml --workspace --all-targets -- -D unfulfilled_lint_expectations
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh clippy --manifest-path userspace-dp/Cargo.toml --workspace --all-targets -- -D clippy::correctness -D clippy::suspicious -A clippy::duplicate_mod
# #17190: rustc warning ratchet — fail on any new/increased (profile,lint,file) warning
# vs userspace-dp/lint-baseline.tsv. Mechanical lints are also #![deny] in
# src/main.rs and src/bin/fairness-eval.rs. Runs the pinned toolchain via
# RUSTUP_TOOLCHAIN (the census script invokes cargo in argv form, so a
# `cargo +<pinned>` string would not survive as an executable name).
.PHONY: lint-rust-baseline
lint-rust-baseline:
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh --exec python3 scripts/rust-lint-baseline.py

# #20189: verify the standalone cargo-fuzz workspace (lib_facade.rs + all five
# fuzz_targets binaries) resolves and type-checks against userspace-dp/src.
.PHONY: fuzz-check
fuzz-check:
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh check --manifest-path userspace-dp/fuzz/Cargo.toml --all-targets


# #10204: prove the release helper's static snapshot provenance and dynamic
# dependency boundary on every Rust gate. The map must come from a fresh
# relink; an empty/stale map would make zero archive-member counts look like a
# false pass.
check-userspace-dt-needed:
	@set -eu; \
	target_dir=$${CARGO_TARGET_DIR:-userspace-dp/target}; \
	map="$$target_dir/xpf-userspace-dp-10204.map"; \
	bin="$$target_dir/release/xpf-userspace-dp"; \
	rm -f "$$map"; \
	touch userspace-dp/src/main.rs; \
	CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh rustc --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp -- -C link-arg=-Wl,-Map,"$$map"; \
	test -s "$$map" || { echo "#10204: cargo rustc produced no non-empty linker map: $$map" >&2; exit 1; }; \
	test -x "$$bin" || { echo "#10204: cargo rustc produced no executable: $$bin" >&2; exit 1; }; \
	python3 scripts/check-userspace-dt-needed-10204.py "$$bin" "$$map"


# #9499 member 2: UB detection. `make test-rust` above makes an integer WRAP an
# executed failure; nothing makes undefined behaviour one. The crate carries
# `unsafe` that only a UB oracle can judge -- FlowFairState::new_boxed writes
# MaybeUninit fields through raw pointers, and a missed field or a bad drop
# target is invisible to every other gate in the tree.
#
# It is a REGISTERED SUBSET, not the crate: measured at 16df7c8c7,
# `cargo +nightly miri test --bins -- afxdp::frame::` ran 1021 s and then
# stopped on an `unsupported operation: open ... when isolation is enabled`
# from a test that reads a file. Miri over this crate is neither fast nor
# uniformly clean, so userspace-dp/MIRI.registry names what runs and what floor
# each module must meet, and `miri-census` below makes every module OUTSIDE the
# subset say so in writing.
#
# The scoring is the point. `cargo miri test -- <filter>` that matches NOTHING
# prints `0 passed` and exits 0, so scripts/miri-leg.sh judges the LOG: a
# missing result line, `0 passed`, a count below the registered floor, and an
# `unsupported operation` are all FAILURES rather than skips. Heavy and
# single-threaded -- run it as the only heavy job on a shared box. Not folded
# into `make test`, which must stay runnable without a nightly toolchain.
test-miri:
	bash scripts/miri-leg.sh

# The claim census (#9499 member 2). Every file under userspace-dp that
# mentions Miri -- a `cfg(not(miri))` exclusion or a prose claim that something
# "keeps miri coverage" -- is either run by a registered module or declared in
# userspace-dp/MIRI.unregistered with a one-line reason.
#
# This is what stops the registry shrinking in silence. Deleting its last line
# does not make `make test-miri` quieter; it makes this census report every
# claim that line was covering as undeclared, and exit 1. #9499's finding was
# four in-tree comments asserting Miri coverage while NO target ran Miri at
# all, so the equivalence it refuses is "a comment about coverage" = "coverage".
# Hermetic file scan, well under a second; also runs inside `make selftest`.
miri-census:
	sh scripts/miri-census.sh

# Self-test the census and the leg's scorer. Both fail INVISIBLY: a broken
# claim matcher reports a CLEAN BOARD and a broken scorer reports a clean run,
# so each defence is asserted by a MUTATION that must flip the verdict, against
# a sandbox repo built from scratch (never the real worktree -- a self-test
# that edits the tree it checks cannot tell its own mutant from your work).
# The leg cells drive the real scripts/miri-leg.sh over a stub cargo replaying
# fixture logs, so the parser under test is the shipped one. Hermetic: no
# cargo, no Miri, no cluster.
test-miri-census-lib:
	bash ./test/incus/miri-census-selftest.sh

# Standalone convenience view of the refactoring-heatmap drift (#1661
# item 8). Regenerates scripts/refactoring-audit.sh output to a temp
# file and diffs it against the committed
# docs/refactoring-audit-current.txt, printing the exact drift and the
# one-line regenerate command.
#
# NOTHING IN `make test` FAILS ON WHAT THIS TARGET REPORTS (#7253). Global
# heatmap staleness stopped being a gate: it is a repo-GLOBAL property, so
# any file crossing 1500 or 2000 LOC anywhere flipped it for every author
# on the board, and #7235, #7252 and #7254 all regenerated it inside one
# hour — #7252 was already stale when it merged. The gate that remains is
# pkg/refactoraudit's TestTouchedFileCrossedModularityThreshold, which reds
# only the author who grew a file THEY TOUCHED past a threshold and is
# derived from that branch's own diff, so it cannot go stale. Converging
# the global artifact is `make audit-refresh`'s job, not a PR author's.
#
# This target's verdict MUST agree with the suite, or the two surfaces
# teach opposite lessons and both get ignored — which is how the artifact
# came to sit stale for 21 consecutive commits (#6617). So it exits 0 on
# every kind of staleness and reserves exit 1 for a MALFORMED artifact,
# which is a real defect the suite does still fail on:
#
#   no diff                       -> up to date, exit 0
#   LOC-only (same files+tiers)   -> ADVISORY refresh, exit 0
#   a file entered/left/retiered  -> STALE, exit 0 (run `make audit-refresh`)
#   malformed rows / dead generator -> ERROR, exit 1 (the suite fails too)
#
# For a machine-readable staleness predicate — a timer deciding whether to
# refresh — use `bash scripts/refactoring-audit-refresh.sh --check`, which
# exits 1 when the artifact is behind. That is a job's question, not a
# developer's.
#
# The full `diff -u` is printed either way, so a refresh is still one
# command away when you want the numbers current.
#
# Recipe notes: Make runs the recipe in one shell without `set -e`, so
# each step's failure is handled explicitly. `trap ... EXIT` guarantees
# the temp files are removed on every exit path. The awk projection
# drops the LOC column ($$2), leaving "tier path" — the canary's
# criterion — and sorts it so row order cannot affect the verdict.
# #6937 struct-heterogeneity drift. Standalone, like audit-check, and for
# the same reason: this is a repo-GLOBAL snapshot, so making it a gate
# would flip it for every author whenever any struct anywhere crossed a
# floor (see pkg/refactoraudit/doc.go on why global freshness stopped
# being a gate). The per-struct signal is reviewable in the artifact diff.
.PHONY: audit-structs
audit-structs:
	@mkdir -p "$$TMPDIR" && tmp=$$(mktemp) || { echo "ERROR: failed to create temp file in $$TMPDIR" >&2; exit 1; }; \
	trap 'rm -f "$$tmp"' EXIT; \
	bash scripts/refactoring-audit-structs.sh > "$$tmp" || { \
		echo "ERROR: scripts/refactoring-audit-structs.sh failed."; exit 1; }; \
	if [ ! -s "$$tmp" ]; then \
		echo "ERROR: generator produced no rows; refusing to report an empty audit."; \
		exit 1; \
	fi; \
	if diff -u docs/refactoring-audit-structs.txt "$$tmp"; then \
		echo "struct audit: up to date ($$(wc -l < "$$tmp") rows)"; \
	else \
		echo ""; \
		echo "struct audit is stale. Regenerate with:"; \
		echo "  bash scripts/refactoring-audit-structs.sh > docs/refactoring-audit-structs.txt"; \
	fi

.PHONY: audit-check
audit-check:
	@mkdir -p "$$TMPDIR" && tmp=$$(mktemp) && com=$$(mktemp) && gen=$$(mktemp) || { \
		rm -f "$${tmp:-}" "$${com:-}" "$${gen:-}"; echo "ERROR: failed to create temp files in $$TMPDIR" >&2; exit 1; }; \
	trap 'rm -f "$$tmp" "$$com" "$$gen"' EXIT; \
	bash scripts/refactoring-audit.sh > "$$tmp" || { \
		echo "ERROR: scripts/refactoring-audit.sh failed."; \
		exit 1; \
	}; \
	for f in docs/refactoring-audit-current.txt "$$tmp"; do \
		if awk 'NF == 0 { next } \
			NF != 3 { print "  " FILENAME ": want 3 fields, got " NF ": " $$0; bad = 1; next } \
			$$1 != "[REFACTOR]" && $$1 != "[WATCH]" { print "  " FILENAME ": bad tier " $$1 ": " $$0; bad = 1; next } \
			$$2 !~ /^[0-9]+$$/ { print "  " FILENAME ": non-numeric LOC " $$2 ": " $$0; bad = 1 } \
			{ rows++ } \
			END { if (rows == 0) { print "  " FILENAME ": zero rows"; bad = 1 } exit bad }' "$$f"; then :; else \
			echo "ERROR: $$f is malformed."; \
			echo "  Validated BEFORE the diff, and on BOTH the committed artifact and the"; \
			echo "  freshly generated one. Doing it after the diff let an identically"; \
			echo "  malformed pair pass as 'up to date', and checking only the committed"; \
			echo "  side let a broken generator through — while the Go parser rejected"; \
			echo "  each. This target must not report green on input the suite refuses."; \
			exit 1; \
		fi; \
	done; \
	if diff -u docs/refactoring-audit-current.txt "$$tmp"; then \
		echo "audit-check: refactoring-audit-current.txt is up to date"; \
		exit 0; \
	fi; \
	if awk 'NF != 3 { print "  malformed row (want 3 fields, got " NF "): " $$0; bad = 1 } \
		END { exit bad }' docs/refactoring-audit-current.txt; then :; else \
		echo "ERROR: docs/refactoring-audit-current.txt has malformed rows."; \
		echo "  The Go parser requires exactly 3 fields; this target used to project"; \
		echo "  \$$1,\$$3 and silently ignore extra ones, so a hand edit could pass here"; \
		echo "  and fail the test suite."; \
		exit 1; \
	fi; \
	awk '{print $$1, $$3}' docs/refactoring-audit-current.txt | LC_ALL=C sort > "$$com"; \
	awk '{print $$1, $$3}' "$$tmp" | LC_ALL=C sort > "$$gen"; \
	if cmp -s "$$com" "$$gen"; then \
		echo "audit-check: ADVISORY — same files, same tiers; only the LOC snapshot drifted."; \
		echo "  This target compares the (tier, path) projection SORTED, so it is blind to"; \
		echo "  LOC values and to row order BY DESIGN — that is what makes LOC advisory."; \
		echo "  No test fails on this. It is NOT a statement about the whole suite:"; \
		echo "  TestHeatmapArtifactWellFormed still checks each row's LOC against its"; \
		echo "  tier band and checks generator sort order, and can fail while this target is"; \
		echo "  green. Run 'go test ./pkg/refactoraudit/' for the authoritative answer."; \
		echo "  Refresh when convenient:"; \
		echo "    make audit-refresh"; \
		exit 0; \
	fi; \
	echo "audit-check: STALE — a file entered the audit, left it, or changed tier."; \
	echo "  This is NOT a failure and no test reds on it (#7253): the heatmap is a"; \
	echo "  repo-global snapshot that any unrelated file can invalidate, so keeping it"; \
	echo "  current is a job's work, not yours. Converge it with:"; \
	echo "    make audit-refresh"; \
	echo "  If one of the files above is one YOU grew past a threshold, the test that"; \
	echo "  says so is pkg/refactoraudit.TestTouchedFileCrossedModularityThreshold,"; \
	echo "  and regenerating this artifact will not silence it."; \
	exit 0

# Periodic heatmap refresh job (#7253). Regenerates
# docs/refactoring-audit-current.txt and COMMITS it, so global freshness
# converges without interrupting a PR author who did nothing wrong. Run it
# by hand, or wire it as a timer on a master checkout; add --push there
# (the docs-only maintenance carve-out from docs/engineering-style.md
# first principle #6, the same one /sync-history takes). Refuses to commit
# an empty heatmap, and commits only the artifact path even on a dirty
# tree. Self-tested hermetically by pkg/refactoraudit's
# TestRefreshJobConvergesTheGlobalArtifact — no repo state involved.
.PHONY: audit-refresh
audit-refresh:
	bash scripts/refactoring-audit-refresh.sh

# Upgrade/install docs canary (#2001). Fails if either of the two
# misleading upgrade-install doc phrasings reappears: "symlinks into the
# staging path" in the install-layout doc (the live sbin links resolve
# THROUGH versions/current after the #1964 seed, not into staging) or
# the phantom symbol `manifest.Managed` (the managed-binary SSOT is the
# unexported `managed` slice + All()/Names()/LockstepNames()). Standalone
# by design — same posture as audit-check; NOT a dependency of `test`.
.PHONY: docs-check
docs-check:
	bash scripts/docs/check-upgrade-docs.sh
	bash scripts/docs/check-no-ci-claims.sh

# Single entry point for the day-0/image/dist/deploy self-tests (#4210 H-19).
# Before this, scripts/image/test-grow-root.sh, test_bake_sign_ordering.py,
# scripts/dist/selftest.sh, and scripts/deploy/test_xpf_deploy_*.py all passed
# but were reachable from NO target — a regression re-introducing
# sign-before-validate (#4017) or breaking the grow-root stamp discipline
# (#2047) merged green because nothing ran them. `make selftest` discovers and
# runs them all in one aggregate pass. It needs no live Incus cluster or
# network, but it is not hermetic or a few-second gate: image/distribution
# legs use host tools such as minisign, GPG, and libguestfs. The 60-check
# signed-qcow roundtrip took about 51 seconds on the maintainer host; the full
# aggregate can take longer. Missing tools produce a named SKIP (including
# how many distribution checks were skipped), not a false PASS. The #6923 BPF
# probe uses `sudo -n` when passwordless sudo exists and SKIPs otherwise.
# Standalone by design: this aggregate is not a step in either pull-request
# workflow; run it before touching image/day-0/dist/deploy tooling. The
# Incus/QEMU image boot matrix (scripts/image/validate.py)
# and loss-cluster smokes are NOT included; they need a hypervisor.
.PHONY: selftest
selftest: close-keyword-lint
	sh scripts/run-selftests.sh

# Reachability census over the RUNNABLE HARNESSES, one layer above `make
# selftest` (#8302). `run-selftests.sh` carries three censuses and each exists
# because a test accumulated on disk that NOTHING ran; one layer up — the
# cluster/measurement harnesses — there was no census at all, and 28 of 41
# runnable harnesses were reached by nothing. 15 of those are GATES: the #4800
# new-flow ceiling (whose own doc opens "the code ships; the measurement is
# OWED"), the #905 mouse-latency matrix, #1827 FBF steering, #1922
# commit-confirmed rollback, #2261 DHCP lease failover, #7360 persistent-NAT
# failover, #1736 WireGuard interop, and the CoS/fairness sweeps.
#
# Every runnable harness must be INVOKED by a Makefile recipe — directly or
# transitively through another invoked harness — or declared in
# test/incus/HARNESSES.unreached with a one-line reason. That list is only
# allowed to SHRINK: the census fails if an entry becomes reached, or stops
# existing, or carries no reason.
#
# A mention in a comment, a similarly-named target, a `bash -n` lint, or a bare
# relative path in a lint list does NOT count as an invocation — all four are
# real shapes in this Makefile, and all four are mutation cells in
# test/incus/harness-census-selftest.sh. Hermetic: a pure file scan, <1 s.
# Also runs inside `make selftest`.
.PHONY: harness-census test-harness-census-lib
harness-census:
	sh scripts/harness-census.sh

# Self-test the census itself. This is a gate ABOUT gates, so its failure mode
# is invisible: a census whose matcher is broken reports a CLEAN BOARD, and
# every green run of a broken census looks exactly like a healthy one. Each
# defence is therefore asserted twice — a fixture that must score UNREACHED,
# and a MUTATION of the census that must make that same fixture flip. A
# mutation that does not flip is an ESCAPE and fails this target.
test-harness-census-lib:
	bash ./test/incus/harness-census-selftest.sh

# #18038: every kernel-mutating Go test source in the guarded packages is
# registered with its mutation class, isolation boundary, and proof. The
# scanner checks registry entries in both directions and class floors; the
# test fixture mutates each failure direction so a blind census cannot pass.
.PHONY: host-mutation-census test-host-mutation-census-lib
host-mutation-census:
	sh scripts/host-mutation-census.sh

test-host-mutation-census-lib:
	python3 test/incus/test_host_mutation_census.py

# #18645: the instruction census. A temporary instruction carries an expiry
# marker (an `Expires-when:` line naming `#NNNN closed`, or a free-text
# condition plus a `Review-by:` date at most 180 days ahead; grammar in
# scripts/instructions-census.py and the campaign skill). Scope: docs/,
# .claude/skills/, test/incus/, scripts/, this Makefile, CLAUDE.md (read, never
# written), README.md, AGENTS.md and pkg/**/README.md.
# - `instructions-census` (also CI, against the PR's base, and `make selftest`)
#   fails bad marker syntax everywhere, and a past Review-by date ONLY in files
#   the change touches (merge-base with origin/master, plus uncommitted and
#   untracked files), so a calendar day cannot red every open PR at once.
# - `instructions-census-online` is the campaign keeper's hourly SWEEP
#   (--online --all): every marker, expired dates and CLOSED issues, plus a
#   14-day lead-time warning. It exits 77 (SKIP) without `gh`, which make
#   reports as a failure: a skipped check is not a pass.
.PHONY: instructions-census instructions-census-online test-instructions-census-lib
instructions-census:
	python3 scripts/instructions-census.py --base origin/master

instructions-census-online:
	python3 scripts/instructions-census.py --online --all

test-instructions-census-lib:
	bash ./test/incus/instructions-census-selftest.sh

# #18645: the mirror census. Text deliberately copied into several Markdown
# files sits between `<!-- mirror:<id> n=<copies> -->` and
# `<!-- /mirror:<id> -->`; the census fails when same-id blocks differ after
# whitespace normalisation, when the block count is not the declared n, or when
# a block has no partner. Hermetic; runs in CI and in `make selftest`.
.PHONY: mirror-census test-mirror-census-lib
mirror-census:
	python3 scripts/mirror-census.py

test-mirror-census-lib:
	bash ./test/incus/mirror-census-selftest.sh

# #18645: self-test the shared deb version allocator (scripts/next-deb-version.sh,
# see the DEB_VERSION comment below). Hermetic: a private counter, never the
# shared one.
.PHONY: test-next-deb-version-lib
test-next-deb-version-lib:
	bash ./scripts/next-deb-version-selftest.sh

# #17317 (R4-Q59-02): tracked-artefact admission census. Fails when `git ls-files`
# contains any file > 1 MiB or a banned artefact path (perf.data, *.perf.data,
# *.pcap, *.pcapng, *.o, .gocache/*, target/*) not explicitly listed with a
# reason in scripts/tracked-artefact-allowlist.txt, or when any allowlist row
# is stale. Hermetic; runs in CI and `make selftest`.
.PHONY: tracked-artefact-census test-tracked-artefact-census-lib
tracked-artefact-census:
	sh scripts/tracked-artefact-census.sh

test-tracked-artefact-census-lib:
	sh scripts/tracked-artefact-census-selftest.sh

# Bake the distributable appliance image (#1879 Path C): one
# offline-built bootable root disk (REVIEWED-PIN Ubuntu server cloudimg
# base — PINNED_BASE_RELEASE + PINNED_BASE_SHA256 in bake.py, not
# auto-latest; XPF_BASE_RELEASE overrides one run; linux-generic
# kernel >= 6.18, xpfd + cli + xpf-userspace-dp + day-0 config-drive
# loader), exported as a qcow2 for libvirt/KVM AND as an incus VM
# image (metadata tarball + the same qcow2). Includes the in-guest
# verify-dataplane validation gate. See docs/install-images.md.
.PHONY: image
image:
	python3 scripts/image/bake.py

# ── signed, hosted distribution (#1924) ───────────────────────────────────
# Hosting URL + signing key are CONFIG INPUTS, never hardcoded:
#   XPF_SIGN_SECKEY    canonical signer; keep the old key here during overlap
#   XPF_SIGN_SECKEYS   os.pathsep-separated additional keys, in signing order
#   XPF_GPG_KEY        OpenPGP key id that signs the apt Release
#   XPF_IMAGE_BASE_URL / XPF_APT_BASE_URL   publish destinations
#   XPF_PUBLISH_CMD    backend shim: $CMD <local-dir> <dest-base-url>
.PHONY: dist-sign dist-repo dist-publish dist-selftest

# Sign already-baked dist/ image artifacts (re-emit the per-version manifest
# signature). The bake also signs inline when XPF_SIGN_SECKEY is set; this is
# the standalone re-sign / rotation entry point.
# #9920 F-063: sign-manifest asserts the awk-derived set equals the bake's
# four-file set (+ validated/base_image_pinned/guest_kernel) before signing,
# so a tampered manifest is refused, not laundered.
# #9920 F-064: set -e is the belt (both fallible commands below are
# ||-guarded, so it only fires on the unexpected); the fail accumulator is
# the mechanism — every manifest is attempted, each failure names itself,
# and the trailing test fails the recipe iff any failed. Without it the
# recipe's status was the LAST iteration's: a failed rotation reported
# success and left the tree half-signed.

empty :=
space := $(empty) $(empty)
DIST_SIGN_SECKEY_ARGS = $(if $(XPF_SIGN_SECKEY),--seckey "$(XPF_SIGN_SECKEY)") \
	$(foreach key,$(subst :,$(space),$(XPF_SIGN_SECKEYS)),--seckey "$(key)")
dist-sign:
	@test -n "$(XPF_SIGN_SECKEY)$(XPF_SIGN_SECKEYS)" || { echo "set XPF_SIGN_SECKEY and/or XPF_SIGN_SECKEYS=<minisign seckey path(s)>"; exit 1; }
	@set -e; fail=; for m in dist/xpf-*.SHA256SUMS; do \
	    [ -f "$$m" ] || { echo "no dist/xpf-*.SHA256SUMS (run 'make image' first)"; exit 1; }; \
	    python3 scripts/dist/sign.py sign-manifest --manifest "$$m" \
	        $(DIST_SIGN_SECKEY_ARGS) \
	        $$(awk '{print "dist/" $$2}' "$$m") || { echo "dist-sign: $$m: FAILED" >&2; fail=1; }; \
	done; test -z "$$fail"

# Build the signed apt repo (flat default; XPF_APT_TOOL=reprepro to opt in).
# Bind the default dist-deb selection to the same authoritative version used by
# `make deb`; stale and higher-version files in append-only dist-deb are ignored.
dist-repo:
	@stamp=$$(sh "$(CURDIR)/userspace-dp/build_support/dp-source-stamp.sh") || { \
	  echo "FATAL: failed to compute userspace-dp source stamp (#19427)" >&2; exit 1; }; \
	XPF_GPG_KEY="$(XPF_GPG_KEY)" XPF_DEB_VERSION="$(DEB_VERSION)" \
	  XPF_DP_SOURCE_STAMP="$$stamp" \
	  sh scripts/dist/build-apt-repo.sh

# Fail-closed publish: verifies every artifact is signed, then dispatches
# XPF_PUBLISH_CMD once per URL. Refuses to upload anything unsigned.
dist-publish:
	python3 scripts/dist/publish.py --channel $${XPF_CHANNEL:-stable}

# Self-contained roundtrip gate: throwaway key -> sign -> verify ->
# tamper-fails -> flat repo build -> install.sh dry-run. No real key, no host.
dist-selftest:
	sh scripts/dist/selftest.sh

clean:
	rm -f $(BINARY) cli xpf-userspace-dp
	# Narrowed glob (#1476): the retained Rust shim object lives at
	# pkg/dataplane/userspace_xdp_bpfel.o. Cleaning it would break
	# `make build` because userspace_xdp_rust.go uses //go:embed.
	# We restrict to the legacy bpf2go `xpf*` prefix even though
	# every matching file is gone after the #1476 deletion — the
	# pattern stays as defence-in-depth against accidental
	# re-introduction by a future PR.
	rm -f pkg/dataplane/xpf*_bpfel.go pkg/dataplane/xpf*_bpfeb.go
	rm -f pkg/dataplane/xpf*_bpfel.o pkg/dataplane/xpf*_bpfeb.o
	rm -rf userspace-dp/target
# #18839: CARGO_TARGET_DIR defaults to the SHARED box-wide target dir, so an
# unconditional `rm -rf $(CARGO_TARGET_DIR)` here emptied every other lane's
# in-flight cargo build (observed 2026-11-01: a concurrent `make deb` died
# with "could not write output ... No such file or directory"). The decision
# is made by make, not the shell, so `make -n clean` does not even NAME the
# shared dir unless it would delete it.
# `dh clean` reaches this too: dh_auto_clean runs `make clean`, and
# dpkg-buildpackage runs dh clean, so before #18839 EVERY `make deb` emptied
# the shared dir. debian/rules now overrides dh_auto_clean as well.
#   - a per-worktree CARGO_TARGET_DIR (no overlap with the shared dir): removed;
#   - exactly the shared dir: kept, unless CLEAN_SHARED_CARGO=1 (loud);
#   - a parent or child of the shared dir, `/`, an empty value, or a value with
#     whitespace: refused, opt-in or not.
ifeq ($(clean_cargo_verdict),remove)
	rm -rf '$(subst ','\'',$(CARGO_TARGET_DIR))'
else ifeq ($(clean_cargo_verdict),shared)
ifeq ($(CLEAN_SHARED_CARGO),1)
	@echo "make clean: WARNING: CLEAN_SHARED_CARGO=1 deletes the box-wide SHARED cargo target dir; every other lane's in-flight cargo build on this host will fail (#18839)" >&2
	rm -rf $(CARGO_TARGET_DIR_SHARED)
else
	@echo "make clean: kept the box-wide shared cargo target dir ($(CARGO_TARGET_DIR_SHARED)); removed only userspace-dp/target. A per-worktree CARGO_TARGET_DIR is removed; CLEAN_SHARED_CARGO=1 forces the shared one (#18839/#19427)"
endif
else ifeq ($(clean_cargo_verdict),empty)
	@echo "make clean: REFUSING: CARGO_TARGET_DIR is set but empty, so it names no directory to remove (#18839)" >&2
	@false
else ifeq ($(clean_cargo_verdict),words)
	@echo "make clean: REFUSING: CARGO_TARGET_DIR contains whitespace; rm would delete each word as a separate path (#18839)" >&2
	@false
else ifeq ($(clean_cargo_verdict),root)
	@echo "make clean: REFUSING: CARGO_TARGET_DIR resolves to / (#18839)" >&2
	@false
else
	@echo "make clean: REFUSING to delete CARGO_TARGET_DIR: it contains, or lies inside, the box-wide shared cargo target dir (#18839)" >&2
	@false
endif

# #18839: hermetic selftest of the `clean` guard above. Dry runs only
# (`make -n clean`): the default env must not even NAME the shared cargo dir,
# a per-worktree dir is removed, a parent or child of the shared dir is refused,
# and CLEAN_SHARED_CARGO=1 is the only way to delete the shared one. A positive
# control rebuilds the pre-#18839 recipe and requires the detector to fire.
.PHONY: test-clean-shared-cargo-lib test-deb-cargo-isolation-lib
test-clean-shared-cargo-lib:
	sh ./scripts/clean-shared-cargo-selftest.sh

test-deb-cargo-isolation-lib:
	bash ./scripts/deb-cargo-isolation-selftest.sh

# #19139: vm-test-run.sh keeps a command's stdout/stderr in write order
# (hermetic: mock incus, control + mutation cells).
.PHONY: test-vm-test-run-lib
test-vm-test-run-lib:
	bash ./scripts/vm-test-run-selftest.sh

# #19133: test-rust reports every failure: every target inside leg 1
# (--no-fail-fast) and every leg (a red leg no longer stops the ones after it).
# Runs the real recipe from `make -n test-rust`: leg 1 with real cargo on a
# red fixture crate, and the whole recipe under a stub cargo and stub census
# that witness every leg and fail any one on request. The stub half needs only
# make and sh; the cargo half SKIPs (77) without the pinned toolchain.
.PHONY: test-rust-leg1-lib
test-rust-leg1-lib:
	bash ./scripts/test-rust-leg1-selftest.sh

# #19134: a reused vm-test-run.sh lane never re-tests the previous cargo
# binary: the target dir is cleaned on any doubt, and the clean stays inside
# the lane (real cargo, mock incus; the bind-mount cell needs unshare -Urm).
# Needs cargo.
.PHONY: test-vm-test-run-sync-lib
test-vm-test-run-sync-lib:
	bash ./scripts/vm-test-run-sync-selftest.sh

# Legacy standalone test environment management (single Incus VM/container).
# The standalone instance name defaults to xpf-fw; override it for an
# ad-hoc/renamed VM with `XPF_INSTANCE=<name> make test-deploy` (#2162). The
# env var flows through to setup.sh (INSTANCE_NAME=${XPF_INSTANCE:-xpf-fw}).
.PHONY: test-env-init test-vm standalone-test-vm test-ct test-deploy test-deploy-lib test-mutate-lib test-cluster-lock-lib test-target-services-lib test-cluster-env-lib test-iperf-throughput-lib test-cos-apply-lib test-mouse-elephant-lib test-fbf-steering-lib test-host-inbound-lib test-host-inbound test-host-inbound-failover test-wire-policy-deny test-wire-policy-deny-lib test-wire-appmatch-twins test-wire-appmatch-twins-lib test-wire-zone-matrix test-wire-zone-matrix-lib test-wire-hostinbound-deny test-wire-hostinbound-deny-lib test-wire-nat-frag-needed test-wire-nat-frag-needed-lib test-wire-conntrack-lifecycle test-wire-conntrack-lifecycle-lib test-cc-rollback-functional test-persistent-nat-failover test-dhcp-lease-failover test-ssh test-destroy test-status test-start test-stop test-restart test-logs test-journal test-screen-probe-lib mouse-target-up mouse-target-status mouse-target-destroy test-wire-gate-hermetic-lib test-failover-evidence-lib

.PHONY: test-v6-na-recovery-lib
test-env-init:
	./test/incus/setup.sh init

test-vm:
	./test/incus/setup.sh create-vm

standalone-test-vm: test-vm

test-ct:
	./test/incus/setup.sh create-ct

test-deploy: build build-ctl
	./test/incus/setup.sh deploy

# Self-test the raw-deploy reconciliation + sha-verify helpers (#2162/#2176)
# against a mocked fake VM. No incus, no cluster, no network — pure bash logic.
test-deploy-lib:
	bash ./test/incus/deploy-lib-selftest.sh

# Hermetically test the crash smokes' NTP-convergence precondition and its
# recorded XPF_FAILOVER_CLOCK_RESYNC=1 escape (#18614; was the #11872 resync).
test-failover-clock-lib:
	bash ./test/incus/failover-clock-selftest.sh

# Hermetically test the #11581 shared HA assurance parsers and metrics gate.
test-ha-assurance-lib:
	bash ./test/incus/ha-assurance-selftest.sh

# Hermetically test the #11581 failover client's JSON-stream lifecycle.
test-failover-client-lib:
	bash ./test/incus/failover-client-selftest.sh

# Self-test the mutation-harness scoring library (scripts/mutate-lib.sh).
# Hermetic: fixture logs only, no repo/compiler/cluster. The cell that matters
# is the REFUSAL one -- a single-language runner scores every cross-language
# mutation as an ESCAPE, because nothing it ran could have failed, and an
# escape is a claim that the code is untested. Also pins the three verdicts
# that are neither a kill nor an escape: a build break, a -race failure (which
# emits no `--- FAIL` line at all), and a full disk (which reds NAMED tests).
test-mutate-lib:
	bash ./scripts/mutate-selftest.sh
	bash ./scripts/go-test-json-selftest.sh
	bash ./scripts/no-git-stash-selftest.sh
	sh ./scripts/scratch-pinning-selftest.sh

# #19080: the Go tests that need a git checkout. Runner lanes sync no .git, so
# these skip there with a named reason (internal/testguard.RequireGitCheckout)
# and run here, in a lane that syncs a shallow repo (HEAD down to the
# merge-base, origin/master at the merge-base). Every named test must PASS; a
# skip or a missing test fails the leg. Run it as
#   scripts/vm-test-run.sh --with-git -- make test-git-leg
# Never in a mutation lane (no git metadata in a mutation sandbox).
test-git-leg:
	XPF_REQUIRE_GIT=1 bash ./scripts/test-git-leg.sh

# Self-test the #1875 shared-cluster lock cell (with-cluster.sh contention
# matrix) and the #4020 destructive-smoke lock preamble (every reboot/
# force-stop/failover smoke script routes through the lock, and the cell
# serializes/queues/re-enters correctly). Private lock path, mocked incus —
# no cluster, no network. Run this after touching the lock or smoke wiring.
test-cluster-lock-lib:
	bash ./test/incus/with-cluster-selftest.sh
	bash ./test/incus/cluster-cell-selftest.sh
	bash ./test/incus/cluster-build-identity-selftest.sh

# Self-test the #8040 target-service preflight. Every per-class harness
# (mouse-latency, fairness, CoS best-effort contention) needs live listeners
# on 5200-5211 and 6200-6211 at the VLAN-80 target; none could create one, and
# each checked only the single port it was about to use. So a run spent a
# build, a deploy and the shared cluster lock before discovering the target was
# unprovisioned, and named one missing port out of twenty-four.
# target-services.sh is now the one place that knows that contract; this gates
# its predicate (scoped, so an unrelated class does not block a two-port smoke)
# and its diagnosis (the whole grid, every missing port named). Hermetic —
# `incus` is stubbed, no cluster. mouse-target-setup-selftest.sh exits 77
# when unprivileged user namespaces or unshare/ip/ss are unavailable (which
# makes `make` fail non-zero, while scripts/run-selftests.sh classifies exit 77
# as SKIP; XPF_REQUIRE_NETNS=1 turns that SKIP into a failure).
test-target-services-lib:
	bash ./test/incus/target-services-selftest.sh
	bash ./test/incus/mouse-target-setup-selftest.sh

# #9551, #19534: refuse a negated, scope-disclaimed, or hyphen-compound GitHub
# close keyword. GitHub's parser does not read negation and treats `-` as a
# word boundary, so a sentence saying an issue stays open or a hyphen compound
# (`fail-closed #N`, `half-fixed: #N`) closes that issue when it reaches the
# default branch. scripts/close_keyword_lint_ci.sh holds the CI legs (commit
# range on push to master and workflow_dispatch; PR title, body, and commit
# range on pull_request) for the advisory CI workflow. Pre-push enforcement on
# direct-commit landings checks commits via `make close-keyword-lint` (Step 4
# checklist) and the opt-in `commit-msg` / `pre-push` hooks. `make selftest` reaches the
# lint's cells through scripts/run-selftests.sh's `scripts/test_*.py` glob.
#   close-keyword-lint           lint this branch's commit messages
#                                (origin/master..HEAD); PR=<n> lints that PR's
#                                body and commit messages instead (needs gh)
#   install-git-hooks            install the commit-msg and pre-push hooks:
#                                honours core.hooksPath, refuses to replace a
#                                different hook, and fails open in a worktree
#                                without the lint
#   test-close-keyword-lint-lib  the lint's cells (make selftest runs them too)
.PHONY: close-keyword-lint install-git-hooks test-close-keyword-lint-lib
close-keyword-lint:
	python3 ./scripts/close_keyword_lint.py $(if $(PR),--pr $(PR),--commits origin/master..HEAD)

install-git-hooks:
	bash ./scripts/git-hooks/install.sh

test-close-keyword-lint-lib:
	python3 -m unittest scripts/test_close_keyword_lint.py

# #19072: pin, verify and record the RSS hash key on the cluster's data
# interfaces (test/incus/rss-pin.sh). xpfd writes its own random key (one per
# boot with the #19072 fix, one per process before it) at every start and
# every config commit, overwriting a pin, so pin after the last config change
# and verify after each placement-sensitive cell. Pin takes the cluster lock;
# record and verify are read-only.
.PHONY: cluster-rss-pin cluster-rss-verify cluster-rss-record test-rss-pin-lib
cluster-rss-pin:
	BPFRX_CLUSTER_ENV="$(CLUSTER_ENV)" ./test/incus/rss-pin.sh pin
cluster-rss-verify:
	BPFRX_CLUSTER_ENV="$(CLUSTER_ENV)" ./test/incus/rss-pin.sh verify
cluster-rss-record:
	BPFRX_CLUSTER_ENV="$(CLUSTER_ENV)" ./test/incus/rss-pin.sh record "$(or $(LABEL),manual)"

# Hermetically test rss-pin.sh (#19072): mocked incus and ethtool over a fake
# netdev tree, including a driver that accepts the key write but keeps its own
# key (only a read-back catches it), a required VF that fails or vanishes, the
# post-cell verdict, the XPF_RSS_PIN wiring of cluster-deploy-and-gate through
# to the gate (a stubbed copy of this Makefile), and a mutation leg.
test-rss-pin-lib:
	bash ./test/incus/rss-pin-selftest.sh </dev/null

# Self-test the #6440 CoS-apply CLI-transcript gate. `apply-cos-config.sh`
# drives the Junos CLI by piping a heredoc into it; that form is a REPL that
# prints "error: ..." for a failed command, continues, and still exits 0 — so
# the phase gates verify the CLI's own success markers instead of the session
# exit status. Hermetic: mocked incus, canned transcripts; no cluster, no VM.
# Run this after touching apply-cos-config.sh or cos-apply-lib.sh. The Go half
# of the marker contract lives in cmd/cli/cos_apply_markers_6440_test.go.
test-cos-apply-lib:
	bash ./test/incus/cos-apply-lib-selftest.sh </dev/null
	python3 -m unittest discover -s test/incus -p 'test_cos_apply_lib.py'
	go test -count=1 -run 6440 ./cmd/cli/
	go test -count=1 -run 18730 ./pkg/config/

# Self-test the #7159 mouse-latency elephant lifecycle. The defect it guards is
# a CORRUPT MEASUREMENT rather than an error: the rep script stopped its
# elephant by killing the LOCAL incus-exec client, which leaves the remote
# 90 s iperf3 running, so an early-INVALID rep handed its load to the next one
# and a whole cell voided reporting cwnd-not-settled. Hermetic -- fake iperf3
# on PATH plus an unprivileged PID namespace for the stale-client controls; no
# incus, no cluster. Run the Python wiring/skip-contract tests first so they
# still execute on hosts without unprivileged PID namespaces before
# mouse-elephant-selftest.sh exits 77 (which makes `make` fail non-zero, while
# scripts/run-selftests.sh classifies exit 77 as SKIP; XPF_REQUIRE_NETNS=1
# turns that SKIP into a failure). Run it after touching test-mouse-latency.sh.
test-mouse-elephant-lib:
	python3 -m unittest discover -s test/incus -p 'test_mouse_latency_shell_test.py'
	bash ./test/incus/mouse-elephant-selftest.sh

# Self-test the #7796 FBF DSCP ip-rule apply leg. The defect this guards is
# INVISIBLE to a compile-side test: the pre-fix code built a well-formed
# netlink.Rule that every build-side assertion accepted, and the failure was
# entirely in what the KERNEL took — FRA_TOS is masked to IPTOS_TOS_MASK, so a
# DSCP shifted into a TOS byte was rejected with EINVAL from dscp 8 up and the
# whole commit failed.
#
# These cells SKIP without CAP_NET_ADMIN, which means `make test-go` does NOT
# exercise them. That is exactly the shape that lets an apply-leg regression sit
# green forever, so this target runs them under `unshare -rn` where they
# actually execute. It SKIPS as a whole (not fails) without go/unshare/ip or
# where user namespaces are unavailable, matching the other tool-gated legs.
# Single-sourced with the `make selftest` leg: both run the SAME scripts, so the
# target and the aggregate cannot drift into testing different things.
test-rule-dscp-lib:
	sh ./test/routing/selftest-rule-dscp_7796.sh
	sh ./test/routing/selftest-rule-dscp-probes_7796.sh

# Self-test the #9420 next-table ingress-scope, #9819 VRF-miss terminator,
# #11319 PBR-before-leak, #12083 VRF-held-source keepalive, and
# #16614/#17970/#17971 next-table shadow/carve-out kernel cells.
# They SKIP under plain `go test` without a usable netns; a skipped cell reads
# like a pass, so this target runs them under `unshare -rn` with XPF_REQUIRE_NETNS=1, where a
# missing tool or failed namespace is a failure. It SKIPS as a whole (not
# fails) where user namespaces are unavailable, matching the other tool-gated
# legs. All eight kernel cells are pinned BY NAME inside the script, so a
# rotted -run predicate cannot report a clean pass over nothing.
# Single-sourced with the `make selftest` legs: each script here is the SAME
# script the aggregate runs, so the target and the aggregate cannot drift into
# testing different things. The probes pin the leg's missing-tool,
# subtest-run/skip, and output/-skip flag contracts hermetically (eleven fixture
# cells).
test-routing-kernel-lib:
	sh ./test/routing/selftest-routing-kernel_9812.sh
	sh ./test/routing/selftest-routing-probes_9812.sh

# #11418: the routing real-kernel cells (#9420, #9819, #11319, #12083, #16614,
# #17970, #17971) are part of `make test`, not only the opt-in `make selftest`
# / `test-routing-kernel-lib`.
# They exercise kernel FIB behavior that ordinary Go tests cannot observe. The
# forcing leg's by-name check catches an empty or stale `-run` selection.
#
# `make test` must remain usable on hosts that cannot create a private netns:
# on those hosts the leg returns 77 and this target publishes NOT-EXAMINED
# rather than silently treating the run as coverage. A host requiring these
# cells can set XPF_REQUIRE_NETNS=1; in that mode a missing forcing prerequisite
# fails instead of being reported as unexamined.
.PHONY: test-routing-kernel
test-routing-kernel:
	@out=$$(sh ./test/routing/selftest-routing-kernel_9812.sh 2>&1); rc=$$?; \
	echo "$$out"; \
	if [ $$rc -eq 77 ]; then \
		if [ -n "$${XPF_REQUIRE_NETNS:-}" ]; then \
			echo "test-routing-kernel: FAIL — XPF_REQUIRE_NETNS=1, but the forcing prerequisites are unavailable."; \
			exit 1; \
		fi; \
		echo "make test: NOT-EXAMINED — routing-kernel (#9420 next-table scope, #9819 VRF-miss terminator, #11319 PBR-before-leak, #12083 VRF-held-source keepalive, #16614/#17970/#17971 next-table shadow/carve-out)."; \
		echo "  The host cannot create a private network namespace; the real-kernel cells did not run."; \
		echo "  Run where unprivileged user namespaces are available, or set XPF_REQUIRE_NETNS=1 to fail instead."; \
		exit 0; \
	fi; \
	exit $$rc

# Self-test the #9637/#11409/#12034/#12229/#12087 daemon real-kernel
# cells (#15241 A58-06), the 28 registry cells (21 #16470 + 3 #18573
# direct-VIP + 3 #18746 zero-hop + 1 #19150 fabric pre-bind), and the #18728 lo0 VRF-slave cell.
#
# They SKIP under plain `go test` without a usable netns; a skipped cell
# reads like a pass, so this target runs them under `unshare -rn` with
# XPF_REQUIRE_NETNS=1, where (since A58-06, extended by #16470) a
# missing tool or a skipped setup step is a failure.
# It SKIPS as a whole (not fails) where user namespaces are unavailable,
# matching the other tool-gated legs. All 35 kernel cells are pinned BY
# NAME inside the script, so a rotted -run predicate cannot report a
# clean pass over nothing.
# Single-sourced with the `make selftest` legs: each script here is the
# SAME script the aggregate runs, so the target and the aggregate cannot
# drift into testing different things. The probes pin the leg's
# missing-tool and output-flag contracts hermetically (sixteen fixtures).
test-daemon-kernel-lib:
	sh ./test/daemon/selftest-daemon-kernel_15241.sh
	sh ./test/daemon/selftest-daemon-probes_15241.sh

# #15241 (A58-06) + #16470 + #18573 + #18746 + #18728 + #19150: the daemon
# real-kernel cells (6 #15241 cells, 28 enterPrivateNetns9813 registry
# cells, and the #18728 lo0 VRF-slave cell) are part of `make test`, not
# only the opt-in `make selftest` / `test-daemon-kernel-lib`. They exercise
# host-inbound behaviour that ordinary Go tests cannot observe. The
# forcing leg's by-name check catches an empty or stale `-run` selection.
#
# `make test` must remain usable on hosts that cannot create a private
# netns: on those hosts the leg returns 77 and this target publishes
# NOT-EXAMINED rather than silently treating the run as coverage. A host
# requiring these cells can set XPF_REQUIRE_NETNS=1; in that mode a
# missing forcing prerequisite fails instead of being reported as
# unexamined.
# #18745: every pkg/nftables test under a forced netns. The pkg/nftables
# real-kernel cells SKIP without a netns, so under a plain `go test` they
# read as passes. Six of them sat red for weeks that way (#16841, #13955,
# #10483, #11574). The runner fails on any SKIP under XPF_REQUIRE_NETNS=1,
# and like test-daemon-kernel it reports NOT-EXAMINED on a host that cannot
# create a netns.
.PHONY: test-nftables-kernel-lib test-nftables-kernel
test-nftables-kernel-lib:
	sh ./test/nftables/selftest-nftables-kernel_18745.sh

test-nftables-kernel:
	@out=$$(sh ./test/nftables/selftest-nftables-kernel_18745.sh 2>&1); rc=$$?; \
	echo "$$out"; \
	if [ $$rc -eq 77 ]; then \
		if [ -n "$${XPF_REQUIRE_NETNS:-}" ]; then \
			echo "test-nftables-kernel: FAIL — XPF_REQUIRE_NETNS=1, but the forcing prerequisites are unavailable."; \
			exit 1; \
		fi; \
		echo "make test: NOT-EXAMINED — nftables-kernel (every pkg/nftables test under a private netns, #18745)."; \
		echo "  The host cannot create a private network namespace; the real-kernel cells did not run."; \
		echo "  Run where unprivileged user namespaces are available, or set XPF_REQUIRE_NETNS=1 to fail instead."; \
		exit 0; \
	fi; \
	exit $$rc

.PHONY: test-daemon-kernel
test-daemon-kernel:
	@out=$$(sh ./test/daemon/selftest-daemon-kernel_15241.sh 2>&1); rc=$$?; \
	echo "$$out"; \
	if [ $$rc -eq 77 ]; then \
		if [ -n "$${XPF_REQUIRE_NETNS:-}" ]; then \
			echo "test-daemon-kernel: FAIL — XPF_REQUIRE_NETNS=1, but the forcing prerequisites are unavailable."; \
			exit 1; \
		fi; \
		echo "make test: NOT-EXAMINED — daemon-kernel (35 cells: #9637 ingress, #11409 unzoned-ingress, #9637 reinject, #12034 shared-VRF, #12229 lifeline, #12087 secure-tunnel, the 21 #16470 mgmt-VRF/RI-VRF/DHCP/#9506 cells, plus the 3 #18573 direct-VIP stamp cells, the 3 #18746 zero-hop cells, the #19150 pre-bind fabric cell and the #18728 lo0 implicit-discard cell)."; \
		echo "  The host cannot create a private network namespace; the real-kernel cells did not run."; \
		echo "  Run where unprivileged user namespaces are available, or set XPF_REQUIRE_NETNS=1 to fail instead."; \
		exit 0; \
	fi; \
	exit $$rc

# #18719 (#18751 review): the fabric-segment watcher's real-kernel cells
# (AF_PACKET tap, cBPF filter counted with PACKET_STATISTICS, parent
# down/up). Same contract as test-daemon-kernel: 77 from the leg is
# NOT-EXAMINED unless XPF_REQUIRE_NETNS=1, which makes it a failure.
.PHONY: test-fabricsegment-kernel test-fabricsegment-kernel-lib
test-fabricsegment-kernel:
	@out=$$(sh ./test/fabricsegment/selftest-fabricsegment-kernel_18719.sh 2>&1); rc=$$?; \
	echo "$$out"; \
	if [ $$rc -eq 77 ]; then \
		if [ -n "$${XPF_REQUIRE_NETNS:-}" ]; then \
			echo "test-fabricsegment-kernel: FAIL — XPF_REQUIRE_NETNS=1, but the leg skipped: $$(printf '%s\n' "$$out" | sed -n 's/^SKIP: //p' | head -1)"; \
			exit 1; \
		fi; \
		cause=$$(printf '%s\n' "$$out" | sed -n 's/^SKIP: //p' | head -1); \
		echo "make test: NOT-EXAMINED — fabric-segment kernel cells (5 cells: #18719 tap/filter, parent down/up, bind while down, parent re-created; #19553 fallback-tunnel netns)."; \
		echo "  Cause: $${cause:-unknown (the leg returned 77 without a SKIP line)}. The real-kernel cells did not run."; \
		exit 0; \
	fi; \
	exit $$rc

test-fabricsegment-kernel-lib:
	sh ./test/fabricsegment/selftest-fabricsegment-kernel_18719.sh

# Self-tests for the #6936/#11306 FBF steering verdicts. The helper cells pin
# fail-closed route parsing (including errors and ECMP). Healthy steering is
# checked against gateway MACs; IPv4 failover additionally correlates unique
# marked-ping IDs and the interface-SNAT source observed at the peer. Replies
# and term hits alone cannot pass. The Go half verifies the #6440 marker gate
# used by Incus scripts.

test-fbf-steering-lib:
	bash ./test/incus/fbf-steering-selftest.sh
	bash ./test/incus/fbf-steering-harness-selftest.sh
	go test -count=1 -run 6440 ./cmd/cli/

# Self-test the #6936 on-wire host-inbound verdicts. The defect class it
# guards is the one a probe CANNOT see: a probe never observes a deny, it
# observes SILENCE, and "the firewall dropped it" and "my prober never reached
# the firewall" are the same reading. So every DENY cell is scored against a
# positive control at the SAME address in the SAME run, and the selftest table
# carries the middle row (same expectation, same observation, only the control
# differs) that is the only way to tell those two apart. Hermetic — no
# cluster, no incus, no network. Run this after touching
# test-host-inbound.sh or host-inbound-lib.sh.
#
# The prober leg was `py_compile` — a SYNTAX check, which an unresolvable
# import, a renamed exception class or a changed output format all pass while
# failing later on the cluster. It now RUNS the prober: the OPEN/REFUSED/
# TIMEOUT/ERROR mapping (the discriminator the whole smoke rests on, and the one
# thing the shell lib structurally cannot see — it only ever sees the word the
# prober printed) and the positional output format that host-inbound-lib.sh
# awk-parses. Hermetic: loopback only, ~0.15s.
#
# cluster-cell-selftest.sh is included because the smoke's #1875 lock wiring is
# asserted there (its destructive-script detector picks up test-host-inbound.sh
# automatically since #6936), so this target stands alone rather than relying
# on whoever changes the smoke also remembering to run test-cluster-lock-lib.
test-host-inbound-lib:
	bash ./test/incus/host-inbound-selftest.sh
	python3 -m unittest discover -s test/incus -p 'host_inbound_probe_test.py'
	bash ./test/incus/cluster-cell-selftest.sh

# #7766: the #4555 shim/userspace IPv6 extension-header parity ACCEPTANCE
# harness. It mutates userspace-xdp/src/ipv6_ext_walk.rs — advance arithmetic,
# post-advance revalidation, the Fragment read length, MAX_EXT_HDRS — and
# requires the parity guards in tests_shim_ext_parity.rs to RED on every one,
# with two negative controls that must stay green.
#
# BEFORE THIS TARGET IT WAS RUN BY NOBODY: cited by three source comments as
# proof the guards fire, invoked only when a human typed the path. It had
# rotted accordingly — every mutation target still expected the pre-`unsafe {}`
# spelling of read_bytes, so the harness could not apply a single mutant. Note
# what rotted: not the assertions, which are correct, but the FIXTURES. An
# unrun guard does not decay toward wrongness, it decays toward
# INAPPLICABILITY, and running it is what keeps its targets matched to the code
# they mutate. That is the argument for this target, stronger than "nobody runs
# it".
#
# ~40 MINUTES ON AN IDLE BOX, and measured at 59+ when other gates are running
# — it rebuilds the shim once per mutant across ~20 rows, so it is entirely at
# the mercy of available CPU. If it seems to have hung, check for a running
# rustc before killing it. It is
# therefore in NO aggregate, deliberately. Folding it into `make selftest` or
# a pre-push target would technically satisfy #7766 but practically undo it: a
# 40-minute leg discourages running the whole target and loses all its coverage.
# Run it when ipv6_ext_walk.rs or the parity guards change.
test-shim-ext-parity-lib:
	bash ./test/mutation/shim-ext-parity-acceptance.sh

# #18738: hermetic selftest of the acceptance harness's own control flow
# (a stub cargo, a throwaway checkout, seconds not hours). TERM mid-row must
# restore the walker and END the run (exit 143, no next row), with a
# positive control on the pre-#18738 trap, and ROWS= must run only the named
# rows and refuse an undeclared one. Also in `make selftest`.
.PHONY: test-shim-ext-parity-selftest
test-shim-ext-parity-selftest:
	sh ./test/mutation/selftest-shim-ext-parity-acceptance.sh

# #6923 / #10771: hermetic privilege-contract selftest for the BPF_EXIST
# cannot-create probe (fake cc and sudo; verifies SKIP 77 without passwordless
# sudo and `sudo -n` invocation when available; no BPF map, no host sudo).
# Also runs in `make selftest`.
.PHONY: test-bpf-exist-selftest test-bpf-exist-probe
test-bpf-exist-selftest:
	sh ./test/mutation/selftest-bpf-exist-cannot-create_6923.sh --selftest

# #6923: opt-in live BPF_EXIST cannot-create kernel probe (compiles a small C
# probe and runs via `sudo -n`; SKIPs 77 without cc or passwordless sudo).
# Standalone by design (#10771 coord-selftest-sudo: not in `make test`; in
# `make selftest` only when XPF_SELFTEST_ALLOW_SUDO=1).
test-bpf-exist-probe:
	sh ./test/mutation/selftest-bpf-exist-cannot-create_6923.sh

# #8136: the WHOLE test/incus Python suite. Before this, the only target that
# ran any of it passed a LITERAL filename as the discovery pattern, so 1 of 21
# files ran and the other 20 were executed by nothing — long enough for real
# drift to accumulate in them unnoticed.
#
# Two separate mechanisms made a file contribute ZERO tests while the run
# reported success, which is why harness_discovery_test.py exists alongside the
# widened pattern: a hyphenated filename is not an importable module name and is
# skipped without error, and a pytest-style module has no TestCase so nothing is
# collected from it. Widening the pattern alone would have left both live for
# the next file that lands.
#
# Hermetic: no cluster, no incus. The cases that invoke a real harness against a
# fake target set SKIP_TARGET_PRECHECK, since #8040's live target-service probe
# is inapplicable by construction there.
test-incus-lib:
	python3 -m unittest discover -s test/incus -p '*_test.py'

# The on-wire host-inbound smoke itself (#6936 — needs the loss userspace
# cluster). Reads the already-committed config, derives its probe targets from
# it, and commits NOTHING. `--with-failover` adds the HA leg, which moves RG1
# and RG2 to the peer and back under the #1875 lock.
# Ledger-wrapped (#9531): the script appends one WIRE_GATE line per
# invocation; the matrix-only and failover runs are SEPARATE gates
# (test-host-inbound vs test-host-inbound-failover) with separate bands.
test-host-inbound:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-host-inbound --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-host-inbound.sh

test-host-inbound-failover:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-host-inbound-failover --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-host-inbound.sh --with-failover

# #9531 wire-deny gates (need the loss userspace cluster; each script takes
# the #1875 lock cell itself). One wrapper invocation per arm — one row per
# run. The -lib recipes are the hermetic selftests (no cluster, no lock).
test-wire-policy-deny:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_policy_deny --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-policy-deny.sh

test-wire-policy-deny-lib:
	./test/incus/wire-policy-deny.sh --selftest

# #11056: the hermetic legs of the three zero-ledger-row wire gates above —
# capture reduction over real tcpdump transcripts (test/fixtures/wire/), the
# gates' --fixture modes over measured transcripts, floor binding, and, when
# run privileged, the full probe->drop->capture->reduction->verdict pipeline
# in an isolated netns. Proves the harness, never the DUT: the live
# loss-cluster rows stay owed (test/incus/LEDGER_COVERAGE.unreached).
test-wire-gate-hermetic-lib:
	./test/incus/wire-gate-hermetic-selftest.sh

test-wire-appmatch-twins:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_appmatch_twins --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-appmatch-twins.sh

test-wire-appmatch-twins-lib:
	./test/incus/wire-appmatch-twins.sh --selftest

test-wire-zone-matrix:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_zone_matrix --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-zone-matrix.sh

test-wire-zone-matrix-lib:
	./test/incus/wire-zone-matrix.sh --selftest

test-wire-hostinbound-deny:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_hostinbound_deny --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-hostinbound-deny.sh

test-wire-hostinbound-deny-lib:
	./test/incus/wire-hostinbound-deny.sh --selftest

# #12809 — the ICMP frag-needed capture for a NON-ZONE source-NAT scope
# (to interface reth0.80): the lab proof owed since #12085/#12525. Needs
# the loss userspace cluster; the script takes the #1875 lock cell itself
# and is DESTRUCTIVE for its ~1-minute cell (the standing zone-scoped
# SNAT catch-all is replaced by the non-zone rule-set, then restored and
# verified). The -lib recipe is the hermetic verdict selftest.
test-wire-nat-frag-needed:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_nat_frag_needed --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-nat-frag-needed.sh

test-wire-nat-frag-needed-lib:
	./test/incus/wire-nat-frag-needed.sh --selftest

test-wire-conntrack-lifecycle:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_conntrack_lifecycle --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-conntrack-lifecycle.sh

test-wire-conntrack-lifecycle-lib:
	./test/incus/wire-conntrack-lifecycle.sh --selftest

# #10136 / #17302: Routing-Instance Separation deny gate. harness-result.sh
# --cluster keeps prechecks, the live script, and post-run exe_check in ONE
# #1875 lock cell.
test-wire-routing-separation:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate wire_routing_separation --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wire-routing-separation.sh

test-wire-routing-separation-lib:
	./test/incus/wire-routing-separation.sh --selftest

.PHONY: test-wg-interop
# #10118 / #1736: independent kernel-WireGuard interop gate. The harness
# owns the shared-cluster lock discipline; harness-result records its
# PASS/FAIL/VOID envelope and keeps the gate in the ledger census.
test-wg-interop:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-wg-interop --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/wg-interop.sh all


# #1922 rollback functional gate, both arms (#9531 adds Arm B). Two wrapper
# invocations in one recipe — Arm B runs even if Arm A fails (rc captured,
# not short-circuited), because on exactly the broken-revert runs Arm B's
# envelope matters most. FAIL-dominant composite below.
test-cc-rollback-functional:
	arm_a_rc=0; arm_b_rc=0; \
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate cc-rollback-arm-a --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/cc-rollback-functional.sh --arm a || arm_a_rc=$$?; \
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate cc-rollback-arm-b --adapter wire-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/cc-rollback-functional.sh --arm b || arm_b_rc=$$?; \
	if [ "$$arm_a_rc" = "1" ] || [ "$$arm_b_rc" = "1" ]; then exit 1; \
	elif [ "$$arm_a_rc" = "3" ] || [ "$$arm_b_rc" = "3" ]; then exit 3; \
	elif [ "$$arm_a_rc" != "0" ] || [ "$$arm_b_rc" != "0" ]; then exit 2; \
	else exit 0; fi

# Self-test the shared cluster-env resolver (#5024): the HA/failover
# smoke scripts read $FW0/$FW1/$CLUSTER_LAN_HOST, which cluster-env.sh
# derives from each env's VM0/VM1/LAN_HOST and remote-qualifies with
# INCUS_REMOTE (including bare caller overrides). Hermetic — sources
# cluster-env.sh in an `env -i` subshell; no incus, cluster, or network.
# Run this after touching cluster-env.sh or a cluster *.env file.
test-cluster-env-lib:
	bash ./test/incus/cluster-env-selftest.sh

# Census over `#[ignore]`d Rust cells (#8352). Every #[ignore] must carry a
# reason that DECLARES its kind -- `MEASUREMENT: ...` (stays ignored) or
# `#<issue>: ...` (comes back when that issue closes). With `gh` available it
# also asserts every named issue is still OPEN, so closing the issue reds this
# and whoever closed it must un-ignore the cell.
.PHONY: ignored-cell-census test-ignored-cell-census-lib go-skip-census test-go-skip-census-lib
ignored-cell-census:
	sh scripts/ignored-cell-census.sh --check-issues

# #9052 item 4: the census over Go test SKIPS — the missing sibling of the
# three that already exist (Rust `#[ignore]` above, shell harnesses in
# harness-census, python in run-selftests). `go test ./...` prints `ok` for a
# package whose cells all skipped: the summary line for "everything passed" and
# "nothing ran" is byte-identical, and no leg passes -v.
go-skip-census:
	sh scripts/go-skip-census.sh

test-go-skip-census-lib:
	bash ./test/incus/go-skip-census-selftest.sh

# #17154 (R4-Q49-01): module-wide reachability gate — the unreachable set
# (`deadcode@v0.38.0 -test ./...`, go1.26 toolchain; see script header for
# the go1.27 SSA panic) must equal docs/deadcode-allowlist.txt exactly.
# Also a leg of `make test-go` above. Hermetic self-test over fixtures:
.PHONY: go-deadcode-gate test-go-deadcode-gate-lib
go-deadcode-gate:
	sh scripts/go-deadcode-gate.sh

test-go-deadcode-gate-lib:
	bash ./scripts/go-deadcode-gate-selftest.sh

# #17342: every EXPORTED *ForTest* func, method or interface method in non-test Go code has a
# row with a reason in scripts/go-fortest-seams.allow, and every row names one
# that exists. Purely syntactic (go/parser; nothing counts callers): the guard
# for the class the deadcode gate cannot see, an uncalled exported method on a
# live type (docs/testing.md). A Go test (internal/fortestcensus); it runs in
# `make test-go`, and these targets run it alone (the rule, or its fixture
# cells). Needs the Go toolchain: run it on a test runner.
.PHONY: go-fortest-seam-rule test-go-fortest-seam-rule-lib
go-fortest-seam-rule:
	$(GO) test -count=1 -run '^TestExportedForTestSeamsHaveARow17342$$' ./internal/fortestcensus/

test-go-fortest-seam-rule-lib:
	$(GO) test -count=1 -run '^TestForTestSeamRule' ./internal/fortestcensus/

test-ignored-cell-census-lib:
	bash ./test/incus/ignored-cell-census-selftest.sh

# Self-test the #8302 harness result ledger: the adapter table that maps each
# tool's verdict vocabulary onto PASS/FAIL/VOID, the emitter's refusals, the
# band comparator, and the MUTATION cells over the comparator itself.
#
# The mutation leg is the one that matters. A comparator with a broken band is
# indistinguishable from a healthy one on every green run, and a loop is green
# almost always -- only a mutation can see it. Hermetic; no cluster, no lock.
test-harness-ledger-lib:
	@bash ./test/incus/harness-result-selftest.sh
	@bash ./test/incus/harness-ledger-mutation-selftest.sh
	@python3 -m unittest discover -s test/incus -p ledger_compare_test.py

# Compare the newest run of GATE against the band over the last K>=3 green runs
# at the same env and measurement scope. Exit 0 = within band / improved,
# 1 = regression or a FAIL row, 2 = VOID / NO-BASELINE (undetermined -- NOT a pass).
#   make harness-compare GATE=test-failover [ENV=loss-userspace-cluster]
harness-compare:
	@test -n "$(GATE)" || { echo "usage: make harness-compare GATE=<gate> [ENV=<env>]" >&2; exit 2; }
	@python3 ./test/incus/ledger_compare.py --gate $(GATE) $(if $(ENV),--env $(ENV),)

# Compare the newest run of EVERY (gate, env) pair in the tracked ledger
# (#9922 F-086). Exit 1 = a REGRESSION or a newest-FAIL anywhere; undetermined
# pairs (VOID / thin baselines) are surfaced, not failed. STRICT: no
# expected-red declarations — the loop/human entry point. `make selftest` runs
# the same aggregate with test/incus/ledger-expected-red.txt; undeclared reds,
# expired waivers and stale declarations fail the suite.
harness-compare-all:
	@python3 ./test/incus/ledger_compare.py --all

# Census every Makefile --gate recipe against the tracked ledger (#9922
# F-087). Exit 1 unless each wrapped gate has >= 1 PASS/FAIL row or a
# declaration in test/incus/LEDGER_COVERAGE.unreached (shrink-only: a
# declared gate that gains a measured row fails until the line is
# removed). VOID-only counts as unreached. Also runs as a leg of `make
# selftest`.
harness-coverage:
	@python3 ./test/incus/ledger_compare.py --coverage

# Lint every row in the tracked ledger. FAILS on a zero-row ledger and names
# the first unparseable line, so a committed conflict marker is a red gate
# rather than silent corruption. Also runs as a leg of `make selftest`.
harness-ledger-lint:
	@python3 ./test/incus/ledger_compare.py --lint

# Self-test the #6897 iperf3 throughput parse + verdict used by
# test-failover.sh. The defect it guards is a MISSING CELL, not a wrong
# number: the old inline parse matched only "Gbits", so a sub-Gbit run
# matched neither the pass nor the fail branch and the gate emitted nothing
# while still summarising "0 failed". Hermetic — sources the lib and feeds it
# literal [SUM] lines; no incus, cluster, network or iperf3.
# Run this after touching test-failover.sh's throughput cell.
test-iperf-throughput-lib:
	bash ./test/incus/iperf-throughput-selftest.sh

# #19168 (unified with #19188): test-failover.sh archives its iperf3 evidence
# (json-stream log, metrics, stderr, atomic 5-col outside-zero-intervals.tsv)
# PASS or FAIL, and includes @wall_start_utc alongside gbps in
# ha_zero_interval_details and the verdict line. Hermetic; also a leg of
# `make selftest`.
test-failover-evidence-lib:
	bash ./test/incus/failover-evidence-selftest.sh

# Self-test the #8336 crafted-frame screen-probe analysis layer: the function
# that turns an armed-state flag plus two counter sample pairs into DROPPED /
# PASSED / VOID. The defect it guards is the one that produced the issue --
# two attempts at reproducing #8298 on the cluster came back with a flat
# aggregate counter and NO verdict, and a flat number with no verdict reads as
# "we found nothing" when the truth was "we measured nothing".
#
# So the load-bearing properties are TOTALITY (every input class yields exactly
# one verdict, including short argument lists) and ORDERING (a flat witness is
# VOID and must be decided BEFORE the subject, or a frame that never arrived
# reports as one that was permitted). Hermetic -- literal counter samples only;
# no incus, cluster, network or crafted frames.
test-screen-probe-lib:
	bash ./test/incus/screen-probe-selftest.sh

# Self-test the #12495 IPv6 NA-burst ATTRIBUTION layer: the functions that
# turn a wire-capture event timeline (NA/RA/ARP lines normalized from a pcap
# by v6-na-parse-12495.py) plus a neighbor-table timeline into PASS / FAIL /
# VOID. The acceptance of #12495 is an attribution -- neighbor recovery "via
# the becomeMaster NA burst (vs RA SLLA)" -- and a transit probe alone goes
# green under EITHER mechanism, so the discriminator (a global-VIP entry can
# only be rewritten by an override NA) and the witness (the v4 GARP burst
# from the same transition proves the capture was live when the NA is
# absent) are decided here, hermetically, before anyone spends a lab run.
# The pcap parser is exercised against byte-built frames; unparseable input
# is PARSEERR -> VOID, never a silent zero.
test-v6-na-recovery-lib:
	bash ./test/incus/v6-na-recovery-12495-selftest.sh

# #8259: `mouse-target-setup.sh` provisions the VLAN-80 target service
# container. In the default loss fixture, MOUSE_TARGET_V4=.201 and
# IPERF_TARGET4=.202 are different addresses on the same xpf-mouse-target host.
#
# #8467's reducer compares target strings only: address inequality clears its
# equality-based VOID-NOT-ATTRIBUTABLE check but does not establish distinct
# target hosts. A non-VOID result from the default loss pair is still not
# host-attributable. Attribution requires a genuinely separate target host,
# which the loss fixture does not currently have.
#
# The container runs the shared grid (iperf3 5200-5211, echo 6200-6211,
# port 7); declaring the second address there does not make a second host.
#
# Idempotent: it creates and reconciles one container. That container is the
# v4 iperf target every loss gate measures, and `up` rewrites and restarts its
# address unit, so `up` and `destroy` take the cluster lock themselves
# (cluster-cell.sh, like a deploy; #18576). Before it pins a NEW v4 address,
# `up` claim-probes it and refuses if another MAC answers. `status` stays
# lock-free. They nest inside a with-cluster.sh cell; never wrap them in a raw
# `flock` on the lock path, which hangs (the inner acquire cannot see it).
# The lock is whatever XPF_CLUSTER_LOCK/OWNER/EPOCH name, else LOSS's. For the
# tcp or udp target (CLUSTER_ENV=test/incus/tcp-userspace-cluster.env, or
# udp-), also export that cluster's tuple from CLAUDE.md's lock table
# (xpf-cluster-tcp.lock/.owner, xpf-cluster-state/epoch-tcp; #19022), or `up`
# queues on the loss lock while it restarts the other cluster's echo.
mouse-target-up:
	bash ./test/incus/mouse-target-setup.sh up

mouse-target-status:
	bash ./test/incus/mouse-target-setup.sh status

mouse-target-destroy:
	bash ./test/incus/mouse-target-setup.sh destroy

# #9052 item 2: the cold-path-flooder crate was reached by NOTHING — no
# Makefile recipe, no run-selftests.sh line, and not declared in
# test/incus/HARNESSES.unreached either. It sits outside both cargo workspaces
# by design, there is no root Cargo.toml, and `make test-rust` pins
# --manifest-path userspace-dp/Cargo.toml, so 44 #[test] functions were
# unreachable by construction.
#
# The wiring pattern already existed one target below, for the sibling
# out-of-workspace crate newflow-gen, with the same "lives outside the
# workspaces" reasoning. It was simply never applied here.
.PHONY: test-cold-path-flooder
test-cold-path-flooder:
	cargo test --manifest-path test/incus/cold-path-flooder/Cargo.toml

# Self-test the #4800 new-flow-ceiling analysis layer: the function that
# turns two helper counter snapshots into "N new flows/sec, and here is
# which synchronization site saturated". Hermetic — synthetic snapshot
# pairs only; no incus, cluster, network or helper. Also builds and unit-
# tests the connection-rate generator, which lives outside the dataplane
# workspaces so `cargo test` at the root does not reach it.
# Run this after touching newflow_ceiling_analyze.py, newflow-gen, or the
# harness's node selection (#6962 — newflow-ceiling-lib.sh + its selftest).
test-newflow-ceiling-lib:
	cd test/incus && python3 -m unittest newflow_ceiling_analyze_test
	cargo test --release --manifest-path test/incus/newflow-gen/Cargo.toml
	bash -n ./test/incus/newflow-ceiling-harness.sh
	bash -n ./test/incus/newflow-ceiling-lib.sh
	bash ./test/incus/newflow-ceiling-selftest.sh

test-ssh:
	./test/incus/setup.sh ssh

test-destroy:
	./test/incus/setup.sh destroy

test-status:
	./test/incus/setup.sh status

test-start:
	./test/incus/setup.sh start

test-stop:
	./test/incus/setup.sh stop

test-restart:
	./test/incus/setup.sh restart

test-logs:
	./test/incus/setup.sh logs

test-journal:
	./test/incus/setup.sh journal

# Connectivity tests (standalone + cluster, VRF-aware)
MODE ?= all
PRIVATE_RG_MODE ?= $(if $(filter all,$(MODE)),full,$(MODE))
test-connectivity:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-connectivity --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-connectivity.sh $(MODE)

# Throughput and stall matrix, docs/regression-test-matrix.md rows F2/F6:
# v4/v6 x push/reverse x -P1/-P8/-P12 from the LAN host, held inside one lock
# cell. Records throughput beside loadavg; FAILS on any connect error or any
# 1 s interval where the aggregate or a single stream stalls ("the iperf
# stops"). For tcp/udp export the cluster's lock tuple first (CLAUDE.md).
PERF_MATRIX_OUT ?= /var/tmp/perf-matrix/$(HARNESS_ENV)
PERF_MATRIX_DUR ?= 20
PERF_MATRIX_REPS ?= 2
.PHONY: perf-matrix perf-matrix-lib
perf-matrix:
	./test/incus/with-cluster.sh "perf-matrix" -- \
		env BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/iperf-matrix.sh \
		$(PERF_MATRIX_OUT) $(PERF_MATRIX_DUR) $(PERF_MATRIX_REPS)

# Hermetic metrics and stall verdict fixtures for perf-matrix. The metrics
# selftest also covers the aggregate collapse and event-window producer.
perf-matrix-lib:
	bash ./test/incus/iperf-throughput-selftest.sh
	./test/incus/iperf-matrix.sh --selftest

# Hermetic unit fixtures for the IPv4 RETH MTR path checker.
test-connectivity-mtr-selftest:
	./test/incus/connectivity-mtr-selftest.sh

# On-wire properties test (PMTUD ICMPv4 reflection + dual-stack IPv6 transit; NPTv6 deferred per docs/firewall-validation-harness-design.md §10)
test-wire-properties:
	./test/incus/harness-result.sh run \
		--gate test-wire-properties --adapter smoke-cells --env $(HARNESS_ENV) --hermetic \
		-- ./test/incus/test-wire-properties.sh

# Hermetic selftest for test-wire-properties.sh (PMTUD reflection oracle, MTU restore trap, IPv6 checksum check)
test-wire-properties-lib:
	./test/incus/test-wire-properties-selftest.sh

# Cluster failover test (iperf3 through reboot — requires cluster + iperf3 server)
test-failover:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-failover --adapter ha-smoke --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-failover.sh

# #12200 / #17302: a tracked 100-ms multi-stream client and two per-stream rolling-cut
# verdicts; the candidate .deb is built before harness-result.sh acquires the cluster lock.
test-rolling-upgrade: deb
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) XPF_DEPLOY_DEB_PATH="$(CURDIR)/dist-deb/xpf_$(DEB_VERSION)_amd64.deb" ./test/incus/harness-result.sh run \
		--gate test-rolling-upgrade --adapter ha-smoke --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-rolling-upgrade.sh

# Double failover test (crash fw0 → fw1 takes over → fw0 rejoins → crash fw1 → fw0 takes over)
test-double-failover:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-double-failover --adapter ha-smoke --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-double-failover.sh

# Active/active per-RG failover test (iperf3 through RG split — requires cluster + iperf3 server)
test-active-active:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-active-active --adapter ha-smoke --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-active-active.sh

# #18583 (matrix row H11): the operator's RG-move loop, scored per move. Issues
# `request chassis cluster failover redundancy-group <rg> node 0|1` from ONE
# node, alternating, every SOAK_SLEEP s for SOAK_MOVES moves, under iperf3 -P8
# and ping -i 0.01 from the LAN host, and never fixes clocks (the preflight
# reports inter-node skew instead). Knobs: SOAK_MOVES SOAK_SLEEP SOAK_RG
# SOAK_FROM, see the script header and docs/ha-rg-move-correctness.md.
# Self-locks the cluster. Wrapped like the other HA gates so a run writes a
# ledger row with build attestation (smoke-cells: the soak's last line is
# "rg-move-soak: <n> passed, <m> failed"; a void run exits 2 with a FATAL).
.PHONY: test-rg-move-soak test-rg-move-soak-lib
test-rg-move-soak:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-rg-move-soak --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/rg-move-soak.sh

# Hermetic verdict + orchestration cells for the soak (fake cluster, no incus).
test-rg-move-soak-lib:
	cd test/incus && python3 -m unittest rg_move_soak_test

# Rapid failover stress test (repeated failover cycles — requires cluster + iperf3 server)
test-stress-failover:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-stress-failover --adapter ha-smoke --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-stress-failover.sh

# Hard-crash / hung-node HA test (force-stop + daemon stop + multi-cycle — requires cluster + iperf3 server)
test-ha-crash:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-ha-crash --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-ha-crash.sh

# #19140: a primary's RETH data member loses its XDP shim; the peer requests the RG.
# Pre-registered criteria in docs/log/19140.md. MEMBER_SHIM_ARGS selects a
# variant: --both, --lone or --standby (empty: the main arm).
MEMBER_SHIM_ARGS ?=
test-member-shim-loss:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-member-shim-loss-failover --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/member-shim-loss-failover.sh $(MEMBER_SHIM_ARGS)

# #11378 / #17302: IPv4 FBF fallback after a simulated ISP-B neighbor failure.
# harness-result.sh --cluster keeps gate execution, executable attestation, and
# the destructive smoke in one #1875 lock cell. The script independently re-enters
# the lock and restores its config and exact neighbor state; this gate does not
# claim IPv6 failover.
.PHONY: test-fbf-steering
test-fbf-steering:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-fbf-steering --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-fbf-steering.sh

# #9729: persistent-NAT binding survives promotion (#7360). DESTRUCTIVE and
# self-locking: applies a persistent-NAT pool on the RG0 primary, reboots it,
# and restores interface-mode SNAT on exit.
test-persistent-nat-failover:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-persistent-nat-failover --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/persistent-nat-failover.sh

# #9729 / #10122 / #17302: a Kea lease survives a hard failover (#2261). DESTRUCTIVE.
#
# harness-result.sh --cluster keeps the gate and its post-run executable
# attestation in ONE #1875 lock cell (the DHCP script's cluster-cell is
# re-entrant under it), preventing another lane from deploying between the
# measurement and exe_check (the two MISMATCH VOID rows in #10122).
test-dhcp-lease-failover:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-dhcp-lease-failover --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/dhcp-lease-failover.sh

# #9506 S5 — live T12/G2 IPsec capture cells on the loss userspace cluster.
# The harness attests the running xpfd on BOTH firewalls, builds the
# route-based xfrmi fixture via ipsec-9506-fixture.sh (SOURCED by the harness,
# so reached transitively once this recipe exists), and emits one ledger row
# per cell. A cluster without real fixtures/SAs is VOID, never PASS, so a
# VOID-only run exits 2 by design. Blessed invocation from docs/log/9506-s5.md.
.PHONY: test-t12-g2-9506 test-t12-g2-9506-lib
test-t12-g2-9506:
	./test/incus/with-cluster.sh '9506 S5 T12/G2' -- ./test/incus/t12-g2-9506.sh

.PHONY: test-ipsec-content-change-10878
test-ipsec-content-change-10878:
	./test/incus/with-cluster.sh '10878 IPsec content change' -- ./test/incus/ipsec-content-change-10878.sh

# Hermetic selftest for the T12/G2 harness (parser/observer units, no cluster).
test-t12-g2-9506-lib:
	./test/incus/t12-g2-9506.sh --selftest

# Chained hard-reset failover test (fw0 crash → fw1 crash → both rejoin — requires cluster + iperf3 server)
test-chained-crash:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-chained-crash --adapter ha-smoke --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-chained-crash.sh

# Private RG election test (enable/disable private-rg-election, verify VRRP behavior)
test-private-rg:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-private-rg --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-private-rg.sh $(PRIVATE_RG_MODE)

# Restart connectivity regression test (verify no transient loss during daemon restart — requires cluster + iperf3 server)
test-restart-connectivity:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/harness-result.sh run \
		--gate test-restart-connectivity --adapter smoke-cells --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		-- ./test/incus/test-restart-connectivity.sh

# #11769: CoS and fairness gates keep the measurement and executable
# attestation inside one #1875 cell. Live fairness runs require an explicitly
# reachable active-primary metrics proxy; no workstation default is valid.
COS_FAIRNESS_CARGO_TARGET := /var/worktrees/.cache/cargo-11769
FAIRNESS_EVAL ?= $(COS_FAIRNESS_CARGO_TARGET)/release/fairness-eval
METRICS_URL ?=
COS_IFINDEX ?= auto
COS_IFACE ?=

.PHONY: test-cos-simul-load test-cos-gate1 test-cos-be-contention \
	test-fairness-cos-class-sweep test-fairness-cos-throughput-headroom cos-fairness-eval
test-cos-simul-load:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/with-cluster.sh "test-cos-simul-load #11769" -- \
		bash -c 'set -e; art=$$(mkdir -p "$$TMPDIR" && mktemp -d "$$TMPDIR/cos-simul-load.XXXXXX"); export ART="$$art"; exec ./test/incus/harness-result.sh run \
		--gate cos-simul-load-smoke --adapter cos-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		--artifacts "$$art" -- ./test/incus/cos-simul-load-smoke.sh'

test-cos-gate1:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/with-cluster.sh "test-cos-gate1 #11769" -- \
		bash -c 'set -e; art=$$(mkdir -p "$$TMPDIR" && mktemp -d "$$TMPDIR/cos-gate1.XXXXXX"); export ART="$$art"; exec ./test/incus/harness-result.sh run \
		--gate cos-gate1-small-four-alone --adapter cos-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		--artifacts "$$art" -- ./test/incus/cos-gate1-small-four-alone.sh'

test-cos-be-contention:
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/with-cluster.sh "test-cos-be-contention #11769" -- \
		bash -c 'set -e; art=$$(mkdir -p "$$TMPDIR" && mktemp -d "$$TMPDIR/cos-be-contention.XXXXXX"); export ARTIFACT_ROOT="$$art"; exec ./test/incus/harness-result.sh run \
		--gate cos-be-contention-harness --adapter cos-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		--artifacts "$$art" -- ./test/incus/cos-be-contention-harness.sh'

cos-fairness-eval:
	@set -eu; \
	mkdir -p "$$TMPDIR"; \
	if [ ! -x "$(FAIRNESS_EVAL)" ]; then \
		if [ "$(FAIRNESS_EVAL)" != "$(COS_FAIRNESS_CARGO_TARGET)/release/fairness-eval" ]; then \
			echo "FAIRNESS_EVAL is not executable: $(FAIRNESS_EVAL)" >&2; exit 2; \
		fi; \
		CARGO_TARGET_DIR=$(COS_FAIRNESS_CARGO_TARGET) TMPDIR="$$TMPDIR" \
			CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh build \
			--manifest-path userspace-dp/Cargo.toml --release --bin fairness-eval; \
	fi

test-fairness-cos-class-sweep: cos-fairness-eval
	@test -n "$(METRICS_URL)" || { echo "set METRICS_URL to a reachable active-primary metrics proxy" >&2; exit 2; }
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/with-cluster.sh "test-fairness-cos-class-sweep #11769" -- \
		bash -c 'set -e; source ./test/incus/cluster-env.sh; art=$$(mkdir -p "$$TMPDIR" && mktemp -d "$$TMPDIR/fairness-cos-sweep.XXXXXX"); exec env \
		COS_IFINDEX="$(COS_IFINDEX)" COS_IFACE="$(COS_IFACE)" METRICS_URL="$(METRICS_URL)" FAIRNESS_EVAL="$(FAIRNESS_EVAL)" ARTIFACT_ROOT="$$art" \
		IPERF_LAUNCH_ARG_0=/usr/bin/incus IPERF_LAUNCH_ARG_1=exec \
		IPERF_LAUNCH_ARG_2="$$CLUSTER_LAN_HOST" IPERF_LAUNCH_ARG_3=-- \
		./test/incus/harness-result.sh run \
		--gate fairness-cos-class-sweep --adapter cos-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		--artifacts "$$art" -- ./test/incus/fairness-cos-class-sweep.sh'

test-fairness-cos-throughput-headroom: cos-fairness-eval
	@test -n "$(METRICS_URL)" || { echo "set METRICS_URL to a reachable active-primary metrics proxy" >&2; exit 2; }
	BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/with-cluster.sh "test-fairness-cos-throughput-headroom #11769" -- \
		bash -c 'set -e; source ./test/incus/cluster-env.sh; art=$$(mkdir -p "$$TMPDIR" && mktemp -d "$$TMPDIR/fairness-cos-headroom.XXXXXX"); exec env \
		COS_IFINDEX="$(COS_IFINDEX)" COS_IFACE="$(COS_IFACE)" METRICS_URL="$(METRICS_URL)" FAIRNESS_EVAL="$(FAIRNESS_EVAL)" ARTIFACT_ROOT="$$art" \
		IPERF_LAUNCH_ARG_0=/usr/bin/incus IPERF_LAUNCH_ARG_1=exec \
		IPERF_LAUNCH_ARG_2="$$CLUSTER_LAN_HOST" IPERF_LAUNCH_ARG_3=-- \
		./test/incus/harness-result.sh run \
		--gate fairness-cos-throughput-headroom --adapter cos-gate --env $(HARNESS_ENV) --cluster \
		--require-helper-attestation \
		--artifacts "$$art" -- ./test/incus/fairness-cos-throughput-headroom.sh'

# Canonical cluster HA test environment (isolated loss userspace cluster).
# Override CLUSTER_ENV= to use cluster-setup.sh local xpf-fw0/xpf-fw1 defaults.
NODE ?= all
ifeq ($(origin CLUSTER_ENV),undefined)
ifeq ($(origin BPFRX_CLUSTER_ENV),undefined)
CLUSTER_ENV := test/incus/loss-userspace-cluster.env
else
CLUSTER_ENV := $(BPFRX_CLUSTER_ENV)
endif
endif

# Ledger `env` label for a gate run (test/results/ledger.d/). A band is only
# comparable WITHIN one env, so this label is what keeps runs on the loss
# userspace cluster from being compared against runs on the legacy local
# cluster. It is the env file's basename, or `local-cluster` when CLUSTER_ENV
# is empty (cluster-setup.sh's local xpf-fw0/xpf-fw1 defaults).
# Computed from the FINAL CLUSTER_ENV regardless of origin (#16288): a
# command-line CLUSTER_ENV=... (the tcp/udp-cluster workflow) must still
# label its rows, not expand empty and let --cluster be consumed as the env.
HARNESS_ENV := $(if $(CLUSTER_ENV),$(notdir $(basename $(CLUSTER_ENV))),local-cluster)
LOSS_CLUSTER_ENV ?= test/incus/loss-cluster.env
CLUSTER_SETUP = BPFRX_CLUSTER_ENV=$(CLUSTER_ENV) ./test/incus/cluster-setup.sh
LOSS_CLUSTER_SETUP = BPFRX_CLUSTER_ENV=$(LOSS_CLUSTER_ENV) ./test/incus/cluster-setup.sh
.PHONY: cluster-init cluster-create cluster-deploy cluster-destroy cluster-status cluster-ssh cluster-logs cluster-start cluster-stop cluster-restart cluster-hugepages cluster-check-hugepages cluster-check-key-parity
.PHONY: userspace-cluster-init userspace-cluster-create userspace-cluster-deploy userspace-cluster-destroy userspace-cluster-status userspace-cluster-ssh userspace-cluster-logs userspace-cluster-start userspace-cluster-stop userspace-cluster-restart userspace-cluster-hugepages userspace-cluster-check-hugepages userspace-cluster-check-key-parity

cluster-init:
	$(CLUSTER_SETUP) init

cluster-create:
	$(CLUSTER_SETUP) create

# Deploy build prerequisites follow the cmd_deploy default (#9486): the .deb
# unless XPF_DEPLOY_FAST=1 selects the raw dev path — otherwise
# cluster-deploy would build raw binaries the deb default never uses.
# Command-line/parent-env form must reach the recipe shell identically, so
# set flags are exported (GLM F4: without this, `make cluster-deploy
# XPF_DEPLOY_FAST=1` sets the make variable but the recipe never sees it).
# Conditional: a bare `export` would leak *empty* vars into the recipe env
# and trip the presence-based XPF_DEPLOY_DEB warn on every deploy.
ifneq ($(XPF_DEPLOY_FAST),)
export XPF_DEPLOY_FAST
endif
ifneq ($(XPF_DEPLOY_DEB),)
export XPF_DEPLOY_DEB
endif
ifneq ($(XPF_CLUSTER_HUGEPAGES),)
export XPF_CLUSTER_HUGEPAGES
endif
ifneq ($(XPF_REQUIRE_HUGEPAGES),)
export XPF_REQUIRE_HUGEPAGES
endif
ifneq ($(XPF_CHECK_KEY_PARITY),)
export XPF_CHECK_KEY_PARITY
endif
# #16308/#17305: prepare-deb (order-only) delegates to
# deploy_select_deb_for_checkout (deploy-lib.sh) to reuse an exact stock deb
# or a higher non-stock operator bump (e.g. 99.0.x), and rebuilds when only
# stale stock-shaped debs from other commits exist. See prepare-deb below.
ifeq ($(XPF_DEPLOY_FAST),1)
CLUSTER_DEPLOY_PREREQS = build build-ctl
else
CLUSTER_DEPLOY_PREREQS =
CLUSTER_DEPLOY_ORDER_ONLY = | prepare-deb
endif

# Deploy and its smoke in one lock cell (#12651). Exact checkout
# identity is required: a merge landing between deploy and gate
# must not be papered over as a valid attestation.
# #19072: the gate path pins the RSS key after the deploy (rss-pin.sh), so
# A/B arms get the same flow-to-worker placement. XPF_RSS_PIN=0 opts out.
# The policy is exported to the WHOLE cell, deploy and gate alike (review
# F1): `?=` does not export, so passing it only to the deploy's env left the
# gate's own preflight and post-cell check unarmed by default.
.PHONY: cluster-deploy-and-gate
CLUSTER_GATE ?= test-connectivity
XPF_RSS_PIN ?= 1
cluster-deploy-and-gate: $(CLUSTER_DEPLOY_PREREQS) $(CLUSTER_DEPLOY_ORDER_ONLY)
	./test/incus/with-cluster.sh "cluster deploy + $(CLUSTER_GATE)" -- \
		env XPF_RSS_PIN="$(XPF_RSS_PIN)" bash -c 'source ./test/incus/deploy-lib.sh; deploy_gate_wave "$$PWD" "$$1" "$(MAKE)" env BPFRX_CLUSTER_ENV="$(CLUSTER_ENV)" $(if $(filter 1,$(XPF_DEPLOY_FAST)),,XPF_CLUSTER_SKIP_BUILD=1 $(if $(DEB_VERSION_EXPLICIT),XPF_DEPLOY_DEB_VERSION="$(DEB_VERSION)",XPF_STOCK_DEB_VERSION="$(DEB_VERSION)")) ./test/incus/cluster-setup.sh deploy "$(NODE)"' -- "$(CLUSTER_GATE)"

cluster-deploy: $(CLUSTER_DEPLOY_PREREQS) $(CLUSTER_DEPLOY_ORDER_ONLY)
# prepare-deb already built (or reused) the deb, so the deb branch skips
# cmd_deploy's internal rebuild. The raw branch keeps the internal build:
# it also builds the userspace-dp helper, which the prereq deliberately
# omits (cargo may be absent; the script degrades gracefully, make would not).
# An explicit DEB_VERSION is threaded as XPF_DEPLOY_DEB_VERSION so the
# script deploys exactly the just-built deb, not a higher stale one; stock
# deploys thread XPF_STOCK_DEB_VERSION so deploy_select_deb evaluates the
# exact same stock version prepare-deb evaluated (#17305).
ifeq ($(XPF_DEPLOY_FAST),1)
	$(CLUSTER_SETUP) deploy $(NODE)
else
	XPF_CLUSTER_SKIP_BUILD=1 $(if $(DEB_VERSION_EXPLICIT),XPF_DEPLOY_DEB_VERSION="$(DEB_VERSION)",XPF_STOCK_DEB_VERSION="$(DEB_VERSION)") $(CLUSTER_SETUP) deploy $(NODE)
endif
cluster-destroy:
	$(CLUSTER_SETUP) destroy

cluster-status:
	$(CLUSTER_SETUP) status

cluster-ssh:
	$(CLUSTER_SETUP) ssh $(NODE)

cluster-logs:
	$(CLUSTER_SETUP) logs $(NODE)

cluster-start:
	$(CLUSTER_SETUP) start $(NODE)

cluster-stop:
	$(CLUSTER_SETUP) stop $(NODE)

cluster-restart:
	$(CLUSTER_SETUP) restart $(NODE)

# #18789: idempotently persist /etc/sysctl.d/99-xpf-hugepages.conf, remove
# stale 90-xpf-hugepages.conf, and apply live vm.nr_hugepages on cluster VM(s).
cluster-hugepages:
	$(CLUSTER_SETUP) hugepages $(NODE)

# #18789: read-only preflight asserting Hugepage-backed bindings: N/N,
# HugePages_Total, and persisted /etc/sysctl.d/99-xpf-hugepages.conf.
cluster-check-hugepages:
	$(CLUSTER_SETUP) check-hugepages $(NODE)

# #18991 (plan §6.1 step 1): read-only preflight asserting 5-way control-link
# key-ID parity across host key file, both nodes' disk configs, and both nodes'
# active config DBs (/etc/xpf/.configdb/active.json).
cluster-check-key-parity:
	$(CLUSTER_SETUP) check-key-parity

userspace-cluster-init: cluster-init
userspace-cluster-create: cluster-create
userspace-cluster-deploy: cluster-deploy
userspace-cluster-destroy: cluster-destroy
userspace-cluster-status: cluster-status
userspace-cluster-ssh: cluster-ssh
userspace-cluster-logs: cluster-logs
userspace-cluster-start: cluster-start
userspace-cluster-stop: cluster-stop
userspace-cluster-restart: cluster-restart
userspace-cluster-hugepages: cluster-hugepages
userspace-cluster-check-hugepages: cluster-check-hugepages
userspace-cluster-check-key-parity: cluster-check-key-parity

# Legacy remote "loss" cluster using the older xpf-fw0/xpf-fw1 instance names.
.PHONY: loss-cluster-init loss-cluster-create loss-cluster-deploy loss-cluster-destroy loss-cluster-status loss-cluster-ssh loss-cluster-logs loss-cluster-start loss-cluster-stop loss-cluster-restart

loss-cluster-init:
	$(LOSS_CLUSTER_SETUP) init

loss-cluster-create:
	$(LOSS_CLUSTER_SETUP) create

loss-cluster-deploy: $(CLUSTER_DEPLOY_PREREQS) $(CLUSTER_DEPLOY_ORDER_ONLY)
# Same prereq/guard split as cluster-deploy above (prepare-deb + skip;
# raw prereq + internal build for the helper).
ifeq ($(XPF_DEPLOY_FAST),1)
	$(LOSS_CLUSTER_SETUP) deploy $(NODE)
else
	XPF_CLUSTER_SKIP_BUILD=1 $(if $(DEB_VERSION_EXPLICIT),XPF_DEPLOY_DEB_VERSION="$(DEB_VERSION)",XPF_STOCK_DEB_VERSION="$(DEB_VERSION)") $(LOSS_CLUSTER_SETUP) deploy $(NODE)
endif
loss-cluster-destroy:
	$(LOSS_CLUSTER_SETUP) destroy

loss-cluster-status:
	$(LOSS_CLUSTER_SETUP) status

loss-cluster-ssh:
	$(LOSS_CLUSTER_SETUP) ssh $(NODE)

loss-cluster-logs:
	$(LOSS_CLUSTER_SETUP) logs $(NODE)

loss-cluster-start:
	$(LOSS_CLUSTER_SETUP) start $(NODE)

loss-cluster-stop:
	$(LOSS_CLUSTER_SETUP) stop $(NODE)

loss-cluster-restart:
	$(LOSS_CLUSTER_SETUP) restart $(NODE)

# Build the xpf Debian package (#1917 increment A). Produces xpf_*.deb
# and xpf-appliance_*.deb in a private per-invocation stage (#18178:
# $(CURDIR)/.deb-stage-<version>-<pid>, removed on exit), then copies
# them into dist-deb/ (a staging dir OUTSIDE the image publish root
# dist/ — see DEB_OUT below). Sibling worktrees share the source parent,
# so dpkg's default parent-dir output raced there before #18178.
#
# The package build delegates to `make build build-ctl build-userspace-dp`
# (see debian/rules), so it picks up the embedded #1864 shim and the
# pinned cargo helper. The changelog version is rewritten from
# `git describe` here, normalized to a Debian-policy-valid native version
# (dashes -> dots; a `-` is illegal in a native package version).
# Debian native versions MUST start with a digit and exclude `-`. The
# project's git tags are non-numeric (e.g. userspace-forwarding-ok-*),
# so synthesize 0.0.<commit-count>+g<short-sha>[.dirty] — monotonic in
# commit count, carries the exact source sha, and is policy-valid.
#
# An EXPLICIT version for a cluster deploy (`make deb DEB_VERSION=...`) comes
# from scripts/next-deb-version.sh (#18645), never from a hand-picked number:
#   make deb DEB_VERSION="$(scripts/next-deb-version.sh --git .)+g$(git rev-parse --short=12 HEAD)"
# It allocates from the shared counter /var/worktrees/.cache/deb-version-counter
# under flock. The floor is what the six lab nodes RUN (read-only
# `dpkg-query -W xpf`, plus a margin of 100 when the counter is created), an
# explicit --floor / XPF_DEB_VERSION_FLOOR, and the --git commit counts. A
# stray deb on disk is only a warning, never a floor, and a jump of more than
# 1000 above the floor needs --force-jump. Hand-picked numbers collided across
# lanes, and a number below the one a node runs is an apt downgrade the deploy
# refuses; `--claim <version>` registers a hand-picked build and refuses one at
# or below the counter. The stock default below is unchanged.
# The shared probe compares tracked files with HEAD, scans untracked package/
# image inputs, and asks Go for the compiled inputs of `build`/`build-ctl` so
# ignored sources consumed by the compiler are included. Unattestable GOFLAGS
# redirections are refused; bake.py uses the same probe.
#
DEB_GIT_COUNT ?= $(shell git rev-list --count HEAD 2>/dev/null || echo 0)
DEB_GIT_SHA   ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
DEB_GIT_DIRTY ?= $(shell python3 "$(CURDIR)/scripts/image/build_provenance.py" \
  --dirty-suffix --root "$(CURDIR)")
DEB_VERSION ?= 0.0.$(DEB_GIT_COUNT)+g$(DEB_GIT_SHA)$(DEB_GIT_DIRTY)
# `dist/` (HB165 H-5): `make image` runs `make deb` and `make dist-publish`
# uploads the WHOLE `dist/` tree to the image URL, so a deb staged under
# `dist/` would ship unsigned. publish.py's default-deny sweep now REFUSES any
# stray file under `dist/`, so debs stage in the `dist-deb/` sibling instead.
DEB_OUT ?= $(CURDIR)/dist-deb

# #16308/#17305: cluster-deploy must respect a prebuilt operator bump without
# silently reusing a stale stock deb from another commit. prepare-deb
# delegates to the single canonical checkout selector in deploy-lib.sh
# (`deploy_select_deb_for_checkout <dir> <stock_version>`), used identically
# by `deploy_select_deb` in cluster-setup.sh:
#   1. An explicit DEB_VERSION (command line or environment, detected via
#      $(origin) at parse time into DEB_VERSION_EXPLICIT) always builds
#      that deb via the `deb` recipe (dirty-suffix hygiene lives there) —
#      the explicit-bump path is unchanged.
#   2. Else `deploy_select_deb_for_checkout` runs against $(DEB_OUT) and
#      stock $(DEB_VERSION):
#        - `reuse-exact`: exact stock-version deb present -> reuse (no rebuild).
#        - `reuse-operator-bump`: higher non-stock-shaped deb (e.g. 99.0.x)
#          present -> reuse (no rebuild).
#        - `rebuild`: fresh tree, older debs, or stale stock-shaped debs from
#          another commit (same count or different count) -> rebuild via `deb`.
#        - rc != 0,1: host dpkg comparison failed (#19014) -> FATAL.
ifeq ($(origin DEB_VERSION),file)
DEB_VERSION_EXPLICIT :=
else
DEB_VERSION_EXPLICIT := 1
endif
.PHONY: prepare-deb
prepare-deb:
ifeq ($(XPF_DEPLOY_FAST),1)
	@true
else ifneq ($(DEB_VERSION_EXPLICIT),)
	$(MAKE) --no-print-directory deb
else
	@stock="$(DEB_VERSION)"; out_dir="$(DEB_OUT)"; \
	  helper_stamp=$$(sh "$(CURDIR)/userspace-dp/build_support/dp-source-stamp.sh") || { \
	    echo "FATAL: failed to compute userspace-dp source stamp (#19427)" >&2; exit 1; }; \
	  rc=0; \
	  selected=$$(bash -c 'source ./test/incus/deploy-lib.sh; deploy_select_deb_for_checkout "$$1" "$$2" "$$3"' _ "$$out_dir" "$$stock" "$$helper_stamp") || rc=$$?; \
	  if [ "$$rc" -eq 0 ] && [ -n "$$selected" ]; then \
	    echo "==> Reusing prebuilt deb: $$selected (stock $$stock) — no rebuild (#16308/#17305)"; \
	  elif [ "$$rc" -eq 1 ]; then \
	    echo "==> No reusable deb for stock $$stock in $$out_dir (rule=rebuild); rebuilding" >&2; \
	    $(MAKE) --no-print-directory deb; \
	  else \
	    echo "FATAL: deb selection failed for stock $$stock in $$out_dir (rc=$$rc, #19014/#17305)" >&2; \
	    exit 1; \
	  fi
endif

.PHONY: deb-changelog-check
deb-changelog-check:
	@sh "$(CURDIR)/scripts/check-changelog-18178.sh" "$(CURDIR)/debian/changelog"

.PHONY: deb deb-cell-guard
# #19017: inside a with-cluster lock cell, PATH resolves dpkg to the
# #18038 testguard shim (with-cluster.sh prepends host-bin-shims), and
# dpkg-buildpackage then dies misleadingly with "dpkg-architecture
# subprocess failed 125". Refuse EARLY with a named error instead: the
# PATH-resolved dpkg must match the testguard shim script, not merely be
# found beside its refuse-host-tool marker (#19014's resolver skips such
# directories). prepare-deb's rebuild branches delegate to this target, so
# they inherit the refusal. A clean PATH is untouched.
deb-cell-guard:
	@resolved_dpkg=$$(command -v dpkg 2>/dev/null || true); \
	  if [ -n "$$resolved_dpkg" ] && cmp -s "$$resolved_dpkg" "$(HOST_BIN_SHIMS)/dpkg"; then \
	    host_dpkg=$$(bash -c 'source ./test/incus/deploy-lib.sh; deploy_host_dpkg' 2>/dev/null || true); \
	    echo "FATAL: refusing to build the .deb here: the resolved dpkg ($$resolved_dpkg) is the #18038 testguard shim$${host_dpkg:+ (shim-free host dpkg: $$host_dpkg)}; dpkg-buildpackage would fail misleadingly inside it -- build outside the lock cell (run 'make deb' on the host, outside the with-cluster cell) (#19017)" >&2; \
	    exit 1; \
	  fi
deb: deb-cell-guard deb-changelog-check
	@source_dirty=$$(python3 "$(CURDIR)/scripts/image/build_provenance.py" \
	  --dirty-suffix --root "$(CURDIR)") || { \
	    echo "FATAL: provenance probe refused the build" >&2; exit 1; }; \
	  version_dirty=; \
	  case "$(DEB_VERSION)" in *.dirty) version_dirty=.dirty;; esac; \
	  if [ "$$source_dirty" != "$$version_dirty" ]; then \
	    echo "FATAL: DEB_VERSION dirty suffix disagrees with source inputs" >&2; \
	    exit 1; \
	  fi
	@echo "==> xpf .deb version: $(DEB_VERSION)"
	@# Run the whole build inside ONE shell with a trap so the changelog
	@# version is ALWAYS restored to the committed 0.0.0 and this
	@# invocation's private stage is ALWAYS removed — even on
	@# SIGINT/SIGTERM or a failed dpkg-buildpackage. (A backup FILE under
	@# debian/ would be deleted by dpkg-buildpackage's own clean phase, so
	@# re-sed instead.)
	@# The build version is derived from git at build time, not committed;
	@# only the top changelog line's version token is rewritten so the rest
	@# of the entry/trailer stays dpkg-parseable. #18178: dpkg-buildpackage
	@# would otherwise write .deb/.changes/.buildinfo to the shared PARENT
	@# dir; we route every artifact into a private per-invocation stage
	@# ($(CURDIR)/.deb-stage-<version>-<pid>) via XPF_DEB_STAGE (consumed
	@# by debian/rules dh_builddeb --destdir) plus --buildinfo-file /
	@# --changes-file and -u<stage> for both generators, keep the canonical
	@# copies in dist-deb/, and remove ONLY the stage this invocation
	@# created — never a peer worktree's same-version parent artifacts.
	@# Signal traps re-raise the caught signal after cleanup (trap - SIG;
	@# kill -SIG $$) so an interrupted build returns the SIGNAL exit status,
	@# not 0. A bare `trap cleanup INT TERM` with a cleanup that returns 0
	@# would mask Ctrl-C / CI-kill as success under dash (AGY r2). The EXIT
	@# trap covers normal completion + dpkg-buildpackage failure (set -e).
	@# #12158: debian/rules reruns this Makefile (`make build ...`) AFTER the
	@# changelog rewrite below, so the inner VERSION default (`git describe
	@# --dirty`) would mark every packaged xpfd dirty. Hand the inner build
	@# VERSION instead, derived from the same DEB_VERSION value the changelog
	@# gets: HEAD's describe plus -dirty exactly when DEB_VERSION carries .dirty
	@# (the shared probe), so the two markers cannot disagree. An explicit
	@# VERSION (command line or environment) keeps make's usual precedence;
	@# bake.py refuses a package whose markers then disagree.
	set -e; \
	  deb_stage="$(CURDIR)/.deb-stage-$(DEB_VERSION)-$$$$"; \
	  case "$$deb_stage" in "$(CURDIR)"/.deb-stage-*) ;; *) echo "FATAL: deb stage escaped CURDIR: $$deb_stage" >&2; exit 1;; esac; \
	  mkdir -p "$$deb_stage"; \
	  cleanup() { \
	    sed -i "1s/^xpf ([^)]*)/xpf (0.0.0)/" debian/changelog; \
	    case "$$deb_stage" in "$(CURDIR)"/.deb-stage-*) rm -rf "$$deb_stage";; *) echo "FATAL: refusing to remove non-stage path: $$deb_stage" >&2;; esac; \
	  }; \
	  trap cleanup EXIT; \
	  trap 'cleanup; trap - INT; kill -INT $$$$' INT; \
	  trap 'cleanup; trap - TERM; kill -TERM $$$$' TERM; \
	  deb_version="$(DEB_VERSION)"; \
	  xpfd_dirty=; \
	  case "$$deb_version" in *.dirty) xpfd_dirty=-dirty;; esac; \
	  xpfd_version=$${VERSION-$$(git describe --tags --always 2>/dev/null || echo dev)$$xpfd_dirty}; \
	  echo "==> xpfd embedded version: $$xpfd_version"; \
	  echo "==> deb private stage: $$deb_stage"; \
	  sed -i "1s/^xpf ([^)]*)/xpf ($$deb_version)/" debian/changelog; \
	  XPF_DEB_STAGE="$$deb_stage" VERSION="$$xpfd_version" dpkg-buildpackage -us -uc -b --no-sign \
	    --buildinfo-file="$$deb_stage/xpf_$(DEB_VERSION)_amd64.buildinfo" \
	    --changes-file="$$deb_stage/xpf_$(DEB_VERSION)_amd64.changes" \
	    --buildinfo-option=-u"$$deb_stage" --changes-option=-u"$$deb_stage"; \
	  mkdir -p $(DEB_OUT); \
	  cp "$$deb_stage"/xpf_$(DEB_VERSION)_*.deb "$$deb_stage"/xpf-appliance_$(DEB_VERSION)_*.deb $(DEB_OUT)/
	@echo "==> packages in $(DEB_OUT):"
	@ls -1 $(DEB_OUT)/*.deb
