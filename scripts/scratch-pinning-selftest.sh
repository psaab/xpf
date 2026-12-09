#!/bin/sh
# #14833: repo build/test scratch must not default to /tmp, /dev/shm, /var/tmp.
# Pins: Makefile/run-selftests export TMPDIR/GOCACHE/GOTMPDIR/CARGO_TARGET_DIR
# defaults under /var/worktrees/.cache; every other audited file either
# inherits TMPDIR (shell mktemp / python tempfile) or pins explicitly.
# Non-goals: remote-VM temp paths (run_vm/run_host/incus exec strings),
# guest paths in bake.py, fixture literals in *_test files, legacy
# mutate-*.py one-offs (their wt-* worktrees are historical), and the
# shipped installer scripts/dist/install.sh (#16539: it runs on customer
# hosts, so it uses mktemp -t honouring TMPDIR / falling back to /tmp).
# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fail=0
bad='TMPDIR=/tmp|TMPDIR:-/tmp|TMPDIR:-/var/tmp|MUTATE_WORKDIR:-/var/tmp|ARTIFACT_DIR:-/tmp|"/tmp"|/dev/shm|get\("TMPDIR", "/tmp"\)|TMPDIR", "/tmp"|environ\.get\("TMPDIR", "/tmp"\)'
check_file() { # check_file <file>
  f=$1
  # Literal forbidden defaults (comments excluded: prose may name them).
  if grep -vE '^[[:space:]]*#' "$root/$f" | grep -nE "$bad" | grep -q .; then
    echo "FAIL: forbidden scratch default in $f"
    grep -vE '^[[:space:]]*#' "$root/$f" | grep -nE "$bad" | head -5
    fail=1
  fi
  # Bare mktemp (no explicit template dir): falls back to $TMPDIR, so it
  # needs an inline/earlier TMPDIR pin in the same file. Templated forms
  # (mktemp "$VAR/...", mktemp -t) follow their template/TMPDIR, audited
  # above via the forbidden-default check. Comments are prose.
  awk '
    /^[[:space:]]*#/ { next }
    /TMPDIR=\/var\/worktrees\/\.cache\/tmpdir|TMPDIR:-\/var\/worktrees|TMPDIR="\$\{TMPDIR:-\/var\/worktrees/ { pinned=1 }
    /(^|[^_A-Za-z])mktemp( |$|;|\))/ && $0 !~ /TMPDIR=|TMPDIR:-|mktemp -d -t|mktemp -t|mktemp -d "\$|mktemp "\$|mktemp -d \$\{|mktemp "\$\{|mktemp -d\)|mktemp\)/ && !pinned { print FILENAME": bare mktemp line " NR": "$0; bad=1 }
    END { exit bad }
  ' "$root/$f" || fail=1
}
FILES="Makefile
scripts/mutate-selftest.sh
scripts/mutate.sh
scripts/miri-leg.sh
scripts/debug-leg-census-selftest.sh
scripts/deb-cargo-isolation-selftest.sh
scripts/dist/selftest.sh
scripts/image/test-grow-root.sh
scripts/image/bake.py
scripts/run-selftests.sh
scripts/provision-testrunner-selftest.sh
scripts/runner-lane-sweep.sh
scripts/runner-lane-sweep-selftest.sh
scripts/test-git-leg.sh
scripts/vm-test-run.sh
scripts/vm-test-run-selftest.sh
scripts/ci_affected_go_tests_selftest.sh
scripts/go-test-json-selftest.sh
scripts/refactoring-audit-refresh.sh
scripts/docs/check-no-ci-claims-selftest.sh
scripts/docs/check-upgrade-docs-selftest.sh
scripts/userspace-perf-compare.sh
scripts/cut_stall_sampler.sh
scripts/image/test_bake_bridge_floor_10171.py
scripts/userspace-ha-validation.sh
scripts/userspace-ha-failover-validation.sh
scripts/userspace-native-gre-validation.sh
test/incus/harness-census-selftest.sh
test/incus/harness-ledger-mutation-selftest.sh
test/incus/harness-result-selftest.sh
test/incus/harness-result.sh
test/incus/ignored-cell-census-selftest.sh
test/incus/selftest-census-selftest.sh
test/incus/ha-smoke-iperf-lib.sh
test/incus/ipsec-content-change-10878.sh
test/incus/miri-census-selftest.sh
test/incus/private-rg-fullcycle-selftest.sh
test/incus/private-rg-selftest.sh
test/incus/with-cluster.sh
test/incus/wire-appmatch-twins.sh
test/incus/wire-conntrack-lifecycle.sh
test/incus/wire-gate-hermetic-selftest.sh
test/incus/wire-gate-lib.sh
test/incus/wire-hostinbound-deny.sh
test/incus/wire-policy-deny.sh
test/incus/wire-routing-separation.sh
test/incus/wire-zone-matrix.sh
test/incus/test-private-rg.sh
test/incus/test-failover.sh
test/incus/failover-evidence-selftest.sh
test/incus/test-rolling-upgrade.sh
test/incus/t12-g2-9506.sh
test/incus/cluster-lock.sh
test/incus/test-mouse-latency-matrix.sh
test/incus/fairness-harness.sh
test/incus/wg-interop.env
test/mutation/shim-ext-parity-acceptance.sh"
for f in $FILES; do check_file "$f"; done
echo "ok: audited $(printf '%s\n' "$FILES" | wc -l) files for forbidden defaults + bare mktemp"

# Positive pins.
grep -q 'TMPDIR ?= /var/worktrees/.cache/tmpdir' "$root/Makefile" || { echo "FAIL: Makefile TMPDIR default missing"; fail=1; }
grep -q 'GOTMPDIR ?= /wtgt' "$root/Makefile" || { echo "FAIL: Makefile GOTMPDIR default missing or not the short /wtgt root (#16494)"; fail=1; }
# The EFFECTIVE default, read through make with the variable (and inherited
# MAKEFLAGS/MFLAGS) unset: #18839 (cd42a4572d) moved the literal behind
# CARGO_TARGET_DIR_SHARED with the same value, and a grep for the old line
# read that as "missing". Shadow mkdir in PATH with a no-op shim so
# Makefile:58's parse-time `$(shell mkdir -p ... $(CARGO_TARGET_DIR))` does
# not mutate /var/worktrees during read-only inspection (#19040).
ctd_default=""
ctd_shim=$(mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" && mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-ctd-shim.XXXXXX") || { echo "FAIL: cannot create shim dir for CARGO_TARGET_DIR check"; fail=1; }
if [ -n "${ctd_shim:-}" ]; then
  printf '#!/bin/sh\nexit 0\n' > "$ctd_shim/mkdir"
  chmod +x "$ctd_shim/mkdir"
  ctd_default=$(cd "$root" && env -u CARGO_TARGET_DIR -u MAKEFLAGS -u MFLAGS \
    PATH="$ctd_shim:$PATH" \
    TMPDIR="$ctd_shim" GOCACHE="$ctd_shim" GOTMPDIR="$ctd_shim" \
    make -s --no-print-directory --eval 'xpf-print-cargo-target-dir: ; @echo $(CARGO_TARGET_DIR)' xpf-print-cargo-target-dir 2>/dev/null)
  rm -rf "$ctd_shim"
fi
ctd_expected="/var/worktrees/.cache/wt-cargo/$(sh "$root/userspace-dp/build_support/dp-target-dir-id.sh" "$root")"
[ "$ctd_default" = "$ctd_expected" ] || { echo "FAIL: Makefile CARGO_TARGET_DIR default is '$ctd_default', not per-worktree '$ctd_expected' (#19427)"; fail=1; }
grep -q 'TMPDIR=/wtgt' "$root/Makefile" || { echo "FAIL: memlock TMPDIR not pinned to the short root"; fail=1; }
grep -q 'GOTMPDIR:-/wtgt' "$root/scripts/run-selftests.sh" || { echo "FAIL: run-selftests GOTMPDIR default missing or not the short /wtgt root (#16494)"; fail=1; }
grep -q 'TMPDIR:-/var/worktrees/.cache/tmpdir' "$root/scripts/run-selftests.sh" || { echo "FAIL: run-selftests TMPDIR default missing"; fail=1; }
grep -q 'mkdir -p "$WORK"' "$root/scripts/mutate.sh" || { echo "FAIL: mutate.sh lost mkdir -p \$WORK"; fail=1; }
grep -qF 'MUTATE_WORKDIR:-${TMPDIR:-/var/worktrees/.cache/tmpdir}' "$root/scripts/mutate.sh" || { echo "FAIL: mutate WORK not pinned"; fail=1; }
# #16477: a templated mktemp whose parent may not exist (clean CI runner:
# no /var/worktrees, TMPDIR unset) must create the pinned parent first or
# check mktemp's status — an unchecked one leaves WORK empty and every
# fixture lands at "/<name>", turning the run into bogus failures.
for f in test/incus/harness-census-selftest.sh \
  test/incus/harness-ledger-mutation-selftest.sh \
  test/incus/harness-result-selftest.sh \
  test/incus/ignored-cell-census-selftest.sh \
  test/incus/selftest-census-selftest.sh \
  test/incus/miri-census-selftest.sh \
  test/incus/private-rg-selftest.sh \
  test/incus/private-rg-fullcycle-selftest.sh; do
  grep -q 'mkdir -p /var/worktrees/.cache/tmpdir' "$root/$f" || { echo "FAIL: $f does not create the pinned tmpdir parent (#16477)"; fail=1; }
  grep -q 'FATAL: cannot create work dir\|FATAL: work dir not created\|cannot create sandbox dir\|cannot create leg cell dir' "$root/$f" || { echo "FAIL: $f does not fail loudly on mktemp failure (#16477)"; fail=1; }
done

# AF_UNIX sun_path budget (#16494, #19552): executed `go test` canary using
# real testing.T.TempDir(), never a hand-modelled formula. Go 1.24.9 (go.mod /
# runners / CI) roots t.TempDir() in TMPDIR (ignoring GOTMPDIR) with uncapped
# names, while Go >=1.26 reads GOTMPDIR and caps names at 64 bytes. We:
#   1. Query Makefile's EFFECTIVE test-go recipe env (both with TMPDIR unset
#      and with a long inherited lane TMPDIR) and run the real `go test`
#      canary under those exact values (no hardcoded TMPDIR=/wtgt masking).
#   2. In a vm-test-run.sh runner lane (XPF_TEST_RUNNER_LANE set), run the
#      real `go test` canary under the unmodified inherited TMPDIR/GOTMPDIR.
#   3. Run the mismatch negative control (on Go <1.26: GOTMPDIR=/wtgt with
#      long TMPDIR; on Go >=1.26: long GOTMPDIR with TMPDIR=/wtgt) plus the
#      both-long negative control, requiring the real sun_path failure so a
#      broken or non-binding canary reds in both directions.
# #19040: ensure the active scratch dirs exist without touching /var/worktrees
# when the caller sets TMPDIR/GOCACHE/CARGO_TARGET_DIR (a runner lane sets
# these and has no /var/worktrees for this user to create, and TMPDIR may
# point at a fresh directory that does not exist yet).
mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" || { echo "FAIL: cannot create scratch dir ${TMPDIR:-/var/worktrees/.cache/tmpdir}"; fail=1; }
mkdir -p "${GOCACHE:-/var/worktrees/.cache/go-build}" || { echo "FAIL: cannot create scratch dir ${GOCACHE:-/var/worktrees/.cache/go-build}"; fail=1; }
[ -n "${CARGO_TARGET_DIR:-}" ] || mkdir -p "$ctd_expected" || { echo "FAIL: cannot create scratch dir $ctd_expected"; fail=1; }

mk_testgo_unset=""
mk_testgo_long=""
mk_testgo_empty_go=""
mk_probe_shim=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-mkprobe-shim.XXXXXX") || { echo "FAIL: cannot create shim dir for test-go TMPDIR probe"; fail=1; }
if [ -n "${mk_probe_shim:-}" ]; then
  printf '#!/bin/sh\nexit 0\n' > "$mk_probe_shim/mkdir"
  chmod +x "$mk_probe_shim/mkdir"
  cat > "$mk_probe_shim/probe.mk" <<'MK'
include Makefile
test-race-dp:
	@:
test-go:
	@printf '%s %s\n' "$$TMPDIR" "$$GOTMPDIR"
MK
  mk_testgo_unset=$(cd "$root" && env -u TMPDIR -u GOTMPDIR -u MAKEFLAGS -u MFLAGS \
    PATH="$mk_probe_shim:$PATH" GOCACHE="$mk_probe_shim" CARGO_TARGET_DIR="$mk_probe_shim" \
    make -s --no-print-directory -f "$mk_probe_shim/probe.mk" test-go 2>/dev/null)
  mk_testgo_long=$(cd "$root" && env -u GOTMPDIR -u MAKEFLAGS -u MFLAGS \
    PATH="$mk_probe_shim:$PATH" TMPDIR="/work/wt-19552-long-lane-name/tmp" GOCACHE="$mk_probe_shim" CARGO_TARGET_DIR="$mk_probe_shim" \
    make -s --no-print-directory -f "$mk_probe_shim/probe.mk" test-go 2>/dev/null)
  mk_testgo_empty_go=$(cd "$root" && env -u TMPDIR -u MAKEFLAGS -u MFLAGS \
    PATH="$mk_probe_shim:$PATH" GOTMPDIR="" GOCACHE="$mk_probe_shim" CARGO_TARGET_DIR="$mk_probe_shim" \
    make -s --no-print-directory -f "$mk_probe_shim/probe.mk" test-go 2>/dev/null)
  rm -rf "$mk_probe_shim"
fi
if [ "$mk_testgo_unset" = "/wtgt /wtgt" ]; then
  echo "ok: Makefile test-go exports effective TMPDIR=/wtgt GOTMPDIR=/wtgt when TMPDIR is unset (#19552)"
else
  echo "FAIL: Makefile test-go effective TMPDIR/GOTMPDIR with TMPDIR unset is '$mk_testgo_unset', want '/wtgt /wtgt' (#19552)"; fail=1
fi
if [ "$mk_testgo_long" = "/wtgt /wtgt" ]; then
  echo "ok: Makefile test-go overrides long inherited lane TMPDIR to /wtgt (#19552)"
else
  echo "FAIL: Makefile test-go effective TMPDIR/GOTMPDIR with long inherited TMPDIR is '$mk_testgo_long', want '/wtgt /wtgt' (#19552)"; fail=1
fi
if [ "$mk_testgo_empty_go" = "/wtgt /wtgt" ]; then
  echo "ok: Makefile test-go guards empty GOTMPDIR='' to /wtgt without clobbering TMPDIR (#19552)"
else
  echo "FAIL: Makefile test-go effective TMPDIR/GOTMPDIR with GOTMPDIR='' is '$mk_testgo_empty_go', want '/wtgt /wtgt' (#19552)"; fail=1
fi
mk_tmpdir=${mk_testgo_unset%% *}
mk_gotmpdir=${mk_testgo_unset#* }
[ -n "$mk_tmpdir" ] || mk_tmpdir=/wtgt
[ -n "$mk_gotmpdir" ] || mk_gotmpdir=/wtgt

GO=${GO:-go}
canary_test="TestSunpathCanaryBindsControlSockUnderPinnedGoTmp16494XXXXXXXXXX"
canary_out=""
go_ver=$(cd "$root" && "$GO" env GOVERSION 2>/dev/null || true)
go_reads_gotmpdir=0
case "$go_ver" in
  go1.2[6-9]*|go1.[3-9][0-9]*|go[2-9].*) go_reads_gotmpdir=1 ;;
esac
canary_red_ok() {
  printf '%s\n' "$1" | grep -q "over the 107-octet AF_UNIX sun_path limit" &&
    printf '%s\n' "$1" | grep -q -- "--- FAIL: ${canary_test}"
}

mkdir -p "$mk_tmpdir" "$mk_gotmpdir" 2>/dev/null || true
if [ -d "$mk_tmpdir" ] && [ -w "$mk_tmpdir" ] && [ -d "$mk_gotmpdir" ] && [ -w "$mk_gotmpdir" ]; then
  if canary_out=$(cd "$root" && TMPDIR="$mk_tmpdir" GOTMPDIR="$mk_gotmpdir" GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" \
      "$GO" test -json=false -count=1 -v -skip= -run "^${canary_test}$" ./scripts/sunpath-canary 2>&1) &&
      printf '%s\n' "$canary_out" | grep -q "sunpath-canary: bound "; then
    echo "ok: executed go test sunpath canary binds under Makefile test-go env (TMPDIR=$mk_tmpdir GOTMPDIR=$mk_gotmpdir, $go_ver)"
  else
    echo "FAIL: executed go test sunpath canary failed under Makefile test-go env (TMPDIR=$mk_tmpdir GOTMPDIR=$mk_gotmpdir, $go_ver): $canary_out"; fail=1
  fi
else
  echo "SKIP: $mk_tmpdir or $mk_gotmpdir is not a writable directory; sunpath canary Makefile-env positive leg not run (create /wtgt writable to enable it)"
fi

if [ -n "${XPF_TEST_RUNNER_LANE:-}" ]; then
  if canary_out=$(cd "$root" && GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" \
      "$GO" test -json=false -count=1 -v -skip= -run "^${canary_test}$" ./scripts/sunpath-canary 2>&1) &&
      printf '%s\n' "$canary_out" | grep -q "sunpath-canary: bound "; then
    echo "ok: executed go test sunpath canary binds under runner lane env (lane=$XPF_TEST_RUNNER_LANE TMPDIR=${TMPDIR:-} GOTMPDIR=${GOTMPDIR:-}, $go_ver)"
  else
    echo "FAIL: executed go test sunpath canary failed under runner lane env (lane=$XPF_TEST_RUNNER_LANE TMPDIR=${TMPDIR:-} GOTMPDIR=${GOTMPDIR:-}, $go_ver): $canary_out"; fail=1
  fi
fi

# Negative legs: any root past the budget reds the real t.TempDir() canary.
# The 35-char suffix alone pushes the socket path to >=128 octets (even under
# TMPDIR=/), well past the 107-octet AF_UNIX sun_path limit.
longroot=$(mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/go-tmp-canary-longroot-16494.XXXXXX") || { echo "FAIL: cannot create long canary root"; fail=1; }
if [ -n "${longroot:-}" ]; then
  mkdir -p /wtgt 2>/dev/null || true
  if [ -d /wtgt ] && [ -w /wtgt ]; then
    if [ "$go_reads_gotmpdir" -eq 0 ]; then
      # Go <1.26 (including go1.24.9): GOTMPDIR=/wtgt is IGNORED by t.TempDir();
      # a long TMPDIR must trip the canary even when GOTMPDIR=/wtgt (#19552).
      if canary_out=$(cd "$root" && GOTMPDIR=/wtgt TMPDIR="$longroot" GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" \
          "$GO" test -json=false -count=1 -v -skip= -run "^${canary_test}$" ./scripts/sunpath-canary 2>&1); then
        echo "FAIL: sunpath canary unexpectedly bound under $go_ver mismatch (GOTMPDIR=/wtgt TMPDIR=$longroot): $canary_out"; fail=1
      elif canary_red_ok "$canary_out"; then
        echo "ok: sunpath canary catches $go_ver GOTMPDIR=/wtgt + long TMPDIR mismatch ($longroot) (#19552)"
      else
        echo "FAIL: sunpath canary failed for unexpected reason under $go_ver mismatch (GOTMPDIR=/wtgt TMPDIR=$longroot): $canary_out"; fail=1
      fi
    else
      # Go >=1.26: t.TempDir() reads GOTMPDIR first; a long GOTMPDIR must trip
      # the canary even when TMPDIR=/wtgt (#19552).
      if canary_out=$(cd "$root" && GOTMPDIR="$longroot" TMPDIR=/wtgt GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" \
          "$GO" test -json=false -count=1 -v -skip= -run "^${canary_test}$" ./scripts/sunpath-canary 2>&1); then
        echo "FAIL: sunpath canary unexpectedly bound under $go_ver mismatch (GOTMPDIR=$longroot TMPDIR=/wtgt): $canary_out"; fail=1
      elif canary_red_ok "$canary_out"; then
        echo "ok: sunpath canary catches $go_ver long GOTMPDIR + TMPDIR=/wtgt mismatch ($longroot) (#19552)"
      else
        echo "FAIL: sunpath canary failed for unexpected reason under $go_ver mismatch (GOTMPDIR=$longroot TMPDIR=/wtgt): $canary_out"; fail=1
      fi
    fi
  else
    echo "SKIP: /wtgt is not a writable directory; sunpath canary $go_ver mismatch negative leg not run (create /wtgt writable to enable it)"
  fi

  if canary_out=$(cd "$root" && GOTMPDIR="$longroot" TMPDIR="$longroot" GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" \
      "$GO" test -json=false -count=1 -v -skip= -run "^${canary_test}$" ./scripts/sunpath-canary 2>&1); then
    echo "FAIL: sunpath canary unexpectedly bound under long root $longroot: $canary_out"; fail=1
  elif canary_red_ok "$canary_out"; then
    echo "ok: sunpath canary reds under long root ($longroot)"
  else
    echo "FAIL: sunpath canary failed for unexpected reason under long root $longroot: $canary_out"; fail=1
  fi
  rm -rf "$longroot"
fi
# #19040: two independent censuses. The workstation tmpdir default is created
# ONLY when TMPDIR is unset, and a set TMPDIR is never overridden. A runner
# lane sets TMPDIR and has no /var/worktrees; an unconditional
# `mkdir -p /var/worktrees/.cache/tmpdir` failed there and a forced
# `TMPDIR=/var/worktrees/...` wrote outside the lane.
# (a) Unguarded `mkdir -p /var/worktrees/.cache/tmpdir` (prefer
#     `mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}"`, or guard on the
#     same line with `[ -n "${TMPDIR:-}" ] ||` / `-z "${TMPDIR:-}"`).
scratch_unguarded_mkdir=$(cd "$root" && grep -rnE --include='*.sh' --include='Makefile' \
  'mkdir -p ["'\'']?/var/worktrees/\.cache/tmpdir' scripts test Makefile 2>/dev/null |
  grep -vE '\[ -n "\$\{TMPDIR:-\}" \] \|\||-z "\$\{TMPDIR:-\}"' |
  grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' |
  grep -v '^scripts/scratch-pinning-selftest\.sh:' || true)
if [ -n "$scratch_unguarded_mkdir" ]; then
  echo "FAIL: unguarded mkdir -p /var/worktrees/.cache/tmpdir without a TMPDIR-unset guard (#19040):"
  printf '%s\n' "$scratch_unguarded_mkdir" | head -10
  fail=1
else
  echo "ok: no unguarded mkdir -p /var/worktrees/.cache/tmpdir (#19040)"
fi
# (b) Forced `TMPDIR=/var/worktrees/.cache/tmpdir` assignment or command
#     prefix (NEVER exempted by a same-line guard, and NOT restricted to
#     `+mktemp`; only a standalone fallback inside `if [ -z "${TMPDIR:-}" ]; then`
#     is allowed).
scratch_forced_tmpdir=$(cd "$root" && { printf 'Makefile\0'; find scripts test -type f -name '*.sh' ! -path 'scripts/scratch-pinning-selftest.sh' -print0; } |
  xargs -0 awk '
    FNR == 1 { prev = "" }
    /^[[:space:]]*#/ { prev = $0; next }
    /(^|[^A-Za-z0-9_])TMPDIR=["'\'']?\/var\/worktrees\/\.cache\/tmpdir/ {
      guarded_fallback = (prev ~ /^[[:space:]]*if[[:space:]]+\[\[?[[:space:]]+-z[[:space:]]+"\$\{TMPDIR:-\}"[[:space:]]+\]\]?;[[:space:]]*then[[:space:]]*$/ &&
                          $0 ~ /^[[:space:]]*(export[[:space:]]+)?TMPDIR=["'\'']?\/var\/worktrees\/\.cache\/tmpdir["'\'']?[[:space:]]*$/)
      if (!guarded_fallback) {
        print FILENAME ":" FNR ":" $0
      }
    }
    { prev = $0 }
  ' || true)
if [ -n "$scratch_forced_tmpdir" ]; then
  echo "FAIL: forced TMPDIR=/var/worktrees/.cache/tmpdir overrides caller TMPDIR (#19040):"
  printf '%s\n' "$scratch_forced_tmpdir" | head -10
  fail=1
else
  echo "ok: no forced TMPDIR=/var/worktrees/.cache/tmpdir overrides (#19040)"
fi
echo "scratch-pinning-selftest: fail=$fail"
exit $fail
