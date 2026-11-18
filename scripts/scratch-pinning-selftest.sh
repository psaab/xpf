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
[ "$ctd_default" = /var/worktrees/.cache/cargo ] || { echo "FAIL: Makefile CARGO_TARGET_DIR default is '$ctd_default', not /var/worktrees/.cache/cargo"; fail=1; }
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

# AF_UNIX sun_path budget (#16494): executed canary, not a modelled
# path. The pre-#16494 check modelled a 71-byte socket Go never
# produces (26-char test dir, no /001 sequence dir); Go's real
# testing.TempDir shape is <GOTMPDIR>/<name[:64]><random>/001/<sock>,
# which under the old 28-char root is 120 octets for control.sock.
# scripts/sunpath-canary reproduces that shape and binds it. It must
# PASS under the pinned short root and FAIL under a long root, so a
# canary that stops binding reds here too. If /wtgt cannot be created
# (unprivileged host without the dir), the positive leg SKIPs loudly
# rather than falling back to a long root; the negative leg still runs.
# #19040: ensure the active scratch dirs exist without touching /var/worktrees
# when the caller sets TMPDIR/GOCACHE/CARGO_TARGET_DIR (a runner lane sets
# these and has no /var/worktrees for this user to create, and TMPDIR may
# point at a fresh directory that does not exist yet).
mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" || { echo "FAIL: cannot create scratch dir ${TMPDIR:-/var/worktrees/.cache/tmpdir}"; fail=1; }
mkdir -p "${GOCACHE:-/var/worktrees/.cache/go-build}" || { echo "FAIL: cannot create scratch dir ${GOCACHE:-/var/worktrees/.cache/go-build}"; fail=1; }
[ -n "${CARGO_TARGET_DIR:-}" ] || mkdir -p /var/worktrees/.cache/cargo || { echo "FAIL: cannot create scratch dir /var/worktrees/.cache/cargo"; fail=1; }
GO=${GO:-go}
canary_out=""
if mkdir -p /wtgt 2>/dev/null; then
  if canary_out=$(GOTMPDIR=/wtgt TMPDIR=/wtgt GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" "$GO" run ./scripts/sunpath-canary 2>&1); then
    echo "ok: sunpath canary binds under pinned /wtgt root: $canary_out"
  else
    echo "FAIL: sunpath canary does not bind under pinned /wtgt root: $canary_out"; fail=1
  fi
else
  echo "SKIP: cannot create /wtgt; sunpath canary positive leg not run (create /wtgt writable to enable it)"
fi
# Any root past the budget reds the canary (a 28-char root already overruns
# it); this one sits under TMPDIR when set (#19040). The 28-char suffix alone
# makes sunpath-canary's full socket path at least 121 octets (even for
# TMPDIR=/), well past the 107-octet AF_UNIX sun_path bound.
longroot="${TMPDIR:-/var/worktrees/.cache}/go-tmp-canary-longroot-16494"
mkdir -p "$longroot" || { echo "FAIL: cannot create long canary root"; fail=1; }
if canary_out=$(GOTMPDIR="$longroot" TMPDIR="$longroot" GOCACHE="${GOCACHE:-/var/worktrees/.cache/go-build}" "$GO" run ./scripts/sunpath-canary 2>&1); then
  echo "FAIL: sunpath canary unexpectedly binds under long root $longroot: $canary_out"; fail=1
else
  echo "ok: sunpath canary reds under long root ($longroot): $canary_out"
fi
rmdir "$longroot" 2>/dev/null || true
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
