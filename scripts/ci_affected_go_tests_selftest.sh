#!/usr/bin/env bash
# Self-test for the #14647 affected-Go-test selector contract.
#
# The defect: scripts/ci_affected_go_tests.sh seeded only from the owning
# or nearest Go package, closed over reverse imports only, and silently
# exited 0 ("No changed Go source package") for every other path. Go
# tests that read the tree by path -- Rust sources, docs, manifests --
# and the import-less census packages (docsref, memlockcensus,
# refactoraudit, showaudit) therefore never ran on the change shapes
# that break them; pkg/memlockcensus stayed red on master from
# aaf85dbda6 because the introducing PR never selected it.
#
# This self-test pins, against real commits and a synthetic repo:
#   1. --list 7ade1a12a3^ 7ade1a12a3 (Rust-only) selects
#      pkg/dataplane/userspace (fallback seeds all, never nothing).
#   2. --list aaf85dbda6^ aaf85dbda6 selects pkg/memlockcensus
#      (always-appended census packages).
#   3. A Go-only change in a temp clone still selects the census
#      packages (always-append is not the all-seed fallback).
#   4. A docs/log-only change exercises the explicit never-read allowlist
#      plus the #19003 cluster-key census rule: tracked .md/.conf/.set files
#      select exactly pkg/config + the census packages (and their reverse
#      dependents), while non-census docs/log/*.txt and exempt generated
#      mirrors (docs/issues/{issue,pr}-history.md) stay census-only (not the
#      all-seed fallback).
#   5. census_packages in the selector matches the live set of
#      import-less tree-scanning packages, so a new census package
#      cannot appear unlisted (and a renamed one fails closed here
#      before it fails closed in CI).
#
# Hermetic except for `go list` over this repo and the two real-commit
# legs, which need the commits present (they are on master). No cluster,
# no network.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
selector="$here/ci_affected_go_tests.sh"

pass=0; fail=0
ok()  { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
contains() { # <haystack> <needle> <name>
  case " $1 " in
    *" $2 "*) ok "$3" ;;
    *) bad "$3: [$2] not in selection" ;;
  esac
}

cd "$root" || { echo "FATAL: cannot cd to repo root" >&2; exit 1; }

for c in 7ade1a12a3 aaf85dbda6; do
  if ! git rev-parse --verify --quiet "$c^{commit}" >/dev/null; then
    echo "FATAL: required commit $c not present in this clone" >&2
    exit 1
  fi
done

# ── 1. Rust-only change: fallback seeds all, never nothing ──
out=$(bash "$selector" --list 7ade1a12a3^ 7ade1a12a3 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "rust-only: selector exits 0" || bad "rust-only: rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/pkg/dataplane/userspace" \
  "rust-only: pkg/dataplane/userspace selected"
contains "$sel" "github.com/psaab/xpf/pkg/memlockcensus" \
  "rust-only: census package selected"

# ── 2. The commit that broke memlockcensus selects it ──
out=$(bash "$selector" --list aaf85dbda6^ aaf85dbda6 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "aaf85: selector exits 0" || bad "aaf85: rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/pkg/memlockcensus" \
  "aaf85: pkg/memlockcensus selected"

# ── 3+4. Synthetic repo: always-append vs never-read allowlist ──
# A throwaway clone at HEAD with two synthetic commits, so the legs do
# not depend on finding suitable real commits for these shapes.
scratch_root=${TMPDIR:-/var/worktrees/.cache/tmpdir}
mkdir -p "$scratch_root" || exit 1
tmp=$(TMPDIR="$scratch_root" mktemp -d) || exit 1
decoy_pid=""
cleanup_selftest() {
  if [ -n "${decoy_pid:-}" ]; then
    kill -TERM "$decoy_pid" 2>/dev/null || true
    wait "$decoy_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup_selftest EXIT
git clone --quiet --no-hardlinks "$root" "$tmp/clone" 2>/dev/null
git -C "$tmp/clone" checkout --quiet -B selftest HEAD
git -C "$tmp/clone" config user.email selftest@example.invalid
git -C "$tmp/clone" config user.name selftest

# 3. Go-only change: one owning package plus exactly the census set
#    beyond its reverse-dependency closure is hard to predict, so assert
#    the census packages are present (the always-append), not the set.
printf '\n// selftest touch\n' >> "$tmp/clone/pkg/memlockcensus/registry.go"
git -C "$tmp/clone" add pkg/memlockcensus/registry.go
git -C "$tmp/clone" commit --quiet -m "selftest: go-only change"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "go-only: selector exits 0" || bad "go-only: rc=$rc out=$out"
sel=${out#Affected Go packages: }
for p in internal/fortestcensus pkg/docsref pkg/durationaudit pkg/memlockcensus pkg/refactoraudit pkg/showaudit; do
  contains "$sel" "github.com/psaab/xpf/$p" "go-only: census $p appended"
done

# 4. docs/log-only Markdown change (#14647, #19003): the census packages plus
#    their reverse dependents (structaudit imports refactoraudit), PLUS
#    pkg/config directly (without expanding pkg/config's reverse-importers)
#    because TestNoTrackedFileCarriesARealClusterKey18744 reads tracked *.md.
#    This distinguishes the never-read allowlist + cluster-key census rule from
#    both the all-seed fallback and seeding nothing.
printf '# selftest\n' > "$tmp/clone/docs/log/14647-selftest.md"
git -C "$tmp/clone" add docs/log/14647-selftest.md
git -C "$tmp/clone" commit --quiet -m "selftest: docs/log-only change"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "docs/log-only: selector exits 0" || bad "docs/log-only: rc=$rc out=$out"
sel=${out#Affected Go packages: }
want="github.com/psaab/xpf/internal/fortestcensus github.com/psaab/xpf/pkg/config github.com/psaab/xpf/pkg/docsref github.com/psaab/xpf/pkg/durationaudit github.com/psaab/xpf/pkg/memlockcensus github.com/psaab/xpf/pkg/refactoraudit github.com/psaab/xpf/pkg/refactoraudit/structaudit github.com/psaab/xpf/pkg/showaudit"
if [ "$sel" = "$want" ]; then
  ok "docs/log-only (.md): exactly pkg/config + census packages + reverse dependents (#19003)"
else
  bad "docs/log-only (.md): want [$want] got [$sel]"
fi

# 4-19003. #19003 scoping controls for the cluster-key census ownership rule:
#   (a) tracked .conf and .set files under docs/log/ select pkg/config + census
#       packages (exact $want), while a non-.conf/.set/.md file (.txt) stays
#       census-only (no pkg/config);
#   (b) both exempt generated history mirrors (docs/issues/issue-history.md and
#       docs/issues/pr-history.md) stay census-only (no pkg/config);
#   (c) a package-local Markdown file in a Go package whose reverse-import +
#       reads-source-of closure does NOT reach pkg/config (pkg/upgrade/runtime,
#       pinned non-vacuous by the paired .txt control) still selects pkg/config
#       because #18744 scans all tracked *.md;
#   (d) the selector's extension tuple and exempt set match cluster_key_census_18744_test.go.
census_only_want="github.com/psaab/xpf/internal/fortestcensus github.com/psaab/xpf/pkg/docsref github.com/psaab/xpf/pkg/durationaudit github.com/psaab/xpf/pkg/memlockcensus github.com/psaab/xpf/pkg/refactoraudit github.com/psaab/xpf/pkg/refactoraudit/structaudit github.com/psaab/xpf/pkg/showaudit"

for ext in conf set; do
  printf 'system { host-name selftest; }\n' > "$tmp/clone/docs/log/19003-selftest.$ext"
  git -C "$tmp/clone" add "docs/log/19003-selftest.$ext"
  git -C "$tmp/clone" commit --quiet -m "selftest: docs/log .$ext change"
  out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
  [ "$rc" -eq 0 ] && ok "docs/log-only (.$ext): selector exits 0" || bad "docs/log-only (.$ext): rc=$rc out=$out"
  sel=${out#Affected Go packages: }
  if [ "$sel" = "$want" ]; then
    ok "docs/log-only (.$ext): exactly pkg/config + census packages + reverse dependents (#19003)"
  else
    bad "docs/log-only (.$ext): want [$want] got [$sel]"
  fi
  git -C "$tmp/clone" reset --quiet --hard HEAD^
done

printf 'plain log note\n' > "$tmp/clone/docs/log/19003-selftest.txt"
git -C "$tmp/clone" add docs/log/19003-selftest.txt
git -C "$tmp/clone" commit --quiet -m "selftest: docs/log non-md change"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "docs/log-only (.txt): selector exits 0" || bad "docs/log-only (.txt): rc=$rc out=$out"
sel=${out#Affected Go packages: }
if [ "$sel" = "$census_only_want" ]; then
  ok "docs/log-only (.txt): stays census-only without pkg/config (#19003)"
else
  bad "docs/log-only (.txt): want [$census_only_want] got [$sel]"
fi
git -C "$tmp/clone" reset --quiet --hard HEAD^

for mirror in docs/issues/issue-history.md docs/issues/pr-history.md; do
  printf '\n<!-- selftest #19003 -->\n' >> "$tmp/clone/$mirror"
  git -C "$tmp/clone" add "$mirror"
  git -C "$tmp/clone" commit --quiet -m "selftest: exempt history mirror change ($mirror)"
  out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
  [ "$rc" -eq 0 ] && ok "exempt $(basename "$mirror"): selector exits 0" || bad "exempt $(basename "$mirror"): rc=$rc out=$out"
  sel=${out#Affected Go packages: }
  if [ "$sel" = "$census_only_want" ]; then
    ok "exempt $(basename "$mirror"): stays census-only without pkg/config (#19003)"
  else
    bad "exempt $(basename "$mirror"): want [$census_only_want] got [$sel]"
  fi
  git -C "$tmp/clone" reset --quiet --hard HEAD^
done

# Non-vacuity control for 4-19003(c): pkg/upgrade/runtime must NOT reach
# pkg/config through reverse-imports or reads-source-of edges on a non-census
# file, proving the .md assertion below genuinely requires the #19003 rule.
printf 'non-census note\n' > "$tmp/clone/pkg/upgrade/runtime/zz_19003_selftest.txt"
git -C "$tmp/clone" add pkg/upgrade/runtime/zz_19003_selftest.txt
git -C "$tmp/clone" commit --quiet -m "selftest: package-local non-census control"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "pkg/upgrade/runtime/*.txt: selector exits 0" || bad "pkg/upgrade/runtime/*.txt: rc=$rc out=$out"
sel=${out#Affected Go packages: }
case " $sel " in
  *" github.com/psaab/xpf/pkg/config "*)
    bad "pkg/upgrade/runtime/*.txt: must NOT reach pkg/config (otherwise .md leg is vacuous)"
    ;;
  *)
    ok "pkg/upgrade/runtime/*.txt: does not reach pkg/config (non-vacuity control, #19003)"
    ;;
esac
git -C "$tmp/clone" reset --quiet --hard HEAD^

printf '# selftest #19003\n' > "$tmp/clone/pkg/upgrade/runtime/zz_19003_selftest.md"
git -C "$tmp/clone" add pkg/upgrade/runtime/zz_19003_selftest.md
git -C "$tmp/clone" commit --quiet -m "selftest: package-local markdown change"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "pkg/upgrade/runtime/*.md: selector exits 0" || bad "pkg/upgrade/runtime/*.md: rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/pkg/config" \
  "pkg/upgrade/runtime/*.md: selects pkg/config for #18744 cluster-key census (#19003)"
git -C "$tmp/clone" reset --quiet --hard HEAD^

parity_19003=$(python3 - <<'PY'
import re, sys

sel = open("scripts/ci_affected_go_tests.sh", encoding="utf-8").read()
go = open("pkg/config/cluster_key_census_18744_test.go", encoding="utf-8").read()

m_sel_ex = re.search(r"cluster_key_census_exempt\s*=\s*\{([^}]*)\}", sel)
m_go_ex = re.search(r"var censusExempt18744\s*=\s*map\[string\]bool\{([^}]*)\}", go)
if not m_sel_ex or not m_go_ex:
    print("MISSING_EXEMPT")
    sys.exit(0)
sel_ex = sorted(re.findall(r'"([^"]+)"', m_sel_ex.group(1)))
go_ex = sorted(re.findall(r'"([^"]+)"\s*:\s*true', m_go_ex.group(1)))
if sel_ex != go_ex:
    print(f"EXEMPT_DRIFT sel={sel_ex} go={go_ex}")
    sys.exit(0)

m_sel_ext = re.search(r"cluster_key_census_exts\s*=\s*\(([^)]*)\)", sel)
m_go_ls = re.search(r'exec\.Command\("git",\s*"-C",\s*root,\s*"ls-files",\s*"--",([^)]*)\)', go)
if not m_sel_ext or not m_go_ls:
    print("MISSING_EXTS")
    sys.exit(0)
sel_exts = sorted(re.findall(r'"(\.[^"]+)"', m_sel_ext.group(1)))
go_exts = sorted(g.lstrip("*") for g in re.findall(r'"(\*\.[^"]+)"', m_go_ls.group(1)))
if sel_exts != go_exts:
    print(f"EXT_DRIFT sel={sel_exts} go={go_exts}")
    sys.exit(0)

print("OK")
PY
)
if [ "$parity_19003" = "OK" ]; then
  ok "cluster-key census parity: selector exts/exempt match cluster_key_census_18744_test.go (#19003)"
else
  bad "cluster-key census parity (#19003): $parity_19003"
fi

# 4b. (#15241 A58-01) A change to a Go file another package's test reads
#     by relative path selects the reading package. denyaudit's
#     sites_9042_test.go opens ../grpcapi/authz.go and asserts denyRPC
#     routes through denyaudit.Note; grpcapi imports denyaudit, so the
#     reverse-import closure from grpcapi can never reach denyaudit.
#     Appending a denyRPC mutant comment must still select denyaudit
#     via the reads-source-of edge derived from the path literal. The
#     mutant keeps the tree compiling, because the selector runs
#     `go list` over the whole module; the test itself is never run
#     here — selection is the property under test.
printf '\n// selftest source-read mutant (#15241)\n' >> "$tmp/clone/pkg/grpcapi/authz.go"
git -C "$tmp/clone" add pkg/grpcapi/authz.go
git -C "$tmp/clone" commit --quiet -m "selftest: denyRPC source-read mutant"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "source-read: selector exits 0" || bad "source-read: rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/pkg/grpcapi" \
  "source-read: owning pkg/grpcapi selected"
contains "$sel" "github.com/psaab/xpf/pkg/denyaudit" \
  "source-read: pkg/denyaudit selected via reads-source-of edge (A58-01)"
git -C "$tmp/clone" reset --quiet --hard HEAD^

# 4c. (#15241 A58-03) A cross-package rename selects BOTH packages. git
#     diff --name-only reports only the destination of a rename, so the
#     source package — whose tests may no longer compile — was never
#     selected. --no-renames reports the delete and the add separately.
#     git mv keeps the file content byte-identical so git detects the
#     rename; the selector must still select the source package.
git -C "$tmp/clone" mv cmd/shimverify/main.go cmd/shim-manifest/zz_main_15241.go
git -C "$tmp/clone" commit --quiet -m "selftest: cross-package move"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "rename: selector exits 0" || bad "rename: rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/cmd/shimverify" \
  "rename: source cmd/shimverify selected (A58-03)"
contains "$sel" "github.com/psaab/xpf/cmd/shim-manifest" \
  "rename: destination cmd/shim-manifest selected"
git -C "$tmp/clone" reset --quiet --hard HEAD^

# 4c-20487. (#20487) Deleting or renaming away an entire top-level Go package
#     leaves deleted .go paths with no HEAD owner in `go list ./...`. The
#     selector must fall back to seeding every surviving package and exit 0,
#     while a live unowned .go file still fails closed.
mkdir -p "$tmp/clone/pkg/zz_removed_20487"
cat > "$tmp/clone/pkg/zz_removed_20487/removed.go" <<'EOF20487'
package zz_removed_20487

func Removed() int { return 1 }
EOF20487
git -C "$tmp/clone" add pkg/zz_removed_20487/removed.go
git -C "$tmp/clone" commit --quiet -m "selftest: add disposable top-level package (#20487)"
pkg20487_base=$(git -C "$tmp/clone" rev-parse HEAD)

git -C "$tmp/clone" rm -q pkg/zz_removed_20487/removed.go
printf '\n// selftest sibling edit alongside whole-package deletion (#20487)\n' >> "$tmp/clone/pkg/memlockcensus/registry.go"
git -C "$tmp/clone" add pkg/memlockcensus/registry.go
git -C "$tmp/clone" commit --quiet -m "selftest: delete whole top-level package (#20487)"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "whole-package delete (#20487): selector exits 0" || bad "whole-package delete (#20487): rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/pkg/memlockcensus" \
  "whole-package delete (#20487): edited surviving pkg/memlockcensus selected"
contains "$sel" "github.com/psaab/xpf/pkg/dataplane/userspace" \
  "whole-package delete (#20487): all-package fallback seeds surviving packages"
git -C "$tmp/clone" reset --quiet --hard "$pkg20487_base"

mkdir -p "$tmp/clone/pkg/zz_moved_20487"
git -C "$tmp/clone" mv pkg/zz_removed_20487/removed.go pkg/zz_moved_20487/removed.go
git -C "$tmp/clone" commit --quiet -m "selftest: rename away whole top-level package (#20487)"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "whole-package rename (#20487): selector exits 0" || bad "whole-package rename (#20487): rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/pkg/zz_moved_20487" \
  "whole-package rename (#20487): destination package selected"
contains "$sel" "github.com/psaab/xpf/pkg/dataplane/userspace" \
  "whole-package rename (#20487): all-package fallback seeds surviving packages"
git -C "$tmp/clone" reset --quiet --hard "$pkg20487_base"
git -C "$tmp/clone" reset --quiet --hard HEAD^
# 4d. (#16461) A change to a Go file another package's test reads by a
#     multi-level relative path selects the reading package. pkg/grpcapi's
#     clear-grammar parity canary (clear_counters_scope_9074_test.go)
#     reads ../../cmd/cli/clear.go; the pre-#16461 extractor discarded
#     any literal with ".." after its first segment, so a cmd/cli change
#     selected only cmd/cli itself. The ../cli/cli_clear.go literal in
#     the same test is the single-level control already covered by 4b.
#     Appending a comment keeps the tree compiling; selection, not the
#     test run, is the property under test.
printf '\n// selftest multi-level source-read mutant (#16461)\n' >> "$tmp/clone/cmd/cli/clear.go"
git -C "$tmp/clone" add cmd/cli/clear.go
git -C "$tmp/clone" commit --quiet -m "selftest: multi-level source-read mutant"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "multilevel-read: selector exits 0" || bad "multilevel-read: rc=$rc out=$out"
sel=${out#Affected Go packages: }
contains "$sel" "github.com/psaab/xpf/cmd/cli" \
  "multilevel-read: owning cmd/cli selected"
contains "$sel" "github.com/psaab/xpf/pkg/grpcapi" \
  "multilevel-read: pkg/grpcapi selected via ../../ reads-source-of edge (#16461)"
git -C "$tmp/clone" reset --quiet --hard HEAD^

# 4e. (#16461) A change to a package another package's test scans via
#     repo-root-anchored literals selects the scanning package.
#     pkg/diagcmd's session-walk canary (#7294,
#     session_walk_registration_7294_test.go) derives the repo root
#     with filepath.Dir(filepath.Dir(wd)) and scans the root-anchored
#     scopedPackages {"pkg/api", "pkg/grpcapi"} via
#     filepath.Join(root, pkg); no ".." literal names those packages,
#     so the pre-#16461 extractor derived no edge and a pkg/grpcapi (or
#     pkg/api) change never selected pkg/diagcmd -- even though
#     pkg/diagcmd imports pkg/grpcapi's subject, the edge the closure
#     needs points reader-wards. Acceptance names pkg/grpcapi/runtime.go;
#     pkg/api is asserted too because both are in scopedPackages.
for tgt in pkg/grpcapi/runtime.go pkg/api/authz.go; do
  printf '\n// selftest root-anchored source-read mutant (#16461)\n' >> "$tmp/clone/$tgt"
  git -C "$tmp/clone" add "$tgt"
  git -C "$tmp/clone" commit --quiet -m "selftest: root-anchored source-read mutant"
  out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
  [ "$rc" -eq 0 ] && ok "root-anchored ($tgt): selector exits 0" || bad "root-anchored ($tgt): rc=$rc out=$out"
  sel=${out#Affected Go packages: }
  contains "$sel" "github.com/psaab/xpf/pkg/diagcmd" \
    "root-anchored ($tgt): pkg/diagcmd selected via repo-root-anchored edge (#16461)"
  git -C "$tmp/clone" reset --quiet --hard HEAD^
done

# 4f. #16723: one fixture-only commit changes a testdata file in every cohort
#     package and must select every owner. Batch the canary into one selector
#     run; the selector's path-to-package mapping is the property under test.
cohort_file="$root/scripts/go-16723-packages.txt"
cohort_count=0
while IFS= read -r package; do
  [ -n "$package" ] || continue
  relative=${package#github.com/psaab/xpf/}
  fixture="$relative/testdata/selector_canary_16723.txt"
  mkdir -p "$tmp/clone/$relative/testdata"
  printf 'committed fixture-only selector canary\n' > "$tmp/clone/$fixture"
  git -C "$tmp/clone" add "$fixture"
  cohort_count=$((cohort_count+1))
done < "$cohort_file"
[ "$cohort_count" -eq 16 ] && ok "fixture canary covers all 16 #16723 packages" || bad "fixture canary covered $cohort_count packages, want 16"
git -C "$tmp/clone" commit --quiet -m "selftest: #16723 fixture-only cohort canary"
out=$(cd "$tmp/clone" && bash "$selector" --list HEAD^ HEAD 2>&1); rc=$?
[ "$rc" -eq 0 ] && ok "fixture-only cohort commit: selector exits 0" || bad "fixture-only cohort commit: rc=$rc out=$out"
sel=${out#Affected Go packages: }
while IFS= read -r package; do
  [ -n "$package" ] || continue
  contains "$sel" "$package" "fixture-only cohort commit: owner $package selected"
done < "$cohort_file"
git -C "$tmp/clone" reset --quiet --hard HEAD^
fixture_base=$(git -C "$tmp/clone" rev-parse HEAD)
guard_packages="$tmp/policymatch-packages.txt"
printf '%s\n' "github.com/psaab/xpf/pkg/policymatch" > "$guard_packages"

# This cohort package is green at fixture_base. A committed failing test in
# the next revision must make the selector's base-green guard reject the change.
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"
cat > "$tmp/clone/pkg/policymatch/zz_base_green_16723_test.go" <<'EOF'
package policymatch

import "testing"

func TestBaseGreenGuardCanary16723(t *testing.T) {
	t.Fatal("synthetic head-only failure")
}
EOF
git -C "$tmp/clone" add pkg/policymatch/zz_base_green_16723_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: create head-only Go test failure"
green_head=$(git -C "$tmp/clone" rev-parse HEAD)
out=$(cd "$tmp/clone" && bash "$selector" --packages-file "$guard_packages" "$fixture_base" "$green_head" 2>&1); rc=$?
case "$out" in
  *"REGRESSION: github.com/psaab/xpf/pkg/policymatch passed at base"*)
    [ "$rc" -ne 0 ] && ok "base-green guard rejects a committed head-only failure" || bad "base-green guard reported a regression but exited 0" ;;
  *) bad "base-green guard did not identify the synthetic regression: rc=$rc out=$out" ;;
esac

# A package that is already red on base is reported, not reclassified as a
# new regression; known cohort baseline reds remain tracked separately.
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"
cat > "$tmp/clone/pkg/policymatch/zz_base_red_16723_test.go" <<'EOF'
package policymatch

import "testing"

func TestBaseRedGuardCanary16723(t *testing.T) {
	t.Fatal("synthetic baseline failure")
}
EOF
git -C "$tmp/clone" add pkg/policymatch/zz_base_red_16723_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: create base-red Go test"
red_base=$(git -C "$tmp/clone" rev-parse HEAD)
printf '\n// further change after the baseline failure\n' >> "$tmp/clone/pkg/policymatch/zz_base_red_16723_test.go"
git -C "$tmp/clone" add pkg/policymatch/zz_base_red_16723_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: change base-red package"
red_head=$(git -C "$tmp/clone" rev-parse HEAD)
out=$(cd "$tmp/clone" && bash "$selector" --packages-file "$guard_packages" "$red_base" "$red_head" 2>&1); rc=$?
case "$out" in
  *"BASELINE-RED: github.com/psaab/xpf/pkg/policymatch fails at both base"*)
    [ "$rc" -eq 0 ] && ok "base-red package is reported without failing" || bad "base-red package guard rc=$rc out=$out" ;;
  *) bad "base-red package was not explicitly attributed: rc=$rc out=$out" ;;
esac
# #20864: a head test compilation error in a base-red package must produce a
# blocking BUILD-FAIL verdict, never BASELINE-RED.
cat > "$tmp/clone/pkg/policymatch/zz_base_red_16723_test.go" <<'EOF'
package policymatch

import "testing"

func TestBaseRedGuardCanary16723(t *testing.T) {
	_ = undefinedHeadCompileError20864
}
EOF
git -C "$tmp/clone" add pkg/policymatch/zz_base_red_16723_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: break head test compilation on base-red package"
build_fail_head=$(git -C "$tmp/clone" rev-parse HEAD)
out=$(cd "$tmp/clone" && bash "$selector" --packages-file "$guard_packages" "$red_base" "$build_fail_head" 2>&1); rc=$?
case "$out" in
  *"BASELINE-RED"*)
    bad "head test compile error was waived as BASELINE-RED: rc=$rc out=$out" ;;
  *"BUILD-FAIL: github.com/psaab/xpf/pkg/policymatch"*)
    [ "$rc" -eq 1 ] && ok "head test compile error on base-red package blocks with BUILD-FAIL" || bad "head test compile error expected rc=1, got rc=$rc out=$out" ;;
  *) bad "head test compile error did not report BUILD-FAIL: rc=$rc out=$out" ;;
esac
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"

# 4f-19090. #19090 R4: a production-state change is a FAIL in the
#     differential path, never VOID and never waived by a base-red package.
#     The state path is a temp dir added through XPF_RESIDUE_EXTRA_STATE_PATHS
#     (it can only add paths); a committed test removes a seeded file in it.
#     (a) the head's packages all PASS and only the state changed: exit 1
#         under "host-state contamination" (it used to read as VOID, 2,
#         "failed without package-level test results");
#     (b) the package also fails at base (BASELINE-RED) and the head run
#         changed state: still exit 1 (it used to be waived, exit 0).
r4state="$tmp/r4state"
mkdir -p "$r4state"
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"
cat > "$tmp/clone/pkg/policymatch/zz_residue_only_19090_test.go" <<'EOF19090'
package policymatch

import (
	"os"
	"testing"
)

func TestResidueOnly19090(t *testing.T) {
	if p := os.Getenv("TG19090_STATE_FILE"); p != "" {
		_ = os.Remove(p)
	}
}
EOF19090
git -C "$tmp/clone" add pkg/policymatch/zz_residue_only_19090_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: a passing test that changes host state"
residue_head=$(git -C "$tmp/clone" rev-parse HEAD)
printf 'seed\n' > "$r4state/xpf.sources"
out=$(cd "$tmp/clone" && XPF_RESIDUE_EXTRA_STATE_PATHS="$r4state" TG19090_STATE_FILE="$r4state/xpf.sources" \
  bash "$selector" --packages-file "$guard_packages" "$fixture_base" "$residue_head" 2>&1); rc=$?
case "$out" in
  *"FAIL: host-state contamination: the head"*)
    [ "$rc" -eq 1 ] && ok "R4 (#19090): a residue-only head run is a host-state FAIL (exit 1), not VOID" ||
      bad "R4 (#19090): residue-only head named the contamination but exited $rc, want 1" ;;
  *) bad "R4 (#19090): residue-only head was not a host-state FAIL: rc=$rc out=$(printf '%s' "$out" | tail -5)" ;;
esac
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"
cat > "$tmp/clone/pkg/policymatch/zz_red_residue_19090_test.go" <<'EOF19090'
package policymatch

import "testing"

func TestBaseRedResidue19090(t *testing.T) {
	t.Fatal("synthetic baseline failure")
}
EOF19090
git -C "$tmp/clone" add pkg/policymatch/zz_red_residue_19090_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: base-red package"
red_residue_base=$(git -C "$tmp/clone" rev-parse HEAD)
cat > "$tmp/clone/pkg/policymatch/zz_red_residue_19090_test.go" <<'EOF19090'
package policymatch

import (
	"os"
	"testing"
)

func TestBaseRedResidue19090(t *testing.T) {
	if p := os.Getenv("TG19090_STATE_FILE"); p != "" {
		_ = os.Remove(p)
	}
	t.Fatal("synthetic baseline failure")
}
EOF19090
git -C "$tmp/clone" add pkg/policymatch/zz_red_residue_19090_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: base-red package whose head run changes host state"
red_residue_head=$(git -C "$tmp/clone" rev-parse HEAD)
printf 'seed\n' > "$r4state/xpf.sources"
out=$(cd "$tmp/clone" && XPF_RESIDUE_EXTRA_STATE_PATHS="$r4state" TG19090_STATE_FILE="$r4state/xpf.sources" \
  bash "$selector" --packages-file "$guard_packages" "$red_residue_base" "$red_residue_head" 2>&1); rc=$?
case "$out" in
  *"FAIL: host-state contamination: the head"*)
    [ "$rc" -eq 1 ] && ok "R4 (#19090): a base-red package does not waive a head state change (exit 1)" ||
      bad "R4 (#19090): base-red + state change named the contamination but exited $rc, want 1" ;;
  *) bad "R4 (#19090): base-red + state change was waived or misread: rc=$rc out=$(printf '%s' "$out" | tail -5)" ;;
esac
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"

# 4f-19090b. #19090 (Codex on 37c57fe8ac): the verdict FAILS CLOSED. A head
#     run whose testguard-run.sh is interrupted (TERM) before its post-run
#     check records "interrupted"; the differential must FAIL it as an
#     incomplete check (exit 1), not read the missing verdict as clean.
cat > "$tmp/clone/pkg/policymatch/zz_interrupted_19090_test.go" <<'EOF19090'
package policymatch

import (
	"os"
	"testing"
	"time"
)

func TestInterruptedHead19090(t *testing.T) {
	if p := os.Getenv("TG19090_STARTED"); p != "" {
		_ = os.WriteFile(p, nil, 0o644)
		time.Sleep(8 * time.Second)
	}
}
EOF19090
git -C "$tmp/clone" add pkg/policymatch/zz_interrupted_19090_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: a head run interrupted before its state check"
interrupted_head=$(git -C "$tmp/clone" rev-parse HEAD)

# #20488: walk only the process subtree rooted at $1 so a sibling lane's
# concurrent `testguard-run.sh ... policymatch` process can never be signaled.
find_descendant_pid() {
  python3 - "$1" "$2" <<'PY'
import re, subprocess, sys
root = int(sys.argv[1])
pat = re.compile(sys.argv[2])
out = subprocess.check_output(["ps", "-eww", "-o", "pid=,ppid=,args="], text=True)
children = {}
args_by_pid = {}
for line in out.splitlines():
    parts = line.strip().split(None, 2)
    if len(parts) < 3:
        continue
    pid, ppid, args = int(parts[0]), int(parts[1]), parts[2]
    children.setdefault(ppid, []).append(pid)
    args_by_pid[pid] = args
queue = list(children.get(root, ()))
seen = {root}
matches = []
while queue:
    pid = queue.pop(0)
    if pid in seen:
        continue
    seen.add(pid)
    if pat.search(args_by_pid.get(pid, "")):
        matches.append(pid)
    queue.extend(children.get(pid, ()))
if matches:
    print(matches[0])
PY
}

# Start an older same-user decoy matching the old host-wide pgrep pattern so
# R4b proves it signals only its own descendant and leaves sibling lanes intact.
# Keep the shell argv intact for 300s (> the 180s wait loop) and reap the sleep
# child on TERM so no orphan sleep leaks on normal or early exit.
cat > "$tmp/testguard-run.sh" <<'EOFDEC'
#!/bin/sh
trap 'kill "${spid:-}" 2>/dev/null || true; exit 0' TERM INT
sleep 300 &
spid=$!
wait "$spid"
EOFDEC
chmod +x "$tmp/testguard-run.sh"
sh "$tmp/testguard-run.sh" go test ./pkg/policymatch </dev/null >/dev/null 2>&1 &
decoy_pid=$!

rm -f "$tmp/started19090"
(cd "$tmp/clone" && TG19090_STARTED="$tmp/started19090" \
  bash "$selector" --packages-file "$guard_packages" "$fixture_base" "$interrupted_head" >"$tmp/int19090.out" 2>&1) &
ipid=$!
i=0
while [ ! -e "$tmp/started19090" ] && kill -0 "$ipid" 2>/dev/null && [ "$i" -lt 1800 ]; do sleep 0.1; i=$((i + 1)); done
tg=$(find_descendant_pid "$ipid" 'testguard-run\.sh .*policymatch')
if [ -z "$tg" ]; then
  bad "R4b (#19090): FIXTURE: no head testguard-run process to interrupt"
  wait "$ipid"
elif [ "$tg" = "$decoy_pid" ]; then
  bad "R4b (#20488): descendant lookup selected unrelated decoy pid $decoy_pid"
  kill -TERM "$ipid" 2>/dev/null || true
  wait "$ipid"
else
  kill -TERM "$tg"
  wait "$ipid"; rc=$?
  out=$(cat "$tmp/int19090.out")
  case "$out" in
    *"FAIL: host-state check incomplete: the head"*)
      [ "$rc" -eq 1 ] && ok "R4b (#19090): a head run interrupted before its state check is an incomplete-check FAIL (exit 1)" ||
        bad "R4b (#19090): named the incomplete check but exited $rc, want 1" ;;
    *) bad "R4b (#19090): an interrupted head run was not an incomplete-check FAIL: rc=$rc out=$(printf '%s' "$out" | tail -5)" ;;
  esac
  if kill -0 "$decoy_pid" 2>/dev/null; then
    ok "R4b (#20488): older matching decoy process survived (only own descendant signaled)"
  else
    bad "R4b (#20488): older matching decoy process was killed"
  fi
fi
kill -TERM "$decoy_pid" 2>/dev/null || true
wait "$decoy_pid" 2>/dev/null || true
decoy_pid=""
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"

# 4g. #16723 fold: the default two-SHA invocation (no --packages-file)
#     keeps the strict pre-#16723 gate — the base differential must not
#     run there. Same shape as the base-red canary above, but through the
#     default path and on an import-less census package, so the selection
#     stays the bounded census set: docsref is red at both ends of the
#     range, and the run must exit nonzero with go test's own FAIL
#     attribution and no BASELINE-RED/REGRESSION line.
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"
cat > "$tmp/clone/pkg/docsref/zz_default_strict_16723_test.go" <<'EOF'
package docsref

import "testing"

func TestDefaultModeStaysStrict16723(t *testing.T) {
	t.Fatal("synthetic strict-mode failure")
}
EOF
git -C "$tmp/clone" add pkg/docsref/zz_default_strict_16723_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: create strict-mode base-red"
strict_base=$(git -C "$tmp/clone" rev-parse HEAD)
printf '\n// further change after the strict-mode baseline failure\n' >> "$tmp/clone/pkg/docsref/zz_default_strict_16723_test.go"
git -C "$tmp/clone" add pkg/docsref/zz_default_strict_16723_test.go
git -C "$tmp/clone" commit --quiet -m "selftest: change strict-mode base-red package"
strict_head=$(git -C "$tmp/clone" rev-parse HEAD)
out=$(cd "$tmp/clone" && bash "$selector" "$strict_base" "$strict_head" 2>&1); rc=$?
case "$out" in
  *"BASELINE-RED"*|*"REGRESSION:"*)
    bad "default two-SHA mode ran the base differential: rc=$rc out=$out" ;;
  *)
    [ "$rc" -ne 0 ] && ok "default two-SHA mode: base-red head-red docsref still fails the build" || bad "default two-SHA mode exited 0 on a head-red package: rc=$rc out=$out" ;;
esac
case "$out" in
  *FAIL$'\t'github.com/psaab/xpf/pkg/docsref*)
    ok "default two-SHA mode: head-red docsref reported by go test itself" ;;
  *) bad "default two-SHA mode missing docsref FAIL attribution: rc=$rc out=$out" ;;
esac
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"

# 4h. Fold-2 shape pin: master (#18038) wraps the default-mode exec in
#     testguard-run.sh; the selector must keep that wrap whenever the
#     wrapper exists, so a landing rebase cannot silently revert
#     host-state isolation. Pin the exact exec line textually.
grep -qF 'exec "$script_dir/testguard-run.sh" go test -count=1 "$@"' "$selector" \
  && ok "default two-SHA mode keeps the testguard wrap (master #18038 tail)" \
  || bad "default-mode exec lost the testguard wrap"

# ── 5. census_packages matches the live census packages ──
# The selector's census list must equal the pkg/ packages that declare
# a repo-wide census (doc.go or census test header) and that no package
# imports through a regular import, ignoring a subpackage importing
# its parent (structaudit -> refactoraudit). That set today is
# docsref, durationaudit, memlockcensus, refactoraudit and showaudit.
# A new package meeting both halves, or a listed package that stops
# meeting them, fails here instead of silently never running (or
# silently always running).
expected=$(python3 - <<'PY'
import json, os, re, subprocess

listed = subprocess.run(
    ["go", "list", "-json", "./..."], check=True, capture_output=True, text=True
).stdout
dec = json.JSONDecoder()
pkgs = {}
i = 0
while i < len(listed):
    while i < len(listed) and listed[i].isspace():
        i += 1
    if i >= len(listed):
        break
    p, i = dec.raw_decode(listed, i)
    pkgs[p["ImportPath"]] = p

imported = set()
for importer, p in pkgs.items():
    for imp in p.get("Imports", []):
        # A subpackage importing its parent (structaudit ->
        # refactoraudit) makes the parent reachable only from inside
        # its own tree, not from any scanned package; that does not
        # count as an import edge for census purposes.
        if importer.startswith(imp + "/"):
            continue
        imported.add(imp)

# Declared repo-wide censuses: doc.go (or the census test header, for
# durationaudit which has no doc.go) claiming a repo-wide / tree /
# cross-package census. Bounded scans (denyaudit's sibling-file check)
# do not claim this and are excluded.
claim = re.compile(
    r"repo-wide|repository-wide|cross-cutting|cross-package|in the tree|every .* in the tree|every non-test \.go file under root",
    re.I,
)
scan = re.compile(
    r"filepath\.Walk|WalkDir|exec\.Command|go/parser"
)
census = []
for path, p in sorted(pkgs.items()):
    if not (
        path.startswith("github.com/psaab/xpf/pkg/")
        or path.startswith("github.com/psaab/xpf/internal/")
    ):
        continue
    if path in imported:
        continue
    files = p.get("GoFiles", []) + p.get("TestGoFiles", []) + p.get("XTestGoFiles", [])
    texts = []
    for f in files:
        try:
            texts.append(open(os.path.join(p["Dir"], f), encoding="utf-8", errors="ignore").read())
        except OSError:
            pass
    if any(claim.search(t) for t in texts) and any(scan.search(t) for t in texts):
        census.append(path)
print(" ".join(census))
PY
)
listed_census=$(python3 - <<'PY'
import re
text = open("scripts/ci_affected_go_tests.sh", encoding="utf-8").read()
m = re.search(r"census_packages = \{([^}]*)\}", text)
if not m:
    print("MISSING")
else:
    print(" ".join(sorted(re.findall(r'"([^"]+)"', m.group(1)))))
PY
)
if [ "$listed_census" = "MISSING" ]; then
  bad "census-sync: census_packages block not found in selector"
elif [ "$listed_census" = "$expected" ]; then
  ok "census-sync: selector census_packages matches live tree-scanners"
else
  bad "census-sync: selector lists [$listed_census] but tree has [$expected]"
fi

# ── 5b. #20863: lone unregistered exported ForTest seam selects and fails internal/fortestcensus ──
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"
cat > "$tmp/clone/pkg/fsatomic/zz_fortest_20863.go" <<'EOF20863'
package fsatomic

func UnregisteredSeamForTest20863() {}
EOF20863
git -C "$tmp/clone" add pkg/fsatomic/zz_fortest_20863.go
git -C "$tmp/clone" commit --quiet -m "selftest: add unregistered exported ForTest seam in pkg/fsatomic"
seam_head=$(git -C "$tmp/clone" rev-parse HEAD)
seam_list=$(cd "$tmp/clone" && bash "$selector" --list "$fixture_base" "$seam_head" 2>&1); rc=$?
case " $seam_list " in
  *" github.com/psaab/xpf/internal/fortestcensus "*)
    [ "$rc" -eq 0 ] && ok "unregistered ForTest seam selects internal/fortestcensus" || bad "fortestcensus list rc=$rc out=$seam_list" ;;
  *) bad "unregistered ForTest seam did not select internal/fortestcensus: rc=$rc out=$seam_list" ;;
esac
seam_out=$(cd "$tmp/clone" && go test -count=1 github.com/psaab/xpf/internal/fortestcensus 2>&1); rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$seam_out" | grep -Fq "pkg/fsatomic.UnregisteredSeamForTest20863 has no row"; then
  ok "internal/fortestcensus rejects unregistered pkg/fsatomic ForTest seam"
else
  bad "internal/fortestcensus did not reject unregistered seam: rc=$rc out=$seam_out"
fi
printf 'pkg/fsatomic.UnregisteredSeamForTest20863\tselftest #20863 fixture row\n' >> "$tmp/clone/scripts/go-fortest-seams.allow"
seam_ok_out=$(cd "$tmp/clone" && go test -count=1 github.com/psaab/xpf/internal/fortestcensus 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then
  ok "internal/fortestcensus passes once allow row is registered"
else
  bad "internal/fortestcensus still failed after adding row: rc=$rc out=$seam_ok_out"
fi
git -C "$tmp/clone" reset --quiet --hard "$fixture_base"

printf '\nci_affected_go_tests_selftest: passed=%d failed=%d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
