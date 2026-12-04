#!/bin/sh
# scripts/tracked-artefact-census-selftest.sh — hermetic positive- and
# negative-control self-test for scripts/tracked-artefact-census.sh (#17317).
#
# Drives the real census script over isolated git fixture repositories under
# ${TMPDIR:-/var/worktrees/.cache/tmpdir} (no network, no repo mutation):
#   1. Clean repo with small tracked file -> PASS
#   2. Exact 1 MiB (1,048,576 B) boundary -> PASS; 1 MiB + 1 B -> FAIL
#   3. Unallowlisted 2 MiB file -> FAIL
#   4. Unallowlisted banned types (perf.data, *.perf.data, perf.data.old,
#      *-perf.data, PERF.DATA, *.pcap, *.pcapng, *.o, *.O, .gocache/x,
#      foo/.gocache/bar, target/debug/x) -> FAIL each
#   5. Allowlisted large + banned files -> PASS
#   6. Stale allowlist row (nonexistent path) -> FAIL
#   7. Stale allowlist row (tracked file no longer needing exemption) -> FAIL
#   8. Malformed allowlist rows (missing reason, wildcard, duplicate) -> FAIL
#   9. Empty git repo (0 tracked files) -> FAIL (vacuous sweep refused)
#  10. Non-git dir (standalone & nested in an enclosing git repo) and bare repo:
#      default SKIP (77) vs XPF_REQUIRE_GIT=1 (2) vs explicit ROOT (2)
#  11. Tracked filename with spaces & regex metacharacters (`docs/a [1]+(b).bin`)
#  12. Staged >1 MiB blob truncated on disk -> STILL FAIL (index size guard)
#  13. Deleted-on-disk tracked file (small PASS, >1 MiB FAIL via index size)
#  14. Tracked symlink pointing to >1 MiB target -> PASS (`lstat`, no follow)
set -eu

# shellcheck disable=SC1007
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CENSUS="$HERE/tracked-artefact-census.sh"

[ -f "$CENSUS" ] || { echo "FAIL: $CENSUS not found" >&2; exit 2; }

if ! command -v git >/dev/null 2>&1; then
	echo "SKIP: git not installed"
	exit 77
fi
if ! command -v python3 >/dev/null 2>&1; then
	echo "SKIP: python3 not installed"
	exit 77
fi

TMP_ROOT="${TMPDIR:-/var/worktrees/.cache/tmpdir}"
mkdir -p "$TMP_ROOT"
WORK=$(mktemp -d "$TMP_ROOT/tracked-artefact-selftest.XXXXXX")
cleanup() {
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

PASS=0
FAIL=0

note_pass() {
	echo "  PASS: $*"
	PASS=$((PASS + 1))
}

note_fail() {
	echo "  FAIL: $*" >&2
	FAIL=$((FAIL + 1))
}

make_repo() {
	repo="$WORK/$1"
	mkdir -p "$repo"
	git -C "$repo" init -q
	git -C "$repo" config user.email "selftest@example.invalid"
	git -C "$repo" config user.name "Selftest"
	git -C "$repo" config core.excludesfile /dev/null
	printf '# fixture allowlist\n' > "$repo/allowlist.txt"
}

run_census() {
	repo="$1"
	(
		unset TRACKED_ARTEFACT_MAX_BYTES XPF_REQUIRE_GIT
		TRACKED_ARTEFACT_ROOT="$repo" \
		TRACKED_ARTEFACT_ALLOWLIST="$repo/allowlist.txt" \
			sh "$CENSUS"
	) 2>&1
}

expect_pass() {
	label="$1"
	repo="$2"
	if out=$(run_census "$repo"); then
		note_pass "$label"
	else
		note_fail "$label (expected exit 0, got nonzero)"
		printf '%s\n' "$out" | sed 's/^/    /' >&2
	fi
}

expect_fail() {
	label="$1"
	repo="$2"
	needle="$3"
	if out=$(run_census "$repo"); then
		note_fail "$label (expected nonzero, got exit 0)"
		printf '%s\n' "$out" | sed 's/^/    /' >&2
		return
	fi
	case "$out" in
	*"$needle"*)
		note_pass "$label"
		;;
	*)
		note_fail "$label (failed as expected, but missing '$needle')"
		printf '%s\n' "$out" | sed 's/^/    /' >&2
		;;
	esac
}

expect_rc() {
	label="$1"
	want_rc="$2"
	shift 2
	rc=0
	out=$("$@" 2>&1) || rc=$?
	if [ "$rc" -eq "$want_rc" ]; then
		note_pass "$label (rc=$rc)"
	else
		note_fail "$label (expected rc=$want_rc, got rc=$rc)"
		printf '%s\n' "$out" | sed 's/^/    /' >&2
	fi
}

write_bytes() {
	python3 -I -c '
import os, sys
path, n = sys.argv[1], int(sys.argv[2])
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "wb") as fh:
    fh.write(b"x" * n)
' "$1" "$2"
}

echo "tracked-artefact-census selftest"

# 1. Clean repo -> PASS
make_repo "clean"
printf 'hello\n' > "$WORK/clean/README.md"
git -C "$WORK/clean" add -f README.md
expect_pass "clean repo with small tracked file" "$WORK/clean"

# 2. Exact 1 MiB boundary -> PASS; 1 MiB + 1 byte -> FAIL
make_repo "boundary-ok"
write_bytes "$WORK/boundary-ok/data/exact-1mib.bin" 1048576
git -C "$WORK/boundary-ok" add -f data/exact-1mib.bin
expect_pass "exact 1 MiB (1048576 B) tracked file passes" "$WORK/boundary-ok"

make_repo "boundary-over"
write_bytes "$WORK/boundary-over/data/over-1mib.bin" 1048577
git -C "$WORK/boundary-over" add -f data/over-1mib.bin
expect_fail "1 MiB + 1 byte (1048577 B) fails" "$WORK/boundary-over" "size>1048576"

# 3. Positive control: unallowlisted 2 MiB file -> FAIL
make_repo "big-2mib"
write_bytes "$WORK/big-2mib/docs/pr/demo/blob-2mib.bin" 2097152
git -C "$WORK/big-2mib" add -f docs/pr/demo/blob-2mib.bin
expect_fail "unallowlisted 2 MiB file fails" "$WORK/big-2mib" "size>1048576"

# 4. Unallowlisted banned artefact types (all tiny, proving type guard works
#    independently of size) -> FAIL each
for spec in \
	"banned-perf:docs/pr/demo/perf.data:banned:perf.data" \
	"banned-dotperf:docs/pr/demo/sched.perf.data:banned:perf.data" \
	"banned-perfold:docs/pr/demo/perf.data.old:banned:perf.data" \
	"banned-dashperf:docs/pr/demo/ipv4-userspace-perf.data:banned:perf.data" \
	"banned-upperperf:docs/pr/demo/PERF.DATA:banned:perf.data" \
	"banned-pcap:docs/log/1/capture.pcap:banned:pcap" \
	"banned-pcapng:docs/log/1/capture.pcapng:banned:pcap" \
	"banned-obj:pkg/foo/bar.o:banned:object" \
	"banned-upperobj:pkg/foo/bar.O:banned:object" \
	"banned-gocache:.gocache/ab/entry:banned:gocache" \
	"banned-nestedgocache:foo/.gocache/bar:banned:gocache" \
	"banned-target:userspace-dp/target/debug/out:banned:target"
do
	name=$(printf '%s' "$spec" | cut -d: -f1)
	rel=$(printf '%s' "$spec" | cut -d: -f2)
	want=$(printf '%s' "$spec" | cut -d: -f3-)
	make_repo "$name"
	write_bytes "$WORK/$name/$rel" 32
	git -C "$WORK/$name" add -f "$rel"
	expect_fail "unallowlisted $rel fails ($want)" "$WORK/$name" "$want"
done

# 5. Allowlisted large + banned entries -> PASS
make_repo "allowlisted"
write_bytes "$WORK/allowlisted/docs/big.bin" 2097152
write_bytes "$WORK/allowlisted/pkg/shim.o" 64
write_bytes "$WORK/allowlisted/docs/cap.pcap" 64
git -C "$WORK/allowlisted" add -f docs/big.bin pkg/shim.o docs/cap.pcap
printf 'docs/big.bin\tdeliberate fixture >1 MiB\n' >> "$WORK/allowlisted/allowlist.txt"
printf 'pkg/shim.o\tdeliberate embedded object\n' >> "$WORK/allowlisted/allowlist.txt"
printf 'docs/cap.pcap\tgrandfathered packet capture\n' >> "$WORK/allowlisted/allowlist.txt"
expect_pass "explicitly allowlisted large and banned entries pass" "$WORK/allowlisted"

# 6. Stale allowlist entry (non-existent path) -> FAIL
make_repo "stale-missing"
printf 'hello\n' > "$WORK/stale-missing/README.md"
git -C "$WORK/stale-missing" add -f README.md
printf 'docs/deleted.bin\tremoved long ago\n' >> "$WORK/stale-missing/allowlist.txt"
expect_fail "stale allowlist entry (untracked/deleted path) fails" "$WORK/stale-missing" "no longer tracked"

# 7. Stale allowlist entry (tracked file that no longer triggers any rule) -> FAIL
make_repo "stale-unneeded"
mkdir -p "$WORK/stale-unneeded/docs"
printf 'small text\n' > "$WORK/stale-unneeded/docs/shrunk.txt"
git -C "$WORK/stale-unneeded" add -f docs/shrunk.txt
printf 'docs/shrunk.txt\tused to exceed 1 MiB\n' >> "$WORK/stale-unneeded/allowlist.txt"
expect_fail "stale allowlist entry (tracked file no longer flagged) fails" "$WORK/stale-unneeded" "no longer exceeding limits"

# 8. Malformed allowlist entries -> FAIL
make_repo "bad-no-reason"
printf 'hello\n' > "$WORK/bad-no-reason/README.md"
git -C "$WORK/bad-no-reason" add -f README.md
printf 'README.md\n' >> "$WORK/bad-no-reason/allowlist.txt"
expect_fail "allowlist entry missing tab/reason fails" "$WORK/bad-no-reason" "missing tab separator"

make_repo "bad-wildcard"
printf 'hello\n' > "$WORK/bad-wildcard/README.md"
git -C "$WORK/bad-wildcard" add -f README.md
printf 'docs/*.pcap\tblanket waiver attempt\n' >> "$WORK/bad-wildcard/allowlist.txt"
expect_fail "allowlist entry with wildcard fails" "$WORK/bad-wildcard" "wildcards are forbidden"

make_repo "bad-duplicate"
write_bytes "$WORK/bad-duplicate/pkg/shim.o" 64
git -C "$WORK/bad-duplicate" add -f pkg/shim.o
printf 'pkg/shim.o\tfirst\n' >> "$WORK/bad-duplicate/allowlist.txt"
printf 'pkg/shim.o\tsecond\n' >> "$WORK/bad-duplicate/allowlist.txt"
expect_fail "duplicate allowlist entry fails" "$WORK/bad-duplicate" "duplicate allowlist entry"

# 9. Empty git repo (0 tracked files) -> FAIL
make_repo "empty-repo"
expect_fail "empty git repo refuses vacuous pass" "$WORK/empty-repo" "0 tracked files"

# 10. Non-git directory handling (standalone, nested inside enclosing git repo,
#     and bare git repo): default SKIP (77) vs XPF_REQUIRE_GIT=1 (2) vs
#     explicit TRACKED_ARTEFACT_ROOT (2)
NOGIT="$WORK/nogit-standalone"
mkdir -p "$NOGIT/scripts"
cp "$CENSUS" "$NOGIT/scripts/tracked-artefact-census.sh"
printf '# empty\n' > "$NOGIT/scripts/tracked-artefact-allowlist.txt"

expect_rc "standalone non-git dir default skips" 77 \
	sh -c 'unset TRACKED_ARTEFACT_ROOT TRACKED_ARTEFACT_ALLOWLIST TRACKED_ARTEFACT_MAX_BYTES XPF_REQUIRE_GIT; sh "$1"' _ "$NOGIT/scripts/tracked-artefact-census.sh"
expect_rc "standalone non-git dir fails when XPF_REQUIRE_GIT=1" 2 \
	sh -c 'unset TRACKED_ARTEFACT_ROOT TRACKED_ARTEFACT_ALLOWLIST TRACKED_ARTEFACT_MAX_BYTES; XPF_REQUIRE_GIT=1 sh "$1"' _ "$NOGIT/scripts/tracked-artefact-census.sh"
expect_rc "standalone non-git dir fails when TRACKED_ARTEFACT_ROOT is explicit" 2 \
	sh -c 'unset TRACKED_ARTEFACT_MAX_BYTES XPF_REQUIRE_GIT; TRACKED_ARTEFACT_ROOT="$1" TRACKED_ARTEFACT_ALLOWLIST="$1/scripts/tracked-artefact-allowlist.txt" sh "$2"' _ "$NOGIT" "$CENSUS"

make_repo "enclosing-git"
printf 'root\n' > "$WORK/enclosing-git/README.md"
git -C "$WORK/enclosing-git" add -f README.md
NESTED="$WORK/enclosing-git/exported-subdir"
mkdir -p "$NESTED/scripts"
cp "$CENSUS" "$NESTED/scripts/tracked-artefact-census.sh"
printf '# empty\n' > "$NESTED/scripts/tracked-artefact-allowlist.txt"

expect_rc "nested non-git dir inside enclosing git repo default skips" 77 \
	sh -c 'unset TRACKED_ARTEFACT_ROOT TRACKED_ARTEFACT_ALLOWLIST TRACKED_ARTEFACT_MAX_BYTES XPF_REQUIRE_GIT; sh "$1"' _ "$NESTED/scripts/tracked-artefact-census.sh"
expect_rc "nested non-git dir fails when XPF_REQUIRE_GIT=1" 2 \
	sh -c 'unset TRACKED_ARTEFACT_ROOT TRACKED_ARTEFACT_ALLOWLIST TRACKED_ARTEFACT_MAX_BYTES; XPF_REQUIRE_GIT=1 sh "$1"' _ "$NESTED/scripts/tracked-artefact-census.sh"
expect_rc "nested non-git dir fails when TRACKED_ARTEFACT_ROOT is explicit" 2 \
	sh -c 'unset TRACKED_ARTEFACT_MAX_BYTES XPF_REQUIRE_GIT; TRACKED_ARTEFACT_ROOT="$1" TRACKED_ARTEFACT_ALLOWLIST="$1/scripts/tracked-artefact-allowlist.txt" sh "$2"' _ "$NESTED" "$CENSUS"

BARE="$WORK/bare-repo.git"
git init -q --bare "$BARE"
printf '# empty\n' > "$WORK/bare-allowlist.txt"
expect_rc "bare git repo fails when TRACKED_ARTEFACT_ROOT is explicit" 2 \
	sh -c 'unset TRACKED_ARTEFACT_MAX_BYTES XPF_REQUIRE_GIT; TRACKED_ARTEFACT_ROOT="$1" TRACKED_ARTEFACT_ALLOWLIST="$2" sh "$3"' _ "$BARE" "$WORK/bare-allowlist.txt" "$CENSUS"

# 11. Tracked filename with spaces & regex metacharacters (`docs/a [1]+(b).bin`)
make_repo "special-chars"
write_bytes "$WORK/special-chars/docs/a [1]+(b).bin" 2097152
git -C "$WORK/special-chars" add -f "docs/a [1]+(b).bin"
expect_fail "unallowlisted file with spaces and regex metachars fails" "$WORK/special-chars" "size>1048576"
printf 'docs/a [1]+(b).bin\tfixture with spaces and metacharacters\n' >> "$WORK/special-chars/allowlist.txt"
expect_pass "allowlisted file with spaces and regex metachars passes" "$WORK/special-chars"

# 12. Staged >1 MiB blob truncated on disk still caught via index size
make_repo "staged-truncated"
write_bytes "$WORK/staged-truncated/docs/staged-big.bin" 2097152
git -C "$WORK/staged-truncated" add -f docs/staged-big.bin
printf 'tiny\n' > "$WORK/staged-truncated/docs/staged-big.bin"
expect_fail "staged >1 MiB blob truncated on disk still fails" "$WORK/staged-truncated" "size>1048576"

# 13. Deleted-on-disk tracked files (still in index)
make_repo "deleted-small"
printf 'hello\n' > "$WORK/deleted-small/README.md"
git -C "$WORK/deleted-small" add -f README.md
rm -f "$WORK/deleted-small/README.md"
expect_pass "deleted-on-disk small tracked file passes via index size" "$WORK/deleted-small"

make_repo "deleted-big"
write_bytes "$WORK/deleted-big/docs/removed-big.bin" 2097152
git -C "$WORK/deleted-big" add -f docs/removed-big.bin
rm -f "$WORK/deleted-big/docs/removed-big.bin"
expect_fail "deleted-on-disk >1 MiB tracked file still fails via index size" "$WORK/deleted-big" "size>1048576"

# 14. Tracked symlink pointing to untracked >1 MiB target passes (lstat, no follow)
make_repo "symlink-big-target"
write_bytes "$WORK/untracked-big-target.bin" 2097152
ln -s "$WORK/untracked-big-target.bin" "$WORK/symlink-big-target/link.bin"
git -C "$WORK/symlink-big-target" add -f link.bin
expect_pass "tracked symlink to >1 MiB target passes via lstat" "$WORK/symlink-big-target"

echo "tracked-artefact-census-selftest: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
