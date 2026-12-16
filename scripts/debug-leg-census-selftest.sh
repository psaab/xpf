#!/bin/bash
# scripts/debug-leg-census-selftest.sh -- fail-closed fixture tests for the
# exact debug-leg census (#10492).
#
# The live validator asks Cargo for 14 target-qualified lists, so its static
# self-test uses a tiny fixture census instead. Every mutation below must turn
# the same validator RED and name the violated contract; a validator that
# merely exits non-zero for every fixture is caught by the positive control.
set -u

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
VALIDATOR="$REPO_ROOT/scripts/debug-leg-census.py"
PASS=0
FAILN=0

ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$*"; }
bad() { FAILN=$((FAILN + 1)); printf '  FAIL %s\n' "$*" >&2; }

if [ ! -f "$VALIDATOR" ]; then
	bad "missing validator: $VALIDATOR"
	exit 1
fi

mk_fixture() {
	local d
	d=$(mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" && mktemp -d "${TMPDIR:-/var/worktrees/.cache/tmpdir}/debug-leg-census-cell.XXXXXXXX") || {
		echo "FATAL: mktemp failed" >&2
		return 1
	}
	cat >"$d/census.json" <<'EOF'
{"targets":[{"name":"fixture-bin","kind":"bin","listed":["frame::keep","nat::ignored","nat::second_ignored"],"ignored":["nat::ignored","nat::second_ignored"]},{"name":"fixture-test","kind":"test","listed":["session::keep","checksum::excluded"],"ignored":[]}]}
EOF
	printf '%b\n' \
		'fixture-bin\tframe::keep' \
		'fixture-test\tsession::keep' >"$d/debug-leg.tests"
	printf '%b\n' \
		'fixture-bin\tnat::ignored\tMEASUREMENT: fixture ignored path' \
		'fixture-bin\tnat::second_ignored\tMEASUREMENT: second fixture ignored path' >"$d/debug-leg.ignored"
	printf '%b\n' \
		'fixture-test\tchecksum::excluded\tfixture control-plane exclusion' >"$d/debug-leg.excluded"
	printf '%s' "$d"
}

run_fixture() {
	python3 "$VALIDATOR" --fixture-root "$1"
}

expect_fail() {
	local name=$1
	local needle=$2
	local mutator=$3
	local d
	d=$(mk_fixture) || exit 1
	"$mutator" "$d"
	if run_fixture "$d" >"$d/out" 2>&1; then
		bad "ESCAPE: $name -- validator still passed"
	elif ! grep -Fqi -- "$needle" "$d/out"; then
		bad "$name -- validator failed for the wrong reason (wanted /$needle/)"
		sed -n '1,12p' "$d/out" | sed 's/^/        /' >&2
	else
		ok "$name"
	fi
	rm -rf "$d"
}
expect_fail_both() {
	local name=$1
	local needle_one=$2
	local needle_two=$3
	local mutator=$4
	local d
	d=$(mk_fixture) || exit 1
	"$mutator" "$d"
	if run_fixture "$d" >"$d/out" 2>&1; then
		bad "ESCAPE: $name -- validator still passed"
	elif ! grep -Fqi -- "$needle_one" "$d/out" || ! grep -Fqi -- "$needle_two" "$d/out"; then
		bad "$name -- validator did not name both expected paths"
		sed -n '1,12p' "$d/out" | sed 's/^/        /' >&2
	else
		ok "$name"
	fi
	rm -rf "$d"
}


# Positive controls must pass before the mutations have meaning.
if python3 "$VALIDATOR" --self-test >/dev/null 2>&1; then
	ok "parser/classifier positive controls"
else
	bad "parser/classifier positive controls"
fi
d=$(mk_fixture) || exit 1
if run_fixture "$d" >"$d/out" 2>&1; then
	ok "unmutated fixture: validator OK"
else
	bad "unmutated fixture FAILED -- mutation cells would be vacuous"
	sed -n '1,12p' "$d/out" | sed 's/^/        /' >&2
fi
rm -rf "$d"

empty_allowlist() { : >"$1/debug-leg.tests"; }
empty_live() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
for target in data["targets"]:
    target["listed"] = []
    target["ignored"] = []
json.dump(data, open(path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}
missing_expected() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
data["targets"][0]["listed"].remove("frame::keep")
json.dump(data, open(path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}
unexpected_family() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
data["targets"][1]["listed"].append("nat::unexpected")
json.dump(data, open(path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}
ignored_transition() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
data["targets"][0]["ignored"] = []
json.dump(data, open(path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}
ignored_in_allowlist() {
	python3 - "$1/debug-leg.tests" "$1/debug-leg.ignored" <<'PY'
import sys
tests_path, ignored_path = sys.argv[1:]
tests = open(tests_path, encoding="utf-8").read().splitlines()
tests.insert(1, "fixture-bin\tnat::ignored")
open(tests_path, "w", encoding="utf-8").write("\n".join(tests) + "\n")
ignored = [
    line for line in open(ignored_path, encoding="utf-8").read().splitlines()
    if not line.startswith("fixture-bin\tnat::ignored\t")
]
open(ignored_path, "w", encoding="utf-8").write("\n".join(ignored) + "\n")
PY
}
substitution_same_cardinality() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
census_path = sys.argv[1]
data = json.load(open(census_path, encoding="utf-8"))
listed = data["targets"][0]["listed"]
listed.remove("frame::keep")
listed.append("frame::substitute")
json.dump(data, open(census_path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}


duplicate_registry() {
	python3 - "$1/debug-leg.tests" <<'PY'
import sys
path = sys.argv[1]
lines = open(path, encoding="utf-8").read().splitlines()
lines.insert(1, "fixture-bin\tframe::keep")
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
}
unsorted_registry() {
	printf '%b\n' \
		'fixture-test\tsession::keep' \
		'fixture-bin\tframe::keep' >"$1/debug-leg.tests"
}
duplicate_target_path() {
	python3 - "$1/census.json" "$1/debug-leg.tests" <<'PY'
import json
import sys
census_path, registry_path = sys.argv[1:]
data = json.load(open(census_path, encoding="utf-8"))
data["targets"][1]["listed"].append("frame::keep")
json.dump(data, open(census_path, "w", encoding="utf-8"), separators=(",", ":"))
lines = open(registry_path, encoding="utf-8").read().splitlines()
lines.insert(1, "fixture-test\tframe::keep")
open(registry_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
}
argv_bound() {
	python3 - "$1/census.json" "$1/debug-leg.tests" <<'PY'
import json
import sys

census_path, registry_path = sys.argv[1:]
data = json.load(open(census_path, encoding="utf-8"))
paths = [f"frame::argv_bound_{index:05d}_{'x' * 80}" for index in range(12_000)]
data["targets"][0]["listed"].extend(paths)
json.dump(data, open(census_path, "w", encoding="utf-8"), separators=(",", ":"))
lines = open(registry_path, encoding="utf-8").read().splitlines()
lines.extend(f"fixture-bin\t{path}" for path in paths)
lines.sort()
open(registry_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
}

expect_fail "argv bound" "1 MiB" argv_bound

expect_fail "empty allowlist" "registry is empty" empty_allowlist
expect_fail "empty live list" "live census is empty" empty_live
expect_fail "missing expected path" "frame::keep" missing_expected
expect_fail "unexpected family path" "nat::unexpected" unexpected_family
expect_fail "ignored-to-runnable transition" "ignored family equation" ignored_transition
expect_fail "ignored family placed in A" "missing/ignored" ignored_in_allowlist
expect_fail_both "same-cardinality missing plus substitution" "frame::keep" "frame::substitute" substitution_same_cardinality
# #19163: two equations fail at once; the report must name BOTH (it used to
# stop at the first, the ignored equation, and hide the partition).
two_equations() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
data["targets"][0]["listed"].append("nat::new_ignored")
data["targets"][0]["ignored"].append("nat::new_ignored")
data["targets"][1]["listed"].append("frame::new_runnable")
json.dump(data, open(path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}
expect_fail_both "two failing equations are both reported (#19163)" "ignored family equation" "family partition A union E" two_equations
expect_fail "duplicate registry entry" "duplicate target/path" duplicate_registry
expect_fail "unsorted registry" "registry is unsorted" unsorted_registry
expect_fail "duplicate target path" "target collision" duplicate_target_path

# #20402: seed-corpus fuzz replays must be selected into the overflow-checked
# debug leg even though their paths carry none of the four family tokens.
unregistered_corpus_smoke() {
	python3 - "$1/census.json" <<'PY'
import json
import sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
data["targets"][0]["listed"].append("fuzz_targets::corpus_smoke::replay_seed_corpus_parse_packet")
json.dump(data, open(path, "w", encoding="utf-8"), separators=(",", ":"))
PY
}
expect_fail "unregistered fuzz_targets::corpus_smoke replay (#20402)" \
	"fuzz_targets::corpus_smoke::replay_seed_corpus_parse_packet" \
	unregistered_corpus_smoke

d=$(mk_fixture) || exit 1
python3 - "$d/census.json" "$d/debug-leg.tests" <<'PY'
import json, sys
census_path, reg_path = sys.argv[1:]
data = json.load(open(census_path, encoding="utf-8"))
cell = "fuzz_targets::corpus_smoke::replay_seed_corpus_parse_packet"
data["targets"][0]["listed"].append(cell)
json.dump(data, open(census_path, "w", encoding="utf-8"), separators=(",", ":"))
lines = open(reg_path, encoding="utf-8").read().splitlines()
lines.append(f"fixture-bin\t{cell}")
lines.sort()
open(reg_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PY
if run_fixture "$d" >"$d/out" 2>&1; then
	ok "registered fuzz_targets::corpus_smoke replay passes (#20402)"
else
	bad "registered fuzz_targets::corpus_smoke replay failed (#20402): $(cat "$d/out")"
fi
rm -rf "$d"

if python3 - "$REPO_ROOT" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
src = (root / "userspace-dp/src/fuzz_targets.rs").read_text(encoding="utf-8")
tests = re.findall(r"#\[test\]\s*fn\s+([A-Za-z0-9_]+)\s*\(", src)
assert len(tests) >= 6, f"expected >=6 corpus_smoke tests, found {tests}"
reg_lines = (root / "userspace-dp/debug-leg.tests").read_text(encoding="utf-8").splitlines()
assert reg_lines == sorted(reg_lines), "userspace-dp/debug-leg.tests is not sorted"
reg_set = set(reg_lines)
missing = [f"xpf-userspace-dp\tfuzz_targets::corpus_smoke::{t}" for t in tests
           if f"xpf-userspace-dp\tfuzz_targets::corpus_smoke::{t}" not in reg_set]
assert not missing, f"missing corpus_smoke cells in userspace-dp/debug-leg.tests: {missing}"
PY
then
	ok "all userspace-dp/src/fuzz_targets.rs corpus_smoke tests are enrolled in sorted userspace-dp/debug-leg.tests (#20402)"
else
	bad "userspace-dp/debug-leg.tests missing corpus_smoke enrollments (#20402)"
fi

echo ""
echo "debug-leg census self-test: $PASS passed, $FAILN failed"
[ "$FAILN" -eq 0 ]
