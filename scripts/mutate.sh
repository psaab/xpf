#!/usr/bin/env bash
# Mutation-testing driver.
#
# Usage: REPO=<worktree> scripts/mutate.sh <spec.tsv> [out.tsv]
#
# Spec is TAB-separated: label <TAB> file <TAB> old <TAB> new [<TAB> target [<TAB> expect]]
#   target (#8231): the test this cell must kill, attributed by NAME.
#   expect (#9564): a fixed substring the target's own failure output must
#                   contain; without it a kill for the wrong reason scores KILLED.
# `old` and `new` use \t and \n escapes (the fields cannot contain literal tabs
# or newlines, and Go source is tab-indented, so escaping is mandatory).
#
# Every cell restores the file afterwards. Commit before running: a harness that
# rewrites files WILL eat uncommitted work.
#
# Scoring lives in mutate-lib.sh so it can be self-tested without a repo; see
# `make test-mutate-lib`.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/mutate-lib.sh
. "$here/mutate-lib.sh"

REPO="${REPO:?set REPO to the worktree to mutate}"
# #19080: every cell is a mutation lane; vm-test-run.sh refuses --with-git
# under it (a mutation sandbox must contain no git metadata).
export XPF_MUTATION_LANE=1
SPEC="${1:?usage: mutate.sh <spec.tsv> [out.tsv]}"
# #8231: per-cell `go test -json` side file, truncated by gate_go before each run.
if [ -z "${GOTESTJSON_LOG:-}" ]; then
	GOTESTJSON_LOG="$(mkdir -p "${TMPDIR:-/var/worktrees/.cache/tmpdir}" && TMPDIR="${TMPDIR:-/var/worktrees/.cache/tmpdir}" mktemp -t mutate-gotest-json.XXXXXX)" || {
		echo "FATAL: mktemp failed" >&2
		exit 1
	}
fi
OUT="${2:-$REPO/.mutation-results.tsv}"
WORK="${MUTATE_WORKDIR:-${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-mutate-$$}"
# Scratch goes on real disk under /var/worktrees (#14833): /tmp is a 32G
# tmpfs here and a full one fails the build, which a harness keying on
# FAIL-count scores as an escape.
mkdir -p "$WORK" || { echo "FATAL: cannot create WORK dir $WORK" >&2; exit 1; }

# The gates this harness can run. A cell touching a compile-unit/language
# absent from this list is REFUSED rather than scored -- the property the whole
# design exists for. Fail closed if MUTATE_GATES is empty, whitespace-only,
# contains globs, or names a gate this driver does not implement (#19573).
CONFIGURED_GATES="${MUTATE_GATES-go rust}"
_mutate_gates=()
IFS=$' \t\n' read -r -d '' -a _mutate_gates < <(printf '%s\0' "$CONFIGURED_GATES") || true
if [ "${#_mutate_gates[@]}" -eq 0 ]; then
	echo "mutate.sh: FATAL - MUTATE_GATES must name at least one gate (implemented: go rust)" >&2
	exit 2
fi
for _mutate_gate in "${_mutate_gates[@]}"; do
	case "$_mutate_gate" in
	go|rust) ;;
	*)
		echo "mutate.sh: FATAL - unsupported gate in MUTATE_GATES: $_mutate_gate (implemented: go rust)" >&2
		exit 2
		;;
	esac
done
CONFIGURED_GATES="${_mutate_gates[*]}"

# #9158 PRE-FLIGHT: refuse to start when a file this spec mutates already has
# uncommitted changes.
#
# The rule was a COMMENT at the top of this file ("Commit before running: a
# harness that rewrites files WILL eat uncommitted work"). A comment cannot fire.
#
# THE SHARP REASON is not the lost work, it is that a dirty target silently
# DISABLES this harness's own applied-check. Below, APPLIED is inferred from
#
#	git -C "$REPO" diff --quiet -- "$file" && applied=no
#
# i.e. "the file differs from HEAD". If the file was ALREADY dirty before the
# cell ran, that is true whether or not the mutation text landed -- so every
# cell reports `applied=yes`, including one that changed nothing. The check that
# exists to stop a no-op mutation being scored as a green revert is the exact
# check a dirty tree turns off.
#
# Second reason: committing first makes an interrupted cell recoverable with one
# `git checkout -- <file>`. A timeout kill or session death between apply and
# restore otherwise leaves the MUTANT in the tree with the original only in
# $WORK -- the "dead lane's worktree carrying an applied mutant" shape.
#
# Refusal, not a warning: the failure it prevents is a whole matrix of
# indistinguishable results, and a warning scrolls past.
# #19573: check only normalized scorable targets (files the cell loop will
# actually edit under $CONFIGURED_GATES), passed as a quoted array without word
# splitting or globbing, and fail closed if `git status` itself fails. Passing
# uncovered or out-of-repo refused paths to `git status` either aborts clean
# scorable cells on an unrelated dirty refused file or makes git exit 128 with
# empty stdout, silently disabling the #9158 dirty-target guard.
preflight_paths=()
while IFS= read -r _pf_raw || [ -n "$_pf_raw" ]; do
	[ -n "$_pf_raw" ] || continue
	_pf_langs="$(mutation_langs_of "$_pf_raw" | tr '\n' ' ')"
	mutation_can_score "$_pf_langs" "$CONFIGURED_GATES" || continue
	_pf_norm="$(mutation_norm_path "$_pf_raw")" || continue
	preflight_paths+=("$_pf_norm")
done < <(mutation_spec_files "$SPEC")
if [ "${#preflight_paths[@]}" -gt 0 ]; then
	_pf_dedup=()
	while IFS= read -r _pf_item || [ -n "$_pf_item" ]; do
		[ -n "$_pf_item" ] && _pf_dedup+=("$_pf_item")
	done < <(printf '%s\n' "${preflight_paths[@]}" | sort -u)
	preflight_paths=("${_pf_dedup[@]}")
	if ! preflight_status="$(git -C "$REPO" status --porcelain -- "${preflight_paths[@]}")"; then
		echo "mutate.sh: FATAL - pre-flight git status failed for target(s) in $REPO" >&2
		exit 2
	fi
	if ! preflight_dirty="$(mutation_dirty_targets "$preflight_status")"; then
		echo "mutate.sh: REFUSING - these mutation targets have uncommitted changes:" >&2
		printf '%s\n' "$preflight_dirty" | sed 's/^/    /' >&2
		echo "Commit them first. A dirty target makes the applied-check below report" >&2
		echo "applied=yes for every cell, including one that changed nothing, and an" >&2
		echo "interrupted cell leaves the mutant with no git baseline to restore from." >&2
		echo "Override only if you know why: MUTATE_ALLOW_DIRTY=1" >&2
		[ "${MUTATE_ALLOW_DIRTY:-0}" = "1" ] || exit 2
		echo "mutate.sh: MUTATE_ALLOW_DIRTY=1 set - continuing against a dirty tree" >&2
	else
		echo "mutate.sh: pre-flight ok - ${#preflight_paths[@]} target(s) clean at HEAD"
	fi
fi

# Per-cell wall-clock budget. A HANG is the one void shape that leaves no trace
# in the log AND consumes the budget of every LATER cell -- one contract change
# can be recorded as a screen full of escapes nobody earned (#7611). Bounding
# each cell converts that into a single reportable VOID.
#
# `timeout` rather than trusting go's own -timeout: go's fires per PACKAGE and
# prints the goroutine dump that names the stuck test (which is why the log-side
# detector exists and is the better signal), but nothing bounds a `make` recipe
# that blocks before go starts, and `cargo test` has no default timeout at all.
# This is the outer bound; go's is the informative one.
#
# --kill-after because a process ignoring SIGTERM would otherwise still hang.
MUTATE_CELL_TIMEOUT="${MUTATE_CELL_TIMEOUT:-2400}"

# #8231: the gate target now emits a machine-readable stream ALONGSIDE its
# normal output, so a KILLED verdict can be attributed to a NAME without
# bypassing `make` and losing the vet / -race / --release legs that gating
# through it is for. GOTESTJSON is per-cell: a stale file from a previous cell
# would attribute this cell's verdict to the previous cell's failures.
gate_go() {
	: > "$GOTESTJSON_LOG"
	# #18778: go's own -timeout must fire BEFORE the external kill, so the
	# goroutine dump naming the stuck test survives (mutate-lib.sh's VOID
	# reading depends on it); 3/4 of the cell budget leaves room for build.
	(cd "$REPO" && GOTESTJSON="$GOTESTJSON_LOG" GOTEST_TIMEOUT="$((MUTATE_CELL_TIMEOUT * 3 / 4))s" timeout --kill-after=30s "$MUTATE_CELL_TIMEOUT" make test-go) 2>&1
}
gate_rust() { (cd "$REPO" && CARGO_TERM_COLOR=never timeout --kill-after=30s "$MUTATE_CELL_TIMEOUT" make test-rust) 2>&1; }

printf 'cell\tfile\tlang\tapplied\tbuilt\tcollected\tfailed\tverdict\n' > "$OUT"

# #8231: an OPTIONAL 5th column names the test this cell targets. Four-column
# specs keep working and keep their count-based verdict — the column is what
# lets the driver say "the failing test is the one this cell targets" instead of
# asking the reader to check.
# #19572: read raw lines with `IFS=` and parse via `mutation_parse_spec_row`
# instead of `IFS=$'\t' read`. Tab is IFS whitespace, so `IFS=$'\t' read`
# collapses consecutive tabs (`\t\t`), shifting `target` into `new` (and
# `expect` into `target`) on every deletion cell with an empty `new` column.
label="" file="" old="" new="" target="" expect=""
cell_idx=0
while IFS= read -r row || [ -n "$row" ]; do
	mutation_parse_spec_row "$row" label file old new target expect || continue
	cell_idx=$((cell_idx + 1))

	langs=$(mutation_langs_of "$file" | tr '\n' ' ')
	if ! mutation_can_score "$langs" "$CONFIGURED_GATES"; then
		un=$(mutation_uncovered "$langs" "$CONFIGURED_GATES" | tr '\n' ',' | sed 's/,$//')
		printf '%s\t%s\t%s\tNA\tNA\tNA\tNA\tREFUSED(no gate covers: %s)\n' \
			"$label" "$file" "${langs% }" "$un" >> "$OUT"
		echo "[$label] REFUSED - no configured gate covers: $un"
		continue
	fi
	lang="${langs% }"

	# #20398: sanitize the label for BOTH backup and log filenames and prefix
	# with a monotonic cell index so `/` in a label (e.g. 19110.tsv M7) never
	# redirects into a nonexistent subdirectory and post-sanitization collisions
	# (e.g. `a/b` vs `a_b`) never clobber each other's logs.
	safe_label=$(printf '%s' "$label" | tr -c 'A-Za-z0-9_.-' '_')
	cell_id=$(printf '%03d-%s' "$cell_idx" "$safe_label")
	orig="$WORK/${cell_id}.orig"
	cp "$REPO/$file" "$orig"

	if ! OLD="$old" NEW="$new" python3 - "$REPO/$file" <<'PY'
import os, sys
p = sys.argv[1]
s = open(p).read()
o = os.environ['OLD'].encode().decode('unicode_escape')
n = os.environ['NEW'].encode().decode('unicode_escape')
if o not in s:
    sys.exit(3)
open(p, 'w').write(s.replace(o, n, 1))
PY
	then
		cp "$orig" "$REPO/$file"
		printf '%s\t%s\t%s\tno\tNA\tNA\tNA\tVOID(mutation text not found)\n' \
			"$label" "$file" "$lang" >> "$OUT"
		echo "[$label] VOID - mutation text not found in $file"
		continue
	fi

	# APPLIED: the edit must be in the tree. A mutation that silently failed to
	# apply looks exactly like a green revert, and green is the answer the
	# measurement wanted.
	applied=yes
	git -C "$REPO" diff --quiet -- "$file" && applied=no

	log="$WORK/cell-${cell_id}.log"
	# Truncate $GOTESTJSON_LOG before gate redirection so a stale prior-cell
	# side file can never survive if gate execution fails to start (#20398).
	if [ "$lang" = go ]; then
		: > "$GOTESTJSON_LOG"
	fi
	# TIMED OUT: `timeout` exits 124 when it fired. That is the ONLY evidence an
	# externally killed run leaves -- the log just stops -- so it has to be read
	# here and passed to the scorer, which cannot see it.
	ext_timedout=no
	case "$lang" in
	go) gate_go > "$log" ;;
	rust) gate_rust > "$log" ;;
	esac
	# 124 is `timeout`'s "I fired". Read plainly rather than folded into the
	# invocation with `||`: this line decides whether a whole cell is scoreable,
	# and a clever one-liner is the wrong place to be subtly wrong.
	[ $? -eq 124 ] && ext_timedout=yes

	read -r built collected failed verdict < <(mutation_score_log "$lang" "$log" "$applied" "$ext_timedout")
	if [ -z "${verdict:-}" ]; then
		verdict="VOID(scorer produced empty verdict)"
	fi
	# #19410: a Go cell whose $GOTESTJSON_LOG stayed empty never ran the main
	# `go test -json ./...` suite. Refuse to turn an earlier non-JSON failure
	# (or partial log) into a fake KILLED/ESCAPED verdict.
	if [ "$lang" = go ]; then
		verdict=$(mutation_verdict_require_go_json "$verdict" "$GOTESTJSON_LOG")
	fi
	# #8231 attribution. Only for go, only when the cell named a target, and only
	# when the stream actually arrived — an empty or missing side file must NOT
	# be read as "no failing tests", which is the indistinguishable-from-healthy
	# value this whole mechanism exists to avoid.
	attributed=no
	target_in_json=no
	expect_checked=no
	if [ "$lang" = go ] && [ -n "${target:-}" ] && [ -s "$GOTESTJSON_LOG" ] && [[ "$verdict" != VOID* && "$verdict" != REFUSED* ]]; then
		# #20396: `-race` legs inside `make test-go` run with `-json=false`
		# before $GOTESTJSON_LOG is truncated and written by the non-race legs.
		# Merge failing names from both $GOTESTJSON_LOG and the merged text
		# $log so a race-leg-only kill is attributed by name (never turned into
		# `ESCAPED(other tests failed: )`), and fail closed as VOID if a
		# count-based kill has no attributable test names at all.
		_json_failed=()
		while IFS= read -r _fn; do
			[ -n "$_fn" ] && _json_failed+=("$_fn")
		done < <(mutation_go_failed_names_json "$GOTESTJSON_LOG")
		for _fn in "${_json_failed[@]}"; do
			if [ "$_fn" = "$target" ]; then
				target_in_json=yes
				break
			fi
		done
		_all_failed=()
		while IFS= read -r _fn; do
			[ -n "$_fn" ] && _all_failed+=("$_fn")
		done < <({ printf '%s\n' "${_json_failed[@]}"; mutation_go_failed_names_text "$log"; } | sort -u)
		verdict=$(mutation_verdict_for_target "$verdict" "$target" "${_all_failed[@]}")
		case "$verdict" in
		VOID*|REFUSED*) attributed=no ;;
		*) attributed=yes ;;
		esac
		# #9564: the name proves WHICH test failed; the expected message proves
		# it failed for the reason the cell exists. Only consult $GOTESTJSON_LOG
		# when the target actually failed in the JSON stream; a race-only kill
		# has no failing JSON events and must not be turned into KILLED-WRONG-MSG.
		if [ -n "${expect:-}" ]; then
			if [ "$target_in_json" = yes ]; then
				verdict=$(mutation_verdict_for_message "$verdict" "$target" "$expect" "$GOTESTJSON_LOG")
				expect_checked=yes
			elif [ "$verdict" = KILLED ]; then
				echo "[$label] note: $target failed only in a non-JSON leg (e.g. -race); expect message check skipped (#20396)"
			fi
		fi
	elif [ -n "${expect:-}" ]; then
		case "$verdict" in
		VOID*|REFUSED*) ;;
		*) echo "[$label] note: the expect column needs a target column and a go -json stream; ignored" ;;
		esac
	fi
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$label" "$file" "$lang" "$applied" "$built" "$collected" "$failed" "$verdict" >> "$OUT"
	echo "[$label] $verdict (collected=$collected failed=$failed log=$log)"
	# #8213 attribution: this driver gates through `make`, which cannot emit
	# `go test -json`, so its KILLED verdicts are COUNT-based — they say
	# something failed, not that YOUR cell's test failed. If another test in the
	# package was already red, a cell that changed nothing scores KILLED with rc
	# and count in agreement and nothing looking wrong.
	#
	# Said at the point of use rather than in a comment, because the reader who
	# needs it is the one reading this line.
	#
	# DO NOT CLOSE THIS BY MAKING THIS DRIVER EMIT `go test -json`. That is the
	# obvious repair and it is the wrong one: it would NARROW THE GATE. Gating
	# through `make` is why the cell carries `go vet`, the targeted `-race`
	# runs with `-count=2`, and on the Rust side `--release` and
	# `--test-threads=1`. A bare per-package `go test -json` driver buys better
	# attribution and pays for it in coverage — and a narrower gate that agrees
	# with the old one is indistinguishable from a sufficient one until the day
	# it is not.
	#
	# The fix, if one is wanted, is to make the GATE TARGETS emit
	# machine-readable results alongside their normal output, so attribution
	# costs no coverage (#8231). mutation_go_failed_names_json and
	# mutation_verdict_for_target are for a caller that already has such a
	# stream — not an invitation to bypass `make` to produce one.
	if [ "$verdict" = KILLED ] && [ "$attributed" = no ]; then
		echo "         ^ count-based: confirm the failing test is the one this cell targets"
		if [ "$lang" = go ] && [ -z "${target:-}" ]; then
			echo "         ^ add a 5th TAB column naming the target test to attribute it (#8231)"
		fi
	elif [ "$verdict" = KILLED ]; then
		if [ "$target_in_json" = yes ]; then
			echo "         ^ attributed by NAME to $target (#8231)"
			[ "$expect_checked" = yes ] && echo "         ^ and by MESSAGE: its output contains the expected text (#9564)"
		else
			echo "         ^ attributed by NAME to $target from non-JSON leg (e.g. -race, #20396)"
		fi
	elif [ "$verdict" = KILLED-WRONG-MSG ]; then
		echo "         ^ $target failed, but its output lacks the expected message: $expect (#9564)"
	fi

	cp "$orig" "$REPO/$file"
done < "$SPEC"

echo "=== $OUT ==="
column -t -s$'\t' "$OUT"
escaped=$(awk -F'\t' 'NR>1 && ($8=="ESCAPED" || $8 ~ /^ESCAPED\(/)' "$OUT" | wc -l)
void=$(awk -F'\t' 'NR>1 && $8 ~ /^VOID|^REFUSED/' "$OUT" | wc -l)
wrongmsg=$(awk -F'\t' 'NR>1 && $8=="KILLED-WRONG-MSG"' "$OUT" | wc -l)
echo "escaped=$escaped void_or_refused=$void killed_wrong_msg=$wrongmsg"
