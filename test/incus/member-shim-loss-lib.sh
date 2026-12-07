#!/usr/bin/env bash
#
# test/incus/member-shim-loss-lib.sh — fail-closed ping-gap and numeric-band
# helpers for test/incus/member-shim-loss-failover.sh (#19399).
#
# Sourced by member-shim-loss-failover.sh AND member-shim-loss-selftest.sh.

# Guard against double-sourcing.
[[ -n "${_MEMBER_SHIM_LOSS_LIB_LOADED:-}" ]] && return 0 2>/dev/null
_MEMBER_SHIM_LOSS_LIB_LOADED=1

# in_band <x> <lo> <hi>
#
# Returns 0 iff <x>, <lo>, and <hi> are valid decimal numbers and lo <= x <= hi.
# Rejects empty strings, "ERR ..." diagnostics, and non-numeric suffixes instead
# of falling back to awk's lexicographic string comparison.
in_band() {
	_X="${1:-}" _LO="${2:-}" _HI="${3:-}" LC_ALL=C awk 'BEGIN {
		x = ENVIRON["_X"]
		lo = ENVIRON["_LO"]
		hi = ENVIRON["_HI"]
		re = "^-?[0-9]+(\\.[0-9]+)?$"
		if (x !~ re || lo !~ re || hi !~ re) exit 1
		exit !(x + 0 >= lo + 0 && x + 0 <= hi + 0)
	}'
}

# max_gap_after <ping-file> <t0> <t_end> [offset]
#
# Computes the largest silence gap (seconds, %.2f) on a `ping -D` trace over
# the orchestrator-clock observation window [t0, t_end], adjusting LAN-host
# timestamps by `offset` (= LAN_host_clock - orchestrator_clock; defaults to
# ${OFFL:-0}).
#
# Fail-closed invariants (#19399):
#   1. <ping-file> must exist and be readable; <t0>, <t_end>, and <offset> must
#      be finite decimal numbers with t_end > t0.
#   2. Only strict `ping -D` reply lines matching
#        `[epoch(.frac)?] <N> bytes from ...`
#      are accepted (headers, ICMP error lines, error-only logs, and non-`-D`
#      or corrupted timestamp lines are ignored rather than coerced to 0).
#   3. At least one pre-T0 positive-control reply (t < t0) AND at least one
#      post-T0 reply within [t0, t_end] are required; empty/error files,
#      missing pre-T0 controls, and replies-only-before-T0 (permanent blackout)
#      all fail closed with rc=1 and an `ERR ...` diagnostic (never `0.00`).
#   4. The trailing silence interval from the last reply in [t0, t_end] to
#      t_end is scored, so a path that briefly replies after T0 and then
#      permanently blackholes reports the trailing blackout duration.
#   5. Replies after t_end are ignored so post-window activity cannot mask an
#      in-window blackout or contaminate an already-completed window.
max_gap_after() {
	local file="${1:-}" t0="${2:-}" t_end="${3:-}" off="${4:-${OFFL:-0}}"
	if [[ -z "$file" || ! -r "$file" || -d "$file" ]]; then
		printf 'ERR ping log missing or unreadable: %s\n' "${file:-<empty>}"
		return 1
	fi
	_T0="$t0" _T_END="$t_end" _OFF="$off" LC_ALL=C awk '
	BEGIN {
		t0 = ENVIRON["_T0"]
		t_end = ENVIRON["_T_END"]
		o = ENVIRON["_OFF"]
		num_re = "^-?[0-9]+(\\.[0-9]+)?$"
		if (t0 !~ num_re || t_end !~ num_re || o !~ num_re) {
			printf "ERR invalid arguments (t0=%s t_end=%s offset=%s)\n", t0, t_end, o
			bad_args = 1
			exit 1
		}
		t0 += 0
		t_end += 0
		o += 0
		if (t_end <= t0) {
			printf "ERR invalid observe window (t_end=%.3f <= t0=%.3f)\n", t_end, t0
			bad_args = 1
			exit 1
		}
		pre_count = 0
		post_count = 0
		after_count = 0
		have_last = 0
		max = 0
	}
	/^[ \t]*\[[0-9]+(\.[0-9]+)?\][ \t]+[0-9]+[ \t]+bytes from[ \t]/ {
		lb = index($0, "[")
		rb = index($0, "]")
		t = substr($0, lb + 1, rb - lb - 1) + 0 - o
		if (t < t0) {
			pre_count++
			if (!have_last || t > last) {
				last = t
				have_last = 1
			}
			next
		}
		if (t > t_end) {
			after_count++
			next
		}
		post_count++
		if (!have_last) {
			last = t0
			have_last = 1
		}
		if (t > last) {
			g = t - last
			if (g > max) max = g
			last = t
		}
	}
	END {
		if (bad_args) exit 1
		if (pre_count == 0 && post_count == 0) {
			if (after_count > 0) {
				printf "ERR no ping replies before or during observe window (after_end=%d)\n", after_count
			} else {
				printf "ERR no valid ping replies\n"
			}
			exit 1
		}
		if (pre_count == 0) {
			printf "ERR no pre-T0 ping replies (positive control missing; post=%d)\n", post_count
			exit 1
		}
		if (post_count == 0) {
			printf "ERR no post-T0 ping replies in observe window (pre=%d; path never recovered)\n", pre_count
			exit 1
		}
		if (t_end > last) {
			tail_g = t_end - last
			if (tail_g > max) max = tail_g
		}
		printf "%.2f\n", max + 0
	}
	' <"$file"
}
