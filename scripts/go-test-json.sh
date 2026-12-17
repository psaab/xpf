#!/usr/bin/env bash
# go-test-json.sh — run a `go test` leg, optionally teeing a machine-readable
# `go test -json` stream to a side file while leaving stdout byte-identical.
#
# #8231. The mutation driver gates through `make test-go` / `make test-rust`
# because those targets carry legs a bare `go test` does not — `go vet`, the
# targeted `-race` runs with `-count=2`, and on the Rust side `--release` and
# `--test-threads=1`. So its KILLED verdicts are COUNT-based: they say
# *something* failed, not that the cell's target failed. If another test in the
# package was already red, a cell that changed nothing scores KILLED with rc and
# count in agreement and nothing looking wrong. That is a false claim of
# coverage, and only a NAME can refute it.
#
# The wrong repair is to convert the driver to `go test -json`, which would buy
# attribution and pay for it in gate coverage. This is the right one: the GATE
# TARGET emits the machine-readable stream alongside its normal output, so
# attribution costs nothing.
#
# usage: go-test-json.sh <jsonfile-or-empty> <go> [go test args...]
#
# With an EMPTY first argument this runs `<go> test <args> -json=false` with
# text output and no `jq`; the explicit false defeats an inherited
# `GOFLAGS=-json`. Its stdout passes through the #18778 timeout watcher (awk),
# which changes no line. That is deliberate: `make test-go` is the shared gate
# and its default path must not acquire a jq dependency. The selftest asserts
# the default path's stdout and exit code match a direct text `go test`, except
# that a go-test timeout exits 3 (VOID), unless the leg also changed
# production state on the host, which is a FAIL (1) (#19090 R13-a).
#
# With a jsonfile it runs `<go> test -json <args>`, APPENDS the raw event stream
# to that file, and reconstructs the human-readable stream on stdout from the
# `.Output` fields. That reconstruction is exact: `go test -json` carries every
# byte the text formatter would have written, in order, in `.Output`.
set -u

json=${1-}
shift || true
if [ "$#" -eq 0 ]; then
	echo "go-test-json.sh: usage: go-test-json.sh <jsonfile-or-empty> <go> [args...]" >&2
	exit 2
fi
go_bin=$1
shift

# #18778: both paths run the shared timeout predicate
# (scripts/go-timeout-watch.awk). The default path pipes the human stream
# through it (it changes no line); the side-file path runs it afterwards over
# this leg's events tagged by package, because -json interleaves packages.
# go test's timeout aborts a package mid-run, so every later test in it never
# runs; the watcher prints a VOID banner naming the package(s) and the script
# exits 3, so a cut-off package reads as neither a pass nor an ordinary FAIL.
here=$(cd "$(dirname "$0")" && pwd)
timeout_watch() { awk -f "$here/go-timeout-watch.awk"; }
# #19090 R13-a: a leg that timed out AND changed production state on the host
# is a FAIL (1), not VOID (3). The state change is real whatever the timeout,
# and a rerun comes back clean because the files are already gone.
# testguard-run.sh records its production-state verdict in
# $XPF_TESTGUARD_STATE_VERDICT; a caller's own file is used as is (it reads the
# verdict too), otherwise this wrapper makes one for the leg, just before the
# run: the usage and jq refusals above the run must still be the errors a
# caller sees. The verdict FAILS CLOSED (Codex on 37c57fe8ac): a timeout is
# VOID only on an explicit clean verdict; an interrupted, missing or unreadable
# one is a FAIL too. It is read through a descriptor opened before the run, so
# a child that replaces the pathname changes nothing read here.
. "$here/testguard-state-verdict.sh"
ensure_state_verdict() {
	if [ -z "${XPF_TESTGUARD_STATE_VERDICT:-}" ]; then
		own_state_verdict=$(mktemp "${TMPDIR:-/tmp}/go-test-json-state.XXXXXX") || {
			echo "go-test-json.sh: cannot create the state verdict file; refusing to run a leg whose state change could be voided" >&2
			exit 2
		}
		export XPF_TESTGUARD_STATE_VERDICT=$own_state_verdict
		trap 'rm -f "$own_state_verdict"' EXIT
	fi
	exec {state_rfd}<"$XPF_TESTGUARD_STATE_VERDICT" || {
		echo "go-test-json.sh: cannot open the state verdict file $XPF_TESTGUARD_STATE_VERDICT; refusing to run a leg whose state change could be voided" >&2
		exit 2
	}
}
exit_void_unless_state_changed() {
	case $(testguard_state_verdict "/proc/self/fd/$state_rfd") in
	clean) exit 3 ;;
	state-changed)
		echo "go-test-json.sh: FAIL: the leg timed out AND changed production state on the host; that is a FAIL (1), not VOID (3) (#19090)" >&2
		exit 1
		;;
	*)
		echo "go-test-json.sh: FAIL: the leg timed out and its production-state check did not complete (interrupted, or no verdict recorded); that is a FAIL (1), not VOID (3) (#19090)" >&2
		exit 1
		;;
	esac
}

exit_observer_error() {
	local detail=$1
	case $(testguard_state_verdict "/proc/self/fd/$state_rfd") in
	state-changed)
		echo "go-test-json.sh: FAIL: $detail AND production state changed on the host; that is a FAIL (1) (#19090/#20902)" >&2
		exit 1
		;;
	*)
		echo "go-test-json.sh: observer error: $detail; cannot tell whether a package timed out (#20902)" >&2
		exit 2
		;;
	esac
}

if [ -z "$json" ]; then
	# -json in GOFLAGS silently switches this path to JSON, which the
	# text-mode timeout watcher cannot recognize. Pin the gate's intended
	# human-readable output at the command line; Go flags are valid after
	# package arguments too.
	ensure_state_verdict
	"$here/testguard-run.sh" "$go_bin" test "$@" -json=false {state_rfd}<&- | timeout_watch
	rc=("${PIPESTATUS[@]}")
	if [ "${rc[1]}" -eq 3 ]; then
		exit_void_unless_state_changed
	elif [ "${rc[1]}" -ne 0 ]; then
		exit_observer_error "timeout watcher failed (rc=${rc[1]})"
	fi
	exit "${rc[0]}"
fi

if ! command -v jq >/dev/null 2>&1; then
	# Fail loudly rather than silently dropping to the plain path. A caller that
	# asked for a machine-readable stream and got a human one would attribute
	# over an empty file and read "no failing tests" — the exact
	# indistinguishable-from-healthy value this file exists to prevent.
	echo "go-test-json.sh: GOTESTJSON was set but jq is not installed; refusing to" >&2
	echo "  run, because a caller that asked for attribution must not silently get" >&2
	echo "  a stream it cannot attribute over." >&2
	exit 2
fi

# #18778 (seat AC): this leg's events start at the side file's current size.
# The file is APPENDED to, so an earlier leg's timeout must not void this one.
off=$(stat -c %s "$json" 2>/dev/null || echo 0)

# stderr is deliberately NOT piped. `go test -json` reports build and setup
# failures on stderr as plain text, not as JSON events, so folding it into the
# pipe would both corrupt the event stream and hide the message.
ensure_state_verdict
"$here/testguard-run.sh" "$go_bin" test -json "$@" {state_rfd}<&- | tee -a "$json" | jq -j 'select(.Output != null) | .Output'
rc=("${PIPESTATUS[@]}")

# rc[0] is the verdict. tee and jq are reported separately because a failure in
# either means the SIDE FILE is untrustworthy, which a caller attributing over
# it has to know — and `${PIPESTATUS[0]}` alone would report the test result and
# say nothing about whether the stream survived.
if [ "${rc[1]}" -ne 0 ]; then
	echo "go-test-json.sh: tee failed (rc=${rc[1]}); $json is incomplete" >&2
	exit 2
fi
if [ "${rc[2]}" -ne 0 ]; then
	echo "go-test-json.sh: jq failed (rc=${rc[2]}); the reconstructed output above is truncated" >&2
	exit 2
fi
# The timeout check runs over THIS leg's events, tagged by package and scope
# (T = test-scoped event carrying .Test, P = package-scoped event with no
# .Test). -json interleaves packages line by line, so the watcher's "next
# line" pairing is only sound within one package's Output; the reconstructed
# human stream above cannot be used for it.
#
# #19092 (R3): test2json splits long unterminated writes at 1,024-byte chunk
# boundaries, so partial .Output fragments (chunks without a trailing "\n")
# are reassembled per package until a real line boundary before emitting to
# awk. Empty lines ("\n") still emit one empty line so shape B's blank-line
# sequence after a hung Example's panic stays intact.
tail -c +"$((off + 1))" "$json" |
	jq -rn '
		foreach (inputs, {"_eof": true}) as $ev (
			{buf: {}, pkg: {}, emit: []};
			if $ev._eof then
				{buf: {}, pkg: {}, emit: (. as $s | .buf | to_entries | map(select(.value != null and .value != "") | .key + "\t" + (if $s.pkg[.key] then "P" else "T" end) + "\t" + .value))}
			elif ($ev.Output == null or $ev.Output == "") then
				.emit = []
			else
				($ev.Package // "") as $p |
				($ev.Test == null or $ev.Test == "") as $isP |
				(.buf[$p] // "") as $prev |
				(if $prev == "" then $isP else ((.pkg[$p] // false) or $isP) end) as $prevIsP |
				($ev.Output | split("\n")) as $parts |
				if ($parts | length) == 1 then
					.buf[$p] = ($prev + $parts[0]) |
					.pkg[$p] = $prevIsP |
					.emit = []
				else
					.buf[$p] = $parts[-1] |
					.pkg[$p] = (if $parts[-1] == "" then false else $isP end) |
					.emit = (
						[$p + "\t" + (if $prevIsP then "P" else "T" end) + "\t" + ($prev + $parts[0])] +
						($parts[1:-1] | map($p + "\t" + (if $isP then "P" else "T" end) + "\t" + .))
					)
				end
			end;
			.emit[]
		)
	' |
	awk -v TAGGED=1 -v SCOPED=1 -f "$here/go-timeout-watch.awk"
wrc=("${PIPESTATUS[@]}")
if [ "${wrc[0]}" -ne 0 ]; then
	exit_observer_error "tail failed reading $json for timeout check (rc=${wrc[0]})"
fi
if [ "${wrc[1]}" -ne 0 ]; then
	exit_observer_error "jq failed reading $json for timeout check (rc=${wrc[1]})"
fi
if [ "${wrc[2]}" -eq 3 ]; then
	exit_void_unless_state_changed
elif [ "${wrc[2]}" -ne 0 ]; then
	exit_observer_error "timeout watcher failed on $json (rc=${wrc[2]})"
fi
exit "${rc[0]}"
