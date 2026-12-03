# #18778: the ONE go-test timeout predicate, shared by scripts/go-test-json.sh,
# scripts/go-test-watch.sh and mutate-lib.sh's mutation_timed_out.
#
# go test's -timeout aborts a package mid-run, so every later test in it never
# runs. Three output shapes mean that, and each needs the real timeout
# sequence so a test which merely PRINTS the text is never mistaken for one:
#
#   A  the alarm fired with tests running: column-0 "panic: test timed out
#      after", go's indented "running tests:" list, then the goroutine dump.
#      The second signal is the alarm's own frame as the FIRST frame of the
#      first goroutine after the panic, in go's exact sequence: blank line,
#      "goroutine N [running]:", "testing.(*M).startAlarm.func1()".
#   B  the alarm fired with NO test running (a hung Example; testing tracks only
#      t.Run tests in its running list): the same column-0 panic line, then a
#      blank line and the same goroutine dump/alarm-frame sequence. A test that
#      prints the panic and an adjacent "running tests:" line has no alarm
#      goroutine, so it does not pair.
#   C  the binary hung outside m.Run (a TestMain), so the alarm was never
#      armed. cmd/go sends SIGQUIT and its real diagnostic dump begins with
#      "SIGQUIT: quit", a "PC=" line and a goroutine header, then prints
#      "*** Test killed with quit: ran too long (1m1s)." before the package
#      "FAIL<TAB><pkg>" line. The marker+FAIL alone can be printed by a test,
#      so without the dump this shape is not trusted as a timeout.
#
# Input modes:
#   default        a text stream. Every line passes through to stdout
#                  unchanged. cmd/go keeps each package's text output
#                  contiguous, so one stream state reset at every package
#                  terminal line is sound, and the package is named from its
#                  "FAIL<TAB><pkg>" line.
#   -v DETECTONLY=1  the same, printing nothing (mutate-lib reads a saved log).
#   -v TAGGED=1    "<pkg><TAB><output line>" lines built from a `go test -json`
#                  stream (or "<pkg><TAB><T|P><TAB><output line>" when SCOPED=1
#                  is also passed, where T is test-scoped output carrying .Test
#                  and P is package-scoped output with no .Test, after
#                  reassembling partial .Output chunks per package, #19092).
#                  Prints nothing. -json interleaves packages line by line
#                  (measured: 582 package switches in a two-package run), so
#                  "the next line" is only meaningful WITHIN a package and
#                  the state is kept per package.
#
# Exit 3 with a banner on stderr naming every timed-out package; 0 otherwise.
#
# #19070: also NAMES a package whose test binary was killed by a signal. cmd/go
# appends "signal: <name>" (os/exec's text: "killed", "hangup", "segmentation
# fault (core dumped)", "user defined signal 1", ...) and then prints the
# package's "FAIL<TAB><pkg>" line. It does not insert a newline first, so a
# death during a partial write reads "working...signal: killed". The signal
# text therefore counts at the END of a line, and only when the very next line
# is the package FAIL line. Such a run is an ordinary FAIL (go test already
# exits nonzero), so this changes no exit status; it prints a banner, because
# every test after the one running at a death never ran, and a by-name census
# of the results cannot see a test that never reported.
#
# Which banner depends on whether a summary-like PASS/FAIL line was seen
# since the most recent test heading (`=== RUN`/`CONT`/`PAUSE`/`NAME <test>`)
# in this package (#19070, #19092):
#   - When SCOPED=1 (`go test -json`), test-scoped output (scope T, i.e.
#     events carrying a non-empty `.Test`) never sets `after_summary`: Go's
#     test2json uses ^V framing so a real testing.M `PASS`/`FAIL` summary is
#     always package-scoped (scope P), while a test printing a bare `PASS`
#     stays scope T.
#   - A `=== RUN`/`CONT`/`PAUSE` or non-empty `=== NAME <test>` heading always
#     clears `after_summary`, and no `=== ...` testing framing line (`ATTR`,
#     `ARTIFACTS`, bare `=== NAME  `, etc.) is ever treated as a summary (so
#     `=== RUN   TestFAIL` or `=== NAME  TestFAIL` followed by `signal: killed`
#     is TRUNCATED, while a bare `=== NAME  ` package reset preserves prior
#     summary state, #19092).
#   - With no prior summary-like line (`after_summary == 0`), a line ending
#     in `signal: <name>` immediately before `FAIL<TAB><pkg>` gets TRUNCATED
#     (diagnostic wording qualified as an inference, not proof).
#   - With a prior summary-like line (`after_summary == 1`) — including
#     `FAIL` + `cleanup: signal: killed` or `FAIL` + `cleanup started` +
#     `signal: killed` (#19092 R1) as well as `working...PASS` + `signal:
#     killed` (D3) — text alone cannot decide whether the binary was killed
#     by the signal (truncating later tests) or exited normally after printing
#     that text, so it gets SIGNAL-AMBIGUOUS (never false TRUNCATED, and never
#     silently hidden). Non-verbose text mode shares the same shape for a
#     forwarded `PASS` or second `m.Run()` death and therefore also reports
#     SIGNAL-AMBIGUOUS (documented text-only limit: `-json` retains TRUNCATED
#     for both via test-vs-package scoping and headings, whereas `-v` text mode
#     retains TRUNCATED only when a test heading intervenes, e.g. a second
#     `m.Run()` or a later test, not a death inside the same test that printed
#     bare `PASS`).
function hit(k, s) { if (!pending[k]) shape[k] = s; pending[k] = 1 }
function record(k, name) {
	if (!(name in named)) { named[name] = 1; order[++n] = name; why[name] = shape[k] }
	pending[k] = 0
}
{
	if (TAGGED) {
		i = index($0, "\t")
		k = substr($0, 1, i - 1)
		rest = substr($0, i + 1)
		if (SCOPED) {
			j = index(rest, "\t")
			scope = substr(rest, 1, j - 1)
			line = substr(rest, j + 1)
		} else {
			scope = ""
			line = rest
		}
	} else {
		k = ""
		scope = ""
		line = $0
		if (!DETECTONLY) { print; fflush() }
	}
	if (armedC[k]) { armedC[k] = 0; if (line ~ /^FAIL\t/) hit(k, "C") }
	if (sigline[k] != "") {
		if (line ~ /^FAIL[ \t]+[^ \t]/) {
			split(line, g, /[ \t]+/)
			tname = TAGGED ? k : g[2]
			if (sigafter[k]) {
				if (!(tname in ambiguous)) { ambiguous[tname] = sigline[k]; aorder[++an] = tname }
			} else if (!(tname in truncated)) { truncated[tname] = sigline[k]; torder[++tn] = tname }
		}
		sigline[k] = ""
		sigafter[k] = 0
	}
	if (match(line, /signal: [A-Za-z][^\t]*$/)) {
		sigline[k] = substr(line, RSTART + 8)
		sigafter[k] = (after_summary[k] ? 1 : 0)
	}
	if (line ~ /^=== (RUN|CONT|PAUSE)[ \t]/ || line ~ /^=== NAME[ \t]+[^ \t]/) {
		after_summary[k] = 0
	} else if (line ~ /^(FAIL|ok)[ \t]+[^ \t]/) {
		after_summary[k] = 0
	} else if (scope != "T" && line !~ /^=== / && line !~ /^--- (PASS|FAIL|SKIP): / && line ~ /(PASS|FAIL)$/) {
		after_summary[k] = 1
	}
	# Alarm shapes A and B share the dump sequence; only A has the running-test
	# list. An adjacent printed panic+list pair is not enough: a failing test
	# can print both. Keep the candidate until the alarm goroutine's first frame,
	# after the blank line and goroutine header, and retain the list's presence
	# so the banner still distinguishes A from B.
	if (st[k] == 3) {
		if (line ~ /^testing\.\(\*M\)\.startAlarm\.func1\(\)/) hit(k, running[k] ? "A" : "B")
		st[k] = 0
	} else if (st[k] == 2) {
		st[k] = (line ~ /^goroutine [0-9]+ \[running\]:$/) ? 3 : 0
	} else if (st[k] == 1) {
		if (line ~ /^[ \t]+running tests:/) running[k] = 1
		else if (line == "") st[k] = 2
		else if (line !~ /^[ \t]/) st[k] = 0
	}
	if (line ~ /^panic: test timed out after /) {
		st[k] = 1
		running[k] = 0
	}
	# Shape C requires the SIGQUIT dump emitted when cmd/go kills the test
	# process. A TestMain can print the later cmd/go marker and return an
	# ordinary failure, so marker+package FAIL is not sufficient.
	if (line == "SIGQUIT: quit") c_sigquit[k] = 1
	if (c_sigquit[k] && line ~ /^PC=/) c_pc[k] = 1
	if (c_pc[k] && line ~ /^goroutine [0-9]+([ \t]|$)/) c_dump[k] = 1
	if (line ~ /^\*\*\* Test killed( with [A-Za-z]+)?: ran too long /) {
		if (c_dump[k]) armedC[k] = 1
		c_sigquit[k] = 0
		c_pc[k] = 0
		c_dump[k] = 0
	}
	# A package's terminal line: "FAIL<TAB><pkg>..." or "ok  <TAB><pkg>...".
	# Name a pending timeout from it, then reset the stream state so one
	# package's panic line can never pair with the next package's output.
	if (line ~ /^(FAIL|ok)[ \t]+[^ \t]/) {
		split(line, f, /[ \t]+/)
		if (pending[k]) record(k, TAGGED ? k : f[2])
		st[k] = 0
		running[k] = 0
		armedC[k] = 0
		c_sigquit[k] = 0
		c_pc[k] = 0
		c_dump[k] = 0
	}
}
END {
	if (tn > 0) {
		for (j = 1; j <= tn; j++)
			print "go-test TRUNCATED: " torder[j] ": output ended with \"signal: " truncated[torder[j]] "\" before the package FAIL (no prior PASS/FAIL summary; test binary appears killed by signal " truncated[torder[j]] "; if so, every test after the one running at that moment NEVER RAN) (#19070, #19092)." > "/dev/stderr"
	}
	if (an > 0) {
		for (j = 1; j <= an; j++)
			print "go-test SIGNAL-AMBIGUOUS: " aorder[j] ": output ended with \"signal: " ambiguous[aorder[j]] "\" after an earlier PASS/FAIL-ending line; text alone cannot decide whether the test binary was killed by signal " ambiguous[aorder[j]] " (truncating later tests) or exited normally after printing that text (e.g. a cleanup log) (#19070, #19092)." > "/dev/stderr"
	}
	for (k in pending) {
		if (pending[k]) record(k, (TAGGED && k != "") ? k : "(package not named in the output)")
	}
	if (n == 0) exit 0
	list = order[1]
	for (j = 2; j <= n; j++) list = list ", " order[j]
	print "go-test VOID: go test hit its -timeout in " list "." > "/dev/stderr"
	for (j = 1; j <= n; j++) {
		s = why[order[j]]
		d = (s == "A") ? "alarm fired with tests running" : (s == "B") ? "alarm fired with no test running (e.g. a hung Example)" : "binary killed by go test at -timeout + 1m (e.g. a hung TestMain)"
		print "  " order[j] ": " d > "/dev/stderr"
	}
	print "  Every test after that point in those packages NEVER RAN, so each is" > "/dev/stderr"
	print "  neither a pass nor an attributable failure. Failures reported for OTHER" > "/dev/stderr"
	print "  packages in this leg are still real. Rerun with a longer -timeout" > "/dev/stderr"
	print "  (make GOTEST_TIMEOUT=...) or on a quieter host." > "/dev/stderr"
	exit 3
}
