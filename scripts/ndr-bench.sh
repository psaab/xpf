#!/usr/bin/env bash
# ndr-bench.sh: automated RFC 2544 binary-search Non-Drop Rate (NDR) and
# Partial-Drop Rate (PDR @ 0.001% / 0.1%) benchmark harness for xpf.
#
# Drives any self-validating generator & sink emitting JSON (such as
# `trafficgen gen -json` / `trafficgen sink -json`), distinguishes DUT packet
# drops from generator shortfall (`gen-limited`), converges within <=10 binary
# search iterations, and emits machine-readable JSON plus a Markdown summary.
#
# Usage:
#   scripts/ndr-bench.sh \
#     --sink 'trafficgen sink -backend afpacket -iface vethB -duration 7s -json' \
#     --gen  'trafficgen gen  -backend afpacket -iface vethA -size {SIZE} -pps {PPS} -duration 5s -json' \
#     --profiles 64,512,1500,imix --max 4m --targets 0,0.001,0.1 \
#     --json-out ndr.json --md-out ndr.md
#
#   scripts/ndr-bench.sh --selftest
set -euo pipefail
shopt -s inherit_errexit

SINK_CMD=""
GEN_CMD=""
PROFILES="64"
TARGETS="0"          # comma-separated loss % tolerances (e.g. 0,0.001,0.1)
MAX_RATE="10m"
MIN_RATE="0"
PRECISION=2          # stop once (hi-lo)/hi <= PRECISION%
MAX_ITERATIONS=10    # RFC 2544 iteration cap (<=10)
GEN_TOLERANCE=5      # % shortfall below requested PPS -> gen-limited
REPEAT=1             # trials per rate; worst trial determines verdict
SETTLE=1             # seconds between starting sink and generator
JSON_OUT=""
MD_OUT=""
CSV_OUT=""
QUIET=0
SELFTEST=0
ACTIVE_SINK_PID=""
ACTIVE_SINK_PGID=0
ACTIVE_SETTLE_PID=""
PROBE_OUT=""
RATE_OUT=""
SELFTEST_TMP=""

die() { echo "ndr-bench: $*" >&2; exit 1; }

usage() {
	sed -n '2,20p' "$0"
	cat <<'EOF'

Options:
  --sink CMD             Sink command (must include -json)
  --gen CMD              Generator command (must include {PPS} and -json; {SIZE} required for multiple --profiles)
  --profiles LIST        Comma-separated frame profiles (default: 64; e.g. 64,512,1500,imix)
  --targets LIST         Comma-separated loss % tolerances (default: 0; e.g. 0,0.001,0.1)
  --tolerance PCT        Alias for single --targets PCT
  --min RATE             Minimum search rate (supports k/m/g suffix; default: 0)
  --max RATE             Maximum search rate (supports k/m/g suffix; default: 10m)
  --precision PCT        Convergence bracket width % (default: 2)
  --max-iterations N     Maximum binary-search iterations per target (default: 10)
  --gen-tolerance PCT    Allowed generator shortfall % before gen-limited (default: 5)
  --repeat N             Trials per probe rate (default: 1)
  --settle SECS          Delay after starting sink before starting generator (default: 1)
  --json-out FILE        Write structured JSON summary to FILE
  --md-out FILE          Write Markdown summary table to FILE
  --csv FILE             Append per-probe CSV rows to FILE
  --quiet                Suppress stderr progress lines
  --selftest             Run hermetic modelled-knee self-verification (no root/NIC needed)
EOF
}

as_pps() {
	local v=${1,,} mult=1
	case $v in
		*k) mult=1000;       v=${v%k} ;;
		*m) mult=1000000;    v=${v%m} ;;
		*g) mult=1000000000; v=${v%g} ;;
	esac
	[[ $v =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "invalid rate '$1'"
	awk -v v="$v" -v m="$mult" 'BEGIN{printf "%.0f", v*m}'
}

validate_profile() {
	[[ $1 =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid profile token '$1'"
}

validate_tol() {
	[[ $1 =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "invalid tolerance '$1'"
}

validate_nonneg_num() {
	[[ $2 =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "$1 must be a non-negative number, got '$2'"
}

while [ $# -gt 0 ]; do
	case $1 in
		--sink)           SINK_CMD=$2; shift 2 ;;
		--gen)            GEN_CMD=$2; shift 2 ;;
		--profiles)       PROFILES=$2; shift 2 ;;
		--profile)        PROFILES=$2; shift 2 ;;
		--targets)        TARGETS=$2; shift 2 ;;
		--tolerance)      TARGETS=$2; shift 2 ;;
		--min)            MIN_RATE=$2; shift 2 ;;
		--max)            MAX_RATE=$2; shift 2 ;;
		--precision)      PRECISION=$2; shift 2 ;;
		--max-iterations) MAX_ITERATIONS=$2; shift 2 ;;
		--gen-tolerance)  GEN_TOLERANCE=$2; shift 2 ;;
		--repeat)         REPEAT=$2; shift 2 ;;
		--settle)         SETTLE=$2; shift 2 ;;
		--json-out)       JSON_OUT=$2; shift 2 ;;
		--md-out)         MD_OUT=$2; shift 2 ;;
		--csv)            CSV_OUT=$2; shift 2 ;;
		--quiet)          QUIET=1; shift ;;
		--selftest)       SELFTEST=1; shift ;;
		-h|--help)        usage; exit 0 ;;
		*)                die "unknown option $1" ;;
	esac
done

command -v jq  >/dev/null || die "jq is required"
command -v awk >/dev/null || die "awk is required"

run_selftest() {
	local tmp self fail=0
	SELFTEST_TMP=$(mktemp -d)
	tmp="$SELFTEST_TMP"
	selftest_cleanup() { rm -rf "${SELFTEST_TMP:-}"; }
	selftest_signal() { trap - EXIT INT TERM; selftest_cleanup; kill -s "$1" "$$"; }
	trap selftest_cleanup EXIT
	trap 'selftest_signal INT' INT
	trap 'selftest_signal TERM' TERM
	self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

	# Modelled DUT stub: 64B knee = 700,000 pps, 1500B knee = 400,000 pps,
	# IMIX knee = 550,000 pps. Generator ceiling = 1,200,000 pps.
	cat >"$tmp/gen.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
size="64"; pps=0
while [ $# -gt 0 ]; do
	case $1 in
		-size) size=$2; shift 2 ;;
		-pps)  pps=$2; shift 2 ;;
		-json) shift ;;
		*)     shift ;;
	esac
done
echo "${size} ${pps}" > "$state_dir/probe.tmp" && mv "$state_dir/probe.tmp" "$state_dir/probe"
gen_ceil=1200000
secs=1
sent=$(awk -v p="$pps" -v c="$gen_ceil" -v s="$secs" 'BEGIN{printf "%.0f", (p<c?p:c)*s}')
printf '{"size":"%s","sentPackets":%s,"seconds":%s}\n' "$size" "$sent" "$secs"
EOF

	cat >"$tmp/sink.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
blackhole=0
while [ $# -gt 0 ]; do
	case $1 in
		-blackhole) blackhole=1; shift ;;
		*) shift ;;
	esac
done
for _ in $(seq 1 250); do
	[ -f "$state_dir/probe" ] && break
	sleep 0.02
done
[ -f "$state_dir/probe" ] || { echo "sink stub timed out waiting for probe" >&2; exit 1; }
read -r size pps < "$state_dir/probe"
rm -f "$state_dir/probe"
if [ "$blackhole" -eq 1 ]; then
	# Simulate 50% tail-drop / silent flow blackhole where sequence loss=0
	# because no later packet ever arrived on the dropped flows.
	awk -v p="$pps" 'BEGIN{
		delivered = p * 0.5
		printf "{\"recvPackets\":%.0f,\"validPackets\":%.0f,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":%.0f,\"p50Ns\":10000,\"p99Ns\":20000,\"p999Ns\":30000}}\n",
			delivered, delivered, delivered
	}'
	exit 0
fi
knee=700000
case "$size" in
	1500) knee=400000 ;;
	imix) knee=550000 ;;
	512)  knee=600000 ;;
esac
gen_ceil=1200000
offered=$(awk -v p="$pps" -v c="$gen_ceil" 'BEGIN{print (p<c?p:c)}')
awk -v o="$offered" -v k="$knee" 'BEGIN {
	delivered = (o <= k ? o : k)
	loss = (o > k ? o - k : 0)
	p50 = (o <= k) ? 12000 : 45000
	p99 = (o <= k) ? 28000 : 120000
	p999 = (o <= k) ? 45000 : 250000
	printf "{\"recvPackets\":%.0f,\"validPackets\":%.0f,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":%.0f,\"latency\":{\"count\":%.0f,\"p50Ns\":%d,\"p99Ns\":%d,\"p999Ns\":%d}}\n",
		delivered, delivered, loss, delivered, p50, p99, p999
}'
EOF
	chmod +x "$tmp/gen.sh" "$tmp/sink.sh"

	check_range() {
		local label=$1 lo=$2 hi=$3 got=$4
		if awk -v g="$got" -v l="$lo" -v h="$hi" 'BEGIN{exit !(g >= l && g <= h)}'; then
			printf "PASS  %-42s got=%s (want %s..%s)\n" "$label" "$got" "$lo" "$hi"
		else
			printf "FAIL  %-42s got=%s (want %s..%s)\n" "$label" "$got" "$lo" "$hi" >&2
			fail=1
		fi
	}

	echo "== ndr-bench.sh selftest =="

	# Test 1: Multi-profile 64B & 1500B NDR + 0.1% PDR convergence within <=10 iterations
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64,1500" \
		--targets "0,0.1" \
		--max 1000000 \
		--precision 2 \
		--max-iterations 10 \
		--settle 0 \
		--json-out "$tmp/out1.json" \
		--md-out "$tmp/out1.md" \
		--csv "$tmp/out1.csv" \
		--quiet

	jq -e '.schema_version == 1 and (.results | length) == 4' "$tmp/out1.json" >/dev/null \
		|| { echo "FAIL  JSON schema validation" >&2; fail=1; }

	local ndr64 it64 pdr64 ndr1500 it1500
	ndr64=$(jq -r '.results[] | select(.profile=="64" and .tolerance_pct==0) | .rate_pps' "$tmp/out1.json")
	it64=$(jq -r '.results[] | select(.profile=="64" and .tolerance_pct==0) | .iterations' "$tmp/out1.json")
	pdr64=$(jq -r '.results[] | select(.profile=="64" and .tolerance_pct==0.1) | .rate_pps' "$tmp/out1.json")
	ndr1500=$(jq -r '.results[] | select(.profile=="1500" and .tolerance_pct==0) | .rate_pps' "$tmp/out1.json")
	it1500=$(jq -r '.results[] | select(.profile=="1500" and .tolerance_pct==0) | .iterations' "$tmp/out1.json")

	check_range "64B 0%-drop NDR convergence" 680000 700000 "$ndr64"
	check_range "64B iterations <= 10" 1 10 "$it64"
	check_range "64B 0.1% PDR >= 0% NDR" "$ndr64" 705000 "$pdr64"
	check_range "1500B 0%-drop NDR convergence" 388000 400000 "$ndr1500"
	check_range "1500B iterations <= 10" 1 10 "$it1500"

	grep -q "| 64 |" "$tmp/out1.md" && grep -q "| 1500 |" "$tmp/out1.md" \
		&& printf "PASS  %-42s ok\n" "Markdown summary table emitted" \
		|| { echo "FAIL  Markdown summary table missing profiles" >&2; fail=1; }

	# Test 2: Range top above generator ceiling (2M > 1.2M) still finds real 700k knee
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 2000000 \
		--precision 3 \
		--max-iterations 10 \
		--settle 0 \
		--json-out "$tmp/out2.json" \
		--quiet
	local ndr2 gb2
	ndr2=$(jq -r '.results[0].rate_pps' "$tmp/out2.json")
	gb2=$(jq -r '.results[0].generator_bound' "$tmp/out2.json")
	check_range "knee below gen-ceiling" 675000 700000 "$ndr2"
	if [ "$gb2" = "false" ]; then
		printf "PASS  %-42s generator_bound=false\n" "real knee not mislabeled gen-bound"
	else
		echo "FAIL  knee wrongly labeled generator_bound=$gb2" >&2
		fail=1
	fi

	# Test 3: Lossless full range (max 500k < 700k knee)
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 500000 \
		--precision 3 \
		--max-iterations 10 \
		--settle 0 \
		--json-out "$tmp/out3.json" \
		--quiet
	local ndr3 lc3
	ndr3=$(jq -r '.results[0].rate_pps' "$tmp/out3.json")
	lc3=$(jq -r '.results[0].lossless_ceiling' "$tmp/out3.json")
	check_range "lossless range reports max ceiling" 500000 500000 "$ndr3"
	if [ "$lc3" = "true" ]; then
		printf "PASS  %-42s lossless_ceiling=true\n" "lossless ceiling flagged"
	else
		echo "FAIL  lossless_ceiling=$lc3 want true" >&2
		fail=1
	fi

	# Test 4: Higher PDR tolerance (10%) admits rate past 700k knee
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "10" \
		--max 1000000 \
		--precision 3 \
		--max-iterations 10 \
		--settle 0 \
		--json-out "$tmp/out4.json" \
		--quiet
	local pdr10
	pdr10=$(jq -r '.results[0].rate_pps' "$tmp/out4.json")
	check_range "10% PDR admits rate past 700k knee" 750000 790000 "$pdr10"

	# Test 5: Tail drops / blackholed flows (seq loss=0 but valid=50% of sent)
	# MUST be detected as lossy rather than falsely passing as clean.
	"$self" \
		--sink "$tmp/sink.sh $tmp -blackhole -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--min 100000 \
		--max 500000 \
		--precision 5 \
		--max-iterations 5 \
		--settle 0 \
		--json-out "$tmp/out5.json" \
		--quiet
	local ndr5 ff5
	ndr5=$(jq -r '.results[0].rate_pps' "$tmp/out5.json")
	ff5=$(jq -r '.results[0].floor_failed' "$tmp/out5.json")
	if [ "$ndr5" = "0" ] && [ "$ff5" = "true" ]; then
		printf "PASS  %-42s rate_pps=0 floor_failed=true\n" "tail-drop blackhole caught & floor fails"
	else
		echo "FAIL  blackhole not caught: rate_pps=$ndr5 floor_failed=$ff5" >&2
		fail=1
	fi

	# Test 6: Crashing generator (exit 42) MUST abort ndr-bench.sh non-zero
	# rather than swallowing the error in a subshell or reporting lossless.
	cat >"$tmp/crash_gen.sh" <<'EOF'
#!/usr/bin/env bash
exit 42
EOF
	chmod +x "$tmp/crash_gen.sh"
	mkdir -p "$tmp/t6"
	set +e
	"$self" \
		--sink "$tmp/sink.sh $tmp/t6 -json" \
		--gen  "$tmp/crash_gen.sh -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 500000 \
		--settle 0 \
		--json-out "$tmp/out6.json" \
		--quiet >/dev/null 2>&1
	local crash_rc=$?
	set -e
	if [ "$crash_rc" -ne 0 ] && [ ! -f "$tmp/out6.json" ]; then
		printf "PASS  %-42s rc=%d (aborted cleanly)\n" "crashing generator fails non-zero" "$crash_rc"
	else
		echo "FAIL  crashing generator did not fail cleanly: rc=$crash_rc" >&2
		fail=1
	fi

	# Test 7 (#19787 / ND01): profile-to-generator size binding.
	cat >"$tmp/fixed64_gen.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
pps=0
while [ $# -gt 0 ]; do
	case $1 in
		-pps) pps=$2; shift 2 ;;
		*)    shift ;;
	esac
done
echo "64 ${pps}" > "$state_dir/probe.tmp" && mv "$state_dir/probe.tmp" "$state_dir/probe"
printf '{"size":"64","sentPackets":%s,"seconds":1}\n' "$pps"
EOF
	chmod +x "$tmp/fixed64_gen.sh"

	# 7a: Multi-profile without {SIZE} must fail preflight BEFORE running any probe,
	# even when the generator omits .size (fail-on-revert against removing preflight).
	mkdir -p "$tmp/t7a"
	cat >"$tmp/nosize_gen.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
pps=0
while [ $# -gt 0 ]; do
	case $1 in
		-pps) pps=$2; shift 2 ;;
		*)    shift ;;
	esac
done
touch "$state_dir/ran"
echo "64 ${pps}" > "$state_dir/probe.tmp" && mv "$state_dir/probe.tmp" "$state_dir/probe"
printf '{"sentPackets":%s,"seconds":1}\n' "$pps"
EOF
	chmod +x "$tmp/nosize_gen.sh"
	set +e
	"$self" \
		--sink "$tmp/sink.sh $tmp/t7a -json" \
		--gen  "$tmp/nosize_gen.sh $tmp/t7a -pps {PPS} -json" \
		--profiles "64,1500" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out7a.json" \
		--quiet >/dev/null 2>"$tmp/err7a.txt"
	local rc7a=$?
	set -e
	if [ "$rc7a" -ne 0 ] && [ ! -f "$tmp/out7a.json" ] && [ ! -f "$tmp/t7a/ran" ] && grep -q '{SIZE}' "$tmp/err7a.txt"; then
		printf "PASS  %-42s rc=%d (preflight, 0 probes)\n" "ND01 multi-profile without {SIZE} rejected" "$rc7a"
	else
		echo "FAIL  ND01 multi-profile without {SIZE} not rejected at preflight: rc=$rc7a" >&2
		fail=1
	fi

	# 7b: Multi-profile WITH {SIZE} where generator echoes wrong .size must fail.
	set +e
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64,1500" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out7b.json" \
		--quiet >/dev/null 2>"$tmp/err7b.txt"
	local rc7b=$?
	set -e
	if [ "$rc7b" -ne 0 ] && [ ! -f "$tmp/out7b.json" ] && grep -q "generator reported size '64' for requested profile '1500'" "$tmp/err7b.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND01 mismatched generator .size rejected" "$rc7b"
	else
		echo "FAIL  ND01 mismatched generator .size not rejected: rc=$rc7b" >&2
		fail=1
	fi

	# 7c: Single-profile matching fixed-64 generator (without {SIZE}) passes.
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out7c.json" \
		--quiet
	if jq -e '.results | length == 1 and .[0].profile == "64"' "$tmp/out7c.json" >/dev/null; then
		printf "PASS  %-42s ok\n" "ND01 matching fixed-64 single-profile ok"
	else
		echo "FAIL  ND01 matching fixed-64 single-profile failed" >&2
		fail=1
	fi

	# 7d: Single-profile 1500 with fixed-64 generator echoing size=64 must fail.
	set +e
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "1500" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out7d.json" \
		--quiet >/dev/null 2>"$tmp/err7d.txt"
	local rc7d=$?
	set -e
	if [ "$rc7d" -ne 0 ] && [ ! -f "$tmp/out7d.json" ] && grep -q "generator reported size '64' for requested profile '1500'" "$tmp/err7d.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND01 single-profile size mismatch rejected" "$rc7d"
	else
		echo "FAIL  ND01 single-profile size mismatch not rejected: rc=$rc7d" >&2
		fail=1
	fi

	# Test 8 (#19788 / ND02): PDR ceiling with tolerated loss is NOT lossless.
	cat >"$tmp/pdr_loss_sink.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
drop=$1; shift
for _ in $(seq 1 250); do
	[ -f "$state_dir/probe" ] && break
	sleep 0.02
done
[ -f "$state_dir/probe" ] || { echo "sink stub timed out waiting for probe" >&2; exit 1; }
read -r _size pps < "$state_dir/probe"
rm -f "$state_dir/probe"
valid=$((pps - drop))
printf '{"recvPackets":%d,"validPackets":%d,"dup":0,"corrupt":0,"reorder":0,"loss":%d,"latency":{"count":%d,"negative":0,"p50Ns":10000,"p99Ns":20000,"p999Ns":30000}}\n' \
	"$valid" "$valid" "$drop" "$valid"
EOF
	chmod +x "$tmp/pdr_loss_sink.sh"

	"$self" \
		--sink "$tmp/pdr_loss_sink.sh $tmp 1 -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0.1" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out8a.json" \
		--md-out "$tmp/out8a.md" \
		--quiet
	if jq -e '.results[0] | .ceiling_met == true and .lossless_ceiling == false and .best_loss_pct == 0.1' "$tmp/out8a.json" >/dev/null \
		&& grep -q "| tolerated-loss-ceiling |" "$tmp/out8a.md" \
		&& ! grep -q "lossless-ceiling" "$tmp/out8a.md"; then
		printf "PASS  %-42s tolerated-loss-ceiling\n" "ND02 PDR 999/1000 not marked lossless"
	else
		echo "FAIL  ND02 PDR 999/1000 wrongly marked lossless" >&2
		fail=1
	fi

	# Control: 1000/1000 at 0.1% PDR target IS genuinely lossless.
	"$self" \
		--sink "$tmp/pdr_loss_sink.sh $tmp 0 -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0.1" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out8b.json" \
		--md-out "$tmp/out8b.md" \
		--quiet
	if jq -e '.results[0] | .ceiling_met == true and .lossless_ceiling == true and .best_loss_pct == 0' "$tmp/out8b.json" >/dev/null \
		&& grep -q "| lossless-ceiling |" "$tmp/out8b.md"; then
		printf "PASS  %-42s lossless-ceiling\n" "ND02 PDR 1000/1000 remains lossless"
	else
		echo "FAIL  ND02 PDR 1000/1000 control failed" >&2
		fail=1
	fi

	# Test 9 (#19789 / ND03): exhausted search without convergence must NOT report converged.
	"$self" \
		--sink "$tmp/pdr_loss_sink.sh $tmp 500 -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out9a.json" \
		--md-out "$tmp/out9a.md" \
		--quiet
	if jq -e '.results[0] | .converged == false and .has_passing_probe == false and .stop_reason == "iteration-limit" and .final_lo_pps == 0 and .final_hi_pps == 1000' "$tmp/out9a.json" >/dev/null \
		&& grep -q "| iteration-limit |" "$tmp/out9a.md" \
		&& ! grep -q "| converged |" "$tmp/out9a.md"; then
		printf "PASS  %-42s iteration-limit [0..1000]\n" "ND03 1-iter lossy ceiling not converged"
	else
		echo "FAIL  ND03 1-iter lossy ceiling wrongly reported converged" >&2
		fail=1
	fi

	# 9b: Iteration exhaustion with a passing probe but unreached precision is also iteration-limit.
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000000 \
		--precision 2 \
		--max-iterations 2 \
		--settle 0 \
		--json-out "$tmp/out9b.json" \
		--md-out "$tmp/out9b.md" \
		--quiet
	if jq -e '.results[0] | .converged == false and .has_passing_probe == true and .stop_reason == "iteration-limit" and .final_lo_pps == 500000 and .final_hi_pps == 1000000' "$tmp/out9b.json" >/dev/null \
		&& grep -q "| iteration-limit |" "$tmp/out9b.md"; then
		printf "PASS  %-42s iteration-limit [500k..1M]\n" "ND03 unreached precision not converged"
	else
		echo "FAIL  ND03 unreached precision wrongly reported converged" >&2
		fail=1
	fi

	# 9c: Control — genuinely converged search in Test 1 reports converged=true.
	if jq -e '.results[] | select(.profile=="64" and .tolerance_pct==0) | .converged == true and .has_passing_probe == true and .stop_reason == "converged"' "$tmp/out1.json" >/dev/null; then
		printf "PASS  %-42s converged=true\n" "ND03 converged control reports converged"
	else
		echo "FAIL  ND03 converged control did not report converged" >&2
		fail=1
	fi

	# 9d: Iteration exhaustion with gen-limited ceiling reports iteration-limit (not generator-bound).
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 2000000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out9d.json" \
		--md-out "$tmp/out9d.md" \
		--quiet
	if jq -e '.results[0] | .converged == false and .generator_bound == true and .stop_reason == "iteration-limit" and .final_lo_pps == 0 and .final_hi_pps == 1200000' "$tmp/out9d.json" >/dev/null \
		&& grep -q "| iteration-limit |" "$tmp/out9d.md"; then
		printf "PASS  %-42s iteration-limit [0..1.2M]\n" "ND03 1-iter gen-limited is iteration-limit"
	else
		echo "FAIL  ND03 1-iter gen-limited mislabeled stop_reason" >&2
		fail=1
	fi

	# Test 10 (#19790 / ND04): requested setpoint vs achieved rate separation.
	cat >"$tmp/shortfall_gen.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
seq_file=$1; shift
pps=0
while [ $# -gt 0 ]; do
	case $1 in
		-pps) pps=$2; shift 2 ;;
		*)    shift ;;
	esac
done
idx=0
[ -f "$state_dir/call_idx" ] && idx=$(cat "$state_dir/call_idx")
idx=$((idx + 1))
echo "$idx" > "$state_dir/call_idx"
sent=$(sed -n "${idx}p" "$seq_file")
[ -n "$sent" ] || sent=$pps
echo "64 ${sent}" > "$state_dir/probe.tmp" && mv "$state_dir/probe.tmp" "$state_dir/probe"
printf '{"size":"64","sentPackets":%s,"seconds":1}\n' "$sent"
EOF
	chmod +x "$tmp/shortfall_gen.sh"

	# 10a: 951/1000 within 5% gen-tolerance -> requested=1000, achieved=951, rate_pps=951.
	printf '951\n' > "$tmp/seq10a.txt"
	rm -f "$tmp/call_idx"
	"$self" \
		--sink "$tmp/pdr_loss_sink.sh $tmp 0 -json" \
		--gen  "$tmp/shortfall_gen.sh $tmp $tmp/seq10a.txt -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out10a.json" \
		--md-out "$tmp/out10a.md" \
		--quiet
	if jq -e '.results[0] | .requested_rate_pps == 1000 and .achieved_rate_pps == 951 and .rate_pps == 951' "$tmp/out10a.json" >/dev/null \
		&& grep -q "| 1000 | 951 |" "$tmp/out10a.md"; then
		printf "PASS  %-42s req=1000 achieved=951\n" "ND04 shortfall exposes req vs achieved"
	else
		echo "FAIL  ND04 shortfall misreported requested as achieved" >&2
		fail=1
	fi

	# 10b: --repeat 3 with 980, 951, 990 reports conservative min achieved=951.
	printf '980\n951\n990\n' > "$tmp/seq10b.txt"
	rm -f "$tmp/call_idx"
	"$self" \
		--sink "$tmp/pdr_loss_sink.sh $tmp 0 -json" \
		--gen  "$tmp/shortfall_gen.sh $tmp $tmp/seq10b.txt -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--repeat 3 \
		--settle 0 \
		--json-out "$tmp/out10b.json" \
		--quiet
	if jq -e '.results[0] | .requested_rate_pps == 1000 and .achieved_rate_pps == 951 and .rate_pps == 951' "$tmp/out10b.json" >/dev/null; then
		printf "PASS  %-42s req=1000 min_achieved=951\n" "ND04 repeat uses conservative achieved"
	else
		echo "FAIL  ND04 repeat did not use conservative min achieved" >&2
		fail=1
	fi

	# 10c: Full-rate control (1000/1000) reports 1000 for both.
	printf '1000\n' > "$tmp/seq10c.txt"
	rm -f "$tmp/call_idx"
	"$self" \
		--sink "$tmp/pdr_loss_sink.sh $tmp 0 -json" \
		--gen  "$tmp/shortfall_gen.sh $tmp $tmp/seq10c.txt -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out10c.json" \
		--quiet
	if jq -e '.results[0] | .requested_rate_pps == 1000 and .achieved_rate_pps == 1000 and .rate_pps == 1000' "$tmp/out10c.json" >/dev/null; then
		printf "PASS  %-42s req=1000 achieved=1000\n" "ND04 full-rate control matches both"
	else
		echo "FAIL  ND04 full-rate control failed" >&2
		fail=1
	fi

	# Test 11 (#19791 / ND05): unique_valid > sent rejected as invalid measurement.
	cat >"$tmp/custom_sink.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
payload=$1; shift
for _ in $(seq 1 250); do
	[ -f "$state_dir/probe" ] && break
	sleep 0.02
done
[ -f "$state_dir/probe" ] || { echo "custom_sink timed out waiting for probe" >&2; exit 1; }
rm -f "$state_dir/probe"
printf '%s\n' "$payload"
EOF
	chmod +x "$tmp/custom_sink.sh"

	# 11a: 1005 unique valid receptions for 1000 sends MUST fail non-zero.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1005,\"validPackets\":1005,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1005,\"negative\":0,\"p50Ns\":10000,\"p99Ns\":20000,\"p999Ns\":30000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out11a.json" \
		--quiet >/dev/null 2>"$tmp/err11a.txt"
	local rc11a=$?
	set -e
	if [ "$rc11a" -ne 0 ] && [ ! -f "$tmp/out11a.json" ] && grep -q "unique_valid" "$tmp/err11a.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND05 excess unique receptions rejected" "$rc11a"
	else
		echo "FAIL  ND05 excess unique receptions accepted: rc=$rc11a" >&2
		fail=1
	fi

	# 11b: dup > validPackets MUST fail non-zero.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":1001,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":10000,\"p99Ns\":20000,\"p999Ns\":30000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out11b.json" \
		--quiet >/dev/null 2>"$tmp/err11b.txt"
	local rc11b=$?
	set -e
	if [ "$rc11b" -ne 0 ] && [ ! -f "$tmp/out11b.json" ] && grep -q "dup (" "$tmp/err11b.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND05 dup > validPackets rejected" "$rc11b"
	else
		echo "FAIL  ND05 dup > validPackets accepted: rc=$rc11b" >&2
		fail=1
	fi

	# 11c: Duplicate-adjusted exact control (1001 valid, 1 dup => 1000 unique == 1000 sent).
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1001,\"validPackets\":1001,\"dup\":1,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1001,\"negative\":0,\"p50Ns\":10000,\"p99Ns\":20000,\"p999Ns\":30000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out11c.json" \
		--quiet
	if jq -e '.results[0] | .lossless_ceiling == true and .best_loss_pct == 0 and .rate_pps == 1000' "$tmp/out11c.json" >/dev/null; then
		printf "PASS  %-42s 1001-1=1000 clean\n" "ND05 duplicate-adjusted exact control ok"
	else
		echo "FAIL  ND05 duplicate-adjusted exact control failed" >&2
		fail=1
	fi

	# Test 12 (#19792 / ND06): fallback counting must exclude foreign packets.
	# 12a: Compatibility sink omitting validPackets with foreign=1000 => 0 valid (100% loss).
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"foreign\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":0,\"negative\":0,\"p50Ns\":0,\"p99Ns\":0,\"p999Ns\":0}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out12a.json" \
		--quiet
	if jq -e '.results[0] | .has_passing_probe == false and .lossless_ceiling == false and .probes[0].validPackets == 0 and .probes[0].verdict == "lossy"' "$tmp/out12a.json" >/dev/null; then
		printf "PASS  %-42s valid=0 verdict=lossy\n" "ND06 fallback excludes .foreign packets"
	else
		echo "FAIL  ND06 fallback credited .foreign packets as delivered" >&2
		fail=1
	fi

	# 12b: Compatibility sink using .foreignPackets alias also excluded.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"foreignPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out12b.json" \
		--quiet
	if jq -e '.results[0] | .has_passing_probe == false and .probes[0].validPackets == 0 and .probes[0].verdict == "lossy"' "$tmp/out12b.json" >/dev/null; then
		printf "PASS  %-42s valid=0 verdict=lossy\n" "ND06 fallback excludes .foreignPackets"
	else
		echo "FAIL  ND06 fallback credited .foreignPackets as delivered" >&2
		fail=1
	fi

	# 12c: Impossible fallback accounting (corrupt + foreign > recvPackets) rejected non-zero.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":500,\"foreign\":400,\"corrupt\":200,\"dup\":0,\"reorder\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out12c.json" \
		--quiet >/dev/null 2>"$tmp/err12c.txt"
	local rc12c=$?
	set -e
	if [ "$rc12c" -ne 0 ] && [ ! -f "$tmp/out12c.json" ] && grep -q "invalid sink accounting" "$tmp/err12c.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND06 negative fallback valid rejected" "$rc12c"
	else
		echo "FAIL  ND06 negative fallback valid not rejected: rc=$rc12c" >&2
		fail=1
	fi

	# 12d: Consistent legacy sink (recvPackets=1000, foreign=0, corrupt=0) remains usable.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"foreign\":0,\"corrupt\":0,\"dup\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":10000,\"p99Ns\":20000,\"p999Ns\":30000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out12d.json" \
		--quiet
	if jq -e '.results[0] | .lossless_ceiling == true and .probes[0].validPackets == 1000' "$tmp/out12d.json" >/dev/null; then
		printf "PASS  %-42s valid=1000 lossless\n" "ND06 consistent legacy sink still passes"
	else
		echo "FAIL  ND06 consistent legacy sink control failed" >&2
		fail=1
	fi

	# 12e: Sink omitting BOTH validPackets and recvPackets must fail closed.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out12e.json" \
		--quiet >/dev/null 2>"$tmp/err12e.txt"
	local rc12e=$?
	set -e
	if [ "$rc12e" -ne 0 ] && [ ! -f "$tmp/out12e.json" ] && grep -q "missing validPackets and recvPackets" "$tmp/err12e.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND06 missing valid+recvPackets rejected" "$rc12e"
	else
		echo "FAIL  ND06 missing valid+recvPackets not rejected: rc=$rc12e" >&2
		fail=1
	fi

	# Test 13 (#19793 / ND07): unmeasurable/skewed latency never reported as measured 0 ns.
	# 13a: Omitted .latency object => null percentiles & unavailable in Markdown and CSV.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13a.json" \
		--md-out "$tmp/out13a.md" \
		--csv "$tmp/out13a.csv" \
		--quiet
	if jq -e '.results[0] | .latency_available == false and .latency_skewed == false and .latency_samples == 0 and .latency_negative == 0 and .latency_p50_ns == null and .latency_p99_ns == null and .latency_p999_ns == null' "$tmp/out13a.json" >/dev/null \
		&& grep -q "| unavailable | unavailable | unavailable |" "$tmp/out13a.md" \
		&& grep -q ",unavailable,unavailable,unavailable," "$tmp/out13a.csv"; then
		printf "PASS  %-42s null / unavailable (MD+CSV)\n" "ND07 omitted latency is unavailable"
	else
		echo "FAIL  ND07 omitted latency misreported as 0 ns" >&2
		fail=1
	fi

	# 13b: Native timestamp-disabled sink (count=0, negative=0, p*Ns=0) => unavailable.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":0,\"negative\":0,\"p50Ns\":0,\"p99Ns\":0,\"p999Ns\":0}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13b.json" \
		--md-out "$tmp/out13b.md" \
		--quiet
	if jq -e '.results[0] | .latency_available == false and .latency_skewed == false and .latency_p50_ns == null and .latency_p99_ns == null and .latency_p999_ns == null' "$tmp/out13b.json" >/dev/null \
		&& grep -q "| unavailable | unavailable | unavailable |" "$tmp/out13b.md"; then
		printf "PASS  %-42s null / unavailable\n" "ND07 unstamped count=0 is unavailable"
	else
		echo "FAIL  ND07 unstamped count=0 misreported as 0 ns" >&2
		fail=1
	fi

	# 13c: Native all-negative clock-skew sink (count=1000, negative=1000) => unavailable + skewed.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":1000,\"p50Ns\":0,\"p99Ns\":0,\"p999Ns\":0}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13c.json" \
		--md-out "$tmp/out13c.md" \
		--quiet
	if jq -e '.results[0] | .latency_available == false and .latency_skewed == true and .latency_samples == 1000 and .latency_negative == 1000 and .latency_p50_ns == null and .latency_p99_ns == null and .latency_p999_ns == null' "$tmp/out13c.json" >/dev/null \
		&& grep -q "| unavailable (skewed) |" "$tmp/out13c.md"; then
		printf "PASS  %-42s null / unavailable (skewed)\n" "ND07 all-negative skew is unavailable"
	else
		echo "FAIL  ND07 all-negative skew misreported as 0 ns" >&2
		fail=1
	fi

	# 13d: Partially skewed sink surfaces skew while retaining numeric percentiles.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":5,\"p50Ns\":12000,\"p99Ns\":28000,\"p999Ns\":45000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13d.json" \
		--md-out "$tmp/out13d.md" \
		--quiet
	if jq -e '.results[0] | .latency_available == true and .latency_skewed == true and .latency_samples == 1000 and .latency_negative == 5 and .latency_p50_ns == 12000 and .latency_p99_ns == 28000 and .latency_p999_ns == 45000' "$tmp/out13d.json" >/dev/null \
		&& grep -q "| 12000 (skewed) |" "$tmp/out13d.md"; then
		printf "PASS  %-42s 12000 (skewed)\n" "ND07 partial skew surfaced explicitly"
	else
		echo "FAIL  ND07 partial skew check failed" >&2
		fail=1
	fi

	# 13e: Populated non-negative control retains numeric percentiles and skewed=false.
	if jq -e '.results[0] | .latency_available == true and .latency_skewed == false and .latency_samples == 1000 and .latency_negative == 0 and .latency_p50_ns == 10000 and .latency_p99_ns == 20000 and .latency_p999_ns == 30000' "$tmp/out8b.json" >/dev/null; then
		printf "PASS  %-42s 10000/20000/30000 ok\n" "ND07 healthy latency control preserved"
	else
		echo "FAIL  ND07 healthy latency control failed" >&2
		fail=1
	fi

	# 13f: null or negative raw percentiles never become measured 0 ns.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":null,\"p99Ns\":20000,\"p999Ns\":30000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13f_null.json" \
		--quiet
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":-500,\"p99Ns\":20000,\"p999Ns\":30000}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13f_neg.json" \
		--quiet
	if jq -e '.results[0] | .latency_available == false and .latency_p50_ns == null' "$tmp/out13f_null.json" >/dev/null \
		&& jq -e '.results[0] | .latency_available == false and .latency_skewed == true and .latency_negative > 0 and .latency_p50_ns == null' "$tmp/out13f_neg.json" >/dev/null; then
		printf "PASS  %-42s null & negative rejected\n" "ND07 null/negative percentiles unavailable"
	else
		echo "FAIL  ND07 null/negative percentile check failed" >&2
		fail=1
	fi

	# 13g: --repeat 2 preserves skew/negative count and unavailable latency across tied clean trials.
	cat >"$tmp/seq_sink.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
seq_file=$1; shift
for _ in $(seq 1 250); do
	[ -f "$state_dir/probe" ] && break
	sleep 0.02
done
[ -f "$state_dir/probe" ] || { echo "seq_sink timed out waiting for probe" >&2; exit 1; }
rm -f "$state_dir/probe"
idx=0
[ -f "$state_dir/sink_idx" ] && idx=$(cat "$state_dir/sink_idx")
idx=$((idx + 1))
echo "$idx" > "$state_dir/sink_idx"
sed -n "${idx}p" "$seq_file"
EOF
	chmod +x "$tmp/seq_sink.sh"
	cat >"$tmp/seq13g.jsonl" <<'EOF'
{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"reorder":0,"loss":0,"latency":{"count":1000,"negative":1000,"p50Ns":0,"p99Ns":0,"p999Ns":0}}
{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"reorder":0,"loss":0,"latency":{"count":1000,"negative":0,"p50Ns":10000,"p99Ns":20000,"p999Ns":30000}}
EOF
	rm -f "$tmp/sink_idx"
	"$self" \
		--sink "$tmp/seq_sink.sh $tmp $tmp/seq13g.jsonl -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--repeat 2 \
		--settle 0 \
		--json-out "$tmp/out13g.json" \
		--quiet
	if jq -e '.results[0] | .latency_available == false and .latency_skewed == true and .latency_negative == 1000 and .latency_p50_ns == null' "$tmp/out13g.json" >/dev/null; then
		printf "PASS  %-42s skew+unavail preserved\n" "ND07 repeat preserves skew & unavailable"
	else
		echo "FAIL  ND07 repeat overwrote skew or unavailable latency" >&2
		fail=1
	fi

	# 13h: Non-object JSON and non-numeric counters fail closed.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"validPackets\":\"1000\"}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13h1.json" \
		--quiet >/dev/null 2>"$tmp/err13h1.txt"
	local rc13h1=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '[]' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--settle 0 \
		--json-out "$tmp/out13h2.json" \
		--quiet >/dev/null 2>"$tmp/err13h2.txt"
	local rc13h2=$?
	set -e
	if [ "$rc13h1" -ne 0 ] && [ "$rc13h2" -ne 0 ] && grep -q "non-numeric" "$tmp/err13h1.txt" && grep -q "invalid JSON object" "$tmp/err13h2.txt"; then
		printf "PASS  %-42s rc=%d/%d\n" "ND06/07 bad JSON types fail closed" "$rc13h1" "$rc13h2"
	else
		echo "FAIL  ND06/07 bad JSON types not rejected: rc=$rc13h1/$rc13h2" >&2
		fail=1
	fi

	# 13i: --repeat 2 with corrupt-only second trial (lossPct=0, corrupt=1) marks rate lossy.
	cat >"$tmp/seq13i.jsonl" <<'EOF'
{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"reorder":0,"loss":0,"latency":{"count":1000,"negative":0,"p50Ns":10000,"p99Ns":20000,"p999Ns":30000}}
{"recvPackets":1001,"validPackets":1000,"dup":0,"corrupt":1,"reorder":0,"loss":0,"latency":{"count":1000,"negative":0,"p50Ns":15000,"p99Ns":25000,"p999Ns":35000}}
EOF
	rm -f "$tmp/sink_idx"
	"$self" \
		--sink "$tmp/seq_sink.sh $tmp $tmp/seq13i.jsonl -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--max-iterations 1 \
		--repeat 2 \
		--settle 0 \
		--json-out "$tmp/out13i.json" \
		--quiet
	if jq -e '.results[0] | .has_passing_probe == false and .ceiling_met == false and .probes[1].verdict == "lossy"' "$tmp/out13i.json" >/dev/null; then
		printf "PASS  %-42s corrupt trial forces lossy\n" "ND07 repeat corrupt-only trial caught"
	else
		echo "FAIL  ND07 repeat corrupt-only trial not caught" >&2
		fail=1
	fi

	# Test 14 (#19794 / ND08): empty benchmark selections must fail non-zero.
	set +e
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "" \
		--targets "0" \
		--max 1000 \
		--settle 0 \
		--json-out "$tmp/out14a.json" \
		--md-out "$tmp/out14a.md" \
		--quiet >/dev/null 2>"$tmp/err14a.txt"
	local rc14a=$?
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "" \
		--max 1000 \
		--settle 0 \
		--json-out "$tmp/out14b.json" \
		--md-out "$tmp/out14b.md" \
		--quiet >/dev/null 2>"$tmp/err14b.txt"
	local rc14b=$?
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64," \
		--targets "0" \
		--max 1000 \
		--settle 0 \
		--json-out "$tmp/out14c.json" \
		--quiet >/dev/null 2>"$tmp/err14c.txt"
	local rc14c=$?
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0," \
		--max 1000 \
		--settle 0 \
		--json-out "$tmp/out14d.json" \
		--quiet >/dev/null 2>"$tmp/err14d.txt"
	local rc14d=$?
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles $'64\n1500' \
		--targets "0" \
		--max 1000 \
		--settle 0 \
		--quiet >/dev/null 2>"$tmp/err14e1.txt"
	local rc14e1=$?
	"$self" \
		--sink "$tmp/sink.sh $tmp -json" \
		--gen  "$tmp/gen.sh $tmp -size {SIZE} -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--repeat 08 \
		--settle 0 \
		--quiet >/dev/null 2>"$tmp/err14e2.txt"
	local rc14e2=$?
	set -e
	if [ "$rc14a" -ne 0 ] && [ ! -f "$tmp/out14a.json" ] && [ ! -f "$tmp/out14a.md" ] && grep -q -- "--profiles must not be empty" "$tmp/err14a.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND08 empty --profiles rejected" "$rc14a"
	else
		echo "FAIL  ND08 empty --profiles not rejected: rc=$rc14a" >&2
		fail=1
	fi
	if [ "$rc14b" -ne 0 ] && [ ! -f "$tmp/out14b.json" ] && [ ! -f "$tmp/out14b.md" ] && grep -q -- "--targets must not be empty" "$tmp/err14b.txt"; then
		printf "PASS  %-42s rc=%d\n" "ND08 empty --targets rejected" "$rc14b"
	else
		echo "FAIL  ND08 empty --targets not rejected: rc=$rc14b" >&2
		fail=1
	fi
	if [ "$rc14c" -ne 0 ] && [ "$rc14d" -ne 0 ] && [ ! -f "$tmp/out14c.json" ] && [ ! -f "$tmp/out14d.json" ] \
		&& grep -q "empty trailing token" "$tmp/err14c.txt" && grep -q "empty trailing token" "$tmp/err14d.txt"; then
		printf "PASS  %-42s rc=%d/%d\n" "ND08 trailing-comma selections rejected" "$rc14c" "$rc14d"
	else
		echo "FAIL  ND08 trailing-comma selections not rejected: rc=$rc14c/$rc14d" >&2
		fail=1
	fi
	if [ "$rc14e1" -ne 0 ] && [ "$rc14e2" -ne 0 ] && grep -q "newlines" "$tmp/err14e1.txt" && grep -q "base-10 integer" "$tmp/err14e2.txt"; then
		printf "PASS  %-42s rc=%d/%d\n" "ND08 newline & octal arg guards rejected" "$rc14e1" "$rc14e2"
	else
		echo "FAIL  ND08 newline or octal arg not rejected: rc=$rc14e1/$rc14e2" >&2
		fail=1
	fi
	if jq -e '(.results | length) == 4 and all(.results[]; (.probes | length) >= 1)' "$tmp/out1.json" >/dev/null; then
		printf "PASS  %-42s 4 results, all probed\n" "ND08 2x2 sweep cardinality verified"
	else
		echo "FAIL  ND08 2x2 sweep cardinality check failed" >&2
		fail=1
	fi

	# Test 15: SIGTERM terminates ndr-bench and tears down sink grandchild process group.
	mkdir -p "$tmp/t15"
	cat >"$tmp/hang_sink.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
sleep 30 &
child_pid=$!
echo "$child_pid" > "$state_dir/child.pid.tmp" && mv "$state_dir/child.pid.tmp" "$state_dir/child.pid"
wait "$child_pid"
EOF
	chmod +x "$tmp/hang_sink.sh"
	"$self" \
		--sink "$tmp/hang_sink.sh $tmp/t15 -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp/t15 -pps {PPS} -json" \
		--profiles "64" \
		--targets "0" \
		--max 1000 \
		--settle 30 \
		--quiet >/dev/null 2>&1 &
	local bench_pid=$!
	local _t15
	for _t15 in $(seq 1 100); do
		[ -f "$tmp/t15/child.pid" ] && break
		sleep 0.02
	done
	local grand_pid=""
	[ -f "$tmp/t15/child.pid" ] && grand_pid=$(cat "$tmp/t15/child.pid")
	kill -TERM "$bench_pid" 2>/dev/null || true
	set +e
	wait "$bench_pid" 2>/dev/null
	local rc15=$?
	set -e
	sleep 0.1
	if [ "$rc15" -ne 0 ] && [ -n "$grand_pid" ] && ! kill -0 "$grand_pid" 2>/dev/null; then
		printf "PASS  %-42s rc=%d grandchild reaped\n" "SIGTERM exits cleanly & reaps sink pgrp" "$rc15"
	else
		[ -n "$grand_pid" ] && kill -KILL "$grand_pid" 2>/dev/null || true
		echo "FAIL  SIGTERM did not terminate or reap grandchild (rc=$rc15 grand=$grand_pid)" >&2
		fail=1
	fi

	# Helper for custom generator payloads (writes probe file for sink synchronization).
	cat >"$tmp/custom_gen.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
payload=$1; shift
pps=0
while [ $# -gt 0 ]; do
	case $1 in
		-pps) pps=$2; shift 2 ;;
		*)    shift ;;
	esac
done
echo "64 ${pps}" > "$state_dir/probe.tmp" && mv "$state_dir/probe.tmp" "$state_dir/probe"
printf '%s\n' "$payload"
EOF
	chmod +x "$tmp/custom_gen.sh"

	# Test 16 (#19823 / A25): empty generator report, zero-work trial, and --gen-tolerance >= 100 rejected.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":0,\"validPackets\":0}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --gen-tolerance 100 --settle 0 \
		--json-out "$tmp/out16a.json" --quiet >/dev/null 2>"$tmp/err16a.txt"
	local rc16a=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":0,\"validPackets\":0}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --gen-tolerance 99 --settle 0 \
		--json-out "$tmp/out16b.json" --quiet >/dev/null 2>"$tmp/err16b.txt"
	local rc16b=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":0,\"validPackets\":0}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":0,\"seconds\":1}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --gen-tolerance 99 --settle 0 \
		--json-out "$tmp/out16c.json" --quiet >/dev/null 2>"$tmp/err16c.txt"
	local rc16c=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":1000,\"seconds\":0}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out16d.json" --quiet >/dev/null 2>"$tmp/err16d.txt"
	local rc16d=$?
	set -e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"reorder\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":100,\"p99Ns\":110,\"p999Ns\":115}}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":1000,\"seconds\":1}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out16e.json" --quiet
	if [ "$rc16a" -ne 0 ] && [ ! -f "$tmp/out16a.json" ] && grep -q -- "--gen-tolerance must be < 100" "$tmp/err16a.txt" \
		&& [ "$rc16b" -ne 0 ] && [ ! -f "$tmp/out16b.json" ] && grep -q "missing required sentPackets or seconds" "$tmp/err16b.txt" \
		&& [ "$rc16c" -ne 0 ] && [ ! -f "$tmp/out16c.json" ] && grep -q "zero offered work" "$tmp/err16c.txt" \
		&& [ "$rc16d" -ne 0 ] && [ ! -f "$tmp/out16d.json" ] && grep -q "non-positive seconds" "$tmp/err16d.txt" \
		&& jq -e '.results[0] | .lossless_ceiling == true and .achieved_rate_pps == 1000 and .latency_p50_ns == 100 and .latency_p99_ns == 110 and .latency_p999_ns == 115' "$tmp/out16e.json" >/dev/null; then
		printf "PASS  %-42s rc=%d/%d/%d/%d ctrl=ok\n" "A25 empty/zero-work gen & gtol=100 blocked" "$rc16a" "$rc16b" "$rc16c" "$rc16d"
	else
		echo "FAIL  A25 empty/zero-work gen check failed: rc=$rc16a/$rc16b/$rc16c/$rc16d" >&2
		fail=1
	fi

	# Test 17 (#19824 / A26): validPackets + corrupt + foreign <= recvPackets conservation.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":3,\"foreign\":2,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out17a.json" --quiet >/dev/null 2>"$tmp/err17a.txt"
	local rc17a=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1002,\"foreign\":2,\"foreignPackets\":3,\"validPackets\":1000}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out17d.json" --quiet >/dev/null 2>"$tmp/err17d.txt"
	local rc17d=$?
	set -e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1002,\"foreign\":2,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out17b.json" --quiet
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out17c.json" --quiet
	if [ "$rc17a" -ne 0 ] && [ ! -f "$tmp/out17a.json" ] && grep -q "invalid sink accounting" "$tmp/err17a.txt" \
		&& [ "$rc17d" -ne 0 ] && [ ! -f "$tmp/out17d.json" ] && grep -q "conflicting foreign" "$tmp/err17d.txt" \
		&& jq -e '.results[0] | .lossless_ceiling == true and .probes[0].validPackets == 1000' "$tmp/out17b.json" >/dev/null \
		&& jq -e '.results[0] | .lossless_ceiling == true and .probes[0].validPackets == 1000' "$tmp/out17c.json" >/dev/null; then
		printf "PASS  %-42s bad=%d/%d dual+valid-only=ok\n" "A26 sink recv conservation enforced" "$rc17a" "$rc17d"
	else
		echo "FAIL  A26 sink recv conservation check failed: rc=$rc17a/$rc17d" >&2
		fail=1
	fi

	# Test 18 (#19825 / A27): fractional packet & sample counters rejected; fractional seconds accepted.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":999.6,\"seconds\":1}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out18a.json" --quiet >/dev/null 2>"$tmp/err18a.txt"
	local rc18a=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":999.6}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out18b.json" --quiet >/dev/null 2>"$tmp/err18b.txt"
	local rc18b=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0.5}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out18c.json" --quiet >/dev/null 2>"$tmp/err18c.txt"
	local rc18c=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"latency\":{\"count\":999.5,\"negative\":0,\"p50Ns\":100,\"p99Ns\":200,\"p999Ns\":300}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out18d.json" --quiet >/dev/null 2>"$tmp/err18d.txt"
	local rc18d=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":999.6,\"dup\":0,\"corrupt\":0,\"loss\":0}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out18f.json" --quiet >/dev/null 2>"$tmp/err18f.txt"
	local rc18f=$?
	set -e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":500,\"validPackets\":500,\"dup\":0,\"corrupt\":0,\"loss\":0,\"latency\":{\"count\":500,\"negative\":0,\"p50Ns\":100,\"p99Ns\":200,\"p999Ns\":300}}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":500,\"seconds\":0.5}' -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out18e.json" --quiet
	if [ "$rc18a" -ne 0 ] && [ "$rc18b" -ne 0 ] && [ "$rc18c" -ne 0 ] && [ "$rc18d" -ne 0 ] && [ "$rc18f" -ne 0 ] \
		&& grep -q "non-integer" "$tmp/err18a.txt" && grep -q "non-integer" "$tmp/err18b.txt" \
		&& grep -q "non-integer" "$tmp/err18c.txt" && grep -q "non-integer" "$tmp/err18d.txt" && grep -q "non-integer" "$tmp/err18f.txt" \
		&& jq -e '.results[0] | .lossless_ceiling == true and .achieved_rate_pps == 1000 and .probes[0].sentPackets == 500' "$tmp/out18e.json" >/dev/null; then
		printf "PASS  %-42s frac=%d/%d/%d/%d/%d secs=0.5 ok\n" "A27 fractional packet/sample counts blocked" "$rc18a" "$rc18b" "$rc18c" "$rc18d" "$rc18f"
	else
		echo "FAIL  A27 fractional counter validation failed: rc=$rc18a/$rc18b/$rc18c/$rc18d/$rc18f" >&2
		fail=1
	fi

	# Test 19 (#19826 / A28): multiple JSON objects in stream rejected; pretty-printed single object accepted.
	cat >"$tmp/multi_sink.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
mode=$1; shift
for _ in $(seq 1 250); do
	[ -f "$state_dir/probe" ] && break
	sleep 0.02
done
[ -f "$state_dir/probe" ] || exit 1
rm -f "$state_dir/probe"
case "$mode" in
	a)
		printf '{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"loss":0}\n'
		printf '{"recvPackets":0,"validPackets":0,"dup":0,"corrupt":0,"loss":1000}\n'
		;;
	b)
		printf '{"recvPackets":0,"validPackets":0,"dup":0,"corrupt":0,"loss":1000}\n'
		printf '{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"loss":0}\n'
		;;
	pretty)
		cat <<'JSON'
{
  "recvPackets": 1000,
  "validPackets": 1000,
  "dup": 0,
  "corrupt": 0,
  "loss": 0,
  "latency": {
    "count": 1000,
    "negative": 0,
    "p50Ns": 100,
    "p99Ns": 200,
    "p999Ns": 300
  }
}
JSON
		;;
esac
EOF
	cat >"$tmp/multi_gen.sh" <<'EOF'
#!/usr/bin/env bash
state_dir=$1; shift
mode=$1; shift
echo "64 1000" > "$state_dir/probe.tmp" && mv "$state_dir/probe.tmp" "$state_dir/probe"
case "$mode" in
	two)
		printf '{"sentPackets":1000,"seconds":1}\n{"sentPackets":500,"seconds":1}\n'
		;;
	pretty)
		cat <<'JSON'
{
  "size": "64",
  "sentPackets": 1000,
  "seconds": 1
}
JSON
		;;
esac
EOF
	chmod +x "$tmp/multi_sink.sh" "$tmp/multi_gen.sh"
	set +e
	"$self" \
		--sink "$tmp/multi_sink.sh $tmp a -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out19a.json" --quiet >/dev/null 2>"$tmp/err19a.txt"
	local rc19a=$?
	"$self" \
		--sink "$tmp/multi_sink.sh $tmp b -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out19b.json" --quiet >/dev/null 2>"$tmp/err19b.txt"
	local rc19b=$?
	"$self" \
		--sink "$tmp/multi_sink.sh $tmp pretty -json" \
		--gen  "$tmp/multi_gen.sh $tmp two -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out19c.json" --quiet >/dev/null 2>"$tmp/err19c.txt"
	local rc19c=$?
	set -e
	"$self" \
		--sink "$tmp/multi_sink.sh $tmp pretty -json" \
		--gen  "$tmp/multi_gen.sh $tmp pretty -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out19d.json" --quiet
	if [ "$rc19a" -ne 0 ] && [ "$rc19b" -ne 0 ] && [ "$rc19c" -ne 0 ] \
		&& [ ! -f "$tmp/out19a.json" ] && [ ! -f "$tmp/out19b.json" ] && [ ! -f "$tmp/out19c.json" ] \
		&& grep -q "exactly one object" "$tmp/err19a.txt" && grep -q "exactly one object" "$tmp/err19b.txt" && grep -q "exactly one object" "$tmp/err19c.txt" \
		&& jq -e '.results[0] | .lossless_ceiling == true and .latency_available == true and .latency_p99_ns == 200' "$tmp/out19d.json" >/dev/null; then
		printf "PASS  %-42s multi=%d/%d/%d pretty=ok\n" "A28 multi-object JSON streams rejected" "$rc19a" "$rc19b" "$rc19c"
	else
		echo "FAIL  A28 multi-object JSON stream check failed: rc=$rc19a/$rc19b/$rc19c" >&2
		fail=1
	fi

	# Test 20 (#19827 / A29): backwards latency percentiles rejected; equal & increasing accepted.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":123,\"p99Ns\":33,\"p999Ns\":1}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out20a.json" --quiet
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":100,\"p99Ns\":200,\"p999Ns\":150}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out20b.json" --quiet
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":100,\"p99Ns\":100,\"p999Ns\":100}}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out20c.json" --quiet
	if jq -e '.results[0] | .latency_available == false and .latency_p50_ns == null and .latency_p99_ns == null and .latency_p999_ns == null and .latency_unavailable_reason == "non-monotonic-percentiles"' "$tmp/out20a.json" >/dev/null \
		&& jq -e '.results[0] | .latency_available == false and .latency_p50_ns == null and .latency_unavailable_reason == "non-monotonic-percentiles"' "$tmp/out20b.json" >/dev/null \
		&& jq -e '.results[0] | .latency_available == true and .latency_p50_ns == 100 and .latency_p99_ns == 100 and .latency_p999_ns == 100 and .latency_unavailable_reason == null' "$tmp/out20c.json" >/dev/null; then
		printf "PASS  %-42s reversed=unavail equal=ok\n" "A29 monotonic latency quantiles enforced"
	else
		echo "FAIL  A29 latency quantile ordering check failed" >&2
		fail=1
	fi

	# Test 21 (#19828 / A30): repeat trials never splice negative count onto another trial's sample count.
	cat >"$tmp/seq21a.jsonl" <<'EOF'
{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"reorder":0,"loss":0,"latency":{"count":1000,"negative":990,"p50Ns":100,"p99Ns":200,"p999Ns":300}}
{"recvPackets":999,"validPackets":999,"dup":0,"corrupt":0,"reorder":0,"loss":1,"latency":{"count":10,"negative":0,"p50Ns":110,"p99Ns":210,"p999Ns":310}}
EOF
	cat >"$tmp/seq21b.jsonl" <<'EOF'
{"recvPackets":999,"validPackets":999,"dup":0,"corrupt":0,"reorder":0,"loss":1,"latency":{"count":10,"negative":0,"p50Ns":110,"p99Ns":210,"p999Ns":310}}
{"recvPackets":1000,"validPackets":1000,"dup":0,"corrupt":0,"reorder":0,"loss":0,"latency":{"count":1000,"negative":990,"p50Ns":100,"p99Ns":200,"p999Ns":300}}
EOF
	rm -f "$tmp/sink_idx"
	"$self" \
		--sink "$tmp/seq_sink.sh $tmp $tmp/seq21a.jsonl -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0.1" --max 1000 --max-iterations 1 --repeat 2 --settle 0 \
		--json-out "$tmp/out21a.json" --quiet
	rm -f "$tmp/sink_idx"
	"$self" \
		--sink "$tmp/seq_sink.sh $tmp $tmp/seq21b.jsonl -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0.1" --max 1000 --max-iterations 1 --repeat 2 --settle 0 \
		--json-out "$tmp/out21b.json" --quiet
	if jq -e '.results[0] | .latency_samples == 10 and .latency_negative == 0 and (.latency_negative <= .latency_samples) and .latency_available == true and .latency_skewed == true and .latency_repeat_samples == 1010 and .latency_repeat_negative == 990' "$tmp/out21a.json" >/dev/null \
		&& jq -e '.results[0] | .latency_samples == 10 and .latency_negative == 0 and (.latency_negative <= .latency_samples) and .latency_available == true and .latency_skewed == true and .latency_repeat_samples == 1010 and .latency_repeat_negative == 990' "$tmp/out21b.json" >/dev/null; then
		printf "PASS  %-42s both orders: 0/10 (agg 990/1010)\n" "A30 repeat latency population kept paired"
	else
		echo "FAIL  A30 repeat latency population mismatch" >&2
		fail=1
	fi

	# Test 22 (#19829 / A31): small measured loss (1 in 1e9) remains nonzero in machine percentages.
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":999999999,\"validPackets\":999999999,\"dup\":0,\"corrupt\":0,\"loss\":1,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":100,\"p99Ns\":200,\"p999Ns\":300}}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":1000000000,\"seconds\":1000}' -pps {PPS} -json" \
		--profiles "64" --targets "0.001" --max 1000000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out22a.json" --quiet
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000000000,\"validPackets\":1000000000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"latency\":{\"count\":1000,\"negative\":0,\"p50Ns\":100,\"p99Ns\":200,\"p999Ns\":300}}' -json" \
		--gen  "$tmp/custom_gen.sh $tmp '{\"sentPackets\":1000000000,\"seconds\":1000}' -pps {PPS} -json" \
		--profiles "64" --targets "0.001" --max 1000000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out22b.json" --quiet
	if jq -e '.results[0] | .lossless_ceiling == false and .best_loss == 1 and .best_loss_denom == 1000000000 and (.best_loss_pct > 0) and (.probes[0].loss == 1) and (.probes[0].lossPct > 0)' "$tmp/out22a.json" >/dev/null \
		&& jq -e '.results[0] | .lossless_ceiling == true and .best_loss == 0 and .best_loss_pct == 0 and .probes[0].lossPct == 0' "$tmp/out22b.json" >/dev/null; then
		printf "PASS  %-42s 1/1e9 -> pct>0, 0/1e9 -> 0\n" "A31 sub-ppm loss preserved in JSON pct"
	else
		echo "FAIL  A31 sub-ppm loss percentage precision check failed" >&2
		fail=1
	fi

	# Test 23 (#19833): sink lossIndeterminate=true and non-boolean lossIndeterminate fail closed.
	set +e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"lossIndeterminate\":true}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out23a.json" --quiet >/dev/null 2>"$tmp/err23a.txt"
	local rc23a=$?
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"lossIndeterminate\":\"yes\"}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out23b.json" --quiet >/dev/null 2>"$tmp/err23b.txt"
	local rc23b=$?
	set -e
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":1000,\"validPackets\":1000,\"dup\":0,\"corrupt\":0,\"loss\":0,\"lossIndeterminate\":false}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out23c.json" --quiet
	if [ "$rc23a" -ne 0 ] && [ ! -f "$tmp/out23a.json" ] && grep -q "indeterminate loss" "$tmp/err23a.txt" \
		&& [ "$rc23b" -ne 0 ] && [ ! -f "$tmp/out23b.json" ] && grep -q "non-boolean lossIndeterminate" "$tmp/err23b.txt" \
		&& jq -e '.results[0] | .lossless_ceiling == true' "$tmp/out23c.json" >/dev/null; then
		printf "PASS  %-42s true=%d badtype=%d false=ok\n" "A35 lossIndeterminate fails closed" "$rc23a" "$rc23b"
	else
		echo "FAIL  A35 lossIndeterminate check failed: rc=$rc23a/$rc23b" >&2
		fail=1
	fi

	# Test 24 (#20149): AF_PACKET sinkDrops>0 reports sink-limited / sink-bound (never DUT lossy).
	cat >"$tmp/sink_drop.sh" <<'EOF'
#!/usr/bin/env bash
tmp=$1; shift
for _ in $(seq 1 250); do [ -f "$tmp/probe24" ] && break; sleep 0.02; done
[ -f "$tmp/probe24" ] || exit 1
pps=$(cat "$tmp/probe24"); rm -f "$tmp/probe24"
if [ "$pps" -gt 600 ]; then
	v=$((pps - 50))
	printf '{"recvPackets":%d,"validPackets":%d,"dup":0,"corrupt":0,"loss":50,"sinkDrops":50}\n' "$v" "$v"
else
	printf '{"recvPackets":%d,"validPackets":%d,"dup":0,"corrupt":0,"loss":0,"sinkDrops":0}\n' "$pps" "$pps"
fi
EOF
	chmod +x "$tmp/sink_drop.sh"
	cat >"$tmp/gen_rec.sh" <<'EOF'
#!/usr/bin/env bash
tmp=$1; shift; pps=0
while [ $# -gt 0 ]; do case $1 in -pps) pps=$2; shift 2;; *) shift;; esac; done
printf '%s\n' "$pps" >"$tmp/probe24.tmp" && mv "$tmp/probe24.tmp" "$tmp/probe24"
printf '{"size":"64","sentPackets":%d,"seconds":1}\n' "$pps"
EOF
	chmod +x "$tmp/gen_rec.sh"
	"$self" \
		--sink "$tmp/sink_drop.sh $tmp -json" \
		--gen  "$tmp/gen_rec.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --min 0 --max 1000 --max-iterations 10 --settle 0 \
		--json-out "$tmp/out24a.json" --quiet
	if jq -e '.results[0] | .sink_bound == true and .stop_reason == "sink-bound" and (.probes[0].verdict == "sink-limited") and (.probes[0].sinkDrops == 50) and (.probes | any(.verdict == "clean" and .sinkDrops == 0))' "$tmp/out24a.json" >/dev/null; then
		printf "PASS  %-42s stop_reason=sink-bound sinkDrops=50\n" "N63-F1 sinkDrops reports sink-limited"
	else
		echo "FAIL  N63-F1 sinkDrops check failed: $(jq -c '.results[0] | {sink_bound,stop_reason,p0:.probes[0]}' "$tmp/out24a.json")" >&2
		fail=1
	fi
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":950,\"validPackets\":950,\"dup\":0,\"corrupt\":0,\"loss\":50,\"sinkDrops\":50,\"lossIndeterminate\":true}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --min 0 --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out24b.json" --quiet
	"$self" \
		--sink "$tmp/custom_sink.sh $tmp '{\"recvPackets\":950,\"validPackets\":949,\"dup\":0,\"corrupt\":1,\"loss\":50,\"sinkDrops\":50}' -json" \
		--gen  "$tmp/fixed64_gen.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --min 0 --max 1000 --max-iterations 1 --settle 0 \
		--json-out "$tmp/out24c.json" --quiet
	if jq -e '.results[0].probes[0] | .verdict == "sink-limited" and .sinkDrops == 50' "$tmp/out24b.json" >/dev/null \
		&& jq -e '.results[0].probes[0] | .verdict == "lossy" and .corrupt == 1' "$tmp/out24c.json" >/dev/null; then
		printf "PASS  %-42s indet+drops=sink-limited corrupt=lossy\n" "N63-F1 sinkDrops precedence guards"
	else
		echo "FAIL  N63-F1 sinkDrops precedence check failed" >&2
		fail=1
	fi

	# 25. #20897: unrounded convergence test must not round [4899998, 5000000]
	#     (span 2.00004% > 2%) down to 2.0000% and declare convergence.
	#     With a 2-probe budget (ceiling=5000000 lossy, floor=4899998 clean),
	#     stop_reason must be iteration-limit and converged=false; at the exact
	#     2% bound [4900000, 5000000] it converges; with a 3-probe budget it
	#     must probe the midpoint 4949999.
	cat >"$tmp/sink_thresh.sh" <<'EOF'
#!/usr/bin/env bash
tmp=$1; thresh=$2; shift 2
pps=$(cat "$tmp/probe25" 2>/dev/null || echo 0)
if [ "$pps" -le "$thresh" ]; then
	printf '{"recvPackets":%d,"validPackets":%d,"dup":0,"corrupt":0,"loss":0,"sinkDrops":0}\n' "$pps" "$pps"
else
	v=$((pps - 10)); [ "$v" -lt 0 ] && v=0
	printf '{"recvPackets":%d,"validPackets":%d,"dup":0,"corrupt":0,"loss":10,"sinkDrops":0}\n' "$v" "$v"
fi
EOF
	chmod +x "$tmp/sink_thresh.sh"
	cat >"$tmp/gen_rec25.sh" <<'EOF'
#!/usr/bin/env bash
tmp=$1; shift; pps=0
while [ $# -gt 0 ]; do case $1 in -pps) pps=$2; shift 2;; *) shift;; esac; done
printf '%s\n' "$pps" >"$tmp/probe25.tmp" && mv "$tmp/probe25.tmp" "$tmp/probe25"
printf '{"size":"64","sentPackets":%d,"seconds":1}\n' "$pps"
EOF
	chmod +x "$tmp/gen_rec25.sh"
	"$self" \
		--sink "$tmp/sink_thresh.sh $tmp 4899998 -json" \
		--gen  "$tmp/gen_rec25.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --min 4899998 --max 5000000 --precision 2 --max-iterations 2 --settle 0 \
		--json-out "$tmp/out25a.json" --quiet
	"$self" \
		--sink "$tmp/sink_thresh.sh $tmp 4900000 -json" \
		--gen  "$tmp/gen_rec25.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --min 4900000 --max 5000000 --precision 2 --max-iterations 2 --settle 0 \
		--json-out "$tmp/out25b.json" --quiet
	"$self" \
		--sink "$tmp/sink_thresh.sh $tmp 4899998 -json" \
		--gen  "$tmp/gen_rec25.sh $tmp -pps {PPS} -json" \
		--profiles "64" --targets "0" --min 4899998 --max 5000000 --precision 2 --max-iterations 3 --settle 0 \
		--json-out "$tmp/out25c.json" --quiet
	if jq -e '.results[0] | .converged == false and .stop_reason == "iteration-limit"' "$tmp/out25a.json" >/dev/null \
		&& jq -e '.results[0] | .converged == true and .stop_reason == "converged"' "$tmp/out25b.json" >/dev/null \
		&& jq -e '.results[0] | (.probes | any(.pps == 4949999)) and .converged == true' "$tmp/out25c.json" >/dev/null; then
		printf "PASS  %-42s 4899998!=conv 4900000=conv mid=4949999\n" "Y16 unrounded convergence (#20897)"
	else
		echo "FAIL  Y16 convergence check failed: a=$(jq -c '.results[0]|{converged,stop_reason}' "$tmp/out25a.json") b=$(jq -c '.results[0]|{converged,stop_reason}' "$tmp/out25b.json") c=$(jq -c '.results[0]|{converged,stop_reason,pps:[.probes[].pps]}' "$tmp/out25c.json")" >&2
		fail=1
	fi

	if [ "$fail" -eq 0 ]; then
		echo "ndr-bench selftest: ALL CHECKS PASSED"
	else
		echo "ndr-bench selftest: FAILURES" >&2
	fi
	return "$fail"
}

if [ "$SELFTEST" -eq 1 ]; then
	run_selftest
	exit $?
fi

[ -n "$SINK_CMD" ] || die "--sink is required (or pass --selftest)"
[ -n "$GEN_CMD" ]  || die "--gen is required (or pass --selftest)"
[[ $GEN_CMD == *"{PPS}"* ]] || die "--gen must contain {PPS}"
[[ $GEN_CMD == *-json* ]]   || die "--gen must include -json"
[[ $SINK_CMD == *-json* ]]  || die "--sink must include -json"

HI_INIT=$(as_pps "$MAX_RATE")
LO_INIT=$(as_pps "$MIN_RATE")
[ "$HI_INIT" -gt "$LO_INIT" ] || die "--max ($HI_INIT) must exceed --min ($LO_INIT)"
[[ $MAX_ITERATIONS =~ ^[1-9][0-9]*$ ]] || die "--max-iterations must be a positive base-10 integer (no leading zeros)"
[[ $REPEAT =~ ^[1-9][0-9]*$ ]] || die "--repeat must be a positive base-10 integer (no leading zeros)"
validate_nonneg_num "--precision" "$PRECISION"
validate_nonneg_num "--gen-tolerance" "$GEN_TOLERANCE"
awk -v v="$GEN_TOLERANCE" 'BEGIN{exit !(v < 100)}' || die "--gen-tolerance must be < 100, got '$GEN_TOLERANCE'"
validate_nonneg_num "--settle" "$SETTLE"

[ -n "$PROFILES" ] || die "--profiles must not be empty"
[ -n "$TARGETS" ]  || die "--targets must not be empty"
[[ $PROFILES != *$'\n'* ]] || die "--profiles must not contain newlines"
[[ $TARGETS != *$'\n'* ]]  || die "--targets must not contain newlines"
[[ $PROFILES != *, ]] || die "empty trailing token in --profiles '$PROFILES'"
[[ $TARGETS != *, ]]  || die "empty trailing token in --targets '$TARGETS'"
IFS=',' read -r -a PROFILE_ARR <<<"$PROFILES"
IFS=',' read -r -a TARGET_ARR <<<"$TARGETS"
[ "${#PROFILE_ARR[@]}" -ge 1 ] || die "--profiles must select at least one profile"
[ "${#TARGET_ARR[@]}" -ge 1 ]  || die "--targets must select at least one target"
for prof in "${PROFILE_ARR[@]}"; do validate_profile "$prof"; done
for tol in "${TARGET_ARR[@]}"; do validate_tol "$tol"; done
if [ "${#PROFILE_ARR[@]}" -gt 1 ] && [[ $GEN_CMD != *"{SIZE}"* ]]; then
	die "--gen must include {SIZE} when multiple --profiles are requested"
fi

TMP=$(mktemp -d)
stop_active_sink() {
	if [ -n "${ACTIVE_SINK_PID:-}" ]; then
		if [ "${ACTIVE_SINK_PGID:-0}" -eq 1 ]; then
			kill -TERM -- -"$ACTIVE_SINK_PID" 2>/dev/null || true
		else
			if command -v pkill >/dev/null 2>&1; then
				pkill -TERM -P "$ACTIVE_SINK_PID" 2>/dev/null || true
			fi
			kill -TERM "$ACTIVE_SINK_PID" 2>/dev/null || true
		fi
		local _w
		for _w in 1 2 3 4 5 6 7 8 9 10; do
			if ! kill -0 "$ACTIVE_SINK_PID" 2>/dev/null; then
				break
			fi
			sleep 0.05
		done
		if kill -0 "$ACTIVE_SINK_PID" 2>/dev/null; then
			if [ "${ACTIVE_SINK_PGID:-0}" -eq 1 ]; then
				kill -KILL -- -"$ACTIVE_SINK_PID" 2>/dev/null || true
			else
				if command -v pkill >/dev/null 2>&1; then
					pkill -KILL -P "$ACTIVE_SINK_PID" 2>/dev/null || true
				fi
				kill -KILL "$ACTIVE_SINK_PID" 2>/dev/null || true
			fi
		fi
		wait "$ACTIVE_SINK_PID" 2>/dev/null || true
		ACTIVE_SINK_PID=""
		ACTIVE_SINK_PGID=0
	fi
}

cleanup() {
	if [ -n "${ACTIVE_SETTLE_PID:-}" ]; then
		kill -TERM "$ACTIVE_SETTLE_PID" 2>/dev/null || true
		wait "$ACTIVE_SETTLE_PID" 2>/dev/null || true
		ACTIVE_SETTLE_PID=""
	fi
	stop_active_sink
	rm -rf "$TMP"
}

on_signal() {
	trap - EXIT INT TERM
	cleanup
	kill -s "$1" "$$"
}

trap cleanup EXIT
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

if [ -n "$CSV_OUT" ] && [ ! -f "$CSV_OUT" ]; then
	echo "profile,tolerancePct,iteration,pps,trial,achievedPps,sentPackets,validPackets,loss,corrupt,reorder,lossPct,p50Ns,p99Ns,p999Ns,verdict" >"$CSV_OUT"
fi

log() {
	[ "$QUIET" -eq 1 ] || echo "$@" >&2
}

probe_once() {
	local profile=$1 tol=$2 pps=$3
	local gen=${GEN_CMD//\{PPS\}/$pps}
	gen=${gen//\{SIZE\}/$profile}
	local sink=${SINK_CMD//\{SIZE\}/$profile}

	if command -v setsid >/dev/null 2>&1; then
		setsid bash -c "$sink" >"$TMP/sink.json" 2>"$TMP/sink.err" &
		ACTIVE_SINK_PID=$!
		ACTIVE_SINK_PGID=1
	else
		eval "$sink" >"$TMP/sink.json" 2>"$TMP/sink.err" &
		ACTIVE_SINK_PID=$!
		ACTIVE_SINK_PGID=0
	fi
	if [ "$SETTLE" != "0" ]; then
		sleep "$SETTLE" &
		ACTIVE_SETTLE_PID=$!
		wait "$ACTIVE_SETTLE_PID" 2>/dev/null || true
		ACTIVE_SETTLE_PID=""
		if ! kill -0 "$ACTIVE_SINK_PID" 2>/dev/null; then
			wait "$ACTIVE_SINK_PID" 2>/dev/null || true
			ACTIVE_SINK_PID=""
			ACTIVE_SINK_PGID=0
			PROBE_OUT=""
			RATE_OUT=""
			cat "$TMP/sink.err" >&2
			die "sink exited before generator started"
		fi
	fi

	if ! eval "$gen" >"$TMP/gen.json" 2>"$TMP/gen.err"; then
		stop_active_sink
		PROBE_OUT=""
		RATE_OUT=""
		cat "$TMP/gen.err" >&2
		die "generator failed at ${pps} pps"
	fi
	if ! wait "$ACTIVE_SINK_PID"; then
		ACTIVE_SINK_PID=""
		ACTIVE_SINK_PGID=0
		PROBE_OUT=""
		RATE_OUT=""
		cat "$TMP/sink.err" >&2
		die "sink exited with non-zero status at ${pps} pps"
	fi
	ACTIVE_SINK_PID=""
	ACTIVE_SINK_PGID=0
	PROBE_OUT=""
	RATE_OUT=""

	jq -s -e 'length == 1 and (.[0] | type) == "object"' "$TMP/gen.json"  >/dev/null 2>&1 || { cat "$TMP/gen.err" >&2; die "generator produced invalid JSON object (expected exactly one object)"; }
	jq -s -e 'length == 1 and (.[0] | type) == "object"' "$TMP/sink.json" >/dev/null 2>&1 || { cat "$TMP/sink.err" >&2; die "sink produced invalid JSON object (expected exactly one object)"; }

	jq -s -e '
		.[0] |
		(has("sentPackets") and .sentPackets != null)
		and (has("seconds") and .seconds != null)
	' "$TMP/gen.json" >/dev/null 2>&1 || die "generator JSON at ${pps} pps missing required sentPackets or seconds"

	jq -s -e '
		.[0] |
		def is_finite_num: (type == "number") and isfinite;
		(.sentPackets | is_finite_num) and (.seconds | is_finite_num)
	' "$TMP/gen.json" >/dev/null 2>&1 || die "generator JSON at ${pps} pps has non-numeric counter(s)"

	jq -s -e '
		.[0] |
		(.sentPackets | floor) == .sentPackets
	' "$TMP/gen.json" >/dev/null 2>&1 || die "generator JSON at ${pps} pps has non-integer sentPackets"

	jq -s -e '.[0] | .seconds > 0' "$TMP/gen.json" >/dev/null 2>&1 \
		|| die "generator JSON at ${pps} pps has non-positive seconds"

	jq -s -e '
		.[0] |
		def num_or_absent(k): (has(k) | not) or (.[k] == null) or (((.[k] | type) == "number") and (.[k] | isfinite));
		num_or_absent("validPackets")
		and num_or_absent("recvPackets")
		and num_or_absent("dup")
		and num_or_absent("corrupt")
		and num_or_absent("foreign")
		and num_or_absent("foreignPackets")
		and num_or_absent("reorder")
		and num_or_absent("loss")
		and num_or_absent("sinkDrops")
		and (
			(has("latency") | not)
			or (.latency == null)
			or (
				(.latency | type) == "object"
				and (.latency | num_or_absent("count")
					and num_or_absent("negative")
					and num_or_absent("p50Ns")
					and num_or_absent("p99Ns")
					and num_or_absent("p999Ns"))
			)
		)
	' "$TMP/sink.json" >/dev/null 2>&1 || die "sink JSON at ${pps} pps has non-numeric counter(s) or malformed latency"

	jq -s -e '
		.[0] |
		def int_or_absent(k): (has(k) | not) or (.[k] == null) or ((.[k] | floor) == .[k]);
		int_or_absent("validPackets")
		and int_or_absent("recvPackets")
		and int_or_absent("dup")
		and int_or_absent("corrupt")
		and int_or_absent("foreign")
		and int_or_absent("foreignPackets")
		and int_or_absent("reorder")
		and int_or_absent("loss")
		and int_or_absent("sinkDrops")
		and (
			(has("latency") | not)
			or (.latency == null)
			or (.latency | int_or_absent("count") and int_or_absent("negative"))
		)
	' "$TMP/sink.json" >/dev/null 2>&1 || die "sink JSON at ${pps} pps has non-integer packet or sample counter(s)"

	jq -s -e '.[0] | (.foreign == null) or (.foreignPackets == null) or (.foreign == .foreignPackets)' "$TMP/sink.json" >/dev/null 2>&1 \
		|| die "invalid sink accounting at ${pps} pps: conflicting foreign and foreignPackets values"

	jq -s -e '.[0] | (has("lossIndeterminate") | not) or (.lossIndeterminate == null) or ((.lossIndeterminate | type) == "boolean")' "$TMP/sink.json" >/dev/null 2>&1 \
		|| die "sink JSON at ${pps} pps has non-boolean lossIndeterminate"

	if jq -s -e '.[0] | .lossIndeterminate == true and ((.sinkDrops // 0) <= 0)' "$TMP/sink.json" >/dev/null 2>&1; then
		die "sink reported indeterminate loss at ${pps} pps (reorder/gap tracking horizon exceeded)"
	fi

	if jq -s -e '.[0] | has("size")' "$TMP/gen.json" >/dev/null 2>&1; then
		local gen_size
		gen_size=$(jq -s -r '.[0] | if .size == null then "" else (.size | tostring) end' "$TMP/gen.json")
		if [ "${gen_size,,}" != "${profile,,}" ]; then
			die "generator reported size '${gen_size}' for requested profile '${profile}'"
		fi
	fi

	local sent secs has_valid valid has_recv recv dup corrupt foreign reorder loss sink_drops
	local lat_present lat_cnt lat_neg p50 p99 p999
	read -r sent secs <<<"$(jq -s -r '.[0] | "\(.sentPackets) \(.seconds)"' "$TMP/gen.json")"
	read -r has_valid valid has_recv recv dup corrupt foreign reorder loss sink_drops lat_present lat_cnt lat_neg p50 p99 p999 <<<"$(jq -s -r '
		.[0] | [
			(if .validPackets != null then 1 else 0 end),
			(if .validPackets != null then .validPackets else 0 end),
			(if .recvPackets != null then 1 else 0 end),
			(if .recvPackets != null then .recvPackets else 0 end),
			(.dup // 0),
			(.corrupt // 0),
			(if .foreign != null then .foreign elif .foreignPackets != null then .foreignPackets else 0 end),
			(.reorder // 0),
			(.loss // 0),
			(.sinkDrops // 0),
			(if .latency != null and (.latency | type) == "object" then 1 else 0 end),
			(if .latency != null and (.latency | type) == "object" then (.latency.count // 0) else 0 end),
			(if .latency != null and (.latency | type) == "object" then (.latency.negative // 0) else 0 end),
			(if .latency != null and (.latency | type) == "object" and .latency.p50Ns != null then .latency.p50Ns else "null" end),
			(if .latency != null and (.latency | type) == "object" and .latency.p99Ns != null then .latency.p99Ns else "null" end),
			(if .latency != null and (.latency | type) == "object" and .latency.p999Ns != null then .latency.p999Ns else "null" end)
		] | map(tostring) | join(" ")
	' "$TMP/sink.json")"

	if [ "$has_valid" = "0" ] && [ "$has_recv" = "0" ]; then
		die "sink JSON at ${pps} pps missing validPackets and recvPackets"
	fi
	if [ "$has_valid" = "0" ]; then
		valid=$(awk -v r="$recv" -v c="$corrupt" -v f="$foreign" 'BEGIN{
			if (r < 0 || c < 0 || f < 0 || c + f > r) {
				print "INVALID"
			} else {
				printf "%.0f", r - c - f
			}
		}')
		if [ "$valid" = "INVALID" ]; then
			die "invalid sink accounting at ${pps} pps: corrupt (${corrupt}) + foreign (${foreign}) > recvPackets (${recv})"
		fi
	elif [ "$has_recv" = "1" ]; then
		if ! awk -v r="$recv" -v v="$valid" -v c="$corrupt" -v f="$foreign" 'BEGIN{exit !(r >= 0 && v >= 0 && c >= 0 && f >= 0 && (v + c + f) <= r)}'; then
			die "invalid sink accounting at ${pps} pps: validPackets (${valid}) + corrupt (${corrupt}) + foreign (${foreign}) > recvPackets (${recv})"
		fi
	fi

	local count_err
	count_err=$(awk -v pps="$pps" -v sent="$sent" -v secs="$secs" -v valid="$valid" -v dup="$dup" \
	    -v corrupt="$corrupt" -v foreign="$foreign" -v reorder="$reorder" -v loss="$loss" -v sink_drops="$sink_drops" \
	    -v lat_cnt="$lat_cnt" -v lat_neg="$lat_neg" '
	BEGIN {
		if (sent < 0 || secs < 0 || valid < 0 || dup < 0 || corrupt < 0 || foreign < 0 || reorder < 0 || loss < 0 || sink_drops < 0 || lat_cnt < 0 || lat_neg < 0) {
			printf "negative counter(s) in probe report"
			exit 0
		}
		if (pps > 0 && (sent <= 0 || secs <= 0)) {
			printf "zero offered work (sentPackets=%.0f, seconds=%g)", sent, secs
			exit 0
		}
		if (lat_neg > lat_cnt) {
			printf "latency.negative (%.0f) > latency.count (%.0f)", lat_neg, lat_cnt
			exit 0
		}
		if (dup > valid) {
			printf "dup (%.0f) > validPackets (%.0f)", dup, valid
			exit 0
		}
		unique_valid = valid - dup
		if (unique_valid > sent) {
			printf "unique_valid (%.0f) > sentPackets (%.0f) (contaminated trial or overlapping windows)", unique_valid, sent
			exit 0
		}
	}')
	if [ -n "$count_err" ]; then
		die "invalid measurement at ${pps} pps: ${count_err}"
	fi

	# Use %.0f for integer counters to avoid 32-bit integer truncation under mawk,
	# and %.15g for lossPct to preserve small nonzero losses (e.g. 1 in 1e9) in
	# machine-readable outputs without premature display rounding.
	PROBE_OUT=$(awk -v sent="$sent" -v secs="$secs" -v valid="$valid" -v dup="$dup" \
	    -v corrupt="$corrupt" -v reorder="$reorder" -v loss="$loss" -v sink_drops="$sink_drops" \
	    -v pps="$pps" -v tol="$tol" -v gtol="$GEN_TOLERANCE" \
	    -v lat_present="$lat_present" -v lat_cnt="$lat_cnt" -v lat_neg="$lat_neg" \
	    -v p50="$p50" -v p99="$p99" -v p999="$p999" '
	BEGIN {
		unique_valid = valid - dup
		sent_loss = sent - unique_valid
		total_loss = (loss > sent_loss) ? loss : sent_loss
		denom = (sent > unique_valid + total_loss) ? sent : (unique_valid + total_loss)
		lossPct = (denom > 0) ? (100.0 * total_loss / denom) : 0.0
		achieved = (secs > 0) ? (sent / secs) : 0.0
		if (pps > 0 && (sent <= 0 || secs <= 0 || achieved <= 0)) verdict = "gen-limited"
		else if (achieved < pps * (1.0 - gtol/100.0))             verdict = "gen-limited"
		else if (corrupt > 0)                                     verdict = "lossy"
		else if (sink_drops > 0)                                  verdict = "sink-limited"
		else if ((tol == 0 && total_loss > 0) || lossPct > tol)   verdict = "lossy"
		else                                                      verdict = "clean"
		p_has_null = (p50 == "null" || p99 == "null" || p999 == "null")
		p_has_neg = (!p_has_null && ((p50 + 0) < 0 || (p99 + 0) < 0 || (p999 + 0) < 0))
		p_bad_order = (!p_has_null && !p_has_neg && (((p50 + 0) > (p99 + 0)) || ((p99 + 0) > (p999 + 0))))
		if (p_has_neg && lat_neg == 0 && lat_cnt > 0) {
			lat_neg = lat_cnt
		}
		lat_skew = (lat_neg > 0 || p_has_neg) ? "true" : "false"
		lat_reason = "none"
		if (lat_present != 1) {
			lat_reason = "missing-latency"
		} else if (lat_cnt <= 0) {
			lat_reason = "no-samples"
		} else if (p_has_null) {
			lat_reason = "null-percentile"
		} else if (p_has_neg) {
			lat_reason = "negative-percentile"
		} else if (lat_neg >= lat_cnt) {
			lat_reason = "all-negative-skew"
		} else if (p_bad_order) {
			lat_reason = "non-monotonic-percentiles"
		}
		if (lat_reason == "none") {
			lat_avail = "true"
			p50_s = sprintf("%.0f", p50 + 0)
			p99_s = sprintf("%.0f", p99 + 0)
			p999_s = sprintf("%.0f", p999 + 0)
		} else {
			lat_avail = "false"
			p50_s = "null"
			p99_s = "null"
			p999_s = "null"
		}
		printf "%s %.15g %.0f %.0f %.0f %.0f %.0f %.0f %.0f %s %s %s %.0f %.0f %s %s %s %.0f\n",
			verdict, lossPct, achieved, sent, valid, total_loss, denom, corrupt, reorder,
			p50_s, p99_s, p999_s, lat_cnt, lat_neg, lat_avail, lat_skew, lat_reason, sink_drops
	}')
}

run_search() {
	local profile=$1 tol=$2
	local lo=$LO_INIT hi=$HI_INIT best_req=0 best_ach=0
	local gen_bound=false sink_bound=false ceiling_met=false lossless_ceiling=false floor_failed=false
	local has_passing_probe=false converged=false stop_reason=""
	local iter=0
	local best_p50="null" best_p99="null" best_p999="null" best_loss_pct="0" best_loss="0" best_loss_denom="0"
	local best_lat_cnt=0 best_lat_neg=0 best_lat_avail=false best_lat_skew=false best_lat_reason="none"
	local best_lat_rep_cnt=0 best_lat_rep_neg=0
	local probes_file="$TMP/probes_${profile}_${tol}.jsonl"
	: >"$probes_file"

	run_rate() {
		local rate=$1 cur_iter=$2
		local worst="clean" t
		local verdict lossPct achieved sent valid loss loss_denom corrupt reorder p50 p99 p999
		local lat_cnt lat_neg lat_avail lat_skew lat_reason sink_drops
		local rep_ach=0 rep_min_ach="" rep_p50="null" rep_p99="null" rep_p999="null" rep_loss="-1" rep_loss_pkts=0 rep_loss_denom=0 rep_zero_loss=1
		local rep_lat_cnt=0 rep_lat_neg=0 rep_lat_avail=false rep_lat_skew=false rep_lat_reason="none"
		local rep_any_skew=false rep_any_unavail=false rep_first_unavail_reason=""
		local rep_sum_lat_cnt=0 rep_sum_lat_neg=0
		for ((t = 1; t <= REPEAT; t++)); do
			probe_once "$profile" "$tol" "$rate"
			read -r verdict lossPct achieved sent valid loss loss_denom corrupt reorder p50 p99 p999 lat_cnt lat_neg lat_avail lat_skew lat_reason sink_drops <<<"$PROBE_OUT"
			if [ "$loss" != "0" ] || [ "$corrupt" != "0" ]; then
				rep_zero_loss=0
			fi
			if [ "$lat_skew" = "true" ]; then
				rep_any_skew=true
			fi
			rep_sum_lat_cnt=$(awk -v a="$rep_sum_lat_cnt" -v b="$lat_cnt" 'BEGIN{printf "%.0f", a + b}')
			rep_sum_lat_neg=$(awk -v a="$rep_sum_lat_neg" -v b="$lat_neg" 'BEGIN{printf "%.0f", a + b}')
			if [ "$lat_avail" != "true" ]; then
				rep_any_unavail=true
				if [ -z "$rep_first_unavail_reason" ] && [ "$lat_reason" != "none" ]; then
					rep_first_unavail_reason=$lat_reason
				fi
			fi
			if [ -z "$rep_min_ach" ] || awk -v a="$achieved" -v b="$rep_min_ach" 'BEGIN{exit !(a < b)}'; then
				rep_min_ach=$achieved
			fi
			local p99_disp
			if [ "$lat_avail" = "true" ]; then
				p99_disp="${p99}ns"
			else
				p99_disp="unavailable"
			fi
			[ "$lat_skew" = "true" ] && p99_disp="${p99_disp}(skewed)"
			log "$(printf "  [profile=%-4s tol=%-5s iter=%2d] %9d pps trial %d/%d got=%-9s valid=%-9s loss=%-7s (%7.4f%%) p99=%s [%s]" \
				"$profile" "$tol" "$cur_iter" "$rate" "$t" "$REPEAT" "$achieved" "$valid" "$loss" "$lossPct" "$p99_disp" "$verdict")"
			if [ -n "$CSV_OUT" ]; then
				local csv_p50="$p50" csv_p99="$p99" csv_p999="$p999"
				if [ "$lat_avail" != "true" ]; then
					csv_p50="unavailable"; csv_p99="unavailable"; csv_p999="unavailable"
				fi
				echo "${profile},${tol},${cur_iter},${rate},${t},${achieved},${sent},${valid},${loss},${corrupt},${reorder},${lossPct},${csv_p50},${csv_p99},${csv_p999},${verdict}" >>"$CSV_OUT"
			fi
			jq -nc \
				--argjson iter "$cur_iter" \
				--argjson pps "$rate" \
				--argjson trial "$t" \
				--argjson achievedPps "$achieved" \
				--argjson sentPackets "$sent" \
				--argjson validPackets "$valid" \
				--argjson loss "$loss" \
				--argjson lossDenom "$loss_denom" \
				--argjson corrupt "$corrupt" \
				--argjson reorder "$reorder" \
				--argjson lossPct "$lossPct" \
				--argjson p50Ns "$p50" \
				--argjson p99Ns "$p99" \
				--argjson p999Ns "$p999" \
				--argjson latCount "$lat_cnt" \
				--argjson latNegative "$lat_neg" \
				--argjson latAvailable "$lat_avail" \
				--argjson latSkewed "$lat_skew" \
				--arg latReason "$lat_reason" \
				--argjson sinkDrops "$sink_drops" \
				--arg verdict "$verdict" \
				'{iteration:$iter,pps:$pps,trial:$trial,achievedPps:$achievedPps,sentPackets:$sentPackets,validPackets:$validPackets,loss:$loss,lossDenom:$lossDenom,sinkDrops:$sinkDrops,corrupt:$corrupt,reorder:$reorder,lossPct:$lossPct,p50Ns:$p50Ns,p99Ns:$p99Ns,p999Ns:$p999Ns,latencyCount:$latCount,latencyNegative:$latNegative,latencyAvailable:$latAvailable,latencySkewed:$latSkewed,latencyUnavailableReason:(if $latReason == "none" then null else $latReason end),verdict:$verdict}' >>"$probes_file"
			local take=0
			if [ "$verdict" = "gen-limited" ]; then
				worst="gen-limited"
				take=1
			elif [ "$verdict" = "sink-limited" ] && [ "$worst" != "gen-limited" ]; then
				worst="sink-limited"
				take=1
			elif [ "$verdict" = "lossy" ] && [ "$worst" != "gen-limited" ] && [ "$worst" != "sink-limited" ]; then
				if [ "$worst" != "lossy" ]; then
					worst="lossy"
					take=1
				elif awk -v cur="$lossPct" -v prev="$rep_loss" 'BEGIN{exit !(cur > prev)}'; then
					take=1
				fi
			elif [ "$worst" = "clean" ]; then
				if awk -v cur="$lossPct" -v prev="$rep_loss" 'BEGIN{exit !(cur > prev)}'; then
					take=1
				elif awk -v cur="$lossPct" -v prev="$rep_loss" 'BEGIN{exit !(cur == prev)}'; then
					if [ "$rep_lat_avail" = "true" ] && [ "$lat_avail" != "true" ]; then
						take=1
					elif [ "$rep_lat_avail" = "$lat_avail" ] && [ "$rep_lat_skew" != "true" ] && [ "$lat_skew" = "true" ]; then
						take=1
					fi
				fi
			fi
			if [ "$take" -eq 1 ]; then
				rep_ach=$achieved; rep_p50=$p50; rep_p99=$p99; rep_p999=$p999; rep_loss=$lossPct; rep_loss_pkts=$loss; rep_loss_denom=$loss_denom
				rep_lat_cnt=$lat_cnt; rep_lat_neg=$lat_neg; rep_lat_avail=$lat_avail; rep_lat_skew=$lat_skew; rep_lat_reason=$lat_reason
			fi
		done
		if [ "$worst" = "clean" ] && [ -n "$rep_min_ach" ]; then
			rep_ach=$rep_min_ach
		fi
		if [ "$rep_any_skew" = "true" ]; then
			rep_lat_skew=true
		fi
		if [ "$worst" = "clean" ] && [ "$rep_any_unavail" = "true" ]; then
			rep_lat_avail=false
			rep_p50="null"; rep_p99="null"; rep_p999="null"
			if [ "$rep_lat_reason" = "none" ]; then
				rep_lat_reason="${rep_first_unavail_reason:-mixed-repeat-unavailable}"
			fi
		fi
		RATE_OUT="$worst $rep_ach $rep_p50 $rep_p99 $rep_p999 $rep_loss $rep_loss_pkts $rep_loss_denom $rep_zero_loss $rep_lat_cnt $rep_lat_neg $rep_lat_avail $rep_lat_skew $rep_lat_reason $rep_sum_lat_cnt $rep_sum_lat_neg"
	}

	local verdict achieved p50 p99 p999 loss_pct loss_pkts loss_denom zero_loss lat_cnt lat_neg lat_avail lat_skew lat_reason lat_rep_cnt lat_rep_neg

	# If --min > 0, verify the floor rate actually passes before bisecting.
	if [ "$lo" -gt 0 ]; then
		iter=1
		run_rate "$lo" "$iter"
		read -r verdict achieved p50 p99 p999 loss_pct loss_pkts loss_denom zero_loss lat_cnt lat_neg lat_avail lat_skew lat_reason lat_rep_cnt lat_rep_neg <<<"$RATE_OUT"
		if [ "$verdict" = "clean" ]; then
			best_req=$lo
			best_ach=$achieved
			has_passing_probe=true
			best_p50=$p50; best_p99=$p99; best_p999=$p999; best_loss_pct=$loss_pct; best_loss=$loss_pkts; best_loss_denom=$loss_denom
			best_lat_cnt=$lat_cnt; best_lat_neg=$lat_neg; best_lat_avail=$lat_avail; best_lat_skew=$lat_skew; best_lat_reason=$lat_reason
			best_lat_rep_cnt=$lat_rep_cnt; best_lat_rep_neg=$lat_rep_neg
		else
			floor_failed=true
			[ "$verdict" = "gen-limited" ] && gen_bound=true
			[ "$verdict" = "sink-limited" ] && sink_bound=true
		fi
	fi

	# Ceiling check
	if [ "$floor_failed" = "false" ] && [ "$iter" -lt "$MAX_ITERATIONS" ]; then
		iter=$((iter + 1))
		run_rate "$hi" "$iter"
		read -r verdict achieved p50 p99 p999 loss_pct loss_pkts loss_denom zero_loss lat_cnt lat_neg lat_avail lat_skew lat_reason lat_rep_cnt lat_rep_neg <<<"$RATE_OUT"
		case $verdict in
			clean)
				best_req=$hi
				best_ach=$achieved
				lo=$hi
				has_passing_probe=true
				ceiling_met=true
				if [ "$zero_loss" = "1" ]; then
					lossless_ceiling=true
				fi
				best_p50=$p50; best_p99=$p99; best_p999=$p999; best_loss_pct=$loss_pct; best_loss=$loss_pkts; best_loss_denom=$loss_denom
				best_lat_cnt=$lat_cnt; best_lat_neg=$lat_neg; best_lat_avail=$lat_avail; best_lat_skew=$lat_skew; best_lat_reason=$lat_reason
				best_lat_rep_cnt=$lat_rep_cnt; best_lat_rep_neg=$lat_rep_neg
				;;
			gen-limited)
				gen_bound=true
				if awk -v a="$achieved" -v l="$lo" 'BEGIN{exit !(a > l)}'; then
					hi=$achieved
				else
					hi=$lo
				fi
				;;
			sink-limited)
				sink_bound=true
				;;
		esac
	fi

	# Exact unrounded bracket convergence test (#20897): (hi - lo) * 100 <= precision * hi.
	# Reserve %.4f strictly for display so borderline intervals like [4899998, 5000000]
	# (2.00004% > 2%) are never rounded down into false convergence.
	ndr_bracket_converged() {
		awk -v l="$1" -v h="$2" -v p="$3" 'BEGIN{print ((h - l) * 100.0 <= p * h) ? 1 : 0}'
	}

	if [ "$floor_failed" = "false" ] && [ "$ceiling_met" = "false" ]; then
		while [ "$iter" -lt "$MAX_ITERATIONS" ]; do
			local done_yet mid
			if [ "$hi" -le "$lo" ] || [ "$hi" -le 0 ]; then
				break
			fi
			done_yet=$(ndr_bracket_converged "$lo" "$hi" "$PRECISION")
			[ "$done_yet" = "1" ] && break
			mid=$(( (lo + hi) / 2 ))
			[ "$mid" -le "$lo" ] && break
			iter=$((iter + 1))
			run_rate "$mid" "$iter"
			read -r verdict achieved p50 p99 p999 loss_pct loss_pkts loss_denom zero_loss lat_cnt lat_neg lat_avail lat_skew lat_reason lat_rep_cnt lat_rep_neg <<<"$RATE_OUT"
			case $verdict in
				clean)
					lo=$mid
					best_req=$mid
					best_ach=$achieved
					has_passing_probe=true
					best_p50=$p50; best_p99=$p99; best_p999=$p999; best_loss_pct=$loss_pct; best_loss=$loss_pkts; best_loss_denom=$loss_denom
					best_lat_cnt=$lat_cnt; best_lat_neg=$lat_neg; best_lat_avail=$lat_avail; best_lat_skew=$lat_skew; best_lat_reason=$lat_reason
					best_lat_rep_cnt=$lat_rep_cnt; best_lat_rep_neg=$lat_rep_neg
					;;
				gen-limited)
					hi=$mid
					gen_bound=true
					sink_bound=false
					;;
				sink-limited)
					hi=$mid
					sink_bound=true
					gen_bound=false
					;;
				*)
					hi=$mid
					gen_bound=false
					sink_bound=false
					;;
			esac
		done
	fi

	local bracket_met=false
	if [ "$hi" -le "$lo" ] || [ "$hi" -le 0 ] || [ $(( (lo + hi) / 2 )) -le "$lo" ]; then
		bracket_met=true
	else
		if [ "$(ndr_bracket_converged "$lo" "$hi" "$PRECISION")" = "1" ]; then
			bracket_met=true
		fi
	fi

	if [ "$floor_failed" = "true" ]; then
		stop_reason="floor-failed"
	elif [ "$lossless_ceiling" = "true" ]; then
		stop_reason="lossless-ceiling"
	elif [ "$ceiling_met" = "true" ]; then
		stop_reason="tolerated-loss-ceiling"
	elif [ "$iter" -ge "$MAX_ITERATIONS" ] && [ "$bracket_met" = "false" ]; then
		stop_reason="iteration-limit"
	elif [ "$gen_bound" = "true" ]; then
		stop_reason="generator-bound"
	elif [ "$sink_bound" = "true" ]; then
		stop_reason="sink-bound"
	elif [ "$has_passing_probe" = "true" ] && [ "$bracket_met" = "true" ]; then
		converged=true
		stop_reason="converged"
	else
		stop_reason="no-passing-rate"
	fi

	local mpps req_mpps
	mpps=$(awk -v b="$best_ach" 'BEGIN{printf "%.6f", b/1e6}')
	req_mpps=$(awk -v b="$best_req" 'BEGIN{printf "%.6f", b/1e6}')
	jq -n \
		--arg profile "$profile" \
		--argjson tol "$tol" \
		--argjson rate "$best_ach" \
		--argjson mpps "$mpps" \
		--argjson req_rate "$best_req" \
		--argjson req_mpps "$req_mpps" \
		--argjson iters "$iter" \
		--argjson gen_bound "$gen_bound" \
		--argjson sink_bound "$sink_bound" \
		--argjson ceiling_met "$ceiling_met" \
		--argjson lossless "$lossless_ceiling" \
		--argjson floor_failed "$floor_failed" \
		--argjson has_passing_probe "$has_passing_probe" \
		--argjson converged "$converged" \
		--arg stop_reason "$stop_reason" \
		--argjson final_lo "$lo" \
		--argjson final_hi "$hi" \
		--argjson p50 "$best_p50" \
		--argjson p99 "$best_p99" \
		--argjson p999 "$best_p999" \
		--argjson lat_cnt "$best_lat_cnt" \
		--argjson lat_neg "$best_lat_neg" \
		--argjson lat_rep_cnt "$best_lat_rep_cnt" \
		--argjson lat_rep_neg "$best_lat_rep_neg" \
		--argjson lat_avail "$best_lat_avail" \
		--argjson lat_skew "$best_lat_skew" \
		--arg lat_reason "$best_lat_reason" \
		--argjson loss_pct "$best_loss_pct" \
		--argjson loss_pkts "$best_loss" \
		--argjson loss_denom "$best_loss_denom" \
		--slurpfile probes "$probes_file" \
		'{
			profile: $profile,
			tolerance_pct: $tol,
			metric: (if $tol == 0 then "NDR" else "PDR" end),
			rate_pps: $rate,
			rate_mpps: $mpps,
			achieved_rate_pps: $rate,
			requested_rate_pps: $req_rate,
			requested_rate_mpps: $req_mpps,
			iterations: $iters,
			generator_bound: $gen_bound,
			sink_bound: $sink_bound,
			ceiling_met: $ceiling_met,
			lossless_ceiling: $lossless,
			floor_failed: $floor_failed,
			has_passing_probe: $has_passing_probe,
			converged: $converged,
			stop_reason: $stop_reason,
			final_lo_pps: $final_lo,
			final_hi_pps: $final_hi,
			best_loss_pct: $loss_pct,
			best_loss: $loss_pkts,
			best_loss_denom: $loss_denom,
			latency_p50_ns: $p50,
			latency_p99_ns: $p99,
			latency_p999_ns: $p999,
			latency_samples: $lat_cnt,
			latency_negative: $lat_neg,
			latency_repeat_samples: $lat_rep_cnt,
			latency_repeat_negative: $lat_rep_neg,
			latency_available: $lat_avail,
			latency_skewed: $lat_skew,
			latency_unavailable_reason: (if $lat_reason == "none" then null else $lat_reason end),
			probes: $probes
		}'
}

RESULTS_FILE="$TMP/results.jsonl"
: >"$RESULTS_FILE"

for prof in "${PROFILE_ARR[@]}"; do
	for tol in "${TARGET_ARR[@]}"; do
		run_search "$prof" "$tol" >>"$RESULTS_FILE"
	done
done

TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
SUMMARY_JSON="$TMP/summary.json"
jq -n \
	--arg ts "$TIMESTAMP" \
	--argjson min_pps "$LO_INIT" \
	--argjson max_pps "$HI_INIT" \
	--argjson precision_pct "$PRECISION" \
	--argjson max_iterations "$MAX_ITERATIONS" \
	--slurpfile results "$RESULTS_FILE" \
	'{
		schema_version: 1,
		timestamp: $ts,
		bracket: {min_pps: $min_pps, max_pps: $max_pps, precision_pct: $precision_pct, max_iterations: $max_iterations},
		results: $results
	}' >"$SUMMARY_JSON"

EXPECTED_RESULTS=$(( ${#PROFILE_ARR[@]} * ${#TARGET_ARR[@]} ))
ACTUAL_RESULTS=$(jq -r '.results | length' "$SUMMARY_JSON")
if [ "$ACTUAL_RESULTS" -lt 1 ] || [ "$ACTUAL_RESULTS" -ne "$EXPECTED_RESULTS" ]; then
	die "benchmark produced ${ACTUAL_RESULTS} result(s), expected ${EXPECTED_RESULTS}"
fi
if ! jq -e 'all(.results[]; (.probes | length) >= 1)' "$SUMMARY_JSON" >/dev/null 2>&1; then
	die "benchmark result contains zero probes"
fi

SUMMARY_MD="$TMP/summary.md"
{
	echo "# xpf RFC 2544 NDR / PDR Summary"
	echo ""
	echo "| Profile | Metric | Loss Tol (%) | Req (pps) | Achieved (pps) | Achieved (Mpps) | Iters | p50 (ns) | p99 (ns) | p99.9 (ns) | Status |"
	echo "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
	jq -r '
		def fmt_lat(v):
			if (.latency_available | not) then
				(if .latency_skewed then "unavailable (skewed)" else "unavailable" end)
			elif .latency_skewed then
				"\(v) (skewed)"
			else
				(v | tostring)
			end;
		.results[] |
		[
			.profile,
			.metric,
			(.tolerance_pct | tostring),
			(.requested_rate_pps | tostring),
			(.achieved_rate_pps | tostring),
			(.rate_mpps | tostring),
			(.iterations | tostring),
			fmt_lat(.latency_p50_ns),
			fmt_lat(.latency_p99_ns),
			fmt_lat(.latency_p999_ns),
			.stop_reason
		] | "| " + join(" | ") + " |"' "$SUMMARY_JSON"
} >"$SUMMARY_MD"

if [ -n "$JSON_OUT" ]; then
	cp "$SUMMARY_JSON" "$JSON_OUT"
fi
if [ -n "$MD_OUT" ]; then
	cp "$SUMMARY_MD" "$MD_OUT"
fi
if [ -z "$JSON_OUT" ] && [ -z "$MD_OUT" ]; then
	cat "$SUMMARY_MD"
fi
exit 0
