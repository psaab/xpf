#!/usr/bin/env bash
# Compare a PR throughput window against its fresh baseline and control
# cells and emit exactly one ledger row for the judged window.
#
#   compare-gate.sh <pr_root> <pr_deb> <pr_deb_version> <pr_source_sha> \
#       <pr_runtime_version> <baseline_out> <pr_out> <control_out> <out> \
#       [repeat_pr_out repeat_control_out]
#
# Retransmit judging (#19043, docs/close-all-issues-plan.md §6.4):
# - Multi-stream (-P 12 -t 10 -R, N=5 runs/family): per-run criterion marks an
#   arm WORSE iff median(PR) > median(M) AND Q3(PR) > Q3(M) using inclusive
#   quartiles (statistics.quantiles(..., n=4, method='inclusive')). If pair 1
#   is NOT WORSE in either family, PASS immediately. When pair 2
#   (repeat_pr_out + repeat_control_out) is supplied, master runs are pooled
#   (M_pooled = M_1 U M_2, N=10) and multi-stream FAILs iff BOTH PR_1 and PR_2
#   are WORSE against M_pooled in the same family; otherwise PASS (variance
#   cleared by 2-arm pooled check).
# - Single-stream (1 run/leg): compared against fresh same-window master
#   control (not stale baseline). Single exceedance in pair 1 blocks until a
#   paired repeat is provided; in 2-arm mode, FAILs iff exceedance reproduces
#   on the same leg in both pairs.
# - When pair 2 used a bumped deb version (to satisfy apt non-downgrade after
#   pair 1's control deploy), pass XPF_REPEAT_PR_DEB and
#   XPF_REPEAT_PR_DEB_VERSION; pair 2's deployed-identity.txt is attested
#   against that deb and the same PR_SHA before any verdict is computed.
#
# The PR identity evidence (<pr_out>/deployed-identity.txt) is validated
# BEFORE any verdict is computed or printed, and before any ledger shard
# is emitted (#18977). Identity records are selected by their ^node0= /
# ^node1= line prefix (never by position: the producer file may carry
# unrelated header lines), there must be exactly one record per node,
# and every record must carry running_sha, helper_sha, deb_version and
# source_sha. Both nodes' running/helper SHAs must equal the pinned
# deb's staged manifest SHAs (deploy_manifest_sha_from_deb), so the
# --exe-check/--helper-exe-check MATCH attestation written to the ledger
# is earned by comparison here, never asserted unconditionally.
# Each record's node token must match the corresponding FW0/FW1 value loaded
# from cluster-env.sh. XPF_GATE_ID is mandatory, and the decision is printed
# only after harness_result_emit has successfully committed its ledger shard.
#
# Connectivity scoring (#19544) fails closed per the test-connectivity.sh and
# harness-result.sh contracts: baseline, PR, and control connectivity.log
# transcripts must each carry a single self-consistent `Results:` summary with
# measured `cluster:` cells covering every baseline cluster cell key (no
# duplicate/swapped cell padding), no wrapper VOID/no-row markers, no
# VOID/ABORT_CAUSE/CLOCK_VOID/FATAL/F-158 invalidation, and no disallowed
# cluster skips; PR/connectivity-comparison.txt is mandatory and parsed
# strictly (verdict=PASS/FAIL/VOID). A genuine uncontended new PR cluster FAIL
# cell stays FAIL over ordinary PR VOIDs and missing/VOID comparison records
# (Precedence rule 1), while F-158 global invalidation (VOID: / rc=77) and
# hard/baseline/control VOIDs always produce VOID with zero leaked FAIL lines
# (Precedence rule 2).
#
# On any missing, unparsable or mismatched identity evidence this script
# fails non-zero BEFORE a verdict exists: nothing matching `verdict=`
# reaches stdout and no ledger shard is written. A window whose identity
# cannot be attested is not judged at all.
set -euo pipefail
PR_ROOT=${1:?PR worktree required}
PR_DEB=${2:?PR deb required}
PR_DEB_VERSION=${3:?PR deb version required}
PR_SHA=${4:?PR source SHA required}
# shellcheck disable=SC2034  # positional for compatibility; currently unused
PR_RUNTIME_VERSION=${5:?PR runtime VERSION required}
BASELINE_OUT=${6:?fresh baseline artifacts required}
PR_OUT=${7:?PR artifacts required}
CONTROL_OUT=${8:?fresh control artifacts required}
OUT=${9:?comparison artifacts required}
REPEAT_PR_OUT=${10:-}
REPEAT_CONTROL_OUT=${11:-}
if [[ -n "$REPEAT_PR_OUT" && -z "$REPEAT_CONTROL_OUT" ]] || [[ -z "$REPEAT_PR_OUT" && -n "$REPEAT_CONTROL_OUT" ]]; then
	echo "paired repeat requires both repeat_pr_out and repeat_control_out" >&2
	exit 77
fi
REPEAT_PR_DEB=${XPF_REPEAT_PR_DEB:-}
REPEAT_PR_DEB_VERSION=${XPF_REPEAT_PR_DEB_VERSION:-}
if [[ -n "$REPEAT_PR_DEB" && -z "$REPEAT_PR_DEB_VERSION" ]] || [[ -z "$REPEAT_PR_DEB" && -n "$REPEAT_PR_DEB_VERSION" ]]; then
	echo "XPF_REPEAT_PR_DEB and XPF_REPEAT_PR_DEB_VERSION must be set together" >&2
	exit 77
fi
if [[ -z "$REPEAT_PR_OUT" ]] && [[ -n "$REPEAT_PR_DEB" || -n "$REPEAT_PR_DEB_VERSION" ]]; then
	echo "XPF_REPEAT_PR_DEB and XPF_REPEAT_PR_DEB_VERSION require repeat_pr_out and repeat_control_out" >&2
	exit 77
fi
if [[ -n "$REPEAT_PR_OUT" && -z "$REPEAT_PR_DEB" ]]; then
	REPEAT_PR_DEB="$PR_DEB"
	REPEAT_PR_DEB_VERSION="$PR_DEB_VERSION"
fi
CONTROL_DEB=${XPF_CONTROL_DEB:-}
REPEAT_CONTROL_DEB=${XPF_REPEAT_CONTROL_DEB:-}
if [[ -z "$REPEAT_CONTROL_OUT" && -n "$REPEAT_CONTROL_DEB" ]]; then
	echo "XPF_REPEAT_CONTROL_DEB requires repeat_pr_out and repeat_control_out" >&2
	exit 77
fi
if [[ -n "$REPEAT_CONTROL_OUT" && -z "$REPEAT_CONTROL_DEB" ]]; then
	REPEAT_CONTROL_DEB="$CONTROL_DEB"
fi
GATE_ID=${XPF_GATE_ID:-}
if [[ -z "$GATE_ID" ]]; then
	echo "XPF_GATE_ID is required" >&2
	exit 2
fi
TRACKED_CONNECTIVITY_FAILS=${XPF_TRACKED_CONNECTIVITY_FAILS:-}
if [[ -n "$TRACKED_CONNECTIVITY_FAILS" ]] && [[ ! -f "$TRACKED_CONNECTIVITY_FAILS" || ! -r "$TRACKED_CONNECTIVITY_FAILS" ]]; then
	echo "XPF_TRACKED_CONNECTIVITY_FAILS must be a readable regular file: $TRACKED_CONNECTIVITY_FAILS" >&2
	exit 77
fi
OFFPATH_CONTROL_FILE=${XPF_OFFPATH_CONTROL_FILE:-}
if [[ -n "$OFFPATH_CONTROL_FILE" ]] && [[ ! -f "$OFFPATH_CONTROL_FILE" || ! -r "$OFFPATH_CONTROL_FILE" ]]; then
	echo "XPF_OFFPATH_CONTROL_FILE must be a readable regular file: $OFFPATH_CONTROL_FILE" >&2
	exit 77
fi
mkdir -p "$OUT"

# Reject aliased or duplicate cell directories pre-verdict so a caller cannot
# reuse pair 1 or PR artifacts as pair 2 or control evidence.
if ! python3 -I - "$BASELINE_OUT" "$PR_OUT" "$CONTROL_OUT" "$REPEAT_PR_OUT" "$REPEAT_CONTROL_OUT" <<'PY'
import pathlib, sys

labeled = [
    ("baseline", sys.argv[1]),
    ("pr", sys.argv[2]),
    ("control", sys.argv[3]),
]
if sys.argv[4] or sys.argv[5]:
    labeled.extend([
        ("repeat_pr", sys.argv[4]),
        ("repeat_control", sys.argv[5]),
    ])
seen = {}
for label, raw in labeled:
    resolved = pathlib.Path(raw).resolve()
    if resolved in seen:
        raise SystemExit(
            f"aliased cell directories: {label} and {seen[resolved]} both resolve to {resolved}"
        )
    seen[resolved] = label
PY
then
	exit 77
fi

export BPFRX_CLUSTER_ENV=test/incus/loss-userspace-cluster.env
source "$PR_ROOT/test/incus/cluster-env.sh"
source "$PR_ROOT/test/incus/deploy-lib.sh"
source "$PR_ROOT/test/incus/harness-result.sh"
if [[ -z "$FW0" || -z "$FW1" || "$FW0" == "$FW1" ]]; then
	echo "cluster env must provide two distinct node refs for identity validation" >&2
	exit 77
fi

# ── Identity first ────────────────────────────────────────────────────
# Gather the PR identity captured during its own locked cell. The node
# is now on master after the follow-up control, so never query runtime
# binaries here. Every failure below exits before the verdict section
# runs, so no `verdict=` line and no ledger shard can escape ahead of
# the attestation they would claim.
parse_deployed_identity() {
	local label="$1" identity="$2"
	if [[ ! -s "$identity" ]]; then
		echo "missing $label deployed identity evidence: $identity" >&2
		exit 77
	fi

	# Parse into a checked variable: a failing parser must abort the gate,
	# never dissolve into an empty array that set -u detonates later
	# (#18977: `readarray < <(...)` masked exactly that failure).
	local parsed_identity=""
	if ! parsed_identity=$(python3 -I - "$identity" "$FW0" "$FW1" <<'PY'
import pathlib, sys

required = ("running_sha", "helper_sha", "deb_version", "source_sha")
expected_hosts = (sys.argv[2], sys.argv[3])
records = {}
package_path = ""
for line in pathlib.Path(sys.argv[1]).read_text().splitlines():
    if line.startswith("package="):
        package_path = line.split("=", 1)[1].strip()
        continue
    node = None
    if line.startswith("node0="):
        node = 0
    elif line.startswith("node1="):
        node = 1
    else:
        continue
    if node in records:
        raise SystemExit(f"duplicate identity record for node{node}")
    fields = {}
    for token in line.split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if key in fields:
            raise SystemExit(f"duplicate {key} in node{node} identity record")
        fields[key] = value
    records[node] = fields
for node in (0, 1):
    if node not in records:
        raise SystemExit(f"missing identity record for node{node}")
    hostname = records[node].get(f"node{node}", "")
    if not hostname or hostname != expected_hosts[node]:
        raise SystemExit(
            f"node{node} identity hostname {hostname!r} does not match "
            f"cluster ref {expected_hosts[node]!r}"
        )
    for key in required:
        if not records[node].get(key):
            raise SystemExit(f"missing {key} in node{node} identity record")
if records[0]["node0"] == records[1]["node1"]:
    raise SystemExit("node identity records name the same host")
for node in (0, 1):
    vals = [records[node][k] for k in required]
    vals.append(records[node].get("manifest_sha", ""))
    vals.append(package_path)
    for v in vals:
        if "|" in v or "\n" in v or "\r" in v:
            raise SystemExit(f"illegal delimiter or control char in node{node} identity value")
    print("|".join(vals))
PY
	); then
		echo "unparsable $label deployed identity evidence: $identity" >&2
		exit 77
	fi
	local -a ids=()
	mapfile -t ids <<<"$parsed_identity"
	if [[ ${#ids[@]} -ne 2 ]]; then
		echo "$label deployed identity evidence must yield exactly two node records" >&2
		exit 77
	fi
	# Non-whitespace IFS delimiter ('|') prevents bash from collapsing adjacent
	# empty fields (e.g. empty manifest_sha before package_path) and shifting columns.
	IFS='|' read -r PARSED_RUN_SHA0 PARSED_RUN_HELPER0 PARSED_DEB_VERSION0 PARSED_SOURCE_SHA0 PARSED_MANIFEST_SHA0 PARSED_PACKAGE_PATH <<<"${ids[0]}"
	IFS='|' read -r PARSED_RUN_SHA1 PARSED_RUN_HELPER1 PARSED_DEB_VERSION1 PARSED_SOURCE_SHA1 PARSED_MANIFEST_SHA1 _ <<<"${ids[1]}"
}

validate_pr_identity() {
	local label="$1" cell_out="$2" deb="$3" deb_version="$4" expected_sha="$5"
	parse_deployed_identity "$label" "$cell_out/deployed-identity.txt"
	local run_sha0="$PARSED_RUN_SHA0" run_helper0="$PARSED_RUN_HELPER0"
	local running_version0="$PARSED_DEB_VERSION0" runtime_sha0="$PARSED_SOURCE_SHA0"
	local run_sha1="$PARSED_RUN_SHA1" run_helper1="$PARSED_RUN_HELPER1"
	local running_version1="$PARSED_DEB_VERSION1" runtime_sha1="$PARSED_SOURCE_SHA1"

	# The pinned deb is the ground truth for what should be running: both
	# nodes' running and helper SHAs must equal the staged bytes inside it,
	# not merely agree with each other (a pair of nodes running the same
	# wrong build attests nothing).
	local xpfd_sha helper_sha
	if ! xpfd_sha=$(deploy_manifest_sha_from_deb "$deb" xpfd); then
		echo "cannot read xpfd manifest SHA from pinned deb: $deb" >&2
		exit 77
	fi
	if ! helper_sha=$(deploy_manifest_sha_from_deb "$deb" xpf-userspace-dp); then
		echo "cannot read xpf-userspace-dp manifest SHA from pinned deb: $deb" >&2
		exit 77
	fi
	if [[ "$run_sha0" != "$xpfd_sha" || "$run_sha1" != "$xpfd_sha" ||
		"$run_helper0" != "$helper_sha" || "$run_helper1" != "$helper_sha" ||
		"$running_version0" != "$deb_version" || "$running_version1" != "$deb_version" ||
		"$runtime_sha0" != "$expected_sha" || "$runtime_sha1" != "$expected_sha" ]]; then
		echo "$label identity evidence does not match the pinned deb" >&2
		exit 77
	fi
	VALIDATED_XPFD_SHA="$xpfd_sha"
	VALIDATED_HELPER_SHA="$helper_sha"
	VALIDATED_RUN_SHA0="$run_sha0"
	VALIDATED_RUN_SHA1="$run_sha1"
	VALIDATED_RUN_HELPER0="$run_helper0"
	VALIDATED_RUN_HELPER1="$run_helper1"
}

validate_control_identity() {
	local label="$1" cell_out="$2" forbidden_sha="$3" ctrl_deb="${4:-}"
	parse_deployed_identity "$label" "$cell_out/deployed-identity.txt"
	if [[ -z "$PARSED_MANIFEST_SHA0" || -z "$PARSED_MANIFEST_SHA1" ]]; then
		echo "$label identity evidence missing manifest_sha" >&2
		exit 77
	fi
	if [[ "$PARSED_RUN_SHA0" != "$PARSED_MANIFEST_SHA0" ||
		"$PARSED_RUN_SHA1" != "$PARSED_MANIFEST_SHA1" ]]; then
		echo "$label running_sha does not match its manifest_sha (stale control binary)" >&2
		exit 77
	fi
	if [[ "$PARSED_RUN_SHA0" != "$PARSED_RUN_SHA1" ||
		"$PARSED_RUN_HELPER0" != "$PARSED_RUN_HELPER1" ||
		"$PARSED_MANIFEST_SHA0" != "$PARSED_MANIFEST_SHA1" ||
		"$PARSED_DEB_VERSION0" != "$PARSED_DEB_VERSION1" ||
		"$PARSED_SOURCE_SHA0" != "$PARSED_SOURCE_SHA1" ]]; then
		echo "$label identity evidence disagrees between node0 and node1" >&2
		exit 77
	fi
	if [[ "$PARSED_SOURCE_SHA0" == "$forbidden_sha" ]]; then
		echo "$label identity source_sha matches PR_SHA ($forbidden_sha): control cannot be the PR build" >&2
		exit 77
	fi
	local deb="${ctrl_deb:-$PARSED_PACKAGE_PATH}"
	if [[ -z "$deb" ]]; then
		echo "$label identity evidence missing pinned master deb (set XPF_CONTROL_DEB or package= header)" >&2
		exit 77
	fi
	if [[ -n "$ctrl_deb" && -n "$PARSED_PACKAGE_PATH" ]]; then
		local resolved_env resolved_hdr
		resolved_env=$(readlink -f "$ctrl_deb" 2>/dev/null || printf '%s' "$ctrl_deb")
		resolved_hdr=$(readlink -f "$PARSED_PACKAGE_PATH" 2>/dev/null || printf '%s' "$PARSED_PACKAGE_PATH")
		if [[ "$resolved_env" != "$resolved_hdr" ]]; then
			echo "$label XPF_CONTROL_DEB ($ctrl_deb) disagrees with deployed-identity package= ($PARSED_PACKAGE_PATH)" >&2
			exit 77
		fi
	fi
	if [[ ! -f "$deb" || ! -r "$deb" ]]; then
		echo "$label pinned master deb is not a readable regular file: $deb" >&2
		exit 77
	fi
	local ctrl_xpfd_sha ctrl_helper_sha
	if ! ctrl_xpfd_sha=$(deploy_manifest_sha_from_deb "$deb" xpfd); then
		echo "cannot read xpfd manifest SHA from $label pinned deb: $deb" >&2
		exit 77
	fi
	if ! ctrl_helper_sha=$(deploy_manifest_sha_from_deb "$deb" xpf-userspace-dp); then
		echo "cannot read xpf-userspace-dp manifest SHA from $label pinned deb: $deb" >&2
		exit 77
	fi
	if [[ "$PARSED_RUN_SHA0" != "$ctrl_xpfd_sha" ||
		"$PARSED_MANIFEST_SHA0" != "$ctrl_xpfd_sha" ||
		"$PARSED_RUN_HELPER0" != "$ctrl_helper_sha" ]]; then
		echo "$label identity evidence does not match its pinned master deb ($deb)" >&2
		exit 77
	fi
	VALIDATED_CONTROL_SOURCE_SHA="$PARSED_SOURCE_SHA0"
}

validate_pr_identity "PR" "$PR_OUT" "$PR_DEB" "$PR_DEB_VERSION" "$PR_SHA"
pr_xpfd_sha="$VALIDATED_XPFD_SHA"
pr_helper_sha="$VALIDATED_HELPER_SHA"
pr_run_sha0="$VALIDATED_RUN_SHA0"
pr_run_sha1="$VALIDATED_RUN_SHA1"
pr_run_helper0="$VALIDATED_RUN_HELPER0"
pr_run_helper1="$VALIDATED_RUN_HELPER1"
if [[ -n "$REPEAT_PR_OUT" ]]; then
	validate_pr_identity "repeat PR" "$REPEAT_PR_OUT" "$REPEAT_PR_DEB" "$REPEAT_PR_DEB_VERSION" "$PR_SHA"
fi

# #20586: control deployed-identity.txt is mandatory for every control arm
# (never optional), attested against manifest_sha and its pinned master deb.
validate_control_identity "fresh master control" "$CONTROL_OUT" "$PR_SHA" "$CONTROL_DEB"
ctrl1_source_sha="$VALIDATED_CONTROL_SOURCE_SHA"
if [[ -n "$REPEAT_CONTROL_OUT" ]]; then
	validate_control_identity "repeat fresh master control" "$REPEAT_CONTROL_OUT" "$PR_SHA" "$REPEAT_CONTROL_DEB"
	if [[ "$VALIDATED_CONTROL_SOURCE_SHA" != "$ctrl1_source_sha" ]]; then
		echo "repeat fresh master control source_sha ($VALIDATED_CONTROL_SOURCE_SHA) differs from pair-1 control ($ctrl1_source_sha)" >&2
		exit 77
	fi
fi

# ── Verdict ───────────────────────────────────────────────────────────
# Only now, with the identity attested, may a verdict be computed.
# The decision file is not printed until harness_result_emit has committed
# its shard; a refused or failed emit therefore cannot leave verdict output.
rm -f "$OUT/gate-decision.txt"
if python3 -I - "$BASELINE_OUT" "$PR_OUT" "$CONTROL_OUT" "$OUT/gate-decision.txt" "$REPEAT_PR_OUT" "$REPEAT_CONTROL_OUT" "$TRACKED_CONNECTIVITY_FAILS" "$OFFPATH_CONTROL_FILE" <<'PY'
import collections,csv,pathlib,re,statistics,sys
baseline,pr,control,out=map(pathlib.Path,sys.argv[1:5])
repeat_pr=pathlib.Path(sys.argv[5]) if sys.argv[5] else None
repeat_control=pathlib.Path(sys.argv[6]) if sys.argv[6] else None
tracked_fails_path=pathlib.Path(sys.argv[7]) if sys.argv[7] else None
offpath_arg=sys.argv[8] if len(sys.argv)>8 else ''
offpath_control_path=pathlib.Path(offpath_arg) if offpath_arg else (pr/'offpath-control.txt')
has_repeat=(repeat_pr is not None and repeat_control is not None)
issues=[]
voids=[]
notes=[]
expected={*(f'single-v{v}-{direction}' for v in (4,6) for direction in ('push','reverse')),
          *(f'multi-v{v}-r{i}' for v in (4,6) for i in range(1,6))}

CELL_RE=re.compile(r'^  (PASS|FAIL|SKIP|VOID)  (.*)$')
SUMMARY_RE=re.compile(r'^\s*Results:\s+([0-9]+)\s+passed,\s+([0-9]+)\s+failed,\s+([0-9]+)\s+skipped\s*$')
GLOBAL_VOID_RE=re.compile(r'^\s*VOID:\s*(.*)$')
HARNESS_VOID_RE=re.compile(r'^harness-result:\s+recorded\s+.*\bverdict=VOID\b')
HARNESS_NOROW_RE=re.compile(r'^harness-result:\s+NO ROW WRITTEN\b')
ABORT_CAUSE_RE=re.compile(r'^ABORT_CAUSE=(.*)$')
CLOCK_VOID_RE=re.compile(r'^CLOCK_VOID:\s*(.*)$')
CLOCK_PRECOND_RE=re.compile(r'^CLOCK_PRECONDITION:\s*(.*)$')
FATAL_RE=re.compile(r'^FATAL:\s*(.*)$')
VERDICT_RE=re.compile(r'^verdict=(.*)$')

def is_benign_standalone_skip(desc):
    return (
        desc == 'xpf-fw not running — skipping standalone tests'
        or desc.startswith('standalone:')
    )

def is_legacy_key_parity_skip(desc):
    return (
        desc.startswith('cluster: 5-way control-link key-ID parity')
        and 'legacy hand-keyed cluster without CLUSTER_AUTH_KEY_FILE' in desc
    )

def cluster_cell_key(desc):
    rest=desc[len('cluster:'):].strip()
    if rest.startswith('Group12 read-only neighbor identity on the RG owner'):
        return 'cluster: Group12 read-only neighbor identity on the RG owner'
    cut=len(rest)
    for sep in (' (',': '):
        idx=rest.find(sep)
        if idx!=-1 and idx<cut:
            cut=idx
    return f'cluster: {rest[:cut].strip()}'

def read_summary(cell,name,pr_noflow_voids=None):
    path=cell/'throughput'/'summary.tsv'
    if not path.is_file():
        voids.append(f'{name}: missing {path}')
        return {}
    try:
        rows=list(csv.DictReader(path.open(),delimiter='\t'))
        d={}
        dups=[]
        for r in rows:
            cell_name=r.get('cell')
            if not cell_name:
                voids.append(f'{name}: empty cell name in {path}')
                continue
            if cell_name in d:
                dups.append(cell_name)
            else:
                d[cell_name]=r
        if dups:
            voids.append(f'{name}: duplicate iperf cells {sorted(set(dups))}')
        missing=expected-d.keys()
        if missing:
            voids.append(f'{name}: missing iperf cells {sorted(missing)}')
        for n in expected & d.keys():
            r=d[n]
            raw_retr=r.get('retransmits')
            if raw_retr is None or raw_retr.strip()=='':
                voids.append(f'{name}: missing/empty retransmits for {n}')
                continue
            cmd_rc=int(r['command_rc'])
            if cmd_rc==77:
                voids.append(f'{name}: throughput cell {n} exited rc=77 (F-158 lock-contention invocation VOID)')
            elif cmd_rc!=0 or int(r['receiver_bps'])<=0 or int(r['receiver_bytes'])<=0 or int(raw_retr)<0:
                msg=f'{name}: invalid/no-flow {n} rc={r["command_rc"]} receiver_bps={r["receiver_bps"]} bytes={r["receiver_bytes"]} retransmits={raw_retr}'
                if pr_noflow_voids is not None:
                    pr_noflow_voids.append(msg)
                else:
                    voids.append(msg)
        return d
    except Exception as e:
        voids.append(f'{name}: cannot parse {path}: {e}')
        return {}

def parse_rc_file(path,required=True,expected_key=None):
    if not path.is_file():
        if required:
            voids.append(f'missing result record {path}')
        return None,None
    try:
        lines=[ln.strip() for ln in path.read_text(errors='replace').splitlines() if ln.strip()]
        if len(lines)!=1:
            raise ValueError(f'expected 1 non-empty record line, found {len(lines)}')
        raw=lines[0]
        if '=' not in raw:
            raise ValueError("missing '=' delimiter")
        key,val=raw.split('=',1)
        key=key.strip()
        val=val.strip()
        if expected_key is not None and key!=expected_key:
            raise ValueError(f'expected record key {expected_key!r}, got {key!r}')
        return int(val),None
    except Exception as e:
        err=f'invalid result record {path}: {e}'
        if required:
            voids.append(err)
        return None,err

def rc_file(cell,path,expected_key=None):
    val,_=parse_rc_file(cell/path,required=True,expected_key=expected_key)
    return val

def inspect_connectivity(cell,name):
    log_path=cell/'connectivity'/'connectivity.log'
    res={
        'hard_voids':[],
        'ordinary_voids':[],
        'pass_cells':[],
        'fail_cells':[],
        'skip_cells':[],
        'void_cells':[],
        'legacy_parity_skips':set(),
        'cluster_keys':set(),
        'duplicate_cluster_keys':[],
        'cluster_measured':0,
    }
    if not log_path.is_file():
        res['hard_voids'].append(f'{name}: missing connectivity record {log_path}')
        return res

    conn_rc,rc_err=parse_rc_file(cell/'connectivity-result.txt',required=False,expected_key='connectivity_rc')
    if rc_err is not None:
        res['hard_voids'].append(f'{name}: {rc_err}')
    elif conn_rc==77:
        res['hard_voids'].append(f'{name}: connectivity exited rc=77 (F-158 lock-contention invocation VOID)')
    elif conn_rc is not None and conn_rc not in (0,1):
        res['hard_voids'].append(f'{name}: connectivity exited rc={conn_rc} (non-PASS/non-FAIL status)')

    try:
        log_text=log_path.read_text(errors='replace')
    except OSError as e:
        res['hard_voids'].append(f'{name}: cannot read connectivity record {log_path}: {e}')
        return res

    summaries=[]
    global_voids=[]
    wrapper_voids=[]
    abort_causes=[]
    clock_voids=[]
    fatal_lines=[]
    disallowed_skips=[]

    for line in log_text.splitlines():
        m=CELL_RE.match(line)
        if m:
            kind,body=m.group(1),m.group(2).strip()
            if not body:
                res['hard_voids'].append(f'{name}: malformed blank {kind} cell line in {log_path}')
                continue
            if kind=='PASS':
                res['pass_cells'].append(body)
            elif kind=='FAIL':
                res['fail_cells'].append(body)
            elif kind=='SKIP':
                res['skip_cells'].append(body)
                if is_benign_standalone_skip(body):
                    pass
                elif is_legacy_key_parity_skip(body):
                    res['legacy_parity_skips'].add(body)
                else:
                    disallowed_skips.append(body)
            elif kind=='VOID':
                res['void_cells'].append(body)
            continue

        m=SUMMARY_RE.match(line)
        if m:
            sp=int(m.group(1))
            sf=int(m.group(2))
            ss=int(m.group(3))
            summaries.append((sp,sf,ss))
            continue

        if HARNESS_VOID_RE.match(line) or HARNESS_NOROW_RE.match(line):
            wrapper_voids.append(line.strip())
            continue

        m=GLOBAL_VOID_RE.match(line)
        if m:
            global_voids.append(m.group(1).strip() or 'VOID')
            continue

        m=ABORT_CAUSE_RE.match(line)
        if m:
            abort_causes.append(m.group(1).strip() or 'unknown')
            continue

        m=CLOCK_VOID_RE.match(line)
        if m:
            clock_voids.append(m.group(1).strip() or 'CLOCK_VOID')
            continue

        m=CLOCK_PRECOND_RE.match(line)
        if m:
            toks=m.group(1).split()
            if 'resync=1' in toks or 'verdict=VOID' in toks:
                clock_voids.append(m.group(1).strip())
            continue

        m=FATAL_RE.match(line)
        if m:
            fatal_lines.append(m.group(1).strip() or 'FATAL')
            continue

    seen_cluster_keys=set()
    for desc in (*res['pass_cells'],*res['fail_cells']):
        if not desc.startswith('cluster:'):
            continue
        key=cluster_cell_key(desc)
        if key in seen_cluster_keys:
            res['duplicate_cluster_keys'].append(key)
        else:
            seen_cluster_keys.add(key)
    res['cluster_keys']=seen_cluster_keys
    res['cluster_measured']=len(seen_cluster_keys)

    if wrapper_voids:
        res['hard_voids'].append(f'{name}: connectivity wrapper recorded VOID/no-row: {wrapper_voids[-1]}')

    if global_voids:
        res['hard_voids'].append(f'{name}: connectivity global invalidation: {global_voids[-1]}')

    if len(summaries)>1:
        res['hard_voids'].append(f'{name}: connectivity transcript has {len(summaries)} Results: summaries (ambiguous)')
    elif len(summaries)==1:
        sp,sf,ss=summaries[0]
        if len(res['pass_cells'])!=sp or len(res['fail_cells'])!=sf:
            res['hard_voids'].append(
                f'{name}: connectivity summary ({sp} passed, {sf} failed) disagrees with '
                f'transcript cells ({len(res["pass_cells"])} passed, {len(res["fail_cells"])} failed)'
            )
        if len(res['skip_cells'])!=ss:
            res['hard_voids'].append(
                f'{name}: connectivity summary ({ss} skipped) disagrees with '
                f'transcript skips ({len(res["skip_cells"])})'
            )
        if conn_rc==0 and sf>0:
            res['hard_voids'].append(f'{name}: connectivity exited rc=0 but summary reports {sf} failed')
        if conn_rc==1 and sf==0:
            res['hard_voids'].append(f'{name}: connectivity exited rc=1 but summary reports 0 failed')
        if sp+sf==0:
            res['ordinary_voids'].append(f'{name}: connectivity summary reports 0 passed and 0 failed (no assertions ran)')
    else:
        res['ordinary_voids'].append(f"{name}: connectivity transcript has no 'Results: <n> passed, <n> failed, <n> skipped' summary line")

    if conn_rc==0 and res['fail_cells']:
        res['hard_voids'].append(
            f'{name}: connectivity exited rc=0 but transcript recorded {len(res["fail_cells"])} FAIL cell(s)'
        )
    if res['cluster_measured']==0:
        res['hard_voids'].append(f'{name}: connectivity transcript has no measured cluster cells')
    if res['duplicate_cluster_keys']:
        res['ordinary_voids'].append(
            f'{name}: duplicate cluster connectivity cell key(s): {sorted(set(res["duplicate_cluster_keys"]))[0]}'
        )
    if res['void_cells']:
        res['ordinary_voids'].append(
            f'{name}: connectivity transcript recorded {len(res["void_cells"])} VOID cell(s): {res["void_cells"][0]}'
        )
    if abort_causes:
        res['ordinary_voids'].append(f'{name}: connectivity transcript recorded ABORT_CAUSE={abort_causes[-1]}')
    if clock_voids:
        res['ordinary_voids'].append(f'{name}: connectivity transcript recorded clock VOID/resync: {clock_voids[0]}')
    if fatal_lines:
        res['ordinary_voids'].append(f'{name}: connectivity transcript recorded FATAL: {fatal_lines[-1]}')
    if disallowed_skips:
        res['ordinary_voids'].append(f'{name}: connectivity transcript skipped required cluster check(s): {disallowed_skips[0]}')
    return res

def fmt_num(x):
    return str(int(x)) if float(x).is_integer() else f'{float(x):.2f}'.rstrip('0').rstrip('.')

def median_q3(xs):
    ordered=sorted(xs)
    _,_,q3=statistics.quantiles(ordered,n=4,method='inclusive')
    return statistics.median(ordered),q3

def is_worse(pr_vals,master_vals):
    pm,pq=median_q3(pr_vals)
    mm,mq=median_q3(master_vals)
    return (pm>mm and pq>mq),(pm,pq,mm,mq)

pr_throughput_voids=[]
b=read_summary(baseline,'baseline')
p=read_summary(pr,'PR',pr_throughput_voids)
c=read_summary(control,'fresh master control')
p2=read_summary(repeat_pr,'repeat PR',pr_throughput_voids) if has_repeat else {}
c2=read_summary(repeat_control,'repeat fresh master control') if has_repeat else {}

base_conn=inspect_connectivity(baseline,'baseline')
pr_conn=inspect_connectivity(pr,'PR')
ctrl_conn=inspect_connectivity(control,'fresh master control')

voids.extend(base_conn['hard_voids'])
voids.extend(base_conn['ordinary_voids'])
voids.extend(ctrl_conn['hard_voids'])
voids.extend(ctrl_conn['ordinary_voids'])
voids.extend(pr_conn['hard_voids'])

bf=collections.Counter(base_conn['fail_cells'])
pf=collections.Counter(pr_conn['fail_cells'])
cf=collections.Counter(ctrl_conn['fail_cells'])

pr_ordinary_voids=list(pr_conn['ordinary_voids'])
extra_pr_legacy=pr_conn['legacy_parity_skips']-base_conn['legacy_parity_skips']
if extra_pr_legacy:
    pr_ordinary_voids.append(
        f'PR: connectivity skipped legacy key-ID parity check not skipped in baseline: {sorted(extra_pr_legacy)[0]}'
    )
extra_ctrl_legacy=ctrl_conn['legacy_parity_skips']-base_conn['legacy_parity_skips']
if extra_ctrl_legacy:
    voids.append(
        f'fresh master control: connectivity skipped legacy key-ID parity check not skipped in baseline: {sorted(extra_ctrl_legacy)[0]}'
    )
base_keys=base_conn['cluster_keys']
if base_keys:
    missing_pr_keys=sorted(base_keys-pr_conn['cluster_keys'])
    if missing_pr_keys:
        pr_ordinary_voids.append(
            f'PR: missing baseline cluster connectivity cell(s): {missing_pr_keys[:3]}'
        )
    missing_ctrl_keys=sorted(base_keys-ctrl_conn['cluster_keys'])
    if missing_ctrl_keys:
        voids.append(
            f'fresh master control: missing baseline cluster connectivity cell(s): {missing_ctrl_keys[:3]}'
        )

def fail_cell_key(desc):
    return cluster_cell_key(desc) if desc.startswith('cluster:') else desc.strip()

tracked_keys=set()
if tracked_fails_path is not None:
    try:
        for raw_line in tracked_fails_path.read_text(errors='replace').splitlines():
            s=raw_line.strip()
            if not s or s.startswith('#'):
                continue
            tracked_keys.add(fail_cell_key(s))
    except OSError as e:
        voids.append(f'cannot read tracked connectivity fail list {tracked_fails_path}: {e}')

# #20654: reviewed allowlist of documented "Known environment rows" cells
# eligible for off-path control excusal (docs/regression-test-matrix.md §Known
# environment rows, docs/close-all-issues-plan.md §6.4 F1). Internal cluster
# cells (fabric, heartbeat, xpfd service, LAN/RETH VIP) are never eligible.
OFFPATH_ELIGIBLE_ENV_KEYS={
    fail_cell_key('cluster: fw0 → WAN gateway'),
    fail_cell_key('cluster: LAN host → WAN gateway cross-zone'),
    fail_cell_key('cluster: LAN host → internet'),
    fail_cell_key('cluster: LAN host → internet IPv6'),
    fail_cell_key('cluster: mtr LAN→WAN gateway'),
    fail_cell_key('cluster: mtr LAN→internet IPv4'),
    fail_cell_key('cluster: mtr LAN→internet IPv6'),
    fail_cell_key('cluster: NTP health'),
}

offpath_failed_keys=set()
offpath_passed_keys=set()
offpath_ineligible_voids=[]
if offpath_control_path.exists() and not offpath_control_path.is_file():
    voids.append(f'off-path control path is not a regular file: {offpath_control_path}')
elif offpath_control_path.is_file():
    try:
        for lineno,raw_line in enumerate(offpath_control_path.read_text(errors='replace').splitlines(),start=1):
            s=raw_line.strip()
            if not s or s.startswith('#'):
                continue
            parts=s.split(None,1)
            if len(parts)!=2 or parts[0] not in ('OFFPATH_FAIL','OFFPATH_PASS'):
                voids.append(f'invalid off-path control record {offpath_control_path}:{lineno}: {s!r}')
                continue
            key=fail_cell_key(parts[1].strip())
            if key not in OFFPATH_ELIGIBLE_ENV_KEYS:
                offpath_ineligible_voids.append(
                    f'off-path control cell {key!r} at {offpath_control_path}:{lineno} '
                    f'is outside the documented known-environment eligibility list (#20654)'
                )
                continue
            if parts[0]=='OFFPATH_FAIL':
                offpath_failed_keys.add(key)
            else:
                offpath_passed_keys.add(key)
    except OSError as e:
        voids.append(f'cannot read off-path control record {offpath_control_path}: {e}')
offpath_excused_keys=offpath_failed_keys-offpath_passed_keys
if offpath_ineligible_voids:
    pr_ordinary_voids.extend(offpath_ineligible_voids)

# #20157: only explicitly tracked product-failure keys (from
# XPF_TRACKED_CONNECTIVITY_FAILS, empty by default matching "None active" in
# docs/regression-test-matrix.md) or cells proved failing off-path in the same
# run may be excused relative to baseline. Untracked baseline FAILs invalidate
# the baseline (VOID) instead of silently excusing PR FAILs as PASS/MATCH.
excused_keys=tracked_keys|offpath_excused_keys
untracked_base_fails=[d for d in base_conn['fail_cells'] if fail_cell_key(d) not in excused_keys]
if untracked_base_fails:
    voids.append(f'baseline has untracked connectivity FAIL cell(s): {sorted(untracked_base_fails)}')

tracked_bf=collections.Counter(d for d in base_conn['fail_cells'] if fail_cell_key(d) in tracked_keys and fail_cell_key(d) not in offpath_excused_keys)
tracked_pf=collections.Counter(d for d in pr_conn['fail_cells'] if fail_cell_key(d) in tracked_keys and fail_cell_key(d) not in offpath_excused_keys)
tracked_cf=collections.Counter(d for d in ctrl_conn['fail_cells'] if fail_cell_key(d) in tracked_keys and fail_cell_key(d) not in offpath_excused_keys)
unexcused_pf=collections.Counter(d for d in pr_conn['fail_cells'] if fail_cell_key(d) not in excused_keys)
unexcused_cf=collections.Counter(d for d in ctrl_conn['fail_cells'] if fail_cell_key(d) not in excused_keys)

new_pr_fails=unexcused_pf+(tracked_pf-tracked_bf)
new_pr_cluster_fails=collections.Counter({k:v for k,v in new_pr_fails.items() if k.startswith('cluster:')})
new_ctrl_fails=unexcused_cf+(tracked_cf-tracked_bf)

pcmp=pr/'connectivity-comparison.txt'
pcmp_state='PASS'
pcmp_msg=''
if not pcmp.is_file():
    pcmp_state='VOID'
    pcmp_msg=f'missing PR connectivity comparison record {pcmp}'
else:
    try:
        pcmp_text=pcmp.read_text(errors='replace')
    except OSError as e:
        pcmp_state='VOID'
        pcmp_msg=f'cannot read PR connectivity comparison record {pcmp}: {e}'
    else:
        pcmp_verdicts=[]
        for line in pcmp_text.splitlines():
            m=VERDICT_RE.match(line.strip())
            if m:
                pcmp_verdicts.append(m.group(1).strip())
        if len(pcmp_verdicts)!=1:
            pcmp_state='VOID'
            pcmp_msg=(
                f'invalid PR connectivity comparison record {pcmp}: '
                f'expected 1 verdict= line, found {len(pcmp_verdicts)}'
            )
        elif pcmp_verdicts[0]=='PASS':
            pcmp_state='PASS'
        elif pcmp_verdicts[0]=='FAIL':
            pcmp_state='FAIL'
            pcmp_msg='PR cell connectivity comparison verdict=FAIL'
        elif pcmp_verdicts[0]=='VOID':
            pcmp_state='VOID'
            pcmp_msg='PR cell connectivity comparison verdict=VOID'
        else:
            pcmp_state='VOID'
            pcmp_msg=(
                f'invalid PR connectivity comparison record {pcmp}: '
                f'unrecognized verdict={pcmp_verdicts[0]!r}'
            )

pr_throughput_incomplete=False
if not voids:
    if pr_ordinary_voids:
        # Precedence rule 1 (test-connectivity.sh): a measured PR cluster FAIL
        # is sticky over ordinary PR VOIDs (F-158 hard/global VOIDs stay VOID).
        # With zero new PR cluster FAILs, any ordinary PR VOID fails closed.
        if new_pr_cluster_fails:
            notes.extend(f'connectivity_pr_ordinary_void={e}' for e in pr_ordinary_voids)
        else:
            voids.extend(pr_ordinary_voids)
    # #20405: PR throughput no-flow is a PR-side measurement failure, not a
    # baseline/control/F-158 global invalidation; apply the same sticky
    # connectivity-FAIL precedence so a measured new PR cluster FAIL is never
    # discarded as VOID.
    if pr_throughput_voids:
        if not voids and new_pr_cluster_fails:
            notes.extend(f'throughput_pr_ordinary_void={e}' for e in pr_throughput_voids)
            pr_throughput_incomplete=True
        else:
            voids.extend(pr_throughput_voids)
    if pcmp_state=='VOID':
        if not voids and new_pr_cluster_fails:
            notes.append(f'connectivity_comparison_diagnostic={pcmp_msg}')
        else:
            voids.append(pcmp_msg)
    if not voids:
        if new_pr_fails:
            issues.append(f'connectivity failures worsened vs baseline: {sorted(new_pr_fails.elements())}')
        if new_ctrl_fails:
            issues.append(f'fresh control has new connectivity failures vs baseline: {sorted(new_ctrl_fails.elements())}')
        if pcmp_state=='FAIL':
            issues.append(pcmp_msg)
else:
    voids.extend(pr_ordinary_voids)
    voids.extend(pr_throughput_voids)
    if pcmp_state=='VOID':
        voids.append(pcmp_msg)

# A complete measured set is a precondition; an absent/invalid sample is VOID,
# not a passing zero and not a product regression.
if not voids:
    if rc_file(baseline,'throughput-result.txt',expected_key='throughput_rc')!=0:
        voids.append(f'{baseline.name}: throughput runner did not complete successfully')
    pr_tp_rc=rc_file(pr,'throughput-result.txt',expected_key='throughput_rc')
    if not voids and pr_tp_rc==77:
        voids.append(f'{pr.name}: throughput runner exited rc=77 (F-158 lock-contention invocation VOID)')
    elif not voids and pr_tp_rc!=0:
        msg=f'{pr.name}: throughput runner did not complete successfully'
        if new_pr_cluster_fails:
            notes.append(f'throughput_pr_ordinary_void={msg}')
            pr_throughput_incomplete=True
        else:
            voids.append(msg)
    if rc_file(control,'throughput-result.txt',expected_key='throughput_rc')!=0:
        voids.append('fresh master control throughput runner did not complete successfully')
    if has_repeat:
        rep_pr_tp_rc=rc_file(repeat_pr,'throughput-result.txt',expected_key='throughput_rc')
        if not voids and rep_pr_tp_rc==77:
            voids.append('repeat PR throughput runner exited rc=77 (F-158 lock-contention invocation VOID)')
        elif not voids and rep_pr_tp_rc!=0:
            msg='repeat PR throughput runner did not complete successfully'
            if new_pr_cluster_fails:
                notes.append(f'throughput_pr_ordinary_void={msg}')
                pr_throughput_incomplete=True
            else:
                voids.append(msg)
        if rc_file(repeat_control,'throughput-result.txt',expected_key='throughput_rc')!=0:
            voids.append('repeat fresh master control throughput runner did not complete successfully')
    if rc_file(baseline,'post-health-result.txt',expected_key='post_health_rc')!=0:
        voids.append('baseline post-throughput forwarding health did not pass')
    pr_post_health=rc_file(pr,'post-health-result.txt',expected_key='post_health_rc')
    if not voids and pr_post_health!=0:
        issues.append('post-throughput PR forwarding health failed')
    # #20586: pair-2 PR post-health is mandatory in 2-arm mode (missing -> VOID,
    # non-zero -> FAIL), matching pair-1 PR post-health.
    if not voids and has_repeat:
        repeat_pr_post_health=rc_file(repeat_pr,'post-health-result.txt',expected_key='post_health_rc')
        if not voids and repeat_pr_post_health!=0:
            issues.append('repeat PR post-throughput forwarding health failed')
    if not voids and has_repeat and (repeat_control/'post-health-result.txt').exists():
        if rc_file(repeat_control,'post-health-result.txt',expected_key='post_health_rc')!=0:
            voids.append('repeat fresh master control post-throughput forwarding health did not pass')

lines=[]
if not voids:
    lines.extend((f'connectivity_baseline_failures={sorted(bf.elements())}',f'connectivity_pr_failures={sorted(pf.elements())}',
                  f'connectivity_control_failures={sorted(cf.elements())}'))
    lines.extend(notes)
if not voids and not pr_throughput_incomplete:
    for name in sorted(n for n in expected if n.startswith('single-')):
        base_retr=int(b[name]['retransmits'])
        pr_retr=int(p[name]['retransmits'])
        ctrl_retr=int(c[name]['retransmits'])
        if not has_repeat:
            lines.append(f'{name}: baseline_retransmits={base_retr} pr_retransmits={pr_retr} fresh_control_retransmits={ctrl_retr}')
            if pr_retr>ctrl_retr:
                issues.append(f'{name}: PR retransmits {pr_retr} exceed fresh master control {ctrl_retr} (paired same-window repeat required to confirm or clear, §6.4)')
        else:
            pr2_retr=int(p2[name]['retransmits'])
            ctrl2_retr=int(c2[name]['retransmits'])
            lines.append(
                f'{name}: baseline_retransmits={base_retr} pr1_retransmits={pr_retr} control1_retransmits={ctrl_retr} '
                f'pr2_retransmits={pr2_retr} control2_retransmits={ctrl2_retr}'
            )
            if pr_retr>ctrl_retr and pr2_retr>ctrl2_retr:
                issues.append(
                    f'{name}: PR retransmits exceeded fresh master control on the same leg in both pairs '
                    f'({pr_retr}>{ctrl_retr} and {pr2_retr}>{ctrl2_retr})'
                )
            elif pr_retr>ctrl_retr or pr2_retr>ctrl2_retr:
                lines.append(f'{name}: single-stream exceedance did not reproduce on the same leg across both pairs (variance cleared, §6.4)')
    for v in (4,6):
        names=[f'multi-v{v}-r{i}' for i in range(1,6)]
        bm=[int(b[n]['receiver_bps']) for n in names]
        pm=[int(p[n]['receiver_bps']) for n in names]
        cm=[int(c[n]['receiver_bps']) for n in names]
        bmed,pmed,cmed=map(int,(statistics.median(bm),statistics.median(pm),statistics.median(cm)))
        p1_vals=[int(p[n]['retransmits']) for n in names]
        c1_vals=[int(c[n]['retransmits']) for n in names]
        prr=sum(p1_vals)
        crr=sum(c1_vals)
        pct=100*pmed/bmed
        worse_p1,(pm1,pq1,cm1,cq1)=is_worse(p1_vals,c1_vals)
        # Only the below-baseline side blocks. Higher PR throughput is not a failure.
        if pmed*100 < bmed*90:
            issues.append(f'multi-v{v}: PR median {pmed} is more than 10% below baseline {bmed}')
        if not has_repeat:
            lines.append(
                f'multi-v{v}: baseline_receiver_median_bps={bmed} pr_receiver_median_bps={pmed} '
                f'pr_percent_of_baseline={pct:.2f} fresh_control_receiver_median_bps={cmed} '
                f'pr_retransmit_sum={prr} fresh_control_retransmit_sum={crr} '
                f'pr_retransmits={p1_vals} fresh_control_retransmits={c1_vals} '
                f'pr_retransmit_median={fmt_num(pm1)} pr_retransmit_q3={fmt_num(pq1)} '
                f'fresh_control_retransmit_median={fmt_num(cm1)} fresh_control_retransmit_q3={fmt_num(cq1)} '
                f'per_run_worse={str(worse_p1).lower()}'
            )
            if worse_p1:
                issues.append(
                    f'multi-v{v}: PR pair-1 retransmits WORSE than fresh master control '
                    f'(med/Q3 {fmt_num(pm1)}/{fmt_num(pq1)} vs {fmt_num(cm1)}/{fmt_num(cq1)}; '
                    f'paired same-window repeat required, §6.4)'
                )
        else:
            p2_vals=[int(p2[n]['retransmits']) for n in names]
            c2_vals=[int(c2[n]['retransmits']) for n in names]
            p2med=int(statistics.median(int(p2[n]['receiver_bps']) for n in names))
            c2med=int(statistics.median(int(c2[n]['receiver_bps']) for n in names))
            if p2med*100 < bmed*90:
                issues.append(f'multi-v{v}: repeat PR median {p2med} is more than 10% below baseline {bmed}')
            elif p2med*100 < c2med*90:
                issues.append(f'multi-v{v}: repeat PR median {p2med} is more than 10% below repeat fresh master control {c2med}')
            m_pooled=c1_vals+c2_vals
            worse1_pool,(_,_,pool_m,pool_q)=is_worse(p1_vals,m_pooled)
            worse2_pool,(pm2,pq2,_,_)=is_worse(p2_vals,m_pooled)
            lines.append(
                f'multi-v{v}: baseline_receiver_median_bps={bmed} pr_receiver_median_bps={pmed} '
                f'pr_percent_of_baseline={pct:.2f} fresh_control_receiver_median_bps={cmed} '
                f'repeat_pr_receiver_median_bps={p2med} repeat_control_receiver_median_bps={c2med} '
                f'pr1_retransmits={p1_vals} control1_retransmits={c1_vals} '
                f'pr2_retransmits={p2_vals} control2_retransmits={c2_vals} '
                f'pr1_retransmit_median={fmt_num(pm1)} pr1_retransmit_q3={fmt_num(pq1)} '
                f'pr2_retransmit_median={fmt_num(pm2)} pr2_retransmit_q3={fmt_num(pq2)} '
                f'pooled_control_retransmit_median={fmt_num(pool_m)} pooled_control_retransmit_q3={fmt_num(pool_q)} '
                f'arm1_worse_vs_pooled={str(worse1_pool).lower()} arm2_worse_vs_pooled={str(worse2_pool).lower()}'
            )
            if worse1_pool and worse2_pool:
                issues.append(
                    f'multi-v{v}: both PR arms WORSE than pooled master control '
                    f'(M_pooled N=10 med/Q3 {fmt_num(pool_m)}/{fmt_num(pool_q)}; '
                    f'P1 {fmt_num(pm1)}/{fmt_num(pq1)}, P2 {fmt_num(pm2)}/{fmt_num(pq2)})'
                )
            elif worse_p1 or worse1_pool or worse2_pool:
                lines.append(
                    f'multi-v{v}: retransmits PASS (variance cleared by 2-arm pooled check; '
                    f'M_pooled N=10 med/Q3 {fmt_num(pool_m)}/{fmt_num(pool_q)}, '
                    f'P1 worse={str(worse1_pool).lower()}, P2 worse={str(worse2_pool).lower()})'
                )
verdict='VOID' if voids else ('FAIL' if issues else 'PASS')
if verdict=='VOID':
    lines=[f'VOID: {e}' for e in voids]
else:
    lines.extend(f'FAIL: {e}' for e in issues)
lines.append(f'verdict={verdict}')
out.write_text('\n'.join(lines)+'\n')
PY
then compare_rc=0; else compare_rc=$?; fi

decision_from_file=0
if [[ "$compare_rc" -eq 0 ]] && [[ -f "$OUT/gate-decision.txt" ]] && raw_verdict=$(python3 -I -c 'import pathlib,sys; lines=pathlib.Path(sys.argv[1]).read_text(errors="replace").splitlines(); print(lines[-1].split("=",1)[1] if lines and lines[-1].startswith("verdict=") else "")' "$OUT/gate-decision.txt"); then
	case "$raw_verdict" in
	PASS | FAIL)
		verdict="$raw_verdict"
		void_reason=
		decision_from_file=1
		;;
	VOID)
		verdict=VOID
		decision_from_file=1
		void_reason=$(python3 -I - "$OUT/gate-decision.txt" <<'PY'
import pathlib, sys
reasons = [
    " ".join(line[6:].split())
    for line in pathlib.Path(sys.argv[1]).read_text(errors="replace").splitlines()
    if line.startswith("VOID: ") and line[6:].strip()
]
msg = "; ".join(reasons) if reasons else "one or more required measurement/control records were absent or invalid"
print(msg[:400])
PY
)
		;;
	*)
		verdict=VOID
		void_reason="unexpected gate decision verdict: ${raw_verdict:-<empty>}"
		;;
	esac
else
	verdict=VOID
	void_reason='comparison failed before a complete decision could be made'
fi
if [[ "$verdict" == VOID ]]; then
	harness_result_emit --gate "$GATE_ID" --env loss-userspace-cluster \
		--verdict VOID --void-reason "$void_reason" --build-git-sha "$PR_SHA" \
		--build-exe-sha256 "$pr_xpfd_sha" --running-exe-sha256 "$pr_run_sha0" \
		--running-exe-sha256-peer "$pr_run_sha1" --exe-check MATCH \
		--build-helper-exe-sha256 "$pr_helper_sha" --running-helper-exe-sha256 "$pr_run_helper0" \
		--running-helper-exe-sha256-peer "$pr_run_helper1" --helper-exe-check MATCH \
		--helper-exe-scope cluster --duration-s 120 --artifacts "$OUT" \
		--measurement-scope cluster --deb-version "$PR_DEB_VERSION" --node "$FW0" --node-peer "$FW1" || exit $?
else
	# #20810: a FAIL comparison with an incomplete/empty PR throughput cell
	# (sticky connectivity FAIL over PR throughput abort) must still publish
	# its FAIL ledger shard and print gate-decision.txt instead of raising
	# ValueError on empty receiver_bps/retransmits.
	metrics_info=$(python3 -I - "$BASELINE_OUT/throughput/summary.tsv" "$PR_OUT/throughput/summary.tsv" "$CONTROL_OUT/throughput/summary.tsv" "${REPEAT_PR_OUT:+$REPEAT_PR_OUT/throughput/summary.tsv}" "${REPEAT_CONTROL_OUT:+$REPEAT_CONTROL_OUT/throughput/summary.tsv}" <<'PY'
import csv,statistics,sys
def read(p):
    try:
        with open(p) as fh:
            return {r['cell']:r for r in csv.DictReader(fh,delimiter='\t')}
    except OSError:
        return {}
def parse_int(table,cell,col):
    r=table.get(cell)
    if not r:
        return None
    raw=(r.get(col) or '').strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None
def parse_series(table,cells,col):
    vals=[parse_int(table,n,col) for n in cells]
    return vals if all(v is not None for v in vals) else None
fmt=lambda x: str(int(x)) if float(x).is_integer() else f'{float(x):.2f}'.rstrip('0').rstrip('.')
def mq3(xs):
    o=sorted(xs)
    _,_,q3=statistics.quantiles(o,n=4,method='inclusive')
    return statistics.median(o),q3
b,p,c=map(read,sys.argv[1:4])
has_repeat=bool(sys.argv[4] and sys.argv[5])
p2=read(sys.argv[4]) if has_repeat else None
c2=read(sys.argv[5]) if has_repeat else None
items=[]
has_pr_v4_median=False
for v in (4,6):
    ns=[f'multi-v{v}-r{i}' for i in range(1,6)]
    b_bps=parse_series(b,ns,'receiver_bps')
    p_bps=parse_series(p,ns,'receiver_bps')
    c_bps=parse_series(c,ns,'receiver_bps')
    p1r=parse_series(p,ns,'retransmits')
    c1r=parse_series(c,ns,'retransmits')
    if b_bps is not None:
        items.append((f'multi_v{v}_baseline_receiver_median_bps',int(statistics.median(b_bps))))
    if p_bps is not None:
        items.append((f'multi_v{v}_pr_receiver_median_bps',int(statistics.median(p_bps))))
        if v==4:
            has_pr_v4_median=True
    if c_bps is not None:
        items.append((f'multi_v{v}_control_receiver_median_bps',int(statistics.median(c_bps))))
    if p1r is not None:
        pm1,pq1=mq3(p1r)
        items.extend(((f'multi_v{v}_pr_retransmits',sum(p1r)),
                      (f'multi_v{v}_pr_retransmits_median',fmt(pm1)),
                      (f'multi_v{v}_pr_retransmits_q3',fmt(pq1))))
    if c1r is not None:
        cm1,cq1=mq3(c1r)
        items.extend(((f'multi_v{v}_control_retransmits',sum(c1r)),
                      (f'multi_v{v}_control_retransmits_median',fmt(cm1)),
                      (f'multi_v{v}_control_retransmits_q3',fmt(cq1))))
    if has_repeat:
        p2r=parse_series(p2,ns,'retransmits')
        c2r=parse_series(c2,ns,'retransmits')
        if p2r is not None:
            pm2,pq2=mq3(p2r)
            items.extend(((f'multi_v{v}_pr2_retransmits_median',fmt(pm2)),
                          (f'multi_v{v}_pr2_retransmits_q3',fmt(pq2))))
        if c1r is not None and c2r is not None:
            poolm,poolq=mq3(c1r+c2r)
            items.extend(((f'multi_v{v}_control_pooled_retransmits_median',fmt(poolm)),
                          (f'multi_v{v}_control_pooled_retransmits_q3',fmt(poolq))))
if has_pr_v4_median:
    headline='multi_v4_pr_receiver_median_bps'
    direction='higher-better'
else:
    items.append(('pr_throughput_complete',0))
    headline='pr_throughput_complete'
    direction='higher-better'
print(headline)
print(direction)
print(' '.join(f'{k}={v}' for k,v in items))
PY
)
	headline_metric=$(printf '%s\n' "$metrics_info" | sed -n '1p')
	headline_direction=$(printf '%s\n' "$metrics_info" | sed -n '2p')
	metrics=$(printf '%s\n' "$metrics_info" | sed -n '3p')
	harness_result_emit --gate "$GATE_ID" --env loss-userspace-cluster \
		--verdict "$verdict" --headline-metric "$headline_metric" \
		--headline-direction "$headline_direction" --metrics "$metrics" \
		--build-git-sha "$PR_SHA" --build-exe-sha256 "$pr_xpfd_sha" \
		--running-exe-sha256 "$pr_run_sha0" --running-exe-sha256-peer "$pr_run_sha1" \
		--exe-check MATCH --build-helper-exe-sha256 "$pr_helper_sha" \
		--running-helper-exe-sha256 "$pr_run_helper0" --running-helper-exe-sha256-peer "$pr_run_helper1" \
		--helper-exe-check MATCH --helper-exe-scope cluster --duration-s 120 \
		--artifacts "$OUT" --measurement-scope cluster --deb-version "$PR_DEB_VERSION" \
		--node "$FW0" --node-peer "$FW1" || exit $?
fi
if [[ "$decision_from_file" -eq 1 ]]; then
	cat "$OUT/gate-decision.txt"
else
	printf 'VOID: %s\nverdict=VOID\n' "$void_reason"
fi
