#!/usr/bin/env bash
# Compare a PR throughput window against its fresh baseline and control
# cells and emit exactly one ledger row for the judged window.
#
#   compare-gate.sh <pr_root> <pr_deb> <pr_deb_version> <pr_source_sha> \
#       <pr_runtime_version> <baseline_out> <pr_out> <control_out> <out>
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
GATE_ID=${XPF_GATE_ID:-}
if [[ -z "$GATE_ID" ]]; then
	echo "XPF_GATE_ID is required" >&2
	exit 2
fi
mkdir -p "$OUT"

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
identity="$PR_OUT/deployed-identity.txt"
if [[ ! -s "$identity" ]]; then
	echo "missing PR deployed identity evidence: $identity" >&2
	exit 77
fi

# Parse into a checked variable: a failing parser must abort the gate,
# never dissolve into an empty array that set -u detonates later
# (#18977: `readarray < <(...)` masked exactly that failure).
parsed_identity=""
if ! parsed_identity=$(python3 -I - "$identity" "$FW0" "$FW1" <<'PY'
import pathlib, sys

required = ("running_sha", "helper_sha", "deb_version", "source_sha")
expected_hosts = (sys.argv[2], sys.argv[3])
records = {}
for line in pathlib.Path(sys.argv[1]).read_text().splitlines():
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
    print("\t".join(records[node][k] for k in required))
PY
); then
	echo "unparsable PR deployed identity evidence: $identity" >&2
	exit 77
fi
mapfile -t ids <<<"$parsed_identity"
if [[ ${#ids[@]} -ne 2 ]]; then
	echo "PR deployed identity evidence must yield exactly two node records" >&2
	exit 77
fi
IFS=$'\t' read -r pr_run_sha0 pr_run_helper0 pr_running_version0 pr_runtime_sha0 <<<"${ids[0]}"
IFS=$'\t' read -r pr_run_sha1 pr_run_helper1 pr_running_version1 pr_runtime_sha1 <<<"${ids[1]}"

# The pinned deb is the ground truth for what should be running: both
# nodes' running and helper SHAs must equal the staged bytes inside it,
# not merely agree with each other (a pair of nodes running the same
# wrong build attests nothing).
if ! pr_xpfd_sha=$(deploy_manifest_sha_from_deb "$PR_DEB" xpfd); then
	echo "cannot read xpfd manifest SHA from pinned deb: $PR_DEB" >&2
	exit 77
fi
if ! pr_helper_sha=$(deploy_manifest_sha_from_deb "$PR_DEB" xpf-userspace-dp); then
	echo "cannot read xpf-userspace-dp manifest SHA from pinned deb: $PR_DEB" >&2
	exit 77
fi
if [[ "$pr_run_sha0" != "$pr_xpfd_sha" || "$pr_run_sha1" != "$pr_xpfd_sha" ||
	"$pr_run_helper0" != "$pr_helper_sha" || "$pr_run_helper1" != "$pr_helper_sha" ||
	"$pr_running_version0" != "$PR_DEB_VERSION" || "$pr_running_version1" != "$PR_DEB_VERSION" ||
	"$pr_runtime_sha0" != "$PR_SHA" || "$pr_runtime_sha1" != "$PR_SHA" ]]; then
	echo "PR identity evidence does not match the pinned deb" >&2
	exit 77
fi

# ── Verdict ───────────────────────────────────────────────────────────
# Only now, with the identity attested, may a verdict be computed.
# The decision file is not printed until harness_result_emit has committed
# its shard; a refused or failed emit therefore cannot leave verdict output.
rm -f "$OUT/gate-decision.txt"
if python3 -I - "$BASELINE_OUT" "$PR_OUT" "$CONTROL_OUT" "$OUT/gate-decision.txt" <<'PY'
import collections,csv,pathlib,re,statistics,sys
baseline,pr,control,out=map(pathlib.Path,sys.argv[1:])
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

def read_summary(cell,name):
    path=cell/'throughput'/'summary.tsv'
    if not path.is_file():
        voids.append(f'{name}: missing {path}')
        return {}
    try:
        rows=list(csv.DictReader(path.open(),delimiter='\t'))
        d={r['cell']:r for r in rows}
        missing=expected-d.keys()
        if missing:
            voids.append(f'{name}: missing iperf cells {sorted(missing)}')
        for n in expected & d.keys():
            r=d[n]
            if int(r['command_rc'])!=0 or int(r['receiver_bps'])<=0 or int(r['receiver_bytes'])<=0:
                voids.append(f'{name}: invalid/no-flow {n} rc={r["command_rc"]} receiver_bps={r["receiver_bps"]} bytes={r["receiver_bytes"]}')
        return d
    except Exception as e:
        voids.append(f'{name}: cannot parse {path}: {e}')
        return {}

def parse_rc_file(path,required=True):
    if not path.is_file():
        if required:
            voids.append(f'missing result record {path}')
        return None,None
    try:
        raw=path.read_text(errors='replace').strip()
        if '=' not in raw:
            raise ValueError("missing '=' delimiter")
        return int(raw.split('=',1)[1]),None
    except Exception as e:
        err=f'invalid result record {path}: {e}'
        if required:
            voids.append(err)
        return None,err

def rc_file(cell,path):
    val,_=parse_rc_file(cell/path,required=True)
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

    conn_rc,rc_err=parse_rc_file(cell/'connectivity-result.txt',required=False)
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

b=read_summary(baseline,'baseline')
p=read_summary(pr,'PR')
c=read_summary(control,'fresh master control')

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

new_pr_fails=pf-bf
new_pr_cluster_fails=collections.Counter({k:v for k,v in new_pr_fails.items() if k.startswith('cluster:')})
new_ctrl_fails=cf-bf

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

if not voids:
    if pr_ordinary_voids:
        # Precedence rule 1 (test-connectivity.sh): a measured PR cluster FAIL
        # is sticky over ordinary PR VOIDs (F-158 hard/global VOIDs stay VOID).
        # With zero new PR cluster FAILs, any ordinary PR VOID fails closed.
        if new_pr_cluster_fails:
            notes.extend(f'connectivity_pr_ordinary_void={e}' for e in pr_ordinary_voids)
        else:
            voids.extend(pr_ordinary_voids)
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
    if pcmp_state=='VOID':
        voids.append(pcmp_msg)

# A complete measured set is a precondition; an absent/invalid sample is VOID,
# not a passing zero and not a product regression.
if not voids:
    for cell in (baseline,pr):
        if rc_file(cell,'throughput-result.txt')!=0:
            voids.append(f'{cell.name}: throughput runner did not complete successfully')
    if rc_file(control,'throughput-result.txt')!=0:
        voids.append('fresh master control throughput runner did not complete successfully')
    if rc_file(baseline,'post-health-result.txt')!=0:
        voids.append('baseline post-throughput forwarding health did not pass')
    pr_post_health=rc_file(pr,'post-health-result.txt')
    if not voids and pr_post_health!=0:
        issues.append('post-throughput PR forwarding health failed')

lines=[]
if not voids:
    lines.extend((f'connectivity_baseline_failures={sorted(bf.elements())}',f'connectivity_pr_failures={sorted(pf.elements())}',
                  f'connectivity_control_failures={sorted(cf.elements())}'))
    lines.extend(notes)
    for name in sorted(n for n in expected if n.startswith('single-')):
        base_retr=int(b[name]['retransmits']); pr_retr=int(p[name]['retransmits'])
        lines.append(f'{name}: baseline_retransmits={base_retr} pr_retransmits={pr_retr} fresh_control_retransmits={int(c[name]["retransmits"])}')
        if pr_retr>base_retr:
            issues.append(f'{name}: PR retransmits {pr_retr} exceed master baseline {base_retr}')
    for v in (4,6):
        names=[f'multi-v{v}-r{i}' for i in range(1,6)]
        bm=[int(b[n]['receiver_bps']) for n in names]
        pm=[int(p[n]['receiver_bps']) for n in names]
        cm=[int(c[n]['receiver_bps']) for n in names]
        bmed,pmed,cmed=map(int,(statistics.median(bm),statistics.median(pm),statistics.median(cm)))
        prr=sum(int(p[n]['retransmits']) for n in names)
        crr=sum(int(c[n]['retransmits']) for n in names)
        pct=100*pmed/bmed
        lines.append(f'multi-v{v}: baseline_receiver_median_bps={bmed} pr_receiver_median_bps={pmed} pr_percent_of_baseline={pct:.2f} fresh_control_receiver_median_bps={cmed} pr_retransmit_sum={prr} fresh_control_retransmit_sum={crr}')
        # Only the below-baseline side blocks. Higher PR throughput is not a failure.
        if pmed*100 < bmed*90:
            issues.append(f'multi-v{v}: PR median {pmed} is more than 10% below baseline {bmed}')
        if prr>crr:
            issues.append(f'multi-v{v}: PR retransmit sum {prr} exceeds fresh master control {crr}')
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
	metrics=$(python3 -I - "$BASELINE_OUT/throughput/summary.tsv" "$PR_OUT/throughput/summary.tsv" "$CONTROL_OUT/throughput/summary.tsv" <<'PY'
import csv,statistics,sys
read=lambda p:{r['cell']:r for r in csv.DictReader(open(p),delimiter='\t')}
b,p,c=map(read,sys.argv[1:])
items=[]
for v in (4,6):
 ns=[f'multi-v{v}-r{i}' for i in range(1,6)]
 items.extend(((f'multi_v{v}_baseline_receiver_median_bps',int(statistics.median(int(b[n]['receiver_bps']) for n in ns))),
               (f'multi_v{v}_pr_receiver_median_bps',int(statistics.median(int(p[n]['receiver_bps']) for n in ns))),
               (f'multi_v{v}_control_receiver_median_bps',int(statistics.median(int(c[n]['receiver_bps']) for n in ns))),
               (f'multi_v{v}_pr_retransmits',sum(int(p[n]['retransmits']) for n in ns)),
               (f'multi_v{v}_control_retransmits',sum(int(c[n]['retransmits']) for n in ns))))
print(' '.join(f'{k}={v}' for k,v in items))
PY
)
	harness_result_emit --gate "$GATE_ID" --env loss-userspace-cluster \
		--verdict "$verdict" --headline-metric multi_v4_pr_receiver_median_bps \
		--headline-direction higher-better --metrics "$metrics" \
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
