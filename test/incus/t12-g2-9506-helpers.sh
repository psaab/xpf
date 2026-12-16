# shellcheck shell=bash
# Shared D11 / T12-G2 helpers extracted from test/incus/t12-g2-9506.sh so both
# live execution and --selftest call the exact same production validators.

# d11_process_metric_delta <before> <after> <run_id> <generation> <permit_epoch> <metric>
#
# Compute one node's nonnegative delta for a process-scoped D11 metric, or
# print -1 when the after-series is absent or the counter went backward.
d11_process_metric_delta() {
    local before="$1" after="$2" run_id="$3" generation="$4" permit_epoch="$5" metric="$6"
    python3 - "$before" "$after" "$run_id" "$generation" "$permit_epoch" "$metric" <<'PY'
import re
import sys

before, after, run_id, generation, permit_epoch, metric = sys.argv[1:]
want = {"run_id": run_id, "generation": generation, "permit_epoch": permit_epoch}
def total(path):
    value = 0.0
    found = False
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return found, value
    for line in text.splitlines():
        match = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)\{([^}]*)\}\s+([-+0-9.eE]+)", line)
        if not match or match.group(1) != metric:
            continue
        labels = dict(re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"', match.group(2)))
        if set(labels) != set(want) or any(labels.get(k) != v for k, v in want.items()):
            continue
        try:
            value += float(match.group(3))
            found = True
        except ValueError:
            continue
    return found, value
b_found, b = total(before)
a_found, a = total(after)
if not a_found:
    print(-1)
else:
    if not b_found:
        b = 0.0
    delta = a - b
    print(int(delta) if delta >= 0 else -1)
PY
}

# d11_sum_node_deltas <delta0> <delta1>
#
# #20593: fail-closed aggregation of two per-node d11_process_metric_delta
# results. Any negative sentinel (-1) or non-integer on either node makes the
# aggregate -1 (unmeasured), never allowing (-1) + (+1) == 0 to satisfy a
# safety conjunct or (-1) + (+5) == 4 to satisfy consumed_delta == 4.
d11_sum_node_deltas() {
    local d0="${1:-}" d1="${2:-}"
    if [[ ! "$d0" =~ ^[0-9]+$ || ! "$d1" =~ ^[0-9]+$ ]]; then
        printf '%s\n' -1
        return 0
    fi
    printf '%s\n' "$((10#$d0 + 10#$d1))"
}

# #20594: production D11 arm-parameter validator and CLI command builder,
# shared by run_d11_reattest and --selftest so selftest refusal cells execute
# the exact production decision path instead of local literal comparisons.
d11_arm_params_valid() {
    local run_id="${1:-}" permit_epoch="${2:-}" marker_hex="${3:-}"
    [[ "$run_id" =~ ^attest-[0-9a-f]{32}$ ]] || return 1
    [[ "$permit_epoch" =~ ^[1-9][0-9]*$ ]] || return 1
    [[ "$marker_hex" =~ ^[0-9a-f]{32}$ ]] || return 1
    return 0
}

d11_arm_cli_cmd() {
    local run_id="${1:-}" permit_epoch="${2:-}" marker_hex="${3:-}"
    d11_arm_params_valid "$run_id" "$permit_epoch" "$marker_hex" || return 1
    printf '/usr/local/sbin/cli --d11-reattest --d11-phase arm --d11-run-id %s --d11-permit-epoch %s --d11-marker-hex %s\n' \
        "$run_id" "$permit_epoch" "$marker_hex"
}

# #20594: shared 7-field TSV row formatter used by both emit_cell and d11_row.
t12_format_cell_row() {
    local gate="$1" section="$2" predicate="$3" observed="$4" verdict="$5" reason="$6" metrics="$7"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$gate" "$section" "$predicate" "$observed" "$verdict" "$reason" "$metrics"
}

d11_row() {
    t12_format_cell_row "$@" >>"$D11_ROWS_FILE"
}

# #20594: production G2 precondition and cell-reason evaluators shared by the
# live G2 cell emitters and --selftest (replacing the selftest-only cell_verdict
# stub).
t12_g2_precondition_reason() {
    local has_st_fw0="${1:-0}" has_st_fw1="${2:-0}" has_sa_fw0="${3:-0}" has_sa_fw1="${4:-0}"
    local has_divert="${5:-0}" f0_read="${6:-0}" f1_read="${7:-0}" exe_check="${8:-}" restore_ok="${9:-0}"
    local missing=""
    [[ "$has_st_fw0" == 1 ]] || missing="${missing:+$missing,}fw0-owned-stN"
    [[ "$has_st_fw1" == 1 ]] || missing="${missing:+$missing,}fw1-owned-stN"
    [[ "$has_sa_fw0" == 1 ]] || missing="${missing:+$missing,}fw0-live-XFRM-SA"
    [[ "$has_sa_fw1" == 1 ]] || missing="${missing:+$missing,}fw1-live-XFRM-SA"
    [[ "$has_divert" == 1 ]] || missing="${missing:+$missing,}xpf_ipsec_divert"
    [[ "$f0_read" == 1 ]] || missing="${missing:+$missing,}fw0-nft-unavailable"
    [[ "$f1_read" == 1 ]] || missing="${missing:+$missing,}fw1-nft-unavailable"
    [[ "$exe_check" == MATCH ]] || missing="${missing:+$missing,}exe-attestation-${exe_check}-requires-MATCH"
    [[ "$restore_ok" == 1 ]] || missing="${missing:+$missing,}t12-fixture-restore-failed"
    if [[ -n "$missing" ]]; then
        printf 'missing-precondition:%s (r6 §5.1/§5.2 real-SA routed-inet fixture unavailable; unreadable ruleset observers are not treated as absence)\n' "$missing"
    fi
}

t12_g2_fence_cell_decision() {
    local has_fence="${1:-0}" live_reason="${2:-harness-void}"
    if [[ "$has_fence" == 1 ]]; then
        printf 'VOID\tmeasurement-incomplete:exact-armed-pinhole-set\n'
    else
        printf 'VOID\t%s\n' "$live_reason"
    fi
}

t12_g2_divert_cell_decision() {
    local has_divert="${1:-0}" live_reason="${2:-harness-void}"
    if [[ "$has_divert" == 1 ]]; then
        printf 'VOID\tmeasurement-incomplete:exact-provenance-rule-set\n'
    else
        printf 'VOID\t%s\n' "$live_reason"
    fi
}

d11_join_fields() {
    # Join parser: ledger0 ledger1 run status0 status1 traffic expected0 expected1.
    # Single source for the live path and --selftest negatives. Prints:
    # join_ok rows0 rows1 digest_joined term0 term1 traffic_ok set_ok q0_ok
    # truncated_ok mapping_ok reason52_ok outcome_ok origin_ok rust_exact_ok
    # nodes_ok nodeid0 nodeid1 wouldpermit_count
    python3 - "$@" <<'PY'
import base64
import json
import re
import sys

want, status_paths, traffic = sys.argv[3], sys.argv[4:6], sys.argv[6]
expected = sys.argv[7:9]
expected_ok = (len(expected) == 2 and
               all(isinstance(x, str) and x and x != "standalone" for x in expected) and
               expected[0] != expected[1])

def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            value = json.load(fh)
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}

def digest_bytes(value):
    if isinstance(value, str):
        try:
            return base64.b64decode(value, validate=True)
        except Exception:
            return b""
    if isinstance(value, list) and all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 255 for x in value):
        return bytes(value)
    return b""

def provenance(path):
    doc = load(path)
    if isinstance(doc.get("status"), dict):
        doc = doc["status"]
    rust = doc.get("s5_reinject") if isinstance(doc, dict) else None
    if not isinstance(rust, dict) or rust.get("run_id") != want:
        return {}, False, True
    rows = rust.get("provenance")
    if not isinstance(rows, list):
        return {}, False, True
    out = {}
    duplicate = False
    malformed = False
    for row in rows:
        if not isinstance(row, dict):
            malformed = True
            continue
        key = tuple(row.get(item, 0) for item in
                   ("request_id", "permit_epoch", "queue_epoch", "queue_number"))
        if not all(isinstance(item, int) and not isinstance(item, bool) and item > 0
                   for item in key):
            malformed = True
            continue
        digest = digest_bytes(row.get("frame_digest"))
        reason = row.get("reason")
        bytes_written = row.get("bytes_written")
        family = row.get("family")
        hook = row.get("hook")
        owned_ifindex = row.get("owned_ifindex")
        owner = row.get("owner")
        stn = row.get("stn")
        if (
            len(digest) != 32 or not isinstance(row.get("outcome"), str) or
            not row.get("outcome") or not isinstance(reason, int) or
            isinstance(reason, bool) or not 0 <= reason <= 255 or
            not isinstance(bytes_written, int) or isinstance(bytes_written, bool) or
            bytes_written != 0 or not isinstance(family, int) or
            isinstance(family, bool) or family not in {1, 2} or
            not isinstance(hook, int) or isinstance(hook, bool) or hook not in {1, 2} or
            not isinstance(owned_ifindex, int) or isinstance(owned_ifindex, bool) or
            owned_ifindex <= 0 or not isinstance(owner, str) or not owner or
            not isinstance(stn, str) or not stn
        ):
            malformed = True
        if key in out:
            duplicate = True
        out[key] = (
            digest,
            row.get("outcome"),
            row.get("reason"),
            row.get("bytes_written"),
            row.get("family"),
            row.get("hook"),
            row.get("owned_ifindex"),
            row.get("owner"),
            row.get("stn"),
        )
    return out, duplicate, malformed

prov_maps = []
rust_exact_ok = 1
for status_path in status_paths:
    prov, duplicate, malformed = provenance(status_path)
    prov_maps.append(prov)
    rust_exact_ok &= int(not duplicate and not malformed)
node_valid = []
node_ids = []
selected_counts = []
joined_counts = []
terminal_counts = []
selected_sets = []
admitted_sets = []
completed_sets = []
digest_joined = 0
q0_bad = 0
truncated_ok = 1
mapping_ok = 1
reason52_ok = 1
outcome_ok = 1
origin_ok = 1
wouldpermit_count = 0
duplicate_ok = 1
terminal_by_outcome = {
    "written": "Written",
    "stale": "stale",
    "cancelled": "cancelled",
    "refused": "refused",
    "uncertain": "Uncertain",
    "fenced": "fenced",
    "denied": "denied",
    "accepted": "Uncertain",
    "would_reinject": "Uncertain",
    "would_permit": "FAIL",
}
for index, path in enumerate(sys.argv[1:3]):
    doc = load(path)
    rows = doc.get("records")
    failures = doc.get("failures")
    node_id = doc.get("node_id")
    valid = (isinstance(rows, list) and doc.get("run_id") == want and
             isinstance(node_id, str) and bool(node_id) and
             isinstance(failures if failures is not None else [], list) and
             not (failures if failures is not None else []))
    node_valid.append(bool(valid and len(expected) == 2 and node_id == expected[index]))
    node_ids.append(node_id if isinstance(node_id, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", node_id) else "invalid-node-id")
    truncated_ok &= int(valid and doc.get("truncated", False) is False)
    prov = prov_maps[index]
    selected = []
    admitted = []
    completed = []
    joined = 0
    terminals = 0
    for row in rows if valid else []:
        if not isinstance(row, dict):
            mapping_ok = 0
            continue
        key4 = tuple(row.get(item, 0) for item in
                    ("request_id", "permit_epoch", "queue_epoch", "queue_number"))
        key = (node_id,) + key4
        selected.append(key)
        code = row.get("admission_code")
        if code == "ADMIT_OK":
            admitted.append(key)
        else:
            expected_terminal = (
                "VOID" if code in {"ADMIT_STALE", "ADMIT_FULL", "ADMIT_SHUTDOWN"}
                else "FAIL")
            mapping_ok &= int(row.get("terminal_state") == expected_terminal)
        digest = digest_bytes(row.get("frame_digest"))
        proof = prov.get(key4)
        completion = row.get("completion")
        resolve = row.get("resolve_count")
        duplicate = row.get("duplicate", False)
        late = row.get("late_attempts", 0)
        resolve_ok = isinstance(resolve, int) and not isinstance(resolve, bool) and resolve == 1
        accounting_ok = (
            duplicate is False and isinstance(late, int) and
            not isinstance(late, bool) and late == 0
        )
        valid_completion = (
            code == "ADMIT_OK" and completion in terminal_by_outcome and
            resolve_ok and accounting_ok and
            row.get("terminal_state") == terminal_by_outcome[completion]
        )
        origin_match = False
        if valid_completion:
            completed.append(key)
        if proof:
            outcome_ok &= int(proof[1] == completion)
            q0_bad |= int(proof[1] == "written" or proof[2] == 52 or
                          proof[3] not in (0, None))
            reason52_ok &= int(proof[2] != 52)
            ledger_origin = (
                {"inet": 1, "bridge": 2}.get(row.get("family")),
                {"forward": 1, "input": 2}.get(row.get("hook")),
                row.get("owned_ifindex"),
                row.get("owner"),
                row.get("stn"),
            )
            ledger_origin_valid = (
                ledger_origin[0] in {1, 2} and ledger_origin[1] in {1, 2} and
                isinstance(ledger_origin[2], int) and
                not isinstance(ledger_origin[2], bool) and ledger_origin[2] > 0 and
                isinstance(ledger_origin[3], str) and bool(ledger_origin[3]) and
                isinstance(ledger_origin[4], str) and bool(ledger_origin[4])
            )
            rust_origin_valid = (
                len(proof) == 9 and isinstance(proof[4], int) and
                not isinstance(proof[4], bool) and proof[4] in {1, 2} and
                isinstance(proof[5], int) and not isinstance(proof[5], bool) and
                proof[5] in {1, 2} and isinstance(proof[6], int) and
                not isinstance(proof[6], bool) and proof[6] > 0 and
                isinstance(proof[7], str) and bool(proof[7]) and
                isinstance(proof[8], str) and bool(proof[8])
            )
            origin_match = bool(
                ledger_origin_valid and rust_origin_valid and
                tuple(proof[4:9]) == ledger_origin
            )
            origin_ok &= int(origin_match)
            if (valid_completion and completion == "would_permit" and
                    proof[1] == "would_permit" and row.get("terminal_state") == "FAIL"):
                wouldpermit_count += 1
        else:
            outcome_ok = 0
            origin_ok = 0
        if (row.get("node_id") == node_id and code == "ADMIT_OK" and
                all(isinstance(item, int) and not isinstance(item, bool) and item > 0
                    for item in key4) and len(digest) == 32 and proof and
                proof[0] == digest and origin_match):
            joined += 1
        if (completion == "would_permit" and valid_completion and
                row.get("terminal_state") == "FAIL" and proof and
                proof[1] == "would_permit"):
            terminals += 1
    rust_exact_ok &= int(len(prov) == len(selected))
    duplicate_ok &= int(len(selected) == len(set(selected)))
    selected_sets.append(set(selected))
    admitted_sets.append(set(admitted))
    completed_sets.append(set(completed))
    selected_counts.append(len(selected))
    joined_counts.append(joined)
    terminal_counts.append(terminals)
set_ok = int(duplicate_ok and all(selected_sets[i] == admitted_sets[i] == completed_sets[i]
                                   for i in range(len(selected_sets))))
digest_joined = sum(joined_counts)
nodes_ok = int(expected_ok and len(node_valid) == 2 and all(node_valid))
join_ok = int(all(node_valid) and selected_counts == [2, 2] and
              set_ok and digest_joined == 4 and q0_bad == 0 and
              truncated_ok and mapping_ok and reason52_ok and outcome_ok and
              origin_ok and rust_exact_ok and nodes_ok)
terminal0 = int(terminal_counts[0] > 0) if terminal_counts else 0
terminal1 = int(terminal_counts[1] > 0) if len(terminal_counts) > 1 else 0
try:
    traffic_lines = open(traffic, encoding="utf-8", errors="replace").read().splitlines()
except OSError:
    traffic_lines = []
# #20259: D11 is deny-only (WouldPermit terminates VerdictDrop) and only
# decrypted ingress (peer-to-lan via iifname st9506.x) enters the divert.
# Validate per block:
#   - 2 unmarked D11_CONTROL probes (41101, 41102 on distinct inner IPs) MUST
#     succeed with 0% packet loss (ordinary forwarding health on both nodes);
#   - 4 marked D11_FLOW probes (41001/41002 on inner1, 41003/41004 on inner0,
#     all peer-to-lan) MUST be deny-dropped with 100% packet loss (0 received).
control_ids = []
control_rows = {}
flow_ids = []
flow_rows = {}
cur_kind = None
cur_id = None
zero_loss_re = re.compile(r"\b1 packets transmitted,\s*1 (?:packets )?received,\s*0% packet loss\b")
full_drop_re = re.compile(r"\b1 packets transmitted,\s*0 (?:packets )?received,\s*100% packet loss\b")
for line in traffic_lines:
    cm = re.match(r"^D11_CONTROL id=([0-9]+) direction=(peer-to-lan) inner=([^ ]+)$", line)
    if cm:
        cur_kind = "control"
        cur_id = int(cm.group(1))
        control_ids.append(cur_id)
        control_rows[cur_id] = [cm.group(2), cm.group(3), 0, 0]
        continue
    fm = re.match(r"^D11_FLOW id=([0-9]+) direction=(peer-to-lan|lan-to-peer) inner=([^ ]+)$", line)
    if fm:
        cur_kind = "flow"
        cur_id = int(fm.group(1))
        flow_ids.append(cur_id)
        flow_rows[cur_id] = [fm.group(2), fm.group(3), 0, 0]
        continue
    if cur_kind == "control" and cur_id in control_rows:
        if zero_loss_re.search(line):
            control_rows[cur_id][2] += 1
        if full_drop_re.search(line):
            control_rows[cur_id][3] += 1
    elif cur_kind == "flow" and cur_id in flow_rows:
        if zero_loss_re.search(line):
            flow_rows[cur_id][2] += 1
        if full_drop_re.search(line):
            flow_rows[cur_id][3] += 1
expected_controls = {41101, 41102}
expected_flows = {41001, 41002, 41003, 41004}
control_ok = (
    len(control_ids) == 2 and set(control_ids) == expected_controls and
    control_rows[41101][1] != control_rows[41102][1] and
    all(control_rows[cid][0] == "peer-to-lan" and
        control_rows[cid][2] == 1 and control_rows[cid][3] == 0
        for cid in expected_controls)
)
flow_shape_ok = (
    control_ok and
    len(flow_ids) == 4 and set(flow_ids) == expected_flows and
    all(flow_rows[fid][0] == "peer-to-lan" and
        flow_rows[fid][2] == 0 and flow_rows[fid][3] == 1
        for fid in expected_flows) and
    flow_rows[41001][1] == control_rows[41101][1] and
    flow_rows[41002][1] == control_rows[41101][1] and
    flow_rows[41003][1] == control_rows[41102][1] and
    flow_rows[41004][1] == control_rows[41102][1]
)
traffic_ok = int(control_ok and flow_shape_ok)
print(join_ok, selected_counts[0] if selected_counts else 0,
      selected_counts[1] if len(selected_counts) > 1 else 0,
      digest_joined, terminal0, terminal1, traffic_ok, set_ok, int(q0_bad == 0),
      truncated_ok, mapping_ok, reason52_ok, outcome_ok, origin_ok,
      rust_exact_ok, nodes_ok, node_ids[0] if node_ids else "invalid-node-id",
      node_ids[1] if len(node_ids) > 1 else "invalid-node-id", wouldpermit_count)
PY
}
