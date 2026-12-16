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
