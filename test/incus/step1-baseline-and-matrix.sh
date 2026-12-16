#!/usr/bin/env bash
#
# step1-baseline-and-matrix.sh — orchestrator for issue #816 step1 re-run.
#
# Captures 3 baseline pools (5 runs each) + 12 matrix cells by calling
# step1-capture.sh in sequence, relocating the per-run output into
# docs/pr/816-step1-rerun/evidence/ per plan §13.
#
# Exit early on hard-stop conditions; caller must inspect logs.
#
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

CAPTURE_SCRIPT="${CAPTURE_SCRIPT:-$SCRIPT_DIR/step1-capture.sh}"
SRC_EVIDENCE="${SRC_EVIDENCE:-$REPO_ROOT/docs/pr/line-rate-investigation/step1-evidence}"
DST_EVIDENCE="${DST_EVIDENCE:-$REPO_ROOT/docs/pr/816-step1-rerun/evidence}"
MAX_RETRIES="${MAX_RETRIES:-2}"

log() { echo "[$(date +%H:%M:%S)] $*" >&2; }

verdict_marker() {
    local vf="$1"
    [[ -f "$vf" ]] || return 1
    if grep -Eq '^HALT\b' "$vf"; then
        echo "HALT"
        return 0
    fi
    if grep -Eq '^SUSPECT\b' "$vf"; then
        echo "SUSPECT"
        return 0
    fi
    return 1
}

run_cell() {
    local port="$1"
    local dir="$2"
    local cos="$3"
    local dest_dir="$4"
    local src_dir="$SRC_EVIDENCE/$cos/p${port}-${dir}"
    local attempts=$((MAX_RETRIES + 1))
    local attempt=1 rc=0 marker=""

    while (( attempt <= attempts )); do
        log "CAPTURE p${port}-${dir}-${cos} (attempt ${attempt}/${attempts}) -> ${dest_dir}"
        rm -rf "$src_dir"
        rc=0
        bash "$CAPTURE_SCRIPT" "$port" "$dir" "$cos" 2>&1 | tail -40 || rc=${PIPESTATUS[0]}
        marker="$(verdict_marker "$src_dir/verdict.txt" || true)"

        # HALT (rc=3 or HALT verdict marker) is a hard-stop per plan §6:
        # never retry and never copy invalid artifacts into the evidence pool.
        if [[ "$rc" -eq 3 || "$marker" == "HALT" ]]; then
            log "HALT cell $port/$dir/$cos (rc=$rc) — stopping orchestration without copying"
            rm -rf "$dest_dir"
            exit 3
        fi

        if [[ "$rc" -eq 0 && -z "$marker" ]]; then
            rm -rf "$dest_dir"
            mkdir -p "$dest_dir"
            if [[ -d "$src_dir" ]]; then
                cp -a "$src_dir/." "$dest_dir/"
            fi
            return 0
        fi

        log "SUSPECT/FAIL cell $port/$dir/$cos (attempt ${attempt}/${attempts}, rc=$rc, marker=${marker:-none})"
        attempt=$((attempt + 1))
    done

    # All retries exhausted: exclude from the active baseline/matrix pool and
    # preserve a quarantined copy under suspect/ for postmortem inspection.
    log "EXCLUDED cell $port/$dir/$cos after ${attempts} attempt(s) — not copying into ${dest_dir}"
    rm -rf "$dest_dir"
    if [[ -d "$src_dir" ]]; then
        local rel="${dest_dir#"$DST_EVIDENCE"/}"
        local qdir="$DST_EVIDENCE/suspect/$rel"
        rm -rf "$qdir"
        mkdir -p "$qdir"
        cp -a "$src_dir/." "$qdir/"
    fi
    return 0
}

# --- baseline pools (3 × 5 = 15 runs) ---
declare -A POOLS=(
    ["fwd-no-cos"]="5203 fwd no-cos"
    ["fwd-with-cos"]="5203 fwd with-cos"
    ["rev-with-cos"]="5203 rev with-cos"
)

# Honor CLI args: baseline [pool] or matrix [cell] or all.
MODE="${1:-all}"
WHICH="${2:-}"

capture_baseline() {
    local pool="$1"
    read -r p d c <<<"${POOLS[$pool]}"
    for run in 1 2 3 4 5; do
        local dest="$DST_EVIDENCE/baseline/$pool/run$run"
        run_cell "$p" "$d" "$c" "$dest"
    done
}

capture_matrix_cell() {
    local rel="$1"      # with-cos/p5201-fwd
    local cos="${rel%%/*}"
    local pd="${rel##*/}"
    local p=$(echo "$pd" | sed 's/^p\([0-9]*\)-.*/\1/')
    local dir=$(echo "$pd" | sed 's/^p[0-9]*-//')
    local dest="$DST_EVIDENCE/$cos/$pd"
    run_cell "$p" "$dir" "$cos" "$dest"
}

MATRIX_CELLS=(
    with-cos/p5201-fwd with-cos/p5201-rev
    with-cos/p5202-fwd with-cos/p5202-rev
    with-cos/p5203-fwd with-cos/p5203-rev
    with-cos/p5204-fwd with-cos/p5204-rev
    no-cos/p5201-fwd no-cos/p5202-fwd no-cos/p5203-fwd no-cos/p5204-fwd
)

case "$MODE" in
    baseline)
        if [[ -n "$WHICH" ]]; then
            capture_baseline "$WHICH"
        else
            for pool in fwd-no-cos fwd-with-cos rev-with-cos; do
                capture_baseline "$pool"
            done
        fi
        ;;
    matrix)
        if [[ -n "$WHICH" ]]; then
            capture_matrix_cell "$WHICH"
        else
            for c in "${MATRIX_CELLS[@]}"; do
                capture_matrix_cell "$c"
            done
        fi
        ;;
    all)
        for pool in fwd-with-cos rev-with-cos; do
            capture_baseline "$pool"
        done
        # switch cluster to no-cos before fwd-no-cos baseline
        # (orchestrator-driven CoS toggle is left to the caller).
        ;;
esac

log "done"
