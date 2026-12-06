# userspace-dp/src/fairness_eval/

Orchestration library for the `fairness-eval` binary.

The binary is intentionally a thin CLI shell. This module owns the
evaluation pipeline from parsed args and loaded inputs through steady-state
windowing, per-worker active-flow aggregation, RSS expectation checks,
verdict construction, and JSON report emission.

Keep behavior compatible with `userspace-dp/tests/fairness_eval_blackbox.rs`:
CLI flags, exit codes, TSV parsing, JSON fields, and failure-reason ordering
are the public contract.

## Input robustness (ps-038-A1 F1/F2)

This is a merge gate for the CoS fairness contract (#1630/#1614), so a
malformed input must never silently produce a PASS/FAIL on wrong data:

- **Numeric CLI args fail fast.** A mistyped or overflowing value for
  `--warmup-secs`, `--final-burst-secs`, `--n-workers`, or `--shaper-rate-bps`
  now exits 2 (arg-validation error) instead of silently reverting to the
  default. `--n-workers 0` is rejected unconditionally (a zero worker count
  yields an empty per-worker distribution → a verdict on no data). The
  parsing core is `args::parse_args_from`, tested directly in `args.rs`.
- **Malformed TSV rows are counted and warned.** `parse_binding_flows_tsv` /
  `parse_cos_flows_tsv` still skip a non-numeric or wrong-column-count row
  (lenient by design), but now count the skips and print
  `skipped N malformed row(s)` to stderr so a truncated/corrupted Prometheus
  scrape is visible rather than silently undercounting a worker's samples.

## Fail-closed `Cstruct` normalization (#19557)

When `sum(a_i)` differs from `expected_sum` (`non_starved_streams × dir_mult`)
within the accepted harness guard tolerances (`-under_tolerance <= delta <=
+over_tolerance`), telemetry alone cannot identify which workers carried the
stale (`+delta`) or recency-expired (`-delta`) counts. `per_worker.rs`
computes the exact stream-consistent interval
`[cstruct_min_consistent, cstruct_max_consistent]` in O(W²):

- **Overcount (`delta > 0`):** over all stream-consistent distributions
  `0 <= a'_i <= a_i`, `sum(a') == expected_sum` (including zeroing phantom
  counts on light/idle workers such as `{3,3,3,3,1,0} -> {3,3,3,3,0,0}`).
- **Undercount (`delta < 0`):** over all stream-consistent distributions
  `a'_i >= a_i`, `sum(a') == expected_sum` across `0..n_workers` (including
  restoring recency-expired counts onto light or idle workers such as
  `{2,2,2,2,2,1} -> {2,2,2,2,2,2}`).
- **Opposite monotonicity of Gate 2 vs `cstruct-max`:**
  - **Gate 2** (`observed_cov - cstruct <= EPSILON`) gates fail-closed on the
    lower bound `cstruct = min(cstruct_raw, cstruct_min_consistent)`, so
    normalization can only tighten Gate 2 and never loosen it (preserving V-4
    on even overcounts/undercounts like `{3,3}` or `{2,2}` at target `5`).
  - **`--rss-expectation cstruct-max:X`** (`cstruct_upper <= X`) has opposite
    monotonicity and therefore gates fail-closed on the upper bound
    `cstruct_upper = max(cstruct_raw, cstruct_max_consistent)` (superseding
    `#13658`'s single-value sharing while preserving its no-hidden-number
    invariant by exporting `cstruct`, `cstruct_raw`, `cstruct_max_consistent`,
    and `cstruct_upper` in the JSON report).
- **Telemetry ambiguity trade-off:** Strict fail-closed gating guarantees no
  unfair run can false-PASS through an inflated `Cstruct`. A genuinely skewed
  fair run with a concurrent count error (e.g. true `{3,3,3,2,1,0}` + 1 stale
  entry -> `{3,3,3,3,1,0}`) fails closed rather than rubber-stamping PASS;
  the report exposes `cstruct_raw`, `cstruct_max_consistent`, `cstruct_upper`,
  `cstruct_adjusted_for_a_i_overcount`, and
  `cstruct_adjusted_for_a_i_undercount`, and the Gate 2 failure reason flags
  the telemetry-ambiguity band iff `a_i_sum_check_ok && a_i_delta != 0 &&
  observed_cov - cstruct_max_consistent <= EPSILON`.
