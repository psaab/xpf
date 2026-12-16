# CI gate contract: what ordinary green CI examines (and what it does not)

> Scope note (#12228): this is a verification-coverage record only. No
> shipped production regression is alleged, and the Go tests / Rust check
> below are not claimed worthless. The gap this file closes is that a
> Rust-test-only regression in policy/NAT/HA packet behavior could pass
> the ordinary green gate unobserved, with no contract saying so.

`.github/workflows/test.yml` (`CI tests`) runs on every `push` to `master`
(the direct-commit landing workflow since 2026-11-05; see
`docs/close-all-issues-plan.md` Section 7), manual `workflow_dispatch`
(with optional `base_ref` input defaulting to `HEAD~1`), and `pull_request`
(#19290). Its status contexts—`CI tests / Harness census and self-test`,
`CI tests / Go build and affected tests`, `CI tests / Rust workspace compile
check`, `CI tests / Proto header and regen check`, and the advisory
`CI tests / Advisory tooling (shellcheck + Python subset)`—are advisory and
do not block pushes/merges until required in master branch rulesets. This
contract lists every job command in that workflow and the issue-relevant
manual policy/NAT/HA dataplane gates it does not run, plus where results
are recorded.

## What ordinary green CI runs

| Job | Command | Source of truth |
|---|---|---|
| Harness census and self-test | `bash scripts/ci_resolve_range.sh --github-output` (resolves `BASE_SHA`/`HEAD_SHA` from `github.event.before` with `HEAD~1` fallback on `push`, `inputs.base_ref` defaulting to `HEAD~1` on `workflow_dispatch`, or PR base/head on `pull_request`, #19290), `sh scripts/harness-census.sh`, then `bash ./test/incus/harness-census-selftest.sh` (runnable-harness reachability census and mutation self-test; examines no packets), then the rust-source census (`python3 scripts/rust-source-census-13961.py --self-test` and `... userspace-dp/src`, #16465), then the remaining hermetic censuses (#16474): `bash scripts/go-skip-census.sh`, `sh scripts/ignored-cell-census.sh`, and their self-tests `bash ./test/incus/go-skip-census-selftest.sh` / `bash ./test/incus/ignored-cell-census-selftest.sh` — a new undeclared `t.Skip` or `#[ignore]` reds this job; then (#18645, each step `if: ${{ !cancelled() }}` so it runs after an earlier red, #18611) the instruction census in diff-base mode, `python3 scripts/instructions-census.py --base "$BASE_SHA"` (the job checks out with `fetch-depth: 0`; it fails marker syntax anywhere and an expired date only in files the push/PR touches), the mirror census `python3 scripts/mirror-census.py`, the self-tests `bash ./test/incus/instructions-census-selftest.sh`, `bash ./test/incus/mirror-census-selftest.sh` and `bash ./scripts/next-deb-version-selftest.sh`, and the tracked-artefact census (`XPF_REQUIRE_GIT=1 sh scripts/tracked-artefact-census.sh` plus `sh scripts/tracked-artefact-census-selftest.sh`, #17317) | `test.yml` job `census` |
| Go build and affected tests | `bash scripts/ci_resolve_range.sh --github-output` (with `if: ${{ !cancelled() }}`), `go build ./...`, `bash scripts/ci_affected_go_tests_selftest.sh`, `make check-nft-deadcode`, then `XPF_AUDIT_BASE_REF="$BASE_SHA" XPF_REQUIRE_GIT=1 bash scripts/ci_affected_go_tests.sh "$BASE_SHA" "$HEAD_SHA"` (changed packages + reverse importers; unresolved non-Go changes seed all, never-read allowlist paths do not; tree-census packages always run, with `XPF_AUDIT_BASE_REF` keeping `pkg/refactoraudit` non-vacuous on `push` to `master` and `workflow_dispatch`, #19290; test source-read edges cover relative and repo-root paths; renames select both sides); any HEAD-red package fails the build — the strict pre-#16723 gate, no base comparison. `--packages-file scripts/go-16723-packages.txt` runs the #16723 cohort (gated on `steps.range.outcome == 'success'` and PR body or `has_16723`) through the same selection plus a base differential: `PASS → FAIL` blocks, `FAIL → FAIL` is reported as baseline-red, and build/timeout/no-verdict states are VOID and fail closed. `scripts/ci_affected_go_tests_selftest.sh` commits fixture-only changes in each cohort package, pins green→red/red→red behavior, and asserts the default two-SHA mode stays strict on a base-red/head-red package. | `test.yml` job `go` (`Go build and affected tests`) |
| Rust workspace compile check | `cargo check --manifest-path userspace-dp/Cargo.toml --workspace --all-targets`, then `make clippy-rust` (#17200: leg 1 is the full `--all-targets` clippy with `-D unfulfilled_lint_expectations`, so a stale `#[expect(clippy::…)]` reds it — that lint is warn-level, so the targeted deny, not `-D warnings`, makes it gating — plus leg 2 denying `clippy::correctness`/`clippy::suspicious` with `clippy::duplicate_mod` allowed for the intentional shim-parity multi-load) | `test.yml` job `rust`, steps `Check Rust workspace and all targets` and `Clippy Rust workspace and all targets (#17200)` |
| Proto header and regen check | `make proto-check`, then `make proto-regen-check` (pinned protoc regen-diff; #16195) | `test.yml` job `proto` |
Scoped deadcode is the exception to the Go job's main toolchain: that
job still uses `go-version-file: go.mod` (go1.24.9). The workflow installs
the `golang.org/dl/go1.26.9` wrapper under `$RUNNER_TEMP` (the release is
`DEADCODE_GO_VERSION` in `scripts/resolve-deadcode-go.sh`;
`scripts/go-deadcode-gate-selftest.sh` fails if the workflow installs
another), downloads its
SDK, and sets `DEADCODE_GO` only on `make check-nft-deadcode`; setup-go's
Go 1.24.9 PATH remains unchanged for every other step. The target shares
`scripts/resolve-deadcode-go.sh` with the module-wide gate and pins
`deadcode@v0.38.0`; missing go1.26 is NOT-EXAMINED (recipe exit 77 unless
required), analyser failure is labelled and exits 2, and filtered findings
exit 1.

### Advisory tooling leg (#16197) — not a merge gate

`test.yml` job `tooling` (`Advisory tooling (shellcheck + Python
subset)`, `make tooling-check` → `sh scripts/ci_tooling_check.sh`) is
**advisory**: it reports on pushes to `master`, `workflow_dispatch`, and
PRs, and MUST NOT be required in master branch rulesets until a
baseline-green period on master is recorded here. It is decoupled from
the proto leg and from
`scripts/run-selftests.sh` whole (that runner is non-hermetic); it
runs only the bounded subset below, directly:

| Leg | Coverage | Denominator line |
|---|---|---|
| shellcheck | pinned shellcheck v0.11.0 (`-S warning`) over the explicit `SHELLCHECK_FILES` list in `scripts/ci_tooling_check.sh` | `TOOLING_LEG shellcheck ran=<n> skipped=<n> failed=<n> expected_skipped=0 status=<PASS\|FAIL>` |
| python | `scripts/test_*.py`, `scripts/*_test.py`, `scripts/lib/test_*.py` run directly with `python3` (unittest `Ran`/`skipped=` counts) | `TOOLING_LEG python ran=<n> skipped=<n> failed=<n> files=<n> expected_skipped=0 status=<PASS\|FAIL>` |

The `TOOLING_LEG` lines are the published denominators (also appended
to `$GITHUB_STEP_SUMMARY`). **`ran==0` is red** for either leg, a
covered file that disappears is red, and a Python file that runs
zero tests is red — an empty or all-skip leg never paints green.
**Expected-SKIP policy: `expected_skipped=0` for both legs.** No
file in either subset is expected to skip; any skipped Python test
deviates from the expectation and is red. Raising an expectation
requires editing `EXPECTED_*_SKIPPED` in
`scripts/ci_tooling_check.sh` and this section in the same change,
with a reason. `scripts/ci-tooling-check-selftest.sh` (registered in
`make selftest`) proves the leg reds on seeded Python/shell
failures, on per-file and whole-leg `ran==0`, and on an unexpected
skip, and greens on the pinned baseline.

That is the whole `CI tests` workflow gate. The selector's fallback and
census behaviour (#14647) means a non-Go change no longer examines zero
Go tests: Go tests read Rust sources, docs and manifests by path, and
the census packages scan the tree while importing nothing scanned, so
neither the import graph nor the owning package can reach them. Only
paths no Go test reads (append-only `docs/log/`, generated
`docs/issues/*-history*.md`, `_Log.md`, and the two non-test workflows)
skip the all-package fallback; they still run the census packages.
In particular:

- CI compiles the Rust workspace; it does **not** run the Rust
  dataplane test suite. The suite is red on master (tracked by #11649; the
  policy-revocation slice is #12262). The workflow header's
  `cargo test --workspace` command is a future CI promotion goal once green;
  it is not the current manual suite command. That gate is `make test-rust`
  as detailed below.

## Manual policy/NAT/HA dataplane gates (out of scope of the green gate)

A green CI run says nothing about the issue-relevant packet-level gates
below; these tables are not a census of every Makefile integration target.
The Rust suite is developer-invoked, runs without a cluster, and reports to
terminal output. The `harness-result.sh run`-wrapped gates record one JSON
row per invocation in `test/results/ledger.d/<run_id>.json` (the tracked
record; see the one-row-per-run contract in `test/incus/harness-result.sh`).

### Rust dataplane test suite

| Gate | Command | Results |
|---|---|---|
| `make test-rust` | Pinned-toolchain `cargo check --benches` (Leg 0), full release `cargo test --bins --tests --no-fail-fast` with `--test-threads=1` (Leg 1), debug-leg oracle census + one debug argv (Leg 2), Leg 3: `debug-log`-only cells run with `--features debug-log --bin xpf-userspace-dp`, each required exactly once in `--list` before the exact-named run (#16439), Leg 4: `lint-rust-baseline` (`scripts/rust-lint-baseline.py`, #17190/#20188), and Leg 5: `check-userspace-dt-needed` (#10204 release relink + DT_NEEDED check), all as recorded recipe legs (no failing Make prerequisites) so every leg always executes before exiting non-zero on any failure (#19133, #20188) | Terminal output; no wire-ledger row. Durable result location is described below. |

Record each manual Rust run durably in the associated `docs/log/<issue>.md`
entry: include the commit SHA, exact command, PASS/FAIL, and a concise result
summary. `make test-rust` does not write to `test/results/ledger.d/`; that
ledger is for the harness-wrapped wire/cluster gates below. Do not treat
terminal output alone as a durable result record.

`query_strategy` in `userspace-dp/src/policy_prop_tests/strategy.rs`
generates synthetic packet tuples, and `generated_config_strategy` in that
file constructs synthetic policy configurations, rather than observed
forwarding, so the prop-test leg cannot substitute for the wire gates below.

### Wire dataplane gates

These loss-cluster gates need `loss:xpf-userspace-fw0/fw1` and the #1875
lock cell (unless their Makefile wrapper already owns it). Their sibling
`-lib` targets are hermetic self-tests (no cluster, no lock), proving the
harness rather than observed wire behavior. For the three gates with zero
ledger rows (#11056: `wire_policy_deny`, `wire_hostinbound_deny`,
`wire_appmatch_twins`), `make test-wire-gate-hermetic-lib` additionally
drives the capture reductions against real tcpdump transcripts
(`test/fixtures/wire/`), the gates' `--fixture` modes over measured
transcripts, and — when run privileged — the full probe→drop→capture→
reduction→verdict pipeline in an isolated netns; the fixture-narrowing leg
is bound in-process by the `pkg/policymatch` `#11056` tests against the
committed cluster baseline. None of that substitutes for the live rows: the
three gates stay declared unreached in
`test/incus/LEDGER_COVERAGE.unreached` until the operator records them.

`make test-wire-properties` is different: it uses local Incus instances
`xpf-fw`, `trust-host`, and `untrust-host`, not the shared loss cluster,
and does not take the #1875 lock. Despite the wrapper's `--hermetic` flag,
it still needs those instances; see `test/incus/test-wire-properties.sh`.

| Gate | Makefile target | Wire proof |
|---|---|---|
| Host-inbound smoke (matrix) | `make test-host-inbound` (the `test-host-inbound` recipe in `Makefile`) | On-wire host-inbound probes against committed config; separate gate from the failover leg |
| Host-inbound smoke (failover) | `make test-host-inbound-failover` (the `test-host-inbound-failover` recipe in `Makefile`) | Same smoke with the HA leg: RG1+RG2 move to the peer and back under the #1875 lock |
| Wire policy-deny | `make test-wire-policy-deny` (the `test-wire-policy-deny` recipe in `Makefile`) | Offered probes leak 0 across deny policy; `WIRE_GATE wire_policy_deny` line per invocation |
| Wire appmatch twins | `make test-wire-appmatch-twins` (the `test-wire-appmatch-twins` recipe in `Makefile`) | Twin-flow application-match agreement on the wire |
| Wire zone matrix | `make test-wire-zone-matrix` (the `test-wire-zone-matrix` recipe in `Makefile`) | Zone-pair matrix verdicts observed on the wire |
| Wire hostinbound-deny | `make test-wire-hostinbound-deny` (the `test-wire-hostinbound-deny` recipe in `Makefile`) | Host-inbound deny verdicts observed on the wire |
| Wire conntrack lifecycle | `make test-wire-conntrack-lifecycle` (the `test-wire-conntrack-lifecycle` recipe in `Makefile`) | Create/witness/evict lifecycle observed on the wire |
| Wire routing separation | `make test-wire-routing-separation` (the `test-wire-routing-separation` recipe in `Makefile`) | Routing-separation probes observed on the wire |
| Wire properties | `make test-wire-properties` (the `test-wire-properties` recipe in `Makefile`) | On-wire PMTUD ICMPv4 Type 3 Code 4 reflection against a temporarily lowered egress hop MTU (restored on exit; rejects plain echo reply, local EMSGSIZE, and silent drop) plus dual-stack IPv6 transit and inbound ICMPv6 checksum integrity through local Incus hosts (NPTv6 remains deferred per `docs/firewall-validation-harness-design.md` §10; see `test/incus/test-wire-properties.sh`; hermetic selftest via `make test-wire-properties-lib`) |
| Connectivity smoke | `make test-connectivity` (the `test-connectivity` recipe in `Makefile`) | Cross-zone policy permit + SNAT (IPv4/IPv6) and cluster session sync |

### HA continuity and NAT failover gates

These cluster smokes also run outside ordinary green CI and write ledger
rows through `harness-result.sh`:

| Gate | Makefile target | Packet-level scope |
|---|---|---|
| Single failover | `make test-failover` (the `test-failover` recipe in `Makefile`) | Connectivity through a node reboot and HA handoff |
| Double failover | `make test-double-failover` (the `test-double-failover` recipe in `Makefile`) | Connectivity through sequential node failures and handoffs |
| Active/active failover | `make test-active-active` (the `test-active-active` recipe in `Makefile`) | Per-RG forwarding while RG ownership is split |
| Stress failover | `make test-stress-failover` (the `test-stress-failover` recipe in `Makefile`) | Repeated failover cycles with traffic |
| HA crash | `make test-ha-crash` (the `test-ha-crash` recipe in `Makefile`) | Traffic behavior across a hard-crash/hung-node recovery |
| Persistent NAT failover | `make test-persistent-nat-failover` (the `test-persistent-nat-failover` recipe in `Makefile`) | Persistent NAT behavior across RG failover |
| Chained crash | `make test-chained-crash` (the `test-chained-crash` recipe in `Makefile`) | Traffic behavior across chained hard resets and recoveries |
| Rolling upgrade | `make test-rolling-upgrade` (the `test-rolling-upgrade` recipe in `Makefile`, #12200) | Version-asserted traffic through two rolling upgrade cuts |

Results for every wrapped run in the tables above live in
`test/results/ledger.d/` (one `<run_id>.json` per run, #8346);
`make harness-ledger-lint` fails on a zero-row or unparseable ledger, and
`make harness-coverage` reports the per-gate census. A claimed wrapped
packet-level run with no ledger row was not measured.

## The contract, in one paragraph

If it is not in the "What ordinary green CI runs" table, a green `CI tests`
run did not examine it; `.github/workflows/close-keyword-lint.yml` also runs
on every `push` to `master`, `workflow_dispatch`, and `pull_request`,
checking commit messages across the resolved diff range (plus PR title and
body on `pull_request`). In particular: **a
Rust-test-only policy/NAT/HA regression is explicitly out of scope of the
ordinary green gate** until the workflow header's promotion note ("Keep the
all-targets compile check until `cargo test --workspace` is green") is
satisfied. Gates that can catch it include `make test-rust` (suite output)
and the cluster wire gates above (`test/results/ledger.d/` rows). Silence was
the defect (#9052); a green run whose contract names what it did not examine
is not a clean board.
