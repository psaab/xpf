# test/incus — Incus cluster harnesses

Index for the 208 tracked files here (207 pre-existing + this README): cluster/measurement harnesses,
sourced libraries, hermetic self-tests, Python modules and their tests,
cluster definitions, and fixtures. Nothing in this directory moves when
this index changes; every census below keys on the paths listed here.

## Start here

| Question | Run / read |
|---|---|
| Hermetic checks (no cluster) | `make selftest` — `scripts/run-selftests.sh`, which also runs the self-test and harness censuses (`scripts/README.md`) |
| Is harness X reached by a gate? | `sh scripts/harness-census.sh` (`CENSUS_VERBOSE=1` lists the reached set); unreached harnesses are declared, with a reason, in `HARNESSES.unreached` |
| Canonical live-cluster gate | `make cluster-deploy-and-gate CLUSTER_GATE=<make-target>` under `with-cluster.sh`; gate rows are recorded through `harness-result.sh` into `test/results/ledger.d/` and compared by `ledger_compare.py` |
| Standalone single VM | `make test-env-init`, `test-vm`, `test-ct`, `test-deploy`, `test-ssh` (drives `setup.sh`) |
| Which single gate | The layer map and table below, then that harness's own header |
| Is the RSS key pinned for a placement-sensitive A/B? | `test/incus/rss-pin.sh` (`make cluster-rss-pin` / `cluster-rss-verify` / `cluster-rss-record LABEL=`; header has the contract) and "RSS key pinning in gate cells" below |

## Layer map

One direction only: gates call libraries and the result envelope;
libraries do not call gates. A file is in exactly one layer.

1. **Cluster definitions** (data, §5): `*.env` cluster files,
   `xpf-*.conf`, `*.set`, `xpfd.service`, and the shared-umem JSON.
   Sourced or copied; never executed.
2. **Cluster foundation** (sourced libraries, §3): `cluster-env.sh`
   (addressing defaults), `cluster-lock.sh` (the #1875 lock protocol),
   `cluster-cell.sh`, `cluster-build-identity.sh`, `deploy-lib.sh`,
   `target-services.sh`, `active-fw.sh`.
3. **Cluster lifecycle** (runnable, §2): `setup.sh` (standalone VM/CT),
   `cluster-setup.sh` (cluster nodes), `with-cluster.sh` (run a command
   inside the exclusive lock cell), `mouse-target-setup.sh`.
4. **Gate harnesses** (runnable, §2): `test-*.sh`, `wire-*.sh`, and the
   named live gates (`wg-interop.sh`, `dhcp-lease-failover.sh`,
   `persistent-nat-failover.sh`, `ipsec-content-change-10878.sh`,
   `cc-rollback-functional.sh`, `t12-g2-9506.sh`,
   `test-v6-na-recovery-12495.sh`, `screen-probe.sh`). A gate asserts a
   property and can fail; it is owed a Makefile recipe, or a
   `GATE:` line in `HARNESSES.unreached` until it gets one.
5. **Measurement harnesses** (runnable, §2): CoS/fairness, mouse-latency,
   new-flow-ceiling, step1/2/3 capture pipelines. They produce numbers
   first and verdicts through their Python layer (§4).
6. **Result envelope + ledger** (§3/§4): `harness-result.sh` wraps a gate
   run and appends exactly one `PASS`/`FAIL`/`VOID` row; `ledger_compare.py`
   compares rows across runs, gates coverage (`LEDGER_COVERAGE.unreached`),
   and lints the ledger. See "Exit codes are not verdicts" below.
7. **Hermetic self-tests** (`*-selftest.sh`, `*_test.py`, `test_*.py`,
   §3/§4): fixture-only tests of layers 2–6. Registered in
   `scripts/run-selftests.sh` and counted by `scripts/selftest-census.sh`;
   `wire-routing-separation-temporal-selftest.py` is the one Python
   self-test whose name matches neither Python glob; it is run by
   `wire-routing-separation.sh` itself (its `--selftest` path), not by discovery.
8. **Diagnostics** (§2): one-shot operator tools with no verdict
   (`analyze-userspace-traces.sh`, `capture-cold-stall.sh`, the
   `pnat-*-8341/8447.sh` bisect probes, step1/step2 evidence drivers).
   Declared `DIAGNOSTIC:` in `HARNESSES.unreached`; never give one a
   `make` target that implies "run to check the tree".

`cold-path-flooder/` and `newflow-gen/` are standalone Rust crates
(outside both cargo workspaces); build via `make test-cold-path-flooder`
and `make test-newflow-ceiling-lib` respectively.

## Inventory

Counts are on `origin/master` when this index landed. The censuses in
§6 are the live count; if a number here disagrees with them, the census
is right and this table needs an edit in the same change.

| Layer | Files |
|---|---|
| Shell, total | 134 `*.sh` = 65 runnable + 25 libraries + 44 self-tests (next rows; the harness census also sweeps in `test/{daemon,fabricsegment,mutation,nftables,routing}/*.sh` and `scripts/userspace-*.sh`: 81 runnable = 56 reached + 25 declared; see the note under the reached/declared lists) |
| Runnable shell | 65 = 64 harnesses + `harness-result.sh` (the envelope) |
| Sourced shell libraries | 25 — all named in `LIBRARIES` in `scripts/harness-census.sh` (`active-fw.sh`, `cluster-cell.sh`, `cluster-env.sh`, `cluster-lock.sh`, `cos-apply-lib.sh`, `deploy-lib.sh`, `fbf-steering-lib.sh`, `failover-client-lib.sh`, `failover-clock-lib.sh`, `failover-journal-lib.sh`, `ha-assurance-lib.sh`, `ha-smoke-iperf-lib.sh`, `host-inbound-lib.sh`, `iperf-throughput-lib.sh`, `member-shim-loss-lib.sh`, `mouse-elephant-lib.sh`, `newflow-ceiling-lib.sh`, `private-rg-lib.sh`, `restart-connectivity-lib.sh`, `screen-probe-lib.sh`, `stress-failover-lib.sh`, `target-services.sh`, `v6-na-recovery-lib-12495.sh`, `wire-config-snapshot-lib.sh`, `wire-gate-lib.sh`) |
| Hermetic shell self-tests | 44 `*-selftest.sh`, listed below |
| Python | 62 = 29 tests (`*_test.py`, `test_*.py`) + 33 modules/helpers (incl. `unittest_shim.py`, `wire-routing-separation-temporal-selftest.py`) |
| Cluster defs & fixtures | 26 tracked files that are neither `*.sh` nor `*.py` outside the Rust crates (listed under Non-code files) |
| Rust crates | `cold-path-flooder/` (`Cargo.toml`, `Cargo.lock`, `src/main.rs`, `.gitignore`), `newflow-gen/` (same four) |
| Declarations | `GO_BUILDTAG_REVIEWED`, `HARNESSES.unreached`, `LEDGER_COVERAGE.unreached`, `ledger-expected-red.txt` (counted in Non-code files above) |

### Runnable shell census (81)

Reached by a Makefile recipe today (56, per `sh scripts/harness-census.sh`:
45 under `test/incus/` plus 11 under `test/{daemon,fabricsegment,mutation,nftables,routing}/`):
`apply-cos-config.sh`, `cc-rollback-functional.sh`,
`cluster-build-identity.sh`, `cluster-setup.sh`,
`cos-be-contention-harness.sh`, `cos-gate1-small-four-alone.sh`,
`cos-simul-load-smoke.sh`, `dhcp-lease-failover.sh`,
`fairness-cos-class-sweep.sh`, `fairness-cos-throughput-headroom.sh`,
`fairness-harness.sh`, `harness-result.sh`, `iperf-matrix.sh`,
`ipsec-9506-fixture.sh`, `ipsec-content-change-10878.sh`,
`member-shim-loss-failover.sh`, `mouse-target-setup.sh`,
`persistent-nat-failover.sh`, `rg-move-soak.sh`, `rss-pin.sh`,
`setup.sh`, `t12-g2-9506.sh`, `test-active-active.sh`,
`test-chained-crash.sh`, `test-connectivity.sh`, `test-double-failover.sh`,
`test-failover.sh`, `test-fbf-steering.sh`, `test-ha-crash.sh`,
`test-host-inbound.sh`, `test-private-rg.sh`, `test-restart-connectivity.sh`,
`test-rolling-upgrade.sh`, `test-stress-failover.sh`,
`test-wire-properties.sh`, `vm-target-guard.sh`, `wg-interop.sh`,
`wire-appmatch-twins.sh`, `wire-conntrack-lifecycle.sh`,
`wire-hostinbound-deny.sh`, `wire-nat-frag-needed.sh`, `wire-policy-deny.sh`,
`wire-routing-separation.sh`, `wire-zone-matrix.sh`, `with-cluster.sh`,
`test/daemon/selftest-daemon-kernel_15241.sh`,
`test/daemon/selftest-daemon-probes_15241.sh`,
`test/fabricsegment/selftest-fabricsegment-kernel_18719.sh`,
`test/mutation/selftest-bpf-exist-cannot-create_6923.sh`,
`test/mutation/selftest-shim-ext-parity-acceptance.sh`,
`test/mutation/shim-ext-parity-acceptance.sh`,
`test/nftables/selftest-nftables-kernel_18745.sh`,
`test/routing/selftest-routing-kernel_9812.sh`,
`test/routing/selftest-routing-probes_9812.sh`,
`test/routing/selftest-rule-dscp-probes_7796.sh`,
`test/routing/selftest-rule-dscp_7796.sh`.

Declared unreached in `HARNESSES.unreached` (25 = 20 under `test/incus/` plus
five under `scripts/`; histogram `GATE=6 DIAGNOSTIC=17 COMPOSED=1 LAB-ONLY=1`):
GATE (6) — `compare-gate.sh`, `newflow-ceiling-harness.sh`,
`reverse-key-collision-probe.sh`, `test-mouse-latency-matrix.sh`,
`test-mouse-latency-same-class.sh`, `test-mouse-latency.sh`;
COMPOSED (1) — `step1-capture.sh`;
DIAGNOSTIC (17: 12 under `test/incus/` + 5 under `scripts/`) —
`analyze-userspace-traces.sh`, `capture-cold-stall.sh`,
`pnat-catchall-outage-check-8341.sh`, `pnat-counter-read-8447.sh`,
`pnat-mint-observability-8341.sh`, `pnat-rule-shape-8447.sh`,
`pnat-upstream-stage-8447.sh`, `pnat-wedge-recovery-8447.sh`,
`screen-probe.sh`, `step1-baseline-and-matrix.sh`, `step1-classify.sh`,
`step2-sched-switch-capture.sh`, plus `scripts/userspace-ha-validation.sh`,
`scripts/userspace-ha-failover-validation.sh`,
`scripts/userspace-native-gre-validation.sh`,
`scripts/userspace-perf-compare.sh`, `scripts/userspace-phase-cycle.sh`;
LAB-ONLY (1) — `test-v6-na-recovery-12495.sh`.

That accounts for every `*.sh` here and in the census: 45 reached + 20 declared + 25 named `LIBRARIES` + 44 self-tests = 134 `*.sh` under `test/incus/`, and adding the 11 reached harnesses under `test/{daemon,fabricsegment,mutation,nftables,routing}/` plus the 5 declared `scripts/userspace-*.sh` yields the live census total of 81 runnable harnesses (56 reached, 25 declared).

### Hermetic shell self-tests (44)

`cluster-build-identity-selftest.sh`, `cluster-cell-selftest.sh`,
`cluster-env-selftest.sh`, `compare-gate-selftest.sh`,
`connectivity-mtr-selftest.sh`, `cos-apply-lib-selftest.sh`,
`deploy-lib-selftest.sh`, `failover-client-selftest.sh`,
`failover-clock-selftest.sh`, `failover-evidence-selftest.sh`,
`failover-journal-selftest.sh`,
`fbf-steering-harness-selftest.sh`, `fbf-steering-selftest.sh`,
`go-buildtag-census-selftest.sh`, `go-skip-census-selftest.sh`,
`ha-assurance-selftest.sh`, `harness-census-selftest.sh`,
`harness-ledger-mutation-selftest.sh`, `harness-result-selftest.sh`,
`host-inbound-selftest.sh`, `ignored-cell-census-selftest.sh`,
`instructions-census-selftest.sh`,
`iperf-throughput-selftest.sh`, `make-guard-probes-selftest.sh`,
`member-shim-loss-selftest.sh`, `miri-census-selftest.sh`, `mirror-census-selftest.sh`,
`mouse-elephant-selftest.sh`, `mouse-target-setup-selftest.sh`,
`newflow-ceiling-selftest.sh`, `private-rg-fullcycle-selftest.sh`,
`private-rg-selftest.sh`, `restart-connectivity-selftest.sh`, `rss-pin-selftest.sh`,
`screen-probe-selftest.sh`,
`selftest-census-selftest.sh`, `stress-failover-selftest.sh`,
`target-services-selftest.sh`, `test-wire-properties-selftest.sh`,
`v6-na-recovery-12495-selftest.sh`,
`vm-target-guard-selftest.sh`,
`wire-config-snapshot-selftest.sh`, `wire-gate-hermetic-selftest.sh`,
`with-cluster-selftest.sh`. Registered in `scripts/run-selftests.sh`;
a new one with no registration fails `scripts/selftest-census.sh` by name.

### Python modules vs tests

Modules/helpers (33): `cluster_status_parse.py`,
`cos_be_contention_validate.py`, `cos_fixture_spec.py`, `fairness_cov.py`,
`fairness_equal_flow_capture.py`, `fairness_multi_sample.py`,
`fairness_surplus_giveback_validate.py`, `host_inbound_probe.py`,
`iperf3_sum_parse.py`, `ledger_compare.py`, `mouse-target-echo.py`,
`mouse_latency_aggregate.py`, `mouse_latency_orchestrate.py`,
`mouse_latency_probe.py`, `newflow_ceiling_analyze.py`,
`policy_scheduler_validate.py`, `retire_ebpf_artifact_schema.py`,
`step1-histogram-classify.py`, `step1-rate-spread-analysis.py`,
`step1-rss-multinomial.py`, `step2-sched-switch-classify.py`,
`step2-sched-switch-reduce.py`, `step3-tx-kick-classify.py`,
`udp_session_probe.py`, `unittest_shim.py`, `v6-na-parse-12495.py`,
`rg_move_soak.py` (the #18583 RG-move soak; `rg-move-soak.sh` runs it),
`wire-routing-separation-temporal-selftest.py`, `wire_probe_burst.py`,
`wire_raw_tcp_burst.py`, `wire_routing_probe.py`, `wire_tcp_accept.py`,
`wire_tcp_hold.py`.

Tests (29, run by `run-selftests.sh` §3b via `unittest discover` over
`*_test.py`/`test_*.py`): `capture_iperf_active_fw_test.py`,
`cluster_status_parse_test.py`,
`cos_be_contention_validate_test.py`, `cos_port_grid_test.py`,
`fairness_cos_active_fw_test.py`, `fairness_cov_test.py`,
`fairness_multi_sample_test.py`,
`fairness_surplus_giveback_validate_test.py`,
`harness_discovery_test.py`, `host_inbound_probe_test.py`,
`iperf3_sum_parse_test.py`, `ledger_compare_test.py`,
`mouse_latency_aggregate_test.py`, `mouse_latency_orchestrate_test.py`,
`mouse_latency_probe_test.py`, `newflow_ceiling_analyze_test.py`,
`policy_scheduler_validate_test.py`,
`retire_ebpf_artifact_schema_test.py`, `rg_move_soak_test.py`,
`rolling_upgrade_oracle_test.py`,
`step1_histogram_classify_test.py`, `step1_rate_spread_analysis_test.py`,
`step1_rss_multinomial_test.py`, `step2_sched_switch_classify_test.py`,
`step2_sched_switch_reduce_test.py`, `step3_tx_kick_classify_test.py`,
`test_cos_apply_lib.py`, `test_host_mutation_census.py`,
`test_mouse_latency_shell_test.py`.

### Non-code files

Cluster envs: `loss-cluster.env`, `loss-userspace-cluster.env` (the
canonical default), `tcp-userspace-cluster.env`,
`udp-userspace-cluster.env`, `wg-interop.env`.
Configs/fixtures: `cos-iperf-config.set`, `cos-iperf-same-class.set`,
`cos-iperf-symmetric.set`, `fbf-two-upstream-config.set`,
`sqm-cookbook-config.set`, `failover-client-connect-error.jsonl`,
`failover-crash-straggler-2s91.jsonl` and
`failover-crash-straggler-4s05.jsonl` (real loss crash-run iperf3 logs,
cut; #18692 rows in `iperf3_sum_parse_test.py`),
`loss-userspace-shared-umem-phase0-node0.json`,
`loss-userspace-shared-umem-phase0-node1.json`, `xpf-cluster-fw0.conf`,
`xpf-cluster-fw1.conf`, `xpf-internet-test.conf`, `xpf-test.conf`,
`xpf-vlan-test.conf`, `xpfd.service`, `requirements-step1.txt`,
`requirements-step2.txt`, `.gitignore`.

Every firewall filter in the CoS fixtures (`bandwidth-output` and
`bandwidth-output-reverse`, inet and inet6) ends with an explicit
`term default { then accept; }` (#18728). Junos stateless filters end in an
implicit final discard. Traffic that matches no class term (other ports,
ICMP, the cross-class mice in `mouse-elephant-lib.sh`) passes only because
of that term, so keep it LAST when editing a fixture. The fixture parsers
(`cos_fixture_spec.py`, `cos-apply-lib.sh`) read only the numbered class
terms and ignore it.

`apply-cos-config.sh` refuses a set whose filters have no terminal catch-all
(exit 8, nothing committed, "this CoS set predates #18730; merge master"). It
keys on the TARGET's own `commit check` warnings for the filters the set
defines (`cos_refuse_catchall_less` in `cos-apply-lib.sh`), so a stale branch
re-applying an old set cannot start dropping reth0.80 egress once #18728 is
deployed. Cells: `make test-cos-apply-lib` (shell guard + the Go cells that
pin the warning shape and that every current fixture is clean).

## Exit codes are not verdicts

`harness-result.sh:12-39` is the canonical statement; summary:

| Tool | `exit 1` means |
|---|---|
| `newflow_ceiling_analyze.py` | INVALID — the run did not measure what it claims (2 = INCONCLUSIVE) |
| `mouse_latency_aggregate.py` | measured FAIL — a regression (2 = insufficient evidence) |
| `iperf-throughput-lib.sh` | FAIL only; it has no VOID state — "no measurement" arrives as FAIL text |
| `scripts/run-selftests.sh` | FAIL; 77 from a leg = SKIP |

So no caller may read a harness exit code as a verdict. `harness-result.sh`
adapts each named source (`--adapter` ∈ `ha-smoke`, `smoke-cells`,
`newflow-ceiling`, `mouse-latency`, `selftest`, `iperf-throughput`,
`wire-gate`; an unlisted source is refused, never defaulted) to one string
— `PASS`, `FAIL`, or `VOID` (VOID requires a non-empty reason; PASS/FAIL
refuse one) — and writes one JSON row per run. Makefile gates invoke it as
`./test/incus/harness-result.sh run --gate <name> --adapter <a> --env <e>
--cluster --node <inst> -- ./test/incus/<gate>.sh`.

## Env contract

Cluster selection (highest precedence first):

| Var | Contract |
|---|---|
| `BPFRX_CLUSTER_ENV` | Path to a `*.env` above (relative paths resolve against the repo root; empty = `cluster-setup.sh` local defaults). `cluster-env.sh` fails if the named file does not exist. Makefile: `CLUSTER_ENV` defaults to `loss-userspace-cluster.env`, to `$BPFRX_CLUSTER_ENV` when that is set |
| `CLUSTER_ENV` (make) | Same file, set on the `make` command line |
| `XPF_CLUSTER_LOCK` / `XPF_CLUSTER_LOCK_TIMEOUT` | Lock file (default under `/var/worktrees/.cache/tmpdir/`) / wait timeout in seconds for `with-cluster.sh`; `XPF_CLUSTER_LOCK_HELD` is set inside a live cell and makes nested cells reentrant |
| `XPF_LEDGER`, `XPF_REPO_ROOT` | Ledger directory override / repo-root override for `harness-result.sh`; defaults `test/results/ledger.d/` and the git toplevel |
| `TMPDIR`, `GOCACHE`, `GOTMPDIR`, `CARGO_TARGET_DIR` | Scratch pins for self-tests; `run-selftests.sh` defaults them under `/var/worktrees/.cache` and an explicit caller value wins |
| Sourced env files | Set `INCUS_REMOTE`, `VM0`/`VM1` or `FW0`/`FW1`, `LAN_HOST`, `PROFILE`, `CLUSTER_CONF`, `CLUSTER_AUTH_KEY_FILE` (#18724; see below), `LAN_*`, `WAN_*`, `IPERF_TARGET4/6`, `MOUSE_TARGET_*`, and `DMZ_*`. tcp/udp also set `LAN_ROUTED_PREFIX6` and `WAN_GW80_6` (#19016): they route IPv6 instead of SNATing it, so the VLAN-80 target needs the LAN v6 block routed back via the firewall's VLAN-80 address. `mouse-target-setup.sh up` installs that route as `xpf-target-return-route.service`. loss SNATs v6 and sets the prefix empty. `cluster-env.sh` derives the rest. An explicit caller override of any derived name wins. Exception, the #18576 leak guard: loading a DIFFERENT env first unsets every name still equal to the value the previous env resolved, and the census in `cluster-env-selftest.sh` keeps that guard list complete. `MOUSE_TARGET_IPERF_PROVIDER` (`units` default and loss, `socket` in the tcp/udp env files; in the leak guard) declares who serves the target's iperf3 5200-5211 (#19022). The `socket` targets' `iperf3@52xx.socket` units are hand-provisioned lab state; `mouse-target-setup.sh up` verifies them and prints their restore command when they are missing. Run knob, not set by env files: `MOUSE_TARGET_CLAIM_PROBE=skip` skips `mouse-target-setup.sh up`'s claim probe of a new address. The skip is recorded in `mouse-addr.service` and shown by `status` |


**The cluster authentication key is not in the repository (#18724).** The
lab confs (`docs/ha-cluster-{userspace,tcp,udp}.conf`) carry the token
`xpf-lab-cluster-key-substituted-at-deploy-CHANGE-ME` in place of
`chassis cluster authentication-key`. `cluster-setup.sh`'s raw deploy renders
`$CLUSTER_CONF` with the key from `$CLUSTER_AUTH_KEY_FILE`
(`/var/worktrees/.cache/cluster-keys/<cluster>.key`, mode 0600 in a 0700
directory; `deploy_render_cluster_conf` in `deploy-lib.sh`). It pushes the
rendered copy at mode 0600 and deletes it, from a subshell whose EXIT trap
removes the temp copy even when the push is interrupted
(`deploy_push_cluster_conf`).
- **A deploy never mints a key.** A missing key file is a refusal: a fresh
  key on a deploy to a live cluster would split the pair. Restore the file,
  or re-key the cluster with the rotation below.
  - Only `cluster-setup.sh create` generates the file (`openssl rand -base64 32`)
    for a newly created cluster (via the explicit `generate` argument to
    `deploy_ensure_cluster_key`). An exported `XPF_CLUSTER_KEY_GENERATE=1` is
    ignored on deploy so a stale shell export cannot silently mint and push a
    key after a key-cache wipe (#18756).
  - An existing file is never rewritten: it is the key the live cluster runs.
  - `/var/worktrees/.cache/cluster-keys/` must never be pruned. The campaign
    skill's never-prune list names it.
- **Legacy-conf exemption (#18724/#18756).** The two legacy confs no userspace
  env selects (`docs/ha-cluster.conf` and `docs/ha-cluster-loss.conf`) are
  exempt from tokenisation so their regression clusters are not re-keyed
  mid-way through a rolling raw deploy. They may carry ONLY published
  placeholders (`CHANGE-ME` or `EXAMPLE-ONLY`), never a real key (enforced by
  `deploy-lib-selftest.sh` and `pkg/config`'s `#18744` census).
- The key file and its directory must grant no group or other permission
  bits. A symlink at the key path is refused, live or dangling.
- A conf carrying the token is refused when no key file is named, or when the
  key is short, a published placeholder, or contains a quote, backslash,
  whitespace, NUL, control byte, or non-ASCII byte.
- A conf without the token is pushed byte for byte. A tokenised conf changes
  only at the token: final newlines and NUL bytes are kept. The substitution
  runs in python3, which reads the key from the file, so the key never reaches
  an argv or the environment.
- The deb deploy pushes no config, so it is unaffected.
- If the conf reaches a node unrendered, it still compiles, but it warns as a
  published placeholder.
- To change a live cluster's key, use the rolling `additional-authentication-key`
  rotation (`pkg/cluster/README.md`, "Rotation"), then write the new key to
  the file. Never raw-deploy a key that differs from the running one.
  - The raw `deploy all` is rolling (`deploy_rolling` in `cluster-setup.sh`).
    It restarts the secondary and waits for it to answer `show chassis
    cluster status`. That wait is up to 60 s, but it exits as soon as the
    restarted node answers, and under a key split that can be while the node
    already reports itself primary. It then settles 5 s and runs the
    primary's own deploy steps up to stopping its daemon. That whole span is
    the skew window, and 65 s is not a bound on it in either direction.
  - In the window the two nodes reject each other's heartbeats as
    unauthenticated. Once its 30 s startup grace (`heartbeatStartupGrace`,
    `pkg/cluster/heartbeat.go`) runs out with no authenticated peer, the
    restarted node declares the peer absent and takes every redundancy group
    while the old primary is still serving. From then until the old
    primary's daemon stops there are two primaries and duplicate VIPs.
  - A raw deploy from a branch that predates #18724 pushes the old committed
    key, which is this case. The raw-deploy consumers are
    `XPF_DEPLOY_FAST=1 make cluster-deploy` and `make test-private-rg`, which
    forces `XPF_DEPLOY_FAST=1` (`test-private-rg.sh`, `privrg_deploy_config`).
- **The text conf on a node is not the running config.** The config DB
  (`/etc/xpf/.configdb`) is authoritative. `/etc/xpf/xpf.conf` only seeds a
  store that was never committed, and the raw deploy replaces it with the
  rendered conf when it wipes the DB. After a live rotation, the text conf
  still holds the pre-rotation key until the next raw deploy. Older deploys
  also left it at mode 0664: on loss and udp after the #18724 rotation it
  holds the retired key. The daemon re-imports it only when the DB has no
  active config AND no rollback slots survive (#10297 refuses the blind
  import otherwise), which in practice means after a raw deploy, and a raw
  deploy pushes a fresh render. Do not edit node files by hand; bootstrap a
  node from text only through the raw deploy, so the key is rendered in.
- **5-way key-ID parity preflight (#18991).** Before a canonical reset or
  measured gate, verify that the host key file (`$CLUSTER_AUTH_KEY_FILE`), both
  nodes' disk configs (`/etc/xpf/xpf.conf`), and both nodes' active config DBs
  (`/etc/xpf/.configdb/active.json`) all derive the same 8-hex-char
  `HMAC-SHA256(key, "xpf cluster control-link key-id v1")[:8]` key ID via
  `./test/incus/cluster-setup.sh check-key-parity` (lock-free; also
  `make cluster-check-key-parity`, `deploy_verify_key_id_parity` in
  `deploy-lib.sh`, pre-reset in `canonical_reset_cluster_config`, and
  `key_id_parity_cell` in `test-connectivity.sh`). Disk and active configs are
  parsed and hashed strictly in-memory on each node — raw key material never
  leaves the node or reaches stdout/stderr. Set `XPF_CHECK_KEY_PARITY=0` only
  for explicit operator recovery.
- Self-tests: `make test-deploy-lib` ("cluster key" cells).

Never hardcode a node: source `cluster-env.sh` (directly or via
`deploy-lib.sh`) and use `$FW0`, `$FW1`, `$CLUSTER_LAN_HOST`. For live
measurement, resolve the active node with `active_fw_detect` from
`active-fw.sh`; it returns 1 when no candidate is primary, and callers
must fail closed rather than fall back to a hardcoded node.

## RSS key pinning in gate cells (#19072)

Flow-to-worker placement is the NIC's RSS hash key, and xpfd writes its own
random key on every start and config commit. That is one key per boot with
the #19072 fix (`pkg/dataplane/README.md`), and one key per process before
it.

- `rss-pin.sh` pins a fixed key and stores each node's keyed data VFs as the
  required set, then verifies them and records them. Records are redacted:
  they never hold a node's key.
- `cluster-deploy-and-gate` exports `XPF_RSS_PIN=1` (the default) to both the
  deploy and the gate.
- `rg-move-soak.sh` verifies the pin before and after the cell
  (`rss_post_cell_verdict`).
- Its self-test is `rss-pin-selftest.sh` (`make test-rss-pin-lib`). It covers
  the Makefile wiring through to the gate, with stubs.

The canonical rules (when to pin, what VOIDs, and what a before/after check
cannot see) are in `docs/regression-test-matrix.md`, "RSS key and flow
placement". The inventory counts in this README are not updated here: they
had already drifted on master, and the census is the live count.

## 2 MiB hugepage provisioning and gate preflight (#18789)

The `.deb` deliberately ships no hugepage sysctl (`#16455`), and the repo's
`etc/sysctl.d/99-xpf-hugepages.conf` remains pinned at the default-ring 90 pages
for baked appliances. Lab clusters commit `ring-entries 16384` (80 pages per
binding: `1440` for 18-binding `loss`/`udp`, `2400` for 30-binding `tcp`), so
runtime-only settings were lost across `test-failover` crash reboots.

- **Sizing**: `XPF_CLUSTER_HUGEPAGES` is set per cluster env (`1440` in
  `loss-userspace-cluster.env` / `udp-userspace-cluster.env`, `2400` in
  `tcp-userspace-cluster.env`, leak-guarded in `cluster-env.sh` and
  `cluster-setup.sh`), or derived from `CLUSTER_CONF` via
  `deploy_hugepages_from_conf` / `deploy_hugepages_target` in `deploy-lib.sh`
  (legacy `BPFRX_CLUSTER_ENV=""` resolves `docs/ha-cluster.conf` -> `90`).
- **Provisioning**: `deploy_provision_hugepages` (in `deploy-lib.sh`) checks
  `MemTotal` leaves at least 2 GiB of non-hugepage RAM before mutating
  `/etc/sysctl.d`, removes stale `/etc/sysctl.d/90-xpf-hugepages.conf`, refuses
  unknown conflicting files across `/etc/sysctl.conf` and all `sysctl.d` search
  paths, writes `/etc/sysctl.d/99-xpf-hugepages.conf` atomically, applies
  `sysctl -w vm.nr_hugepages=<N>` (retrying once after `drop_caches` +
  `compact_memory` if short), and fails closed if `HugePages_Total` remains
  short. Fresh-VM `provision_vm` uses `--persist-only` after `apt-get install`
  so 4 GiB VMs never OOM during `create`. Live provisioning runs in raw
  `deploy_vm`, `deploy_canonical_reset` (in `deploy-lib.sh`, invoked by
  `cluster-setup.sh reset-config` and `XPF_DEPLOY_CANONICAL_RESET=1`), and
  `make cluster-hugepages` (`cluster-setup.sh hugepages`, which performs a
  rolling secondary-first stop -> provision -> start -> verify on unbacked
  active nodes via `deploy_provision_cluster_hugepages`).
- **Gate & deploy preflight**: `deploy_check_hugepage_backing` (read-only;
  `make cluster-check-hugepages`) asserts `Hugepage-backed bindings: N/N`
  (`N > 0`), `HugePages_Total >= target`, persisted
  `/etc/sysctl.d/99-xpf-hugepages.conf >= target`, and no conflicting sysctl
  files on every node, emitting `ABORT_CAUSE=hugepages: ... (#18789)` for
  `harness-result.sh` ledger attribution. Wired into `iperf-matrix.sh`,
  `rg-move-soak.sh`, `test-failover.sh`, `test-ha-crash.sh`, and
  `test-connectivity.sh` (guarded by `XPF_REQUIRE_HUGEPAGES`, default `1`; set
  `XPF_REQUIRE_HUGEPAGES=0` only for deliberate 4 KiB-page diagnostics).
  `cluster-setup.sh deploy` also runs `deploy_hugepages_after` when opt-in
  `XPF_REQUIRE_HUGEPAGES=1` is set.
- **Self-tests**: `make test-deploy-lib` (`#18789` cells) and
  `make test-cluster-env-lib` (`cluster-env-selftest.sh`).

## Deb deploys in A/B gate cells (#18772, #18764)

The default `make cluster-deploy` (deb path) installs the selected `.deb` on
each node, then cuts it with `xpfd upgrade --rolling`. Before it pushes
anything or touches `dist-deb/xpf-deploy-manifest.json`, it decides each
target node's action. It compares the deb's package metadata version with the
version the node has installed: only a `dpkg-query` status of `ii` counts as
installed. `rc`, `un`, `pn`, or an explicit “no packages found” response
counts as nothing installed. A failed `dpkg-query`/Incus query is refused,
not treated as fresh. The logic is in `deploy_deb_node_action` and
`deploy_deb_preflight` (`deploy-lib.sh`):

| deb vs installed | action |
|---|---|
| newer, or nothing installed | install and cut, as always |
| same version, byte-identical | **skip** the install and the cut; the manifest is still written from the deb, so the attestation is kept (#18764) |
| same version, other bytes (or unreadable) | **refused**: a re-staged same version cannot be cut (#16219); build a new version |
| older | **refused** up front, naming both versions and the fix, unless `XPF_DEPLOY_ALLOW_DOWNGRADE` is set to **that deb's exact version** |
| half-installed (state other than `ii`, `rc`, `un`, or `pn`) | **refused**: repair the package first |
| package query/transport failure | **refused**: the node is not assumed fresh |

"Byte-identical" means all of these match the deb:
- the running `xpfd` process;
- the running userspace helper process;
- all four managed binaries in `/var/lib/xpf/versions/current` (`xpfd`, `cli`,
  `xpf-userspace-dp`, `xpf-day0-config`).

A refusal costs the cell nothing: no node is touched, and the previous
attestation manifest survives. A bad `XPF_DEPLOY_DEB_PATH` is reported, not
swallowed.

**Putting master back (A→B→A).** Two ways:
- Allocate a fresh, higher version for every deploy in the cell's order,
  including a rebuild of A for the final step:
  `make deb DEB_VERSION="$(scripts/next-deb-version.sh --git .)+g$(git rev-parse --short=12 HEAD)"`.
  This keeps every deploy a real upgrade, which is what production does.
- Deploy the older A deliberately:
  `XPF_DEPLOY_DEB_PATH=<A.deb> XPF_DEPLOY_ALLOW_DOWNGRADE=<A's exact version>`.
  The opt-in is bound to the version, so an export left in a shell cannot
  authorize an unrelated later downgrade.

**What the opt-in does.** For each downgrading node:
- It logs `LAB DOWNGRADE`.
- It moves the binary anti-rollback floor `/var/lib/xpf/binary-floor` (#10848)
  to `/var/lib/xpf/binary-floor.lab-downgrade-saved`, rather than deleting it.
- It installs with `apt-get install --allow-downgrades`, then cuts as usual.

The floor exists to refuse a validly-signed OLD build as a replay, and it
refuses both the postinst publish and the cut. A committed cut re-enrolls it
at the deployed version and the saved floor is discarded. Every exit after
the floor is moved—including install, publish, reconcile, remote `mktemp`,
and cut failures—restores the saved floor, or keeps the saved copy and reports
failure if restoration cannot be completed. A floor already re-enrolled by a
failed attempt is kept. The product code is unchanged; production nodes keep
refusing downgrades. The opt-in does not bypass the cut's config-envelope
check, so an older binary that cannot read the config DB a newer one wrote is
still refused.

**Attestation.** The manifest records the selected deb's payload hashes, its
file name, and `deb_version`, the package's `dpkg-deb` `Version` field. Its
control identity must be `Package: xpf` and `Architecture: amd64`; the
metadata Version must match the version encoded in the filename. Planning and
manifest writing refuse packages that fail either check. `version` and
`build_git_sha` still describe the deploying checkout, because the ledger's
checkout match keys on them. Each harness-result row carries:
- `deb_version`;
- `deb_build_match`: `match`, `mismatch` (the deb's `+g<sha>` is not this
  checkout's commit, the cross-checkout A/B case; harness-result also warns),
  or `unknown`.

A `mismatch` row measured the other arm's build. Read it as that build, or
run the gate from the checkout that built the deb.

Self-tests: `make test-deploy-lib` ("deb plan" cells) and
`make test-harness-ledger-lib` (#18772 cell).

## How to add a harness

1. Name it: `test-*.sh` / `wire-*.sh` for a gate, `*-lib.sh` for a sourced
   library (then add it to the named `LIBRARIES` list in
   `scripts/harness-census.sh` — a wildcard would let a runnable harness
   be exempted by renaming), `*-selftest.sh` for the hermetic test,
   `*_test.py` for a Python test.
2. Header first: what it asserts, the falsifiability shape (what it prints
   when the property is false / when the measurement did not happen /
   on an empty set), and its env inputs. Follow any sibling.
3. Source `cluster-env.sh` for addressing; never hardcode instance names,
   IPs, or the iperf target. Live runs take the lock:
   `./test/incus/with-cluster.sh "<purpose>" -- <cmd>`.
4. Wire it: a Makefile recipe that runs it through `harness-result.sh run
   --gate … --adapter …` (add an adapter row + a self-test cell if it is a
   new source), plus a hermetic `*-selftest.sh` registered in
   `scripts/run-selftests.sh`. Until it has a recipe, declare it in
   `HARNESSES.unreached` with a `GATE:`/`COMPOSED:`/`DIAGNOSTIC:`/`LAB-ONLY:` reason —
   that list only shrinks.
5. If it is a new `--gate`, either record a run or declare it in
   `LEDGER_COVERAGE.unreached` (VOID-only counts as unreached; shrink-only).
6. Prove reachability before pushing: `make harness-census`,
   `make selftest`, and the new self-test by name. A gate that cannot say
   which of PASS/FAIL/VOID it is writes no ledger row, and an absent row
   is visible to `ledger_compare.py` — that is the intended failure.

## Cross-checks (decisive)

```
sh scripts/harness-census.sh     # every runnable harness reached or declared
sh scripts/selftest-census.sh    # every self-test invoked by run-selftests.sh
make selftest                    # both censuses + all hermetic legs + ledger lint
CENSUS_VERBOSE=1 sh scripts/harness-census.sh   # the reached set, by name
```
