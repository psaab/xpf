# xpf - Junos-Style Firewall With AF_XDP Userspace Dataplane

> Dataplane notice (#1373, complete): the eBPF dataplane retirement is done.
> The Rust AF_XDP userspace dataplane is the only runtime forwarding path.
> The legacy BPF source was deleted in #1476; explicit `system dataplane-type
> ebpf` is hard-rejected at commit (`ErrEBPFDataplaneRetired`, `pkg/config`
> compiler) and at runtime (`ErrEBPFBackendRetired`, `pkg/dataplane/dataplane.go`).

## Working Style
- Think before acting. Read existing files before writing code.
- Be concise in output but thorough in reasoning.
- Prefer editing over rewriting whole files.
- Do not re-read files you have already read.
- Test your code before declaring done.
- When modifying code or changing behavior, update the relevant module
  documentation in the corresponding Markdown files as part of the same work.
  Treat README/design/state/operator docs as part of the module contract; if no
  docs change is needed, say why in the review notes.
- Write complete commit messages. Use a specific subject plus a body that
  describes the reason for the change, the important implementation details,
  and the validation performed. Wrap body paragraphs and bullets to readable
  terminal width, roughly 72 columns. Do not use terse checkpoint-style messages
  for production work.
- No sycophantic openers or closing fluff.
- Keep solutions simple and direct.
- When working with many teams, don't let the context windows get too large.
- Reviewer findings (any declared-pool model: Muse Wonder, Opus 5.5, Codex-6 Astra, GLM-5.3, Kimi K3.1 Pro) are claims, not facts:
  grep/read the cited line at the reviewed SHA before folding a finding.
  Adversarial reviewers have hallucinated showstopper bugs in this repo
  before; verify, then fold — never print-and-propagate.
- The shared `GOCACHE` (`/var/worktrees/.cache/go-build`) is box-wide
  infrastructure on a multi-session host: `go clean -cache` against it
  cold-rebuilds every other session too. Treat it as a deliberate,
  logged, last-resort action, never a routine cleanup step.
- **Never run the dataplane or its tests on this workstation (#19035,
  user directive 2026-11-08).** Run test commands in a test-runner VM on
  the tcp or udp lab host (`tcp:xpf-testrunner{,2}`, `udp:xpf-testrunner{,2,3,4}`)
  through `scripts/vm-test-run.sh -- <command>`. This covers:
  - `cargo test`/benches/mutation matrices for userspace-dp/userspace-xdp;
  - `make test`, `make test-go`, `make test-rust`;
  - testguard, netns and kernel legs;
  - Go package suites;
  - anything that loads the shim, opens AF_XDP/BPF, or runs the helper.

  The workstation compiles (`make build`, `make deb`), runs git/gh/incus
  orchestration, and runs hermetic shell censuses that touch no kernel
  state. If both runners are busy, create another with the same
  provisioning; don't fall back to the workstation.

**Read `docs/engineering-style.md` before writing non-trivial code or
reviewing a PR.** It encodes the coding and review discipline this
project has settled on — hot-path allocation rules, review severity,
compile-time invariants, PR discipline, and the project-specific
gotchas that repeatedly bite (deploy wipes CoS, iperf3 target, etc.).

## Required Reading

Read these BEFORE starting work, not after getting stuck. They are the
contract; a PR that violates one of them gets sent back regardless of
whether the code is correct.

| File | Read it when | What it governs |
|------|--------------|-----------------|
| `docs/engineering-style.md` | before ANY non-trivial code or PR review | hot-path allocation rules, review severity, compile-time invariants, PR discipline, shared-cluster protocol, the project gotchas that repeatedly bite (deploy wipes CoS, iperf3 target, etc.) |
| `~/.claude/RTK.md` | before running shell commands in bulk | the `rtk` token-optimizing CLI proxy. A hook transparently rewrites most commands (`git status` → `rtk git status`), but the meta commands (`rtk gain`, `rtk discover`, `rtk proxy <cmd>`) must be invoked directly. Use `rtk proxy <cmd>` when you need UNFILTERED output for debugging — filtered output has dropped the line you are looking for more than once. |
| `AGENTS.md` | before splitting work across agents | orchestrator / architect / implementor role boundaries, worktree assignment, overlap prevention, and the rule that agents keep working until they hit a real stopping point |
| `.claude/skills/campaign/SKILL.md` | before driving an issue/PR backlog to zero | THE single campaign skill: research firehose triage, keeper/monitor, triple hostile review, three-cluster gates, merge discipline, disk guard. Do not invent a parallel PR-closing process alongside it |
| `COMMITAGENT.md` | before driving a stacked branch series | stack ownership, narrow helper roles, and the commit/stack discipline |
| `README.md` | when touching a public-facing surface | what the product claims to do; a behaviour change that contradicts it is a docs bug too |
| `docs/architecture.md` | before changing packages, APIs, command trees, or adding/removing a `pkg/*` or `cmd/*` directory | canonical architecture, design patterns, gRPC/REST/fabric auth & redaction contracts, and the single canonical Code Layout table |
| `docs/feature-coverage.md` | before changing or documenting firewall, NAT, screen, filter, routing, HA, observability, or management behaviour | canonical feature matrix and userspace dataplane capability contracts |
| `docs/network-topology.md` | before running standalone VM or HA cluster tests / benchmarks | canonical standalone `xpf-fw` and `loss:xpf-userspace-fw0/fw1` interface maps and smoke iperf3 targets |
| `docs/config-schema/README.md` | before adding a config-mode leaf | `setSchema` typed leaves, multi-value leaves, bracketed-list collapse (#2419 class); full reference in `docs/config-schema.md` |
| the module's own `README.md` / `docs/*.md` | in the SAME change as the code | updating them is part of the contract, not follow-up work. If none is needed, say why in the review notes. |

Sub-agents inherit this file automatically, but NOT the reasoning behind
it. When dispatching a lane, name the specific documents its task
touches — a brief that says "read engineering-style.md" is followed; one
that assumes the agent already did is not.

## Logging Rules
- Maintain a log of all major actions in **`docs/log/<issue>.md`** — one file per
  issue or PR. Do **NOT** append to the repository-root `_Log.md`; it is the
  historical record up to #6874 and is now closed to new entries.
  - Why: `_Log.md` was an append-only file every lane wrote to, so every branch
    touched the same trailing region. That made it an **O(n^2) serialization
    point** — merging one PR flipped every other open PR to CONFLICTING, and
    resolving one did not help the others. Measured on a 30-PR board: 19 of 30
    flipped within seconds of one merge, with `_Log.md` the ONLY conflicting
    path on every branch sampled.
  - A `merge=union` driver is NOT the fix and must not be added for this file:
    it fuses two same-minute entries into one malformed entry and exits 0. See
    `docs/log/README.md` for the measurement.
  - Skills or docs that still instruct union-resolving the root `_Log.md`
    on merge are stale (per-issue `docs/log/<issue>.md` files do not share
    a trailing region and should not conflict); report them instead of
    following them.
- Use YAML or Markdown bullet points for structure:
    - **Timestamp**: [Time]
    - **Action**: [Brief Description]
    - **File(s)**: [Modified Files]
- Log every `[Write|Edit]` action.
- **Go**: Use `slog.Debug` for high-frequency/diagnostic messages (HA watchdog sync, per-session traces). Use `slog.Info` only for state transitions and one-time events. HA watchdog sync was flooding at 15 req/s with `slog.Info` — caused 35K+ log lines per session and drowned real diagnostics.
- **Rust helper**: `eprintln!("xpf-ha: ...")` goes to journald via stderr. Use sparingly — remove debug eprints before committing. Keep per-worker `RefreshOwnerRGs`/`FlushFlowCaches` logs (they fire rarely, only on RG transitions).
- **Never** add `slog.Info` inside loops that run per-packet, per-session, or per-poll-tick. If you need per-tick logging, use `slog.Debug`.
- **Control socket contention**: The userspace helper control socket is shared by status poll (1/s), HA sync, session installs, snapshot sync, and forwarding sync. High-frequency callers MUST be throttled. Adding a new control socket request at >1/s will starve session installs during bulk sync.

## What This Is
A Junos-style firewall that clones Juniper vSRX capabilities using native
Junos configuration syntax. The primary dataplane target is the Rust AF_XDP
userspace helper (`userspace-dp`) driven by the Go control plane. The eBPF
dataplane retirement (#1373) is complete: the legacy XDP/TC source was deleted
in #1476 and the eBPF backend is hard-rejected at commit and runtime — the
userspace helper is the only runtime forwarding path.

## Quick Start
```bash
make generate        # Rebuild retained Rust AF_XDP shim — ONLY needed when
                     # userspace-xdp/ source changed; pinned toolchain +
                     # kernel-verifier gate (#1864, see pkg/dataplane/README.md)
make build           # Build xpfd daemon (uses the git-tracked shim .o — does
                     # NOT require make generate)
make build-ctl       # Build remote CLI client
make build-userspace-dp # Build the primary Rust AF_XDP dataplane helper
make test            # Run BOTH the Go suite AND the Rust userspace-dp
                     # cargo suite (#4006) — a Rust dataplane regression
                     # fails `make test`. `make test-go` / `make test-rust`
                     # run one leg. The Rust leg needs cargo (~minutes).
                     # Run it in a test-runner VM, never on the
                     # workstation (#19035):
                     #   scripts/vm-test-run.sh -- make test
make selftest        # Run ALL day-0/image/dist/deploy self-tests
                     # (scripts/run-selftests.sh) is not hermetic or fast
                     # (~13 min): image/distribution legs need host tools
                     # such as libguestfs. Missing tools SKIP with a named
                     # reason. Run before touching image/day-0/dist/deploy tooling.
make harness-census  # Reachability census over the RUNNABLE harnesses, one
                     # layer above `make selftest` (#8302). Every harness under
                     # test/incus/ + scripts/userspace-*.sh must be INVOKED by a
                     # Makefile recipe (directly or transitively) or declared in
                     # test/incus/HARNESSES.unreached with a reason — a comment,
                     # a similarly-named target, a `bash -n` lint and a bare path
                     # in a lint list all do NOT count. Hermetic, <1 s; also runs
                     # inside `make selftest`.
make test-harness-census-lib # Self-test the census itself (mutation cells: a
                     # census with a broken matcher reports a CLEAN BOARD, so
                     # each defence is asserted by a fixture AND by a mutation
                     # that must flip it). Hermetic.
```

## Test Environment (Incus VM)
```bash
make test-env-init   # One-time: install incus, create networks + profiles
make test-vm         # Create Ubuntu 26.04 VM with FRR, strongSwan
make test-deploy     # Build -> push xpfd+cli+helper (each sha256-verified ==
                     #   local build) + config + unit -> systemctl enable --now,
                     #   then assert the RUNNING xpfd == pushed build + base-unit
                     #   ExecStart (reconciles stale #1917 version pins / dangling
                     #   sbin symlinks, #2162/#2176). Override target instance with
                     #   XPF_INSTANCE=<name> (default xpf-fw).
make test-deploy-lib # Self-test the deploy reconcile/sha-verify helpers (no VM)
make test-mutate-lib # Self-test the mutation-harness scoring library
                     #   (scripts/mutate-lib.sh). Hermetic — fixture logs, no
                     #   repo/compiler/cluster. The cell that matters is the
                     #   REFUSAL one: a runner gating in ONE language scores
                     #   every cross-language mutation as an ESCAPE, because
                     #   nothing it ran could have failed — and an escape is a
                     #   claim that the code is untested. Also pins the VOID
                     #   cases, which are neither kill nor escape — a build
                     #   break, a run that collected nothing, and a full disk
                     #   (which reds NAMED tests and reads like a regression)
                     #   — and separately two misreads that LOSE a real kill:
                     #   a -race failure emits no `--- FAIL` line at all, and
                     #   `make`'s echoed Makefile comments are not a build
                     #   break.
                     #   #7611 added the FIFTH void shape, a HANG, which is the
                     #   worst: the other four each leave a trace (a compiler
                     #   diagnostic, an unchanged tree, a panic trace, a DATA
                     #   RACE banner) and a hang leaves none — and its blast
                     #   radius exceeds its own cell, because the budget it
                     #   burns belonged to every LATER cell, so one hang can be
                     #   recorded as a screen full of escapes nobody earned.
                     #   mutate.sh bounds each cell (MUTATE_CELL_TIMEOUT) and
                     #   treats an unfinished run as VOID; go's own -timeout
                     #   panic is the informative signal because its goroutine
                     #   dump NAMES the stuck test. Never score a run that
                     #   consumed its whole budget.
                     #   #8213: `^--- FAIL` is itself UNSOUND — parallel
                     #   `go test -v` interleaves MID-LINE, so a real
                     #   `--- FAIL` can land off column 0 and the cell scores
                     #   as an ESCAPE, which argues for weakening the TEST.
                     #   Counting is now splice-tolerant; ATTRIBUTION is not
                     #   fixable by counting at all (a spliced kill beside an
                     #   unrelated clean failure scores KILLED for the WRONG
                     #   test, with rc and count agreeing). Score
                     #   `go test -json` on Action=="fail" and compare the
                     #   NAME against the cell's target.
make test-cluster-lock-lib # Self-test the #1875 lock + #4020 destructive-smoke
                     #   lock preamble (no cluster — private lock path, mocked incus)
make test-cos-apply-lib # Self-test the #6440 CoS-apply CLI-transcript gate:
                     #   the piped-stdin CLI is a REPL that prints "error: ..."
                     #   and still exits 0, so apply-cos-config.sh verifies the
                     #   CLI's success markers, not the session exit status.
                     #   Hermetic (mocked incus) + the Go marker contract.
make test-fbf-steering-lib # Self-test the #6936 FBF two-upstream steering
                     #   verdicts. The defect it guards is a NEGATIVE CELL
                     #   THAT FAILS TO A HEALTHY VALUE: the main-table
                     #   pollution check counted matches, so "no leak" and
                     #   "the probe returned nothing" both scored 0 = PASS.
                     #   The verdict is now TOTAL and the selftest table
                     #   carries the probe-blind middle row. Hermetic + the
                     #   Go predicate that every config-committing smoke uses
                     #   the #6440 marker gate.
make test-host-inbound-lib # Self-test the #6936 ON-WIRE host-inbound
                     #   verdicts. A probe CANNOT observe a deny — it observes
                     #   SILENCE, and "the firewall dropped it" and "my prober
                     #   never reached the firewall" are the same reading. So
                     #   every DENY cell is scored against a positive control
                     #   at the SAME ADDRESS in the SAME run, and the selftest
                     #   carries the middle row (same expectation, same
                     #   observation, only the control differs). Hermetic.
make test-host-inbound / test-host-inbound-failover # The smoke itself
                     #   (loss cluster). Covers host-inbound on a TAGGED VLAN
                     #   sub-unit and admission UNCHANGED across an RG
                     #   failover. Commits NOTHING — it reads the committed
                     #   config, derives its probe targets from it, and
                     #   refuses to run if the zone posture went stale.
make test-cluster-env-lib # Self-test the cluster-env resolver (#5024): $FW0/
                     #   $FW1/$CLUSTER_LAN_HOST derive from each env's VM0/VM1/
                     #   LAN_HOST and get INCUS_REMOTE-qualified (no cluster)
make test-iperf-throughput-lib # Self-test the #6897 iperf3 throughput parse +
                     #   verdict used by test-failover.sh. The defect it guards
                     #   is a MISSING CELL, not a wrong number: the old parse
                     #   matched only "Gbits", so a sub-Gbit run matched neither
                     #   the pass nor the fail branch and the gate emitted
                     #   NOTHING while still summarising "0 failed". Hermetic.
make test-newflow-ceiling-lib # Self-test the #4800 connection-rate analysis
                     #   layer (synthetic snapshot pairs -> new-flows/sec +
                     #   which contention site saturated), the newflow-gen
                     #   generator crate, which lives outside the dataplane
                     #   workspaces so root `cargo test` does not reach it,
                     #   AND the #6962 harness NODE SELECTION. That defect
                     #   was an unanchored `grep -qi "primary"` over `show
                     #   chassis cluster status`, which prints BOTH nodes'
                     #   rows on whichever node you ask — so it matched the
                     #   PEER's row and always chose $FW0. It failed to a
                     #   PLAUSIBLE VALUE (a node name), not to an error. The
                     #   fixtures give the two nodes DIFFERENT states, the
                     #   only shape in which the anchor is observable.
                     #   Hermetic — no cluster. See
                     #   docs/userspace-newflow-ceiling.md
make test-ssh        # Shell into VM
make test-status     # Instance + service + network info
make test-logs       # journalctl -u xpfd -n 50
make test-journal    # journalctl -u xpfd -f (follow)
make test-start      # systemctl start xpfd
make test-stop       # systemctl stop xpfd
make test-restart    # systemctl restart xpfd
make test-destroy    # Tear down VM
```

If `incus` commands fail with permission errors, use `sg incus-admin -c "make ..."`.

**Ubuntu 26.04 parity (#1943):** the test VM uses `images:ubuntu/26.04/cloud`
to match the production appliance base (`scripts/image/bake.py`). Pin a
different Ubuntu release with `XPF_BASE_RELEASE=<rel> make test-vm` (the test VM
tracks whatever release production was last baked at — a deliberate, reviewed
bump, not auto-latest). The `xpf-vm` profile sets `security.secureboot: "true"`
so shim->grub->kernel + AF_XDP-shim-under-Secure-Boot is the default posture.
A vanilla Secure-Boot VM does NOT exercise the #1930 A4 kernel promote/rollback
channel — that needs the baked qcow2 (the `xpf-uefi-slots`/`09_xpf` A/B-ESP
substrate lives only in `bake.py` output). Rollback to Debian is `git revert`,
not a runtime `IMAGE_VM` override (the scripts now use Ubuntu package names + a
>= 6.18 kernel floor).

## Cluster Test Environment (Two-VM HA)

**Smoke tests default to the loss userspace cluster** (`loss:xpf-userspace-fw0/fw1`).
The Makefile `cluster-*` targets default to that userspace cluster via
`test/incus/loss-userspace-cluster.env`. Loss is the default, not the only
option. Per-PR campaign gate assignment is canonical in
`.claude/skills/campaign/SKILL.md`: dataplane/forwarding/throughput changes
gate on `loss`; other gated PRs use the least-busy of `loss`, `tcp`, and
`udp`. The always-on smoke-feedback watcher is loss-only and does not replace
per-PR gates.

**Three HA gate clusters and their locks:** besides loss, `tcp` and `udp`
userspace clusters support parallel validation
(`BPFRX_CLUSTER_ENV=test/incus/tcp-userspace-cluster.env` /
`test/incus/udp-userspace-cluster.env`). There is ONE canonical lock tuple
per physical cluster, and ordinary deploy/failover/smoke commands MUST use
the same tuple as campaign gates:

| Cluster | Lock | Owner | Epoch |
|---|---|---|---|
| `loss` | `/var/worktrees/.cache/tmpdir/xpf-cluster.lock` | `/var/worktrees/.cache/tmpdir/xpf-cluster.owner` | `/var/worktrees/.cache/tmpdir/xpf-cluster-state/epoch` |
| `tcp` | `/var/worktrees/.cache/tmpdir/xpf-cluster-tcp.lock` | `/var/worktrees/.cache/tmpdir/xpf-cluster-tcp.owner` | `/var/worktrees/.cache/tmpdir/xpf-cluster-state/epoch-tcp` |
| `udp` | `/var/worktrees/.cache/tmpdir/xpf-cluster-udp.lock` | `/var/worktrees/.cache/tmpdir/xpf-cluster-udp.owner` | `/var/worktrees/.cache/tmpdir/xpf-cluster-state/epoch-udp` |

Loss uses the exact `test/incus/cluster-lock.sh` defaults. For every `tcp` or
`udp` command, including an ordinary `make cluster-deploy`, failover, or
smoke, export all three matching `XPF_CLUSTER_LOCK`, `XPF_CLUSTER_OWNER`, and
`XPF_CLUSTER_EPOCH` values before invoking any self-locking command. Without
those exports the scripts fall back to the loss default, so a gate and an
ordinary command could use different mutexes on the same physical cluster.
Baselines are per-cluster: tcp/udp run a bridge-fabric fallback and must never
be judged against loss throughput numbers (~23 Gbit/s). Do not use
`loss-cluster-*` except for the older loss cluster, and set `CLUSTER_ENV=`
only when intentionally exercising the original local `xpf-fw0/xpf-fw1`
regression environment.

**Cluster ownership (#1875):** loss is shared. Deploys,
`apply-cos-config.sh`, and destructive HA smoke targets
(`test-failover` / `test-ha-crash` / `test-double-failover` /
`test-stress-failover` / `test-chained-crash` / `test-active-active` /
`test-restart-connectivity` / `test-private-rg` — they reboot /
force-stop / fail over a node) self-lock `/var/worktrees/.cache/tmpdir/xpf-cluster.lock`
via the `cluster-cell.sh` preamble (#4020), so a reboot QUEUES behind another
agent's deploy/smoke instead of colliding — wait, NEVER kill another
holder, NEVER `rm` the lock file. Wrap multi-command work in a lock
cell: `./test/incus/with-cluster.sh "purpose" -- cmd...`. NEVER
hand-roll `incus file push` binary deploys — they bypass the lock and
the verify-dataplane gate. `make test-cluster-lock-lib` self-tests the
lock (no cluster). Full protocol: `docs/engineering-style.md`.

```bash
# === SMOKE (loss userspace cluster, default for all userspace-dp validation) ===
make cluster-deploy
make cluster-ssh NODE=0
./test/incus/apply-cos-config.sh loss:xpf-userspace-fw0   # deploy wipes CoS — re-apply

# === LEGACY (local xpf-fw0/1, regression-only — do NOT use for smoke) ===
make CLUSTER_ENV= cluster-init    # Create networks + profile for local HA cluster
make CLUSTER_ENV= cluster-create  # Launch xpf-fw0, xpf-fw1, cluster-lan-host
make CLUSTER_ENV= cluster-deploy  # Build + push to both legacy VMs + restart
make CLUSTER_ENV= cluster-destroy # Tear down legacy cluster VMs
make CLUSTER_ENV= test-failover             # Reboot fw0 during iperf3 — local regression
make CLUSTER_ENV= test-ha-crash             # Force-stop/daemon-stop/multi-cycle crash recovery
make CLUSTER_ENV= test-restart-connectivity # Verify restart behavior on local regression cluster
```

Or use `test/incus/cluster-setup.sh` directly with `BPFRX_CLUSTER_ENV` set:
`{init|create|deploy all|destroy|ssh 0|1|status|logs 0|1}`.

**IMPORTANT:** Any change touching cluster, VRRP, session sync, or failover code MUST pass `make test-failover` before commit.

`make test-failover` (and the sibling HA smoke targets) run on the loss
userspace cluster by default and need **no** `CLUSTER_LAN_HOST` override —
`cluster-env.sh` derives the LAN host from the env's `LAN_HOST`
(`cluster-userspace-host`) and remote-qualifies every instance ref with
`INCUS_REMOTE` (`loss:`), so `$CLUSTER_LAN_HOST` resolves to
`loss:cluster-userspace-host` on its own (#5024). A **bare** override is
still remote-qualified (`CLUSTER_LAN_HOST=cluster-userspace-host` →
`loss:cluster-userspace-host`); `make test-cluster-env-lib` guards this.

## Architecture & Code Layout

> [!IMPORTANT]
> DPDK dataplane retired in #1525 (`dpdk_worker/` and `pkg/dataplane/dpdk/` removed in #1527/#1528). Legacy eBPF forwarding source (`bpf/xdp/`, `bpf/tc/`) was deleted in #1476 (#1373). All runtime packet forwarding runs in `userspace-dp` behind the retained `userspace-xdp` AF_XDP shim.

`docs/architecture.md` is the **single canonical home** for the system architecture, key design patterns, API/auth/redaction contracts (loopback gRPC `#5278`, fabric gRPC allowlist/PSK `#4107`/`#4122`, REST off-loopback/CSRF/`/metrics` gates), the two-SSOT command-tree split (`pkg/cmdtree/tree.go` for operational vs `config.setSchema` in `pkg/config/schema.go` for config mode, `#1319`), and the full **Code Layout** table covering every `cmd/*` and `pkg/*` package. Do not duplicate the Code Layout table here; update `docs/architecture.md` when adding, removing, or changing package responsibilities.

## Critical Patterns to Know

`CLAUDE.md` is the **single canonical home** for project-specific critical patterns and gotchas (`docs/critical-patterns.md` redirects here). Update this section directly rather than duplicating bullets elsewhere.

### Byte Order
- Use `binary.NativeEndian.Uint32(ip4)` for BPF `__be32` fields — **NOT** `BigEndian`
- cilium/ebpf serializes map values in native endian; IP bytes are already in network order

### C/Go Struct Alignment
- When mirroring C structs in Go for cilium/ebpf, always match `sizeof` in C
- Add trailing `Pad [N]byte` fields to reach C compiler's struct alignment

### Parser Dual AST Shape & Set Syntax Testing
- Hierarchical `family inet { dhcp; }` → `Node{Keys:["family","inet"]}` with children
- Flat `set protocols bgp group g1 neighbor 10.0.0.1 peer-as 65001` → a CHAIN,
  one node per leaf, each nested under the previous leaf's node:
  `[protocols] > [bgp] > [group g1] > [neighbor 10.0.0.1] > [peer-as 65001]`
- Compiler must handle **both** shapes
- **`family inet` is NOT an example of the difference** — do not use it as one.
  `family` is declared `compoundKey: true`, so `SetPath` consumes the sub-key
  into the same node exactly as the hierarchical parser does, and the two trees
  come out **structurally identical** (`Keys=["family","inet"]` either way; they
  differ only in the `Line`/`Column` source positions the hierarchical parser
  records and `SetPath` leaves zero, which nothing reads for shape). This bullet
  previously used `family inet` to illustrate a divergence that does not exist
  there (#8808), which is wrong in the direction that makes people skip a
  measurement: a compiler tested only against `family inet` looks shape-agnostic
  while being blind to every non-compound container. `pkg/config/ast_shape_doc_8808_test.go`
  pins both claims so this cannot rot again.
- **For `compoundKey` containers, the real variable is BRACING**, and there are three shapes (#8808):

  | spelling | tree |
  |---|---|
  | `family inet { dhcp; }` | `[family inet]` + child `[dhcp]` (COMPOUND) |
  | `family { inet { dhcp; } }` | `[family]` → `[inet]` → `[dhcp]` (SPLIT) |
  | `family inet dhcp;` | `[family inet dhcp]` (PACKED, the #2419 class) |

  The compiler must handle **all three**. The SPLIT form is where a bare `Node{Keys:["family"]}` with an `inet` child actually comes from — an operator bracing the family separately, never a `set` command. Pinned by `TestFlatSetAndHierarchicalProduceTheSameTree8808` and `TestBracingProducesThreeDistinctShapes8808` in `pkg/config/ast_shape_contract_8808_test.go`.
- **Bracketed lists (`[ a b c ]`) collapse onto ONE leaf's Keys in BOTH shapes (#2419).** The lexer strips `[`/`]`, so `from protocol [ tcp udp icmp ]` becomes a single leaf `Keys=["protocol","tcp","udp","icmp"]` whether parsed hierarchically or via flat-set `SetPath`. A `multi: true` leaf in `setSchema` absorbs every trailing non-sibling token onto its node key. A compiler reading a multi-value leaf MUST read `child.Keys[1:]` AND `child.Children` and accumulate (use `firewallMatchValues`); reading only `Keys[1]` drops all but the first list value (the #2419 bug). See `docs/config-schema/README.md` "Multi-value leaves and bracketed lists".
- **Testing flat set syntax:** ALWAYS use `config.ApplySetLine(tree, line)` (in-package tests: `parseSetCommands` in `pkg/config/helpers_test.go`, which wraps `ApplySetLine` → `ParseSetVerbGroupedClosed` + `SetPathQuotedGrouped`, matching operator `set` / `load set` / display-set replay), NEVER `NewParser()` — the parser treats newlines as whitespace and will merge all set lines into one giant node. Reserve `ParseSetCommand()` + `tree.SetPath()` (or `parseSetCommandsNilMask`) ONLY for tests explicitly pinning the legacy nil-mask API.

### BPF Verifier (retained AF_XDP shim)
- Branch merges lose packet range — re-read `ctx->data`/`ctx->data_end` after branches
- Combined stack limit is 512 bytes across call frames — use `__noinline` and scratch maps
- Variable-offset pkt pointer: verifier refuses range tracking when `var_off` is wide (0xffff) — use constant-offset from validated pointer instead
- **Narrowing meta offsets**: when using `meta->l3_offset` (u16) for packet pointer math, mask with `& 0x3F` to narrow var_off so verifier can track range (`66833c5`)
- `__u16` type causes sign-extension (`smin=-32768`) — fails for pkt pointer math
- `iter.Next(&key, nil)` crashes in cilium/ebpf v0.20 — always use `var val []byte`
- xdp_zone fails verifier on kernel 6.12 (NAT64 complexity) — the shim's verifier floor is kernel ≥ 6.18 (asserted by the image bake, #1864)

### TTY Detection
- Use `unix.IoctlGetTermios(fd, TCGETS)` — **not** `os.ModeCharDevice` (`/dev/null` is a CharDevice)

### Interface Management (networkd)
- **xpfd manages ALL interfaces** on the firewall — no external networkd configs needed
- Every interface must be defined in the firewall config and assigned to a security zone
- Interfaces not in the config are brought down and marked `ActivationPolicy=always-down` in networkd
- VRF devices and tunnel interfaces created by the daemon are excluded from unmanaged detection
- **`.link` files**: written per-interface, prefix `10-xpf-`, rename kernel names (enp7s0→ge-0-0-0)
  - Startup naming: `enumerateAndRenameInterfaces()` in `pkg/daemon/linksetup.go` runs at daemon start, assigns vSRX names (fxp0, em0, ge-{FPC}-0-{PORT})
  - Non-RETH interfaces: match by `MACAddress=` (MAC is stable)
  - RETH member interfaces: match by `OriginalName=` (PCI kernel name) — MAC alternates between physical (boot) and virtual (daemon), so `MACAddress=` is unreliable
  - `ensureRethLinkOriginalName()` auto-fixes stale `.link` files that use `MACAddress=` for RETH members
  - **The pre-rename name comes from the KERNEL, not from arithmetic (#6677).** `deriveKernelName()` asks for the interface's kernel alternative names / udev `ID_NET_NAME_PATH` (`/run/udev/data/n<ifindex>`) first and only falls back to deriving one from the sysfs PCI address. Altnames are the candidate set udev itself computed and stay stable across renames. Re-deriving from the address misses ARI (slot+function folded into one 8-bit function number), SR-IOV VF naming (`physfn` address + VF index, e.g. `enp183s0f0v0` vs `enp183s2f0`), and multi-port `npN` suffixes (`enp183s0f0np0`). Altname selection follows systemd's default `NamePolicy` order (`eno` → `ens` → `enp`), accepting `eth` last only and never MAC-based `enx`.
  - **ARI arithmetic is deliberately NOT implemented in the `pciAddrToEnp` fallback (#7415).** systemd's `net_id` folds `func += slot * 8` when `ari_enabled == 1`, which could diverge only on an ARI-enabled **non-VF** NIC at a **non-zero** PCI slot AND when udev data is absent (early boot before settle or container). Because no such hardware was available to reproduce and fixture against `udevadm test-builtin net_id`, guessing in a silent-rename path was rejected. Hardware discriminator:
    ```bash
    for d in /sys/bus/pci/devices/*/; do
      [ "$(cat "$d/ari_enabled" 2>/dev/null)" = 1 ] || continue
      [ -e "$d/physfn" ] && continue                   # skip VFs
      case "$(basename "$d")" in *:00.*) continue;; esac # skip slot 0
      [ -d "$d/net" ] && echo "DISCRIMINATOR: $(basename "$d")"
    done
    ```
    If reproduced on real hardware, pass the device path to `pciAddrToEnp` and add a real `udevadm` fixture while keeping udev-first primary.
  - **Collision-safe positional rename (#4178).** `renamePositional` is two-pass like device-map mode: capture every NIC's `OriginalName=` from existing `.link` files BEFORE writing any file, break target-name collisions via `xpf-tmp-N` (`breakNameCollisions`), then write each `.link` and rename to the final name so an enumeration shift cannot corrupt the `OriginalName=` chain or EEXIST-strand a rename.
- **HA config-arrival re-naming (#4179).** An HA node with `/etc/xpf/node-id` but no committed config boots NOT in bootstrap mode (HA-node guard) and names its NICs standalone (`fxp0`, `ge-0-0-X`) because the nil active config carries no cluster stanza. The one-shot `emptyHANamingPending` flag makes the first non-empty cluster config that arrives (`SyncApply` or local commit) re-run startup naming (`em0` + `ge-<fpc>-0-X`, node 1 → FPC 7) via `maybeReapplyConfigArrivalNaming` in `applyConfigLocked` BEFORE reconcile wires interfaces, without a daemon restart and without re-arming the dataplane. A standalone config or later commit is a no-op; transient netlink/enumeration errors leave the flag set to retry on the next apply.
- **`.network` files**: configure addresses (static), DHCP avoidance, RA disable, VLAN parent flags
  - `KeepConfiguration=static` on RETH interfaces preserves VRRP VIPs across `networkctl reload`; a VLAN parent carries `169.254.<cluster-id>.<rg*2+node+1>/32` as the cluster-scoped VRRP advert source for a VRRP-backed RETH with an addressed untagged unit (`VLANParentAddresses`, #9721); DHCP rows carry `KeepConfiguration=yes` so a reconfigure preserves the daemon's lease address in both finite- and forever-lifetime shapes (#14594; `dhcp` alone strips forever leases, proven on systemd 262); standalone `vrrp-group` rows carry the static keep via `KeepForeignStatic` (#15061) — their VIPs are installed by pkg/vrrp and never rendered as `Address=`
- Stale files are auto-removed; `networkctl reload` called only when files actually change
- **DHCP interfaces**: daemon's DHCP client manages the address; address reconciliation is skipped
- **Bootstrap (#1922 lifeline, #7114 appliance gate)**: on a NORMAL boot the
  daemon's `enumerateAndRenameInterfaces()` runs at startup and writes the
  `.link` files. On a BOOTSTRAP boot (nothing ever committed) the full rename
  loop is suppressed: `setupBootstrapLifeline` identifies the mgmt NIC by the
  active default route and, only if that NIC is enumeration index 0, renames
  just it to fxp0 and writes the bootstrap fxp0 DHCP `.network`. With no default
  route it claims NOTHING (console-only) — that guard keeps a foreign host
  reachable on its own config. The appliance image has no such config (the bake
  purges cloud-init/netplan), so `scripts/image/bake.py` writes
  `/etc/xpf/appliance`; with that marker present AND `EverCommitted()` false the
  lifeline falls back to the first enumerated NIC, restoring the image's
  vNIC#1 -> fxp0 factory contract on that artifact only (`isApplianceFactoryBoot`
  / `chooseBootstrapLifeline`, `docs/install-images.md`)
- DHCP-learned default routes get admin distance 200 in FRR (lower priority than static routes). DHCP-learned classless routes are evaluated by the single canonical ordered gate table in `pkg/dhcp/classless_admit.go` (`EvaluateClasslessAdmit`, `TrustClasslessOverride`, #17329) across FRR render, non-management connected collection, and management-VRF netlink reconciliation: routes are suppressed, with a visible warning, when a rendered/operator static route, live dynamic RIB route, or connected subnet in the same table contains them. FRR reads live main/instance tables for non-static routes (BGP/OSPF/IS-IS/RIP, tunnel next-hops, plus the preferred-route overlay) and checks static FIB rows from renderable config (not FRR staticd, which stamps xpf's own DHCP classless routes); a live dynamic `/0` does not cover specific classless prefixes, and an incomplete live-table read fails closed for classless routes while keeping DHCP defaults independent. In table 999, only `RTPROT_STATIC` and xpf-stamped management multipath statics (`0x58`, `config.ManagementVRFMultipathStaticProtocol`, #12539/#14972) are operator authority; xpf-owned `RTPROT_DHCP` routes and ordinary connected/kernel routes are not operator authority, while a gatewayless `RTPROT_KERNEL` connected prefix in table 999 suppresses any DHCP classless route it contains by default (#11383). Competing eligible DHCP defaults in table 999 select the lexically first interface per family (gateway breaks ties) and warn (#11363). #11362 separately fences classless routes: a route contained by a gatewayless `RTPROT_KERNEL` connected prefix on a configured cluster control/fabric interface is suppressed regardless of the classless trust override. Unexpected other protocols warn. An option-121 `/0` follows the normal DHCP-default suppression contract; unusually broad classless `/1` prefixes and non-forwardable martians (`0/8`, `127/8`, `169.254/16`, `224/4`, `240/4`) are refused by default. Set `XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1` only when deliberately trusting the DHCP server; it restores other covered/general-connected-overlap/broad/martian/incomplete-inventory learned classless routes **and** martian DHCPv4 option-3/option-121 gateways (#10728), never cluster control/fabric connected-prefix routes, and emits a loud security warning.
- **Device-map mode (#1956, bare metal)**: an opt-in `set chassis device-map`
  stanza replaces positional naming with a STABLE-IDENTITY managed allowlist.
  When `len(chassis device-map entries) > 0`, the daemon renames ONLY the
  mapped NICs (by PCI bus address with permanent-MAC fallback, via
  `enumerateAndRenameMapped` in `pkg/daemon/device_map.go` → `pkg/devicemap`),
  and everything not named is governed by `unmapped-interface-policy`
  (`leave-alone` default = invisible to xpf; `manage-down` = today's
  claim-all). No map = positional mode, bit-identical to pre-#1956.
  Key invariants: BOTH rename sites branch (normal boot + bootstrap-exit);
  the bring-down reconcile (`compiler_iface.go`) SKIPS unmapped NICs under
  leave-alone; topology-change detection REFUSES a binding when PCI matches
  but the permanent MAC differs (card swapped — never silent hijack); RETH
  members stay PCI-keyed + `OriginalName=` (their MAC alternates); collision-
  safe multi-pass rename breaks stale-udev EEXIST; a commit pre-flight rejects
  a map that would strand management on next boot (validating the rollback
  target too for `commit confirmed`); a managed→unmapped teardown runs BEFORE
  `networkd.Apply`. **§9.6: no auto-fxp0 / no bootstrap DHCP in device-map mode**
  — the console is the lifeline on bare metal; `fxp0` is bindable only if the
  operator explicitly maps a NIC to it. `show chassis device-map [candidates]`
  lists NICs to author a map without hand-typing PCI BDFs. Operator doc:
  `docs/bare-metal-device-map.md`.

### XDP on SR-IOV Interfaces
- **iavf (VF driver) has NO native XDP support** — only generic/SKB mode works, which creates a full `sk_buff` per packet (~16% CPU overhead from `memcpy_orig` + `memset_orig`). Performance drops from 25+ Gbps to ~6.8 Gbps
- **i40e/ice/mlx5 (PF driver) have native XDP** — driver-mode XDP processes packets before SKB allocation, much faster
- **`bpf_redirect_map` requires `ndo_xdp_xmit` on target** — you cannot redirect from a native XDP program to an interface that lacks native XDP support. If the target doesn't implement `ndo_xdp_xmit`, the redirect silently fails. This means mixing native+generic interfaces in a redirect set does not work
- **XDP on PF does NOT see VF traffic** — SR-IOV hardware switching delivers VF packets directly to VFs, bypassing the PF's XDP program entirely. You cannot use PF XDP to firewall VF traffic. Each VF would need its own XDP program (but iavf doesn't support native XDP, so that's generic-only)
- **Current test env uses PF passthrough (i40e)** — the entire PF (`enp10s0f0np0`) is passed through to the VM via VFIO, not a VF. This gives native XDP on the WAN interface. All interfaces (virtio + i40e PF) run native XDP
- **The loss userspace cluster (`loss:xpf-userspace-fw0/fw1`) is a different env** — its dataplane interfaces (`ge-0-0-1`/`ge-0-0-2`) are **mlx5_core SR-IOV VFs** (`ethtool -i` → `driver: mlx5_core`), not i40e, and these VFs **do** support native XDP and exact/masked ntuple steering (verified in #1649 research plan, commit `36fcd1b8`). Each VF exposes **6 combined RX queues → 6 workers** — the denominator for the per-flow CoV floor in `docs/fairness-regimes.md`. The i40e PF-passthrough note above is the standalone test VM, not this cluster
- **Why not Intel VF passthrough** — Intel VFs use the iavf driver which forces generic/SKB XDP mode (no native AF_XDP zero-copy), cutting throughput sharply. PF passthrough (or mlx5 VFs) avoids this entirely
- **Gotcha: PF passthrough claims the whole NIC** — no VFs can be used by other VMs when the PF is passed through. For multi-VM setups, VF passthrough is the only option (mlx5 VFs keep native XDP; Intel VFs fall back to generic). See the deploy backing table in `docs/deploy-quickstart.md`.

### Chassis Cluster (HA)
- **Unplanned peer loss — default private-RG election (#12173)**: the compiler
  default uses control-link private-RG election and suppresses RETH VRRP
  (`compileChassis` in `pkg/config/compiler_chassis.go` — `NoRethVRRP`, `PrivateRGElection` default; see "RETH ownership modes and nil config slots" in `pkg/vrrp/README.md`).
  The heartbeat staleness threshold is interval × threshold — 100ms × 5 = 500ms
  at runtime defaults or 200ms × 5 = 1s in the deployed lab config, configured
  with `set chassis cluster heartbeat-interval <ms>` and `heartbeat-threshold <n>`
  (`DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` in `pkg/cluster/heartbeat.go`;
  `heartbeat-interval`/`heartbeat-threshold` in `docs/ha-cluster-userspace.conf`). <!-- mirror:private-rg-peer-loss-detection n=6 -->The receiver checks
  staleness every quarter heartbeat interval (interval / 4, floored at 10 ms;
  #18639), so a peer is declared within that check period of its last admitted
  heartbeat turning interval × threshold old. While session sync looks
  connected, a peer that has acked a sync-level heartbeat on this incarnation
  (#18570) must answer a liveness probe sent at its first missed heartbeat
  (once its last heartbeat is 1.5 intervals old); any sync frame handled after
  the probe counts as the answer. A hard-crashed peer is then declared at the
  threshold, provided the ack latch had armed and no frame the peer queued
  before it died is handled after the probe: about 0.5–0.525 s after its last
  heartbeat (0.4–0.525 s after the crash) at defaults and 1.0–1.05 s (0.8–1.05
  s) in the lab. A frame is stamped when it is handled, not when it arrived
  (`notePeerLiveness`), so a pre-crash backlog handled after the probe answers
  it; on the half-open socket a hard crash leaves, no FIN watchdog bounds that
  backlog, and the recency rule below runs from the last such frame. If no
  probe could be pre-armed because the late heartbeats fell inside the 5 s
  restart grace or the boot floor, the crash is declared counting from the
  grace's end: at the first check after it if sync is then disconnected or
  more than 2 s stale; otherwise an ack-capable peer is probed then and gets
  (threshold − 1.5) intervals (350 ms at defaults, 700 ms in the lab) plus a
  check period, and a peer without ack support follows the rule below. A
  peer without ack support keeps the #17056 recency rule: max(threshold,
  remaining 2 s sync window) plus a check period, with a 5 s cap on continuous
  suppression. A process crash that sends FIN, or sync idle for more than 2 s,
  falls back to the plain threshold when the receiving standby is caught up,
  subject to startup/restart grace; a standby still draining a backlog when
  the peer's FIN/RST arrives keeps sync installed while it drains, and its
  frames refresh peer recency for up to one 1 s watchdog tick, so there
  detection is up to max(threshold, ~3 s) plus a check period — about 3.0 s at
  defaults and 3.05 s in the lab, under the 5 s cap (#18521; the probe does
  not shorten it, because backlog frames handled after the probe answer it).
  `show chassis cluster information` prints "Liveness probes sent: N
  (unanswered at timeout: M, peer acks probes: yes|no)", which tells an
  operator which case applies. These are detection times, not traffic
  restoration: activation adds about 0.34–0.44 s from peer-lost to the first
  ping reply on the lab clusters (#18561), so a lab crash outage lands near
  1.4 s.<!-- /mirror:private-rg-peer-loss-detection --> Master's loss ledger
  puts the per-stream crash resume median at ~1.7s (`timeoutCheckInterval` and
  `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `prearmPeerLivenessProbe`, `peerAnsweredLivenessProbeLocked`,
  `livenessProbeAnswerWindowLocked`, and `syncSuppressesPeerTimeoutLocked` in
  `pkg/cluster/heartbeat_suppress.go`; `PeerHeartbeatAckSupported` in
  `pkg/cluster/sync.go`; `notePeerLiveness` in
  `pkg/cluster/sync_payload_caps_16041.go`; `handlePeerTimeout` in
  `pkg/cluster/heartbeat_manager.go`).
  Separately, interface/IP monitors poll each second and require 3 consecutive
  failed polls, followed by a 5s hold-down before another transition; IP sweeps
  use at most 16 concurrent 800ms probes, so more than 16 targets add probe
  waves (`DefaultMonitorFailThreshold`, `DefaultMonitorPassThreshold`,
  `DefaultMonitorHoldDown`, `ipProbeConcurrency`, `ipProbeReadDeadline`,
  `Monitor.evaluateTransition`, `Monitor.loop`, and `Monitor.ipCycleTimeout` in
  `pkg/cluster/monitor.go`)
- **Unplanned peer loss — legacy VRRP-backed mode** (`no-private-rg-election`,
  unless `no-reth-vrrp` is also set): RETH VRRP advertisements default to 30ms
  only in this mode, configurable via
  `set chassis cluster reth-advertise-interval <ms>`
  (`reth-advertise-interval` in `compileChassis`, `pkg/config/compiler_chassis.go`; `CollectRethInstances` in `pkg/vrrp/vrrp.go`).
  With a 30ms learned/current advertisement, the master-down timer is
  3×advertisement + priority skew (>90ms and <120ms for priorities 1–255);
  this is a timer value, not measured end-to-end failover latency
  (`skewFor`, `masterDownFor`, and `vrrpInstance.masterDownLocked` in
  `pkg/vrrp/instance_timing.go`).
- **Deafness windows and the extended master-down timer (#7579)**: in legacy
  VRRP-backed mode a BACKUP promotes when its master-down timer expires; that
  arm is deliberately UNGATED by `preempt` — RFC 5798's preempt governs
  displacing a master it can HEAR, not filling an apparent vacancy. When
  `preempt=false`, the implementation extends this deafness window to 3s in
  TWO places: **process start**, before the AF_PACKET receiver is capturing,
  and **sync-hold release**, when a rejoining node is installing synced
  sessions and about to do VIP work. Missing the second extension produced an
  observed ~12.9s dual-owner window. `handleBackupRx` resets to the normal
  master-down timer on the first advert, so a heard peer does not pay the 3s
  floor (`deafMasterDownInterval` in `pkg/vrrp/instance.go`;
  `vrrpInstance.initialMasterDownInterval`, `vrrpInstance.deafShieldInterval`,
  and `vrrpInstance.masterDownAfterSyncHoldRelease` in
  `pkg/vrrp/instance_timing.go`; `vrrpInstance.handleBackupRx` in
  `pkg/vrrp/instance_rx.go`)
- **Planned failover**: legacy VRRP shutdown sends three priority-0
  advertisements; the backup arms a 1ms master-down timer, and the run-loop
  test requires its MASTER advertisement within 50ms (test constraint, not an
  SLA) (`vrrpInstance.resignForShutdown` in `pkg/vrrp/instance.go`;
  `vrrpInstance.handleBackupRx` in `pkg/vrrp/instance_rx.go`;
  `TestRun_PriorityZeroResignPromotesPeerImmediately` in
  `pkg/vrrp/instance_prio0_run_test.go`). Private-RG operator failover
  uses an explicit peer-transfer/resignation path, not peer-loss heartbeat
  detection (`Manager.RequestPeerFailover` in `pkg/cluster/failover.go`;
  `peerYieldedOwnership` in `pkg/cluster/election.go`). An orderly default private-RG shutdown
  with a live peer calls `d.cluster.ResignForPlannedShutdown()`
  (`pkg/cluster/planned_shutdown_resign.go`) BEFORE `d.cluster.Stop()`
  (`Manager.Stop` in `pkg/cluster/manager.go`), installing the resign debt on
  every RG at weight 0 and immediately sending a heartbeat so the peer promotes
  on that frame, even through a manual-failover hold (#18540). Only a stop that
  never reaches the resign (crash, SIGKILL), a lone node (which skips the
  resign), or a peer carrying an aborted-transfer marker falls back to
  heartbeat-loss detection (no sooner than the 500ms/1s heartbeat threshold,
  and potentially later under the sync-recency guard). No end-to-end
  restoration bound is asserted (`ResignForPlannedShutdown` in
  `pkg/daemon/daemon_run_shutdown.go` and `pkg/cluster/planned_shutdown_resign.go`;
  `Manager.Stop` in `pkg/cluster/manager.go`;
  `DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` and `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `pkg/cluster/heartbeat_suppress.go`)
- **VRRP advertisement**: VRRP-backed RETH instances (legacy `no-private-rg-election`, unless `no-reth-vrrp` is set) default to 30ms; `AdvertiseInterval` is milliseconds internally, centiseconds on wire per RFC 5798
- **Async GARP**: `becomeMaster()` runs GARP in a goroutine — first pair <1ms, remaining at 50ms intervals in background. Critical path: addVIPs → sendAdvert → emitEvent (sync), then go sendGARP(false) (async). `sendGARP` has two suppression gates: a per-epoch dedup (`garpEpoch`/`lastGARPEpoch`) and a 500ms time dampener (`lastGARPTime`/`garpDampened`). `sendGARP(force)` — `force=true` bypasses ONLY the time dampener (keeps the epoch dedup); the routine `becomeMaster`/periodic path passes `force=false` so storm-control survives (#2081)
- **Fail-closed VIP ownership (#5082) and rollback surfacing (#9509)**: `becomeMaster()` gates the MASTER advert/event on successful required-VIP actuation (`addVIPs` returns structured per-VIP results). On any required-VIP failure `becomeMaster` rolls back partial adds, reverts to `StateBackup`, and returns `false` without advertising/emitting; the run-loop re-arms `rearmForRetry`. A failed rollback delete is surfaced unconditionally after `setState(StateBackup)` and releasing `vipMu` via `surfaceStaleVIP` (`vipRemoveFailures`, `vipDiverged`, generation-fenced reconcile; #9509), while `ReconcileVIPs`' superseded rollback stays log-only (`becomeBackup` always follows with a full surfaced removal). A monotonic `ownerGen` (bumped by `setState`) is captured before netlink add and revalidated under `vipMu` after add so `ReconcileVIPs` never re-adds VIPs or forces GARP after a superior advert demotes to BACKUP.
- **Address owner always preempts (#4116)**: a VRRP instance whose configured priority is 255 (IP address owner) preempts a lower-priority master irrespective of `no-preempt` or sync-hold suppression (RFC 5798 §6.1). `getPreempt()` and `shouldPreemptObservedMaster()` OR-in `cfg.Priority == 255` (composing with `getPriority`'s owner-255 track-demotion exemption). Applies to VRRP-instance election, not default private-RG mode.
- **Fabric forwarding**: the userspace dataplane redirects packets for peer-owned synced sessions over the fabric link — `resolve_fabric_redirect()` / `ingress_is_fabric()` in `userspace-dp/src/afxdp/forwarding/fabric.rs` (re-exported through the `forwarding` module; see `docs/fabric-cross-chassis-fwd.md`) — prevents TCP death on VRRP failback. The pre-#1476 eBPF mechanism (`try_fabric_redirect()` in xdp_zone) is historical
- **RETH virtual MAC**: per node and per RETH `02:bf:72:CC:RR:(2*reth-index+node-id)`; `programRethMAC()` does link DOWN→set MAC→link UP
- **VIP reconciliation**: `ReconcileVIPs()` re-adds VRRP VIPs after `programRethMAC` link DOWN/UP (which removes all kernel addresses). It bumps `garpEpoch` AND calls `sendGARP(true)` (forced) — the MAC just changed, so the post-MAC-change GARP must defeat BOTH gates: the epoch bump clears the dedup, `force=true` clears the time dampener. Before #2081 the dampener still swallowed this burst if any routine GARP fired in the prior 500ms → peers held a stale ARP entry → blackhole until it aged out
- **Sync hold**: VRRP starts with `preempt=false`; both VRRP and the no-RETH/private-RG
  startup paths use a 30s safety timeout (released early when bulk sync
  completes); `preemptNowCh` triggers instant VRRP preemption
  (`Daemon.initManagers` in `pkg/daemon/daemon_run_bringup.go`;
  `noRethSyncHoldTimeout` and `Daemon.armNoRethSyncHold` in
  `pkg/daemon/daemon_ha_noreth_hold.go`; `Manager.SetSyncHold` and
  `Manager.ReleaseSyncHold` in `pkg/vrrp/manager.go`). Sync-hold release preempt is now peer-priority
  gated (#2082): the non-force `preemptNowCh` shortcut becomes MASTER only on a
  STRICTLY higher effective priority than the last-observed master (RFC 5798
  §6.4.2); `ForceRGMaster` (force=true) and priority-0 takeover (ungated
  `masterDownTimer` path) bypass the gate
- **Heartbeat**: runtime defaults are 100ms interval × threshold 5 (500ms
  staleness threshold); the deployed lab config uses 200ms × 5 (1s). The knobs
  are `set chassis cluster heartbeat-interval <ms>` and
  `set chassis cluster heartbeat-threshold <n>`; timeout is subject to
  startup/restart grace (the 30s cold-boot floor ends early once inbound bulk
  sync completes and the peer is then heard gap-free for 5s, #18549) and the
  sync-recency guard above. The bind retry loop also handles simultaneous boot
  (`DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` and `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `startHeartbeatWithRetryForEpoch` and `startHeartbeatForCommsEpoch` in `pkg/daemon/daemon_ha_sync.go`;
  `pkg/cluster/heartbeat_suppress.go`;
  `heartbeat-interval`/`heartbeat-threshold` in `docs/ha-cluster-userspace.conf`)
- **Session sync connect**: immediate first dial, 1s retry (`SessionSync.fabricConnectLoop` in `pkg/cluster/sync_conn.go`)
- **Event debounce**: 500ms for cluster state → VRRP priority updates in
  legacy VRRP-backed mode only; skipped when RETH VRRP is suppressed
  (`Daemon.handleClusterEventMerged` in `pkg/daemon/daemon_ha.go`)

### Shutdown
- FRR reloads run `frr-reload.py` DIRECTLY (15s context per leg) — NEVER `systemctl reload frr`: FRR 10.6's ExecReload bounces watchfrr (the unit MainPID), which parks frr.service in a 2-min stop-sigterm and ends in systemd SIGKILLing FRR (#1880)
- systemd unit has `TimeoutStopSec=20` as safety net, `RestartSec=1`

## Feature Coverage

`docs/feature-coverage.md` is the **single canonical home** for the feature coverage inventory (firewall/NAT/screen/filters, flow processing including the SYN-first session-miss guard, routing/VRFs/tunnels, chassis cluster HA, observability, management, and the userspace dataplane capability matrix). Pair it with `docs/feature-gaps.md`, `docs/vsrx-gaps.md`, and `docs/userspace-dataplane-gaps.md` for parity and admission boundaries.

## Network Topology (Test Environments)

`docs/network-topology.md` is the **single canonical home** for the standalone VM (`xpf-fw`) and HA cluster (`loss:xpf-userspace-fw0/fw1`) interface maps, PCI bus ordering, and smoke `iperf3` target addresses (`IPERF_TARGET4`/`IPERF_TARGET6` via `test/incus/cluster-env.sh`; do not extrapolate the standalone PCI map to the loss cluster, and do not measure v4 `172.16.80.200` or `172.16.100.x`).
