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
| `docs/config-schema.md` | before adding a config-mode leaf | `setSchema` typed leaves, multi-value leaves, bracketed-list collapse (#2419 class) |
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

## Architecture

> [!IMPORTANT]
> DPDK dataplane retired in #1525. Do not add new DPDK code. The
> `dpdk_worker/` C tree and `pkg/dataplane/dpdk/` Go manager are
> removed in #1527/#1528.

The legacy BPF pipeline source was deleted in #1476 (mechanical source
removal phase of the #1373 eBPF retirement umbrella). All new
packet-forwarding work happens in `userspace-dp` and its `userspace-xdp`
AF_XDP shim. The historical 14-program tail-call pipeline (XDP ingress
main → screen → zone → conntrack → policy → nat → nat64 → forward; TC
egress main → screen_egress → conntrack → nat → forward) is preserved
in git history; `git log -- bpf/xdp/ bpf/tc/` walks the deleted source.

### Key Design Patterns (retained Rust AF_XDP shim + userspace-dp)
- **Userspace AF_XDP shim** (`userspace-xdp/src/lib.rs`): per-CPU
  binding arrays steer packets from native XDP to userspace queues.
- **Dual session entries** (forward + reverse) in the shared conntrack
  HASH map continue to back HA session-sync.
- **Three-phase config compilation**: Junos AST → typed Go structs →
  userspace-dp control messages (no eBPF map writes after #1476).
- **FRR-managed routing**: all routes (static, DHCP, per-VRF) via
  managed section in `/etc/frr/frr.conf`.
- **Full interface management**: xpfd owns ALL interfaces on the
  firewall — renames them via `.link` files, configures addresses/DHCP
  via `.network` files, and brings down unconfigured interfaces.

### APIs
- **gRPC** on 127.0.0.1:50051 — 48+ RPCs (config, sessions, stats, routes, IPsec, DHCP, cluster). Per-principal authorized server-side since #5278: a `stats.Handler` resolves the connection's peer UID at connection setup and unary+stream interceptors evaluate the caller's `system login` class (shared `pkg/authz` decision) before any handler runs. Unmapped method = deny; the fabric listener keeps its own #4107/#4122 chain
- **HTTP REST** on 127.0.0.1:8080 — health, Prometheus metrics, config endpoints
- **CLI** — Interactive Junos-style with tab completion, `?` help, `| match` pipe
- **Remote CLI** — `cli` binary connects via gRPC
- **Command Trees (two-SSOT split, #1319)** — `pkg/cmdtree/tree.go` is the single source of truth for the **operational** tree (`run`/`show`/`clear`/`request`/...): tab completion + `?` help across local CLI, remote CLI, and gRPC. The **config-mode `set`/`delete`/`show`/`edit` grammar** (structural completion, flat-set token grouping, value-slot `?` completion, AND commit-check typed-leaf validation) is owned by `config.setSchema` in `pkg/config/schema.go` (completion helpers in `pkg/config/schema_complete.go`) + `config.SchemaValidate` in `pkg/config/schema_walk.go` — NOT cmdtree. Config-mode completers route `set` paths through `config.CompleteSetPathWithValues`. Add a config-mode typed leaf by editing `setSchema` (see `docs/config-schema.md`); add an operational command by editing cmdtree.

## Code Layout
| Path | Description |
|------|-------------|
| `bpf/headers/*.h` | Retained C ABI mirror (common, conntrack, maps; helpers/nat/trace deleted in #17146) read by the shim build (`MAX_INTERFACES`) and userspace-dp parity tests; not compiled. The legacy `bpf/xdp/*.c` and `bpf/tc/*.c` source were deleted in #1476. |
| `pkg/config/` | Junos parser, AST, typed config, compiler |
| `pkg/cmdtree/` | Single source of truth for all CLI command trees |
| `pkg/configstore/` | Candidate/active/commit/rollback, atomic DB persistence, JSONL audit journal |
| `pkg/dataplane/` | Manager type (kept for Manager.LoadUserspaceShim + accessors), retained Rust AF_XDP shim loader in `loader_userspace_shim.go`, retirement-error sentinels (#1476). Legacy bpf2go bindings deleted in #1476. |
| `pkg/dataplane/userspace/` | Go manager for the Rust AF_XDP userspace dataplane |
| `pkg/daemon/` | Daemon lifecycle (TTY detection, signal handling) |
| `pkg/cluster/` | Chassis cluster HA (state machine, session sync, config sync, IPsec SA sync) |
| `pkg/cli/` | Interactive Junos-style CLI |
| `pkg/logging/` | Ring buffer reader, event buffer, syslog client |
| `pkg/dhcp/` | DHCPv4/DHCPv6 clients |
| `pkg/frr/` | FRR config generation + managed section in frr.conf |
| `pkg/networkd/` | systemd-networkd .link/.network file generation |
| `pkg/routing/` | GRE tunnels, VRFs, XFRM interfaces, rib-group + next-table route leaking via netlink |
| `pkg/ipsec/` | strongSwan config + SA queries |
| `pkg/api/` | HTTP REST API + Prometheus collector |
| `pkg/grpcapi/` | gRPC server + protobuf bindings |
| `pkg/flowexport/` | NetFlow v9 exporter |
| `pkg/feeds/` | Dynamic address feed fetcher |
| `pkg/dhcpserver/` | Kea DHCP server management |
| `pkg/eventengine/` | Event-driven automation engine |
| `pkg/rpm/` | RPM probe manager |
| `proto/xpf/v1/` | Protobuf service definition |
| `cmd/xpfd/` | Daemon main binary |
| `cmd/cli/` | Remote CLI client binary |
| `pkg/vrrp/` | Native VRRPv3 state machine (legacy VRRP-backed RETH mode uses 30ms default advertisements, AF_PACKET, IPv6 NODAD) |
| `pkg/ra/` | Embedded RA sender (replaces radvd) |
| `docs/` | Protocol docs, feature gaps, phase notes, test plans, memory backups |
| `test/incus/` | Test environment (setup.sh, config, systemd unit) |
| `userspace-xdp/` | XDP shim for AF_XDP packet steering |
| `userspace-dp/` | Primary Rust AF_XDP userspace dataplane helper |

## Critical Patterns to Know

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
- **Bracketed lists (`[ a b c ]`) collapse onto ONE leaf's Keys in BOTH shapes (#2419).** The lexer strips `[`/`]`, so `from protocol [ tcp udp icmp ]` becomes a single leaf `Keys=["protocol","tcp","udp","icmp"]` whether parsed hierarchically or via flat-set `SetPath`. A `multi: true` leaf in `setSchema` absorbs every trailing non-sibling token onto its node key. A compiler reading a multi-value leaf MUST read `child.Keys[1:]` AND `child.Children` and accumulate (use `firewallMatchValues`); reading only `Keys[1]` drops all but the first list value (the #2419 bug). See `docs/config-schema.md` "Multi-value leaves and bracketed lists".
- **Testing flat set syntax:** ALWAYS use `ParseSetCommand()` + `tree.SetPath()` loop, NEVER `NewParser()` — the parser treats newlines as whitespace and will merge all set lines into one giant node

### BPF Verifier
- Branch merges lose packet range — re-read `ctx->data`/`ctx->data_end` after branches
- Combined stack limit is 512 bytes across call frames — use `__noinline` and scratch maps
- Variable-offset pkt pointer: verifier refuses range tracking when `var_off` is wide (0xffff) — use constant-offset from validated pointer instead
- **Narrowing meta offsets**: when using `meta->l3_offset` (u16) for packet pointer math, mask with `& 0x3F` to narrow var_off so verifier can track range (`66833c5`)
- `__u16` type causes sign-extension (`smin=-32768`) — fails for pkt pointer math
- `iter.Next(&key, nil)` crashes in cilium/ebpf v0.20 — always use `var val []byte`
- xdp_zone fails verifier on kernel 6.12 (NAT64 complexity) — passes on 6.18+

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
- **`.network` files**: configure addresses (static), DHCP avoidance, RA disable, VLAN parent flags
  - `KeepConfiguration=static` on RETH interfaces preserves VRRP VIPs across `networkctl reload`; DHCP rows carry `KeepConfiguration=yes` so a reconfigure preserves the daemon's lease address in both finite- and forever-lifetime shapes (#14594; `dhcp` alone strips forever leases, proven on systemd 262); standalone `vrrp-group` rows carry the static keep via `KeepForeignStatic` (#15061) — their VIPs are installed by pkg/vrrp and never rendered as `Address=`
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
- DHCP-learned default routes get admin distance 200 in FRR (lower priority than static routes). DHCP-learned classless routes are evaluated by the single canonical ordered gate table in `pkg/dhcp/classless_admit.go` (`EvaluateClasslessAdmit`, `TrustClasslessOverride`, #17329) across FRR render, non-management connected collection, and management-VRF netlink reconciliation: routes are suppressed, with a visible warning, when a rendered/operator static route, live dynamic RIB route, or connected subnet in the same table contains them. In table 999, only `RTPROT_STATIC` (and multipath `0x58`) routes are operator authority; xpf-owned `RTPROT_DHCP` routes and ordinary connected/kernel routes do not suppress DHCP. #11362 separately fences classless routes: a route contained by a gatewayless `RTPROT_KERNEL` connected prefix on a configured cluster control/fabric interface is suppressed regardless of the classless trust override. Unexpected other protocols warn. An option-121 `/0` follows the normal DHCP-default suppression contract; unusually broad classless `/1` prefixes and non-forwardable martians (`0/8`, `127/8`, `169.254/16`, `224/4`, `240/4`) are refused by default. Set `XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1` only when deliberately trusting the DHCP server; it restores other covered/broad/martian/incomplete-inventory learned classless routes **and** martian DHCPv4 option-3/option-121 gateways (#10728), never cluster control/fabric connected-prefix routes, and emits a loud security warning.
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
- **i40e/ice (PF driver) has native XDP** — driver-mode XDP processes packets before SKB allocation, much faster
- **`bpf_redirect_map` requires `ndo_xdp_xmit` on target** — you cannot redirect from a native XDP program to an interface that lacks native XDP support. If the target doesn't implement `ndo_xdp_xmit`, the redirect silently fails. This means mixing native+generic interfaces in a redirect set does not work
- **xpf workaround: `redirect_capable` map** — per-interface flag checked in `xdp_forward.c`. Interfaces without native XDP get `XDP_PASS` (kernel forwarding path) instead of `bpf_redirect_map`. This lets native interfaces redirect between each other while non-native interfaces fall back to kernel forwarding
- **XDP on PF does NOT see VF traffic** — SR-IOV hardware switching delivers VF packets directly to VFs, bypassing the PF's XDP program entirely. You cannot use PF XDP to firewall VF traffic. Each VF would need its own XDP program (but iavf doesn't support native XDP, so that's generic-only)
- **Current test env uses PF passthrough (i40e)** — the entire PF (`enp10s0f0np0`) is passed through to the VM via VFIO, not a VF. This gives native XDP on the WAN interface. All interfaces (virtio + i40e PF) run native XDP
- **The loss userspace cluster (`loss:xpf-userspace-fw0/fw1`) is a different env** — its dataplane interfaces (`ge-0-0-1`/`ge-0-0-2`) are **mlx5_core SR-IOV VFs** (`ethtool -i` → `driver: mlx5_core`), not i40e, and these VFs **do** support native XDP and exact/masked ntuple steering (verified in #1649 research plan, commit `36fcd1b8`). Each VF exposes **6 combined RX queues → 6 workers** — the denominator for the per-flow CoV floor in `docs/fairness-regimes.md`. The i40e PF-passthrough note above is the standalone test VM, not this cluster
- **Why not VF passthrough** — VFs use the iavf driver which forces generic mode. Even with the `redirect_capable` workaround, the WAN interface itself runs in generic XDP which is slower for ingress processing. PF passthrough avoids this entirely
- **Gotcha: PF passthrough claims the whole NIC** — no VFs can be used by other VMs when the PF is passed through. For multi-VM setups, VF passthrough with generic XDP + `redirect_capable` fallback is the only option (at a performance cost)

### Chassis Cluster (HA)
- **Unplanned peer loss — default private-RG election (#12173)**: the compiler
  default uses control-link private-RG election and suppresses RETH VRRP
  (`compileChassis` in `pkg/config/compiler_chassis.go` — `NoRethVRRP`, `PrivateRGElection` default; `pkg/vrrp/README.md:950-964`).
  The heartbeat staleness threshold is interval × threshold — 100ms × 5 = 500ms
  at runtime defaults or 200ms × 5 ≈ 1s in the deployed lab config
  (`DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` and `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `docs/ha-cluster-userspace.conf:71-72`). The receiver checks staleness four
  times per interval (`timeoutChecksPerInterval`, `pkg/cluster/heartbeat.go:1464-1501`,
  #18639), so a dead peer is declared at threshold + at most ¼ interval:
  0.5–0.525s at defaults, 1.0–1.05s in the lab config (subject to
  startup/restart grace). Recent session-sync traffic can still defer the
  timeout (`syncSuppressesPeerTimeoutLocked`, `pkg/cluster/heartbeat_suppress.go:318-342`,
  #17056): only while sync is connected and inbound peer traffic is ≤2s old,
  capped at 5s of continuous suppression. But recency alone no longer proves
  the peer alive (#18570/#18561): at the first missed heartbeat (>1.5
  intervals old) the receiver sends ONE sync-level liveness probe
  (`prearmPeerLivenessProbe`, `heartbeat_suppress.go:235-249`, armed from
  `heartbeat.go:1567-1573`). At the timeout tick, a peer that answers
  sync-level heartbeats (`PeerHeartbeatAckSupported`, `pkg/cluster/sync.go:2724`)
  keeps the suppression only if a sync frame NEWER than the probe has
  arrived (`peerAnsweredLivenessProbeLocked`, `heartbeat_suppress.go:268-294`).
  So a hard-killed peer, whose half-open sync socket still reads "connected",
  is declared at the heartbeat threshold rather than up to 2s later; a peer
  that answers (heartbeat path broken, sync alive) keeps the recency rule and
  the 5s cap. Two exceptions remain. A peer that never proved ack support
  (an older build mid-upgrade) keeps the recency-only rule, up to ~2s past
  the threshold. A probe that could not be pre-armed (the late tick fell
  inside a restart/boot grace) is sent on the timeout tick and given
  (2×threshold−3)/2 intervals to answer: 350ms at defaults, 700ms in the lab
  (`livenessProbeAnswerWindowLocked`, `heartbeat_suppress.go:206-213`).
  Process crash (FIN disconnects sync) or sync idle >2s skips the suppression
  entirely. These are detection times, not end-to-end traffic-restoration
  latency (`handlePeerTimeout`, `pkg/cluster/heartbeat_manager.go:947-1001`,
  suppression decision at `:968`); master's loss ledger puts the per-stream
  crash resume median at ~1.7s.
  Separately, interface/IP monitors poll each second and require 3 consecutive
  failed polls, followed by a 5s hold-down before another transition; IP sweeps
  use at most 16 concurrent 800ms probes, so more than 16 targets add probe
  waves (`pkg/cluster/monitor.go:28-32,44-57,260-276,386-397,585-600`)
- **Unplanned peer loss — legacy VRRP-backed mode** (`no-private-rg-election`,
  unless `no-reth-vrrp` is also set): RETH VRRP advertisements default to 30ms
  only in this mode, configurable via
  `set chassis cluster reth-advertise-interval <ms>`
  (`reth-advertise-interval` in `compileChassis`, `pkg/config/compiler_chassis.go`; `pkg/vrrp/vrrp.go:153-166`).
  With a 30ms learned/current advertisement, the master-down timer is
  3×advertisement + priority skew (>90ms and <120ms for priorities 1–255);
  this is a timer value, not measured end-to-end failover latency
  (`pkg/vrrp/instance_timing.go:112-128`). A non-preempting BACKUP that has
  heard no peer advertisement arms the 3s deafness shield at process start and
  when sync hold releases (`pkg/vrrp/instance.go:71-93`;
  `pkg/vrrp/instance_timing.go:11-41`)
- **Planned failover**: legacy VRRP shutdown sends three priority-0
  advertisements; the backup arms a 1ms master-down timer, and the run-loop
  test requires its MASTER advertisement within 50ms (test constraint, not an
  SLA) (`pkg/vrrp/instance.go:770-807`; `pkg/vrrp/instance_rx.go:155-173`;
  `pkg/vrrp/instance_prio0_run_test.go:143-149`). Private-RG operator failover
  uses an explicit peer-transfer/resignation path, not peer-loss heartbeat
  detection (`pkg/cluster/failover.go:447-450`;
  `pkg/cluster/election.go:1021-1042`). Private-RG planned shutdown without an
  explicit transfer sends no resign frame: `Manager.Stop` is the single
  cluster-stop call and stops the heartbeat sender/receiver. After `rg_active`
  clears, the peer promotes through heartbeat-loss detection no sooner than its
  500ms/1s heartbeat threshold, and potentially later under the sync-recency
  guard. This is not an end-to-end restoration bound
  (`pkg/cluster/manager.go:1026-1077`;
  `pkg/daemon/daemon_run_shutdown.go:418-428`;
  `DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` and `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `pkg/cluster/heartbeat_suppress.go`)
- **VRRP advertisement**: VRRP-backed RETH instances (legacy `no-private-rg-election`, unless `no-reth-vrrp` is set) default to 30ms; `AdvertiseInterval` is milliseconds internally, centiseconds on wire per RFC 5798
- **Async GARP**: `becomeMaster()` runs GARP in a goroutine — first pair <1ms, remaining at 50ms intervals in background. Critical path: addVIPs → sendAdvert → emitEvent (sync), then go sendGARP(false) (async). `sendGARP` has two suppression gates: a per-epoch dedup (`garpEpoch`/`lastGARPEpoch`) and a 500ms time dampener (`lastGARPTime`/`garpDampened`). `sendGARP(force)` — `force=true` bypasses ONLY the time dampener (keeps the epoch dedup); the routine `becomeMaster`/periodic path passes `force=false` so storm-control survives (#2081)
- **Fabric forwarding**: the userspace dataplane redirects packets for peer-owned synced sessions over the fabric link — `resolve_fabric_redirect()` / `ingress_is_fabric()` in `userspace-dp/src/afxdp/forwarding/fabric.rs` (re-exported through the `forwarding` module; see `docs/fabric-cross-chassis-fwd.md`) — prevents TCP death on VRRP failback. The pre-#1476 eBPF mechanism (`try_fabric_redirect()` in xdp_zone) is historical
- **RETH virtual MAC**: per node and per RETH `02:bf:72:CC:RR:(2*reth-index+node-id)`; `programRethMAC()` does link DOWN→set MAC→link UP
- **VIP reconciliation**: `ReconcileVIPs()` re-adds VRRP VIPs after `programRethMAC` link DOWN/UP (which removes all kernel addresses). It bumps `garpEpoch` AND calls `sendGARP(true)` (forced) — the MAC just changed, so the post-MAC-change GARP must defeat BOTH gates: the epoch bump clears the dedup, `force=true` clears the time dampener. Before #2081 the dampener still swallowed this burst if any routine GARP fired in the prior 500ms → peers held a stale ARP entry → blackhole until it aged out
- **Sync hold**: VRRP starts with `preempt=false`; both VRRP and the no-RETH/private-RG
  startup paths use a 30s safety timeout (released early when bulk sync
  completes); `preemptNowCh` triggers instant VRRP preemption
  (`pkg/daemon/daemon_run_bringup.go:260-273`;
  `pkg/daemon/daemon_ha_noreth_hold.go:42-53`;
  `pkg/vrrp/manager.go:355-379`). Sync-hold release preempt is now peer-priority
  gated (#2082): the non-force `preemptNowCh` shortcut becomes MASTER only on a
  STRICTLY higher effective priority than the last-observed master (RFC 5798
  §6.4.2); `ForceRGMaster` (force=true) and priority-0 takeover (ungated
  `masterDownTimer` path) bypass the gate
- **Heartbeat**: runtime defaults are 100ms interval × threshold 5 (500ms
  staleness threshold); the deployed lab config uses 200ms × 5 (1s). The knobs
  are `set chassis cluster heartbeat-interval <ms>` and
  `set chassis cluster heartbeat-threshold <n>`; timeout is subject to
  startup/restart grace and the sync-recency guard above. The bind retry loop
  also handles simultaneous boot
  (`DefaultHeartbeatInterval`/`DefaultHeartbeatThreshold` and `heartbeatReceiver.checkTimeout` in `pkg/cluster/heartbeat.go`;
  `pkg/daemon/daemon_ha_sync.go:1514-1570`;
  `pkg/cluster/heartbeat_suppress.go`;
  `docs/ha-cluster-userspace.conf:71-72`)
- **Session sync connect**: immediate first dial, 1s retry (`pkg/cluster/sync_conn.go:1379-1414`)
- **Event debounce**: 500ms for cluster state → VRRP priority updates in
  legacy VRRP-backed mode only; skipped when RETH VRRP is suppressed
  (`pkg/daemon/daemon_ha.go:782-824`)

### Shutdown
- FRR reloads run `frr-reload.py` DIRECTLY (15s context per leg) — NEVER `systemctl reload frr`: FRR 10.6's ExecReload bounces watchfrr (the unit MainPID), which parks frr.service in a 2-min stop-sigterm and ends in systemd SIGKILLing FRR (#1880)
- systemd unit has `TimeoutStopSec=20` as safety net, `RestartSec=1`

## Feature Coverage
- **Firewall**: Stateful inspection, zone-based policies (including global policies), address books, application matching, multi-term apps, filtered session clearing
- **NAT**: SNAT (interface + pool, address-persistent), DNAT (with hit counters), static 1:1, NAT64
- **IPv4 + IPv6**: Dual-stack, DHCPv4/v6 clients, Router Advertisements
- **Screen/IDS**: 16 checks (land, syn-flood, ping-death, teardrop, winnuke, ip-sweep, port-scan, syn-fin, no-flag, fin-no-ack, syn-frag, source-route-option, icmp-flood, udp-flood, icmp-fragment, limit-session) — each dataplane-enforced; 15 carry a dedicated per-reason drop counter (`SCREEN_REASON_DROP_COUNT`, `screen_reason_drop_index` in userspace-dp/src/screen/mod.rs, session-limit-src/dst folded to one) + icmp-fragment folds to the aggregate `screen_drops`. SYN cookie flood protection (XDP-generated SYN-ACK cookies with source validation) is a separate mechanism; SYN-flood sub-thresholds (#3315: per-source/per-destination caps on a no-eviction count-min sketch + log-only alarm-threshold; `timeout` ENFORCED in #3527 as a per-zone override of the half-open session window `tcp_opening_ns`)
- **Routing**: FRR integration (static, OSPF, BGP, IS-IS, RIP), VRFs, GRE tunnels, export/redistribute, ECMP multipath, next-table + rib-group inter-VRF route leaking, route filtering by protocol/CIDR, probe-driven WAN failover (`services ip-monitoring` preferred-route injection, #1827)
- **VLANs**: 802.1Q tagging, trunk ports
- **IPsec**: strongSwan config generation, IKE proposals, gateway compilation, XFRM interfaces
- **Observability**: Syslog (facility/severity/category filtering, structured RT_FLOW format, TCP/TLS transport, event mode local file), NetFlow v9 (1-in-N sampling), Prometheus, RPM probes, dynamic feeds, SNMP (ifTable MIB), dataplane buffer utilization (`show system buffers`), session aggregation reporting
- **Flow**: TCP MSS clamping (ingress XDP + egress TC on the legacy path, plus userspace handling where admitted), ALG control, allow-dns-reply, allow-embedded-icmp, configurable timeouts (per-application inactivity), configurable SYN-first TCP session-miss guard (SYN-first by default; `no-syn-check` admits non-closing mid-stream transit misses, while bare RST/FIN always drop, #10703/#4400; `strict-syn-check` drops SYN-carrying-data and pre-handshake data and is commit-exclusive with `no-syn-check`/`no-syn-check-in-tunnel`, #16479; host-inbound LocalDelivery still caches only SYN-first sessions and delivers declined packets to the local stack, #4539), firewall filters (port ranges, hit counters, logging, forwarding-class DSCP rewrite, DSCP action)
- **HA**: Chassis cluster state machine (weight-based failover, manual
  failover/reset, Junos-style show/request commands), native VRRPv3 (Go state
  machine, AF_PACKET receiver, per-instance sockets, IPv6 NODAD), async GARP
  burst, and single-interface tracking (`track-interface <if> priority-cost
  <n>`, effective-priority demotion clamped [1,254] on link-down, owner-255
  exempt). Only legacy VRRP-backed RETH mode (`no-private-rg-election`,
  unless `no-reth-vrrp`) runs VRRP on physical bondless-RETH members, with
  30ms default advertisement; compiler-default private-RG election suppresses
  RETH VRRP. Bondless RETH uses `RethToPhysical` resolution and per-node
  virtual MACs. Private-RG election is the default, with incremental session
  sync (1s sweep + ring buffer + helper session-delta deletes), config sync (RG0
  primary → secondary, `${node}` variable quoting, authority enforced on
  reconnect #78), IPsec SA sync, fabric cross-chassis forwarding, and ISSU
  (`compileChassis` in `pkg/config/compiler_chassis.go` — `PrivateRGElection` default;
  `pkg/vrrp/vrrp.go:153-166`).
- **DHCP**: Relay (Option 82), server (Kea integration with lease display)
- **CLI**: Junos-style prefix matching, "Possible completions:" headers, zone/interface descriptions, session idle time, session brief tabular view, flow statistics, policy descriptions, config validation warnings

## Network Topology (Test VM)

All interfaces are managed by xpfd — renamed via `.link` files, configured via `.network` files.
Startup naming by `enumerateAndRenameInterfaces()` assigns vSRX names based on PCI bus order.

```
Standalone VM (xpf-fw) — no /etc/xpf/node-id, no em0:
  Virtio (PCI bus 05-08):
    enp5s0  → fxp0       DHCP          — mgmt zone (SSH + ping)
    enp6s0  → ge-0-0-0   10.0.1.10     — trust zone
    enp7s0  → ge-0-0-1   10.0.2.10     — untrust zone
    enp8s0  → ge-0-0-2   10.0.30.10    — dmz zone
  i40e PCI passthrough (PCI bus 09+, always higher than virtio):
    enp9s0f0np0   → ge-0-0-3  172.16.50.5  — wan zone (VLAN 50, IPv6)
    enp101s0f1np1 → ge-0-0-4               — loss zone

Test containers:
  trust-host    10.0.1.102  (2001:559:8585:bf01::102)  — xpf-trust bridge
  untrust-host  10.0.2.102  (2001:559:8585:bf02::102)  — xpf-untrust bridge
  dmz-host      10.0.30.101 (2001:559:8585:bf03::101)  — xpf-dmz bridge
```

**HA cluster on `loss:xpf-userspace-fw0/fw1`** — different topology from
the standalone VM above. Do NOT extrapolate the standalone PCI map to
the loss userspace cluster; the WAN interface there is `ge-0-0-2` (node 0
name — node 1 uses FPC 7, i.e. `ge-7-0-2`), not `ge-0-0-3`, and
`ge-0-0-0` is the fabric IPVLAN parent (not WAN). The
per-cluster wiring is canonical in `docs/ha-cluster-userspace.conf` +
`test/incus/loss-userspace-cluster.env`. Summary:

```
loss:xpf-userspace-fw{0,1} — node-id 0 / 1, /etc/xpf/node-id present:
  NOTE: ge-* names below are node 0; node 1 substitutes FPC 7
  (ge-7-0-1 / ge-7-0-2) per pkg/daemon/linksetup.go (fpc=7 for node 1)
  and docs/ha-cluster-userspace.conf (node1: ge-7/0/1, ge-7/0/2).
  Virtio (PCI bus 05-07, lower bus → lower vSRX name):
    enp5s0  → fxp0       DHCP                          — mgmt zone (SSH + ping)
    enp6s0  → em0        10.99.{0..12}.{1,2}           — cluster control plane / heartbeat
    enp7s0  → ge-0-0-0   fab0 IPVLAN parent            — fabric (xdpgeneric — fabric path only)
  mlx5 SR-IOV VF (PCI bus 08-09 — native XDP):
    enp8s0  → ge-0-0-1   reth1.0 (LAN, 10.0.61.1/24)   — LAN-side, mlx5_core xdp native
    enp9s0  → ge-0-0-2   reth0 (WAN; VLAN 50 + 80)     — WAN-side, mlx5_core xdp native
                         reth0.50  172.16.50.8/24      —   transit
                         reth0.80  172.16.80.8/24      —   data path target VLAN

Smoke iperf3 targets: 172.16.80.202 / 2001:559:8585:80::200 (on reth0.80
WAN path, AF_XDP zero-copy fast path). Read `IPERF_TARGET4/6` from
`test/incus/loss-userspace-cluster.env` via `test/incus/cluster-env.sh`;
v4 .202 is the `loss:xpf-mouse-target` container and v6 ::200 is external
lab hardware. Do NOT measure v4 172.16.80.200: the external v6 box also
answers ARP for it, so a node can resolve it to the wrong host (#18576).
Per-class iperf3 servers live on ports 5200-5211 matching
`test/incus/cos-iperf-config.set`. Do NOT use 172.16.100.x — that reaches a
different `loss:` uplink path capped at ~9-10 Gb/s and was the misdiagnosed
"cluster ceiling" in #1578.
```
