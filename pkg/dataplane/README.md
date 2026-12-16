# pkg/dataplane

> Dataplane retirement status (#1373, #1476, #1525, #17297): the legacy eBPF
> forwarding backend and DPDK backend have been retired and removed. Legacy
> eBPF forwarding sources (`bpf/xdp/`, `bpf/tc/`) were deleted in #1476,
> `NewDataPlane(TypeEBPF)` / `NewRuntimeDataPlane(TypeEBPF)` /
> `(*Manager).Load` / `(*Manager).Compile` / `(*Manager).ApplyConfig`
> hard-reject with `ErrEBPFBackendRetired`, and DPDK was removed in
> #1527/#1528 (`ErrDPDKBackendRetired`).

Go control-plane compiler + retained AF_XDP shim loader; no eBPF forwarding
backend (#1476). This package defines the `RuntimeDataPlane` / `DataPlane`
interfaces, validates and converges Linux interface state via `CompileConfig`,
loads and attaches the retained `userspace-xdp` AF_XDP shim plus shared maps
via `Manager.LoadUserspaceShim` / `Manager.CompileUserspaceShim`, and exposes
session/counter/status compatibility types to the daemon, CLI, and metrics
surfaces.

Runtime backends register through `RegisterRuntimeBackend`; daemon startup
selects `userspace.Boot()` directly for the default and explicit userspace
paths and falls through to `NewRuntimeDataPlane` for every other effective
type, where both `TypeEBPF` and `TypeDPDK` return their retirement sentinels
(`ErrEBPFBackendRetired` / `ErrDPDKBackendRetired`) and unknown/custom types
surface the factory error verbatim. During the #1381 migration, `userspace.Boot()`
returns `LegacyDataPlaneAdapter`: the userspace `Manager` itself does not
implement the BPF-shaped `DataPlane`, while daemon status, CLI, and
cluster-sync callers that have not moved to domain interfaces still receive a
temporary compatibility handle.

DPDK retirement (#1525): the historical #1475 policy that retained DPDK as
a separately supported DPDK-build backend is no longer in force. The
`pkg/dataplane/dpdk` bridge, the `cmd/xpfd/main.go` blank registration
import, and the canary allowlist entries were removed in #1527/#1528. The
[`docs/pr/1373-retire-ebpf-dataplane/README.md`](../../docs/pr/1373-retire-ebpf-dataplane/README.md)
"DPDK Backend Retired (#1525)" section now describes the remaining
Phase 1 reject machinery (commit-time `ErrDPDKDataplaneRetired`,
`TypeDPDK` sentinel, runtime `ErrDPDKBackendRetired`) which is kept
for one release cycle to preserve the operator-friendly migration
message for stored-config rolling upgrade.

The userspace backend's status wire format is mirrored here for CLI/API
consumers. CoS queue status includes queue-scoped drain-phase counters so
operators can separate guarantee bytes, surplus bytes, and non-exact bytes
sent while exact queues were still backlogged.


### Proving the shim/userspace parity guards actually bind

`userspace-xdp/src/ipv6_ext_walk.rs` is guarded by
`test/mutation/shim-ext-parity-acceptance.sh`, not by `make test` alone. The
script mutates the walk across 19 mutation rows plus one negative control,
bracketed by a green baseline (row 0) and a post-restore recheck, and requires
the parity guards in
`userspace-dp/src/afxdp/frame/tests_shim_ext_parity.rs` to red on each edit. It
prints per-row accounting at the end, so the evidence quoted in a PR body is
checkable against the matrix rather than against a bare `PASS`.

Each row is a full release rebuild (5-10 min), so `ROWS=4-20` (or `ROWS=7,19`)
runs a subset; the verdict then says it is not a full matrix, and a row number
that names no declared row is refused before anything is touched. INT and TERM
restore the walker and END the run (exit 130/143). Signal the process group to
stop at once: bash runs the trap only after the current cargo step returns.
`make test-shim-ext-parity-selftest` (also in `make selftest`) pins both
behaviours against a stub cargo in seconds (#18738).

One mutation per row, and one ARM per row where an edit applies to several: a
row that mutated the GENERIC and AUTH revalidation bases together scored RED on
either arm reding, so it could not support the claim about both that its label
made.

Rows 1-11 perturb an arm UNIFORMLY. Rows 12-15 are keyed on a SINGLE data value
— `+8` only at `HdrExtLen == 4`, `+4` only at AH `HdrExtLen == 2`, Fragment
advancing 7 only when `reserved != 0`, and the carried next-header UDP
propagated as TCP. Each changes real packet classification and each was GREEN
before the corpus gained its exhaustive dimension sweeps, because the corpus
sampled 5 of 256 generic declared lengths, 3 of 256 AUTH ones, one value of the
Fragment `reserved` byte, and declared TCP as the terminal in every single
chain. A uniform-mutation matrix cannot find that class; only closing the
dimension can. Row 16 is the same shape in a different axis — the post-advance
revalidation skipped only for Routing(43) — and was green while the generic
arm's eight next-header values shared one boundary witness between them.

Run it whenever you change that walk. `make test` tells you the guards are
green; it does not tell you they still bind, and this file has a history of the
difference mattering: an earlier build gate used `cargo build --release`, which
never compiles the `#[cfg(test)]`-only parity module, so a deliberate syntax
error produced `BUILD rc=0 TEST rc=101` and was scored as "the guard fired".

Two preflights run first and must themselves fail when broken — one proves the
build gate really compiles the file under test, one proves a filter matching
nothing is scored MISSING rather than `ok` (`cargo test` exits 0 on a filter that
matches no test).

The baseline is VERIFIED BEFORE IT IS CAPTURED, and an unverifiable baseline
ABORTS. Three ways that used to fail open, all reproduced:

* The gold copy was taken at the top of the script and git consulted 138 lines
  later, so on a tree git could not speak for, the mutation had already become
  the baseline. Replayed against an archive with no `.git`, the script printed
  `UNVERIFIED` and ran every row against a `(len+1)*8 -> (len+1)*16` mutation
  installed as "pristine", then "restored" it at the end.
* "Not a git work tree" was a WARNING. It is now `ABORT` — a harness whose whole
  subject is probes that report success without observing anything cannot make
  an exception of itself.
* `git diff` believes the INDEX for a path flagged `assume-unchanged` or
  `skip-worktree`, so it never stats the file. `git update-index
  --assume-unchanged` flipped `diff --quiet HEAD` from rc 1 to rc 0 with the
  mutation still on disk, and the check reported "matches git HEAD (index
  included)". The `ls-files -v` tag must now be `H`.

The comparison is against `HEAD`, index included; comparing against the index
alone let a STAGED mutation be captured as the pristine gold copy and restored
as such.

Scope of that check, precisely: exactly one path, `ipv6_ext_walk.rs`, because
that is the file the script overwrites. The guard tests and the negative
controls are NOT compared against git — they are covered behaviourally, by
row 0 (green on the unmutated tree) and the NEG-CTL row (a semantically null edit must
SURVIVE). Neither is a claim that the working tree matches `HEAD`.

The corpus builder also carries non-vacuity floors. The assertions that CONSUME
the corpus are of the form "this collection is empty" or "the loop visited every
(offset, case) pair", and both hold trivially on an empty corpus — the guards
that read the manifest's emitted facts, and both negative controls, do not
consume it and are unaffected. (The coverage half used to be
`compared == cases * offsets`, which was tautological: the counter incremented
inside the loops it claimed to measure, so any edit that skipped a case skipped
its increment too. It is now a visited set of `(l3, name)` pairs recorded AFTER
each comparison, checked against a cross product built independently from the
two inputs, plus a distinct-names assertion so the set cannot collapse two cases
into one.)

Those floors are named per SHAPE — per-arm boundary witness pairs, the
chain-length boundary, the next-header sweep, the long-chain shape, the L3
offsets, and each remaining named corpus BLOCK — and not as one size threshold,
because a size threshold did not bind:
a single `cases.len() >= 200` stood there while 256 of the ~310 cases came from
one homogeneous next-header sweep, so cutting the corpus down to that sweep AND
deleting the generic arm's post-advance bounds revalidation was measured to
leave all five tests `ok`.

Naming the shape is not enough either. The replacement floors counted CASES
SATISFYING A PREDICATE, and three of the five predicates had degenerate
satisfiers: a 40-byte packet declaring an arm "fails closed" without ever
reaching that arm's boundary, one `DestOpt(len=6)` header lands on the same
terminal offset as a seven-header chain, and a seven-byte buffer carries a
next-header byte neither walker ever classifies. So each floor now binds its
shape by CONSTRUCTION — the corpus must contain a locally rebuilt reference
buffer, byte for byte — and, where the shape is behavioural, by MEASUREMENT
with this crate's walker. The per-arm floor requires a WITNESS PAIR: the padded
twin must resolve the terminal at exactly the advance target (proving the
boundary was reached) and the tight twin, one byte shorter, must fail closed
(attributing the refusal to the length check). The tight twin's fail-closed is
the failure DEFAULT of the reference walker, so it is only attributable once the
twin is asserted to be the padded one minus exactly its last byte — otherwise a
generator that made the two differ in a header byte as well as in length would
satisfy the pair while isolating nothing.

"Per-arm" was also per-arm-MEMBER coverage of exactly one member. Eight
next-header values enter the shim's single GENERIC `match` arm and share its
advance and its post-advance revalidation, but only DestOpt had a boundary pair
— so a revalidation skipped when `protocol == ROUTING` was a fail-open of
precisely the shape that pair exists to catch, invisible to it, and invisible to
the 256-value sweep as well (those buffers carry 20 bytes of slack past the
advance target, and only a packet ENDING at or before the target can observe a
missing bounds check). Every generic member now carries a pair, and the check is
stated over EVERY ADVANCING ARM rather than over the arm the defect was found in
— naming GENERIC and stopping there would repeat the mistake one level up. The
membership is enumerated by asking the reference walker to classify all 256
next-header values: GENERIC has 8 members (0, 43, 60, 135, 139, 140, 253, 254),
AUTH exactly 1 (51), FRAGMENT exactly 1 (44), so GENERIC was the only arm that
could carry the defect — but that is an OUTPUT of the loop, not an assumption in
it, and a ninth value added to any advancing arm reds. `NoNextHeader` (59) and
the 244 terminal values are excluded on purpose: they neither read nor advance,
so there is no bound to weaken and a boundary pair would witness nothing; their
property is bound by the 256-value sweep and the classification negative
control. The acceptance matrix carries the one-member mutation as its own row.

**A witness pair is worth its error FAMILY, and no more.** The pair's derivation
— an error `a*l + b` vanishing at two distinct declared lengths is identically
zero — is a statement about errors AFFINE in the declared length, and nothing in
the corpus enforces that premise. `+ 8` only when `HdrExtLen == 4` is not
affine, is a real classification regression, and vanishes at both witnesses and
at every one of the 251 declared lengths the corpus did not sample. A seventh
floor therefore sweeps four dimensions COMPLETELY: generic declared lengths,
AUTH ones, all 256 values of the Fragment `reserved` byte (that arm has no
declared length, so a byte neither walker reads is the analogous hiding place),
and all 256 values of the next-header an extension header CARRIES. Presence is
not enough for the first three — 256 buffers that all fail closed would satisfy
it — so each value is also measured to resolve its terminal at that arm's own
advance target.

**One of those four is JOINT and three are MARGINAL, and the difference is part
of the claim.** A marginal sweep of A with B held fixed says nothing about an
error conditioned on A *and* B — the same shape, one level up, as the
non-affine error two witnesses could not see. 256⁴ is not enumerable, so the
design covers the four marginals plus the one pair the arm's own code makes
reachable: the generic sweep is joint over (entering next-header × declared
length), 8 × 256 = 2048 cases, because the entering value selects the `match`
arm while `opt[1]` feeds its advance. Explicitly NOT covered: (declared length ×
carried next-header), which is 256 × 256 = 65536 buffers of up to 2 KB and was
judged not worth the corpus; every 3-way combination; and an arm reached as a
LATER header, since every sweep case is a single extension header at offset 40.
An error keyed on `opt[0] == 17 && opt[1] == 4` survives this floor. What
measures whether that gap matters is the acceptance matrix, not a bigger corpus.

Nor do the five shape floors SUBSUME a coverage floor, which is what deleting
the old `handcrafted >= 40` count assumed. Between them they require ten
boundary buffers, the two chain-length twins and the two long chains — 14
hand-written cases before the 256-value sweep — so the intermediate chain
lengths, the varied declared lengths, the truncation block, the minimal per-arm
packets, the non-first fragments, the AH sweep and the #4517 Mobility cases
could all be deleted with every floor green. Measured: dropping the ten
varied-length HbH cases and the ten truncation cases takes the hand-written
count 55 -> 35, which the old count floor caught and none of the shape floors
does. A sixth floor now binds the BLOCKS themselves — each named category
rebuilt locally and required in the corpus in full, so deleting a category names
that category in the failure. Not restored as a count: the old threshold was
arbitrary, and a count has degenerate satisfiers.

The floors' reference buffers are built by `expect_chain`, deliberately NOT by
the corpus's own `chain` generator. Rebuilding with `chain` and then looking the
result up in a corpus `chain` produced is circular at the level of the
generator: making `chain` write TCP at byte 6 for every one-header input
collapses the 256-value sweep to a single distinct next-header value, no verdict
moves on either walker, and the floor still reports 256 present. The
cross-walker comparison catches a unilateral misclassification; it cannot catch
a common-mode change to the inputs both walkers are fed. The next-header floor
additionally reads back the value each corpus buffer CARRIES at byte 6 and
requires 256 distinct ones.

A floor is worth its predicate, never the prose beside it, so each one also
states what it does NOT cover. They stop a shape being deleted between
acceptance runs; they do not establish that the corpus is adequate, which is
what the matrix above measures.

The parity file also states, as a list rather than as an example, everything it
asserts about the shim rather than runs: `parse_l2`'s L3 offsets, `parse_ipv6`'s
arguments to the walk, `parse_l4`'s catch-all (which the `OverLimit` fold rests
on), and the manifest-to-object relationship. The shim crate is `#![no_std]`
over `aya-ebpf` and does not build for the host — `cargo build --target
x86_64-unknown-linux-gnu` fails with "unwinding panics are not supported without
std" — so its entry points cannot be executed from that test binary at all. An
accurate list of what is asserted is worth more than naming one item, which
reads as a claim that the rest are covered.

Note `ipv6_ext_walk.rs` is a hashed input of `userspace_xdp_manifest.json`, so
even a comment edit there requires `make generate` and trips
`TestUserspaceXDPShimObjectMatchesSourceManifest` until you do. That is why this
pointer lives here rather than in the file it describes.

## Inherited `rg_active` is not ownership (#19093)

`rg_active` is a pinned shared map (`/sys/fs/bpf/xpf/rg_active`,
`loader_userspace_shim.go`). A fail-closed HA stop clears it and `Teardown`
removes the pin, but an unclean exit (SIGKILL, OOM, panic, a stop-timeout
SIGKILL), or a `hitless-restart` stop whose demotion did not land before
`Close`, leaves the dead process's 1s in it. Before #19093 the next process's
first apply imported them (`mergeHAStateFromMaps`: `Active = rgVal != 0`) and
published them to its new helper. A node that came back SECONDARY told its
helper it owned the groups. Nothing wrote the correcting 0, because the
daemon's fresh `rgStateMachine` already believed `applied=false`, so XSK idle
liveness never proved and failback was refused (8m49s on loss).

The barrier sits at that import, which is the only production reader of
`rg_active` values. The first apply (`manager_compile.go`), the replay
(`retryPendingHAStateReplayLocked`) and the status poll all reach it through
`refreshHAStateFromMapsLocked`. Nothing else imports ownership: the snapshot
carries none, the helper never reloads its `state.json`, and
helper-reported `HAGroups` are only compared, never adopted.

- **BASE ownership** is `haGroups.Active`. `Manager.rgActiveWritten` records,
  per slot, whether THIS process's `UpdateRGActive` landed a map write. The
  pure core `mergeHAState` imports a slot as ownership only if its bit is set.
  An unset non-zero slot is **inherited**: it is merged inactive, and it is
  returned for every slot, configured or not.
- **The bit and the write are one step.** `UpdateRGActive` sets the bit
  inside its existing `m.mu`+`sessionMu` hold, right after the map write
  lands, on true and on false. Every refresh holds `m.mu`, so none can see a
  landed write without its bit. A failed map write sets nothing. A landed
  write whose helper IPC then fails stays this process's value.
- **Process lifetime.** There is one Manager per daemon process, and nothing
  clears the array: not helper exit or respawn (`resetAfterHelperGoneLocked`),
  not `Close`/`Teardown`, not a re-`Start`. A new process starts with every
  bit unset.
- **The clear is hygiene, not the barrier.** `clearInheritedRGActiveLocked`
  zeroes inherited slots best-effort, under `sessionMu`, and only slots this
  process never wrote. Its first detection logs
  `userspace: ignoring rg_active slots left by a previous process` with the
  slot list; that line is the lab witness. A failed clear (a frozen map, an
  EPERM) WARNs once per distinct error and is retried by the next refresh. It
  changes nothing any helper is told, because the slot is already masked.
- **EFFECTIVE inventory** (what a helper receives) is BASE ∨ a live,
  routes-ready #18559 pre-activation (below, #19167). The pre-activation is this process's in-memory,
  deadline-bounded overlay. It is never persisted or imported, so the
  barrier does not touch it.

Invariant (at the publication boundary): `BASE[k]` is true only if this
process's last landed `rg_active` write to slot k was true, and every
`Active=true` a helper receives was authorized by THIS process, either by a
BASE write or by a pre-activation this process began. Nothing a previous
process wrote reaches a helper. A true FIRST seed is legitimate when this
process wrote it before the first publish, for example after a cluster event
between `Start` and the first apply.

That is a statement about **provenance**, not about pre-activation expiry.
Whether every sender honours a pre-activation's deadline is #19103, outside
this barrier; see "Pre-activation expiry" below. #19093's lapsed
pre-activation cell (M8c) covers the refresh+sync publish only.

The daemon is unchanged: a fresh `rgStateMachine`'s `applied=false` is now
true by construction. No extra `rg_active` writes or demotion preps run on
any boot.

**What it costs: a lone owner's restart.** If the peer is already down when
the owner is SIGKILLed, nothing hands the RGs over. The restarted process
must re-elect itself through the cold-boot path, and its helper now forwards
only from that promotion. On loss (mlx5 VFs, owner SIGKILLed under iperf3 and
a 10 ms ping train) forwarding resumed 34.5–35.1 s after the kill with the
fix, against 8.8–9.0 s on master. Master's daemon promoted at the same +34 s;
its helper had gone active at +7 s on the dead process's pin, while its own
daemon held the node not-owner. The 26 s difference is authority no layer had
granted. The timeline and the worst case are in `pkg/daemon/README.md`, "A
restart never inherits `rg_active`". The per-run record behind these
figures is in `docs/log/19093.md`, "Lone-owner lab record".

Cells: the real-map cells in `pkg/dataplane/userspace/rg_active_inherited_pin_19093_test.go`
(privileged, registered in `pkg/memlockcensus`; run by `make test-memlock-guards`)
and the unprivileged `rg_active_mask_19093_test.go` (the pure merge core, and
the bit/write atomicity through the `haRGActiveAfterMapWriteHook` seam). The
daemon half — no false write before an RG's first true on a fresh start — is
`pkg/daemon/rg_active_stale_pin_19093_test.go`.

## Transfer pre-activation overlay (#18559)

`Manager.BeginTransferPreActivation` marks data RGs pre-active for a bounded
deadline (`transferPreActivateTTL`, 5 s) while this node requests an RG
transfer. The mark is an overlay on what the HELPER is told. It never changes
`haGroups` or the `rg_active` BPF map, which keep the cluster truth.

An entry has two stages (#19167):
- **Routes-pending**, from `BeginTransferPreActivation`. The route builder
  already reports the RG as locally primary, so the caller's republish
  carries its connected prefixes. But the helper is NOT told the RG is
  active yet.
- **Routes-ready**, from `PublishTransferPreActivation(rgIDs)`. The daemon
  calls it only after its connected-route republish succeeded, and it marks
  exactly the named RGs: a concurrent transfer's routes-pending entry stays
  pending. From here on the RG is active in the helper-facing view.
  Re-beginning a live, routes-ready RG only extends its deadline.
- **Routes-ready is bound to the helper that received the routes** (#19167
  fold 1).
  - `BeginTransferPreActivation` returns the manager's helper epoch, which
    advances on every helper reset (`resetAfterHelperGoneLocked`) and every
    spawn (`startHelperSupervisorLocked`).
  - `PublishTransferPreActivation(rgIDs, epoch)` is refused when the epoch
    moved: the republished routes may have gone to a helper that no longer
    exists.
  - **Fold 2 makes the binding structural.** Publish stores the epoch in the
    entry (`readyEpoch`). The helper-facing view counts an entry only when
    all three hold:
    - its routes are ready at the CURRENT epoch;
    - a helper process is live;
    - that process holds a published snapshot
      (`transferPreActiveForHelperLocked`, `helperHoldsPublishedSnapshotLocked`).

    Readiness reached while no helper ran, or under a helper since
    replaced, never counts on the next one, whatever the ordering. That
    closes codex-d's fold-1 finding: a Begin with the helper absent,
    then a spawn with the old ready bit kept. Fold 1's "a reset returns
    every entry to routes-pending" is replaced by the epoch check rather
    than kept beside it.
- **The daemon opens forwarding only on a republish that reached a running
  helper.**
  - It does so on a published or unchanged outcome
    (`republishConnectedRGOutcome`), never on a skipped or failed one.
  - The route publisher reports which of three outcomes happened
    (`PublishRouteOverlaySnapshotOutcome`):
    - **published:** the live helper acknowledged a new snapshot;
    - **unchanged:** a duplicate skip, reported only when a live helper holds
      a published snapshot;
    - **retained:** a helper-down fold (#16643), no snapshot yet, or a
      duplicate skip with no live published helper. The daemon reads it as
      skipped.
  - A helper reset clears `lastSnapshotHash`, which described what the gone
    helper acknowledged. The restart replay records it again for the new
    helper. That closes codex-d's second fold-1 finding: an "unchanged"
    dedup against the old helper's hash, for a replacement helper that never
    received that snapshot.
- **Expiry** is #19103's, below.

### Pre-activation expiry (#19103)

A pre-activation that ends ONLY by its backstop deadline (no promotion, no
`EndTransferPreActivation`: a lost or skipped release) must stop counting on
every helper publisher. Two did not:
- **The degraded watchdog.** It sends the snapshot published while the
  pre-activation was live, for as long as `m.mu` stays held (a long
  `apply_snapshot`). That snapshot said `Active=true` with no deadline, and a
  matching active refresh even resurrects a lapsed helper lease (#14943).
  The snapshot now carries `preActiveUntil` for every group whose `Active`
  comes only from a pre-activation, and the degraded merge sends it inactive
  once that deadline has passed.
- **The status poll** (`pollHABackstopLocked`, extracted from `statusLoop`).
  It published only on a NON-EMPTY effective signature, so an expiry that
  emptied it was never published. It now publishes on any difference,
  including to empty. An expiry the helper has not yet seen
  (`preActivationExpiryOwedLocked`: the helper reports the RG active, its
  pre-activation is past the deadline, and the cluster truth is inactive) is
  also exempt from the 5 s sync throttle. Without that exemption the next
  sync could land up to about 5 s plus one tick after the deadline. The
  poll's `prevActiveSig` is the cluster truth, so during a pre-activation the
  poll re-syncs on the 5 s throttle anyway.
- **Bound, once `m.mu` is free:** the deadline, plus at most one poll tick
  (1 s), plus the poll's existing 2 s skip after an `UpdateRGActive`.

**Fold 1 (codex-e's review): the bound holds at the edges too.**
- **A discarded poll still services an owed expiry.** The status loop drops
  a poll whose status sequence moved while it was off-lock (#16653). A
  concurrent non-HA publisher, such as a session-delta drain every 100 ms,
  can keep winning that race. The discard branch therefore services an owed
  expiry (`serviceOwedPreActivationExpiryLocked`) from the CURRENT status the
  other publisher applied.
- **One time sample per snapshot.** The groups and their deadlines are read
  at the same instant (`haWatchdogGroupsAtLocked`, `haWatchdogDeadlinesLocked`).
  A deadline is recorded for every Active the overlay authorized, even one
  about to pass. Two samples let a deadline fall between them, and the
  snapshot carried an Active with no deadline.
- **The deadline is re-checked after EVERY sender's queue (fold 2).**
  - Both session arms pass the deadlines to
    `requestHAWatchdogSessionAtPathForGeneration`, which expires them after
    acquiring `sessionMu` (`expireHAGroups`).
  - The control-socket inventory publishers (`syncHAStateLocked`,
    `UpdateRGActive`) carry them on the request (`haActiveUntil`, never on
    the wire). The shared control primitive re-expires after acquiring
    `controlReqMu` (`reexpireHAInventory`), and each publisher records the
    inventory it actually SENT.
  - A request built just before the deadline can wait in either queue past
    it (an owner-RG export holds the control queue for seconds), and time
    moves none of the generation fences.
  - A census (`TestEveryHAInventorySendCarriesItsDeadlines19103`) fails on
    any inventory send that bypasses this.
- **No per-call allocation for expired entries.** `effectiveHAGroupMapAtLocked`
  returns the cluster truth when no entry counts for the helper. Expired
  entries are NOT deleted when their expiry is delivered:
  `EndTransferPreActivation` decides on the route withdrawal by the entry
  EXISTING, and deleting it would make a later release skip the withdrawal
  republish (r24 P3-3, answered this way).

**The helper's half (acceptance 3), kept as it is.** An inactive refresh
against a stored-active RG renews the stored lease only while that lease is
still valid (`mismatch_renews_valid_stored_active_lease_9629`). It never
resurrects an expired one (`expired_stored_active_incoming_inactive_needs_lock_9629`).
This is #9629 MAJOR-4: without the renewal, every demotion blocked on `m.mu`
becomes an unowned drop, and the helper cannot tell a lapsed pre-activation
from that.

**Residual:** while `m.mu` stays held past the deadline, degraded receipts can
keep a still-valid helper lease alive, one lease (at most about 11 s) per
receipt. The stale window is therefore bounded by the `m.mu` hold plus one
lease, not by the deadline. The poll publishes the authoritative inactive state
on its first tick after `m.mu` is released.

Before #19167, Begin made the RG helper-facing active at once. The periodic
status poll runs outside the daemon's `applySem` and publishes the effective
inventory (`syncHAWatchdogOnlyLocked`). It could therefore tell the helper the
RG was active between Begin and the route republish. The helper then ran its
activation refresh (RefreshOwnerRGs) against the pre-activation FIB during a
planned failover, and the daemon's later explicit publish brought no second
refresh, because the RG was already active.

- Every `update_ha_state` sender builds from `effectiveHAGroupsLocked`: the
  main publish (`syncHAStateLocked`), the `UpdateRGActive` publish, and the
  watchdog inventory the session-socket and degraded refreshes use
  (`haWatchdogGroupsLocked`). A routes-ready pre-active RG is therefore sent
  active by every path, a routes-pending one by none, and a refresh never
  reads it as a demotion. The status poll's helper/manager signature
  comparison uses the same effective view, so Begin alone moves no signature.
- The route builders take the provider from `rgPrimaryNowLocked`, which
  reports a pre-active RG (at either stage) as locally primary. Its connected prefixes then
  enter the helper FIB before its forwarding opens, the #16270 order the
  promotion path keeps. Proxy-NDP responders keep the raw provider: a
  pre-active node must not answer for addresses its peer still owns.
- The same provider also reports an RG as locally primary while the CURRENT
  helper last acknowledged it active (`helperActiveRGsLocked`, read from
  `haWatchdogHelperInventory`), #18620. That is the demotion twin of #16270:
  an RG's connected prefixes leave the helper FIB only after
  `UpdateRGActive(false)` has been acknowledged.
  - Every route build and that acknowledgement run under `m.mu`, so the
    order holds by construction for every publisher: the cluster-state
    republish, the route listener, ip-monitoring, a commit, and the
    apply-time rebuild.
  - Before #18620, a snapshot published between the cluster verdict flipping
    and the acknowledgement withdrew the rows under live forwarding. On loss
    that window was 50-80 ms, and a snapshot landed in it on about one
    demotion in ten. The first FIB-stale hit of each live SNAT session was
    then revoked as stale source NAT.
  - The hold reads the acknowledged inventory, not `haGroups`. A failed
    `UpdateRGActive(false)` has already written `haGroups`, but the helper may
    still forward the RG.
  - Every full-inventory ack (`syncHAStateLocked`, the `UpdateRGActive`
    publish) goes through `adoptHelperInventoryLocked`. When an ack DROPS an RG
    from the hold, it calls the daemon's `SetHeldRGReleaseFunc` hook, which
    schedules the connected-RG republish. So the withdrawal follows whichever
    path delivered the ack, including the reconcile retry of a failed demotion
    write, which is not an ownership edge and schedules no republish of its
    own. The hook runs under `m.mu` and only schedules.
  - Residual: `armPendingHAStateReplayLocked` (a replay-debt reset after a
    snapshot publish) clears the acknowledged inventory directly, so the hold
    drops without firing the hook. If that reset lands while an RG is still
    held (a failed demotion ack in flight), the rows already published stay
    until the next publish of any kind, because the later replay ack starts
    from an empty inventory and releases nothing. Firing the hook from the
    reset instead would withdraw the rows while the helper may still forward
    the RG, which is the window this hold exists to close. The reset path is
    narrow (generation debt plus a failed demotion ack); a follow-up can carry
    the held set across the reset.
- A real promotion or a real demotion of the RG in `UpdateRGActive`
  (`supersedeTransferPreActiveLocked`) removes the mark. Without the
  demotion arm, a mark still inside its deadline would keep the helper
  forwarding after this node had been told to give the RG up, and the next
  transfer's #5640 fence would ack a demotion the helper never saw.
- `EndTransferPreActivation` removes the mark and republishes when that
  takes an RG out of the effective active set. It reports that to the
  caller, which then withdraws the connected prefixes.
- The release reports a revert whenever the mark EXISTED and the cluster
  truth is still inactive, even if the mark already expired. The routes
  Begin published stay in the helper FIB until the caller withdraws them, so
  a request that failed after the 5 s deadline must still withdraw them.
- An expired mark no longer counts. The status poll's signature comparison
  then republishes the effective view (5 s throttle).

## Interface rows never publish a direct-VIP leftover (#18573)

`buildInterfaceSnapshotsFrom` (`userspace/interfaces.go`) builds each row's
addresses from the kernel listing (`buildLinkSnapshot`), merged with the
configured ones. A RETH address that a commit renumbered away stays on the
kernel until the daemon's direct-VIP reconcile deletes it, and the commit's
snapshot is built before that reconcile runs. Measured on udp (#18573): after
`.11` -> `.43` the row listed `.11/24` before `.43/24` (string sort), and the
helper's order-based interface-SNAT pick (`pick_interface_v4`: the designated
`primary`, else the first non-link-local in row order) SNATed every new LAN
flow to the deleted `.11`. LAN to 1.1.1.1 was 0/30 until the next snapshot.

Each build now takes one `vipstamp.Dump` and drops from the **live** listing
every `vipstamp.Leftover`: an address xpf's direct-VIP path stamped
(`IFA_PROTO`) that `config.AddressIdentitiesByNetdev` no longer assigns to
that netdev (`userspace/direct_vip_leftover_18573.go`). It applies to both
the base row and the unit row; an untagged unit shares its member's ifindex,
and the helper's shared-ifindex merge keeps the first row's pick. The
configured merge runs after the filter, so a configured address is never
dropped. An unstamped address (DHCP lease, kernel link-local, standalone VRRP
VIP, a pre-#18573 VIP) is never dropped either. In the kernel it also
survives the daemon's leftover delete under `promote_secondaries=0`: see
`guardIPv4PrimaryCascade` in `pkg/daemon/README.md`. A failed dump filters
nothing. The interface-SNAT source after a renumber is therefore the new
address with no manual step. Removal outside a commit republishes through
the daemon's interface-link refresher (see `pkg/daemon/README.md`
"Direct-mode VIP failover").

Not changed: `userspace_local_v4/v6` still mirrors every kernel address
(`buildDesiredLocalAddressSets`), so a leftover stays "local" to the XDP shim
only while it is still on the kernel, which is at most one reconcile tick
(2 s). An `ip addr del` by an operator on a non-stamped address still
publishes nothing until the next commit or RG move. There is no RTNL address
subscription.

Cells: `userspace/direct_vip_leftover_18573_test.go` (the SNAT-source cell
and its unstamped twin) and the pkg/daemon kernel cell
`TestDirectVIPRenumberOnKernel18573`, which builds the commit's snapshot on a
real netns listing.

## Shim artifact: pinned toolchain + verifier gates (#1864)

`userspace_xdp_bpfel.o` (the retained Rust AF_XDP shim, built from
`userspace-xdp/`) is **git-tracked and embedded into xpfd via
go:embed** — it is the deployable artifact. `make build` never needs
`make generate`; only regenerate when `userspace-xdp/` source changes.

Why this is guarded: on 2026-06-10 a `make generate` with a drifted
Rust nightly produced an object that exceeded the kernel verifier's
1M processed-insn cap (`BPF program is too large. Processed 1000001
insn`) and put BOTH HA cluster nodes into config-only mode. The
upstream rustc/LLVM change in (nightly-2026-05-23, nightly-2026-05-27]
altered `u64::saturating_sub` lowering in a way that defeats verifier
state pruning; a year-old nightly fails differently — the safe
toolchain set is an interval, so the build pins the toolchain AND
verifies every candidate empirically.

Guard layers (`build-userspace-xdp.sh`):

1. **Toolchain pin** — `userspace-xdp/rust-toolchain.toml` is the
   single source of truth (`channel = "nightly-YYYY-MM-DD"` +
   rust-src). The script parses it strictly (exactly one channel key
   in `[toolchain]`, format-validated) and refuses to build with a
   missing toolchain, printing the exact `rustup toolchain install`
   line. bpf-linker is version-pinned too (it embeds its own LLVM);
   the script version-checks the exact PATH-resolved binary cargo
   executes.
2. **Verify-then-install** — the cargo output is loaded through the
   real kernel verifier (`cmd/shimverify`: anonymous maps, no pins,
   no attach, plus the same `validateUserspaceShimSpec` checks the
   daemon runs) BEFORE the tracked `.o` is touched. REJECT or missing
   privileges (root / passwordless sudo) ⇒ tracked object untouched,
   nonzero exit, actionable message. There is no unverified-install
   path. `RUST_BPF_TOOLCHAIN=...` overrides the pin for bisects, but
   installing an unpinned object additionally requires
   `XPF_SHIM_ALLOW_UNPINNED_INSTALL=1`.
   **Build provenance (#15218, #16657, #16701)**: the gate verdict (schema 3)
   records the toolchain cargo ran, a `pinned` bool, the bpf-linker
   version, a codegen-env digest, and (#16701) the `kernel_release`
   the processed-insn count was measured on. The recipe runs cargo under
   `env -i` with an explicit allowlist, a repo-controlled empty
   `CARGO_HOME`, and forced `--config profile.release.*` /
   `target.bpfel-unknown-none.linker` values (a pinned build under
   ambient `CARGO_*`/`RUSTC*`/`RUSTFLAGS*` or `$CARGO_HOME` config is
   not the pinned build), so the digest — computed in the recipe, Go
   and Python from the same canonical stream over the environment
   actually passed to cargo — is the well-known scrubbed-env value.
   The freshness gate and the release retention gate both refuse
   verdicts whose provenance is absent, unpinned, off-pin, or
   unscrubbed-env — an unpinned or codegen-tainted install can no
   longer ship as a plain PASS.
3. **Deploy pre-flight vs every-boot `ExecStartPre` (#16701, #19418)** —
   `xpfd verify-dataplane` (default deploy/upgrade/bake pre-flight mode) runs
   the same verify-only load against the object embedded in the invoked
   binary (exit 0 PASS / 3 verifier REJECT / 1 other / 2 usage / 4 loads but
   below the headroom floor on this kernel / 5 loads but unmeasured; #16701).
   It prints the processed-insn count, headroom, floor and running kernel on
   every arm and enforces the same 15% floor shimverify enforces on the build
   host, on the kernel that will actually load the object — guest kernels have
   charged the same object 3.8–6.1% more (#15645, #15854). There is no
   ambient guest-side env-var override: `XPF_SHIM_ALLOW_LOW_HEADROOM=1` is
   strictly a build-time `cmd/shimverify` override and is NOT honoured by
   `xpfd verify-dataplane` (deploy pre-flight still refuses below-floor
   builds with exit 4 while the old dataplane keeps forwarding).
   `test/incus/cluster-setup.sh deploy_vm()`, `test/incus/setup.sh`,
   `pkg/upgrade` (`realSystem.VerifyDataplane` and
   `realKernelSystem.VerifyDataplane`), and the bake/validation scripts all
   invoke `xpfd verify-dataplane` without `--boot` BEFORE stopping the old
   daemon or promoting a candidate kernel.

   By contrast, every-boot `ExecStartPre` in the packaged `xpfd.service`
   (`debian/rules`) and in the version-pinning drop-in (`pkg/upgrade/flip.go`,
   `10-xpf-version.conf`, gated on `verify-dataplane-boot=1` from
   `--capability-check` so rollbacks to pre-#19418 binaries keep bare
   `verify-dataplane`, paired with `debian/xpf.postinst`'s pre-cutover
   compatibility pin for stage-only upgrades over freshly-seeded pre-#19418
   binaries) invokes `xpfd verify-dataplane --boot` (#19418).
   Under `--boot`, kernel verifier REJECT (exit 3) and hard errors such as
   live-pin ABI mismatches or unreadable objects (exit 1) STILL fail closed
   and abort start; when the running kernel ACCEPTS the shim but headroom is
   below 15% or unmeasured (exits 4/5 in deploy mode), `--boot` emits a loud
   `WARNING ALARM` diagnostic on stderr (preserving kernel, counts, headroom,
   and floor) and exits 0 so `xpfd.service` starts and opens the early boot
   fences (`xpf_input_barrier` / `xpf_transit_barrier`) instead of wedging
   SSH, management, and HA after a routine kernel update or an explicit
   `XPF_SHIM_ALLOW_LOW_HEADROOM=1` build.

   The shared `validateUserspaceShimSpec` gate this runs also performs
   an **ABI compatibility check** (#5307): it compares the embedded shim's
   `Type`, `KeySize`, `ValueSize`, `MaxEntries`, and `Flags` — the exact
   fields cilium/ebpf's `MapSpec.Compatible` flags with `ErrMapIncompatible`
   at load — against the Go-side expected shapes, and against the RUNNING daemon's live pins (read-only via
   `ebpf.LoadPinnedMap` + shape accessors). The live-pin inventory
   (`userspaceABICheckedPinnedMaps`) is the union of the shim-declared
   PinByName maps (`userspacePinnedShimMaps`) and Go-created/replaced shared
   maps (`userspaceShimSharedMapSpecs`), minus only maps rebuilt before the
   new dataplane is activated. Before #5484 it covered only the PinByName
   group, so state-bearing shared maps the shim does NOT declare —
   `sessions_v6`, and the HA / per-CPU maps (`rg_active`,
   `ha_watchdog`, `session_id_gen`, the `*_counters`) — were never
   pre-flighted; an incompatible live pin passed a green pre-flight and then
   failed `ErrMapIncompatible` in `loadUserspaceShimSharedMaps` AFTER the old
   daemon was stopped, stranding the node.

   The excluded maps contain only disposable counters or configuration-derived
   classifier rows. Their live ABI is deliberately skipped in pre-flight; the
   loader reconciles incompatible pins after the old daemon stops and before
   collection load.
   This includes the `userspace_ingress_domains_vlan` map (#14842) and, for
   #17996, `userspace_wg_ingress_zones`, `userspace_wg_zone_admission`, and
   `userspace_land_screen`: the Rust ABI
   widens ingress values and admission zone IDs from u16 to u32, and widens the
   land-screen key from u16 to u32. These rows are rebuilt from the current
   snapshot. State-bearing maps remain ABI-checked and are never reset. A map
   with no pin yet (fresh node / first load) skips the live-pin arm; only the
   expected-value checks apply, so a clean node never false-fails.

   **Remediation message split (#5363):** the two ABI arms print
   *different* operator guidance because they diagnose different faults.
   An **embedded-vs-Go-SSOT drift** (`validateUserspaceShimSpecWith`
   expected-shape arms + the `userspace_bindings`/`userspace_ingress_ifaces`
   drift errors; the per-map `validateSharedMapExpectedABI` went with the
   DNAT steering tables it checked, #17229/#19151) means
   the embedded shim binary drifted from its Go-side source contract, so
   it prints `userspaceShimGenerateRemediation` — "Re-run `make
   generate-userspace-xdp`." A **live-pin mismatch**
   (`validateUserspaceShimLivePins`) is the OPPOSITE situation: it compares
   this build's embedded shim against the RUNNING (old) daemon's pinned
   map, so the pin is ALWAYS the stale side. The embedded shim is the
   intended, un-broken target, so `make generate` is the WRONG action;
   instead it prints `userspaceShimStalePinRemediation`, which directs the
   operator to unlink the ONE named pin
   (`docs/operations/userspace-shim-pin-recovery.md`) and then start xpfd. A
   rolling deploy cannot cross a genuine shim-map ABI change while the old
   pin is still present, because the new map can only be pinned after the
   stale one is released.

   **Never hand-compute a session-value byte offset (#6816).** The shared
   conntrack value's Go mirror (`bpfSessionValue`, `bpf_session_value.go`)
   carries THREE explicit padding gaps (#6082) and a `Flags` field that has
   been a `uint16` since #5460. A consumer that decodes a field out of a raw
   `[]byte` map read by adding up the field widths gets a number that is
   wrong by however much padding it skipped — and it stays wrong silently,
   because the read succeeds and returns a plausible integer.
   `pkg/dataplane/userspace`'s initial-control cleanup did exactly that: it
   read bytes `[16:24]` as `Created`, justified by an in-comment sum
   `State(1)+Flags(1)+TCPState(1)+IsReverse(1)+AppTimeout(4)+SessionID(8)=16`.
   `SessionID` is at 16 and `Created` at 24, so on every ctrl enable the
   keep-or-delete decision for synced sessions was made by comparing a
   SESSION ID against a seconds-since-boot cutoff.
   `SessionValueCreatedOffset` / `SessionValueSessionIDOffset` are exported
   from `bpf_session_value.go`, derived with `unsafe.Offsetof`, and are the
   only supported way to reach those fields from a raw value. A derived
   offset cannot disagree with the layout; a literal can, and this one did
   for as long as it took two ABI changes to move the field out from under
   it. Guarded by `session_value_offsets_6816_test.go`, which pins the
   defect's mechanism as well as the fix.

   **Never delete the key a map walk just returned, then ask for the key
   after it (#18696).** The kernel hash map's `get_next_key`
   (`htab_map_get_next_key`) looks its argument up first. For a key that is
   no longer in the map, it falls back to `find_first_elem`, a scan from
   bucket 0. A "NextKey, Delete, NextKey(deleted key)" loop therefore
   rescans the map from the start on every row, which is quadratic. The
   spawn-time steering clear (`clearStaleSteeringRows`) did this on the
   8,388,608-bucket `userspace_sessions` map. It took 225 s for 50,002 rows
   at a helper respawn, with transit dead and the node still primary. The
   ctrl-enable conntrack flush and the helper's own conntrack clear
   (`clear_bpf_conntrack_maps`) had the same shape.
   - **Delete while walking** through `walkDeleteBPFKeys`
     (`pkg/dataplane/userspace/bpf_map_walk.go`, Go) or
     `delete_all_map_keys` (`userspace-dp/src/afxdp/bpf_map/mod.rs`,
     Rust). Both read the next key while the current one still exists, so
     a walk is O(buckets + rows).
   - **Collecting keys, then deleting after the loop,** as the `pkg/dataplane`
     stale-entry sweeps do, is also fine.
   - **Guard:** `TestNoDeleteDuringBPFMapWalk18696`
     (`bpf_map_walk_census_18696_test.go`) refuses any other loop in `pkg/`
     that deletes from the map it is walking. A walk is a `NextKey*` or
     iterator call in the loop's init, condition, post or body, or a range
     over `Keys`/`All`/`Values`/`Iterate`. A delete is a `Delete` or
     `BatchDelete` on the same receiver, or a direct call to a same-package
     function that deletes through the parameter the walked map is passed in.
     It is a syntactic scan, and its doc comment lists what it cannot see
     (methods, closures, aliases, other packages).
   - **Rust:** the helper has no such guard. Its #18696 census was by hand:
     every `bpf_map_get_next_key` and `bpf_map_delete_elem` site in
     `userspace-dp`.

   **Whether a restart releases the pin is MODE-DEPENDENT**, and this text
   has been wrong in both directions (#6928). It first said "a reload"
   releases it — nothing does. It then said restarting NEVER releases it and
   only `xpfd cleanup` does — also false. A bpffs pin outlives the process
   that created it, so releasing it means UNLINKING it, which is `Cleanup()`
   in `loader.go` doing `os.RemoveAll(bpfPinPath)`. `Cleanup()` has TWO
   production callers: the `xpfd cleanup` subcommand (`cmd/xpfd/cleanup.go`)
   **and** `Manager.Teardown`. `daemon_run_shutdown.go` calls `Teardown` on
   every NON-hitless shutdown ("HA shutdown: tearing down BPF state"), so on
   that path the pins are already gone and a plain restart suffices. Only a
   HITLESS shutdown takes `Manager.Close`, which preserves the pins
   deliberately — that is the path where a restart hits the identical
   refusal, mid-upgrade, with the dataplane down.

   `xpfd cleanup` also clears it, but it is a much broader hammer: it
   removes EVERY pinned dataplane map (sessions, DNAT, all compatibility
   state) and clears the FRR managed routes. Name the targeted unlink first.
   `TestCleanupProductionCallersMatchRemediation_6928` binds the reference set
   this paragraph describes, so it cannot drift again without a red test. Since
   #6743 `Manager.Teardown` reaches `Cleanup` INDIRECTLY, through the
   `teardownCleanupFn` seam var, so that test reports the var rather than
   `Teardown` and `TestTeardownInvokesTheCleanupSeam_6928` binds the half a
   function-value reference cannot: that Teardown still invokes it.

   **CPUMAP MaxEntries is CPU-sized, not a stale-pin signal (#5364):**
   `userspace_cpumap` is a `BPF_MAP_TYPE_CPUMAP`. The shim declares it as
   `CpuMap::with_max_entries(256, 0)` — a template MAX — but cilium/ebpf's
   `MapSpec.fixupMagicFields` clamps a CPUMAP's `MaxEntries` to
   `nr_possible_cpus` before it creates OR ABI-compares the map, so a fresh
   daemon ALWAYS pins it at `nr_possible_cpus` (16 on the loss VMs), never
   256. Because `MapSpec.Compatible` (the exact `ErrMapIncompatible` check
   this pre-flight predicts) runs the identical clamp, the real PinByName
   load compares `nr_possible_cpus == nr_possible_cpus` and succeeds. The
   pre-flight therefore resolves the reference `MaxEntries` through
   `livePinRefABI`, which applies the same clamp for a CPUMAP — so the old
   "`cpumap=16` pin vs embedded `cpumap=256` shim" diff (mischaracterized as
   a stale 16→256 ABI bump, which false-rejected EVERY rolling
   cluster-deploy) is no longer produced. The relaxation is scoped to the
   `MaxEntries` axis of the CPUMAP only: no other ABI-checked shim map is
   CPU-count-sized (per-CPU ARRAY/HASH maps keep their declared `MaxEntries`
   and replicate the VALUE per-CPU; XskMap keeps its declared size), so every
   other map keeps a strict `MaxEntries` check, and a genuine cpumap
   Type/KeySize/ValueSize/Flags break still yields the stale-pin
   remediation (`userspaceShimStalePinRemediation`). Since #6928 that
   constant is the TARGETED single-pin unlink plus a mode-dependent note
   on restart — NOT a "full reload". Nothing in the product reloads a
   bpffs pin: a pin outlives the process that made it, so "full-reload"
   was only ever a label for the constant, never an instruction an
   operator could follow.

   **Residual (documented, not caught here):** a *same-size* Go/Rust
   value **field reorder** — identical `KeySize`/`ValueSize`/`Type`/
   `Flags` but a different field layout — is invisible to this
   spec-level ABI comparison (and to `ErrMapIncompatible` itself). That
   class stays covered by the build-time kernel-verifier gate above +
   the cross-language struct-parity tests (`bpf/headers/*.h` vs the Go
   mirrors and the userspace-dp parity tests), NOT the deploy
   pre-flight.
4. **Tests** — root-gated `TestVerifyEmbeddedUserspaceShim` catches a
   bad tracked artifact in privileged `make test`;
   `TestVerifyUserspaceShimShrinkEquivalence` proves the verify-only
   hash-map MaxEntries shrink (memory hygiene for live-node
   pre-flights) never changes the verifier verdict, using the
   preserved incident object in `testdata/`. The #5364 cpumap
   CPU-count-clamp handling is covered by
   `TestCPUMapLivePinPossibleCPUAccepted` (a CPU-sized cpumap live pin is
   accepted, not false-rejected), `TestCPUMapLivePinGenuineBreakStillRejected`
   (a genuine cpumap ValueSize break is still rejected), and
   `TestNonCPUMapMaxEntriesStillStrict` (no other map's MaxEntries check is
   weakened).
5. **Source→object freshness gate (#4977)** — the four layers above bind
   the *toolchain* and the object's *verifier behavior*, but none proves
   the git-tracked `.o` corresponds to CURRENT `userspace-xdp/**` source.
   Because `make build` never runs `make generate` and `make test` never
   rebuilds the shim, a logic-only edit to the Rust source (a
   packet-steering or security fix) that is not followed by `make
   generate` + committing the regenerated `.o` would ship the STALE
   object while source review and `make test` stay green. The gate closes
   that gap:
   - `pkg/dataplane/userspace_xdp_manifest.json` records a SHA-256 of the
     tracked object AND of every freshness-relevant build input — every
     `userspace-xdp/src/**/*.rs`, `Cargo.toml`, `Cargo.lock`,
     `rust-toolchain.toml`, BOTH the crate-local `userspace-xdp/.cargo/
     config.toml` and the repo-root `.cargo/config.toml` (cargo loads
     ancestor configs, so a root-level BPF-target rustflags edit could
     change the object), `bpf/headers/xpf_common.h` (its `MAX_INTERFACES`
     `#define` is awk-extracted by the recipe and sizes the shim binding
     array + maps), and the `build-userspace-xdp.sh` recipe itself (it
     embeds the bpf-linker pin). The header is hashed directly so the gate
     is fail-CLOSED: the header->Go max_entries parity canary
     (`TestMaxInterfacesMatchesCHeader`) `t.Skip`s when the header is
     absent, so leaning on it alone left a hole. It deliberately EXCLUDES
     only cargo's `target/` (build artifacts) and `.gitignore`.
   - `build-userspace-xdp.sh` regenerates the manifest (via
     `cmd/shim-manifest` → `dataplane.WriteUserspaceXDPManifest`)
     immediately after the verifier-gated install, so the manifest stays
     in LOCKSTEP with the object it describes and can never record a
     source hash newer than the object that source produced.
   - The separate `userspace_xdp_gate_verdict.json` attests both the object
     hash and canonical digest of those build inputs. The build recipe
     captures the digest before compiling and passes it to `shimverify`;
     manifest regeneration copies it only when both hashes match. Thus
     running `cmd/shim-manifest` alone cannot refresh trust in a stale object.
   - `TestUserspaceXDPShimObjectMatchesSourceManifest` (a plain, non-root
     `make test` test) recomputes the manifest from the working tree and
     fails when it drifts — editing a shim source, adding a new `.rs`
     module, or swapping the `.o` without `make generate` all go RED with
     a message pointing back to `make generate`.
     `TestUserspaceXDPManifestCoversTrackedShimInputs` additionally guards
     the input SET so a manifest hand-edit cannot drop or invent entries.
6. **Verifier-headroom tripwire (#4555)** — every layer above is BINARY:
   the object loads or it does not. That is exactly how the shim came to
   sit at 990,796 of 1,000,000 processed insns (0.92% headroom) with all
   five gates green, until a routine change to the IPv6 extension-header
   walk hit the 1M wall and had to be redesigned around the budget. So
   `shimverify` now also reads the verifier's own accounting
   (`LogLevelStats` → `processed N insns (limit M)`) and refuses a
   candidate that LOADS but leaves less than
   `UserspaceShimMinVerifierHeadroomPct` (3%) unused.
   - **Exit codes**: `0` PASS (measured, above the floor), `3` verifier
     REJECT, `4` loads but below the floor, `5` loads but headroom could
     NOT be measured, `6` loads and INSTALLS with the gate overridden,
     `2` usage, `1` other. The recipe has an arm for each. An overridden
     run gets its own code rather than `0`, so a non-interactive caller
     can tell "measured and comfortably clear" from "we could not check,
     and someone had the variable exported" without parsing stderr.
   - **Unmeasurable is a failure, deliberately.** If the running kernel's
     log carries no recognisable stats line the floor cannot be applied,
     and passing there would switch the gate off at the one moment
     headroom is unknown — reproducing the blind spot it exists to close.
   - **Override**: `XPF_SHIM_ALLOW_LOW_HEADROOM=1` covers both refusals,
     mirroring `XPF_SHIM_ALLOW_UNPINNED_INSTALL`. It is threaded through
     the `sudo` hop explicitly (sudo scrubs the environment, so it would
     otherwise be a silent no-op). Consuming it prints a loud banner
     naming the object and the reason; a run that did NOT need it but has
     it set prints a staleness note, because the variable lives in the
     ambient environment and a value exported once would otherwise
     disarm the gate forever.
   - **Durable gate verdict (#10909)**: Every successful install writes
     `pkg/dataplane/userspace_xdp_gate_verdict.json` with the UTC verification
     time, PASS/OVERRIDDEN verdict, consumed-override bit, reason, measurement
     status and verifier stats, plus the candidate object's SHA-256. This
     run-specific record stays separate from the deterministic source-freshness
     manifest. The `retain-shim-gate-verdict.yml` release-published workflow
     validates the sidecar against the tagged object and attaches it to the
     GitHub Release; missing or mismatched provenance fails closed. GitHub
     retains the asset with its release until that release is deleted.
   - 3% is a tripwire, not a performance target: it says "the next change
     here will not fit" while there is still room to plan. The comparison
     is `<`, so an object leaving EXACTLY 3.00% passes;
     `TestShimverifyDecision` carries a `970000/1000000` fixture, the only
     one that distinguishes `<` from `<=`.
   - **The banner reports SLACK, not just headroom (#6884), and the two are
     not the same question.** Headroom is "how close to the 1M wall". Slack
     is "how much can still land before the tripwire fires" — the quantity
     this floor's *sensitivity* rests on. They diverge as the object
     improves, and the divergence is silent, because a rising headroom is
     indistinguishable from a healthy object, which is exactly what it is.
     The floor was chosen against a 5.3% object; #6676 then freed ~193k
     insns and the object reached **21.58% (784,175/1,000,000)**, at which
     point the unchanged 3% admitted ~186k more insns — one to two whole
     extension-header iterations at 87k–106k each — with the gate green and
     nothing said. `SlackToFloorInsns` is derived from the enforced constant
     (never a copy of its value) and printed on every build, so a
     recalibration this large is visible when it happens rather than found
     by archaeology. **#6884 raised the floor 3% -> 15% on that basis**, and
     15% is deliberately not the mathematical minimum: 12.88% is where the
     admitted delta equals one structural change exactly, and a threshold on
     its own boundary holds for an 87,000-insn change and fails for an 88,000
     one. The 2.1 points above it are margin, and they are a JUDGEMENT — the
     21.58% headroom is measured, the 87,000-insn structural-change cost is
     chosen, and the second is the one to revisit. **That 21.58% was measured at
     `268346838`** and is dated deliberately (#8241): the object has since moved
     to 801,448 / 19.86% (`eaf589bac`), and this derivation is not re-run against
     it. It records which inputs the judgement was made from -- renumbering it
     would re-derive the judgement, which is what the sentence above separates.
   - **The build now checks that the floor still satisfies its own property
     (#6884).** Nothing did before, and nothing could: "does it fire before the
     next structural change" is a fact about the RELATIONSHIP between the floor
     and the current object, and that moves whenever the object does. A test
     cannot own it without pinning the object size — the hand-maintained live
     number this issue removed. `cmd/shimverify` compares slack against
     `UserspaceShimStructuralChangeInsns` on every PASSING build and prints a
     NOTE (not a refusal) when the property has broken. Silent while it holds:
     at 15% the slack is 65,825 against a cost of 87,000. **General form: a
     threshold whose sensitivity is defined relative to a moving value needs a
     check on the relationship, not on the value.**
   - **Processed-insn counts DO vary by kernel — corrected (#16701).**
     The #6884 measurement below was real but narrow: the byte-identical
     tracked object (md5 `8799db9d…`) verified at **784,175 on both
     `7.0.13+deb14-amd64` and `7.0.0-rc7+`** — zero difference across
     that pair. It does NOT generalise. Repo records since then show
     the loss-cluster guest kernels charging the same object materially
     more: #15645 measured 977,241 on guest 7.0.0 against 920,733 on
     the build host (+6.1%; guest headroom 2.28% vs host 7.93%), and
     `docs/log/15854.md` records 963,340 on host 7.2.8 against a guest
     7.0.0 REJECT at the 1M cap (≥+3.8%). A host-measured headroom
     therefore overstates guest headroom by roughly that spread — the
     recorded 14.34% was roughly 9% on the deployment kernel — and
     twice a passing/overridden host verdict hid a guest REJECT until
     deploy pre-flight refused it (#15645, #15854). Every measurement
     now NAMES its kernel. The gate verdict (schema 3) records
     `provenance.kernel_release` (`uname -r` of the measuring kernel).
     Release retention (`scripts/dist/retain_shim_verdict.py`) validates
     the object SHA-256, freshness-manifest `build_digest`, toolchain/codegen
     pins, non-empty `provenance.kernel_release`, and verifier stats
     without comparing against an unrelated `ubuntu-latest` upload runner's
     `uname -r` (#20208; callers on a measuring host may still opt into exact
     kernel matching with `--expected-kernel` / `--match-running-kernel`).
     The freshness manifest's `build_digest`
     establishes source/object freshness and remains kernel-independent;
     it does not claim that the recorded headroom applies to the current
     kernel. The shimverify banner prints the measurement kernel, and
     `xpfd verify-dataplane` (deploy/upgrade/bake pre-flight, without `--boot`)
     independently measures/prints count and headroom on the RUNNING kernel and
     enforces the same 15% floor there (exit 4 below floor, 5 unmeasured; no
     ambient env-var override). Every-boot `ExecStartPre` invokes
     `xpfd verify-dataplane --boot` (#19418), which still fails closed on
     kernel REJECT (exit 3) and hard errors (exit 1) while warning loudly and
     exiting 0 on kernel-accepted below-floor/unmeasured shims so boot fences
     open.
     The floor's early warning thus fires on the kernel that will
     actually load the object, not only on the build host. Still true
     from #6884: the 947,188 figure in
     `verify_userspace_shim_headroom_test.go` is an older, larger
     object on the same kernel line, and the three counts 990,796 →
     947,188 → 784,175 are a time series of the object shrinking —
     neither is, by itself, kernel-spread evidence; the spread
     evidence is the paired host/guest records above.
   - **The decision lives in ONE place.** `decide()` maps
     `(stats, override)` to the verdict, and `run()` only PRESENTS it —
     `main()` is `os.Exit(run(...))` and nothing else. Before that, `main`
     called `decide` and then independently REPEATED both predicates
     (`!stats.Measured()`, `headroom < floor`) to pick its branch and its
     `os.Exit`, so the unit-tested function was not the shipped gate:
     rewriting main's low-headroom predicate to `if false` left `go build`,
     `go vet` and the whole `cmd/shimverify` suite GREEN while a
     990796/1000000 object printed `LOW-HEADROOM ... headroom 0.92%` and
     exited **0**, which the recipe's `0) ;;` arm installs. `run` takes
     argv, both streams, the environment and the verifier as parameters, so
     `TestShimverifyRun` asserts the real exit status for every arm without
     a kernel, root, or an object.
   - **The recipe is matched as CODE, not as text.**
     `TestBuildRecipeHandlesShimverifyExitCodes` reads
     `build-userspace-xdp.sh` through a comment-stripping filter and
     requires the verifier invocation at the START of a code line, in BOTH
     branches of `run_verifier` (root and `sudo`). A plain
     `strings.Contains` was satisfied by the script's own prose: replacing
     the non-root invocation with
     `true # sudo -n env "XPF_SHIM_ALLOW_LOW_HEADROOM=..." ...` left the
     test green while a non-root `make generate` skipped verification
     entirely and installed through the `0)` arm — the unverified-install
     path this section says does not exist. The same filter (Rust flavour)
     backs `TestShimCarriesFragHdrSizeAssertion`, where
     `const _: () = assert!(true); // mem::size_of::<FragHdr>() == 8`
     used to satisfy the check.
     Of the two defences, the ANCHORING is what catches that mutation:
     measured, with the comment filter edited to strip nothing, the
     `true # sudo -n env ...` recipe still reds, because a line beginning
     `true` does not begin `sudo`. The filter's own worth is narrower —
     it stops a WHOLE-LINE comment satisfying a check — and narrower still
     for the plain `XPF_SHIM_ALLOW_LOW_HEADROOM` mention assertion, which
     the continuation lines of the recipe's multi-line `fail "..."`
     diagnostics satisfy (the filter is line-oriented and does not carry
     quote state across newlines). That assertion binds only that the
     override is NAMED somewhere outside a comment; the two start-of-line
     invocation checks are what bind the behaviour.

**Recovery runbook** (symptom: `load Rust xdp_userspace collection:
... BPF program is too large. Processed 1000001 insn`, daemon in
config-only mode):

```
git checkout -- pkg/dataplane/userspace_xdp_bpfel.o
make build
# redeploy; do NOT run make generate until the toolchain matches the pin
```

**Pin-bump procedure**: edit `userspace-xdp/rust-toolchain.toml` (and
`PINNED_BPF_LINKER_VERSION` in `build-userspace-xdp.sh` if bumping the
linker), run `make generate` (the verifier gate must PASS), commit the
regenerated `.o` together with the pin change, and require a clean
`git diff --exit-code pkg/dataplane/userspace_xdp_bpfel.o` after a
pinned re-run (builds are bit-for-bit reproducible for a given pin)
plus a cluster smoke before merge. `make generate` also refreshes
`userspace_xdp_manifest.json` in the same step (the recipe is a hashed
input, so a linker-pin bump moves the manifest too), so commit the
regenerated object and manifest together — the #4977 freshness gate
then stays green.

## Helper process supervision after a post-ready exit (#5838)

`pkg/dataplane/userspace` owns the `xpf-userspace-dp` child process.
Until #5838 it owned only its BIRTH: `ensureProcessLocked` spawned it,
waited for control-socket readiness and returned, and the only
`cmd.Wait()` in the package was created inside `stopLocked` — i.e. only
for an INTENTIONAL stop. A helper that died AFTER reporting ready (OOM,
assert, SIGKILL, panic) was therefore never reaped, and because
`cmd.ProcessState` is not populated until `Wait`, nothing could detect
it either. `m.proc` stayed non-nil, `m.lastStatus` stayed at its
last-good values (the 1 Hz status poll's failure branch only logged),
and the state persisted until some unrelated compile/sync path happened
to call `ensureProcessLocked` — which, on a stable config and a stable
FIB, nothing does.

**This was not a forwarding hole, and the distinction matters.** The XDP
shim is attached by xpfd, not by the helper, and it survives the
helper's death. `userspace-xdp/src/lib.rs` drops transit through THREE
independent degraded-path gates, any one of which is sufficient:

| gate | trigger after a crash |
|---|---|
| binding missing / not `READY` | `drop_degraded_transit` |
| heartbeat missing or STALE | dead helper stops writing `USERSPACE_HEARTBEAT`; stale after `USERSPACE_DEFAULT_HEARTBEAT_TIMEOUT_MS` = 5000 |
| XSK redirect error | the kernel drops the dead socket from `XSKMAP`, so `redirect` fails |

All three `pass_local_control` for proven local/control traffic and
`XDP_DROP` transit, so a crashed node BLACKHOLES rather than routing
unadjudicated packets. That is the safer failure, and it is the same
direction #7189 (#5275) establishes for the never-armed case — but by a
DIFFERENT mechanism: #7189 gates the `ip_forward` sysctls on the arm
state, and a post-arm crash leaves the daemon armed, so those sysctls
stay 1 and the shim's degraded gates are what hold the line.

**What was actually broken is honesty, and that is the HA-relevant
half.** `takeoverReadyLocked` gates on `m.proc == nil` and on
`m.lastStatus`, and after a crash BOTH were stale, so `TakeoverReady()`
returned true — with an empty reason list — for a node whose dataplane
was dead. A chassis-cluster peer consults exactly that before moving an
RG, so a crashed node advertised itself as a valid failover target and
would blackhole every flow handed to it.

`process_supervisor.go` closes that:

- **One waiter per generation.** `startHelperSupervisorLocked` runs at
  the single spawn site and is the only place a waiter is created.
  `stopLocked` now blocks on THAT waiter instead of launching a second
  `cmd.Wait()` (two waiters race, and the loser gets `ECHILD`). The
  waiter closes `exited` BEFORE acquiring `m.mu`, which is what lets
  `stopLocked` wait on it while holding the lock without deadlocking.
- **Generation fencing.** Each spawn allocates a strictly greater
  `procGen`; the waiter and the restart timer both re-check their
  captured generation under `m.mu` before mutating anything, so a stale
  notification from generation N cannot clear or restart generation
  N+1. This single fence also distinguishes an expected exit from a
  crash: an intentional teardown clears `procSup` under `m.mu` before
  releasing it, so a stop is already `procSup != g` by the time the
  waiter can run.
- **Fail closed on an unexpected exit.** Disarm the shim first
  (`disableCtrlBeforeTeardownLocked`, the same #5486 primitive the
  intentional teardown uses, which clears every binding row if the
  disable cannot be verified), then drop `m.proc` and run
  `resetAfterHelperGoneLocked` — shared with `stopLocked` precisely so
  the crash path and the stop path cannot drift about which state a
  departed helper invalidates. `TakeoverReady()` goes false.
- **Bounded restart.** The first unexpected exit of a crash episode is
  retried immediately (#18707); every further exit in the same episode
  backs off exponentially from `helperRestartBackoffBase` to
  `helperRestartBackoffMax` (0, 1s, 2s, ... 60s), re-armed on each
  failure so a helper that cannot start retries forever at a fixed low
  rate instead of fork-storming. The first retry used to wait the 1s base
  as well, and that second was pure outage: the child is already reaped
  and the shim already disarmed when the retry is scheduled, and the
  bring-up readiness gates still run before forwarding is re-armed. The
  immediate retry adds one attempt, not one earlier verdict: the
  cumulative wait before the cap is still 63s (0+1+...+32 instead of
  1+2+...+32). A Compile bring-up failure that re-arms a pending attempt-1
  retry (`rearmHelperRestartLocked`) therefore re-arms it immediately too;
  if that retry fails, it is charged as attempt 2 and waits the base.
  The restart's status loop runs its first reconcile pass at once rather
  than one `statusLoopInterval` later (`ensureStatusLoopFirstPassNowLocked`),
  because that pass is what republishes the snapshot the replacement's
  workers bind from. If the body discards that pass — most often the
  #16653 stale-poll fence, when the daemon's own reaction to the restart
  applies a status while the poll is off-lock — it is retried 100 ms later,
  at most 10 times, instead of a whole tick later; once a pass runs to the
  end the loop is back on its 1 s ticker. The restart calls the ORDINARY
  `ensureProcessLocked` against the CURRENT `m.cfg`, not the dead
  generation's argv, so a config replacement that landed while the
  helper was down is what starts, and the binding / XSK-liveness /
  capability / event-stream readiness gates all still run before
  forwarding is re-armed.

- **Named crash-loop state (#7250, #12159).** `HelperCrashRecord.CrashLooping()`
  is the predicate an operator, health surface, or the daemon's HA gate can
  read as "this helper is not coming back". It is **backoff at the cap** within
  one crash episode, not a lifetime restart count: a quiet interval longer than
  twice the maximum backoff resets the consecutive-attempt count. With the
  shipped 1s base and 60s cap it trips at eight consecutive attempts (seven
  before #18707's immediate first retry; the same 63s of cumulative backoff) and clears
  after more than 120s without another unexpected exit. `HelperSupervisorState`
  treats it as election debt only while the helper is down and the retry is
  still fenced to the current generation; an intentional stop does not resign.
- **HA response (#12159, #18697).** Supervisor death wakes the daemon transit
  gate, which closes while the helper is down even though the xpfd-owned XDP
  shim is still attached. Since #18697 an UNEXPECTED exit (a crash or a #18685
  wedge kill) also installs arm debt (weight 1), so a healthy peer takes the
  data RGs (#12164). The debt is held through the respawn and clears only when
  the new helper has reported `ForwardingArmed` and then looked healthy for
  `helperWedgeClearAfter` (5 s). Before #18697 a single restart kept weight 255
  on the premise that it is short. On tcp one post-kill restart took 227 s with
  node0 primary and transit dead (#18696). An intentional stop or respawn (a
  plan-key change, an operator stop) keeps the F2 pass-through while the
  stop-to-respawn succeeds: it neither installs nor wipes arm debt, so a
  healthy config commit does not move the RGs.
- **Failed bring-up after an intentional stop (#19267).** If an intentional
  restart stops a running helper (`syncSnapshotLocked` binding-plan mismatch,
  `stopForNewGenerationLocked` in `applyCompiledSnapshot`, or replacement
  restart inside `ensureProcessLocked`) and replacement bring-up fails with
  `m.proc == nil`, the node no longer sits helper-down on the F2 pass-through
  with no retry owner:
  - `armBringUpRetryLocked` immediately sets the lock-free
    `helperDownBringUpFailed` latch (no #18791 restart grace: bring-up already
    failed) so `HelperElectionNotReady()`, `HelperElectionReason()`, and
    `HelperControlUnresponsive()` report not-ready/unresponsive at once,
    waking the daemon transit gate to install arm debt (weight 1) and enabling
    VIP-first HA demotion;
  - a bounded-backoff supervisor retry (`helperBringUpRetryDelay`:
    `helperRestartBackoffBase` doubling up to `helperRestartBackoffMax`, fenced
    on `m.procGen`) automatically retries bring-up against current `m.cfg` and
    resumes `statusLoop` immediately (`ensureStatusLoopFirstPassNowLocked`) on
    recovery, preserving `#18394` crash-exit accounting (`HelperCrashExitCount`
    and `HelperCrashRecord.LastExitWasCrash` stay untouched);
  - once repeated bring-up retries saturate `helperRestartBackoffMax`,
    `HelperSupervisorState()` reports `(running=false, crashLooping=true)` so
    even a non-preempt HA incumbent resigns its data RGs (RG0 excluded);
  - on recovery, the replacement inherits the not-ready verdict through
    `handOffExitVerdictLocked` until `noteHelperForwardingReady` proves
    `ctrl=1`, XSK liveness, and BPF-ready bindings and healthy hysteresis
    clears it. Internal restart stops (`stopForRestartLocked`, used by
    `stopForNewGenerationLocked` and `syncSnapshotLocked`) preserve an open
    bring-up debt episode across a subsequent restart of an unarmed
    replacement; failed `ensureProcessLocked` bring-ups restore `m.cfg` and
    failed `applyCompiledSnapshot` restarts mark `bringUpBootstrapMapsDirty`
    so `retryHelperBringUp` reprograms bootstrap maps to match
    `(m.lastSnapshot, m.cfg)` before spawning; only terminal teardowns
    (`Close`, `Teardown`, `StopHelperForReset`, `stopLocked`) cancel the retry
    timer and clear the bring-up debt cleanly.
- **Restart grace on the exit debt (#18791).** The exit raises debt at the end
  of `helperExitGrace` (2.5 s) if the replacement has not become
  forwarding-ready by then. Readiness requires `ForwardingArmed`, successful
  application of `ctrl=1`, proven XSK liveness, and every addressable binding
  BPF READY.
  - **Why:** with the #18717 zero-delay restart a crashed helper recovers
    locally (first forwarded ping 1.58-1.77 s after SIGKILL, 7 samples on
    udp, `docs/log/18707.md`). That is FASTER than the RG move the immediate
    debt caused: 1.8-2.9 s of loss, with the debt held about 0.09 s after the
    exit.
  - **The grace value:** the exit is observed about 0.5 s after the SIGKILL,
    so the replacement became forwarding-ready within about 1.3 s of where the
    grace is measured from. 2.5 s gives about 1.9x headroom for a loaded host;
    with 2 s, a restart slowed by load would both pay the grace and move.
  - **Inside the grace:** the node keeps the RGs at full weight; the transit
    gate sees the F2 pass-through.
    - A replacement that becomes forwarding-ready inside it ends the episode
      with no debt and no move, and logs `helper recovered locally within the
      restart grace ... no failover`.
    - Without forwarding readiness, the debt is raised at the deadline and
      logs `helper not forwarding-ready within the restart grace ... raising
      election debt`. From then the clear-after-forwarding-ready-and-healthy
      rule above applies.
    - The deadline wakes the transit gate through the supervisor observer, so
      the move starts at the deadline and not at the next 1 s tick.
    - **Deadline responsiveness:** `HelperSupervisorState` reads one
      generation-fenced atomic snapshot, published at spawn before the
      readiness wait. The transit gate never waits on `Manager.mu`, which
      startup holds while it polls for a non-serving helper.
  - **No grace (debt at once):**
    - a second unexpected exit while the first episode is open (the
      replacement died before becoming forwarding-ready);
    - an exit within `helperExitCrashLoopWindow` (30 s) of the previous one;
    - the exit of a generation the wedge verdict had already raised (the
      wedge kill).
  - **The wedge verdict (#18685) is unchanged,** inside the grace too.
  - **Cost:** a helper that is truly dead or slow to become forwarding-ready
    keeps its traffic black-holed on this node for up to 2.5 s longer than
    before, and only then does the RG move begin.
  - **Hand-off:** the exit flag is read and inherited by the new generation's
    tracker. It remains set through spawn and is cleared only after an armed
    status successfully applies `ctrl.Enabled=1`, XSK liveness is proven, and
    every addressable binding is BPF READY, closing the ready and demotion
    windows.
  - **Late forwarding readiness:** a first applied forwarding-ready state
    after the deadline does not erase the episode. It raises debt, which then
    clears only through the existing forwarding-ready-and-healthy hysteresis.
  - **Clock:** grace and crash-loop deadlines retain Go's monotonic `time.Time`
    readings, so a wall-clock step cannot extend or shorten either interval.
  - **During the grace and until forwarding-ready, VIP-first demotion applies:**
    it keys on `HelperExitedUnexpectedly` separately from control-socket
    responsiveness, so an answering but unarmed, ctrl-disabled, XSK-unproven,
    or registered-but-unbound replacement is not mistaken for ready.
  - A replacement that never answers or becomes forwarding-ready and is stopped
    by readiness timeout retains the original exit flag, so debt still rises
    at the grace deadline.
  - **Cells:** `TestExitGraceNeedsAppliedForwardingReadyFold18794` proves
    disabled ctrl retains debt and a fully ready applied status closes grace;
    `TestExitGraceRequiresBoundAndProvenXSKFold18794` proves an unbound
    registered binding cannot close grace even when ctrl=1 starts the probe;
    `TestExitGraceRequiresProvenXSKFold18794` proves BPF READY and probe ctrl
    still cannot close grace without XSK liveness proof;
    `TestTransitGateReadsGraceDebtWhileManagerMutexHeldFold18794` pins deadline
    debt while readiness holds `Manager.mu`; `helper_exit_grace_18791_test.go`
    also covers the userspace/daemon cells, and
    `pkg/cluster/exit_grace_election_18791_test.go` covers election behavior.
  When restart backoff reaches its cap, a dedicated full-cost monitor debt
  takes a DATA RG's local weight to 0 so even a non-preempt incumbent yields.
  RG0 is excluded: it is the config-authority group with no data VIP, and
  assigning it full debt would trigger the read-only lock and pending-commit
  auto-confirm on demotion. That can lock a lone node with no owner anywhere.
  RG0 stays primary and writable so an operator can repair the loop in-band;
  data RGs still resign.
  A landed supervisor retry clears live HA debt while its episode remains
  visible until the quiet window expires; ordinary Compile recovery closes the
  episode immediately.
- **Operator surface (#7250).** `show chassis forwarding` renders the
  crash block, via `pkg/fwdstatus` so the in-process CLI and the remote
  `cli` binary share one implementation. It was chosen over the other
  candidates because it is the surface that owns the `State` row, and
  during a crash loop `State  Unknown` was the *only* thing an operator
  saw — `resetAfterHelperGoneLocked` clears the cached `ProcessStatus`,
  so every other surface degrades to a generic "unavailable" and none of
  them can separate "crashed and retrying" from "never started" from
  "intentionally stopped".

  Three properties of that render are load-bearing:

  - It is **silent when there is nothing to report**. Ordinary Compile
    recovery ends the current episode and journals it. A supervisor retry
    instead retains the open episode record and marks the helper as running;
    the headline says "recovered — running after a crash" until the episode
    closes at the quiet-window or Compile boundary. The existing periodic
    status loop journals and clears it after quiet expiry even if no later
    crash occurs; a new exit that observes expiry first closes the prior
    episode before counting the next. The journal uses the actual readiness
    time and needs no extra timer. The surface reports the current open episode,
    while #8397 history remains available separately.
  - `ForwardingStatus.HelperCrashKnown` gates every field, and is **not**
    redundant with `LastExitWasCrash`. A zero `HelperCrashRecord` is
    byte-identical to a healthy one, and `ExitCode: 0` satisfies the
    `ExitCode >= 0` discriminator, so a renderer keyed on the record
    alone prints "exit code 0" for a helper that never crashed. Same
    discipline as `BufferKnown` beside `BufferPercent`.
  - The headline has **five named states**: four combinations of
  (`RestartPending` x `CrashLooping()`), plus a recovered-running state.
  The recovered state is checked first so a live retry is never rendered as
  stopped. For the other four states, `RestartPending` picks the headline.
  `CrashLooping()` can remain true after an intentional stop — `LastExitWasCrash`
  and `Restarts` remain in the episode record — so the stopped helper is
  headlined **"stopped — after a crash loop"** with loop history as subordinate
  detail. An operator reads the first line and acts on it, and "CRASH LOOPING"
  on a stopped helper sends them hunting a crash that is not currently
  happening. Same shape as `firewallEffectiveLiveness`, whose third arm carries
  an explicit reason rather than a flag.
  - The crash-loop **reason** is **derived, not stored**.
    `CrashLooping()` is
    `LastExitWasCrash && helperRestartDelay(Restarts) >= helperRestartBackoffMax`,
    so the reason is fully determined by the restart count plus the
    schedule reaching its ceiling, and is rendered as
    "restart backoff reached its maximum after N restarts". A reason
    computed from visible inputs cannot drift from the predicate it
    explains, which a string captured at decision time can.

**#5838's acceptance bullet is now closed (#7967).** The crash-loop *reason* is
satisfied by derivation (above), and the **last-restart timestamp** is backed by
`HelperCrashRecord.LastRestartAttempt`, set where the attempt is made in
`restartHelperAfterCrash` and rendered as `Helper last restart attempt`.

The record describes the current open crash episode. A supervisor retry that
proves READY keeps that episode open until its quiet-window boundary; an
ordinary generation-advancing Compile closes it immediately. At that boundary
the episode-scoped fields, including `LastRestartAttempt`, are cleared
together, and the completed episode is added to the bounded history ring.

History across episodes is available independently of the live record:
`HelperCrashHistory` returns the retained completed episodes and their
unbounded episode total. The `xpf_dataplane_helper_crash_episodes_total`
Prometheus counter instead increments when a helper that reached readiness
exits unexpectedly, so a sustained crash loop remains visible even when no
quiet window completes an episode. Pre-readiness failures are excluded; their
failed restart attempts remain represented in the helper's restart state.
These are separate operator views: the ring provides recent episode details;
the counter provides the monotonic alert signal.

### A helper that answers nothing, or stops forwarding, is demoted and then restarted (#9651, #18685)

The supervisor above acts on an EXIT, and a wedged helper does not exit. Since
#9172 (V031) the helper's control-socket accept loop retries resource errors,
so transient fd or memory pressure no longer drops forwarding. A genuine
descriptor leak at `RLIMIT_NOFILE`, or a lock-order deadlock in the workers
(#18658), therefore leaves the helper alive with a dataplane that forwards
nothing.

#9651 counted 30 consecutive unanswered STATUS polls, assuming one a second.
They do not arrive once a second when it matters. Every control round trip
serialises on `controlReqMu` with at least a 3 s deadline, and when the helper
stops answering, each queued caller burns its deadline before the status poll
gets a turn. On loss (#18658) polls landed about every 90 s: 26 failures in 37
minutes, no kill, node still primary. `helper_liveness_18685.go` replaces the
count with time and adds a worker-progress input:

- **Evidence.**
  - Every control round trip of every verb is recorded at the single site
    `requestDetailedAtSocket`.
  - An answer or an in-band refusal clears the silence.
  - An undecodable or over-cap reply (#18293) neither advances nor clears it.
  - A deadline, an EOF (even after a partial prefix), or any other failure
    without a reply is silence.
  - The silence starts at the START of the first silent round trip after the
    last answer, measured after `controlReqMu`, so queueing behind other
    callers is never charged to the helper.
  - Each answered status also carries the workers' heartbeats.
- **Suspected (cheap, reversible).** The verdict is raised by either of:
  - a worker whose heartbeat is at least `helperWorkerFrozenAfter` (10 s)
    OLD at an answered status (status time minus heartbeat, the quantity
    `fwdstatus.heartbeatsHealthy` reads from the same field), on
    `helperWorkerFrozenStatuses` (2) consecutive statuses, while forwarding
    is armed. This is the primary input. On tcp the #18655 busy convoy aged
    heartbeats to 16-22 s while the control thread answered in about 2 ms and
    transit was dead.
    - The verdict is judged by AGE, not by whether the value changed. The
      helper re-derives every heartbeat on every status call from two fresh
      clock reads (`coordinator/status.rs` `worker_heartbeats`), so a frozen
      worker's heartbeat still wobbles by microseconds from poll to poll, and
      change detection never fires (#18704 review).
  - two silent round trips spanning `helperWedgeDemoteSpan` (5 s).

  The daemon's transit gate reads it lock-free (`HelperElectionNotReady`) and
  installs arm debt, so the data RGs yield to a healthy peer. It clears after
  `helperWedgeClearAfter` (5 s) and `helperWedgeClearTrips` (3) answers of
  healthy behaviour, so a helper that answers every other request cannot flap
  the RGs. Freeze is judged against the time of the latest answered status,
  never the wall clock, so a RETH MAC link cycle (no polls, parked workers)
  never ages a worker into frozen.
- **Kill (irreversible).** The kill fires on either of:
  - `helperWedgeMinSpan` (30 s) of silence across at least two round trips;
  - a worker frozen for `helperWorkerFrozenKillAfter` (2 min), which is
    several times the longest convoy measured.

  It waits out `helperWedgeRGGrace` (10 s) after an `update_ha_state`. A
  per-generation watchdog goroutine checks once a second and SIGKILLs the
  generation's own process handle. It takes neither `m.mu` nor `controlReqMu`,
  because callers hold `m.mu` across round trips. The status loop asks the
  same tracker as a second path; a generation is killed at most once. Recovery
  belongs to the supervisor, and the next generation inherits the not-ready
  verdict until it arms (#18697 above).
- **Heartbeat reference time.** Ages are measured against the moment the
  status round trip RETURNED, taken before the status loop re-acquires
  `m.mu`. Waiting on `m.mu` after a healthy reply is therefore never charged
  to the workers (#18704 review).
- **Intentional stop.** `stopLocked` retires the tracker's generation. Silence
  recorded against a stopped helper therefore cannot accrue into a verdict
  during a planned stop-to-respawn, and a late answer from an older generation
  never clears the current one's silence.
- **Bounds** come from the measured healthy population (#18658 cells): the
  status round trip stayed under 31 ms on udp and tcp through 16k-session
  bursts on every build, including during the #18655 convoy.
- **Metrics:**
  - `xpf_userspace_helper_answer_age_seconds`, which keeps growing while the
    helper is silent, unlike the cached status behind the other families;
  - `xpf_userspace_helper_election_not_ready`;
  - `xpf_userspace_helper_wedge_kills_total`.

#### Reading the verdict (operators)

- **What raises it.** `xpf_userspace_helper_election_not_ready` is 1 while
  this node's helper must not hold the data RGs. Each raise logs one WARN
  that names its input:
  - `helper looks wedged; raising election debt ... reason="worker N
    heartbeat Xs old"`, the frozen-worker input;
  - `reason="no control request answered for Xs over N round trips"`, the
    silence input;
  - `helper restarted after an unexpected exit; holding election debt until
    it is forwarding-ready and healthy (#18697)`, when the exit got no restart
    grace;
  - `helper not forwarding-ready within the restart grace after an unexpected
    exit; raising election debt ... (#18791)`.

  An exit inside its grace logs `keeping the RGs locally while the replacement
  becomes forwarding-ready, up to the restart grace (#18791)`. Then either
  `recovered locally within the restart grace ... no failover`, which raises no
  debt, or the line above.
  The exit's own ERROR line names the decision in `election_grace` (`2.5s`,
  or `none (election debt at once): <why>`).

  The debt itself lands on the shared dataplane-arm monitor. So in `show
  chassis cluster status` it looks like any other arm failure
  (`__dataplane-arm__`), and the WARN line above is what tells them apart.
  A distinct monitor key was not added: the #12164 arm-debt yield keys on
  that one monitor.
- **Automatic clear.** The verdict clears by itself after
  `helperWedgeClearAfter` (5 s) and `helperWedgeClearTrips` (3) answers of
  healthy behaviour, which means no silence and no frozen worker. After an
  unexpected exit it also needs the new helper to report `ForwardingArmed`
  first. Each clear logs one INFO, `helper healthy again; clearing the wedge
  election debt`, carrying the original reason and how long it was raised.
  Under non-preempt the RGs stay on the peer after the clear.
- **Automatic kill.** If the verdict persists, the helper is killed after
  30 s of silence or 2 min of a frozen worker, logged as `... killing it so
  the supervisor fails closed and restarts it (#18685)`. The supervisor
  restarts it, and #18696 bounds how long that takes.
- **If it never clears.** A helper that keeps answering with a frozen worker
  for under 2 min at a time, over and over, would hold the debt without
  being killed. `systemctl restart xpfd` on that node recovers it; the peer
  is already carrying the RGs.
- **`xpf_userspace_helper_answer_age_seconds`** is the age of the last answer
  to ANY control request, from the live generation. It is NaN when no
  generation is live (before the first helper, or after an intentional stop),
  so it never reads 0 for "never answered".
  **`xpf_userspace_helper_status_age_seconds`** is the age of the last
  decoded helper status published into the manager cache in the live
  generation (#18689, #19492); `xpf_userspace_helper_status_stale` is 1 at or
  beyond `helperWedgeMinSpan` (30 s), and 0 otherwise. Before the first full
  publication, a cached status (such as startup ping) uses generation-start
  time as its conservative age anchor and becomes stale after 30 s. Before
  there is a cached status, and whenever no generation is live, age is NaN and
  stale is 0. Answered-but-unapplied polls (`errStatusDecode` or failed
  `applyHelperStatusLocked` that fails `userspace_ctrl` closed) keep the
  separate answered-poll clock advancing without triggering spurious silence
  kills, while letting the frozen cached status age to `STALE`; only a
  successful publication via `recordHelperStatusLocked` resets cache freshness.
  The status summary prints the same age and appends `STALE` at the bound.
  Cached userspace series remain visible; gate on the stale metric rather than
  interpreting retained values as current.

Bound by `helper_liveness_18685_test.go` (the 90 s-cadence kill, the sparse
kill, demote before kill, slow-but-answering, frozen worker demote and clear,
the frozen-worker kill, no status means no freeze, the inherited not-ready
verdict, stale-generation evidence, the watchdog killing while `m.mu` is held,
and the round-trip wiring), `helper_liveness_9651_test.go` (the kill through
the real supervisor, recovering pressure, refusals, the minimum span, the RG
grace, #18293 decode handling and the `statusLoop` wiring), and
`pkg/daemon/transit_helper_readiness_18697_test.go` (debt on an unexpected
exit, debt held until re-arm, F2 kept for an intentional stop, debt on a
wedge, and unrelated arm debt surviving).

## Armed-state admission contract (#2114 A3)

`Manager.loaded` is an `atomic.Bool` admission bit, and every
`m.maps`/`m.programs` access in every method class goes through the
`m.mu`-scoped typed helper pair (`lookupMapLocked`/`lookupProgramLocked`,
which return the handle, a comma-ok `present` bit, and the under-lock
`registryState` classification). The shim loader publishes the registry
and the armed flag as ONE whole-batch critical section
(`publishShimRegistryLocked`: the program assignment, both map insert
loops, then `Store(true)` as the final in-hold step), so a reader
released from a lookup hold observes either the pre-arm state or the
fully populated armed registry — never a partial one, and never a
concurrent-map read/write against the populating Start.

The gate predicate is TWO-STATE on the unarmed side:

- **FRESH-unarmed** (`loaded == false` AND `m.maps` empty — a
  never-armed manager): class-1 (fallible, map-required) methods return
  the typed, `errors.Is`-compatible `ErrDataplaneNotArmed` at their
  first REQUIRED registry access, replacing master's per-map "not
  found" error (or, on the pre-#2114 concurrent path, a fatal
  concurrent-map throw). Class-2 neutral methods keep master's
  missing-map outcome byte-for-byte. Class-3 hybrids
  (`ClearNATRuleCounters`/`ClearGlobalCounters`/`ClearZoneCounters`/
  `ClearAllCounters`) keep their pinned side-effect-plus-legacy-outcome
  behavior and are UNGATED — `ClearAllCounters` composes through the
  ungated raw internals (`clearInterfaceCountersRaw` et al.) so the
  pinned legacy "interface_counters map not found" text survives in
  every state. Class-4 getters return nil (`NewEventSource` returns the
  typed error — its signature carries one).
- **RETAINED-unarmed** (`loaded == false` with a populated registry —
  an armed manager's `Close`, which keeps the pinned-map handles live
  for hitless restart, or a bootstrap-Teardown-retained manager): every
  class proceeds EXACTLY as master — retained reads report the retained
  registry, retained mutations reach the retained maps. The loaded-check
  set (`AttachXDP`/`AttachTC`/the `CompileConfig` path) keeps its own
  pre-registry rejection ("eBPF programs not loaded" / "dataplane not
  loaded") on BOTH unarmed states; the typed error never fires for
  them.
- `Close()` stores `loaded=false` at ENTRY (before the link-handle
  closes), which narrows the loaded-check set's admission window and
  advances the externally visible `IsLoaded()`/REST/gRPC
  `DataplaneLoaded` surface during the close window. The bit is an
  admission flag, NOT a lease — it cannot drain an in-flight operation,
  and no teardown/lifetime exclusion is claimed (cilium/ebpf documents
  close-in-use as unsafe).
- `Teardown()` (= `Close` + `Cleanup`) additionally CLEARS the
  `xdpLinks`/`tcLinks` membership maps: `Close` closed the Go handles
  and `Cleanup` unpinned and destroyed the kernel links, so the entries
  would otherwise point at dead handles for links that no longer exist,
  and a same-process re-Start (the commit-confirmed rollback →
  bootstrap-exit re-arm) would hit `AttachXDP`'s stale-membership
  "already attached" short-circuit — which `attachUserspaceShimXDP`
  deliberately swallows — and report success with no AF_XDP ingress
  (Codex PR #6743 r3-1). `Close` alone deliberately keeps the
  membership: its pinned links stay live in the kernel for hitless
  reuse, so the entries remain truthful there.
  `TestManagerTeardownClearsLinkMembership` pins both polarities.

Enforcement (all in `armed_gate_matrix_test.go` /
`armed_gate_legs_test.go`): the 159-method class manifest is
AST-verified for totality; the registry canary fails the build on any
raw `m.maps`/`m.programs` access outside the two helpers + the
publisher, with negatives covering package-wide/chained/pointer type
aliases, `var`-declared and fixpoint local aliases, multi-layer
parenthesized access, cross-object lock credit (a locked `*Manager`
parameter never covers the receiver's registry), closure-hidden locks,
method-value lock/unlock escapes, and helper method-value escapes; the
stale-checked callsite manifest pins all 135 helper callsites with
their outcome roles, and the per-callsite gate evidence only counts a
`registryFresh` comparison that evaluates THAT callsite's own binding
(the scan stops at the bound identifier's reassignment — the
`ClearNATPoolIPs` two-lookup reuse shape). The five-leg runtime oracle
(fresh outcomes, retained outcomes, blocked fresh-Start, blocked
retained-reStart, Close-window `IsLoaded`) plus the continuation legs
run under `make test-race-dp`; every blocking leg proves goroutine
arrival from the `muAcquireProbeHook` pre-lock seam (a signal before
the contended call can pass the silence window without the goroutine
ever reaching the mutex).

## Obsolete registry generations are COUNTED, not prevented (#6741 Increment 1)

`Teardown` runs `Cleanup`, which destroys the pinned kernel objects — but it
deliberately does **not** clear `m.maps` / `m.programs`, and the A3 rule above
deliberately lets a retained-state method **proceed**. So between a
Teardown-retain and the next publish, a registry lookup hands back a handle to an
obsolete forwarding generation and the caller mutates it: a mutation that
succeeds and reaches nothing. Both recurrence paths do this —
`bootstrap.go`'s `enterBootstrapMode`, and the standalone first-commit timeout in
`daemon_apply_commit.go`.

`registryGeneration` is bumped inside `publishShimRegistryLocked`'s existing
`m.mu` hold, so it and the registry contents can never be read out of step.
`Teardown` records the superseded boundary in `registryObsoleteFrom`. The two
lookup helpers — the uniform funnel every registry access already goes through —
count a lookup that SERVES a handle while the registry is superseded, and log
once per obsolete epoch naming the map. `ObsoleteRegistryAccesses()` reads the
total.

**Read the counter correctly.** A zero means *"no lookup OBSERVED a superseded
generation"*, never *"no obsolete mutation occurred"*:

- it is a **lookup-time** observation. `lookupMapLocked` returns the `*ebpf.Map`
  by reference and then **releases `m.mu`**, so a republish landing after the
  lookup returns is invisible to it. A caller holding an escaped handle across a
  republish is counted **zero** times.
- it changes **no behaviour**. Every caller proceeds exactly as before. Making
  retained mutations fail is a behaviour change at 135 call sites and is the
  deferred half of #6741.

**Why the stronger guarantee is not just a tighter lock.** Checking the
generation at *mutation* time means threading a token through those 135 sites, or
converting them to `withMap(name, func(*ebpf.Map) error)` callbacks — and the
callback form puts a BPF syscall inside `m.mu`, which #6740 established must not
happen (the 1 Hz status path needs that lock). #6740 and #6741's first acceptance
criterion therefore pull in opposite directions, and closing the escape window
needs a mechanism that is neither: a generation-tagged handle wrapper, a per-map
lock separate from `m.mu`, or an accepted narrowing of the guarantee. That is
recorded on #6741 rather than decided here.

What this increment buys the redesign is the thing it lacked: **evidence about
frequency**. A counter that never moves on the two recurrence paths changes what
the redesign should be; one that moves often gives it a reproducible trigger.

The counter is currently readable through `ObsoleteRegistryAccesses()` and the
per-epoch log. It is **not** wired to Prometheus: the API collector reaches the
dataplane through the narrow `apiRuntimeDataPlane` interface (47 references plus
several test fakes), and widening that is a separable change with its own review.

### Teardown closes the orphaned FDs (#7755)

`publishShimRegistryLocked` overwrites `m.maps` / `m.programs` without closing
the handles it displaces, and `Teardown` did not close them either: `Close()`
handles only the XDP/TC links, and `teardownCleanupFn` unpins *without* closing.
Every registry FD therefore survived the bootstrap cycle that created it,
keeping its kernel object and locked memory alive — once per
`enterBootstrapMode`, once per the standalone first-commit timeout in
`daemon_apply_commit.go`.

**This is the mutation-time half of AC1 above.** AC1 refuses handles obtained
*after* the Teardown boundary. A handle obtained just before it and held across
was neither refused nor counted, and the check that would cover it cannot be
written under `m.mu`, because #6740 forbids holding the lock across a BPF
syscall. A closed FD *is* that check, enforced by the kernel with no lock held:
the mutation returns `EBADF` (`sys.ErrClosedFd`) instead of silently succeeding
against an orphan nothing forwards through. The exposure is narrow —
`lookupMapLocked` releases `m.mu` before its caller makes the syscall, but no
accessor returns a registry handle and nothing caches one, so the window is
microseconds inside a single accessor. `EBADF` is also the safe direction: no
site in `maps_*.go` treats a map-write failure as fatal.

**Closing is not clearing.** The entries stay, so `classifyRegistry` still reads
a non-empty `m.maps` to distinguish `registryRetained` from `registryFresh`,
`registryObsoleteLocked` still has the entries it needs to refuse and count, and
fixtures that inject handles are unaffected. Only the FDs go.

**A hollowed rationale, recorded because it is the interesting part.** The
original comment justified not clearing with "the retained state is what the
#2114 A3 proceed-on-retained rule acts on". That was true *as written* —
`registryRetained` lists a Teardown-retained bootstrap manager as one of its
three classes, and every class proceeded. AC1 then made the lookups REFUSE while
`registryObsoleteLocked` holds, which removed this window from A3 operationally.
The sentence justifying the decision was hollowed out by the very change that
cited it, and no reader could tell, because neither comment dated itself. The
reasons that *do* survive are the three in the paragraph above.

**Ordering, not atomicity.** `takeRegistryHandles` acquires `m.mu` itself, so
the snapshot is a second, separate hold — it is deliberately not a `...Locked`
helper, and calling it under the lock would self-deadlock. What closes the
window is that the obsolescence boundary is published *first*: AC1 refuses from
that instant, so no lookup landing between the two holds can be served a handle
Teardown is about to close.

**Canary.** The snapshot goes through a named helper rather than adding
`Teardown` to `registryAccessAllowlist`, which would widen exactly the surface
the canary defends. Ranging the registry inside an allowlisted function is now
an accepted shape; `bad_rangenolock.go` keeps that from meaning "range is
permitted *anywhere*".

## Live-indirection primitives (#2114 / #6743 r6)

`live.go` carries the three things the daemon's `liveDataPlane` adapter
(`pkg/daemon/daemon_dp_live.go`) needs the consumers to share:

- `ErrNotPublished` — returned by every forwarder when the daemon's cell
  is empty AT CALL TIME. It is EXPORTED so `pkg/grpcapi` can map it to
  `codes.Unavailable` (the code its own `dp == nil || !IsLoaded()`
  pre-check already returns) rather than reporting daemon lifecycle state
  as `codes.Internal`.
- `LiveUnwrapper` / `Unwrap` — an adapter's method set is exactly its
  declared forwarders, so every OPTIONAL capability consumers reach by
  asserting on `any` is ERASED by it. `Unwrap` resolves to the backend
  published at the instant of the call, and returns nil once the daemon
  has disowned one — capability transparency WITHOUT resurrecting a
  disowned backend. It is the identity for a plain backend, so every
  non-daemon caller and every test is unaffected. The
  `LastApplyResultOf` / `SessionStoreOf` / `TelemetryOf` helpers resolve
  through it, as does each consumer package's `dpProbe()`.
- `Published` — the honest replacement for `dp != nil` at render sites:
  the adapter is permanently non-nil, so the field cannot answer "does a
  dataplane exist?".

### Map-write error propagation (#6743 r4-F2, #6959)

`clearPolicyCountersIn` / `clearFilterCountersIn` propagate their
`Map.Update` error (#6743 r4-F2). #6959 finished the sweep: an AST census
of every DISCARDED `Update` in non-test `pkg/dataplane` found 32, split
17 / 15 by whether the enclosing function returns `error`.

- **The 15 in functions with NO error return** are a different
  disposition — `maps_stale.go`'s stale-entry sweeps,
  `seedInterfaceCounter`, `clearNativeXDPFlags*`, `SeedNATPortCounters`,
  `clearAllBindingRowsLocked`, `reEnableUserspaceCtrlLocked`. There is
  nothing to propagate to. Left alone by #6959.
- **13 of the 17 were blind-write clear loops** and now share one body,
  `clearArrayEntriesIn` (`maps_policy.go`), which returns the first
  rejection naming the map and the index. It takes the same
  `counterMapUpdater` seam #6743 introduced, because creating a real BPF
  map returns EPERM in the unprivileged unit lane. Each call site's bound
  is the map's declared `max_entries`, byte-identical to the inline loop
  it replaced, so no working clear becomes an error and no sweep
  narrowed.
- **Two more were not clear loops but were the same defect.**
  `SetNAT64Config`'s mirror write into `nat64_prefix_map` — the array
  write beside it was already propagated, so a discarded mirror let the
  two descriptions of one NAT64 prefix diverge while the caller was told
  the whole write landed. `programBootstrapMapsLocked`'s heartbeat
  zero-init (`userspace/maps_sync.go`) — a discarded rejection leaves the
  slot holding the previous load's timestamp, which reads as FRESH and
  lets the shim redirect to a worker that is not there; the
  `userspace_ctrl` write in the same function already aborted bring-up on
  the same class of failure.
- **One is DELIBERATE and stays discarded**, allowlisted with its reason in
  `discarded_map_update_6959_test.go`: `UpdatePolicyScheduleState` (the #3780
  contract is that it ALWAYS reports success so the scheduler self-heal never
  spins on this retired, runtime-shadowed path). (`(*Manager).Compile`'s
  `redirect_capable` write was retired along with `(*Manager).Compile` in
  #17297.)

`TestNoUndocumentedDiscardedMapUpdate` gates the class. It parses the
package WITHOUT `parser.ParseComments`, so a doc comment quoting the
pattern cannot satisfy it; it matches both discard spellings (bare
`zm.Update(...)` and `_ = zm.Update(...)`, four of the 32 used the
second); it also flags a discarded call to an error-returning clear
helper, which would otherwise launder the defect past a scan that only
looks at `.Update`; and it asserts a NON-ZERO match count first, so a
broken walker fails loudly instead of sweeping nothing and passing clean.
The allowlist is compared for EXACT equality, so "fixing" a deliberate
discard fails too.

None of this fixes the DETACHED-backend false success: `Teardown()`
closes only the link handles and `Cleanup` merely unpins, so a retained,
torn-down `Manager` still holds live FD-backed map objects and an
`Update` through them SUCCEEDS. A `clear` issued against a disowned
generation therefore still reports success while the live generation
keeps its counters. Detecting that needs a generation tag or lease on the
handle itself — **#6741**, not this wrapper.

## Apply ordering: attach → publish → detach (#5485)

`userspace.Manager.Compile` mutates kernel XDP/TC attachment state twice
per apply, and the two halves sit on opposite sides of the snapshot
publish. The ordering is load-bearing, not incidental:

1. **Attach** — `CompileUserspaceShim` installs the retained XDP shim on
   every candidate ingress in the NEW config. This has to happen BEFORE
   `apply_snapshot`: the helper cannot bind an AF_XDP socket to an
   interface that carries no shim, so there is no way to stage it later.
2. **Publish** — `applyCompiledSnapshot` programs the classifier maps and
   sends `apply_snapshot`. `m.lastSnapshot` — the authority every
   fail-closed path calls "the retained snapshot" — advances only on
   success, or on the deliberate deferred-publish branch, which advances
   it and returns nil while the status loop publishes later.
3. **Detach** — `syncInterfaceAttachments` removes XDP and TC from every
   ifindex the accepted snapshot no longer adjudicates. It runs at the
   ACCEPTANCE POINTS ONLY, immediately after each `m.lastSnapshot = snap`.

**Control-plane netdevs never enter the attach set (#18740).** The
userspace dataplane never adjudicates `fxp*` (management) or `em*` (the
cluster control link). Its ingress exclusion names them, and the shim's
verdict for an ifindex outside the ingress set is `cpumap_or_pass`.

Until #18740, `compileZones` still queued them like any zoned netdev:
- Step 1 attached the shim to `fxp0` and `em0` FRESH on every apply,
  because step 3 of the previous apply had detached and unpinned them.
- Step 3 then detached it again 25-142 ms later.

That is two XDP program changes per commit, per node, on the HA control
link. One heartbeat frame that arrived at the instant of an `em0` attach was
lost on a lab cluster.

`compileZones` now leaves them, and VLAN children of them, out of
`pendingXDP`. It records them as SKIPPED unarmed surfaces,
so the arm-coverage proof still lists them and does not count them toward
WouldGate. The name classes are single-sourced:
`dataplane.ControlPlaneNetdevNameClass` backs both this exclusion and the
userspace ingress classes "fxp name" and "em name", so a name the compile
leaves unshimmed is always one the ingress set excludes.

`fab*` is deliberately not in the list: `fab0` resolves to its local member's
parent netdev, which carries the fabric redirect path. An unchanged commit
now makes no XDP transition on any link.

**Why the detach is last.** Until #5485 it ran before step 2, so any
failure in between left the kernel on the new interface set while the
control plane still reported the old one. That divergence is a policy
BYPASS, not merely an outage. Both pre-publish failure modes drive the
shim to `ctrl.Enabled=0` — `programBootstrapMapsLocked` programs it
disabled, and `publishPreparedSnapshotFailClosedLocked` disables it on the
same-plan path (#4959), EXCEPT where #7468's atomic retain applies (an
in-band helper refusal with a retained snapshot: the classifier maps are
rolled back to it and ctrl stays enabled, because the maps then match
what the helper is enforcing) — and a disabled ctrl DROPS transit on every
interface that still carries the shim, because
`degraded_ctrl_disabled_action` runs before the ingress-map test in
`userspace-xdp/src/lib.rs`. An interface that has already been detached
is outside that fail-closed surface entirely: with no XDP program and
`ip_forward=1` its traffic goes straight into the Linux stack,
unadjudicated by xpf, while the daemon reports the previous-good
snapshot as enforced.

> **#9646 — a local-address set past the shim map capacity is refused, not
> failed closed.** `userspace_local_v4` and `userspace_local_v6` hold 8192
> entries each. `syncUserspaceClassifierMapsLocked` now checks the desired
> local-address set against that capacity before any classifier map is written.
> The set is the snapshot's local addresses plus the host addresses the netlink
> enumeration adds, including VRRP VIPs. An oversized set returns
> `localAddressCapacityError`, which names the map and the capacity, and it
> leaves every map on the plan the helper enforces. So two paths keep ctrl as
> it is instead of dropping all transit:
> - the same-plan fail-closed sync;
> - the status poll, which alarms once per transition.
>
> Every other classifier-sync failure still fails closed. The retain/rollback
> path also still fails closed on this error, because a refused publish has
> already left the maps a mix of two plans. A new-plan bootstrap programs ctrl
> disabled before the classifier sync, so there the named error only replaces
> an anonymous map-update failure. `userspaceLocalAddressMapCapacity` is bound
> to both `with_max_entries` declarations by
> `TestLocalAddressMapCapacityMatchesTheShim9646`.
>
> **#11464.** Junos `lo0` configuration does not create a Linux `lo0` netdev
> on hosts that expose only `lo`. `ValidateConfig` warns when ordinary lo0
> units have addresses; if the snapshot has no resolved lo0 ifindex, the Go
> shim omits those addresses from its local-address map so it agrees with the
> helper's ifindex-0 row drop. A real lo0 or tunnel netdev with a positive
> ifindex retains local delivery.

> **#9337.** "Because the maps then match what the helper is enforcing" is
> the precondition, and until #9337 the code did not check it. The retain
> used `m.lastSnapshot` as "what the helper is enforcing". That is true at
> every publish site but one: the deferred-publish branch above advances
> `m.lastSnapshot` and returns, and `syncSnapshotLocked` then publishes
> `m.lastSnapshot` **itself** — so an in-band refusal there "rolled back"
> the classifier maps to the very plan the helper had just refused, a
> no-op that reports success, and left `ctrl.Enabled=1` against a plan
> the helper never accepted. `classifierPlanRetainable` now takes
> `m.publishedSnapshot` and retains only when it names the retained
> snapshot; otherwise the #4959 ctrl-disable stands. The privileged guard
> for that path could not see it — its harness loads no classifier maps,
> so the rollback failed on a missing map and reached `Enabled=0` through
> the wrong branch.

**The transient the new ordering opens is bounded.** Between a successful
publish and detach, an interface still carries the shim while the applied
snapshot no longer lists it. In the enabled state an absent ingress-map row
takes `cpumap_or_pass`, the kernel path a detached interface would take. In
the disabled state #13632 preserves fail-closed enforcement: every frame on
that attached but unadjudicated interface is dropped before parsing. Thus
disabled transit is stricter than detachment; the enabled transient remains
the separately documented unadjudicated-forward window.

> **#8279 — that safety claim was FALSE for one arm, and the fix is what
> makes the paragraph above true.** "An ifindex absent from
> `userspace_ingress_ifaces` takes `cpumap_or_pass`" held for three of the
> shim's four arms. The fourth — an L3 PARSE FAILURE — took
> `drop_degraded_transit`, and it sat ABOVE the ingress-map test, so it
> applied to interfaces this dataplane does not adjudicate.
>
> It mattered because **the attach set is strictly larger than the ingress
> set**: `compiler_iface.go` puts every zoned netdev into
> `st.xdpIfindexes` (since #18740, every one except `fxp*`/`em*`), tunnels
> included ("Tunnels need XDP for ingress"),
> and `syncInterfaceAttachments` reconciles the difference away only at
> the two post-acceptance points. A tunnel netdev on a userspace-dataplane
> box is an anchor TUN — ARPHRD_NONE, raw L3, **no Ethernet header** — so
> the shim's Ethernet-only `parse_l2` read bytes `[12..14]`, the IP SOURCE
> octets, as an ethertype. A source in `8.0.0.0/16` reads as `ETH_P_IP`;
> the shifted `parse_ipv4` then reads the third source octet as
> version/IHL and fails for 241 of its 256 values, dropping the packet.
> The packet's fate was selectable by its own source address on an
> interface the shim has no authority over.
>
> Measured on a live kernel rather than reasoned: a generic-XDP program
> DOES attach to such a TUN, DOES run on packets userspace writes into it,
> and sees the bare IP header (byte 0 `0x45`, bytes `[12..14]` = the
> source octets) — against an ARPHRD_ETHER control on the same harness
> that saw `0x0800` at the same offset.
>
> The ingress-map test now precedes the L3 parse
> (`userspace-xdp/src/lib.rs`), pinned by
> `shim_ingress_test_precedes_the_l3_parse_8279`. It is deliberately NOT
> hoisted above the non-IP arm: ARP and LLDP must keep taking
> `pass_non_ip_l2_direct` (a plain `XDP_PASS`) on every interface, because
> `cpumap_or_pass` would send them to a remote CPU that does not drive the
> local L2 state machine.
>
> **The admission half, fixed in the same change.** The ordering fix alone
> left two things: a raw-L3 netdev that IS in the ingress set (the base
> row of a canonically spelled WireGuard tunnel is not excluded) still had
> the misparse fed into adjudication, and the ctrl-DISABLED path
> (`degraded_ctrl_disabled_action`) did not consult the ingress map before
> parsing. In that path the bad parse could select a local/control exemption
> and pass transit to the kernel, which is fail-OPEN.
>
> The disabled path now tests the ADJUDICATED bit before parsing any frame
> bytes. Its disposition deliberately differs from the enabled #8279 arm:
> an unadjudicated ifindex in the enabled path takes `cpumap_or_pass`, but
> when ctrl is disabled every frame on that interface takes the ctrl-disabled
> transit DROP. Passing it to the kernel would violate the fail-closed
> invariant above: attached transit would be forwarded outside xpf policy
> while the daemon reports the previous-good snapshot as retained. The early
> authority gate also makes the degraded verdict independent of raw-L3 source
> octets and prevents either misparsed or misleading L2 bytes from reaching
> the local/control exemption. Regression
> `shim_degraded_ctrl_disabled_tests_adjudicated_before_parse_13632` pins the
> order and this distinct degraded-mode disposition; ARP/LLDP retain their
> direct-kernel L2 handling on adjudicated interfaces.
>
> Separately, `compileZones` refuses to put a netdev into `pendingXDP`
> unless its link-layer type is Ethernet (`netdevCarriesEthernetFraming`,
> `netdev_framing_8279.go`). If the shim is never attached, neither the
> misparse nor the degraded-path exemption can happen.
>
> The predicate keys on `netlink.LinkAttrs.EncapType`, **not** on the link
> kind, and that distinction was measured rather than assumed — a TUN and
> a TAP are both `Type() == "tuntap"` and differ only in the encap type
> (`"none"` vs `"ether"`), so a kind-keyed predicate would have refused
> the TAP too. It is a POSITIVE requirement: an unrecognised encap type,
> and an unresolvable link, are both refused, because "I do not know the
> framing" is not a licence to attach an Ethernet parser.
>
> **What this trades, stated plainly.** A refused netdev is UP, zoned and
> now carries no XDP, so with `ip_forward=1` its traffic goes into the
> Linux stack unadjudicated — the #5275 policy-free-router state. That is
> a real gap and it is recorded as an `UnarmedSurface` with
> `StillForwarding` set, so the arm-coverage proof reports it rather than
> trading it away silently. It is deliberately preferred over the
> alternative, which is adjudicating a header the attacker shifted: a gap
> the operator can see beats a policy verdict computed on a 5-tuple the
> attacker chose. Who owns closing it: for IPsec, #9506. For WireGuard,
> #8274 moved the main path off the TUN (decapsulation on the underlay's
> binding); what still enters through the TUN is the kernel-path residual,
> #9594 for degraded windows. Nothing in the window between the
old detach site and the publish reads the attachment set —
`entryProgramsLocked` (`maps_sync.go`) is the only other `XDPLinks()`
reader and it is status reporting — so moving the detach costs no
dependency.
> **#9804 arm-gate classification.** The refusal remains an operator-visible
> `UnarmedSurface` with `StillForwarding` set, but a closed match of the
> verified raw-L3 `EncapType` strings (`none`, `loopback`, `sit`, `ipip`,
> `tunnel6`, `gre`) emitted by `nl.IfInfomsg.EncapType` in
> `github.com/vishvananda/netlink/nl/nl_linux.go` also sets `Unshimmable`.
> `armproof.go` renders that surface as `CoverageSkipped`, counts it in the
> report, and excludes it from `Uncovered`/`WouldGate`; this is what lets a
> healthy GRE node prove complete without hiding the #8279 gap. An unknown
> encap spelling never receives the marker and remains uncovered, so the gate
> still disarms on a genuinely unproven surface.

**Consequence to expect on a failing apply:** an interface the operator
REMOVED from the config keeps its shim, and its transit stays dropped,
until an apply succeeds. That is the intended fail-closed retention —
the retained snapshot still lists the interface, so xpf still owns it.

Record-and-rollback (capture the detached set, re-attach on error) was
the considered alternative. It was rejected: it compensates for the
window instead of removing it, the re-attach itself can fail with no
second recovery, and `AttachXDP` does a fresh attach that reinitializes
mlx5 XSK buffer pools — churning the datapath on interfaces that were
never in question.

Guarded by `TestAttachmentsNotDetachedBeforePublish_5485` (behavioral: a
pre-publish failure retains both links) and
`TestDetachOnlyAfterSnapshotAccepted_5485` (structural: every
`syncInterfaceAttachments` call site is dominated by `m.lastSnapshot =
snap`, and there are two of them — one per acceptance path).

## Entry points

- `DataPlane` — `dataplane.go`. Legacy BPF-shaped interface kept for
  `CompileConfig` / `userspaceShimCompileDataplane` and compatibility adapters
  (DPDK retired #1525). New daemon-facing code should not add methods here.
- DPDK backend deleted in #1528 (umbrella #1525). The `pkg/dataplane/dpdk`
  package no longer exists.
- `RuntimeDataPlane`, `ConfigSink`, `SessionStore`, `Telemetry`,
  `HAController`, and `LinkController` — `apply.go` and `session_store.go`.
  These are the split-domain interfaces used by daemon startup and runtime
  subsystems. `ConfigSink.ApplyConfig` is the daemon's apply-time
  compile/config entry point; userspace AF_XDP does not need to implement the
  legacy BPF-shaped `Compile` method just to receive committed config.
- `NewRuntimeDataPlane(dpType)` — `dataplane.go`. Runtime-domain constructor
  kept for the retired `TypeEBPF` / `TypeDPDK` sentinels and
  compatibility/test seams such as the userspace runtime registry round-trip.
  The daemon's default and explicit userspace boot path now goes through
  `userspace.Boot()` via `pkg/daemon/buildRuntimeDataPlane()`. The current
  userspace constructor still returns a compatibility adapter around
  `*userspace.Manager` until the remaining status/session-sync callers stop
  requiring `DataPlane`.
- `Manager` — `loader.go`. Retained AF_XDP userspace shim loader and
  shared-map manager (`LoadUserspaceShim` / `CompileUserspaceShim`); legacy
  eBPF forwarding methods `Load`, `Compile`, and `ApplyConfig` are retired
  stubs returning `ErrEBPFBackendRetired` (#1373, #17297).
- `New() *Manager` — `loader.go`.
- `CompileUserspaceShim(cfg *config.Config, beforeMutation ...func(*CompileResult) error) (*CompileResult, error)`
  / `CompileConfig(...)` — production control-plane compiler and AF_XDP shim
  attachment path (`loader.go`, `compiler.go`). `CompileConfig` runs against
  `userspaceShimCompileDataplane` (no-op legacy map setters) to validate the
  config, converge Linux interface state, and build `CompileResult` metadata;
  phases in `compiler.go`: **single-pass host-pure table compilation before
  Phase 2** (`compileTablePhasesBeforeMutation` — zone IDs, screen profile IDs,
  address book, applications, policies, NAT, static NAT, NAT64 prefixes, NPTv6,
  screen profiles, default policy, flow timeouts, firewall filter protocols,
  plus `finalizeNATCounterIDs`, #4960/#17301), optional `beforeMutation`
  callback receiving that exact `*CompileResult`, `resetLinkCaches()`, then
  Phase 2 zones (`compileZones`), firewall filters, flow config (with real lo0
  filter IDs), port mirroring, atomic persistent-NAT staging commit
  (`natStaging.commit()`), and FIB generation bump.
  - **The NAT phases no longer build eBPF NAT map records (#6420).**
    `compileNATWithStaging` / `compileStaticNAT` / `compileNAT64WithStaging` (`compiler_nat.go`,
    sharing one `natPersistentStaging` committed once after all compile phases
    succeed, #14679/#17307/#17301)
    used to construct `SNATValue`, `SNATValueV6`, `SNATEgressValue`,
    `NATPoolConfig`, static-NAT and `NAT64Config` records and
    hand them to `SetSNATRule` / `SetNATPoolConfig` / the
    stale-NAT deleters. Every one of those writes landed nowhere: the only
    production compile path is `Manager.CompileUserspaceShim`, whose
    `userspaceShimCompileDataplane` implements each of them as `return nil`
    (`loader.go`), and the AF_XDP helper receives NAT policy through the
    config snapshot. The record construction was deleted; what the phases still
    produce that OUTLIVES the compile is `result.NATCounterIDs`, the
    persistent-NAT table (`GetPersistentNAT`, the one non-no-op dataplane call
    in the file), and the compile-failing rejections (unknown zone/pool, a DNAT
    match/pool address that is a prefix rather than a host, a mixed-family
    static-NAT rule, a non-/96 NAT64 prefix, an empty NAT64 source pool).
    `result.poolIDs` / `result.nextPoolID` and the implicit
    `_snat_match_<cidr>` entries in `result.addrIDs` are compile-internal
    scratch state only (unexported on `CompileResult` and omitted from
    `ApplyResult`, #17310; operator NAT pool surfaces read helper live status
    by pool name since #8606).
    `TestNATCompilerCallsNoDataplaneNATWriter_6420` arms every retired writer
    to FAIL and requires a clean validate, so a reintroduced write reds.
    #7268 extended that deletion to `compileNPTv6`: it no longer writes
    `nptv6_rules`, and `SetNPTv6Rule` / `DeleteStaleNPTv6` are armed in the same
    tripwire. `compileNPTv6` is now a pure VALIDATOR — every parse and the
    #6894 r9 / #7077 reject-vs-warn disposition stay, because they are the
    pre-pass deciding whether an apply can succeed, not dead record-building.
    The helper builds its own NPTv6 state from the config snapshot and computes
    its own RFC 6296 adjustment (`userspace-dp/src/nptv6.rs`
    `compute_adjustment`), so the Go-side `nptv6Adjustment` and its RFC 6296
    vectors went with the write — the property is still tested where the value
    is actually computed (`nptv6_tests.rs`: `compute_adjustment_simple`,
    `checksum_neutrality`, `checksum_neutrality_64`). Retiring the `maps_nat.go`
    writers and the `DataPlane` NAT interface surface themselves remains the
    sibling cleanup (#7268 scope 2-4).
    **#7804** finished that surface by retiring the two stale sweepers #7268
    left behind, `DeleteStaleNAT64` and `ZeroStaleNATPoolConfigs`. Same
    argument, re-measured: `nat64_configs`, `nat64_prefix_map`,
    `nat_pool_configs` and `nat_pool_ips_v4/v6` are each declared ZERO times in
    `userspace-xdp/src/lib.rs`, so the writes had nowhere to land, and neither
    method had a production caller. What is NOT retired, and the reasoning is
    recorded in `nat_write_surface_retired_7268_test.go`: the three sweepers
    that DO have callers (`DeleteStaleZonePairPolicies`,
    `ZeroStaleScreenConfigs`, `ZeroStaleFilterConfigs`) write maps that are
    equally shim-undeclared, but each opens with `lookupMapLocked`, which
    misses on the deployed dataplane — so their commit-path cost is one
    mutex-guarded map miss, not a write, and retiring them would edit the
    COMPILE PATH rather than delete an unreferenced declaration.
  - Single-pass host-pure table compilation (`compiler_validate_4960.go`,
    #4960/#17301) runs the 11 host-pure table phases ONCE into the real
    `*CompileResult` against `discardingDataPlane{}` BEFORE `compileZones`
    performs the first destructive host netlink mutation, so a config that
    passes `commit check` but trips a table phase is REJECTED with nothing
    mutated instead of half-applied with no undo path. The same `*CompileResult`
    is handed to `beforeMutation` and returned on success; pre-Phase-2 link
    caches are cleared (`resetLinkCaches()`) before `compileZones` runs, and
    only the Phase-2-dependent phases (`compileFirewallFilters`,
    `compileFlowConfig` for real lo0 filter IDs, `compilePortMirroring`,
    `natStaging.commit()`, and the FIB bump) run after `compileZones`.
    Precedence is the `validationPhases` phase order because
    `compileTablePhasesBeforeMutation` returns on the first failing row.
    Dangling zone→screen-profile references are intentionally NOT a
    table-phase or `compileZones` fault (#17316): strict commits reject them in
    `pkg/config`, `buildZoneConfig` and `mapZoneInterface` (`compiler_iface.go`)
    resolve a missing profile to ID/flags `0` (infallible, preserving #4960),
    and the userspace snapshot builder (`userspace/screens.go`) is the single
    apply-path owner that records `ScreenMissingProfiles` for the #7168
    conservative default. Read the order off `validationPhases` in
    `compiler_validate_4960.go`; that file states what runs before vs after
    Phase 2.
  - **An abort AFTER the mutation point is now REPORTED** (`compiler_hostmutation_4960.go`,
    #4960). The pre-pass covers the config-shape classes, but three fallible
    steps still run after the zones phase has mutated the host, and there is no
    undo log anywhere: `CompileConfig`'s own later phases,
    `preflightCheckIfindexCaps`, and — the reachable one —
    `attachUserspaceShimXDP` on a driver that refuses the attach. When one of
    them fails, `CompileUserspaceShim` returns before publishing and the Rust
    dataplane keeps its PREVIOUS snapshot while the host has already moved.
    The two loader steps are grouped into `runPostMutationSteps`, which names
    that window and annotates the failure with which classes of host state
    changed, so an operator does not read "attach failed" as "nothing happened"
    and roll back a config on a box that keeps the new VLANs and addresses.
    The flag is set only on a REAL change — `ensureVLANSubInterface` reports
    whether it added a link, and `reconcileInterfaceAddresses` returns whether a
    delete/add actually landed — so a converged re-apply annotates nothing and
    the message stays worth reading. `planAddressReconcile` splits that
    decision out as a pure function of (existing, desired), which is #4960's
    "split pure planning from actuation" clause at this one site and is what
    makes the converged case provable without root. This does NOT undo the
    mutation; the apply transaction is a redesign and stays open on #4960.
  - **...and it survives the RETRY** (`hostdivergence_8285.go`, #8285). The
    per-compile flag above and its "a converged re-apply annotates nothing"
    property are each correct, and together they lost the evidence exactly where
    it was needed. Apply #1 creates the VLAN child, aborts at the attach, and
    annotates. The operator RETRIES — the expected response to a failed commit,
    and the steady state once #7289's r1 established the reachable trigger is a
    driver that refuses the attach *persistently*. The retry's Phase 2 is now
    converged, so it records nothing, so the abort returns a bare
    `attach userspace shim XDP: ...` with no mention that the box is still
    diverged. The divergence is identical across the two attempts; only the
    evidence disappeared.
    `Manager.hostDivergence` is the STICKY per-BOX record — `hostMutations`
    answers a per-COMPILE question ("did this compile move anything"), and
    conflating the two is what produced the gap. `recordHostDivergence` on the
    abort path merges the classes (two aborts moving different things leave the
    UNION), `inheritHostDivergence` stamps them onto the next compile's result
    before any abort site can fire, and only the compile SUCCESS tail clears
    them — clearing anywhere else drops the fact while it is still true.
    Nothing new is plumbed or rendered: the carrier is the ERROR, which is
    returned unchanged through `manager_compile.go:246` and `manager.go:496` to
    `daemon_apply_dataplane.go`, where it is both joined into the commit the
    operator sees AND stored via `recordCompileFailure` -> `compileLastError`
    -> `CompileHealthSnapshot` -> `/health`. #8285's own body proposed threading
    `hostMutations` into `ApplyResult` instead; that is unreachable, because an
    aborted apply never constructs one.
    Fail-on-revert: `TestRetryAfterAbortStillReportsHostDivergence8285`, the
    control `TestCleanAbortIsNotDecorated8285` (an always-annotate sticky flag
    passes the first cell and reds here),
    `TestSuccessfulApplyClearsHostDivergence8285`,
    `TestSuccessiveAbortsAccumulateDivergence8285`, and the wiring guard
    `TestCompileUserspaceShimWiresHostDivergence8285`.
  - **One desired state per physical netdev, decided before the zone loop**
    (#8119/#8120). `planPhysDesired` merges every zone interface reference that
    resolves to a netdev into a single `physDesired` — the UNION of the untagged
    units' addresses, one MTU, and a `skipAddrs` flag folding in DHCP / RETH /
    fabric-parent ownership — and `mapZoneInterface` actuates it once. Before
    this the same netdev was reconciled once per reference, each against that
    reference's own desired state, and the last writer won. Two units of one
    interface with no VLAN ID resolve to the same untagged netdev, a shape
    strict validation deliberately accepts, so an apply deleted addresses it had
    just added in an order Go randomises per run; and the interface-level and
    unit-level MTU writes compared against ONE cached `netlink.Link` that
    `LinkSetMTU` never refreshes, so they took turns and the MTU flapped between
    the two configured values on every commit. A unit MTU still overrides the
    interface-level one; between units the lowest unit number wins — arbitrary,
    but decided, which map order was not. A TAGGED unit's reference plans only
    the interface-level MTU on its parent (#9761): its addresses, DHCP and unit
    MTU belong to its VLAN sub-interface. Two tagged references plan nothing,
    because another component owns the MTU of the device they resolve to: a
    fabric interface's resolves to the local fabric member, whose MTU the fabric
    setup owns, and a per-unit tunnel's to its tunnel device, whose MTU the tunnel
    manager owns, even when a WireGuard unit shares the interface's own device
    (#6941). The planner used to skip tagged
    references outright, so a `vlan-tagging` interface whose zone references
    were all tagged (the loss cluster's `reth0`) got no plan, and its
    interface-level `mtu` was never written. A VLAN child's unit MTU is still
    written before its parent's in the same apply, but when the kernel refuses
    it the write is retried once on the same validated link right after the
    parent's MTU write when that write moved the host, so a commit raising
    both converges in that same commit (#9845) — and successful MTU writes
    join the #4960 host-mutation record.
    **A unit MTU that is
    DELETED resets the child to its parent's planned MTU when this apply plans
    one, else its parent's live MTU (#9757/#16633)** — the value a
    freshly created VLAN child inherits. Before that the write happened only
    when `unit.MTU > 0`, with no other branch, and nothing else writes a VLAN
    unit's MTU: deleting `family inet mtu` left the device, and the userspace
    egress MTU read from it, at the old value, so the committed configuration
    stopped describing the running state (measured on the loss cluster: both
    nodes' children sat at 1400 after the delete, and the only repair was to
    commit an explicit mtu and delete it again). #16633: the reset used to read
    the parent's CACHED pre-write MTU, so raising the interface `mtu` (or
    deleting a lowered one, which plans the 1500 default) in the same commit
    made the stale target equal the child's live MTU — no write, no
    MTUUnconverged record, child stuck at the old value until the next commit.
    The reset now targets `physDesired`'s planned parent MTU when a plan
    exists (converging via the #9845 retry when the kernel refuses the raise
    before the parent moves) and falls back to the live parent MTU otherwise.
    The reset writes only on a real
    difference, because this path runs on every commit. Sorting the zone map would have made
    the outcome stable and still arbitrary, so the second writer is removed
    rather than made to lose consistently. The witness is
    `TestTwoAppliesOfOneConfigConverge_8119_8120`: a single apply is
    self-consistent and passes on both defects, so the assertion has to span
    two.
  - **Pre-Phase-2 validation is only as good as the phases' own strictness**
    (#6894 r9, #4960, #17301). A row that ACCEPTS what the Rust helper later
    REJECTS puts the half-applied state back: the helper's rejection lands at
    `publishPreparedSnapshotFailClosedLocked`, after the zones phase has already
    created VLANs and reconciled addresses. NPTv6 was such a row —
    `compileNPTv6` warned and skipped an unparseable / length-mismatched /
    host-bits-set prefix while `Nptv6State::try_from_snapshots` rejects the
    WHOLE snapshot over it (`userspace-dp/src/nptv6.rs`, #2240/#4519). It now
    returns an error for those — and for zone-partitioned overlapping prefixes
    via `config.NPTv6OverlapConflict` (#2241, #5176, #7078) — so the same
    certain failure happens BEFORE the mutation. The error is scoped to rules
    the helper actually REFUSES, which is not the same as "Go cannot parse it"
    (#7077): Rust's `parse_prefix` takes a leading `+` on the mask
    (`u8::from_str`) where Go's `net.ParseCIDR` does not, so `fd00:9::/+48` is
    a Go parse error and a helper ACCEPT whose apply succeeds today.
    `nptv6HelperWouldInstall` mirrors the helper's grammar (drift is bound by a
    rustc-measured parity table) so that class keeps warn-and-skip; a skipped
    rule still reaches the helper because `buildNptv6Snapshots` copies the
    config strings independently. The error is also scoped to rules that
    actually reach the helper at all: `config.NPTv6ScopeUnsupported` is the
    shared predicate the snapshot builder uses to DROP a rule (#5818), and a
    dropped rule keeps the warn-and-skip disposition because today's apply
    succeeds without it.
  - **No-brick note.** A pre-Phase-2 rejection cannot strand a boot or an HA
    peer-sync: `configstore.Store.Load` and `Store.SyncApply` compile through
    `pkg/config.compileTreeLenient` and never reach `pkg/dataplane.CompileConfig`
    at all. The config still loads with the warning `validateNPTv6Strict` emits
    on the tolerant path; what fails is the dataplane apply, which already
    failed at publish before this change.
- `CompileResult` — `compiler.go`. Zone/policy/NAT/app IDs, compiled
  policy-scheduler rule slots, and the per-interface networkd configs.
- Session iteration: `IterateSessions`, `BatchIterateSessions`,
  `IterateSessionsV6`, `BatchIterateSessionsV6`.
- Full-table clear (`clear security flow session all`): `ClearAllSessions`
  and `ClearAllSessionsChunked`. The table holds up to ~10M sessions per
  family, so the clear is both cooperative (yields between batches — #4719)
  and **bounded** (#5304): it collects at most `sessionClearSnapshotChunk`
  keys, deletes that chunk (+ its dynamic DNAT entries) via chunked
  `BPF_MAP_DELETE_BATCH`, then re-scans for the next chunk — peak key-slice
  memory is O(chunk), not O(table). Deleting every collected key before the
  next scan makes the loop converge (every key present at start is removed).
  `ClearAllSessionsChunked` invokes an optional per-chunk callback so the
  userspace wrapper (`userspace.Manager.ClearAllSessions`) can issue its
  authoritative Rust-helper delete on each bounded chunk instead of building
  a second full-table key snapshot of its own — the two coexisting full-table
  snapshots (wrapper v4+v6 + shim v4+v6 + DNAT lists) were the ~1 GB RSS spike
  that #5304 removed. In userspace mode the Rust helper is AUTHORITATIVE (it
  owns packet forwarding; the BPF table is a read model), so the wrapper's
  `ClearAllSessions` propagates a helper-delete IPC failure as a non-nil error
  rather than losing it in a log line (#5881): a failed authoritative
  revocation must not report success while the helper keeps forwarding under
  the "cleared" session. The bpf mirror's partial (v4, v6) counts are still
  returned alongside that error — the same non-atomic clear-all reporting
  contract the API handlers honor for a mid-clear mirror failure (#5882). A
  mirror-side error still takes precedence. The batch delete path
  (`BatchDeleteSessions{,V6}`) keeps the #5096 best-effort contract — the
  periodic session sync and GC delta reconcile a transient helper miss — so it
  discards the helper-delete error; only the operator clear-all propagates it.
- **A helper delete names the session's ROUTING DOMAIN (#9146).**
  `userspace.Manager.DeleteSession{,V6}` used to send
  `syncSessionV4Locked("delete", key, nil)`. A nil value builds a request with
  `routing_domain = 0`, which the helper reads as WIRE_ABSENT and resolves by
  PROBING every routing instance for the bare 5-tuple; when two match it REFUSES
  the delete (#8636 `ambiguous-routing-domain`). The INSTALL that created the row
  had named its domain, so install and delete named different rows. Measured on
  the built wire request:

  ```
  upsert tenant A: 10.0.0.5:1234->10.0.0.9:443/6 routing_domain=100007
  upsert tenant B: 10.0.0.5:1234->10.0.0.9:443/6 routing_domain=100008
  DELETE         : 10.0.0.5:1234->10.0.0.9:443/6 routing_domain=0
  ```

  The ambiguity is reachable without any exotic race. The Go mirror is
  bare-keyed so it remembers ONE row per 5-tuple, but swapping the tenant behind
  that key emits two upserts and **zero** deletes (measured), and the standby
  keys synced sessions BY domain — so it accumulates both rows and a later bare
  delete matches two. Two tenants sharing a 5-tuple is the ordinary case for
  overlapping VRF address space.

  Why it matters more on a standby than the #8636 acceptance assumed: that
  acceptance is *"a refused delete leaks for ONE PACKET, not until idle
  timeout"*, because #8356 re-derives zone policy on the established-session hit
  path. A synced session on a STANDBY receives no packets, so nothing re-judges
  it — it leaks to its idle timeout and is then promoted on failover. An
  acceptance scope written for the operator `clear security flow session` caller
  was silently inherited by the cluster-sync delete.

  The value is already in hand at the delete site (it is fetched for the
  `ReverseKey`), so `deleteScopeVal` carries just its domain onto the request and
  the ambiguity probe never runs. A default-instance session still sends domain
  0, byte-identical to before. **Residual:** the BATCH path
  (`BatchDeleteSessions{,V6}` → `deleteHelperSessionsV4/V6`) still sends a bare
  delete, and that was the path the retired Go conntrack GC used
  (`pkg/conntrack/gc.go` → `DeleteBatchKnownV4`, package deleted in #17155);
  its values exist at the caller but the `DataPlane` interface drops them.
  Tracked separately.
  `ClearAllSessions` is deliberately left bare — it has no values by
  construction and is exactly the caller #8636's refusal was written for.
- Session domain adapters: `SessionStoreOf`, `TelemetryOf`, and
  `NewDataPlaneSessionStore`. The generic `DataPlane` adapter preserves the
  batch-iteration fast path and centralizes cluster/GC companion ownership:
  cluster-synced forward installs create reverse and DNAT companions and roll
  back session writes if companion creation fails. Iteration callers that
  already have the session value must delete through `DeleteKnown*` or
  `DeleteBatchKnown*` so reverse/DNAT cleanup uses the authoritative
  iterator value, preserves persistent-NAT bindings, and keeps the batched
  map-delete fast path. `DeleteWithCompanions*` is retained for key-only
  HA delete messages.

## Callers

`pkg/daemon`, `pkg/cli`, `pkg/api`, `pkg/grpcapi`.

## Dependencies

`appid`, `config`, `networkd`.

## BPF verifier and kernel constraints

These are the project's recurring traps. Read CLAUDE.md for the
authoritative list; quick recap:

- Branch merges lose packet range — re-read `ctx->data` / `ctx->data_end`
  after any branch.
- 512-byte combined stack across call frames — push large locals into
  scratch maps; mark big helpers `__noinline`. **But check what the frame
  is actually made of first (#8249).** In the Rust AF_XDP shim the entry
  program's 400-byte frame had no large named object to move —
  `UserspaceDpMeta` is 96 bytes and `ParsedPacket` ~58 — and over half of
  it (216 bytes) was register SPILL slots from a ~470-line fully-inlined
  function. The scratch-map lever would not have touched the dominant
  term. What worked was OUTLINING work out of the entry program so its
  live values occupy a callee's frame instead: worth 72 bytes. Writing
  the same struct field-by-field through the pointer, to avoid the
  96-byte temporary, was worth only 8 — which is what established that
  the cost was the live VALUES feeding the store, not the temporary.
  `shim_stack_margin_8249_test.go` decodes per-function frames straight
  out of the shipped object and pins the margin; run it before assuming
  which lever applies.
- Variable-offset packet pointers lose range when `var_off` is wide
  (0xffff). Use a constant offset from a validated pointer.
- Mask `meta->l3_offset` (u16) with `& 0x3F` before packet-pointer
  arithmetic so the verifier can track the range (commit `66833c5`).
- `__u16` causes sign-extension (`smin=-32768`) — fails for packet-pointer
  math.
- Pointer bitwise OR is rejected (`if (sv4 || sv6)` where both are
  pointers triggers a compiler `|=` on pointer registers). Use separate
  null checks.
- xdp_zone fails the verifier on kernel 6.12 (NAT64 complexity); passes
  on 6.18+.

### IPv6 extension-header walk: the shim's budget (#4555; re-measured #6884)

> **Re-measured at `3cfca758e` (#6884): the budget is no longer nearly spent.**
> The tracked object was at **784,175 / 1,000,000 — 21.58% headroom** on
> *that commit*. A DATE is not enough here and #8241 is why: `eaf589bac`
> landed the same day and moved the object to **801,448 / 19.86%**, so
> "2026-08-27" names two different budgets. Against the 15% install floor
> (not the 1,000,000 kernel cap) that is 48,552 insns of usable slack, and a
> shape that fits under the cap can still be unshippable.
>
> Measured on kernel 7.0.13, after #6676's runtime `binding_slot` extraction. The
> table below is the #4555 measurement series and is retained because the
> *couplings* it establishes still hold; its absolute counts are a
> snapshot of a tree that has since moved by ~206k insns. Treat any
> absolute figure here as provenance-bearing, not as a current value — run
> `cmd/shimverify` for that.
>
> Counts *may* also vary across kernel versions — verifier instruction
> accounting is not a stable ABI — but that is a **caution, not a measured
> property of this object**: the only cross-kernel measurement taken
> (7.0.0-rc7+ vs 7.0.13, byte-identical object) found **zero** difference.
> Nothing here should be read as evidence that a count moved because a
> kernel did.

The shim's `parse_ipv6` extension-header loop is fully unrolled, so every
iteration duplicates each arm body and its `read_bytes` range
re-validation. It is the single largest consumer of the 1M processed-insn
verifier cap, and the pre-#4555 shim sat at **990,796 of 1,000,000 — under
1% headroom**. Measured on the pinned toolchain via `cmd/shimverify`
(kernel 7.0), varying only `MAX_EXT_HDRS` and whether the generic arm
carries the full #4517 type set:

| `MAX_EXT_HDRS` | #4517 types (135/139/140/253/254) | verdict | processed insns |
|---|---|---|---|
| 6 | no (pre-#4555) | PASS | 990,796 |
| 6 | yes | PASS | 874,873 |
| 7 | no | **REJECT** | — |
| 7 | yes (current) | PASS | 947,188 |
| 8 | no | **REJECT** | — |
| 8 | yes | **REJECT** | 1,000,001 |

Two things to carry away:

- **8 is unreachable.** Do not "just bump it to match userspace" — the
  candidate does not load, and `make generate` fails closed at the #1864
  verify-then-install gate (the tracked `.o` is left untouched).
- **The bound and the type set are coupled.** Widening the generic arm to
  the full #4517 set is what makes bound 7 affordable: folding five more
  next-header values into one shared arm body prunes more verifier state
  than the five extra compares cost. Bound 7 with the narrow set is
  rejected; with the wide set it passes with 5.3% headroom.

**Parity relation.** `MAX_EXT_HDRS` (shim) and `MAX_IPV6_EXT_HEADERS`
(`userspace-dp/src/afxdp/frame/inspect.rs`) are ITERATION counts whose
loops exit differently, so they are deliberately NOT equal:

- the shim spends one iteration per extension header and exits by
  EXHAUSTION carrying the last declared next-header value straight into
  `parse_l4` (no post-loop over-limit check) — it resolves chains of up to
  `MAX_EXT_HDRS` extension headers;
- `walk_ipv6_ext_chain` needs one FURTHER iteration to return the terminal
  and folds exhaustion into the fail-closed `OverLimit` verdict
  (#2292/#4743) — it resolves up to `MAX_IPV6_EXT_HEADERS - 1`.

So the correct condition is `MAX_EXT_HDRS == MAX_IPV6_EXT_HEADERS - 1`
(7 and 8): both walkers resolve 0..=7 extension headers and both refuse 8
or more.

**There is a THIRD walker, and it shares the same depth (#6885).** The screen
extractor (`userspace-dp/src/screen/extract.rs`) walks the chain independently
to find the Fragment header and the L4 for the TCP-flag screens and the
SYN-cookie challenge. It is bounded by a bare `for _ in 0..8` — no named
constant — and, like `walk_ipv6_ext_chain`, spends one iteration on the
terminal, so it too resolves 0..=7 and refuses 8 or more. Measured, not
assumed: `screen_ext_header_depth_agrees_with_the_forwarding_walker_6885`
drives chains of 0..=10 headers through the extractor AND the walker and
requires them to agree at every length.

That test is the third edge of the parity triangle. The shim↔walker edge is
held by the #4555 emitted-facts assertion in `tests_shim_ext_parity.rs`; the
screen↔walker edge was unguarded until #6885, and a divergence there is a
chain one plane screens and the other does not — an ext-header IDS evasion of
the #3120/#4517 class rather than a fast-path miss.

**A fourth site read the chain without walking it (#6886).** The shim's
`classify_native_gre_inner_ipv6` does not walk at all — it reads the inner
IPv6 next-header byte and builds a `UserspaceSessionKey` from it, bailing out
when that byte is an extension header. It hand-listed
`HOP|ROUTING|DEST|AUTH|FRAGMENT`, which was the complete set when written and
stopped being complete when #4517 added Mobility (135), HIP (139), Shim6 (140)
and the experimental 253/254 to the walker; it also never covered
No-Next-Header (59). Those six built a key whose `protocol` field held an
extension-header type instead of an L4 identity.

It now gates on `eh_class(protocol) != EH_CLASS_TERMINAL` — the shim's own
single classifier, the one the walk dispatches on and the emitted class table
is generated from — so the site cannot drift from the walker again. Verifier
cost of deferring to it, measured: 784,175 -> **801,448 insns**, headroom
21.58% -> **19.86%**, comfortably above the floor.

That measurement was reported against the **3.0%** floor, which is what the
build printed at the time. #7720 raised the floor to **15%** in the same window,
so the slack figure it carried (168,552 insns) was stale on arrival. Recomputed
against the floor actually in force: the 15% floor admits 850,000 insns, so the
slack is **48,552**.

The distinction matters because the floor's stated property is that it fires
BEFORE a structural change lands (`UserspaceShimStructuralChangeInsns` = 87,000,
one IPv6 extension-header iteration). At 48,552 slack that property **HOLDS** —
a structural change would take the object to 888,448, past the 850,000 ceiling,
and the floor would fire. Correspondingly `noteFloorNoLongerTripwires`
(`cmd/shimverify/main.go`) does **not** fire here: it returns early when
`slack < UserspaceShimStructuralChangeInsns`, because that is the healthy
direction. It fires on the opposite condition — slack so LARGE that a whole
structural change could land unnoticed, which is how the shim previously reached
0.92% headroom with every gate green.

Whether such a mis-built key could ever HIT is now a bound property rather than
an expectation: `shim_non_terminal_protocols_are_never_installable_by_userspace_6886`
sweeps all 256 values and requires the shim's non-terminal set to be a subset of
what userspace declines to install. It could not have been asserted before
2026-08-27 — pre-#6837 `metadata_tuple_complete` ended in `_ => true` and WOULD
have installed a zero-ported session under protocol 135, which the shim's
mis-built key matches exactly. The two fixes are complementary and the sweep
reds if either regresses.

Note the three walkers carry three DIFFERENT numbers for one shared depth
(`0..8` iterations, `MAX_IPV6_EXT_HEADERS = 8`, `MAX_EXT_HDRS = 7`), which is
why the depth must be bound as an AGREEMENT and never restated as a literal in
a comment. #6885 was exactly that failure: `extract.rs` claimed
"MAX_EXT_HDRS=8 like the BPF parser", and no constant of that name has ever
been 8 while the BPF parser bounded at 6.

**The two mismatch directions are not symmetric.** Only shim-BELOW-userspace
is fail-closed: the shim's unresolved chain leaves the extension-header type
in `ParsedPacket::protocol` with `parse_l4`'s catch-all ports 0/0, so the
session key misses and the packet is redirected to userspace for full
policy — it costs that flow the XDP fast path permanently, nothing more.

That miss is **not** something the shim enforces. The shim probes a session
map userspace writes, so "the key cannot be present" is a claim about the
WRITERS, and #6923 found it false: `metadata_tuple_complete`
(`userspace-dp/src/afxdp/frame/inspect.rs`) accepted every non-TCP/UDP
metadata tuple, so the residual extension-header protocol with ports 0/0
became a `SessionFlow`. That made `flow.is_none()` false, which SKIPPED the
#4743 over-limit drop; an `application any` permit then matched a flow with
no ports to fail on, and the session was installed and published under
exactly the key the shim probes with. The unconditional over-limit refusal
was in fact conditional on policy, and after one packet the chain had a fast
path. Both writers now refuse an IPv6 key whose protocol is one the walk
traverses — the packet path in `metadata_tuple_complete`, and the HA import
in `build_synced_session_key`
(`userspace-dp/src/server/helpers/session_sync.rs`), because the session map
is global and the shim probes whatever row is present regardless of who
wrote it. The refused set is `ipv6_ext_header_is_traversable`, held equal to
the shim's own `eh_class` non-terminal set over all 256 values by
`refused_protocol_set_equals_the_shim_traversable_set`. **A third writer
into `USERSPACE_SESSIONS` must extend that refusal, or this paragraph goes
back to being false.**

Shim-ABOVE-userspace is the direction never to take: the shim would stamp a
full 5-tuple and `l4_offset` for a chain `walk_ipv6_ext_chain` refuses with
`OverLimit`, and hand that meta to consumers that trust it. Independently of
that argument, bound 8 does not load — see the table above.

**`parsed.protocol` is not only a session-key ingredient.** It also drives
pre-session dispatch that terminates in the shim: ESP and non-native GRE to
`cpumap_or_pass` (kernel XFRM / tunnel decap), WireGuard-to-firewall via
`wg_steer_to_kernel`, ICMPv6 NDP 133-137 via `pass_local_control`. Widening
the walked type set therefore re-routes packets between the XSK path and the
kernel path — `IPv6 → Mobility → ESP` reached userspace over XSK before
#4555 and now goes to the kernel stack, matching how `DestOpt → ESP` already
behaved and how userspace-dp classifies the same chain. On the userspace
side `meta.protocol` feeds NAT64 translation and L4 checksum recomputation
(`frame/mod.rs`), so walk agreement matters well beyond telemetry.

**How parity is enforced: the shim EMITS its facts (#4555).** The shim
cannot be executed by userspace-dp's tests — it is `no_std`, built for
`bpfel-unknown-none`. Four successive guards MODELLED it from source text
and every one leaked to a more ordinary edit: a substring test on the
advance arithmetic accepted an added `+ 8`; it also accepted a prepended
`if opt[1] == 0 { break; }` (which rejects the ordinary 8-byte
HbH/DestOpt); pinning whole arm bodies still ignored a statement inside the
loop but outside the `match`; pinning the TEXT `size_of::<FragHdr>()` did
not pin its VALUE; and the struct-layout resolver written to fix that
skipped a field hidden behind a COMMENT.

So the dependency is inverted, in two layers.

**Emitted facts, for the artifact.** `userspace-xdp` emits
`XPF_SHIM_FACTS` — a `#[used]` static whose fields rustc const-evaluates
from the real types and the real classifier: `MAX_EXT_HDRS`,
`size_of::<FragHdr>()`, and a 256-entry table produced by the same
`eh_class` function the walk dispatches on. It lands in its own
`.xpf_shim_facts` section (deliberately not `.rodata*`, which cilium/ebpf
would surface as a runtime map), costs **zero** verifier budget (measured:
947,188 insns with and without it), and `make generate` reads it back out
of the object (`ReadShimFactsFromObject`) into the `shim_facts` block of
`userspace_xdp_manifest.json`.

**The executed walk, for behaviour.** Three scalars cannot witness what the
walk DOES, and claiming otherwise was wrong: four edits to the shim — the
generic advance to `* 16`, the AH advance to `* 8`, a statement added
inside the loop but outside the `match`, and deleting the generic arm's
post-advance bounds revalidation — all left the fact comparison green,
because none of them changes `MAX_EXT_HDRS`, `FragHdr` or `eh_class`. So
the walk itself lives in `userspace-xdp/src/ipv6_ext_walk.rs`, a module
depending only on `core`, which `tests_shim_ext_parity.rs`
`#[path]`-includes and RUNS on a corpus of real chains alongside
`walk_ipv6_ext_chain`. Advance arithmetic, bounds revalidation and
resolvable chain length are compared outcomes, not source-text claims.

The two layers cover different things and both are needed. The corpus
proves the walk behaves identically in the dimensions the shim
represents: terminal offset, terminal protocol, no-next-header,
fail-closed — and, since #6704, the NON-FIRST-FRAGMENT sighting.

`walk_ipv6_ext_headers` returns `ExtWalk { offset, protocol,
non_first_fragment, fragment_seen, exhausted }`. The third field is set when ANY Fragment header the
walk stepped over carried non-zero offset bits (`& 0xFFF8`, RFC 8200
§4.5), which is field-for-field the semantics of
`ExtChainWalk::non_first_fragment_offset_seen` on this side — so the
corpus compares them for EQUALITY at every L3 offset, and
`shim_walk_is_not_more_permissive` (renamed in #14056) pins that a first
and a non-first fragment move that field in both walkers together. Before
#6704 the shim returned a bare `(offset, protocol)` and the fragment
dimension could not be compared from the test side at all; an earlier
attempt to compare it hand-wrote a second walk loop in the test and
asserted `X == X`.

Since #16038 the last field reports walk exhaustion: true iff the loop
spent all `MAX_EXT_HDRS` iterations and still holds a traversable
extension-header type. It is distinct from the #13959 non-first-fragment
early stop (`non_first_fragment`), which is a resolved verdict and never
sets it. `parse_ipv6` returns `None` on exhaustion, so an over-limit
chain to a local or multicast destination drops in the shim
(`XDP_DROP` via the parse-fail / ctrl-disabled transit-drop arms) instead of
reaching a destination-qualified kernel PASS unscreened. The corpus folds
both walkers' exhaustion to `FailClosed`, and
`ext_chain_exhaustion_16038_test.go` executes the retained object end to end.

**The divergence itself is still OPEN, and the sighting is not yet
consumed.** `parse_ipv6` / `parse_ipv4` still pass the bytes at the
resolved L4 offset to `parse_l4`, so on `IPv6 || Fragment(frag_off != 0,
next = TCP)` the shim reads fragment PAYLOAD as a TCP header where this
crate refuses those bytes. That half is **#7494**, and it is blocked on a
MEASURED verifier wall rather than on design: carrying the sighting fits,
while every shape that ACTS on it — masking the parsed L4 values, masking
just the two ports, carrying the flag as a `ParsedPacket` field, forking
the session block with any address-keyed check in the new arm, or gating
the single existing lookup — was rejected by the kernel verifier at
1,000,001 instructions. The branch is free; correlating an L4
register with a packet-derived predicate defeats state pruning. The full
matrix is in #7494; do not attempt the values-suppression shape without
re-running `make generate`.

The budget those shapes must fit inside is SMALLER than the kernel's 1M
cap, and reading the headroom percentage against that cap overstates the
available room by roughly 4x. `shimverify` exits 4 — a hard failure, not a
warning — once headroom falls below the floor, and `build-userspace-xdp.sh`
admits only exit 0 as a measured pass, so the install-blocking ceiling is
850,000 processed instructions rather than 1,000,000. A shape that "fits
under 1M" can still be unshippable.

This paragraph deliberately states NO absolute instruction baseline. The
object's count moves with every shim change, so a figure pinned here goes
stale by the next merge with nobody editing the sentence — the same rot
`TestReadmeFloorFigureMatchesTheConstants` documents one section over. The
figure previously pinned here had drifted 23,547 instructions light by the
time #7494 was picked up, over 1836 commits, with no edit to this file.
The current measurement lives in #7494, dated to the commit it was taken
at, which is where a figure that moves belongs.

The emitted facts, meanwhile, travel with the artifact so a consumer of a
prebuilt object — the Debian packaging path never compiles the shim
crate — can check the walk's constants without a Rust toolchain.

This also fixes a scope gap a compile-time assertion could not: an
assertion in the shim only runs when the shim crate is COMPILED, which the
Debian packaging path never does (`debian/rules` runs `make build`, and the
daemon embeds the tracked `.o`). Facts recorded in the manifest travel with
the artifact and are checkable wherever a prebuilt object is consumed.

No source-text check remains. The exhaustion semantics that make the shim
resolve `MAX_EXT_HDRS` headers were once argued to be unemittable — "a
shape, not a value" — and kept as a narrow source scan. Executing the walk
dissolves that: the corpus walks chains of 0..=10 extension headers and
compares verdicts, so the resolvable length is measured on both sides.

## SR-IOV / driver constraints

- iavf (VF) has no native XDP — generic mode only, ~16% CPU loss.
  i40e/ice on the PF and mlx5_core VFs have native XDP.
- `userspace-xdp` redirects into AF_XDP `xsks_map` / `cpumap` (not the retired
  eBPF `DEVMAP` redirect). When native XDP attach fails as unsupported on an
  interface, `attachUserspaceShimXDP` falls back to generic (skb-mode) XDP and
  records the fallback for the #19110 unintended-generic guard.
- The standalone lab VM uses PF passthrough (i40e) on the WAN interface; all
  other interfaces are virtio with native XDP. Intel VF passthrough (`iavf`)
  falls back to generic XDP and hits the skb-mode cliff.

## RSS hash key: one random key per boot (#11057, #19072)

`tuneInterfaceBuffers` programs the Toeplitz RSS key on every data interface
(`configureRSSHashKey`, `ethtool -X <if> hkey`), and it does so on every
`CompileConfig`, so it also puts the key back over one set by hand.

- **Random, per box (#11057).** A fleet-wide hardcoded key let a remote
  attacker precompute tuple-to-queue placement and aim a flood at one worker,
  so the key comes from the CSPRNG and is never configurable in production.
- **Per boot, not per process (#19072).** `rssHashKeyForBoot` used to draw
  the key once per xpfd process. Every restart, deploy and upgrade therefore
  moved every flow to another worker, and lab A/B arms differed in placement
  by deploy rather than by build. Now the first xpfd process of a boot draws
  the key and stores it in `/run/xpf/rss-hash-key` (mode 0600; the line is
  `v1 <boot_id> <hex key>`). Later processes in the same boot reuse it
  (`loadOrCreateBootRSSKey`, `rss_boot_key.go`).
- **What still changes the key:**
  - a reboot: `/run` is tmpfs, and a stored key for another `boot_id` is
    ignored even where `/run` survives;
  - a factory reset, which wipes `/run/xpf`.
- **Not derived from `boot_id`.** Every local user can read `boot_id`, and it
  travels in journal metadata (`_BOOT_ID`). An unkeyed derivation would be
  predictable, and a keyed one would need a long-lived secret at rest.
- **Trust.** Both the parent directory and the key file are verified on open
  descriptors before reading or publishing:
  - **Parent directory & ancestors (#19095):** walked top-down from `/` one
    component at a time via `openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)`
    and `fstat`-verified on every opened descriptor (no post-hoc path `stat`
    or `EvalSymlinks` TOCTOU). Every ancestor must be a directory owned by
    root (or the process's euid) without non-sticky world write or untrusted
    group write; the immediate parent directory must additionally have no
    group or world write (`mode & 0o022 == 0`). Non-absolute paths and raw
    `.`/`..` segments are rejected before cleaning. On write, missing
    components are created step by step via `mkdirat` (mode 0750), immediately
    opened with `O_DIRECTORY|O_NOFOLLOW`, and `fstat`-validated before
    descending so symlinks at any depth are never traversed. All reads and
    atomic writes (`openat` with `O_CREAT|O_EXCL|O_NOFOLLOW`, `fchmod(0600)`,
    `fsync`, `renameat`, `unlinkat` on error, and parent `fsync`) run relative
    to that verified `dirfd` using only the validated base filename.
  - **Key file (#19072):** opened via `openat` (`O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`)
    and `fstat`-checked to require a regular file owned by xpfd's euid with
    no group or other permissions (`mode & 0o077 == 0`) and holding exactly
    one record. A final symlink is refused, and a FIFO planted at the path
    cannot block `CompileConfig` before XDP attach.
  - The unit keeps `/run/xpf` across stops (`RuntimeDirectoryPreserve=yes`,
    `test/incus/xpfd.service`).
- **Fallbacks.** With no readable `boot_id`, or no writable `/run/xpf`, the
  process uses a fresh key of its own, which was the behaviour before #19072.
  It is never a fixed key.
- **Trade-off, accepted.** Placement that an attacker infers through a side
  channel now holds until the next reboot instead of the next xpfd restart. A
  restart was never a designed rotation.
- **Re-rolling an unlucky placement** (two elephant flows on one worker): a
  restart no longer changes it. Delete `/run/xpf/rss-hash-key`, then restart
  xpfd, and the next start draws a new key.
- **Re-applied on driver re-init (#19097).** `CompileConfig`
  (`tuneInterfaceBuffers` -> `applyAndRecordRSSHashKey`) records each
  RSS-configured data interface and its `ifindex` (excluding non-RSS virtual
  kinds: VLAN children, loopback, tunnels, IPVLAN, macvlan, veth, overlays,
  bridges, bonds, VRFs, dummy) along with any transient initial `ethtool -X`
  failure and the programmed per-boot key onto `ApplyResult`. The daemon feeds
  that set into `RSSKeyReapplier`, hooked into the existing always-on
  `transit-gate-link` RTNL subscription (`transit_gate_link_watch_9848.go`).
  Normal link DOWN/UP (`ndo_stop`/`ndo_open`, including RETH MAC programming)
  and MAC changes keep the same `ifindex` without `RTM_DELLINK` and do NOT
  invoke `ethtool -X`. A VF unbind/rebind, `devlink reload`, PF-initiated VF
  reset/FLR, or module reload that re-registers the netdev (changing `ifindex`
  on `RTM_NEWLINK` or reappearing after `RTM_DELLINK`) schedules a bounded,
  non-blocking, context-cancellable re-application of the exact same cached
  per-boot key via `ethtool -X <if> hkey <key>` with exponential-backoff retry
  on transient errors (`EBUSY`/`EAGAIN`/`ENODEV`), without running a full
  `CompileConfig`. Netlink resubscribe gaps (`ENOBUFS`) reconcile against
  `LinkList` (generation-fenced against concurrent link updates) to catch
  resets that happened while notifications were dropped. Boundary: an in-place
  driver/firmware reset that wipes RSS params without calling
  `unregister_netdev` or changing `ifindex` emits no RTNL re-registration
  signal and is recovered on the next commit or `xpfd` start.
- **Tests.** The package `TestMain` points `rssBootKeyPath` at a temporary
  directory, so no test writes `/run/xpf`.
  `compiler_rss_boot_key_19072_test.go` and `rss_boot_key_test.go` pin:
  - the same key across starts in one boot, and a different key across
    boots;
  - every file trust predicate: mode, owner (root only, and it fails rather
    than skips without root), a symlink, a FIFO with and without a writer
    (each bounded at 5 s), and exact-record format;
  - every parent-directory and ancestor trust predicate (#19095): symlink
    parent (safe target, dangling, intermediate symlink with existing leaf,
    and intermediate symlink 2 levels above missing leaf), group-writable
    (`0770`) and world-writable (`0777` / `0757` / `1777`) parent,
    foreign-owned parent and foreign-owned `0755` / sticky `1777` ancestors,
    non-sticky swappable ancestor vs sticky ancestor, non-absolute / raw
    `.`/`..` / invalid base paths, production `/` root walk, and dirfd-pinned
    atomic write + ephemeral fallback without touching hostile targets;
  - the fallbacks.

  Each predicate has a mutant that only its own cell kills (#19072
  validation in `docs/log/19072.md`).

## Flow export ownership

Flow export (NetFlow v9 / IPFIX) is owned by `pkg/flowexport` on the
**control plane**, driven by `pkg/logging.EventReader` SESSION_CLOSE
events. The userspace dataplane does NOT emit flow packets. The Rust
dataplane once carried a dead `FlowExporter` plus a write-only
`flow_export_config` field that emitted nothing; both were removed in
#2130. The Go→Rust `flow_export` snapshot wire field is retained as
reserved/ignored (the helper deserializes and drops it) to preserve the
#1977 decode-safety tests and avoid a wire-protocol break.

## Byte order

Use `binary.NativeEndian.Uint32(ip4)` for `__be32` BPF fields, **not**
`BigEndian`. cilium/ebpf serializes map values in native endian; the IP
bytes are already in network order on the wire.

## Stale XDP links and refused attaches (#19110)

After an unclean exit (SIGKILL, OOM, panic, a stop-timeout SIGKILL), the dead
process's XDP bpf_links stay attached, held by their pins in
`/sys/fs/bpf/xpf/links/xdp_<ifindex>`. Only the fail-closed `Teardown` unpins
them. A hitless `Close` keeps them on purpose. The next process must replace
them with a FRESH attach (#9847: `Update` does not reinitialize the mlx5 XSK
RQs).

**Why "remove the pin" was not enough.** Unlinking a bpffs pin only schedules
the link's release: `bpf_destroy_inode` → `bpf_link_put` → `schedule_work`. The
release takes rtnl to detach. An attach issued about 1 ms later could overtake it:
- mlx5 refused native with EBUSY ("Can't replace active BPF XDP link"), and the
  loader read that as "native unavailable";
- generic then failed with EEXIST (an arm failure), or succeeded once the
  release landed (a native-capable VF in skb mode with AF_XDP in copy mode,
  which forwarded nothing).

On loss, 9 of 30 SIGKILL restarts hit one shape or the other. A real-kernel cell
on a veth saw the stale link still attached after the old sweep in 37–50 of 50
iterations.

**Reclaim, per interface, synchronously** (`shim_pins.go`).
- `reclaimStaleXDPLinkPin` opens the pinned link, calls `Detach()`
  (`BPF_LINK_DETACH`, which runs the XDP release in the syscall under rtnl),
  then `Unpin`, then `Close`.
- The sweep (`removeUserspaceShimXDPLinkPins(pending)`) reclaims only pins that
  are neither registered in this process nor pending in this compile.
- `attachUserspaceShimXDP` reclaims each pending interface immediately before
  that interface's own first attach. No interface's gap includes its
  neighbours' detaches. A registered link is never reclaimed.
- The registration check and the reclaim are one step under the XDP ownership
  WRITE lease, as are the sweep's registry read and its reclaims. `AttachXDP`
  holds that lease across its attach, pin and registration. There is a second
  attacher outside the daemon's `applySem`: the userspace status loop's
  revalidation reconcile. Without the lease it could register the interface
  between our check and our reclaim, and we would detach THIS process's fresh
  link. Deterministic interleaving cells pin both.
- Each interface finishes its whole sequence before the next starts: reclaim,
  native, then on an unsupported native the generic fallback, at once. A
  neighbour's refusal wait or budget exhaustion can therefore neither stretch
  nor strand it. VLAN children are delegated to their parent and are never
  attached here, so no stacked pair needs a second loop.

The reclaim NEVER aborts the apply. Each failure falls back to the old unlink
(a deferred release), and the attach decides:

| What happened | Outcome | What the attach sees |
|---|---|---|
| no pin (`ENOENT`) | `no-pin` | nothing |
| detached and unpinned | `detached` | a free device |
| not a link: a prog/map pin (exactly cilium's "<path> is not a Link"), or `EACCES` on a file not on bpffs | `not-a-link`, file removed | nothing to wait for |
| load failed otherwise (`EPERM`, `EACCES` on bpffs, `ENOMEM`, any OTHER errno-less error, …) | `deferred-release`, file unlinked | maybe a refusal until the kernel releases it |
| detach failed, unpin worked | `deferred-release` | the same |
| detached, unpin failed | `detached-pin-stuck` | a free device, plus a dead pin the repair replaces |
| detach and unpin both failed | `stuck` | a live link: a refusal, ending in `ErrXDPOccupied` naming this |

Once the link is open, `Close` runs on every path. A nil `Detach` proves the
kernel ran the release. It does not prove the hardware recovered: a driver
error there is only a kernel `WARN_ON`. The attach result is the arbiter.

**`AttachXDP` is fresh-only.** It never loads a pin and `Update`s it; the old
reuse block and `xdpAttachModeMatches` are gone. A pin still present at attach
time is one the reclaim could not remove. Reusing it would bypass the fresh
attach and the refusal wait. `TestAttachXDPIsFreshOnly19110` pins this with a
transitive walk: nothing reachable from `AttachXDP` may load a pin.

**One classifier on every attach path.** The compile pass
(`attachUserspaceShimXDP`) and the #14133 interface-link refresh (with the status
loop's revalidation, which uses the same reconcile) both use the same rules. The
refresh re-attaches a re-probed VF's new ifindex with no commit, through
`AttachShimXDPInterfaces`. The rules are: reclaim first; a refusal is never a
fallback; record an unintended generic.

**The refresh never waits.** The refresh runs under the userspace Manager's
mutex, which RG activation (`UpdateRGActive`), takeover readiness, session
installs and the 1 Hz status poll also need. So its budgets,
`xdpRefreshOccupancyBudget` and `xdpRefreshDiagBudget`, are ZERO (Codex delta
P2-1, R23 NEW-1):
- each interface gets ONE attempt per mode;
- a refusal returns `ErrXDPOccupied` at once, with no generic attempt and no
  occupant probe ("not probed");
- the interface stays fail-closed (no XDP, fence-dropped transit), and
  NOTHING retries the attach automatically: recovery is the next compile (an
  operator commit) or a later link-refresh event for the interface. The
  operator-facing WARN/ERROR lines say so. Two earlier designs retried (a
  record of failed attaches, then a background per-name attach worker); review
  found the record erasable by a partial pass and the worker able to attach a
  reused index, escape config/program/Close fencing and bypass structural
  admission (codex-e, codex-f), so the user removed both;
- a configured RETH data member in that state is a takeover-readiness reason
  from LIVE kernel state, fail-closed
  (`pkg/dataplane/userspace/missing_data_member_19110.go`):
  - **the observation, on the status tick, OFF the mutex:** once per tick
    (1 s), the shim's entry program ID is identified (one info query per
    loaded program, retried next tick on failure, never made by readiness)
    and each configured local RETH data member is looked up by NAME (netlink,
    250 ms socket timeout). Every observation carries its OWN timestamp,
    taken before its lookup. The pass publishes one verdict, recording the
    config authority and the program it was made against, aged from its
    EARLIEST observation; old evidence is never re-stamped;
  - **readiness serves that verdict** with no lookup and no info query. It is
    called under the mutex that `UpdateRGActive` (the HA cutover) also needs,
    by the daemon's RG reconcile loop (every 2 s and on each triggered pass,
    once per RG; its result reaches the election through `SetRGReady`) and by
    the metrics scrape. A member is "unverified" (NOT ready) when the verdict
    was made against another config or program, when the loaded program could
    not be identified, when its earliest observation is older than 3 s, or
    when it lacks the member. Positive evidence is XDP attached to the
    member's CURRENT ifindex with the shim's own program ID; absent, not
    attached, a foreign program or a failed lookup is the reason "... has no
    XDP shim attached (kind)", blocker `xdp_missing_data_member`. The scope is
    F4's: peer alive blocks; a lone owner gets an ERROR log and the
    peer-alive-form metric instead;
  - **"attachment required?" is separate from attachment freshness.** Not
    required, never a blocker: a member whose base row is administratively
    disabled (`baseRowAdminDisabled`: its own `disable`, or a disabled
    untagged unit 0 on the same netdev; pure config, so it holds under any
    verdict), and a member with known non-Ethernet framing
    (`ShimAttachRefused`), classified from every lookup whether or not the
    program could be identified, and kept across verdict staleness while the
    verdict was made against the current config AND the member's device is
    the one observed. Device identity is the member's **link generation**
    (user decision after codex-h). `RefreshInterfaceRowsForLink` bumps it
    first, before any early return, for each member whose device changed:
    the member its event names (a re-create that kept its ifindex), and every
    member whose ifindex, re-resolved by name, differs from the last one
    recorded (add, remove, re-create; this also catches a member whose own
    event the daemon's debounce coalesced into another name). The compile
    records the baseline from the ifindexes it already resolves, so an
    unrelated link event leaves the exemption alone. Each observation is
    stamped with the generation read at pass start, before its lookup, and
    readiness keeps the exemption only while the stamp equals the current
    generation: a plain comparison, no I/O. So a member replaced by an
    Ethernet NIC with no shim, under an unchanged config, is a blocker at
    once (inside the freshness window too), and stays one with the tick loop
    stalled; an observation that raced the replacement carries the old
    generation and cannot exempt the new device. These are the refresh
    path's structural attach exclusions. NO shim program loaded is
    a distinct state (the check is skipped; other reasons block); a loaded
    program that cannot be identified is not that state;
  - **identity without side effects:** readiness reads the loaded program
    through `EntryProgramIdentity` (`peekEntryProgramLocked`, allowlisted in
    the #2114 registry canary), which has no lookup hook, no obsolete-access
    count, no log and no syscall. `lookupProgramLocked` would count and WARN
    on a Teardown-retained registry while the caller holds its mutex;
  - cost: per tick, one netlink lookup per configured member plus one info
    query when the loaded program changed, all off the mutex. Logs are on
    change, keyed on a stable kind.

Waiting would buy nothing: a refresh never has a dead process's stale link to
wait out, so a refusal there is the persistent kind (an upper device,
tcp-data-split, a memory provider). The mutex hold is the reclaim's synchronous
detach plus one attach syscall per interface, and neither syscall is bounded by
this code. The mutex is not released mid-reconcile, because that would let
another publication interleave with a half-attached snapshot. The reconcile is
still ONE `AttachShimXDPInterfaces` pass, so a non-zero budget could never
multiply by the interface count.

**A failed native attach detaches nothing** (R23 NEW-2). The compile and the
status-loop refresh can attach the same ifindex concurrently, because only the
compile holds `applySem`. A failed fresh attach registered nothing, so the old
post-failure `DetachXDP` could only find the OTHER attacher's link. Both paths
now call `settleFailedNativeAttach` instead. Under the ownership lease, it
leaves a registered link alone (no generic attempt, no record). Otherwise it
discards the unobservable detach debt and clears the native flags, which is
what `DetachXDP` did for an absent link. A fallback is recorded only when THIS
call's generic attach succeeded, never on "already attached".

**Tests never touch the production pins.** Tests that reach the attach path
must redirect `linkPinPath` (`SetLinkPinPathForTest`).
`SetXDPTransitionSeamForTest` does that redirect itself while the seam is
installed. As a backstop, every reclaim, sweep and pin repair panics in a test
binary that targets `/sys/fs/bpf/xpf/links`. This package installs the guard
from `pin_dir_guard_19110_test.go`. The userspace `TestMain` gives its whole
test binary a private pin directory and calls `GuardProductionPinDirForTest`.

**Pin presence is not proof.** `ensureXDPLinkPinned` keeps a pin only if it
names the registered link (the same kernel link ID, `pinnedXDPLinkIsOursFn`).
Otherwise it removes the pin and re-pins this link.
- **Why:** a reclaim that detached a link but could not unlink its pin leaves a
  dead pin. The sweep's keep set preserves it for a registered ifindex, so
  without this check `Close` would hand a hitless restart a dead link.
- **Where:** `AttachXDP` runs the repair when its fresh `Pin` fails.
- **Close:** `Close` counts a failed repair as missing, and reports the
  shutdown as not hitless. It says those links "may have detached with their
  handles", because an inconclusive identity check does not prove they did.

**A refusal is retried, never a fallback** (`xdp_attach_occupancy_19110.go`).
EBUSY and EEXIST are kernel refusals. They are not proof of an occupant:
- `dev_xdp_install` returns EBUSY for tcp-data-split and memory providers;
- `dev_xdp_attach` returns EEXIST for an XDP program on an upper device.

The kernel makes those checks in generic mode too. So `attachWithin` retries
the same mode with backoff (25 ms doubling to 200 ms) and reclassifies EVERY
result: an EEXIST that becomes EINVAL is an unsupported device and falls back
to generic as before. One deadline is shared by the whole pass
(`xdpOccupancyBudget`, 5 s), not one per interface. It is armed by the pass's
FIRST refusal, so detaches and successful attaches BEFORE that never consume it.
From then on it is wall-clock. A refusal that outlives it
fails the apply with `*XDPOccupiedError`. That error wraps both
`ErrXDPOccupied` and the kernel's errno, and it carries a diagnostic:
- the target's `IFLA_XDP`, and every upper device carrying XDP, read on a
  dedicated netlink handle with a 250 ms socket timeout;
- the whole probe bounded by an AGGREGATE `xdpOccupancyDiagBudget` (1 s),
  armed at the pass's first give-up;
- when the probe finds nothing, fails, or runs out of budget: "occupant
  unknown";
- at most ONE probe in flight, process-wide. A probe abandoned at its budget is
  not cancelled; it runs until its own netlink timeouts end it. A later pass
  reports "unknown" rather than stacking another.

The diagnostic never changes the classification. Timing: the `BPF_LINK_CREATE`
and `BPF_LINK_DETACH` syscalls block on rtnl and are NOT bounded by this code.
So "about 7.5 s worst case on loss" (the budget plus three mlx5 detach+attach
pairs) is an estimate, not a bound.

**Which locks the waits hold.**
- **The compile pass holds `applySem`.** It runs inside an apply, and a
  takeover's RG activation also needs `applySem`: `republishConnectedRGSync`
  runs before `SetRGActive`. So a node that is mid-apply with a PERSISTENT
  refusal, when its peer dies, delays that activation by up to about 6 s: the
  5 s budget, plus 1 s of diagnostic, plus the unbounded syscalls. The crash
  promotion itself is not delayed. Before #19110, a refused attach failed in
  milliseconds and arm-failed the node instead. This is a narrow double fault,
  because without a persistent refusal the wait is zero.
- **The refresh path holds the userspace Manager's mutex and does not wait**
  (see "The refresh never waits" above). Its hold is the same syscalls it made
  before #19110 plus the reclaim's synchronous detach, with no sleep and no
  probe.

**Unintended generic data members (F4).** `recordGenericFallback` remembers the
native error that sent an interface to generic. `UnintendedGenericXDP` reports
it unless the error was EOPNOTSUPP: `dev_xdp_attach` returns that exactly when
the driver has no `ndo_bpf`, as on iavf, and that generic is the supported
deployment. This is deliberately FAIL-OPEN. EOPNOTSUPP does not prove "no
`ndo_bpf`": virtio-net returns it for a configuration refusal while the host
implements GRO_HW/CSUM, and such a generic member stays exempt, as every generic
member was before #19110. A `DetachXDP`, `Teardown`, or a fresh process clears
the record. A
RE-COMMIT DOES NOT: the registered generic link short-circuits `AttachXDP`
("already attached"), so no native attempt is made. After fixing the native
refusal (for mlx5, LRO and HW-GRO off), RESTART xpfd. The ERROR log says so.

The userspace Manager turns a RETH data member in that state into a
takeover-readiness reason; see `pkg/dataplane/userspace`,
`generic_data_member_19110.go`. The reason is computed LIVE from this record
each time readiness is asked; only the member map is cached. That map follows
the config AUTHORITY, the most recent compile. A refresh or revalidation only
re-resolves that config's members to their (possibly new) ifindexes. A stale
retained publication can never install its own, older membership. So a post-
acceptance `DetachXDP` lifts the blocker at once. Two scope choices are
deliberate:
- **The reason is per-RG for takeover readiness (#19176), node-wide for
  metrics.** `TakeoverReadyForPeerRG(peerAlive, rgID)` scopes a generic or
  missing/unverified RETH member to the RG(s) of that member's RETH (failing
  closed to all data RGs only when a member's owning RG cannot be determined),
  so a broken member on RG2 does not withhold RG1. Unscoped queries
  (`TakeoverReady`, `TakeoverReadyForPeer`, `HATakeoverReadiness`) pass
  `rgID <= 0`, so node-wide Prometheus metrics still surface any broken member.
- **A symmetric fault on the same RG costs up to 2 min on a cold boot.** If
  both nodes are provisioned identically (both members generic or missing on
  the same RG), each sees the other alive and neither is ready for that RG. On
  a cold boot no node owns that RG until the degraded fallback
  (`DefaultDegradedPromoteTimeout`, 2 min). A crash takeover is NOT delayed:
  on a genuine peer loss the election bypasses readiness.

A member with NO XDP at all (a failed refresh attach) is the companion
`xdp_missing_data_member` reason, with the same two scope choices and no
automatic retry; see "The refresh never waits" above. A PRIMARY in that state
keeps its RGs on readiness alone (readiness gates taking an RG, not keeping
one); peer-driven takeover on member-shim debt is #19140.

Cells:
- `xdp_attach_occupied_19110_test.go` and `xdp_stale_link_release_19110_test.go`
  compile at master, which shows them RED;
- `xdp_reclaim_19110_test.go` and the userspace
  `generic_data_member_19110_test.go` use the new seams.

The real-kernel cells are registered in `pkg/memlockcensus`. Record:
`docs/log/19110.md`.

### The published member classification (#19140)

`classifyDataMembersLocked` (`member_shim_verdict_19140.go`) is the readiness
classification above, structured. It classifies each configured local RETH
data member as one of:
- **attached;**
- **missing:** absent, not attached, or a foreign program;
- **unverified;**
- **not-required.**

`missingDataMemberReasonsForRGLocked` and `genericDataMemberReasonsForRGLocked`
format readiness reasons from the config authority scoped to the queried RG
(`TakeoverReadyForPeerRG`, #19176): each `DataMemberShimState` carries the
sorted positive RG IDs of the RETH(s) it serves (`RGs`) plus `RGUnknown` when
any served RETH has no determinable positive RG (fail-closed to all data RGs).
Unscoped queries (`TakeoverReady`, `TakeoverReadyForPeer`, `HATakeoverReadiness`)
pass `rgID <= 0` so node-wide Prometheus metrics continue to surface any broken
member. So readiness and the published view cannot disagree;
`TestMemberShimVerdictMatchesReadiness19140` and `missing_data_member_19176_test.go`
pin that.

The classification is published under the mutex into an `atomic.Pointer`
whenever an input changes:
- an observation pass;
- a link-generation bump in `RefreshInterfaceRowsForLink`, so a device change
  downgrades a framing exclusion to unverified at once;
- a compile, a new membership authority.

`(*Manager).DataMemberShimVerdict()`, and its `LegacyDataPlaneAdapter`
passthrough, reads it LOCK-FREE. The daemon's member-shim debt producer
(#19140) must not wait on the mutex that the HA cutover holds across helper
round trips (#18711). The snapshot carries:
- the config it was classified against;
- `At`, the verdict's earliest observation. A reader judges the age itself,
  because a stalled tick loop publishes nothing new;
- `Checked`: false when there is no configured member or no shim program.

## Arm-coverage proof (#5275, gated by `pkg/daemon` since #7191)

`armproof.go` computes and publishes whether the dataplane is genuinely armed
for the surfaces the current config requires. `pkg/dataplane` itself computes
and publishes the report without disarming locally; **`pkg/daemon`
(`evaluateArmCoverage`, `pkg/daemon/daemon_arm_coverage_7191.go`) actively
consumes `Ran && Uncovered > 0` (`ArmCoverageReport.WouldGate`) on the apply
tail and disarms forwarding whenever any required surface is uncovered**
(#7191, #9804, #20460). Treat `Uncovered` / `WouldGate` semantics as a live
production gate contract, not observe-only telemetry.

Why a measurement phase: "armed" today is weaker than the proof.
`attachUserspaceShimXDP` treats a **native** XDP attach failure as a warning —
it detaches and re-attaches in generic (skb) mode, and only a *generic* failure
returns an error. The exception, since #19110, is a kernel *refusal*
(EBUSY/EEXIST): that is retried within the pass budget and never becomes a
generic fallback (see "Stale XDP links and refused attaches" below). A box therefore reports itself armed while running the whole
shim on the fallback path.

**Which stage this measures.** The plan's §5 takes the *final* proof after the
last mutation that can invalidate it — networkd, the RETH MAC link-cycle, and
the AF_XDP rebind / deferred-worker reapply. This proof runs inside
`CompileUserspaceShim`, i.e. at the **preliminary** attachment stage: it proves
the attach-point **inventory** and *reports* the program instance each tracked
`bpf_link` carries — it does **not** verify that instance is the shim's (see
the residual below) — and cannot see XSK binding readiness. The number it emits
is therefore the *preliminary-stage* divergence rate, a lower bound on the
gate's — not the gate's own rate.

Each surface resolves to exactly one of four kinds. The decisions below are
stated deliberately, not left to emerge from how the readback happens to be
written, because a later "tighten the proof" change would otherwise flip a
supported deployment to fail-closed with nobody intending it. Each is pinned by
a test in `armproof_5275_test.go`.

| Kind | Meaning |
|---|---|
| `direct` | A shim instance is attached here. **Native and generic both count.** |
| `delegated` | No attach is expected here by design; the **parent** covers it, and the parent is a required surface that itself classified `direct`. |
| `skipped` | The **compiler** declined to arm this surface and the compile still succeeded. A **third, distinct unknown**: neither proven covered nor proven forwarding-without-policy. `WouldGate` deliberately excludes it — see below. |
| `uncovered` | Nothing here and no proven delegate — including a failed readback, and a declined surface whose netdev was not proven down. |

- **Generic (skb-mode) counts as armed.** It still steers packets to
  userspace-dp and still enforces policy, at roughly 16% CPU overhead from the
  per-packet `sk_buff`. #5275 exists to prevent a *policy-free* kernel, and a
  fallback box is not policy-free. iavf SR-IOV VFs have no native XDP support at
  all, so this is a supported steady state — failing it closed would brick a
  supported deployment to prevent a condition that is not occurring.
- **The attach mode is read from the kernel, never from compile bookkeeping.**
  The native→generic fallback happens once and the resulting `m.xdpLinks` entry
  survives every later compile, so `AttachXDP` short-circuits on "already
  attached" and a per-compile record is empty from compile #2 onward while the
  box is still on skb-mode. Sourcing the flag from such a record would log "went
  native" on every commit after the first, on precisely the population this
  phase exists to count.
- **VLAN sub-interfaces are delegated, and the delegation is resolved.** Under
  the userspace shim a VLAN child is never attached (both attach loops skip it;
  it is recorded in `Manager.VlanSubInterfaces`) because the parent's XDP sees
  VLAN-tagged frames before kernel VLAN demuxing, and attaching the child breaks
  IPv6 NDP under generic-mode `XDP_PASS`. Policy is enforced — at a different
  attach point. A proof demanding an instance on every mapped attach point would
  fail every VLAN deployment; one that skipped VLAN children would pass a
  surface whose coverage was never checked. So the parent must be a **required**
  surface that itself classified `direct`, or the child reads as uncovered — a
  link that merely happens to be tracked is not enough, because an
  enabled→disabled commit leaves the old parent link in place while the parent
  is admin-DOWN and about to be torn down.
- **The delegate's `ParentIndex` is only read once the child is proven to be an
  802.1Q device.** vishvananda/netlink folds `IFLA_LINK` into
  `LinkAttrs.ParentIndex` in the *common* attribute loop, for every link kind —
  and what `IFLA_LINK` means is per-kind: a macvlan/ipvlan's lower device, a
  tunnel's bound device, and, the sharp one, a **veth's peer**, which for a
  cross-namespace pair is an ifindex in the *foreign* namespace that can
  numerically alias any local interface. Both branches that can make a child
  read as covered — the proven-down promotion to `skipped` and the delegation to
  a covered required parent — would then let an unrelated local interface answer
  for it, and both directions are **under**-counts that hide a live forwarding
  Note also that the create/adopt split was structural rather than intentional
  in a second place (#8122): the `accept_ra=0` write sat below `netlink.LinkAdd`,
  so the adopt branch returned before reaching it and a VLAN child that
  **pre-existed the daemon** with `accept_ra=1` kept it. Both paths now call one
  `disableAcceptRA`. The gap was narrow — `pkg/networkd` emits `IPv6AcceptRA=no`
  for every managed interface and daemon bring-up sets `default/accept_ra=0`, so
  a child created after bring-up inherits 0 — but it does not self-heal on an
  ABORTED apply, because `d.networkd.Apply` is guarded on `applyResult != nil`
  and the re-assertion is skipped precisely when the abort leaves the child
  adopted.

  surface with no shim. It is reachable: `ensureVLANSubInterface` adopts *any*
  existing device named `<phys>.<vid>` without checking its kind, the ifindex is
  recorded as a delegated child, the userspace attach loop skips it, and the
  unmanaged sweep will not remove it because the name's prefix before `.` is a
  managed interface. So `coverDelegated` requires `Link.Type() == "vlan"`
  (`vlanLinkKind`) and otherwise reports `uncovered` with `Via` left zero —
  naming a bogus parent would repeat the same confusion in the log.
- **…and only once the parent is proven to be in THIS namespace.** The kind
  belt is necessary, not sufficient: a genuine 802.1Q device whose `real_dev`
  was left in another namespace keeps kind `"vlan"` and keeps a `ParentIndex`
  that now names an ifindex *over there*, aliasing local ifindexes just as
  freely. `coverDelegated` therefore also requires
  `LinkAttrs.NetNsID == netnsIDLocal` (`-1`). The kernel emits
  `IFLA_LINK_NETNSID` exactly when `link_net != dev_net`, and netlink seeds
  `-1` and overwrites it only from that attribute, so `-1` means "local
  parent". The test is `!= -1`, **not** `> 0`: a foreign parent's nsid is
  commonly **zero** (measured), and netlink parses the wire `s32` unsigned
  (`int(native.Uint32(...))`), so a wire `-1` arrives as `4294967295` — which
  `!= -1` still rejects, conservatively.
  - An earlier revision of this document claimed such an orphan is forced
    admin-DOWN, that `LinkSetUp` fails `ENETDOWN`, and that it is therefore not
    a live surface. **That was wrong**, and the experiment behind it only
    reproduced because it left the foreign `real_dev` DOWN. Re-measured: with
    the `real_dev` down, `LinkSetUp` does fail (rc=2, `ENETDOWN`, oper=down);
    bring it **up in its own namespace** and the orphan comes up
    (`up|broadcast|running`, oper=up) and forwards. `vlan_dev_open` refuses only
    while the `real_dev` is down.
- One limit is stated rather than assumed: the checks bind the *kind* and the
  parent's *namespace*, not the *configured* parent — an adopted VLAN stacked on
  a different local device delegates to that device, which stays honest because
  the parent's XDP really does see its tagged frames. The adoption itself is a
  separate production defect; these belts only stop the proof from laundering it
  into a covered count.
- **A surface the compiler declined to arm is not silently absent.**
  `compiler_iface.go` soft-skips **four** ways, each leaving the compile
  *successful* and the surface out of `pendingXDP`: the interface was not found,
  the VLAN child could not be created, the interface is administratively
  disabled, and — one frame up in `programZoneMaps` — the zone slot is nil. Each
  records an `UnarmedSurface`. The first three also emit a compiler-side `slog`
  line; the nil zone slot emits none, so the proof's own per-surface line is the
  only place it becomes visible.
  - **What that record SAYS was wrong for one of the four (#8122).** The skip
    branch labels its record `"VLAN sub-interface create failed"` for anything
    that is not `errVLANAdoptRefused` — and two of `ensureVLANSubInterface`'s
    error returns happen AFTER `netlink.LinkAdd` has already succeeded: the
    created link could not be found again, or `LinkSetUp` refused. Both were
    filed as creation failures for a link that WAS created. That is the same
    false-statement harm #6916 named one branch over: the sentence that sends an
    operator looking for a creation error that never happened, while the actual
    fault goes unnamed. `errVLANBringUpFailed` marks those two, and the label
    becomes `"created but could not be brought up"`.
    It deliberately does **not** change the disposition — `errVLANCreateFailed`
    is still the only sentinel that fails the apply, for the reason its own
    comment gives: the link exists, `compileFirewallFilters` resolves it, and
    the #6893 harm does not arise. A cell pins that the gate did not widen.
  - **The ADOPT path is not one of the four, and that is the residual #8122
    records.** An adopted child whose `LinkSetUp` nudge fails stays in the
    dataplane, is armed, and is DOWN. It is `CoverageDirect` and correctly so —
    the arm-coverage proof is about attachment, and a down-but-attached child is
    attached. Nothing forwards through it, the apply reports success, and the
    only thing that says so is a `slog.Warn`, which now names the consequence
    rather than the failed call. A fourth record type was considered and
    rejected on measurement: `UnarmedSurface` is consumed by this proof
    (`armproof.go` turns each into a `CoverageSkipped` surface), `StillForwarding`
    documents the opposite condition, and `UnappliedFilterBinding` — the
    precedent for adding a type — has no production consumer outside its own
    tests. A record nothing reads is not observability.
  - `skipped` is **not** a claim that nothing forwards. Ordinary compiler
    skips remain the third unknown: the compiler did not look, so the proof
    cannot say. `WouldGate` excludes them because a clean `disable` is a
    legitimate operator action and folding every one into would-gate would
    swamp the measurement this phase exists to take. Known raw-L3 refusals are
    the deliberate #9804 extension: they retain `StillForwarding` and their
    exact reason, but the closed `Unshimmable` marker renders them as reported
    `CoverageSkipped` surfaces rather than gate failures. Unknown framing
    values never receive that exemption and remain `CoverageUncovered`.
  - A VLAN child whose parent was declined and **proven down** inherits
    `skipped`, not `uncovered`. `compiler_iface.go` appends the child ~130 lines
    *above* the `isDisabled` check and never appends a disabled parent, so a
    clean `set interfaces ge-0-0-2 disable` leaves `ge-0-0-2.50` in the required
    set with its delegate outside it. Reading that as uncovered would drive
    would-gate on a legitimate operator action, on precisely the interface shape
    both reference deployments run (`reth0.50`/`reth0.80` on the loss cluster,
    VLAN 50 on the standalone VM) — an inflated baseline is the failure this
    phase exists to prevent. A VLAN device cannot pass traffic while its real
    device is DOWN, so a proven-down parent proves the child is not forwarding
    either. If the parent's `LinkSetDown` *failed*, the child rides a netdev that
    may still be up, zoned and XDP-less, so it stays `uncovered`.
  - The sharp case is promoted: a `disable` whose `netlink.LinkSetDown` fails
    (or whose link never resolved, so the down was never attempted) leaves the
    netdev up, still address-reconciled, still in a zone, still forwarded
    through, with no XDP — reported `uncovered`. `disabledSurfaceRecord` makes
    that judgement, split out so it is unit-testable; producing the condition
    needs `CAP_NET_ADMIN`, deciding what it *means* does not.
  - Absence is not assumed from an error nobody read. `net.InterfaceByName`
    reports a genuine absence and a netlink **dump failure** through the same
    `*net.OpError`; a dump failure proves nothing about whether the netdev
    exists, so `missingInterfaceRecord` treats a wrapped `syscall.Errno` as
    possibly-still-forwarding.
  - The nil zone slot is recorded at **zone** level (`zone:<name>`) and stays
    `skipped`: `zone.Interfaces` is precisely the deref the nil guard prevents,
    so its surfaces are unknowable there. It is an enumeration gap the
    measurement can now see — and it is reachable on the HA config-sync path,
    where the rate was previously biased optimistic.
  - One record per surface, keyed on `(Name, Ifindex)`. `mapZoneInterface` runs
    once per *zone reference* and the per-phys dedup sits below the skips, so an
    interface named by two zones would otherwise be counted twice; a repeat
    sighting never downgrades the classification. The key is why the record must
    name the **configured** surface: `mapZoneInterface` resolves `reth0.50` to
    its parent *before* the lookup, so filing a missing child under the parent's
    name folds every child of one absent parent — and the parent's own record —
    into a single entry, while a parent that resolves yields one record per
    surface. `missingInterfaceRecord` therefore takes the VLAN id and names
    `<parent>.<vid>`, keeping the parent in the reason.
- **`XDP_ATTACHED_MULTI` counts as generic.** It means programs are attached in
  more than one mode. The kernel refuses native and generic together
  (`dev_xdp_attach`: "Native and generic XDP can't be active at the same
  time", EEXIST), so MULTI needs an offloaded program beside one of them. The
  native-fallback path no longer calls `DetachXDP` at all (#19110, R23 NEW-2).
  Counting MULTI as generic is the conservative reading: reading it as native
  would undercount the slow-path population, the same direction as the defect
  that moved the flag to the kernel.
- **Residual: the program instance is reported, not verified.**
  `xdpLinkProgramID` accepts **any** readable program id. It does not compare
  it against `m.programs[m.XDPEntryProgram()]` — the program `AttachXDP`
  installs — and does not check `Info.XDP().Ifindex` against the ifindex being
  proved. A `direct` verdict therefore means *an instance exists here and this
  is its id*, not *the shim covers this surface*. It is sound today only by an
  invariant held **elsewhere**: every writer of `m.xdpLinks` installs
  `m.programs[m.XDPEntryProgram()]` (`AttachXDP`'s fresh attach and its
  pinned-link `Update` reuse, plus `swapXDPEntryProg`, which updates the links
  and only then renames the entry program), post-#1476 `m.programs` has a single
  shim writer with the legacy entry program never loaded, and nothing outside the
  package can reach a tracked link (`Program(name)` is a read-only getter;
  `m.xdpLinks` has no accessor). So a mismatch is not a state this tree can
  produce, and adding the comparison to a *diagnostic* would measure nothing
  while adding a new way to report a false `uncovered` — an unreadable expected
  program. **The gating PR must add it**: a build that withholds ownership,
  forwarding and route/VIP advertisement cannot rest its refusal on an invariant
  upheld by its callers, and it has to decide the direction this phase has no
  evidence for — whether an unreadable expected program fails closed. Plan
  §13/D1 carries the same split.

`CoverageUncovered` is deliberately the zero value: an unpopulated entry must
read as *not* covered, so a partially-built report can only ever be more
conservative.

**Observe-only, stated exactly.** The proof writes no Go state — not the
`Manager`, and not the `CompileResult` it is proving (link resolution uses the
non-memoising `peekLinkByIndex`, not `cachedLinkByIndex`). It does read live
kernel and bpf state, and the cost is per surface *kind* rather than uniform: a
`direct` surface with a tracked link costs one `RTM_GETLINK` for the attach mode
plus one bpf_link info call for the program identity, and nothing at all when no
link is tracked; a `delegated` surface costs at most one `RTM_GETLINK` to
resolve its parent and never a bpf_link call, because it reuses the parent's
already-computed classification; a declined surface is rendered from its
recorded struct and costs nothing.

**One summary line per compile, not per apply.** A single daemon apply compiles
twice on the RETH deferred-MAC path (`reapplyAfterDeferredMAC`), so the apply
generation is folded into the stage label (`stage=post-attach#7`) to keep the
two records apart. The summary line is emitted even when the proof enumerated
nothing, carrying `ran=true`: suppressing it would make "nothing to arm", "the
proof never ran" and "this build has no proof" identical in a log archive.
Beyond the summary, `uncovered` surfaces add one `WARN` each and `skipped`
surfaces one `INFO` each — a fully-covered box stays at the single line, and
the two levels are deliberate: `WARN` is the would-gate set, while a skip's
dominant member is a clean `disable`, so logging it at `WARN` would train
operators to ignore both.

## Test fixture Unix-socket paths

AF_UNIX `sun_path` is 108 bytes including its terminator, leaving 107 bytes for
the pathname. Go 1.24.9 (`go.mod`, test runners, and CI) places `t.TempDir()`
below `TMPDIR` with uncapped test names (ignoring `GOTMPDIR`), while Go >=1.26
places it below `GOTMPDIR` with a 64-byte name cap (#19552). An inherited long
`TMPDIR`/`GOTMPDIR` or a long test/subtest name can therefore make an otherwise
valid socket fixture path exceed the kernel limit.
Socket-only fixtures use the package's existing `shortSockDir9322(t)` helper;
keep unrelated non-socket temporary files on `t.TempDir()`. The crash-window
fixture executes its helper binary too, so its short fixture directory is a
direct child of `/var/worktrees`. That root-owned sticky parent passes the
helper-path trust check. Do not mask long test-name overflows by ad-hoc
`TMPDIR`/`GOTMPDIR` overrides in individual test recipes.
