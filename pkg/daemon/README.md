# pkg/daemon

Daemon lifecycle and orchestration. Loads the configured dataplane backend,
applies compiled config to all subsystems (routing, NAT, DHCP, cluster, ...),
handles signals
(SIGTERM/SIGINT shutdown; SIGHUP explicitly ignored — no reload-on-HUP,
configuration changes go through commit, #15084), and wires the commit-atomicity
semaphore (#846) so `Store.Commit()` and `applyConfig()` always run
together.

This is the package `cmd/xpfd` instantiates. It depends on essentially
every other internal package.

The daemon stores dataplane backends behind `dataplane.RuntimeDataPlane` and
uses the split config, HA/fabric, sessions, telemetry, and link-cycle domains.
The runtime dataplane is published through ONE synchronized point (#2114):
`Daemon.dpCell` (`atomic.Pointer[dpSlot]`) with the `dataplane()` /
`setDataplane()` accessor pair — the `natPoolAlarm` (#2116) idiom. Every
in-package ACQUISITION of the handle goes through the accessors; a
`pkg/daemon` AST canary (`daemon_dp_canary_test.go`) fails the build on a
direct `.dpCell` reference outside them. Readers that nil-check AND use
the value load ONCE into a local (the plan's §5.3 snapshot boundaries: one
load per sampler/watchdog tick, per event/request callback, or per
straight-line block — never per-element). `setDataplane`'s kind-gated
guard keeps a non-nil interface wrapping a nil value (any nillable kind)
out of the cell.

**Publication is not lifetime.** The cell answers "what is published
now?"; it does not bound how long a handle someone already took stays
usable. Two consequences the code makes explicit:

- **Escaping consumers.** Five things outlive a single call. The three
  OPERATOR-FACING management servers — gRPC, REST, and the console CLI —
  do NOT receive the backend handle: they receive `liveDataPlane`
  (`daemon_dp_live.go`), a daemon-owned indirection that re-reads the cell
  on every method, so a later `setDataplane(nil)` is immediately visible
  to them. ONE of the two DATA-PATH consumers is deliberate
  capture-once wiring, and is documented as such rather than claimed
  converted: cluster `SessionSync` takes the DECOMPOSED
  `dataplane.SessionStore` / `dataplane.Telemetry` domains (a live
  indirection would put an atomic load + interface assertion +
  `SessionStoreOf` allocation on every per-session step). The OTHER — the
  userspace event-stream loop — is NOT capture-once: it re-resolves the
  provider, the stream instance AND the session-delta drainer from the
  cell on every poll tick (#6743 r6-F4 for the first two — it used to
  capture a provider at Phase 5 from the constructed-but-unarmed bootstrap
  backend and keep polling it after an arm failure cleared the cell; r7-F1
  for the drainer, which stayed captured at loop entry and kept draining a
  disowned backend at 10 Hz on the fast fallback branch) and re-installs
  its callbacks when a rollback + corrected re-arm replaces the stream
  instance. #7017: that last clause was true of the CLUSTERED loop only.
  `runUserspaceEventStream`'s standalone (no-cluster) arm called
  `wireUserspaceEventStreamCallbacks` and RETURNED with it, so it never ran
  the `es != wired` re-install and a replacement stream on a standalone
  daemon got no callbacks at all — its dataplane events accumulated in the
  callback-not-ready queue, and RT_FLOW records stopped reaching `show
  log`, syslog and the flow exporter until the daemon restarted. That arm
  now runs `watchUserspaceEventStreamCallbacks`: the same 500 ms cadence
  and the same first-wire behaviour, but it never returns and applies the
  same instance-identity re-install every tick. It is registered on the run
  WaitGroup, and `runShutdownSequence` calls `stop()` before `wg.Wait()`,
  so it joins within one tick of shutdown.
  `handleEventStreamFullResync` likewise resolves its session
  exporter from the cell on every call, so a full resync after a rollback
  + corrected re-arm exports from the CURRENT backend rather than the
  torn-down one (#6743 r2-B8, bound by
  `full_resync_per_call_6743_test.go`). Its export and queueing are one
  transaction (#9766, #9767): the frame is acknowledged only when every
  install reached the send queue, the fallback loop's drain is held off
  meanwhile, and a failed attempt backs off before it exports again (see
  `docs/session-sync-architecture.md`, "Bulk Owner-RG Export").
  Behavioural guards live in
  `daemon_dp_escape_test.go` (gRPC) and `daemon_dp_escape_rest_test.go`
  (REST); `daemon_ha_userspace_stream_live_test.go` drives the event-stream
  loop across a `setDataplane(nil)`, across a stream replacement, and —
  on the reconcile-cadence branch, which needs its own connected-stream
  fixture — across a backend republication (#6743 r2-B3);
  `daemon_standalone_stream_rewire_7017_test.go` is the standalone twin of
  the stream-replacement case plus the shutdown join.

  The console-CLI site has TWO halves, and neither covers it alone
  (corrected in #6743 r2 — an earlier revision of this paragraph said the
  canary "covers" the site, which was falsified by two compiled escapes
  that left the whole package green):
  - `daemon_dp_escape_canary_test.go` is the SYNTACTIC fence. It asserts
    that no production function sources a management-probe value from
    anywhere other than an in-place `liveDataplane()` call — keyed on the
    POSITION of a type assertion and on DATA FLOW, not on a declaration
    form or on the presence of the name, both of which were escapable.
    Its stated limit is in the file header and is real: the AST cannot
    establish temporal containment in general, so a wiring that crosses a
    function boundary is outside it.
  - `TestConsoleCLIProbeWiringFollowsTheCell` is the BEHAVIOURAL half: it
    drives the site's exact wiring through the `cliDataPlane` interface
    across a publication and a disown. The site itself is inside
    `if isInteractive()`, so no unit test can execute the real block —
    which is why the structural half exists at all.
- **The indirection must not ERASE capabilities.** Go computes a method
  set statically, so `liveDataPlane`'s is exactly its declared forwarders:
  the MANDATORY management surface and nothing else. Consumers reach
  OPTIONAL capabilities by asserting on `any` — `LastApplyResult`,
  `Sessions`, `Telemetry`, `Status`, `AppliedNATView`, the session cursor,
  the userspace controls — and every one of those assertions fails against
  the adapter, silently, on a HEALTHY deployment (#6743 r6-F1: NAT-pool
  and userspace Prometheus families stop being emitted, NAT statistics
  report healthy zeros, session paging falls back to the O(N^2) path).
  Every such probe therefore resolves through `dataplane.Unwrap` first —
  `dpProbe()` in `pkg/grpcapi`, `pkg/api` and `pkg/cli`, and the
  `dataplane.LastApplyResultOf` / `SessionStoreOf` / `TelemetryOf` helper
  family. `Unwrap` is NOT a way to keep a backend: it performs the same
  per-call cell load and returns nil once the daemon has disowned one, so
  a probe after `setDataplane(nil)` still fails closed.
  `daemon_dp_capability_2114_test.go` binds preservation and
  unreachability in separate bodies; `daemon_dp_probe_canary_test.go` is
  the fence against a new probe asserting on the raw `dp` field.
- **Full session clear is serialized with config applies.** It acquires
  `applySem` before resolving the backend. Only a successful helper clear can
  retire scan-failure debt, and only when its target remains both helper-applied
  and store-active. Failed clears and moved authorities leave the debt intact;
  retirement and non-retirement are logged (`ClearAllSessions` in
  `daemon_dp_live.go`).
- **Resolve ONCE per operation.** `GetPersistentNAT()` returns a pointer,
  and each call is its own cell load; a `check == nil` followed by a
  second call to `.Len()`/`.Clear()`/`.All()` nil-dereferences if the
  daemon disowns the backend in between (#6743 r6-F2). Every caller binds
  the result to a local; `TestPersistentNATResolvedOncePerOperation`
  fences the shape across `pkg/grpcapi`, `pkg/api`, `pkg/cli` and
  `pkg/natshow`.
- **`dp != nil` no longer means "a dataplane exists".** The servers hold a
  permanently non-nil adapter, so a render keyed on the field describes a
  backend that may not be there — `show system buffers` answered "No BPF
  maps available" (a claim about a loaded backend's maps) for a daemon
  whose startup arm failed. Those sites bind `backend :=
  dataplane.Unwrap(dp)` to a local and make BOTH the publication decision
  (`backend == nil`) and every capability assertion against that ONE value
  (#6743 r6-F3, single-resolution form since r7 — an earlier revision of
  this line said they ask `dataplane.Published(dp)`, which was never true
  of the merged code; that predicate resolved the cell a second time and
  was deleted in r2-B6). For the same reason a clear that RACES the
  disown fails inside the forwarder with `dataplane.ErrNotPublished`;
  `pkg/grpcapi` maps it to `codes.Unavailable`, matching what its
  `dp == nil || !IsLoaded()` pre-check returns for the identical
  operator-visible condition, instead of reporting daemon lifecycle state
  as `codes.Internal`.
- **A torn-down backend can still be published.** The commit-confirmed
  rollback calls `Teardown()` and deliberately LEAVES the object in the
  cell so a corrected commit re-arms that same object
  (`TestDataplaneCell_RollbackRearmRecurrence` pins this). Between the
  teardown and the re-arm, a management call resolves to a detached
  backend and the `pkg/dataplane` retained-unarmed registry state proceeds
  exactly as it did pre-#2114. Closing that window needs a
  generation/lease on the backend itself and is tracked as **#6741**.
Legacy `dataplane.DataPlane` access is isolated behind `legacyDP()` for
callers that still need legacy eBPF compatibility while their domain adapters
are completed (DPDK retired #1525). Userspace currently reaches those old callers through
`userspace.LegacyDataPlaneAdapter`; the userspace `Manager` remains a
runtime-domain type, and the adapter is only the transition boundary for
status, CLI, and cluster-sync paths that still call `legacyDP()`.

Dataplane construction in `daemon_run.go` goes through
`buildRuntimeDataPlane()`: omitted `system dataplane-type` and explicit
`userspace` select `userspace.Boot()` directly, while explicit `ebpf` still
falls through `dataplane.NewRuntimeDataPlane()` so the legacy rollback path
and retired-DPDK sentinel handling stay unchanged.

Config apply uses the runtime `ConfigSink.ApplyConfig` path. This is required
for userspace AF_XDP, which is intentionally not exposed as a legacy
`DataPlane`; apply-time callers must not reintroduce `legacyDP().Compile` as
the primary compile/apply gate.

## Entry points

- `Daemon` — `daemon.go`.
- `Options` — `daemon.go`. `ConfigFile`, `APIAuthArchiveMigrationDir`,
  `NoDataplane`, `APIAddr`, `GRPCAddr`, `Version`. `cmd/xpfd` supplies the
  archive migration directory only for the production `/etc/xpf/xpf.conf` root.
- `New(opts Options) (*Daemon, error)` — `daemon.go`. Fails when the
  config store cannot be constructed (#1893 fail-closed: unusable
  `.configdb` means no boot, not a delayed nil-deref panic).
- `CompileHealth` — `daemon.go`. Snapshot of the most recent compile
  outcome; `pkg/api` consumes it for the `/health` endpoint.

### `commit confirmed` rollback-target pre-flight (#6707)

`commit confirmed` arms a timer that, on expiry, reverts the store to the
previously-active config and re-applies it. That re-apply is **unconditional
by design** (#1956 OQ-15.2, `daemon_apply_commit.go`): `PromoteRollback` has
already reverted the STORE, so aborting the dataplane apply at that point
would leave store and dataplane disagreeing — a split-brain strictly worse
than applying the target. The consequence is that every property the rollback
depends on has to be decided at ARM time, which is what the pre-flight closure
in `commitConfirmedAndApply` is for. It already validated the rollback target
for device-map safety (#1956 R-8/V-3), cluster topology (#5840) and cluster
identity (#6192).

The candidate also passes the #6650 cross-chassis snapshot-protocol gate
before promotion (#10782). This refuses a connected pre-v4 peer that would
narrow a multi-zone scoped policy; a disconnected peer remains a liveness
exception because it cannot receive the config yet.

The offline exception is not a permanent bypass: the active multi-zone config
is held back at the config-push boundary and the reconnect reconciler repeats
the gate before queueing. The final queue fence binds the v4 proof to the
selected connection itself, so a capability learned on a surviving fabric
cannot authorize an unproven preferred replacement. The preflight records the
peer snapshot-protocol generation and connection epoch; a disconnect/reconnect
or capability change between preflight and queueing withholds the config and
leaves the `(peer-epoch, config-generation)` push marker unclaimed. A capable
reconnect reconciles the active config; an incapable or still-unlearned peer
leaves a CRITICAL `show system alarms` entry (local CLI and gRPC) and a Config
Sync cluster-history event. Deferral reports recheck their captured peer epoch
and selected capability under the alarm lock, so a delayed v3 report cannot
re-arm a same-text alarm after v4 recovery. A stale authorization that finds a
currently capable or disconnected peer does not re-anchor a CRITICAL report to
the new observation; only a currently connected incompatible peer reports a
deferral. Successful clears carry the epoch and capability of the authorizing
write; a delayed clear from an old connection cannot erase a same-text alarm for
its replacement. A successful push of the current active config clears an
older deferral too; an in-flight stale config cannot clear the alarm for a
newer active config. The same guarded push path is used after a later
`ConfirmCommitAs` clears the commit-confirmed timer.

`rollbackTargetAppliablePreflight` (`rollback_target_appliable_6707.go`) adds
the missing property: the target must be **appliable at all**. The predicate is
`dpuserspace.PolicyContentRejectionReasons`, the Go single source of truth for
"the helper refuses this WHOLE policy snapshot", which `show security
match-policies` also gates on. #6707 first keyed on
`config.LenientDroppedPolicyLocator` alone: the #5575 poison, where a tolerant
compile dropped a match / `then permit` constraint and the lowering stamped the
`__unsupported__` sentinel. That was one refusal class of several, so every
other class still armed a rollback that reverts the store but not forwarding:
- an undefined or unrepresentable address or application (#3261), including
  #9524's mixed address forms and #9525's changed application matches;
- an unresolvable zone (#9410);
- a zone-pair stanza naming `junos-global` (#9570);
- a duplicate rule identity (#9584).

Since #9588 the gate asks the mirror, so a class added there reaches `commit
confirmed` with no edit here, and the two lists cannot drift. It is still a
local prediction: no round trip, and no dependence on helper liveness at arm
time.

The call passes the daemon's LIVE feed overlay for the rollback target
(`d.feedSnapshotsForConfig(rollbackTarget)`), the same source the apply path
hands the manager (`SetFeedSnapshots`). Address representability is
feed-aware. With a nil overlay, a declared `dynamic-address` binding reads as
unrepresentable, so a nil there would refuse `commit confirmed` on every box
that uses feeds. One consequence is deliberate: while a referenced binding has
a feed with no installed snapshot yet, `SnapshotForBindings` omits it and the
mirror fails it closed (#5645). The helper would refuse that snapshot now, so
`commit confirmed` is refused until the feed is ready. A plain `commit` is
unaffected.

Without the gate the #6707 sequence is: boot from a persisted config A whose
policy hits the poison (a lenient boot load, or a peer-sync `SyncApply` — a
strict commit rejects it outright, so the target can only be poisoned by a
route that does not strict-compile), correct it in candidate B, `commit
confirmed` B, then lose contact. At timeout the store reverts to A, the
dataplane refuses A's snapshot — **logged only** — and forwarding stays on the
UNCONFIRMED B while the store and the tail subsystems say A, with the rollback
announced as successful. The recovery mechanism has failed to recover, which is
the #1960 no-brick concern in its concrete form.

On a **nested** arm (re-issuing `commit confirmed` while a window is already
pending, e.g. to extend it) the store retains the ORIGINAL rollback target —
a nested `CommitConfirmed` cancels the timer but keeps `confirmPrevCfg`
(`store_commit.go`) — so the timer would restore that original config, not
the unconfirmed active one. Since #16668 both this gate and the device-map
gate resolve the target through `Store.RollbackTargetForArm` (the retained
target when a window is pending, the active config otherwise) instead of
reading `ActiveConfig` unconditionally. Pre-flighting the unconfirmed config
falsely refused an extension whenever that config was not yet appliable (for
example it binds a feed that has not fetched yet) and named a binding the
timer would never restore, and it never re-checked the true target at all.

The accessor returns the rollback-window generation with the target under the
same store read lock. The daemon carries that token through pre-flight and
`CommitConfirmedGenAndConfirmAs` checks it under the promotion lock. This is
required because `ConfirmCommit` runs outside the daemon apply semaphore: if it
clears a pending window after target validation, the nested arm is refused
instead of silently saving the newly-active, unexamined config as its rollback
target. The `first` flag, not whether the compiled target pointer is nil,
identifies a bootstrap rollback; after a first-commit rollback and restart,
`Store.Load` can compile the never-committed empty tree to a non-nil config
(#7291). Such a first-commit target is omitted from rollback-specific gates,
while the candidate's device-map gate still runs. A missing target is refused
for any non-first transaction outside fail-closed bootstrap recovery (#19261):
after a compile-failed active DB (#1960/#6538) or an absent active DB with
surviving history (#10297), `everCommitted` is true while `compiled` is nil
and plain `commit` is refused for bootstrap, so `commit confirmed` (and nested
extensions of the exact armed generation recorded in
`failClosedBootstrapConfirmGen`, re-hydrated across restart via
`Store.RecoveredUncompiledConfirmGen`) permits the nil target while keeping
candidate pre-flights active and returning to bootstrap on timeout without
clearing `everCommitted` (and for `#10297`, removing `active.json` via
`PrevAbsent` so restarts continue to return `ErrConfigAbsentWithHistory`).

The rollback-target refusal is deliberately narrow: only `commit confirmed` is
subject to it. Plain `commit` remains available to make a correction permanent.
Gating the plain path would remove the only route OFF a poisoned active config.
A nil rollback target on a fresh store is also unaffected: that timeout path
reverts to bootstrap mode (#1922 Item 1b) rather than to a compiled config, so
there is nothing to validate.

Regression coverage: `rollback_target_appliable_6707_test.go` (gate behaviour
plus an AST wiring guard that the call is reached from `commitConfirmedAndApply`
and absent from the plain-commit entry points),
`nested_commit_confirmed_target_16668_test.go` (a nested arm over an
unconfirmed feed-bound config succeeds against the healthy retained target,
and a nested arm whose retained target is unappliable is refused naming that
target),
`nested_commit_confirmed_concurrent_confirm_17695_test.go` deterministically
confirms through the same session between the retained-target pre-flight and
promotion, and covers both fresh-store nil and post-restart non-nil first-commit
bootstrap targets; the configstore-level generation refusal is pinned in
`pkg/configstore/confirm_target_17695_test.go`,
`failclosed_bootstrap_commit_exit_19261_test.go` and
`pkg/configstore/failclosed_bootstrap_confirm_19261_test.go` (in-band
`commit confirmed` exit, restart-while-pending extension, and timeout/crash
rollback preservation for `#1960`, `#6538`, and `#10297`, plus `#17695`
non-bootstrap nil-target non-regression),
`peer_snapshot_commit_confirmed_10782_test.go` (incompatible-peer refusal
before promotion plus capable-peer and disconnected-peer controls),
`rollback_target_mirror_9588_test.go` (one tolerant-compiled row per refusal
class, each first confirmed to be a strict reject; a feed-backed target that
arms with the live overlay and is refused without it; the unready-feed refusal;
and an AST guard that the call passes `feedSnapshotsForConfig` for the same
target) and `pkg/config/lenient_dropped_locator_6707_test.go` (both policy
shapes, compiled by the real tolerant compiler rather than asserted into a
struct literal).

Not covered: a window that `Store.Load` re-arms at boot (#4577) is not
re-checked against the running binary's refusal classes. The commit was
accepted before the restart, and refusing to re-arm would make an unconfirmed
commit permanent, so that path needs a decision rather than this gate.

### A recovered commit-confirmed target is pre-flighted too (#9615)

The #6707/#9588 pre-flight above runs when `commit confirmed` ARMS a window in
this process. `Store.Load` also re-arms a window that was still live at restart
(#4577), and that path never ran the pre-flight. The timeout then applied the
target unconditionally, citing "validated at commit-confirmed time". For a
recovered window that premise is false in two ways:
- the box may have upgraded inside the window, and the new build's refusal
  classes can cover the old config;
- a target that binds a dynamic-address feed has no installed snapshot right
  after a restart.

Refusing to re-arm would make the unconfirmed commit permanent, so the window
always stays armed and the check runs twice:

- **At boot** (`checkRecoveredConfirmTarget`, startup phase
  `recovered-confirm-preflight`, after manager-init so the feed manager
  exists). If the recovered target fails the pre-flight, the daemon logs an
  error naming the reasons and the deadline. It records the same text as a
  journal entry (`confirm_rollback_target_refused`) and as the local CLI's
  pending-window `[ALARM: …]` line (`Store.ConfirmAlarm`), so the operator can
  confirm or re-commit before the timer fires. The remote CLI's pending flag
  does not carry the text.
- **When the timer fires** (`confirmRollbackTargetHandledAtFire`, called from
  `executeConfirmedRollback` BEFORE `PromoteRollback`, so nothing is promoted
  yet):
  - A target refused only because a feed has no snapshot (the refusal
    disappears once every binding resolves) is deferred: `Store.DeferConfirmTimer`
    re-arms the same generation for 5 s, at most 24 times.
  - A target refused only because its frozen dns-name answers were
    unresolved at `Store.Load` (#16612/#17782) is refreshed before
    `applySem`. A healthy refreshed clone is applied immediately, without
    entering bootstrap or waiting through the DNS retry cap; if DNS is
    still failing, the refusal is deferred for bounded retries and then
    rollback proceeds using the latest fail-closed answers. The boot
    alarm names this class as waiting on dns-name resolution rather than
    "refused by this build's dataplane".
  - A target refused only because its feed producer is *absent* — the
    abandoned commit removed or renamed the feed, so its own apply
    cancelled the producer (#16661) — is not a late feed: nobody will
    install the snapshot while the abandoned config stays enforced. The
    fire reconciles the feed producers FOR THE TARGET
    (`reconcileFeeds(target)`, the same step a normal target apply runs)
    and restarts the bounded deferral. While that target producer is being
    installed, its callback is deferred instead of re-applying active C2. The
    callback guard is checked again after acquiring `applySem`, so an apply
    already waiting there cannot re-apply C2 after preflight marks the target.
    The rejected callback leaves publication debt. That debt clears only when
    a later retry successfully applies the snapshot with C1 active (#17741).
    The next fire rechecks the snapshot; if the restarted producer still cannot
    fetch before its bounded retry cap, the normal safe state above applies.
  - Any other refusal, or a feed still unready at the cap, promotes the store to
    the target (persisted as committed, as #6538 does for a recovered target
    that no longer compiles). The daemon then re-syncs the promoted target to
    the cluster peer (#3868, #15056) — capturing the peer-snapshot
    authorization first so an incapable peer is refused at the queue boundary
    rather than silently narrowed — and only then enters the bootstrap/lifeline
    safe state instead of applying a target the dataplane refuses. The order
    is load-bearing: bootstrap entry relinquishes the cluster (#6742), after
    which no push is possible, so a push placed after it would leave the
    standby holding the abandoned unconfirmed config as its permanent active.
  - An appliable target rolls back and applies exactly as before.

- **Commit exit from that safe state (#16665).** The refused branch
  records `bootstrapFromRefusedRollback` (set after `enterBootstrapMode`,
  which clears it on generic entry; cleared on bootstrap exit). In
  that provenance `commitAndApply` does not apply the generic
  bootstrap plain-commit refusal — the refused target is already the
  persisted committed active config, so a plain `commit` of a
  corrected candidate is a correction to a committed box, not a
  #1922 first takeover — and `commitConfirmedAndApply` skips the
  #6707 rollback-target gate, whose target is that same refused
  active config (a timeout returns to the same safe state, re-checked
  at fire by this section's fire path). Generic bootstrap (factory,
  fail-closed, first-commit rollback) is unchanged: plain commit is
  still refused and `commit confirmed` is still gated. Regression
  coverage: `confirm_rollback_bootstrap_exit_16665_test.go` (plain
  and confirmed exits after the refused fire, the generic-bootstrap
  control, and the healthy-window control).

### The recovered commit-confirmed rollback fires against a HALF-BUILT daemon (#6739)

`Store.Load` restores a still-live `commit confirmed` window by re-arming
`time.AfterFunc(time.Until(deadline))` (#4577). That happens in startup **phase
1** (`loadAndBootstrapConfig`), and `d.store.SetRollbackExecutor(
d.executeConfirmedRollback)` is registered before the phase list even starts —
while every manager `initManagers` builds (`d.routing`, `d.frr`, `d.networkd`,
`d.ipsec`, `d.ra`, `d.cluster`, `d.vrrpMgr`, the dataplane) is not constructed
until **phase 3**. Nothing holds `applySem` across the phases, so the timer
goroutine and the startup phases run concurrently.

The remaining duration is strictly positive — an already-expired window is
rolled back *synchronously* in an earlier branch of
`recoverPendingConfirmLocked` and never reaches the re-arm — but it is bounded
below only by how close the boot is to the deadline. A box that reboots shortly
before its deadline (`commit confirmed 1` plus a ~55 s boot) arms a timer with
seconds on it, against startup phases doing netlink and manager construction.
**So the whole rollback transaction can run with every manager nil.**

Both branches of `executeConfirmedRollback` are reachable in that window:

- `prevCfg != nil` — the full `applyConfigLocked` pipeline re-applies the
  rollback target. `applyTailReconciles` step 8 is the site that was NOT
  nil-guarded: it dereferenced `d.vrrpMgr` and **panicked the daemon at boot**.
  It now fails CLOSED, matching the gate one branch below it — reporting a
  successful apply while the manager does not hold the requested instance set
  claims HA coverage that is not running, and a nil manager holds no instance
  set at all.
- `prevCfg == nil` — the #1922 Item 1b first-commit branch runs
  `enterBootstrapMode` + `reconcileManagementAfterPromotion` instead of an
  apply. Its teardown steps are individually nil-guarded
  (`relinquishClusterForBootstrap` on `d.cluster`, the FRR and dataplane steps
  on theirs). #16678: `enterBootstrapMode` also withdraws the abandoned
  config's LAN-facing service claims (`withdrawAbandonedServicesForBootstrap`:
  RA lifetime-0 goodbye, Kea `Apply(nil)`, DHCP relay to nil) — those owners
  are otherwise reached only from the apply path and shutdown, so without
  that step the rollback kept advertising/leasing on segments it no longer
  forwards for while logging "config-driven takeover removed".

**Coverage is at the DISPATCH, not just at the guarded function.** The cell that
enters `applyTailReconciles` directly binds the guard but cannot see an
unguarded dereference in any of the ~10 reconcile helpers *ahead* of the tail —
that would panic the daemon at boot while the direct-entry cell stayed green.
`recovered_rollback_dispatch_6739_test.go` therefore drives the real dispatch
(the store's own timer-expiry logic → the registered executor → an **unstubbed**
apply body) against a daemon in the exact pre-manager shape, over both branches,
with a rollback target that declares a chassis cluster and RETH members so the
cluster/VRRP/fabric reconciles actually run. It asserts the apply REACHED the
guarded site rather than surviving by returning early, and a fixture assertion
fails if the config ever stops compiling to that cluster shape — an
empty-config apply survives for reasons that have nothing to do with the guard
and would report a clean census anyway.

The pre-existing rollback cells in `bootstrap_rollback_test.go` drive the same
dispatch but set `applyBodyForTest`, which returns from `applyConfigLocked`
before any reconcile helper runs. That seam is why this panic survived to be
found by reading rather than by the suite.

This is deliberately **not** work item G's startup-readiness gate. G releases
recovery at end-of-phase-5, and #7675 (which carries G + H + H2, and their
unresolved 2-of-3 reviewer split) records that landing G without H converts this
short pre-manager window into a post-manager bootstrap-with-live-cluster hybrid.
Guarding the dereference and binding the dispatch move **no dispatch point**.

### Config-apply file layout (#5661)

The config-apply path was carved out of the former ~3095-line
`daemon_apply.go` monolith into responsibility-scoped siblings (pure code
motion, no behavior/ordering/locking change — apply step and side-effect
sequence are load-bearing and unchanged). `daemon_apply.go` now retains
only the apply entrypoints and core orchestrator:

- `daemon_apply.go` — apply entrypoints (`applyConfig`,
  `applyConfigResult`, `applyCancelCtx`), the core `applyConfigLocked`
  orchestrator, the procfs knob helpers (`setRethIPv6Knobs`,
  `setVLANSubAddrGenMode`), and `compileErrorMustAbortApply`.
- `daemon_apply_commit.go` — commit/sync/rollback drivers
  (`commitAndApply`, `syncAndApply`, `commitConfirmedAndApply`,
  `executeConfirmedRollback`, peer config push) plus first-boot
  `bootstrapFromFile`.
- `daemon_apply_reset.go` — factory-reset (zeroize) generation guard and
  `factoryReset` (#5281).
- `daemon_apply_hostauth.go` — host-authorization closeout owners and
  their bounded runner (#5874).
- `daemon_apply_dataplane.go` — dataplane/HA core apply
  (`applyDataplaneAndHACore`) and deferred-worker-arm bookkeeping.
- `daemon_apply_routing.go` — services (ip-monitoring), routing-rule, and
  route-leak snapshot reconcile.
- `daemon_apply_interfaces.go` — fabric IPVLAN, VRF, management-VRF
  rebind, and interface reconcile.
- `daemon_apply_tail.go` — the `applyTailReconciles` orchestrator and its
  LLDP / DHCP-relay / event-engine / initial policy-scheduler reconcile
  helpers.
### `daemon_run.go` file layout (#5661)

`Run` and its startup/shutdown machinery were split out of a single
~2820-LOC `daemon_run.go` into cohesive sibling files in `package daemon`
— pure code motion, no rename/reorder/logic change, so the load-bearing
startup-phase and shutdown ordering is untouched:

- `daemon_run.go` — the core lifecycle: `buildRuntimeDataPlane`, `Run`,
  and the startup-phase orchestration (`startupSignalContext`,
  `startupPhase`, `runStartupPhases`, `runStartupOrAbort`,
  `startReconcileRGStateLoop`). `buildRuntimeDataPlane` **must stay here**:
  the retirement-boundary canary
  (`TestDaemonRuntimeEntryPointUsesRuntimeDataPlane`,
  `pkg/dataplane/retirement_boundary_canary_test.go`) parses this file and
  requires a `dataplane.NewRuntimeDataPlane` call in it.
- `daemon_run_bringup.go` — startup bring-up phases: `initManagers`,
  `loadAndBootstrapConfig`, `setupDataplaneAndInitialConfig`,
  `enableForwarding`.
- `daemon_run_naming.go` — startup interface naming/enumeration:
  `setupInterfaceNaming`, `namingParamsFromConfig`,
  `applyStartupNamingForConfig`, `maybeReapplyConfigArrivalNaming`,
  `runBootstrapExitStartup`.
- `daemon_run_servers.go` — API-surface bring-up and the #5054/#5961
  per-transport commit-wiring seams: the six `*CommitFn`/`*CommitConfirmedFn`
  methods, `startGRPCServer`, `startHTTPServer`, `resolveAPIBinds`.
- `daemon_run_shutdown.go` — ordered teardown: `applyCloseoutDrainTimeout`,
  `runShutdownSequence`, `runHAShutdownUpdate`.

  **The fail-closed actions run FIRST (#9035).** `TimeoutStopSec=20`, and
  systemd SIGKILLs there wherever the teardown has got to. Exactly THREE actions
  must have completed by then, because only they are fail-closed — everything
  else is best-effort cleanup whose loss costs telemetry, not correctness:

  1. **kernel transit closed** (#9686, #10643): `markDataplaneNotArmed`
     installs the #7191 barrier and writes `ip_forward` and
     `conf.all.forwarding` to 0, before `Teardown`/`Close` detaches or
     releases the dataplane. Without it the stop ended with the kernel
     routing any transit that still reached the node (surviving interface
     addresses, static/BGP or link-local next hops) with no policy, session or
     NAT, for the whole downtime. It keys on the stop mode, not on a
     published runtime, and nothing on the way out re-opens it. Only the
     hitless HA restart leaves the kernel forwarding sysctls and armed barrier
     untouched (the peer takes over via planned-shutdown resign and VRRP
     priority-0, while userspace `Close()` still stops the helper so transit
     pauses, #19101); the standalone stop closes the kernel legs
     too, since the NAME-based armed fence and the sysctls outlive the
     process with nothing reasserting them during the downtime.
  2. **`rg_active` cleared**, so this node stops forwarding; and
  3. **the Kea units stopped** (#6787), so it stops answering DHCP.

  Miss either and the peer promotes onto a segment this node is still serving:
  duplicate OFFERs from two lease databases with neither aware of the other.

  **An `rg_active` left set is not inherited (#19093).** The clear in item 2
  is skipped by a `hitless-restart` stop, and an unclean exit (SIGKILL, OOM,
  panic, stop-timeout SIGKILL) runs none of this code at all. `rg_active` is
  pinned, so either path can leave the dead process's 1s for the next one. A
  hitless stop whose resign demotes the RGs before `Close` does clear them,
  through the still-live cluster-event watcher; a lone node's resign is a
  no-op. The next process does not treat those values as ownership: the
  userspace Manager imports a slot only if that process itself wrote it, and
  clears the rest (`pkg/dataplane/README.md`, "Inherited `rg_active` is not
  ownership"). See the #6530 section below for why the daemon needs no
  start-up write of its own.

  **Then the HA stop resigns every RG to the peer (#18540).** Right after the
  Kea stop, `d.cluster.ResignForPlannedShutdown()` installs the full-cost
  `__planned-shutdown__` election debt (weight 0 locally and on the wire) and
  kicks one heartbeat. The peer normally promotes on that frame instead of on
  heartbeat loss; `pkg/cluster` lists the peer states that keep the fallback.
  The resign runs for every HA stop (hitless included, for the reason the Kea
  stop gives) and never blocks on the peer.

  **A lone node skips it.** The cluster-event watcher binds to the
  never-cancelled `d.daemonCtx`, so it is still LIVE here and acts on the
  resign's events. A lone node's RG0 demotion would reach
  `ConfirmPendingOnDemotion` and make a pending `commit confirmed` permanent
  (#4378/#12171). That is bound by
  `TestLoneNodeShutdownResignKeepsPendingCommitConfirmed18540`, which drives
  the real per-event handler (`dispatchClusterEvent`, split out of
  `watchClusterEvents` for this) synchronously.

  The order is fixed at both ends: AFTER the Kea stop, because the resign promotes the peer and the peer
  starts its own Kea (#6787); BEFORE the VIP removal, VRRP stop and
  `d.cluster.Stop()`, because the heartbeat sender carries the resign and a
  resign after `Stop` is refused. Before this, the stop's only peer-visible
  signal was the arm floor (weight 1), which RG0 never yields on and a peer
  parked in secondary-hold by a manual failover cannot take, so the peer waited
  for heartbeat loss plus the sync-recency deferral (3.3 s on the loss cluster,
  with this node's helper already gone). Bound by
  `TestHAShutdownResignsAfterKeaStopAndBeforeClusterStop18540`, which reads the
  cluster debt AT the Kea stop call.

  Both now run immediately after `stop(); wg.Wait()`, ahead of every teardown
  that can block. They used to sit ~90 lines lower, after the telemetry, feeds,
  RPM, SNMP, FRR and LLDP teardowns. The block's own comment already stated the
  intent — *"clear rg_active BEFORE stopping subsystems that may hang"* — but it
  was positioned relative to the two subsystems anyone had worried about (VRRP,
  sync), so **every teardown added above it silently moved ownership-release
  later in the budget**. #9035 measured the flow-export drain alone reaching
  22 s (serial, 2 s per collector, uncapped cardinality, untimed join) — over
  budget before either action ran.

  Bounding that drain is necessary and is done (`telemetryDrainBudget`,
  `joinWithBudget` in `daemon_flowexport.go`), but it is **not sufficient and
  never could be**: it fixes the one subsystem that was measured and leaves the
  next slow one to re-break the same invariant. The ORDER is what makes it
  structural — nothing added after that point can push the fail-closed actions
  past the budget, because they have already happened.

  It cannot move earlier than `wg.Wait()`. `desired = clusterPri ||
  allVrrpMaster` (`rg_state.go`), so a live reconcile goroutine would re-drive
  `rg_active` back to true after the clear — the #6530 retry doing its job
  against a clear it cannot distinguish from a spurious revert. Residual, stated
  rather than implied: `wg.Wait()` is itself unbounded.

  Bound by `TestFailClosedShutdownActionsPrecedeBlockingTeardowns9035` (source
  order) and `TestExporterTeardownsJoinThroughTheBudget9035` (the call sites —
  restoring a bare `flowWg.Wait()` leaves a cell that only exercises
  `joinWithBudget` directly GREEN, which is why the wiring is bound separately).

  **Background-apply fence (#6788).** The first thing `runShutdownSequence`
  does — before it cancels the in-flight commit apply and before the single
  apply drain — is latch `Daemon.applyFenced` and quiesce the DHCP client's
  address-change callback. Latching the fence also cancels
  `Daemon.backgroundApplyContext`, the context for waiting to acquire
  `applySem`. The ordering is load-bearing: **fence/cancel admission, quiesce,
  cancel the in-flight apply, then drain.**

  The drain is a drain-and-**release**, not a barrier. It acquires `applySem`
  to wait out an in-flight apply's #5643 closeout and hands the semaphore
  straight back, so without the fence any background applier that wakes
  afterwards acquires immediately and runs a FULL `applyConfigLocked` into a
  half-torn-down daemon — after FRR is stopped, the dataplane is torn down and
  the VIPs are withdrawn. The admission context cancels a background applier
  parked on `applySem`; it does not interrupt an apply already admitted.
  Background apply work still uses `context.Background()` inside
  `applyConfigUnderSem` and runs to completion, so no half-finished apply is
  left behind.

  Every background full apply passes the fence through ONE helper,
  `beginBackgroundApplyLock` — `applyConfig`, `applyActiveConfig` and
  `applyActiveConfigResult` are a family that must agree, and a shared
  predicate cannot drift the way three hand-written guards can. The helper
  uses the admission context and tests the fence before and after acquiring
  `applySem`. The post-acquire check closes the race where the semaphore
  becomes available as cancellation fires: a fenced waiter releases it rather
  than becoming the apply the shutdown drain just freed. DHCP-only route, DNS,
  IPsec and web-management refreshes use `acquireBackgroundApplyLock` for the
  same cancellable wait and post-acquire fence check. The COMMIT paths are
  deliberately not fenced: they bind request-scoped contexts, are already
  covered by #2926 cancellation, and their servers are stopped during teardown.

  **Bootstrap refusal (#9884).** The same full-apply helper also refuses while
  in bootstrap mode. A compile-failed `Load` can heal `ActiveConfig` to a
  non-nil rollback target while still reporting `ErrConfigCompile`, so a feed
  refresh, DHCP lease change, or config-poll apply would otherwise reach the
  bootstrap-exit block and take over with no commit or sync. The authorized
  exits (commit, sync, rollback) bypass the helper and are unaffected.

  **Retry-owner gate (#15054).** The #9811 `configApplyReassertLoop` is a
  background applier too and passes the same helper
  (`beginBackgroundApplyLock(ctx, "configApplyReassert")`): before #15054 it
  acquired `applySem` itself and called
  `applyConfigLocked(context.Background(), cfg)`, so a debt latched before
  a rollback to bootstrap was retried into a full takeover — including the
  #9615 refused target `enterBootstrapMode` had deliberately not applied —
  and a post-fence retry ran an uncancellable apply shutdown had to join.
  It now refuses in bootstrap/after the fence (debt left owed for the
  authorized/boot apply) and drives its apply with `applyCancelCtx()`.
  `enterBootstrapMode` also discharges any owed debt on entry: the safe
  state deliberately does not apply the refused target, and convergence is
  owned by the authorized commit/sync/rollback that exits bootstrap.
  `executeConfirmedRollback` checks the fence before promoting, so a
  shutdown-fenced daemon never starts its unconditional apply.

  Quiesce and the admission cancellation are separate and **both are required**.
  `dhcp.Manager.Quiesce` stops the 2s lease-change debounce timer and latches so
  a lease event racing shutdown re-arms nothing; it is emphatically NOT
  `StopAll`, because cancelling a client runs `finishClient` →
  `removeAddress` and would strip the DHCP address from every DHCP interface —
  including a DHCP-managed management NIC — both during this shutdown and
  across a graceful restart. The fence cancels a callback already parked on
  `applySem` so that Quiesce's join can finish; Quiesce still joins callbacks
  that had already entered non-cancellable work. It also cannot be removed:
  `onDHCPAddressChange` nudges the Surface-A DDNS reconcile before acquiring
  `applySem`, and it owns the timer/latch that prevents callbacks from starting
  after the drain. DHCP full applies use `beginBackgroundApplyLock`; the management
  route, DNS and other lease refreshes use the matching cancellable
  `acquireBackgroundApplyLock`. Tests:
  `TestParkedApplyConfigAbortsOnFence17018`,
  `TestShutdownCancelsBackgroundApplyAdmission17018`,
  `TestQuiesceJoinsParkedDHCPCallback17018`,
  `TestQuiesceJoinsCancelledCallbackWithinBound17018` pin both unwind and
  lease/client preservation.
- `daemon_run_routehelpers.go` — route/tunnel inference helpers:
  `collectAppliedTunnels`, `linkLocalV6Net`, `inferIPv6StaticNextHopInterfaces`.

### Struct decomposition (#4407, in progress)

The `Daemon` struct historically fused 150+ flat fields spanning ~15
subsystems. It is being decomposed incrementally into per-subsystem
sub-structs — pure code motion, no behavior/locking/lifecycle change (the
Go compiler enforces completeness). Each increment groups one cohesive,
self-contained field cluster and lands as its own reviewable PR; the
tracker issue #4407 carries the remaining increments.

- **Increment 1 — DHCP-server lease sync (PATH C, #2239):** the flat
  `dhcpLeaseSync*` / `dhcpLeaseLast*` fields moved into
  `dhcpLeaseSyncState` (defined in `daemon_dhcp_lease_sync.go`, the file
  that owns the push/seed orchestration), reached as `d.dhcpLeaseSync.*`.
  A named sub-field (not an embed) was used because the access sites are
  bounded to that one file — the explicit `d.dhcpLeaseSync.` qualifier is
  clearer than field promotion. `ipsecSANudgeCh` stayed a flat `Daemon`
  field (it is IPsec-SA-sync state, not lease-sync).

  The two-second lease change-detect fingerprint includes every seed-relevant
  lease field (including subnet, prefix length, FQDN flags, and both v4 identity
  fields), while excluding only `Remaining` and `PreferredRemaining`, which are
  lifetime countdowns. A change to a failover-critical binding therefore pushes
  before the 30-second heartbeat (#10894).
- **Increment 2 — periodic neighbor-resolution guards (#1780 Path A):** the
  nine flat supervision fields for `runPeriodicNeighborResolution` (the
  per-phase in-flight overlap guards, the per-phase last-success UnixNano
  timestamps feeding the `neighbor_periodic_last_success_age_seconds{phase}`
  gauge, the loop-started gate, and the `warmNeighborCache` warmup guard)
  moved into `neighborPeriodicGuards` (defined in `daemon_neighbor.go`, the
  file that owns the supervision loop), reached as `d.neighborGuards.*`. The
  fields keep their exact `atomic.Bool` / `atomic.Int64` types (dropping the
  now-redundant `neighbor`/`Neighbor`/`Periodic` name prefixes), and
  `runGuardedNeighborPhase` still takes `&`-pointers to the addressable struct
  fields, so this is pure code motion — no behavior/locking change. A named
  sub-field (not an embed) matches increment 1: every non-test access site is
  bounded to `daemon_neighbor.go`. `lastStandbyNeighborRefresh` stayed a flat
  `Daemon` field (like increment 1's `ipsecSANudgeCh`) — it is the
  standby-side refresh rate limit read in `daemon_health.go`, a different
  mechanism from the periodic-resolution supervision grouped here.
- **Increment 3 — periodic configuration-archival timer (#4078):** the four
  flat supervision fields for the `system archival configuration
  transfer-interval` timer (`archiveTimerMu`, `archiveTimerKey`,
  `archiveTimerStop`, `archiveNewTicker`) moved into `archiveTimerState`
  (defined in `daemon_archive_timer.go`, the file that owns the
  reconcile/run/stop lifecycle), reached as `d.archiveTimer.*` (fields renamed
  `mu`/`key`/`stop`/`newTicker`). The fields keep their exact types, so this is
  pure code motion — no behavior/locking change. A named sub-field (not an
  embed) matches increments 1 and 2: every access site is bounded to
  `daemon_archive_timer.go` (plus its `archive_timer_4078_test.go`), and the
  `d.archiveTimer.key` qualifier additionally removes the prior confusing
  collision between the old `archiveTimerKey` field and the still-flat
  package-level `archiveTimerKey(interval, sites)` hash-gate helper.
  `archiveTransfer` stayed a flat `Daemon` field (like increment 1's
  `ipsecSANudgeCh` and increment 2's `lastStandbyNeighborRefresh`) as the
  shared transport seam. Transfer-on-commit, periodic timer, and debt retries
  all use the FIFO upload queue in `daemon_archive_transfer_11806.go`.
  - **Current-config remote archive debt (#11806).** A failed site transfer
    remains pending until a later current-config transfer succeeds. Commit and
    periodic attempts share one FIFO upload queue, so an older asynchronous SCP
    cannot finish after and overwrite a newer snapshot. The always-on 30s debt
    owner retries transfer-on-commit-only failures; periodic ticks are an
    additional retry path. A commit without transfer-on-commit preserves debt
    for sites still configured for periodic archival, and drops debt only when
    those obligations are withdrawn. `xpf_config_remote_archive_pending_sites`
    and `xpf_config_remote_archive_failures_total` expose current debt and
    cumulative failed site attempts; no historical config ledger is retained.
  - **Interval overflow bound (#5784).** `transfer-interval` is an
    operator-settable value in MINUTES, bounded to `[1, 2880]` at commit
    (`schema_system.go`), so a normal commit cannot overflow
    `time.Duration(min)*time.Minute` into a non-positive Duration and panic
    `time.NewTicker` in `runArchiveTimer` (an xpfd crash). The `interval <= 0`
    guard in `reconcileArchiveTimer` inspects the minutes integer, not the
    `× time.Minute` product, so a pathological value from the lenient
    `Store.Load` / peer-sync ingress (which bypasses the strict schema bound)
    would still reach `NewTicker`. `clampArchiveIntervalMinutes`
    (`daemon_archive_timer.go`) re-applies a `[1, config.MaxDurationMinutes]`
    clamp at runtime as defense-in-depth — the minutes-scoped sibling of the
    #5723 `clampRPMIntervalSeconds` / #5705 keepalive clamps, closing the
    config-interval × time.Unit overflow class for the minutes straggler.
- **Increment 4 — host-inbound fail-open / ambiguity previous-apply sets
  (#3698 / #3710 / #3718):** the three flat `map[string]bool` fields
  (`hostInboundAddresslessZones`, `hostInboundAddresslessIfaces`,
  `hostInboundAmbiguousAddrs`) moved into `hostInboundFailOpenState` (defined in
  `daemon_nft.go`, the file that owns the three `logHostInbound*Transitions`
  diff/log functions), reached as `d.hostInboundFailOpen.*` (fields renamed
  `addresslessZones`/`addresslessIfaces`/`ambiguousAddrs`, dropping the
  redundant `hostInbound` prefix). All three hold the set observed on the
  PREVIOUS apply and are diffed against the current set to emit
  state-transition logs only; they keep their exact `map[string]bool` types and
  the identical applySem-only access contract, so this is pure code motion — no
  behavior/locking change. A named sub-field (not an embed) matches increments
  1–3: every access site is bounded to `daemon_nft.go` (plus the
  `host_inbound_addressless_3698_test.go` / `host_inbound_ambiguous_3718_test.go`
  tests). The similarly-named `*prometheus.Desc` fields in `pkg/api` are a
  SEPARATE collector that scrapes the live window from the active config
  independently of these logs — they are unrelated to this grouping.
- **Increment 5 — Surface A (router/interface-address) DDNS state (#2691 P2):**
  the six flat `surfaceA*` fields (the `*ddns.SurfaceAManager`, the depth-1
  `surfaceAReconcileNowCh` nudge channel, the `surfaceAReconcileInFlight`
  no-freeze guard, and the three per-warning-dedup `sync.Map`s —
  `surfaceACheckIPAllowlistWarned` / `surfaceACheckIPSourceBindWarned` /
  `surfaceACheckIPNoURLWarned`) moved into `surfaceAState` (defined in
  `daemon_ddns_surface_a.go`, the file that owns the reconcile loop), reached as
  `d.surfaceA.<field>` with the redundant `surfaceA` prefix dropped (`mgr`,
  `reconcileNowCh`, `reconcileInFlight`, `checkIPAllowlistWarned`,
  `checkIPSourceBindWarned`, `checkIPNoURLWarned`). The fields keep their exact
  types (`atomic.Bool` / `sync.Map` inside a value sub-field of the never-copied
  `*Daemon`, so the non-copyable members are safe) and their exact access
  contract, so this is pure code motion — no behavior/locking change. A named
  sub-field (not an embed) matches increments 1–4: every production access site
  is bounded to `daemon_ddns_surface_a.go` plus the construct/gate sites in
  `daemon_run.go` (and the four `daemon_ddns_surface_a_test.go` literals). The
  **Surface B** DHCP-lease DDNS manager (`ddns` / `ddnsReconcileNowCh` /
  `ddnsReconcileInFlight`) stays a set of flat `Daemon` fields — it is a
  DIFFERENT DDNS mechanism, exactly the two-mechanism split increment 1's note
  anticipated when it kept the mirrored `ddnsReconcile*` fields flat.

This exhausts the CLEAN, single-cluster / single-file pure-code-motion
increments. The remaining `Daemon` field clusters are the broad /
review-gated remainder, deliberately NOT taken as further code-motion-only
increments: **flowexport** (18 `flow*`/`ipfix*` fields spanning three files —
too broad for one reviewable code-motion PR), **fabric cross-chassis
forwarding** (the `fabric*` refresh state — broad, spread across the HA
forwarding path), and the **SNMP + `applyConfigLocked` reconcile-ordering**
cluster (deferred to `/triple-review` per #4407, because regrouping it
touches apply-ordering rather than being inert field motion). These are the
natural stopping point for the mechanical decomposition.

### Management-listener lifecycle (`managementReconciler`, #5866)

`d.mgmt` (`management.go`) owns the HTTP/HTTPS management-listener lifecycle so a
day-2 web-management commit actually replaces the live listener and the
authentication snapshot instead of leaving the boot-time server enforcing the
old bind/port/TLS/auth until a restart (a revoked credential stayed usable).
`reconcileSNMP` likewise runs early and restarts its listener when a day-2
management-interface change moves the SNMP bind between main and `vrf-mgmt`.
`reconcileWebManagement` runs EARLY in `applyConfigLocked` — before the dataplane
credential revocation is enforced even on an apply that returns early
(`store.Commit` has already promoted the config). Reconcile discipline:

**The reconcile follows the PROMOTION, not the apply (#6718, #6720).**
`reconcileWebManagement` runs early in `applyConfigLocked` so a committed auth
revocation survives an apply that *aborts partway*. That contract had an
unstated precondition: `applyConfigLocked` is its only caller, so a path that
returns **before entering the apply** never reaches it. Two do, and both leave a
superseded credential authenticating against the live listener:

- `executeConfirmedRollback`'s `prevCfg == nil` branch — a first
  `commit confirmed` on a fresh store times out, the store reverts to the empty
  tree, `enterBootstrapMode` runs and the function returns. The abandoned
  commit's off-box bind and api-auth credential stayed live.
- `syncAndApply`'s topology (#5840) and identity (#6192) backstops — `SyncApply`
  has already promoted the peer config, then the backstop returns. The listener
  kept honouring a credential the now-active config revoked.

Both now call `reconcileManagementAfterPromotion`. The reconcile is the GENERIC
one in every case, including the bootstrap one: with the empty tree active there
is no web-management stanza, so the desired state IS the `--api-addr` flag
default with no credential — which is exactly "revert to the flag-default
endpoint and drop the abandoned credential". Keeping the management LIFELINE,
which is why that branch skips the apply, is not the same as keeping the
abandoned commit's off-box bind and secret.

The backstops keep returning their error and keep refusing to arm the dataplane.
Their constraint is the boot-only HA runtime; the authorization reconcile has no
such constraint. Hoisting those checks ABOVE the `SyncApply` promotion would also
close the divergence, but it changes the tolerant path from "converge with the
peer, refuse to arm" to "refuse the config" — a deliberate #1960 behaviour choice
that does not belong in a bug fix.

**A commit the peer never ACKed is alarmed, not lost silently (#9530/#15212).**
The store marks every local promotion (see `pkg/configstore`, "A commit the
cluster peer never held"). The daemon supplies its inputs
(`config_divergence_9530.go`):
- `configPeerReachable` (heartbeat alive and session sync connected), wired with
  `SetPeerReachableFn` at cluster bring-up;
- `noteConfigSharedWithPeerAtGeneration` after every config push (the commit
  push, the reconcile push, and its test seam), stamping the carrying wire
  generation only when the peer reads RG0 secondary: in the dual-active heal
  window the peer is still primary and rejects the push;
- `notePeerConfigApplyAck`, wired from `SessionSync.OnPeerConfigApplyAck`, is
  the only clear: a positive apply ACK at or beyond the carrying generation.
  A queued write or a NACK (`notePeerConfigApplyFailed`, which only re-arms
  the push) never clears the mark;
- `reportConfigSyncDivergence` after a successful `handleConfigSync`, which
  raises the divergence once as an `EventConfigSync` cluster event naming the
  rollback slot. `show system alarms` lists it as CRITICAL, on the local CLI and
  over gRPC.

**Startup ordering and publication (#6719).** `d.mgmt` is an
`atomic.Pointer[managementReconciler]`, not a plain field, and the type is doing
real work rather than being defensive. `startClusterComms` runs at
`daemon_run.go` ~:405 and `startHTTPServer` at ~:596, so for roughly 190 lines of
`Run` the peer-sync apply path is live while the reconciler does not exist yet —
`reconcileWebManagement` reads the pointer on exactly that path. A plain field
write racing those reads is a data race on the pointer that gates the management
auth reconcile; the atomic gives the happens-before edge and makes the plain read
impossible to reintroduce. (#6827 round 5 had narrowed this to the stale-cert
path under `staleCertMu` and said so explicitly — "Do not read this as `mgmt is
guarded`; it is not". It is now.)

`start` also derives its snapshot from `store.ActiveConfig()` **under `m.mu`**,
not before taking it. The pre-#6719 shape read the active config first and only
then contended for the lock, which lost a promotion outright: startup read config
A, a peer sync promoted B (revoking A's credential) and called `reconcile`, that
reconcile won the lock, found `m.srv == nil` and no-opped, and `start` then
installed the server built from the stale A. The credential stayed accepted until
some later reconcile or a restart, and the same window applied to the bind
address and TLS. Reading under the lock makes both interleavings correct rather
than one lossy: a promotion that lands before the read is simply seen, and one
that lands while the lock is held blocks and then converges against a server that
now exists. `committedDesired` (the reconcile path) reads the same
`store.ActiveConfig()`, so the two derivations agree on their authority by
construction. `startLocked` is the shared body; `startTo` remains the
explicit-config test seam.

- **Auth change on an unchanged endpoint** → live `api.Server.ReplaceAuth`
  (atomic snapshot swap, effective next request, no rebind, no window).
- **Endpoint change** → reconcile ONLY the listener leg that changed, PER LEG:
  an HTTP-bind change make-before-break rebinds only the HTTP leg
  (`api.Server.ReconcileHTTP`); a TLS enable/disable or HTTPS-bind change rebinds
  only the HTTPS leg (`api.Server.ReconcileHTTPS`) and never touches the live
  HTTP listener. The whole-server rebuild it replaces re-bound the retained HTTP
  socket on a TLS enable (`EADDRINUSE`, since `SO_REUSEADDR` ≠ `SO_REUSEPORT`),
  so a TLS change could never converge without a restart. Each leg is
  make-before-break inside `api.Server` (new socket serving before the old
  retires — no unreachable window, no double-bind of an unchanged socket).
- **Failed leg (re)bind** → **fail-safe**: retain THAT leg's previous listener
  (fail-closed — not mgmt-down), leave its fingerprint field unrecorded so the
  next commit retries (retry debt), and log the error. This does not brick an
  otherwise-successful commit (same posture as `reconcileSNMP` bind-failure
  retry).
- **Auth ordering — a REVOCATION publishes FIRST, a GRANT and a LOOSENING
  publish LAST.** The directions are not symmetric and are not sequenced
  together, and a non-nil credential set is itself SPLIT: it is a revocation and
  a grant at once, and only the revocation half is unconditionally a tightening.
  - The **revocation half** of a non-nil `next.Auth` publishes **before either
    leg is (re)bound**, and regardless of the outcome — even when the HTTP leg's
    OWN rebind then fails and the old listener is retained. Two things follow. A
    committed credential revocation is never blocked by a bind failure (#5866
    Finding A, #5561 round 7) — deferring it there left the RETAINED listener
    honouring the OLD secret indefinitely, a permanent fail-open rather than a
    race. And no listener ever SERVES under a superseded snapshot (#5561 round
    9): `ReconcileHTTP` binds and starts serving before it returns, so
    publishing afterwards left the new socket enforcing the old policy for the
    width of the intervening `ReconcileHTTPS` — worst case a loopback→off-box
    move that ADDS the credential the #4047/#5127 clamp requires, where the old
    snapshot is legitimately nil and the new routable listener answered
    everything through the nil-snapshot pass-through.
  - The **grant half** waits until every listener that is SERVING sits at an
    address the committed config names (#5561 round 12). Round 9 licensed an
    unconditional publish on the argument that a non-nil set "only ADDS a
    requirement"; that holds only against a NIL live snapshot. Credential sets
    are not monotonic — `{A} → {A,B}` and `{A} → {B}` both make a value
    acceptable that was not acceptable a moment ago, and the listener it becomes
    acceptable on may be one this config asked to stop serving. So while some
    live listener is at an address the config does not name, only
    `api.AuthForRetainedListener(live, next)` — the intersection with what that
    listener already accepted — goes out. A nil live snapshot is the UNIVERSAL
    set (it is the pass-through posture), which is what keeps the round-9 case
    publishing whole.
  - **The gate for that is the property, not a proxy** (#5561 round 13).
    `mgmtEndpoint.everyLiveLegNamedBy(next)` asks where the live legs actually
    are: the HTTP leg is always serving at `cur.addr`; the HTTPS leg is serving
    only when `cur.tls` is set, because `ReconcileHTTPS` creates the leg only
    after BOTH the keypair and the bind succeed. It is read TWICE — before the
    rebinds (is anything about to move off what `next` names?) and after (did
    everything land on it?), which works because each fingerprint field advances
    only on its own leg's success. The previous gate, `rebinding && len(errs) ==
    0`, was strictly wider: a failure to **ENABLE** a leg leaves NO listener at
    an unnamed address, yet it withheld anyway. That turned an ordinary commit —
    rotate the password and enable TLS, where port 443 is already held — into a
    deny-all: a single-account rotation intersects to the EMPTY set, which
    rejects every non-exempt request, on the HTTP address the same commit named
    and never moved. The empty set is absorbing (`∅ ∩ X = ∅`) and that
    fingerprint could never converge, so neither re-committing nor rotating
    again recovered; only backing the TLS enable out did.
  - **The empty intersection stays representable, and every state that can
    reach it has an EXIT.** Refusing to represent `∅` would mean keeping a
    credential the committed config no longer carries alive on a listener the
    operator asked to leave — the round-7 fail-open. What was wrong was entering
    it with nothing retained anywhere and no way out. It is now entered only
    while some listener really is serving an unnamed address, so a later commit
    always exits it: converge that bind, or commit the address that is actually
    serving (which moves nothing and publishes whole).
  - **The gate reads LIVE legs, and the fingerprint resyncs after every
    reconcile** (#14983, D36-03). Since the multi-leg change (#14583) the
    fingerprint is a per-plane SET whose fields advanced only on that
    plane's whole-set success, so after a positional swap (which
    self-collided `EADDRINUSE` pre-#14983 and never converged) or a
    partial rebind it could skip or mis-order a still-serving leg.
    `liveLegsSanctionedLocked` / `liveAllLoopbackLocked` now ask
    `api.Server.ServingLegAddrs` (the requested address of every serving
    leg) and fall back to the fingerprint only when no server exists;
    `syncCurFromLiveLocked` rewrites the address/TLS fields in `m.cur`
    from serving legs after each HTTP/HTTPS reconcile — the exact
    desired endpoint on full success, the converged-plus-retained union
    on partial failure, with a plane that bound nothing keeping its
    previous endpoint as retry debt. The separate bind-device scope
    fingerprint is copied from the desired snapshot only after every
    scope-driven plane reconcile succeeds (#17812), so a failed rebind
    keeps the old scope as retry debt. Even when the fingerprint and
    `BindDevices` map are unchanged, `reconcileTo` also consults
    `m.srv.StaleVRFLegs()` (#19561) so a `SO_BINDTODEVICE` leg pinned to
    a deleted or re-created VRF ifindex is rebound on the next commit or
    reassert pass without waiting for a config change. The nil-direction gate
    (`publishNilDirectionLocked`) judges loopback-ness against the same
    live set, so a retained off-loopback leg can never be published nil
    by a fingerprint that dropped it.

    Both exits rest on the unnamed address being one a committed config CAN
    name. Round 13's predicate quietly assumed HTTP was always live at
    `cur.addr`; a boot HTTP bind failure leaves `curSet` false and `cur.addr`
    empty, and a later reconcile can bind HTTPS while HTTP still fails. The
    absent HTTP leg then read as a mismatch, so a rotation on the live,
    correctly-named HTTPS listener intersected to `∅` with no exit available.
    #10826 also makes an empty desired HTTP address intentional when api-auth
    is configured: `resolveAPIBinds` disables clear HTTP rather than serving
    credentials over it. `everyLiveLegNamedBy` treats an empty `e.addr` as "that
    leg is not serving, so it imposes no requirement", symmetric with the
    cleared-`tls` arm. Pinned by
    `TestMgmtLiveHTTPSLegIsGrantedWhenTheHTTPLegNeverBound_5561` and
    `TestMgmtHTTPAuthActivationDisablesClearLegBeforePublishing10826`.
  - **Removing ALL api-auth is a revocation too, and it lands immediately**
    (#5561 round 14). The committed policy authorizes no credential, and there
    are exactly two ways to say that to a listener:
    `mgmtEndpoint.allLoopback()` decides which (`publishNilDirectionLocked`,
    called before AND after the rebinds).
    - **nil** — `dynamicAuthMiddleware`'s pass-through — goes out only once
      every LIVE leg is at a loopback address. Its justification is the
      #4047/#5127 clamp, which `resolveAPIBinds` evaluates against the bind the
      COMMITTED config asked for and never re-evaluates against the listener
      that is serving; a leg retained by a failed rebind is not that bind, so
      "the rebind succeeded" is a proxy and the addresses are checked directly.
    - **Deny-all** — non-nil and EMPTY, rejecting every non-exempt request —
      goes out while any live leg is still off-loopback. Before round 14 there
      was no second arm: the live snapshot was left ALONE, so the credential the
      operator had just deleted went on authenticating on that routable address
      for as long as the loopback bind kept failing. That is indefinite, not a
      window, and it inverts the instruction. Deny-all honours the revocation
      without the fail-open, the same over-restrict-and-retry posture the
      intersection takes on the non-nil path — and the post-rebind call is what
      converges it to nil once the loopback bind lands, so it is an intermediate
      and not a lockout.
    - **Both call sites are load-bearing, and for DIFFERENT reasons** (#5561
      round 16). On a rebind that FAILS, the off-loopback leg is RETAINED and
      keeps following the server-wide snapshot, so the post-rebind call alone
      would still land the deny-all — there the pre-rebind call is redundant.
      What it is for is the rebind that SUCCEEDS: the old leg is then RETIRED,
      and `api.Server.trackRetiring` PINS it to whatever `s.auth` holds at that
      instant. The post-rebind call cannot repair that pin, because by then
      `m.cur` is loopback so the committed nil is what publishes, and
      `api.authSlot.tighten` drops a nil `next` by design. Without the
      pre-rebind publish the pin captures the credential the operator DELETED,
      and it keeps authenticating on the routable address for the whole
      drain plus every keep-alive connection already accepted. Pinned by
      `TestMgmtRemovedCredentialNeverSurvivesOnTheRetiredLeg_5561`, which is the
      only case in the package where this nil-direction rebind converges — every
      other one exercises the retained path, which is why deleting the
      pre-rebind call site was silent before round 16.
  - **Generation fence — the WHOLE desired state comes from one COMMITTED
    generation** (#5561 round 14, superseding the credential-only pin of rounds
    10 and 12). Serializing applies does not order their CONTENT: a caller that
    snapshots `store.ActiveConfig()` and THEN waits on the apply semaphore (the
    DHCP lease-change callback) can be overtaken by commits and then run, alone
    and in order, carrying a superseded generation. `reconcile` therefore routes
    through `committedDesired`, which re-derives endpoint AND credentials from
    `store.ActiveConfig()`. On the ordinary commit path that is the identity
    (`store.Commit` / `PromoteRollback` promote before the apply runs); on a
    stale replay it is the repair.

    Pinning only the credential half left the listener being driven toward the
    STALE endpoint under the COMMITTED policy — a hybrid belonging to no
    committed generation, and one nothing downstream can reason about. With the
    committed policy nil, that hybrid is an OFF-LOOPBACK listener with NO
    authentication, and the nil gate cannot repair it: it only declines to
    publish ANOTHER nil, and the nil is already live, so there is no credential
    left to restore. With the policy non-nil, the hybrid's `next` NAMES the
    stale address, so `everyLiveLegNamedBy` reads TRUE and the full credential
    set publishes at an endpoint the committed config never authorized it for.
    Round 13 did not close that: it sharpened which question is asked; the
    hybrid corrupts the `next` the question is asked about. Fencing the
    generation removes both. This fences the MANAGEMENT LISTENER only — the rest
    of the pipeline still reconciling toward a superseded generation is #6716.
  - **A RETIRED listener never gains a credential** (#5561 round 14). Retirement
    is asynchronous: `stopLegLocked` closes a channel, and the leg's goroutine
    closes the socket and drains later, so `ReconcileHTTP` returns while the old
    address is still accepting and still serving what it accepted. Publishing
    the committed set right after therefore handed a credential authorized for
    the NEW address to the one the same commit retired. Each leg now carries its
    own `authSlot`: LIVE legs follow the server-wide snapshot (the #5866 live
    swap is unchanged), and a leg is PINNED at retirement to what it was already
    serving, after which `ReplaceAuth` only ever intersects it — revocations
    still land there, grants and nils never do. The mutation gate's second-pass
    credential check reads that same request leg slot, so a request admitted by
    clear HTTP cannot borrow a credential later published for HTTPS (#10826).
    Pinned by `TestRetiringHTTPAuthSlotKeepsInFlightRequestRevoked10826`.
  - **Boot retry debt is real debt** (#5561 round 14). Every "over-restrict and
    let the next commit converge" argument above is only as good as the
    convergence, and two boot paths had none. An HTTP bind failure returned
    before `m.srv` was assigned, so `reconcileTo`'s `m.srv == nil`
    short-circuit made every later reconcile a silent no-op — management stayed
    down for the life of the process. An HTTPS bind failure is deliberately
    non-fatal, but `startTo` recorded the DESIRED HTTPS fingerprint as converged
    anyway, so the leg-changed test was false on every subsequent commit and
    `ReconcileHTTPS` was never called again. `startTo` now adopts the server
    whether or not the bind succeeded, and asks `api.Server.HTTPSServing()`
    rather than inferring convergence from a nil error.
  - **A converged fingerprint is not a live listener** (#6827 round 6). The
    same inference failed in the STEADY state, not just at boot: an HTTPS serve
    loop that terminates unexpectedly marks its leg `dead` and leaves it
    INSTALLED (it cannot be unlinked there without taking `lifeMu`, which
    deadlocks a shutdown racing the exit). The fingerprint still matched the
    committed endpoint, so `reconcileTo`'s leg-changed test was false on every
    later commit and `ReconcileHTTPS` was never called; and had it been called,
    its same-address arm returned `nil` on a non-nil pointer. HTTPS was
    therefore unrecoverable on an UNCHANGED configuration for the life of the
    process — and with it any stale-cert diagnosis, which can only be
    discharged against a served certificate. The HTTPS arm now also fires when
    `next.TLS && !m.srv.HTTPSServing()`, and the api-side no-op tests
    `listenerLeg.serving()` instead of the pointer. Pinned by
    `TestADeadHTTPSLegIsRebuiltByTheNextReconcile_6827` (daemon, end to end from
    `reconcileWebManagement`) and `TestReconcileHTTPSReplacesADeadLeg_6827`
    (`pkg/api`).
  - **The HTTP leg never got that fix** (#6803). Round 6 repaired the HTTPS arm
    and stopped. The HTTP arm still gated on the converged fingerprint alone
    (`next.Addr != m.cur.addr`), and `api.Server.ReconcileHTTP`'s same-address
    short circuit still tested a non-nil pointer rather than `serving()` — the
    two defects round 6 named, on the other leg. So an HTTP serve loop that
    terminated unexpectedly left the REST/management API down for the life of
    the process on an UNCHANGED configuration, exactly as HTTPS did before round
    6. The HTTP arm now also fires when `next.Addr != "" && !m.srv.HTTPServing()`
    so it stays strictly additive and never binds an empty address. Separately,
    `ReconcileHTTP("")` now disables HTTP by retiring its live leg when
    api-auth makes clear HTTP unsafe (#10826). Its no-op still asks
    `s.httpLeg.serving()`, mirroring `ReconcileHTTPS`. New accessor
    `api.Server.HTTPServing()` is the exact counterpart of `HTTPSServing()`.
  - **…and nothing CALLED the reconcile** (#6803). Both gate fixes are only
    reachable from `applyConfigLocked`, the sole caller of
    `reconcileWebManagement`, so recovery still waited on an operator committing
    — from a box whose management API had just died, which is the box they can no
    longer reach to commit from. `mgmtListenerReassertLoop`
    (`mgmt_listener_reassert.go`) is the owner: started unconditionally in `Run`
    beside `proxyARPReassertLoop` / `raDeadSenderReassertLoop` (#6793) /
    `fabricIPVLANReassertLoop` (#6791) / `hostInboundConntrackReassertLoop`
    (#6802), 30s, taking `applySem` before acting (#4001) and re-checking the
    gate INSIDE the semaphore because the commit it queued behind may already
    have rebound the listener. Its gate (`mgmtListenerDown`) checks
    `StateFailed || StateStale` across all configured HTTP and HTTPS listener
    rows (#14582, #14583) — deliberately the SAME question `show system
    services` answers, so the box can never report a dead or stale-bound
    listener nothing is retrying, or retry one it reports healthy. Pinned by
    `mgmt_listener_reassert_6803_test.go` (dead-leg rebind on an UNCHANGED
    config, paired against a healthy leg that must NOT be bounced; the gate
    tracks the operator view; the owner re-binds with no commit; the
    inside-the-semaphore re-check; the loop ticks; and a loop-START cell) and
    `pkg/api/reconcile_http_dead_leg_6803_test.go`.

    Not covered by #6803: the PRIMARY (loopback) gRPC listener has the same hole
    — `Run` logs a serve error and the goroutine exits with nothing re-binding —
    while the FABRIC gRPC listener beside it has had a backoff supervisor since
    #5047. Filed separately.

  Pinned by `TestMgmtReconcileRevokeHonoredDespiteHTTPSBindFailure_5866`
  (revocation honored across a failing HTTPS rebind),
  `TestMgmtReconcileRemoveAuthDeniesAllWhenHTTPRebindFails_5866` (a retained
  non-loopback HTTP listener gets DENY-ALL — neither the nil, which is the
  fail-open, nor the deleted credential),
  `TestMgmtNilAuthNeverDropsARetainedOffLoopbackHTTPSLeg_5561` (the same for a
  retained non-loopback HTTPS leg while the HTTP leg converged onto loopback),
  `management_authsanction_5561_test.go` (the grant gate asks where the live
  legs are — both the never-moved and the converged-move shapes — and every
  empty intersection is exitable), `management_authpublish_5561_test.go`, which
  records the LIVE snapshot at the instant each listener is bound and requires
  it to be the published one, `management_authstale_5561_test.go` (the fence: a
  stale replay never binds the superseded generation's endpoint, in both the
  credentialed and the removed-api-auth directions),
  `management_bootretry_5561_test.go` (both boot paths retry, and the deny-all
  intermediate exits), and `pkg/api/listener_retiredauth_5561_test.go` (a
  retired leg gains no grant and is never dropped to no-auth, while a live leg
  still follows the snapshot).

#### Stale management-TLS-certificate diagnosis on rename (#6827)

The auto-generated management HTTPS certificate is DURABLE on disk and is NOT
re-minted by a later `set system host-name`, so its SANs go stale and clients
verifying by host name start failing. `pkg/api`'s own load-path diagnostic
cannot see a plain rename — the HTTPS leg is rebuilt only when the TLS flag or
the HTTPS bind address changes, so a rename on an unchanged endpoint reloads
nothing. `Daemon.renameHostNotingStaleMgmtCert` closes that gap from the apply
side. `applyHostname` calls it in place of a bare `Sethostname` — it performs
the rename AND records the debt under ONE hold of `staleCertMu` (#6827 round 7,
see the fence bullet below) — and then delivers the diagnosis as its last act.
The delivery is deliberately NOT part of `reconcile()`, which runs early in the
apply and can only ever see the old name.

Marking and delivering are ONE path (`deliverStaleMgmtCertDiagnosis`), because
at BOOT the hook runs before its own dependency exists — the first config apply
is startup phase 4 while `startHTTPServer` publishes `d.mgmt` later in `Run`.
Three properties carry the mechanism:

- **A debt, not a one-shot.** `staleCertPending` clears only when a delivery
  actually REACHED a served certificate (`WarnStaleMgmtCertForHostName` reports
  that). Clearing it whenever the delivery merely RAN loses the diagnosis
  permanently when HTTPS is off or its bind failed: the next boot's
  `applyHostname` sees the name already applied and returns early, and the load
  path's inferred heuristic declines a CROSS-SHAPE rename by design (a
  shape-preserving one it would still catch, but only at the next certificate
  load — a restart or an HTTPS rebind, not the commit). Delivery is attempted at
  the rename itself and RETRIED at the boot management start and on every
  web-management reconcile (so a later `web-management https` enable — or the
  rebuild of an HTTPS leg whose serve loop died — settles an old debt). The
  two DEFERRED retry points are bound at their own call site by
  `TestDeferredDeliveryIsWiredAtItsRetryPoints_6827`, on deliberately different
  observables: the `reconcileWebManagement` one on the debt FLAG, because the
  reconcile that brings HTTPS up makes `pkg/api`'s LOAD path emit the same
  warning text (a text assertion there passes with the retry deleted); the
  `startHTTPServer` one on the kernel-name read, which sits past the
  nil-reconciler guard, because that call site cannot be handed a serving HTTPS
  leg in-process — it constructs the `api.Server` itself from a committed
  config that names no HTTPS leg in that cell.
- **The name is read from the kernel at DELIVERY**, never stored at rename time,
  so a deferred diagnosis is never the replay of a name captured at some earlier
  commit. It IS the kernel's current name for every rename the daemon performs
  (#6827 round 7). Rounds 5 and 6 claimed otherwise — that `Sethostname` moves
  the name before the generation is recorded, so no fence could close the gap —
  but that was a property of where the lock was taken.
  `renameHostNotingStaleMgmtCert` holds `staleCertMu` ACROSS both the syscall
  and the bump, so the generation exists before the window can open: a delivery
  either warns while
  the rename is still blocked on the mutex (name still current) or finds the
  generation already moved and abandons. The residual is a privileged
  `sethostname(2)` from OUTSIDE the daemon, which no in-process fence can see.
  Bound by `TestRenameAndGenerationBumpAreOneCriticalSection_6827`, which
  observes from inside the syscall seam that the mutex is held.
- **The delivery is generation-fenced, before it speaks.** The kernel read runs
  unlocked; `staleCertGen` is sampled before it and RE-VALIDATED after it, under
  `staleCertMu` held across the certificate inspection and the clear. A delivery
  whose generation has been superseded abandons without warning and without
  clearing — it must not settle a newer rename's debt with older evidence, and
  must not emit a diagnosis naming a host name that a recorded rename has
  already replaced (round 5 checked only on the clear side, after the warning
  was already out). The re-validation tests `staleCertPending` as well as the
  generation (#6827 round 7): two deliveries for ONE rename — the boot delivery
  racing the rename's own attempt, say — sample the same generation, so a
  generation-only re-check lets the second one duplicate the line the first has
  already emitted. Nothing is lost by either arm: the newer rename's own
  `applyHostname` runs its own delivery. The race is reachable
  because the boot delivery runs on the `Run` goroutine outside `applySem` while
  cluster comms — started right after the mutating startup phases, before
  `startHTTPServer` — can drive a peer `SyncApply` into `applyHostname`. Pinned
  by `TestDebtClearIsGenerationSafe_6827`: one subtest supplies the competing
  rename itself, one drives it through the production note path (so the
  `staleCertGen++` is bound, not just the comparison), one is the negative
  control where an unraced delivery MUST settle, one overlaps two
  same-generation deliveries so the second must stay silent, and one pins the
  unreadable-kernel-name guard that would otherwise discharge the debt with no
  identity behind it.

#### Effective-listener snapshot for `show system services` (#6385/#6401)

`show system services` reports the EFFECTIVE STATE of each management listener,
not the requested/config-declared addresses. `Daemon.effectiveListeners`
(`daemon_run_servers.go`) builds one `sysservices.Listeners` snapshot. Each row
is a `sysservices.Listener{Addr, State}` where `State` ∈ {`Listening`, `Failed`,
`Disabled`, `Stale`} (#6401, `Stale` added by #14582) — so a CONFIGURED-but-FAILED bind is reported as
`addr (bind failed)`, distinct from a genuinely-off listener's `disabled` and
from a serving listener's bare address:

- **gRPC** — `grpcSrv.EffectiveListener()`. The gRPC server records its own
  lifecycle (`grpcListenState`): `Listening` with the actual bound address
  (`lis.Addr()`, post-#5035 loopback clamp), `Failed` on a `net.Listen` error or
  once the serve loop exits (the bound address is CLEARED so a dead server never
  reports a stale bind), and — in the brief pre-bind startup window — `Listening`
  on the requested `--grpc-addr`. gRPC is always configured, so it is never
  `Disabled`. Before the server is even constructed, `effectiveListeners`
  synthesizes pre-bind `Listening` on `--grpc-addr`.
- **HTTP REST** — `d.mgmt.effectiveHTTPListener()`. `Disabled` when the
  reconciler is absent (empty `--api-addr`, listener never started); `Failed`
  (reporting the attempted `lastHTTPAttempt`) when it was configured but the boot
  bind never converged (`curSet` false); `Failed` ALSO when a converged leg's
  serve loop later exits UNEXPECTEDLY — `api.Server.EffectiveHTTPAddr()` returns
  `""` for a leg the serve goroutine marked `dead` (listener.go), symmetric with
  the gRPC serve-exit clear, so a dead HTTP listener is never reported
  `Listening`; else `Listening` on the ACTUAL bound address read from the live
  server (`EffectiveHTTPAddr()` → `httpLeg.ln.Addr()`, so an ephemeral `:0`
  resolves to its concrete port and a wildcard/hostname bind is normalized). A
  day-2 rebind failure RETAINS the old serving leg (its socket stays live →
  `EffectiveHTTPAddr` non-empty), so this reports the address still serving, not
  the failed new bind.

**Interface-address convergence (#14582).** The early reconcile above resolves
the interface bind before networkd applies addresses later in the same apply,
so `resolveInterfaceAddr` can only return the loopback fallback. That fallback
is now RECORDED, not converged: `resolveAPIBinds` marks the leg degraded
(`api.Config.HTTPBindDegraded`/`HTTPSBindDegraded` → `mgmtEndpoint.httpDegraded`/
`httpsDegraded`), the effective-listener snapshot reports a degraded leg
`Stale` (never `Listening` on an address the operator did not configure), and
`mgmtListenerDown` — the same question — drives the 30s re-assert owner until a
re-resolution lands on the interface address. Three re-resolution points close
the timing: a second `reconcileWebManagement` in `applyConfigLocked` AFTER
`applyDataplaneAndHACore` (same-commit address + stanza), the re-assert tick
(address appears/vanishes with no commit at all), and
`managementOnlyLeaseRefresh` → `rebindWebMgmtLocked` on the DHCP management-only fast path in
`onDHCPAddressChange` (lifeline lease change, gated on the bound interface
being DHCP-managed, serialized under `applySem` — the #2884 shape). Pinned by
`webmgmt_rebind_14582_test.go`.

**VRF-scoped ifindex staleness (#19561).** Deleting and re-creating `vrf-mgmt`
or a tenant `vrf-<inst>` under the same name assigns a new kernel ifindex while
leaving any `SO_BINDTODEVICE`-bound web-management socket open in `LISTEN` on
the dead ifindex (dropping SYNs with RST). The daemon wires
`api.Config.BindDeviceIfIndexFn` to `d.webMgmtVRFIfIndex` (which validates real
`*netlink.Vrf` links and treats transient errors or foreign non-VRF occupants as
indeterminate, matching `#17686`). `effectiveHTTPListener`,
`effectiveHTTPSListener`, `effectiveHTTPListeners`, `effectiveHTTPSListeners`,
and `mgmtBindStaleLegs` all promote legs reported by `api.Server.StaleVRFLegs()`
to `StateStale` (never `Listening`), so `show system services` stays truthful
and `mgmtListenerDown` drives the 30s `mgmtListenerReassertLoop` self-heal
owner. In addition, `reassertMgmtVRFOnce` (`mgmt_vrf_reassert_11448.go`) and
`reassertRIMemberVRFOnce`/`rebindRIMembersOutsideTheirVRF`
(`ri_member_vrf_reassert_9813.go`) actively call `rebindWebMgmtForVRFRecreate`
in the same tick after VRF re-creation and member re-enslavement (including
no-drift and external-recreate arms, skipping VRFs whose re-create failed).
Pinned by `webmgmt_vrf_recreate_19561_test.go` and the real-kernel netns
delete/re-create phase in `TestWebMgmtVRFBind16709Netns`.

BOTH render surfaces read this ONE snapshot: the remote gRPC renderer via
`grpcapi.Config.ListenersFn` and the local console CLI via `cli.SetListenersFn`,
both formatting through `sysservices.Listeners.Lines`, so the two surfaces can
never disagree. Before #6385 both renderers hardcoded
`127.0.0.1:50051 / 127.0.0.1:8080 (always on)`, so a relocated, clamped, failed,
or disabled listener was reported wrong; the remote gRPC path (the common
operator path) was the one a local-only fix left unfixed (the dropped #6384
A10-b2-F5).

## Cluster mode

Detected by the presence of `/etc/xpf/node-id` (contents `0` or `1`).
Absent → standalone. Cluster mode triggers the bondless-RETH naming
convention (`fxp0`, `em0`, `ge-{0,7}-0-X`).

### Live control-link changes are refused at commit (#8965, #8987, #9121, #18606, #18623, #18630)

The cluster-endpoint commit preflights in `cluster_topology_preflight.go`
and `cluster_control_local_addr_preflight_18606.go` run at all three apply
paths (`commitAndApply`, `syncAndApply`, `commitConfirmedAndApply`): the peer
address (#8965), the control interface (#8987), the config-sync endpoint
(#9121) and, since #18606, this node's OWN control-link address. The #18606
gate refuses when the candidate removes the address the running heartbeat is
bound to; #18623 also refuses when a selector or ordered rendered-CIDR
change alters the effective fresh-bind selection relative to both the running
heartbeat endpoint and the running fresh-bind pick, or leaves no static pick
after a prior pick or peer-family change. Changes preserving the effective
selection remain admitted; configured order and prefix length are real inputs,
unlike kernel enumeration order. #18630 additionally qualifies the running peer
address against rendered static state and compares the peer's running/candidate
fresh binds using each compiled peer view's own `PeerAddress` family. DHCP-
family addresses suppressed by an ordinary row or a planned VLAN-parent row
are not treated as rendered static bind evidence. The address set is the one
networkd renders, so adding `dhcp` / `dhcpv6` to the control unit while keeping
the bound static address is a renumber too. Local commit paths preflight before
promotion. On the synced path all four checks run inside `Store.SyncApplyGated`
against the compiled peer config, before promotion. A refusal leaves the active
config unchanged, so re-pushes remain refused and background appliers keep
applying the old active config. The refused text's authorization changes are
not active policy either: management continues honouring the active config
until a later accepted push promotes those changes. The #5840/#6192 backstops
remain after promotion and still reconcile management under their existing
#6720 contract. Each refusal
names the procedure: set the change on BOTH nodes and restart xpfd on both,
offline. The design, per-path safety arguments, and boot-window abstention
warning are in `docs/ha-no-hitless-restart.md`. Cells:
`cluster_control_local_addr_preflight_18606_test.go` (decision table including
primary/preferred changes, order-only and subnet-changing prefix cases, planned
and unplanned VLAN-parent DHCP behavior, lenient non-tagging `vlan-id`, the
running-bind read, each apply path refusing a renumber, the synced re-push /
later push / later local commit / background apply after a refusal, a
steady-state synced text passing, and the wiring census against the #8965
sibling), `peer_sync_pre_promotion_refusal_18622_test.go` (all three synced
refusal retries and background-apply cells),
`cluster_peer_control_addr_preflight_18630_test.go` (peer-only selector swaps
on plain and confirmed commits, per-view resolver family, planned VLAN-parent
DHCP, unchanged DHCP/foreign controls, and unchanged-pick pass coverage),
`pkg/configstore/sync_apply_gated_18606_test.go`,
`pkg/dataplane/compiler_iface_unit_fold_order_18623_test.go`,
`pkg/networkd/preferred_subnet_15222_test.go`, and
`pkg/dataplane/vlan_id_tagging_14574_test.go`.

### Cluster-comms epoch lifecycle (`startClusterComms` / `stopClusterComms`, #4958)

`startClusterComms` (`daemon_ha_sync.go`) launches an **asynchronous
constructor goroutine** that resolves the sync interface address (a retry loop
of up to ~60s during the networkd race) before it can build the session-sync
object. A transport-field change or sticky off-key bind (`clusterTransportKey`)
restarts comms mid-flight: each bind retry resolves the device afresh, and an
attempt on a device different from the epoch's expected binding marks that
epoch changed. Apply or reassert then replaces all sockets together, even if a
later retry resolves back to the expected device. The apply path calls
`stopClusterComms` then `startClusterComms` while the *prior* epoch's
constructor may still be resolving; that exposed two data-race failure modes:

- **Nil-deref panic** — `stopClusterComms` set `d.sessionSync = nil` between the
  constructor's write and its next dereference (`SetAuthProvider`).
- **Stale overwrite** — a superseded epoch's constructor finished late and wrote
  its `d.sessionSync` / `d.fabricRefreshCh{,1}` over the new epoch's state.

The lifecycle is now **epoch-guarded** by `clusterCommsMu` + a `clusterCommsGen`
generation counter (all comms-epoch fields — `sessionSync`,
`fabricRefreshCh{,1}`, `clusterCommsCtx`/`Cancel`, `clusterCommsEpoch`,
`activeClusterTransport` — are read/written only under that lock; every reader
goes through `getSessionSync()` / `snapshotFabricRefreshChans()` /
`getClusterCommsCtx()` / `activeTransport()`, capturing the value once):

- `beginClusterCommsEpoch` bumps the generation, installs the fresh sub-context,
  and creates a fresh `clusterCommsEpoch` with separate constructor and fabric
  populate-loop WaitGroups; `startClusterComms` hands the generation to the
  constructor. Successor preflight serializes with constructor registration,
  joins all registered predecessors, then retires their published session before
  the successor wires its Manager callback.
- The constructor builds the session-sync object in a **local `ss`** and wires
  every callback / cluster reference against it (never re-reading the shared
  field), then calls **`publishSessionSyncIfCurrent(gen, ss)`** — a
  publish-if-current: it stores `d.sessionSync = ss` only while `gen` still
  matches `clusterCommsGen`, otherwise it **drops** the publish (`slog.Debug`)
  and the goroutine returns before touching cluster state. The fabric channels
  publish the same way (`publishFabricRefreshChansIfCurrent`); each
  `populateFabricFwd{,1}` loop receives its channel **by value** at launch, so a
  restart's field swap cannot race the receive.
- `stopClusterComms` bumps the generation (superseding any in-flight
  constructor), detaches the captured epoch's join groups under
  `clusterCommsMu`, cancels the context, and joins only those groups outside
  the lock. It stops a captured predecessor session before removing its Manager
  callback binding. It clears session-sync, refresh channels, and fabric slots
  only if its stop generation is still current, so a concurrent successor
  cannot be joined or cleared by the old stop.
- `stopClusterCommsWithFinalizer(finalize)` is `stopClusterComms` with a
  teardown hook (#18751, #19067).
  - It runs `finalize` under `clusterCommsLifecycleMu` exactly when its own
    stop generation still owns teardown, and it returns whether it did.
  - When the guard is reached, it is invariantly true. `beginClusterCommsEpoch`
    takes the same lock, the stop holds that lock from its re-capture through
    the finalizer, and only `publishSessionSyncIfCurrent` (gen-gated) publishes
    a session.
  - A true return records that THIS stop owned teardown and ran `finalize`.
    It does NOT reserve comms until the caller's later start:
    `clusterCommsLifecycleMu` is released before the function returns, and
    step 20 starts comms afterwards (`startClusterCommsForCurrentConfig`,
    `daemon_apply_tail.go`). A false return means a newer stop or a successor
    epoch owned teardown, so the caller must not start comms again (Codex
    review §3 / D2 on #19067).
  - What serializes the COMPLETE stop/start pair is `applySem`, a capacity-1
    `semaphore.NewWeighted(1)` (`daemon.go`). Step 20 runs under it, and so do
    commits (`daemon_apply_commit.go`), background applies (`daemon_apply.go`)
    and the mgmt-VRF reasserter (`mgmt_vrf_reassert_11448.go`). No second
    applier can interleave a stop or start between this stop's return and the
    caller's start.
  - Its callers clear the fabric-segment watcher through it
    (`stopClusterCommsAndClearFabricWatcher`):
    - step 20's `removingFabric` arm, which restarts comms only on a true
      return;
    - bootstrap rollback (`relinquishClusterForBootstrap`), which never
      restarts and owes the #7901 restart.
  - Before #19067 the guard compared the session it had just cleared, so it
    was false for every running epoch.
- Populate loops publish their slot configuration only while holding
  `clusterCommsMu` and matching their captured generation. Peer identity and
  userspace constraint changes remain under `fabricMu`, so a late cancelled
  loop cannot clear or overwrite its successor's slot state.

- `activeClusterTransport` joined the epoch in **#6290** and publishes the same
  way, via `setActiveTransportIfCurrent(gen, key)`. It had been written by
  `startClusterComms` holding neither `clusterCommsMu` nor `applySem`, and read
  by `applyTailReconciles` step 20 under `applySem` — and a semaphore only
  excludes participants that take it. The issue judged that benign because the
  boot `startClusterComms` precedes the gRPC/HTTP servers, but those are not the
  only appliers: the boot `applyConfig` starts the DHCP clients
  (`reconcileDHCPClients`) with `onDHCPAddressChange` already wired, and that
  callback re-enters `applyConfig` — hence step 20 — on a goroutine created
  BEFORE the write. Goroutine creation therefore orders them the wrong way and
  supplies no happens-before, so a lease landing in that window was a real data
  race, the mirror of #5113 on `mgmtVRFInterfaces`. Step 20 now takes ONE
  `activeTransport()` snapshot for both its comparison and every `old_*` pair it
  logs. (Not a count: the earlier "eight log fields" here was wrong when it was
  written — four of step 20's eight pairs came from the locally-computed
  `newTransport`, which was never shared state — and #7073 has since changed the
  number again, #7070.)
- The line reporting the restart is derived from `clusterTransportKey` by
  `transportChangeLogArgs`, one `old_`/`new_` pair per field, rather than
  written out by hand. The hand-written list had drifted from the whole-struct
  comparison that decides the restart: it printed four pairs where the
  comparison used six, so a commit changing only `fabric1-interface` /
  `fabric1-peer-address` restarted comms correctly and then logged four
  identical `old`/`new` pairs — a line asserting a change and showing none
  (#7073). Deriving the pairs from the struct makes that drift
  unrepresentable; `cluster_transport_log_totality_7073_test.go` binds both the
  totality and the call site.

`make test-failover` is the required smoke for this path. The guard is covered
by `daemon_ha_comms_race_test.go` (deterministic drop-of-stale-publish +
`-race` concurrency) and, for the transport key, by
`cluster_transport_race_6290_test.go` (production writer vs production reader
under `-race`, plus a deterministic stale-epoch drop).

### Periodic converger for the Kea applier (#6535)

RA and Kea are the two per-RG services `applyRethServicesForRG` /
`clearRethServicesForRG` own. RA has had a per-pass converger since #5861
(`reconcileClusterRAServices`); Kea had none. Every Kea driver was an EDGE —
those two functions run only under `if tr.Changed`, `applyDirectVIPOwnership`
only on an ownership change, and the commit path only when an operator
commits — and `dhcpserver`'s async worker logs an apply error and drops it
rather than retrying.

So a failover whose Kea apply failed left the wrong node serving: persistent
dual-DHCP (the demoting node's stop failed, both Kea instances up) or no-DHCP
(the promoting node's start failed, neither up), until the next RG transition
or commit. Neither of those happens on its own.

`reconcileClusterDHCPServices` is the missing converger, called from
`reconcileRGState` beside `reconcileClusterRAServices` and following the same
rule that section states: the applied marker advances only on a verified
success, so a transient error is retried on a later pass rather than latched
as converged. It re-drives ONLY when `dhcpserver.Manager.ClaimApplyRetry`
reports the last COMPLETED attempt failed, and the manager spaces retries
(30s) — a permanently broken Kea must not be held in a continuous
15s-bounded systemctl restart loop by a 2s tick.

**The filtered result is a COPY with the narrowed fields swapped, not a
rebuild (#9348).** `filterDHCPConfigForMasterRGs` used to construct its result
field by field — `var result config.DHCPServerConfig` plus
`&config.DHCPLocalServerConfig{Groups: filtered}` — which names exactly the
fields the author knew about and silently drops the rest. Six were being
dropped, measured:

```
v4 SocketType    src="udp" filtered=""
v4 ExpiredLeases src=true  filtered=false
v6 SocketType    src="udp" filtered=""
v6 ExpiredLeases src=true  filtered=false
DynamicDNS       src=true  filtered=false
DynamicDNSv6     src=true  filtered=false
```

The two that MATTER are the family-level Kea scalars. A CLUSTERED node rendered
Kea without the operator's `expired-leases-processing` (#1387 — Kea fell back to
its built-in reclamation defaults) and without `dhcp-socket-type` (#7318 — Kea
fell back to `raw`), while a STANDALONE node rendered both from the same
committed config. #7318 exists precisely because `raw` does not work on some
substrates, so on a cluster that leaf read as applied and was not.

The DDNS pair is harmless, and that was checked rather than assumed: this result
reaches only `dhcpserver.Manager`, and the DDNS policy is read straight off the
ACTIVE config by `ddns.Manager.ReconcileScoped(ctx, &cfg.System.DHCPServer,
opts)` — `pkg/dhcpserver` never reads `DynamicDNS` at all. They ride along
anyway, because the point of the shape is that nobody has to make that
judgement per field.

The copy IS the guard: a field added to either struct is carried by
construction rather than needing someone to remember this site — the same shape
#9141 used for `resolveDHCPRethInterfaces`.
`TestClusterFilterCarriesEveryFieldItDoesNotNarrow9348` walks the source
reflectively and fails on any non-narrowed field that does not survive, with a
positive control so a walk that examined nothing cannot report a clean result.

**`Daemon.dhcpServer` is an INTERFACE so the apply wiring is drivable (#9349).**
It was a concrete `*dhcpserver.Manager` whose test seams (`runSystemctl`,
`unitActive`, `confPath4`/`confPath6`, `warn`) are unexported, so a `pkg/daemon`
test could not construct a harmless one. The consequence was measured by mutation
during #9141: BOTH DHCP derivation calls in `applyServicesReconcile` could be
severed —

```go
desired := cfg.System.DHCPServer      // instead of desiredStandaloneDHCPConfig(cfg)
dhcpCfg := &cfg.System.DHCPServer     // instead of d.desiredClusterDHCPConfigWithMasters(cfg, d.snapshotRethMasterState())
```

— and the ENTIRE Go suite stayed green. Neither is subtle. **Standalone**, Kea is
handed RETH *logical* names (`reth1.0`), which are not kernel devices, so DHCP
fails on every RETH-backed segment. **Clustered**, Kea is handed the unfiltered
config, so both nodes serve every group regardless of RG mastership — dual-DHCP,
the exact failure #1835 F3 / #6520 exist to prevent.

The functions BELOW those call sites were already well covered (#6520/#4647 on
the filter, #9141 on the resolver, #6535 on the converger). What had no cell was
the WIRING between the apply and the applier — and a cell for a function is blind
to its caller not calling it. `dhcp_apply_wiring_9349_test.go` drives
`applyServicesReconcile` with a RECORDING applier and asserts on the config that
actually reaches the authority-bearing `ApplyWithLeaseAuthority` /
`ApplyClusterCommitWithLeaseAuthority`; the recorder deliberately re-implements
nothing, because a fake that supplied the derivation could not observe
production failing to.

The takeover pre-seed is also a required part of `dhcpApplier`: it directly calls
`PreSeedMemfileMerged{4,6}WithAuthority` with the peer snapshot,
still-mastering state and per-family authority. There is no optional capability
assertion or legacy fallback. The two #9853 transition cells exercise both
still-mastering states; their recording applier captures the passed authority.

`pkg/grpcapi`'s `Config.DHCPServer` became a three-method `DHCPServerStatus`
interface in the same change: leaving it concrete would have forced a type
assertion at the hand-off and reintroduced the coupling this removes.

**Single-sourced desired state.** `desiredClusterDHCPConfig` is the one place
that derives the Kea desired state from (active config, current master-RG
set); the commit path, both transition edges, and the converger all call it.
`desiredStandaloneDHCPConfig` is its non-cluster sibling (#9141) — the
committed stanza with RETH names resolved, no RG filtering. Both RETURN a
desired config; neither edits one in place.
This is single-sourced rather than bound with an agreement test because a
divergence between the converger and an edge is ALWAYS a bug — the converger
runs every pass and would fight the edge indefinitely.

Guards: `TestFailedKeaApplyIsRetriedByReconcileConverger` (three real
reconcile passes: an edge pass whose apply fails, a no-transition pass that
must re-drive it, and a third that must NOT) and
`TestClaimApplyRetryOnlyAfterAFailedApply`, in
`dhcp_apply_converger_6535_test.go`.

### Cluster DHCP member scoping: node-local vs RG-scoped (#6520)

`filterDHCPConfigForMasterRGs` decides which members of each
`dhcp-local-server` / `dhcpv6-local-server` group this node serves. Two
properties, both wrong before #6520.

**It names the kernel device, not an approximation of it (#9407).**
`resolveDHCPRethInterfaces` used to translate with
`LinuxIfName(ResolveReth(ref))` — the slash rewrite and the RETH member map,
and nothing else. That is two arms short of `Config.ResolveKernelIfName`, and
both gaps produced a name Kea cannot bind: `reth1.0` → `ge-0-0-1.0` (a dangling
unit suffix) and `reth1.80` with `vlan-id 180` → `ge-0-0-1.80` (the unit
number, not the VLAN device). Only the CLUSTER path papered over the first,
with `stripUntaggedUnitSuffix` (#4647), so the STANDALONE builder named a
phantom device on identical config.

The vlan-id gap did more than misname a device. This filter compares the
group's resolved interface against `rethInterfacesMatchingRG`, which ALREADY
derives `<member>.<vlan-id>` — so a tagged group resolved to `<member>.<unit>`
matched neither `masterIfaces` nor `rgScoped`, and the #6520 "not RG-scoped
implies node-local, always keep" arm below kept a redundancy-group-owned
segment on a node that masters nothing. Measured with no RG mastered: the group
survived as `ge-0-0-1.80`. The derivation is now the canonical resolver, which
is the same rule `rethInterfacesMatchingRG`'s arms reproduce, so the two sides
of the compare derive names identically rather than being asserted to agree
(#8994's doctrine). `TestKeaAndRGSetsDeriveNamesIdentically9407` binds that
over a corpus rather than only on the outcomes today's cells enumerate.

**It does not mutate the active config (#9141).** RETH logical names are
translated to physical member Linux names by `resolveDHCPRethInterfaces`, which
RETURNS a copy. It used to take a `*config.DHCPServerConfig` and rewrite
`group.Interfaces[i]` in place, and every call site reached that slice from the
daemon's shared active config: `dhcpCfg := cfg.System.DHCPServer` LOOKS like a
copy but is a shallow struct copy over a pointer (`DHCPLocalServer`), a map of
pointers (`Groups`) and a slice (`Interfaces`), so the rewrite landed on the
live config. `desiredClusterDHCPConfig`'s comment even claimed the function
"copies the config", which is what kept the defect invisible.

The harm was not in DHCP — it was in DDNS, one subsystem over.
`rgForInterfaces` (`daemon_ddns.go`) looks a group member up in
`cfg.Interfaces.Interfaces`, keyed by JUNOS names, so after the rewrite
(`reth1.0` → `ge-0-0-1.0`) the lookup missed and the pool scored RG 0 = "not
HA-owned". `buildLeaseSubnetRGMap` then reported no RG-owned pool at all,
`ddnsReconcileOptions` saw `anyRGOwnedPool` false, and the unattributable-lease
branch flipped from FAIL-CLOSED to admit — disarming the #2664 per-lease
double-write / stale-memfile guard, ORDER-DEPENDENTLY (different behaviour
before and after the first apply in a process lifetime, repaired only by a
restart, which recompiles the config from text). The operator-visible
`show dhcp server` also rendered `ge-0-0-1.0` where `reth1.0` was configured.
The PEER was never affected: config sync ships TEXT (`ShowActive` → the
ConfigTree AST), not the compiled struct.

Guards: `dhcp_reth_resolve_nomutate_9141_test.go`.

**Mastership scopes only RG-scoped members.** The keep-set used to be built
exclusively from `rethInterfacesForRG` over the currently-MASTER RGs, and that
function only ever yields members of `reth*` interfaces. Every interface that
is *not* part of a redundancy group — the `fxp0` management lifeline, and any
plain node-local data interface — was therefore removed from every group on
BOTH nodes, and a group made only of such members vanished entirely. Clustering
a box silently killed the DHCP service its operator had configured on a
node-local segment. Redundancy-group mastership answers "which node answers for
this REDUNDANT interface"; it says nothing about an interface with no redundant
peer, and Junos clusters likewise run `fxp0` services per node. So:

- a member that belongs to NO redundancy group is **node-local** and is kept
  unconditionally, on both nodes;
- a member that IS redundancy-group-scoped is kept only while this node masters
  that RG (unchanged).

Both sets come from ONE walker, `rethInterfacesMatchingRG`, of which
`rethInterfacesForRG` is now a predicate wrapper. That is deliberate rather than
stylistic: a divergence between "RG-scoped" and "mastered" is always a bug,
because the keep rule is exactly *RG-scoped implies mastered*. If one set
resolved a RETH member to a different name than the other, a node-local
interface would read as an unmastered RG member (service dropped) or an RG
member as node-local (both nodes serving DHCP on one redundant segment).

**A narrowed group must not keep Kea's per-subnet interface selector.**
`config.DHCPServerGroup` carries independent `Interfaces` and `Pools` arrays
with no semantic edge — nothing records which pool belongs to which member. So
once this filter removes a member, "the group has exactly one interface" no
longer implies "every pool in the group is served on that interface", which is
the inference `dhcpserver.subnetInterface` makes when it emits Kea's per-subnet
`interface` selector (#1778). A mixed `[fxp0.0, reth0.80]` group narrowed to the
surviving RETH member would bind the fxp0 pool's subnet to the RETH member.

The filter therefore sets `DHCPServerGroup.MembersFiltered` whenever it actually
shrinks a group, and `subnetInterface` omits the selector for such a group —
falling back to Kea address-based subnet selection, the same mechanism every
multi-interface group already uses. This never changes WHICH subnets are served,
only how Kea selects among them. `MembersFiltered` is a runtime marker, excluded
from JSON marshal (`json:"-"`) so it cannot reach the
compiled-config dump, the golden compile baseline, or the peer over cluster
config-sync.

Dropping the whole group instead was considered and rejected: for a mixed-RG
group in active/active (say `reth0.80` in RG1 and `reth1.0` in RG2) BOTH nodes
would drop it and DHCP would stop everywhere.

Guards: `pkg/daemon/dhcp_rg_filter_6520_test.go` (node-local member kept beside
a mastered RETH member; node-local-only group survives on a node mastering
nothing; an RG-scoped member of a BACKUP RG is still removed; the flag is set
exactly when the group shrank) and
`pkg/dhcpserver/kea_filtered_group_selector_6520_test.go` (the renderer emits no
per-subnet selector for a narrowed group, and still emits one for an authored
singleton). The two files name their own side of the agreement so a failure says
which half broke.

**A node-local member must exist on THIS node (#16685).** The #6520 rule
above kept every non-RG member on both nodes. That is correct for an
interface both nodes have (`fxp0`), and wrong for a shared-section port on
the PEER's FPC slot: node0 names its ports `ge-0-0-*`, node1 names its
ports `ge-7-0-*`, so a shared `ge-0/0/3` DHCP group resolved to `ge-0-0-3`
on node1, where no such device exists. The #15206 belt kept it (the name
IS declared — on the peer), Kea refused the whole family file, and the
peer served no DHCP at all, including RETH segments after failover.
`filterDHCPConfigForMasterRGsWithMasters` now drops a non-RG member whose
`config.InterfaceSlot` maps via `config.SlotToNodeID` to the other node
(`isPeerSlotInterface16685`), marking `MembersFiltered` when a group
shrinks; a peer-slot-only group disappears. RG-scoped members are already
resolved to the local member, so the test is inert for them, and slot-less
names (`fxp0`, `fab0`, `lo`) are never dropped. `clusterRAConfigSets`
applies the same rule to node-local RA interfaces, whose sender would
otherwise fail to bind a nonexistent device on every reconcile.

Guards: `pkg/daemon/dhcp_peer_slot_16685_test.go` (shared shape compiled
per node via `CompileConfigForNode`: peer drops the peer-slot member in
v4 and v6, owner unchanged, mixed group marked, grouped `nodeN` shape
unchanged, RA sibling on both nodes and both masterships).

### DHCP-learned routes and their routing instance: the key shape (#9135)

`collectDHCPRoutes` (`daemon_flow.go`) tags each DHCP-learned route with the
routing instance that owns the learning interface, so `renderDHCPDefaults`
can emit it in the instance's table instead of the default one (#8963). The
lookup crosses a spelling boundary, and the two sides are owned by different
subsystems:

- the **producer** is `RoutingInstance.Interfaces`, which the compiler appends
  VERBATIM from the config token, so the canonical Junos form carries slashes
  (`ge-0/0/1.0`);
- the **consumer** is `lease.Interface`, which is `config.DHCPLeaseIfName` —
  `LinuxIfName` unconditionally (slashes become dashes) plus a `.<vlan-id>`
  suffix for a tagged unit, so `ge-0-0-1` or `ge-0-0-3.50`.

Keying the map on the raw member made the #8963 remedy **inert for the
canonical spelling**: only a dash-authored config ever resolved, and every
other VRF-attached DHCP route fell back to the default context — the exact
behaviour #8963 was filed against. `dhcpLeaseKeysForMember` now inserts each
member under every spelling a lease can present. Three consequences of
`DHCPLeaseIfName` being the consumer's rule shape that set:

1. a lease key can never contain a slash, so the raw config token is not a
   candidate key at all and is no longer inserted;
2. a lease key never carries a unit NUMBER (`DHCPLeaseIfName` has no
   unit-number fallback), so `config.LogicalUnitDeviceKey`'s `base.<unit>` arm —
   correct for the netdev-name family (#8321/#8597) — is wrong here;
3. a member naming the WHOLE DEVICE claims every unit on it (#9063's reading),
   and a tagged unit's lease key is `base.<vlan-id>`, which the device name
   alone cannot produce — so those units are enumerated.

reth is deliberately not resolved: `buildDHCPClientSpecs` keys the lease on the
config interface name with no `ResolveReth`, so a reth client's lease is keyed
`reth0`, which the base spelling already covers.

The renderer-side #8963 tests live in `pkg/frr` and hand-build `DHCPRoute`
literals, so they are upstream-blind by construction — the fixture's shape is
why the defect survived the fix. `dhcp_route_vrf_key_shape_9135_test.go` drives
`collectDHCPRoutes` and, separately, `assembleFRRConfig`: severing
`DHCPRoutes: d.collectDHCPRoutes()` there previously killed zero tests.

### Out-of-band `rg_active` writers must re-arm the reconcile retry (#6530)

`rgStateMachine` (`rg_state.go`) tracks a desired `active` value and an
`applied` marker, and `reconcileRGState`'s retry predicate is
`tr.Changed || s.NeedsApply()` — i.e. "the desired value moved, or the last
apply did not converge". `applied`/`applyPending` are advanced only by
`MarkApplied` and `ApplyIfCurrent`, and **neither has a path that SETS
`applyPending`**: both only CLEAR it, when `applied == active`.

That makes the retry structurally blind to any writer that changes `rg_active`
in the dataplane WITHOUT going through the state machine's transition path.
After such a write the machine still believes `desired == applied`, the
reconcile pass does nothing, and nothing else re-arms it — so forwarding stays
wherever the second writer left it, permanently. It is a blackhole with no
retry, not a glitch the next 2 s tick repairs.

`fenceAllRedundancyGroups` (`daemon_ha_sync.go`) is the instance that surfaced
this. A received peer fence writes `SetRGActive(rg, false)` directly; before
the fix a fenced primary never came back, because the reconcile pass that
exists precisely to restore it could not see that anything had changed. (The
fence itself is opt-in on the SENDING node — `set chassis cluster peer-fencing
disable-rg` or `disable-rg-confirmed`, `heartbeat_manager.go` — but the
RECEIVING side is wired unconditionally, so a node with no fencing configured
is still exposed to a peer that has it.)

#7147: `fenceAllRedundancyGroups` now RETURNS a `cluster.FenceResult` reporting
how many RGs it drove to `rg_active=false` out of how many the live config
holds, so a sequenced fence can be acknowledged truthfully. Two rules for
anyone editing it: count a group only on a CLEAN `SetRGActive`, matching the
"not known to have converged" reading the `InvalidateApplied` rule below
already takes; and leave `DataplaneAvailable` false on the config-only path
rather than returning a vacuous 0-of-0 success, which the peer would read as
"this node is safely dark" when nothing was attempted.

The fix is the class, not the call site: `rgStateMachine.InvalidateApplied()`
re-arms the retry, and the fence calls it after each write. Rules for any
future writer:

- Call `InvalidateApplied()` **after** the write, so the reconcile pass that
  observes the re-armed retry runs against settled dataplane state.
- Call it on **failure as well as success**. A write that returned an error may
  still have partially landed, so "not known to have converged" is the only
  honest reading, and forcing a re-drive is the fail-closed one. It costs at
  most one idempotent re-apply on the next tick.
- `InvalidateApplied` marks `appliedUnknown = true` and `applyPending = true`
  (and bumps `invalidateSeq`) without fabricating `applied = !active`
  (#20459), so `applied` remains the last confirmed dataplane value and
  status surfaces render `rg-active=unknown` rather than a false DIVERGENCE
  line while `reconcileLocked` keeps `applyPending` armed until convergence.
- The one deliberate exception is `daemon_run_shutdown.go`'s
  `SetRGActive(..., false)`: the daemon is exiting and there is no later
  reconcile pass to arm.

Bound honestly: ordering between two unsynchronised `rg_active` writers is not
something the state machine can resolve. What `InvalidateApplied` guarantees is
that the machine never *silently* believes a convergence it did not observe.
Guards: `TestFenceRearmsReconcileRetry` (end-to-end through two real reconcile
passes) and `TestInvalidateAppliedRearmsAnySecondWriter` /
`TestInvalidateAppliedKeepsStructInvariant` (the generic second-writer
contract), all in `rg_state_fence_rearm_6530_test.go`.

### A restart never inherits `rg_active` (#19093)

A fresh `rgStateMachine` starts with `applied=false`. That assumes the
dataplane holds false for every RG this process has not written, and before
#19093 the assumption could be false. `rg_active` is pinned, an unclean exit
leaves the dead process's 1s in it, and the new helper was seeded from them.
For an RG the restarted node was secondary for, desired and applied were both
false, so `reconcileRGState`'s `tr.Changed || s.NeedsApply()` never wrote the
correcting 0, despite the startup-pass comment in `reconcileRGStateLoop`. The
helper believed it owned the RG. XSK idle liveness never proved, the node was
never takeover-ready, and failback was refused for 8m49s on loss, until a
graceful restart.

The fix makes the assumption true **in the userspace Manager**, not here. The
Manager imports an `rg_active` slot as ownership only if this process's own
`UpdateRGActive` wrote it, and clears inherited slots best-effort
(`pkg/dataplane/README.md`, "Inherited `rg_active` is not ownership"). The
daemon writes nothing extra at start.

That is deliberate. The obvious daemon-side alternative is to start every
machine "applied UNKNOWN" and re-drive every RG on the first pass. It was
rejected for three reasons:

- **It is not fail-closed.** The helper is seeded from the pin at the first
  apply, before the first reconcile pass, so the stale ownership is published
  first and corrected about a second later.
- **It blackholes a restarted owner.** In RETH-VRRP mode the sync hold forces
  desired false on the first pass (`rg_state.go`), so the helper of a node
  about to own the RG would see true→false→true.
- **It is not free.** Every clean boot would pay one demotion prep RPC
  (bounded at 5 s, plus a 10 s prep lease) per secondary RG.

**What the fix costs: a lone owner's restart.** When the peer is down,
nothing hands the RGs over, and a SIGKILLed owner's restarted process must
re-elect itself. Because the new helper is seeded inactive, forwarding resumes
at promotion:

- **With a valid same-boot lone-owner lease (#19116):** an active lone owner
  refreshes `/var/lib/xpf/ha-peer-known-down` (`pkg/cluster/peer_known_down_19116.go`).
  When `UpdateConfigFromBoot` restores a lease that matches the current Linux
  `boot_id`, `cluster_id`, `node_id`, non-empty `control_iface`, and accepted
  PSK key-set digest, stays within `peerKnownDownMaxAge` (30 s in
  `CLOCK_BOOTTIME`), and sees no heartbeat, no connected/fresh session sync,
  and no kernel-upgrade or `#16016` hold, the active `heartbeatReceiver`
  shortens its never-seen listening floor from 30 s to
  `peerKnownDownNeverSeenGrace` (`heartbeatRestartGrace`, 5 s, floored at
  `2*threshold*interval`). Once absence is confirmed without a heartbeat or
  active session-sync connection, `onClusterPeerConfirmedAbsent`
  (`pkg/daemon/daemon_ha_noreth_hold.go`) releases the startup sync hold early
  (`peer-confirmed-absent`) instead of waiting out its 30 s timer; promotion
  still requires passing the remaining readiness checks (such as XSK liveness).
  If readiness never proves, the degraded fallback
  (`DefaultDegradedPromoteTimeout`, 2 m, `pkg/cluster/manager.go`) promotes it
  after a DERIVED bound of about 125 s (5 s grace + 120 s fallback, assuming
  the default 5 s floor), not measured, bounding promotion rather than
  forwarding recovery.
- **Without an eligible lease (cold boot, host reboot, stale/mismatched lease,
  or no running heartbeat receiver):** the cluster falls back to the full cold-boot
  never-seen floor (`heartbeatStartupGrace`, 30 s, `pkg/cluster/heartbeat.go`),
  plus the cold-boot readiness gate (including the startup sync hold until
  `bulk-sync-complete`, `timeout-degraded`, or `peer-confirmed-absent`, and XSK
  liveness). If readiness never proves, the degraded fallback promotes it after
  a DERIVED bound of about 150 s (30 s grace + 120 s fallback), not measured,
  bounding promotion rather than forwarding recovery.

Historical pre-#19116 baseline measured on loss on 2026-11-13 (before the
same-boot lone-owner lease existed): mlx5 VFs, the peer's xpfd stopped, the owner
SIGKILLed under iperf3 `-P16` and a 10 ms ping train. Runs where #19110
struck (a failed arm, or VFs left in generic mode) are excluded on both
builds. Every figure below comes from the per-run record in
`docs/log/19093.md` ("Lone-owner lab record"), which also names the debs,
the excluded runs, and where the raw journals and captures are kept. Those
raw outputs live outside the repository; the per-run table is the in-tree
evidence.

| From the kill | Fix (8e859ceb7b) | Master (fc315754be) |
|---|---|---|
| Ping replies resume | 34.5, 34.9, 35.1 s | 8.8, 9.0 s |
| Helper RG1 active | 33.8–34.3 s (6 runs) | 7.1–7.4 s (5 runs), seeded from the pin |
| Daemon primary transition | 33.7–34.2 s (6 runs) | 33.9–34.0 s (3 runs) |
| VIPs removed as not-owner | 8.7–9.0 s | 8.7–8.9 s |

Ping is timed on the LAN host from the kill command; the journal rows are on
the owner's clock from systemd's kill record. In two master runs the journal
capture ended before the promotion, so that row has three runs.

The daemon timeline is the same on both builds. Master's helper only
appeared to forward sooner: it acted on the dead process's pin, while its own
daemon held the node not-owner and removed its VIPs. The R20 review
predicted that an idle lone owner would be worse on master: the stale
`Active=true` blocks the idle-standby XSK auto-prove, so readiness would wait
for the 2 m fallback. That did not happen on loss. Received traffic proved
liveness, and master promoted at +34 s in the runs with no test traffic too.

Cells, all in `pkg/daemon/rg_active_stale_pin_19093_test.go`:

- `TestFreshStartSecondaryRGsCostNothing19093`: a fresh start with every RG
  secondary issues no write and no prep.
- `TestFreshStartOwnerWritesNoFalseBeforeFirstTrue19093`: in a private-RG
  held start, no false precedes the RG's single true.

The existing `TestSyncHoldReleaseOnlyReconcileRunsServices16692` and
`TestSyncHoldReleaseOnlyReconcileAlreadyMaster17821` pin the RETH-VRRP held
start. All four go red under the "applied UNKNOWN" mutant.

### A completing apply must not erase a debt armed while it was in flight (#6799)

This section used to end by conceding that *"if a concurrent event-handler apply
stamps `applied` after the fence's write, the retry is disarmed again"*. That
concession was the defect, and #6799 closes it.

The reconcile loop captured a transition under `s.mu`, dropped the lock, ran
`SetRGActive` off-lock — an IPC round-trip to the Rust helper — and then recorded
the result with an **unguarded `MarkApplied(tr.Active)`**. A fence landing inside
that window armed the debt and the completing apply erased it: `applied` becomes
the value written, which now equals `active`, so `applyPending` is cleared.

**The erasure is permanent, not transient.** `reconcileLocked` only *sets*
`applyPending` when `applied != active`, and after the erasure they agree — so
nothing re-arms it, `tr.Changed || s.NeedsApply()` never fires again, and
forwarding stays wherever the out-of-band writer left it. That is #6530's
"fenced-then-recovered primary stays dark forever", reopened.

**The epoch cannot detect it, which is why the fix is keyed elsewhere.**
`InvalidateApplied` deliberately does not bump the epoch, and even if it did, the
desired-value fallback would accept the record anyway. So the state machine
carries an **invalidation counter**: `InvalidateApplied` bumps it, `rgTransition`
carries the value observed when the transition was produced, and a record is
refused when it moved.

Two further things #6799 changed, both of which were latent hazards rather than
the reported bug:

- **One decision, one lock hold.** `recordRGActiveAppliedIfCurrentOrStable` took
  *three* separate holds (`ApplyIfCurrent`, then `CurrentDesired`, then
  `MarkApplied`), so the state it decided on could move between the decision and
  the act. It is now a thin wrapper over `rgStateMachine.RecordApplied`, which
  decides and acts under a single hold — the same no-cached-boolean discipline
  `pkg/ra`'s `finishDrainDecision` settled on.
- **One recorder for all six sites.** Four cluster/VRRP event handlers already
  used the guarded helper; the two reconcile-loop arms called raw `MarkApplied`.
  All six now route through `RecordApplied`, and the shared body
  (`markAppliedLocked`) makes the #757 log-once gate reset structurally identical
  rather than pinned by a duplicate test. `ApplyIfCurrent` was removed once it
  had no production caller, and its two tests moved onto `RecordApplied` rather
  than being deleted.

The reconcile arms also treat a REFUSED record as "not converged": the activation
arm only raises `setLocalFailoverCommitReady` inside the accepted branch, because
that flag gates a **peer failover commit** (`waitLocalFailoverCommitReady` →
`cluster.requestPeerFailover`) and must never be raised off a convergence the
machine declined. Lowering it stays unconditional — lowering readiness is always
safe. Guards: `rg_apply_invalidate_race_6799_test.go`, whose wiring cell lands
the fence *inside* the in-flight `SetRGActive` (the #6530 test fences between
passes, which is sequential and cannot reach this window).

**Legacy RG0 has no VRRP gate (#15165).** Under `no-private-rg-election`
the VRRP-path setter requires `AllVRRPMaster`, which is false with zero
instances, and RG0 never gets a RETH VRRP instance (`rethVRID` rejects
`rgID <= 0`). `legacyNoRethVRRPCommitReady` therefore treats an RG with
zero known AND zero config-expected RETH VRRP instances as ready once it
is cluster primary and `!NeedsApply()`. It is consulted at the cluster
promotion arm, inside the accepted reconcile record, and by
`waitLocalFailoverCommitReady` itself (the probe's legacy arm, which
covers a dropped promotion event). A data RG that expects an instance
but has none known yet stays gated on `AllVRRPMaster`. Guards:
`failover_commit_ready_15165_test.go`.

**A sync-hold mirror refresh is itself an edge producer (#16692).**
`SetSyncHold` re-derives desired from the retained cluster/VRRP inputs, so
clearing the hold can flip an RG active with no new event — and feeding the
next input afterwards reports `Changed=false`. Every refresh must therefore
HAND its transition to the edge consumers, not discard it:
`watchVRRPEvents` and `watchClusterEvents` refresh the mirror scoped to the
event's RG at the top of per-event handling (`syncRGSyncHoldTransition`) and
merge it into the handler's `tr` (`mergeSyncHoldTransition`);
`handleClusterEvent` re-refreshes scoped so direct callers are covered too;
`reconcileRGState` keeps the pass-wide `syncRGSyncHold()` result and ORs each
RG's transition into its `tr`. The scoped event-path form matters: a
pass-wide refresh inside an event handler would consume an unrelated RG's
pending release edge, whose services only that RG's own event or reconcile
can run. Before #16692 the VRRP watcher never refreshed at all, so the
preempt MASTER event `ReleaseSyncHold` itself triggers was judged against
`syncHold=true` and the later cluster/reconcile refresh discarded the flip —
the new owner wrote no `rg_active` and ran no `applyRethServicesForRG` (Kea
RG groups, data-RG IPsec re-initiate) until some unrelated edge. Guards:
`reth_sync_hold_vrrp_16692_test.go` (post-release MASTER row, release-only
reconcile row, post-release promotion row, scoped-refresh row).

**Where the wiring lives (#6428).** `startClusterComms` was a 602-line
constructor; the sub-constructions were extracted verbatim into thirteen focused
builders in **`daemon_ha_comms_wiring.go`** (VRF-device resolution, HA watchdog
heartbeat, sync-transport selection, session-sync transport refs, fabric gRPC
listeners, the config / peer-lifecycle / remote-failover callback groups, the
cluster peer-failover hooks, fence wiring, event-stream wiring, the auxiliary
comms loops, and the fabric-forwarding loops). What stays in
`daemon_ha_sync.go` is the control-flow spine, because **the order is the
contract** and it is documented on `startClusterComms` itself:

- `beginClusterCommsEpoch` first — every goroutine below captures its
  sub-context and every publish presents its generation;
- each socket path resolves membership for its own transport; heartbeat uses
  `ControlInterface`, while session sync and gRPC use the selected sync
  transport (and an active secondary fabric);
- `syncRGStrictVIPOwnershipMode` before the heartbeat goroutine, so `rg_active`
  already follows VIP ownership once VRRP starts driving it;
- `addClusterCommsConstructor` and `registerFabricPopulateLoops` Add on the
  current epoch while holding `clusterCommsMu`; constructor registration also
  takes `clusterCommsLifecycleMu`, which serializes its global preflight-join
  Add with successor `Wait`. `stopClusterComms` detaches the epoch under the
  same state lock before Wait, so Add cannot race Wait and an old stop cannot
  join successor work;
- successor preflight joins any predecessor constructor before retiring the
  published predecessor session, then resets old DHCP/IPsec handles and
  heartbeat before the new constructor starts;
- inside the constructor: resolve → build `ss` → `publishSessionSyncIfCurrent`
  → **all** wiring → `ss.Start`. Every `ss.On*` callback, cluster-Manager hook
  and `SetVRFDevice` must be installed before `Start`, which spawns the
  accept/connect goroutines whose first connection runs the authoritative
  cold-prime bulk;
- `wireUserspaceEventStreamForSync` before the `ss.Start` retry loop — its
  result selects which drain loop that loop launches;
- fabric refresh channels published before `startFabricForwardingLoops` hands
  each loop its own channel by value.

The five blocks that carry a `return` out of the constructor goroutine (address
resolution, fab1 resolution, `ss` construction + publish, the `ss.Start` retry
loop, the fabric-channel publish) were deliberately NOT extracted: turning those
escapes into sentinel returns is exactly the rewrite that can change which
later phases still run — the `ss.Start` loop must fall through to the auxiliary
loops when all 30 attempts fail, but must NOT when the context was cancelled.

**Goroutine lifecycle:** `stopClusterComms` joins the session-sync constructor
and the epoch's fabric populate loops. The other comms-owned goroutines
(`startHeartbeatWithRetryForEpoch`, the HA watchdog ticker, the gRPC
fabric-listener poller and its inner listener, `eventStreamFallbackLoop` /
`runUserspaceEventStream`, `syncIPsecSAPeriodic`, `configSyncReconcileLoop`,
and `monitorFabricState`) are context-cancelled, not joined. Heartbeat safety
does not depend on joining the retry goroutine: every `StartHeartbeat` install,
VRF-rebind `RestartHeartbeat`, and committed-timing restart runs through
`runForCurrentClusterCommsEpoch`, which serializes the manager operation with
teardown and checks the captured context/generation. Stop therefore waits for
an in-flight manager operation before calling `StopHeartbeat`; an operation
carrying a previous epoch's context/generation is rejected after teardown
invalidates that owner.

**The wiring was unbound when #6428 measured it.** `go tool cover -func` over
`./pkg/daemon/` reported **0.0% statement coverage** for all ten builders that
live inside the constructor goroutine, and nilling all 30 wiring assignments at
once left `./pkg/daemon/` and `./pkg/cluster/` fully green. The tests that do
call `startClusterComms` deliberately configure it to early-return before the
goroutine. `cluster_comms_wiring_bound_6428_test.go` now binds the 17
observable sites — the 15 `ss.*` handles plus `d.syncPeerAddr{,1}` — by calling
each builder directly and asserting the installation, each site mutation-proven
(unwire it, the test reds naming that field). The remaining 13 sites are the
`d.cluster.Set*()` hooks and `ss.SetAuthProvider`/`SetSyncTransport`;
`cluster.Manager` exposes no getter for any of them, so binding those needs an
observation seam in `pkg/cluster`.

### Per-RG Router-Advertisement reconcile (#5861)

In cluster mode RG-scoped RA senders run ONLY on the RG that is the current
active owner: the desired RA set is the union of `buildRAConfigs` filtered to
the RGs this node is MASTER for, plus every node-local RA interface (an
interface in no redundancy group belongs to this node alone and is kept on
every node — the #6520 rule applied to RA, #14978). Every RA-affecting
cluster event — a day-2 config commit, a VRRP MASTER/BACKUP transition, and
a periodic dropped-event safety pass (`reconcileRGState`) — funnels through
the single authoritative applier `reconcileClusterRAServices`
(`daemon_ra_reconcile.go`).

Before #5861 the cluster commit path SKIPPED `ra.Apply` (RA was managed
only by ownership events) and `reconcileRGState` re-applied RA only on an
`rg_active` transition (`if tr.Changed`). So a day-2 RA edit (add/remove
prefix, change DNS/MTU/lifetimes/options) on an RG that stayed MASTER never
reached `ra.Apply` and the primary kept advertising the OLD set until
failover/restart. `reconcileClusterRAServices` now re-applies RA on the
active owner whenever the effective desired set changes even when ownership
is stable, and `ra.Apply` diffs safely (no RA gap for unchanged senders).

**Owner gating + demotion-race guard.** The desired set is built from
`snapshotRethMasterState()` — an RG-scoped interface is included ONLY while
this node is its active owner; node-local interfaces are always included.
The ownership snapshot and the `ra.Apply` run under `raReconcileMu`, and the
VRRP demote path updates rg-state (`SetVRRP`/`Reconcile`) BEFORE it drives
the RA reconcile. So a config apply that races a demotion either snapshots
the RG as already-inactive (its senders are silently stopped when they use
the shared router identity, or never armed) or snapshots it active — in
which case the node genuinely was the owner at apply time and the demote's
own reconcile pass, serialized behind this one on `raReconcileMu`, stops the
shared identity silently immediately after. Unique-source senders still emit
a goodbye on removal. Stable RETH link-local addresses are cluster-wide
router identities: a lifetime-zero RA would also withdraw the active peer's
route. The shared-identity check runs on the CONFIGURED source of every
sender (including configured senders with no live sender yet), because
`Status` reports an empty source until a sender's conn opens — checking the
live source alone would let an unopened shared-identity sender fall through
to `Apply`'s graceful goodbye (#14978). If both nodes are BACKUP, a stale
host route may remain until Router Lifetime expiry; a later MASTER's RA
refresh repairs it.

**Bootstrap withdrawal gate (#17693).** A refused-target rollback retains its
clustered `ActiveConfig`, so the periodic cluster pass must not treat that
target as permission to recreate node-local RA after bootstrap withdrawal.
Bootstrap entry sets the gate before taking `raReconcileMu` for the final
`Withdraw`: an already-running reconcile completes before that withdrawal, and
later passes observe bootstrap mode under the same mutex and return. An
authorized bootstrap exit clears the gate so ordinary reconciliation resumes.

**Stable-LL placement (#16686, #17049).** Placement is the single
definition `Config.StableRethLinkLocalPlacements` in `pkg/config`
(#17049); `addStableRethLinkLocal`, `removeStableRethLinkLocal`
(via `Config.RemoveNetdevs`), the direct-mode router NA (via
`Config.RouterLinkLocalPlacements`), the RA builder
(`stableRethLinkLocalForRA`) and `stableRethLinkLocalTargets`
(userspace host-inbound) all iterate it, so the four former copies
cannot diverge. The stable router link-local is installed on the
netdev selected by `unit.VlanID > 0`
(the `RethVIPsForRG`/`ResolveKernelIfName` rule): a tagged unit 0 lives
on `<member>.<vlan-id>`, an untagged unit 0 on the bare member, and only
IPv6-bearing units without their own configured link-local receive it.
Keying on `unitNum > 0` instead left a tagged unit 0's RA sender bound
to an address never installed on its VLAN sub-interface, so no RAs were
sent on that VLAN.

**Idempotence.** A stable digest of the desired set (`lastRAReconcileHash`,
updated only on a successful apply) gates the actual `ra.Apply`, so the
periodic safety pass costs nothing when nothing moved and a transient apply
error is retried on the next pass rather than latched as converged. For the
digest to be stable, `desiredClusterRA` sorts the desired set both BY interface
(the ownership snapshot iterates maps) AND, within each interface, its
`Prefixes` slice (`sortRAPrefixes`). Without the within-interface sort, 2+
DHCPv6-PD-delegated prefixes targeting one RA interface would append in
`DelegatedPrefixesForRA`'s map-iteration order — nondeterministic — and, because
the digest marshals order-sensitively and `ra.configEqual` compares prefixes
index-by-index, the every-2s reconcile would FLAP the hash and spuriously
re-apply RA (a sub-second RA gap + a per-poll-tick apply log). The in-place sort
is safe because `buildRAConfigs` returns freshly-owned configs (#6036).
Relatedly, `buildRAConfigs` is a pure builder the periodic reconcile now re-runs
every tick, so its per-PD-prefix "advertising prefix via RA" line logs at
`slog.Debug`, not `Info` — an `Info` there would be per-poll-tick spam (#6036).

**Standalone PD renewal (#16773).** Standalone has no always-on periodic RA reconcile.
RA is applied on config apply or by its event-driven renewal loop. Since
#15057 the desired set carries the absolute expiry (Obtained+granted); a
fixed-lifetime PD renewal moves only Obtained — `delegatedPrefixesChanged`
excludes it, so `commitLease` fired only the unchanged-lease hook and no RA
applier ran. The live sender then deprecated the LAN PIO at the first
preferred expiry and omitted it at the first valid expiry while the
delegation was still held. `onDHCPUnchangedLease` now also nudges
`standaloneRARenewLoop` (depth-1 `raRenewWakeCh`, non-blocking — the hook
runs on the DHCP client goroutine, #16559), whose `reconcileStandaloneRAOnce`
takes `applySem` and runs the digest-gated `reconcileStandaloneRAServices`
against `lastStandaloneRAHash` (kept in sync by `applyServicesReconcile` on
every successful standalone apply). Only a renewal that actually moves the
expiry re-applies; cluster mode is a no-op there and remains owned solely
by `reconcileClusterRAServices`. `reconcileStandaloneRAServices` reports
whether this standalone retry owner still owes work: cluster-mode no-op and
matching-digest results stop its retry, but do not assert that an asynchronous
sender is healthy (`raDeadSenderReassertLoop` owns that recovery). Failed
applies or unavailable prerequisites arm a 30-second periodic retry, stopped
after successful convergence. Healthy renewals remain event-driven and
digest-gated. Pinned by `ra_pd_renew_standalone_16773_test.go`, including
fail-first and unavailable-store recovery without a second DHCP nudge, plus
a no-retry-after-success control.

### Session-derived neighbour warm-up probes only held on-link endpoints (#18617)

`warmNeighborCache` (`daemon_ha.go`) sends one 1-byte UDP datagram to port 1
of each unique session endpoint, so the kernel resolves a neighbour, which then
reaches the helper's neighbour snapshot. In cluster mode it runs on the 15 s
resolve tick and on every synced-session install
(`OnForwardSessionInstalled` → `scheduleStandbyNeighborRefresh`, at most once
a second).

Before #18617 it probed every global endpoint through the default route. On a
node holding RG1 (WAN) but not RG2 (LAN), as in test-failover's manual RG1
failback slice, the probe to a LAN host's global address went out the WAN,
came back from the upstream router to the cluster's own WAN address, and was
default-denied as transit on this node. That happened about once a second for
the whole split, and it is the RG1 Group 4 "policy denied" failure on every
run. Probes to the source-NAT pool / proxy-ARP address looped the same way
through whichever node answers ARP for it. Every routed peer, internet hosts
included, received a junk datagram, and its ICMP port-unreachable reply showed
up as a host-inbound deny.

The per-pass plan (`neighbor_warm_plan_18617.go`) is built from the active
config, not from the kernel route table:

- **owned** (never probed): every configured unit address, including RETH
  VIPs this node does not hold right now; VRRP virtual addresses; source-NAT
  pool addresses and prefixes; proxy-ARP addresses; and any address the kernel
  holds on a configured interface (a DHCP lease).
- **probed**: an endpoint inside a configured unit prefix that this node holds
  now. Holding means the unit is non-RETH or this node is primary for the
  RETH's RG, AND the kernel holds an address inside the prefix on that
  interface. A DHCP unit contributes the prefix of its held lease. The longest
  configured prefix decides. The probe socket is bound to that unit's
  interface (`SO_BINDTODEVICE`), so it cannot follow a default route.
- **skipped** (counted at Debug): routed endpoints, whose gateway is warmed
  by the configured-target pass (`resolveNeighbors`) and by the force-probe
  re-validation of existing kernel entries; and endpoints on a RETH prefix
  this node does not hold.

`collectMonitoredNeighbors` (force-probe) drops owned addresses from the
kernel neighbour entries it re-validates. Sockets are bounded at two per
probed interface (#5451's bound, now per interface). The two per-second lines
(`neighbor cache warmup complete`, `proactive neighbor resolution`) and
force-probe's per-tick `force-probe neighbors` log at Debug. None is a state
transition, so no Info line remains in this subsystem.

**Seeing that it works (review of #18625).** A pass that probes nothing reads
exactly like a fixed one: Group 4 is 0 either way, and the standby gap below
keeps Group 2 flat. So the last pass is shown in `show chassis cluster
information` (through `Manager.SetInformationExtraFunc`):

```
Neighbor warm-up (last pass 2s ago):
  Probed: 12 IPv4, 4 IPv6
  Skipped: 2 cluster-owned, 3 not held, 40 routed, 0 not unicast
  Socket bind failures: 0
  Primary prefixes not held: 0
```

Before the first pass it reads `Neighbor warm-up: no pass yet`. The two
silent no-op causes Warn once on their rising edge
(`neighbor_warm_health_18617.go`):

- a RETH prefix of an RG this node is primary for, where the kernel holds no
  address in the prefix on that interface, once it has persisted 5 s (a VIP
  normally lands within milliseconds of activation; under legacy RETH VRRP
  startup sync-hold, VIP installation is intentionally suppressed for up to
  30 s, so the 5 s grace stays unarmed while `vrrp.Manager.InSyncHold()` is
  true and starts fresh after the hold releases, #19011);
- a probe socket that cannot be opened and bound.

Force-probe's `neighbor probe truncated` Warn is edge-triggered as well.

**Coverage.**

- On the RG owner, an on-link endpoint is probed as before, through the
  interface its connected route uses. Inside a VRF the bound socket now
  resolves where the old unbound probe got `Network is unreachable`.
- A routed endpoint is no longer probed. Its gateway is warmed only by the
  configured-target pass (`resolveNeighbors`: static next hops, DHCP gateways,
  backup router, NAT and address-book host targets). A dynamic-routing next
  hop (BGP/OSPF) is covered only by force-probe, and only once it is already
  in the kernel neighbour table.
- On a node that does not own an RG, the old probe to an endpoint on that
  RG's prefix followed whatever other route existed (usually the WAN default
  route), so it never resolved a neighbour on the RETH member. A standby holds
  no address there, so neither the kernel nor the helper can resolve
  neighbours on it. That standby pre-warm gap predates #18617 and is tracked
  in #18621.

### Direct-mode VIP failover (private-rg-election / no-reth-vrrp)

When `no-reth-vrrp` or `private-rg-election` is configured, the daemon owns
VIP add/remove and the post-failover GARP directly (there are no VRRP
instances). Since #17052 both modes share one announce engine
(`pkg/cluster/announce.go`: `AnnounceTargets` + `SendAnnounceTargets`,
the single `ClampGratuitousARPCount` on the announce path): direct mode
sends the full set, legacy VRRP mode's `pkg/vrrp` sends the VIPs and the
daemon sends the non-VIP half (router link-local NAs + pool
GARPs/NAs) so the announced (iface, IP, kind) set is identical. The
non-VIP half is level-triggered (`convergeLegacyNonVIPAnnounce`, the
#16696 pattern): cluster-primary, VRRP MASTER and the reconcile pass
all funnel through it. The claim is keyed to an activation generation
(`rgStateMachine.CurrentActivation`) that increments only on
inactive→active transitions, never on no-change reconcile inputs.
Deactivation clears claims only through the transition's generation
when the RG is actually inactive: the cluster-demotion arm checks
desired state, while VRRP BACKUP and reconcile clear on their inactive
paths. A demotion that leaves VRRP MASTER active preserves the same claim,
so the next reconcile pass does not resend; late cleanup from an older
deactivation cannot erase a newer claim. If `AnnounceResult.FirstErr`
is non-nil and `Sent` is zero, the claim is released for retry on the next
producer/reconcile pass; partial success remains claimed to avoid
duplicating targets already announced. A cluster-first promotion on the
default userspace dataplane (which consumes the rg-state edge before
ForceRGMaster) therefore cannot swallow the announce, and a steady-state
reconcile tick cannot re-send it.
`directSendGARPs` (`daemon_ha_vip.go`) sends a broadcast GARP
burst per VIP plus a supplementary **directed** ARP probe to the subnet
gateway so a router that ignores broadcast gratuitous ARP still re-binds the
VIP to the new master's MAC. The probe target is derived by the single source
of truth `vrrp.GatewayProbeTarget(ipNet)` — the subnet's first usable host
(network address + 1), respecting the actual prefix length, returning
`ok=false` (skip the directed probe) on /31 (RFC 3021) and /32 where no
in-subnet gateway host exists. Before #3922 this site forced the last octet
to `.1`, which lands OUTSIDE the subnet on /25+ or a non-.0 network (e.g. VIP
`10.0.61.18/28` → `10.0.61.1`, outside `.16-.31`) → the directed probe hit a
foreign address and the real gateway's ARP cache was never updated → post-
failover blackhole until the stale entry aged out. #2377 fixed the identical
forced-.1 in `vrrp.sendGARP` but missed this direct-mode site; #3922 routes
both through the shared `vrrp.GatewayProbeTarget` helper.

**A VIP removal re-evaluates static next-hop tracking (#19083).**
- In cluster mode the FRR render refuses static next-hop resolution through a
  blackhole (pkg/frr/README.md, "Cluster mode: a static may not resolve
  through a blackhole"). An owned static rendered as a PLAIN gateway (the
  default v4 shape) therefore goes inactive when its VIP leaves, on a
  demotion and on a graceful stop alike, without depending on a shutdown
  write. `frr.Stop` writes to FRR only to settle a re-evaluation that was
  owed or running, bounded at about 9 s (pkg/frr/README.md, "Stop settles
  what is owed").
  - A default v6 static on a RETH subnet is interface-qualified, and goes
    inactive through zebra's interface check instead.
  - Operator-qualified v4 next hops, interface-only next hops and v6
    link-local gateways stay ACTIVE: the map cannot act on them (#19122,
    pkg/frr/README.md "Coverage boundary").
- FRR answers a NEWLY registered static without applying that filter. So the
  demotion edge of `applyDirectVIPOwnershipWith` (and a safety-net pass that
  actually removed VIPs) calls `triggerStaticNHTReeval19083`.
  - **Asynchronous:** it never blocks the VIP path.
  - **Coalesced:** every rebind makes zebra re-evaluate every tracked next
    hop for every client, so the trigger only REQUESTS a re-evaluation
    (`frr.Manager.RequestStaticNHTReeval19083`). One demotion burst (a resign
    demotes every RG in one pass) shares ONE rebind, 100 ms after the first
    request; a demotion during that rebind yields exactly one more. #19050's
    fast install requests through the same primitive, so both share one
    budget (pkg/frr/README.md).
  - **Seam:** `frrStaticNHTReevalFn` replaces the launch.
    `TestStaticNHTReevalProductionLaunchIsAsyncAndCoalesced19083` drives the
    production launch instead.
- **Not covered:** the graceful-stop VIP removal in `runShutdownSequence`
  runs after `frr.Stop()`, so it forces no re-evaluation. A static that
  registers in that window stays unfiltered until FRR's next NHT event, as on
  master. #19050's fast install re-evaluates after every batch itself
  (pkg/frr/README.md). Its remaining exception is a batch killed by
  `frr.Stop()` whose line FRR still applies after the VIP left.
- **A held FRR apply (operator view).** Before each diff reload the FRR
  manager restores zebra's static-NHT binding if a rebind was interrupted.
  While zebra does not answer or accept that restore, every FRR apply
  (commit, HA reconcile, ip-monitoring actuation) is HELD. The journal shows
  this ERROR once per held episode, then a `still HELD` WARN at most once a
  minute, and an INFO `FRR applies resume` on recovery:
  `frr: FRR applies HELD: zebra did not answer or accept the static NHT
  binding restore. Recover zebra (...)`.
  - **Recovery:** restore zebra's ability to answer vtysh. Find the fault;
    if zebra is wedged, `systemctl restart frr`, never `reload` (#1880).
  - The held apply already armed the FRR degraded retry (15 s, 30 s, 60 s,
    then every 5 min). Its next tick restores the binding and reloads, with
    no xpfd restart.
  - There is no override file (removed; pkg/frr/README.md "Liveness, chosen
    deliberately").

**Fast static install on promotion (#19050 option B).** On the
`!prev && want` edge of `applyDirectVIPOwnershipWith` (after `addDirectVIPs`),
the daemon bumps the RG's ownership epoch and starts
`frrFastInstall19050` (`daemon_frr_fast_install_19050.go`) in a goroutine. It
never blocks the VIP path.
- **What it does.** It renders under `applySem`, as the HA reconcile does,
  and releases `applySem` before the FRR manager's `reloadMu`. It then calls
  `frr.Manager.FastInstallStatics`, so the new owner's static default lands
  about 40-60 ms after the VIP instead of after the coalesced reload's
  ~600 ms. The scheduled reload still runs and stays the authority. See
  pkg/frr/README.md.
- **The epoch** (`directVIPEpoch`, leaf lock `directVIPEpochMu`) moves ONLY
  on a real ownership edge, in either direction. A safety-net re-add of an
  owned RG moves nothing.
- **The pre-check** (`fastInstallPrecheck19050`) runs under `reloadMu`. It
  requires every render input to be unchanged:
  - no factory reset in progress;
  - the same epoch;
  - the same active config pointer;
  - the same FRR `UnconditionalWriteGeneration`;
  - the trigger RG still primary;
  - the same cluster mastership generation
    (`cluster.Manager.LocalMastershipSnapshot`) for every RG whose ownership
    the fast render itself READ.

  **How the read set is collected.** The render reads ownership only
  through the `frrHAOwnership` interface (`newFRRHADemotionStateFrom`), and
  the fast install serves those reads from an `ownershipRecorder19050`. The
  recorder records each RG's FIRST answer together with its generation. The
  generation is monotonic and moves under the cluster lock on every local
  primary edge, so equal values prove the RG unchanged.

  **Why the fence is the recorded set, not a list.** Two hand-kept lists of
  "the RGs a static line can depend on" each missed a dependency in review:
  - ownership booleans could not see secondary -> primary -> secondary
    (Codex P1-1);
  - RETH owners only missed RG0, which reaches statics through
    `globalActive` -> `filterISIS` -> the static renderer's IS-IS
    distance guard (#17735, Codex on 11e4c6f47e).

  An RG the render never read cannot change a line, so it is not fenced.

  **What makes the read set complete.**
  - `newFRRHADemotionStateFrom(own, cfg)` is the render state's only
    constructor, and `own` is its only ownership input.
  - `assembleFRRConfigOwned` is its only caller. It picks the live cluster
    manager only as the default when no recorder was passed.
  - `TestFRRRenderOwnershipReadsCensus19050` analyzes the package's non-test
    sources. It follows in-package calls by name from both render entry
    points, and checks that no reachable function constructs the state,
    patches an ownership field, touches `d.cluster` (other than a nil check
    or the default), or calls an ownership accessor except through `own`.
  - `TestFRRRenderOwnershipCensusSeesBypasses19050` injects each known
    bypass into the real sources and requires the census to name the rule
    that catches it: a live constructor on the recorded branch, a
    reintroduced wrapper, caller-precomputed ownership, a field patched
    after construction, a helper that reads ownership, an alias of
    `d.cluster`, a literal construction, the nil guard dropped from the
    default (a recorder overwrite), `own = nil` in the wrapper, the wrapper
    passing `nil`, and an index write through a local alias of
    `haState.active`.
  - **Documented limits.** A static census cannot be complete against code
    written to evade it. It is a regression guard; the behavioural cells
    (`TestFastInstallFencesRG0ThroughISISDistanceGuard19050` and
    `TestFastInstallRefusesAnotherRGsABA19050`) are the protection. It does
    not follow:
    - function values held in package-level variables (only `FuncDecl`s
      are indexed);
    - callbacks captured before the render starts;
    - bound method values;
    - reflection;
    - implementations in other packages;
    - an ownership map aliased into a helper through a function parameter.

    It reads only the package's own non-test Go files (review Codex on
    e4af9ca4fc, items 2 and 4).

  **Every read is callback-free.** The capture and the pre-check never call
  `GroupStates()`, whose transfer-readiness callback can import routes and
  query FRR: that would run under `reloadMu`, outside the fast install's
  bound (review Codex P2-4, `TestFastInstallNeverCallsTransferReadiness19050`).

  The lock order is `reloadMu` -> cluster lock / `directVIPEpochMu`. The fast
  path never takes `applySem` while holding `reloadMu`, and never touches
  `frrApplySeq`.
- **The VIP-add primitive** (`reconcileDirectVIPAddrs(_, true)`) is
  census-pinned (`TestDirectVIPAddPrimitiveCensus19050`) to its classified
  callers:
  - the hook;
  - link-cycle recovery's re-add of an OWNED RG, which writes neither
    `directVIPOwned` nor the epoch.
- **Graceful shutdown (#19083 lands first).** A node can promote,
  complete a fast install, and then be stopped before the first coalesced
  promotion render: shutdown cancels the pending apply, and
  `frr.Manager.Stop` joins the fast install but removes nothing, so FRR
  keeps a static that master's same timeline never installed (review Codex
  P2-5). Two things keep that line from being an active, exportable route:
  - **#19083 below it.** The VIP leaves, the gateway resolves only through
    the cluster `Null0` default, and the static NHT map withdraws it
    (measured on loss 10.6.0: no kernel route, NHT `(filtered)`). The line
    stays in FRR's running config, inactive, until the restart's first
    render.
  - **The fast set holds only lines #19083 withdraws by itself**
    (pkg/frr/README.md, "Fast set"). Interface-qualified v4, interface-only,
    v6 link-local (#19122) and VRF statics wait for the coalesced render,
    as on master, so B adds no route a stop would leave active (Codex P2 on
    d8b6021582).

  The planned shutdown obligations for B (a latch, a join, a barrier,
  `ShutdownApply`) are dropped. Each batch requests a coalesced map
  re-evaluation. If the manager stops before that drain, `frr.Manager.Stop`
  settles it after the fast-install join, covering a line that registered
  after a concurrent demotion removed its VIP.
  
  The remaining exceptions (pkg/frr/README.md):
  - Stop's settle failing, which is logged at ERROR;
  - a batch killed by `Stop` whose line FRR still applies afterwards. The
    loss 10.6.0 P2-6 cells saw no such late apply, with the vtysh-stall
    caveat.

**VIP ownership is stamped in the kernel (#18573).** `directAddVIPs` /
`directRemoveVIPs` both run `reconcileDirectVIPAddrs`
(`direct_vip_reconcile_18573.go`). Before #18573 both derived their address
set from the active config at call time and recorded nothing. A commit that
renumbered a RETH unit (`.10` -> `.42`) therefore left `.10` on the RG owner
indefinitely: the owner pass only added the new set, demotion only removed the
new set, and `reconcileInterfaceAddresses` skips RETH netdevs. Now:

- Every direct-mode VIP is installed with `IFA_PROTO = vipstamp.Proto`
  (`0xbf`, `pkg/vipstamp`; raw netlink because netlink v1.3.1 cannot encode or
  decode it). The stamp lives on the kernel address object, so it is not a
  shadow registry: every removal path (commit, demotion, link-cycle flush,
  operator `ip addr del`, netdev deletion) removes the record with the
  address, and a later foreign install of the same address carries its own
  proto, never xpf's.
- Every pass deletes each stamped **leftover** (`vipstamp.Leftover`: stamped,
  and `config.AddressIdentitiesByNetdev` assigns no such address to that
  netdev). The predicate is config-only, so the owner and the non-owner reach
  the same verdict. It covers a renumber, a removed unit or RETH, a moved
  VLAN id and a unit disabled by commit, in both families.
- The owner (`want=true`) adds absent configured VIPs and stamps one that is
  present but unstamped (installed by a pre-#18573 xpf) with an
  `NLM_F_REPLACE`, so a later renumber of it is caught too. After any delete
  it re-asserts every configured VIP, because deleting an IPv4 primary
  without `promote_secondaries` takes its subnet's secondaries with it.
- The non-owner (`want=false`) still deletes every configured VIP of the RG,
  stamped or not (the pre-#18573 contract), so it never holds the address.
  After an RG move the new owner installs only its own active config's set.
- Never deleted: an unstamped address the config does not name for this RG
  (DHCP lease, kernel or stable link-local, another daemon's address), and a
  stamped address the config still assigns to its netdev. With
  `promote_secondaries=0`, deleting an IPv4 primary makes the kernel delete
  every secondary in its subnet, foreign ones included. The guarantee does
  not rely on systemd's `50-default.conf` setting that sysctl to 1. Before
  the first IPv4 delete on a netdev, `guardIPv4PrimaryCascade` sets
  `net.ipv4.conf.<netdev>.promote_secondaries=1`. If the write fails, the
  pass skips any IPv4 **leftover** delete whose subnet holds an address that
  is neither being deleted nor a configured VIP of this RG, and warns once.
  A not-owner delete is never skipped: the demoting node must drop the VIP
  the peer now owns, or both nodes hold it
  (`TestDirectVIPRenumberOnKernel18573` runs with the sysctl pinned to 1 and
  to 0, plus a control that proves the 0 case cascades).
- A kernel that ignores `IFA_PROTO` accepts a stamped add and records 0
  (before 6.3 the kernel's netlink parser drops type 11; the appliance floor
  is 6.18). The first pass that writes a stamp reads it back once. If the stamp
  reads back as 0, the pass latches `directVIPStampUnsupported` for the
  process lifetime, warns once, and stops adopting. If it reads back intact,
  `directVIPStampVerified` latches, and no later pass (including every
  promotion, on the GARP path) pays the extra dump. Without the latch every tick
  would REPLACE every VIP. On such a node, leftover removal cannot work and
  the warning says so.
- `reconcileAfterRethLinkCycle` (`daemon_apply_dataplane.go`) re-adds VIPs
  after a link cycle through `directAddVIPs`, which can now delete. It takes
  `directVIPMu` and re-checks ownership under it, like every other
  direct-VIP actuation, so a demotion racing the apply cannot have its
  removal undone. Lock order is `applySem` -> `directVIPMu`; nothing under
  `directVIPMu` waits for `applySem`.
- If the ownership dump fails, the pass degrades to the pre-#18573
  add-all / remove-all over the configured set. It does not delete on a
  readback it does not have, and it never does less than the old code.
  The warning fires once per failure streak (`directVIPDumpFailing`).
- Every netdev on which a pass deletes a leftover is queued to the
  interface-link snapshot refresher (`interfaceLinkRefreshWake`), so a
  reconcile-path removal republishes the userspace interface rows without a
  commit. Adds and not-owner removals do not queue, because a configured
  address is merged into its row whether or not the kernel holds it. The
  queue runs under `directVIPMu`, so it uses the lock-free
  `wakeInterfaceLinkSnapshot` and never takes the userspace manager's `m.mu`.
  Before waking, it checks relevance with the pure
  `dpuserspace.ConfiguredInterfaceLinkName`, against the reconcile's own
  config. The refresher keeps only the newest pending name, and a name with
  no configured row publishes nothing. Waking it for a leftover on a unit the
  commit removed would therefore displace a pending relevant refresh (for
  example a recreated netdev's new ifindex, #15263) and clear its retry debt
  with nothing published. That is why the check happens before the wake
  (review Z2 on #18579).
- The leftover sweep is global: every RG's pass, RG0's included, judges every
  stamped address on every netdev. That is why the configured set must span
  every group (`TestDirectVIPOtherRGsStampedVIPsSurviveEveryPass18573`). A
  set that knew only the passing RG would delete and re-add another group's
  VIPs every 2 s. The `removed` count that `applyDirectVIPOwnership` feeds
  into the RG's service edge (`prev || removed > 0`) counts only this RG's
  not-owner deletions, never a leftover.
- Per-(netdev, VIP) diagnostics are latched in `directVIPLogged`: bad
  address, failed add/remove/stamp, and adoption. Each logs once, not once
  per tick. A commit clears them all (`resetVIPWarnings`). A failure latch
  also re-arms when its operation next succeeds (`directVIPLogClear`, the
  #7532 pattern), so a failure on a later failover with no commit in between
  warns again.
- Cost: one `RTM_GETADDR` dump per RG per 2 s pass. A shared per-tick dump
  was considered and rejected. A cached dump read by a later RG's pass would
  miss a concurrent link-cycle flush, the very removal it must see, and the
  per-RG dump still makes fewer netlink calls than the pre-#18573 blind
  `AddrAdd` per VIP per tick. The commit's own snapshot never carries the leftover:
  see `pkg/dataplane/README.md` "Interface rows never publish a direct-VIP
  leftover (#18573)".

**Limit:** a VIP that a pre-#18573 xpf installed and that the config had
already dropped before the upgrade carries no stamp and is not removed. The
same applies to a renumber committed while the owner still runs the old
binary. It must be deleted by hand once, or cleared by a reboot. See
`docs/in-place-upgrade.md` "Honest limits". Cells: `direct_vip_reconcile_18573_test.go`
(fake table, real config) and `direct_vip_kernel_18573_test.go` (private
netns, forced by `test/daemon/selftest-daemon-kernel_15241.sh`).

## Interface management

`enumerateAndRenameInterfaces()` runs at startup (in `linksetup.go`) and
assigns vSRX names to PCI-enumerated NICs based on PCI bus order plus the
cluster node ID. It writes `.link` files when the kernel original is available
from a recorded chain or the current name of a first-rename NIC. If a
`10-xpf-*.link` already assigns the current name without `OriginalName=`, that
name is treated as logical and unknown regardless of the new target. On the
same-name path the unsafe `.link` write is skipped (the retained file stays);
on a target change the own O.link plus any stale T.link are DELETED
(MAJOR-1 neutralize — a retained claim would resurrect a wrong identity next
boot) while a required rename still runs, and the persistence loss is reported
via an ERROR log, not the #5842 errs channel (errs carries only failures).
Ordering note: phase 2 runs unknowns-first, so every neutralize lands
before the known owner rewrites its name with its verified chain (no map
order can interleave). A failed owner write leaves NO claim behind
(fail-closed: nothing is spared) whether the unknown's own temp rename
failed or succeeded: after a successful temp rename the phase-2 key is
xpf-tmp-N, so the O.link is removed under the pre-temp name that
`breakNameCollisions` returns in `preTemp` (#12557). The
stale T.link always goes (sparing it would resurrect the occupant under
the unknown NIC's target — B-REG fail-open).
Exception (MINOR-3 residual): a NIC renamed in memory by an earlier pass of
the same boot still emits `OriginalName=<logical>` — without a kernel-name
oracle the gate cannot tell it from a first rename. The neutralize makes that
shape more frequent (ML matrix logical-original writes 4→10, wider matrix
70→156 — still below master 178/4624); those files never match at boot, so no
wrong identity results. Verifying a retained `MACAddress=` against the NIC
identity is tracked by follow-up #12550.

RETH members match by `OriginalName=` (PCI kernel name), not `MACAddress=` —
the MAC alternates between physical and virtual at boot, and
`ensureRethLinkOriginalName()` auto-fixes stale `.link` files. Since #17042
(R4-Q43-01) there is one `.link` renderer: `networkd.RenderLink` (+
`networkd.WriteUnitIfChanged` / `networkd.FilePrefix`). `writeLinkFile` is
the boot writer over it, and the RETH helpers preserve networkd's richer
fields (MTU/speed/duplex/description) when converting a MAC-form file to
OriginalName=, returning errors the apply joins into `Phase.Networkd`
instead of the old Warn-only swallow.

It **returns an error when naming does not converge** (#5842). Every step
that can fail — the `.link` write, the rename, and the `networkctl reload`
— accumulates into one aggregate that `enumerateAndRenameInterfaces`
joins and returns, mirroring the device-map path's `renameErrs` (#4956).
The pass still COMPLETES on a failure rather than abandoning midway: a
half-renamed NIC set is worse than a finished-and-reported one.

`writeLinkFile` and `writeBootstrapFxp0Network` return `(changed, error)`
for the same reason. A single `bool` made `false` mean BOTH "already
correct, nothing to do" and "the write failed" — opposite facts under one
value, so no caller could have distinguished them even if it wanted to.

This matters beyond diagnostics: `maybeReapplyConfigArrivalNaming` consumes
the one-shot `emptyHANamingPending` marker only when
`applyStartupNamingForConfig` returns nil. #5842 makes positional mode
propagate rename/reload failures, matching the mapped path's #4956 behavior,
so a failed naming pass preserves the marker for a later accepted standalone
config apply. A clustered config is not such an arrival: the topology preflight
rejects adding `chassis cluster` when no HA runtime was built at boot, so the
operator must restart xpfd into the clustered configuration. Directly calling
the naming hook with a clustered config would not represent a reachable
production path.

`deriveKernelName()` synthesizes that predictable kernel name from a NIC's
sysfs PCI address via `pciAddrToEnp()`, which mirrors systemd's
`ID_NET_NAME_PATH` scheme (`systemd.net-naming-scheme(7)`):
`en[P<domain>]p<bus>s<slot>[f<func>]`. The `P<domain>` segment is present
ONLY when the PCI domain is non-zero, so single-domain systems (domain 0000
— the test VM and loss cluster) keep the bare `enp<bus>s<slot>[f<func>]`
form, while multi-PCI-domain hardware gets the domain prefix that stops two
NICs at the same bus/slot in different domains from resolving to the same
name (#6199). All fields are parsed hex / rendered decimal to match systemd.

Any interface not declared in the active config is brought down and given
`ActivationPolicy=always-down` in networkd — EXCEPT the #1922 protected set
(see below).

### NIC tuning ownership + released-interface teardown (#6801)

Two per-interface knobs are written to the mlx5 NICs the userspace
dataplane binds AF_XDP on:

- the **RSS indirection table** (`rss_indirection.go`, D3 / #785) — hash
  outputs are concentrated onto queues `0..workers-1`;
- **interrupt coalescence** (`coalescence.go`, #801 Step-0) — adaptive
  off, `rx-usecs`/`tx-usecs` pinned.

Both take their target set from ONE allowlist,
`dpuserspace.UserspaceBoundLinuxInterfaces(cfg)`, recomputed from the
**new** compiled config on every reconcile — so both were blind to an
allowlist that SHRANK. Binding `{ge-0-0-1, ge-0-0-2}` and then committing
a config that binds only `ge-0-0-1` left `ge-0-0-2` with xpf's
concentrated RSS table and adaptive-off/pinned-usecs coalescence: every
loop walked the new set, so nothing ever visited the released name. The
coalescence capture was reverted only at daemon shutdown; the RSS table
was never reverted at all. A NIC handed back to the host stack or to
another dataplane stayed limited to the old AF_XDP queue subset.

`released_nic_tunables.go` closes that with a level-triggered
`owned - current` teardown, run from `applyStep0TunablesWith` (which
executes at boot AND on every commit):

| Step | Function | What it does |
|------|----------|--------------|
| release | `releaseUnboundNICTunables` | For each owned interface absent from the current allowlist: `ethtool -X <if> default` + restore the captured pre-xpfd coalescence, then drop ownership |
| claim | `claimNICTunableOwnership` | Union the current allowlist's mlx5 members into the owned set |

Ownership is two records, unioned, because the knobs diverge on error
paths: `priorHostTunables.rssOwned` (a set — the restore is the
idempotent `ethtool -X default`, so no prior table has to be captured)
and `priorHostTunables.mlx5Adaptive` (the coalescence capture, which
exists only when the `ethtool -c` probe parsed).

Invariants worth keeping:

- **Ownership is released only after the restore write SUCCEEDS.** A
  failed `ethtool` keeps the interface owned, so the next reconcile
  recomputes the same released set and retries. No timer is needed —
  a released name stays outside the allowlist until it is re-bound.
  Same shape as the #5114 host-scope retry debt.
- **An empty allowlist is NOT, by itself, a withdrawal.**
  `UserspaceBoundLinuxInterfaces` degrades to nil when its snapshot build
  fails (#2514) and when its xfrm-device dump hard-fails (#12580), and
  `applyTailReconciles` still runs the tunable step on a commit whose
  dataplane apply failed. Treating "no names" as "release everything"
  would let a transient derivation error rip the tuning off NICs the
  dataplane is still forwarding on, and `ethtool -X ... default`
  mid-traffic re-steers in-flight flows onto different RX queues. The
  withdrawal trigger is therefore the CONFIG signal — `userspaceDP ==
  false`, a pure config read with no error path — never an empty list.
  With userspace-dp still enabled and an empty list, ownership is
  retained untouched, mirroring the refusal `applyRSSIndirection` and
  `applyCoalescence` already make.
- **The xfrm-dump degrade lands on a SUCCESSFUL commit.** A build error
  also rejects the commit; a hard xfrm dump failure does not — the apply
  snapshot excludes secure tunnels by configuration ownership alone. On
  that commit the release and claim above, RSS reshaping (and the
  kill-switch restore) and coalescence all see an empty list and do
  nothing, and nothing retries them before the next apply (the next
  commit, or the boot-time apply after a restart): a NIC released on
  that commit is handed back one apply late. A NIC still on its default
  RSS table (first boot, newly bound, re-enabled after the kill switch)
  keeps feeding every hardware queue meanwhile; with more than 16 RX
  queues (`BindingQueuesPerIface`) the transit hashed onto queues the
  planner never binds takes `drop_degraded_transit`. The allowlist logs
  a WARN naming skipped work. A complete dump is required before the
  allowlist grants permission. An interrupted dump retains its known
  partial xfrmi exclusions but withholds the allowlist until the next
  apply (#12710).
- **A released name that is no longer an mlx5 netdev drops ownership
  without an ethtool call.** Unplugged, renamed by a `.link` change, or
  rebound to another driver — the ring/coalescence configuration went
  with it. This honors the "never invoke ethtool on a non-mlx5 netdev"
  guard (#797 H1) and stops retry debt growing without bound on a NIC
  that can never accept the restore.
- **The claim is config-derived, deliberately a superset** of "actually
  reprogrammed this reconcile". Over-claiming costs at most one extra
  idempotent `ethtool -X <if> default` on release — the same call the
  rss-indirection kill switch already issues on exactly this set.
  Under-claiming is the defect: a NIC xpf tunes but never records can
  never be handed back.

#6801 scopes itself to interfaces that leave xpf's ownership **while the
daemon keeps running**. The stop case is #7619, below.

### Restoring the RSS table on daemon stop (#7619)

`restoreStep0TunablesOnShutdown` reverted coalescence, host-scope knobs
and neigh `retrans_time_ms` but NOT `rssOwned`, so a clean `systemctl
stop xpfd` left every bound mlx5 NIC with its hash outputs concentrated
onto queues `0..workers-1`. The kernel stack then ran on a table shaped
for a dataplane that was not there, until the next boot re-claimed the
NIC or an operator ran `ethtool -X <if> default` by hand. It is the same
end state #6801 fixed for a released interface, reached by the other
door.

`restoreOwnedRSSOnShutdown` closes it, and three decisions are worth
recording because the issue left them open:

- **It runs on EVERY stop, including a restart's.** systemd delivers an
  ordinary SIGTERM either way and exposes nothing at stop time that
  separates them, so "exempt a restart" is not implementable — the
  choice is restore-always or restore-never. Restore-always costs a
  restart two `ethtool` calls per owned NIC (default the table, then
  re-concentrate on the next start) across a window in which the daemon
  is not forwarding anyway. Restore-never is the defect.
- **Bounded by `rssShutdownRestoreBudget` (5s)**, mirroring
  `hostAuthCloseoutBudget` (#5874). One `ethtool` round-trip per owned
  NIC on a path the unit caps at `TimeoutStopSec=20`: a hung `ethtool`
  must cost a logged timeout, not a SIGKILLed daemon. The walk is
  name-sorted so a truncation is deterministic, and it truncates rather
  than aborting — a failure on one NIC does not abandon the rest.
- **The retry debt is logged and left**, unlike #6801's. That path drops
  ownership only after a successful restore so a later reconcile tick can
  retry; a stop has no later tick, and the in-memory ownership map exits
  with the process. Reconciliation is the next boot's claim, which
  re-captures and re-applies. A NIC left concentrated by a failed
  restore-on-stop is stranded only if xpfd never starts again — a case no
  shutdown path can fix.

**The empty-captures guard is part of the contract.**
`step0RestoreHasCaptures` decides whether the shutdown restore has any
work; a NIC with ONLY rss ownership (no host-scope opt-in, no coalescence
capture, no neigh retrans) must admit, or the restore call added below it
never runs and the defect survives its own fix. Adding a fifth capture
kind without adding it to that predicate is the same bug again. The
restore body lives in `restoreStep0Captures`, split from the snapshot
handoff (apply-lock, `priorTunablesMu`, one-shot clear) so the wiring
itself is reachable from a test with injected backends — #7619 was a
missing CALL, not a broken function, and a test that only exercises the
leaf cannot see it.

### Hardware ntuple elephant-flow RX-ring balancer

`flow_steering.go` and `flow_steering_ioctl.go` implement a daemon-owned
native Linux `SIOCETHTOOL` ntuple elephant-flow balancer for multi-worker
userspace-dp interfaces (`reconcileFlowSteering`, invoked beside
`reapplyRSSIndirection` in `daemon_apply_tail.go`).

- **Activation & kill switch:** enabled by default whenever userspace-dp is
  active, `workers > 1`, `rssAllowed` (`UserspaceBoundLinuxInterfaces`) is
  non-empty, and `rss-indirection` is not disabled. There is no separate
  configuration knob: `set system dataplane rss-indirection disable` disables
  both RSS indirection reshaping and the ntuple balancer, and purges all
  daemon-managed ntuple rules.
- **Interface probing & scope:** scoped strictly to `rssAllowed` and
  capability-probed per interface via `SIOCETHTOOL` (`GSSET_INFO`,
  `GSTRINGS`, `GFEATURES`, `SFEATURES`, `GRXCLSRLCNT`, `GRXCLSRLALL`) — never
  gated on driver name (`#9040`). Permanently unsupported interfaces cache
  unsupported with zero further ioctl work; transient probe failures back off
  exponentially (2 s to 30 s). Never sets `FLOW_EXT` / `vlan_tci` in RX flow
  specs.
- **Supported flow classes & rule budget:** exact 5-tuple IPv4/IPv6 TCP and
  UDP (`tcp4`, `tcp6`, `udp4`, `udp6`, non-zero ports) forwarded transit
  flows (`EgressIfindex != 0 || TxIfindex != 0`) from `FlowWorkerMap`
  exceeding 50 Mbps (`flowSteerElephantBPS`). Daemon-managed rules are capped
  at 128 per interface (`flowSteerMaxRulesPerIface`) with a 5 s cooldown,
  migration-grace pinning (3 snapshots / 3.5 s max wall), missed-tick GC
  (4 snapshots absent), and post-grace ineffective-rule eviction (60 s
  backoff, e.g. decapped tunnel inner tuples).
- **Rule ownership & bounded cleanup (`#19108`):** tracks only rule IDs
  installed by this balancer and deletes ONLY daemon-owned rules on flow GC,
  queue shrink/unbind, ineffective-rule eviction, interface removal,
  `rss-indirection disable`, or bounded daemon shutdown
  (`stopFlowSteeringWithBudget`). `Reconcile()` is O(1)/in-memory so
  `d.applySem` never blocks on ioctl I/O.
- **Session lifecycle boundary:** relies on `WorkerLocalImport` session
  replication, sibling counter merge (`#19318`), and cross-worker sibling
  keepalive for established TCP (`#16223`/`#18722`/`#18742`) and established
  locally-owned non-TCP (`#19300`) flows. Purely one-way / unestablished
  non-TCP flows do not trigger `#19300`'s `shared_established` keepalive and
  `WorkerLocalImport` replicas do not promote to cleanup owner (see
  `docs/fairness-regimes.md`).

## Bootstrap mode + management lifeline (#1922)

`bootstrap.go` implements the SAFE-BOOTSTRAP daemon state so the daemon can
never lock an operator out of a remote box it manages.

- **Five-case boot predicate** (`computeBootClass`, computed once in `Run`
  after `Store.Load` + `bootstrapFromFile`): fresh / never-committed →
  **bootstrap**; valid `active.json` / clean day-0 import /
  operator-committed-empty → **normal**; corrupt/too-new → fail-safe (already
  fatal via #1917 D1). The **HA-node guard** keys on `/etc/xpf/node-id` FILE
  presence (NOT the config-derived `clusterMode`): a node-id node always
  resolves NOT-bootstrap.
- **Fail-closed on compile failure (#1960):** A PRESENT, previously-committed
  `active.json` that is valid JSON but no longer COMPILES (even through the
  tolerant `compileTreeLenient` path) is the dangerous tuple
  `ActiveConfig()==nil` + `EverCommitted()==true`. Without a guard, that
  tuple resolves to **normal** and runs the positional claim-all rename on a
  box whose intended config is unknown. `Store.Load` now tags this error with
  `configstore.ErrConfigCompile`; `Run` classifies it via `classifyLoadError`,
  logs it loudly (Error), SKIPS `bootstrapFromFile` (so the text `xpf.conf` is
  not blind-imported over the broken DB), and passes the combined fail-closed
  load flag to `computeBootClass`, which forces **bootstrap** — overriding even
  the HA-node guard. The control plane stays up so the operator can recover
  in-band. A daemon hard-exit is deliberately NOT used (that would also strand
  mgmt). Distinct from `ErrConfigDBUnreadable` (#1917 D1, which IS a fatal exit
  because the bytes themselves cannot be read).
  - **The boot commit-confirmed recovery reaches the same guard (#6538).** A
    `commit confirmed` window that expired while the daemon was down is
    resolved inside `Store.Load` by `recoverPendingConfirmLocked`, which
    reverts to the record's `PrevTree`. That tree is a previously-committed
    config, but `Load`'s tree repairs (`rewriteRetiredDataplaneType`,
    `SanitizeTreeControlChars`) run only on `active.json`, never on the
    `PrevTree` inside `confirm.json` — so a target committed on an older build
    (`system dataplane-type ebpf` is the concrete case) can fail even the
    lenient compile. That branch used to warn, assign the nil into
    `s.compiled`, set `everCommitted = true`, and let `Load` return SUCCESS —
    reconstructing the exact dangerous tuple above and bypassing this guard.
    It now returns an `ErrConfigCompile`-tagged error, so the recovery lands in
    `loadCompileFailed` like any other uncompilable committed config. The
    rollback itself still completes first: the unconfirmed config must not
    stand, and the reverted tree has to stay reachable for in-band recovery.
  - **Why mgmt stays reachable — freeze in last-known-good, not a wipe.** This
    path does NOT run the `enterBootstrapMode()` teardown (which removes the
    `10-xpf-*` `.network`/`.link` files, clears the FRR managed section, and
    tears down the dataplane); that teardown is reserved for confirmed-commit
    rollback. On a previously-committed box the last-good networkd + FRR state
    therefore persists untouched, so the box stays reachable at its EXISTING
    management address (rather than dropping to bootstrap fxp0-DHCP and
    possibly changing the IP out from under a connected operator) while the
    config is fixed. That is a deliberate choice: the only thing the box must
    NOT do on an uncompilable config is the *new* takeover (positional
    claim-all / fresh apply), which bootstrap suppresses. The lifeline/protected
    set govern the rename + apply sweeps and the fresh-install case; they are
    not what keeps a *previously* managed box reachable here.
    - **Transit is still fail-closed** — do not read "freeze" as "the firewall
      keeps forwarding." Bootstrap mode suppresses `enableForwarding` and the
      dataplane arm (`dp.Start`), and since #5275 it also explicitly WRITES
      `ip_forward` / `ipv6.conf.all.forwarding` to `0`
      (`applyBootTransitPolicy`), so the daemon itself forwards no transit in
      this state. The explicit close is load-bearing, not belt-and-braces:
      sysctls outlive the process, so a daemon *restart* into this state used
      to inherit `ip_forward=1` from the previous armed run and route transit
      with no policy attached. A cold reboot carries NO transit until the
      operator commits a compilable config; only a daemon restart that leaves
      an already-armed dataplane *process* running keeps enforcing the
      last-known-good policy in the interim. Either way no traffic is forwarded
      under an unknown/no policy — what persists is interface identity + mgmt
      reachability, not unpoliced forwarding.
  - **In-band recovery is real (not just "repair the DB").** On compile failure
    `Store.Load` keeps `compiled` nil (the fail-closed signal) but retains the
    parsed-but-broken tree as the active tree and loads the on-disk rollback
    history. So `configure` clones the broken config into the candidate (the
    operator can `show`/edit the offending stanza), `rollback N` /
    `show | compare rollback N` reach prior good configs, and a
    `commit confirmed` of either promotes a working config. Repairing/removing
    the on-disk DB remains the out-of-band fallback.
  - **FRR managed section is cleared on a fail-closed boot unless forwarding
    is genuinely live (#1993).** `frr` is an independent service that starts from
    its persisted `frr.conf` (the managed section from the last good
    `applyConfig`), which freeze-in-last-known-good leaves intact. On a fail-closed
    boot where the dataplane is unarmed, FRR would otherwise still form peerings
    and advertise last-good prefixes — peers route transit to this node's physical
    IPs and it blackholes them rather than failing over to the HA partner. To close
    that cross-daemon gap, the fail-closed boot path calls
    `clearFRRForFailClosedBoot(failClosedLoad)` immediately after the FRR manager
    is constructed (`d.frr = frr.New()`), for compile-failed,
    absent-active-with-history, and valid rescue-fallback boots.
    - **The preserve decision requires LIVE FORWARDING, not just pins.** Pins on
      `/sys/fs/bpf/xpf/links` prove only that an XDP link is *attached*, not that
      forwarding is *live*: a graceful hitless shutdown (`dp.Close()` →
      helper `Close()` → `stopLocked` disables `ctrl.enabled`; the BPF `Close()`
      deliberately leaves pinned maps/links for the next daemon to reuse) leaves
      the pins in place while forwarding is STOPPED. A pin-only guard would read
      "pins exist" and wrongly preserve FRR on a graceful restart, recreating the
      blackhole. The decision is therefore two stages: (1) **pins are a cheap
      pre-filter** — no `xdp_*` pins (e.g. a cold reboot cleared the bpffs tmpfs)
      ⇒ no surviving dataplane ⇒ CLEAR, skipping the socket probe (a pin-probe
      *error* does not preserve; it falls through to stage 2); (2) **the
      authoritative signal** is a lightweight one-shot status query against any
      PRE-EXISTING helper on its control socket
      (`dpuserspace.ProbeForwardingArmed` → `ProcessStatus.Enabled &&
      ForwardingArmed`, the same pair the runtime gates forwarding on). FRR is
      preserved **only** when that probe says forwarding is live. Every other
      outcome — socket missing / connect-refused / timeout / `Enabled=false` /
      `ForwardingArmed=false` / probe error — **clears** (fail toward fail-over:
      an unarmed/unknown helper is not forwarding). The control-socket path is
      resolved the same way the runtime Manager resolves it
      (`DefaultControlSocketPath` → `deriveUserspaceConfig`); a compile-failed
      boot has a nil active config, so it uses the default path (matching a
      surviving helper from a default-config deployment), and a custom-path
      deployment falls back to the default → probe finds nothing → clears
      (safe direction). Both the pin pre-filter
      (`failClosedBootHasPinnedXDPLinks`) and the armed probe
      (`failClosedBootForwardingArmed`) are package-var seams so the decision is
      unit-tested without a real helper; the pure decision is
      `failClosedBootShouldClearFRR`.
    - When the decision is CLEAR, `d.frr.Clear()` strips ONLY the managed
      section and reloads FRR. Dropping those peerings makes upstream/peers fail
      over to the HA partner instead of blackholing transit. This is the SAME
      primitive `enterBootstrapMode()` uses, but it deliberately runs *only* the
      FRR-clear step — NOT the `.network`/`.link` removal or link-cycle — so
      freeze-in-last-known-good MANAGEMENT reachability (the existing mgmt IP) is
      preserved. Normal/fresh-install boots remain byte-identical, and it is
      fully reversible: the first compilable `commit confirmed` (or a cluster
      `SyncApply`) re-renders FRR via `applyFRRConfig` and re-installs the
      managed section. A degraded reload (`ErrFRRReloadDegraded`) is logged, not
      fatal — `Clear()` has already written the empty managed section to disk, so
      a later FRR restart converges. The VIP/RETH data path already failed over
      before this fix because #1960 suppresses this node's VRRP/cluster.
    - **Residual (cross-daemon ordering):** FRR is an independent systemd
      service and may advertise last-good prefixes from its OWN start before
      xpfd reaches the clear. The clear collapses that window once the peerings
      drop (peer hold-down then carries transit on the partner). A unit-ordering
      change (`xpfd` clears FRR before FRR forms peerings) would shrink the
      window further but is a separable follow-up, not required for the Go fix.
- **Fail-closed when active DB disappears (#10297):** An absent `active.json`
  is treated as fresh only when no canonical text rollback slots or
  `.configdb` rollback/confirm markers survive. `Store.Load` returns
  `configstore.ErrConfigAbsentWithHistory`, sets `EverCommitted()==true`, and
  reloads the surviving history. `Run` skips stale day-0 `xpf.conf` import and
  enters lifeline **bootstrap** with rollback recovery still available; a
  key-only `.configdb` left by a failed first encrypted write remains a genuine
  fresh-boot state.
- **Bootstrap mode** (`d.bootstrapMode` atomic): runs gRPC/REST/CLI normally
  but SUPPRESSES interface takeover ACTIONS — the full rename loop, host
  tunables, `enableForwarding`, dataplane arm (`dp.Start`), the boot-time
  `applyConfig`, and the #2079 NAT pool-alarm monitor start (#2114: the
  monitor samples the dataplane cell, which a bootstrap-exit arm failure
  clears, so it must not run during the bootstrap window). Managers are
  still constructed (so the exit reconcile wires every subsystem). A plain
  first `commit` is REFUSED — the operator must `commit confirmed`. Exit is
  one-way, on the first non-empty config apply (confirmed commit OR cluster
  `SyncApply`); `runBootstrapExitStartup` then runs the deferred startup
  takeover (including starting the NAT pool-alarm monitor on a successful
  arm) before the reconcile.
- **PCI-keyed lifeline** (`setupBootstrapLifeline`): in bootstrap mode the
  daemon detects the default-route mgmt NIC (v4 then v6, else refuse +
  console), records its PCI+MAC to `/etc/xpf/lifeline-interface` (keyed by
  PCI, survives rename/restart/rollback), and — only if that NIC is
  enumeration index 0 — renames just it to fxp0 and snapshots its addressing
  into the bootstrap `.network`.
  - **Committed boxes don't learn a lifeline from the route (#16671/#17730).** On
    a committed xpf box fxp0 lives in vrf-mgmt, which networkd renders without
    a main-table gateway, so the NIC carrying the main-table default route
    is the WAN — not management. `setupBootstrapLifeline` therefore refuses
    route-based record replacement and never renames the WAN to fxp0. Before
    the protected set or input guard trusts the persisted record, it compares
    the resolved identity with the detected route and durably clears the
    known poisoned shape (same non-management interface); a sane record remains
    untouched. On a cleared record, committed guards do not fall back to the
    WAN route. The box stays reachable at its EXISTING management address on
    the retained last-known-good networkd state (the #1960 freeze above). For
    the same reason `installFailClosedBootHostFences` derives management only
    from the persisted record plus the explicit management leaf and
    management-class names (`fxp*/fab*/em*`, #6731) — never from a main-table
    default route — so WAN addresses are fenced on a fail-closed cold boot.
  - **Appliance factory boot (#7114).** The default-route signal does not
    exist on the appliance image: `scripts/image/bake.py` purges cloud-init
    and deletes every netplan / `interfaces.d` file, so a factory boot (no
    day-0 drive) has no route, no address, and no `.network` anywhere — and
    the refusal above left every port DOWN and unrenamed, console-only, which
    contradicts the image's shipped vNIC#1 → fxp0 factory contract
    (`docs/install-images.md`, PR #1906). One discriminator resolves it: the
    bake writes `/etc/xpf/appliance`, and the daemon (`isApplianceFactoryBoot`)
    falls back to the FIRST ENUMERATED NIC only when that marker is present
    **and** `EverCommitted()` is false. Selection itself is the pure
    `chooseBootstrapLifeline` — a default route always wins; the fallback
    applies only when there is no route at all. Both halves of the gate are
    load-bearing: the marker keeps the #1922 refusal intact for foreign-host
    `.deb` installs (the postinst never writes it), and `!everCommitted` keeps
    it intact for the #1960 fail-closed boot, where a box that HAS been
    configured (possibly with a device-map that wants no auto-fxp0) is in
    bootstrap because its committed config stopped compiling. Steps 2-4 above
    are unchanged and run identically for either provenance.
  - **Incomplete addressing observation refuses (#6789).** `setupBootstrapLifeline`
    is a chain of fail-closed refusals — no default route, NIC enumeration
    failed, not enumeration index 0 — each of which logs and returns having
    changed no kernel interface state. The addressing snapshot used to be the one observation
    that GUESSED instead. `interfaceAddrSnapshot` returned empty slices on a
    `LinkByName` failure and discarded the `AddrList` error, while its sibling
    `isDHCPManaged` was documented to return false on any uncertainty so the
    writer would snapshot static addresses — the SAFE direction. The writer
    asked `isDHCPManaged(x) || (len(v4) == 0 && len(v6) == 0)`, so the very
    failure that made `isDHCPManaged` fail safe also emptied the address list
    and drove the OR into the DHCP branch. **Two helpers reading the same
    netlink state failed in opposite directions, and the unsafe one won.** A
    statically-addressed management NIC then received a `DHCP=yes` `.network`
    and was renamed — and the rename cycles the link, so the static address
    went away on a box reachable only over that NIC, in bootstrap, with no
    committed config to roll back to.

    Both helpers are now one typed observation, `snapshotLifelineAddrs`, which
    returns an error instead of an empty result and folds the DHCP-lease
    heuristic into the SAME netlink walk (they were two walks over one state,
    which is what allowed them to disagree). An incomplete observation aborts
    `setupBootstrapLifeline` **before** the `.link` write, the rename and the
    reload, matching what every other refusal in that function already does and
    the "selects nothing" console-only posture `chooseBootstrapLifeline`
    documents.

    The refusal is **scoped to a lifeline chosen by DEFAULT ROUTE**, which is
    positive evidence the NIC carries live addressing the rename must reproduce
    under the fxp0 name. The appliance factory lifeline above is chosen
    precisely when there is no default route, so there is no addressing to
    reproduce and DHCP is the image's documented contract: a failed observation
    there cannot change a byte of the output, and refusing would break the
    factory boot to guard information that was never going to be used. For the
    same reason a route-dump failure is fatal only for a family the snapshot
    HAS addresses in — the family whose `Gateway=` line would otherwise be
    missing. The netlink calls sit behind injectable seams
    (`lifelineLinkByName` / `lifelineAddrList` / `lifelineRouteList`) so each
    observation failure is reachable from a test that asserts zero side
    effects.
  - **An unreadable route table claims NOTHING (#6789, the selection half).**
    The same "error reads as a confident answer" shape sits one step earlier, in
    the SELECTION, and there it is worse. `detectLifelineInterface` dumped
    routes with the error discarded (`if err != nil { continue }`), and a failed
    dump returns a nil slice — byte-for-byte what "this box has no default
    route" looks like. The caller BRANCHES on exactly that distinction:
    `applianceFactory := routeIface == "" && d.applianceFactoryBoot()`. So on a
    box carrying the appliance marker that has never committed, a netlink error
    silently flipped selection from "the NIC holding the default route" to
    "the FIRST ENUMERATED NIC" — which is then renamed, and `renameInterface`
    is an explicit `LinkSetDown` → `LinkSetName` → `LinkSetUp`. If the real
    management NIC is not enumeration index 0, the wrong NIC is claimed and the
    management NIC is cycled on a box reachable only over it. It is reachable on
    a real factory box, because the previous boot's lifeline writes an fxp0 DHCP
    `.network`, so the next boot genuinely HAS a default route while
    `EverCommitted()` is still false.

    Note the asymmetry: on a NON-appliance box the identical error is harmless —
    an empty `routeIface` makes `chooseBootstrapLifeline` refuse, which is the
    console-only contract. The appliance marker is what converts a swallowed
    netlink error into a claimed and cycled NIC.

    `detectLifelineInterface` now returns an error and the caller refuses when
    the route state is UNKNOWN (`routeIface == "" && routeErr != nil`). The
    guard keys on the observation having FAILED, never on `routeIface` being
    empty: keying on empty would disable the #7114 factory contract entirely and
    strand every appliance image console-only on first boot. A route that WAS
    found and resolved is positive identification and is used even if another
    family's dump errored — the error only matters when it could have hidden the
    answer. The second swallowed error there (`LinkByIndex` on a found route)
    is propagated for the same reason.
  - **Split-default is not a default route (#15220).** Both lifeline route
    walks (`detectLifelineInterface` selection and the `snapshotLifelineAddrs`
    gateway snapshot) previously accepted any route whose destination IP was
    unspecified, ignoring the mask — so a VPN split-default tunnel
    (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`) was treated as the default route: the
    tunnel NIC was chosen as the management lifeline (and its tunnel gateway
    pinned as the lifeline gateway) while the real management NIC was left
    unprotected. Both sites now share `isDefaultRoute`, which requires a nil
    destination or an unspecified destination with prefix length 0
    (`0.0.0.0/0` / `::/0`); a non-zero mask is never a default route.
  - **A failed `.network` write refuses (#16682).** The writer above
    returned its errors, but its own `fsatomic.WriteFileAtomic` failure
    was laundered into `(false, nil)` — the #5842 shape, where
    `(false, nil)` already means "already correct". So on a storage
    fault (ENOSPC/EROFS/EIO) under `/etc/systemd/network`,
    `setupBootstrapLifeline` proceeded to write the `.link`, rename
    (cycle) the management NIC to fxp0 and reload, with no fxp0
    `.network` to re-address it: the name-keyed host config no longer
    matched and the link cycle flushed the default route on a bootstrap
    box with nothing committed to roll back to. The writer now returns
    the wrapped write error (mirroring `writeLinkFile` /
    `writeBootstrapFxp0Network`), and the caller refuses before the
    `.link` write, the rename and the reload — exactly as for an
    observation failure. The refusal is unconditional: unlike the
    #6789 observation refusal it is not scoped by provenance, because a
    failed write means no correct `.network` exists for either
    provenance, and the appliance factory DHCP content is exactly what
    failed to land.
- **Protected set** (`resolveProtectedInterfaces` →
  `dataplane.SetProtectedInterfaceResolver`): fxp0 + the lifeline NIC are NEVER
  marked Unmanaged / always-down / address-stripped, even on an
  empty/absent/rolled-back config. The internal typed
  `system management-interface` field can add a protected name and narrow fxp0
  when populated, but its config-mode grammar is deferred; operators cannot
  currently use it as a remedy.
- **First-commit rollback** (`executeConfirmedRollback` → `enterBootstrapModeWithLifeline`):
  a timed-out first `commit confirmed` stops+discards the NAT pool-alarm monitor
  (#2114 — the reason is NOT a data race: `dpCell` is an `atomic.Pointer`, so a
  concurrent load against a later re-arm's clear is well-defined. The
  reason is that a surviving sampler would keep issuing control-socket
  calls into a backend the rollback has just torn down. The monitor is
  rebuilt fresh on a corrected re-arm because it is not restartable after
  `Stop`), stops the abandoned config's DHCP clients, and retires
  config-driven `.network` files while keeping `.link` rename files — with
  one exception (#16675): bootstrap exit durably records the pre-takeover
  kernel name and positional logical name of a non-index-0 lifeline in a
  generation-bound sidecar BEFORE naming can change the NIC (#17755). The
  later snapshot also carries the pair; first-commit rollback consumes the
  early record across a crash, removes the takeover `.link`, and renames
  the NIC back, so the host's kernel-name-keyed configuration matches
  again. Before #17755, a crash in the naming-to-snapshot window meant the
  rollback reported success while the management NIC stayed renamed and
  unaddressed across reboots — console-only. The rename restore is
  fail-closed on provenance (a `.link` whose `OriginalName=` disagrees
  with the captured kernel name, or no captured pair at all, retains the
  file and the live name and reports DEGRADED) and renames before it
  removes the file, so a failed rename-back never destroys the evidence.
  Index-0 fxp0 renames are untouched: the `.network` restore below
  already covers them. Bootstrap exit snapshots `fxp0.network` before
  the first config's networkd reconcile — the exact bytes whatever they
  are, including an absent or unmarked file (captured/present flags
  distinguish the shapes). That snapshot is restored only for the
  genuine first-commit rollback; a later #9615 safe-state entry on
  a committed box never rewrites `fxp0` from the day-0 snapshot. Confirmation
  of the first-commit window clears the in-memory snapshot.

  The #12154 snapshot is LIVE-PATH ONLY (process-local memory, not durable).
  A crash between PromoteRollback and the daemon teardown loses it; the
  durable pre-takeover record and its boot-time restore belong to #12155,
  which owns the `.xpf-first-commit-lifeline.snapshot` file. If this process
  has no snapshot and the file is missing/unmarked, rollback reports DEGRADED
  rather than claiming restoration. At most one `networkctl reload` runs per
  teardown (not one per file); teardown then clears FRR and detaches the
  dataplane instead of applying an empty config. The store persists the
  never-committed marker so a restart re-enters bootstrap. The detach also
  drops the #5275 armed flag and closes kernel transit forwarding: leaving
  `ip_forward=1` would route transit for a dataplane that is no longer
  attached.
- **Plain-commit gate is re-tested under `applySem` (#15055).** `commitAndApply`
  checks `inBootstrap()` before `applySem.Acquire` and again after acquiring,
  before any store promotion. A commit that passed the first check while a
  first commit-confirmed rollback was mid-flight (executor holding `applySem`
  across `PromoteRollback` + `enterBootstrapMode`) would otherwise bind the
  rollback's reset candidate generation in `commitWithGenBinding` and promote
  the empty candidate, reporting success and persisting `committed=1`-empty.
  The first-commit `PromoteRollback` branch also bumps `holderEpoch`, so a
  holder-bound commit authority minted before the timeout fails verification
  at promotion instead of promoting the reset candidate; an ordinary
  (non-first) rollback over a CLEAN candidate does not bump it.
  `InternalCommitter` authorities are stopped by the daemon recheck, not
  the epoch. Regression: `bootstrap_commit_race_15055_test.go`.
- **Dirty-discarding rollback fences parked commits (#16719).** A non-first
  rollback that discards a DIRTY candidate (staged edits inside the window)
  advances the store's `rollbackDiscardGen` counter instead of `holderEpoch`
  (the holder did not change). Store-minted authorities record the counter
  at mint and are refused at promotion with
  `ErrCommitConfirmedRolledBack`; `InternalCommitter` commits are fenced by
  sampling the counter before `applySem.Acquire` and re-checking it in
  `commitWithGenBinding`. Regression: `commit_rollback_discard_16719_test.go`
  (daemon + configstore).

## Notable gotchas

- **Junos 9 provenance fixture (#18857).** `junos9_daemon_copy_15990_test.go`
  keeps active RIP and IS-IS auth sentinels in separate virtual-router
  instances because #17735 rejects the same-table distance ordering (FRR
  IS-IS 115, managed RIP 100; Junos prefers IS-IS). The RIP schema has no
  preference knob; retain both `$9$` render/provenance assertions.
- **An 802.1Q sub-interface's netdev is named for its VLAN ID, not its unit
  number — and BOTH sides of a lookup must agree (#8597 K84/K85).**
  `set interfaces ge-0-0-1 unit 10 vlan-id 100` is created by networkd as
  `ge-0-0-1.100`. #8321 finding 07 fixed the PRODUCER of the connected-prefix
  map (`connectedByLogical`, `daemon_run_routehelpers.go`) to key on the VLAN
  ID. It did not touch the CONSUMERS, which kept deriving their key with
  `config.LinuxIfName()` — the unit number — so the producer wrote
  `ge-0-0-1.100`, the consumers looked up `ge-0-0-1.10`, and every VRF-scoped
  lookup missed. Three consumers shared the assumption:
  `config.RoutingInstanceMemberDeviceKeys` (the VRF bind name — a wrong VLAN
  device name made the bind fail while commit reported success),
  `collectPrefixesForInterface` (a VRF-scoped static next-hop left without
  interface scope), and the `claimedByVRF` stamp (a VRF-owned interface stayed
  visible to the GLOBAL table, so a global next-hop could resolve onto a
  tenant's interface).
  The rule now lives in `config.LogicalUnitDeviceKey` and
  `config.LogicalUnitDeviceKeyForRef`, shared by producers and consumers so the
  two cannot drift apart again.
  Three traps for the next reader:
  - **It is not a substitution of one field for the other.** A unit with no
    `vlan-id` is not tagged, and `base.<unit>` is correct there. Dropping that
    fallback passes every tagged-unit cell and breaks every untagged one.
  - **`config.DHCPLeaseIfName` looks like the same function and is not** — it
    has no unit-number fallback. Its own doc calls unit number and VLAN ID
    "distinct concepts, bridged only here", which is precisely the invariant
    these consumers were violating.
  - **`config.ResolveKernelIfName` is not a drop-in**: it also resolves tunnel
    devices and applies their own name precedence. The RI-member key resolver
    shares the RETH-to-local-physical mapping with `LogicalUnitDeviceKey`, while
    keeping tunnel resolution on the RI-specific `TunnelNameMap` path. A RETH
    unit such as `reth0.50` maps to the local physical unit.
  The #8597 VLAN-ID mismatch appears only when unit number != vlan-id; earlier
  cells used units 50/80 without `vlan-id` and passed against both
  implementations, which is how the producer-side defect survived to #8321 and
  the consumer-side to #8597.

- **RI membership conflicts use Linux-device identity (#11060).**
  `config.RoutingInstanceMemberDeviceKeys` feeds strict validation, the daemon
  bind/reassert passes, and userspace membership maps. RETH member refs resolve
  to the local physical netdev for binding and stale-slave reconciliation.
  Slash/dash aliases and multiple unit refs sharing one tunnel netdevice are
  conflicts; distinct VLAN IDs remain separate devices. Forwarding instances
  participate in the device-owner gate — a forwarding+VRF same-device overlap
  is strict-rejected and tolerant-quarantined in either declaration order —
  even though they own no VRF device and bind nothing to Linux VRFs. Tolerant
  loads remove ambiguous memberships, retain safe generated sibling units, and
  leave the contested device in the default routing context. Apply emits an
  ERROR alarm and `xpf_routing_instance_member_device_conflicts` remains
  alertable.

- **Shutdown `applySem` acquisitions share one BOUNDED deadline (#8597/#17014).**
  `Run` lazily creates one `applyCloseoutDrainTimeout` context when shutdown
  begins and passes it to `runShutdownSequence` and its deferred
  `stopPolicySchedulerLoop`. The initial drain and
  `restoreStep0TunablesOnShutdown` also use that same context for their
  semaphore acquires. The deadline is wall-clock and continues across
  intervening shutdown work, so each acquire receives only the time remaining
  in the shared shutdown window. Once it expires, the helper tries only a
  nonblocking acquire. The drain and scheduler stop continue without the
  permit; tunable restore skips unsafe map access and preserves the snapshot
  if the permit is unavailable. The deferred scheduler stop fast-paths its
  already-stopped latch, so it cannot add another wait.

  Before #8597, the unbounded scheduler acquire never returned with a wedged
  apply. The scheduler was never cancelled, shutdown never reached the HA
  relinquish that follows, and systemd's `TimeoutStopSec` ended the process
  with SIGKILL — no `rg_active` clear, no priority-0 advert, no RA goodbye. A
  sub-second handover became a blackout, from a contained degradation (one
  wedged apply) that the bounded drain right above it was written to survive.

  Bounding an acquire has a second half: **do not release a permit you did not
  take.** The original scheduler stop released unconditionally, which was only
  safe because its acquire could not fail. On a weight-1 semaphore, releasing
  without acquiring raises the count above capacity and admits a second holder
  alongside the wedged apply — from the very path whose purpose is to serialise
  against it. `TestStopPolicySchedulerLoopDoesNotReleaseASemaphoreItNeverTook_8597`
  pins that.

  On timeout `stopPolicySchedulerLoop` still proceeds to the cancel. Bounding
  its wait is only worth something if the call still does its job: #5308 orders
  this BEFORE the dataplane teardown so no late scheduler tick runs against a
  closed runtime.

  The join remains ordered: cancel runs before `schedulerWg.Wait`. #8660
  closed the parked-tick residual by passing the scheduler's cancellable
  context through to `publishPolicyScheduleState`; cancellation now releases a
  tick waiting in that function, so the join returns. The bounded stop acquire
  separately guarantees that a wedged apply cannot prevent the cancel from
  being reached when no tick is in flight.

- **An unarmed dataplane stops kernel transit forwarding (#5275).** Kernel
  transit forwarding is CONDITIONAL on the dataplane being armed **and on a
  live XDP attachment with a successfully installed armed forward fence**. The
  daemon tracks the arm state as `Daemon.dataplaneArmed` (accessor
  `DataplaneArmed()`), set true only after `rt.Start()` (→ `LoadUserspaceShim`)
  returns nil; the gate in `daemon_transit_gate.go` also requires the
  kernel-truth XDP census before it raises
  `/proc/sys/net/ipv4/ip_forward` and `/proc/sys/net/ipv6/conf/all/forwarding`.
  - **Ownership boundary (#10733).** Transit close/reassert writers run only
    on an appliance-marked image or after the config store records a committed
    configuration. A foreign host that merely installs the package and has
    never committed a config retains its existing forwarding sysctls, and the
    periodic kernel-truth tick is gated by the same predicate. Once ownership
    is established it stays latched through a first-commit rollback, so the
    rollback closes forwarding before detaching the dataplane.
  - **Boot-barrier release on unowned hosts (#15147).** The pre-networkd
    unit `xpf-transit-closed.service` installs the same barrier
    unconditionally before xpfd starts. On a foreign, never-committed
    host the gate above never actuates, so during bring-up
    `removeUnownedBootTransitBarrier15147` releases a boot-installed
    barrier — only when `shouldManageTransitGate()` is false AND the
    read-only probe `configstore.TransitGateOwnedOnDisk` (appliance
    marker, committed/history-bearing `.configdb`, FIRST-rollback
    teardown debt, or the #14620 record) also reads unowned. The probe
    never creates or chmods `.configdb` (unlike `New`/`NewDB`). If xpfd
    never starts, the barrier stays: fail-closed on an owned box, and
    the stated residual on a foreign host with the daemon disabled.
  - **Input-barrier release on unowned hosts (#16458).** The pre-networkd
    unit `xpf-input-closed.service` installs the inet input DROP before
    networkd on every boot and `debian/xpf.postinst` used to enable it
    --now on fresh install. On a foreign, never-committed host xpfd's
    bootstrap lifeline guard admits only em0/fab0/fab1/fxp0 plus the
    default-route NIC, so host services on every other NIC (sshd on a
    second NIC, libvirt dnsmasq on virbr0, BGP/OSPF adjacencies, wg0/
    tailscale0) stopped accepting new connections persistently across
    reboots. During bring-up `installBootstrapInputProtection`
    (`daemon_failclosed_boot.go`) consults the same ownership probe
    (`ownsInputBarrier16458`/`InputGateOwnedOnDisk`): an unowned
    bootstrap host gets `RemoveEarlyInputBarrier` instead of the
    lifeline-guard swap, and an owned host keeps the guard exactly as
    before. The #10732/#1960 fail-closed fences run first and still
    install host-input fences from live addresses; only the barrier
    leaf is released. `debian/xpf.postinst` no longer runs `enable --now`
    on a host with neither `/etc/xpf/appliance` nor `/etc/xpf/.configdb`
    (its `GUARD` arm). Regression: `pkg/daemon/input_barrier_foreign_16458_test.go`.
    If xpfd never starts on a foreign host the boot barrier stays until
    package removal (`postrm` already removes it) — the owned-box
    fail-closed direction.
  - **Removal-time restore (#14620).** When ownership first latches, the
    daemon durably records it (with the host's pre-xpf sysctl values) in
    `/var/lib/xpf/transit-gate-owned` (`recordTransitGateOwnership`).
    `debian/xpf.postrm` restores the recorded priors on remove/purge ONLY
    when that record exists; on a never-owned host the record never exists
    and postrm leaves both sysctls untouched — writing `1` unconditionally
    (the old behaviour) turned a foreign forwarding=0 host into an
    unfiltered router and disabled v6 RA acceptance. purge consumes the
    record; remove leaves it so a reinstall's daemon does not re-capture
    the closed values as priors.
  - **Why.** A successful config *compile* followed by an *arm* failure took a
    branch that logged "running in config-only mode", cleared the dataplane
    cell, and fell through to `applyConfig` — while bring-up had already
    raised both knobs and `applyKernelTuning` re-raised them at every apply
    tail. With no XDP shim attached and no nftables `hook forward` chain
    anywhere in the repo (the host-inbound tables are `hook input`), the
    kernel routed transit under zero policy. #1960/#1993 fail closed on a
    compile failure only; this closes the arm-failure sibling.
  - **When it closes.** Every path that lands in `setDataplane(nil)` — the
    boot `rt.Start` failure (`armBootDataplane`), the bootstrap-exit
    `rt.Start` failure (`armBootstrapExitDataplane`), and both retired-backend
    arms (`ErrDPDKBackendRetired` / `ErrEBPFBackendRetired`); the two states
    that never arm at all (bootstrap mode and `--no-dataplane`, via
    `applyBootTransitPolicy`); and the first-commit-confirmed rollback, whose
    `runBootstrapTeardownSteps` step 4 DETACHES an already-armed dataplane
    without passing through either arm writer.
  - **When it re-opens.** Only after a successful arm, a live kernel-proven
    XDP attachment, and a successful armed-fence install. Recovery does NOT
    need a daemon restart on the bootstrap path: the bootstrap-exit arm on the
    first compilable `commit confirmed` (or cluster `SyncApply`) re-evaluates
    the XDP census and re-installs the fence before re-enabling both knobs.
    There is, however, **no re-arm path after a NON-bootstrap boot arm
    failure** — `rt.Start` has exactly two call sites (boot and bootstrap
    exit), and the boot one runs once — so that node stays transit-closed until
    xpfd restarts. Fixing the config and re-committing is not enough;
    `systemctl restart xpfd` is. By contrast, an APPLY-stage arm-coverage
    disarm (#7191) has a bounded apply-boundary re-arm path (#19118): when a
    later synchronous, non-deferred full apply completes (`phase.Dataplane == nil`,
    no `SnapshotPublishDeferred` or failed `reapplyAfterDeferredMAC`) with
    complete arm coverage (`total > 0`), live kernel XDP links (`> 0`), a
    running, non-crash-looping, election-ready helper supervisor with no active
    #18791 unexpected-exit grace (`!HelperExitedUnexpectedly()`), a lock-free
    proven XSK liveness gate (`XSKLivenessProven()`), and no #19110
    `DataMemberShimMissing` verdict, that apply boundary re-verifies all
    preconditions atomically under `transitGateMu` and calls
    `rearmDataplaneFromApply("apply-recovered")` (through the same
    `markDataplaneArmedLocked` writer), re-evaluates the transit gate, and
    clears `DataplaneArmMonitorIface` debt. If an earlier #9811 retry
    re-attached every interface before XSK liveness finished proving, the
    #9811 retry loop runs one full apply once `applyRearmReady()` turns true
    so recovery stays owned by the apply boundary (never the #9725 diagnostic
    tick). With a live peer, #19111 separately removed the empty-diff policy
    authority wedge on that retry, and #19110 removed the SIGKILL XDP attach
    race (see `pkg/dataplane/README.md`, "Stale XDP links and refused
    attaches").
  - **How to tell.** The failure logs at **Error**: `dataplane arm FAILED;
    kernel transit forwarding DISABLED (fail-closed, degraded)` with a
    `remediation` attribute. Confirm with `sysctl net.ipv4.ip_forward` (0) and
    `journalctl -u xpfd | grep 'arm FAILED'`.
  - **What still works.** `ip_forward` governs FORWARDED packets only, so
    management is unaffected by design (#1960 no-brick): SSH, gRPC/REST/CLI,
    the cluster heartbeat, and DHCP are locally terminated, and the `hook
    input` host-inbound chains are untouched. The daemon does NOT exit. The
    #7191 nftables barrier is likewise forward-hook only and carries no
    management exemption *because it needs none* — management is INPUT.
  - **How deep the barrier goes (#7191/#10302).** The gate is no longer the
    sysctl alone. While unarmed the daemon also installs `xpf_transit_barrier`, an
    unconditional forward-hook DROP, in **both** the `inet` and `bridge`
    families (`pkg/nftables/transit_barrier.go`). The bridge leg exists
    because `ip_forward` does not govern bridged frames at all, and this repo
    creates bridge domains. Before #7191 the repo had **zero** `hook forward`
    chains, so a single sysctl — raisable by a `sysctl.d` drop-in, a systemd
    unit, an operator, or any future code path — was the only thing between an
    unarmed box and kernel routing.

    The same table is re-rendered from the same `mark*`/apply-tail gate
    helpers. In the unarmed state it has an unconditional DROP policy. In the
    armed state (#10302/#10391) it retains that default and adds ACCEPT
    pinholes only for runtime-tracked XDP links whose live kernel names still
    resolve, plus `xpf-usp1` traffic carrying the exact userspace-adjudicated
    queue mark. The queue classifier marks only q0; delegated q1 traffic is
    unmarked and therefore remains under the fence's DROP policy.
    #11326 terminally drops table-stamped NoRoute and ForwardCandidate
    build-failure fallbacks, plus every non-tunnel MissingNeighbor copy,
    including an unstamped MAIN-table q0 decision. Native misses remain in the
    userspace retry queue; GRE-decapped misses retain the existing probe,
    resolver, and retransmission recovery. Other policy-adjudicated q0 traffic
    remains admitted.
    `iifname` alone is never an admission pinhole. `xpf-usp0` is the
    LocalDelivery/gated-only TUN and is not a FORWARD pinhole. A
    configured-but-unzoned or device-map leave-alone interface, an unrelated
    host XDP program, and an xfrm interface itself are not pinholes and remain
    dropped.
    The inet fence is installed before the sysctls are raised; if nftables
    cannot install it, the sysctls stay at zero. The armed gate also stays closed
    when the bridge-family barrier leg is unsupported: an inet-only fence
    cannot constrain bridged frames, and no degraded open or operator-ack
    override is available.

    Plan §6's third leg, a flowtable disable, is a deliberate no-op: xpf creates
    no flowtable, so there is nothing to flush.
    `TestNoFlowtableIsEverCreated7191` pins that assumption.
  - **The per-interface attach is now part of the arm state (#7191).**
    `dataplaneArmed` used to track only the `rt.Start()` boundary, so a box
    where Start succeeded but an individual interface failed to attach reported
    itself armed and kept `ip_forward=1` with nothing adjudicating that
    interface. The post-attach arm-coverage proof
    (`pkg/dataplane/armproof.go`), previously observe-only, is now consulted on
    the apply tail and disarms through the SAME `markDataplaneArmFailed` path a
    Start failure uses — one arm state, one set of side effects.

    The gate is three-state and strictly one-way for Start/boot failures,
    deliberate not-armed states, and rxvlan quarantines: a report that has
    never been published, or one that could not classify, does **not** disarm
    (because gating on a reading that never happened is a brick rather than a
    fence) and never re-arms. An apply-stage disarm alone may be recovered at
    a later completed apply boundary once coverage is complete, the helper
    supervisor is healthy and ready, and XSK liveness is proven (#19118);
    diagnostic ticks (#9725) never re-arm. Note the proof currently conflates
    "no tracked link" with "the link's identity could not be read", so a
    readback fault disarms like a real attach failure (and withholds re-arm
    until readback succeeds) — the conservative direction, recorded in
    `daemon_arm_coverage_7191.go`.
    **#9804 classification.** A known raw-L3 refusal (the #8279 `gr-0-0-0`
    shape) is reported as `CoverageSkipped` with an `Unshimmable` marker:
    the Ethernet-only shim cannot safely attach, so this surface is excluded
    from `Uncovered`/`WouldGate` while its `StillForwarding` state and exact
    refusal reason remain visible. The marker comes only from a closed match of
    the verified `EncapType` strings (`none`, `loopback`, `sit`, `ipip`,
    `tunnel6`, `gre`) emitted by `nl.IfInfomsg.EncapType` in
    `github.com/vishvananda/netlink/nl/nl_linux.go`; an unknown refusal remains
    uncovered and disarms. Thus a healthy GRE node is complete without
    weakening the genuinely-uncovered Ethernet-interface gate.
  - **The gate is only as good as the verdict it reads, and an ABORTED apply
    used to leave it describing a different one (#7289 R1).**
    `ProveArmCoverage` is the sole publisher of the coverage cell and it runs at
    the TAIL of `CompileUserspaceShim`, so every abort between Phase 2's host
    mutation and that tail returned first. Two reachable states, neither of
    which disarmed: on a box's FIRST apply the cell had never been published, so
    the verdict was `armCoverageUnknown` and the switch above has no case for it;
    on any LATER apply the cell still held the PREVIOUS generation's report,
    which said `Ran=true, Uncovered=0`, so the gate classified **Complete** and
    logged "arm coverage complete" for an apply that had just failed to attach
    anything. `pkg/dataplane/armcoverage_publish.go` states the opposite as its
    own invariant — "a stale report answering for a previous generation is worse
    than no report" — and the abort path is where that was not honoured.

    `CompileUserspaceShim`'s post-`CompileConfig` aborts now route through
    `Manager.abortAfterHostMutation`
    (`pkg/dataplane/armcoverage_abort_7289.go`), which runs the REAL proof
    before returning the caller's error unchanged. Running it, rather than
    publishing a synthetic "everything uncovered" report, is the whole design: a
    re-attach can fail while the PREVIOUS shim is still attached and still
    adjudicating that interface, and disarming there is a brick, not a fence.
    The live proof answers both directions correctly. It does **not** restore
    the host state Phase 2 already moved — PR #7288 makes that divergence
    visible, and this makes the forwarding surface it leaves adjudicated.
    Fail-on-revert: `TestAbortAfterHostMutationRepublishesCoverage7289`, its
    control `TestAbortAfterHostMutationDoesNotDisarmAStillAttachedSurface7289`
    (which reds on the synthetic-report implementation), and the wiring guard
    `TestEveryPostCompileAbortPublishesCoverage7289`.
  - **What is NOT covered.** FRR adjacencies and VRRP/RG ownership are *not*
    relinquished by this gate — an unarmed node can still hold a VIP and
    advertise routes, so peers may keep steering transit at it (a blackhole
    rather than an open router: strictly the safer failure, but still a gap).
    That half of #5275 is HA-coupled and split to a successor issue. The
    `ip_forward=0` here is also only one leg of the full transit barrier in
    `docs/research/5275-arm-failclosed/plan.md` §6 (which adds an inet FORWARD
    drop, a bridge-family barrier, and a flowtable disable), and the arm
    boundary tracked is `Start`/`LoadUserspaceShim`, not the later
    per-interface AF_XDP attach inside the first `ApplyConfig` (see the
    observe-only proof in `pkg/dataplane/armproof.go`).
  - **Armed behaviour is unchanged.** The armed desired value is `1`,
    byte-identical to the pre-#5275 unconditional write. The AF_XDP fast path
    does not itself need `ip_forward` (measured in `docs/image-validation.md`:
    with both knobs at 0 an armed appliance still moved 4.29 Gbit/s v4 /
    3.02 Gbit/s v6 at 0% loss), but several ARMED paths `XDP_PASS` to the
    kernel and do rely on it — route-based-VPN plaintext off an xfrm
    interface, and SNAT'd frames passed up for kernel routing (the reason
    `enableForwarding` also sets `accept_local`). The gate never lowers the
    knob while armed.
  - Tests: `pkg/daemon/transit_forwarding_failclosed_5275_test.go`.

- ISSU (in-service software upgrade) does not hand BPF map FDs to the new
  daemon; no such handoff exists. It drains first: `ForceSecondary`
  demotes every RG to the peer (`pkg/cluster/failover.go`), the rolling
  upgrade checks the drain predicate before cutting the node
  (`pkg/upgrade/rolling.go`), and the upgrade itself is a systemd stop and
  start. Sessions survive on the peer through session sync. Ownership does
  not survive: a restarted process never inherits `rg_active` (#19093).
- CoS configuration is wiped on every cluster deploy. Re-apply with
  `test/incus/apply-cos-config.sh` after `cluster-setup.sh deploy`. (See
  CLAUDE.md.)
- `commitFn` and `commitConfirmedFn` are passed to `pkg/cli` and
  `pkg/grpcapi`; they hold the apply semaphore across the commit + apply
  pair so concurrent committers serialize.
- **Factory-reset gate (`factoryReset`, wired as `grpcapi.Config.ZeroizeFn`
  AND as the in-process CLI's `cli.SetFactoryResetFn`, #5281/#5871).** Neither
  a gRPC `zeroize` nor an interactive-console `request system zeroize` erases
  state out-of-band any more: BOTH route the wipe through this one
  `factoryReset` transaction (#5871 wired the console — `daemon_run.go`
  `shell.SetFactoryResetFn(d.factoryReset)` — through the same gate the gRPC
  server already used). `factoryReset`
  acquires the SAME `applySem` commit/apply/HA-sync serialize on (draining any
  in-flight apply), enters a **terminal reset generation** (`d.resetting`,
  `isResetting`/`enterResetGeneration`/`exitResetGeneration`) BEFORE running the
  wipe closure, and — once the wipe passes post-verification and its reset
  handoff flag is flipped clean — leaves that generation set for the daemon's
  remaining lifetime (the gRPC handler stops xpfd moments later). Once
  set, every config writer that acquires `applySem` short-circuits on
  `errDaemonResetting`: `commitAndApply` / `commitConfirmedAndApply` /
  `syncAndApply` reject **before** persisting (so a racing commit/HA-sync cannot
  re-create the just-erased `.configdb` SSOT), `executeConfirmedRollback`
  skips, `applyConfigLocked` refuses (defense-in-depth),
  `ipsecApplyForLeaseChange` refuses (so a DHCP-lease rebind cannot re-render
  the erased swanctl PSK snippet), and `actuateRouteOverlayLocked` refuses (so an
  `ip-monitoring` probe-flap sweep cannot re-render `/etc/frr/frr.conf` and
  re-materialize the erased routing-auth keys). It fail-CLOSES: a failure
  before that clean handoff (a pre-wipe step, the wipe, post-verification, or
  the clean flip) exits the reset generation and releases the gate so the box
  stays recoverable, and the handler reports the reset incomplete and does NOT
  stop the daemon. The clean handoff also latches `d.resetWipeSucceeded`
  (#12616), so a later failed retry in the same daemon lifetime stays terminal:
  it restores and resumes nothing, keeping the generation and every writer
  fence (feed history, config archive, `rescue.conf`) because the box is
  already wiped and verified; xpfd stays fenced until it exits, and the reboot
  completes the factory reset. The DHCP lease
  writers observe the generation too: the VRRP pre-seed and socket seed
  short-circuit (the pre-seed also crosses ddnsResetMu, held across the wipe),
  the async DHCP enqueue refuses, and the DHCP DNS reconcile refuses (the
  wipe clears /etc/resolv.conf, #10769). The remaining `applySem` acquirers
  stay ungated: proxy-ARP writes nft, the policy scheduler and NAT-pool alarm
  touch dataplane/in-memory state, and the host-tunables restore must run on
  shutdown — none re-render a wiped secret.
- **Cancellable apply at coarse boundaries (#2926, follow-up to #2914/#2868).**
  `applyConfigLocked(ctx, cfg)` checks `ctx.Err()` at three phase boundaries and
  returns the ctx error at the next one rather than completing the netlink + FRR
  reload + Rust control-socket sync: **C1** before the netlink reconcile phase
  (step 0), **C2** before the dataplane apply / Rust sync push (step 2), and
  **C3** before the FRR reload (step 3). The checks sit only at boundaries where
  bailing leaves a consistent, restart-recoverable state — each major
  side-effecting phase (and the RETH MAC / VIP / worker-rebind sequence between
  C2 and C3) runs to completion once started, so the apply is never interrupted
  mid-phase; on the next boot the boot-time apply re-runs the whole pipeline
  against the active config, so a skipped tail converges. The cancellation
  signal is a **dedicated daemon-stop** context (`applyCancelCtx` →
  `d.applyCancelContext`), *not* the request/commit context: a daemon stop
  aborts an in-flight commit/remediation apply (the eventengine remediation path
  that #2914 made cancellable only at the pre-semaphore wait), but a mere request
  cancellation (HTTP/gRPC client disconnect) is deliberately ignored after
  `store.Commit` — aborting a promoted commit on a still-running daemon would
  leave the store ahead of the dataplane/FRR with no automatic re-apply to
  converge. The boot / DHCP / feed applies (`applyConfig`) and the
  confirmed-rollback re-apply (`executeConfirmedRollback`) pass a non-cancellable
  `context.Background()` so they always complete.
  - **Host-authorization closeout on a post-promotion cancel (#5643 / M35).**
    The "a skipped tail converges on next boot" reasoning holds for
    FRR/IPsec/DHCP/RA/VRRP/syslog/exporters, but **not** for the nft
    host-authorization owners (`applyLo0Filter` / `applyHostInboundFilter`, the
    kernel `xpf_lo0` / `xpf_hostinbound` PRIMARY enforcement) or the OS
    login/sudo/root-SSH credential reconciles: those persist on the box
    independent of xpfd and do **not** converge while the daemon stays
    intentionally stopped. Since `store.Commit` promotes the config UPSTREAM of
    `applyConfigLocked`, **every** ctx-cancellation early-return inside it — C1
    (in `applyVRFReconcile`), C2 (before the dataplane apply), and C3 (before
    the FRR reload) — is post-promotion, and a cancel that skipped the tail would
    leave the OLD, more-permissive host authorization live for the whole stop
    window (a monotonic-revocation violation). So each of those early-returns is
    funneled through `closeoutHostAuthOnPostPromotionError(err, cfg)`, which
    runs a bounded, non-cancellable `applyHostAuthorizationCloseout(cfg)`
    against the committed config before propagating the error. Since #14356
    this is no longer cancel-only: post-promotion non-cancellation aborts
    (required protocol-gate compile errors, policy-rename ancestry refusals,
    bootstrap-exit / config-arrival naming refusals) run the same closeout,
    because `store.Commit` has already promoted the config on those paths
    too — otherwise the committed tightening stays unenforced until a later
    successful apply, and a preactivation fence installed earlier in the
    apply strands with no real table behind it. The reopened #14356 funnels
    the two earliest returns through it as well —
    `requireEarlyInputProtectionPreApply` and the
    `applyHostInboundPreNetworkdAddressFence` install failure — so literally
    every error return in `applyConfigLocked` is post-promotion-closeout
    (on the guard-refusal path the host-inbound owner re-invokes the guard
    and fails visibly in the joined error while the other owners still run).
    The closeout renders
    host-inbound without the reinject accept (fail-closed) and records
    staleness when a preactivation fence is still standing afterwards. The closeout runs the security-critical
    owners in tail order (step 9.5–13): the two nft loads, then
    `applySystemLogin` / `reconcileSudoers` / `reconcileAbsentLoginUsers` /
    `applySSHConfig`, then **`applyRootAuth`** — the sole manager of root's
    `/etc/shadow` password and `/root/.ssh/authorized_keys`, without which a
    committed root-credential revocation would stay unenforced for the stop
    window. `runShutdownSequence` drains `applySem` (bounded by
    `applyCloseoutDrainTimeout`) after `applyCancel()` so that closeout completes
    before teardown/exit.
    - **Collect-and-budget the closeout (#5874).** The five credential
      reconcilers were best-effort **voids** whose failures the closeout
      discarded — it returned only the two nft errors, so a cancel could report
      clean while a login / sudoers / absent-user / SSH / root-auth reconcile
      silently failed and the committed host-auth state never actually
      converged. They now **return** their accumulated failures
      (`reconcileUserPassword` and `deprovisionLoginUser` too, so a
      password-write / revocation failure is not re-swallowed); the closeout
      runs each owner as a named `hostAuthOwner`, records a per-owner
      `hostAuthOwnerOutcome`, and `summarizeHostAuthCloseout` joins every
      **failing OR timed-out** owner into the returned error — naming which
      owner did not reconcile — so the closeout propagates a
      fail-visible error instead of a false-clean one. The "bounded" claim is
      now an **enforced** wall-clock budget (`hostAuthCloseoutBudget`, 30s):
      `runHostAuthCloseoutOwners` runs each owner under a shared deadline in its
      own goroutine (sequentially — the M35 order is load-bearing — but bounded),
      so a wedged reconciler is reported timed-out (convergence unknown) rather
      than hanging the daemon-stop path, and owners queued after the budget is
      exhausted are reported timed-out too, never silently skipped and never
      launched concurrently with the abandoned owner. On the **normal** apply
      path (`applyTailReconciles`) the same reconcilers' returns are
      intentionally discarded (`_ =`) — next-boot convergence still covers a
      transient failure there; only the daemon-stop cancel, where next-boot
      convergence does not happen, collects and fails on them.
    - **Abandoned closeout owners are generation-fenced (#14969).**
      Since #14356 the closeout also runs on LIVE post-promotion aborts, so a
      budget-expired owner keeps running with its captured (stale) config
      after `applySem` is released. #12169 fences its credential
      *revocations*, but the two nft loads and the unfenced owner phases
      could still overwrite a later commit. The closeout runner now runs
      each owner under its launch generation (`hostAuthGeneration14969`,
      advanced by every closeout and every normal apply tail); the
      host-mutation seams refuse a superseded owner immediately before it
      mutates, so it abstains instead of installing stale state. The fence
      is checked at the syscall boundary and never gates a later commit (which must
      return while an old revocation is blocked, per #12169): a stale
      seam that passed before the newer authority began is ordered
      before it and overwritten by it. Pinned by
      `hostauth_fence_14969_test.go`.
    - **The fence covers every direct write/install seam (#15539, the
      #15219 residual).** #14969 checked the generation only at owner
      entry plus the exec seam's check-then-exec instant, so an owner
      superseded MID-OWNER could still be the last writer below its
      entry. Now every seam re-checks immediately before its syscall:
      the nft installs/deletes go through `guardedNftInstaller14969`
      (the `nftInstallerGuard14969` the #14969 docs named — since #17319
      the raw `nftInstallerImpl` backing var is privatized behind the single
      `nftInst()` accessor in `daemon_nft.go` so EVERY production nftables
      call site — including early-input barrier handoff/rearm, transit gate,
      and IPsec divert/quarantine — goes through the fence, and
      `setEarlyInputHandoffDone` / `writeMarkerLocked` re-check the
      generation before writing the durable handoff marker or flipping
      `earlyInputHandoffDone`; pinned by `hostauth_nft_guard_17319_test.go`);
      the exec seam (`runWithHostAuthExec15539` in
      `exec_timeout.go`) re-validates BEFORE the spawn, kills an
      in-flight child when a newer authority advances, and re-validates
      after it returns; the direct filesystem writes in
      `daemon_hostauth_apply.go` / `login_password.go` go through
      `guardedWriteFileDurable14969` / `guardedWriteFileAtomic14969` /
      `guardedRemove14969` / `guardedMkdirAllDurable14969` and the
      fenced claim/forget helpers (authorized_keys, sudoers grant
      write+removal, the sshd drop-in write/remove defaults, root's
      authorized_keys, provenance markers); and
      `reconcileAbsentLoginUsers` — previously unfenced — is fenced at
      entry with its key/marker revocations fenced at their seams.
      Uncaptured goroutines (the normal tail, direct reconciler tests)
      are never refused. Pinned by `hostauth_fence_15539_test.go`,
      which supersedes owners blocked INSIDE the seam/write rather
      than only before entry.
    - **Compensating (rollback) seams are fenced too (#16830,
      R3-F11-01).** #15539 fenced the direct writes but not the
      failure compensation that runs when a fenced write refuses: a
      superseded owner's `ownershipClaim.rollback()` removed the key
      provenance marker through the raw `removeProvenanceMarker`, so
      the marker a newer authority had just relied on (claimed
      pre-existing, key K2 written) was withdrawn, and the next
      marker-gated empty-key revocation left K2 installed while the
      commit succeeded; `applySSHConfig`'s deferred PAM restore
      likewise wrote/stripped common-auth through the raw
      `sshdPAMWriteFile`, removing the newer authority's faillock
      until the next apply; and the exec seam discarded a COMPLETED
      chpasswd's result for the stale sentinel, so
      `reconcileUserPassword` rolled back password/account markers
      for a mutation that may have landed. Now `rollback()` routes
      through `removeProvenanceMarkerFenced14969`, `sshdPAMWriteFile`
      is `guardedWriteFileAtomic14969` with
      `restoreSSHPAMFaillockOnRollback` seam-checked (and its
      deferred caller in `applySSHConfig` skipping stale /
      completed-superseded triggers), and `runWithHostAuthExec15539`
      returns a completed child's real output/error marked
      `errHostAuthExecCompletedSuperseded16830` — never the stale
      sentinel — while a watcher-killed child still reports stale.
      Pinned by `hostauth_stale_rollback_16830_test.go` (key-marker
      end-to-end revocation, direct rollback unit, PAM seam +
      real-apply restore, completed-exec result; each with its
      uncaptured control unchanged).
    - **Unreadable ownership inventories now reach this closeout (#6798).**
      The reconcilers above could only report failures they could SEE, and an
      ownership read that failed was invisible to them: `hasProvenanceMarker`
      collapsed every `os.ReadFile` error to the same `false` a genuine `ENOENT`
      produces, `provisionedNames` skipped an unreadable root with a bare
      `continue`, and `reconcileSudoers` discarded its `ReadDir` error outright
      (`entries, _ :=`). Each gate then read "could not tell" as "not ours,
      skip" and returned **nil**, so the closeout — whose entire job is to catch
      an unconverged host-auth state — was handed a clean result over a removed
      administrator's still-live password, `authorized_keys`, and passwordless
      sudo grant. The reads now distinguish **absent** (a determination) from
      **unreadable** (proves nothing) and return the latter, so
      `summarizeHostAuthCloseout` attributes it to the owning reconciler
      (`system-login`, `sudoers`, `absent-login-users`, `root-auth`) and the
      cancel fails visibly. The gates report **without revoking** — acting on a
      marker xpf cannot read is #6797's overclaim from the other side, and for
      root's `authorized_keys` a total lockout — and markers are **retained**, so
      the debt survives for the next apply instead of being abandoned. See
      `docs/system-login.md` §"Unreadable ownership inventories are not empty
      ones (#6798)".
  - **Early signal capture — startup is abortable (#5807).** The shutdown
    signal context is captured at the **TOP of `Run`** (`startupSignalContext`),
    BEFORE the mutating startup phases (config load + bootstrap → interface
    naming → manager init + first `applyConfig` → dataplane load/`Start`). Before
    #5807 `signal.NotifyContext` was installed only AFTER those phases, so a
    `SIGTERM` (or daemon-mode `SIGINT`) arriving DURING startup took the process
    default action — immediate kill, no deferred cleanup — leaving partially
    applied links / routes / FRR / IPsec / DHCP / HA / dataplane state with none
    of the fencing steady-state shutdown performs. The phases now run through
    `runStartupOrAbort` → `runStartupPhases`, which checks the signal context at
    each phase boundary: a signal mid-startup skips the remaining phases and runs
    the **same ordered `runShutdownSequence` teardown** for whatever was
    initialized (every teardown step nil-guards its manager, so a partial init
    tears down cleanly), then `Run` returns the non-nil abort error instead of
    proceeding into steady state. A PLAIN phase error (no signal) keeps the
    pre-#5807 path — return the error, deferred `#5308` loop stops are the
    cleanup — distinguished from a signal abort by the signal context's state,
    never the error's identity. The signal set matches the old late install
    (interactive: `SIGTERM` only, so the CLI keeps `SIGINT` for Ctrl-C; daemon:
    both). The four long-lived startup runtimes (`cluster.Start`,
    `watchClusterEvents`, `startKernelSelfRecovery`, `dp.Start`) bind to
    `d.daemonCtx` (the raw, signal-uncancelled parent), NOT the phase signal
    context — the teardown needs them live — so `initManagers` /
    `setupDataplaneAndInitialConfig` no longer take a `ctx` parameter.
  - **SIGHUP is captured and ignored (#15084).** `Run` installs
    `ignoreSIGHUP()` at the same TOP-of-Run point as the shutdown set.
    SIGHUP has no reload semantics (no `ExecReload`; changes go through
    commit), and before this capture nothing notified or ignored it, so
    the default action killed xpfd with NO `runShutdownSequence` — no
    HA fence, no `rg_active` clear, no priority-0 advert, no RA
    goodbye — and systemd scored the death clean, so the unit's
    `Restart=on-failure` never revived it: one stray
    `systemctl kill -s HUP xpfd` (or a closing controlling terminal)
    was an indefinite forwarding outage, or on HA an ungraceful
    peer-loss failover after which the node never rejoined. The
    capture is a `signal.Notify` channel (both modes, buffered 1):
    each HUP is logged ("use commit") and discarded; the daemon keeps
    forwarding. SIGHUP is deliberately kept OUT of the shutdown set
    (`daemonSignals`) — an orderly exit-0 stop would still score
    clean. As defence in depth the shipped unit
    (`test/incus/xpfd.service`, staged by `debian/rules`) now carries
    `RestartForceExitStatus=SIGHUP SIGPIPE`, so even a HUP death in a
    window the capture cannot cover (pre-`Run`, an older binary under
    the upgraded unit) is treated as a failure and restarted within
    `RestartSec`. The version drop-in (`pkg/upgrade/flip.go`) rewrites
    only `ExecStart`/`ExecStartPre`, so the directive survives cuts.
    Pinned by `sighup_15084_test.go`: the shutdown set excludes SIGHUP
    (and keeps SIGTERM/SIGINT), a real delivered HUP leaves the
    process alive, and the parsed unit forces the restart. The
    delivery cell waits until the capture has logged each HUP before
    the next kill and before releasing it (#19070): `kill(2)` returns
    before the signal is handled, since the kernel may hand a
    process-directed signal to another (parked) thread, and a release
    that won that race let the late HUP kill the whole test binary
    mid-run (10 of 23 full pkg/daemon runs). The same window exists
    when `Run` returns and its deferred `stopSIGHUP()` runs, but the
    process exits right after, so a HUP landing there only changes the
    exit status of a daemon that is already stopping. The delivery cell
    itself runs in a re-executed child, so a regression there kills the
    child and fails the cell by name rather than the whole test binary.
    The re-exec is the real protection. Two more cells back it:
    `TestSIGHUPCaptureReleasedOnlyAfterDelivery19070` pins the HELPER
    (200 rounds in a child; a helper that releases before observing fails
    at round 1), and `TestNoInProcessSelfSignal19070` is a source
    tripwire for a few spellings only. It scans function-declaration
    bodies in this package's `*_test.go` files and checks: direct calls
    to `syscall`/`unix` `Kill`/`Tgkill` whose pid is a `Getpid()` call,
    an identifier assigned (`:=`/`=`) from one in the same function, or
    the literal `0`; and `.Signal` on an `os.FindProcess(<such a pid>)`
    result held in an identifier or called directly. Each must sit in
    the helper, a listed child body, or a gated branch: an `if` whose
    whole condition (parentheses aside) is `os.Getenv(X) == "1"` or has
    it as a top-level `&&` conjunct; a negated or `||` condition does not
    count. Calls to the helper and to the child bodies must be gated, and
    the #15084 cell must still call the helper. The four `Kill`/`Tgkill`
    functions and the helper referenced as a value are rejected
    everywhere, even in a gated branch. Known forms it does NOT check: a
    pid from a declaration (`var pid = os.Getpid()`), a conversion
    (`Kill(int(os.Getpid()), ...)`), a package-level function literal
    (`var f = func() { ... }`), import aliases of `syscall`/`unix`/`os`,
    a bound method value (`p.Signal`), other dataflow, and a child
    process that signals its parent. The fixture rows in
    `TestSelfSignalPinCatchesTheEscapes19070` list what it does catch.
  - **Second shutdown signal during the shutdown sequence is absorbed
    (#16801).** `runShutdownSequence` called the signal context's
    `stop()` before `wg.Wait()` and the fail-closed block;
    `signal.Stop` restores the default disposition, so a second
    `SIGTERM`/`SIGINT` in that window (a deliberate
    `systemctl kill xpfd` / `kill <pid>` from root during a slow
    stop) killed xpfd before `markDataplaneNotArmed` closed kernel
    transit, before `rg_active` was cleared and (HA) before Kea
    stopped — the #10643/#6787 fail-open hazard. The sequence now
    installs `guardShutdownSignals()` (a buffered `signal.Notify`
    sink over `daemonSignals`, logging "shutdown already in
    progress") BEFORE `stop()` and releases it on return, so
    `SIGKILL` (`TimeoutStopSec`) remains the only hard stop.
    Interactive mode's guard is `SIGTERM`-only, leaving `SIGINT`
    with the CLI. Pinned by `shutdown_second_signal_16801_test.go`:
    a re-executed child drives the real `runShutdownSequence` with
    a blocked `wg`, delivers a second `SIGTERM`+`SIGINT` during
    `wg.Wait`, and must still print `completed-fail-closed=true`
    (SIGHUP control unchanged); a second child proves the released
    guard restores the default disposition, by dying of the
    post-release `SIGTERM` itself. Both children observe rather than
    sleep (#19087): after each self-signal they wait until the capture
    or the guard has logged it (`sighupIgnoredWarning`,
    `shutdownSignalAbsorbedWarning`, counted by message), and the
    second `SIGTERM`/`SIGINT` is sent only once the sequence has
    called the `stop()` it was handed (observed through a wrapper), not
    after a fixed sleep. At the parent's 60 s deadline the parent logs
    the child's `/proc` state (scheduler state, CPU time, `SigCgt`,
    wait channel) with the runner's load, CPU pressure, steal ticks and
    the share of CPU ticks the runner accounted over the child's life
    (far below 100% means the VM was paused, e.g. by a gate cell, while
    its clock kept running), then sends `SIGQUIT`, so a stalled child
    leaves its goroutine stacks or the reason it never ran instead of
    empty output.
  - **Wiring (the part that makes this actually fire on `systemctl stop`).**
    `applyCancelCtx` deliberately does **not** return `d.daemonCtx`. In
    production `cmd/xpfd` passes `context.Background()` into `Run`, and that
    `context.Background()` is what `d.daemonCtx` holds — it is never cancelled
    (the signal-cancellable context is a *local* `ctx` captured at the TOP of
    `Run` by `startupSignalContext` → `signal.NotifyContext`, #5807). Returning
    `d.daemonCtx` would make C1/C2/C3 dead code on a real stop. Instead `Run`
    creates `d.applyCancelContext` as a **child of the SIGTERM/SIGINT signal
    context**, so a real `systemctl stop xpfd` cancels it, and the
    next coarse boundary observes `ctx.Err() != nil` and bails. `d.daemonCtx`
    stays the (uncancelled) parent of the long-lived background goroutines —
    flow-export/IPFIX relays, RPM probe-pin retry, the policy scheduler, cluster
    comms, and the `dp.Start` dataplane runtime. Those are torn down
    **explicitly** in the shutdown sequence, and the orderly teardown
    (`logFinalStats` through `dp.Telemetry`, the HA `rg_active` clear through
    `dp.HA()`, `dp.Teardown`) still needs the dataplane runtime live while it
    runs — which is why the apply-abort signal is isolated from `d.daemonCtx`
    rather than cancelling it. `Run` cancels `d.applyCancelContext` at the very
    start of the shutdown sequence (before the explicit subsystem teardown), and
    the teardown itself performs no `applyConfigLocked`, so the cancel aborts
    only a genuinely in-flight commit/remediation apply, never the shutdown's own
    cleanup.
  - **Cancel + join the two daemonCtx-bound loops BEFORE dependent teardown
    (#5308).** Because `d.daemonCtx` is never cancelled and neither the policy
    scheduler nor the RPM probe-pin retry loop binds to the run `WaitGroup`,
    `stop()` + `wg.Wait()` does not stop them. The shutdown sequence therefore
    calls `stopPolicySchedulerLoop()` + `stopPinRetryLoop()` immediately after
    `wg.Wait()` and BEFORE the subsystems they call into are torn down: the
    scheduler republishes schedule state through the dataplane runtime
    (`UpdatePolicyScheduleStateWithLatch`, closed by `dp.Close`/`dp.Teardown`), and the
    pin-retry loop runs routing-pin syscalls through the routing/FRR manager
    (stopped by `frr.Stop`/routing teardown). Each helper cancels its loop's
    context (the scheduler's `schedulerCancel`; a cancellable child of
    `d.daemonCtx` for pin-retry — it no longer binds `context.Background()`) and
    joins the goroutine on a `WaitGroup` (`schedulerWg`/`pinRetryWg`). The
    cancel is taken under the loop's own lock (`applySem` / `rpmMu`) but that
    lock is RELEASED before the join — an in-flight tick blocked on that same
    lock (`publishPolicyScheduleState` on `applySem`; `probePinRetryLoop` on
    `rpmMu`) must be able to finish so the goroutine can observe `ctx.Done()`.
    A `schedulerStopped`/`pinRetryStopped` latch prevents a late reconcile from
    starting a new generation after the join (which would race the `Wait`).
    Both helpers are idempotent / nil-safe and are ALSO registered as `defer`s
    in `Run`, so an early-error return (or an embedded library caller whose ctx
    cancels) that never reaches the shutdown sequence still cancels + joins both
    loops instead of leaking them.
    Carrier-only loss is not pin drift: the kernel may skip DEAD|LINKDOWN
    routes for lookup when `ignore_routes_with_linkdown=1`, but RPM sockets
    remain confined to the configured egress with `SO_BINDTODEVICE`, so loss
    must reach the successive-loss threshold instead of an `ErrProbeSetup` hold.
  - **Two MORE background loops are cancelled + joined the same way (#5523
    C179-093):** the session-aggregation flush goroutine (`applyAggregator` →
    `agg.Run`, which binds to `context.Background()` and was previously cancelled
    only on a config replace/disable — never at shutdown, so its `#5313`
    `ctx.Done` final flush was skipped and up to a full ~5 min window of
    `SESSION_CLOSE` counters was dropped on every stop) and the IPsec
    DHCP-rebind retry loop (`ipsecRebindRetryLoop`, which bound directly to
    `d.daemonCtx` so a 30s rebind tick could run a `swanctl` reapply while
    teardown was in flight). `stopAggregator()` / `stopIPsecRebindLoop()` run
    immediately after `stopPinRetryLoop()` — the aggregator BEFORE the
    flow/feeds/event teardown so its final flush still has a live
    `SetLogFunc → er.ForwardLogMsg` path, the rebind loop BEFORE FRR/IPsec
    teardown. Each mirrors the #5308 shape: a cancellable child of
    `d.daemonCtx` (rebind loop) or the existing `aggCancel` (aggregator), a
    `WaitGroup` join (`aggWg` / `ipsecRebindWg`), the lock (`aggReconMu` /
    `ipsecRebindMu`) released before the join, an `aggStopped` /
    `ipsecRebindStopped` latch against a late restart, and a matching `defer` in
    `Run`. Other still-`daemonCtx`-bound goroutines (VRRP/cluster/fabric HA
    watchers) are intentionally left for a separate HA-scoped change.
  - **BOTH shutdown joins are BOUNDED because both can block on a
    context-insensitive downstream before the HA takeover fence (#6395 / #6397).**
    `stopAggregator()` and `stopIPsecRebindLoop()` both run in
    `runShutdownSequence` BEFORE the fence, so a plain `WaitGroup.Wait()` on
    either could push the whole stop past the systemd 20s `TimeoutStopSec` and get
    the process SIGKILLed before the peer takeover fence runs.
    - **The aggregator join is bounded by `aggregatorFlushJoinTimeout` (3s,
      #6395).** The `#5313` final flush forwards the pending report SYNCHRONOUSLY
      through the syslog client (`logFn → er.ForwardLogMsg`), and a stream-syslog
      sink allows up to `defaultWriteTimeout` (~4s) PER line — a stalled or
      unreachable collector could block `aggWg.Wait()` for many seconds.
    - **The IPsec DHCP-rebind join is bounded by `ipsecRebindJoinTimeout` (3s,
      #6397).** The loop's `cancel` IS observed at its `ctx.Done` / ticker select
      and at `applySem.Acquire(ctx, …)` — but NOT inside a `swanctl` apply already
      in flight. `tryIPsecRebindRetry`'s re-render+reload shells out under
      `context.WithTimeout(context.Background(), swanctlTimeout=15s)`
      (`pkg/ipsec/manager.go` `runSwanctl`) — a BACKGROUND context the loop's
      cancel does not interrupt — plus a 5s `WaitDelay`, so a rebind that is
      MID-APPLY when shutdown fires blocks a plain `ipsecRebindWg.Wait()` for up
      to ~20s. (The earlier "left unbounded on purpose / same safe shape as the
      #5308 pin/scheduler joins" note was WRONG: those loops do no
      background-context shell-out on cancel; this one does.)

    Each `stop*` therefore joins on a `done` channel with a `time.After(<budget>)`
    fallback: the happy path returns in microseconds (aggregator flush completes
    in ms; the rebind loop is normally parked on its ticker / `ctx.Done`, not
    mid-apply), and on a stalled downstream we log a warning and PROCEED to
    teardown — the aggregator drops the partial report, the rebind loop leaves its
    in-flight `swanctl` shell-out to finish in the background as the process exits.
    A missed fence is worse than either.
  - **The RG-state reconcile safety-net loop IS run-`WaitGroup`-registered so
    `wg.Wait()` joins it BEFORE HA ownership relinquish (#5681 / M23).**
    `reconcileRGStateLoop` (the periodic safety net that corrects `rg_active` /
    blackhole-route drift) binds the run/signal `ctx`, so it belongs on the run
    `WaitGroup` — not the daemonCtx cancel+join path above. `Run` launches it
    through `startReconcileRGStateLoop(ctx, &wg)`, which does the
    `wg.Add(1)`/`defer wg.Done()` wrap exactly like the sibling DDNS/proxy-ARP/
    Surface-A reconcile loops. This is load-bearing: `wg.Wait()` runs BEFORE the
    HA ownership-relinquish steps (the `rg_active` clear, shared-identity RA
    sender stop, direct-mode VIP removal, VRRP `Stop`), so a reconcile pass that
    was in flight (or a tick that just passed the `ctx.Done()` select) COMPLETES
    before ownership cleanup begins. As a bare `go` goroutine it was unjoined:
    `stop()` cancelled its ctx but a late pass could re-enable forwarding /
    re-add VIPs AFTER `wg.Wait()` returned — during ownership cleanup — and
    re-assert mastership, opening a transient dual-master / blackhole window on
    planned shutdown or failover. Quiescing it early removes no needed shutdown
    behavior: the VRRP BACKUP transition during shutdown is driven by
    `watchVRRPEvents` (deliberately on `context.Background()`), not this loop.
- FRR reload runs with a 15 s context timeout to keep `systemctl reload
  frr` from hanging. The systemd unit has `TimeoutStopSec=20` as a safety
  net.
- HA fail-closed shutdown clears `rg_active` and watchdog state through the
  runtime HA controller under one daemon-owned deadline. Controller
  implementations may have their own RPC deadlines, but daemon shutdown does
  not wait past the outer deadline for those calls to return.
  **Netlink installer migration (#6387, COMPLETE).** PR-2 added an ADDITIVE
  `pkg/nftables` netlink `Installer` (no `nft` binary) that renders the
  host-inbound / lo0 / fence rulesets to match the `build*Payload` text after
  representation-only normalization. A non-skippable kernel ruleset-parity CI
  (`daemon_nft_netlink_parity_test.go`) diffs the oracle `nft -f -` dump
  vs the netlink dump in a private netns. **PR-3 (the CUTOVER) is done:**
  production now installs and tears down every host-inbound / lo0 /
  cold-boot-fence / gap-fence table through the netlink `nftInst()` seam
  (wrapping `nftInstallerImpl` in `daemon_nft_netlink.go` / `daemon_nft.go`), so a node needs only the kernel `nf_tables`
  MODULE — never the `nft` BINARY (the #6387 fw1 config-sync trap). The
  daemon dpuserspace views / junos-host programs / lo0 terms are copied into
  the `pkg/nftables` input specs by the promoted converters (`toNft*` in
  `daemon_nft_netlink.go`). The 14+ fail-closed regression tests inject an
  install/teardown failure through the single `fakeNftInstaller` seam
  (replacing the pre-PR-3 `nftApplyPayload` / `nftDeleteTable` stubs); a
  netlink install failure still returns its error into the `errors.Join`
  fail-closed tail (invariant H7), a failed teardown still keeps
  `hostInboundEnforced` (#5790), and the cold-boot / coverage-gap fences still
  install fail-closed (#5644/#5789).

  **T1 proves rendering only for shared derivations (#17324 / R4-Q30-03).**
  Where the text oracle (`daemon_nft.go`, `daemon_nft_term_lower.go`,
  `host_inbound_ingress_9637.go`, `host_inbound_reinject_9637.go`) calls a
  shared `pkg/nftables` derivation helper — or feeds it through the shared
  `toNftViews` converter (`daemon_nft_netlink.go`) — a bare oracle-vs-netlink
  diff is common-mode and proves **rendering parity only**, NOT semantic
  independence. The exact allowlist of shared helpers (naming formatters plus
  the 8 reviewed derivations below) is enforced across all text-oracle files
  and the intra-package oracle call graph by AST census
  (`TestOracleSharesOnlyAllowlistedDerivations` in
  `daemon_nft_oracle_census_test.go`), which also verifies bidirectional sync
  with this table. Every reviewed shared derivation is pinned independently from
  `*config.Config` / spec inputs (never calling the helper to compute expected
  rules) on BOTH sides:

  | Shared symbol (oracle call site) | Why it is shared | Independent semantic proof (not calling the helper) |
  |---|---|---|
  | `toNftViews` (`daemon_nft.go`, `host_inbound_ingress_9637.go` → stale-reply, flood-screen & WG-ingress calls) | Feeds `pkg/nftables` view-shaped helpers without duplicating the view struct across packages | `TestHostInboundFloodScreenPropertyFromConfig` + `TestHostInboundStaleReplyGuardPropertyFromConfig` + `TestHostInboundWGIngressPropertyFromConfig` (`daemon_nft_oracle_property_test.go`) and `TestNftNetlinkParity/property_*_from_config` (`daemon_nft_netlink_parity_test.go`) derive expectations directly from `*config.Config` / input views |
  | `xnft.HostInboundStaleReplyGuardRules` (`daemon_nft.go`, steady-state & gap fence) | Single catalog-to-rule derivation shared with the #5566/#9506 conntrack flush matchers (`pkg/nftables/stale_reply_catalog.go`) | `TestHostInboundStaleReplyGuardPropertyFromConfig` (`daemon_nft_oracle_property_test.go`), `TestNftNetlinkParity/property_host_inbound_flood_screens_and_stale_reply_from_config` + `property_fence_stale_reply_from_config` (`daemon_nft_netlink_parity_test.go`), `TestNetlinkHostInboundStaleReplyGuardProperty` (`pkg/nftables/oracle_shared_derivation_property_test.go`) |
  | `xnft.HostInboundStaleReplyFenceRules` (`daemon_nft.go`, cold-boot fence) | Shares the all-services-denied catalog derivation with `pkg/nftables/stale_reply_catalog.go` | `TestHostInboundStaleReplyGuardPropertyFromConfig` (`daemon_nft_oracle_property_test.go`), `TestNftNetlinkParity/property_fence_stale_reply_from_config` (`daemon_nft_netlink_parity_test.go`), `TestNetlinkHostInboundStaleReplyGuardProperty` (`pkg/nftables/oracle_shared_derivation_property_test.go`) |
  | `xnft.HostInboundScreenFloodRules` (`daemon_nft.go`) | Single per-zone/per-family threshold coalescing and 8× aggregate ceiling (`pkg/nftables/host_inbound_screens.go`) | `TestHostInboundFloodScreenPropertyFromConfig` (`daemon_nft_oracle_property_test.go`), `TestNftNetlinkParity/property_host_inbound_flood_screens_and_stale_reply_from_config` (`daemon_nft_netlink_parity_test.go`), `TestNetlinkHostInboundFloodScreenProperty` (`pkg/nftables/oracle_shared_derivation_property_test.go`) |
  | `xnft.HostInboundWGIngressByZone` (`host_inbound_ingress_9637.go`) | Single per-zone direct and VRF master/slave WireGuard ingress scope coalescing (`pkg/nftables/netlink_hostinbound_ingress_9637.go`) | `TestHostInboundWGIngressPropertyFromConfig` (`daemon_nft_oracle_property_test.go`), `TestNftNetlinkParity/property_wg_zone_ingress_from_config` (`daemon_nft_netlink_parity_test.go`), `TestNetlinkHostInboundWGIngressProperty` (`pkg/nftables/oracle_shared_derivation_property_test.go`) |
  | `xnft.CanonicalHostInputFenceOverlay` (`daemon_nft.go`) | Canonical master/slave sorting and deduplication shared with overlay readback (`pkg/nftables/netlink_spec.go`) | `TestHostInputFenceOverlayCanonicalProperty` (`daemon_nft_oracle_property_test.go`), `TestNftNetlinkParity/property_host_input_fence_overlay_canonical` (`daemon_nft_netlink_parity_test.go`), `TestNetlinkHostInputFenceOverlayCanonicalProperty` (`pkg/nftables/oracle_shared_derivation_property_test.go`) |
  | `xnft.Lo0NeedsPortProtocolFallback`, `xnft.Lo0TermComparesPort`, `xnft.Lo0PortFallbackProtocols` (`daemon_nft_term_lower.go`) | Single predicate and `[tcp, udp]` numeric fallback SSOT (`pkg/nftables/lo0_port_fallback_9953.go`); nft text rendering (`lo0PortFallbackL4ProtoExpr`) lives in `daemon_nft_term_lower.go` beside its sole oracle consumer | `TestLo0PortFallbackPropertyFromConfig` (`daemon_nft_oracle_property_test.go`), `TestNftNetlinkParity/property_lo0_port_fallback_from_config` (`daemon_nft_netlink_parity_test.go`), `lo0_th_port_l4proto_guard_9953_test.go`, `pkg/nftables/lo0_th_port_l4proto_guard_9953_test.go` |

  **#7181 — the APPLIED state is now exported.** Until #7181 the observed-state
  machine never left this package: `hostInboundEnforced` had no exported
  accessor and no reader outside `daemon_nft.go`, so every operator-facing zone
  projection rendered DESIRED config with no way to say whether a kernel table
  was enforcing it. `codex-review-182:4394` put it as "on a cold-boot #5644
  failure, diagnostics can report default-deny while no table exists".

  `Daemon.HostInboundApplied()` (`host_inbound_applied_7181.go`) exports it, and
  it is deliberately NOT a bool. `hostInboundEnforced` is STICKY-TRUE — a failed
  render does not clear it, because the retained generation may still be
  protecting; only a successful teardown clears it — so it cannot separate the
  two states an operator most needs separated:

  | state | meaning |
  |---|---|
  | `not-established` | nothing has ever published a host-inbound DROP; a configured default-deny is NOT in force |
  | `current` | the most recent real render succeeded |
  | `stale` | a later render FAILED; the retained generation covers only what it covered when it loaded, and an address that appeared since may be covered only by the #5789 additive gap fence, or not at all |

  The `stale` row is not hypothetical — the day-2 branch above exists to handle
  exactly it. Rendering it as `current` is the confidently-wrong answer #5719
  refused to ship on the counter side.

  Carried by the single presentation-free `pkg/hostinbound.Applied` snapshot
  (aliased as `HostInboundAppliedState` in `host_inbound_applied_7181.go`) —
  generation counter (successful real installs only), last-apply-failed flag
  with its timestamp, gap-fence-active marker, and retained early-input barrier
  state, all written on the same `applySem`-serialized paths as the latch.
  Wired directly to `Daemon.HostInboundApplied` across all five zone surfaces
  (#7181/#17323): REST (`ZoneInfo.host_inbound_applied`), gRPC structured
  `GetZones` (rendered by remote `show security zones`), gRPC `ShowText`
  `zones-detail`, and console `show security zones [detail]` (via
  `shell.SetHostInboundAppliedFn` in `daemon_run.go`; console RA status is
  similarly wired via `shell.SetRAManager`). Completeness of `grpcapi.Config`
  and `*cli.CLI` frontend wiring is enforced by
  `frontend_wiring_census_test.go` (`grpcServerConfig` in
  `daemon_run_servers.go` and `(*Daemon).Run` in `daemon_run.go`). **An
  unwired callback renders NOTHING rather
  than "not enforced"** — absence claims nothing, the same contract
  `PerZoneCountersAvailable` uses. When the netlink install fails because the
  kernel `nf_tables` subsystem is UNAVAILABLE, the returned error is tagged
  `xnft.ErrNFTablesUnavailable` (a one-time distinct operator log +
  Config-Sync `CF` monitor-failure reason, §12.5) without ever downgrading
  fail-closed. The `nftApplyPayload` / `nftDeleteTable` package vars and the
  `build*Payload` text builders are RETAINED as the parity-CI ORACLE (and the
  `TestNftDeleteTable*IdempotentAddDelete` payload-shape tests) — do NOT delete
  them while the parity CI depends on them; production no longer calls them.

- **A narrowing token that will not resolve must never be DROPPED from an
  lo0 term (#6806).** Both lo0 renderers — the netlink builder
  (`pkg/nftables/netlink_lo0.go`) and the `buildLo0FilterPayload` text
  oracle below — used to resolve `from protocol` and `from icmp-type` /
  `icmp-code` per token and skip the ones that failed. An ALL-unresolvable
  list emptied the slice, the `len(...) > 0` guard emitted no predicate, and
  the term matched every protocol / every ICMP type in its scope; a
  PARTIALLY-unresolvable list built the rule from a narrowed subset, so a
  `discard` term stopped denying what it could not resolve. Both now fail
  closed: the netlink builder errors the plan, and the oracle keeps the raw
  token so `nft -f -` rejects the ruleset — the posture ports/DSCP (#6405)
  and addresses (#6512) already had.

  Two things about this are easy to get wrong on the next pass:

  - **The two dimensions arrive by different channels.** Protocol reaches
    the builder as a RAW string, so the builder detects it. ICMP reaches it
    already RESOLVED to `[]int`, so an unresolvable token leaves NO trace
    and needs the `ICMPTypeUnrepresentable` / `ICMPCodeUnrepresentable`
    markers carried by `toNftLo0Term`. A fix that only hardened the
    resolver would have closed protocol and left ICMP wide open.
  - **Renderer AGREEMENT is not the property to test.** Before the fix both
    renderers dropped the token, so they agreed perfectly while both were
    fail-open — an equality/parity check between them could never have
    caught this, and the T1 parity CI did not. What must hold is that
    neither mirror loses the refusal evidence at its own boundary.

  Reachable only from the tolerant load / peer-sync / mixed-version paths
  (#1960) — strict commit rejects these tokens — which is exactly where the
  userspace mirror hands the raw token to the Rust filter compiler and it
  refuses the whole snapshot. A kernel term that widens while userspace
  refuses the same filter is a mode-dependent fail-open.

- **A port comparison with no protocol predicate reads a port out of a
  header that has none (#9953).** `th sport` / `th dport` load two bytes at
  an offset into whatever the kernel calls the transport header and compare
  them to a port number. The load is unconditional — nothing in the rule
  establishes that the packet is TCP or UDP — and the `xpf_lo0` input chain
  carries no `iif` predicate, so every packet arriving at the kernel input
  hook is evaluated against every term.

  The host-bound set reaching that hook is **not** "TCP and UDP to the
  firewall". The AF_XDP shim's local-destination arm hands host-bound
  traffic to the kernel on every bound interface keyed on the DESTINATION
  being local and NOT on protocol, so SCTP, GRE and ICMP to a
  firewall-local address take that arm exactly as TCP and UDP do; and the
  configured lifelines (`fxp0` and explicitly configured chassis-cluster
  control/fabric interfaces, including `fabric-options member-interfaces`) are
  never AF_XDP-bound and are served on the kernel path unconditionally. So an operator's
  `destination-port 22` term is evaluated against a GRE or ICMP packet,
  reading two arbitrary header bytes as a port — an `accept` term fails
  OPEN when they happen to match, a `discard` term drops traffic the
  operator never named.

  Both renderers now emit `meta l4proto { tcp, udp }` alongside a port
  match that carries no protocol predicate, from one SSOT
  (`pkg/nftables/lo0_port_fallback_9953.go`) so they agree by construction.
  Three scope rules, each of which is a fail-open if inverted:

  - it keys on the EMITTED protocol predicate being empty, not on
    `len(term.Protocols)`. An unresolvable token is kept verbatim by #6806
    precisely so the load is rejected; supplying a fallback there would
    replace a deliberate fail-closed with a rule that loads and matches;
  - a term carrying an `icmp-type` / `icmp-code` is left alone — the ICMP
    lowering already supplies the protocol dependency, and adding
    `{tcp, udp}` on top makes the rule match NOTHING, which for a `discard`
    term means it stops dropping what it was written to drop;
  - a term with no port comparison is not touched at all, or a `discard`
    written to stop GRE would stop only tcp/udp.

  **This is the second instance of the bullet above, and it proves the
  point.** Both renderers emitted the bare port match identically, so they
  agreed perfectly while both were wrong, and the T1 parity CI passed
  throughout — its fixture even contains the exact shape (`range-drop`
  carries ports with no protocol, `reject-term` carries ports with ICMP
  types). Parity is worth having: it is what now shows the fix renders
  bit-identically on both paths, including the ICMP exclusion. But it could
  not have found the defect, because a defect present in both mirrors is
  invisible to a comparison between them.

- lo0 input filters (`interfaces lo0 unit 0 family inet[6] filter input
  <name>`) lock down host-bound/control-plane traffic via an nftables table
  `inet xpf_lo0`. `daemon_nft.go:applyLo0Filter` installs the table via the
  netlink `nftInst()` (`toNftLo0Spec` → `InstallLo0`) since #6387 PR-3; the
  `buildLo0FilterPayload` text below is now the parity-CI ORACLE (the netlink
  build is proven bit-equivalent to it), not the production path. nft parses an
  `-f -` payload **atomically** — a syntax error on any
  line rejects the ENTIRE payload (the kernel keeps the PREVIOUS table
  untouched, not a half-applied ruleset). The payload MUST therefore reset the
  prior table with the valid atomic idiom: `table inet xpf_lo0`
  (create-if-absent, no body — idempotent) + `flush table inet xpf_lo0` + the
  redefined table. Do NOT use `flush ruleset inet xpf_lo0`: `flush ruleset`
  takes at most an OPTIONAL family (`flush ruleset [<family>]`), never a table
  name — appending one is an nft parse error that silently dropped the whole
  filter (#2069). `TestLo0FilterPayloadNftParses` parse-checks the real payload
  with `nft -c -f -` when nft is on PATH.
  **Distinct hook-input priority (#3364):** `xpf_lo0` registers `type filter
  hook input priority 0` (`nftLo0FilterPriority`) and `xpf_hostinbound`
  registers the same hook at `priority 10` (`nftHostInboundPriority`). Two base
  chains on the SAME hook at an IDENTICAL priority have implementation-defined
  inter-chain evaluation order, so which chain's reject/log/counter fires for a
  packet both match would be order-dependent (a `drop` stays terminal regardless,
  so this was never a permit bypass — only an observability/determinism gap). The
  spread makes `xpf_lo0` evaluate STRICTLY BEFORE `xpf_hostinbound`: the lo0.0
  input filter is the operator's explicit, named, RE-wide control-plane firewall
  (authoritative accept/reject/discard verdicts), so it takes observable
  precedence over the coarser zone host-inbound default-deny backstop — the Junos
  lo0-filter-then-zone ordering. `nft_chain_priority_test.go`
  (`TestNftLocalDeliveryChainsDistinctPriority` /
  `TestNftLocalDeliveryPriorityConstantsOrdered`) pins
  `nftLo0FilterPriority < nftHostInboundPriority` and goes RED if the two are
  equalized.
  **Ordered internal-traffic and VRF-local exemptions (#18728/#18729/#18786):**
  Immediately after the `#16841` zero-hop-limit DROP and strictly BEFORE the
  first operator lo0 filter term, `buildLo0FilterPayload` and
  `buildLo0FilterNetlink` emit an ordered exemption covering:
  (1) loopback (`iifname "lo"` — gRPC 127.0.0.1:50051, REST 127.0.0.1:8080, FRR
  IPC), cluster control-link interface(s) (`em0`, etc.), and fabric
  interface(s) (`config.Lo0ImplicitDiscardExemptNetdevs`, validated fail-closed
  against `config.Lo0ImplicitDiscardRequiredNetdevs`), emitting both
  `iifname { lo, <control>, <fabric> } accept` (loopback, non-VRF links, and
  `#16861` IPv6 NDISC on VRF slaves) and `iifname {VRF masters} meta sdifname {
  <control>, <fabric> } accept` (VRF-enslaved control/fabric links);
  (2) locally generated VRF self-traffic ahead of both explicit `deny-all`
  terms and the `#18728` implicit final discard: IPv4 via `meta nfproto ipv4
  iifname {VRF masters} meta sdifname {VRF masters} accept`, and IPv6 via the
  `#18786` `chain output` reserved mark bit (`Lo0VRFLocalMarkBit = 0x80000000`,
  guarded by `meta mark 0x00000000` so pre-marked sockets such as exact-match
  RPM fwmark pins stay untouched) matched by `meta nfproto ipv6 iifname {VRF masters} meta mark & 0x80000000 == 0x80000000
  accept` so wire-spoofed own-source IPv6 stays dropped. `fxp0` and zone data
  ports are never exempt and remain governed by all operator lo0 terms. `show
  firewall` (`pkg/firewallshow.WriteLo0InternalExemption`) renders the
  exemption ahead of the terms on all surfaces (CLI, gRPC, REST).
  **Fail-closed (#3392, mirroring host-inbound #3333):** `applyLo0Filter`
  RETURNS the apply/teardown error instead of swallowing it at WARN, and
  `applyConfigLocked` joins it (`lo0Err`) into the commit result alongside
  `networkdErr`/`dhcpServerErr`/`hostInboundErr`, so a committed lo0 filter that
  did not reach the kernel reports commit FAILURE rather than silent success.
  The teardown (no filter bound) calls the netlink `nftInst().DeleteTable`
  (#6387 PR-3), which lists-then-deletes: the benign absent-table case is a
  no-op (nil), while a genuine teardown failure (stale filter left in the
  kernel) still surfaces fail-closed. Boot / DHCP
  re-applies go through `applyConfig`, which only LOGS the error, so a transient
  nft failure cannot brick startup; the next clean commit re-renders. Tests:
  `lo0_filter_test.go` (apply/teardown failure-surfaced fail-on-revert,
  success-no-error, idempotent add+delete teardown) and
  `daemon_apply_runtime_test.go:TestApplyConfigLockedSurfacesLo0Failure` (the
  commit-level `errors.Join` wiring proof).
  **Interface-reconcile fail-closed (#5310, mirroring #3333/#3392):**
  `applyInterfaceReconcile` (tunnels / xfrmi / fabric bonds / legacy-reth
  cleanup) was VOID and swallowed every sub-stage failure at WARN, and the tail
  commit-error join EXCLUDED the whole stage — so a commit that added a
  route-based IPsec VPN whose xfrmi `LinkAdd` failed (`xfrmManager.Apply`
  returned `nil` unconditionally) reported SUCCESS while the interface, and the
  route-based IPs bound to it, carried no traffic (cross-module false
  convergence). It now RETURNS an `errors.Join` of its sub-stage failures;
  `applyConfigLocked` captures it (`ifaceErr`) and threads it into the tail
  `errors.Join(networkdErr, applyErr, dhcpServerErr, hostInboundErr, lo0Err,
  ipsecErr, ifaceErr)` (`applyErr` = the #5679 ordinary dataplane-apply
  failure, below), so a genuine reconcile failure fails the commit closed. The
  underlying managers keep their idempotency (`xfrmManager.Apply` adopts an
  already-exists link and treats an already-gone delete as success #4901/#5261;
  `bondManager` #4823/#5119), so a benign re-apply still returns `nil` — this is
  purely surfacing GENUINE failures. All later reconcile steps still run (the
  error is deferred to the tail, fail-closed but complete). Tests:
  `apply_interface_reconcile_failclosed_5310_test.go` (direct
  applyInterfaceReconcile xfrmi/bond failure-surfaced + idempotent-no-error, and
  the `applyTailReconciles` commit-join wiring proof) plus
  `pkg/routing/xfrm_apply_failclosed_5310_test.go` (the routing-side
  `xfrmManager.Apply` returns-error / tolerates-already-exists half).
  **Ordinary dataplane-apply fail-closed (#5679, mirroring the above):** the
  main config-apply's full dataplane push (`applyDataplaneAndHACore` →
  the runtime dataplane's `ApplyConfig`) split its error into two classes but ACTED on only one.
  A required-protocol-gate error (`compileErrorMustAbortApply`) DISARMS the
  dataplane and returns early (terminal `err`, commit fails, peer sync skipped).
  But an ORDINARY (non-abort) apply failure — a control-socket / helper hiccup
  that leaves the OLD compiled policy live and forwarding — only called
  `recordCompileFailure` (for `/health`) and then FELL THROUGH: `applyConfigLocked`
  returned `nil` and the commit reported SUCCESS while `store.Commit` had already
  promoted the NEW config, so a tightening commit (e.g. a new deny) looked applied
  while the looser old policy was still on the wire — a fail-open-to-stale on the
  main config path (the config-commit analog of the feeds publication-debt bug
  #5646/#5667). The fix captures that ordinary failure as a DEFERRED commit error
  (`applyErr`, the `Phase.Dataplane` field of `applyDataplaneAndHACore`'s
  `applyCoreResult` — #16170) threaded into the tail `errors.Join`, so the
  commit reports FAILURE while the rest of the reconciles still run
  (fail-closed but complete, exactly like `networkdErr` / `ifaceErr`). It is
  NOT demoted to abort: the dataplane stays armed with the old
  config, so `applyErrSkipsPeerSync` still returns `false` and the standby
  converges (#4034); and because the applied identity never advanced, the feed
  onUpdate retry (`applyConfigResult`, #5646) and any identical re-commit
  re-apply and self-heal a transient error. Tests:
  `apply_failure_failclosed_5679_test.go` (ordinary-apply-fails-commit +
  wraps-injected + does-not-skip-peer-sync fail-on-revert, plus the abort-class
  still-early-returns + still-skips-peer-sync guard against over-reach).
  **Route-leak snapshot reconcile fail-closed (#5696, a #5642 residual):**
  `reconcileRouteLeakSnapshot` republishes the routes-only userspace snapshot after
  `applyRoutingRules` reconciles the kernel ip-rule table on a rib-group / next-table
  transition, so the userspace FIB does not keep a deleted-VRF inter-VRF leak that
  the earlier full apply published from the PRE-reconcile rules (#5642). But it was
  VOID and swallowed BOTH its failure legs at WARN — a transient
  `PublishRouteOverlaySnapshot` failure OR a `BumpFIBGeneration` failure only logged
  and returned, so the commit reported SUCCESS while the userspace FIB retained the
  exact stale leak #5642 removed. Unlike the ip-monitoring actuator (`daemon_ipmon.go`,
  #3757 dirty-retry), this commit-tail reconcile has NO retry engine to rediscover a
  swallowed failure — it is logged-and-forgotten. It now RETURNS an `error`;
  `applyConfigLocked` captures it (`routeLeakErr`) and threads it into the tail
  `errors.Join(networkdErr, applyErr, dhcpServerErr, hostInboundErr, lo0Err, ipsecErr,
  ifaceErr, routeLeakErr)`, so a genuine republish/FIB-bump failure fails the commit
  closed (the OLD pre-reconcile snapshot stays live; a re-commit re-runs the
  reconcile). Benign no-ops — helperless dataplane, or a duplicate-skip because the
  route set did not move — return `nil` and keep the commit successful (no FIB-bump
  churn). Tests: `route_leak_snapshot_failclosed_5696_test.go`
  (publish-fails-commit + bump-fails-commit fail-on-revert, duplicate-skip /
  helperless / clean-success stay-success, and the `applyTailReconciles` commit-join
  wiring proof).
  **Routing-rule reconcile fail-closed (#5844, mirroring #5310/#5696):**
  `applyRoutingRules` reconciles the kernel policy-routing (`ip rule`) table —
  next-table (`ApplyNextTableRules`), rib-group (`ApplyRibGroupRules`), and
  PBR/filter-based-forwarding (`ApplyPBRRules`). Each of those managers already
  RETURNS a fail-closed error (a partial clear/add leaves stale-or-missing
  cross-VRF policy in the kernel — `#3731`/`#5118`/`#2273`), but
  `applyRoutingRules` was VOID and LOGGED-and-DROPPED all three, so a commit was
  acknowledged after a partial reconcile — and the immediately-following
  `reconcileRouteLeakSnapshot` then canonized that partial live kernel state into
  the userspace FIB. It now collects the three errors via `errors.Join` (still
  running every rule type after one fails — fail-closed but COMPLETE) and RETURNS
  them; `applyConfigLocked` captures it (`routingRuleErr`) and threads it into the
  tail `errors.Join(networkdErr, applyErr, dhcpServerErr, hostInboundErr, lo0Err,
  ipsecErr, ifaceErr, routeLeakErr, routingRuleErr)`, so a partial ip-rule
  reconcile fails the commit closed. The snapshot republish still runs (ordering
  preserved: the deferred error does not abort it). `BuildPBRRules` *build
  degradation* is DELIBERATELY not joined — a filter term that cannot be expressed
  as an `ip rule` is a fail-SAFE under-steer (dropped to the main table, still
  enforced by the userspace filter path), a representability warning rather than a
  partial kernel mutation, so fail-closing it would reject configs that commit
  fine today. Tests: `routing_rule_reconcile_failclosed_5844_test.go` (direct
  applyRoutingRules fails-closed-and-complete via a `RuleList`-failing
  `NewManagerWithRuleOpsForTest` fake, clean-config stays-success, and the
  `applyTailReconciles` commit-join wiring proof).
  **Fabric IPVLAN fail-closed + retry owner (#6791, mirroring #5310/#5696/#5844/#5700
  on the propagation half and #6793 on the recovery half):** `applyFabricIPVLAN`
  returned NOTHING. It retried `ensureFabricIPVLAN` five times at 1s, then logged
  `CRITICAL: fabric IPVLAN creation failed after retries — cluster heartbeat will
  not work` and `continue`d — so the commit reported SUCCESS on a node with no
  `fab0`/`fab1`, i.e. no cluster heartbeat and no session-sync transport. The
  evidence was an ASYMMETRY, not a judgement call: in `applyConfigLocked` its
  neighbours are captured and joined (`mgmtRouteErr := …`, `ifaceErr := …`) while
  `d.applyFabricIPVLAN(cfg)` was a bare statement — the only reconciler in that
  sequence whose error could not propagate. It now returns
  `errors.Join(fabricErrs...)`, captured as `fabricErr` and threaded into the tail
  join. Safe to surface because `ensureFabricIPVLAN` returns an error ONLY when
  there is no usable overlay: since #17221 its configured addresses are
  fail-closed exactly like the MTU (#10216) — the idempotent `AddrReplace`
  means a returned error is a real failure, not a benign already-exists — both
  branches end with `fabricOverlayReady` (admin-up, MTU, every configured
  address present) on a fresh lookup, and an already-correct overlay returns
  nil — so there is no benign already-exists that could newly fail a healthy
  commit. #17221 also closed the retry-gate half: `missingFabricOverlays`
  checks the same address predicate, so an overlay that is up but missing its
  fabric address is re-driven by the 30s loop (in place, via the reuse
  branch) instead of being reported healthy until the next commit.
- **A caller-less config apply has a retry owner and a degraded signal
  (#9811).** A `commit confirmed` timeout promotes the STORE to the
  rollback target and then applies it, because the store has already moved
  and the dataplane must be brought into agreement unconditionally. When
  that apply failed it was only LOGGED. Under the #5679 contract a failed
  full apply keeps the old compiled policy live, so the node went on
  ENFORCING the abandoned configuration while the store, `show
  configuration`, the peer resync and `/health` all reported the promoted
  one — and unlike the commit path there is no caller to report to, so
  nothing retried it until some later unrelated apply happened to succeed.
  The same divergence is possible when cold boot loads an active config but
  its first full apply fails. Both paths now latch `configApplyDebt`; the
  `configApplyReassertLoop` (started unconditionally in `Run`, beside the
  loops below) re-applies until it converges, and `ConfigApplyDebt()` feeds
  `/health`, which returns 503 while it is owed.

  The retry re-reads the ACTIVE config rather than replaying the config
  whose apply failed, and that is load-bearing rather than incidental: a
  commit landing between the failure and the next tick makes the promoted
  target stale, so replaying it would UNDO the operator's newer commit and
  turn a convergence mechanism into a config regression. Re-applying
  whatever is active converges on the same invariant and is also what
  discharges the debt after an unrelated successful commit, which would
  otherwise leave a permanent false degraded on a converged node.
  On successful convergence the #9811 retry owner captures `ActiveDigest`
  under `applySem` and stamps that digest only after the apply succeeds and no
  policy-invalidation debt remains. The retry stamp is distinct from rollback:
  #12073's policy-invalidation discharge stamps the digest captured by the
  rollback apply after its session-invalidation debt clears.

  SCOPE: this covers auto-rollback and cold-boot applies. Every other
  caller-less apply (DHCP lease callback, feed refresh, config poll) has the
  same shape and #9693 already owns the ROUTING tail for all of them — but
  on those paths the store has NOT advanced, so the reported configuration
  is still the enforced one and the consequence is different.

  Separately, `fabricIPVLANReassertLoop` is the persistent recovery owner the
  overlay never had: `applyFabricIPVLAN` runs only from a config apply on BOTH
  standalone and cluster nodes, so a netlink failure outlasting those five seconds
  (a parent NIC still being renamed after a power cycle) left the fabric absent
  until an operator happened to commit. It also covers the post-bind
  reconcile. With the userspace dataplane active, `applyFabricIPVLAN` reconciles
  each configured overlay in place IN THE SAME APPLY with no pre-bind delete
  (#19150 retired the pre-bind delete and `deferredIPVLAN` capture; the deferral
  to `OnXSKBound` had already been disabled in dcc59c67df, #17343), so a
  creation/reconcile failure reaches the commit without a first-apply link flap.
  The `OnXSKBound` callback (`reconcileFabricOverlaysAfterXSKBind`) then
  acquires `applySem` under the background-apply fence, re-reads `ActiveConfig()`,
  reconciles the currently configured overlays, and binds each into `vrf-mgmt`,
  outside any apply, where only this loop can retry a failure. Started
  unconditionally in `Run` alongside `proxyARPReassertLoop` /
  `raDeadSenderReassertLoop`, it takes `applySem` BEFORE reading `ActiveConfig`
  (#4001) and re-checks its gate inside the semaphore; the gate is one netlink name
  lookup plus, for an up device, one address listing per configured `fab*`
  device (present, admin-up, and carrying its configured addresses — #17221),
  so it is free on a healthy node and a complete no-op on a config with no
  fabric interfaces. Tests:
  `fabric_ipvlan_failclosed_6791_test.go` (producing half returns-and-names the
  failure with a healthy-path control; the `applyTailReconciles` commit-join WIRING
  proof; gate quiet-when-up-with-address / fires-when-down /
  fires-when-address-absent; the re-assert re-creates; and a
  loop-START cell asserting `Run` launches it unconditionally), plus
  `fabric_ipvlan_inapply_17343_test.go` and
  `fabric_ipvlan_post_bind_19150_test.go`.

  **Fabric overlay management-VRF membership (#9813).** A fabric overlay carries
  the session-sync address, and session sync binds its sockets to `vrf-mgmt`, so
  the overlay must be a member of that VRF. Only the apply bound it: step 0b
  before networkd, and the authoritative step-2.7 re-bind after it. Two paths
  reconcile an overlay outside an apply, and `ensureFabricIPVLAN` sets no master:
  the re-assert loop above and the post-XSK-bind `OnXSKBound` callback
  (`reconcileFabricOverlaysAfterXSKBind`, #19150). An overlay can also lose its
  master without being re-created, for example through an out-of-band
  `ip link set nomaster`. Session sync over that fabric then stayed down until the
  next apply of any kind.
  - After its ensure step, the re-assert pass binds every configured overlay that
    the last apply published in the management-VRF set but whose master is not
    `vrf-mgmt`. Its cheap gate counts such an overlay too.
  - `reconcileFabricOverlaysAfterXSKBind`, the `OnXSKBound` callback, acquires
    `applySem` under the background-apply fence, re-reads `ActiveConfig()`,
    reconciles each configured overlay, and binds each into `vrf-mgmt`.
  - Nothing is bound when the last apply did not manage `vrf-mgmt`.
  - Tests: `fabric_overlay_vrf_9813_test.go`. It includes a kernel cell that runs
    in a private netns (`unshare -rn`) and skips without `CAP_NET_ADMIN`.
  - Routing-instance interface-LIST members have the same gap, and
    `riMemberVRFReassertLoop` closes it. Step 0a and the #6805 late pass bind
    them only during an apply, so a member netdev re-created outside one (a
    driver re-probe, a VF reset) or unbound out of band forwards in the DEFAULT
    table until the next apply. The loop binds only a member whose master is not
    its VRF: `BindInterfaceToVRF` checks the live master before issuing
    `LinkSetMaster`, but still performs netlink lookups. Re-running the apply's
    bind loop each tick would therefore do unnecessary kernel work for healthy
    links. It leaves a tunnel carrying its own `routing-instance` stanza alone,
    because that is the tunnel manager's claim (`reconcileVRFClaimLocked` case 1,
    recorded in `appliedRI` only from its own bind), and it resolves devices
    through the shared `config.RoutingInstanceMemberLinuxNames` helper, so both
    passes reason about ONE device set. It takes `applySem` before the config
    read that drives the binding (#4001). Tests: `ri_member_vrf_reassert_9813_test.go`, including a kernel cell.
  - Management-class RI list members (`fxp*`, `fab*`, `em*`) remain owned by
    `vrf-mgmt` (#11392). Strict compilation rejects them and tolerant
    load/peer-sync warns while quarantining the management-class references
    from compiled tenant memberships, so userspace route/domain and table-ID
    maps cannot assign them to a tenant. Both `bindRoutingInstanceMembers` and
    periodic reassert also use `config.IsManagementIfName` to skip tenant binds.
    This keeps `fxp0` in `vrf-mgmt` across ticks and prevents the RI loop from
    fighting the fabric-overlay rebind for `fab0`/`fab1`; see
    `ri_member_mgmt_11392_test.go`.

  - **Published management-VRF membership reassertion (#11448).**
    `mgmtVRFIfaceSet` covers `fxp*`, `fab*`, and `em*` links plus configured
    VLAN children of tagged management interfaces. The apply path binds this
    set after networkd activation; a driver re-probe, networkd reload, VF reset,
    or out-of-band `ip link set nomaster` can still move a published device out
    of `vrf-mgmt`. The always-on `mgmtVRFReassertLoop` checks the last apply's
    immutable set (including VLAN children such as `fxp0.100`) every 30s,
    compares each present link's `MasterIndex` to `vrf-mgmt`, and takes
    `applySem` only for drift or a sticky off-key cluster bind (rechecking after
    acquire). It warns and rebinds only drifted links, then reapplies management
    DHCP routes; failures latch #11450 management-route debt, whose 30s routing
    owner retries without a new config or DHCP event. A reassert never
    takes #7901 cluster restart debt: nil config, absent cluster config, and
    bootstrap mode return before transport reconcile; step 20 remains the sole
    owner of that debt. After a successful rebind or sticky off-key attempt,
    the same pass compares the epoch's expected transport binding and restarts
    all comms if it changed, even when the current resolver again matches. A
    healthy node makes no bind or route writes. The set can include `fab*`,
    which the #9813 fabric loop also owns; semaphore serialization and the
    in-lock drift check keep those owners from issuing duplicate binds.
    Session-sync and fabric-gRPC VRF binding use the primary fabric only, so
    missing or outside-VRF `fab1` cannot veto healthy `fab0` sockets.
  - **Desired VRF device re-creation (#15223, A38-02).** Deleting a desired
    VRF device itself out of band (`ip link del vrf-mgmt` / `ip link del
    vrf-<tenant>`) previously had no owner: every loop above skipped when
    the device lookup failed, so members fell into the default VRF until
    the next apply. The same 30s owners now re-create ONLY a device that
    is still desired and then bind in the same tick: `mgmtVRFReassertLoop`
    when the published management set is non-empty, the fabric bind pass
    for a published `fab*` overlay, and `riMemberVRFReassertLoop` for a
    configured non-forwarding routing instance (device re-created once
    per instance). Re-creation uses the single-VRF `CreateVRF`, never a
    full `ReconcileVRFs`, so no other VRF is reaped; a same-name foreign
    (non-VRF) link is refused, never adopted or deleted (#12062), and a
    failed re-create is logged and retried on the next tick. After
    re-creation and member re-enslavement (or when another owner already
    re-created the VRF at a new ifindex), `mgmtVRFReassertLoop` also
    restarts `vrf-mgmt`-pinned SNMP (#16626/#17686) and both
    `mgmtVRFReassertLoop` and `riMemberVRFReassertLoop` actively rebind
    stale `SO_BINDTODEVICE`-scoped web-management legs in the same tick
    via `rebindWebMgmtForVRFRecreate` (#19561), skipping any VRF whose
    re-create failed. Tests: `vrf_device_reassert_15223_test.go`,
    `snmp_vrf_recreate_16626_test.go`,
    `webmgmt_vrf_recreate_19561_test.go`.

    `mgmt_vrf_reassert_11448_test.go` covers drift, healthy-path silence, route
    debt, cancellation, periodic convergence, and an out-of-band kernel unbind
    in a private netns (skipped without `CAP_NET_ADMIN`); #12168 adds sticky
    transport-retry and debt-survival regressions.

  **Host-inbound conntrack revocation retry (#6802, the same recovery shape):**
  `flushDeniedHostInboundConntrack` (the #5566 reconcile) deletes established
  kernel conntrack entries for host services the operator has just removed,
  because those entries would otherwise ride the host-inbound chain's leading
  `ct state established,related accept`. A delete failure therefore fails **OPEN**
  — the now-denied service keeps being served on its existing connections. It is
  deliberately still NOT a commit failure (the nft table is applied, so new
  connections are enforced, and rolling back over a transient conntrack error
  would discard correct enforcement); what #6802 added is everything else, since
  before it the flush returned nothing, set no flag, bumped no counter, published
  no metric, and no ticker re-ran it. The flush now returns a bool, and
  `noteHostInboundConntrackFlush` retains the **exact** failed request as debt —
  not a set re-derived at retry time, which would attempt a different revocation
  than the one that failed, and the two diverge precisely when a commit landed in
  between. `hostInboundConntrackReassertLoop` is the owner, started
  unconditionally in `Run` beside the three loops above, 30s, gated on a single
  atomic pointer load; it takes `applySem` before acting (#4001) and re-reads the
  debt INSIDE the semaphore, because the commit it queued behind may already have
  flushed successfully. A success clears the debt: the filter is built from the
  desired set, so a current revocation subsumes an older one.
  `HostInboundConntrackRevocationOwed` / `HostInboundConntrackFlushFailures` are
  wired into the REST/metrics server (`daemon_run_servers.go`) as
  `xpf_host_inbound_conntrack_revocation_pending` and
  `…_failures_total`; an accessor with no production caller would leave the
  operator exactly as blind as before (the #6852 shape). Tests:
  `host_inbound_conntrack_retry_6802_test.go` (paired outcome cell on the delete
  seam, which had no failing fixture at all before; debt retain/clear; the retry
  re-drives the OWED request; the inside-the-semaphore re-check; the loop ticks; a
  loop-START cell; and a WIRING cell for the two metric assignments) plus
  `pkg/api/metrics_hostinbound_conntrack_revoke_6802_test.go` (both series track
  their fn, and are OMITTED rather than published as `0` when unwired — the #6828
  absent-vs-zero distinction).

  **Routing reconcile retry owner (#9693, #11450).** Each config apply
  reconciles kernel policy-routing rules (`applyPolicyRoutingRules`: next-table,
  rib-group and firewall-filter PBR), republishes the userspace route snapshot
  (`reconcileRouteLeakSnapshot`), and maintains the managed VRF miss-terminator
  desired state after networkd activation (`ReassertVRFMissTerminator`). #5844,
  #5696, #10421, and #10458 make those failures visible as deferred commit
  errors, while this owner retries the idempotent reconciles. #16804 and
  #18005 extend the owner with the networkd flush recovery: the shipped
  `ManageForeignRoutingPolicyRules=no` drop-in stops networkd deleting
  xpf's bands. On eligible 30 s ticks without the drop-in, the owner
  compares family/priority counts of distinct desired next-table, rib-group,
  PBR, and filtered lease-derived management-DNS rules against RuleList; exact
  duplicate next-table shapes count once because RuleAdd treats EEXIST as
  installed, while distinct same-priority shapes remain separate counts. It
  separately checks the pref-2000 terminator only when it is owned. A missing
  desired count, canary, or eligible read triggers policy-band, route-leak and
  `applyMgmtDNSRules` recovery. The terminator write still precedes band and DNS
  writes. With no desired managed rule bands and no owned terminator, the tick
  does not probe or install a canary. Foreign same-slot rules can mask loss.
  Configured management-scoped statics and the system backup-router are installed in
  table 999 by `applyMgmtVRFStaticRoutesTo`, independently of FRR and DHCP:
  every management static (single-path and ECMP) and the backup-router as
  `config.ManagementVRFMultipathStaticProtocol` (0x58), with single-path
  routes additionally carrying the xpf realm — the protocol survives the
  kernel round-trip in both families, while IPv6 stores no `RTA_FLOW`, so
  the realm alone never marked an IPv6 single-path route (#12539, #14972).
  Only routes with one of those markers are reaped, so operator
  `RTPROT_STATIC` routes in table 999 are never claimed; a replace that
  overwrites a route's (destination, priority) slot never issues a delete
  for the overwritten copy, because the kernel would match that delete
  against the replacement. Those routes are excluded
  from FRR's default-table statics; implicit gateways are matched against live
  table-999 connected routes as well as configured prefixes, covering
  DHCP-only management addresses. The backup-router's gateway resolves to its
  management output link the same way, so the kernel's listed route (which
  carries the output link the kernel chose) matches the desired route and an
  unchanged reconcile replaces nothing. A gateway that resolves to no
  management link is refused (never sent with `LinkIndex == 0` so the kernel
  cannot bind table 999 onto a non-management data-plane port): any stale
  table-999 backup-router route is deleted and the apply fails closed with
  `ENETUNREACH`, latching management-route debt until a management interface
  carries the gateway subnet (#12583, #19438).
  DHCP-learned management-VRF routes are reconciled alongside them before
  networkd; their error is latched into a separate management-route leg of the
  same routing debt, including errors from management-only DHCP callbacks.
  After networkd rebinds the management interfaces, the full apply reconciles
  those routes again so any state lost during reconfigure is restored before
  completion.
  Management DHCP default and classless suppression also checks the covering
  operator route's kernel Priority (route metric): only values <= 200 suppress
  a DHCP route. A high-metric static or discard route therefore cannot hide the
  DHCP primary from the management table (#11424).
  The always-on `routingReconcileReassertLoop` retries only the owed domains
  every 30 s: generic routing debt re-runs policy and route-leak reconciles,
  while management-route debt re-runs `applyMgmtVRFRoutes` without rewriting
  unrelated policy-routing state. It also reasserts the VRF terminator on every
  eligible tick outside bootstrap. A no-debt tick uses `TryAcquire` to avoid
  queueing behind an active commit, then takes `applySem` before reading the
  active config; a commit that converges an owed domain discharges only that
  domain's debt. A post-success asynchronous networkd delete is therefore
  repaired even when the preceding apply had no error debt, while duplicate
  adds remain harmless through the kernel's idempotent `EEXIST` behavior.
  Bootstrap mode suppresses the VRF takeover write, and canceled ticks return
  before the fast path. The owner never re-runs the FRR apply, whose manager
  owns its own degraded retry. `RoutingReconcileDebt()` reports aggregate
  outstanding routing debt, failed attempts across its domains, and the most
  recent outstanding error.

  **Managed service-file reload debt (#6800, the recovery half of #6791/#6793
  applied to the two managed-FILE appliers):** `applySyslogFiles` and
  `applySystemNTP` converge an on-disk service configuration and then gate a
  RUNTIME reload on "did the on-disk set change" — `reconcileSyslogDropins` ->
  `systemctl restart rsyslog`, and `reconcileManagedFile` -> `chronyc reload
  sources` / `systemctl reload chrony`. The gate is what stops a steady-state
  commit from bouncing rsyslog and chrony, but it also ERASED the debt of a
  FAILED reload: the write half had already converged the files, so the failing
  reload was logged and dropped, and every later apply compared desired against
  the converged set, saw `changed == false`, and skipped the reload. The daemon
  kept serving the PREVIOUS ruleset — records still flowing to a syslog
  destination the operator had removed, chrony still polling the old server set
  — until an unrelated syslog/NTP edit or a reboot, on a node that had reported
  a successful commit. The failure is transient and ordinary (`systemctl
  restart` on a unit that is failed/masked or has a queued job, or the 15s exec
  timeout on a loaded box), which is exactly why a retry owner recovers and a
  dropped error does not. `serviceReloadDebt` (`daemon_service_reload_debt.go`,
  a `Daemon` field, zero value = nothing owed) now retains the reload still
  owed, per SERVICE and — for chrony — per LEG, because the sources and
  threshold reloads are independent commands: a sources failure followed by a
  threshold-only edit must replay BOTH, and re-deriving the request from the
  later apply's own change flags would drop the sources debt. Both call sites
  fold the retained debt into the request they issue (before the no-change early
  return) and latch/discharge the outcome; `reloadChronyRuntime` now RETURNS a
  per-leg `chronyReloadOutcome` instead of returning nothing.
  `serviceReloadDebtReassertLoop` is the always-on owner for the case with no
  next apply at all (a boot-time failure): started unconditionally in `Run`
  alongside `proxyARPReassertLoop` / `raDeadSenderReassertLoop` /
  `fabricIPVLANReassertLoop`, it takes `applySem` BEFORE re-driving anything the
  apply path also writes (#4001 — a restart issued outside the semaphore can
  load a HALF-CONVERGED drop-in set mid-reconcile and latch a success for it)
  and re-reads the debt INSIDE the semaphore so a commit that discharged it
  while the tick queued does not get a gratuitous second bounce. The gate is
  three booleans under one mutex, so a healthy node pays nothing per tick.
  Seams: `rsyslogRestartFn` / `chronyReloadFn` (both owners go through one
  entry point, which is what makes the re-drive assertable), `chronyRunCmd`
  (per-leg outcomes without a real chronyc), and `rsyslogConfDir` /
  `chronySourcesPath` / `chronyThresholdPath` / `chronyAcquisitionPath` as
  vars so the reconcile runs against a temp dir. #18584 added a third
  managed chrony file, `/etc/chrony/conf.d/xpf-acquisition.conf`
  (`bindacqdevice vrf-<instance>`, rendered when every `system ntp server`
  names the same VRF-backed routing-instance — `config.NTPAcquisitionInstance`
  decides). It rides the threshold leg's conf.d restart, because chronyd reads
  conf.d only at start, and its debt is reported under `chrony-threshold`.
  While a binding is on disk, or was just added or removed
  (`chronyAcqRestartOwed`), that leg RESTARTS chrony outright instead of
  trying `systemctl reload` first: a unit with an ExecReload would report
  the reload done while chronyd kept its old sockets. On the first apply of
  each daemon process that renders an UNCHANGED binding, `applySystemNTP`
  restarts chrony unless `chronyc -n tracking` reports `Leap status: Normal`
  AND chrony.service's `ExecMainStartTimestamp` is later than the binding
  file's mtime (`chronySyncedFn`, `chronyLoadedBindingFn`,
  `chronyAcqStartRestarted`) — synchronised alone is not proof the running
  chronyd read the file (an xpfd that wrote it and died before restarting
  chrony leaves an old chronyd that may still sync via the default instance):
  chrony.service does not order after xpfd, so a chronyd started before
  `vrf-mgmt` existed is restarted once the VRF does (re-opening its
  `makestep` window), while a synchronised one is left alone — a gratuitous
  restart leaves it unsynchronised ~10 s, which the clock monitor raises.
  Cells: `ntp_acquisition_18584_test.go`. Tests: `service_reload_debt_6800_test.go` (latch +
  discharge pairs for both services; the steady-state retry with an explicit
  "the files really are converged" premise guard and its debt-free negative;
  per-leg outcome pairs; the two SYMMETRIC "owed leg survives an apply that
  changed the other file" cells; a same-config cell binding that the fold
  precedes the early return; the re-assert replaying the EXACT owed leg; the
  per-service gates via a paired one-owes/one-quiet cell; the
  inside-the-semaphore re-read; loop ticks + ctx cancel; a loop-START cell
  asserting `Run` launches it unconditionally; and the accessor + metric-wiring
  cells below).
  **One var relocates the whole sshd drop-in (#7609).** `sshdConfPath` is a
  package var so a test can point the drop-in at a throwaway tree, and
  `applySSHConfig` used to create its DIRECTORY from a hard-coded
  `/etc/ssh/sshd_config.d`. Relocating the var therefore produced a file path
  with no parent, the write failed with `ENOENT`, and — the part that matters —
  that failure surfaced as whatever the test was actually asserting. A cell
  checking only "an error was returned" passed while observing the fixture's own
  broken seam rather than the condition it injected. The directory is now
  `filepath.Dir(sshdConfPath)`: byte-identical in production (pinned by
  `TestProductionDropInDirIsUnchanged7609`, because every other cell relocates
  the path and so none of them would notice a wrong production value), and one
  seam relocates file and parent together — the property `provisionedUsersDir`
  already has for the three #5841 marker roots.
  The #10825 image-factory drop-in (`10-xpf-factory.conf`) sets
  `MaxAuthTries 3`, `LoginGraceTime 30`, and `PermitEmptyPasswords no` for
  images regardless of whether `system services ssh` is configured, and
  (#14581) `DisableForwarding yes` so no login can `ssh -R` a squat onto
  the loopback management port. The
  daemon's managed `00-xpf.conf` repeats those bounds (forwarding denial
  included) when an SSH stanza exists;
  `daemon_ssh_test.go` covers runtime rendering and
  `scripts/image/test_bake_sshd_password_auth_10771.py` checks the image drop-in.
  **#16737:** that independence is a documented divergence from Junos —
  deleting `system services ssh` removes only the managed drop-in, it
  does NOT stop sshd. `show system services` therefore always prints an
  SSH row with the observed `running`, `stopped`, or `unknown` state when
  the stanza is absent (#17770), and a commit whose zone host-inbound
  admits `ssh`/`all`/`any-service` without the stanza carries a commit
  advisory (`pkg/config/ssh_unmanaged_advisory_16737.go`). Owning sshd
  enablement (stop/disable/mask) was deliberately not taken: lifeline
  recovery depends on sshd existing outside xpf's config lifecycle.

  **Retry-owner visibility completed (#7615).** Six always-on loops in `Run`
  re-drive a failure that had no other owner. #6800 and #6802 published;
  `RADeadSenderPending` (#6793), `FabricOverlayMissing` (#6791) and
  `ManagementListenerDown` (#6803) now do too, as
  `xpf_ra_dead_sender_pending` / `xpf_fabric_overlay_missing` /
  `xpf_management_listener_down`. Each accessor reads the SAME predicate its
  loop gates on — deliberately, because one derived from a parallel predicate
  could report 0 while the loop was still re-driving, and both halves would look
  correct alone. Emitted before the dataplane gate (these repairs all run in
  config-only mode) and OMITTED rather than published as `0` when unwired
  (#6828). Tests: `pkg/api/metrics_retry_owner_visibility_7615_test.go`
  (paired per gauge through a pedantic registry, plus the absent-vs-zero
  contract) and `pkg/daemon/retry_owner_visibility_7615_test.go` (the
  source-level wiring cell, and a cell binding each accessor to its loop's own
  gate in both directions).

  **The sixth owner joined in #7685, by a different predicate than expected.**
  `proxyARPReassertLoop` was left out of #7615 because it keeps no debt — it
  re-runs its reconcile unconditionally every tick — and the follow-up assumed
  the missing signal was drift detection: read the per-interface
  `proxy_arp`/`proxy_ndp` sysctl before writing and report when it disagreed.
  That is the wrong signal. **Drift is expected**: a link DOWN/UP outside a
  commit re-defaults the sysctl, and the loop corrects it on the next tick, so a
  gauge reads false except inside a 30 s window a scrape rarely catches, and a
  counter reports a routine event — the metric operators learn to ignore.

  The reconcile already held a real debt, and the code already called it that.
  A **configured** proxy-arp interface whose Linux netdev does not resolve is
  retained rather than torn down (#6536, `retainUnresolvedProxyResponders`),
  with a log line naming it debt. That condition does **not** self-heal on the
  next tick — it persists until the interface exists — and while it holds the
  responder is not answering on a node whose commit reported success. That is
  published as `ProxyARPUnresolved` / `xpf_proxy_arp_unresolved_pending`.

  It costs nothing on the path the loop's design depends on: `proxyARPIfaceMap`
  is not called at all when no proxy-arp is configured, so the added tracking
  performs zero interface lookups there — measured by a cell that counts
  resolver calls, with a positive control proving the counter can move. The
  value is the one the reconcile computed, stored rather than recomputed, so the
  gauge and the reconcile cannot disagree; and it is cleared when proxy-arp is
  unconfigured, since a signal that keeps firing after the fix gets muted. Tests:
  `pkg/daemon/proxyarp_unresolved_debt_7685_test.go`.

  **The loop also wakes on an RG ownership change (#9087), and the ticker alone
  was the whole latency budget.** Proxy-ARP ownership is decided per redundancy
  group (#8297), but nothing drove the reconcile when that ownership MOVED: the
  apply path runs on a commit and a failover is not a commit. So for up to
  `proxyARPReassertInterval` after a transition the new owner had not installed
  the entry and the old owner had not swept it. Measured on the loss cluster
  right after a crash-failover plus manual failback: `fw0=0 fw1=1` — the only
  answerer being the node that no longer owns the address, which mis-steers
  pool-mode NAT return traffic for the window. `nudgeProxyARPReassert` is now
  fired from BOTH edges, because they fix different ends of the same window:
  `applyRethServicesForRG` (MASTER) so the new owner installs, and
  `clearRethServicesForRG` (BACKUP) so the demoted node sweeps. The demote nudge
  deliberately precedes that function's store/config early returns — those are
  about RA/Kea state and say nothing about whether a sweep is owed, and a node
  whose config is unreadable still holds the stale kernel entry. The send is
  non-blocking depth-1: the callers are on the VRRP event loop and the reconcile
  takes `applySem`, so a blocking send would stall every later transition behind
  a commit. Tests: `pkg/daemon/proxyarp_ownership_nudge_9087_test.go`, which
  binds both call sites AND the nudge→reconcile link — deleting the loop's nudge
  arm survived the call-site cells, because they only proved the channel
  received a wakeup.

  **The sweep listed the wrong kernel table until #9087.**
  `dataplane.ReconcileProxyARP` read existing entries with `netlink.NeighList`,
  whose dump request carries `Flags: 0` and returns the ordinary ARP/ND table.
  Proxy entries live in the kernel's separate pneigh table, dumped only for a
  request carrying `NTF_PROXY` — `netlink.NeighProxyList`. `existing` was
  therefore always empty and both loops it feeds broke in opposite directions:
  the stale-removal loop removed nothing EVER (the #8297 gate fired correctly on
  the demoted standby every 30 s while the kernel entry survived indefinitely),
  and the add loop re-issued a `NeighSet` every tick forever. Every unit test
  replaces that seam with a fake returning what the case wants, so in every test
  it behaved like `NeighProxyList` — which is why a well-covered function
  carried a production-only defect, and why the guard asserts the wiring by
  function identity.

  **sshd is the third instance, and the one the "already covered" reading
  misses.** `applySSHConfig`'s UPDATE path does have a retry owner: #2062's
  `revertDropIn` restores the prior content on a failed reload, so the file no
  longer matches desired and the next apply rewrites and reloads. The REMOVAL
  path has nothing to revert TO — the drop-in is DELETED, the reload then fails,
  and every later apply reads `hadDropIn == false` and returns before reaching a
  reload. sshd keeps enforcing the xpf policy the operator REMOVED, which may be
  MORE permissive than the base-image default (`PermitRootLogin`, ciphers,
  MACs), until a manual restart or a reboot. The removal gate is now
  `!hadDropIn && !d.sshdReloadOwed()`, both reload sites record their outcome
  (an update-path SUCCESS discharges a removal debt — sshd has re-read its
  configuration either way).
  #14693 closed the update-path hole in that story: the revert restores the
  PRIOR (possibly permissive) bytes AFTER the debt latches, so a reload-only
  re-assert would enforce exactly those reverted bytes and then discharge —
  permanent silent loss of a hardening commit. The re-assert now re-drives
  the desired config from the live store (`applySSHConfig(liveConfig)`) —
  rewriting or re-removing the drop-in, validating with `sshd -t` (#4311),
  then reloading — and only the apply's own outcome record pays the debt.
  The no-change early return carries `!d.sshdReloadOwed()` for the same
  reason, so an identical apply also re-drives an owed reload. Only a
  process with no store at all keeps the historical validate+reload retry,
  there being no desired-state authority it could disagree with.
  R61 also flagged chrony's SHARED 15s context: one hung `chronyc reload
  sources` consumed the whole budget, so all four threshold fallbacks ran
  against an already-expired context — 15s of apply latency buying no
  convergence on either leg. The sources leg now has its own
  `chronySourcesReloadTimeout` inside the aggregate, so it cannot starve them.
  Operator visibility, mirroring #6802: `ManagedServiceReloadOwed` /
  `ManagedServiceReloadFailures` are wired into the REST/metrics server
  (`daemon_run_servers.go`) as `xpf_managed_service_reload_pending` and
  `xpf_managed_service_reload_failures_total`, both labelled by `service`
  (`rsyslog`, `rsyslog-files`, `chrony-sources`, `chrony-threshold`, `sshd`,
  `ssh-known-hosts`) because the legs fail
  independently and a collapsed gauge would not say WHICH reload never landed.
  The counter earns its place beside the gauge: a count that CLIMBS while the
  gauge stays 1 means the retry owner is running but not converging (a masked or
  failed unit), which the gauge alone cannot distinguish from one transient
  failure already paid. Both series are OMITTED rather than published as `0`
  when the fn is unwired (the #6828 absent-vs-zero distinction), and an accessor
  with no production caller would leave the operator exactly as blind as before
  (the #6852 shape) — hence the source-level wiring cell. Pinned by
  `pkg/api/metrics_managed_service_reload_6800_test.go` through a PEDANTIC
  registry, which is what makes a missing `Describe` entry a hard error rather
  than a silent production degradation.

  **SSH known-hosts trust revocation and rsyslog drop-in file convergence debt
  (#19524):** `applySSHKnownHosts` and `applySyslogFiles` (moved to
  `daemon_trust_syslog_reconcile.go`) previously returned nothing and swallowed
  filesystem failures (`os.ReadFile`, `os.Remove`, `fsatomic.SyncDir`,
  `fsatomic.WriteFileAtomic`, `os.ReadDir`) at WARN. Both now return errors
  joined fail-closed into `applyTailReconciles` (`applyTailLocals.sshKnownHosts`
  and `applyTailLocals.syslogFiles`) and latch convergence debt in
  `serviceReloadDebt` (`ssh-known-hosts` and `rsyslog-files`), which
  `reassertServiceReloadDebtOnce` (fenced on `isResetting()` and
  `applyFencedForBackground()` both before and under `applySem`) re-drives from
  `liveConfig12169()`. When `d.store != nil && live == nil` (e.g. rollback to
  bootstrap), re-assert never replays a pre-rollback captured snapshot — it
  retires managed files to empty state in bootstrap mode or abstains otherwise;
  the captured snapshot fallback is used strictly for store-less unit fixtures.
  For `ssh_known_hosts`, post-unlink `SyncDir` debt is preserved monotonically
  across any intervening read/remove/write error and cleared only on clean
  convergence so retries still fsync the parent directory even after the file
  is already absent (`ENOENT`); `closeoutHostAuthOnPostPromotionError` and
  `applyBootstrapHostAuthorizationCloseout` also reconcile `applySSHKnownHosts`
  so post-promotion early aborts cannot leave a revoked key live.
  `archiveSingleSiteAttempt` and `(*Daemon).scpArchiveTransfer` fail closed
  whenever `sshKnownHostsOwed()` is true (and `reassertRemoteArchiveDebtOnce`
  holds retained pending sites without accruing failures or backoff until trust
  converges). For `applySyslogFiles`, a failed drop-in unlink never sets
  `changed=true` and never logs `"rsyslog file configs applied"`; when nothing
  changed on disk (`changed == false`) rsyslog is not restarted and any
  pre-existing `rsyslogRestart` debt is preserved, while on partial convergence
  (`changed == true && reconcileErr != nil`) rsyslog is bounced best-effort so
  landed changes take effect while `rsyslog-files` debt stays latched.
  Transient `systemctl restart rsyslog` failures AFTER clean drop-in
  convergence continue to return `nil` via the #6800 retry owner. Tests:
  `ssh_known_hosts_syslog_debt_19524_test.go`.

  **VRF setup / management-bind fail-closed (#5700, mirroring #5310/#5696/#5844):**
  `applyVRFReconcile` LOGGED-and-DROPPED its `ReconcileVRFs` failure (WARN) and
  returned only the #2926-C1 ctx-cancellation, even though `reconcileVRFs`'s
  partial-failure contract still records the VRF in the managed set
  (`IsManagedVRF` true) — so a commit reported the VRF configured while its
  `vrf-*` device was absent on the kernel, with no retry owner (false
  convergence). It now returns `(ctxErr, vrfErr)`: `ctxErr` is the unchanged C1
  abort; `vrfErr` is the deferred VRF-device-setup failure, captured by
  `applyConfigLocked` and threaded into the tail `errors.Join(..., mgmtRouteErr,
  vrfErr)`. The AUTHORITATIVE post-networkd management-VRF re-bind (which
  `networkctl reconfigure` used to necessitate by stripping the master
  binding; since #18597 networkd renders `KeepMaster=yes` and the rebind is a
  no-op for a link that stayed bound) is
  extracted into `rebindManagementVRFIfaces`, which aggregates and RETURNS its
  bind failures; `applyDataplaneAndHACore` joins them into `networkdErr` (like the
  #1956 device-map-teardown joins), so a genuine management-VRF bind failure also
  fails the commit closed. A failed commit is the retry owner (the next apply
  re-reconciles). The rebind skips only a confirmed missing link for a configured
  tagged management unit that was not materialized (for example, an unzoned
  parent), or a confirmed-missing chassis fabric interface (#18034); missing
  base interfaces and all other lookup/bind failures still fail closed. The heartbeat restart that follows the rebind is surfaced the
  same way (#9751): `restartHeartbeatAfterRebind` joins a restart that exhausted
  its bind retries into `networkdErr`. That restart leaves the heartbeat stopped,
  owing a retry the next apply performs. The old call discarded
  `RestartHeartbeat`'s result. `HeartbeatRestartOwed` separates that case from a
  heartbeat that was never running, which is not an error.

  **The heartbeat restart is gated on a real control-link move (#18597).**
  The restart used to run after EVERY apply with a management VRF, because
  networkd's reconfigure detached em0 from `vrf-mgmt` on every commit and the
  rebind moved it back. Measured on the loss cluster (master 0.0.26151, 20
  commits that changed only `fxp0`'s description): every commit cycled em0
  twice on both nodes and removed its address, the restart's first bind failed
  (`bind: cannot assign requested address`), and once both nodes declared the
  other lost and fw1 took every RG. networkd now renders `KeepMaster=yes`, and
  `restartHeartbeatIfControlLinkMoved` (`heartbeat_rebind_gate_18597.go`)
  restarts only when `routing.VRFMasterMoveSeq` for the configured control
  link moved since the previous decision, or (post-networkd pass and reassert
  tick only) a failed restart is still owed. It runs right after BOTH bind passes: after
  step 0b in `applyVRFReconcile`, so a move there (vrf-mgmt recreated, or a
  drifted em0) is followed by the restart at once rather than after the whole
  networkd and dataplane apply, after the step-2.7 rebind, and in
  `reassertMgmtVRFOnce` when the background loop moves a drifted control link
  back (it used to rebind em0 and leave the sockets stale until the next
  commit). A move of another management link (fxp0, fab0) does not restart the
  heartbeat. A failure of the step-0b restart is NOT joined into commit truth:
  it leaves the restart owed (#9751), and the post-networkd pass of the same
  apply retries and reports it, so a 0b failure that 2.7 repairs does not fail
  the commit (worst case, every bind failing, two ~5s restart windows under
  applySem in one apply). The reassert tick also passes when only an owed
  restart is outstanding and retries it (one restart per 30s tick), so a
  restart that failed there does not leave the heartbeat stopped until the next
  apply. A live renumber of this node's control-link address is refused at
  commit by the #18606 preflight (separate PR, landing before or with this
  one): the gate no longer restarts the heartbeat on every commit, so that
  refusal, not an accidental per-commit restart failure, is what keeps a
  renumber from silently stranding the heartbeat on the old address. An
  in-PR runtime re-bind (a `LocalAddress` transport-key field) was tried and
  removed after two review rounds each found a new HA defect in it. Cells:
  `heartbeat_rebind_gate_18597_test.go`.

  Deliberately LEFT best-effort (WARN, not surfaced): the
  routing-instance member binds (they run BEFORE `applyInterfaceReconcile` creates
  tunnel/xfrmi members, so a not-yet-created member is an EXPECTED transient
  absence, not a permanent failure) and the pre-networkd management bind (the
  authoritative rebind above re-attempts it) — surfacing either would
  reject configs that commit fine today. Tests:
  `vrf_setup_bind_commit_truth_5700_test.go` (direct `applyVRFReconcile`
  surfaces-setup / tolerates-success / ctx-cancel-is-not-a-VRF-error via a
  `vrf-mgmt`-`LinkAdd`-failing `NewManagerWithLinkOpsForTest` fake; direct
  `rebindManagementVRFIfaces` surfaces-bind / tolerates-success / empty-noop; and
  the `applyTailReconciles` commit-join wiring proof).
  **Per-term disposition mirrors userspace (#14632):**
  `nftRulesFromTerm` maps a term's `then` action to the kernel verdict the SAME
  way the Rust userspace-dp evaluator does: a term falls through only when
  `NextTerm && Action == "" && RoutingInstance == ""` (`continue_term =
  next_term && action.is_empty() && routing_instance.is_empty()`). The Go
  `pkg/dataplane/userspace/filters.go` `NextTerm` field carries ONLY the
  authored wire bit; it MUST NOT override a real action. Fall-through is
  ONLY the authored `then next term`: it emits no TERMINATING verdict (its
  honored `then log`/`then count` modifiers emit NON-TERMINATING rule(s) — a
  rate-limited log rule ahead of an optional counter rule (#19482) — so the
  per-term log/count fires while later terms run; with no honored modifier it
  emits nothing). A modifier-only term (empty action, NO authored bit) is the
  opposite: Junos nonterminating actions carry an implicit accept, so it
  TERMINATES as `accept` (with its counter riding the verdict and any `then
  log`/`then syslog` emitted as a preceding rate-limited non-terminating rule,
  #19482), shadowing later discard/reject terms exactly as userspace does
  (`then count bgp;` ahead of a final discard accepts tcp/179). A `routing-instance` (PBR) term is explicitly NOT a
  fall-through: userspace sets `continue_term=false` when
  `routing_instance` is non-empty and the evaluator TERMINATES the matched
  term, returning its action — the empty-action placeholder `Accept` — so
  the packet is ACCEPTED. The kernel lo0 input chain cannot perform
  route-selection, but the filter VERDICT is accept, so it emits a
  TERMINATING `accept` (mirroring userspace); it must NOT be skipped,
  because a skip lets a later deny term match and OVER-DROP legitimate
  host traffic on the kernel-primary lo0 chain. Userspace stays
  authoritative for the actual route-selection. Pinned by
  `TestNftRuleFromTermFallThroughNoBareAccept`,
  `TestNftModifierOnlyTerminatesAsAccept14632`,
  `TestLo0PayloadModifierOnlyShadowsLaterDiscard14632`,
  `TestNftRuleFromTermRoutingInstanceTerminatesAccept`, the end-to-end
  `TestLo0PayloadFallThroughDoesNotShadowDiscard`, and
  `TestLo0PayloadRoutingInstanceTerminatesAcceptNoOverDrop` (the over-drop
  counterexample).
  **`routing-instance` + `next term` is rejected at COMMIT, not un-terminated
  here (#9140):** because a routing-instance term terminates, co-locating it
  with `then next term` is the #5142 contradiction reached through
  `term.RoutingInstance` instead of `term.TerminalActions` — the operator wrote
  a fall-through and got a terminating accept that killed every later term.
  `validateFilterTerminalConflictStrict` (`pkg/config`) now hard-rejects that
  combination at commit. This renderer is UNCHANGED: the tolerant load /
  peer-sync path downgrades the gate to a warning (#1960), so the shape can
  still arrive, and it must keep mirroring the Rust evaluator, which terminates
  it. Making the nft side fall through alone would be a kernel-vs-userspace
  divergence — pinned by
  `TestNftRoutingInstanceWithNextTermStillTerminatesMirroringRust9140` and
  `TestLo0PayloadRoutingInstanceNextTermShadowsLaterDeny9140`
  (`lo0_ri_nextterm_mirror_9140_test.go`).
  **Unknown terminating action fails CLOSED (#3724 M08, #11357):** the
  terminating verdict switch mirrors the Rust filter compiler
  (`userspace-dp/src/filter/compiler.rs`) EXACTLY — `discard` → `drop`,
  `accept` (and the empty-action routing-instance PBR term) → `accept`, and any
  OTHER non-empty action → `drop`. Strict commit rejects an unknown `then`
  token. On tolerant load / peer-sync, `compileFilterThen` records it in
  `UnknownActions`; `compileFirewall` finalizes the complete term to `discard`
  after all `then` blocks contribute, and the uniform action gate warns.
  Well-formed known modifier-only terms (no authored `next term`) terminate
  as empty-action implicit accept (#14632);
  malformed operands on recognized modifiers (#8971, e.g. extra count tokens)
  and unknown reject-message types also enter `UnknownActions` and therefore
  become `discard` on tolerant load / peer-sync.
  A future unknown non-empty action arriving directly in a mixed-version
  snapshot also fails closed: Rust maps it to `FilterAction::Discard`, and
  the kernel mirror — PRIMARY host-bound enforcement — renders `drop` and
  logs the drift. Pinned by
  `TestNftRuleFromTermUnknownActionFailsClosed` (known accept/discard still map
  correctly; unknown actions render `drop`).

  **IPv4 and IPv6 `from is-fragment` strict commit gates (#13955, #19333, #19334):**
  Linux IPv4 defragmentation (`ip_local_deliver` -> `ip_defrag`) and
  `nf_defrag_ipv6` (enabled unconditionally at `NF_INET_PRE_ROUTING` priority
  `-400` by xpf's inet-table `ct state` rules) both reassemble multi-fragment
  datagrams before `NF_INET_LOCAL_IN`, so the kernel `inet xpf_lo0` input chain
  (priority `0`) can never observe real wire fragments for either family, and
  presence-only IPv6 `exthdr frag exists` would also spuriously match offset-0
  first/atomic fragments in violation of the `#14631` trailing-only contract.
  Both renderers (`pkg/nftables/netlink_lo0.go` and
  `pkg/daemon/daemon_nft_term_lower.go`) therefore refuse IPv4 (`#13955`) and
  IPv6 (`#19334`) lo0 `is-fragment` terms atomically.
  `config.validateLo0IPv4FragmentStrict` and
  `config.validateLo0IPv6FragmentStrict` (wired in
  `runUniformGatesFirewallNAT2`) hard-reject any `interfaces lo0 unit 0 family
  inet|inet6 filter input` carrying `from is-fragment` (including dual-compiled
  `family any` filters and HA peer-effective `groups nodeN` views via #9619)
  pre-promotion at `commit check` / `commit`, preventing promotion/peer-sync of
  an uninstallable filter that would otherwise retain a stale kernel `xpf_lo0`
  table on day-2 and trap a subsequent restart on the cold-boot fence with the
  #10751 early host-input barrier held unbounded. Tolerant load / HA peer-sync
  (`lenientLo0IPv4Fragment19333` / `lenientLo0IPv6Fragment19334`, #1960) warns
  while preserving the fail-closed runtime refusal until repaired, and
  `rollbackTargetAppliablePreflight` / `#9615` feed/DNS classifiers consult
  `config.Lo0IPv4FragmentRefusal` and `config.Lo0IPv6FragmentRefusal` so
  `commit confirmed` refuses to arm over a legacy `#19333`/`#19334` active
  config and cannot strand kernel `xpf_lo0` on an unconfirmed candidate upon
  rollback timeout (#6707, #9615). Non-lo0 IPv4 and IPv6 transit filters,
  unattached filters, and lo0 output filters remain permitted.

  **Non-terminating `then` modifier policy (#3445, #19482):** the kernel lo0 chain is
  the PRIMARY enforcement for host-bound traffic, so a term's non-terminating
  `then` modifiers must not silently diverge from userspace. The policy is
  explicit per modifier — implement what nft can honor on a `hook input` chain,
  and WARN at commit for what it cannot, never silently drop:
  - **honored in nft:** `then log` / `then syslog` (both compile to `term.Log`)
    → a dedicated NON-TERMINATING rate-limited nft rule
    `<matches> limit rate 10/second burst 20 packets log prefix "xpf-lo0 <term>: "`
    (to journald) emitted strictly AHEAD of the term's unconditional
    counter/verdict rule(s) (#19482), and `then count <name>` → a NAMED nft
    counter (`counter name "<n>"`, the object declared once in the table body by
    `buildLo0FilterPayload`; `nftables.Lo0CounterName` sanitizes + prefixes the
    Junos name to a bare-safe `xpflo0_*` identifier). Splitting `limit + log`
    into its own non-terminating rule is load-bearing: Linux `nft_log` invokes
    `printk` synchronously in `NET_RX` softirq without `net_ratelimit()`, so
    rate-limiting bounds softirq/kmsg/journald load under remote floods, while
    keeping `limit` off the counter/verdict rule prevents a failing `limit`
    from short-circuiting the rule and skipping counters or verdicts (fail-open).
    On a `reject` term, ONE shared rate-limited log rule precedes both reject
    legs so mixed TCP+UDP floods share one per-term log budget. On an authored
    `then next term`, `log` and `count` each emit non-terminating rule(s) with
    no verdict.
  - **warned, not mirrored:** `then policer` (a Junos bandwidth+burst token
    bucket with a configurable then-action — nft `limit` cannot reproduce the
    rate mapping or the loss-priority action), `then dscp` (traffic-class
    rewrite) and `then forwarding-class` (egress CoS selection is meaningless for
    locally-delivered host-bound traffic). `config.validateLo0FilterKernelMirror
    Warnings` emits a commit WARNING naming the family/filter/term/modifier so the
    operator knows the kernel host-bound path will not enforce them; userspace
    stays authoritative for whatever lo0-filtered traffic actually reaches the
    XSK. `then loss-priority` is already reported globally inert by
    `validateFilterLossPriorityWarnings` (#2507), which subsumes the mirror gap.
    **`then routing-instance` (#3724 M04):** a PBR term terminates as `accept` on
    the kernel mirror (see the disposition bullet) — the verdict IS honored, but
    the kernel `hook input` chain cannot perform the route selection the term
    requests. `validateLo0FilterKernelMirrorWarnings` warns at commit that the PBR
    route selection is silently not performed on the primary host-bound path
    (userspace-dp stays authoritative for lo0-filtered traffic that reaches the
    XSK). Pinned by `TestLo0FilterKernelMirrorRoutingInstanceWarns`.
  - **`reject` (#3445 H10):** faithfully mirrors the userspace reject-reply
    synthesis (`userspace-dp` `poll_descriptor/reject_reply.rs`) — a TCP RST for
    TCP, an ICMP/ICMPv6 administratively-prohibited Destination Unreachable for
    everything else. nft cannot pick the reply protocol within ONE rule, so a
    reject term emits TWO: a TCP-only `reject with tcp reset`, then a
    family-agnostic `reject with icmpx type admin-prohibited` (icmpx selects
    ICMP vs ICMPv6 from the packet, so the same pair is correct in both rendering
    passes). The pre-fix bare `reject` sent ICMP port-unreachable for ALL
    protocols (including TCP) — a different wire response than userspace.
  Because a term can now lower to zero to three rules (e.g., a logged `reject`
  emits one rate-limited log rule plus two reject legs, #19482), the lo0 table
  uses the atomic `add table; delete table; table { ... }` idiom (shared with
  the host-inbound table) instead of the prior `flush table`: `flush` does not delete
  named counter objects, so redeclaring a `then count` counter on the next commit
  would collide ("File exists"). A consequence is the lo0 counters reset to zero
  on every rebuild — nothing scrapes them, so there is no metric impact. Pinned by
  `TestNftRuleFromTermLogMirror`, `TestNftRuleFromTermCountMirror`,
  `TestLo0PayloadSharedCounterDeclaredOnce`, `TestNftRuleFromTermRejectVsDiscard`,
  `TestNftRuleFromTermPrefixListExcept`, `TestLo0FilterPayloadFlushIdiom`, and (config
  side) `compiler_lo0_mirror_modifiers_3445_test.go`.

  **Address / prefix-list lowering mirrors userspace (#3433):**
  `nftRulesFromTerm` lowers each direction's `source-address` /
  `destination-address` + `source-prefix-list` / `destination-prefix-list`
  scope through the SHARED userspace resolver
  (`dpuserspace.ResolveFilterPrefixListAddrs`) so the kernel mirror uses the
  EXACT empty-set / except / positive-wins / `any`-no-constraint semantics of
  the userspace matcher (`filters.go` + `userspace-dp` `filter/engine/matching.rs`
  `nets_match_v4/v6`). `nftAddrPredicate` then family-filters the resolved set
  for the chain's family and renders the predicate. The replaced raw string
  concatenation diverged on every one of these shapes (codex-094 H01-H05/H09):
  a positive literal `any` is no constraint (match ALL, NOT the unloadable
  `ip saddr any`); a constrained-but-empty POSITIVE scope (defined-empty or
  lenient-unresolved prefix-list, all-malformed literal, or a wrong-family
  literal such as a v4 CIDR in an inet6 filter) matches NOTHING — the rule is
  SKIPPED (a term that matches nothing has no enforcement), fail-CLOSED rather
  than the pre-fix "no predicate -> match ALL sources" fail-OPEN; an empty
  EXCEPT scope is match-all (no predicate); a non-empty except is the nft
  negated set `saddr != { ... }`; and a leniently-loaded MIXED positive+except
  in one direction is positive-wins (the except side is dropped, never folded —
  mirroring `resolvePrefixListAddrs`, hard-rejected at commit by #3359). An
  UNRESOLVED positive prefix-list ref combined with an `except` ref (both refs
  unresolved, no resolved positive scope — reachable only on the tolerant /
  peer-sync path, rejected twice at strict commit) is lowered ACTION-AWARE and
  fail-CLOSED (#5225): the empty positive is NOT the match-any universe (it is a
  specific scope that did not resolve), so the #4338 "any except X" compose is
  refused — an `accept`/PBR/modifier term matches NOTHING (never admit an
  unresolvable set; pre-#5225 it composed to match-ALL = admit every packet,
  fail-OPEN), while a `discard`/`reject` term keeps match-ALL so the deny still
  drops broadly (a deny that matched nothing would fall through to a later
  permit — the #5097 concern). Because the lo0 mirror threads `term.Action`
  through the shared resolver, its predicate matches the userspace verdict for
  this shape too. A malformed or wrong-family literal is also an operator-visible commit error
  (`validateFilterAddressLiteralsStrict`, lenient-downgraded on the peer-sync /
  load path — #1960 no-brick). Pinned by `TestNftRuleFromTermAddressSemantics3433`,
  `TestNftRuleFromTermWrongFamilyMatchesNothing`, and (config side)
  `firewall_address_literal_3433_test.go`.

  **A MALFORMED address token fails the install CLOSED (#6512).** #3433 dropped
  a malformed token silently, so an ALL-malformed positive list reached
  "constrained + empty -> match nothing". A PARTIALLY malformed positive list
  installed a NARROWED rule — a `discard`/`reject` term enforcing a smaller
  address set than the operator wrote, with the dropped range falling through
  to the implicit accept (fail-OPEN). And an EXCEPT list narrowed to empty takes
  the "empty except -> match ALL" arm above, so the direction becomes
  UNCONSTRAINED (fail-OPEN in the other direction) — which is why "skip the bad
  entry" can never be the fix here. Both builders now refuse:
  `nftFamilyAddrs` (oracle) keeps the token VERBATIM so `nft -f -` rejects the
  whole ruleset, and `filterFamilyAddrs` (`pkg/nftables/netlink_lo0.go`, the
  production builder) returns an error that fails the plan and aborts the
  install — the same posture both already had for an unrepresentable port / DSCP
  token (#6405). Wrong-family literals remain family-filtered.
  Match-any tokens (`any`, `0.0.0.0/0`, `::/0`) retain their universe semantics
  per family: positive scope matches the full family, while `any except` matches
  no addresses and skips the term (#13173).

  Fail-closed here does not mean fail-to-boot (#1960): the install error makes
  `applyLo0Filter` install the #6476 cold-boot fail-closed fence (lifelines
  exempt, mandatory L3 / return traffic admitted) and the boot apply logs and
  discards the error, so an already-persisted config still loads — it just does
  not get a kernel filter that differs from what the operator wrote. On the
  strict COMMIT path the commit now fails with the malformed token named,
  instead of silently installing the narrowed filter.

  Detection is on the TOKEN, not on the #6463 `AddressUnrepresentable` marker,
  because that marker is derived from `term.UnknownAddresses` — malformed
  LITERAL `from source-address` / `destination-address` tokens only. A malformed
  entry inside a referenced `policy-options prefix-list` reaches this lowering
  through `ResolveFilterPrefixListAddrs` with the marker unset, and is not
  rejected at strict commit either (`validateFirewallPrefixListReferencesStrict`
  validates that the REFERENCE resolves, not that its entries parse). Pinned by
  `pkg/nftables/netlink_lo0_addrs_6512_test.go` (builder fails closed; wrong-family
  and placeholder tokens still lower) and
  `pkg/daemon/lo0_addr_failclosed_6512_test.go` (the token reaches the builder
  from a prefix-list on the ordinary commit path; a failed build fences and
  surfaces the error).

  **ICMP type/code lowering mirrors userspace (#3483):** `nftRulesFromTerm`
  renders `icmp-type` and `icmp-code` as INDEPENDENT predicates, each gated
  only on its own value list — `icmp[v6] type <set>` when `len(ICMPTypes) > 0`
  and `icmp[v6] code <set>` when `len(ICMPCodes) > 0` (family selects `icmp`
  vs `icmpv6`). This matches both userspace projections: `filters.go` emits
  `ICMPCodes` gated only on `len > 0`, and the Rust matcher tests
  `icmp_code_match_enabled` in a block separate from `icmp_type_match_enabled`.
  The pre-fix nft mirror nested the code predicate inside
  `if len(term.ICMPTypes) > 0`, so a code-only term (`from protocol icmp
  icmp-code 4 then discard`, no `icmp-type`) dropped the code match on the
  kernel lo0 path — the kernel mirror then matched BROADER than userspace (a
  `discard` dropped ALL ICMP fail-closed-over-broad, an `accept` admitted ALL
  ICMP fail-open). Pinned by `TestNftRuleFromTermICMPCodeOnly` (v4 + v6 +
  multi-value, code-only) and `TestNftRuleFromTermICMPTypeCode`.

  **Protocol / DSCP lowering normalizes through the shared resolvers (#3436):**
  `nftRulesFromTerm` resolves each `from protocol` token through the shared
  `appid.ProtocolNumber` SSOT (the same resolver the commit gate
  `filterProtocolResolvable` and the userspace matcher `ip_proto.rs` use) and
  emits the NUMERIC nft `l4proto` token (`meta l4proto 47`, set form
  `meta l4proto { 47, 6, 50 }`). It resolves each `dscp` / `traffic-class` token
  through the `dataplane.DSCPValues` SSOT (case-insensitive, numeric 0..63
  pass-through) and emits the numeric `ip[6] dscp` value. The pre-fix code
  emitted both tokens RAW (codex-094 H08/M01): nft does not share the Junos
  alias table — `meta l4proto junos-gre` / `junos-tcp-any` / `ipip` is a parse
  error that rejects the whole atomically-loaded lo0 table (legitimate commit
  broken) or, on the lenient/peer-sync path, leaves the kernel mirror absent
  while userspace stays armed. Likewise nft's DSCP names are lowercase only and
  do not cover every xpf code point — an upper-case `EF` (accepted
  case-insensitively at commit) and `be` (best-effort, which has NO nft name)
  both failed the atomic load. Emitting numeric values is unconditionally
  nft-safe and matches the SAME protocol / code point as userspace. An
  unresolvable token cannot reach a committed config (the commit gate rejects
  it); on the lenient path an unresolvable protocol is dropped with a warning
  and an unresolvable DSCP token falls back to its lower-cased form. Pinned by
  `TestNftRuleFromTermProtocolAliases`, `TestNftRuleFromTermProtocolMultiAliasSet`,
  `TestNftRuleFromTermDSCP`, and `TestNftRuleFromTermDSCPNamesAndCase`.

  **TCP-flags lowering fails CLOSED on an unrepresentable expression (#5512):**
  a representable `tcp-flags` value lowers through the commit-validated
  `config.ParseTCPFlagsExpression` to the canonical masked-equality form
  (`meta l4proto 6 tcp flags & (syn | ack) == syn`, #3231). An UNREPRESENTABLE
  expression — a `|` disjunction, a De-Morgan negated group, an unknown flag, a
  dangling `!`, a `&` with no operand — cannot reach a committed config
  (`compileFirewall` + the #5455 strict gate reject it), but the LENIENT load
  path (peer session-sync, a #1960 fail-closed load-downgrade, a mixed-version
  snapshot) admits the term with only a warning. The pre-#5512 mirror then
  DROPPED the tcp-flags predicate and emitted the term's configured verdict,
  WIDENING it: an `accept` term meant to admit only a specific flag combination
  (`syn & !ack`) admitted EVERY TCP segment it scoped — a control-plane
  fail-OPEN on the PRIMARY host-inbound path. `nftRulesFromTerm` now fails the
  term CLOSED instead: it emits a per-TERM terminating `drop` of the term's
  scoped traffic (`<match> meta l4proto 6 drop`) regardless of the term's
  configured action, so an `accept` term's traffic is DENIED, a `discard`/`reject`
  term still denies, and a fall-through / routing-instance term terminates as a
  drop rather than continuing permissively. This mirrors the userspace direction
  (`filters.go` sets `TCPFlagsUnparseable` and the Rust filter compiler raises
  `SnapshotIntegrityError::UnrepresentableFilterTCPFlags`), but per-TERM: the fix
  must NOT reject the whole atomically-loaded lo0 table (that leaves NO host
  filter = fail-OPEN, the trap the pre-#3231 comma-join hit). The `meta l4proto 6`
  guard scopes the drop to TCP (a tcp-flags constraint only ever matches TCP in
  the userspace matcher `per_packet_l4_matches`), so a tcp-flags-ONLY term does
  not lower to a bare `drop` that would deny ALL host-inbound traffic. Pinned by
  `TestNftRuleFromTermTCPFlagsUnrepresentableFailsClosed` (RED-on-revert: the
  reverted arm emits `meta l4proto 6 accept`, the widen) and
  `TestLo0FilterPayloadUnrepresentableTCPFlagsParses` (the emission parses under
  `nft -c -f -`, proving it never fails the whole ruleset).

  **flexible-match-range is MIRRORED, and an unrepresentable one matches
  NOTHING (#6804):** before this the lo0 mirror had no handling for
  `from flexible-match-range` at ALL — the netlink spec (`Lo0FilterTerm`) had no
  field for it, so the predicate was dropped at that boundary and the term
  rendered WITHOUT its narrowing. An `accept` term meant to admit only packets
  whose header bytes match a pattern admitted every packet it scoped: the same
  control-plane fail-OPEN #5512 fixed for tcp-flags, on the chain that is the
  PRIMARY enforcement for host traffic.

  A representable predicate now renders as nft's raw payload match,
  `@nh,<byteOffset*8>,<byteLen*8> & <mask> == <value>` for `layer-3`
  match-start (the network-header base) and `@th,...` for `layer-4`
  (the transport-header base, #14394 — the compiler has accepted layer-4
  since #3232 and the userspace matcher honours it; the kernel mirror
  previously dropped `MatchStart` and rendered every flex-match at the
  L3 base, a fail-open for `then discard` terms on host-bound traffic).
  The load is whole BYTES because nft loads byte-aligned; a sub-byte bit
  length is carried by the MASK, exactly as the userspace matcher does it, and the expected value
  is pre-masked on both sides (nft compares the masked load, so a value with bits
  outside the mask would never match — a silent never-match is a different fail
  direction but just as quiet). Since #14634 the field pair is MSB-aligned
  into the ceil-byte window on every renderer (the field starts at the
  byte-offset, bit-offset 0): a 4-bit field renders `& 0xf0 == 0x40`, not the
  low-nibble `& 0xf == 0x4` that compared the wrong nibble of the window.

  An UNREPRESENTABLE predicate — more than one named range (#5823), an
  unparseable numeric token (`UnknownFlexMatch`), a load width outside 1..4
  bytes, or a match-start other than `layer-3`/`layer-4` (#14394) — makes the term match NOTHING (no rule emitted), so later terms still
  run. That mirrors userspace, which poisons the term to
  `FlexMatchStart::Unsupported` so `flex_matches()` returns false. It is
  deliberately NOT the #5512 tcp-flags drop: a tcp-flags constraint only ever
  matches TCP so that drop can be scoped with `meta l4proto 6`, whereas a
  flexible-match-range has no natural narrowing — a term whose ONLY predicate was
  the flex-match would render a bare `drop` and deny ALL host-inbound traffic,
  turning a fail-open into a lockout.

  The width rules mirror the userspace snapshot builder exactly: a zero
  bit-length defaults to 4 (32-bit), and an oversized width is NOT capped to 4 —
  capping would compare only the truncated window and BROADEN the match (the
  #3406 fail-open), so it is reported unrepresentable instead.

  Pinned by `TestNftNetlinkParity/lo0_flexible_match_range` (three widths,
  including a sub-byte 12-bit case, diffed between the nft-parsed oracle and the
  real netlink install) and
  `TestNftNetlinkParity/lo0_unrepresentable_flex_match_matches_nothing`. The
  parity case is what makes the two renderers' agreement real rather than
  asserted — both go through the actual `nft` parser and the actual netlink
  install.
- host-inbound-traffic (`security zones <z> host-inbound-traffic`) is the
  PRIMARY kernel enforcement for host-bound traffic to a firewall interface IP
  / VRRP VIP (SSH, ping, OSPF/BGP to the box — #3070). Such traffic is shunted
  to the kernel by the XDP shim before reaching userspace-dp, so
  `daemon_nft.go:applyHostInboundFilter` builds an `inet xpf_hostinbound`
  table (same atomic flush idiom as lo0) via `buildHostInboundFilterPayload`,
  consuming `userspace.BuildZoneHostInboundViews(cfg)`. The chain registers
  `type filter hook input priority 10` (`nftHostInboundPriority`) — DISTINCT from
  the `xpf_lo0` chain's `priority 0` so this host-inbound backstop evaluates
  AFTER the operator's explicit lo0 input filter rather than at an
  implementation-defined order relative to it (#3364, see the lo0 bullet). Per
  host-inbound-CONFIGURED zone it accepts the listed system-services/protocols
  to that zone's addresses and DROPs the rest; the userspace-dp LocalDelivery
  check (`forwarding/host_inbound.rs`) is the secondary path for the XSK-reaching
  subset. **Address sources (#3172, #3224):** the per-zone destination address
  set is the de-duplicated union of (a) the live interface snapshot
  (`buildInterfaceSnapshots` -> `AddrList(FAMILY_ALL)`), which carries BOTH static
  `family inet[6] address` config leaves AND DHCP/DHCPv6-learned kernel addresses
  (the snapshot does no scope/flag/dynamic filtering, so a DHCP-addressed WAN's
  learned address IS scoped — the #3224 fail-open premise does not reproduce), and
  (b) RETH VRRP VIPs resolved from config (so the deny is scoped on the backup
  node too, where the VIP is not yet live). SLAAC is not a separate case: xpfd sets
  `IPv6AcceptRA=no` on every managed interface (`pkg/networkd`), so DHCPv6 is the
  only IPv6 dynamic path and the live snapshot captures it. **Refresh:** a
  DHCP/DHCPv6 lease callback classified for full recompile runs serialized
  `applyConfig`; the chain receives a second fence/re-render opportunity only if
  that apply reaches `applyTailReconciles`. A required protocol-gate error can
  return before that tail, leaving the address for a later applicable successful
  reconcile. **#5791:** `dhcpLeaseChangeRequiresRecompile` now classifies the
  management-only skip on the config-derived host-inbound LIFELINE set
  (`config.HostInboundLifelineSet` / `HostInboundLifelineInterface`, the SAME
  authority this fence uses), NOT the broad management-VRF name class
  (fxp*/fab*/em*). Only a TRUE lifeline (`fxp0` or an explicitly configured
  chassis-cluster control/fabric interface) takes the lightweight management-only
  branch; a zoned NON-lifeline DHCP interface (e.g. a standalone `fxp1`) now forces
  the full recompile that builds its address-scoped host-inbound fence, closing the
  addressless→addressed gap where the broad class exempted it from that reapply.
  **Gap-failure convergence (#11497):** if a day-2 real host-inbound install
  fails and the additive coverage-gap fence fails in the same apply, the daemon
  latches scoped retry debt and re-applies the active config every 30s until the
  real table succeeds. The loop is joined to the daemon lifetime; a successful
  gap fence alone is sufficient protection and does not create this debt.
  A content-identical DHCP T1/T2 renewal may also re-drive the config while
  this debt is owed, without making healthy renewals trigger recompiles.
  Since #16559 the renewal hook only nudges that retry loop (non-blocking
  wake channel); it never applies inline on the DHCP client goroutine,
  where an uncancellable `applySem` wait would deadlock against an apply
  that stops/restarts that client.

  **Lifeline exclusion — by INTERFACE and by address VALUE (#7284):**
  management/cluster-control interfaces (`fxp0` or explicitly configured
  chassis-cluster control/fabric links) are excluded from the address sets, so an
  address reachable ONLY through a lifeline is never denied. A management address
  ALSO configured on a non-lifeline interface is additionally withheld by VALUE
  from any drop set that would deny it with no
  accept — every host-inbound drop is destination-address-only with no `iifname`
  (#3718), so arriving on the lifeline cannot exempt it and only a value
  subtraction can. Before #7284 a zone with no stanza (#3405) or an unzoned
  interface (#4420) dropped NEW management connections to that address, and the
  #5566 conntrack reconcile flushed its ESTABLISHED ones. A zone that DOES admit
  the service keeps the address, because its accept already precedes the drop and
  that drop still expresses policy for every other service on it. `ct state
  established,related` and IPv6 ND + v4/v6 PMTUD control messages are accepted
  before any deny, which is what preserves HA control traffic. See
  `docs/host-inbound-service-matrix.md`, "Lifeline exclusion is by address VALUE,
  in the fence and the real table". A configured zone that resolves to zero
  recognized matches fails OPEN (no deny) rather than locking the zone out.
  **Unzoned interfaces (#4420 HI-2):** an interface that carries an address but
  is assigned to NO security zone is not covered by any per-zone view above, so
  before #4420 its firewall-local addresses fell through the chain's
  `policy accept` to the host stack with NO host-inbound admission — a fail-open,
  and a deviation from Junos (an interface not in a zone passes no flow /
  host-inbound traffic at all). `applyHostInboundFilter` now also scopes a
  catch-all DROP to those addresses (`userspace.BuildUnzonedHostInboundAddrs`,
  counted under the reserved `junos-host` sentinel label so the #3361 scraper
  reports them as `zone="junos-host"`). Lifeline INTERFACES are excluded and
  zoned addresses subtracted, so it never conflicts with a zone rule — but an
  unzoned drop carries NO service accept, so a management address shared onto an
  unzoned interface is denied outright here (see the lifeline note above); it is
  emitted only when the zone model is in use (>= 1 zone), so a
  bootstrap / zoneless box is left untouched. Unzoned interfaces are not
  AF_XDP-bound, so the kernel nft deny is the sole and sufficient enforcement
  point (no userspace-dp change). **Known limitation (#4420 HI-1):** the chain
  matches destination address only, so host-bound MULTICAST / BROADCAST (OSPF /
  RIP / VRRP / PIM link-local groups, limited / directed broadcast) is not scoped
  by any `daddr` set and still falls through `policy accept` — it is NOT
  subjected to the per-zone host-inbound protocols admission (a Junos-parity
  gap). Closing it needs per-zone ingress-interface (`iifname`) multicast
  admission in lockstep with the Rust classifier and is a behavior / hardening
  change (a zone running a routing protocol in FRR without the matching
  `host-inbound-traffic protocols` knob relies on today's accept), so it is
  tracked separately rather than folded here.
  Token→nft mapping (`hostInboundServiceMatches`/`hostInboundProtocolMatches`)
  mirrors the Rust classifier and must stay in sync. **Structured SSOT (#3627
  B1a):** since #3627 these two functions no longer carry their own hard-coded
  nft strings — they RENDER (`renderHostInboundMatches`) the single structured
  token→tuple SSOT `config.HostInboundServiceMatch` / `HostInboundProtocolMatch`
  (`[]config.L4Match{Proto, Ports, ICMPType, Reject}`). The same table backs the
  `request security match-policies` host-inbound classifier
  (`dataplane/userspace.ClassifyHostInbound`), so the reported admitting token
  cannot drift from the port the kernel opens. The render is byte-identical to
  the pre-#3627 strings, proven by
  `TestHostInboundNftRenderGoldenByteIdentical`; a per-tuple Rust parity test is
  a deferred follow-up (the domain-parity guards still hold). The authoritative
  operator-facing token→port matrix across all three surfaces (Go SSOT allowlist,
  this nft mirror, the Rust AF_XDP classifier), including the deliberate
  narrowings and the ident-reset divergence, is
  `docs/host-inbound-service-matrix.md` (#3619). **ident-reset (#3310):**
  `system-services ident-reset` is NOT a plain admit — Junos actively RESETS
  inbound ident (auth/TCP-113) probes. Its nft verdict
  (`hostInboundServiceAction`) is `reject with tcp reset` (the first `reject`
  rule in `xpf_hostinbound`), emitted before the catch-all drop, so the kernel
  synthesizes an RFC-correct RST and 113 is NEVER opened to the host.
  `any-service` precedence wins (a fully-open zone admits 113 and emits no
  ident-reset reject). **#3226:** `all` does NOT shadow it — `all` expands to a
  named-service set that CONTAINS ident-reset, so the chain emits the reject
  rule. The verdict is taken from the EXPANDED token
  (`config.HostInboundServiceTokenExpansion` in `hostInboundMatchSet`); keying it
  on the authored token would render `tcp dport 113 accept` and admit the very
  probes the per-token form resets. The Rust AF_XDP secondary path does NOT
  reset — it simply drops 113 (the classifier ident-reset arm contributes nothing
  to the admit set), a documented divergence on the near-nonexistent
  DNAT/static-NAT-to-113 path. Tests: `host_inbound_nft_test.go` (accept-listed /
  deny-rest fail-on-revert, no-stanza-no-deny, lifeline-never-denied,
  `any-service`-opens-zone, ident-reset emits-reset /
  `any-service`-suppresses-reset / nft-parse-check),
  `host_inbound_all_scoping_3226_test.go` (`all` scoped-not-blanket, `all`
  renders the ident-reset RESET verdict, `any-service` still blanket),
  `host_inbound_parity_test.go` (ident-reset reject-verdict parity).

  **`system-services all` scoping (#3226):** `all` is no longer a full admit. It
  expands to the union of the named system-services (excluding the xpf-only
  `gre` and `r-exec`/`rexec` extensions, which Juniper's service list does not
  define) via `config.HostInboundAllExpansionServices`, exactly as
  #3199 scoped `protocols all` to the routing set, so an `all` zone now renders
  per-service accepts PLUS the catch-all drop instead of a bare
  `<fam> daddr <addrs> accept` with no deny. `hostInboundAllowsAll` therefore
  matches `any-service` alone. Junos scopes `all` to "traffic from the defined
  system services available on the Routing Engine" and its service list carries
  no raw IP protocol, so the pre-#3226 blanket admit of GRE/ESP/OSPF/PIM/VRRP was
  a fail-OPEN. No-op on every shipped config (each puts `all` on the
  lifeline-only `control` zone, which contributes no host-inbound addresses).
  The union must equal Juniper's DEFINED-service set in both directions, so the
  same change adds the services xpf did not recognize at all — `r2cp`,
  `reverse-ssh`, `reverse-telnet`, `rpm`, `lsselfping`, `tcp-encap`, `appqoe`,
  `high-availability`. Without them a scoped `all` denied a defined service AND
  the operator could not name it (strict validation rejects tokens outside the
  same allowlist), a fail-CLOSED regression rather than an over-admit closed.
  The union's membership is DERIVED at test time from Juniper's published YANG
  module, vendored whole and gzipped at
  `pkg/config/testdata/junos-es-conf-security@2024-01-01.yang.gz` and PARSED by
  `pkg/config/host_inbound_tokens_test.go` under a pinned SHA-256 — not from the
  prose reference pages, which are individually incomplete and had this set
  wrong three times.
  Of those, only `reverse-telnet` (tcp 2900), `reverse-ssh` (tcp 2901) and
  `lsselfping` (udp 8503) render a match: the first two carry explicit YANG
  platform defaults, the third is RFC 7746 / IANA. The rest are in
  `config.HostInboundUnportedSystemServices` — recognized, in the `all` union,
  but rendering NOTHING, because xpf has no authoritative listening port to
  admit for them (Junos documents rpm/r2cp as operator-configured; the rest are
  simply unsourced) and a guessed port would open an unused port while still
  denying the one actually in use. Naming one explicitly draws a WARN-only commit advisory.
  Full write-up: `docs/host-inbound-service-matrix.md`.
  **Counted drops + scrape (#3361):** each per-zone/family catch-all drop is
  `<fam> daddr <addrs> counter name "<n>" drop`, where `<n>` =
  `nftables.HostInboundDenyCounterName(zone, family)` (encoding
  `xpfhi_<family>_<len>_<zone>`, reversible even when the zone name contains
  `_`/`-`). The `<zone>` segment is passed through `sanitizeNftIdent` (maps any
  byte outside the bare-safe nft set `[A-Za-z0-9_.-]` to `_`, length-preserving),
  because the counter is emitted both as a REFERENCE (above, quoted — nft accepts
  it) AND as a DECLARATION. **The DECLARATION is emitted UNQUOTED
  (`counter <n> { }`, #3578):** nft v1.1.6 rejects a quoted name in declaration
  position (`counter "<n>" { }` → `syntax error, unexpected quoted string`),
  which previously aborted the whole atomic `nft -f` load so the host-inbound
  chain never installed. For an exotic zone name carrying nft-unsafe bytes
  (commit blocks only `/`) the sanitized form is what surfaces as the Prometheus
  zone label, and two such zones can collide onto one counter (metric
  aggregation only — DROP rules stay per `(zone, daddr)`). The named counter
  objects are declared at the top of the table body,
  so the table now uses an `add table` / `delete table` / recreate idiom instead
  of lo0's plain `flush table`: `flush` keeps named objects, so redeclaring the
  counters on the next commit would collide ("File exists"). delete+recreate also
  drops a stale counter for a zone that no longer enforces. A consequence is that
  these counters reset to zero on every table rebuild (every commit + every
  DHCP/DHCPv6 address change that re-renders the chain); Prometheus `rate()` reset
  detection handles this. `pkg/nftables.ReadHostInboundDenyCounters()` reads the
  counters back via netlink (no nft shell-out) and the API collector
  (`pkg/api/metrics_counters.go:collectHostInboundKernelDenies`) exports them as
  `xpf_host_inbound_kernel_denies_total{zone,family}` (REST aggregate
  `host_inbound_kernel_denies`). This is the PRIMARY host-inbound enforcement
  path and is DISTINCT from the userspace-dp `xpf_host_inbound_denies_total`
  (`GlobalCtrHostInboundDeny`, #3326) — they are not double counts. Before #3361
  these kernel drops were uncounted and `host_inbound_denies` stayed 0 even while
  the firewall was actively denying control-plane traffic. The #5644 cold-boot
  fail-closed FENCE re-creates that blind spot on purpose (it renders catch-all
  DROPs with NO named counters), so `ReadHostInboundDenyCounters` reports the
  present-but-counterless table as `HostInboundTableCounterless` and the API
  marks that zero non-authoritative rather than publishing it (#5719). Adding a
  named counter to the fence would silently re-certify the zero.

  **VRF ingress ownership (#11331/#12034):** LOCAL_IN reports an enslaved
  packet's `iifname` as its `vrf-<ri>` master; `meta sdifname` recovers the
  member netdev. Coarse host-inbound service rights and fine `junos-host`
  source denies therefore pair the master with each zone-owned member, so
  sharing a VRF does not broaden one zone's policy to its co-members.
  WireGuard outer-source owner-zone admits use the same member pairs in the
  normal filter and cold-boot/gap fences; mismatches drop before broad replies.
  Ambiguous non-VRF ingress still uses destination-owner service rights before a
  fail-closed catch-all; its unmatched drop shares the reserved `junos-host`
  counter with unzoned drops. The daemon emits one WARN on entry and one INFO
  on recovery; see `docs/log/10431.md`.

## RPM + ip-monitoring wiring (#1827)

- `daemon_rpm.go` — config-hash-gated RPM probe lifecycle
  (`reconcileRPM`, applyConfigLocked step 17b): probe-set restarts remain
  hash-gated, while unchanged-hash reconciles and link/address notifications
  verify configured fwmark rules and pinned host routes. Drift stays held unless
  `LinkByName` confirms the installer-backed egress exists with `IFF_UP` clear;
  missing or unreadable egress state remains unknown and held. An admin-down
  egress remains probeable so bound sends feed `ENETUNREACH` loss to RPM. With
  no pin installer, every pin stays held even while down because no retry can
  back it after a later link-up. The managed loop retries on the next tick
  (30 s fallback), resubscribes closed link/address channels after backoff,
  then verifies all pins to resync. Also owns the §4.4 HA gating scope
  (`filterRPMForHAGating`): gating is per RPM test (#15074) — a probe whose
  tests bind RETHs in different RGs runs exactly the tests this node is
  primary for, deterministically, instead of picking one probe-wide RG.
  Source-address→VIP matching is canonical (`netip.Addr`, `Unmap`,
  #16639): unit addresses and `vrrp-group` virtual-addresses key the
  VIP map by parsed address, so a non-canonical IPv6 spelling on
  either side still gates by the VIP owner's RG.
  The first hash-gated apply of a process also bursts every
  ip-monitoring-referenced runnable probe (#16636, `rpmFirstReconcileDone`):
  a restarted daemon has no verdict and would otherwise render an empty
  overlay for (successive-loss-1) x test-interval. `reconcileRPMMode` also
  snapshots per-RG primaryship once per reconcile (`rpmObservedRGPrimary`,
  #19514) so an ordinary `reconcileRPM` observing an RG `false -> true`
  promotion ahead of the debounced `scheduleIPMonGating` callback still fires
  `ApplyWithProbeBurst` for newly un-gated ip-monitoring probes on promoted
  RGs instead of starting them at normal cadence and consuming the hash diff.
- `daemon_ipmon.go` — `assembleFRRConfig` (the SOLE `frr.FullConfig`
  constructor, shared by the full apply path and the routes-only
  actuator) + `actuateRouteOverlay` (FRR re-render → snapshot publish
  via `PublishRouteOverlaySnapshot` → `BumpFIBGeneration` ONLY after
  publish success, under `applySem`). The ip-monitoring engine lives
  in `pkg/ipmon`; RG transitions re-evaluate gating via
  `reconcileIPMonGating` from `reconcileRGState` and, off the event
  goroutine via `scheduleIPMonGating` (#16690), from the
  `handleClusterEvent` ownership edges and the `tr.Changed` arms of
  `watchVRRPEvents` — the event paths consume the rg-state edge, so
  the reconcile safety net alone would see `Changed=false` and skip it.
  Daemon-assembled static routes render an omitted Junos preference as
  explicit FRR distance 5 before any VRF/table suffix (#17699/#9942/#12514).
- `daemon_route_listener.go` filters kernel route events through
  `routing.LearnedRouteTableIDs` and marks a `pkg/coalesce` loop rather than
  publishing per event; subscription gaps and errors mark it as well. Coalesced
  actuation acquires `applySem` and republishes the routes-only snapshot. A
  confirmed changed publish is followed by a FIB-generation bump; an
  unconfirmed bump remains retryable even when the next publish is a duplicate.

## RG-edge FRR reconcile is coalesced (#18561)

`scheduleFRRHAReconcile` no longer starts one applySem-holding
`frr-reload.py` per RG ownership edge. The first edge of a burst arms a
`frrHAReconcileDebounce` (250 ms) timer, and edges that arrive while it is
armed join it. The timer runs one reconcile, which reads the active config
and cluster state at run time. An edge that lands after the timer fired arms
a new one, so no edge is lost (`daemon_frr_ha_coalesce.go`).

Why: on a crash takeover the election promotes every RG at once. Each
promotion's synchronous `republishConnectedRGSync` (#16270) takes applySem,
and each earlier edge's reload held it for 300-600 ms. On the loss cluster
RG2 (LAN) became active 0.62 s after RG1. The helper FIB does not depend on
FRR for transit forwarding, so the debounce only delays the kernel and
routing-protocol view by 250 ms. Cells: `frr_ha_coalesce_18561_test.go`.

Coalescing alone did not fix the crash case: the coalesced reload still
held applySem for 300-600 ms, and on loss RG2 activated 0.45 s after RG1
because its republish queued behind it. `runFRRHAReconcile` therefore
renders under applySem (the render reads the active config and cluster
ownership and stays ordered against config applies) and runs the reload
AFTER releasing it. `frrApplySeq` keeps that out-of-lock apply from
overwriting a newer config. An HA render captures two values under
applySem: `frrApplySeq` (bumped by every HA render and by every RG ownership
edge, so a render that predates an edge, including a demotion, is never
applied) and the FRR manager's `UnconditionalWriteGeneration` (moved only
by a predicate-free managed-section write that actually happened: the commit
path's `ApplyFull` or a `Clear`, such as the fail-closed boot clear). A
commit-path render that `ApplyFull` refuses before writing therefore does not
cancel the HA reload, and neither does an older HA render that is still
writing when a newer one is taken: HA renders order among themselves by the
sequence alone (seat T found the older write dropping the newer render when
`WriteGeneration`, which counts every write, was compared).
`applyFRRConfigIfCurrent` applies only while both are unchanged and no
factory reset is in progress. The FRR manager judges that predicate under
its build lock (`buildMu`, which also serializes the managed-section build
and its gauges) before building, and again under `reloadMu` immediately
before the write; a superseded render returns `frr.ErrFRRApplySuperseded`
and writes nothing. With `buildMu` and the reset barrier in place the
recheck under `reloadMu` and the HA render's own sequence bump are
defence-in-depth (a render overtaken while it waited on `buildMu` skips a
write that the overtaking render would replace anyway); both are pinned by
cells (`TestPredicateRecheckedBeforeWrite18561`,
`TestFRRHARenderSupersededByLaterWrite18561`). `factoryReset` calls `frr.Manager.BuildBarrier` right
after raising its reset flag, so no HA write can follow the wipe's
managed-section strip.

The 250 ms debounce applies to demotion edges as well as promotions. For a
demotion it delays the kernel/routing-protocol withdrawal of the RG's
routes; the helper FIB is republished on the edge itself. An HA render taken
before the demotion edge is superseded by it unless it has already passed
its last check (under `reloadMu`) when the edge lands. A render past that
check still writes and reloads FRR with the RG's routes, and they stay
advertised until the edge's own reconcile, at least 250 ms later, withdraws
them. The predicate narrows that window to one write-and-reload; it does
not close it.

The RG-edge ip-monitoring gating reconcile (`scheduleIPMonGating`, #16690)
is coalesced behind the same debounce (`ipmonGateHA`). When the gate
changes it holds applySem across an FRR reload and a snapshot publish (the
#3757 FRR-before-snapshot order needs both under one hold). On loss
(0.0.26110) it started between RG1's and RG2's crash activations and RG2
went active 0.52 s after peer loss; after the debounce, one run reads the
gate predicate once the burst of activations has finished.

## Demotion edge withdraws routes only after rg_active=false (#18620)

`handleClusterEvent` schedules the three route-withdrawing reconciles of a
cluster demotion edge only AFTER the `SetRGActive(false)` write:
`scheduleFRRHAReconcile`, `scheduleConnectedRGRepublish` and
`scheduleIPMonGating`. This is the demotion twin of #16270, which publishes
the connected rows BEFORE `SetRGActive(true)` on promotion.

Why: they used to be scheduled at the top of the handler. The connected-RG
republish is an async goroutine on applySem, and it raced `UpdateRGActive`
for the userspace manager's lock. On loss it won on about one demotion in
ten. The helper then held a FIB without the RG's connected rows while it
still forwarded the RG, for the 50-80 ms until the HA update landed.

In that window, live SNAT sessions were revoked on their first FIB-stale hit
(the #16215 StaleSourceNat path, +12 to +16 sessions per window). The next
packet minted a #7770 punt seed that shadowed the flow when the RG returned:
the 3-500 s ping and iperf outages of #18620.

The schedules stay asynchronous; a demotion does not wait on applySem. The
FRR and ip-monitoring reconciles are debounced 250 ms, so they reordered only
when `SetRGActive` itself was delayed past that. Scheduling them after the
write orders them by construction. `injectBlackholeRoutes`, which still runs
before the write, is a no-op on the userspace dataplane and cannot move the
helper FIB.

The manager-side hold in pkg/dataplane (`helperActiveRGsLocked`) is the
second half: no publisher can withdraw an RG's connected rows before the
helper's acknowledgement. This ordering is what guarantees a withdrawal
publish happens once that acknowledgement has landed.

The schedules run even when the write FAILS. The reconcile retry that later
lands it schedules none of them. The rows themselves stay held until the
helper acknowledges, so scheduling here cannot withdraw them early. When the
retry's ack does land, the manager's release hook
(`wireUserspaceRGRouteHooks` -> `onHelperReleasedRGs`) schedules the
withdrawal.

Cells, in `demotion_route_order_18620_test.go`:
- the ordering cell. The SetRGActive fake holds for 150 ms, and on revert the
  publish lands inside the hold;
- the failed-write cell;
- `helper_release_republish_18620_test.go`, for the hook wiring.

## A RETH data member that lost its XDP shim: the peer takes the RG (#19140)

#19110 makes a configured RETH data member with no XDP shim (absent, not
attached, a foreign program) a takeover-readiness reason. That stops a
STANDBY from taking the RG. It did nothing for the PRIMARY: the link is up, so
the interface monitor charges no weight, and readiness gates only promotion.
Meanwhile the #10302 fence drops that member's kernel-path transit and AF_XDP
never sees it. Nothing re-attaches automatically (#19110 removed that), so the
RG's traffic on that RETH was black-holed until a commit or a link event.

The producer (`member_shim_debt_19140.go`) runs on the transit-gate tick
(`reassertTransitGate`: every second and on every XDP link event). It reads
#19110's readiness classification lock-free (`DataMemberShimVerdict`,
`pkg/dataplane/README.md`).

**How it decides:**
1. **Positive evidence only.**
   - MISSING starts or extends an episode, keyed per member.
   - ATTACHED ends it.
   - NOT-REQUIRED (administratively disabled, or non-Ethernet framing for
     this config and device) never accrues debt and does not block a clear.
   - UNVERIFIED changes nothing: an episode is held, neither advanced nor
     reset, and debt is neither installed nor cleared. A snapshot older than
     3 s, or none at all, is unverified for every member. A primary is never
     demoted on the absence of evidence.
2. **Grace.** An RG is charged `cluster.RethMemberShimMonitorIface` (a marker
   with no weight) when one of its members has been continuously missing for
   `memberShimDebtGrace` (10 s) and is missing NOW. Only the RGs of the RETHs
   that member serves are charged, never RG0.
3. **Clear-hold.** The debt clears once every member of the RG has been
   attached or not-required for `memberShimClearHold` (10 s) and is so NOW. A
   flutter inside the hold keeps it.
4. **Config removal.** An RG whose RETH members all left the configuration
   loses its debt.
5. **Every node is charged, standby too.** A charged node never requests an
   RG, so two equally broken nodes leave it where it is.

Grace and clear-hold are named constants with no config knob (coordinator
decision, 2026-11-16).

**What the cluster does with it** (`pkg/cluster/README.md`, "RETH
member-shim debt and the peer-driven takeover"):
- the owner carries the debt as a heartbeat marker and never yields on it;
- a healthy peer requests the RG through the ordinary transfer protocol, on
  its own live readiness, so no readiness value crosses the wire;
- a lone owner, or one whose peer predates #19140, keeps the RG;
- two charged nodes do not move.

The daemon's readiness pass (`reconcileRGState`) queries userspace readiness
per RG via `TakeoverReadyForPeerRG(peerAlive, rgID)` (#19176), so a broken or
unverified RETH member on RG2 does not mark RG1 not-ready in `SetRGReady` (while
truly node-global reasons and any member with an undeterminable RG fail closed
to all data RGs). `memberShimTransferReadiness(rgID)` applies the same per-RG
scoping and unknown-RG fail-closed rule at live transfer reservation.

**Level-triggered** (r23 P3-2): every tick re-installs a charge the producer
still holds when the cluster no longer carries it (`HasMonitorDebt`, which runs
no readiness callback). Removing and re-adding an RG in one commit purges its
monitor weights (the #8338 class); an edge-triggered producer never charged it
again. The re-install logs a WARN.

**What it does not do:** re-attach the shim (recovery is still a commit or a
link event), demote RG0, or act on unverified evidence.

**What an operator sees:**

    cluster: a RETH data member of this redundancy group has no XDP shim; charging the RG member-shim debt: ...

at ERROR, with `rg`, `member`, `detail` and `missing_for`. When it clears:

    cluster: RETH member-shim election debt cleared

at INFO, with `why`. The peer that requests the RG logs, at WARN on its first attempt:

    cluster: the peer owns this redundancy group with a RETH data member that has no XDP shim (member-shim debt); ...

and at INFO when its transfer commits or the attempt is abandoned. `show chassis cluster status` lists
`__reth-member-shim__` among the RG's monitor failures. The member itself is
already on `xpf_userspace_ha_takeover_blocker` (#19110). The per-RG debt gauge
`xpf_cluster_rg_member_shim_debt{rg}` (#19170) exports `1` while the RG carries
`cluster.RethMemberShimMonitorIface` in its monitor failures and `0` otherwise,
sourced through the callback-free `cluster.Manager.MonitorFailuresByGroup()`
accessor (#19169 — never `GroupStates`, which runs transfer-readiness probes)
and reading debt PRESENCE rather than RG weight (the debt moves no weight).

Cells, in `member_shim_debt_19140_test.go` and `member_shim_readiness_19176_test.go`:
- **D1:** the grace, on the member's RG only;
- **D2:** unverified and stale evidence install and clear nothing;
- **D3:** the clear-hold, and a flutter inside it;
- **D4:** config removal;
- **D5:** not-required members;
- **D6:** unverified holds the episode;
- **D7:** a cluster-side purge, after which the charge is re-installed
  (`TestMemberShimDebtSurvivesAClusterSidePurge19140`);
- **the tick wiring.**

## A demotion with an unresponsive helper releases the VIPs first (#18701)

The order above (rg_active=false, then the withdrawals, then the direct VIP
release) assumes the helper answers. When it does not, every helper round trip
on the demotion path burns its control deadline, and the VIP release waits
behind all of them. On tcp (#18685 SIGSTOP cell) the old primary kept RG1's
VIPs about 15 s, and the RG2 LAN VIP about 26 s, after the peer took the RGs.
The LAN host's next ARP re-resolve landed on the dead node, which cost an 8.5 s
second outage.

So on a demotion edge in direct (no-RETH-VRRP) mode, when
`HelperElectionNotReady()` reports that the local helper is dead, restarting,
not yet forwarding-ready, or wedged (#18697/#18685), OR an unexpected-exit
replacement has not yet become forwarding-ready
(`HelperExitedUnexpectedly`; #18791):

- The second covers the #18791 restart grace and the spawned-but-unarmed or
  armed-but-ctrl-disabled window, when the exit has not raised election debt
  yet.
- A peer-requested transfer in either window therefore releases the VIPs
  first instead of waiting for the replacement to become forwarding-ready.
- VIP-first selection is separate from control-socket silence: a replacement
  that answers control but is not forwarding-ready still runs prep and uses
  its real `rg_active` result.
- Pinned by `TestPeerRequestDuringTheGraceTakesTheVIPFirstPath18791`.

The steps:

1. `releaseDirectVIPsHelperDown` runs FIRST, for EVERY RG. It removes the VIPs
   and the stable link-local, cancels the GARP/NA re-announce, and clears the
   RA/DHCP services of each RG this node no longer owns. Each reconcile keys
   on that RG's own local state, so an RG the node still owns keeps its VIPs.
   - Every RG matters because cluster events are handled one at a time. On
     udp, RG2's handler started 10 s after RG1's, so an RG2 VIP released only
     by its own handler would have stayed dual-held all that time (#18715
     review).
2. The helper's control socket is sampled ONCE, at the start of the demotion
   (`helperControlSilentForPrep`). That one sample decides both the prep and
   whether the write below is bounded, so the two cannot disagree.
   - The peer-barrier demotion prep is skipped ONLY when the socket is silent,
     or no helper is running. When the verdict is a frozen worker, or a
     not-yet-armed helper whose control thread still answers, the prep still
     runs, AFTER the VIP release. It moves this node's flows to fabric
     redirect, so packets that still reach this node are forwarded via the
     peer instead of dropped.
3. The rg_active=false write (`helperDownRGActiveWrite`):
   - Socket answering at entry: NOT bounded. The real result decides: success
     is a fence, an error is a refusal (#6371). Fold 3 of #18715 removed the
     1 s bound here. A slow-but-answering write used to be cut off at 1 s and
     reported as an abort, which left the RG with no primary (see the
     ownerless retry below).
   - Socket silent at entry: bounded by `helperDownDemotionBound` (1 s). When
     the bound expires the socket is sampled AGAIN, fresh. If it answers now
     (the helper recovered, or was respawned) the real result is awaited after
     all. If it is still silent the write is abandoned to the background.
   - Writes of the same value are single-flight per RG. A later demotion or
     reconcile pass for the same RG joins the write in flight instead of
     stacking another behind a wedged helper.
   - The set is keyed by (RG, value), and the other rg_active writers
     (promotion, the reconcile activation, shutdown) do not go through it. So
     a write that was given up on can land AFTER a newer write of the other
     value: the controller serialises writes on its `m.mu`, and a Go mutex
     hands off in no guaranteed order. That ordering is not relied on. A write
     that lands with a value the RG state machine no longer wants invalidates
     the applied record (`reassertAfterOvertakingWrite`), so the next
     reconcile pass, within 2 s, writes the current value again.
   - An abandoned write's late outcome is logged when it arrives: success at
     Info, the first failure of a streak at Warn, repeats at Debug. It is not
     recorded; the reconcile loop retries until a write it waited for lands.
4. A failed write is still reported as an ACTUATED failover fence only when
   all of these hold (`helperDownFenceSilentAck`):
   - the socket was silent at entry;
   - it is silent now (a fresh sample);
   - nothing on this node still claims the RG's router identity
     (`directVIPsConfirmedAbsent` re-reads the kernel's addresses):
     - every configured direct VIP of the RG is off its interface;
     - the stable router link-local (`StableRethLinkLocal`) is off every RG
       netdev. It is the RA source, so hosts use it as their IPv6 default
       router, and its removal only warns on failure;
     - no RA sender for the RG's interfaces is still active with that source.

     The release itself is no proof: it skips a delete that fails, falls back
     to a blind pass when the address dump fails, and clears the ownership
     flag either way.

   Then this node forwards nothing for the RG: no VIP attracts traffic to it,
   and a helper whose control socket is silent is assumed to forward nothing.
   - That last part is an ASSUMPTION, bounded by the 30 s silence kill
     (#18685). A control thread blocked on a lock it shares with the workers
     (the #18658 shape) can be silent while workers still forward. The window
     ends at the kill, which stops the helper.
   - Anything else keeps the #6371 abort: a refused or failed write while the
     control thread answers (a frozen worker, a not-yet-armed helper, or one
     that started answering mid-write), or a VIP still present.
   - Without the ack, a peer-requested evacuation of the sick node (#16592)
     would abort and restore THIS node as owner.
   - Without a control surface at all, the two fallbacks split: the prep is
     skipped (conservative) and the ack is refused (fail closed).
   - A healthy-helper demotion keeps the #6371 rule: a failed clear is not
     acked.

The 2 s reconcile loop follows the same rule. With an unresponsive helper it
releases every non-owned RG's VIPs before any per-RG helper round trip, takes
one control-socket sample per RG for the prep and the bound, and joins any
write still in flight.

A healthy helper keeps the #18563/#18620 order unchanged. Legacy VRRP mode has
its own arm: there the VIPs follow the VRRP resign, which now goes first (see
"Legacy VRRP mode: the resign goes first (#18716)" below).

**No readiness probe ahead of the release (#19169).** The cluster's
`GroupStates()` and `GroupState()` run the transfer-readiness callback for
every group they return. In production that is `userspaceTransferReadiness`:
routing discovery plus FRR queries, bounded at 2 s per group. Before #19169,
these HA paths used them only for IDs, ownership or monitor failures:
- the release enumerated RGs with `GroupStates()`;
- every direct VIP reconcile read ownership with `GroupState()` under
  `directVIPMu`;
- the reconcile pass built its RG set with `GroupStates()`;
- the transit gate's election-debt tick read monitor failures with
  `GroupStates()`.

- `reconcileRG0ConfigOwnership`, at the TOP of the reconcile pass (ahead of
  its helper-down release), read RG0's state with `GroupState(0)`.

So with a learned route missing and FRR slow, the first VIP removal could
wait about 2 s per group, and so could the debt that moves the RGs off the
sick helper. They now use `DataGroupIDs`, `LocalGroupPrimary`, `GroupIDs`,
`MonitorFailuresByGroup` and `LocalGroupState`, none of which run the
callback. No production caller outside `pkg/cluster` uses `GroupState` or
`GroupStates` any more.

Codex-e's review found four more callers that read only a group's state:
- the untargeted failover's "already left this node" reply, in the CLI
  (`cli_request_chassis.go`) and in gRPC (`server_diag_system_action.go`).
  The operator's failover answer waited on routing discovery and FRR;
- the CLI prompt prefix (`clusterPrefix`, on every prompt);
- gRPC status's cluster role.

All four use `LocalGroupState` now. `FormatIPMonitoringStatus`
(`pkg/cluster/status.go`), which reads only group IDs and monitor failures,
uses `MonitorFailuresByGroup`. The callers that keep the callback display
readiness itself: the `show chassis cluster` builders in
`pkg/cluster/status.go`, and `HAState` (`pkg/cluster/ha_state.go`).

**A static guard keeps it that way.**
`TestNoProductionDaemonCallerOfGroupState19169` fails if any non-test file
in `pkg/daemon` calls `GroupStates(` or `.GroupState(`, outside an explicit
allowlist that is empty today. It catches a future HA-path caller that the
census's named entry points would miss.

**The census is a test, not a judgment.**
`TestNoFailoverPathRunsTheReadinessCallback19169` installs a readiness
callback that FAILS the test if invoked while armed. Each entry point runs
through its OUTER entry, as its own subtest from a fresh fixture, and must
produce its own effect there. Codex-e's review: one shared actuation assertion
had been satisfied by the first handler alone. The entry points:
- a helper-down demotion: the handler releases RG1's VIPs;
- the reconcile pass with the demotion event dropped: the pass itself
  releases them;
- a direct-VIP reconcile of a group no longer owned;
- the helper-down release of a group no longer owned;
- the REAL transit-gate tick (`reassertTransitGate`) across every debt
  transition: healthy, an intentional stop (keepArm), an unexpected exit, a
  crash loop and recovery, with each step's arm and crash-loop debt and
  weight asserted;
- an ownerless transfer-out accept and its confirmation (#18715).

The CLI and gRPC failover replies carry the same trap in
`untargeted_reply_readiness_19169_test.go`.

A new caller on any of them goes red. It is how the RG0 caller, which the hand
census had missed, was found.

A healthy helper keeps the #18563/#18620 order unchanged. Legacy VRRP mode is
also unchanged: there the VIPs follow the VRRP resign, and that resign waits
behind the 5 s prep, so a similar window may exist there (#18716).

**What an operator sees.** One WARN per demoted RG:

    cluster: demoting with an unresponsive helper; releasing VIPs before helper-side demotion (#18701)

It carries the `rg`, the #18685/#18697 verdict reason and `control_silent`
(the entry sample). It is followed by `direct VIP reconcile: removed VIP`
lines for every RG the node lost.

When a peer-requested evacuation of the sick node completes this way, it logs
`failed to update rg_active from cluster event; failover still reported
actuated because the helper's control socket is silent and every VIP of the
group is confirmed released`. When the fence is NOT acked, the
`failed to update rg_active from cluster event` WARN carries
`fence_not_acked_because`.

**What the sick node is left in.**
- **After a peer-requested evacuation.** The node holds the RG in `Manual`
  only from its applied-ack until the requester commits, aborts, or the
  #5079 lease lapses. On commit, `FinalizePeerTransferOut` clears `Manual`.
  The node is then plain secondary, with the committed-secondary role pin
  that keeps it secondary while the peer is primary.
- **After an untargeted failover run on the owner with a live peer**
  (`request chassis cluster failover redundancy-group <N>`, data RG). Since
  #18559 this runs the peer-requested transfer above, so the node ends as
  above. It is plain secondary with the
  committed-secondary pin, not `Manual`.
- **After a local, untargeted failover** (`request chassis cluster failover
  redundancy-group <N>`, no commit). That is RG0, a node that did not own the
  RG, a dead peer, a dual-active RG, or a transfer request that never reached
  the peer and fell back to the local resign. The node keeps `Manual` until
  `request chassis cluster failover reset redundancy-group <N>` on THIS node.
  Peer loss also clears it (`clearPeerIncarnationAuthorityLocked`).

  While that hold stands, this node will not take the RG back, even if the
  new owner gets sick too: its election stays in the hold unless the peer
  resigns at weight 0 or transfers the RG out.

The helper-side part of each RG's demotion still runs per RG, in turn. What
#18711 guarantees, precisely:
- **The EVENT handler's demotion path**, with the control socket silent at
  entry, takes no userspace Manager `m.mu` before it submits the rg_active
  write. That lock's holders can sit in 3 s round trips against the wedged
  helper, for example an abandoned `UpdateRGActive`.
  - `Manager.Mode()`, read by `injectBlackholeRoutes` on every demotion, is
    lock-free: a mirror published by `setModeLocked`, the mode's only
    writer.
  - The other dataplane calls there take no `m.mu`:
    - `HelperExitedUnexpectedly`, `d.dataplane()`, the adapter accessors
      and `HA()` are atomic reads or plain accessors;
    - `HelperElectionNotReady`, `HelperControlUnresponsive` and
      `HelperElectionReason` may take the liveness tracker's own `t.mu`,
      which no helper round trip holds;
    - the VIP removal path makes no dataplane call. It is not netlink only:
      `clearRethServicesForRG` also does RA, DHCP-enqueue and DDNS /
      proxy-ARP work, but none of it touches the userspace Manager.
- **The RECONCILE pass** releases a helper-down demotion's direct VIPs
  FIRST, above its per-RG takeover readiness. `TakeoverReadyForPeerRG` (and
  legacy `TakeoverReadyForPeer`) takes
  `m.mu`, so the pass's own RG writes can still wait behind it. Only the VIP
  release moved ahead of that wait.

The write itself is bounded only conditionally (#18701/#18715). The bound
applies when the control socket was silent at entry. If the socket answered
at entry, or recovers before the timeout decision, `helperDownRGActiveWrite`
waits for the real result. The 5 s demotion prep is skipped only when the
control socket was silent at entry. The connected-route republish runs only on
activation. So this is not a fixed deadline for the whole demotion. What can
still wait on `m.mu`:
- the submitted write (`SetRGActive` -> `UpdateRGActive`);
- the 5 s prep, when the control socket answered at entry;
- after the write, the fence acknowledgement and the next RG's own
  handler;
- the reconcile pass's takeover readiness and RG writes;
- in legacy VRRP mode, the resign, which comes after the 5 s prep (#18716).

The direct-VIP release is direct mode only, pinned: in legacy VRRP mode a
not-ready helper causes no direct-VIP add or remove on either path, because
VRRP owns those addresses there. Legacy mode resigns the VRRP instead (#18716,
below).

Cells, in `demote_helper_down_18701_test.go`:
- with an unresponsive helper, the VIPs are released before the rg_active
  write, and the handler does not wait out a write that never acknowledges;
- with a healthy helper, rg_active goes first, the VIPs after it, and the
  handler waits for the acknowledgement;
- a slow-but-answering write (1.5 s) is acked after it lands, never before;
- answering at entry is never bounded, even when the socket goes silent
  mid-write;
- the prep keeps the entry sample when the verdict flips during the VIP
  release;
- silent at entry, then answering mid-write: a failed write aborts, a
  successful one acks, and the prep keeps the entry decision;
- a silent ack needs every VIP confirmed gone;
- without the control surface the prep is skipped and the ack refused;
- helper-down writes are single-flight, and an abandoned write's late
  outcome is logged.

Each of these mutants fails a cell: dropping the early release, an unbounded
write, ignoring the readiness verdict, dropping the fresh sample at bound
expiry, bounding an answering write, a silent ack without the VIP confirm, an
ack fallback of true, no single-flight, no late-outcome log, and re-sampling
the socket for the prep instead of reusing the entry sample. That last one
matters because the VIP release sits between the entry sample and the prep
decision. The release is not instant: it removes every RG's VIPs and clears
their services under `directVIPMu`. The silence verdict is a time threshold
(#18685) that can flip inside it, so a second read could skip the bound but
run the prep, or the reverse, within one demotion. The cell flips the verdict
inside the VIP removal (review L, fold 5).

## Legacy VRRP mode: the resign goes first (#18716)

In legacy VRRP mode (`no-private-rg-election` without `no-reth-vrrp`) the RETH
VIPs are VRRP's, and they leave a demoted node only on its priority-0 resign.
That resign used to run after the 5 s demotion prep (#485 order: prep, resign,
write), and the rg_active write after it was unbounded. With a wedged helper,
both burn their deadlines first.

Meanwhile the new primary forces MASTER at priority 200 (`ForceRGMaster` on
its promotion edge), while the old primary is still MASTER at 200: its
priority changes only through the resign or the debounced priority update at
the end of its handler. Equal priority falls to the RFC 5798 §6.4.3 tie-break,
which a dual-stack RETH instance runs on IPv4 adverts only (#4376,
`pkg/vrrp/README.md`). There are three outcomes, each pinned with real run
loops in `pkg/vrrp/legacy_equal_priority_18716_test.go`:

1. The new primary's IPv4 advert source is higher. The old master steps down
   within an advert interval or two. No lasting window.
2. The old master's is higher. The NEW primary steps down, and the VIP stays
   on the old (wedged) node until it resigns. A single-owner blackhole.
3. Neither node has a non-VIP IPv4 on the RETH member. No IPv4 advert can be
   sent, the IPv6 adverts do not decide the tie-break, and both nodes stay
   MASTER holding the VIP until the old one resigns. The dual-VIP shape.

Which shape a deployment is in depends on whether each node's RETH member
carries a non-VIP IPv4. That has not been measured on a legacy-mode cluster;
the lab clusters run the compiler default. In every shape the old master's
resign ends it. The handover the resign itself drives is break-before-make:
the VIP leaves the old node before its priority-0 advert, the advert a BACKUP
peer takes over on, goes on the wire.

**The fix.** It applies on a primary to secondary (or secondary-hold)
demotion edge with the helper down (the #18697/#18685 verdict, as in direct
mode). The resign keys on the same edge the old resign used, so a primary to
disabled or lost edge still resigns nothing. Two code paths are involved,
because in legacy mode the rg_active write is not where it seems:

1. **The cluster handler** (`handleClusterEventMerged`):
   1. resigns the event RG's RETH VRRP BEFORE any helper round trip;
   2. removes the stable router link-local (the shared IPv6 default-router
      identity, which VRRP does not manage) once the VRRP resign barrier
      settles (`resignRethRGReleasingLL` and `stableLLReleaseBarrier`, fold 3;
      see "One remover" below). The barrier settles after the VIPs are off
      AND after the burst's send attempts have completed or unwound. A nil
      verdict does not prove each advert reached the wire (pkg/vrrp settles
      nil on a send error too).
      This step must not come earlier, because the stable link-local sorts
      below the per-node link-locals. It is therefore the VRRP IPv6 advert
      source and the master source the peer learned. Removed before the
      burst, the burst goes out from a deleted address, or (once the
      address watcher re-resolves) from a per-node source the peer's
      #16018 gate drops as an unknown master. An IPv6-only RETH then falls
      back to master-down expiry. (Fold 1 removed it before the resign;
      review fold 2 reverted that.);
   3. skips the prep when the control socket is silent.

   With the RG's VRRP still MASTER at the edge, legacy desired
   (`cluster || all-MASTER`) stays true across the cluster edge. The handler
   then writes NOTHING; review fold 1 found the first version's "bounded
   write" here was dead code in exactly this shape. The handler writes only
   when the RG's VRRP was not all MASTER at the edge: the tie-break already
   lost, or a partially MASTER RG. That write is bounded as in direct mode.
2. **The VRRP BACKUP arm** (`handleVRRPEvent`), which runs when the resign
   lands, is where the target shape's write happens. With the helper down it:
   1. clears the RA/DHCP services FIRST. This is the first point where the
      RG's state reads inactive, and `clearRethServicesForRG` snapshots that
      state, so it cannot move into the cluster handler;
   2. skips the prep when the control socket is silent (one sample decides
      both the prep and the bound);
   3. bounds the write;
   4. removes the stable link-local LAST, as before. The BACKUP event is
      emitted before the resign's priority-0 burst, so this arm cannot
      remove the burst's source up front. On the resign path the cluster
      handler's barrier has already removed it, and here it is idempotent.

   Before, this arm always ran the 5 s prep and then an unbounded write, and
   released the link-local and services only after both, all on the single
   VRRP event goroutine.

A healthy helper keeps the old orders: in the handler prep, resign, write; in
the BACKUP arm prep, write, then link-local and services.

Only the event's RG is resigned. A first version also resigned every sibling
that was cluster non-primary with VRRP MASTER, and review (fold 1) removed it:
- **Such a sibling may be a legitimate takeover.** A demotion edge does not
  prove the peer is alive: election also demotes on local weight 0 with no
  peer at all, and events queue. If the peer dies after RG1's demotion was
  queued, RG2's VRRP takes over before the cluster promotes RG2, and RG1's
  handler would then resign RG2 into a no-VIP window, possibly on the
  surviving node.
- **Enumerating the groups is not free.** `GroupStates()` runs the
  transfer-readiness callback for every group (routing and FRR queries, up to
  2 s each) before it returns.

Siblings therefore stay on their own events and on the 2 s VRRP posture safety
net, unchanged. The legacy arm calls no `GroupStates()`.

**The fence.** For a peer-requested failover (an evacuation of this node), two
promotions on the peer have to be kept apart:
- **The peer's CLUSTER promotion** waits for this node's applied-ack.
- **The peer's VRRP** takes the VIPs over autonomously on this node's
  priority-0 advert, without waiting for the ack. That advert is only sent
  after the VIPs are off this node.

With the helper down, the ack resolves from the actual release
(`awaitRethVIPRelease`), and the release now includes the stable link-local:
the VRRP VIPs leaving is not enough while the IPv6 default-router address is
still here. `stableLLReleaseBarrier` settles only after it has released the
address and re-read the kernel (`stableLinkLocalConfirmedAbsent`). If the
VRRP barrier does not settle within the 500 ms release bound (a wedged run
loop), the address is released anyway (same tenure check) and the ack fails.
A delayed burst can still resume after that deletion: its adverts then go out
from a per-node source the peer's #16018 gate drops, and the peer takes over
on master-down expiry instead. A release that finds the RG re-activated keeps
the address and fails the ack with `errStableLLSuperseded`.

**One remover, fenced by tenure (fold 3).** The BACKUP event is published
BEFORE the forced resign's burst, so a BACKUP-arm removal (or a reconcile tick
between the two) could still take the burst's source away, and a delayed
resign could delete a NEWER tenure's address. `stableLLTenure`
(`stable_ll_tenure_18716.go`) closes both:
- every add, steady-state repair, and removal runs under one mutex
  (`stableLL.mu`). Genuine activation adds (`addStableRethLinkLocal`: the
  MASTER arm, a reconcile activation edge `tr.Changed && tr.Active`, and
  direct-mode adds) bump the RG's tenure. Steady-state repairs
  (`ensureStableRethLinkLocal`: reconcile ticks with `!tr.Changed && tr.Active`
  and legacy-mode link-cycle recovery) do **not** bump tenure and return
  immediately if a forced resign of the current tenure is pending; a reconcile
  tick that fires `vrrpPostureNeedsResign` skips the add/ensure in that
  iteration altogether (#19177);
- every daemon-initiated forced resign (the helper-down handler, the plain
  handler resign, the reconcile posture net and the bootstrap rollback's
  relinquish) goes through `resignRethRGReleasingLL`. A mechanical census
  (`TestEveryForcedResignOwnsTheLinkLocal18716`) fails the build's tests on
  any other `ResignRG(` or `resignRethRG(` call. That captures the tenure and
  registers the resign as pending together with that captured tenure (#19177);
- while any resign of the RG's **current** tenure is pending,
  `removeStableRethLinkLocal` (the BACKUP arm, the reconcile tick) does
  nothing. Obsolete pending resigns from an earlier tenure (`< gen`) can never
  remove the current tenure's address and do not suppress removal (#19177);
- the resign's release, after its barrier settles, removes the address only
  if the tenure is unchanged and no other resign of the **same** tenure is
  still pending (#19177). The check, the delete and the absence read all
  happen under the add's mutex, so a promotion cannot land between them.
  - A re-activation in between: the address is kept, and the release reports
    `errStableLLSuperseded`.
  - Another pending resign of the same tenure: it reports
    `errStableLLHandedOn`, and the last one of that tenure removes. An
    obsolete pending resign from an earlier tenure is never treated as a valid
    hand-off successor.
- the plain handler resign and the bootstrap relinquish keep the VRRP
  barrier alone as their fence, as before fold 3.

In the target shape no handler write happens, so the release alone decides the
ack.

Where the handler does write and the bounded write fails:
- **Control socket silent at entry and still silent (fresh sample):** the ack
  still follows the release instead of failing. Before #18716 that failure
  aborted the evacuation and left the RG on the wedged node (#16592).
- **Control answering:** a failed write is a refusal (#6371), as in direct
  mode.

A failed release fails the ack.

**The reconcile pass** skips the prep and bounds the write in legacy mode too,
so the VRRP posture safety net behind it (2 s mismatch, then a resign) is not
held behind them. It does not resign early: there the 2 s delay still guards
the peer-loss transient.

**What remains.**
- On the election path both nodes act on their own events, so in shapes 1
  and 3 an equal-priority overlap runs from the peer's force to this node's
  resign. It is no longer stretched by helper timeouts, but it is not zero.
- **The stable link-local is not break-before-make.** A BACKUP peer that
  admits a priority-0 advert resets its master-down timer to 1 ms, then
  promotes and adds the address (NODAD). A peer can also promote on its own
  election, unconstrained by that timer. This node deletes the address only
  after all of its targeted instances' bursts settle, a goroutine hand-off
  and a netlink delete later. That is usually well behind the peer's add, but
  nothing bounds it: the two nodes can briefly hold the address together. It
  cannot move earlier without losing the burst's source (above).
- The services clear and the write in the BACKUP arm still run on the one
  VRRP event goroutine, now bounded per RG.

**What an operator sees.** In the cluster handler, one WARN per demotion:

    cluster: demoting with an unresponsive helper in legacy VRRP mode; resigning RETH VRRP before helper-side demotion (#18716)

In the VRRP BACKUP arm:

    vrrp: demoting with an unresponsive helper; clearing RETH services before helper-side demotion (#18716)

Both carry `rg`, the verdict reason and `control_silent`. When the handler's
bounded write fails silently:

    failed to update rg_active from cluster event; the helper's control socket is silent, so the failover fence follows the RETH VRRP VIP release instead (#18716)

**Cells**, in `legacy_helper_down_18716_test.go`. Each ordering cell runs on
both edges: the manual secondary-hold one and the election primary to
secondary one.
- **Target shape (RG still VRRP MASTER at the edge):**
  - the link-local leaves after the resign, and only once the VRRP barrier
    has settled;
  - the handler reaches neither the prep nor the write;
  - the BACKUP arm clears the services before a bounded write, skips the
    silent prep, and removes the link-local only after the write;
  - with control answering, services, then prep, then a write that waits;
  - a healthy BACKUP arm keeps prep, write, services;
  - the fence waits for the link-local as well as the VRRP release.
- **Handler-write shape:**
  - resign before write, silent prep skipped, bounded;
  - resign, prep, write when control answers;
  - the healthy order;
  - no resign on a primary to disabled edge;
  - the fence follows the release. A clean release acks. A failed release,
    an answering refusal, and a socket that was silent at entry but answers
    by the bound (the fresh sample) do not.
- **Sibling:** a cluster-secondary sibling with VRRP MASTER is never resigned
  by another RG's demotion, and the event RG's resign does not wait on a
  blocking transfer-readiness callback.
- **Reconcile:** the bound.

The VRRP cells:
- track BOTH VIP families;
- require a MASTER's resign to put priority 0 on the wire only after every
  VIP is off;
- require a BACKUP peer to take over within 50 ms of that advert.

Every mutant listed in `docs/log/18716.md` fails a named cell.

## A transfer request for a group neither node owns (#18715)

An aborted transfer can leave a redundancy group with no primary (see
`pkg/cluster/README.md`, "An aborted transfer whose old owner never
re-promotes"). The requester then retries the transfer. This node, the old
owner, receives that retry as an ordinary remote failover request for a group
it does NOT own.

**Behaviour change in `OnRemoteFailover`.** Before #18715, such a request was
always rejected (`ErrRemoteFailoverRejected`), because a stale or delayed
request must not demote a node into a dual resign while the peer owns the
group. That guard stays for every group the peer owns. The one exception,
`acceptOwnerlessTransferOut`, is a group that neither node owns:

1. **Atomic accept.** `cluster.ManualFailoverOwnerless` evaluates the
   predicate under the cluster lock, in the same critical section that
   installs the Manual hold (and once more before the pre-hook, as a cheap
   early refusal). The predicate:
   - this node is not primary, and the group is enabled;
   - the latest peer heartbeat is at most two heartbeat intervals old;
   - that heartbeat shows the peer not primary.

   The peer sends a frame every interval, so a view within two intervals has
   missed at most one frame. An older view may predate a promotion, and a
   delayed request from an old epoch would then install a hold this node does
   not need.

   What is left is a promotion after the peer's latest frame. The requester
   closes it: it drops an applied ack whose reqID is not the request it is
   waiting on (`completeFailoverWait`), and the hold's lease then restores
   this node.
2. **The ack waits for real actuation.** The applied-ack waits on a
   confirm-only barrier. The ordinary demotion event cannot resolve it: that
   event is a Secondary to SecondaryHold edge that writes nothing to the
   helper. `confirmOwnerlessInactive` resolves it, and needs all of:
   - the RG state machine wants the group inactive;
   - a FRESH rg_active=false write returns success, within
     `ownerlessConfirmBound` (2 s). A write already in flight is joined; it
     completes after the request arrived, so its success is as fresh;
   - nothing still claims the group's router identity: its VIPs, the stable
     router link-local, an RA sender with that source (the same
     `directVIPsConfirmedAbsent` as above).

   A timeout, a failed write, or any of those still present fails the barrier
   and the ack. The requester keeps its fence and retries later. After a watchdog kill
   and restart of the helper, the fresh write succeeds, so the next retry
   converges.
3. **Afterwards.** From the ack until the transfer ends, this node holds the
   group in `Manual`. How the transfer ends decides what is left:
   - **Commit:** `FinalizePeerTransferOut` clears `Manual`, leaving plain
     secondary with the committed-secondary role pin.
   - **Abort, or the #5079 lease lapsing:** the node returns to whatever it
     had before the accept.
4. **A hold already in place is kept** (review U). The node may already be
   held when the request arrives: an operator `Manual` hold, or the ISSU drain
   pin from `ForceSecondary`. Every transfer-out exit clears both
   `ManualFailover` and `forcedSecondary`, so the accept records the hold it
   found (`ManualFailoverOwnerless`, keyed to the request's reqID):
   - **Abort and lease expiry** give that hold back, exactly.
   - **A commit** spends an operator `Manual` hold, as any completed
     transfer-out does, but KEEPS the drain pin. A drained node stays drained
     (`Manual`, `forcedSecondary`, weight 0) after handing the RG off, and
     takes no commit-role pin, because the pin would arm the #15734 rescue
     that clears the hold.
   - **Chained accepts.** When an accept lands while an earlier one still
     parks the group (its abort frame was lost, so only its lease can end
     it), the earlier accept's recorded hold carries over. The earlier
     accept's own hold is never recorded as a "prior" one.
   - **What drops the record:** any newer decision (an operator failover or
     reset, a new drain), the dual-resign rescue, peer loss, and RG removal.

   Refusing the accept on a drained node instead would put the ownerless trap
   back during ISSU, where convergence matters most.

Batch requests (`OnRemoteFailoverBatch`) keep the old rule: a batch that names
a group this node does not own is rejected. The requester retries one group at
a time.

**Mixed versions.**

| Owner | Requester | Result |
|-------|-----------|--------|
| #18715 | #18715 | The requester retries; the owner accepts on a fresh ownerless view and acks after its confirm. The group converges. |
| before #18715 | #18715 | The owner rejects every retry, as it rejected any request for a group it does not own. The trap is unchanged; the requester keeps retrying with backoff (Debug after the first Warn). |
| #18715 | before #18715 | No retries. An operator's explicit `request chassis cluster failover redundancy-group <N> node <requester>` now recovers the trap, where it used to be rejected. |
| before #18715 | before #18715 | Unchanged: an operator reset on the requester ends the trap. |

**What an operator sees** on this node:

    cluster: the peer asked for a redundancy group that neither node owns; confirming this node's dataplane inactive for it before acknowledging (#18715)

and, when the confirm fails,
`ownerless transfer not acknowledged; this node could not confirm its
dataplane inactive (#18715)` with the reason. A rejected request logs at Info.

Cells, in `ownerless_transfer_18715_test.go`:
- the ack follows the fresh write and the VIP confirm, and parks the group in
  Manual;
- a peer that owns the group, or a stale view, is rejected with no hold, no
  write and no barrier left;
- a refused write, a timed-out write, a VIP still present and a group still
  desired active each fail the ack;
- the stable router link-local left on an interface, or an RA sender still
  active with it, fails the confirm, and a failed link-local delete fails both
  the silent ack and the ownerless confirm;
- the hold event cannot resolve the barrier;
- after a helper restart the next request is acked;
- the installed `OnRemoteFailover` closure routes a non-owned RG to the accept
  and still rejects a peer-owned one;
- a write that lands after the desired state changed re-arms the reconcile
  retry.

Each of these mutants fails a cell: no VIP confirm, no fresh write, a barrier
the hold event can resolve, the pre-#18715 reject in the wiring, no
link-local check, no RA-sender check, and no re-assert after an overtaking
write. The prior-hold rule (drain pin, Manual, chained accepts) and the
predicate have their cells in `pkg/cluster/transfer_retry_18715_test.go`.

## Test fixture Unix-socket paths

AF_UNIX `sun_path` is 108 bytes including its terminator, leaving 107 bytes for
the pathname. Go 1.24.9 (`go.mod`, test runners, and CI) places `t.TempDir()`
below `TMPDIR` with uncapped test names (ignoring `GOTMPDIR`), while Go >=1.26
places it below `GOTMPDIR` with a 64-byte name cap (#19552). A long inherited
`TMPDIR`/`GOTMPDIR` or long test/subtest name can therefore overflow the kernel
limit in socket fixtures. Tests that bind or dial Unix sockets with long names
use `shortTmpSocket(t, name)` to allocate a short socket path; keep unrelated
non-socket temporary files on `t.TempDir()`. Do not mask long test-name
overflows by ad-hoc `TMPDIR`/`GOTMPDIR` overrides in individual test recipes.
