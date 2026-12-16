# pkg/cluster

Chassis-cluster HA state machine. Owns node state (Primary, Secondary,
SecondaryHold, Lost, Disabled), redundancy-group election, readiness
gates, manual failover, and the callbacks that fire session/config/IPsec
sync.

## Entry points

The legacy `cluster.go` (2429 LOC) was split in #1541 into sibling
files inside `package cluster`. Public API is preserved verbatim;
locating any symbol below is now a matter of opening the named file.

- `NodeState`, `RedundancyGroupState`, `ClusterEvent`,
  `RetryablePreFailoverError`, `Manager` (struct + `NewManager` +
  lifecycle: `Start`, `Stop`, `Events`, `Monitor`, `NodeID`,
  `ClusterID`, `SetOnEventDrop`, `sendEvent`) — `manager.go`.
- `electRG`, `runElection`, `electSingleNode`, `EffectivePriority`,
  `SetMonitorWeight`, `recalcWeight` — `election.go`.
- `StartHeartbeat`, `StopHeartbeat`, `RestartHeartbeat`,
  `buildHeartbeat`, `handlePeerHeartbeat`, `handlePeerTimeout`,
  `handlePeerNeverSeen`, `HeartbeatStats`,
  `vrfListenConfig` — `heartbeat_manager.go`.
- `SetHeartbeatVRFDeviceFunc` — `hooks.go`. Supplies a live device resolver
  for each `RestartHeartbeat` bind attempt.

  **Start/stop lifecycle tenure (#7257).** `StartHeartbeat` publishes
  `hbSender`/`hbReceiver` and *starts* them in ONE critical section, and refuses
  to publish at all if a `StopHeartbeat` overtook it while its sockets were
  being created. `Manager.hbEpoch` is the tenure counter: `StopHeartbeat` bumps
  it under `mu`; `StartHeartbeat` captures it **after** its own #4033 idempotent
  teardown (capturing at entry would compare against a value the call had itself
  invalidated) and re-checks it under the publish lock, returning
  `ErrHeartbeatStartSuperseded` if it moved. Callers must treat that sentinel as
  terminal, not as a bind failure — retrying would resurrect a heartbeat the
  teardown exists to remove; the daemon's `startHeartbeatWithRetryForEpoch` does.

  This is the same shape `publishSessionSyncIfCurrent` uses for the session-sync
  constructor. The daemon's cluster-comms teardown cancels a context and joins
  the current epoch's constructor and fabric-populate loops; other comms-scoped
  goroutines that publish shared state still need generation gates of their own.
  The heartbeat retry loop runs on a bare `go` and is not in either join group.
- `HeartbeatPacket`, `MarshalHeartbeat`,
  `UnmarshalHeartbeat`, the #4107 control-channel auth wire codec
  (`MarshalHeartbeatAuth`, `marshalHeartbeatAuthEpoch`,
  `heartbeatAuthTrailer`, `verifyHeartbeatMAC`) —
  `heartbeat_wire.go` (split in-package from `heartbeat.go`, #16169;
  golden byte vectors in `heartbeat_wire_golden_test.go`).
  `heartbeatAuthReplay`,
  `heartbeatAuthState.admitAuthed`, `heartbeatAuthDecision`,
  `Manager.heartbeatNonce`, sender/receiver goroutine types —
  `heartbeat.go`. See "Control-channel authentication" below.
- The #6169 across-reboot boot epoch — wire section constants, the
  key-derived marker (`heartbeatEpochMarker`), the verified-frame reader
  (`heartbeatFrameEpoch`), the plausibility bound (`epochUsableAsFloor`),
  the wall-clock seed published synchronously (`Manager.heartbeatBootEpoch`,
  increasing while the clock advances — not monotonic across a backward step,
  residual 3) with its off-path, RE-RUNNABLE persistence refinement
  (`refineBootEpoch`, `withEpochFileLock`, `Manager.refreshBootEpoch`) and the
  start-time wiring (`Manager.initHeartbeatEpochState`) — `heartbeat_epoch.go`. The downgrade
  latch lives on `heartbeatAuthState` and, since #16022, is persisted with the
  floor and bound sessions in a key-set-scoped record alongside the boot-epoch
  file (`heartbeat_epoch_persist.go`).
  - **A returned `Manager.Stop` does NOT imply the epoch flock is released
    (#6826).** `Stop` joins the refinement worker with a bounded budget
    (`bootEpochStopJoinBudget`) and, on timeout, warns and returns; nothing
    cancels the worker, and `withEpochFileLock` holds `LOCK_EX` across the
    callback's durable write and `fsync`. So a timed-out `Stop` returns while a
    lock OTHER PROCESSES can see is still held.

    It is stated rather than eliminated because both alternatives are worse.
    Releasing on the timeout path means interrupting a durable write plus
    `fsync` at an arbitrary point, which is how a torn epoch file is written.
    Making the budget cover the worst case is not possible — the worst case is a
    wedged `fsync`, and refusing to block on that is why the bound exists.

    What closes the hole is the OTHER side: `acquireEpochFileLock` waits
    `bootEpochLockAcquireBudget` for a contended lock and then DECLINES the
    persist, so an incoming process meeting an outgoing one's still-held lock
    degrades to "no backward-clock-step protection this pass" instead of parking
    behind it. That matters because restart is the documented recovery path here
    — a day-2 topology or identity change is refused at commit
    (`pkg/daemon/cluster_topology_preflight.go`) — so the incoming process is
    exactly the party positioned to meet the lock. Declining matches its
    siblings: `MkdirAllDurable` and `WriteFileDurable` failures already decline.

    Both directions are pinned:
    `TestStopReturnsWhileEpochFlockIsStillHeld6826` (Stop returns, lock held) and
    `TestIncomingProcessDeclinesRatherThanBlocking6826` (the incoming side gives
    up on time rather than blocking), with a ground-truth control asserting a
    second open file description really does contend — without which every
    lock-availability assertion would pass vacuously.
- Single-RG manual failover and transfer-commit protocol
  (`ManualFailover`, `ForceSecondary`, `ResetFailover`,
  `RequestPeerFailover`, `commitRequestedPeerFailover`,
  `abortRequestedPeerFailover`, `notePeerTransferCommitted`,
  `FinalizePeerTransferOut`, `FenceStatus`), the batch variants
  (`ManualFailoverBatch`, `RequestPeerFailoverBatch`,
  `FinalizePeerTransferOutBatch`, etc.), the owner-side
  transfer-out lease (`ArmRemoteTransferOutLease`,
  `ClearRemoteTransferOutLease`,
  `SetRemoteTransferOutLeaseDuration`,
  `clearRemoteTransferOutLeaseLocked`,
  `manualFailoverRestoreWeightLocked`; see "Owner-side
  transfer-out lease" below), and all transfer-commit
  state machine `*Locked` helpers
  (`applyPeerTransferOutOverrideLocked`,
  `clearPeerTransferOutOverrideLocked`,
  `restorePeerTransferOutOverrideLocked`,
  `transferCommitGracePeriodLocked` — sized from
  `liveHeartbeatTimingLocked`, see "Live vs desired heartbeat
  timing" below,
  `suppressPeerTimeoutForTransferCommitLocked`,
  `applyTransferCommitOverridesOnPeerStateLocked`) — `failover.go`.
  Co-locating the entire manual-failover locking domain in one
  file keeps the "committed-failover-suppresses-stale-heartbeat"
  invariant answerable by reading one file end-to-end.
- Readiness gate (`SetRGReady`) — `readiness.go`.

### `UpdateConfig` is id-keyed and last-wins (#6543)

`UpdateConfig` walks `cfg.RedundancyGroups` — a SLICE — into `m.groups`, a
`map[int]*RedundancyGroupState` keyed by `rg.ID`, doing
`existing.LocalPriority = rg.NodePriorities[m.nodeID]` on every visit. Two
compiled records sharing one id are therefore a silent overwrite by whichever
came last, and a `NodePriorities` MAP MISS is indistinguishable from a
configured priority of 0.

That was reachable from config: `redundancy-group 1 node 0 priority 200` plus
`redundancy-group 01 preempt` compiled to two `ID=1` records, one with an empty
priority map, so node 0 ran RG 1 at priority **0** instead of 200 and lost an
election it was configured to win. The fix is upstream — `compileChassis` now
folds redundancy-group instances by CANONICAL int id, so the compiler cannot
hand `UpdateConfig` two records for one group (see `docs/config-schema.md`,
"A redundancy-group is folded by CANONICAL ID"). The runtime half of that
property is pinned in `rg_id_canonical_6543_test.go`, which drives real set
lines through the real compiler into a real `Manager`.

The last-wins loop itself is unchanged and is still the contract: ONE compiled
record per redundancy-group id. A future caller that synthesizes
`ClusterConfig` records directly (peer sync, tests) owes that same invariant —
`UpdateConfig` does not enforce it.

### Live vs desired heartbeat timing (#5081)

`Manager.hbInterval` / `Manager.hbThreshold` are the **desired**
(committed) values: `UpdateConfig` rewrites them on every commit.
`StartHeartbeat` snapshots them into the sender and the receiver, and
nothing restarts the heartbeat when only the timing changes — the
restart trigger keys on endpoint fields (`clusterTransportKey`,
`pkg/daemon/daemon_ha_sync.go`), and `RestartHeartbeat` is reached only
from the VRF-rebind path. So after `set chassis cluster
heartbeat-interval` the wire keeps the old cadence and
`heartbeatReceiver.checkTimeout` keeps declaring the peer dead at the
old `threshold * interval` until something else rebuilds the heartbeat.

`liveHeartbeatTimingLocked` (`failover.go`) returns what the RUNNING
receiver is using, falling back to the desired values when no heartbeat
is running. Anything whose correctness depends on covering dead-peer
detection MUST size from it, not from `m.hbInterval` /
`m.hbThreshold` directly:

- `transferCommitGracePeriodLocked` — sizing this from the desired
  values under-runs the window whenever a commit SHORTENS the
  configured timing (desired `3 x 100ms` yields the 10s floor while the
  running receiver still declares death at `5 x 1000ms`), so the grace
  can expire before the timeout it exists to suppress and a manual
  transfer takes a spurious peer-death failover.
- `FormatInformation` (`status.go`) renders the live values and names
  the committed-but-unapplied ones on a separate
  `Heartbeat pending restart:` line; when they agree the render is
  byte-identical to pre-#5081.

Applying a committed timing change to the live heartbeat (rather than
only reporting the divergence) is #7164's `ApplyCommittedHeartbeatTiming`,
called from the daemon apply path.

**Deleting a heartbeat/control/GARP stanza reverts it (#15669).**
`UpdateConfig` writes the desired values from the config as authored on
every commit: an unset `heartbeat-interval` / `heartbeat-threshold`
reverts to `DefaultHeartbeatInterval` / `DefaultHeartbeatThreshold`, an
unset `control-interface` clears `m.controlInterface`, and an RG that no
longer authors a positive `gratuitous-arp-count` loses its `garpCounts`
entry (absent = default burst). Writing only on a positive / non-empty
value latched the last committed value forever. The reverted timing is
picked up by the same #7164 divergence check, so a deletion restarts a
running heartbeat onto the defaults just as a changed value does.

- Group-state accessors (`UpdateConfig`, `GroupStates`,
  `DataGroupIDs`, `GroupIDs`, `MonitorFailuresByGroup`, `GroupState`,
  `IsLocalPrimary`, `LocalGroupPrimary`, `LocalGroupState`, `IsPeerPrimary`,
  `PeerPrimaryRGs` (#15081: peer-primary data RGs + liveness for
  forwarded-failover outcome reconciliation),
  `IsLocalPrimaryAny`, `LocalPriorities`) — `group_state.go`.
  **`GroupStates` and `GroupState` run the transfer-readiness callback**
  for every group they return. In production that is routing discovery
  plus FRR queries, up to 2 s per group. HA hot paths that need only IDs,
  ownership, state or monitor failures use `GroupIDs` / `DataGroupIDs`,
  `LocalGroupPrimary` / `IsLocalPrimary` / `IsLocalPrimaryAny`,
  `LocalGroupState` and `MonitorFailuresByGroup`, none of which invoke the
  callback (#19169). `LocalGroupPrimary`, `IsLocalPrimary`, and
  `IsLocalPrimaryAny` are served wait-free and allocation-free from an
  atomically published `localPrimarySnap` (`atomic.Pointer`) updated under
  `m.mu.Lock()` on every `m.groups` or local `rg.State` mutation (#19209),
  so callers holding `userspace.Manager.mu` cannot deadlock against
  `WithLocalMastershipSnapshot` (`cluster.Manager.mu.RLock` ->
  `userspace.Manager.mu`) and a queued `cluster.Manager.mu.Lock` writer.
- Peer-state accessors (`PeerAlive`, `PeerNodeID`,
  `PeerGroupStates`, `PeerGroupPrimary`, software/HA-protocol version,
  `PeerMonitorStatuses`) — `peer_state.go`.
  `PeerGroupPrimary`'s `known` result is heartbeat-liveness-qualified; retained
  offline group history is not a current ownership fence.
- Sync state (`SetSyncReady`, `IsSyncReady`,
  `SetSyncTransport`, `SyncTransport`, `SetSyncStats`,
  `GetSyncStats`, `IsSyncConnected`) — `sync_state.go`.
- Hooks (`SetPreManualFailoverHook`,
  `SetTransferReadinessFunc`,
  `SetLocalTransferCommitReadyHook`,
  `SetPeerFailoverFunc`, `SetPeerFailoverCommitFunc`,
  `SetPeerFailoverBatchFunc`,
  `SetPeerFailoverCommitBatchFunc`, `SetPeerFenceFunc`) — `hooks.go`.
- Peer sync source (`SetPeerSyncSource`, `ClearPeerSyncSourceIfCurrent`,
  `SyncSourceInstalled`) — `heartbeat_suppress.go`. The daemon publishes one
  SessionSync reference; conditional clearing prevents a delayed teardown from
  removing a successor's source. The suppression policy, 5s cap stamp and
  heartbeat-admission reset live there under `Manager.mu` (#17056).
- Event-history methods (`RecordEvent`, `EventHistoryFor`) —
  `events_log.go`. Underlying types and `EventHistory` ring
  buffer — `events.go`.
- Status formatting (`FormatStatus`, `FormatInformation`,
  `FormatStatistics`, `FormatControlPlaneStatistics`,
  `FormatDataPlaneStatistics`, `FormatDataPlaneInterfaces`,
  `FormatIPMonitoringStatus`, `FormatInterfaces`,
  `InterfaceMonitorInfo`, `RethInfo`, `InterfacesInput`) —
  `status.go`.
  `FormatStatus` also renders the #18719 fabric-segment alarm lines
  (`Warning: fabric link ...`, above every `Redundancy group:` block) from
  the source installed with `SetFabricSegmentAlarmsFn`
  (`fabric_segment_alarm_18719.go`; the daemon wires a closure over the
  current `fabricsegment.Default()` at construction, reported as
  `HookFabricSegmentAlarms` by the #7280 `InstalledHooks` census). The lines
  include a raised alarm and a "watcher is not running" line for a link
  whose sampler is down (see `pkg/fabricsegment` and
  `docs/fabric-cross-chassis-fwd.md`).
  `FormatInformation` is the ONE render behind `show chassis cluster
  information` on both surfaces — the local CLI
  (`pkg/cli/cli_show_cluster.go`) and the gRPC remote CLI
  (`pkg/grpcapi/server_show_cluster_text.go`) both call it — so a section
  added there reaches both. State the Manager does not own is appended
  through `SetInformationExtraFunc` (called without `m.mu` held); the daemon
  uses it for the neighbor warm-up pass (#18625). Its "Peer fencing:" block (#72) renders
  `FenceStatus()`: the CURRENTLY configured action (`disabled` when the
  `peer-fencing` leaf is absent, which can differ from the action past
  events were recorded under) plus every `EventFence` attempt and its
  result. Under `disable-rg-confirmed` (#7147) it also renders a
  `Confirmations:` line off `SyncStats` — `timed out` there counts
  takeovers that proceeded WITHOUT the confirmation the operator asked
  for, which no other counter distinguishes. Do not confuse it with the
  "Install fence:" block above it — that one is the bulk-sync install
  barrier (`LastFenceSeq`), not the peer split-brain fence.
- `triggerGARP` (no-op/log hook today — native VRRP owns GARP),
  plus one-release forwarding aliases/wrappers (`garp.go`,
  `arp_responder_8621.go`, `announce.go`) into the leaf `pkg/l2announce`
  package (#17325). The raw-socket gratuitous-ARP / unsolicited-NA burst
  senders (`pkg/l2announce/garp_na.go`), the #8621 proxy-ARP responder
  (`pkg/l2announce/arp_responder.go`), and the #17052 announce sender
  engine (`pkg/l2announce/announce_engine.go`) now live in `pkg/l2announce` so
  `pkg/vrrp` does not pull `pkg/cluster`'s dependency closure; `pkg/cluster`
  keeps `triggerGARP`, the `*config.Config` target builders in `announce.go`,
  and forwarding wrappers.
  `SendGratuitousARPBurstGated` / `SendGratuitousIPv6BurstGated` send the first
  frame synchronously (error returned to the caller) and the remaining
  follow-up frames at 50ms intervals in a background goroutine. The
  follow-up sends are the failover-convergence reliability mechanism, so
  their send errors are NOT dropped: each failed follow-up frame bumps the
  `pkg/l2announce` `burstSendErrors` counter (exported via `BurstSendErrors()`,
  forwarded by `cluster.BurstSendErrors()`, and surfaced on Prometheus as
  `xpf_cluster_garp_burst_send_errors_total`
  via `api.Config.ClusterGARPBurstSendErrorsFn` and on `show chassis cluster
  statistics` via `Manager.FormatStatistics`, #17327) and is logged at Debug;
  a single Warn fires after the burst if any frame failed. The loop never
  aborts on a transient SEND error (#2623). The burst remains non-blocking
  and the #2081/#2082 epoch + dampener storm-control gates live in `pkg/vrrp`,
  untouched by this. Both VRRP (`pkg/vrrp`) and direct-mode re-announce
  (`pkg/daemon/daemon_ha_vip.go`) invoke `pkg/l2announce`'s gated senders; the
  pre-#17158 ungated wrappers have been removed.
  The follow-up loop DOES abort cleanly — before any further frame — on
  abdication: `SendGratuitousARPBurstGated` / `SendGratuitousIPv6BurstGated`
  take a REQUIRED `BurstStillValid func() bool` predicate (#17158: a nil
  predicate is refused), captured at burst start and
  checked before EVERY follow-up frame; `pkg/vrrp.sendGARP` passes a closure
  that returns true only while the node is still master AND `garpEpoch` is
  unchanged (#2867). When it returns false the loop stops, so a node that
  loses master (or whose burst is superseded by a newer epoch) mid-burst stops
  re-poisoning neighbor caches for VIPs it no longer owns.
- `SessionSync` — `sync.go`, `sync_conn.go` (connection lifecycle:
  dial/accept/install/start/stop/disconnect), `sync_conn_gen.go` (session
  generation guards + synced-session apply), `sync_conn_read.go`
  (receive/dispatch), `sync_conn_write.go` (send/queue/delete-journal),
  `sync_conn_sweep.go` (incremental sync sweep), `sync_conn_config.go`
  (config replication), `sync_bulk.go`, `runtime.go`. HA
  session replication. After #1518, `NewSessionSync`, `NewDualSessionSync`,
  and `SetRuntime` accept the narrow `clusterRuntime` (see `runtime.go`) —
  `Sessions() dataplane.SessionStore` plus `Telemetry() dataplane.Telemetry`.
  Both the legacy `*dataplane.Manager` and the userspace
  `LegacyDataPlaneAdapter` satisfy `clusterRuntime` directly. The deprecated
  `SetDataPlane(dataplane.DataPlane)` setter is retained one release cycle
  for any out-of-tree caller and routes through the same
  `SessionStoreOf`/`TelemetryOf` adapters. The receive, sweep, bulk export,
  and stale-reconcile paths must stay on those runtime-domain interfaces.

The primary consumer of the `Manager.Events()` channel is
`pkg/daemon/daemon_ha.go`, which fans events out (HA sync, status
publish, etc.). `pkg/cluster/reth.go::HandleStateChange` is a
state-handler method, not the event-channel consumer.

## Takeover readiness gate and hold (#103)

Election gates promotion on `RedundancyGroupState.IsReadyForTakeover(holdTime)`
(`manager.go`), which is TWO conditions: `Ready` is true AND it has been true
for at least `takeoverHoldTime`. `Ready` is pushed in from the daemon reconcile
pass — `Daemon.takeoverReadinessForRG` (`pkg/daemon/daemon_ha_userspace_readiness.go`)
ANDs four inputs and calls `SetRGReady`:

| Input | Source | Not-ready when |
|-------|--------|----------------|
| interfaces | `Monitor.RGInterfaceReady` (`monitor.go`) | a LOCAL required interface is missing or down. An interface whose FPC slot maps to the peer node is skipped — it cannot exist locally. |
| VRRP | `vrrp.Manager.RGVRRPReady` + `InSyncHold` (#14406) | a desired RETH instance is in `unbuiltDesired` (#5641), or the RG has RETH interfaces and no instance at all, or the VRRP sync-hold is active (bounded startup hold until bulk session sync, mirroring the NoRETH #7162 term). `checkNoRethTakeoverReadiness` replaces this in no-RETH-VRRP mode. |
| fabric | `d.fabricPopulated` | the fabric forwarding path is unpopulated. Forced ready when the peer is not alive. |
| userspace dataplane | `TakeoverReadyForPeerRG(peerAlive, rgID)` on the published runtime (#16844, #19176) | fail-closed: config says userspace but no dataplane is published. Node-global gates (helper, arm, XSK liveness, fabric) apply to all data RGs; per-RETH-member XDP gates (missing/unverified shim, unintended generic XDP) apply only to the RG(s) of that member's RETH (fail-closed to all RGs if owning RG is unknown). |

`SetRGReady` (`readiness.go`) stamps `ReadySince` on the not-ready -> ready edge
and arms a `holdTimer` to re-run the election when the hold expires; the
ready -> not-ready edge clears `ReadySince` and stops the timer, so a readiness
flap restarts the hold rather than accumulating credit.

**Ownership and FORWARDING are different properties too** (#7367). `FormatStatus`
renders the cluster state machine's view — priority, state, preempt, manual,
monitor-failures — and none of those terms says whether the node is actually
forwarding. That is not a cosmetic gap: `rgStateMachine.reconcileLocked`
computes `desired = clusterPri || allMasterLocked()` in non-strict mode, so
ownership and forwarding are an **OR**, not an identity, and "owns the group and
forwards nothing" is a representable state. It is the shape of the #6656
incident, which rendered as a healthy cluster on **both** nodes at once.

The per-RG `Forwarding:` sub-line closes that. The daemon supplies the
dataplane's view through `SetRGForwardingFunc` (`hooks.go`) — it owns the
`rgStateMachine`, so the value crosses the boundary rather than being read here
— and `ClassifyRGForwarding` (`rg_forwarding.go`) compares it against ownership.
Three notes on the design:

- It reports **applied** `rg_active` (`IsActive()`), not `DesiredActive()`. A
  group whose desired state is active but whose apply failed is exactly the
  divergence being surfaced; the desired value would render it healthy.
- Partial VRRP mastership is classified **before** the ownership comparison. It
  is a defect under either ownership value, so filing it by ownership would put
  one wire condition under two verdicts and hide half of them.
- An unwired hook, or a group with no state machine, **omits** the line rather
  than rendering a zero value. A default would assert "not forwarding" about a
  group whose forwarding state is merely unknown.

**The render is parsed by whole-line regexes, so line SHAPE is a contract.**
`test/incus/test-failover.sh` greps `node1.*primary` over the entire output and
does `grep -A1 "Redundancy group: $rg" | grep -q "node0.*primary"`;
`test/incus/deploy-lib.sh` awk-matches `$1 == "node0"` inside an RG block and
reads `$3` as the status. So a new line must (a) sit **after** the node rows, or
it consumes the `-A1` window, (b) lead with a non-node first field, and (c)
avoid the tokens `primary`/`secondary` anywhere. A line that can be read as a
node row steers a rolling deploy into restarting the PRIMARY first (#4009).
`TestForwardingLineIsNotParseableAsANodeRow7367` pins all three.

**`Ready` and takeover-ELIGIBLE are different properties**, and the status
render must not conflate them: inside the hold window an RG is `Ready` while
every election gate still declines to promote it. `FormatStatus` /
`FormatInformation` therefore key their "Takeover ready:" line on
`TakeoverHoldRemaining` and report `no (takeover hold: X of Y remaining)`, and
`FormatInformation` prints the configured `Takeover hold time:` line. Note
`pkg/upgrade`'s pre-demotion precheck parses the first token after
`Takeover ready:` and treats `no` as a blocker, which is the intended reading —
a holding RG genuinely cannot take over yet.

**The kernel-upgrade election hold is annotated too (#6495).** On a #1930
candidate trial boot the daemon sets `kernelUpgradeHold`, which unconditionally
holds the node SECONDARY until the promotion marker confirms the running
kernel. Until #6495 nothing rendered it, so a node parked SECONDARY by the
*expected gate* was indistinguishable from one demoted by a monitor failure or
a manual failover — during exactly the maintenance window where an operator is
deciding whether what they see is normal. `FormatStatus` and
`FormatInformation` now emit a `Held secondary: <reason>` line rendering
`Manager.KernelUpgradeHoldReason()`, the same value `show system
kernel-upgrade` reads through the daemon.

**Two reasons, not one.** The daemon sets this single flag for two materially
different conditions: a genuinely ARMED candidate
(`KernelUpgradeHoldCandidate`), and the #5682 fail-closed hold taken when
`IsArmed` returns an **error** (`KernelUpgradeHoldUnreadableJournal`). Their
remedies differ — wait for the promotion marker, versus repair `/var/lib/xpf` —
so `SetKernelUpgradeHold` requires the caller to say which, and
`KernelUpgradeHeld()` stays the yes/no predicate the *election* uses rather
than the thing the status renders. A single string would be a false statement
in the fail-closed case, where the daemon does not know a candidate exists and
no marker may ever be written.

**The hold also gates the RETH-VRRP promotion path (#14404).** Cluster
election alone was not enough: RETH VRRP is a parallel promotion path, and
a held secondary advertising priority 100 dead-master-promotes after ~3s
of peer-advert silence — well before the promotion gate's verdict — then
`watchVRRPEvents` activates `rg_active`, removes blackholes, and starts
RETH services on the unverified kernel. Now `LocalPriorities` reports 0
for every RG while held (preserved by `CollectRethInstances`, not defaulted
to 100), the VRRP manager mirrors the hold (`SetKernelUpgradeHold`:
`becomeMaster` refuses, `ForceRGMaster`/`UpdateRGPriority` are no-ops while
held), each `rgStateMachine` forces desired=false while held, and posture
correction stays silent while held so resign/re-drive cannot flap the node
back to MASTER. The daemon mirrors the cluster hold at VRRP bringup, on
every reconcile pass, and on every hold-release path; clearing the hold
promotes normally on the next master-down horizon.

**There is deliberately no equivalent hold for an image ROLL (#7559), and it
must not be added here.** The kernel roll and the image roll look like the same
problem — an unverified node booting into an election it can win — but they are
not. The kernel hold is keyed on the on-node upgrade journal, and
`kernel_selfrecover.go` folds a clean `ENOENT` to "never armed" with no hold.
That is correct for a REBOOT, which preserves the journal. An image roll
DESTROYS the disk, so `ENOENT` there means "the evidence was wiped" — and
nothing left on the node can tell those two apart, because the artifact that
would say so is exactly what the recreate removed. Widening the fold, or
holding by default on a journal-less node, would hold every legitimate
first boot of a new cluster: both nodes are journal-less, neither has seen a
peer, and the marker that releases the hold is one a fresh install never
writes. The cluster would never come up.

The image-roll window is closed **outside this package**, by not starting the
elector: `scripts/deploy/xpf-deploy.py image-roll` asks the recreate hook to
keep `xpfd` from auto-starting on the recreated node's first boot, evaluates
the #5075 identity gate with the daemon DOWN (`xpfd protocol-versions` is a
pure binary invocation and `/etc/xpf/node-id` is a file read — neither needs a
running daemon), and starts `xpfd` only once the node is proven to be the
expected node on the expected build. A node that fails the gate is never
started, so there is no election to hold. See `docs/in-place-upgrade.md`.

Two properties of that line are load-bearing rather than cosmetic:

- It is **node-scoped and rendered once**, in the node header rather than
  inside the per-RG loop. The hold holds the whole node regardless of how many
  redundancy groups exist, and a node with no RGs configured yet would render
  nothing at all from inside the loop.
- It sits **above every `Redundancy group:` header** and its first field is
  `Held`, not a node token. `deploy_rolling_secondary_node`
  (`test/incus/deploy-lib.sh`) picks the RG0 secondary by awk-matching
  `$1 == "node0"` inside an RG block, and a rolling cluster deploy uses that
  answer to decide which node to restart first — a line it misread would
  restart the PRIMARY first and cause a spurious mid-deploy failover (#4009).

The hold does **not** degrade `Local node:` health. The node is healthy; it is
deliberately not eligible. Folding it into health would tell the operator
something false and send them chasing a fault that does not exist.

`DefaultTakeoverHoldTime` is **0**: with `set chassis cluster
takeover-hold-time` unset the gate is readiness-only and both renders are
byte-identical to their pre-#103 form. It shipped at 3s in `91a57cf` and was
changed to 0 in `cd4dbe9`, a bodyless commit with no recorded rationale.

Two things the gate deliberately does NOT do, both still open:

- **`electSingleNode` fails open on genuine peer loss** (`election.go`): an
  established cluster whose peer was heard and then timed out promotes without
  waiting on local readiness, because refusing takeover can leave the entire
  cluster out of service.
- **A confirmed-absent cold boot remains readiness-gated**: the startup grace
  releases the non-preempt hold but does not change `peerEverSeen`. An unready
  RG stays secondary until it becomes ready or the degraded fallback expires.
  This avoids claiming VIPs while local interfaces, VRRP, fabric or dataplane
  readiness is still missing (#10697).
- **Session-sync readiness is not an input** to the RG readiness gate (#110).
  #11566 uses only a separate fresh receive proof to defer never-seen absence
  confirmation.

## Peer-liveness cold-boot grace (#4386)

`heartbeatReceiver.checkTimeout` (`heartbeat.go`) makes both peer-liveness
decisions, and both are gated behind a single cold-boot floor,
`heartbeatStartupGrace` (30s). For that window after a receiver starts, the
local config apply phase — VRF binding, FRR reload, fabric creation, RETH MAC
down/up — can disrupt the control-link UDP receive path for 10-15+ seconds:

- **Seen-then-lost** (`lastSeen != 0`): peer-lost is suppressed entirely inside
  the grace, so a recovering node does not declare a still-live peer dead on
  the first dropped heartbeat. After the grace, staleness (`heartbeatStale`,
  `threshold*interval`) drives `handlePeerTimeout`.
- **Never-seen-at-boot** (`lastSeen == 0`): single-node promotion first waits
  behind the SAME floor via `neverSeenConfirmed(sinceStart, grace)`. Deciding a
  peer NEVER EXISTED is different from a peer that WAS seen then went silent —
  on a **simultaneous cold boot** the first heartbeats from a live peer are
  dropped and `lastSeen` stays 0 on BOTH nodes. Promoting at
  `threshold*interval` (~500ms) would then make BOTH claim primary and the RETH
  virtual MAC — a 10-15s split-brain until the link recovers and dual-active
  resolution demotes one. The floor lets a slow-to-appear peer be heard first.

The seen-then-lost floor can end earlier, once bring-up is proven over (#18549,
below). On cold boots, host reboots, stale/mismatched state, and on the
Manager-owned no-receiver fallback timer, the never-seen floor still runs its
full 30s (`heartbeatStartupGrace`). A narrow same-boot lone-owner restart path
(#19116, `peer_known_down_19116.go`) shortens the **active `heartbeatReceiver`**
never-seen floor to `peerKnownDownNeverSeenGrace` (`heartbeatRestartGrace`, 5s,
floored at `2*threshold*interval`) ONLY when a pre-restart
`/var/lib/xpf/ha-peer-known-down` lease restored during `UpdateConfigFromBoot`
passes all gates: same Linux `boot_id`, matching `cluster_id`/`node_id`/non-empty
`control_iface`/accepted PSK key-set digest, `CLOCK_BOOTTIME` age within
`peerKnownDownMaxAge` (30s) at both boot load and receiver start, zero admitted
heartbeats, no connected/fresh session-sync proof, and neither a kernel-upgrade
hold nor a `#16016` election hold. After the applicable floor elapses, #11566 checks the separate session-sync
receive-recency proof before confirming the peer absent. #11682 uses the full
sync peer-silence window (30s by default), not the 2s window used to suppress
heartbeat timeouts for previously-seen peers. An idle sync peer has no session
traffic and replies to heartbeat probes at the 10s sync read-deadline cadence;
its receive proof remains fresh through the 2–10s gap between ACKs. The manager
rechecks on every heartbeat timeout tick, with no 5s suppression cap. If sync
disconnects or the proof becomes older than its silence window, the never-seen
path confirms absence and continues election. A genuinely absent or fully
silent peer therefore still reaches single-node promotion after the startup
grace. The manager records `peerConfirmedAbsent` separately from
`peerEverSeen`: this releases the non-preempt hold while keeping the cold-boot
readiness gate armed. A ready node promotes normally; an unready node stays
secondary until the degraded fallback, which marks and warns on the degraded
promotion. A peer heartbeat clears the confirmed-absent state.

The never-seen clock is owned by the **Manager**, not only the receiver
(#16751). `UpdateConfig` arms it (`armNeverSeenClockLocked`) whenever a
control interface is configured and no peer has ever been seen; after the
same `heartbeatStartupGrace` floor it drives `handlePeerNeverSeen` itself —
re-probing the #11566 sync proof on a 1s recheck while that proof stays
fresh. This closes the case where the receiver never exists: the control
interface has no address (a back-to-back control cable with no carrier
while the peer is powered off is not configured by networkd), the daemon's
heartbeat start-retry exhausts, and previously nothing ever confirmed
absence, so every non-preempt RG stayed secondary forever without even
arming the degraded fallback. A peer heartbeat, removal of the control
interface, or `Stop` disarms the clock; routine config re-applies keep the
original arming stamp so a commit cannot push the floor out. The receiver's
own never-seen arm is unchanged and races harmlessly with the Manager's:
both funnel into `handlePeerNeverSeen`, which confirms at most once.

### The boot floor ends once bring-up is PROVEN over (#18549)

The seen-then-lost half of the floor was purely time-based, which
contradicted the node's own readiness: a rejoined node reported
`Takeover ready: yes` about 2 s after its heartbeat started, but could not
declare its peer lost for the remaining ~28 s. `test-double-failover`
crashes the peer ~20 s after the rejoin. On integ8 the second takeover
waited for the floor:

| cluster | `heartbeat started` | peer lost | outage |
|---|---|---|---|
| loss | 12:55:18.850 | 12:55:48.855 (+30.005 s) | ~13 s |
| tcp | 12:53:59.023 | 12:54:29.031 (+30.008 s) | ~5 s |

`checkTimeout` now ends the BOOT part of the floor early when
`bootFloorProvenOver` holds (`heartbeat_boot_floor.go`). That part is a cold
start's 30 s, or a boot floor inherited across restarts (#17764). The
predicate has two parts:

1. **The inbound bulk completed** (`syncBulkPrimed`, stamped at its
   false->true edge in `syncBulkPrimedAtMono`; never timeout-released). A
   full TCP bulk exchange over the same control link the heartbeats use,
   finished after bring-up, is direct evidence the link is up.
2. **The peer was then heard gap-free for `heartbeatBootStableWindow` (5 s).**
   The run is tracked in `handlePeerHeartbeat` (`peerHBSteadySinceMono` /
   `peerHBLastAdmitMono`); a gap of `interval*threshold` or more restarts it,
   and peer loss resets it. The window runs from the later of the bulk
   completion and the run start to the LAST ADMITTED frame, so the silence
   being judged never counts as stability.

Unchanged:

- a heartbeat restart's own 5 s grace (#9722);
- the never-seen arm (#4386/#11566/#16751);
- the whole floor while the proof is missing. A boot-time VRF-rebind
  disruption before the bulk completes is still covered, which is the
  #17764 incident shape.

A disruption that starts after the proof is a steady-state disruption: a
heartbeat restart arms its own restart grace, and the sync-recency guard in
`handlePeerTimeout` covers a live peer whose heartbeats are briefly lost. That
is exactly what a node that booted long ago gets. Once proven, the proof
never expires. A config-sync apply from the peer, which a rejoiner can
receive right after connect, may land more than 5 s after the bulk. If its
RX disruption outlasts the 5 s restart grace plus the 2 s sync-recency
window, a takeover-ready rejoiner can then declare a live peer lost. That is
the same exposure a long-running node has on such an apply, and the apply is
skipped entirely when the configs are equivalent.

A heartbeat-only restart (a management VRF rebind) does not reset the
gap-free run, by design. The run is Manager-scoped, like the heartbeat
session, so once the restart's own 5 s grace has passed, a run recorded
before the restart can satisfy the proof and end an inherited boot floor
(#17764). The mitigation for a live peer whose heartbeats the rebind dropped
is the sync-recency guard in `handlePeerTimeout`
(`syncSuppressesPeerTimeoutLocked`): the session-sync connection that
completed the bulk keeps proving the peer alive while its frames stay fresh.
That is the same guard a long-booted node relies on after a commit-driven
restart.

Cells: `heartbeat_boot_floor_18549_test.go`.

### Asymmetric peer visibility (#10775)

Every current heartbeat carries a per-Manager session and increasing sequence,
plus the peer session/sequence most recently received. The optional `XPFE`
trailer is placed before the fixed-tail epoch and auth trailers, so older
readers can ignore it without shifting or invalidating those sections. Its
session binding means a restarted peer cannot reuse a prior incarnation's echo.

When both nodes report PRIMARY but the peer's echo lease expires, the hearing
node yields instead of repeating “winner stays.” A fresh echo renews the lease
only when its sequence advances; the lease duration uses the running heartbeat
timeout. A peer that predates the extension supplies no echo and receives one
bounded initial lease; absence of this optional trailer is not a version error.

The extension is gated by the advertised HA protocol version and does not bump
that version: its optional encoding is backward-compatible, and the lease
fallback preserves election behavior with older peers.
The echoed identity is the last received frame's, held at Manager level
(`latestPeerHeartbeatSession/Sequence`, stamped in `handlePeerHeartbeat`
and cleared on peer timeout), never selected from `peerGroups` (#14163).
A transfer restore can put an older `PeerGroupState` back for one RG
while the others carry the newest frame; picking the first nonzero
per-RG entry from that mixed map echoed a stale sequence the peer's
strict freshness check refused, so its lease went unrenewed for that
frame. Cells: `heartbeat_echo_mixed_snapshot_14163_test.go`.

### Peer wall-clock offset (#18585)

Each heartbeat also carries the sender's wall clock, as an optional `XPFT`
section (magic + int64 unix nanoseconds) appended to the body after the `XPFE`
echo (or after the HA protocol version when there is no echo). It sits inside
the MAC-covered body and BEFORE the fixed-tail epoch and auth trailers, which
deployed readers index by a fixed offset from the end of the frame
(`heartbeatFrameEpoch`, `heartbeatAuthTrailer`). #7487 records why a new
section must never take those slots: an old node would read "no epoch", reject
every frame, and go dual-primary mid-upgrade. Older readers stop after the echo
and never see the section. A frame without it is byte-identical to the
pre-#18585 encoding (the golden vectors pin that), and the HA protocol version
is not bumped.

The receiver takes peer-minus-local at the moment it ADMITS a frame
(`admitFrame`, after the MAC and anti-replay checks), so a replayed archived
frame cannot move the reading. A declared clock outside 2020–2100 is
discarded: an older keyed sender's epoch marker matches the magic with
probability 2^-32 per key. The reading drives:

- a `Peer clock offset: ±N.Ns (peer behind/ahead of this node; measured Xs ago)`
  line in `show chassis cluster status` and `information`;
- an alarm at 10 s, cleared below 5 s. It is merged into the clock alarm
  surfaces (`show system alarms`, `show security alarms detail`,
  `show chassis cluster status`). The raise and the clear each log once and
  reach syslog as `RT_SYSTEM - CLOCK_SKEW_ALARM_RAISED cause="peer-offset"` /
  `..._CLEARED`, the local reference alarm's shape (`SetPeerClockAlarmHook`);
- an early refusal of `request chassis cluster failover ... node <peer>` and
  `data node <peer>` when a fresh reading is at or past 60 s (the guaranteed
  fabric-auth break). The refusal names the number and both remedies: fix NTP
  through `routing-instance mgmt`, or run the command on the target node,
  where it is a local pull. Below 60 s, or without a fresh reading, the
  request is proxied exactly as before.

It is **visibility only**. The fabric verifier's accept band
(`pkg/grpcapi/fabric_auth.go`) and the time a client signs at are unchanged,
so the replay horizon is unchanged. Signing at `now + offset` would make
cross-node RPC skew-tolerant. That is a different trade-off, and #7487 closed
it as not worth the risk. A mixed-version pair shows no offset until both
nodes send the section.

### A heartbeat RESTART is not a cold boot (#9722)

`RestartHeartbeat` replaces the receiver when an apply moves the control link
into or out of the management VRF. Before #18597 that was every config apply:
networkd detached em0 from `vrf-mgmt` on every reconfigure and the rebind moved
it back, so on an HA node every operator commit and every peer-synced apply
restarted the heartbeat. networkd now renders `KeepMaster=yes` and the daemon
gates the restart on the control link's VRF master actually having changed
(`restartHeartbeatIfControlLinkMoved`, `pkg/daemon/README.md`), so an
unrelated commit no longer restarts it; a restart still happens when the link
really moved (for example after `vrf-mgmt` was recreated). The replacement used to arm the
same 30s cold-boot floor. The seen-then-lost arm returns inside that floor
before it checks staleness, so a peer that died within 30s after a commit was
declared lost up to 30s late. In the default private-RG mode, that delay is the
promotion delay.

A replacement for a receiver that had SEEN the peer is now armed before it
starts (`armRestart`):
- it carries the replaced receiver's `lastSeen`;
- its seen-then-lost floor (`seenThenLostGrace`) is `heartbeatRestartGrace`
  (5s, the restart path's own bind-retry window), not `heartbeatStartupGrace`.

After that, the ordinary `threshold*interval` staleness applies. A live peer
whose heartbeats are briefly lost past the restart grace is still covered by the
sync-recency guard that `handlePeerTimeout` consults
(`syncSuppressesPeerTimeoutLocked`, #1792/#17056). Since #18561 that guard
also needs, for a peer that answers sync-level heartbeats, one sync frame newer
than the liveness probe sent at the first missed heartbeat; the restarting
node's sync channel stays up through its bind retries and answers it.

Two receivers are never armed and keep the cold-boot floor on both arms:
- a replacement for a receiver that had NEVER seen the peer;
- a cold-start receiver on a fresh Manager (daemon boot): `StartHeartbeat`
  with no comms-restart stash (below).

Cells: `heartbeat_restart_grace_9722_test.go`.

**A comms restart is a restart too (#16745).** The production comms-restart
path is not `RestartHeartbeat`: `stopClusterComms` calls the deliberate
`StopHeartbeat`, and the next epoch's `startClusterComms` calls
`StartHeartbeat`, which passed seed 0 — a cold start. If the peer was silent
from the restart onward, the new receiver's `lastSeen` stayed 0, every tick
took the never-seen arm, and `handlePeerNeverSeen` returned on
`peerEverSeen`, so the peer was never declared lost and its RGs were never
taken over; a peer heard once then lost was held for the 30s cold-boot
grace. `StopHeartbeat` now stashes the outgoing receiver's `lastSeen` and
grace end (`hbCommsRestartSeed`/`hbCommsRestartHold`, only when that
receiver had seen the peer), and `StartHeartbeat` seeds from the stash when
`peerEverSeen && peerAlive`, so its receiver is armed exactly like a
`RestartHeartbeat` replacement. A published start consumes the stash; a
fresh Manager has none. As defense in depth, `handlePeerNeverSeen` routes
a Manager with `peerEverSeen && peerAlive` through `handlePeerTimeout`
(guards intact) instead of returning. Cells:
`heartbeat_comms_restart_16745_test.go`.

**A restart never SHORTENS a grace still in progress.** The config apply at
BOOT restarts the heartbeat too, about a second after the cold start, while the
node is still inside the 30s cold-boot floor that exists for exactly that
apply's disruption (#4386). The first version of this change held that
replacement for only the 5s restart grace, and the loss-cluster failover gate
caught it:
- fw1 cold-started its heartbeat at 12:57:02 and its boot-time VRF rebind
  restarted it at 12:57:03;
- at 12:57:16, still booting, fw1 declared fw0 lost and took RG0-2 while fw0
  held RG0-1;
- the deploy reassert could not move RG2 back.

The replacement inherits the latest grace deadline its predecessor was still
subject to: the later of `startedAt + seenThenLostGrace()` and the
predecessor's own `inheritedHold`, read under `m.mu`. `checkTimeout` holds while
either the replacement's restart grace or that inherited floor is running.
Repeated restarts therefore cannot shorten the original boot floor (#17764).

A steady-state commit restarts a receiver whose boot grace ended long ago, so
it still holds for only 5s. A failed restart's debt (#9751 below) carries the
floor into its retry. Cells:
`heartbeat_restart_boot_grace_9722_test.go`.

### A failed heartbeat restart is owed, not latched (#9751)

`RestartHeartbeat` retries the bind on `heartbeatRestartRetrySchedule`: 50ms,
200ms and 750ms pauses, then 1s ones, about 5s in all (#18597; it was five
attempts a second apart). The restart follows a control-link VRF move, and the
enslave cycle makes networkd drop and re-add the link's static address
5-30ms later, so a first bind that loses that race used to cost a 1s+
heartbeat gap at the peer (1.6s measured on tcp) and now costs about 50ms. If
every attempt fails, it returns false with the sender and receiver both torn
down. Before
#9751, every later `RestartHeartbeat` saw "not running" and returned at once,
and the apply discarded the result. The heartbeat stayed dead across later
applies until comms restarted. This node sent no heartbeats, so the peer
declared it lost while this node, with no receiver, noticed nothing.

A restart that exhausts its retries now records a debt.
- `hbRestartOwed` marks it, and `hbRestartOwedSeed` keeps the seed the restart
  could not install. `HeartbeatRestartOwed()` reports it.
- The next `RestartHeartbeat` retries while the debt stands. It uses that seed,
  so the retry's replacement is armed like any restart (`armRestart`, #9722)
  and still detects a peer that died meanwhile.
- A start that publishes settles the debt.
- An exported `StopHeartbeat` is the deliberate stop (a comms teardown). It
  clears the debt and is counted (`hbDeliberateStops`), so a restart that such a
  stop overtakes records no debt. Neither case can be resurrected by the next
  apply.
- The start and restart paths tear down through the internal `stopHeartbeat`,
  which is not a deliberate stop.

The apply reports the failure: `restartHeartbeatAfterRebind` (`pkg/daemon`)
joins it into the networkd error, as the management rebind failure already is.

Cells: `heartbeat_restart_owed_9751_test.go`, and in `pkg/daemon`
`heartbeat_restart_report_9751_test.go`.

### The gate's third case: the peer has YIELDED (#9452)

The readiness gate had a two-case taxonomy and needed three. `electSingleNode`'s
own comment states the two it knew about, and both are right:

| case | discriminator | verdict | why |
|------|---------------|---------|-----|
| peer LOSS | `peerEverSeen && !peerAlive` | fail OPEN | an established cluster had a working primary and it died; a survivor that refuses takeover is a total outage |
| cold BOOT | `!peerEverSeen` | HOLD | no established forwarding to preserve, and a not-ready node that promotes forwards nothing anyway while denying the peer a clean takeover |
| **peer YIELDED** | **peer alive and reports non-ownership** | **fail OPEN (degraded)** | **the cold-boot argument does not apply — there IS established forwarding and it stops the instant the peer steps down — and unlike peer loss there is no split-brain to weigh, because the peer is not claiming the RG** |

`peerYieldedOwnership` (`election.go`) is the third row's predicate. It is TRUE
for exactly the three ways a live peer reports it is not the owner:

- `StateSecondaryHold` — an explicit transfer-out, which is what
  `ManualFailover` writes.
- `Weight <= 0` — the peer reports the weight-zero non-owner shape.
  `electRG` forces a local weight-zero node SECONDARY unconditionally. This can
  be an explicit resignation or a kernel-upgrade hold's wire clamp.
- `StateSecondary` at weight exactly 1 with `peerWasPrimaryThisSession` —
  an arm-debt yield (#12164). The observed-primary bit is load-bearing:
  every fresh HA RG starts SECONDARY at weight 1 until XDP is proven, so
  without it a cold-booting peer would read as yielded and skip the
  cold-boot hold.

**Held-peer DEGRADED promotion (#12164 F4).** A kernel-upgrade-held node is
blocked from election locally, so `buildHeartbeat` advertises weight 0 without
changing its actual RG weight or the wire format. The receiver cannot
distinguish that clamp from an explicit resignation: a not-ready receiver
treats either as a yielded peer and may promote DEGRADED. This is an
availability gain over leaving the RG ownerless, but the event reason now says
only that the peer reports weight 0; it does not imply the held peer chose to
resign.

After `ClearKernelUpgradeHold`, the not-ready receiver may keep the RG over a
recovered ready peer; clearing the hold does not automatically return
ownership. The same keep can follow the two-minute degraded-promotion timeout
if the hold lasts longer than that timeout.

**Not-takeover-ready peers do not take the RG from a preempt incumbent
(#16741) or an arm-debt owner (#18731).** The startup sync hold (#7162/#14406)
gates only the rejoiner: it stays secondary until bulk sync completes, the
30s hold times out, or the peer is confirmed absent without a heartbeat or
active session-sync connection (`peer-confirmed-absent`, #19116, released by
`onClusterPeerConfirmedAbsent` in `pkg/daemon/daemon_ha_noreth_hold.go`). That left the incumbent's preempt arm untouched, so a
rejoining higher-priority node that had armed (weight back to 255) but was
still held made the incumbent demote into an RG owned by neither node for the
rest of the hold. While the hold is active the daemon installs a startup-hold
election debt (`SetStartupSyncHold`, same floor-1 cost as the dataplane-arm
debt) on the rejoiner, so its heartbeat advertises the arm floor — the shape
the receiver records as `PeerGroupState.takeoverReady=false`.

Weight alone does not cover a healthy-weighted peer whose local readiness gate
is closed (`!rg.IsReadyForTakeover(m.takeoverHoldTime)` in cluster mode — e.g.
fabric-convergence hold, helper restart, or an active `takeover-hold-time`
window). For those RGs `buildHeartbeat` appends an optional `XPFR` section
(`magic(4) + count(1) + wireRGID[count]`) right after `XPFT` inside the
MAC-covered body, ahead of the fixed-tail epoch and `XPFA` auth trailers (no HA
protocol version bump; omitted when every RG is takeover-ready so steady-state
frames are byte-identical; older peers without `XPFR` fall back to the
weight-above-floor check). `handlePeerHeartbeat` clears
`PeerGroupState.takeoverReady` for any flagged RG.

Both a preempt incumbent's yield arms (#16741) AND the #12164 arm-debt yield
paths — `verifiedArmDebtPeer`, the non-preempt arm-debt yield, and the
committed-primary pin arm-debt release (#18731) — require `peerGroup.takeoverReady`
when the peer is `StateSecondary`. An owner with arm debt therefore keeps the
RG at weight 1 until a peer that will actually promote exists, instead of
yielding into an ownerless window. A peer that IS primary is not covered — that
is a dual-active to resolve, not a hold to wait out. Cells:
`arm_debt_takeover_ready_18731_test.go`.

It is FALSE for a peer that is merely `StateSecondary` with weight > 1, or
at weight 1 without observed PRIMARY history (both are cold-boot shapes,
where the gate must still hold), and for `peerGroup == nil` (peer loss or
an unreported RG: a partitioned peer may still be forwarding as primary,
so promoting a not-ready node there risks a dual-active).

**What the missing row cost, measured.** `request chassis cluster failover
redundancy-group N` demotes the local primary immediately and the peer's
promotion then went through the bare gate. Issued inside the bounded #7162 30s
startup promotion hold on a node that had just rejoined after a crash, that left
RG0/RG1/RG2 owned by **neither** node for the remainder of the hold — 19s on the
#9452 reproduction, up to the full 30s — while the CLI had already printed
`Manual failover triggered for redundancy group N`. Nothing answered proxy-ARP
for the pool-NAT address in that window.

**The throughput fall in the same run is a SEPARATE signal, and the arithmetic
that says otherwise is a trap.** The iperf3 average went 22.5 -> 18.1 Gbit/s, and
~20-25s of a 120s stream carrying nothing is about that shortfall — so "the same
defect measured a second way" reads as established. It is refuted by the fix:
with the ownership gap closed to 0-1s, two consecutive runs on the same build
came back at **18.9** and **20.3**, against
`make harness-compare GATE=test-failover`'s `[21.375, 23.625]` green band.
Closing the gap bought far less than the ~4.4 Gbit/s the theory predicted, and
the 1.4 Gbit/s spread between two identical runs is itself a third of the
remaining gap — which is why harness-compare reads it `flake-candidate` rather
than a regression. Tracked on its own as #9484.

Note the 30s hold is IN CONTRACT — `daemon_ha_noreth_hold.go` states it releases
on its own timer regardless of sync or peer state — so this is not a
hold-duration bug that a faster bulk sync removes. With everything healthy, a
manual failover issued within 30s of a peer restart still blackholed the RG.

A promotion taken on this row sets `DegradedPromoted` and records its reason in
the RG event history, the same as the #7161/#7939 timeout fallback, so
`show chassis cluster status` distinguishes it from a normal promotion.

### Both nodes at weight 0 from monitor debt (#16736)

Junos keeps exactly one owner when neither node is healthier: "If the
monitored interfaces of a redundancy group on both nodes reach their
thresholds at the same time, the redundancy group becomes primary on
the node with the lower node ID" (Juniper, Monitoring Chassis Cluster
Interfaces). `electRG` implements this as a both-zero arm ahead of the
"Local weight 0" / "Peer weight 0" arms: when the peer is alive, both
weights are 0, the peer reports neither `StateSecondaryHold` nor
`StatePrimary`, the local RG is not under `ManualFailover`, and the
local weight is positively monitor-debt-derived
(`localWeightIsMonitorDebtLocked`: `Weight == rgWeightFromDebt(totalLost)`
with `totalLost > 0`), the lower node ID elects primary and the higher
stays secondary. A `ForceSecondary` pin (weight 0 with no 255 debt)
fails the debt test and stays drained; a local kernel-upgrade hold
never reaches the arm (`electRG` returns first); a peer
`StateSecondaryHold` is left to the "Peer transfer out" arm; duplicate
node IDs fail closed to secondary (#4549 F11). A peer kernel hold
advertises the same weight-0/secondary wire shape as monitor debt and
cannot be distinguished in-band today — if the peer is in fact held,
the lower node taking primary matches the existing #9452 held-peer
degraded-promotion behaviour, and the held node itself never promotes.
Cells: `election_both_zero_16736_test.go`.

## Duplicate node-id (invalid cluster, #4549 F11)

Two chassis sharing a node-id is an invalid cluster: the HA protocol
carries no per-node identity besides the node-id, so election has **no
asymmetric discriminator** to elect a single primary — both nodes run the
identical `electRG` code and compute the identical result. There is no
correct runtime resolution; the only remedy is correcting
`/etc/xpf/node-id` on one chassis.

- **Join point (`heartbeatReceiver.readLoop`, `heartbeat.go`).** On a
  unicast point-to-point control link a node never receives its own
  frame, so a same-cluster heartbeat carrying the local node-id is a
  duplicate-node-id peer, not a loopback. The receiver still discards it
  (it cannot be told apart from a stray loopback, and a duplicate-node-id
  cluster is unresolvable), but calls `NoteDuplicateNodeIDHeartbeat` to
  emit a rate-limited (`>=30s`) `slog.Error` so the operator sees the
  misconfiguration instead of a silent split-brain. Because the frame is
  discarded, `peerAlive`/`peerNodeID` never reflect the duplicate peer. After
  the startup peer-absent grace, each node independently runs `electSingleNode`;
  eligible RGs can claim PRIMARY on both nodes, creating duplicate VIPs. The
  warning names that outcome, not fail-closed election behavior.
  On a keyed node the warning is gated on HMAC verification against every
  accepted control-link key (#14705, `duplicateNodeIDAuthenticated`): the
  #6888 source pin is not an authentication boundary, so an unsigned or
  wrong-key same-node-id frame from a spoofed peer IP must neither forge
  the history event nor consume the shared 30s limiter that also gates
  the authenticated beacon below. Only the MAC is checked — the frame is
  discarded without touching liveness, election, or replay/epoch state.
  An unkeyed node cannot verify and keeps the legacy unauthenticated
  warning (dual-accept, mirroring `admitFrame`). Since #16789 the keyed
  gate additionally drops frames whose trailer session equals this
  process's own heartbeat session (`Manager.ownHeartbeatSession`, the
  per-incarnation session minted by `heartbeatNonce`): this node's own
  heartbeats carry a valid MAC under the same PSK, so an on-link sender
  replaying a captured own heartbeat from the peer IP would otherwise
  forge the warning and keep the shared limiter fresh. This mirrors
  the beacon path's own-sender exclusion below. A genuine duplicate
  chassis runs a different process with a different random session and
  still warns; the check never mints the local session on receipt, so
  a node that has not yet sent is not made to create sender state by
  a forged frame (an un-minted session reads zero and no genuine
  own frame carries it).
  In the documented shared `${node}` shape (`ha-pair.conf` puts both `em0`
  and `peer-address` inside the selected node group) two chassis with the
  same node-id hold the same local address and point at a peer address held
  by neither, so no heartbeat datagram is ever delivered and this check
  cannot fire there (#10745) — the beacon below is the live signal for
  exactly that shape.

- **Authenticated identity beacon (`dupaddr_watch_10745.go`, #10745).**
  Each keyed heartbeat tenure also sends a compact HMAC-authenticated
  identity beacon (cluster-id, node-id, timestamp, stable sender-instance
  id, nonce) to the control-link subnet broadcast address on UDP 4786, and
  listens for it. Broadcast is designed to cross the shared-shape gap that
  unicast cannot: the duplicate peer's beacons should arrive even though
  its heartbeats never can. The receiver verifies the HMAC (against every
  accepted control-link key, so rotation stays interoperable) and freshness
  BEFORE comparing node IDs or warning, so an arbitrary L2/UDP sender
  cannot forge the operator-facing `slog.Error`; a stable per-process
  sender id excludes the socket's own looped-back broadcast (including
  beacons sent just before a heartbeat restart), and a manager-lifetime
  nonce cache (4096 entries, 5s sweep) suppresses exact replays across
  watcher restarts. Suppression deadlines use the receiver's monotonic clock
  and retain a nonce until 30s after receipt, or 30s after a future-skewed
  timestamp's nominal freshness expiry. Expired entries are removed first;
  live entries are never evicted to make room, so cache pressure cannot
  reopen their replay window. At capacity, new beacons are suppressed until
  entries expire and one health warning is logged per 30s. An accepted-PSK
  sender able to sustain distinct authenticated beacons can keep this
  warn-only detector saturated and silence new duplicate signals; heartbeat
  liveness and election remain unchanged. Beacon transmits are capped at 10/s
  regardless of heartbeat cadence (which the schema allows down to 1ms), so
  honest traffic holds at most ~600 live entries against the 4096 cap. A
  verified same-cluster/same-node-id beacon from another sender calls
  `NoteDuplicateNodeIDBeacon`, which shares the 30s duplicate-node-id limiter.
  Like the join point, it only warns — the peer
  stays absent and both nodes can promote independently. The warning
  explicitly says that it does not prove current peer liveness and directs
  operators to correct `/etc/xpf/node-id` when both chassis are present. The
  nonce cache survives heartbeat tenure replacement, but not a process
  restart: without durable replay state, a still-fresh captured beacon is
  indistinguishable from a live peer after restart. A clock rollback can also
  restore freshness after cache expiry: at the maximum +30s future skew, the
  signed timestamp is fresh at its 60s cache deadline, so a 1s rollback just
  after expiry makes it fresh again. Disciplined wall clocks remain required.
  That warning is limited to one event per 30s and directs the operator to
  verify the peer and rotate the control-link PSK on both nodes if unexpected.
  Beacons never touch liveness or election.

  Three operating prerequisites, stated so the blast radius is honest.
  (1) **Time sync.** Freshness is a ±30s wall-clock window validated at
  both edges; nodes further than 30s apart silently miss genuine
  duplicates (warn path only — never an election effect), so the pair
  must hold wall-clock within 30s of each other (NTP/Chrony).
  (2) **Best-effort bringup.** The beacon requires a configured control-link
  PSK and an IPv4 subnet broadcast; IPv6-only and /31-or-narrower control
  links cannot use it. Unsupported addressing and broadcast/socket setup or
  runtime send/read failures are visible as a rate-limited `Warn` (at most
  once per 30s), while heartbeat startup and forwarding proceed.
  An unkeyed cluster also has no authenticated beacon; #6611 reports
  missing/weak keys without turning a weak-but-configured key into a
  commit brick.
  Receiving a broadcast sourced from the local address additionally
  depends on the best-effort `net.ipv4.conf.all.accept_local=1` posture
  (`daemon_run_bringup.go`); if that write failed, the kernel drops the
  duplicate's beacons before the socket sees them.
  (3) **Wire proof pending.** Same-source-IP broadcast delivery on the
  real control L2 (actual VRF + `accept_local` posture) is lab-unproven;
  the in-gate live test covers authenticated warn/silence over loopback
  sockets, not L2 delivery. The required follow-up is a two-host/control-L2
  proof in the shared-address dual-PRIMARY shape, including actual VRF,
  `accept_local`, sysctl failure and socket failure behavior. Until then,
  this paragraph — not the mechanism above — is the delivery claim.

- **Election tie-break (`electRG`, `election.go`).** If a same-node-id
  peer ever does reach election (the direct API / tests, or any future
  path that does not go through `readLoop`), the dual-active tie, the
  preempt tie, and the initial-state tie all detect
  `m.nodeID == m.peerNodeID` and **fail closed to SECONDARY** (via
  `warnDuplicateNodeIDLocked`). Before the fix the dual-active and preempt
  ties returned "winner stays"/"no change", leaving both symmetric nodes
  PRIMARY (a permanent dual-primary split-brain — duplicate VIP / ARP
  conflict). Yielding both nodes to SECONDARY produces a clean, obvious,
  loudly-logged outage instead of subtle duplicate-address corruption.

## Paced session installs (#9767)

`QueueSessionV4`/`V6` never block. A full send queue (4096 entries) drops the
message, counts a send error and arms the sweep backfill. That suits the
incremental producers, because the sweep re-sends their sessions.

A producer that must know its whole batch was queued uses
`QueueSessionV4Paced`/`V6Paced` instead:

- It waits up to `maxWait` for room, re-checking the connection every 10 ms,
  and reports whether the session was queued.
- A disconnect ends the wait at once.
- An expired wait makes one final lossy enqueue, so a drop is counted the same
  way.

The one caller is the daemon's FullResync export, whose frame is acknowledged
to the helper only when every install was queued
(`pkg/daemon/full_resync_transaction_9767.go`). The test seams
`SetConnectedForTesting`, `FillSendQueueForTesting` and
`TakeQueuedMessageTypeForTesting` let a test drive the send queue with no peer
and no writer.

## Readiness barrier fence (#9508)

`WaitForPeerBarrier` is demotion readiness: the peer processed every delta queued
before the barrier. A BarrierAck proves that only for the connection the barrier
travelled on, and `barrierAckSeq` is global. `sendLoop` picks the active
connection per message, so the stream moves between fabric connections on a
partial drop, or when the preferred fabric connects with no fault.

- **Arming.** The first ordered-stream write (`sendLoop` message or BulkStart) on a
  different connection bumps `fence.epoch` under `writeMu`, BEFORE the write.
- **Refusal.** A barrier pending across a bump fails with `session sync barrier
  fenced`. Later barriers are refused while `fence.epoch != fence.cleared`. The
  daemon wraps the refusal as `demotion peer barrier failed`, a
  `RetryablePreFailoverError`.
- **Recovery.** A move releases pending barrier waiters and starts one
  single-flight re-prime (`doBulkSync`); every refused barrier re-kicks it —
  unless a pending bulk that captured the CURRENT epoch is still inside
  `BulkAckPendingRetryAfter` (`fenceDischargeAwaited`, #18521). Without that
  check each 0.5s manual-failover admission retry started a new full bulk the
  moment the previous one finished writing; each replaced
  `pendingBulkAckEpoch`, so the peer's eventual ack matched nothing and the
  fence never discharged.
- **Withheld receiver BulkAck (#18521).** A receiver that withholds the
  BulkAck the fence waits on — reconcile skipped (zone map moved mid-bulk, no
  zone snapshot, no dataplane) or failed, window aborted, transient helper
  install failures — queues one `BulkRequest` after a backoff (1s doubling,
  cap 30s, reset by a reconciled bulk; 10s doubling for transient install
  failures, which are expected while the helper comes up; never shorter than
  the withheld bulk's own receive duration, since each request costs the
  sender a full table walk) and a stable zone map, single-flighted, for the
  newest withheld bulk — on that bulk's own cause, floor and duration, even
  when it was withheld while an earlier request waited (round 3) — and
  dropped if a newer bulk was accepted meanwhile
  (`sync_bulk_rerequest_18521.go`, `Bulk re-requests sent`). The pending-bulk
  age behind every 35s retry decision is monotonic.
- **Discharge.** Only a BulkAck for a bulk that captured the epoch BEFORE reading its
  session source advances `cleared`. `doBulkSync` captures before
  `BulkSnapshotSource`; the store walk captures at BulkStart; `BulkSyncSnapshot`
  with a caller-read snapshot captures nothing. The capture is stored after
  `pendingBulkAckEpoch` and loaded before it, so an ACK never pairs one bulk's
  epoch with a newer bulk's capture.
- **Unpaid cold prime is visible (#18752).** While
  `coldPrimeOwedWithoutPendingBulk` holds, the barrier refuses demotion of this
  node's primary RGs, including the ISSU drain (`ForceSecondary` runs the same
  pre-hook). `ColdPrimeDebtDetail` (owed-since stamp kept across re-arms, plus
  the last `doBulkSync` failure via `noteBulkResult`; cleared on peer ack or
  when a new debt episode is armed) is appended to the refusal and rendered in
  the Cold synchronization block of `FormatInformation`. The text reaches the
  Manager through `SyncStatsProvider.ColdPrimeDebtStatus`, not a type
  assertion. The sweep's `maybeWarnLongOwedColdPrime` logs one Warn per episode
  past `coldPrimeLongOwedAfter` (60 s); `armColdPrimeLocked` resets the latch
  and prior failure when a new episode starts. Display only: none of it changes
  what the barrier admits. Operator view: `docs/ha-failover-status.md` (#18752).
- Full reasoning and the stated non-claim: `docs/session-sync-architecture.md`,
  Graceful Demotion.

## Session-sync fail-closed authentication (#5078)

The session-sync TCP stream (`sync_auth.go`) authenticates with the SAME
control-link PSK. Until #5078, a node that HAD a key still **dual-accepted**
an unkeyed or legacy peer on first contact: the pre-#5078 connection-admission
path granted a grace whenever the sticky downgrade guard (`peerAuthSeen`) had
not yet armed.

That grace was not a compatibility affordance, it was an unauthenticated
**active** bypass, and it did not depend on the reflection weakness this issue
also tracks:

- the window is open on **every fresh boot** — "before the guard arms" is
  exactly when a node starts;
- an admitted peer's first frame was executed **before** the connection was
  installed (`handleNewConnection`), and `syncMsgFence` on that path reaches
  `OnFenceReceived`, which disables every routing group;
- the admitted connection then **displaces** the legitimate peer's connection,
  and arming the guard later does not evict it.

So a PSK-less host reaching the fabric could fence the node and hold the peer
slot. Two changes close it:

- **A keyed node requires an authenticated peer.** The connection-setup Noise
  handshake requires a keyed peer to prove possession of the control-link PSK.
  An unkeyed/legacy peer is rejected before any session frame is admitted.
- **The pre-admission frame mechanism is DELETED, not reordered.** A legacy
  peer's first frame used to be carried out of the handshake as a
  `pendingFrame` and executed BEFORE `installConn` — `syncMsgFence` on that
  path reaches `OnFenceReceived` and disables every routing group, for a peer
  that had proven nothing. Its only producer sat behind the dual-accept grace,
  so once that grace is gone the arm can never accept and the mechanism is
  unreachable. It is removed rather than left dormant: unreachable code that
  mutates cluster state before admission is one edit away from being live
  again. There is now no path by which an unadmitted connection executes
  anything.

### Session-sync authentication is Noise_NNpsk0 (#7163, closing #5078)

Both session-sync admission paths — the connection-setup handshake
(`performSyncHandshake`) and the #6628 in-place upgrade of an established
connection (`sync_auth_upgrade.go`) — run **Noise_NNpsk0** from
`github.com/flynn/noise`, keyed by the control-link PSK.

**What it replaced, and why nothing smaller would do.** The old proof was
`syncAuthProof(key, challenge)` = `HMAC(key, tag ‖ challenge)`: no
initiator/responder role, no node or endpoint identity, no transcript. The
frame key came from `syncDeriveFrameKey`, which sorted the two nonces
canonically, so BOTH directions derived one key and `wrapSyncConn` wrote those
same bytes into `readKey` and `writeKey`. Two consequences:

- **The two-connection oracle (vector B).** An attacker with no PSK opens a
  second keyed connection and relays a proof computed over connection α's nonce
  onto connection β. The nonces differ per connection, so the equal-nonce
  rejection never fired. Both nodes share ONE PSK, so the oracle can be the PEER
  NODE ITSELF, which no per-node nonce bookkeeping can observe.
- **Self-fencing.** Because `readKey == writeKey`, a frame the victim SENT
  verifies when echoed straight back on the same connection, and the anti-replay
  counter cannot see it (`verifyFrame` compares against that connection's
  RECEIVE counter, independent of its send counter). The worst reflectable frame
  is `syncMsgFence`: empty payload, and on receipt the victim disables all of
  its own redundancy groups.

Composing this in-house produced three separate findings — #5078 (reflection),
#7152 (equal-nonce) and this one. Role binding, identity binding and transcript
binding are what a standard construction supplies BY DEFINITION, and they are
exactly the three the old proof omitted. This is the appliance's first
third-party crypto dependency, accepted deliberately.

**Where each binding comes from**, so the claim can be checked rather than
taken:

- **Role** — initiator and responder are structural in the pattern. On the
  connect handshake the TCP *dialer* is the initiator; on the in-place upgrade
  the *lower node id* is. Neither is a field the peer can assert.
- **Transcript** — the handshake hash covers every message AND the prologue.
- **Identity** — protocol version, a PHASE byte (connect vs in-place upgrade),
  cluster id, ROLE-ORDERED node ids and the fabric index go in the prologue, so
  they are inside that hash. Two ends that disagree on any of them derive
  different keys and the handshake fails.
- **Direction** — `Split()` returns two CipherStates, one per direction. This is
  the specific replacement for the canonical nonce sort, and
  `TestInPlaceUpgradeInstallsDirectionalKeys7163` asserts the consequence that
  mattered: a node's own sealed fence, echoed back at it, is REFUSED.

**Why psk0 and not a static-key pattern.** The existing trust model is a
config-derived shared PSK with no static-keypair infrastructure, no CA, no
certificate lifecycle and no trust-anchor distribution. A psk0-family pattern
authenticates from that PSK directly; introducing static keys would import
exactly the lifecycle question that ruled out TLS, and it does not become free
by being called Noise.

**The PSK is DERIVED, not passed through.** Noise mandates a 256-bit preshared
key and `ControlLinkAuthKey` is an operator-authored string of arbitrary length,
so `syncNoisePSK` derives 32 bytes with a labelled SHA-256. Not truncation
(which collapses two keys sharing a 32-byte prefix) and not zero-padding (which
leaves most of the PSK constant). The label keeps this derivation from colliding
with any other use of the same config secret — the heartbeat authenticates off
it too.

**This is a FLAG DAY.** A pre-#7163 peer sends the old HELLO, which is not a
valid Noise message, so the handshake fails and the connection drops.
`SessionSyncWireVersion` is bumped 1 → 2 so the mixed-base gate (`GateProtocolCompat`, via `_gate_mixed_base`) refuses a
mixed-base swap up front instead of letting an operator discover it as a fabric
that will not come up. `CurrentHAProtocolVersion` is deliberately NOT bumped:
that would additionally refuse the peer over heartbeat/failover semantics this
change does not touch (#7925 split the two counters precisely so a session-wire
change stops dragging the HA protocol out from under its own compat floor).
Sessions drop on upgrade; both nodes must be on the new build.

### Rollout: a secondary whose gate is ARMED cannot be keyed locally

Three earlier revisions of this document got this wrong in three directions —
first claiming an unavoidable deadlock, then claiming the operator can simply
"commit the key locally on each node", then claiming the gate covers every entry
point unconditionally. The mechanism, stated with its precondition:

- `applyRG0OwnershipTransition` calls `store.SetClusterReadOnly(true)` on
  `StateSecondary` / `StateSecondaryHold` (`pkg/daemon/daemon_ha.go`). It is
  driven by RG0 transition events and by `reconcileRGState`, which re-derives
  the gate from authoritative RG0 state when the event was dropped (#6889).
  On a secondary reconcile it confirms a pending window only after this node
  was primary or the peer is primary; initial-secondary seating without a
  takeover arms the gate but does not confirm a recovered window (#12171).
- Once armed, `EnterConfigureSession` returns `ErrClusterReadOnly` before doing
  anything else (`pkg/configstore/store_lock.go`), whichever entry point the
  operator used.

So on a secondary whose gate is armed, config mode cannot be opened at all —
this is not "the local commit gets overwritten by sync", and **config-sync is
that node's only writer** (`TestClusterReadOnly_SyncApplyBypassesGate` pins that
the HA-sync ingress path bypasses the gate).

**Arming is initially delayed; do not read the heading as immediate.**
`Store.clusterReadOnly` is a plain `bool` with no constructor initialisation, so
it starts `false` (pinned by
`TestClusterReadOnly_ZeroValueStoreIsWritable_6896`). On a clustered boot,
`reconcileRGState` derives the gate from RG0's state on its first pass and on
subsequent passes. A node that cold-starts as RG0 secondary is read-only after
that reconcile even when no ownership transition event fires; the gate is not
armed until then. The never-transitioned case (#6890) and dropped-event case
(#6889) are closed by that re-derivation.

**Performable procedures:**

1. **At provisioning / console, before the cluster forms.** `clusterReadOnly`
   zero-values to `false`, so each node can be keyed independently before it
   ever seats as secondary. This is the recommended path.
2. **On a live cluster: commit on the PRIMARY while sync is connected.** The
   established connection carries the key to the secondary. This works only
   because committing the key does not restart cluster comms — the auth key is
   deliberately absent from `clusterTransportKey`, pinned by
   `TestAuthKeyChangeDoesNotRestartClusterComms_5078`. Do not add it there; see
   that test for why it would deadlock with no self-recovery. ("Deadlock", not
   "permanent deadlock" — an operator can still break it out of band, by the
   controlled promotion in row 3. What the hypothetical destroys is the cluster's
   ability to converge on its own.) The step-20 decision
   that must not fire on a key change is pinned separately by
   `TestKeyCommitDoesNotRestartCommsAtTheCallSite_5078` — the struct test alone
   does not cover the call site.

   **Procedure 2 carries the risk it is trying to avoid.** The key reaches the
   secondary asynchronously, so if the session-sync connection drops in the
   window between the primary committing and the secondary applying, you land in
   exactly the keyed-primary / unkeyed-secondary state below — the now-keyed
   primary rejects the unkeyed peer's reconnect, and the key can never be
   delivered. Prefer procedure 1. If you must use procedure 2, confirm sync is
   connected immediately before committing (`show chassis cluster status`) and
   verify the secondary applied the key immediately after; treat a drop in that
   window as requiring the recovery below.

**Recovery: no path is unconditional, and the one you can plan around costs a
controlled outage.** Three earlier revisions of this section got this wrong in
three different directions — one proposed a primary-only rekey and labelled it
UNVERIFIED, the next said no recovery existed at all, the third said exactly one
path works. Each replaced a hedge with an absolute and each was refuted. So the
three candidate paths are stated individually, with their preconditions, rather
than summarised into a verdict:

1. **Primary-only rekey — CLOSED.** "Remove the key on the primary, let the peer
   reconnect unkeyed, config-sync pushes, re-add the key" cannot start: an
   unkeyed `chassis cluster` is what the commit gate rejects, so `delete chassis
   cluster authentication-key; commit` is refused by
   `validateClusterAuthKeyStrict`. This document says the same thing under "Do
   not try to return to dual-accept by clearing the key first". Tracked as
   **#6630**.
2. **Console on the seated secondary — CLOSED.** The gate is on the **config
   store**, not the transport, so `EnterConfigureSession` returns
   `ErrClusterReadOnly` regardless of which entry point the operator used —
   console, remote CLI, gRPC or REST.

   **This row used to be conditional on the gate being ARMED, and it no longer
   is (#6889/#6890).** `SetClusterReadOnly` is reached through the RG0 ownership
   transition handler, which is called from transition events and re-driven by
   `reconcileRGState` when its gate disagrees with authoritative RG0 state.
   The cold-start secondary and dropped-event cases are both closed: a node
   that never crossed an edge gets gated on the first reconcile, and a dropped
   transition is corrected on the next reconcile (or event-drop nudge).

   What is still true: the gate reflects RG0 state within one reconcile pass,
   not instantaneously. A check made in the ~2 s after a state change may still
   observe the previous value.
3. **Controlled RG0 promotion — a deliberate recovery path, and CONDITIONAL.**
   The secondary must be eligible to win; stopping the primary alone does not
   guarantee promotion. Stop `xpfd` on the keyed primary; *if* the secondary
   wins the election, `applyRG0OwnershipTransition(StatePrimary)` calls
   `d.store.SetClusterReadOnly(false)` and the now-primary node accepts a local
   commit of the same key. Restart the old primary and the pair converges keyed.
   Same stop-one-node shape: stop `xpfd` on one node, let the peer
   promote, act on the promoted node, then restart the stopped node.

   **This row had TWO preconditions; #6889 removed one of them.**
   - **STILL A PRECONDITION** — the secondary must be eligible. `election.go`
     returns early on `m.kernelUpgradeHold`, and promotes only when
     `rg.Weight > 0`. Zero weight or an active upgrade hold and no promotion
     happens at all. Nothing in #6889 changes this.
   - **NO LONGER A PRECONDITION** — the promotion event no longer has to be
     delivered. `Manager.sendEvent` is still non-blocking and still drops on a
     full channel, so the *event* remains unreliable; what changed is that the
     gate is no longer driven by it. `reconcileRGState` re-derives
     `Store.ClusterReadOnly` from RG0's authoritative state and, on a
     divergence, re-drives `applyRG0OwnershipTransition` itself — so a dropped
     promotion self-heals within one reconcile pass instead of stranding the
     node until the next transition. Tracked and closed as **#6889**.

   (The unarmed-gate case from row 2 — **#6890** — was never a precondition
   here, and is now closed by the same change. It did not block promotion; it
   meant the gate you were trying to clear had never been closed on that node.)

   So this row is now the one you can plan around, with one precondition left
   rather than two. It is still **not unconditional**: an ineligible secondary
   does not promote, and no amount of reconciliation creates a primary out of a
   node with zero weight or an active upgrade hold.

So the recovery you can actually plan for is a deliberate cluster failover —
you have turned a config commit into an outage. (The row-2 unarmed-gate escape
hatch is gone as of #6890: a seated secondary's store is now gated whether or
not it ever transitioned. That removes a hazard rather than a capability — this
document already said it was "a bug you must not build a procedure on" — and in
exchange row 3 lost its event-delivery precondition, so the path you plan around
is now reliable rather than merely likely.) That is why committing
`authentication-key` must never restart cluster comms: the fallback is
CONDITIONAL on everything row 3 lists, and even when available it is one you
would have to schedule. Do not read "a fallback exists" off this sentence —
that is exactly the absolute this section keeps regrowing.
`TestAuthKeyChangeDoesNotRestartClusterComms_5078` and
`TestKeyCommitDoesNotRestartCommsAtTheCallSite_5078` pin the no-restart
behaviour; if either reds, the change under your hand is the one that forces
that outage.

## Heartbeat source pin (#6888)

The read loop discarded the UDP source address (`n, _, err := ReadFromUDP`), so
nothing compared it to the configured control-link peer. It now drops any
datagram from another source **before** unmarshal, cluster-id validation and MAC
verification.

**This is not an authentication boundary, and must not be described as one.**
Heartbeat frames are HMAC-verified in `admitFrame`, and an attacker without the
control-link PSK could never get one admitted whatever source address it
carried. What the pin adds is three narrower things:

- **Cheapest-point filtering.** An off-path sender that can reach the port
  otherwise makes the node do HMAC work on every forged frame, on a path running
  at a 200 ms interval with a threshold of 5.
- **Visibility of a misconfiguration that was previously silent.** A third node
  accidentally pointed at this control link had its frames read, MAC-checked and
  dropped with no signal anywhere. Rejections are now counted
  (`HeartbeatStats.ForeignSrcDropped`) and logged rate-limited at 30 s — a
  rejection that is not counted would reproduce the exact invisibility the pin
  exists to fix.
- **Partial constraint under a leaked PSK**, which still bounds where forged
  frames can originate.

**It compares the IP ONLY, and that is measured rather than assumed.** The
peer's *sender* socket is bound with port 0 (`net.JoinHostPort(localAddr, "0")`
in `startHeartbeatLocked`), so it sources from an **ephemeral** port unrelated
to the port it listens on, which changes on every daemon restart. Observed on
the live loss cluster:

| node | listens on | sources from |
|---|---|---|
| fw0 | `10.99.12.1:4784` | `10.99.12.1:40745` |
| fw1 | `10.99.12.2:4784` | `10.99.12.2:50923` |

A pin on the full `UDPAddr` would therefore reject **100% of legitimate
heartbeats** and take down every cluster on upgrade — strictly worse than no
pin. `TestPeerPinIgnoresPortEntirely6888` exists to say so at review time rather
than at failover time, and the admitted-peer fixture deliberately uses a port
that differs from the configured one so it could not pass under an address+port
comparison.

The zone on a link-local address is not compared either (`net.IP.Equal` ignores
it): a peer legitimately sourcing from a link-local address on the control
interface must not be rejected over a zone string. Tolerance costs little here
because the frame still faces MAC verification; strictness costs availability.

**Unset fails OPEN.** A receiver with no configured peer (nil `peerAddr`, or a
nil source address from the read) accepts every source exactly as before #6888.
A pin that rejects when it does not know what to accept converts a
defence-in-depth gap into a comms outage. `newHeartbeatReceiver` takes the
address as a **required parameter** rather than offering a setter, so the
compiler proves every construction site decided what to pass — a pin that
silently never receives its address is indistinguishable from no pin, and would
be found by an attacker or a misconfiguration rather than by review.

## Control-channel authentication (#4107, PR-A)

The cluster heartbeat drives election: `handlePeerHeartbeat` rebuilds
peer redundancy-group state directly from the packet and runs
`runElection()`, so a forged cleartext heartbeat can force the local
node PRIMARY or demote the peer (Weight=0 → local claims PRIMARY;
higher priority → local forced SECONDARY). The heartbeat is UDP on the
shared control VLAN, so any host that can reach the peer's control IP
could inject one.

### Prerequisite: a cluster needs a time source (#8357)

`set chassis cluster authentication-key` is not the only cluster-wide
prerequisite. Cross-node **fabric gRPC** authenticates with
`HMAC(PSK, unix_time / 30)` and the verifier accepts the current window
±1, so once the two nodes' wall clocks drift more than about a minute
apart **every inbound fabric RPC rejects — permanently**, because skew
does not self-correct without NTP.

#6708 measured this in the field: 141 s of skew, `NTPSynchronized=no` on
**both** nodes, every cross-node RPC dead. The symptom the operator saw
named SESSIONS ("fw0 has only 1 established sessions"); the cause was the
clock.

The appliance ships chrony installed and enabled with every default
source deliberately commented out (`scripts/image/bake.py`), and xpfd
renders `/etc/chrony/sources.d/xpf.sources` from `set system ntp server`.
So a cluster with no `system ntp server` has **no time source by
construction**.

- **Configure it:** `set system ntp server <address> routing-instance mgmt`,
  the SAME reachable source on both nodes. The management VRF is the only
  off-box route BOTH nodes are guaranteed to have: the default instance's
  default route leaves through a RETH, which only the node that owns that
  redundancy group has (the other node's default is a blackhole), so a
  default-instance source syncs at most one node and a failover moves which
  one (#18584). With `routing-instance mgmt` on every server, xpfd renders
  chrony `bindacqdevice vrf-mgmt` (`/etc/chrony/conf.d/xpf-acquisition.conf`)
  and restarts chrony when the binding is added, changed or removed, and on
  a daemon start unless chrony is synchronised and started after the binding
  was written. A
  cluster whose servers use the default instance gets a commit advisory
  naming this. The distro `makestep 1 3` steps a clock that booted from a
  lagging RTC within the first three updates. `mgmt` is honoured only when
  a management-class interface (fxp*, em*, fab*) is configured, because that
  is when the daemon creates `vrf-mgmt`; otherwise the commit warns and
  nothing is bound.
  - **Rollout on an existing cluster:** a deb deploy preserves node config
    (`cluster-setup.sh deploy` prints this), so commit the stanza on the
    RG0 primary (it config-syncs to the peer) and check both nodes reach
    `Leap status: Normal` in `chronyc tracking`. On loss (2026-10-31) both
    did 10 s after the commit, and fw1 logged `System clock was stepped by
    75.716867 seconds`. Ubuntu-image nodes also carry the distro
    `/etc/chrony/sources.d/ubuntu-ntp-pools.sources` and an NTS
    `conf.d/ubuntu-nts.conf`; those pools are hostnames that chrony
    resolves in the default instance, and before the binding they showed
    reach 0. They are not xpf's and are left alone.
  - **Hostnames and trust:** `bindacqdevice` binds chrony's NTP sockets,
    not its resolver, so use IP-address servers where the default instance
    has no route (a hostname is resolved outside the binding). The lab
    points at public servers over unauthenticated NTP; an on-path attacker
    who can move a node's clock can push the pair past the fabric token's
    wall-clock window (which has no nonce — #7487), denying cross-node RPC
    but not forging it. Production clusters should prefer internal or NTS
    sources.
  - **Downgrade:** a build older than #18584 does not know
    `/etc/chrony/conf.d/xpf-acquisition.conf` and leaves it in place, so
    chrony stays bound to `vrf-mgmt` (which still works: the VRF exists on
    every build). To return to default-instance NTP after a downgrade,
    `rm /etc/chrony/conf.d/xpf-acquisition.conf && systemctl restart chrony`
    on each node.
- **Commit-time advisory (#8357):** committing a `chassis cluster` with
  no `system ntp server` now emits a warning that names fabric RPC as
  what will fail. It is a WARNING, never an error — configuring a cluster
  before NTP is reachable is legitimate — and it is emitted on the STRICT
  path only, so it does not repeat on every persisted-config boot
  (`Store.Load`) or peer sync (`Store.SyncApply`).
- **Runtime diagnosis (#6708):** once skew is already causing failures,
  `fabric_auth_skew_6708.go` scans a bounded band and names the clock
  rather than leaving the operator with the sessions symptom.

- **Pre-break runtime monitor (#10025):** each clustered node runs a
  daemon-resident sampler every 5 seconds. A missing `system ntp server`, an
  unsynchronized NTP reference, or a local reference offset of **15 seconds or
  more** raises a CRITICAL clock alarm before fabric authentication can fail.
  The alarm appears in `show system alarms`, `show security alarms detail`, and
  `show chassis cluster status`; one `RT_SYSTEM` syslog line is emitted on
  each raise and clear transition. A failed or temporarily unavailable clock
  sample holds the current state rather than falsely clearing it.
  Numeric-offset alarms use a 10-second clear bound (hysteresis) so a clock
  hovering near 15 seconds does not spam raise/clear transitions.
- **Bound:** when both nodes stay within 15 seconds of the same reachable NTP
  reference, their inter-node skew is at most 30 seconds, inside the
  verifier's always-accepted current-window ±1 band. Inter-node skew from
  30–60 seconds is alignment-dependent; at 60 seconds or more the window
  indices differ by at least two and fabric RPC authentication always fails.
  Keep the accept band unchanged: it is also the replay horizon.

The accept band is deliberately NOT widened to tolerate skew: the band
**is** the replay horizon, and the allowlisted fabric RPCs include
`ClearSessions` and cross-node redundancy-group failover. #7487 explored
making the auth skew-INDEPENDENT and closed as operationally closed —
see that issue for the design that survived review, if it is ever
reopened.

**Fix (first authed channel).** When a shared PSK is configured
(`set chassis cluster authentication-key <key>` → `config.Secret`
`ClusterConfig.ControlLinkAuthKey`, plumbed into the `Manager` by
`UpdateConfig` and read via `controlLinkAuthKey()`), the sender appends
an HMAC-SHA256 auth trailer to the heartbeat frame and the receiver
rejects a forged/tampered/replayed heartbeat **before** it can refresh
peer liveness (`lastSeen`) or drive election.

- **Wire.** `MarshalHeartbeatAuth` appends a fixed 52-byte trailer
  AFTER the optional version trailer: `magic "XPFA"(4) + session(8) +
  counter(8) + HMAC-SHA256(32)`. The HMAC covers the whole frame plus
  the magic/session/counter (everything but the digest). Because
  `UnmarshalHeartbeat` already ignores bytes past the version section,
  a signed frame stays wire-parseable by a legacy / not-yet-keyed peer
  — the same additive-trailer discipline as the version trailer.
  **Never-unsigned-when-keyed invariant:** `MarshalHeartbeatAuth`
  reserves the 52-byte trailer up front via
  `marshalHeartbeatBody(pkt, heartbeatAuthTrailerSize)`, which truncates
  the best-effort monitor section (never the election-critical header /
  RG groups) to make room. So once a key is configured a heartbeat is
  ALWAYS signed — never silently downgraded to unsigned, which an
  enforcing peer would reject and split the cluster (dual-primary). The
  overflow guard is unreachable at the uint8-bounded RG count and fails
  LOUD (`slog.Error`) rather than emitting cleartext.
- **Wire, narrowing a wide config value onto a narrow field (#8337, #6549,
  #8597).** Three heartbeat fields are narrower than the config int that
  feeds them: the RG id byte (`wireRGID`), the weight byte
  (`clampWireWeight`) and the priority `uint16` (`clampWirePriority`).
  All three SATURATE rather than truncate, and all three have their
  domain closed UPSTREAM — `wireRGID` by `MaxRedundancyGroups`,
  the weight by `rgWeightFromDebt` / `config.ClampInterfaceMonitorWeight`,
  the priority by `clampNodePriority` in `UpdateConfig` — so the wire
  narrowing is an identity today and a bounded degradation for any future
  writer who bypasses it.

  The reason this is a rule rather than three separate fixes: the
  election compares a LOCAL int against a value that travelled over the
  wire, so a narrowing that is not order-preserving lets the two nodes
  compute opposite winners. #8597 is the case that shows saturation alone
  is NOT sufficient — with both nodes configured above the `uint16`
  ceiling, both advertisements collapse to 65535 while each node still
  compares its own raw value, and both elect themselves. **The local
  decision has to be made on the value that was advertised**, which is
  what closing the domain upstream achieves and what saturating the cast
  alone does not.

  A commit-time gate does not substitute for the runtime belt: the #4880
  priority gate and the #6549 weight gate are STRICT-path only, and the
  tolerant `Store.Load` / `Store.SyncApply` ingress downgrades both to a
  warning per #1960 so a persisted or peer-pushed config still boots.
  Verified by execution rather than argued —
  `redundancy-group 1 node 0 priority 65700` is rejected by
  `CompileConfig` and compiles clean through `CompileConfigLenient` with
  the value intact.

  Clamping rather than REFUSING is deliberate, for the `wireRGID` reason:
  declining to advertise a group leaves the peer with `peerGroup == nil`,
  which `election.go` turns into "peer has no RG info -> elect local
  primary". The refusal would reproduce the dual-primary it was meant to
  prevent.
- **Wire, boot-epoch section (#6169).** A signed frame optionally carries
  a 16-byte boot-epoch section `marker(8) + epoch(8, little-endian)`
  inserted **BETWEEN the body and the `XPFA` trailer**
  (`marshalHeartbeatAuthEpoch`):

  ```
  [ body … version section ][ marker(8) ][ epoch(8) ][ XPFA(4) session(8) counter(8) HMAC(32) ]
                             \___ #6169 epoch section ___/\_________ #4107 auth trailer _________/
                                                          \_ signed span ends before the digest _/
  ```

  The placement is load-bearing and is **not** interchangeable with
  appending after the trailer. Appending after it (the earlier attempt,
  #6370) moves the `XPFA` magic off `len-52`, so a pre-#6169 receiver reads
  the frame as UNSIGNED — and an enforcing pre-#6169 peer then rejects
  every frame, splitting a keyed cluster mid-upgrade. With the section
  before the trailer, a pre-#6169 receiver still locates the trailer at
  `len-52`, still verifies the MAC over exactly the bytes the new sender
  signed, still decodes an identical packet (the epoch lands past the
  version section, which `UnmarshalHeartbeat` ignores), and simply never
  sees the epoch. Bidirectional compatibility with **no**
  `CurrentHAProtocolVersion` bump.

  `marker = HMAC(PSK, "xpf-ha-boot-epoch-v1")[:8]` is key-derived, NOT a
  fixed ASCII magic. The section is read at a SINGLE FIXED OFFSET back from
  the fixed-size trailer (`len-68` — one index, no search loop), so the bytes
  it lands on are the tail of the version section — a stable, build-specific
  string. A fixed magic could therefore
  be matched by an ordinary body on **every** frame of some build,
  deterministically; and because the receiver LATCHES the high-water epoch,
  a body-derived value read as a uint64 (~7e18, far above a wall-clock
  epoch ~1.8e18) would permanently lock the peer out. A key-derived marker
  is a PRF value no attacker can compute without the PSK, and an archived
  legacy body collides at only ~2⁻⁶⁴. The epoch is read **only** from a
  MAC-verified frame — only a verified frame authorises treating `len-52`
  as the end of the signed body. The tail reserve grows to 68 bytes when a
  marker is emitted, so a maximal frame still fits `maxHeartbeatSize`;
  reserving only 52 lets the frame overrun the receiver's read buffer,
  which truncates it and destroys the MAC.
- **Anti-replay.** `session` is a random per-sender-process id and
  `counter` a monotonic per-session counter. `heartbeatAuthReplay.admit`
  remembers a BOUNDED SET of per-session high-water counters
  (`heartbeatReplaySessions` slots, FIFO eviction). It accepts a strictly
  increasing counter within any KNOWN session and accepts a genuinely
  NEW, never-seen session id, so a sender restart/reboot (a routine HA
  event — `make test-failover` reboots a node) is never mistaken for a
  replay. Intra-session replays are rejected.
  **Retired-session replays are rejected (#5477).** The pre-#5477 tracker
  held exactly ONE `(session, counter)` and RE-ANCHORED on ANY session
  change, so an on-link attacker who recorded authenticated frames from
  two sessions A and B could alternate A→B→A→B indefinitely — each
  switch reset the single watermark and re-admitted the SAME recorded A
  frames, refreshing peer liveness and applying their stale role/priority
  before `handlePeerHeartbeat`. HMAC blocks forging a NEW session but not
  replaying an already-valid byte sequence. Remembering each retired
  session's watermark rejects the return to A (its counter cannot exceed
  the highest the genuine peer ever signed). Session ids are RANDOM
  (unordered), so a strictly-newer test like `fullSetSeqGuard` cannot be
  used — a bounded per-session watermark is the mechanism that separates a
  real reboot (new id) from a replay of a retired session (known id,
  no counter advance). **Bound safety and its honest limit:** the ring
  RAISES the on-link replay attacker's cost — from 2 recorded sessions
  (the pre-#5477 A→B→A loop) to `heartbeatReplaySessions`+1 — but is NOT an
  absolute bar. Eviction is FIFO and is triggered by ANY never-seen session,
  INCLUDING a REPLAYED old frame whose session is not currently in the ring:
  admit() treats it as never-seen, re-records it, and evicts the oldest.
  FIFO always leaves exactly one just-evicted session to replay back in as
  never-seen, so an attacker who captured `heartbeatReplaySessions`+1 (= 65)
  or more distinct sessions can churn the ring by REPLAY ALONE (no
  reboot, no minting) and SUSTAIN the replay indefinitely; with fewer than
  65 recordings every retired-session replay is rejected.
  **The unit is a peer DAEMON INCARNATION — but only since #6169 Stage 0.**
  A session id used to be minted per `heartbeatSender`, so every peer heartbeat
  restart (VRF rebind, HA comms restart) minted a fresh one with no reboot
  involved: the 65 above was 65 recorded heartbeat *sessions*, cheaper to
  harvest than 65 daemon incarnations, routine peer restarts consumed ring
  slots permanently once the ring outlived a local restart, and — worst — those
  extra sessions all shared ONE boot epoch, which the floor cannot separate, so
  the ring stayed churnable *within* an incarnation even under the epoch gate.
  `Manager.heartbeatNonce` now draws the session once per `Manager` and only
  advances the counter (`TestHeartbeatNonceIsIncarnationScoped_6169`), so a
  restart no longer re-anchors and the 65 really is 65 peer boots. The map
  still causes NO
  genuine-peer lockout (an evicted live watermark just makes the peer's next
  frame never-seen → admitted) and cannot grow memory (fixed 64 slots).
  **#6169 closes the ≥65 churn** with the signed boot epoch below; the ring
  is retained and still owns within-incarnation replay and the whole legacy
  (epoch-less) path.
- **Across-incarnation anti-replay — the signed boot epoch (#6169).**
  The ring can only ever be a bounded set because session ids are random and
  unordered. The frame therefore carries a **boot epoch**: a per-daemon-
  incarnation counter that increases across restarts and reboots, giving the
  receiver an order over peer incarnations in O(1) state. It is **not strictly
  increasing in every case** — the persisted term of the seed is bounded, so a
  backward clock step larger than `bootEpochMaxSkew` regresses it even with the
  file intact (residual 3, #6711).
  - **Receiver** (`heartbeatAuthState.admitAuthed`, floor `highEpoch` on the
    `Manager` so it survives a heartbeat restart exactly like the ring):
    `epoch < highEpoch` → REJECT (an incarnation OLDER than the highest one
    accepted — which is a retired one only while the sender's epoch has not
    regressed; see residual 3); `epoch == highEpoch` → fall through to the
    ring, but only for a BOUNDED SET of sessions at that value
    (`highEpochSessions`, `heartbeatEpochSessionsPerEpoch` slots);
    `epoch > highEpoch` → let the ring vet the nonce, then raise the floor and
    rebind it to that session.
    **The floor admits at most `heartbeatEpochSessionsPerEpoch` (2) SESSIONS
    PER EPOCH VALUE**, and bounding that is what makes it bound the ring
    rather than merely order it. Equality must fall through for a bound
    session — a live peer signs every frame of its incarnation with one
    epoch, so refusing equality outright declares a healthy peer dead — and
    must not fall through unbounded, because distinct sessions sharing one
    epoch churn the ring exactly as epochless frames do (measured 1625/1625
    before the binding existed; `epoch == highEpoch` used to fall through
    unconditionally). A refused frame is counted as `EpochSessionCollision`
    and rendered by `show chassis cluster status` as "Epoch session
    collisions".

    **The bound cannot be ONE, and an earlier revision of this document said
    the cost of making it one was "durable only when the clock is frozen AND
    the store never completes".** That is false. `refineBootEpoch` chains to
    `persisted+1`, which is a pure function of the FILE, so a store that
    READS but cannot WRITE — a full or read-only `/var`, with the state file
    holding a value ahead of `now` but inside `bootEpochMaxSkew` after an RTC
    ran fast and NTP corrected it back — hands EVERY successive incarnation
    the identical epoch, on a healthy advancing clock. Refinement is the
    equal-epoch generator there, not the escape from one. With a singleton
    bound the successor incarnation was refused on every heartbeat (measured
    0/40 through `initHeartbeatEpochState` over a write-failing directory),
    which at the shipped 200 ms interval and threshold 5 declares a healthy
    node dead in 1 s and takes its RGs over while it still holds them.

    **What it still costs**, stated as the bound is: a successor beyond the
    second at ONE unchanged epoch value is refused, and refused for its whole
    process lifetime, because `bootEpoch` is set once and re-refinement lands
    on the same `prev+1`. So the honest statement is *durable across every
    restart in a window up to `bootEpochMaxSkew` whenever the persist half
    cannot advance the file*, and the bound buys one restart inside that
    window rather than removing it, and it buys NONE at all against an on-link
    replay attacker: every prior incarnation's frames carry the current floor
    value under a distinct session in this regime, so one replayed archived
    frame fills the second slot and the first genuine successor is refused.
    Raising the bound does not help — an attacker spends `k-1` slots as cheaply
    as one. **Sender-side recovery** needs the wall clock to climb past
    `prev+1` **and** another restart — at most an hour.
    **Receiver-side, only a full `xpfd` restart on the receiving node clears
    it**, and an earlier revision of this document had the reason exactly
    backwards. `highEpoch` and `highEpochSessions` live on the `Manager`, which
    is why a *heartbeat* restart does **not** clear them: `StartHeartbeat`,
    `RestartHeartbeat` on a DHCP-triggered VRF rebind and the HA comms restart
    all preserve `hbAuth` deliberately (#5086/#6642 — a receiver-scoped floor
    would be zeroed by every routine restart and re-admit a replayed retired
    epoch). Only a new `Manager`, i.e. restarting the daemon, resets the floor
    and admits the stranded successor on the raise-from-0 path. That is a
    heavier operation than it sounds, and it is **not** unconditionally
    preferable: a restarted floor is also a *cleared* floor, which one archived
    frame re-raises just as it re-arms a cleared latch (residual 5 below), so
    on a link an attacker is on, restarting can hand the lockout straight back.
    **When
    "Epoch session collisions" climbs alongside a peer that keeps being
    declared dead, check for a non-writable `/var` on the peer first**
    (`df`, and a test write under `/var/lib/xpf`); a clock at or before the
    Unix epoch is the second, degenerate cause. Rebinding on silence instead
    would cover every successor and is declined: waiting out the dead-peer
    interval between captures is free, so it hands the attacker back the
    unbounded churn the bound exists to stop.

    **Admission triage, measured at `20a6068b4` (#6969).** Three of the four
    findings that issue collects are LIVE, and one is not. Driving
    `heartbeatAuthState.admitAuthed` directly with a pinned `epochNowNanos`:

    | finding | state | site | measured |
    |---|---|---|---|
    | F3 third session at an unchanged epoch | **live** | `heartbeat.go:711`, `heartbeat_epoch_admit.go:263`, `:372` | sessions 1,2 admitted; 3 and 4 refused `"too many peer sessions at one boot epoch"`, `highEpochSessionCount` pinned at 2 |
    | F5 healthy peer, receiver >`bootEpochMaxSkew` slow | **FIXED by #6969** (live when measured) | `heartbeat_epoch_admit.go` | was: raise beyond the forward bound → `ok=false`. Now: an ESTABLISHED receiver admits the frame and declines the RAISE; a FRESH one still refuses. See the forward-bound section above |
    | F7 below-floor incarnation cannot progress | **live** | `heartbeat_epoch_admit.go:246` | three below-floor frames all refused, floor unchanged; `highEpoch` has one write site (`:351`, the raise path) |
    | F4 backward step persists a lower epoch | **not live as filed** | `heartbeat_epoch.go:1236` | #6711's `bootEpochPreserveMaxSkew` preserves an intact predecessor across the 2h step the issue names; only a step **beyond 30 days** still heals over one |

    F5's SCOPE is already right — the guard is `epoch > s.highEpoch && !epochWithinForwardBound(...)`,
    so equality frames are not gated. The live gap is its EFFECT: when the bound
    fires it returns false, rejecting the frame outright rather than admitting it
    *without* raising the floor. Any remedy that admits such a frame routes it
    into the same bounded per-value session budget F3 is about, so the two cannot
    be sized independently — and "raise the cap" is not available, because the
    security property is that the budget stays finite and non-refilling (a `k`
    larger than the ring restores exactly the sustained churn it closes; see
    `heartbeat.go:701-710`). F7 looks separable: it needs a re-read or re-raise
    path at `highEpoch`'s single write site rather than a change to the budget.

    **The healing side is load-bearing and hangs the suite if it is traded away.**
    Making the preserve branch unconditional — the shape "stop overwriting an
    intact higher persisted epoch" naturally takes — reds
    `TestPersistedEpochHealsOnlyWhenClockCredible_6169` and then HANGS
    `TestRefinementSamplesTheClockAfterLoadingPersistedState_6669`
    (`heartbeat_epoch_clock_sample_6669_test.go:146`), so the package run ends at
    the 600s timeout with a third of its tests never collected. #6967 records
    that the obvious fix "broke two tests and hung a third" without naming which;
    this is which.
    (`TestEqualEpochsCannotChurnTheRing_6669`,
    `TestEqualEpochSuccessorIsAdmitted_6669`,
    `TestFloorRebindsToTheRaisingIncarnation_6669`.)
    **The floor is tested BEFORE the ring is consulted and a rejected frame
    never reaches `ring.admit`.** That ordering is load-bearing: `admit`
    RECORDS a never-seen session as a side effect, so checking the epoch
    after it would let rejected replays keep evicting live watermarks and
    flush the ring — the bypass that failed review in #6370. The floor only
    rises to a value the genuine peer actually signed — but that does **not**
    bound it by the live peer's *current* epoch: if the peer has since
    regressed (residual 3, #6711), one archived frame raises the floor above
    it and locks it out, and re-raises a cleared floor after a restart just as
    it re-arms a cleared latch (residual 5).
  - **Sender** (`bootEpochSeed` published synchronously, then `refineBootEpoch`):
    `max(persisted+1, wall_clock_nanos)`,
    persisted atomically at `/var/lib/xpf/ha-boot-epoch` (the same durable
    state root as SNMPv3 `engineBoots`). The two terms cover the two
    failure modes neither survives alone — a **backward clock step** across
    a reboot is dominated by `persisted+1`, and **lost persisted state**
    (fresh image, wiped `/var/lib`, first boot) is dominated by the wall
    clock. Resolution is NANOSECONDS deliberately: a coarser seed hands two
    incarnations starting in the same interval identical values.
    **The first term is BOUNDED, and the bound is `bootEpochMaxSkew` (one
    hour).** A persisted value further ahead than that is not chained from at
    all (`epochOrderable` in `refineBootEpoch`), so a backward step LARGER
    than an hour is not carried across even with the file perfectly intact —
    see residual 3 and #6711. Read `persisted+1` as covering ordinary RTC
    skew and NTP corrections, not arbitrary clock faults.
  - **The DOWNGRADE LATCH — without it the floor closes almost nothing.**
    The floor only ever sees frames that CARRY an epoch, and an attacker's
    captures are by construction mostly from BEFORE the upgrade, so they
    carry none. A receiver that accepts epochless frames forever never
    consults the floor at all. Measured on the first cut of this change,
    with the floor latched at a live peer's epoch: **975/975 epochless
    replays still admitted.** So once the peer has been seen to emit an
    epoch, an epochless frame from it is REFUSED (`epochSeen` in
    `heartbeatAuthState`). The latch is armed by OBSERVATION, never by local
    build version — that is what keeps a rolling upgrade working.
  - **The latch is DURABLE, scoped to the accepted key set (#16022).** It lives
    on `Manager.hbAuth` (#5086/#6642), so a heartbeat restart, a DHCP-triggered
    VRF rebind and an HA comms restart all PRESERVE it — the routine events.
    Since #16022 the latch, the epoch floor and the per-value session bindings
    are ALSO persisted across a full daemon restart, in
    `/var/lib/xpf/ha-peer-epoch` alongside this node's own `ha-boot-epoch`:
    the record is `{generation, key-set digest, floor, bound sessions}`.
    Admission bumps the generation and queues one coalescing asynchronous
    worker; heartbeat ticks only request/reap, and `StopHeartbeat`/`Stop`
    queue a final snapshot without joining filesystem I/O. The record is
    restored under a serialized reconcile by the `UpdateConfig` apply that a
    daemon boot performs before the heartbeat starts (and again before a
    receiver publishes). Final writes hold the sidecar flock across a
    read/generation-check/write cycle, so an older concurrent Manager skips
    rather than overwrites a newer generation. See
    `heartbeat_epoch_persist.go`.

    **Why: the pre-#16022 restart window was the hole.** With the latch and
    floor only in memory, a receiver daemon restart cleared both, and 65
    captured sender incarnations — 65 peer restarts' worth, each a distinct
    per-daemon-incarnation session — replayed while the peer was down churned
    the 64-entry ring indefinitely: every replayed session was never-seen,
    admitted, and evicted the oldest watermark. Archived epochless frames
    sustained forged peer liveness and delayed takeover for as long as the
    replay ran. Measured pre-fix: 65 epoch-LESS incarnations captured under
    the CURRENT key admitted **1625/1625** after a restart and kept going.
    With the record restored, they are refused by the latch before the ring
    is consulted (`TestEpochlessReplayRefusedAfterDaemonRestart_16022`), and
    an epoch-BEARING set is bounded to its one finite ascending pass
    (**325/325**, then **0/1625**) exactly as in-process. The bindings persist
    with the floor so a restart does not hand back fresh per-value slots
    (`TestEqualEpochBindingsSurviveRestart_16022`).

    **The durable FLOOR that was built, priced and removed stays removed in
    that form.** Persisting `highEpoch` ALONE — unscoped, written on the
    accept path, cleared only by deleting the file — turns a deliberate
    ROLLBACK into "delete the right file on the right node and restart" (a
    procedure done under pressure at 3am), opens a crash window between
    accepting a frame and committing the floor, needs cross-process locking
    on the receive path, and lets an in-range-but-wrong epoch lock a peer
    out across reboots. #16022's record answers each charge in shape: it is
    scoped to the accepted-key-set digest (a rotation stops it matching, so
    the recovery stays "rotate the PSK", with no file to hand-edit); the
    write is NOT on the accept, heartbeat, or shutdown path and a failed or
    wedged write fails open to the pre-#16022 process-scoped behaviour
    (admission/heartbeat/shutdown never wait on storage, a healthy peer is
    never refused over a disk fault); and cross-process locking lives only
    on the async worker. The cost that remains is a crash/SIGKILL before the
    queued generation lands: at most the latest not-yet-persisted advance
    is lost, after which the next genuine frame re-arms. The no-attacker
    rollback now needs the PSK rotation rather than a bare restart, which
    the rejection warning already prescribed first.

    **"The genuine frame always dominates" is FALSE as an unqualified claim,
    and this section used to make it.** It holds exactly while the sender is
    monotonic. If the peer's epoch has REGRESSED (residual 3, #6711 — a
    backward clock step larger than `bootEpochMaxSkew`), a replayed archived
    frame carrying the peer's *earlier, higher* epoch raises the floor ABOVE
    the live peer, and the live peer's genuine frames are then refused
    indefinitely. Measured: 0/5 live frames admitted after one archived frame
    poisoned a fresh floor, 0/5 after a sender restart at the same clock, and
    0/5 again after a receiver restart followed by one re-injected archived
    frame (`TestArchivedEpochPoisonsAFreshFloor_6711`). Durability does not
    change this: a replayed archived frame re-arms a restored latch and
    re-raises a restored floor identically (residual 5).

    **The rotation does NOT retire captures made after it.** A PSK rotation
    retires everything an attacker recorded BEFORE it; a frame recorded
    AFTER it, under the current key, still verifies. **And since #6630 it
    retires nothing until FINALIZE**: while an `additional-authentication-key`
    window is open the retired key is still accepted, so the archive stays
    live for the whole rolling procedure. Retirement is step 5, not step 3.
    That is precisely why the durable latch matters: the epoch-less captures
    taken under the CURRENT key are the ones that sustained forged liveness
    indefinitely across a restart, and the restored latch refuses all of
    them. In the state where those captures exist — the peer held the current
    key while running a pre-#6169 build (rollback, replacement under the same
    identity and key, or a partial upgrade) — the latch also refuses the
    LIVE rolled-back peer, durably. That peer's recovery is the rotation,
    which clears the key-set-scoped record on the next config apply. No
    rollback under the current key means no epoch-less captures to replay,
    so the exposure is bounded by the rollback itself and is metered rather
    than silent (`Heartbeats without epoch:`).

    Rollback recovery is a PSK rotation on both nodes — an operation
    operators already perform — rather than a hand-edit of state; the
    rotation carries real weight because without it a restart (which no
    longer clears the latch at all) is defeatable by one replayed archived
    frame (residual 5).
  - **ALWAYS-EMIT, and why this mechanism costs no HA availability.** The
    epoch is published SYNCHRONOUSLY from the wall clock with **no file access
    at all**, so every frame carries one from the very first send. Persistence
    is a REFINEMENT that runs on a worker and only ever RAISES the value; its
    single job is surviving a backward clock step.

    This ordering is load-bearing, not tidiness. The latch means a peer REJECTS
    epoch-less frames from a node that has proved it emits them — so if a
    storage fault could stop this node emitting one, the latch would convert a
    disk stall into a **false peer-death**, an availability regression on an HA
    path caused by the fix itself. With emission decoupled from I/O, a hung
    disk, a blocking `flock` and a wedged `fsync` are all survivable, and the
    invariant holds:

    > a keyed heartbeat carries no epoch **iff** the peer runs a pre-#6169 build.

    The residual here is the double fault — storage that never completes AND a
    clock that stepped backwards. **That is the residual of THIS ordering
    property, not of the epoch as a whole**, and an earlier revision let it
    stand as if it were both. A single backward clock step larger than
    `bootEpochMaxSkew` regresses the epoch on its own, with storage perfectly
    healthy and the file intact — see residual 3 and #6711.
  - **The state lock fails CLOSED.** Nothing in xpf enforces a single daemon
    instance — no pidfile, and the gRPC listener sets `SO_REUSEPORT`
    (`pkg/grpcapi/server.go`), so a second `xpfd` does NOT fail on a port
    collision the way it otherwise would. `withEpochFileLock` therefore
    serializes the whole read-modify-write of the boot-epoch file across
    processes. On lock failure it SKIPS the persist rather than running the
    critical section unlocked: a lock whose failure path runs the work anyway
    is not a lock. Skipping is free precisely because emission does not depend
    on it — only backward-clock-step protection is lost.
  - **Plausibility bound — the floor is a ONE-WAY DOOR.** A latched epoch
    rejects everything below it forever, so a bogus far-future value is a
    permanent lockout. Only an epoch below **year 2200**
    (`epochPlausibleMax`) may be latched: a present-day value is ~0.25x that
    bound, `MaxUint64` is ~2.5x it (year 2554). `MaxUint64` is unreachable
    by ordinary operation but IS reachable through a corrupt or hand-edited
    persist file — and `refineBootEpoch` chaining from such a value would emit
    `MaxUint64` on one boot and then REGRESS on the next (`MaxUint64+1`
    overflows, so the wall clock wins), permanently locking this node out of
    a peer that had latched it. It therefore refuses to chain from an
    implausible previous value and rewrites the file with a sane one. The
    bound is deliberately ONE-SIDED and absolute: a low epoch is permissive
    rather than locking, so bounding below would refuse an appliance with a
    dead RTC; and an absolute bound means a receiver whose OWN clock is
    wrong does not start refusing a healthy peer. An implausible epoch still
    is refused outright rather than admitted-and-ignored: a frame the floor
    cannot ORDER would be governed by the bounded ring alone, which is the
    epoch-less bypass in miniature.
  - **Forward bound — the recoverable half.** The absolute bound alone leaves a
    single-fault path: a peer whose clock or persisted state runs far ahead, yet
    still lands before 2200, would latch a floor its own corrected incarnations
    can never climb back above. So an epoch may also be at most
    `bootEpochMaxSkew` (one HOUR, 3.6e12 ns) ahead of the RECEIVER's wall
    clock. The slack IS the worst-case lockout — a bad epoch inside the bound
    is latched, and a repaired peer sits below that floor until its own
    wall-clock seed climbs past it — so an hour is deliberate: a year of slack
    bought nothing over it (the bound only has to exceed real inter-node skew,
    milliseconds under NTP and minutes without it) and cost a year-long
    lockout. Bounding the forward side
    stops the **latch**, which is the unrecoverable half, so a peer that is
    corrected is accepted again the moment it comes back into range.
    There are exactly TWO places this forward bound is applied, and no
    persistent peer-floor store is one of them (there is no such file): the
    receiver's floor RAISE path, and `refineBootEpoch` validating the persisted
    value it would chain from — where it now also validates the successor it
    would actually publish, so a persisted value one below a bound cannot emit
    an epoch exactly on or past it.

    **Precondition on healing, stated exactly.** A persisted epoch written
    under a bad clock heals *only when this node's own clock is credible at the
    moment refinement loads the file*. Below `epochClockSaneFloor` (2020) the
    forward bound is skipped entirely — deliberately, because a dead-RTC node
    booting near 1970 cannot distinguish its own legitimate previous epoch from
    a corrupt future one. Both sit implausibly far "ahead" of a 1970 clock — a
    legitimate 2026 epoch by ~56 years, the corrupt year-2191 fixture this
    branch tests with by ~222 — and the node has no reference that separates
    them, because the forward bound that WOULD discriminate is exactly what is
    skipped. The magnitudes differ; the indistinguishability does not. Rejecting
    would
    discard exactly the value persistence exists to carry across a backward
    clock step. Only the absolute year-2200 band applies there. So on an
    appliance whose RTC is dead and whose xpfd always starts before NTP, a
    wrong-but-below-2200 value is chained from on every boot and never heals;
    refinement runs once per `Manager`, so NTP correcting the clock later does
    not re-validate it. See "Honest residuals" below.

    The forward bound gates the RAISE path only (`epoch > highEpoch`), never
    `epoch == highEpoch`. Re-testing an epoch that has ALREADY been accepted is
    a different question from vetting a new one, and conflating them was a
    defect: a backward wall-clock step beyond the skew made every subsequent
    frame from a healthy, already-latched incarnation fail the bound and be
    rejected BEFORE the monotonic `lastSeen` update, so the peer was declared
    dead in ~500ms and the cluster went dual-master. The relaxation has a
    price and it is worth naming: when the floor already sits beyond the bound,
    an equal-epoch frame from the BOUND session reaches
    `heartbeatAuthReplay.admit` and costs one ascending archive pass. That is
    the whole cost — equality cannot move the floor, so the one-way door is
    untouched, and the session binding above already refuses every other
    session at that value.

    **When the bound DOES fire on a raise, it declines the raise rather than
    rejecting the frame (#6969 F5).** The same defect the equality relaxation
    above fixed had a second half: a peer that RESTARTS while this receiver's
    clock is more than `bootEpochMaxSkew` slow presents a NEW epoch, so the
    equality exemption does not cover it, and the frame was rejected BEFORE the
    monotonic `lastSeen` update — the peer declared dead in ~500ms, dual-master,
    over a clock fault on THIS node. The bound now does what its own comment
    always said it did, gating only the irreversible operation. From an
    ESTABLISHED receiver the frame is admitted, the FLOOR IS HELD, the downgrade
    latch is NOT armed (an epoch this node cannot judge is not evidence that the
    peer signs epochs), and the session spends one slot of the same finite,
    non-refilling per-value budget an equality frame spends. From a FRESH
    receiver (`highEpoch == 0`) it is still refused outright: with no floor
    there is no established peer to strand, so refusing costs nothing and every
    fresh-state guard — refuse, never latch, leave the floor at 0 — keeps full
    strength. Recovery is automatic; once the clocks agree the next frame raises
    the floor normally, with no restart on either node.

    **What this ADMITS that was refused before**, because the change loosens a
    gate and the benefit is not the safety argument: an authenticated,
    ring-fresh, inside-the-absolute-band frame whose epoch is above the floor and
    beyond the clock's forward bound, seen by a receiver that already has a
    floor. It cannot move the floor, cannot arm the latch, and cannot churn the
    ring. Its remaining power is forged liveness from a captured frame — already
    reachable through the equality path and the post-restart archived-frame path
    (residual 5), and retired by the same PSK rotation. The one genuine widening:
    a capture from an incarnation whose epoch sits far ahead of this node's clock
    was previously unusable and is now usable for liveness and for one budget
    slot. `Epoch raises declined` in `show chassis cluster` counts both arms and
    carries the NTP guidance the rejection reason used to.

    The forward bound is applied ONLY when the receiver's own clock is itself
    credible (`epochClockSaneFloor`, year 2020). An appliance with a dead RTC
    boots near the Unix epoch and syncs NTP seconds later; during that window a
    healthy peer's epoch is ~56 years "ahead", and a naive forward bound would
    make it refuse its peer at exactly the moment cold-boot split-brain is most
    likely — the hazard `heartbeatStartupGrace` already exists for. Below that
    floor only the absolute bound applies, which is permissive, never locking.
    The trade this makes is deliberate: a backward clock step LARGER than the
    skew allowance regresses this node's epoch rather than chaining. It is NOT
    true — an earlier revision of this paragraph said it — that such a value is
    only reachable when this node's own clock was the wrong one at persist
    time, and therefore that nothing is ever locked out. An incarnation running
    at the RIGHT time persists `T` and its peer latches floor `T`; the next
    incarnation starts at `T-2h` (still credible, above year 2020), rejects the
    intact `T` for exceeding `now+1h`, publishes `T-2h`, and is refused by the
    peer. Both branches of the trade are lockouts; the choice is between one
    that is RECOVERABLE and one that never ends, because chaining from an
    out-of-range value strands this node permanently above the range its peer
    will ever accept. Recoverable does NOT mean "a restart on either node" — an
    earlier revision of this paragraph said that, and it is false; see
    "Recovery is narrower than a restart on either node" under residual 3 below
    for what actually clears it. A recoverable lockout
    beats an unrecoverable one — but the residual is real and is tracked as
    #6711, not argued away. Pinned by
    `TestRefinementValidatesThePublishedEpochNotJustThePersistedOne_6169` and
    the `value_beyond_the_forward_bound_is_not_chained_from` subtest.

    `refineBootEpoch` takes its ONE clock sample AFTER `os.ReadFile` returns,
    not before it. Sampling first let a stalled read straddle an NTP correction:
    a dead-RTC boot captured a 1970 instant, the read completed after the clock
    reached the present, and the value was then judged against the stale sample
    — so the credibility gate skipped the forward bound on a node whose clock
    was by then perfectly good, and a corrupt-but-below-2200 successor was
    published. (`TestRefinementSamplesTheClockAfterLoadingPersistedState_6669`.)
  - **Cross-process locking on the boot-epoch file** (the only epoch state file
    — there is no peer-floor file). Nothing in xpf enforces a single daemon
    instance: there is no pidfile, and the gRPC listener sets `SO_REUSEPORT`
    (`pkg/grpcapi/server.go`), so a second `xpfd` does NOT fail on a port
    collision the way it otherwise would. Two overlapping incarnations could
    therefore interleave read-modify-write, and an interleaved one can lose the
    update the other just made. An advisory `flock` on a sidecar file
    (`withEpochFileLock`) serializes the whole read-modify-write, not merely the
    write.

    **It does NOT order incarnations**, and this section used to say it did
    ("publish epochs that are not strictly ordered, which is the one property
    the whole mechanism rests on"). It serializes by lock ACQUISITION, and
    nothing ties that to daemon start or to survivorship — emission deliberately
    precedes the worker that takes the lock. Older incarnation A publishes `a`
    and is delayed; newer B publishes `b > a`, locks first, persists `b`; A locks
    second, reads `b` and raises *itself* to `b+1`. The peer then latches the
    OLDER incarnation and refuses the newer, surviving one. It cannot be closed
    with this file alone — refinement only matters when the persisted value
    exceeds our seed, and "a predecessor wrote it after a backward clock step"
    and "a concurrent newer incarnation wrote it" leave the identical file, so
    separating them needs a lifetime-held liveness lock or a writer identity in
    the file. What IS closed is the unrecoverable half: refinement is re-run on
    every later heartbeat start (`Manager.refreshBootEpoch`), so the stranded
    incarnation climbs back above the file at the next `StartHeartbeat` — a VRF
    rebind or an HA comms restart — instead of staying below the peer's floor
    for the life of the process. Between the mis-ordering and that next start
    this node is refused; there is no periodic re-check. That recovery carries
    two conditions — the raising epoch must have reached the FILE, and the
    other incarnation must be gone — spelled out under residual 7.
    (`TestConcurrentIncarnationsAreOrderedByLockAcquisition_6669`,
    `TestBootEpochRefreshIsIdempotent_6669`,
    `TestRefineRecoveryNeedsTheRaisingEpochInTheFile_6669`.)

    **A post-rename durability failure is not a failed write.**
    `fsatomic.WriteFileDurable` reports a directory-fsync failure that happened
    AFTER the rename as a typed `*PostRenameSyncError` (#5185): the new content
    is already VISIBLE — the next read, or a restart, sees it — and only its
    durability across power loss is unknown. Refinement records its persist
    watermark from that value rather than treating the pass as a no-op.
    Treating it as a failed write left the watermark stale, so the next pass
    could not recognise its own value, chained from it, and rewrote `epoch+1`
    — ratcheting the file on EVERY pass for as long as the fsync kept failing.
    (`TestPostRenameSyncKeepsTheWatermark_6669`.)

    **It fails CLOSED — the write is SKIPPED, not run unlocked.** Proceeding
    unlocked does not trade correctness for liveness; it trades a TRANSIENT
    liveness risk for a DURABLE one. A raced read-modify-write can leave a lower
    epoch in the file, that value is read back as `prev` on the next boot, and it
    is exactly the term that matters after a backward clock step — the one case
    persistence exists for. The epoch then produced can sit below the peer's
    latched floor and be refused: the same false-peer-death, one restart later
    and durable. Declining costs only backward-clock-step protection, and only
    until the next resolve succeeds, because the wall-clock epoch is already
    published and on the wire.
- **Layering with #4107's keyed gate — two gates, neither redundant.**
    A local control-link key rejects UNSIGNED frames immediately; the
    process-lifetime `peerAuthSeen` flag is not part of heartbeat admission.
    `epochSeen` separately latches "the peer proved it runs an epoch-capable
    build" and refuses SIGNED-BUT-EPOCH-LESS ones. A replayed pre-upgrade
    capture is genuinely signed (it came off a keyed cluster), so it passes
    the HMAC gate and is stopped only by the epoch latch — precisely why the
    second gate is needed. An unsigned frame never reaches the epoch gate:
    `heartbeatReceiver.admitFrame` reads the epoch and calls `admitAuthed` only
    when the MAC verified. The one path skipping BOTH is a cluster with no key
    configured at all, where there is no MAC to verify and the key-derived
    marker cannot exist; that is #6624's domain (an unkeyed chassis cluster is
    refused at commit), not the epoch's.

    **The wiring at both ends is bound by an end-to-end test, not by
    inspection.** `TestBootEpochTraversesTheRealSendAndReceivePath_6169` drives
    the real `heartbeatSender` through a real UDP socket into the real
    `readLoop` goroutine and asserts the receiver latched the exact epoch the
    sender published. Before it existed, passing `0` at the send site
    (`marshalHeartbeatAuthEpoch`'s last argument, which produces a byte-identical
    legacy frame) and severing the receiver's epoch read BOTH left `go test
    ./pkg/cluster` fully green — two nodes could run this code, neither latch,
    and the sustained replay stay open under passing CI.
  - **Observability — FIVE counters, and the operator action differs per
    counter.** Without them the residual is invisible: an operator who has
    upgraded both nodes has no way to tell whether the cluster is still
    accepting pre-upgrade-shaped frames, and the documentation would be the
    only defence.

    | `HeartbeatStats` field | rendered as | what a non-zero value means |
    |---|---|---|
    | `EpochlessAdmitted` | `Heartbeats without epoch:` | the exposure meter — frames admitted with no epoch at all |
    | `EpochDowngradeRejected` | `Epoch downgrades rejected:` | the latch refused a peer that had previously signed epochs |
    | `EpochSessionCollision` | `Epoch session collisions:` | too many sessions at one epoch value — usually a peer whose epoch store cannot advance |
    | `EpochOutOfBandRejected` | `Epoch out-of-band rejected:` | the PEER emitted 0 or a post-2200 epoch. A conforming build cannot; check the peer's state file or its build |
    | `EpochAheadOfClockRejected` | `Epoch ahead of our clock:` | a CLOCK fault, usually on a healthy peer — check NTP on both nodes, not for an attacker |

    The last two exist because `heartbeatAuthDecision` cannot tell those arms
    apart: it sees only `nonceFresh == false` and reports every epoch refusal as
    `stale nonce (replay)`. Both arms used to be silent as well as mislabelled,
    so a clock-skew lockout and a corrupt-epoch peer both read as an on-link
    replay attack. `admitAuthed` now returns a reason for each and the receive
    path prefers it over the generic wording. The third silent arm — an epoch
    BELOW the floor — keeps the generic wording deliberately: that one really is
    a replay of a retired incarnation.

    **The `heartbeatAuthDecision` arms carry reasons too, and they are bound
    (#6968).** The epoch override above only helps when `admitAuthed` ran, and
    it does not run on a bad MAC (`if macOK { nonceFresh, epochReason = ... }`).
    So a forged or tampered frame's reason comes from `heartbeatAuthDecision`'s
    OWN `!macOK` arm — and that arm's correctness rests entirely on ARM ORDER:
    a failed MAC leaves `nonceFresh` at the zero value `false`, so if the
    `!macOK` arm is removed the frame falls through to `!nonceFresh` and an
    attacker with the wrong PSK is reported as `stale nonce (replay)`. The
    frame is refused either way — this is a MISATTRIBUTION, never a fail-open —
    which is exactly why no admission test could see it. Measured on
    `63ef1fad6`: `if !macOK` -> `if false` left `go vet` at rc=0 and the whole
    package GREEN. `TestHeartbeatAuthDecisionReasonNamesTheArm_6968` now
    asserts the exact reason per arm (and that the arms' strings are pairwise
    DISTINCT, or the assertions would be vacuous), and
    `TestForgedHeartbeatIsNotReportedAsReplay_6968` binds the same property
    through a genuinely forged frame so `macOK` is derived rather than
    hand-set. **Adding an arm here means adding its reason to that table.**

    All five are rendered on all three surfaces
    (`FormatInformation`, `FormatStatistics`, `FormatControlPlaneStatistics`)
    and bound there by `TestEveryEpochCounterIsRendered_6669`, which drives each
    counter to a DISTINCT value so a transposed pair of render lines fails
    rather than passing on a label match.

    Every one is RENDERED in the `Control link statistics:` block on all three
    surfaces that print it — `FormatInformation`, `FormatStatistics` and
    `FormatControlPlaneStatistics` — under the labels in the table above. While the peer is not yet signing epochs the
    count carries an inline note naming the action that closes it (rotate the
    control-link PSK); once the latch has armed the note switches to marking the
    count historical, since it is then a record of the migration rather than
    live exposure. A counter populated on an internal struct but rendered
    nowhere would be documentation, not observability, so the guard asserts the
    RENDERED string on each surface rather than the struct field.

    **Not yet a Prometheus series.** The collector (`pkg/api`, `xpfCollector`)
    is dataplane-scoped and has no cluster/heartbeat surface at all, so this
    would mean plumbing the cluster `Manager` into it — a new dependency edge,
    not a one-line addition. Worth doing as its own change; the CLI block is
    what an upgrading operator reads today.
  - **Sender nonce is INCARNATION-scoped** (`Manager.heartbeatNonce`). It
    used to be per-`heartbeatSender`, so every `StartHeartbeat` minted a
    fresh session — and routine events mint them (VRF rebind, comms
    restart). One long-lived daemon could therefore emit more than a ringful
    of sessions under ONE epoch, which the floor cannot separate, leaving
    the ring churnable within an incarnation. One incarnation now emits one
    session with a counter monotonic across heartbeat restarts, so the floor
    leaves an attacker at most one session and the ring rejects it on the
    watermark. Nothing regresses on the receiver: a heartbeat restart keeps
    the session and advances the counter (admitted); a daemon restart builds
    a new `Manager` and draws a fresh session (admitted as never-seen).
  - **What happens on a ROLLBACK — the one legitimate latch trigger.**
    Because a storage fault no longer stops a node emitting an epoch, the
    only way a healthy peer goes epochless after having emitted one is a
    deliberate rollback to a pre-#6169 build (A/B image rollback, #1930).
    That peer IS refused: this node declares it dead and takes over, and the
    rolled-back node cannot see that it is being refused. This is a real,
    deliberate trade — the epoch latch is independent of the keyed heartbeat
    gate and remains operator-visible:
      - a cluster that has never run an epoch-capable build is never latched,
        so a plain rolling upgrade in either direction is unaffected;
      - the rejection logs a rate-limited, actionable warning naming the
        recovery below (`Manager.NoteEpochDowngradeHeartbeat`, once per 30s) —
        there is no state file, so nothing to clear by hand. The generic
        per-frame `heartbeat auth rejected` line is rate-limited on the same
        30s interval (`heartbeatRejectWarnLimiter`) and reports
        `suppressed_since_last`, so the bound does not hide the rate. Before
        #6669 r18 only the actionable line was bounded and the generic one
        fired per frame, so a 10/s epochless stream produced ~10 warnings a
        second — the sentence promised a rate limit the noisy line did not
        have;
      - the archived-frame replay that re-arms the latch is ALSO admitted, so
        it refreshes `lastSeen` and feeds `handlePeerHeartbeat`: a peer that is
        DEAD looks alive for as long as the replay continues, and that liveness
        feeds election. One frame per dead-peer interval sustains it. This is
        NOT introduced by #6169 — master has no epoch gate at all, so the bare
        replay ring admits the same frame after the same receiver restart, and
        `TestHeartbeatRestartStillAcceptsGenuinePeer_5086` REQUIRES that (a
        genuine peer reboot must be accepted). The epoch floor strictly
        improves on master once armed and does not close the post-restart
        window. The recovery below retires it by the same mechanism as the
        latch half, because it is the same replay;
      - **recovery:** rotate the control-link PSK on BOTH nodes. Since
        #16022 the latch is durable and scoped to the accepted key set, so
        the rotation clears it on the next config apply — no restart is
        required for the latch itself, and a bare `systemctl restart xpfd`
        no longer clears it at all. There is no state file to hand-edit and
        no new CLI surface to learn. Rolling BOTH nodes back needs no action
        beyond that on whichever node had latched.

        **The rotation is not optional, and a restart is not a substitute.**
        A restart no longer clears the latch or the floor (the durable
        record restores both), and arming the latch needs only an
        authenticated, orderable, ring-fresh epoch frame — so ONE frame an
        attacker captured while the peer still ran an epoch-capable build
        re-arms it against any cleared state. The rolled-back peer is
        refused again, and one replay per clearing sustains that
        indefinitely. Rotating the PSK makes every archived frame fail MAC
        verification, so it never reaches the latch; the key is re-read per
        frame on both the send and receive paths, so rotation itself needs
        no restart.

        **Since #6630, "rotated" means rotated THROUGH FINALIZE.** While an
        `additional-authentication-key` window is open the retired key is still
        ACCEPTED, so an archived frame signed under it still verifies and still
        reaches the latch. Run the rolling procedure to step 5 (`delete chassis
        cluster additional-authentication-key` on both nodes) before treating
        the archive as retired — or, for this recovery specifically, rotate
        without opening a window at all and take the ~1 s liveness gap
        knowingly, since the cluster is already in a refusing state.

        This is pinned by
        `TestArchivedEpochReplayReArmsLatchAfterRestart_6169`,
        `TestPeerEpochRecordScopedToKeySet_16022`, and stated at the arming
        site in `admitAuthed`, which also records why a freshness test was
        rejected.
  - **Honest residuals**, each measured rather than asserted.
    1. **Receiver restart window — CLOSED for the latch/floor by #16022; the
       in-memory shape is retained here as the pre-fix measurement.** Before
       #16022 the window was bounded by the peer's next genuine frame, not by
       time: ~100 ms with a LIVE peer, **open until the peer returns if it is
       SILENT**. Measured pre-fix: 1080/1080 epoch-less captures admitted
       inside the window, 0/120 after a genuine frame lands; the attacker got
       one full ascending pass (~60 frames across 12 retired incarnations).
       With the durable record restored the window does not open: the latch
       refuses the epoch-less set and the floor bounds the epoch-bearing one
       (`TestEpochlessReplayRefusedAfterDaemonRestart_16022`). What remains
       is the narrower crash window inside one flush interval, and the
       regressed-sender shape, which does NOT dominate: if the peer's epoch
       has regressed (residual 3) a replayed archived frame raises the floor
       above the live peer and holds it out, across receiver restarts, at one
       re-injection each.
       (`TestReceiverRestartWindowIsOneHeartbeat_6169` pins the in-memory
       shape; `TestArchivedEpochPoisonsAFreshFloor_6711` the regressed one.)
    2. **In-bound clock skew latches a bounded lockout.** A peer epoch ahead of
       us but INSIDE the skew allowance is latched, so a peer later repaired to
       real time sits below that floor. Bounded twice: the slack IS the lockout
       (one hour), which bounds how far a NEW incarnation of the peer has to
       climb — **not** a window the RUNNING sender waits out. An earlier
       revision of this list said the peer's seed "climbs past it unattended";
       that was false. The rejected sender resolved its epoch once at boot and
       caches it for the life of the process (`bootEpochOnce`), so waiting
       changes nothing it emits: recovery is a **sender restart** on the peer,
       or a receiver restart, never elapsed time alone
       (`TestRunningSenderDoesNotRecoverByWaiting_6669`). Since #16022 the
       floor is durable, so `systemctl restart xpfd` on the refusing node no
       longer clears it — the clearing operation is the PSK rotation, which
       drops the key-set-scoped record — subject to residual 5, since a
       replayed archived frame can re-raise a floor just as it can re-arm a
       latch, under whatever key set is current when it verifies.
       (`TestInBoundFarFutureEpochLockoutIsBounded_6169` pins the in-memory
       shape.)
    3. **Sender epoch regression — and it is NOT only a double fault.** Losing
       the persisted epoch AND stepping the clock back below the last emitted
       value in the same reboot regresses the sender's epoch and the peer
       refuses it, with the same restart recovery as a rollback. This
       paragraph used to end "both terms of the seed must fail together", and
       that margin does not hold: a SINGLE backward step larger than
       `bootEpochMaxSkew` (one hour) does it on its own with the persisted file
       perfectly intact, because `refineBootEpoch` declines to chain from a
       value more than an hour ahead of `now`. The peer had latched the earlier,
       correct epoch, so it refuses the restarted node; a later NTP correction
       does NOT repair it, since the epoch is published once per incarnation and
       the file is NOT overwritten (#6711: `bootEpochPreserveMaxSkew` preserves
       a persisted value that could be an intact predecessor), so correcting the
       clock and restarting chains from it and clears the floor at once. Before
       that fix the file held the lower value and recovery had to wait for wall
       time to climb back past the old floor.

       **Recovery is narrower than "a restart on either node".** Restarting the
       SENDER does not help *while its published reading is still below the
       floor* — the file now holds the *lower* value, so the next incarnation
       re-publishes from the same bad clock (measured: still below the floor).
       The operative condition is the reading, not the clock: a clock that stays
       two hours slow still reads past the floor two real hours later, and a
       restart then publishes a value STRICTLY ABOVE it, which the peer admits
       on the RAISE path and which rebinds the floor to that incarnation.
       The raise path is the one to rely on, and not because equality is shut:
       a frame landing exactly ON the floor is admitted while one of the
       value's `heartbeatEpochSessionsPerEpoch` slots is free, so that door is
       real but finite and does not refill. The raise is the wider of the two
       (a nanosecond past the floor, rather than landing on one exact value)
       and cannot be exhausted
       (`TestPoisonedFloorStillRecoversByRaise_6669`). Restarting the RECEIVER does
       clear the floor, but an attacker holding one archived frame from the
       pre-regression incarnation re-raises it immediately, at one re-injection
       per restart — the same shape as residual 5, and it means the floor can be
       poisoned by a capture rather than only by the sender's own regression.
       Reliable recovery is fixing the clock (then restarting the sender), or a
       PSK rotation before the receiver restart. Tracked as **#6711** — a
       behavioural fix there touches persistence semantics and is deliberately
       out of scope here. (`TestArchivedEpochPoisonsAFreshFloor_6711`.)
    4. **PSK rotation** changes the key-derived marker AND, since #16022,
       re-scopes the durable latch/floor record: the record written under the
       retired accepted set no longer matches, so the latch and floor do not
       carry across a rotation. The peer re-proves by observation under the
       new set. (In-memory, the latch survives a rotation untouched — it is
       the durable restore that is key-set-scoped.)
    5. **A restart does not recover from a rollback while an archived epoch
       frame is being replayed.** Since #16022 a restart does not even clear
       the latch to begin with; and against any state where it IS clear,
       arming needs only an authenticated, orderable, ring-fresh epoch frame
       — so ONE frame captured while the peer still ran an epoch-capable
       build re-arms the latch and the rolled-back peer is refused again,
       indefinitely, at one replay per clearing. The same shape re-raises
       the floor in residual 2. Recovery is PSK rotation on both nodes,
       which is what the rejection warning now says. Scope: a peer that has
       NEVER emitted an epoch cannot be falsely armed this way — there is
       nothing to capture — so this bites on rollback, replacement under the
       same identity and key, or a partial upgrade. The epoch-less half of
       this residual IS now closed in code (#16022's key-set-scoped durable
       latch, written off the accept path): a rotation retires captures taken
       *before* it and nothing else, and the durable latch refuses the
       epoch-less captures taken under the CURRENT key — the ones that
       sustained forged liveness indefinitely (1625/1625 admitted after a
       restart pre-fix, against 0/1625 for a spent epoch-bearing set). What
       remains open is only the epoch-BEARING re-arm above, and a freshness
       test for it needs a challenge-response or timestamp the wire format
       does not carry (a legitimately long-lived peer's epoch is arbitrarily
       old, so no recency test separates it from an archived one).
       (`TestArchivedEpochReplayReArmsLatchAfterRestart_6169`,
       `TestRollbackRecoveryOrderingIsRotateThenRestart_6169`,
       `TestEpochlessReplayRefusedAfterDaemonRestart_16022`.)
    6. **A bad persisted epoch heals only if the local clock is credible when
       refinement loads it.** Below `epochClockSaneFloor` the forward bound is
       skipped, so a wrong-but-below-2200 persisted value is chained from rather
       than ignored. On an appliance with a dead RTC whose `xpfd` starts before
       time sync, the FIRST pass of every boot is made against an uncredible
       clock, and a correctly clocked peer then refuses this node's epoch on its
       raise path — asymmetric visibility, not mutual isolation. Refinement is
       re-run at each later heartbeat start (`Manager.refreshBootEpoch`), which
       RE-VALIDATES the file but does **not** heal it — an earlier revision of
       this paragraph said it did, and that was wrong. Refinement persists the
       published epoch, which only ever rises, so once the first pass has chained
       from the corrupt value every later pass writes the same raised value back.
       Nothing lowers the file, and lowering is what healing would mean. On the
       dead-RTC box this residual describes, a restart does not clear it either:
       the first pass of every boot chains again and the value ratchets. No
       complete close exists:
       under a dead RTC a legitimate previous epoch and a corrupt future one are
       indistinguishable (nothing on the node is a trustworthy time reference),
       and healing after the fact would mean LOWERING a published epoch
       mid-incarnation, the one direction the design refuses. A PARTIAL
       narrowing does exist and was declined rather than missed — lowering the
       arbitrary year-2200 horizon would reject a year-2191 value while still
       carrying present-day ones — because the horizon is a hard cliff, not
       spare room: a value at or past it is rejected outright on EVERY frame, so
       lowering it makes a forward clock fault that much more likely to produce
       mutual refusal. That trades a fault whose worst case is asymmetric
       visibility for one whose worst case is dual-master. Reasoned at
       `epochWithinForwardBound`. Operational close: a working RTC, or ordering
       `xpfd` after time synchronization.
       (`TestPersistedEpochHealsOnlyWhenClockCredible_6169`.)
       Refinement's clock sample is taken AFTER the state read returns, so a
       stalled read straddling an NTP correction cannot judge the file against a
       clock that no longer exists
       (`TestRefinementSamplesTheClockAfterLoadingPersistedState_6669`).
    7. **The state lock orders lock acquisition, not incarnations.** Two
       overlapping `xpfd` instances (no pidfile, `SO_REUSEPORT`) can publish in
       one order and reach `withEpochFileLock` in the other: the OLDER one locks
       second, reads the newer one's persisted value, and raises *itself* above
       it. The peer then latches the older incarnation and refuses the newer,
       surviving one. It cannot be closed with this file alone — a predecessor's
       value after a backward clock step and a concurrent newer incarnation's
       value leave the identical file — so a complete fix needs a lifetime-held
       liveness lock, a writer identity in the file, or single-instance
       enforcement for `xpfd`. What IS closed is the unrecoverable half:
       refinement re-runs on every later heartbeat start
       (`Manager.refreshBootEpoch`), so the stranded incarnation climbs back
       above the file at the next `StartHeartbeat` instead of staying below the
       floor for the life of the process. Until that start it is refused, and
       there is no periodic re-check. Tracked as **#6724**.
       (`TestConcurrentIncarnationsAreOrderedByLockAcquisition_6669`,
       `TestBootEpochRefreshIsIdempotent_6669`.)

       **That recovery carries two conditions**, and they do NOT need the same
       missing state — an earlier revision of this paragraph said both were the
       same state as the mis-ordering itself. It re-reads the FILE, so it
       recovers only what the file expresses. First, **the floor-raising epoch
       must have reached the file**: refinement publishes a raise before
       persisting it (deliberately — a node that has read a predecessor's higher
       value must still order itself above it even when it cannot write), so the
       other incarnation can EMIT `b+1` while the file still reads `b`. This
       node then has no signal at all — it wrote `b`, the file says `b` — and
       every restart returns at the idempotence shortcut, leaving it below the
       peer's floor for its whole process lifetime. Second, **the other
       incarnation must be gone**: while both run, each pass raises above the
       other and rewrites the file, so they leapfrog indefinitely, alternately
       stranding each other while the file ratchets.
       (`TestRefineRecoveryNeedsTheRaisingEpochInTheFile_6669`.)

       Only the SECOND needs a writer identity in the file or a lifetime-held
       liveness lock, which is where the leapfrog lives. The first needs nothing
       but a **retry trigger**: on a retry A's published value is already `b+1`,
       so `next := prev+1` does not exceed it, nothing ratchets, and the
       `WriteFileDurable` is simply re-attempted — once `b+1` lands, B's next
       refresh reads it and raises to `b+2`. What is missing is only something
       to schedule that retry, which is the "no periodic re-check" half of
       **#6724** and a materially smaller change than a writer identity.

       A refine requested while one is in flight used to be DROPPED, which lost
       exactly this recovery request — the in-flight worker's locked read can
       already be complete, so an update landing behind it is invisible to that
       pass. It is now COALESCED into one follow-up pass, which bounds the extra
       work at one outstanding request rather than an unbounded backlog of
       fsync-ing workers. (`TestOverlappingRefineRequestIsCoalesced_6669`,
       `TestCoalescingDoesNotRatchetOnAHealthyNode_6669`.)

       **The in-flight flag and the pending bit are ONE WORD**
       (`Manager.bootEpochRefine`, claimed and released by CAS on the pair) and
       that is a correctness requirement rather than packing. As two separate
       atomics they could be observed torn: a requester that read "a worker is
       in flight", lost the race while that worker ran all the way out, and only
       then stored the pending bit published it against a worker that no longer
       existed, and nothing in production observes a stranded bit — the operator
       would have seen only a node still below its peer's floor, recovering at
       some later heartbeat start that nothing bounds. On one word the publish is
       conditional on the observation still holding, so a requester whose CAS
       fails takes the idle slot and runs the pass itself. The window was a few
       instructions wide and unreachable by hammering (3000 rounds x 4 concurrent
       `refreshBootEpoch`), so it is driven through two seams.
       (`TestLateRefineRequestIsReclaimed_6669` for a request landing before the
       release, `TestLateRefineRequestCannotBeStranded_6669` for one landing
       after.)

       **`Manager.Stop` joins the worker, with a bound.** The worker may park
       indefinitely in a flock or an fsync, so it outliving `Stop` needs no race
       — one sequential shutdown over a wedged store reaches it — and it would
       then still be storing to `m.bootEpoch` and writing the state file on a
       torn-down manager. `Stop` refuses new workers and waits
       `bootEpochStopJoinBudget` (2 s) for the one already running; the wait is
       bounded because the shutdown path has just sent VRRP priority-0 and must
       not block on a dead disk. A timeout is logged, and leaves behind atomic
       stores and **up to two** `fsatomic` writes: the wedged pass itself, plus
       one coalesced follow-up if a request set the pending bit while it was
       stuck, which the worker serves once it unblocks.

       **The join spawns nothing, and takes no lock.** Writing it as
       `go func() { wg.Wait(); close(done) }()` selected against a timer returns
       only the CALLER — nothing cancels a `WaitGroup.Wait` — so each timed-out
       join left one goroutine parked for as long as the store stayed wedged.
       That is easy to wave through for a single terminal `Stop` and wrong
       across repeated calls, and there are several (`Stop` is public; the tests
       join on every epoch case). The worker publishes its own exit handle
       (`Manager.bootEpochWorker`, an `atomic.Pointer`), so a join is a select
       on a channel somebody else closes and a timeout costs nothing.
       (`TestTimedOutJoinLeavesNoWaiterBehind_6669`.)

       The handle is PUBLISHED under `bootEpochRefineMu`, which is what keeps
       `Stop`'s refuse-then-join ordering airtight, but it is LOADED and CLEARED
       without it — and that is a correctness requirement, not tidiness.
       `bootEpochRefineMu` is held across `claimBootEpochRefine`, hence across
       its `epochRefineAfterLostClaim` seam, where a requester can park
       indefinitely; the join and the worker's own exit are precisely the two
       operations that must make progress regardless. Guarding the handle with
       that mutex deadlocked all three against each other, and a bounded join
       that can block forever is not a bounded join.
       (`TestJoinDoesNotBlockBehindAParkedRequester_6669`.)

       It can also still hold a lock a caller waits on, which an earlier
       revision of this section denied: `withEpochFileLock` holds the state
       file's advisory lock across the whole read-modify-write, so another
       INCARNATION's refine blocks behind a wedged worker until it unwedges.
       Nothing in *this* process does — the refine slot is a CAS word, not a
       lock.

       **The timeout path deliberately does not release that flock.** The
       descriptor is a local on the wedged worker's stack, and dropping the lock
       while that worker is still mid-write would let another incarnation
       interleave with a write in progress — trading a delay for the torn update
       the lock exists to prevent. It does not need releasing: an flock dies
       with the open file description, so the kernel drops it when the process
       exits, SIGKILL included. Under the documented restart recovery (systemd
       `Type=simple`, `TimeoutStopSec=20`) the old unit is reaped before the new
       one starts, so a **restart never contends for this lock**. What can
       contend is two concurrently running incarnations — the SO_REUSEPORT
       overlap this lock was written for — and there the blocked party is the
       other incarnation's refine worker, whose failure is already survivable:
       it declines the persist and keeps the wall-clock epoch already on the
       wire.

  - **`Stop` is not idempotent by construction, only by call topology.** It has
    no `sync.Once` and no early return; a repeat call re-executes the body and
    survives only because it captures `hbSender`/`hbReceiver` under `mu` and
    nils them there, while `Monitor.Stop` is independently idempotent through
    the same idiom. Both `heartbeatSender.stop` and `heartbeatReceiver.stop`
    open with a bare `close(stopCh)`, so a second call without that capture
    panics. The manager is built once per process and stopped once, so the
    repeat is unreachable today — but by topology, not by design, which is why
    `TestSecondStopIsANoOp_6669` asserts it.

       **Three rules for tests in this area**, each of which was a real
       cross-test failure before it was a rule:

       1. `bootEpochReady` **is not a drain.** The worker closes it from inside
          its loop and then still calls `releaseBootEpochRefine`, which reads a
          package-var seam, and may run further coalesced passes. Use
          `awaitFirstRefine`, which waits for the channel AND drains.
       2. **Unpark every seam on the failure path**, from a `t.Cleanup` rather
          than the end of the body. `t.Fatalf` runs `runtime.Goexit` and skips
          the rest of the body, so an assertion that fires while a requester is
          parked inside `claimBootEpochRefine` leaves that goroutine holding
          `bootEpochRefineMu` for the life of the process — and every later test
          that starts or stops a worker then blocks on it, turning one
          assertion into a package-wide `panic: test timed out` naming an
          unrelated test.
       3. **Join a requester goroutine; do not poll the word for it.**
          `waitBootEpochIdle` reads `bootEpochRefine`, and that word reads 0 in
          the window after a worker releases the slot and before an unparked
          requester re-claims it, so a test can return while the requester is
          still inside `startBootEpochRefine` reading `bootEpochPath`.
          `keyedEpochManager`'s cleanup join is no backstop: it joins a
          REGISTERED worker, and a requester that has not claimed yet is not
          one.
  - **No clone/bake requirement** (unlike the SNMPv3 engine-id, `pkg/snmp`).
    Epochs are compared per-PEER, never between the two nodes, so two chassis
    cloned from one image may hold identical persisted boot epochs harmlessly;
    and a baked-in value can only ever raise a node's starting epoch, which the
    never-regress rule already permits.
- **The tracker's LIFETIME is the process, not the heartbeat (#5086).**
  The watermarks and the sticky `peerAuthSeen` flag live in
  `Manager.hbAuth` (`heartbeatAuthState`); a `heartbeatReceiver` holds a
  POINTER to it. This is load-bearing, not a refactor. Every
  `StartHeartbeat` builds a brand-new receiver, and it runs on far more
  than a daemon boot — `RestartHeartbeat` on a DHCP-triggered VRF rebind
  (`daemon_apply_dataplane.go`) and the HA comms (re)start
  (`daemon_ha_sync.go`), both routine. While the tracker was a receiver
  field, each of those DISCARDED every retired-session watermark, so the
  #5477 protection lasted only as long as one UDP socket: after a restart
  an attacker replaying captured frames from a retired session hit an
  EMPTY tracker, every frame looked never-seen, and the whole captured run
  was re-admitted — refreshing peer liveness and applying stale
  role/priority for its full length. Measured on the pre-fix code: a
  10-frame capture from each of two sessions yields 20 admitted frames
  (~4 s of forged liveness at the 200 ms interval, i.e. 4× the ~1 s
  peer-dead window) per heartbeat restart, and a fresh 20 on every
  subsequent restart. A peer that looks alive while dead is the failure
  that matters here: the survivor never takes over. Anchoring the state to
  the `Manager` costs nothing on the failover path (the same integer scan,
  now under a mutex taken ~5×/s) and does not change the memory bound —
  one fixed ring per `Manager` (64 × 16 B = 1 KiB) plus a mutex and an
  atomic, allocated once, never growing with restart count, uptime, or the
  number of peer sessions observed. It also fixes the mirror-image
  hole in `Manager.HeartbeatPeerAuthSeen`, which read the flag off
  `m.hbReceiver`: `StopHeartbeat` nils that field, so every restart
  silently DISARMED the gRPC fabric listener's downgrade-guard for the
  restart window (a VRF-rebind restart retries the bind for up to ~5 s)
  and an unsigned fabric RPC was accepted from a peer already known to
  hold the key. It now reads the process-lifetime state.
  **Narrowed, not closed, by #6169:** the session ring, the boot-epoch floor
  and the downgrade latch are all process state, so a full daemon restart
  starts with all three empty. What #6169 changes is how fast that repairs:
  the peer's next epoch-bearing frame re-establishes the floor above every
  captured older epoch and re-arms the latch, so the exposure is bounded by
  the peer speaking rather than by the ring alone. With a SILENT peer the
  window stays open until it returns — see the boot-epoch residuals above.
- **Fail-closed keyed heartbeat, `heartbeatAuthDecision` (#10315).** The
  heartbeat gate mirrors the #5078 session-sync decision:
  - No local key → accept unkeyed authority only while the bounded
    unkeyed-authority grace (see "Bounded legacy-unkeyed authority grace"
    below) is active; after it expires, unauthenticated authority is refused.
    Key the nodes to keep the cluster running past the cutoff, or — for a
    wrong RTC — correct the clock first, then run the local audited command
    `request chassis cluster unkeyed-grace restart` on the affected node to
    re-arm the grace.
  - Local key + auth trailer → enforce: reject a bad HMAC or a replayed nonce.
  - Local key + no trailer → reject unconditionally, including the peer's first
    contact after this process starts. There is no `peerAuthSeen` grace window:
    an unsigned frame must never refresh liveness or feed election.

  Enforcement therefore begins when this node has a key configured. A mixed
  keyed/unkeyed pair is intentionally not admitted by the keyed side; operators
  must key both nodes before enabling the cluster. `peerAuthSeen` remains a
  process-lifetime signal for the separate gRPC fabric downgrade guard, not a
  heartbeat admission input.
- **Operator surface (#4484 L-9, #16016).** `FormatControlPlaneStatistics`
  (`show chassis cluster control-plane-statistics`) renders an
  `Authentication:` line and a separate `Unkeyed authority grace:` line.
  The latter shows the persisted grace expiry, explicit expired/corrupt state,
  or the local-key/recovery posture; the key secret is never rendered.
  Session-sync connections established before keying are called out separately
  when the provider reports them as still unauthenticated.
- **Secret hygiene.** The key is `config.Secret`, redacted on every
  JSON/YAML/`String()` path and masked as `##SECRET-DATA##` in raw-AST
  renders (`authentication-key` is already in `ast_redact.go`'s secret
  set). It is stored as raw bytes on the `Manager`, never logged; the
  auth-reject log line carries only a reason string and the peer node id.

### Bounded legacy-unkeyed authority grace (#16016)

An unkeyed cluster retains today's dual-accept first-keying path for **72
hours** after its first observed unkeyed cluster posture — the unkeyed
authority cutoff. Its deadline is anchored on `CLOCK_MONOTONIC` in-process
and persisted as a versioned wall-clock high-water record at
`/var/lib/xpf/unkeyed-authority-grace`: `v2 <earliest-wall-nanoseconds>
<high-water-wall-nanoseconds> <elapsed-floor-nanoseconds>`. Local config/
HA-comms touches and the auth sweep ratchet the persisted high-water wall
time and elapsed floor; the latter records the greatest elapsed observation
from wall time or the in-process monotonic clock. Wire traffic cannot move or
recreate the anchor. On restart, remaining grace is bounded by both the saved
elapsed floor and the wall-clock high-water mark, rather than starting a fresh
window; a backward wall-clock step and repeated restarts cannot refund
observed time. A future-dated earliest stamp is clamped down. A present but
corrupt anchor fails closed: it is expired at boot, never fresh. If
persistence fails, the current process still expires on its monotonic deadline
but expiry across restart is not guaranteed; status names the restart
limitation. Config apply and daemon startup continue.

The strict-auth sweep calls the grace ratchet on its one-second tick, so the
normal scheduled-write bound on unswept monotonic progress is one tick (at most
one second). This is not a zero-gap crash-durability guarantee: a process or
filesystem stall can delay a sweep, and an abnormal restart can lose progress
since the last successful durable write. A directory-sync error after rename
leaves the new record visible to an immediate restart, but its power-loss
durability is unknown.

Apart from the explicit re-arm below, local key-state changes are the only
key-related events that alter grace state: a local key commit deletes the
anchor; a local key-clear commit starts a new grace. This does not silently
preserve or restore a PSK, and the existing strict commit rules on clearing
a configured key still apply — clearing is not a way to return to dual-accept
(#6630). Peer provenance never resets the original cutoff: a peer-pushed
first key or key-clear does not delete, restamp, or reset the anchor, and
cannot launder a fresh 72 hours. If a peer key-clear arrives after a local
key commit removed the old anchor, the node persists an already-expired
cutoff instead of opening a new window; local operator re-arm is then
required. This governs grace state, not whether
config-sync accepts the config: the existing tolerant SyncApply still
installs peer-pushed config as required by #16858, including the mismatched-key
boot case pinned by `TestStoreSyncApplyMismatchedKeyBoots16858`. Do not add a
node-local/preserve-list exception for `authentication-key` or block that
sync apply.

**Wrong-RTC recovery is explicit, never a restart side effect.** Correct
the time source first, then run `request chassis cluster unkeyed-grace restart`
on the affected node itself. This audited request is local-only, must be run
per node, and explicitly re-arms the grace for a wrong RTC; a routine daemon
restart or peer config-sync never does. It changes no key and does not
promote an RG. It is also not the separate force-primary recovery described
below.

While the grace is active, an unauthenticated peer-pushed config may still
provision the read-only secondary's first key. For an existing unkeyed pair,
follow the documented live-cluster procedure under "Rollout: a secondary
whose gate is ARMED cannot be keyed locally": key the running primary first,
verify it is signing authenticated heartbeats, then key the secondary; do
not start by keying only the secondary. Keep sync connected while the primary
commit applies and confirm the secondary receives the key. This peer-pushed
first-key path remains bounded by the original cutoff; peer config-sync does
not renew it. For a key rotation from an existing key, follow "Rotation"
below: #16858 refuses a one-shot local signing-key change outside the active
accepted set, and the staged additional-key procedure is what keeps rotation
recoverable. Do not clear a key to try to reset grace.

After expiry, unauthenticated heartbeat, session-sync, config and failover
authority is refused. This includes config, sessions/bulk, failover,
acknowledgements, liveness and auth-upgrade frames. New unauthenticated
connections are refused before handshake/install, and established
unauthenticated connections are evicted by the existing one-second auth
sweep. All direct session-sync writers share the expiry guard; a frame
already inside the serialized write may finish (bounded by the existing
write deadline). Routine restart never re-anchors an expired node.
Recovery after expiry is local keying or provisioning/console keying; the
peer-pushed first-key path is no longer available after the deadline.

Expiry deliberately holds each node's current RG roles and suppresses
takeover from unverified liveness. Thus an unkeyed primary and secondary do
not become dual-primary merely because the timer fired; if the primary later
dies, the expired secondary remains held until keying or explicit local
recovery. Keying after expiry arms a recovery hold until a fresh authenticated
heartbeat has installed the peer's RG state. Force-primary remains a
separate local-only recovery action, not a grace re-arm:
`request chassis cluster failover force-primary redundancy-group <rg> override
unkeyed-recovery` is the audited break-glass for one stranded RG while that
hold is active; remote CLI and gRPC dispatch refuse the action. A fresh
authenticated peer heartbeat that installs a peer-primary state clears the
pin before normal election resolution; otherwise the pin remains. The local
`request chassis cluster failover reset redundancy-group <rg>` also clears it.

The `Unkeyed authority grace:` status line includes the expiry timestamp,
corrupt/not-persisted posture, and recovery hold. The operator notice ladder
warns at 24 hours and one hour, then at expiry and daily while expired. This is
bounded containment, not the eventual trust-model change: the PSK-as-node-local
provisioning state and the matching #5078 pin inversion remain the end state
described under "The three-way incompatibility" below.

**Scope.** PR-A authenticates the heartbeat/election channel. PR-B (this
work) extends the SAME PSK to the **fabric gRPC listener**
(`pkg/grpcapi/fabric_auth.go`): the `Manager.ControlLinkAuthKey()`
accessor exposes the raw key to `pkg/grpcapi`, which HMAC-authenticates
every peer-proxied RPC with a time-windowed bearer token on top of the
#4122 allowlist (see `docs/architecture.md` "Cluster fabric gRPC
listener" and the F1 half of #4107). The fabric path reuses this
package's dual-accept posture (`fabricAuthDecision` mirrors
`heartbeatAuthDecision`).

The fabric downgrade-guard arms off the heartbeat, not just the fabric
channel. This package exposes `Manager.HeartbeatPeerAuthSeen()` — true
once the receiver accepts a valid authed heartbeat from the peer (the
sticky `peerAuthSeen` in `Manager.hbAuth`, an `atomic.Bool` because it is
read cross-goroutine; it hangs off the Manager rather than the receiver so
a heartbeat restart cannot disarm the guard — #5086). The gRPC interceptor rejects a tokenless fabric
call when EITHER a prior valid fabric token OR the heartbeat has armed
enforcement. Rationale: nothing periodically dials the fabric listener,
so arming only off an on-demand fabric RPC would leave a window after
EVERY restart of a keyed node — until the next cross-node command — where
any on-segment host could drive tokenless `ClearSessions` / cross-node
failover. Heartbeats flow every ~200ms, so arming off them closes that
window to one interval. Dual-accept is preserved: a not-yet-keyed peer
signs neither channel, so neither source arms during a rolling upgrade.
Two residuals are accepted, not bugs: (1) the ~1-window token replay
horizon (removed only by mTLS with per-node certs, deferred with #4047);
(2) a wall-clock skew > the ±1-window tolerance (~60–90s) fails cross-node
fabric RPCs `Unauthenticated` until corrected — a > 30s inter-node skew is
an operational NTP fault (NTP is already a cluster prerequisite for
heartbeat clock-sync and session-timestamp rebasing).

**Session-sync stream auth (F23, done — `sync_auth.go`).** The
**session-sync stream** frames (`sync.go` / `sync_conn.go` /
`sync_protocol.go`) are now authenticated with the SAME control-link PSK.
The heartbeat's trailing-HMAC does NOT work here: the stream is
length-framed, so a legacy reader would mis-frame an appended HMAC as the
next header. F23 instead uses an auth **capability handshake at connection
setup** that negotiates — BEFORE any session frame flows — whether the
connection is authenticated, then seals every subsequent frame.

- **Handshake (`performSyncHandshake`).** Only a node that holds the PSK
  runs it. Since #7163 it is **Noise_NNpsk0**: the dialer writes msg1 in a
  `syncMsgAuthHello` (type 27) frame and the accepter answers with msg2 in a
  `syncMsgAuthProof` (type 28) frame. Since #15140 the initiator then sends a
  mandatory key confirmation in `syncMsgAuthConfirm` (type 44): HMAC-SHA256
  under the initiator-to-responder frame key over the Noise channel binding.
  The responder stays PENDING after msg2 — it records nothing and installs
  nothing — until that confirmation verifies, because a passively captured
  msg1 re-verifies under NNpsk0 with no PSK and would otherwise be installed
  as a responder-authenticated connection. The frame TYPES 27/28 are
  unchanged; their payloads are not, and neither is the turn order — under
  Noise the accepter is the RESPONDER and speaks only after reading msg1,
  where the old handshake had both symmetric peers writing a HELLO
  concurrently. See "Session-sync
  authentication is Noise_NNpsk0 (#7163, closing #5078)" above for what each
  binding comes from, and for why this is a flag day rather than an additive
  change. The nonce exchange, `syncAuthProof`, `syncCheckPeerNonce` and
  `syncDeriveFrameKey` are DELETED, not left unreferenced: every one of them
  existed to approximate a property the pattern now supplies by construction,
  and an unused HMAC-over-a-nonce helper is what the next author reaches for.
- **Per-frame seal (`authConn.sealFrame` / `verifyFrame`).** On an
  AUTHENTICATED connection every frame gets an 8-byte per-connection
  monotonic sequence + a 32-byte HMAC keyed by a per-connection, **per
  direction** key — since #7163 the two keys `Split()` returns, where the
  pre-#7163 derivation handed both directions the same bytes. The frame FORMAT
  is deliberately unchanged: the defect being closed is the KEY, not the seal,
  and replacing both in one flag day would put two independent wire changes in
  one change. The receiver rejects a bad HMAC (forgery/tamper), a
  non-increasing sequence (replay/regression), or a sequence gap (frame
  suppression, requiring `seq == 1` on the first verified frame and
  `recvSeq + 1` on every subsequent frame, #19450) and drops the connection.
  `writeFull` is the single chokepoint that seals (all writers hold
  `s.writeMu`, so sequence order equals wire order; zero-byte write errors
  leave `sendSeq` unchanged, while partial writes and sequence exhaustion
  latch `writeDesynced` and tear down through `disconnectConn` /
  `disconnectIfWriteDesynced` so `#18521` `noteDrop` attribution and
  `peerClosed` drain protection stay intact);
  `receiveLoop` is the single reader that strips + verifies the trailer.
  Chose a signed per-frame trailer over a bare sequence because a sequence
  without a MAC is forgeable (an on-path attacker just uses seq+1); the MAC
  cost is negligible at realistic session-sync rates.
- **Dual-accept, UNKEYED SIDE ONLY (as of #5078).** A node with no key never
  handshakes and is byte-for-byte a legacy peer, so an unkeyed node still
  accepts anything. A KEYED node does **not** dual-accept: its
  `performSyncHandshake` runs Noise_NNpsk0 and rejects a peer that cannot prove
  possession of the PSK, with no first-contact grace and no migration window —
  see "Session-sync fail-closed authentication (#5078)" above, which
  supersedes the paragraph this bullet used to contain. The `pendingFrame`
  mechanism that carried a legacy peer's first frame out of the handshake is
  **deleted**, not merely bypassed: with no accepting arm left it was
  unreachable, and it executed that frame BEFORE the connection was admitted.
  A new connection is authenticated only after BOTH nodes complete the Noise
  exchange. An ALREADY-ESTABLISHED connection can be promoted in place when
  its peer answers the #6628 upgrade; one that never authenticates is closed
  after the bounded default grace (#10717). Committing a key does not restart
  cluster comms (#6628, pinned by `TestAuthKeyChangeDoesNotRestartClusterComms_5078`;
  see "Operating the control-link PSK" below).
- **No sync-side downgrade-guard (removed in #5078).** There used to be one
  here: once the peer had authenticated on the sync channel (sticky
  `syncAuthedEver`) or the heartbeat channel, a later UNAUTHENTICATED
  connection was rejected. A guard of that shape only matters where an
  unkeyed peer would otherwise be ADMITTED, and on a keyed node none ever
  is, so it became unreachable — `syncPeerAuthSeen` ended with zero callers
  and `syncAuthedEver` write-only — and was deleted along with the
  `HeartbeatPeerAuthSeen()` requirement on `SyncAuthProvider`. The **#4107
  heartbeat downgrade-guard is separate state** (`heartbeatAuthDecision`;
  since #10315 it no longer consults `heartbeatAuthState.peerAuthenticated`
  — keyed nodes reject unsigned frames including first contact), as is the
  #4357 fabric guard that arms off it via `Manager.HeartbeatPeerAuthSeen`
  — that method is still exported and still consumed by the gRPC fabric
  listener, just no longer by this interface or the status string.
- **Wiring.** `SessionSync.SetAuthProvider(*Manager)` (`daemon_ha_sync.go`)
  supplies `ControlLinkAuthKey()` for signing and, via the optional
  accepted-keys probe (#14703), `ControlLinkAcceptedKeys()` for
  verification. No new
  config leaf — the same `set chassis cluster authentication-key` secret
  authenticates the heartbeat (PR-A), the fabric gRPC (PR-B/#4357), and now
  the session-sync stream. LOW severity (matches Juniper's own
  unauthenticated direct-cable control-link posture); the acute HIGH lever
  (the full-service fabric gRPC surface) was closed by #4357.
- **Failover.** The handshake happens at connect and a reconnect during
  failover re-handshakes; a keyed↔keyed reconnect completes in
  milliseconds. A dropped handshake closes the connection and the
  accept/connect loops retry (~1s) — it never bricks. MUST pass
  `make test-failover` (the path that keeps TCP alive across failover).
- **Accept-loop isolation + short bound (#4370).** The inbound
  `acceptLoop` runs each connection's setup (handshake + wire-up +
  cold-start bulk sync, inside `handleNewConnection`) in a
  per-connection goroutine — a slow or hung handshake on ONE connection
  can no longer stall accepting the NEXT for up to `syncHandshakeTimeout`
  (previously an active control-link peer could serially block accepts).
  The auth gate is unchanged: the connection is not wired into
  `conn0`/`conn1` and no session frame is read from it until
  `performSyncHandshake` succeeds INSIDE the goroutine; a failed
  handshake closes it. The goroutine is `s.wg`-tracked so `Stop()` waits
  for in-flight setup. The outbound `fabricConnectLoop` stays synchronous
  (a dedicated per-fabric dialer that must not redial mid-handling).
  `syncHandshakeTimeout` is **3s** (was 10s): the keyed↔keyed path is
  sub-millisecond, so the bound only covers a hung/absent peer, and a
  shorter bound keeps a stalled handshake goroutine within the 5s `Stop`
  budget.
- **Atomic install + cold-prime decision (#4962).** Because #4370 made
  `handleNewConnection` per-accept, two same-fabric accepts can race: the
  loser observes the winner's just-installed connection, closes it
  (aborting its in-flight cold-prime bulk), and — under the pre-#4962
  after-unlock `wasDisconnected` read — skipped cold-prime, leaving the
  **surviving** connection un-primed (peer blackholes on the next
  failover). `installConn` now wires the connection into `conn0`/`conn1`
  and computes the cold-prime decision under the **same** `s.mu`
  acquisition, gated on a `needColdPrime` latch (armed on a
  full-disconnect→connect edge, consumed only when the PEER acknowledges a
  bulk sent for that debt, #9626) so the surviving accept **inherits** the
  outstanding obligation and re-drives the bulk. See `docs/session-sync-architecture.md` → "Atomic Install +
  Cold-Prime Decision (#4962)".

## Operator RG moves and the clock (#18583)

Half of the operator's usual move loop crosses the fabric. On node A,
`request chassis cluster failover redundancy-group <g> node A` is a local pull
(`RequestPeerFailover` over the session-sync connection) and does not depend
on the wall clock. `... node B`, the peer, is proxied over fabric gRPC to B
(`proxyClusterFailover`), and B then runs the local pull. That leg is
token-authenticated and fails past the skew bound above.

So with the clocks apart, a loop issued from one node fails every move to the
peer: with the #6708 "window Ns ahead/behind ours" error, or — with #18585 and
a fresh heartbeat reading of 60 s or more — with the up-front
"cross-node request not sent: ..." refusal (30–60 s still reaches the
fabric and fails or passes on window alignment). Every move back then
prints "already primary": the handler reads that from `IsLocalPrimary` and
never contacts the peer. On loss on 2026-10-31 (fw1 72 s behind) that was 10
FAIL and 10 VOID in 20 moves, and traffic never left node0.

`make test-rg-move-soak` (matrix row H11) runs that loop and scores every move
against both nodes' views, `rg-active`, the helper's `ha_groups` and the
traffic. It never resyncs clocks. The definition of a correct move, the command
paths and how to read each failure are in `docs/ha-rg-move-correctness.md`.

## Operating the control-link PSK (#6611)

All three authenticated control channels — heartbeat (PR-A), fabric gRPC
(#4357) and session sync (#4369) — plus the day-0 duplicate-identity beacon
key off ONE leaf:

```
set chassis cluster authentication-key <key>
```

The three channels deliberately fail **OPEN** when that leaf is absent, which
is what makes a rolling key rollout possible. The beacon is disabled without
the PSK because it cannot authenticate a duplicate identity. The cost is that
an unkeyed cluster runs the other control channels unauthenticated: any host
that can reach the control segment can forge a heartbeat to drive election,
call the allowlisted fabric RPCs (read/clear sessions, cross-node failover),
and open a session-sync connection. Before #6611 every config this repository
shipped, documented and tested was unkeyed, so the enforcing branches were
dead code in practice.

### Where the key is required

`validateClusterAuthKeyStrict`
(`pkg/config/compiler_validate_strict_cluster_auth.go`) rejects a `chassis
cluster` with no key on the **strict** compile path and downgrades to a
`cfg.Warnings` entry on the **tolerant** path (`opts.lenientClusterAuthKey`).
Strict is **not** only the operator commit — it is every caller of
`compileTreeStrict`:

| path | caller | effect of a reject |
|---|---|---|
| operator commit | `Store.Commit` / `CommitCheck` / `CommitConfirmed` | **Inert for traffic.** The active config and the dataplane are untouched; the cluster keeps running while you add the key. |
| **first-boot import** | `daemon.bootstrapFromFile` (`daemon_apply_commit.go`), taken whenever the config DB has no active config (`daemon_run_bringup.go`) | **The node comes up with NO active config** — unattended, no warning. |
| **day-0 validation** | `configstore.CheckText` (`xpfd check-config`) | `xpf-deploy.py` dies; `make_config_drive.py` refuses; the first-boot loader `scripts/image/xpf-day0-config` falls back to the **factory bootstrap**. |
| **autonomous remediation** | `pkg/eventengine` — `store.CommitCheck()` then the daemon's commit closure (`engine.go`) | Every `event-options` `change-configuration` policy **silently fails** until the cluster is keyed. |
| load / peer config-sync | `Store.Load`, `SyncApply` → `compileTreeLenient` | **Warns and boots.** This is the in-place upgrade path. |

So an **in-place upgrade** still boots — that population keeps its
`.configdb` and loads leniently. Note the fourth row applies to exactly
that population: from the moment of upgrade, an unkeyed cluster's
event-driven `change-configuration` remediation stops committing, with no
operator present to see the rejection. "The cluster keeps running" is
true of traffic and the dataplane; it is not true of automation. What is NOT safe is provisioning a node **without** a DB
while the cluster's config is still unkeyed: reimaging or replacing a failed
node, restoring from an archived text config, or building a day-0 drive from
an unkeyed config. A node in that state comes up unconfigured, and a
factory-default node never forms the cluster, so peer config-sync cannot
rescue it. This repository's own `make cluster-deploy` takes that path —
`test/incus/cluster-setup.sh` pushes the text config and then `rm -rf
/etc/xpf/.configdb`.

### Required order

> **Key the RUNNING cluster first. Only then re-provision, reimage, or
> rebuild a day-0 drive.** The reverse order strands the new node.

The keying commit strict-compiles the WHOLE candidate, so on a cluster
whose config has never been strict-validated it can be refused for an
unrelated reason a lenient boot tolerated — a stale typed leaf (#1319), a
node-identity mismatch (#4185), an RA-interval violation (#4525). That is
the same population this gate is aimed at, so expect to fix those first;
the order above is still the right one, it just may not be a single step.

### Generating and distributing the key

Any high-entropy string; 32 bytes of base64 is a good default:

```
openssl rand -base64 32
```

The key must be **identical on both nodes** and must NOT be `${node}`-scoped —
each node signs with it and verifies the peer with the same value, so a
per-node key authenticates nothing and leaves the channel permanently in
dual-accept. Put it in the shared (non-group) `chassis cluster` stanza, as
the reference configs do.

**Provision it out-of-band — do not rely on `configuration-synchronize` to
carry the key.** If config-sync were what first carried the key, the
carrying connection would be one handshaked while both ends were still
unkeyed (committing a key does not restart cluster comms — see "Rolling
it onto a live unkeyed cluster" below); on that link the sealed payload
below is still open to an active man-in-the-middle. Push the key to each
node by the same trusted channel you use for any other secret. That
out-of-band step is about bootstrap trust for the first connection, not
about config-sync confidentiality between same-vintage peers, which
#6629 and #15041 settled:

- Against a peer of the same vintage, the config-sync payload is sealed
  under a key derived from a fresh ephemeral X25519 exchange on every
  connection (#6629; "Config sync and the PSK (#6629)" below). A passive
  observer on the control segment does not learn the PSK from that push,
  and — because the keypair is per connection — a capture does not unlock
  later pushes either. There is no need to delete
  `configuration-synchronize` to avoid that exposure, and no need to keep
  it off on a keyed cluster.
- On an AUTHENTICATED (Noise-keyed) connection there is no cleartext
  fallback at all (#15041): the config key is derived from the handshake
  secret, so suppressing the ephemeral key-exchange frames cannot force a
  cleartext push.
- Against a peer that predates #6629 the push still falls back to
  CLEARTEXT, with a warning, and the sender latches the cleartext alarm
  ("Config cleartext" in `show chassis cluster statistics`). The full
  unredacted tree — PSK included — crosses in the clear for that
  mixed-version window only. Let the window close (both nodes on a
  #6629-capable build) and rotate the PSK afterwards: a capture taken
  while the alarm was active still verifies, and no upgrade retires a
  capture already taken.

So `configuration-synchronize` may stay enabled on a keyed cluster.
Config-sync still ships `Store.ShowActive()` — the RAW formatted tree,
with no `ast_redact.go` pass on that path — so the sealing above is the
only thing between the PSK and the wire; that is why the same-vintage /
mixed-version qualifier above is load-bearing rather than decorative.

The caveats that still hold:

- **It does NOT defeat an ACTIVE man-in-the-middle on an unkeyed link.**
  The ephemeral exchange there is unauthenticated because there is
  nothing yet to authenticate it with. An active attacker on an unkeyed
  control segment can already drive election, call the allowlisted
  fabric RPCs and inject sessions — that is the argument for keying at
  all — so nothing new is conceded, but do not read the sealed payload
  as a confidential channel on an unkeyed connection.
- *By far the easiest path is to never reach the mixed-version state at
  all.* Provision both nodes from text on the same vintage, with the key
  already set, before the pair carries traffic. Note that the shipped
  reference configs (`docs/ha-cluster.conf`,
  `docs/ha-cluster-userspace.conf`) DO enable
  `configuration-synchronize`, and the Incus test harness pushes them
  unchanged — that is safe on a same-vintage pair for the reasons above;
  it is the pre-#6629 peer, not the stanza itself, that reintroduces the
  cleartext push.
- *The controlled single-node outage that used to be documented here*
  (delete `configuration-synchronize` on both nodes in turn by stopping
  one node, then manage config in paired out-of-band edits) *is retired
  as advice.* It bought protection against a passive observer that
  same-vintage sealing already provides, and its cost — a deliberate
  outage plus manual dual-node config management — buys nothing in
  return. Do NOT sever the control link as a substitute either: session
  and config sync and the heartbeat share that link (port 4785, fabric
  only when no control interface is configured), so cutting it stops the
  heartbeat too and both nodes become primary — a dataplane split-brain
  with duplicate VIPs, not two nodes with independent config authority.
  The only remaining reason to run that outage shape is the unrelated
  keying/recovery procedure under "Recovery" above, which needs the
  promotion for its own reasons.

### Rolling it onto a live unkeyed cluster

**There is no non-disruptive sequence. Keying a live unkeyed cluster costs a
controlled outage on one node.** #5078 removed dual-accept, which was the only
mechanism that made the forward direction seamless, so the operation is now a
special case of the recovery problem rather than a rollout procedure of its own.

**Do not follow a step list from this section.** The preconditions are what
decide whether a given node can be keyed at all, and they are enumerated once —
with their failure modes and their tracking issues — under **"Recovery: no path
is unconditional, and the one you can plan around costs a controlled outage"**
above. Read that enumeration, establish which row your cluster is in, and act on
that row.

Why this section does not restate them: three earlier revisions of the recovery
discussion each replaced a hedge with an absolute, in three different
directions, and each was refuted. A second summary here would be a fourth
attempt at the same mistake, and it would drift from the enumeration the moment
either changed.

The shape of the constraint, so the enumeration reads in context:

- **The keyed side stops accepting an unkeyed peer immediately.** Once one node
  commits the key, the connection-setup Noise handshake on the keyed side
  rejects a peer that cannot prove possession of the PSK. There is no
  first-contact grace — that grace was an unauthenticated active bypass, not a
  compatibility affordance (#5078).
- **So the second node must be keyed while it can still commit.** On an RG0
  secondary whose read-only gate is ARMED, `EnterConfigureSession` returns
  `ErrClusterReadOnly` from every entry point, and the commit that would key it
  is refused. If sync has already dropped, it cannot be reached over the
  fabric either.
- **`configuration-synchronize` does not rescue this**, because the connection
  that would carry the config to the secondary is the one the keyed side is now
  rejecting.

The path you can plan around is **controlled RG0 promotion** (row 3 of the
recovery enumeration): stop `xpfd` on the keyed node so the secondary promotes,
which clears its read-only gate and lets it accept a local commit of the same
key. Every "if" in that row is a real precondition — election eligibility,
event delivery — and they are stated there rather than duplicated here.

For the historical record, dual-accept made the forward direction non-disruptive
by having the keyed node accept the peer's unsigned frames until both sides had
authenticated. **That mechanism no longer exists**; it is described here only so
that a reader encountering the term in older commits or comments knows what it
referred to and that it is gone.

An in-place upgrade (#6628) now promotes an ESTABLISHED connection to
authenticated without a reconnect, so a restart is **not** required for the
legitimate peer once both sides are keyed. That is a separate mechanism from
dual-accept and does not restore a non-disruptive rollout: it upgrades a
connection that is already admitted, and the problem above is a connection that
is being refused.

Session sync fixed a connection's authentication state when the TCP connection
was established (`performSyncHandshake` → `wrapSyncConn`), and committing the
key does **not** restart cluster comms — the restart decision compares only
`clusterTransportKey` (`daemon_apply_tail.go` / `daemon_ha_sync.go`), which
excludes the auth key, deliberately, because that connection is what carries
the key to a read-only secondary. So an already-established stream stayed
unauthenticated indefinitely. The heartbeat and the fabric gRPC listener always
picked the key up immediately (both read the live key per frame / per RPC);
only session sync was connection-scoped.

A commit now triggers an **in-place upgrade** over the established connection
(`sync_auth_upgrade.go`): a three-frame Noise_NNpsk0 exchange promotes it to
authenticated, and re-derives BOTH directional frame keys on a rotation, with no
reconnect. It only ever promotes and never drops, so a peer that cannot
participate is left exactly as it was.

Since #7163 it runs the same construction as the connect handshake, separated by
a phase byte in the prologue, and the role is the LOWER NODE ID rather than the
smaller nonce — a nonce is peer-supplied, and role must not be an
attacker-chosen input to our own key derivation. The higher-id node therefore
cannot open the exchange; when it is the one that becomes keyed first it sends
an `AuthUpgradeRequest` (type 37), which carries no key material and moves no
boundary. The exchange dropped from four frames to three because psk0 tags the
initiator's FIRST message, so the responder authenticates the initiator before
it answers — the whole reason the fourth frame existed. See
`docs/session-sync-architecture.md` for the frame diagram.

A round is NOT replaceable while the peer may have committed to it. A msg1 is 48
bytes of cleartext on the not-yet-sealed stream this mechanism exists to fix,
and its tag covers only the prologue and the initiator's ephemeral, so a
captured Hello re-verifies; answering a replayed one would strand the msg2 the
initiator has already derived from, and drop the connection. The responder
therefore refuses a msg1 while it is awaiting a Confirm, the initiator never
supersedes an incomplete round even for a rotation, and the responder stays
silent rather than prompting in that window. A rotation is not stranded by this:
a Request from the peer disturbs the round, and a round that completes under a
retired key re-triggers itself. A Request carries no MAC, so it is treated as a
hint rather than an instruction — one for a round still outstanding under the
same key re-sends that round's Hello byte for byte instead of minting a new
round, which is what keeps a forged Request from discarding one.

**Default pre-key connection eviction (#10717).** When this node has a control-link
key, an established session-sync connection that has never authenticated gets
one grace period (`strictSessionAuthGrace`, 10s) to complete the #6628 in-place
upgrade. If the upgrade does not complete, the connection is closed, whether or
not the legacy `strict-session-auth` config leaf is set. The grace starts when
the key is first observed, is not re-armed by later commits, and uses monotonic
time.

**Retired-key connection eviction (#16857).** The same grace now also covers a
connection whose `authPSK` has left the accepted set — the post-finalize shape
after `delete chassis cluster additional-authentication-key`. Previously both
the eviction and the #9717 listing keyed only on `len(authPSK)==0`, so a holder
of the retired key kept verifying frames under retired-key-derived connection
keys for as long as it declined the #6628 rekey, and nothing surfaced it. The
grace anchors set-once (monotonic) at the reconcile where the key leaves the
accepted set; a later reconcile cannot re-arm it. If a round already in flight
at retirement completes successfully under that now-retired key, its
authenticated completion starts a fresh grace for the immediately-triggered
current-key rekey.
A cooperating peer that rekeys within the grace, or whose key is re-accepted as
the additional key, clears the anchor and is never evicted. Failed, incomplete,
malformed, and duplicate completions do not renew the deadline.
While a rotation window is still open (the old key still in the accepted set),
an old-key connection is not part of this population.

This grace preserves the in-place-upgrade path for a peer that can authenticate,
while bounding how long a silent or incompatible pre-key stream can continue
to pass heartbeat and the in-place upgrade exchange only (#16016: every authority frame is rejected once locally keyed). A peer that cannot complete the upgrade loses this
session-sync connection after the grace; a later connection must complete
`performSyncHandshake` with the configured PSK. The legacy node-local
`strict-session-auth` leaf remains accepted for configuration compatibility,
but no longer enables or disables eviction.

For a NEW deployment, key both nodes before they first join. A connection
established after the key authenticates at its handshake, so the pre-key grace
does not arise.

Confirm the state with `show chassis cluster statistics`, whose
`Authentication:` line (`controlLinkAuthStatus`) covers both heartbeat and
session-sync authentication. While a pre-key session-sync connection remains
inside its upgrade grace, the line names it and reports that only
heartbeat and the upgrade exchange are accepted (#16016); while a retired-key connection remains inside its
grace, the line names it distinctly as authenticated under a RETIRED key; after
authentication, rekey, or eviction, it returns to the normal `engaged` line.

**Rolling BACK is not symmetric.** A keyed node rejects unsigned heartbeats
from the first datagram, regardless of whether this process has previously
seen the peer authenticate. Returning one node to an unkeyed config or an
older binary while the other stays keyed therefore requires the same
controlled recovery described under rotation.

### Rotation

Rotation is a **rolling operation** since #6630. It was a planned outage
before, and the reason is worth keeping in view because it is what the
mechanism below is shaped around.

With a single key, the moment one node is committed to the new one each end
receives a present-but-invalid HMAC from the other. `admitFrame` rejects those
frames **without refreshing `lastSeen`** (`heartbeat.go`), so neither node
refreshes peer liveness: after `heartbeat-interval × heartbeat-threshold` —
200 ms × 5 = **~1 s** at the SHIPPED cluster settings, 100 ms × 5 = **~500 ms**
at the code defaults (`DefaultHeartbeatInterval`) — **both** nodes declare the
peer dead and **both** take over their redundancy groups: dual-master with
duplicate VIPs on the wire for the whole window between the two commits.

The workaround an earlier revision of this document gave — clear both keys,
then set the new one — does not work either. `validateClusterAuthKeyStrict`
(#6611) expressly refuses to commit a cluster with no key, so that path is
rejected by the very gate that requires the key.

#### The overlap

```
set chassis cluster additional-authentication-key <key>
```

A second key this node **ACCEPTS** and never **SIGNS** with. Because signing is
unchanged, a rotation never has two signers, and the commits can therefore be
separated in time. It does **not** satisfy #6611 on its own: a cluster whose
only key is this one signs nothing and is refused at commit with a message
saying so.

An overlap is **forced, not preferred**. The two nodes have no channel to agree
a cutover instant on that does not itself depend on the key being rotated, and
under the eventual posture (see "The three-way incompatibility") there is not
even a config-sync push to carry a coordinated plan. Accepting the other key
for an operator-bounded window is the only rotation that keeps liveness.

All three authenticated control surfaces widen together — the heartbeat
(`admitFrame`), the fabric gRPC listener (`checkFabricAuth`), and, since
#14703, session sync. Widening only one would turn a rotation from "no
outage" into "no outage on the heartbeat, `Unauthenticated` on every
peer-proxied RPC", which is worse for being harder to see. Session sync
widens on its two verification points — the connect responder
(`performNoiseResponderHandshake`) and the #6628 upgrade responder
(`handleAuthUpgradeHello`) — trying each accepted key against a fresh
Noise state over the single msg1 already read off the wire; the initiator
always seals under its signing key, and `authPSK` records the key that
actually matched so the reconciler sees the rotation a ring-matched
connection still owes.

The userspace **SYN-cookie key** widens with them (#9173). It derives from
`authentication-key`, and while an additional key is set each node's snapshot
also carries an accept-only cookie-key base derived from that key. So at every
step of the procedure below, when both nodes run this release's helper and share
the cluster-id, a cookie minted by either node in a zone both nodes have
validates on its peer after a failover (#9740): each node derives the peer's
signing key from a primary or an accept-only base.
A helper from before this release uses a different cookie format (#9740) and
ignores the accept-only base, so during a rolling upgrade a handshake that
straddles a failover is refused until both nodes run the same helper. The client has already sent its ACK, so it does not resend the SYN:
that connection fails and the application must reconnect. See docs/syn-cookie-flood-protection.md, "Key
derivation and rotation".

#### Procedure — rotate A to B

No maintenance window. Liveness is never lost at any step; each is a state the
cluster can sit in indefinitely.

1. **node0** — `set chassis cluster additional-authentication-key B`
   *(signs A, accepts A+B)*
2. **node1** — the same *(signs A, accepts A+B)*
3. **node0** — `set chassis cluster authentication-key B` and
   `set chassis cluster additional-authentication-key A`
   *(signs B, accepts B+A)*
4. **node1** — the same *(signs B, accepts B+A)*
5. **both** — `delete chassis cluster additional-authentication-key`
   *(signs B, accepts B — the retired key stops authenticating)*

Step 3 is the only one where the two nodes hold different **signing** keys, and
it is the one the overlap carries. Steps 1, 2 and 4 would survive without it;
they exist to reach step 3 safely.

Step 5 is the **finalize**, and it is an operator commit rather than a timer:
the overlap ends when the operator says so and can never lapse into a second
permanent key. `TestPSKRotationFinalizeRejectsTheRetiredKey6630` pins that the
retired key stops authenticating.

Do not skip step 2. Going straight from 1 to 3 puts node1 — which has not
opened its window — in front of a B-signed frame it cannot verify, which is the
outage this replaces.

Since #16858 the procedure is enforced, not just documented. The strict
commit path (`validateClusterAuthKeyTransitionStrict` in
`pkg/config/compiler_validate_strict_cluster_auth.go`) compares the
candidate's signing key against the **active** config's accepted set
{`authentication-key`, `additional-authentication-key`}: a candidate may
only sign with a key the active config already accepts. A one-shot
`set chassis cluster authentication-key B` from active {A} is therefore
refused at commit (and at `commit check`), with a pointer to this
procedure — as is a `rollback N` (or a `load override` candidate) that
would sign A from a finalized {B} config, and a rollback is only
admitted while the overlap is still open (active accepts A as its
additional key). Every step above passes by construction: steps 1/2 keep
signing A, steps 3/4 sign the B that steps 1/2 staged, and step 5 keeps
signing B. The gate needs the active config, so it is armed only on the
configstore candidate pipeline (commit / commit-check, including the
peer view checked by #9619); a fresh day-0 config has no predecessor to
violate, and the tolerant load / config-sync ingress still boots a
mismatched config rather than bricking a node (#1960).

Since #19348 the daemon commit preflight also enforces the **accepted-set**
direction against the live peer's MAC-verified signing key
(`clusterControlKeyAcceptCommitPreflight` in
`pkg/daemon/cluster_psk_rotation_preflight_19348.go`, consulting
`Manager.LivePeerControlKeyID` on `commit`, `commit confirmed`, and any
non-first `commit confirmed` rollback target). While the peer is live
(heartbeat-alive with an active receiver in control-link mode, or
session-sync connected with a current-epoch responder-verified key ID in
explicit fabric-transport mode) and observed signing key ID `P`, any
candidate whose accepted set {`authentication-key`,
`additional-authentication-key`} omits `P` — including premature finalize
(`{B,+A} -> {B}`), un-restaged step 3 (`{A,+B} -> {B}`), rollbacks that
drop the peer's active signing key, and nested `commit confirmed` arms
whose retained rollback target omits `P` — is refused before promotion
with `P` named in the error. Once the peer moves to the new key, when
the peer is unknown or dead (`!PeerAlive()` or stopped heartbeat), or in
fabric-transport mode after full disconnect, transport switch, or an
initiator-side handshake/in-place rekey (where Noise_NNpsk0 proves only
peer acceptance), the preflight abstains so an offline peer or
unrefreshable stale key never traps key rotation. Peer config-sync
(`syncAndApply`) and lenient boot load are untouched (#1960).

#### Knowing when it is safe to finalize

```
Authentication:             engaged (local key configured; unauthenticated heartbeat frames rejected)
Key rotation:               in progress (signing 4f2a9c31, also accepting 8b70de55);
                            peer is signing 4f2a9c31 — safe to finalize:
                            `delete chassis cluster additional-authentication-key`
```

The `Key rotation:` line appears in `show chassis cluster statistics` **only**
while an additional key is configured. It renders short key **IDs**, never
keys — an id is `HMAC-SHA256(key, domain tag)` truncated to 32 bits
(`controlLinkKeyID`), derivable identically on both nodes with no exchange, so
the operator can compare a `show` on each node.

It reports three states, and the distinction matters because acting on the
wrong one reopens the dual-master window:

| Line says | Meaning |
|---|---|
| `peer is signing <signing-id> — safe to finalize` | the peer has moved; step 5 is safe |
| `peer is still signing <other-id> — do NOT finalize` | the peer is still on the retired key |
| `peer key UNKNOWN — no verified peer signing key observed; unknown, not known safe to finalize` | no signing-key observation is available; the peer may be down or reachable with only a PSK-acceptance proof; **not** the same as "not safe" |

The peer-key observation is fed by heartbeat admission and the session-sync
responder roles: the connect responder's matched ring key and the #6628
in-place-upgrade responder's matched candidate identify the peer's signing
key. A Noise_NNpsk0 initiator proves only that the peer accepts the
initiator's signing key; because the responder never signs in that pattern,
the initiator cannot infer which key the peer signs with and stays UNKNOWN
until it receives a peer-signing observation (#17891). In fabric-transport
mode there is no heartbeat, so session sync can answer the question when the
local node is the responder; completing an authenticated handshake as the
initiator alone does not make finalization safe.

Every open window also renders its age (`open for 3d`), and a window open
longer than **7 days** carries an `ALARM` on the same line naming the
window by its key IDs (#16029): the retired key is still accepted, so a
forgotten step 5 leaves it valid indefinitely. The alarm never finalizes
for the operator — retiring a key the peer still signs with reopens the
dual-master window — it prompts the commit. The open-since stamp is
anchored when the additional key's identity changes and is not moved by
re-applying the identical config, so a routine commit cannot launder a
forgotten rotation's age; it is in-memory, so after a daemon restart it
re-anchors at the first apply that sees the window (a stale alarm can be
up to one restart late, never early).

"Both configs say B" is a statement about two files. "The peer is currently
SIGNING with B" is a statement about the running system, and only the second
makes retiring the old key safe. The value tracks the **latest** verified
frame, not a high-water mark, so a peer that rolls back to the old key makes
finalize unsafe again rather than staying green.

#### Notes

- A heartbeat restart does not clear the process-lifetime `peerAuthSeen`
  signal used by the separate fabric downgrade guard (#5086). That signal is
  not required for heartbeat enforcement: a configured local key rejects
  unsigned frames immediately. A forward rotation between two real keys needs
  no restart.
- Rotation remains the **anti-replay capture-invalidation** step (below), and
  making it rolling does not change that: after step 5 the retired key no
  longer verifies anything.
- **No key id goes on the wire.** #6630 asked for one so a receiver could pick
  the key to verify against instead of trying both. Trying both is two HMACs
  over a ~52-byte frame at 5 Hz, and a wire change on the heartbeat is a
  mixed-version hazard on the one channel whose failure mode is dual-master.
  The property the id was for — "can the operator tell whether the peer has
  moved?" — is delivered by recording which accepted key last verified a peer
  frame and rendering its id above. Same answer, no new bytes on the wire.

> [!IMPORTANT]
> **Rotate the PSK after upgrading both nodes to a #6169-capable build.** This
> is a REQUIRED post-upgrade step, not a footnote. Every capture an on-link
> sniffer took before the upgrade was signed with the OLD key, so rotation is
> the only thing that retires an attacker's existing archive — no code change
> can retroactively invalidate frames they already hold. The mechanism is
> `verifyHeartbeatMAC(frame, key)`, which uses the LIVE key: after a rotation
> every pre-upgrade capture fails `macOK` and is discarded before it reaches
> any epoch logic at all.
>
> **This step is what makes the archived-frame residual acceptable.** The
> downgrade latch (`epochSeen`) is durable since #16022, so a full daemon
> restart on the surviving node no longer clears it — but do NOT read that
> as "while the genuine peer is absent nothing re-arms it". A single ARCHIVED
> epoch-bearing frame, captured while the peer still ran an epoch-capable build,
> re-arms the latch on its own against any cleared state: `highEpoch` is 0
> there, so the replay passes the absolute band, the forward bound and the
> empty ring, and arms `epochSeen`. One replay per clearing holds the
> rolled-back peer out indefinitely, as residual 5 records.
>
> That is precisely why rotation is the recovery. Rotation invalidates the
> archive AND re-scopes the durable record, so there is nothing left to
> replay and no latch left armed under the old key. Skipping it leaves the
> residual live; restarting without rotating no longer helps at all.
>
> **How to tell whether you are still exposed:** `show chassis cluster
> information` / `statistics` print `Heartbeats without epoch:` in the
> `Control link statistics:` block. If it is non-zero and still climbing after
> both nodes are upgraded, this node is still accepting epoch-less frames —
> either a node is genuinely on an older build, or someone is replaying
> captures — and the line carries an inline note saying so. Once an accepted
> epoch-bearing frame arms the latch, the inline note flips to "downgrade latch
> armed; count is historical" and the epoch-less count stops climbing.
>
> That note reports the LATCH, not current enforcement, and the wording is
> deliberate. `heartbeatAuthDecision` dual-accepts everything when no local key
> is configured, and `UpdateConfig` clears the live key without resetting
> `hbAuth` — so a cluster that added the key under `commit confirmed`, armed the
> latch, then let the confirmation time out back to an unkeyed config is left
> with the latch armed and epoch-less frames admitted anyway. An armed latch
> therefore means "this node has seen the peer emit an epoch", not "this node is
> refusing epoch-less frames right now".
>
> **The latch only enforces while a PSK is configured, so read it together with
> the `Authentication:` line** in `show chassis cluster control-plane
> statistics`. `engaged (local key configured; unauthenticated heartbeat frames rejected)`
> means the latch is being applied; `dual-accept (no control-link key
> configured)` means it is not, whatever the note says.
>
> `Epoch downgrades rejected:` is a SEPARATE signal and does **not** start
> counting when the latch arms — it stays at 0 until some later epoch-less
> frame actually arrives and is refused, which on a healthy upgraded cluster
> may never happen. Read it as "something is still sending epoch-less frames
> and being turned away" (a peer left behind, a rollback, or a replay), not as
> a confirmation that the latch is armed. The inline note is what reports the
> latch.

Rotation is also the **anti-replay capture-invalidation** step. Every capture
an on-link sniffer took BEFORE the rotation was signed under the old key, so
after a rotation none of it verifies. It does **not** retire a capture taken
after the rotation: that frame was signed with the key still in force and still
verifies (`TestRotationDoesNotRetirePostRotationCaptures_6669`). Rotation is the
recovery step for an existing archive, not a prophylactic against a new one.
The boot-epoch marker is key-derived (`HMAC(PSK, "xpf-ha-boot-epoch-v1")[:8]`),
so it changes with the key automatically — no separate rollout step. The
restart in step 3 also clears each node's in-memory epoch floor and latch; both
re-arm from the peer's next epoch-bearing heartbeat, within one heartbeat
interval.

Do **not** try to "return to dual-accept" by clearing the key first: an
unkeyed `chassis cluster` is exactly what the commit gate rejects, so that
path does not exist. Tracked as **#6630**.

### Key strength

The strict commit gate rejects a newly authored absent or whitespace-only key
(whitespace satisfies the runtime's `len(key) > 0` test but is deliberately
treated as unset by strict validation). Since #16025 it is also an entropy
floor for the signing primary: a non-empty `authentication-key` shorter than
`MinAdvisedControlLinkKeyLen` (16 characters) is rejected, because its HMAC
over known control frames is an offline dictionary oracle.

There are two current-state-proven migration exceptions, each requiring a
distinct `additional-authentication-key` of at least 16 characters. An
existing short non-empty primary may remain while the replacement is staged
only when the active config already signs with that same short primary. A
previously persisted whitespace-only primary may also remain temporarily, but
the candidate must preserve its exact raw bytes from the active config while
staging the strong replacement. The same exact-current exception passes the
earlier ordered `strict-session-auth` gate, so operators can retain that
posture throughout the repair. Neither exception can be opened by a fresh
candidate authoring the same shape. Stage the replacement on both nodes first
(rotation steps 1–2), then swap it into `authentication-key` and move the old
primary to the additional slot (steps 3–4), and finalize by deleting the
additional key (step 5). A short or byte-identical additional key does not
open either exception. On the tolerant load/sync path, a short primary still
boots with a warning, preserving the no-brick upgrade path;
`ClusterAuthKeyStrengthWarnings` continues to warn below 16 characters and
for published placeholders on both paths.

**Published placeholders (#18744).** A strict commit refuses a published
placeholder (a value containing `change-me` or `example-only`, matched without
case) that it INTRODUCES into either key leaf. The predicate is
`validateClusterAuthKeyPlaceholderStrict`.

"Introduces" is judged against the active config's accepted set, byte for byte.
A placeholder the active config already signs with or accepts keeps committing
with the warning. That keeps two things working:
- routine commits on a node already keyed with a placeholder;
- the whole rotation off it:
  - Steps 1-2 keep the placeholder as the signer while a real key is staged.
  - Steps 3-4 move the retiring placeholder to the additional slot. That
    commit passes because the active config signs with it. Every later
    commit at steps 3-4, and backing out of them, passes because the active
    config holds it as the ADDITIONAL key.
  - Step 5 drops it.

Refused:
- staging a placeholder as the additional key (rotating TO one);
- a placeholder primary the active config does not hold;
- keying an unkeyed or standalone running node with a placeholder;
- a rollback or `load override` that brings back a placeholder the active
  config has retired;
- an interactive first commit of a placeholder on a store that has never
  committed. There is no accepted set, and a placeholder let in there would
  count as pre-existing forever after.

The refusal never echoes the key or the matched marker.

Who is judged is decided by the store (`placeholderJudgedLocked`, keyed on the
store's commit history, not on whether it holds a compiled config):
- A store that has committed judges every commit and commit check.
- A store that has never committed judges every committer except the
  bootstrap import (`bootstrapFromFile`, committing as `system:bootstrap`).
  That includes a #1922 Item 1b store whose first commit was
  confirmed-rolled-back. So a reimaged node bootstrapping a placeholder conf
  still gets an active config, with the warning. The bootstrap pre-flight
  compiles as the same authority, so its device-map check still runs.
- `xpfd check-config` and the day-0 loaders are not judged; they vet what the
  bootstrap import would accept.
- The tolerant load and config-sync paths never judge. The lenient downgrade
  in the gate is only a fallback for a future tolerant caller.

Residual: after a #1960 compile-failed load (committed, but the active config
no longer compiles), the accepted set is unknown. A repair commit that
introduces a placeholder only warns.

Operational consequences:
- Inside a `commit confirmed` window that moved a node off a placeholder, a
  MANUAL early revert (`rollback 1` + `commit`) is refused, because the
  placeholder is no longer in the active set. The window's own timeout
  restore is not a strict commit and still restores it.
- A replacement (RMA) node that already holds a committed config cannot be
  keyed with the cluster's placeholder by a commit. Rotate the surviving node
  off the placeholder first, or bring the replacement up from an empty store
  through the bootstrap import.

**Upgrade note (#18744).** A node that already runs a placeholder key keeps
working: its routine commits and the rotation off the placeholder keep
committing with the existing warning.

Newly refused at commit:
- introducing a placeholder, for example `set chassis cluster
  additional-authentication-key <placeholder>`, or a `load override` of a
  reference config onto a running node;
- an interactive first commit of a placeholder on a fresh box.

Persisted and peer-synced configs, and the first-boot import, boot as before.
These checks cover the duplicate-identity beacon too: anyone who knows a weak
or published PSK can sign a beacon that passes authentication and triggers its
warn-only duplicate-node-id signal. Warnings never disclose the key.

Trimming makes the gate STRICTER than the runtime, not identical to it, and
on the tolerant path that difference is observable: a leniently-loaded
`authentication-key "   "` warns "no authentication-key configured" at boot
while the runtime treats the untrimmed three-space value as a real key, so
`show chassis cluster statistics` can report `engaged` once the peer
authenticates with the same three spaces. Pathological and pre-existing —
noted so the two surfaces are not read as contradicting each other.

### Shipped configs

`docs/ha-cluster.conf`, `docs/ha-cluster-loss.conf`,
`docs/ha-cluster-userspace.conf`, `test/incus/xpf-cluster-fw{0,1}.conf` and
`examples/deploy/ha-pair.conf` all carry a key, so the HA smoke cluster
exercises the ENFORCING branch rather than the `keyConfigured == false`
shortcut. Those values are **published in a public repository**: a config
copied from them satisfies the gate while remaining trivially forgeable by
anyone who has read the repo. They are marked `CHANGE-ME` and trip the
placeholder warning above. A commit that introduces one is refused (#18744);
only the first-boot import of one onto a never-committed store is let through.
Replace them before any real deployment. The HA lab confs
(`docs/ha-cluster-{userspace,tcp,udp}.conf`) carry the #18732 render token
instead of a key. `TestNoTrackedFileCarriesARealClusterKey18744`
(`pkg/config`) fails if any tracked `.conf`, `.set` or `.md` gains a chassis
cluster key of 16 or more characters that is neither a placeholder nor that
token. The generated `docs/issues/*-history.md` mirrors are exempt.
`TestShippedClusterConfigsAreKeyed_6611` / `...UseOneKeyPerCluster_6611`
(`pkg/config`) lock the keyed and one-key-per-cluster properties;
`TestBootstrapFromFileRejectsUnkeyedCluster_6611` (`pkg/daemon`) and
`TestCheckTextRejectsUnkeyedCluster_6611` (`pkg/configstore`) pin the two
unattended strict paths.

The `authentication-key` leaf is `config.Secret`-typed and is redacted in the
ordinary show/log/JSON render paths (`ast_redact.go`), so it is not exposed to
routine operator output or diagnostics. That is not an absolute guarantee: a
sufficiently privileged CLI class can still render cleartext configuration.
Keep the authoritative copy in your own secret store.

Config sync used to transmit it in the clear as well (#6629). It no longer
does against a peer of the same vintage — see below — but the qualifier
matters.

### Config sync and the PSK (#6629)

Config sync ships the ACTIVE TREE rendered unredacted, so the PSK travelled
inside a `syncMsgConfig` payload, on the link it authenticates, at the one
moment that link is guaranteed unauthenticated: session-sync auth is fixed per
connection at handshake time, and committing a key does not restart cluster
comms, so the carrying connection is by construction one handshaked while both
ends were unkeyed. A passive observer learned the key as it was introduced and
could forge every subsequent HMAC on the link. The rollout defeated itself on
first use.

The payload is now sealed under a key derived from a fresh ephemeral X25519
exchange performed on every connection (`syncMsgConfigKeyExchange` /
`syncMsgConfigEncrypted`; mechanism and wire format in
`docs/session-sync-architecture.md` -> "Config-Payload Confidentiality").

Read the scope literally:

- It defeats a PASSIVE observer, including one holding a full historical
  capture — the keypair is per connection, so there is forward secrecy across
  reconnects.
- It does NOT defeat an ACTIVE man-in-the-middle. The exchange on an unkeyed
  link is unauthenticated because there is nothing yet to authenticate it
  with. An active attacker on an unkeyed control segment can already drive
  election, call the allowlisted fabric RPCs and inject sessions — that is the
  argument for keying at all — so nothing new is conceded, but do not read
  this as a confidential channel.
- Against a peer that predates #6629 the push falls back to CLEARTEXT, with a
  warning. During a mixed-version window the old behaviour applies in full.
- On an AUTHENTICATED (Noise-keyed) connection there is no cleartext
  fallback at all (#15041): the config key is derived from the handshake
  secret, so suppressing the ephemeral key-exchange frames cannot force
  a cleartext push. The cleartext fallback below applies only to
  unauthenticated (legacy/unkeyed) connections.
- This build latches an alarm and increments its sender counter after a
  successful cleartext send; it also latches and increments a receiver
  counter on a legacy cleartext receive. The counters are visible in `show
  chassis cluster status` and `show chassis cluster information`, and in the
  `Config cleartext` row of `show chassis cluster statistics` and `show chassis
  cluster data-plane statistics`. They remain visible for the daemon's
  lifetime, including after the peer upgrades or the link reconnects. Resolve
  the encryption fallback and, if a control-link PSK is configured, rotate it
  afterwards, because a capture taken while the alarm was active still verifies.
- **A capture taken before the upgrade is not retired by the upgrade.** Rotate
  the PSK after both nodes are on a #6629-capable build, for the same reason
  the #6169 note above gives: no code change invalidates frames an attacker
  already holds.

### The three-way incompatibility (#6628 / #6629 / #6630)

Three shipped positions cannot all hold, and every fix in this area has to
declare which one it moves:

1. **#6629**: the PSK must not cross the control link in cleartext.
2. **`TestAuthKeyChangeDoesNotRestartClusterComms_5078`** pins the exact
   opposite of #6628's fix, and its failure message states the reason —
   "committing it would restart cluster comms and drop the very connection
   that must carry the key to the read-only secondary."
3. **The session-sync rollout guidance**: an RG0 secondary whose
   read-only gate is armed returns `ErrClusterReadOnly` from
   `EnterConfigureSession`, so config-sync is that node's ONLY writer. In-band
   carriage of the PSK is not incidental — it is the documented live-keying
   procedure.

Consequences to hold on to:

- **#6628 landed alone bricks the live-keying rollout.** The instant the
  primary commits the key the connection drops, re-handshakes, and the
  connection-setup Noise handshake rejects the still-unkeyed secondary — which
  can then never be keyed at all, because it is read-only. A self-inflicted
  permanent partition.
- **The eventual posture** remains that the PSK becomes provisioning-time
  node-local state that config-sync neither carries nor overwrites (the
  per-node day-0 config drive already provisions `xpf.conf` alongside
  `node-id`, and `sync_auth.go` already recommends "keying at provisioning,
  before either node seats as secondary"). #16016 is bounded containment:
  within its 72-hour grace, live first-key config-sync remains supported; after
  expiry, an operator must key locally. It does not implement the node-local
  end state or invert #5078's pin. That pin is inverted only AS PART OF the
  eventual change, never on its own.
- **#6630's rotation is then FORCED, not preferred.** With no in-band
  coordination channel left, accepting the previous key for a bounded overlap
  window is the only rotation that keeps heartbeat liveness.
- Payload encryption (#6629, above) deliberately does NOT untie this knot. It
  closes the disclosure without touching carriage, so the three can be
  resolved as one design later rather than under time pressure.

## Persistent-NAT idle-lease sync (#8121)

`QueuePersistentNatLeaseBatch` exports one sender-origin/generation snapshot in
size-bounded frames. The record layout is selected per lease, not per export:
type 41 (`syncMsgPersistentNatLeaseGeneration`) carries non-deterministic leases
without mint provenance, and type 43 (`syncMsgPersistentNatLeaseDeterministic`)
carries deterministic leases without provenance. Types 50 and 51 are their
provenance-bearing successors, carrying the mint-from-zone field needed to
restore non-zone inbound admission (#16877).

Types 50/51 are sent only after the peer advertises
`capFlag2PersistentNatLeaseProvenance` in the second capability byte. An
unlearned or older peer continues receiving 41/43, so it does not lose ordinary
lease refreshes when it cannot decode the new records. New receivers continue
to decode 41/43 with absent provenance during rolling upgrades.

A mixed batch is sent in layout groups; every frame repeats the same origin
and clear generation and has its own increasing full-set sequence. The receiver
applies a newer generation as a clear barrier, then adds records from later
frames of that generation. This split preserves the rolling-upgrade path for a
peer that supports #11486 but predates #14638: it can still decode dynamic
leases from type 41 and ignores the unknown deterministic type 43.
Deterministic idle leases are unavailable to that peer until it upgrades. A
peer older than #11486 cannot read type 41, and new receivers continue to ignore
its generation-less lease messages rather than bypassing the durable replay
floor. Empty or wholly unencodable batches still send one generation barrier
frame; dropped records remain counted.

## IPsec SA sync

Active IKE/child-SA connection names ride the session-sync channel so the
standby can re-initiate the primary's tunnels on takeover:

- **Send** — `syncIPsecSAPeriodic` (`pkg/daemon/daemon_ha.go`) runs on any node
  primary for ANY redundancy group and, every 30s, reads the active set from
  `ipsec.ActiveConnectionNames()` (live `swanctl --list-sas`) and advertises it
  via `SessionSync.QueueIPsecSA` (wire type `syncMsgIPsecSA`,
  `encode/decodeIPsecSAPayload`). The gate is `ipsecSAAdvertiseEligible`.
- **Hold** — the standby stores the peer's set wholesale in `peerIPsecSAs`
  (`sync_conn.go` overwrites, not merges), readable via `PeerIPsecSAs()`.
- **Full-set ordering (#5706)** — because the set is REPLACED wholesale and both
  fabric `receiveLoop`s run concurrently, a full-set reordered across the
  redundant streams could overwrite a newer set with an older one. Each push now
  carries a trailing `(incarnation, seq)` (`appendIPsecFullSetSeq`, which inserts
  a `\n` delimiter before the trailer so an old newline-decoder never fuses the
  trailer onto the last SA name); the receiver admits only a strictly-newer pair
  per stream (`ipsecRecvSeq`, a `fullSetSeqGuard`), strips the delimiter
  (`stripIPsecFullSetDelim`), and drops a stale reorder (`IPsecSAStaleIgnored`).
  The guard is reset on a peer bulk re-prime (`resetRecvGen`) so an OS-rebooted
  peer's fresh set (lower monotonic incarnation) is re-accepted. Every full-set
  guard is reset from ONE list, `fullSetGuardsLocked` (#9634). The IPsec and
  DHCP resets used to be written out one by one, and #8121's
  `persistentNatLeaseRecvSeq` never got one, so a rebooted peer's persistent-NAT
  lease sets were dropped as stale until its epoch passed the old one. A
  reflection cell now enumerates every `fullSetSeqGuard` field and requires it
  to be reset. A legacy peer
  sends no trailer → `(0,0)` → accept-always (mixed-version compat). See
  `docs/sync-protocol.md` "Full-set state-sync ordering (#5706)".
- **Re-initiate on takeover** — `reinitiateIPsecSAs` reads `PeerIPsecSAs()`,
  narrows it with `ipsecSAsToReinitiate`, and `InitiateConnection`s what remains.
  It runs on BOTH takeover edges: `applyRG0OwnershipTransition` for RG0 and
  `applyRethServicesForRG` for a data RG.
- **Per-redundancy-group attribution (#9139)** — both halves above were
  hardcoded to RG0, and active/active is a supported configuration
  (`docs/active-active-new-connections.md`; `make test-active-active`). In the
  asymmetric case — RG0 primary node 0, RG1 primary node 1, IPsec anchored on an
  RG1 reth — NEITHER half ran:
  - node 1 holds the SAs and short-circuited on `IsLocalPrimary(0)`, so it never
    advertised;
  - node 0 advertised its OWN set, which is empty, and `ipsecSASyncAdvertise`
    suppresses a steady-empty set — nothing on the wire either way;
  - node 1 dies, node 0 takes RG1, and there is NO RG0 transition (node 0 was
    already RG0 primary), so `reinitiateIPsecSAs` never fired.

  charon does not cover for an HA takeover: `pkg/ipsec/policy.go` emits
  `start_action = start` only for `establish-tunnels immediately`; the
  unset Junos default renders `trap` (#14592), which waits for outbound
  traffic the new owner may not trigger. This is the shape #3764 already
  fixed once for the ip-monitoring overlay in `daemon_ipmon.go`.

  Attribution is evaluated at INITIATE time, not advertise time: a node
  advertises its whole active set, and the RECEIVER asks whether it owns the
  redundancy group that owns each connection's `external-interface`
  (`ipsecConnRedundancyGroup` -> gateway -> reth ->
  `redundant-ether-options redundancy-group`). That is a local question with a
  local answer and needs no new wire field. Widening the advertise gate ALONE
  would be wrong: `reinitiateIPsecSAs` initiates the peer's whole set, so on a
  per-RG failover where the peer is still ALIVE and still owns another RG, the
  taking node would raise a second IKE SA to the same remote from a different
  local address. Trading a missed re-initiation for a duplicate one is not a fix.

  **RG0 need not be DECLARED.** `Manager.UpdateConfig` creates a group only for
  an RG the config declares, so `IsLocalPrimary(0)` is permanently FALSE on a
  config carrying only `redundancy-group 1`. An unanchored connection (a gateway
  on a plain physical port) therefore resolves through `LocalGroupPrimary(0)`
  (#8640, which distinguishes "not primary" from "no such group") and falls back
  to "primary for anything" only when RG0 is absent. Where RG0 IS declared the
  narrower answer is the honest one: a node taking only a data RG while the peer
  keeps RG0 must not initiate a tunnel bound to an interface the peer still
  holds.

  **The advertised names are SA names, normally CHILD SA names, not VPN names
  (#9511).** `ActiveConnectionNames` publishes what `swanctl --list-sas` reports:
  the child SA name for a connection with children, and the IKE connection name only
  for an IKE SA with no child yet. A VPN with `traffic-selector` entries renders
  one child `<vpn>-<selector>` per selector and no child named `<vpn>`. The
  attribution lookup originally matched VPN names only, so every multi-selector VPN
  fell to RG 0. A node taking the VPN's RG while the peer kept RG0 therefore SKIPPED
  it (the #9139 blackhole, still live for those VPNs), and a node taking RG0 while
  the peer kept the VPN's RG INITIATED it (a duplicate IKE SA).

  `ipsecSAsToReinitiate` now attributes through `ipsec.BuildSANameIndex`, cached per
  attribution config (`cachedIPsecSANameIndex`) so a takeover wave does not re-render
  every VPN once per RG. The index maps each name to the VPNs whose render produces
  it. It decides eligibility per VPN from the whole-config render's membership
  set: skipped VPNs contribute nothing; on a whole-config hard render error it
  falls back to the pre-fold per-VPN rule, keeping a failed VPN's names as
  candidates and dropping cleanly-skipped ones (restored in the #15989 fold);
  and it expands selectors with the renderer's own code rather than parsing
  the name.
  `ipsecConnRedundancyGroups` walks every candidate VPN to its reth.

  The wire is deliberately unchanged. The same name is what `InitiateConnection`
  hands to `swanctl --initiate --child`, and publishing the VPN name instead would
  break the initiate for exactly these VPNs (#9075, GEMINI-050-072). One limitation
  remains: an IKE-only row's connection name cannot be initiated with `--child` for
  a multi-selector VPN.

  **Attribution follows the generation strongSwan has LOADED, not the promoted
  config.** A commit is promoted before its IPsec apply. A failed render or reload
  leaves the previous swanctl generation loaded, so attributing from the promoted
  config would describe tunnels charon is not running. That is how master behaves.
  With a promoted-config index, this change was measured WORSE than master in one
  reachable state: a deleted collision candidate plus a failed apply, on a node
  holding only RG1 (docs/log/9511.md walks both scenarios). `applyIPsecTracked`
  wraps both IPsec apply sites (commit and lease-change rebind, both under applySem).
  It records the config as `ipsecLoadedCfg` from inside the apply, through
  `ipsec.Manager.ApplyGeneration`'s `Loaded` hook: right after the loaded set is promoted and BEFORE
  departed SAs are torn down. Two reasons. `Apply`'s error cannot say "loaded",
  because teardown debt (#6542) is returned after a successful reload. And the
  teardown can take tens of seconds, during which re-initiation (not under applySem)
  would otherwise attribute against the previous generation.
  `ipsecAttributionConfig` resolves, in order: the loaded config (the record); with no
  record, the generation charon itself reports loaded (the generation marker below,
  #9641); otherwise the promoted config. A name the loaded
  generation does not render is ROUTINE, because the peer may have loaded a newer
  generation first. It keeps the pre-#9511 lookup and the RG 0 default rather than
  being treated as an anomaly.

  **Failed-reload window (#9511, closed on disk by #10712).** The recorded loaded config
  is CLEARED the moment the on-disk swanctl config changes, before the reload
  (`ApplyHooks.Written`), and set again only when strongSwan loads it
  (`ApplyHooks.Loaded`). If the reload fails, charon keeps the previous generation and
  the apply restores the previous config file before returning; a later service start
  or reload therefore cannot load the rejected candidate. The record remains cleared,
  so attribution in the brief write/reload/restore window no longer trusts it. A render
  or write failure leaves the disk unchanged and keeps the record.

  **Charon's own generation marker (#9641).** Every swanctl file xpf writes ends with an
  inert, unreferenced pool `xpf-gen-<digest>` naming the configstore digest of the active
  config being applied (`ipsec.Manager.ApplyGeneration`, `configstore.ActiveDigestFor`;
  `unknown` for any other config). With no record, a re-initiation pass asks charon. That
  covers an xpfd restart whose boot IPsec apply failed, where charon still runs the
  previous process's generation, and the failed-reload window above. The pass reads the
  marker with `swanctl --list-pools --raw`, turns the digest back into a config with
  `configstore.RetainedGeneration` (the active tree or the rollback history, which is
  reloaded from disk at boot), and VALIDATES it with `swanctl --list-conns --raw`.
  `--load-all` is not a transaction, so the marker is identity only. It is used only when
  charon's loaded connections equal what that generation renders, children and
  local/remote addresses included (`ipsec.ExpectedLoadedConns`, with local addresses
  replayed from configuration alone). The marker overrides the promoted config only when
  two further conditions hold:
  - charon's loaded connections are provably NOT what the promoted config renders.
    Connections that render identically carry no generation: an RG move that keeps an
    explicit local address changes only the interface config, which the apply's earlier
    steps took from the promoted config;
  - no IPsec apply was running when the pass started, or started or finished during it
    (`ipsecApplyActive` and `ipsecApplySeq` bracket `applyIPsecTracked`). After an
    overlap, the pass re-reads the record.

  A generation resolves first from the one this process last loaded and the last few it
  wrote (a commit-confirmed rollback drops the rolled-back tree from the store, and failed
  writes must not evict what charon still runs), then from the store's retained trees,
  which are recompiled after Load's retired-syntax rewrite. Every other outcome
  keeps the promoted config, the pre-#9641 answer: charon unreachable, no marker (a file
  from an older xpf), an unknown or unretained generation, a promoted config or
  generation whose local addresses came from the kernel or DNS, or a mismatch. The record
  is consulted first because it is exact whenever it is set, and asking costs two
  swanctl calls. A generation resolved from history is compiled once per marker
  (`retainedIPsecGeneration`), and the outcome is logged only when it changes.
  **Residuals:**
  1. An IPsec apply that starts after the pass and completes before its initiate calls
     changes charon under an answer already given. Attribution before #9641 has the same
     window.
  2. Identical connections across two generations that are not the promoted one. An
     interrupted load updates only the marker to C1, over connections loaded from C0
     that render identically. A promoted C2 then re-maps that VPN to another RG while
     rendering it identically, changes another connection, and fails its reload
     completely. The VPN follows C1's RG, not the applied C2's. Closing it means
     choosing the RG source per VPN rather than per generation.

  **A name whose candidates span several groups is initiated only by a node owning
  every one of them, and a declared RG0 for an unanchored candidate.** For example,
  VPN `blue` with selector `red` and VPN `blue-red` both render `blue-red`, and
  nothing in the name says which one the peer reported. Initiating on a subset would
  trade a missed re-initiation for a duplicate SA on a coin flip. The undeclared-RG0
  "primary for anything" fallback is not exclusive ownership, so it is refused for
  such names and kept for unique ones. Collisions are logged at Warn once per active
  config. A name no loaded VPN renders falls back to the pre-#9511 lookup by VPN
  name, then to RG 0. If #9624 adds a commit-time rejection of such collisions, this
  rule becomes the path for configs that arrive through tolerant load or peer sync.
- **Empty-set / tunnel-down handling (#4385)** — a NON-EMPTY set is advertised
  every tick (a heartbeat re-push — the only mechanism that seeds a freshly
  reconnected/restarted standby, so it must keep pushing even when unchanged).
  An EMPTY set is advertised exactly ONCE, on the drop-to-zero transition from a
  previously non-empty set — a tunnel was administratively downed or all its SAs
  were torn down — so the standby CLEARS its stale `peerIPsecSAs` instead of
  resurrecting the tunnel on takeover. A steady empty set, INCLUDING a node that
  never brought an SA up, is never advertised (no empty-heartbeat churn; the
  standby's default set is already empty). The decision is
  `ipsecSASyncAdvertise` (goroutine-local `lastFP` fingerprint, empty string =
  last advertised set was empty / nothing advertised yet). Before #4385 the push
  was guarded by `if len(names) > 0`, so a drop-to-zero was never advertised and
  the standby resurrected the downed tunnel on failover. Mirrors the DHCP
  `maybePushFamily` change-detect precedent below.
- **Reconnect robustness (#4385)** — the one-shot empty push must survive a
  disconnect gap, so two guards back it:
  - **Confirmed-send retry.** `QueueIPsecSA` returns whether the frame reached an
    ACTIVE conn; `ipsecSANextFP` advances `lastFP` ONLY on a confirmed send. An
    empty advertisement that no-ops on a nil/dropped conn (a drop-to-zero landing
    during a reconnect gap) leaves `lastFP` non-empty, so it RETRIES next tick
    instead of being silently marked sent — without this, `lastFP` would advance
    to empty and the empty would never be re-advertised, stranding the standby's
    stale set.
  - **Peer-connect re-advertise.** `OnPeerConnected` nudges `ipsecSANudgeCh`
    (`nudgeIPsecSASync`), and `syncIPsecSAPeriodic` handles it with a FORCED
    advertise (`advertiseIPsecSAOnce(force=true)` -> `ipsecSASyncAdvertise` force
    branch) of the current set, empty or not. A reconnected standby that missed
    the one-shot empty, or a same-process standby that retained its peer set
    across a blip, converges immediately (empty -> clears; non-empty ->
    re-seeds) rather than waiting up to the 30s tick. Mirrors the DHCP
    peer-connect `nudgeDHCPLeaseSync` (#2239 Q7).

  Note: `peerIPsecSAs` is deliberately NOT cleared on disconnect — a real
  primary death (the standby never reconnects) must leave the last-known set in
  place for `reinitiateIPsecSAs` to re-initiate on takeover. Convergence to an
  empty/updated set is driven by the primary re-advertising, not by the standby
  self-clearing.
- **Chunked over-bound sets (#16758)** — `decodeIPsecSAPayload` refuses any
  legacy frame over `maxIPsecSANames` (4096) names (#9061), and
  `QueueIPsecSA` used to emit the whole live set as one such frame, so a
  primary with more than 4096 active child SAs had every advertise refused
  whole and the standby kept its frozen prior set for takeover. Now a set
  over the bound is split across additive `syncMsgIPsecSAChunk = 49`
  frames (`sync_ipsec_chunk_16758.go`, the #15160 precedent): each chunk
  payload is `{generation u64, index u32, total u32, totalNames u32}` plus
  the newline-joined names for that chunk (at most 4096), every chunk
  carries its own increasing full-set seq, and the receiver assembles by
  `(incarnation, generation)` under `ipsecApplyMu`, committing atomically
  only when every chunk has arrived — an unclosed or inconsistent
  generation never commits and the prior set is retained; a committed
  legacy set discards pending assemblies. Sets at or under the bound keep
  the exact legacy `syncMsgIPsecSA` shape, and a pre-#16758 peer ignores
  the unknown chunk type, so a mixed pair loses only over-bound pushes
  until both sides upgrade. The sender latches `IPsecSAOversizeAlarmLatched`,
  counts `IPsecSAOverCapSets`, and warns on the primary; it refuses
  (counted via `IPsecSAMalformedIgnored`) a set containing a name over
  `maxIPsecSANameLen` or a total over `ipsecChunkMaxTotalNames` (1<<20)
  before any frame is written. The receiver counts every malformed legacy
  or chunk refusal in `IPsecSAMalformedIgnored` (rendered in cluster
  status when nonzero). Cells: `ipsec_sa_chunk_16758_test.go`.

## DHCP-server lease sync (#2239)

### Peer-fence acknowledgement (#7147)

`peer-fencing disable-rg-confirmed` gates takeover on a peer-confirmed fence.
The mechanism lives in `sync_fence_ack_7147.go` (wire + waiter) and
`fence_confirm_7147.go` (policy); `docs/ha-failover-status.md` carries the
operator-facing table.

No fencing is configured by default. Both the default and `disable-rg` leave
dual-primary ownership possible; `disable-rg-confirmed` only waits for a
point-in-time dataplane-suppression acknowledgement and also does not demote
the peer or release its VIPs. `FormatStatus` and `FormatInformation` mark an
unconfirmed peer-loss decision as degraded. While the peer is not alive, each
such decision, including a never-seen cold-start decision, raises
`ALARM: dual-primary risk` in the status views, CRITICAL in local and gRPC
`show system alarms`, and one `slog.Warn`. The alarm records an unconfirmed
fencing/peer-loss decision, not proof that local ownership changed: readiness
may keep a cold-start RG secondary while the alarm is active. Not hearing from
a peer does not prove it absent; both nodes can miss their initial heartbeats
during simultaneous startup. A live peer aborting an unsuccessful fence wait
stays silent in the active alarm list. A returning peer heartbeat clears the
alarm. This remains diagnostic and does not change election behavior.

- **Wire** — one additive message type `syncMsgFenceAck = 35` carries
  `{seq u64, status u8, rgs_fenced u16, rgs_total u16}` LE. `syncMsgFence`
  gains an optional 8-byte sequence; seq 0 is RESERVED and means "no ack
  requested", which is what a pre-#7147 sender's empty payload decodes to. A
  capability bit rides the trailing byte of `syncMsgPeerCapabilities` (#6650),
  which is why `sendCapabilities` is now unconditional — see its comment.
  No `SessionSyncWireVersion` / `CurrentHAProtocolVersion` bump, for the same
  reason as #2239 and #6650 below: `MinCompatHAProtocolVersion ==
  CurrentHAProtocolVersion`, so the accepted window is a single point and a
  bump would make `GateProtocolCompat` refuse the rolling upgrade.
- **The ack means peer-CONFIRMED, not received.** It is written only after the
  receiver's `fenceAllRedundancyGroups` returns, and reports what that
  achieved. The decoder REFUSES a short frame rather than zero-filling it:
  status 0 is `FenceAckOK`, so a lenient decode would turn fabric corruption
  into a fabricated confirmation.
- **It always fails open and reports the outcome.** No connection, no
  capability, write error, timeout, or a negative ack all proceed with the
  takeover, each recorded to `EventFence` with its reason. `SendFenceAwait`
  returns immediately when there is no active connection, so the ordinary
  dead-peer takeover pays nothing. Any takeover without confirmation is also
  marked degraded in both status views; the default and best-effort modes are
  necessarily unconfirmed.
- **The first election after peer loss is the one after the fence (#9640).**
  `handlePeerTimeout` clears a manual failover with `manualFailoverRestoreWeightLocked`
  (the non-electing helper `electRG` already uses), not `recalcWeight`. `recalcWeight` elects, and with `peerAlive` already false it promoted
  every group BEFORE `awaitPeerFenceLocked`. The single `electSingleNode` after the fence
  elects them now. Under `disable-rg` and no fencing that election still precedes any
  fence, so their events and end state are unchanged.
  - `TestManualFailoverAtPeerTimeoutElectsOnlyAfterTheConfirmedFence9640` and its
    two-group sibling pin the ordering.
  - `TestPeerLossWithManualFailoverKeepsTodaysOutcome9640` pins the other policies to
    master's measured events.
- **An aborted confirmed fence restores the operator intent cleared before the wait (#15211 A22-01).**
  `handlePeerTimeout` clears `ManualFailover` (+weight/state), the peer
  transfer-out override (+snapshot) and aborted-request markers before
  `awaitPeerFenceLocked`. When the fence aborts (#14158: heartbeat during
  the wait, fence unconfirmed) those clears are restored from a pre-wait
  snapshot, the override is re-applied to the rebuilt peer view, and the
  peer-aware election re-runs — the peer is alive and never fenced, so the
  operator's transfer-out must survive. A takeover that proceeds
  (confirmed, or fail-open with no heartbeat) keeps the clears.
  `TestFenceAbortRestoresOperatorIntent15211` (both preempt values) pins
  the restore; the confirmed/fail-open controls pin the clears. The
  snapshot/restore is the shared `operatorHoldSnapshot` pair in
  `failover.go` (#17117): an operator `ResetFailover` landing in the
  unlocked fence wait bumps `failoverGen` and the restore abandons, so
  the reset is honoured instead of silently undone.
  `TestFenceAbortResetDuringFenceWaitIsHonoured17117` pins that cell.
- **A never-seen takeover is marked UNCONFIRMED (#15211 A22-02, #16024).**
  `handlePeerNeverSeen` cannot fence a peer that was never seen under any
  policy, so it marks the single-node takeover
  `peer never seen; no fence possible` via `markFenceUnconfirmedLocked`
  (#10701 rendering) before `electSingleNode`.
  `TestNeverSeenTakeoverMarkedDegraded15211` pins all three policies;
  sync-fresh suppression takes no takeover and marks nothing.
- **A CONFIRMED ack proves dataplane suppression, not relinquishment (#9120).**
  `fenceAllRedundancyGroups` drives `rg_active=false` and re-arms the RG state
  machine. It does not release VIPs (the peer keeps answering ARP/ND and keeps
  winning the VRRP election — a confirmed fence makes it a BLACKHOLE, not a
  node that handed the addresses over), does not clear `clusterPri`, and does
  not hold: `desired = clusterPri || allVrrpMaster` is computed from two
  untouched inputs, so the next `reconcileRGState` pass re-drives
  `rg_active=true`. The suppression is bounded by ONE RECONCILE INTERVAL. The
  gate's real product is ORDERING the local takeover behind that suppression.
  `sync_fence_ack_7147.go` carries the long form; the pinning cell is
  `TestFenceAckProvesDataplaneSuppressionOnly9120`, which is the counterpart of
  #6530's `TestFenceRearmsReconcileRetry`, not its inversion.
- **It does not exclude dual-primary ownership.** The residual is a partition
  where the peer's heartbeat is lost while the dataplane/sync paths remain
  live. A confirmed acknowledgement means only that `rg_active=false` was
  applied at one instant; it does not release VIPs, clear `clusterPri`, or
  prevent the next reconcile from restoring forwarding. The election-after-ack
  ordering reduces one forwarding window but is not a mutual-exclusion
  guarantee. Every fail-open is explicitly marked degraded, rather than being
  rendered as a confirmed takeover.

DHCP-server (Kea) leases ride the SAME session-sync channel and follow the
IPsec-SA-sync precedent (`QueueIPsecSA` / `peerIPsecSAs` /
`reinitiateIPsecSAs`), not the Kea native HA hook and not a shared DB. The
mechanism (PATH C of `docs/research/2239-dhcp-ha-lease-sync/plan.md`):

- **Wire** — two additive message types `syncMsgDHCPLeaseV4 = 25` /
  `syncMsgDHCPLeaseV6 = 26` carry a full-set push of the active leases the
  sender serves for a family. `encode/decodeDHCPLeasePayload` (`sync_protocol.go`)
  frame a 4-byte count + length-prefixed, length-GATED per-lease records
  (the #2170 trailing-field discipline: a newer peer's extra fields are
  ignored, a legacy/truncated record zero-fills absent fields, a
  short stream stops at the last complete record). The types are above the
  legacy set so a peer that predates the feature hits the `default` receive
  case and ignores them — no `CurrentHAProtocolVersion` bump (the change is
  additive AND config-knob-gated, so bumping would falsely block session sync
  across a mixed-base pair). Each per-lease string field (address, hwaddr,
  clientid, DUID, leasetype, hostname) is `uint16`-length-prefixed, so the
  writer FAILS CLOSED on a field longer than 65535 bytes: `putLeaseString` /
  `encodeOneLease` return an error rather than let `uint16(len)` silently narrow
  and misframe the peer's decode, and `encodeDHCPLeasePayload` DROPS that one
  lease (with a warning; the count stays consistent) so the surviving leases
  still round-trip — a >64 KiB field is defensive-only, real DHCP identifiers
  are far below it (#4892). The wire format is unchanged; the decoder
  (`getLeaseString`) is untouched — the writer just never emits an oversized
  field.
- **Decode bound (#9507)** — the receiver VALIDATES BEFORE IT ALLOCATES.
  - **Why.** A frame is unauthenticated when the cluster has no key, and the old
    decoder preallocated the wire count, clamped only to `len/4`. It also accepted
    zero-length records, so 4 wire bytes bought a retained 168-byte lease: 42x the
    frame, about 672 MiB per family at the 16 MiB cap.
  - **Pass 1, with no allocation.** `decodeDHCPLeasePayload` walks every record the
    count names. It refuses the frame (`nil, false`, so the full-set REPLACE is
    suppressed and the standby keeps its set) on any of:
    - a count above `len/4`;
    - a record shorter than `minDHCPLeaseRecordLen` = 36, the #2239 layout with a
      one-byte address;
    - a cut record;
    - an empty or record-overrunning address.
  - **Pass 2** allocates exactly the validated records.
  - **#7175 unchanged.** An over-declared count on whole records still decodes, and
    a cut record still refuses the set.
  - **The bound.** A retained lease costs at least 40 wire bytes, so lease structs
    are at most about 4.2x the frame (plus its string bytes), and an impossible frame
    allocates nothing. `dhcp_lease_decode_bound_9507_test.go` pins it, including a
    full-frame legitimate set that must still decode completely.
- **Semantic lease validation (#10893)** — after framing decode, the receiver
  rejects rows with a wrong family, an unparseable/non-servable address scope,
  or an IA_PD prefix length outside 1..128. Valid rows have `ValidLife`,
  `Remaining`, and `PreferredRemaining` clamped to five years (with
  preferred<=remaining preserved); an invalid row is dropped without losing
  valid siblings, while an all-invalid nonempty set retains the prior held set.
  The same sanitizer runs again at socket seed and both memfile writers, so
  callers outside the wire receive path cannot bypass the boundary.

- **Full-set ordering (#5706)** — like IPsec SA sync, each v4/v6 lease push is a
  wholesale REPLACE, so a reorder across the two concurrent fabric `receiveLoop`s
  could regress the held set. `QueueDHCPLeases` appends a per-family
  `(incarnation, seq)` trailer (`appendFullSetSeq`, INDEPENDENT `dhcpV4SeqCounter`
  / `dhcpV6SeqCounter`), and the receiver admits only a strictly-newer pair per
  family (`dhcpV4RecvSeq` / `dhcpV6RecvSeq`), dropping a stale reorder
  (`DHCPLeasesStaleIgnored`). An OLD receiver reads exactly its record count and
  IGNORES the trailer (clean backward compat); a legacy sender's `(0,0)` is
  accept-always. See `docs/sync-protocol.md` "Full-set state-sync ordering
  (#5706)".
- **Authority and takeover scope (#10170)** — authority-bearing pushes append
  an explicit snapshot generation plus canonical pool CIDR/RG scope records,
  including `Served` and per-family successful Kea `Applied` proof. Receipt is
  stored even for a valid zero-lease full set, distinct from never receiving a
  frame. The receiver validates generations, family/CIDR/RG metadata, reserved
  flags, and duplicate scopes before storing it. Pre-start memfile seeding and
  post-start `lease{4,6}-add` use the same filter: only exact CIDR+RG
  matched scopes in an unambiguous emission participate, and within those,
  rows for scopes not currently served are excluded while served, unknown,
  and unmatched rows are kept. Omitted, mixed, moved, malformed, or
  unproven scopes retain the conservative whole-union behavior.
- **Chunked over-cap sets (#15160, B03-01)** — the receive loop refuses any
  frame over `maxSyncPayload` (16 MiB) by returning, which tears down the
  whole session-sync connection, so no sender may emit one. When a family's
  encoded set (authority trailer + full-set trailer included) exceeds the
  cap, `queueDHCPLeaseSnapshot` splits the lease records across additive
  chunk types `syncMsgDHCPLeaseV4Chunk = 45` / `syncMsgDHCPLeaseV6Chunk = 46`
  (`sync_dhcp_chunk_15160.go`, the #14607 persistent-NAT precedent). Each
  chunk payload is `{generation u64, index u32, total u32, totalLeases u32}`
  plus a standard count-prefixed lease body; `generation` is the set's first
  full-set sequence, every chunk carries its own increasing seq, and the
  #10170 authority trailer rides the last chunk only. The receiver admits
  chunks in seq order, assembles by `(incarnation, generation)` under
  `dhcpApplyMu`, and commits the concatenated set atomically (held-set
  store + high-water + callback) only when every chunk has arrived — an
  unclosed or inconsistent generation never commits and the prior set is
  retained (the #7175 posture); a committed legacy set discards pending
  assemblies. Sets that fit one frame keep the exact legacy
  `syncMsgDHCPLeaseV4/V6` shape, and a pre-#15160 peer ignores the unknown
  chunk types, so a mixed pair loses only over-cap lease pushes (never the
  connection) until both sides upgrade. A lease whose single record cannot
  fit any frame is dropped and counted via `MalformedRecordsDropped`, never
  emitted over-cap. Cells: `dhcp_lease_chunk_15160_test.go`. The header's
  `totalLeases` is bounded to `[1, 1<<20]` exactly like `total` (#16036):
  previously it was only `!=0`-checked, so one chunk announcing
  `totalLeases=0xFFFFFFFF` sized the completion
  `make([]SyncLease, 0, totalLeases)` before the count check refused the
  set; `addChunk` also refuses `received > totalLeases` before that
  allocation. The sender enforces the same cap (`kept >
  dhcpChunkMaxTotalLeases` refuses before any frame is written, counted
  via `MalformedRecordsDropped`), so a conforming sender never announces
  a total a new receiver must refuse. Cells:
  `dhcp_chunk_totalleases_16036_test.go`.
- **Clock invariant** — each lease carries REMAINING LIFETIME, never an
  absolute wall-clock expiry (the channel only syncs a MONOTONIC offset). The
  promoting node re-anchors to its LOCAL clock at seed (`expire = now + remaining`),
  so peer wall-clock skew can never mis-age a synced lease — the structural
  fix for the <60s hazard the Kea native HA hook inherits.
- **Send** — `SessionSync.QueueDHCPLeases(family, leases)` (`sync.go`), driven
  by the RG-MASTER push loop in `pkg/daemon/daemon_dhcp_lease_sync.go`
  (`syncDHCPLeasesPeriodic`): a 30s full-set heartbeat (so a restarted standby
  is never empty) + a 2s on-grant change-detect (push only when the set
  changed, bounding the duplicate-allocation window). Fail-open: a send error
  is logged + counted, never blocks lease granting.
- **Hold** — the BACKUP stores the peer's set in `peerDHCPLeases{4,6}` (the
  `peerIPsecSAs` precedent), accessible via `PeerDHCPLeases{4,6}()`. Its Kea
  stays STOPPED (`clearRethServicesForRG` is UNCHANGED) — VRRP/RG remains the
  sole who-serves arbiter.
- **Seed on takeover** — `pkg/daemon` pre-seeds the held leases into the Kea
  memfile BEFORE Kea start (fully closes the dup-alloc window) AND
  `lease{4,6}-add`s them over the Kea control socket after start (idempotent
  backstop, `RecordDHCPLeasesSeeded`). The Kea read/write side lives in
  `pkg/dhcpserver/lease_sync.go`.
- **Observability** — `SyncStats.DHCPLeases{Sent,Received,Seeded}` surfaced in
  `show chassis cluster statistics` (`status.go`).

Gated end-to-end on `set chassis cluster dhcp-lease-synchronization`
(`config.ClusterConfig.DHCPLeaseSync`); standalone / knob-off renders the Kea
config bit-identical to pre-#2239 (no control-socket, no hook).

## RETH member-shim debt and the peer-driven takeover (#19140)

`RethMemberShimMonitorIface` (`__reth-member-shim__`) is the debt the daemon
installs on a data RG whose RETH member has positively lost its XDP shim
(`pkg/daemon/README.md`, "A RETH data member that lost its XDP shim: the peer
takes the RG"). The link stays up, so the interface monitor charges nothing,
and #19110 readiness gates only a standby's promotion. Without this debt, a
primary at full weight black-holed that member's transit indefinitely.

**The owner only carries the debt.** It never yields on it.
- **No weight.** `monitorDebtTotalLocked` skips the key, so the RG keeps its
  weight (`RethMemberShimMonitorCost` = 1 only marks the debt present). It is
  NOT the arm floor: election treats a peer at weight 1 as unable to serve and
  promotes over it whatever its own readiness ("peer yielded at the arm-debt
  floor", `peerYieldedOwnership`, the committed-pin release). A cell built at
  weight 1 promoted an UNREADY requester after an aborted transfer, with no
  commit. That is the handoff this design removes.
- **Visible.** It stays in the RG's monitor failures (`show chassis cluster
  status`), and it is in `reservedMonitorNames`, so a config apply's monitor
  reconcile cannot drop it. The #8338 survival cell judges every reserved debt
  by its PRESENCE in the monitor failures as well as by weight: weight alone
  cannot see a weightless debt being deleted.
- **On the wire.** Every heartbeat carries one reserved monitor entry per
  charged RG (`memberShimWireMonitorsLocked`), placed with the planned-shutdown
  markers ahead of the #14704 monitor cap. An older receiver lists it as a down
  peer monitor and does nothing else with it.

**The healthy peer requests the RG** (`member_shim_takeover_19140.go`). After
each admitted peer heartbeat's election, next to the #18715 retry, a node
evaluates one chain per RG:
- **The episode** (the chain lives while it holds): the peer is alive, its
  latest frame carries the marker for the RG, and this node is not primary for
  it. When it ends, the chain ends.
- **The request** goes only when this node is SECONDARY with no operator or
  upgrade hold, the peer is PRIMARY, this node carries NO member-shim debt of
  its own and is above the arm floor (no arm debt, startup-sync hold or worse),
  it is takeover-ready (the matured `IsReadyForTakeover` gate), no aborted
  transfer is pending (#18715 owns that), and no transfer is in progress.
- **Through the ordinary transfer** (`requestPeerFailover`, not as an operator
  command): the live transfer-readiness callback at the reservation, the
  #18559 make-before-break pre-activation, the owner's #5640 fence before its
  applied ack, the commit-time readiness re-check, and the abort path. The node
  about to take over judges its OWN readiness when it acts. Nothing the peer
  advertises about readiness is read.
- **Throttled.** A quiet period (two heartbeat timeouts) before the first
  attempt, one attempt in flight, then 5 s doubling to 30 s after a refusal.
  The backoff lives on the episode's chain, so a requester whose own readiness
  flaps between attempts does not reset it. At the minimum spacing an attempt
  costs the owner one transfer request, one session-sync barrier and one helper
  `rg_active` write every 5 s, inside the control-socket budget.
- **The owner's debt clearing mid-request.** Before anything is sent (the
  reservation's admission), the attempt is abandoned and nothing reaches the
  owner. Once the owner has fenced and acked, the transfer completes to the
  ready requester: aborting would bounce the RG through the owner's fence
  twice.
- **An operator action** on the RG (any failover or reset, which moves its
  operator epoch) ends the chain, and an in-flight attempt refuses to commit.
  A new chain starts with a new quiet period.
- **Peer loss or restart** ends every chain, with the other peer-incarnation
  authority (`clearPeerIncarnationAuthorityLocked`). Removing the RG from the
  config ends its chain in UpdateConfig's removal loop (the #8435 incarnation
  boundary, which the struct-enumerating census enforces).

**Outcomes.**
- Two equally broken nodes: neither requests, and the RG stays where it is.
- A lone owner, or an owner whose peer predates #19140: no request, so the
  owner keeps the RG, the conservative default.
- An older owner sends no marker, so a new peer never requests.
- A committed takeover is an ordinary completed transfer and pins both roles
  (`transferCommitRolePinned`): the old owner stays secondary while the new
  owner is primary, even under preempt and after its own debt clears. The RG
  goes back by an operator reset or failover, or by this takeover running the
  other way when the new owner is charged in turn. A debtor never preempts on
  its own anyway: #19110 makes its shim-less member a readiness reason.

**Residuals.**
- **R1 (r23), now on the requester's own state.** The requester's readiness is
  its own cached verdicts: a helper that wedges without exiting still reads
  ready until its health detection notices, and a positive member verdict is
  accepted up to `memberVerdictMaxAge` (3 s), as codex-d found. This is the
  same gate an operator transfer uses, re-checked at the commit. It is no
  longer a value advertised by another node. r23's R2 (the stamping pass's
  window) went with the stamp.
- **Per-RG member-shim readiness** (#19176, retiring the prior node-global
  residual). The userspace readiness query (`TakeoverReadyForPeerRG`) scopes
  missing/unverified RETH data-member and unintended-generic-XDP reasons to the
  RG(s) of that member's RETH, failing closed to all data RGs only when a
  member's owning RG cannot be determined. A peer with a broken RG2 member and
  healthy RG1 members keeps `rg.Ready` true for RG1 and takes over RG1 while
  leaving RG2 alone; active/active nodes with different broken RGs swap both.
  Truly node-global blockers (helper not running, forwarding unarmed, XSK
  liveness, unpublished snapshot, unresolved fabric) remain node-global.
- **The #18715 ownerless re-promotion guard stays arm-only.** A node with one
  broken RETH member reclaiming an ownerless RG beats leaving it ownerless;
  #19110 readiness still gates it.

**History.** Four rounds made the OWNER yield on the peer's advertised
readiness (a received frame, then an echoed post-charge heartbeat, then an
`XPFR` readiness section with an evaluation stamp). Each round moved the
staleness one layer down, the last to the cached inputs of the evaluation
itself. The user chose to remove the mechanism (`docs/log/19140.md`). The
`XPFR` section never shipped, so it was removed without a compatibility shim.

Cells: `member_shim_debt_19140_test.go`, P1 to P9, and `member_shim_per_rg_19176_test.go`.
They drive two real Managers both ways through the #18715 transfer harness:
the takeover as one transfer, the owner keeping the RG without a request (old
requester, old owner), a charged requester never requesting, the requester's
readiness (unready, refused live, lapsing after the ack), the owner recovering
before the request, the backoff across a readiness flap, the takeover running
the other way, a lone owner, the debt moving no weight, and per-RG scoping
(#19176: different broken RGs, active/active swap, same broken RG fail-safe,
and node-global not-ready withholding all data RGs).

## A clamped monitor weight is visible to the operator (#6589)

An out-of-range `interface-monitor ... weight` is bounded to `[0,255]` by
`ClampInterfaceMonitorWeight`. That clamp is reachable ONLY from a
persisted config or an HA config-sync push — the strict commit gate
rejects an out-of-range weight outright — which is exactly the
population an operator cannot see by re-reading what they typed.

**The clamp direction is settled and is not the defect.** 0 is retained
(not 255) because it is an already-legal, operator-reachable state: an
`interface-monitor` with no `weight` token compiles to exactly 0,
meaning "monitor this, contribute no debt". Clamping invalid input onto
an existing semantic is less surprising than clamping it onto
"maximally fatal", and under clamp-to-255 a typo'd `-100` arriving over
config-sync would make the RECEIVING node resign its redundancy group
the moment that link flaps — turning config-sync into a remote HA
denial of service.

What was wrong is that the clamp was INVISIBLE, and in a specific way:
every renderer already called the clamp and discarded the signal —
`w, _ := ...` — so it printed a plausible 0 or 255 indistinguishable
from an operator-authored one. A diagnostic that fails to a value that
looks healthy. A monitor clamped to 0 owes no election debt, so its RG
does not demote when that link fails and the operator finds out during
a failover that does not happen.

`InterfaceMonitorInfo` (and `routing.InterfaceMonitorStatus`, which
carries the LIVE path both renderers take — annotating only the
config-only fallback would have left the common case silent) now carry
`ConfiguredWeight` + `Clamped`, and `show chassis cluster interfaces`
renders `N (cfg M)` plus a note stating the consequence. Zero values
mean "not clamped", so a producer that does not set them renders
exactly as before.

**The ip-monitoring half was worse than filed.** The interface-monitor
class at least reaches journald once per config apply
(`reconcileMonitorDebtsLocked`). The IP class reached NOTHING:
`ipTargetWeight` and the global-threshold aggregate both discarded the
signal and no site anywhere logged it, so an out-of-range ip-monitoring
weight was invisible including in the log. `Monitor.ClampedIPMonitorWeights`
reports it and `FormatIPMonitoringStatus` renders it. An unset per-target
weight is deliberately NOT reported: it inherits the global one, which is
reported on its own line, and reporting it twice would show a per-target
clamp the operator never configured.

Note on the `SetMonitorWeight` chokepoint: its own clamp-and-warn is
documented as effectively unreachable, because every producer bounds the
weight before it gets there. That is deliberate defense-in-depth and the
code says so — but it does mean a missing warning there must never be
read as "no out-of-range weight was configured".

## Interface-monitor link-state detection

`Monitor` (`monitor.go`) is the live carrier-detection loop: a 1-second
ticker polls each configured `interface-monitor`, dampens transitions,
and calls `SetMonitorWeight` so a redundancy group is demoted when a
monitored uplink goes down. The whole point of interface-monitoring is to
catch carrier loss (cable pulled / peer link down) and fail over.

Link health is therefore decided from the kernel **operational** state
(`IFLA_OPERSTATE`) via the exported `LinkAttrsUp`, **not** the
administrative `IFF_UP` flag. xpfd admin-ups every managed interface, so
`IFF_UP` is the normal steady state and stays set even after carrier loss
— using it (or OR-ing it in) would report a cable-pulled link as UP and
suppress failover (#2070). The rule is: `OperUp` → up; `OperUnknown` →
fall back to the admin flag (virtual devices and 802.1Q VLAN
sub-interfaces that report no independent carrier state); `OperDown` /
`OperLowerLayerDown` / anything else → down. The single definition now lives in `pkg/linkstate.Up` (#17132);
`LinkAttrsUp` here, `pkg/routing`'s and `pkg/vrrp`'s helpers are aliases
of it. `pkg/routing/monitor.go` is display-only since #17132.

**Missing local link = down (#5080).** A `LinkByName` failure for a
monitor on the LOCAL FPC slot means the configured member link is absent
(cold boot before the NIC appears, or a delete/recreate between polls).
`pollInterfaceMonitors` feeds that absence through the same dampening
machinery as a carrier-down link — it must NOT be silently skipped.
Skipping fails open: an already-primary node keeps effective weight 255
and stays primary while its data link is missing, blackholing traffic. A
monitor on a PEER's slot (`SlotToNodeID(slot) != NodeID`) is still
skipped — the peer publishes that interface's status over heartbeat.

**Reconcile monitor debt on config change (#5080).** Effective RG weight
must always derive from the COMPLETE current desired monitor set. On
`UpdateConfig` the manager runs `reconcileMonitorDebtsLocked`: it builds
the desired `(rgID, iface)→weight` map from the new config, clears the
installed debt (`monitorWeights` + each RG's `MonitorFails`) for any
monitor that was REMOVED or whose interface CHANGED, re-derives the debt
for a still-failed monitor whose configured weight changed, then
recomputes each affected RG's weight — all before the election runs. In
tandem, `Monitor.UpdateGroups` drops the dampening `ifaceState` for
monitors no longer desired. Without this, `UpdateConfig` only swapped the
desired slice, so a debt installed for a monitor the operator later
removed/changed persisted and stranded a healthy node secondary forever.
`UpdateGroups` deliberately does not call the locking `SetMonitorWeight`
(it runs under the manager lock already held by `UpdateConfig`); the
manager-side clear happens directly in `reconcileMonitorDebtsLocked`.

**One weight per monitored interface (#15036).** A redundancy group must
never carry two compiled monitors for the same interface. Before the fix a
re-weighted `interface-monitor ge-0/0/1` (weight 100, then weight 255)
compiled to two entries, and the consumers disagreed: `pollInterfaceMonitors`
shares one dampening key per (rg,iface) and applied the FIRST entry's weight
on the down-transition, while `reconcileMonitorDebtsLocked`'s desired map
took the LAST — so the group stayed primary behind a dead link at weight 155
until an unrelated commit flipped it to 0. `compileRGInterfaceMonitors` now
folds by interface last-wins, the strict commit path rejects the duplicate
(`validateChassisClusterStrict`), and the tolerant path keeps the folded
single monitor with a warning, so poll and reconcile read one weight before
and after any re-commit.

**Monitor map locking and the `m.mu -> mon.mu` order (#6550).** The poll
goroutine and `UpdateGroups` share four maps — `ifaceState`, `ipState`,
`ipDebts`, `ipThresholdState`. `UpdateGroups` deletes from all four under
`mon.mu`; the poll cycle used to write all four with no lock at all, which
is a Go RUNTIME FATAL (`concurrent map read and map write`), not a
tolerable race, and it is reachable from an ordinary commit — with
config-sync, on both nodes.

The repair cannot be one lock around the whole apply phase. The lock order
in this package is **`m.mu` -> `mon.mu`**: `Manager.UpdateConfig` holds
`m.mu` across its whole body and calls `Monitor.UpdateGroups`, which takes
`mon.mu`. The poll path calls `mgr.SetMonitorWeight` / `mgr.RecordEvent`,
which take `m.mu`. Holding `mon.mu` across those callbacks inverts the
order and deadlocks a commit against a poll — trading a probabilistic
fatal for a deterministic hang.

So each mutation site takes `mon.mu` for the map access and the dampening
update it feeds, and releases it before calling the manager.
`reconcileRGIPDebts` drives its whole bookkeeping to the new value under
the lock, collects the resulting weight changes into a local
`[]ipDebtAction`, drops the lock, and only then replays them (removals
first, then installs — the pre-#6550 emission order). `desiredRGIPDebts`
therefore requires `mon.mu` held. `Monitor.Stop` is unaffected: it drops
`mon.mu` before `wg.Wait()`, so a poll blocked on the lock cannot wedge a
teardown.

Two probes pin this, both in `monitor_poll_update_race_6550_test.go`: a
race probe (poll cycles bounded, `UpdateGroups` looped, ratio logged) and a
deterministic lock-order probe that lands an `UpdateGroups` on another
goroutine exactly at a manager callback and requires it to complete. Both
assert only under `-race` or a deadlock, so a third test reads the
Makefile and requires `test-race-dp` to keep its `./pkg/cluster/` leg —
before #6550 no make target raced this package at all, so these were races
CI had no path to rather than races CI had missed.

`reconcileMonitorDebtsLocked` reconciles INTERFACE-monitor debt ONLY.
`monitorWeights` + `MonitorFails` are a SHARED structure that also holds
IP-MONITORING debts (installed by `SetMonitorWeight` from the ip-monitor
path under the per-target `ip:<addr>` name and the aggregate
`ipAggregateMonitorName` = `"ip-monitoring"`). Those ip debts are owned by
the `Monitor`'s `reconcileRGIPDebts`, which drives them to the desired set
on every poll and clears removed ones; a dropped RG is torn down wholesale
at RG removal. Because `reconcileMonitorDebtsLocked` builds `desired` from
`InterfaceMonitors` only, an ip key would always look "no longer desired",
so the removal loop SKIPS every ip key (`isIPMonitorName` — `ip:` prefix or
the aggregate constant). Without that skip, any unrelated config change
wiped a LIVE ip-monitoring debt from `monitorWeights`/`MonitorFails` and
recomputed the RG weight without it — and it did not self-heal (the
Monitor's `ipDebts` still recorded the debt installed, so the next
`reconcileRGIPDebts` poll saw `desired==installed` and no-op'd), so a node
with a dead monitored uplink jumped back to weight 255 and could win
election → blackhole. Fail-open (#5080 fold).

**Purge per-RG IP-monitor state on RG removal (#5990).** The manager clears
a removed RG's `monitorWeights` in `UpdateConfig`'s removal loop, but the
Monitor keeps its OWN per-RG maps: dampened `ipState` (keyed by
`(rgID, address)`), the installed-debt record `ipDebts` (keyed by rgID), and
the `ipThresholdState` mirror. `Monitor.UpdateGroups` now drops every entry
whose RG is no longer in config, alongside the `ifaceState` purge. Without
this, a same-id RG remove/re-add while a monitored target is DOWN left stale
`ipDebts[rg.ID]` behind: on re-add `reconcileRGIPDebts` saw
`desired==installed` by its OWN stale record and fired no `SetMonitorWeight`,
so the debt the manager already cleared was never re-installed — the re-added
RG carried a MISSING ip-monitor debt (weight stuck at 255) until the target
next transitioned (a dampened edge), and could stay primary with a dead
monitored uplink. Fail-open, narrow trigger. Purging `ipState` too means a
re-added RG whose target has since recovered starts from fresh dampening
rather than inheriting a stale down/hold-down state. A KEPT RG whose
ip-monitoring or targets merely changed is NOT purged here —
`reconcileRGIPDebts` owns that reconcile per-poll.

**Purge per-RG GARP count on RG removal (#6027).** `UpdateConfig` writes
`m.garpCounts[rg.ID]` ONLY when the config sets a positive
`gratuitous-arp-count`; the consumers (`pkg/vrrp`, `pkg/daemon`) treat an
absent entry as the default burst (3). The removal loop now
`delete(m.garpCounts, id)` alongside `monitorWeights` and `m.groups`, so a
same-id RG remove/re-add where the re-add omits an explicit count does not
inherit the prior incarnation's stale count — the entry stays absent and the
default applies. This is the third same-id-re-add map-lifecycle gap closed in
this loop, after the #5990 ip-monitor `ipState`/`ipDebts`/`ipThresholdState`
purge. The per-RG cleanup-on-removal maps are: `holdTimer` (stopped, #5245),
`monitorWeights` (interface + re-derivable ip debt), `garpCounts` (#6027), and
the group itself.

`LinkAttrsUp` is exported because the same carrier-aware read is needed
outside the monitor loop:

The daemon no-reth-vrrp / private-rg-election VIP-readiness gate
(`pkg/daemon.checkVIPReadinessForConfig`, #2090) uses `LinkAttrsUp` so a
node is not judged ready to take over VIPs on an interface whose carrier is
down (the #2070 hazard, surfacing on the VIP-takeover path).

## Callers

`pkg/daemon`, `pkg/cli`, `pkg/grpcapi`, `pkg/vrrp`.

## Dependencies

`config`, `dataplane`.

## Planned-shutdown resign and peer-restart hold release (#18540)

Two ways a node leaves its peer: an orderly stop, and a restart the peer
never saw as a loss. Before #18540 neither ended ownership promptly.

**Orderly stop.** `Manager.ResignForPlannedShutdown` installs the reserved
election debt `PlannedShutdownMonitorIface` (`__planned-shutdown__`) at full
cost (`PlannedShutdownMonitorCost` = 255) on every RG, re-runs election (the
node demotes itself through electRG's "Local weight 0" arm), and kicks the
heartbeat sender for one out-of-cadence frame (`heartbeatSender.kick`,
coalescing, never blocking). The daemon calls it from `runShutdownSequence`
after the fail-closed actions (`rg_active` cleared on a fail-closed stop —
a hitless-restart stop leaves it set — and Kea stopped on every HA stop,
#6787) and before the VIP removal, VRRP stop and `Manager.Stop`. It is
idempotent, and a no-op in two cases:

- after `Stop`: the sender is gone, so nothing would hear it;
- with no live peer (`!peerAlive`): there is nobody to hand over to, and the
  demotion is not inert. The daemon's cluster-event watcher binds to the
  never-cancelled daemon context, so it is still live during the shutdown
  sequence. An RG0 primary->secondary event reaches
  `ConfirmPendingOnDemotion` (#4378), which would make a pending
  `commit confirmed` permanent on a lone node being restarted precisely to
  get the rollback (#12171). It would also terminate the RG's IPsec SAs. A
  lone node keeps ownership through its stop, as before.

  Residual: "no live peer" is `peerAlive`, and a peer that died inside the
  loss-detection window still reads as alive. That window is about
  0.4-0.525 s after a hard crash at defaults when the #18570 probe goes
  unanswered, longer for a peer without ack support or with pre-crash frames
  handled after the probe, and up to the 5 s sync-suppression cap. A stop inside that window
  still resigns, the watcher still sees the RG0 demotion, and a pending
  commit-confirmed is still confirmed. Nothing here closes that window.

Why weight 0 and not the #12164 floor. The fail-closed stop already installs
the `__dataplane-arm__` floor (weight 1), and that moved nothing in the
shapes that matter:

- RG0 never yields on arm debt (#12164 N5);
- the arm-debt yield (`electRG`, non-preempt arm) requires the peer in
  Primary or Secondary, so a peer parked in secondary-hold by
  `request chassis cluster failover` is not a target;
- that holding peer's ManualFailover arm releases only for a peer at weight
  0, in secondary-hold, or holding a committed transfer — never the floor.

So the peer waited for heartbeat loss plus the sync-recency deferral, which
the stopping node's own unread sync backlog keeps fresh (`notePeerLiveness`
stamps at handle time): 3.3–3.4 s per `test-restart-connectivity` cycle on the
loss cluster. The peer arms that act on weight 0 already exist — "Peer weight
0", the ManualFailover dual-resign release, and `peerYieldedOwnership` for a
not-ready receiver — so a peer running older code honours the resign too. The
debt is in `reservedMonitorNames`, so a config apply's monitor reconcile
cannot drop it, and it composes additively, so no later recalc on the way out
lifts the weight off 0.

The resign is ALSO announced explicitly: `buildHeartbeat` puts one reserved
monitor entry per resigned RG first in the monitor section
(`Interface = __planned-shutdown__`, `Up = false`), where the #14704 cap
cannot truncate it. Weight 0 alone could not say "leaving". A transfer
requester can sit at weight 0 for a moment inside its commit window, and the
#18521 cell `TestInFlightRemoteTransferHoldOutlivesDualResignTimer18521`
requires the owner to keep holding through that.

A peer whose frame carries the marker AND weight 0 for an RG
(`peerLeavingForPlannedShutdownLocked`) is leaving, and `electRG` releases
two holds that would otherwise outlive it:

- **The #18521 remote transfer-out lease hold.** It protects a transfer the
  peer requested; a leaving requester never commits. The lease ends with the
  hold.
- **The 2 s dual-resign guard.** It is measured from this node's own yield
  and keeps a just-made handoff from being undone by stale peer state. A
  leaving peer completes no handoff.

So the peer promotes on the resign frame. Pinned by
`TestPlannedShutdownResignReleasesInFlightTransferLease18540` and
`TestPlannedShutdownResignReleasesFreshManualFailoverHold18540`. An older
peer stores the entry as one more peer monitor (display only) and acts on the
weight 0 through its existing arms, keeping the guard and lease fallbacks.
The marker is scoped per RG (an entry for another RG, or with `Up=true`,
changes nothing; `TestPlannedShutdownMarkerWithoutResignKeepsLease18540`).

Operator-visible side effect: for the fraction of a second between the
resign and the stopping node's heartbeat going silent, the surviving node's
`show chassis cluster interfaces` lists a peer monitor named
`__planned-shutdown__` (down). That is the marker, not a configured
interface. It disappears with the peer's next frame or on peer loss, which
clears the peer monitors.

One state still keeps the heartbeat-loss fallback: an #16592
aborted-transfer marker, which makes `electRG` return before every promotion
arm.

The resign carries no barrier and waits for no acknowledgement: the caller is
bounded by `TimeoutStopSec`.

**The peer promotes before it drains the stopping node's backlog.** The peer
now promotes while still draining that backlog (about 700 `session_v4` frames
at roughly 21 ms each in the loss evidence), not after it. Imports that land
after activation therefore become more common:

- A late import does not replace a LOCAL session the new owner already
  created (`synced_entry_allows_local_replace`; #9678, deliberate).
- It does reach the dataplane. The import always writes the shared map and
  queues the worker fan-out. Each worker installs the entry and writes the
  `USERSPACE_SESSIONS` row itself; only the coordinator skips its own write
  for an active owner RG. A worker miss falls back to the shared map. The
  late-publish lane verified this (#18550, #18551).

An earlier version of this paragraph said late imports never reach
`USERSPACE_SESSIONS`. That was wrong: it read only the coordinator-side
publish gate. The cycle-3 post-takeover loss in #18540 remains unexplained.
The crash-takeover RST-signature leads are listed in #18550/#18551, none
verified yet.

**Peer restart that loss detection missed.** The heartbeat session is
Manager-scoped (#6169), so it changes only when the peer daemon is a new
process. `handlePeerHeartbeat` compares the admitted frame's session with the
previous one while the peer is still believed alive; a change means the peer
restarted inside the detection window (a crash plus `RestartSec=1` plus
bring-up can land inside heartbeat threshold + sync deferral). It then ends the
old incarnation's authority through `clearPeerIncarnationAuthorityLocked`, the
same helper `handlePeerTimeout` uses: this node's ManualFailover park (and the
#16743 drain pin), the #6656 peer transfer-out override, and the #15164
aborted-request markers. The clear runs before the peer view is rebuilt,
because the rebuild re-applies a surviving override to the new incarnation's
frames. The other order would elect and render ONE frame of the new
incarnation as secondary-hold, and then clear the override anyway. No cell
pins this order (the restart fixtures carry no transfer override). Without it, the holding node stayed parked while the restarted peer sat
in its startup hold at the floor, and no node owned the RG until that hold
released (up to 30 s).

It keys on the incarnation, not on state. A frame from the SAME incarnation
dropping to the floor leaves the hold alone; that is the arm-debt and
dual-resign policy's job. A frame with no heartbeat session (pre-echo
protocol) carries no incarnation signal, so it changes nothing. Both orders
are pinned: a restart before detection releases the hold here, and a restart
after detection finds it already released and keeps the survivor the owner
under non-preempt.

Cells: `planned_shutdown_resign_18540_test.go`,
`heartbeat_peer_restart_18540_test.go`, and the daemon ordering cell
`pkg/daemon/shutdown_planned_resign_18540_test.go`.

## Make-before-break transfer pre-activation (#18559)

A requested transfer (`request chassis cluster failover redundancy-group N
node <local>`, and the `data node <local>` batch) used to be break-before-make.
The owner demoted inside its #5640 fence (`rg_active` cleared, VIPs removed)
before acknowledging, and the requester only began activating after the ACK:
election, `republishConnectedRGSync`, `SetRGActive`. Everything the owner
fabric-redirected in between hit the requester's fabric-ingress HA-inactive
gate and was dropped. On the loss cluster that was 100-137 ms per RG for
single moves and about 200 ms per RG for the batch, which demotes and
activates its members one after another.

`RequestPeerFailover` and `RequestPeerFailoverBatch` now bracket the request
with the `SetTransferPreActivateHooks` pair:

- **activate** runs with the transfer's data RGs (ID > 0; RG0 owns no
  forwarding) BEFORE the request is sent. The daemon opens this node's helper
  forwarding for them (`beginTransferPreActivation`). The owner's fence is
  unchanged: it still clears its own `rg_active` before it acknowledges, so
  the cluster never has two primaries. What overlaps is dataplane forwarding,
  and the requester carries nothing for those RGs until the owner starts
  redirecting to it.
- **release** runs with the same RGs on every return path. After a committed
  transfer the promotion has already applied `rg_active=true` and the release
  costs nothing. After a failed one the helper is told the cluster truth
  again and the connected prefixes the pre-activation published are
  withdrawn.

A failed activation is not a refused transfer: it is logged
(`transfer pre-activation failed; proceeding break-before-make`), released,
and the request proceeds in the old order. Strict VIP ownership (#104) exists
to forbid a dual-active window, so its RGs are not pre-activated.

The helper-facing overlay lives in the userspace manager
(`pkg/dataplane/userspace/manager_ha_preactivate.go`, see
`pkg/dataplane/README.md`). It never touches the daemon's rg_active state
machine, so no activation-keyed side effect (VIPs, GARP, RETH services) runs
early. Cells:
`pkg/cluster/transfer_preactivate_18559_test.go`,
`pkg/daemon/transfer_preactivate_18559_test.go`,
`pkg/dataplane/userspace/manager_ha_preactivate_18559_test.go`, and
`userspace-dp/src/afxdp/coordinator/idle_lease_sync_8121_tests.rs`
(`aborted_requester_lease_promotion_matches_old_owner_18569`).

Two consequences of opening forwarding early:

- **The request's pre-activation wait for `applySem` is bounded.** It waits at
  most 500 ms; if the semaphore is busy, the pre-activation is skipped with a
  warning and the transfer proceeds break-before-make. The overlay TTL starts
  after the semaphore is acquired. Cells
  `TestBeginTransferPreActivationBoundsApplySemWait18569` and
  `TestTransferPreActivationTTLStartsAfterLock18569` pin the timeout/fallback
  and TTL order.
- **Helper side effects happen on the requester.** Pre-activation runs the
  helper's ordinary activation for the RG. That includes `RefreshOwnerRGS`
  and the node-wide `promote_imported_persistent_nat_leases` when the full
  configured helper inventory is all-active. The inventory includes RG0 even
  when the transfer targets only RG1: the Go cell
  `TestPreActivationPublishesFullInventoryAndAbort18569` pins RG0/RG1/RG2 as
  active or inactive through the real overlay and abort path. With inactive
  RG0, RG1's overlay cannot promote while RG0 remains inactive; if RG0 and the
  other configured groups are already active, pre-activation makes the whole
  inventory all-active and promotes the import. A failed transfer then runs
  ordinary demotion (`DemoteOwnerRGS` and its purge walk), but promotion has no
  reverse step. In that genuinely all-active case, the aborted requester
  exports the same lease state as an old owner after ordinary failover. The
  Rust cell `aborted_requester_lease_promotion_matches_old_owner_18569` proves
  that equivalence for the helper-facing wire inventory; the wire status has
  no pre-activation provenance field.

### The untargeted form on the owner runs the transfer (#18559)

`request chassis cluster failover redundancy-group N`, with no target node and
run on the RG's owner, used to be `Manager.ManualFailover`: a local
break-before-make resign. The owner demoted at once. The peer only noticed on
its next periodic heartbeat (`election.go`, "Peer transfer out"), then
activated about 100 ms later. Everything the owner fabric-redirected in
between died on the peer's fabric-ingress HA-inactive gate. H1
(`make test-failover`) issues every one of its planned moves this way, so this
was the drop behind #19019.

On loss at `b57a950e21` the gap measured 71, 278 and 336 ms on three moves:
- 5-19 consecutive 10 ms pings were lost per move, and every iperf stream
  stalled for up to 1.9 s.
- On the H1-exact move the new owner counted +12.4k `ha_inactive` exceptions
  on its fabric ingress, covering every flow.
- Eight node-targeted moves in the same run saw 0 `ha_inactive` drops and lost
  0-6 pings each.
- Details are in `docs/log/18559.md`.

The CLI and gRPC frontends now share one decision for this form,
`clusterfailover.UntargetedPeerTransfer`. On the owner of a data RG (ID > 0)
with a live peer, the untargeted form always attempts exactly the
`redundancy-group N node <peer>` proxy. The peer then runs
`RequestPeerFailover`: pre-activation, this node's #5640 fence, ACK, commit.
The peer's cached heartbeat role is deliberately not an input. A stale "peer
is primary" view, for example right after the peer lost a dual-active
election, would otherwise resign the sole owner.

Before sending, the frontend records the RG's ownership epoch,
`Manager.LocalMastershipSnapshot`: whether this node is primary, and the
mastership generation, which is bumped on every primary edge.

Operator-visible consequences:

- **The command blocks for the commit.** On the fix build on loss, 80
  untargeted moves (H11, `SOAK_FORM=untargeted-away`) took 1.03-1.76 s,
  median 1.40 s. The old local resign returned in 0.12-0.2 s.
- **It prints the transfer's text.** That is
  `Manual failover completed for redundancy group N (transfer committed)`.
- **The old owner ends as a committed secondary.** It holds the commit role
  pin and shows `Manual: no`, instead of a ManualFailover hold
  (`secondary-hold`, `Manual: yes`). `request chassis cluster failover reset`
  still clears either.

**Outcomes of the transfer attempt:**

| Peer's answer | This node afterwards | Result |
|---|---|---|
| success | not primary | The committed transfer; the peer's reply is returned. |
| success (pinned dual-active reply, #19029) | primary at the **same** epoch | Both nodes claim the RG. The peer pinned its primaryship under lock (`PinDualActiveTakeoverPrimary`) and returned a pin token. This node runs `Manager.ManualFailoverIfMastershipWithConfirm` (local pre-hook, then a non-reconciled Phase 2 `dual-active-confirm:<token>` RPC under the peer's lock before demoting). Only when Phase 2 confirms does this node resign (`... (the peer is also primary; resigned locally)`). If confirmation fails or the peer answered bare `"already primary"` without pinning (legacy rolling-upgrade peer), this node does **not** resign (fail-closed, zero ownerless window). |
| success | primary at a **newer** epoch | Ownership changed during the request, by a newer move or an automatic election (the code cannot tell which). Nothing resigns, and the command returns `codes.Aborted`: `ownership of redundancy group N changed during the request (a newer move or an automatic election): ... the group did not move and no local resign ran`. |
| proxy deadline, **reconciled** (#15081/#16432/#19033) from this node's cached heartbeat view | any | Returned exactly as the targeted form returns it (`... transfer committed on node M; proxy response timed out ...` only when the peer reports primary and `!IsLocalPrimary`; otherwise the `codes.Unknown` verify text, including when this node is still primary against a stale cached peer view, #19033), and **nothing resigns**. A cached "peer is primary" bit is not the peer's answer; resigning on a stale view would leave the group ownerless. |
| never reached: the #18585 clock refusal, or no fabric address accepted a TCP connection | still primary at the epoch | A local resign fenced to the epoch. The peer claims the RG on its next heartbeat. The fallback is logged at Info with the reason. Reply: `... (peer unreachable; resigned locally, break-before-make)`. |
| never reached, or dual-active | **no longer primary** (the group left this node meanwhile) | Nothing resigns. When the peer reports primary (`IsPeerPrimary`), OK: `Redundancy group N is no longer primary on this node (now <state>); node M reports it primary. Nothing to resign: ...`. When no node reports primary yet (ownerless / mid-election, #19033), `codes.Unknown` with `... no node reports it primary yet (an election is in progress). ... Check \`show chassis cluster status\` before retrying`. |
| anything else | — | Returned, never resigned on top of (below). |

The fence is evaluated under the cluster lock, in the same critical section
that installs the hold, AFTER the unlocked pre-hook (the dataplane barrier).
A delayed reply to an old transfer, or an election that demotes and
re-promotes this node while the barrier runs, can therefore never lead to a
resign of the newer ownership incarnation: the resign returns
`ErrMastershipChanged` (primary again at a newer epoch, reported as
`codes.Aborted`) or `ErrNoLongerPrimary` (wraps it; not primary at all,
reported as OK when the peer owns the group or `codes.Unknown` when no node
reports primary yet, #19033).

**Coordinated dual-active resolution (#19029).** The local epoch fence alone
sees only THIS node's ownership edges; without cross-node coordination, a
dual-active peer could answer bare `"already primary"` and then yield to this
node's heartbeat ("Dual-active: lower priority yields") before this node
resigned, leaving both nodes non-primary for up to one heartbeat interval.
That window is closed by a two-phase peer-coordinated handoff over the signed
`SystemActionRequest.Target` field (covered by `#4107` fabric HMAC + nonce
replay protection; no `.proto` change):

1. **Phase 1 (`dual-active-pin`).** `untargetedPeerTransfer` sends
   `cluster-failover:<rg>:node<peer>` with `Target: "dual-active-pin"`. On the
   peer, `Manager.PinDualActiveTakeoverPrimary` atomically checks under `m.mu`
   whether the peer is still `StatePrimary` and healthy:
   - If the peer **already yielded** before locking, it returns `(0, false, nil)`
     and the handler falls straight through to normal planned
     `RequestPeerFailover` instead of returning bare `"already primary"`.
   - If the peer **is still primary**, it rejects any concurrent active hold
     (`failover already in progress`), mints a random non-zero 64-bit token via
     `crypto/rand` (preventing cross-restart token collisions), and installs a
     bounded dual-active primaryship hold (`dualActiveHoldToken` /
     `dualActiveHoldUntil` on `RedundancyGroupState`, sized from
     `transferCommitGracePeriodLocked`) that suppresses dual-active
     lower-priority/tie/preempt yields in `electRG` while keeping genuine local
     faults (`weight=0`, arm-debt yield, echo expiry, `kernelUpgradeHold`,
     `ResetFailover`, duplicate node-id) active.
2. **Phase 2 (`dual-active-confirm:<token>`).** A bare `"already primary"`
   reply without a pin token (e.g. a legacy peer during rolling upgrade) NEVER
   authorizes an uncoordinated resign (`codes.FailedPrecondition`, fail-closed).
   Only a pinned reply enters `Manager.ManualFailoverIfMastershipWithConfirm`,
   which reserves `failoverInProgress[rg]`, runs the local pre-hook barrier,
   and sends a non-reconciled `dual-active-confirm:<token>` RPC bounded to
   `Manager.DualActiveConfirmBudget()` (`min(3s, holdDuration/2)` — strictly
   below half of the peer's hold grace, never the 46 s failover proxy timeout).
   Before demoting under `m.mu`, `manualFailoverWithConfirm` also enforces that
   the monotonic elapsed time of the confirm call stayed strictly below
   `DualActiveConfirmBudget()`, aborting without demotion if a stall could have
   outlived the peer's hold. On the peer, `ConfirmDualActiveTakeoverPrimary`
   re-verifies under `m.mu` that it is still `StatePrimary` in the same
   `mastershipGen` with the matching unexpired token, still healthy, and with
   `failoverInProgress[rg] == 0` (establishing strict mutual exclusion against
   simultaneous untargeted failovers on both nodes), marks the hold confirmed,
   and extends the hold grace across this node's demotion and
   `StateSecondaryHold` heartbeat. Once confirmed, `ManualFailover`,
   `ManualFailoverBatch`, `ManualFailoverIfMastership`, and `ForceSecondary`
   all refuse to demote the pinned RG (`ErrDualActiveHoldActive`).
3. **Cleanup and rolling upgrade.** If confirmation fails, exceeds the
   monotonic lease budget, times out, or is cancelled/superseded — or if this
   node left primary during Phase 1 (`!primaryNow && pinned`) or moved to
   ordinary `StateSecondary` — this node does NOT demote (nor leak the internal
   pin token) and sends a best-effort token-matched
   `dual-active-release:<token>`. Holds also auto-clear on leaving
   `StatePrimary`, `ResetFailover`, peer timeout / silent peer restart
   (`clearPeerIncarnationAuthorityLocked`), arrival of a genuine wire
   `StateSecondaryHold` heartbeat (`!peerGroup.StateOverriddenLocally`) after
   confirmation, or bounded expiry (preventing dual-active deadlock).
   Legacy peers sending empty `Target` receive the unchanged legacy reply with
   no hold; normal non-dual-active rolling-upgrade failovers remain seamless in
   both directions.

Cells:
- `pkg/cluster/dual_active_coord_19029_test.go`,
- `pkg/grpcapi/untargeted_failover_18559_test.go` (`TestUntargetedFailoverPeerYieldsBeforeAlreadyPrimaryReply18559`, flipped to assert zero ownerless window) and `pkg/grpcapi/untargeted_failover_19029_test.go`,
- `pkg/cli/untargeted_failover_19029_test.go`.

**Where the plain local resign (`ManualFailover`, unchanged) still runs.**
These forms never attempt the transfer:

| Case | Why |
|---|---|
| RG0 | Config authority with no forwarding: nothing to make before the break. The peer claims RG0 on its next heartbeat, as before. Reply unchanged. |
| This node does not own the RG | The form is the local resign hold, as before. |
| The peer is dead | Nobody to transfer to. |
| A request the peer forwarded to us | It is never re-proxied. |

**Cancellation.** A caller that cancelled or timed out (gRPC) gets its
context error, and no resign runs. This covers every local resign the
transfer path derives: the never-reached fallback, the dual-active resign,
and a transfer that failed after it was sent. (A caller deadline that
expires inside the proxy is reconciled like any proxy deadline, above, and
that outcome is returned; it never resigns either.) The plain local resigns in the
table above (RG0, non-owner, dead peer, forwarded) ignore the context, as
they always have on master. The in-process CLI has no caller context.

**"Reached" means the TCP connection was accepted.** That is the ONE
transport-absence test, and both frontends use it: `peerclient.ProbeFabricTCP`,
called from `Server.dialPeerReached` (gRPC, which `cli -c` reaches) and
`CLI.dialPeerReached` (in-process). A peer that accepted the connection and
then answered anything has been reached. That covers an `Unauthenticated`
GetStatus probe from fabric-token skew below the #18585 60 s refusal, a probe
slower than its 2 s, and any RPC error. Its answer is returned and the command
does not resign: the two frontends give the same peer the same outcome.

The gRPC dialer keeps the status a peer itself returned to the probe (for
example `Unauthenticated`), rather than a generic `Unavailable`, and a later
address's TCP failure does not overwrite it. So both frontends also return the
same code.

**Everything that reached the peer is returned to the operator, and nothing
resigns on top of it:**

- **The peer is not takeover-ready or not transfer-ready**, or its config is
  stale (#5563/#9569). It refuses before sending its request, and this node
  keeps the RG. Resigning to a peer that will not promote strands the RG: the
  #18731 class, the #9452 "owned by neither node" shape.
- **The outcome is unknown.** That is the #15081 deadline reconciliation's
  `codes.Unknown`. Its verify-before-retry text is passed through verbatim,
  because the transfer may still commit.
- **The transfer already demoted this node** at its applied-ACK and then
  failed. Its abort, or the #5079 lease, restores the node.
- **The RPC or the dial's probe failed after the connection was accepted.**
  It may have been delivered.

The failure keeps its gRPC code, and `clusterfailover.UntargetedTransferRefusal`
rewords it. The peer words its refusal about its own group ("local redundancy
group"); the text says "the peer's" instead. It ends with a `Next:` chosen by
`clusterfailover.ClassifyRefusal`:

- **Readiness** (not takeover-/transfer-ready, lost takeover readiness
  before the commit, config stale): on node M, check
  `show chassis cluster status` (Takeover ready / Transfer ready) and retry
  once ready.
- **In progress** (`failover already in progress for redundancy group N,
  please wait`): another failover of the group is running on the node that
  holds the reservation — node M when the peer itself holds it, or this node
  (`node <local> (this node)`) when the peer relayed back a `SessionSync`
  refusal from this node (#19033). Wait for it, check
  `show chassis cluster status`, and retry only if the group is not where you
  want it.
- **Election hold** (`kernel-upgrade election hold`, `#16016` unkeyed-authority
  grace expiry or recovery hold): when the peer itself holds the condition,
  node M has a node-wide election hold active and cannot take over any
  redundancy group (#19490) — check `show chassis cluster status` (and
  `show system kernel-upgrade` if a kernel-upgrade hold is active) on node M,
  resolve or wait for the hold to clear, then retry, and do not drain this node
  while node M is held. When the peer relayed back a `SessionSync` refusal from
  this node (for example, `#16016` unkeyed-authority grace expiry on this node,
  #19033/#19490), the advice names `node <local> (this node)` instead of
  blaming the peer. `RequestPeerFailover`, `RequestPeerFailoverBatch`, and
  `beginTransferPreActivation` (#1930 INC-2 defense in depth) all refuse before
  opening local forwarding or demoting the healthy owner.
- **Credentials** (`Unauthenticated` / `PermissionDenied`): almost always
  clock skew (#18585) or a control-link key mismatch. Check `chronyc tracking`
  and the NTP `server ... routing-instance mgmt` stanza on both nodes.
- **Anything else**: check the fabric path to node M and retry.

**Recovery when a transfer is refused.**
- Fix what the peer's reasons name (sync not primed, startup promotion hold,
  config not applied, a monitor failure, clock skew), then retry. The
  targeted `... node <peer>` form gets the same answer.
- `request system software in-service-upgrade` (`ForceSecondary` /
  `ForceSecondaryWithGen`) drains this whole node. It demotes EVERY active
  redundancy group here, RG0 included, and fails fast if no enabled RGs exist.
  It enforces peer-takeover-ready admission under `m.mu` both BEFORE and AFTER
  its unlocked session-sync barrier pre-hook (#19451, #19396): it enforces one
  unified peer-readiness policy across `ForceSecondary`, `HAState`, and
  `WaitForUpgradeHandoff`, refusing with `ErrPeerNotTakeoverReady` (demoting
  nothing) if the peer heartbeat is stale (older than
  `liveHeartbeatTimingLocked()` `interval*threshold`), if any active RG is
  missing from `m.peerGroups`, has `Weight <= ArmFloorWeight` (arm floor,
  monitor debt, peer drain, or peer kernel-upgrade hold), has failed
  `m.peerMonitors` for that RG, has an ineligible real wire state (`wireState`
  when `StateOverriddenLocally` is set, refusing genuinely
  `StateSecondaryHold`/`StateDisabled`/`StateLost` peers even during an active
  transfer-commit grace window), has `takeoverReady == false` (closed readiness
  gate or `#16016` election hold on a secondary, or `#9452` `DegradedPromoted`
  primary — cleanly promoted idle userspace primaries do not set
  `NotTakeoverReadyGroups`), or (for non-primary peer RGs) has an expired
  `heartbeatEchoLeaseUntil`. `HAState` / `GetClusterHAState` export
  `PeerTakeoverReady`, `PeerTakeoverReadyKnown`, `PeerWeight`, and
  `PeerMonitorFailures` per RG so rolling/rollback/kernel-drain drivers enforce
  peer readiness before `ForceSecondary`, and both `WaitForUpgradeHandoff` and
  `DrainComplete` reject a `#9452` fail-open `DEGRADED` peer primary, arm-floor
  weight, failed peer monitors, or stale peer heartbeat (#19396). On commit it
  clears stale inbound
  transfer-commit overrides/grace windows so peer `StatePrimary` heartbeats
  are never masked back to `StateSecondaryHold`. It also refuses a
  config-stale standby (#9569) and an active local kernel-upgrade hold
  (#19519). If `WaitForUpgradeHandoff` does not confirm peer takeover for
  every active RG within `DefaultUpgradeHandoffTimeout` (or the scripted
  caller's `--drain-deadline` passed via `handoff-timeout=<duration>`), both
  operator entry points (local CLI `request system software
  in-service-upgrade` and gRPC `SystemAction("in-service-upgrade")`) roll back
  only that drain generation's local weight-0 pin atomically via
  `RollbackForcedSecondaryGen(gen)` (restoring any pre-drain operator
  `ManualFailover` or `transferCommitRolePinned` pin and preserving any
  node-global kernel-upgrade hold, #15239/#19519), return an error, and print
  the recovery command (`request chassis cluster failover reset
  redundancy-group <id>`).
- No per-RG break-before-make escape hatch is left on an owner with a
  reachable peer. That is deliberate: a held RG is preferred to an ownerless
  one (#5640, #16592).

Cells:
- `pkg/clusterfailover/untargeted_test.go`;
- `pkg/cluster/peer_failover_election_hold_19490_test.go` and
  `pkg/daemon/transfer_preactivate_election_hold_19490_test.go`;
- `pkg/grpcapi/untargeted_failover_18559_test.go` and
  `pkg/cli/untargeted_failover_18559_test.go`. The `*RealPath*` cells drive
  the real fabric dial and `SystemAction` against an in-process peer on
  loopback.

## Failover timing by mode and event (CLAUDE.md authoritative)

- Default compiler mode is private-RG election over the control link, with RETH VRRP suppressed (`pkg/config/compiler_system.go:3134-3137`; `pkg/vrrp/README.md:950-964`).
- Heartbeat staleness is interval × threshold: runtime defaults are 100ms × 5
  = 500ms, and the deployed lab config is 200ms × 5 = 1s. Those raw thresholds
  do not describe silent-node-death detection while session sync stays
  connected: `syncSuppressesPeerTimeoutLocked` suppresses a timeout when
  last peer sync traffic is ≤2s old, capped at 5s continuous suppression.
  Since #18561 recency alone is not enough for a peer that has proved it
  answers a sync-level heartbeat (`PeerHeartbeatAckSupported`; every
  installed sync connection sends one heartbeat so the latch arms even on a
  busy link). At the first missed heartbeat (older than 1.5 intervals)
  `checkTimeout` sends ONE sync liveness probe for the window
  (`prearmPeerLivenessProbe`). On the timeout tick, if no sync frame newer
  than the probe has arrived, the timeout fires
  (`peerAnsweredLivenessProbeLocked`); if one has, the peer is alive and the
  window keeps the recency rule and the 5s cap with no further probes. A
  live peer thus has (threshold - 1.5) intervals for one round trip (700 ms
  in the lab's 200 ms x 5, 350 ms at the 100 ms x 5 default). A hard-killed
  peer whose sync socket is half-open is declared on the timeout tick
  (threshold plus up to one check of phase), provided the ack latch had armed
  and no frame the peer queued before it died arrives after the probe. The
  receiver checks staleness four times per heartbeat interval
  (`timeoutCheckInterval`, floored at 10 ms; #18561), so the phase is at most
  a quarter interval: 1.0-1.05 s in the lab, 0.5-0.525 s at defaults. With
  one check per interval it was 1.0-1.2 s / 0.5-0.6 s. The staleness rule is
  unchanged; only the time from crossing it to evaluating it shrinks. When no probe could be pre-armed
  (the late-heartbeat ticks fell inside a restart or boot grace), the probe
  goes out on the timeout tick and gets the same (threshold - 1.5) intervals
  before its silence counts. A sync connection installed while heartbeats are
  late is itself the answer (`resetPeerSyncSuppression` latches the proof
  until the next admitted heartbeat), so a peer that has just redialled is not
  re-probed and judged on one interval. A peer without ack support keeps
  the recency-only rule (up to max(threshold, remaining 2s window) plus one
  check, a quarter interval). `LivenessProbeStats` reports the latch and the probe counts, and
  `show chassis cluster information` prints them ("Liveness probes sent"). A
  process
  crash that closes sync, or an idle sync connection already >2s, falls back
  to the raw heartbeat threshold. Startup/restart grace can also defer
  handling. These are detection times, not end-to-end restoration SLAs
  (`pkg/cluster/heartbeat.go` `checkTimeout`, lines 1451-1516;
  `pkg/cluster/heartbeat_manager.go:790-832`;
  `pkg/cluster/heartbeat_suppress.go`;
  `docs/ha-cluster-userspace.conf:71-72`).
- Interface/IP monitoring is separate: a 1s poll requires 3 consecutive
  failed checks to mark down, with a default 5s hold-down after a state
  change. IP probes run at most 16 at once, each with an 800ms read deadline
  and 500ms cycle slack; larger target sets need additional 800ms probe waves,
  so this path can stretch beyond the heartbeat timing
  (`pkg/cluster/monitor.go:28-57,242-276,383-398,585-600`).
- Only legacy VRRP-backed mode (`no-private-rg-election`, unless
  `no-reth-vrrp` is also set) uses RETH VRRP's configurable
  `reth-advertise-interval` (30ms default). For a 30ms learned/current
  advertisement, the steady-state master-down timer is 3×advertisement +
  priority skew (>90ms and <120ms for priorities 1–255); only a
  non-preempting BACKUP starts with the 3s deaf interval. These are detection
  timers, not measured end-to-end failover times (`pkg/vrrp/vrrp.go:153-166`;
  `pkg/vrrp/instance_timing.go:17-41,112-128`;
  `pkg/vrrp/README.md:950-964`).
- Planned legacy VRRP shutdown sends three priority-0 advertisements; the
  backup arms a 1ms timer, and the run-loop test requires takeover within
  50ms (test constraint, not SLA). An orderly private-RG stop with a live
  peer resigns every RG (#18540). After the fail-closed actions, the
  stopping node installs the full-cost `__planned-shutdown__` debt (weight 0
  locally and on the wire) and sends a heartbeat at once. The peer normally
  promotes on that frame, including through its own ManualFailover hold,
  instead of waiting for heartbeat loss. The fallback to heartbeat-loss
  detection remains:
  - for a stop that never reaches that step (crash, SIGKILL, wedged);
  - for a lone node, which skips the resign;
  - for a peer carrying an #16592 aborted-transfer marker.

  A fresh hold and a live #18521 transfer lease are released by the resign
  frame's planned-shutdown marker.

  That fallback comes no sooner than the heartbeat threshold, and possibly
  later under the sync-recency guard. See "Planned-shutdown
  resign and peer-restart hold release (#18540)" above. Private-RG operator
  failover is a separate explicit peer-transfer/resignation path
  (`pkg/vrrp/instance.go:804-806`;
  `pkg/vrrp/instance_rx.go:155-174`;
  `pkg/vrrp/instance_prio0_run_test.go:143-149`;
  `pkg/daemon/daemon_run_shutdown.go:418-428`;
  `pkg/cluster/manager.go:1026-1077`;
  `pkg/cluster/failover.go:447-450`;
  `pkg/cluster/election.go:1022-1042`).
- The 500ms event debounce before priority updates is legacy VRRP-only
  (`pkg/daemon/daemon_ha.go:782-824`).

## Gotchas

- `Ready` and `TransferReady` are different gates. `Ready` allows VRRP to
  participate in election; `TransferReady` is the stricter gate for
  explicit operator-initiated `request chassis cluster failover`.
- **The RG0 authority is never config-stale against a push it refused as
  primary (#18610).** During a dual-active window the peer can push its config
  while this node is still RG0 primary; `handleConfigSync` refuses it
  (`cluster.ErrConfigSyncRejectedAuthority`). The receive edge has already
  raised `lastRecvConfigGen` (#5563), and M-2/#4151 keeps the applied mark
  pinned so the generation stays admissible if this node demotes. If this
  node instead STAYS primary, the peer (now secondary) never pushes again, so
  the received mark stayed above the applied mark indefinitely: every local RG
  read `Transfer ready: no (standby config stale ...)`, the refusal had armed
  the #6387 CF monitor failure, and a rolling upgrade started on the primary
  aborted with "peer is NOT takeover-ready". `configApplyLoop` now records such
  a refusal in `rejectedAsAuthorityConfigGen` instead of arming CF, and
  `TransferReadinessSnapshot.ConfigStale` ignores received generations up to
  that mark while this node is still the authority (`IsPrimaryFn`). Once it
  demotes they count again, so it is not promoted back before the new
  primary's push applies. The NACK (#7328) is still sent. An ordinary apply
  failure, on a primary or not, is unchanged. `resetRecvGen` clears the mark
  with the other generation marks. The refusal counts
  `ConfigsRejectedAsAuthority` (not `ConfigsApplyFailed`) and records
  `ConfigRejectedAsAuthorityLastGen`; the daemon's Warn names the generation
  and says whether the refused config differs from the active one, in which
  case the peer's version (including a commit made on the peer while it
  believed itself primary) is discarded here. Mixed-version escape: a primary
  still on a build without this fix stays stuck until it demotes, so demote
  it (`request chassis cluster failover redundancy-group 0 node <peer>`) and
  let the new primary's push apply before a rolling upgrade
  (`docs/in-place-upgrade.md`).
  Two edges (review of #18612): (1) the authority classification uses the
  role at RECEIVE (`configApplyItem.authorityAtReceive`), not at apply. A
  config received while this node was secondary and refused because a
  promotion landed before the apply loop reached it is the previous primary's
  last config, lost: it stays an apply failure (CF, stale, `ConfigsApplyFailed`)
  with its own Warn naming the generation. (2) The losing node is converged:
  the daemon's refusal clears the authority's (epoch x generation) push marker
  and re-runs the reconcile, paced at `configAckOverdueAfter`, so the loser
  receives the authority's config under a new wire generation, applies it,
  ACKs, and its own #9569 send debt is superseded. Without it the marker,
  claimed by the pre-split push, kept the loser divergent and its gate
  refusing the handovers it starts.
- **Every handover that promotes the peer refuses a config-stale peer
  (#9569).** The #5563 config-stale gate lives in `TransferReady`, which only
  the node that becomes primary evaluates, through `RequestPeerFailover`. The
  node-targeted form reaches it. So does the untargeted `request chassis
  cluster failover redundancy-group N` on the owner of a data RG with a live
  peer, which since #18559 runs that targeted transfer. Where the untargeted
  form still resigns locally (RG0, the never-reached fallback, see "The
  untargeted form on the owner runs the transfer"), and for
  `ManualFailoverBatch` and `ForceSecondary` (the ISSU drain and `request
  system software in-service-upgrade`), THIS node demotes instead and never
  consults it. For RG0 the stale standby was then promoted,
  refused the newer config the old primary pushed, and pushed its own older
  config back over the committed one.
  - The demoting node cannot read the peer's `ConfigStale`: heartbeats carry only
    per-RG priority, weight and state. The sender tracks the newest config
    generation it put on the wire and the highest generation the peer positively
    acknowledged as applied (`syncMsgConfigApplyAck`). `SessionSync.PeerConfigStale`
    remains true while the applied mark trails the newest sent generation.
  - `syncMsgConfigApplyNack` still reports apply failures and queue-full drops,
    but a NACK is diagnostic only; it cannot establish the peer's applied state.
    Re-pushing a newer config therefore does NOT clear the gate before the
    standby has actually applied it.
  - The standby sends the positive ACK only after the ordered apply callback
    succeeds and its applied high-water advances. A duplicate of the already
    applied generation re-ACKs it, recovering a lost response. While a config
    is in flight the sender remains fail-closed; only its matching ACK clears
    the gate.
  - A peer predating the type-40 ACK (28556c2b19) can never ACK, so the
    gate falls back for it to the pre-ACK semantics — stale iff the
    newest sent generation was NACKed (#16756). ACK support is
    advertised as `capFlag2ConfigApplyAck` in a second capability byte
    appended after the identity tail of `syncMsgPeerCapabilities`; the
    send's generation, capability-known state and ACK support are published
    as one coherent `lastSentConfigDebt16756` snapshot that survives
    incarnation retirement; unknown remains strict, while an explicit
    downgrade-on-reconnect selects the legacy fallback. The matching legacy
    NACK mark also survives retirement. Ungated config pushes serialize
    capability sampling, debt publication and socket write against capability
    advertisements, and a modern successor must ACK outstanding debt even if
    the send-time snapshot recorded legacy capability.
    The legacy refusal names the real cause ("peer predates config-apply ACK").
    With no session sync there is no push that could have failed, so
    handover proceeds as before. Crash takeover stays ungated.
  - A peer reboot voids only the ACK its PREVIOUS boot delivered (#18521).
    The applied mark is attributed to the boot that delivered it (the
    connection's #9818 capability identity, which precedes any ACK on the
    same ordered stream), and the BulkStart announcing a new boot
    (`notePeerBootIncarnation`) zeroes it only when a different boot — or an
    unattributed legacy peer — delivered it. The BulkStart is not ordered
    against the new boot's ACK: a restarted standby can apply and ACK the
    peer-connect push seconds before its first bulk starts, and zeroing that
    ACK left the debt standing with nothing to re-push an in-sync config, so
    failover onto the restarted standby was refused ("peer applied 0") until
    the next commit (`config_ack_reboot_order_18521_test.go`). An ACK the
    standby skips because the delivering connection is no longer active is
    now logged instead of silent.
  - An uncredited ACK no longer sticks (#18521). Only the newest send's ACK
    clears the gate, and only a NACK, a reconnect or a commit re-pushed —
    so a lost, skipped or discarded ACK refused failover onto an in-sync
    standby until the next commit. `PeerConfigAckOverdue` reports a
    connected ACK-capable peer that has left the newest send unacknowledged
    for 10s, and the daemon (`repushIfConfigAckOverdue`: reconcile tick, and
    on a stale-gate refusal) re-sends the last pushed config at its SAME wire
    generation, at most once per 10s and only as RG0 authority. The standby's
    duplicate path re-ACKs it without applying again, so neither node's config
    epoch moves (a new generation would re-apply and make the epoch guard
    refuse synced installs stamped with the older epoch). Counters
    `Config apply-acks sent / unsent` (standby) and `credited / ignored`
    (authority) name a future drop end to end.
  - A former authority's debt is superseded by the new authority's config
    (review of #18525 round 2). Only the RG0 authority re-pushes, but the
    gate runs on every demoting node, so a node that lost RG0 with an
    uncredited debt by a path its gate does not guard (a monitor-driven
    weight change) refused every later data-RG handover. Once it APPLIES a
    config the peer pushed, both nodes hold the peer's config and
    `supersedeSentConfigDebtByPeer` retires the debt; a later send records a
    fresh one. A duplicate re-ACK does not supersede (round 3): it never
    passes the apply handler's RG0-primary refusal, and it says nothing
    about this node's current config
    (`TestFormerAuthorityDebtSupersededByPeerConfig18525`).
- `TakeoverHoldTime` adds extra delay before election when this node would
  immediately preempt. Used to avoid election thrash on simultaneous boot.
- **A committed requested transfer wins over `preempt` (#10776).** Once the
  remote owner acknowledges commit, the requester keeps primary through the
  post-commit heartbeat grace and while the peer is not primary; the old owner
  stays secondary while it sees the requester primary, including its local
  transfer grace against a stale heartbeat. A peer-primary heartbeat returns
  the requester to normal election, and `ResetFailover` on the old owner clears
  its secondary pin so its higher priority may reclaim. Weight-zero, peer loss,
  and a new explicit transfer retain their normal precedence.
- **`ResetFailover` ends ALL of the RG's transfer-commit state (#14979,
  D34-04).** The reset cleared only `ManualFailover` / the role pin / the
  remote lease, leaving `transferOverrides`,
  `peerTransferCommitGraceUntil`, and `localTransferOutHoldUntil` armed.
  The override has no expiry and re-forces the peer to `SecondaryHold` on
  every heartbeat, so a peer that reclaimed primary after the reset was
  still rewritten down and the requester stayed dual-primary; and because
  `suppressPeerTimeoutForTransferCommitLocked` scans the whole hold map,
  one RG's stale hold suppressed peer-loss detection cluster-wide.
  `ResetFailover` now clears all three for the reset RG only (via
  `clearPeerTransferOutOverrideLocked`, keeping the override/snapshot
  pairing), before its election runs; other RGs' live transfers are
  untouched. `ResetAllFailover` inherits this via `ResetFailover`.
- **A single-RG `ResetFailover` must NOT clear the node-global
  kernel-upgrade hold (#15239, A56-01).** The hold is node-scoped — an
  unverified candidate kernel stays SECONDARY on every RG until the
  promotion marker confirms it — but `ResetFailover(rgID)` dropped it
  inline, so `request chassis cluster failover reset redundancy-group 1`
  (or `cluster-failover-reset:1`) on a candidate-trialling node made the
  whole node election-eligible and let it claim primary before
  xpf-kernel-promote verified the dataplane. `ResetFailover` now leaves
  the hold in place (its per-RG work — manual-failover clear, transfer
  state, weight recalc — still runs; the election stays held). The hold
  is released only by the promotion-marker reconcile
  (`ClearKernelUpgradeHold`), by `ResetAllFailover` (the orchestrator
  rejoin via `xpfd upgrade kernel rejoin` / `RejoinAndConfirm` ->
  `KernelRejoin` / `cluster-rejoin` and kernel self-recovery, which clears it
  synchronously before the per-RG resets, preserving the never-both-down
  property at the all-RG scope), or by the reboot to known-good where it is
  never re-set. Binary `xpfd upgrade --rolling` / `--rollback --rolling`
  failbacks and rejoin issue per-RG `cluster-failover-reset:<rg>`
  (`ResetFailover`) instead of `cluster-rejoin`, `HAState` /
  `GetClusterHAState` expose `KernelUpgradeHeld` and
  `KernelUpgradeHoldReason` so rolling drivers refuse held nodes up front and
  never confirm `LocalRejoinComplete` while held, and `ForceSecondary` refuses
  server-side while `kernelUpgradeHold` is active (#19519).
- **Removing an RG must stop its armed hold timer (#5245).** `SetRGReady`
  arms a per-RG `time.AfterFunc` takeover-hold timer whose closure captures
  the `*RedundancyGroupState` and re-runs election on expiry. `UpdateConfig`'s
  removal loop `Stop()`s and nils `rg.holdTimer` before `delete(m.groups, id)`
  — mirroring the `readiness.go` not-ready clear site and `Stop()`. Without
  this the closure keeps the removed group alive and still fires, running an
  election against removed state. Belt-and-suspenders: the closure also
  re-checks `m.groups[rgID] == rg` after taking `m.mu` (a timer that had
  already fired can race the teardown, since `AfterFunc.Stop()` does not
  cancel an in-flight callback) and no-ops if the group is gone or replaced.
- **`ManualFailover`/`ManualFailoverBatch` release `m.mu` for the pre-failover
  hook — a racing `ResetFailover` must not be clobbered (#5246).** Both take
  `m.mu`, mark `failoverInProgress`, then unlock to run the retryable pre-hook
  (which may sleep up to the retry timeout), re-lock, and write
  `State=SecondaryHold`. A `ResetFailover` in that unlocked window clears the
  failover and re-elects, but the trailing SecondaryHold write would silently
  overwrite it. Fix: a per-RG `failoverGen` counter — `ResetFailover` bumps it;
  the failover path snapshots it before unlocking and abandons its trailing
  write (single-RG returns nil; batch skips that member) if it changed. Keep
  `failoverInProgress` cleaned up on every exit path so a superseded failover
  cannot wedge the next one.
- **A supersede is a correct outcome, so the CALLER has to be able to see it
  (#8000).** The error is nil whether the failover applied or a reset claimed
  it, so `err == nil` cannot distinguish them: a batch with one superseded
  member reported a full handoff. `ManualFailover` therefore returns a
  `FailoverOutcome` (`FailoverApplied` / `FailoverSuperseded`) and
  `ManualFailoverBatch` a `BatchFailoverResult` naming which RGs `Applied` and
  which were `Superseded` (`Partial()` when any were). The singular operator
  paths — CLI `request chassis cluster failover` and the gRPC system action —
  print "was superseded by a concurrent reset; no failover performed" rather
  than reporting a failover they did not perform. `ManualFailoverBatch` has
  exactly ONE production caller, the peer-driven `OnRemoteFailoverBatch`
  callback, which logs the applied/superseded split. The remote callbacks also
  DISARM the #5640 fence barrier for each superseded member: a supersede
  enqueues no demotion event, so nothing will ever actuate that barrier and the
  applied-ack burns the full fence timeout before returning `timed out waiting
  for local fence actuation of redundancy group N` — a real error, naming the
  right RG, blaming the wrong subsystem. Applied members KEEP their barrier;
  disarming those would let the peer promote into the two-owner window #5640
  exists to close.
- **Owner-side transfer-out lease — a requester-side abort must not strand the
  demoted owner (#5079).** `RequestPeerFailover` drives the remote owner through
  `ManualFailover` (SecondaryHold, VRRP resigned) on the ACK, BEFORE the
  requester runs its own post-ACK readiness/commit checks. If a requester-side
  step fails after the ACK, `abortRequestedPeerFailover` rolls back only the
  requester's LOCAL override — it sends no abort frame to the owner, and the
  requester may roll back to a HEALTHY secondary. The pre-existing dual-resign
  guard in `electRG` never rescues this: it clears `ManualFailover` only when the
  PEER is itself resigned (weight 0) or in secondary-hold, not when the requester
  is a healthy secondary — so the owner would sit in secondary-hold forever and
  the cluster is left with NO primary (both secondary). Fix: the owner arms a
  **reqID-bound auto-restore lease** (`ArmRemoteTransferOutLease`) when a REMOTE
  request demotes it; the matching commit clears it (`ClearRemoteTransferOutLease`,
  reqID-bound so a stale commit cannot clear a newer request's lease). If the
  lease expires with no commit — abort, requester crash, or fabric loss — `electRG`
  restores the owner (clears `ManualFailover`, restores monitor-derived weight,
  re-elects). This is receiver-only self-healing: NO new wire frame (the reqID
  already rides the failover request/commit payloads), so no mixed-base
  compatibility concern, and it defends against requester death/partition that an
  abort frame could not. Only a REMOTE transfer-out arms a lease; `ManualFailover`
  / `ManualFailoverBatch` / `ForceSecondary` / `ResetFailover` clear any stale
  entry at their demotion/reset site so a deliberate operator or ISSU hold is
  never auto-restored (`ResetFailover` clears it for map hygiene — its restore is
  already gated on `ManualFailover`, which the reset clears; #6301). The lease
  duration (`SetRemoteTransferOutLeaseDuration`, default
  `DefaultRemoteTransferOutLease` = 30s, floored at 15s) is sized above the
  requester's worst-case post-ACK commit latency (local commit-ready settle +
  commit round-trip) so a legitimate slow commit never trips it. The upstream 20s
  failover-ACK cap (`failoverAckTimeout`, `sync.go`) further bounds this: if the
  owner's actuation barrier delays the applied-ack past 20s the requester times
  out and sends NO commit — the exact stranded case the lease-expiry restore
  handles — so a large actuation registry timeout cannot delay a real commit past
  the lease. reqID is threaded
  into `OnRemoteFailover`/`OnRemoteFailoverBatch`/`OnRemoteFailoverCommit`/
  `OnRemoteFailoverCommitBatch` (`sync.go`) to arm/clear it.
- **An in-flight peer-requested transfer owns the owner's hold (#18521).**
  While the reqID-bound transfer-out lease is LIVE, `electRG` does not run the
  2s dual-resign / peer-yielded clear ("clearing manual failover (peer also
  yielded)"); only the matching commit, the matching abort, lease expiry, peer
  loss or an operator reset release the hold. The 2s timer runs from the
  owner's demotion, but the requester legitimately advertises secondary-hold
  until the owner's applied-ACK reaches it (its own pre-request hold is
  released only then, and the ACK waits on the owner's demotion actuation) and
  then spends up to `localFailoverCommitTimeout` (3s) in its local commit
  settle. A demotion that took >2s to actuate cleared the hold mid-transfer,
  ordinary election re-promoted a higher-priority owner, and the commit failed
  with "still primary locally". A requester advertising PRIMARY during its
  commit window never tripped the timer (no peer-yield predicate matches), so
  the race needs the requester's pre-request hold or weight 0. An operator
  hold (no lease) keeps the 2s rescue. The hold applies only while the
  session-sync connection set that carried the request is still installed
  (`transferChannelIntactLocked`): `ArmRemoteTransferOutLease` binds the lease
  to the published sync source and its connection-slot removal generation
  (`SessionSync.TransferChannelGen`, advanced by `setConnSlotLocked`, the only
  production writer of a slot — `TestConnSlotWritesGoThroughTheSetter18525`).
  Commit and abort frames are written once and never re-sent, so one queued
  on a connection that was then torn down is gone, and a FRESH connection
  cannot deliver it. Keying the hold on "sync connected" (the first review
  round) let a redial that beat the owner's next election re-arm the
  lease-long hold while the requester sat in its restored hold — no primary
  for up to the lease (review of #18525 round 2). Once the binding breaks
  (sync down, the request's connection torn down or superseded, a new
  SessionSync published) the owner falls back to the pre-#18521 floor: the
  2s rescue and the lease expiry. That rescue fires only while the requester
  advertises secondary-hold or weight 0, so it does not re-promote the owner
  over a requester that already promoted itself and is waiting for its
  commit ACK on the new connection; that commit still lands. It CAN fire
  while the requester is still in its pre-request hold waiting for the
  applied-ACK — the binding breaks during a slow demotion actuation — and
  before round 3 the owner then sent "applied" anyway, because the
  actuation barrier resolves on the queued demotion edge: both nodes primary
  until the commit was refused (review of #18525 round 3; master's
  unconditional rescue has the same window in every slow-actuation
  transfer). The applied-ACK is now sent only while
  `RemoteTransferOutStillHeld` (lease armed for that reqID, hold still set);
  otherwise the requester gets "failed" and keeps its hold. The residual is
  the ACK's flight: a binding that breaks after "applied" is sent and before
  the requester has promoted. Filling an empty slot (the other fabric
  connecting) removes nothing and keeps the binding. Cells:
  `failover_inflight_hold_18521_test.go`.
- **A requester-side abort must not re-promote the requester (#15164,
  B22-01).** The lease above restores the OWNER, but it did nothing for the
  requester: after `abortRequestedPeerFailover` the requester had reported
  the failover as failed and demoted, yet the owner kept advertising
  `StateSecondaryHold` under its lease, so `electRG`'s "Peer transfer out"
  arm promoted the requester again on the next heartbeat — and under
  preempt the owner reclaimed the RG at lease expiry, an unrequested second
  move. Fix, both halves reqID-bound: (1) the abort now sends an abort frame
  (`syncMsgFailoverAbort` / `syncMsgFailoverBatchAbort`, additive — an old
  peer ignores it and the lease remains the fallback) and the owner
  restores promptly in `AbortRemoteTransferOut`; a stale abort whose reqID
  does not match the armed lease is a no-op, and a committed transfer has
  already cleared the lease so a late abort cannot undo it. (2) The
  requester records the aborted reqID (`abortedPeerTransferReqID`) and
  `electRG` refuses "Peer transfer out" while the peer still advertises
  that hold. Post-commit abort markers expire when the peer stops advertising
  secondary-hold. Failed pre-commit fence markers (#17713) also survive owner
  restoration heartbeats that report ordinary secondary: that state does not
  prove the owner reclaimed primary after aborting to ordinary election. A
  session/sequence-newer primary report after an observed hold, a later
  acknowledged transfer, or reset, peer loss, or RG removal resolves that
  transfer epoch. The abort send is best-effort and never masks the original
  failover error.
- **An aborted node-targeted failover must demote the requester it
  already promoted (#16818, R3-F08-01 — #15164 residual).** The marker
  above only refuses FUTURE promotion; it did not undo a promotion the
  local commit had already applied, because
  `abortRequestedPeerFailover` re-ran the election only when it restored
  a peer snapshot. Restoring the pre-request PRIMARY snapshot turned the
  demotion into a dual-active decision a higher-priority requester wins,
  and restoring the owner's hold snapshot (its hold heartbeat seen
  before the commit) ran no election at all — so
  `RequestPeerFailover` reported failure while the RG had moved,
  possibly to a node whose local commit-ready settle had just failed.
  Both abort paths (single and batch) now run the election
  unconditionally, after recording the marker and restoring any local
  hold: the #16592 aborted-marker arm in `electRG` demotes a primary
  requester ("Peer transfer aborted") regardless of the restored
  snapshot, and demoting before the abort frame is sent closes the race
  where the owner's restored non-hold heartbeat would expire the marker
  in `applyTransferCommitOverridesOnPeerStateLocked` before any election
  applied it. A lost abort frame still leaves the documented ownerless
  window bounded by the #5079 lease; on delivered rows the owner is
  restored promptly as before. Pinned by
  `failover_abort_16818_test.go` (both priority orderings, both post-ACK
  abort causes, abort frame delivered/lost, hold heartbeat before/after
  the commit, plus the batch form).
- **An aborted transfer whose old owner never re-promotes is retried
  (#18715).** The #17713 fence above resolves when the old owner reclaims
  PRIMARY after an observed hold. An owner that does not re-promote never
  sends that frame. Two shapes reach that state: a requester that out-ranks
  the owner (ordinary election keeps the restored owner secondary;
  `TestFailedFenceRestorationKeepsHigherPriorityRequesterFenced17713` pins that
  step), and an owner in dataplane-arm debt (#12164, a wedged helper, #18701),
  which yields to the healthier requester. Both nodes then sat secondary until
  an operator reset the requester.

  **The sequence.** The operator's `request chassis cluster failover
  redundancy-group <N> node <requester>` returns its abort error, exactly as
  before. Then:
  1. The requester (`transfer_retry_18715.go`) starts a retry chain when all
     of these hold continuously, judged on every admitted heartbeat after its
     election:
     - it holds the aborted marker;
     - neither node is primary;
     - it can serve the group: election-ready, no arm debt of its own, no
       hold, weight above 0. When both nodes are sick, a retry achieves
       nothing.
  2. The first attempt waits a quiet period: two heartbeat timeouts, floored
     at 5 s. That lets the abort's own restoration play out. An owner that
     CAN re-promote advertises PRIMARY within one interval, which resolves
     the marker and cancels the chain. A dying peer is declared lost before
     the retry. The floor also exceeds the owner's 2 s dual-resign rescue and
     the requester's 3 s commit-ready window.
  3. Each attempt is the ordinary `RequestPeerFailover` sequence. It commits
     only on the owner's applied ack. A #18715 owner acks a request for a
     group it does not own only after it confirmed its own dataplane inactive
     (`pkg/daemon/README.md`, "A transfer request for a group neither node
     owns"). So a retry can never make a second owner.
  4. A failed attempt re-arms the marker under its own reqID, and the chain
     adopts it. The chain backs off 5 s, 10 s, 20 s, then every 30 s, and
     never gives up while the condition holds: an ownerless group is an
     outage. At 0.2/s or less, the owner-side transfer request, session-sync
     barrier and rg_active write stay inside the control-socket budget.

  **Epoch.** A chain belongs to one marker reqID and to the group's operator
  epoch. Every operator failover or reset entry point bumps that epoch:
  `ManualFailover` (also when serving a peer's request), the batch forms,
  `RequestPeerFailover`, `ResetFailover` and `ForceSecondary`.

  The epoch moves only once a command is ADMITTED: it has won the failover
  reservation, or it is a reset (which has none). So a command refused at
  admission has no side effects. For example, `failover already in progress`
  while a retry attempt holds the reservation leaves the chain intact, and
  the attempt still commits. A command that is admitted and then fails later
  (in its pre-hook, say) has still moved the epoch. This opens no window
  where a successful operator action fails to cancel a retry:
  - while an attempt is in flight, it holds the reservation, so every
    reserving command is refused visibly, with an error, rather than
    silently overtaken;
  - a reset needs no reservation, and the attempt's commit-time re-check
    catches it;
  - `ForceSecondary` supersedes the reservation and moves the epoch once it
    holds it.

  The chain ends the moment any of these happens: the marker clears, the
  epoch moves, the peer is lost or restarts, the group is removed, or the
  owner goes primary.
  An attempt re-checks its epoch under `m.mu`, both at the reservation and
  again inside the commit's critical section. An operator decision that lands
  while an attempt is in flight therefore aborts it instead of being
  overridden. A newer operator request for the same group is refused by the
  in-flight reservation (`failover already in progress`); it is not
  silently overtaken.

  **What an operator sees.** The first attempt logs a WARN:

      cluster: an earlier failover of this redundancy group to this node was aborted, and the peer has not taken the group back, so neither node is primary for it; retrying the transfer to this node ... (#18715)

  It carries `rg`, `aborted_req_id`, `reason` and `ownerless_for`. Later
  attempts log at Debug. A commit logs `transfer retry committed`, and a
  cancellation after any attempt logs at Info with the reason. While a chain
  exists, `show chassis cluster status` prints an indented sub-line under the
  node row (the #8206 layout holds):

      Transfer retry: pending (transfer <reqID> aborted and the peer has not taken the group back (peer secondary, weight 1); <n> attempt(s), next attempt in <t>)

  It ends with the last error, if there was one. An attempt that is due but
  waits for another failover's reservation shows `deferred (failover in
  progress)`. The event history records the first attempt and the commit.

  **The owner's prior hold.** The owner-side accept
  (`ManualFailoverOwnerless`) may find the group already held: an operator
  `Manual` hold, or the ISSU drain pin from `ForceSecondary`. Every
  transfer-out exit clears `ManualFailover` and `forcedSecondary`: the abort
  (`AbortRemoteTransferOut`), lease expiry (`electRG`), and the commit
  (`FinalizePeerTransferOut`). So the accept records the hold it found
  (`ownerlessPriorHolds`, keyed to the reqID):
  - abort and lease expiry give it back exactly;
  - a commit spends a `Manual` hold but keeps the drain pin, without a
    commit-role pin, because the pin would arm the #15734 rescue that clears
    the hold;
  - an accept that lands while an earlier one still parks the group (a lost
    abort frame) carries the earlier record over, instead of recording the
    earlier accept's own hold;
  - any newer failover, reset or drain, the dual-resign rescue, peer loss and
    RG removal drop the record.

  Refusing the accept on a drained node instead would put the trap back
  during ISSU.

  **Mixed versions.** An owner older than #18715 rejects every retry, as it
  rejected any request for a group it does not own. The requester keeps
  retrying with backoff, and nothing else changes: the trap is the same as
  before #18715, and a reset on the requester still ends it. A requester
  older than #18715 never retries.

  Cells: `transfer_retry_18715_test.go`, with two real Managers:
  - convergence from the arm-debt trap when the late write lands, after a
    slow write, across a watchdog kill and restart, and when the helper
    answers again (then the owner re-promotes). Each row has exactly one
    owner at the end and no round with two over at least 40 rounds;
  - the #17713 higher-priority-requester shape converges;
  - an old owner is retried with growing backoff, never dual;
  - a requester in arm debt does not retry, and resumes once it re-arms;
  - a pending retry never fires after an operator decision (back to the
    sick node, a local failover, a reset);
  - a failed operator action restarts the epoch, and one refused at
    admission leaves the chain intact, for `ManualFailover`,
    `RequestPeerFailover` and both batch forms;
  - the owner's prior hold: the drain pin survives abort, lease expiry and
    commit; a Manual hold comes back after abort and lease expiry; a node
    with no hold is left unheld, including across chained accepts;
  - a due attempt held back by another failover shows as deferred;
  - a reset during an in-flight attempt blocks its commit;
  - the owner-side predicate: freshness, peer primary, re-checked under the
    hold lock;
  - the requester drops an ack whose reqID is not its current request;
  - the status line;
  - the production goroutine launch, run under `-race`.

  The control cell with attempts dropped stays ownerless. Each of these
  mutants fails a cell: no retry, no freshness check, no peer-primary check,
  no re-check in the hold section, a no-op operator epoch, no admit at the
  commit, a retry that gives up, no status line, ignoring the requester's
  own arm debt, a bump before the reservation at each operator entry point,
  dropping the prior-hold restore at abort or lease expiry, dropping the
  drain pin at commit, recording a chained accept's own hold, and no
  deferred status.
- **The ISSU drain pin is a state fact, not a derived weight (#16743).**
  `ForceSecondary` sets `forcedSecondary` alongside `ManualFailover` and
  `Weight=0`. While set, `recalcWeight`, `debtDerivedWeightLocked`, and
  `reconcileMonitorDebtsLocked` keep the weight at 0 instead of recomputing
  it from monitor debt. Before this, any commit or peer config sync with
  interface monitors fed every monitor through `SetMonitorWeight` ->
  `recalcWeight` (daemon apply tail), restoring weight 255 on the drained
  node; its heartbeat then advertised 255 at the higher priority, the peer
  preempt-yielded, and the drained node's `ManualFailover` arm parked it
  secondary — zero owners after the CLI had reported the drain complete.
  The pin is cleared wherever `ManualFailover` is deliberately cleared:
  `ResetFailover` (hence `ResetAllFailover`), peer loss in
  `handlePeerTimeout` (including the #15211 fence-abort snapshot/restore),
  the electRG dual-resign/lease restores, a peer-transfer request consuming
  the hold (snapshot carries the flag + pinned weight so a failed transfer
  restores both, #10004/#10245), `FinalizePeerTransferOut`, and
  `AbortRemoteTransferOut`. Plain `ManualFailover` does NOT set it — that
  path preserves monitor-derived weight. Pinned by
  `force_secondary_pin_16743_test.go` (two real managers, real heartbeats,
  preempt + non-preempt rows).
- **The applied-ack is the promotion gate, not the heartbeat (#16592,
  R3-B22-01 — #15164 residual).** The #15164 fix above covered only the
  post-ACK abort exits: the request-ACK error exit (`reqID, err := fn(...)`)
  returned bare, so a FAILED ack (owner fence not actuated) or a 20s ack
  timeout left no abort marker, and the owner's secondary-hold heartbeat
  promoted the requester via "Peer transfer out" anyway — including
  mid-request, before any ack, while the fence was still pending. Three
  parts close it: (a) `electRG` refuses "Peer transfer out" while
  `failoverInProgress[rg]` is held by an in-flight `RequestPeerFailover`
  (promotion happens only in `commitRequestedPeerFailover` after
  `failoverAckApplied`); (b) every `fn` error exit, single and batch,
  records `abortedPeerTransferReqID` and sends the reqID-bound abort —
  `SendFailover`/`SendFailoverBatch` return the reqID on ack timeout (and
  on a failed ack) so the abort can be bound; zero denotes a request
  rejected locally or a failed send. The abort marker blocks every
  promotion arm, not just "Peer transfer out": falling through to ordinary
  election would promote a higher-priority non-preempt requester on the
  same stale hold. (c) When the owner's fence barrier downgrades the ack
  to failed, `handleRemoteFailover` restores the owner via the same
  reqID-bound abort path before replying, so failure is symmetric and the
  owner returns toward primary instead of waiting out its lease. The
  stale #5640/#6177/#6371 "the peer holds" comments were corrected: a
  failed ack alone never held the requester.
- **Every requester-side failure after `applyPeerTransferOutOverrideLocked`
  must roll the override back — including the commit's own election failure
  (#6527).** `commitRequestedPeerFailover` /
  `commitRequestedPeerFailoverBatch` arm the override BEFORE calling
  `runElection`, then return an error if the local RG did not reach primary.
  The batch caller already aborted on that error; the single-RG caller
  returned it bare and leaked the override. There is no expiry for
  `transferOverrides` — `applyTransferCommitOverridesOnPeerStateLocked`
  re-forces the peer to `SecondaryHold` on EVERY subsequent heartbeat with no
  time bound (unlike `peerTransferCommitGraceUntil`, which does expire) — so a
  leaked entry makes `electRG` take its "Peer transfer out" arm forever and
  self-promote this node as soon as whatever failed the election clears. Both
  nodes then hold the RETH VIP and virtual MAC, persistently. The failure is
  reachable without any fault injection: `RequestPeerFailover` releases `m.mu`
  around the fabric round-trip, `commitRequestedPeerFailover`'s re-check is
  `IsReadyForTakeover` (Ready/ReadySince only — it does NOT read weight), so an
  interface-monitor debt landing in that window passes readiness and then loses
  the election on the "Local weight 0" arm. The rollback is reqID-matched and a
  no-op on the two error returns that precede the override, so calling it on
  every commit error is safe. Invariant for future edits: the single-RG and
  batch request paths must agree on rollback at every failure point;
  `TestRequestPeerFailoverCommitFailureRollsBackOverrideOnBothPaths`
  (`failover_commit_rollback_6527_test.go`) binds the agreement rather than
  either copy.
- **The override must also not outlive the PEER INCARNATION that granted it
  (#6656).** #6527 above closed the requester-side commit-failure leak. It did
  not bound the override generally, and `handlePeerTimeout` — which already
  clears `ManualFailover` on every RG with the reasoning "the peer is dead, so
  the surviving node MUST be able to take over", plus `peerGroups`,
  `peerMonitors` and both peer version fields — left this one armed.

  That is the other half of the same transfer: `ManualFailover` parks the LOCAL
  node, `transferOverrides` forces our view of the PEER. Because it has no
  expiry and is re-applied to the rebuilt peer-group map on every heartbeat, an
  override that survives peer loss means the peer reconnects — a reboot, a
  rolling deploy, or simply a new process — and from its FIRST heartbeat this
  node overwrites its reported state with `SecondaryHold`, `electRG` takes the
  "Peer transfer out" arm, and this node self-elects primary regardless of what
  the peer says. `FormatStatus` renders the POST-override `m.peerGroups`, so the
  operator sees a healthy primary row whose session table is empty while the
  peer carries the traffic.

  `handlePeerTimeout` now clears it, after the two
  `suppressPeerTimeoutForTransferCommitLocked` consultations have declined so an
  in-flight commit keeps its suppression window. The time-bounded maps
  (`peerTransferCommitGraceUntil` / `localTransferOutHoldUntil`) are left alone:
  they expire on their own, and clearing them would shorten a window a live
  transfer may still be inside.

  Note for whoever investigates the next occurrence: `reassert_primary_node0`
  (`test/incus/cluster-setup.sh`) issues
  `request chassis cluster failover redundancy-group <rg> node 0` for EVERY RG
  on node0 after EVERY rolling deploy and swallows errors, so the arming step is
  routine rather than exceptional. And `RequestPeerFailover` early-returns
  "node is already primary" without touching the peer, which is why re-issuing
  the same failover to diagnose the state changes nothing.
- HA delete-sync queueing (helper session-delta closes in
  `daemon_ha_userspace_stream.go`, and commit-time policy invalidation) must
  not block, and must log at `slog.Debug` — earlier `slog.Info` flooded at
  15 req/s and drowned out real diagnostics (per CLAUDE.md logging rules).
- **`Manager.Start` must NOT hold `m.mu` across the monitor's `Stop()` (#4828).**
  The `Monitor` poll goroutine calls back into `SetMonitorWeight`, which takes
  `m.mu`; `Stop()` joins that goroutine via `wg.Wait()`. Holding `m.mu` while
  waiting for the goroutine to exit is an AB-BA deadlock (any config reload
  racing a monitor state-change permanently freezes the manager). `Start`
  therefore serializes on a dedicated `monStartMu`, takes `m.mu` ONLY to swap
  the `m.monitor` pointer, then runs the old `Stop()` / new `Start()` outside
  `m.mu`. This mirrors the `hbStartMu` discipline `StartHeartbeat` uses for the
  same reason (#4033). Any future method that both takes `m.mu` and joins a
  goroutine that re-enters the manager must follow the same split.
- The incremental sync sweep (`sync_conn_sweep.go`) normally re-syncs a session
  only on `val.Created >= threshold`; it deliberately does not re-publish an
  established flow on packet activity (`LastSeen`) (#270 narrowed this). A
  negotiated primary-liveness scan re-walks the session mirror at most every
  10s (or half the shortest receiver-safe owner-session timeout, bounded to
  1s) and sends a low-rate, phase-staggered refresh for an existing owner-RG
  row. The primary's authoritative session-row presence is the liveness
  evidence; the mirror's `LastSeen` may lag due to budgeted refreshes.
  Per-session refresh cadence uses the tighter of the primary row's effective
  timeout and the receiver's effective import timeout. UDP/ICMP and TCP
  opening/closing/TIME_WAIT windows track the applied dataplane flow profile;
  it is seeded from and refreshed only by the reconciled capture authority, so
  a worker-deferred candidate cannot advance the sender timer. TCP
  handshake/close state is restored from sender memo before cadence and due
  checks because the BPF mirror omits it.
  A queued row's faster cadence survives concurrent scan publication, and both
  single- and dual-fabric constructors initialize the buffered wake channel.
  Capability discovery also wakes/re-caps an idle timer. The marker is sent only
  to a peer advertising the capability and is propagated to the
  synthesized reverse companion, so both imported halves renew the standby
  HOLD clock without treating the snapshot as packet activity. When refreshes
  stop, the Rust timer wheel's stale-synced ceiling (#2120,
  `userspace-dp/src/session/expire.rs`) still reaps a lost-Close twin. Do not
  restore `LastSeen`-based re-sync: that would re-introduce the per-second
  control-socket contention #270 removed.
- Session-sync key-only delete messages use `SessionStore.DeleteWithCompanions*`.
  Bulk stale reconciliation must use the known-value batch delete path through
  `SessionStore.ReconcileClusterBulk`, which deletes with the iterator's
  `(key,value)` snapshot. Reverse-session, DNAT/DNATv6, and persistent-NAT
  side effects are backend-owned; do not add local map cleanup in
  `pkg/cluster`.
- **Install-generation delete guard (#2170, #2221)**: every session install and
  every delete carries a per-`(sender,key)` monotonic install generation as a
  length-gated trailing `uint64` (see `docs/sync-protocol.md`). The sender
  (`sync_conn_gen.go`/`sync_bulk.go`) stamps installs from a single boot-seeded
  counter. A delete draws a **fresh, strictly-greater** generation
  (`takeDeleteGenV4/V6` → `nextInstallGen`) rather than echoing the install's
  stamp, so a delete always out-ranks the install it cancels — this is what makes
  a reordered delete/install pair orderable (#2221). The comparison is always
  same-`(sender,key)`-domain, even across an ownership change.
  The receiver keeps the authoritative per-key stored generation in
  `SessionSync.recvGenV4/V6` (the BPF C struct stays generation-free) and the
  apply layer refuses a delete whose generation is **strictly older** than the
  stored entry (`deleteClusterSynced*`, `DeletesStaleIgnored`) and refuses an
  install that would regress the stored generation (`installClusterSynced*`,
  `InstallsStaleIgnored`). Equality applies; `gen == 0` on either side falls
  back to today's unconditional behavior (rolling-upgrade safe). This stops a
  journaled/deferred delete for a closed flow from killing a same-5-tuple
  replacement that was re-synced with a newer generation. Do NOT reuse the
  synthesized `SessionID` for this — it is non-monotonic
  (`now_seconds<<16|slot`) and collides on same-second/same-slot reuse.
  **#2221 (same-generation reorder residual):** an applied non-zero delete now
  records the delete generation as a **TOMBSTONE** in `recvGenV4/V6` (it does not
  evict). A reordered install of the very session that delete cancelled carries
  the OLDER install generation and is refused by the install guard, so the
  standby converges to the master's state (session GONE) regardless of
  install/delete arrival order; a genuinely newer incarnation (re-stamped by a
  later sweep) carries a higher generation and still installs (last-writer-wins).
  A `gen == 0` (legacy) delete still evicts. The generation maps start bounded by
  `genGuardMapDefaultCap` (200000) and grow on full-of-live demand toward the
  `genGuardMapCap` ceiling (half of `dataplane.MaxSessions`, moved from the deleted `pkg/conntrack` in #17155; #9915 F-044). On overflow the map is NEVER cleared (#2198 F1): an
  existing key updates in place, and a live entry is never dropped.
  **Tombstones age out oldest-first (#9719).**
  - A tombstone never frees its entry. So a long-lived connection used to fill the
    receiver map with tombstones of closed sessions, then skip-record every NEW
    key, leaving the ordering guards off for all new sessions until the next bulk.
  - Now a new key at the cap first evicts the OLDEST tombstone
    (`genTombstoneOrder`, counted in `GenTombstonesEvicted`) and is recorded.
    Only when no tombstone is left does it skip-record (degrading to safe gen-0)
    and bump `GenMapOverflow`.
  - Evicting the oldest tombstone re-opens only that old key's reorder window.
  - The sender's stamp map has the matching arm. Once it has overflowed, a
    delete for an unstamped key carries a fresh generation instead of 0, because
    the key may be a live session whose stamp was skipped. The receiver also RESETS `recvGenV4/V6` when the
  peer begins a bulk transfer (`resetRecvGen` from the `syncMsgBulkStart`
  handler, #2198 F2) so a rebooted peer — whose monotonic-seeded counter
  legitimately restarts lower — has its cold-start bulk re-prime accepted instead
  of refused as stale (the stale-RETAIN inverse of #2170), and so a delete
  tombstone never permanently blocks a legitimate cold re-prime.
  **Apply atomicity (#9715).** Every installed fabric connection runs its own
  `receiveLoop`, so while the sync stream moves between fabrics two loops can
  apply the same key at once.
  - Each install (guard → dataplane write → record, or rollback) runs under
    `applyMu`. So does each delete (guard → dataplane delete), and the
    `resetRecvGen` map reset.
  - Before this, the #2198 F3 note assumed a single-threaded apply. An older
    install parked in its write could regress the stored generation and content,
    after which an older delete was admitted.
  - `applyMu` is uncontended while one loop applies.
  - Lock order: `applyMu` → `recvGenMu`.
- **Close-class resend memo (#9412)**: `stampInstallGenV4/V6` also keeps a resend
  from REGRESSING a session's TCP close class.
  - **Why.** The sweep and the bulk window send from the BPF mirror, whose
    `TCPCloseClass` is always `0`. Without the memo, a session that closed inside
    one sweep window reached the peer as Open(0), then Update(CLOSING), then a
    sweep frame with 0: back to the established window.
  - **What.** The memo (`closeClassSentV4/V6`, `sync_close_class_9412.go`) is
    keyed by (key, `SessionID`). It raises a lower class to the one already sent
    for the SAME incarnation.
  - **`SessionID` is used for identity EQUALITY only, never for ordering.** The
    caution above against ordering by it still stands.
    - Since #6198/#6311, no two incarnations share an id.
    - The delta path (`adoptedOrLocalSyncedSessionID`) and the mirror row
      (`publish_conntrack.rs`) carry the same helper id.
    - A mismatch or `0` makes the memo not apply. That fails toward class 0 (the
      pre-#9412 window), never toward an early reap.
  - **Not the generation.** The generation cannot key it, because every send draws
    a fresh one.
- **TCP-handshake-state resend memo (#10888)**: BPF mirror rows do not carry
  the sync-only `TCPHandshakeState`, so sweep and bulk resends need the same
  kind of recovery as close class.
  - `tcpHandshakeSentV4/V6` preserves the greatest sent stage for the same
    `(key, SessionID)`; a changed incarnation resets it, and state 0 is not
    memoized. The stage is restored on mirror-based resends, not derived from
    `tcp_flags`.
  - A received state update advances the memo from OPENING (1) through either
    pending stage (2/3) to ESTABLISHED (4). Unknown wire values normalize to
    ESTABLISHED for legacy-compatible imports.
  - **SessionID is identity equality only, never ordering.** As with close
    class, the generation cannot key this memo because every send draws a fresh
    one.
- **Import lifetime.** Reimporting the same `SessionID` at the same handshake
  stage and close class preserves `last_seen_ns`, so periodic sync sweeps do not
  slide an opening deadline. A stage or close-class transition starts a fresh
  inactivity window. #16043: the same-id fence also covers non-TCP sessions
  and legacy TCP imports carrying no handshake state — a same-id re-import
  of any protocol preserves the idle anchor, while a zero wire id (no
  identity to match) or a changed id (new incarnation) anchors fresh.
- **Lifetime and locking.** Close-class and handshake-state memos are evicted in
`takeDeleteGenV4/V6`. Both are bounded by the effective sender cap
(`sentCap()`), which starts at the default and grows only on full-of-live
demand; both are held under `genSentMu`, inside the sections that already took
it.
  - **The one arrival order identity cannot see.** An old incarnation's own
    closing frame can land after a reused tuple's newer frame. The install guard
    above refuses it (`TestLateOldIncarnationCloseFrameIsRefused9412`).
- **The generation guards are REORDERING guards, not ownership guards (#9048)**:
  and reading them as the latter is the natural mistake, because on a
  dual-primary split they are the thing standing where an ownership guard
  should be. `stored == 0` means *"I have no ordering information for this
  key"*, not *"this delta is safe"* — `recvGenV4/V6` is populated solely by
  `recordInstalledGenV4/V6`, i.e. prior PEER installs, so a session this node
  created ITSELF has no stored generation and both guards admit anything for
  it. That is correct for the question they ask: with no prior peer install
  there is nothing to order, and refusing on gen-0 would break every
  legitimate first install and every legacy sender — which is what the
  `gen == 0` arms above are for. *"May this peer touch a session this node
  owns and is forwarding for?"* is a different question with different inputs
  (local origin + local HA state), and it is answered one layer down in the
  dataplane helper where both facts live:
  - **install** — `SessionTable::upsert_synced_with_origin` refuses to clobber
    a local-origin entry unless `synced_entry_allows_local_replace` says the
    incoming entry's owner RG is not locally forwarding-active.
  - **delete** — `handle_delete_synced` refuses to tear down a local-origin
    entry whose owner RG **is** locally forwarding-active, counting
    `peer_delete_refused_local_owned` (#9048). Before that, only the INSTALL
    verb had a guard; the asymmetry was invisible because the two verbs are
    guarded in different files at different layers, and the delete is the more
    damaging half — a wrongful delete kills a live flow outright, where a
    wrongful install at least leaves a session installed.

  Both are inert in normal operation: the delta EMITTER is gated on
  `IsPrimaryForRGFn`, so exactly one node emits and the receiver's entries at
  those keys carry a peer-synced origin. They fire only when both nodes are
  primary for the same RG, which is what makes
  `peer_delete_refused_local_owned` a **split-brain indicator** rather than a
  tuning knob — a nonzero value is the condition, not the guard being noisy.
  The refusal is otherwise silent by design, because the shape that produces
  it produces one per closing flow.
- **Config-epoch guard (#5274)**: distinct from the per-key install generation,
  every session install carries a `ConfigEpoch` — the #3931 config-sync
  generation (`configGenCounter`) the sender held when it queued the session
  (`stampInstallGen*`), as a length-gated trailing `uint64` on the session wire
  (`sync_protocol.go`). `configEpochStale` interprets that value by the
  receiver's current RG0 role: a non-authority compares an untagged authority
  generation against `max(applyingConfigGen, lastAppliedConfigGen)`, while an
  authority compares a tagged reverse epoch only after the peer advertises the
  reverse-tag capability (#11055). The authority's threshold is
  `authorityConfigEpochThreshold` (#18636). From its first config write to the
  current peer incarnation, the threshold is the newest generation actually
  written to that incarnation: `lastSentConfigGen`, raised as a max in
  `recordLastSentConfigGen` just before the socket write and held in
  `peerIncarnationState`, so a new peer incarnation is never compared against
  a generation sent to its predecessor. One exception is a standby OS reboot.
  A reservation withdrawn before its guarded write does not raise that mark.
  The #18526 regression cell proves that an epoch at the newest actually sent
  generation remains admissible, while an older one is refused.
  The authority's peer-connect push lands on the rebooted peer's new
  connection BEFORE that connection's BulkStart reports the new boot id (the
  #18521 ordering), and the boot-id switch then retires the incarnation.
  `retirePeerIncarnationLocked` therefore seeds the fresh mark from the
  priming connection's own written-config mark (`authConn.lastSentConfigGen`).
  That is the same attribution model as the capability set and the #18521
  apply ACK. The switch's `OnPeerCapabilitiesChanged` also makes the daemon
  clear its "already pushed" marker and reconcile, so the new incarnation
  receives a push in any case. Before that first write it is
  `configGenCounter`, the original comparison, which refuses (fail-closed) a
  tagged generation the peer took from an earlier authority process (an older
  boot, or a config edited while this node was down), until the reconnect
  push lands. The counter alone cannot be the threshold because it can still
  advance before any successful write when a push is attempted. #18644 makes
  an already-satisfied reconcile a true no-op: the daemon checks and claims
  its (connection epoch x config hash) marker before reserving, so periodic
  ticks do not burn generations. On `loss` (#18636)
  that refused every install from a converged peer, `Sessions
  stale-config-ignored` climbed at 55-160/s on the RG0 primary, and the
  primary never imported a session its peer created.
  When `SessionsStaleConfigIgnored` grows while this node's
  `TransferReadinessSnapshot.ConfigStale` is false, both pre-install refusals
  and post-write rollbacks feed one shared limiter and emit a Warn immediately,
  then at most once per minute across IPv4 and IPv6. This is counter-growth
  detection, not rate-derivative detection: sustained refusal growth produces
  one Warn per minute. Suppressed refusals remain counted and are reported by
  the next Warn, which includes the decoded epoch/tag bit, the exact authority
  threshold or local config barrier, and the comparison branch. The existing
  Debug refusal log remains per install; neither warning changes refusal behavior.
  A non-authority stamps `tag | lastAppliedConfigGen` only when the peer is known
  capable, received and applied marks agree and are nonzero, and the applied
  mark is newer than the floor captured on entry to the current non-authority
  tenure. An unlearned/legacy peer receives the original untagged local send
  counter, preserving the legacy comparison. Divergent marks or an unproven
  capable-peer namespace produces epoch 0. A tag/role mismatch during RG0
  handover disables comparison.
  `epoch == 0` disables the check; reconnect `resetRecvGen` zeroes
  `lastAppliedConfigGen` so a rebooted-peer bulk re-prime is never falsely
  rejected. **That zeroing is serialized against every advance of the mark by
  `configGenMu` (#5084)** — the advance is a load/compare/store and the clear runs
  on a different goroutine (a receive loop, versus `configApplyLoop` for the
  applied mark and the *other* receive loop for the received mark), so a clear
  could land inside an advance and be lost, leaving a pre-reboot generation
  that refuses every generation the reconnected peer can produce. Writers of
  the three config-generation marks:

  | writer | mark(s) | goroutine | synchronisation |
  |---|---|---|---|
  | `recordAppliedConfigGen` | applied | `configApplyLoop` | `configGenMu` |
  | `recordRecvConfigGen` | received | receive loop (×2) | `configGenMu` |
  | `beginConfigApply` / `endConfigApply` | applying fence | `configApplyLoop` | `configGenMu` |
  | `resetRecvGen` | all three, clear to 0 | receive loop (×2) | `configGenMu` |
  | `initGenState` | all three | `NewSessionSync` | none — pre-`Start`, no goroutines yet |

  **What the #5084 incarnation fence actually covers, which is less than its
  name suggests.** `configItemIncarnationStale` drops a payload whose stamped
  incarnation differs from the current one, and the stamp comes from
  `connBootIncarnation(conn)` — *the connection the payload arrived on*. A
  connection that never received an incarnated `BulkStart` returns the ZERO
  value, and zero is the never-dropped class (plan §6 rule 4, fail open). In a
  two-fabric cluster only the fabric that primed carries a stamp; the other
  routinely carries config with none — measured directly: after a prime on
  fabric 0, `conn0` reports the incarnation and `conn1` reports `none`. So the
  fence covers *config arriving on a connection that itself primed under a
  now-replaced incarnation*, NOT "any config from a replaced boot". That is
  deliberate and it strands nothing, because rule 4 is symmetric — an
  un-incarnated payload passes at the receive site and at the apply site alike,
  so it can never raise the received mark and then be refused at apply. Read as
  the stronger claim it is not, this looks like a hole; it is a documented
  fail-open with matching behaviour on both sides of the queue.

  **The enqueue-side ordering cannot open the readiness gap (#6908, closed
  not-reproducible).** `recordRecvConfigGen` runs on a receive loop and can
  land *after* `resetRecvGen` has cleared the marks for a re-prime driven by
  the other fabric — a real ordering, not prevented by `configGenMu`, which
  serialises the writes but not their order. It was filed as leaving `received`
  high while `applied` lands low, wedging the #5563 manual-failover gate. It
  cannot: the reset that opens the window also removes the barrier that would
  hold the marks apart. `resetRecvGen` zeroes `lastAppliedConfigGen` in the same
  `configGenMu` transaction, and `shouldApplyConfigGen` is `last == 0 || gen >
  last`, so with `applied == 0` the late payload that raises `received` is the
  same payload that then applies and raises `applied`. Measured across the whole
  ordering space (late-raise alone; live re-push before and after it; live
  generation above and below the stale one) — `applied == received` in every
  case. A same-incarnation re-prime is a first-class case, not an edge
  (`notePeerBootIncarnation` rule 2, the #5450 forced resync), so the fence
  above is not what closes this; the reset's own transaction is. The gap between
  the marks CAN open, by the #6778 queue-full drop and by apply failure, both
  deliberate and separately tracked, plus a genuine one-apply transient while a
  queued newer generation is still in flight — which is the in-flight window
  #5563 exists to represent.

  Readers stay lock-free (the marks are atomics and `configEpochStale` runs per
  synced session install); a reader racing a writer observes one side of a
  single monotone step, which is the tolerance the marks already had. **The guard is
  Go-cluster-authoritative** — the userspace helper's `config_generation` is a
  *local* commit counter (`Manager.bumpGeneration`) that is not cross-node
  comparable, so the receiver rejects the stale install BEFORE forwarding it to
  the helper, and no config-epoch field or guard is added on the Rust side.
  **Apply-in-progress fence (#6284, item 2):** on the authority → peer path,
  the comparison against `lastAppliedConfigGen` closes the gap only once the
  high-water has advanced, but it advances AFTER `OnConfigReceived` returns
  while `clearSessionsForDeletedPolicies` runs INSIDE it — leaving a sub-µs
  window where a racing install could be admitted against the stale high-water.
  `configApplyLoop` raises `applyingConfigGen` to the generation being applied
  BEFORE the apply and lowers it only AFTER the high-water advances (success) or
  the apply fails; `configEpochStale` compares against
  `max(applyingConfigGen, lastAppliedConfigGen)` (fence read first), so an
  older-epoch install racing the window is refused against the applying
  generation instead of admitted. The reverse active/active path uses the
  authority's local generation and source tag as described above.
  **Authority-side generation reuse on unchanged pushes and bulk stale-config
  heal (#18648):** the non-authority refusal barrier remains strictly
  fail-closed at `max(applyingConfigGen, lastAppliedConfigGen)` — receiver-side
  text equality cannot prove policy continuity across an authority
  `A -> B (missed on standby) -> A` rollback. Instead, the root cause is fixed
  on the RG0 authority: `Daemon.bindInitialConfigSyncWireGen` binds the initial
  `(SessionSync, store activeGen, configText hash)` to
  `SessionSync.CurrentConfigGen()` at wiring time (before `SessionSync.Start()`
  can stamp any outbound session), and `activeConfigSnapshotAndReserveForPeer`
  reuses that exact generation across unchanged `OnPeerConnected` and
  `OnPeerCapabilitiesChanged` pushes (`invalidateConfigSyncPushedKeepWireGen`),
  with no blind first-use fallback if `activeGen` advances before the first
  reconcile (e.g. startup-window commit or DNS refresh). `resendPushedConfig`
  likewise requires `configSyncPushedStoreGen == activeStoreGen` so an overdue
  ACK across an `A -> B (unpushed) -> A` rollback falls through to allocate a
  strictly newer generation. `recordLastSentConfigGen` refreshes
  previously-unknown capability metadata on same-generation re-sends without
  postponing a live `sentMono`, while `notePeerBootIncarnation` re-arms
  `sentMono = nowMono()` alongside clearing `peerAppliedConfigGen` on peer
  reboot so the rebooted peer starts a fresh `#18521` overdue-ACK timer even
  when no further `recordLastSentConfigGen` follows `BulkStart`. On the receiver, `#18521`'s
  duplicate re-ACK fast path (`item.gen == lastAppliedConfigGen`) is gated on
  `!localConfigAuthority() && !LocalConfigDivergedFromPeerApply()` so a
  dual-active RG0 primary rejects/NACKs and a split-brain local commit
  converges back before ACKing. Any store publication change (commit, rollback
  including `A -> B -> A`, `SyncApply`, DNS refresh), explicit operator push,
  peer NACK (`#7328`), dual-active authority refusal (`#18610`), or RG0
  demotion still allocates a strictly newer `ReserveConfigGen()`. When
  `configEpochStale` legitimately refuses or rolls back (`#6368`) a session
  during an active authoritative receive bulk (`bulkStaleConfigRefused` under
  `bulkMu`), `handleBulkEnd` closes the ended bulk window as `bulkIncomplete`
  (clearing `bulkInProgress`, freeing `bulkRecvV4/V6`, notifying
  `OnSessionInventoryBulkAborted`, and leaving `bulkRecvEpoch`/`bulkRecvSerial`
  intact), withholds `BulkAck`/failover release without reconciling, and
  schedules a bounded `BulkRequest` (`scheduleBulkRerequest`) so the peer
  re-sends a clean snapshot stamped at its current config epoch. Zero wire
  changes; rolling-upgrade safe.
- **Receiver-side per-hit policy re-judgment (#8356, closes the #7323 residual):**
  distinct from both guards above, a synced session import lands UNVALIDATED
  (`policy_revalidated_gen: 0`, `userspace-dp/src/session/install.rs:551`).
  The receiver re-derives the zone verdict on the first packet it forwards per
  config generation (`zone_policy_deny_on_session_hit`,
  `userspace-dp/src/afxdp/poll_descriptor/policy_revalidation.rs`). The peer
  adjudicated against the PEER's policy; `0` forces re-derivation against THIS
  node's policy — the failover fence for a standby holding a pre-commit view.
  A fabric arrival keeps the entry's recorded zone
  (`FromZoneSource::RecordedZone`) and is judged as `HitAuthority::Owner`
  (`session_hit_authority.rs`); the from-zone is otherwise resolved live from
  the arrival interface (#9384), so a commit moving an interface between zones
  is caught on established hits (#9519 family).
- **RT_FLOW session id (#5212)**: distinct from the per-key install generation,
  every session install carries the ORIGINATING node's stable RT_FLOW session id
  (`SessionValue{,V6}.RTFlowSessionID`, the dataplane's
  `SessionTable::alloc_session_id` value) as a length-gated trailing `uint64` on
  the session wire (`sync_protocol.go`, appended after the #5274 `ConfigEpoch`).
  Unlike the guards above this is pure identity carriage — the receiver never
  rejects on it. The peer helper's `upsert_synced_with_origin` ADOPTS the id on
  import (via `SessionSyncRequest.session_id` → `build_synced_session_entry`)
  instead of minting a fresh node-local one, so a session's RT_FLOW
  SESSION_CREATE (origin node) and SESSION_CLOSE (peer, after failover) share one
  correlatable id across HA nodes. `id == 0` (legacy peer / synthesized delta)
  falls back to a fresh local id (rolling-upgrade safe). Full path:
  `docs/sync-protocol.md` "RT_FLOW Session Id (#5212)".
- Dual-active overlap is intentional: primary sets `rg_active=true`
  immediately on becoming master; secondary defers `rg_active=false` until
  it sees the VRRP BACKUP event. Brief overlap, never both inactive.
- `handlePeerTimeout` decides sync-recency suppression under `m.mu` from
  the published sync source (`syncSuppressesPeerTimeoutLocked`, #17056);
  there is no guard callback and no unlock/relock around the decision.
  Heartbeat admission clears the cap stamp in the same critical section,
  and every per-connection reconnect dispatch on the published source
  (`OnPeerReconnected`, bound by `SetPeerSyncSource`) clears it too, so a
  reconnect on the same `SessionSync` object starts a fresh 5s window.
  Before the suppression decision it re-checks heartbeat STALENESS via
  `peerHeartbeatFreshLocked`, not just `peerAlive` (#2080): a heartbeat
  admitted before the timeout runs keeps `peerAlive` true and is fresh,
  so the only correct question at that point is "is the heartbeat fresh
  again?". `peerHeartbeatFreshLocked` re-reads the receiver's `lastSeen`
  against the live monotonic clock (test seam: `peerHeartbeatFreshFn`);
  a fresh heartbeat aborts the peer-lost transition and prevents spurious
  failover churn. A nil receiver / unset seam reports not-fresh, so the
  no-receiver call paths behave exactly as before the re-check existed.

  **#6198/#6666 correction:** the BPF-ABI `SessionID` was described here as
  `now<<16|slot` — a composition #6198 removed (it collapsed every session
  converted in the same second onto one id). Since #6666 the mirror ADOPTS this
  RT_FLOW id when the peer sent one, so the two are no longer distinct for a
  peer-synced session; a node-local id is minted only for a legacy peer that
  sent none. That is what makes `show security flow session` and RT_FLOW render
  one id for one session.

- **A synced session's timestamps are rebased by the clock offset of the
  connection that carried it, and an impossible peer clock is refused
  (#9653).** Each peer connection opens with a `syncMsgClockSync` frame
  carrying the peer's `CLOCK_MONOTONIC` seconds. The receiver stores
  `local - peer`, and every `syncMsgSessionV4`/`V6` install rebases `Created`
  and `LastSeen` through `rebaseTimestamp`, clamping a negative result to 0.
  - The offset used to be stored with no bound. A reading of `2^63-1` rebased
    every later install to `Created = LastSeen = 0`, so the standby aged the
    sessions out. A reading of `0` against a long local uptime put them in the
    future, so they never aged. `plausiblePeerMonoSeconds` now refuses a reading
    below 1 s or above a century. The previous offset stays in force,
    `ClockSyncsRefused` counts the refusal (cluster status renders it when
    nonzero), and the warning names the remote.
  - A bound cannot tell a plausible false reading from a true one. The offset
    was also global, so one ClockSync on ANY session-sync connection rebased
    the sessions every other connection carried. Each connection now keeps the
    offset its own ClockSync established (`authConn.clockOffset`), and
    `clockOffsetFor` rebases a session with the offset of the connection that
    carried it. A connection that has not synced yet uses the last accepted
    offset, which is what every session used before.
  - Not done here: authenticating the reading. On the default dual-accept
    posture, an unauthenticated connection can still send a false but plausible
    offset for the sessions it carries itself, and it could inject those
    sessions directly anyway. The default pre-key auth grace (#10717) bounds
    this exposure after keying. ClockSync on an unauthenticated connection is
    deliberately NOT refused when a key is configured: during a key rollout
    the peer's connection stays unauthenticated until the in-place upgrade,
    and ClockSync is sent once per connection, so the offset would stay unset
    and synced sessions would age by the difference between the two nodes'
    uptimes.

  Cells: `sync_clocksync_bound_9653_test.go`.

- **The peer heartbeat-ack capability is peer-INCARNATION scoped, not
  process-sticky (#5718 C01a).** `SessionSync.peerHeartbeatAckEver` latches
  when the connected peer replies `syncMsgHeartbeatAck`, and that latch is what
  switches two paths from "assume healthy" to "enforce": the `receiveLoop`
  missed-heartbeat teardown (`sync_conn_read.go` — two read deadlines with no
  traffic closes the connection) and `PeerHealthy()`'s silence window
  (`sync.go`), which `computeUserspaceTransferReadiness` consults before
  allowing a manual failover. The capability describes the PEER PROCESS, so
  `handleDisconnect` clears it on FULL disconnect, right beside `clockSynced` —
  same reason, same place. It must NOT be cleared on a partial disconnect (one
  fabric link down, the other still up): that is the same peer process, and
  clearing there would disarm both enforcement paths on every link blip.
  Leaving it latched across a peer DOWNGRADE is the defect this replaced — new
  build acks, peer rolls back to a build that never acks, and the stale latch
  turns a healthy old peer into permanent connection churn plus a
  failover-readiness block ("session sync disconnected"). Both directions are
  pinned by `heartbeat_ack_incarnation_5718_test.go`.

  **The incarnation ends at TWO edges, not one (#5718 fold F1).**
  `handleDisconnect`'s full-disconnect block cannot see a SUPERSESSION, and
  supersession is precisely the peer-reboot shape: a peer that dies hard sends
  no FIN/RST, so our TCP connection stays ESTABLISHED, `fabricConnectLoop` will
  not redial a slot it believes is connected, and the peer's NEW process dials
  in and lands in `installConn`. `installConn` closes the old connection and
  takes the slot; the old `receiveLoop` then calls `handleDisconnect`, finds
  the slot already holding the new conn, and returns down the "ignoring stale
  disconnect" default branch without clearing anything. `installConn` therefore
  clears the latch when it REPLACES a live connection in a fabric slot, as well
  as on the full-disconnect edge. It deliberately does not clear when a link
  comes up into an EMPTY slot beside a surviving one — that is the same peer
  process, the mirror of the partial-disconnect scope control above.

  **Only a currently-installed connection may latch it (#5718 fold F1).**
  `handleMessage` routes `syncMsgHeartbeatAck` through `noteHeartbeatAck`,
  which stores under `s.mu` — atomic with `installConn`'s clear. Without that
  ordering an ack already read off the superseded connection re-arms the latch
  for the incoming incarnation right after the clear, restoring the exact state
  the clear removed. It also means the pre-install handshake-pending frame
  cannot arm an enforcement path: an ack is never a legitimate FIRST frame,
  because we only send `syncMsgHeartbeat` after a read deadline elapses on an
  established connection.

  **Slot membership is NOT sufficient — the slot carries an incarnation stamp
  (#5718 fold F1b).** With TWO fabric slots, `s.conn0 == conn || s.conn1 ==
  conn` asks only whether a connection sits in *either* slot, and after a peer
  reboot the dead incarnation still occupies one of them: no FIN/RST means both
  of its sockets stay ESTABLISHED while the new process supersedes just the
  slot it dialled. An in-flight ack off that survivor passes a membership test
  and re-arms the capability the supersession cleared — the previous
  incarnation enforced against the current one, the same defect one level up.
  `SessionSync` therefore carries `peerIncarnation` plus per-slot `conn0Gen` /
  `conn1Gen` (all under `mu`): `installConn` stamps each slot at install, and
  `connIsCurrentIncarnationLocked` accepts an ack only when the slot's stamp
  equals `peerIncarnation`.

  The counter advances when a supersession replaces a connection that belonged
  to the CURRENT incarnation. A supersession that merely evicts an
  ALREADY-STALE connection is the new incarnation reclaiming its second slot,
  not a further change: advancing there would strand the connection that
  legitimately proved the capability at a stale stamp, permanently disarming
  both enforcement paths for the life of that connection. Both directions, and
  both fabric orderings, are pinned in
  `heartbeat_ack_incarnation_5718_test.go` — the classification and the
  acceptance test each branch per fabric, so a single-fabric fixture would
  leave one arm of each switch unbound.

  Residual, deliberately open. This was previously described as a THIRD
  incarnation dialling into the slot that still held a stale connection. Fold
  r4b's eviction made that shape unreachable: no RETIRED-STAMPED connection
  remains installed after a recognized supersession for a later incarnation to
  land on. (Precisely that — the accepted residual below can still leave a
  semantically dead connection installed under a falsely-CURRENT stamp, and a
  third incarnation can physically land on that corpse; it is then classified as
  replacing a current connection, which advances the incarnation and evicts, so
  it does not reach the old no-advance outcome.)

  The residual that survives it is the empty-alternate-slot reboot — a peer
  whose replacement enters through a slot that is already empty is never
  classified as a supersession at all, so the incarnation never advances and
  none of this machinery runs. It is described in full below and in
  `evictStaleIncarnationConnsLocked`'s KNOWN-INCOMPLETE note. Both shapes need
  the same thing: a peer-supplied boot incarnation on the wire, which #5480
  tracks and #6669 implements. Closing it is a wire change, not a local one.

  `installConn` does NOT clear on the full-disconnect edge, because whenever the
  registry is empty the capability is already clear — reached either by
  initialization (a fresh `SessionSync` is empty having never seen a disconnect)
  or because `handleDisconnect` owns the nonempty-to-empty transition. Note the
  reason is NOT that `conn0`/`conn1` are nilled nowhere else — since fold r4b
  `evictStaleIncarnationConnsLocked` nils them too. It is that eviction cannot
  leave the registry EMPTY (below), so an empty one still implicates
  `handleDisconnect` alone. Adding the condition back is inert
  rather than wrong, so no behavioural test can reject it; what the tests pin
  instead is the PREMISE. That has two halves, because the behavioural half
  alone would be decorative (removing `handleDisconnect`'s clear already reds
  an older assertion): `TestPeerHeartbeatAckClearedWheneverRegistryEmpties`
  drives every emptying path it knows of, and
  `TestOnlyHandleDisconnectEmptiesTheRegistry` asserts on the package AST which
  functions may assign `conn0`/`conn1` nil. A future teardown that empties a
  slot elsewhere reds the structural guard even though every behavioural test
  would still pass, and at that point this narrowing must be revisited.

  `evictStaleIncarnationConnsLocked` is the one exemption in that allowlist. It
  nils a slot, but it provably cannot EMPTY the registry, and since fold r6 for
  reasons intrinsic to the function rather than to its caller: it skips the keep
  slot, **and** it refuses to evict anything at all unless that slot is
  occupied. The second half matters because the allowlist exempts by function
  NAME. Before it, soundness rested on what the single caller happened to do —
  `installConn` installs before it evicts — so a future second call site would
  have inherited the exemption without inheriting the property it was granted
  for, and could have emptied the registry with every guard green:
  `TestInstallConnNeverLeavesTheRegistryEmpty_5718` drives the existing call
  site and cannot see a new one.

  Both are pinned. `TestEvictionRefusesToEmptyTheRegistry_5718` calls the helper
  directly with an unoccupied keep slot (and with an out-of-range index) and
  asserts it declines; `TestInstallConnNeverLeavesTheRegistryEmpty_5718` still
  covers the live path, so losing the `keepIdx` skip reds there. Removing the
  refusal reds only the former — which is the point: the pre-r6 tests all stay
  green under that mutation, so they were not covering it.

  **The SEND path is incarnation-aware too (#5718 fold r4).** The stamp
  originally taught only the ACK path that an installed connection can belong
  to a dead peer. `activeConnLocked` still picked by raw slot occupancy, so
  after a peer reboot whose replacement dials FABRIC 1, `conn0` — the dead
  incarnation's still-ESTABLISHED socket — was handed to every sender reached
  through `getActiveConn`: bulk sync (which pins it once and streams the whole
  session table), config sync, failover requests and acks, the session writer.
  `preferredFabricLocked` now prefers a CURRENT-incarnation connection and only
  then applies the historical fab0-before-fab1 order. When nothing is current
  it falls back to the old preference rather than returning nil, so the
  pre-existing self-correcting path (write fails -> `handleDisconnect`) is
  unchanged.

  `installConn` computes `activeAfter` from the same helper, AFTER the
  incarnation advance and the slot stamp — otherwise the cold-prime decision
  disagrees with where the data will actually be sent.

  **Selection was not enough — the retired connection is EVICTED (#5718 fold
  r4b).** `preferredFabricLocked` fixed where traffic GOES. It did not change
  what is INSTALLED, and three other paths read raw slot occupancy, so the dead
  incarnation's socket (ESTABLISHED forever — a hard reboot sends no FIN/RST)
  kept speaking for a process that no longer exists:

  - `handleDisconnect` computes `connected := s.conn0 != nil || s.conn1 != nil`.
    When the one LIVE connection later dropped it took the "still connected"
    branch: `stats.Connected` stayed true — so `PeerHealthy()` reported a
    healthy peer with ZERO live connections, the incarnation advance having
    already cleared the capability latch that gates its silence check — barrier
    and failover waiters were never released with `failoverAckDisconnected` and
    blocked until their own timeouts, `OnPeerDisconnected` never fired, and the
    in-progress bulk receive was never reset.
  - `fabricConnectLoop` skips a fabric whose slot is non-nil, so the link to the
    new peer process was never redialled there and the cluster silently ran on
    one fabric.
  - `installConn`'s `d.wasDisconnected` needs BOTH slots nil, so the
    full-disconnect cold-prime edge was unreachable while the corpse sat in a
    slot.

  Nothing else removed it either: `receiveLoop`'s missed-heartbeat teardown is
  gated on `peerHeartbeatAckEver`, which the incarnation advance clears —
  identifying the connection as retired is precisely what disarmed its only
  eviction path. `installConn` therefore calls
  `evictStaleIncarnationConnsLocked`, closing and clearing every slot other than
  the one just filled whose stamp is no longer current, restoring in one place
  the invariant all three readers already assume: *installed* means *belongs to
  the peer incarnation in force*.

  Consequence for the two generation checks: a slot can no longer hold a
  stale-stamped connection, so `preferredFabricLocked`'s and
  `connIsCurrentIncarnationLocked`'s comparisons are fail-closed BELTS for an
  install path added later that forgets to evict, not the load-bearing gates.
  Their tests build that state by hand and say so, rather than pretending to
  drive it. Note neither belt could substitute for the eviction: both govern one
  reader each, and the three readers above never come through either.

  Cost of a false positive: a supersession that is really the same peer process
  re-dialling a half-open socket also drops the other fabric, which
  `fabricConnectLoop` redials within a second, plus one redundant authoritative
  bulk. That is the trade #5480 already took, and it CONVERGES — the
  pre-eviction shape did not, because the retired socket stayed installed and
  un-evictable until TCP gave up retransmitting, which is minutes.

  **ACCEPTED RESIDUAL: a rebooted peer entering through an EMPTY alternate slot
  (#6910, blocked on #6669).** Everything above keys off `installConn`'s
  occupancy-based classification, and there is one reboot shape that
  classification cannot see:

  1. Peer A holds `conn0`; `conn1` is already down/empty.
  2. A hard-reboots. `conn0` stays ESTABLISHED locally — no FIN/RST.
  3. A's replacement A' connects first (or only) on fabric 1.
  4. `installConn` sees a NON-empty registry but an EMPTY target slot, so
     `wasDisconnected` is false and `supersededCurrent` is false. No incarnation
     advance, no eviction, no capability clear, no cold-prime arm.
  5. A' is stamped with the SAME incarnation as the dead `conn0`, so both look
     current and `preferredFabricLocked` picks dead fabric 0 over live fabric 1.
  6. When `conn0` eventually drops, `conn1` keeps `connected` true, so the
     full-disconnect path never runs and A' never receives the survivor's
     session table. The next failover to it can blackhole.

  **Why this is not fixed locally.** Step 4 is observationally IDENTICAL to the
  routine case — the same peer process bringing up its second fabric after a
  link flap. Both present as "an empty slot filled while another slot is
  occupied", and nothing on the wire distinguishes them: the sync handshake
  carries no peer-cold / boot-incarnation / table-count signal (the same gap
  #5480 records and defers). Any local heuristic that treats step 4 as a reboot
  necessarily also treats every routine second-fabric recovery as one, which
  re-primes the entire session table on every link blip and destroys the #466
  flap suppression #5480 deliberately preserved.
  `TestSecondFabricComingUpIsNotEvicted_5718` and
  `TestRoutineInstallDoesNotReArmColdPrime_5718` pin the ROUTINE reading on
  purpose. They are correct as written; do NOT "fix" them into failing to close
  this residual. The separating signal is a peer-supplied boot epoch, which
  #6669 introduces (signed in the heartbeat) and #6910 consumes.

  **What is and is not bounded, since the two halves differ.** Steps 5 and 6 do
  not decay at the same rate:

  - Step 5 (dead `conn0` preferred) is TIME-BOUNDED for an ack-capable peer, and
    for a reason specific to this path: no incarnation advance happens here, so
    `peerHeartbeatAckEver` is NOT cleared and `receiveLoop`'s missed-heartbeat
    teardown stays ARMED. `conn0` is closed after 2 read deadlines (~20s at the
    10s default). This is the opposite of the two-fabric supersession case
    above, where the advance clears the latch and disarms that teardown — which
    is exactly why THAT case needed eviction and this one partially self-heals.
    For a peer that never proved ack support the latch is false, enforcement is
    intentionally disabled, and no bound applies.
  - Step 6 (A' never primed) is NOT bounded and does not self-heal. When
    `conn0` finally drops, `handleDisconnect` takes the `else if
    !s.outboundBulkAcked` branch — so A' is re-primed ONLY if our outbound bulk
    to the OLD A had never been acked. In steady state it had been, so no
    re-drive fires and A' keeps an empty session table indefinitely. This is the
    half that genuinely requires #6669's boot epoch, and it is the half #6910
    must close.

  **A supersession re-arms the cold prime (#5718 fold r4).** `needColdPrime`
  was armed only on the full-disconnect edge. Superseding a CURRENT connection
  is positive evidence of a new peer process — the signal #5480 records as
  unavailable on the wire, which is why that path re-primes unconditionally. A
  rebooted peer has an EMPTY session table, so leaving the obligation unarmed
  leaves the standby with no synced sessions and blackholes every established
  flow on the next failover to it. Re-priming is idempotent, so the cost of
  being wrong is one redundant bulk. A link filling an EMPTY slot beside a live
  one does NOT re-arm: same peer, and re-priming there would re-bulk on every
  routine fabric flap (#466).

  **A RAISED BOOT EPOCH re-arms it too (#9174 V014).** The two signals above are
  the two a supersession or a full disconnect produces, and a replacement that
  dials the **empty alternate slot** while the dead process's socket still sits
  ESTABLISHED produces neither — #7762's own text says so: it "supersedes
  nothing and leaves the registry non-empty". #7762 taught `installConn` to
  RETIRE that incarnation on the raised epoch (`if supersededCurrent ||
  epochReboot`), but the same evidence never reached the arming condition forty
  lines below, so the corpse was evicted and the replacement was never refilled.
  A rebooted peer's session table is EMPTY, so the standby held nothing and the
  next failover to it blackholed every established flow — the #5480 blackhole,
  reached through the epoch edge instead of the disconnect edge. The arm is
  `d.wasDisconnected || supersededCurrent || epochReboot`, reusing the value
  already computed above rather than re-calling `peerEpochRebootLocked` (which
  records as it reads, so a second call would compare against the baseline the
  first one just advanced). An install with no epoch source wired, or during the
  unlatched race window where the floor reads 0 because no heartbeat has landed,
  arms nothing.

  **A CHANGED BULKSTART BOOT ID re-arms it too (#9618).** The same reboot has a
  second classifier, and it runs in the opposite order: when the replacement's
  BulkStart (carrying its new boot id, #5084/#6910) arrives before any heartbeat
  has raised the epoch, `installConn` sees an empty-slot install with nothing
  to classify, and the reboot is recognised afterwards by
  `applyPeerIncarnationSwitchLocked`, which advances the incarnation, rebases
  the epoch baseline and evicts the corpse. #9174 V014 armed the obligation on
  the epoch edge only, so this order retired the dead incarnation and owed
  nothing. `applyPeerIncarnationSwitchLocked` now arms `needColdPrime` whenever
  the switch applies. The sweep's owed-cold-prime re-drive sends the bulk, and
  the replacement's BulkAck discharges the debt (#9626, below). The arm is
  deliberately NOT gated on the switch having evicted
  anything: the corpse's own receive loop can remove it after the replacement
  installed, and the switch is then the only classifier that ever sees the
  reboot. The first incarnated prime (zero -> X) never reaches the switch
  (`priorInc.known()`), and a same-boot BulkStart on the peer's second fabric is
  not a switch, so neither arms. When both signals observe one reboot, the
  second consumes the first's record and arms nothing (#9636, below).

  **The PEER discharges the obligation, not a local write (#9626).** Every arm
  above used to be paid off when `doBulkSync` returned nil. That means the
  frames through BulkEnd were WRITTEN, not received: a fabric that dies after
  the kernel took them leaves the debt cleared and the peer's table empty. It
  was also an unversioned flag, cleared with `Store(false)` outside `s.mu`, so a
  bulk that finished after a newer reboot was classified cleared the newer
  debt. Both are closed by one mechanism:
  - every arm goes through `armColdPrimeLocked`, which bumps `coldPrimeGen`
    under `s.mu`;
  - a bulk takes the generation of the debt outstanding when it STARTS
    (`coldPrimeOwedGen`) and records it beside its pending epoch
    (`pendingBulkOwed`, stamped before the epoch);
  - only the matching BulkAck discharges, through `dischargeColdPrime`, which
    clears the flag under `s.mu` only if that stamp is still the current
    generation;
  - the three success paths no longer clear anything, and every abandon of a
    pending bulk goes through `clearPendingBulkAck`, which drops the stamp too.

  Because the discharge now waits for the peer, the sweep's owed re-drive skips
  while the bulk sent for the current debt is younger than
  `BulkAckPendingRetryAfter` (`coldPrimeAckAwaited`). Past that bound the ack is
  treated as lost and the bulk goes again. The bound is the daemon's
  bulk-prime retry bound (35 s), exported so there is one number. Cells:
  `sync_cold_prime_ack_9626_test.go`.

  **An owed debt is re-driven on its own schedule, and every bulk is admitted
  by its own obligation (#19115).** The owed re-drive used to run only on the
  sweep timer (15 s active / 60 s idle under the userspace profile, backing
  off after a failed re-drive), and a sweep wake RESET that timer. A transient
  first-bulk failure, or a debt armed with no attempt at all (the peer-reboot
  edge, a capable discovery), therefore outlived the 5 s manual-failover
  admission window, and ISSU drains were refused. Now
  (`sync_cold_prime_retry_19115.go`, design v4 on #19115, narrowed on
  2026-11-15):
  - **The backoff holds back only the owed re-drive.** `bulkRetryNotBefore`
    gates the owed cold-prime re-drive this issue adds, and nothing else.
    - It advances when ANY authoritative bulk ends in a non-fence error,
      along `coldPrimeRetrySchedule`, measured from that failure's END
      (`noteBulkResult`). A failed attempt's own duration therefore adds to
      the gap between two attempts' starts.
      - **1 s, 2 s, 4 s** for the first three consecutive failures: the
        admission phase, in which every gap stays at most 4 s, so a drain
        window opened early in an episode holds an attempt.
      - **8 s, 16 s, then 30 s,** the cap, while the export keeps failing.
        This is the long tail chosen by the user on 2026-11-15, after the
        #19115 lab measured the cost of a 4 s cadence under a persistent
        failure: +3.7 % of a core at 10k sessions and +7.3 % at about
        24.6k. A drain requested during the tail can be refused although
        the export has just recovered, until the next attempt succeeds:
        after up to 30 s of backoff from the moment the failed attempt
        completes, plus scheduling and lock delay. A window that opens
        during a failing attempt also waits for that attempt to end.
    - It resets on a successful send (BulkEnd written), a discharge, the
      runtime being wired, and a new debt generation.
    - It never touches the #18752 owed age or last failure.
    - **Since #19135 it is ONE episode for every authoritative retry:** the
      owed re-drive, a forced resync re-armed after a failure, the aged-ack
      re-drive and the barrier-fence re-prime. They share one failure count
      and one deadline. Before, the last three retried on every sweep tick
      or refused barrier with no backoff, a full export each (Codex findings
      1, 17 and 18 on #19115 v4).
      - Each rechecks the backoff under `bulkSendMu`, so a waiter behind a
        predecessor's failure sees that failure's deadline.
      - A held-back retry keeps its obligation armed: `forceResync`
        re-armed, `bulkAckRetryOwed` left set, the fence still armed.
      - `nextSweepDelay` arms the sweep timer EXACTLY at the deadline for a
        held-back forced or aged retry. A deadline that passes while the
        sweep runs (an OVERDUE retry) is re-checked within
        `coldPrimeRetryPollDelay` (1 s), not after another profile
        interval. The 1 s is a cap (`min`): an already-shorter delay is
        kept, and this branch never lowers the delay below it. It applies
        only while the sweep could run the retry: a primary predicate set,
        no incremental pause, connected, a session store, and no capability
        fence (`bulkRetryRunnableNow`). Otherwise this branch adds nothing;
        the profile interval (or another branch's shorter delay) stands,
        and a reconnect or the fence's lifting reaches the retry. The
        barrier re-prime is polled by the 0.5 s barrier refusals and needs
        no timer.
      - NOT held back: a forced resync consumed at connect, the connect-time
        cold prime, a peer's bulk request, and the daemon prime (its own
        schedule).
      - The price, accepted as #19115's was: up to 30 s of ADDITIONAL
        backoff before the next attempt, measured from the last failure's
        completion, plus scheduling, lock and processing delay. The
        standby's staleness also includes the whole failing episode before
        it. Any success resets the episode, and the next retry becomes
        eligible immediately. See `docs/ha-failover-status.md`.
  - **The owed debt governs.** While a debt is owed, the sweep's retry is the
    owed re-drive or nothing. It may start only when no young ack covers the
    debt, the bulk is not fenced (`bulkFenceNow`: exactly the window's
    predicates, including `peerCapabilitiesLearned()` for the IPsec fence),
    and the backoff has elapsed. It never falls through to the aged-ack
    branch.
  - **Scheduling.** The sweep timer is armed EXACTLY at the debt's future due
    time: the backoff deadline, or a young ack's 35 s expiry. A new debt is
    eligible at once, and its first re-drive is scheduled 100 ms after the
    arm (`coldPrimeFirstRetryDelay`). A due debt whose re-drive could not run
    (nil store, not connected) is re-checked every second; the loop never
    spins. The loop keeps an explicit deadline, and a wake only moves it
    EARLIER.
  - **Wakes.** The loop is woken by:
    - every arm;
    - every bulk completion, success or failure, since an older generation's
      success leaves a newer one owed;
    - the capability fence lift, which arms no new generation;
    - the runtime being wired.
  - **Admission.**
    - Every authoritative bulk holds `bulkSendMu` across the whole bulk AND
      its result hook (`doBulkSyncAdmitted`). A caller waiting on the lock
      therefore always sees its predecessor's outcome: a published pending
      ack, or an advanced deadline.
    - Each caller rechecks its OWN obligation under the lock:
      - the owed re-drive: its eligibility;
      - the connect-time cold prime: that its debt is not already covered by
        a young pending bulk (a consumed forced resync always goes);
      - the aged-ack re-drive: that the aged bulk is still owed and no debt
        has been armed (an owed debt is the owed re-drive's to send);
      - the daemon prime (`DoPrimeBulkSync`): that no young bulk is pending;
      - the barrier-fence re-prime: that the fence still needs it.
    - A peer's bulk request and a forced resync always go.
      The survivor re-drive keeps its own `bulkSendHeld` scope (#10387).
    - `bulkRedriveInFlight` is released by `defer` on every path.
  - **The fence precheck.** A fenced snapshot bulk is refused before its
    table-truth read. The window's revalidate-on-consume stays the authority.
  - **What it guarantees, and on what condition.** Measured from an observed
    COMPLETED failure, the next attempt reaches a qualifying pending bulk
    inside a 5 s admission window when three things add up to less than
    5 s:
    - the remaining backoff: at most 4 s in an episode's first three
      failures, and up to 30 s in its long tail, when a drain is refused
      anyway unless that next attempt succeeds;
    - the scheduling and lock delay before the attempt starts (the timer is
      armed exactly at the deadline, but the attempt waits for `bulkSendMu`
      if another bulk holds it);
    - that attempt's own successful time-to-pending: its export, up to the
      pending publish before BulkEnd.

    A window that opens while an attempt is failing also waits for that
    attempt to end, and an attempt that fails restarts the clock. Nothing
    here bounds an export's duration. It does NOT guarantee admission: after
    an ordered-stream move the barrier fence stays armed until that bulk's
    ack, and the barrier is refused at once. That is the intended safe
    refusal.

  Cells: `sync_cold_prime_redrive_prompt_19115_test.go` and
  `pkg/daemon/daemon_ha_userspace_admission_coldprime_19115_test.go`.

  **The stale-session reconcile judges ownership by the bulk-start snapshot
  and the sender's `RGOW` RG-ownership claim (#9655, #11012, #19346).** At
  BulkEnd, `reconcileStaleSessions` deletes a session absent from the peer's
  authoritative bulk only when the bulk-start snapshot says this node does not
  own that session **and** (when the sender sent an `#19346` `RGOW` claim tail
  in `BulkStart`) the sender explicitly claimed that session's RG.
  - **`BulkStart` `RGOW` sender claim tail (#19346):** a sender with wired RG
    ownership appends an `RGOW` claim tail after byte 24 (`8B` header +
    `4B * count` sorted unique RG IDs; `count == 0` is emitted explicitly when
    the sender owns 0 RGs). `handleBulkStart` parses the tail before touching
    incarnation state or opening a receive window and fails closed on any
    malformed/truncated/out-of-order tail; legacy `<= 24B` `BulkStart` frames
    decode with `hasSenderClaim = false` and retain legacy behavior. During
    reconciliation, `keepRG` retains sessions for non-local RGs that the sender
    did not claim (and retains unattributable multi-RG cluster-synced rows in
    any zone with an unclaimed non-local RG). Whenever `unclaimedNonLocalRGs()`
    is non-empty (an eligible non-local-primary RG was unclaimed by the
    sender), the receiver latches `bulkIncomplete = true` atomically at window
    close and withholds `BulkAck` and failover-hold release; ineligible
    (`StateDisabled` or dual-ineligible) RGs are excluded from the ACK blocker
    while their sessions remain protected from pruning.
  - **Superseded pre-snapshot queued installs are deliberately dropped (#19449):**
    under `bulkStartMu`, `capturePreBulkInstallCut` snapshots `queuedFrameSeq`
    and `genCounter` before reading the authoritative snapshot, and
    `advanceSupersededInstallCut` publishes the cut only after `BulkStart`
    crosses the wire. `sendLoop` drops any queued `SessionV4`/`SessionV6`
    install with `frameSeq <= cutSeq` or nonzero `gen <= cutGen`
    (`shouldDropSupersededQueuedInstall`) before `writeMu` (zero wire auth seq
    consumed, write-started/delivered watermarks satisfied), while never
    dropping deletes, barriers, or bulk requests.
  - **Quarantined unauthenticated config apply withholds ACK (#19452):** when
    an unauthenticated peer config applies locally with super-user event-policy
    plant-class markers stripped (`#10870`), the callback returns
    `ErrConfigSyncQuarantined`. `configApplyLoop` withholds
    `syncMsgConfigApplyAck` (and emits no NACK), keeps `lastAppliedConfigGen`
    pinned, and leaves local send debt untouched so the primary keeps its
    `PeerConfigStale` guard and the standby stays `ConfigStale` and eligible to
    re-apply the full tree once the link authenticates (`#6628` / `#18521`).
  - The zone map contains the complete, sorted set of positive RGs represented
    by each zone. Live bulk-store walks and periodic sweeps resolve a session's
    cluster-stable `IngressIfaceFold` to its ingress RG, using the local
    `{ifindex, vlan}` resolver for local rows. This prevents a multi-RG zone
    from being collapsed to whichever interface happened to be enumerated
    first. A row whose fold cannot be resolved falls back to zone ownership;
    `ShouldSyncZone` admits a mapped zone when this node is primary for any RG
    in its set.
  - `InstallZoneOwnership` (#18374) installs the zone set, fold-to-RG lookup,
    local fold resolver and NAT-scope folder atomically, and advances
    `zoneRGMapGen` only when the zone map, the fold-to-RG map or the resolver
    changed. A resolver is a func and cannot be compared, so the daemon passes
    a `ResolverDigest` of what it closes over — the store's canonical
    config-text digest (`ActiveDigestFor`, empty unless the config IS the
    store's compiled active one) and the ifindex->name table it was built from
    (`pkg/daemon/zone_ownership_install_18374.go`). A zero digest is unknown
    and always advances. Every daemon install goes through it (a module-wide
    AST cell enforces that), so a content-equal re-install on a config apply
    or a link-state refresh no longer voids an in-flight bulk's reconcile.
    `SetZoneOwnership` and `SetIngressFoldFn` remain for tests and advance on
    every call (no digest); `SetNatScopeFoldFn` advances nothing, because no
    reconcile snapshot captures the NAT-scope folder — only the send-side
    stamp reads it. The legacy `SetZoneRGMap` setter adapts a single-RG map and
    advances the generation only when its contents change. Reconcile skips a
    bulk when the ownership-map generation or captured RG mastership answer/
    generation changed before BulkEnd, and revalidates both at each guarded
    delete batch and the final empty-sweep check.
  - Before publishing a new session-sync object, the daemon seeds a stable
    active-applied config's ownership snapshot. Exact-text and
    credential-equivalent config-sync skips also repair a still-nil map from
    the latest applied config, covering boot applies that precede session-sync
    creation without weakening the nil-map safety guard.
  - When the bulk-start ownership snapshot is absent, its map generation changes, or any captured RG's primary answer/generation changes before BulkEnd, a guarded delete batch, or the final empty-sweep check, the receiver withholds `BulkAck`, `bulkEverCompleted`, and `OnBulkSyncReceived`. Each bounded delete batch holds the ownership-map read lock across map-generation validation and exact-value deletion, and, when RG snapshots are wired, the manager read lock across generation validation and deletion. The failover sync hold therefore stays armed until a later complete bulk is reconciled instead of treating a keep-all fallback as authoritative.
  - Transient helper transport failures are tracked per v4/v6 key, separately
    from the received-key set. A failed key keeps the receive window open at
    `BulkEnd`, so the receiver neither reconciles an incomplete snapshot nor
    sends `BulkAck` / releases the failover hold. A later successful install,
    a definitive helper outcome, or a successfully applied delete clears only
    that key's failure marker; failed deletes retain it, and a new accepted
    bulk resets the per-family sets.
  - The receive accumulators and the failure-marker sets are bounded
    (#16039). Admission to `bulkRecvV4/V6` precedes the install verdict
    (a transiently failed key must still count as received), so the cap
    is what bounds that pre-verdict growth: the combined live keys in
    one window may not exceed `bulkRecvCap()` — the helper's exact replicated
    node ceiling when wired (up to the absolute safety limit), otherwise the
    200k default. This receiver cap honors a helper report below 200k; the
    distinct generation-guard growth ceiling (`maxCap()`) retains its 200k
    minimum floor.
    That bound applies to live occupancy, not cumulative distinct keys: a
    successful delete during the window frees its key's slot
    (`removeBulkRecvV4/V6` from the delete paths), so delete+reinstall
    churn never consumes it. The first distinct key past the cap, or a
    window still open more than `bulkRecvWindowTimeout` (1h) after the
    accepted `BulkStart`, aborts the window. The deadline is enforced
    on receive (`expireBulkWindowIfStale` at the top of
    `handleMessage`) and on the timer arm (fold 2: `receiveLoop`'s
    read-timeout tick calls the same expiry, so a fully silent peer
    loses its window with no inbound traffic at all), as well as at
    `BulkEnd`, so a peer that never sends `BulkEnd` still loses its
    window. An
    aborted window never reconciles, acks, or releases the failover
    hold; further keys are counted (`BulkRecvCapped`) and dropped
    without storing, and the sender's bounded re-drive re-primes a
    legitimate bulk. The abort latches `bulkIncomplete` readiness
    debt: `TransferReadiness` keeps reporting the bulk as blocking
    (`BulkIncomplete`, reason "local bulk receive aborted …") until a
    later bulk reconciles successfully, so closing the window cannot
    clear the manual-failover blocker. A full disconnect also clears
    the debt with the rest of the bulk state. The failure-marker maps
    share the same combined cap. `BulkRecvAborted` counts aborted
    windows (at most one per window); both counters render in cluster
    status when nonzero. Cells: `sync_bulk_recv_cap_16039_test.go`.
  - The sender re-drives an aged unacknowledged forced-resync or authoritative
    bulk after `BulkAckPendingRetryAfter` (35s). Retry-source/write failures
    keep an outbound retry-readiness debt until a replacement bulk is pending
    or its matching `BulkAck` arrives. The forced-resync `DUE` predicate uses
    the age bound; the separate cold-prime `AWAITED` predicate suppresses
    duplicate sends while a fresh debt-paying ack is in flight.
  - Committed worker-repair outcomes and typed deterministic helper rejections
    are not retryable: they clear the key marker and retain the intentional
    ACK path without poisoning mirror-health state. Deterministic rejections
    increment `ImportsRejectedByHelper` because the peer still believes the
    absent session was synced. Helper-down, `mirror-write-failed`, unknown, and
    untyped context-containing validation text remain transient and withhold ACK.
    Cells: `sync_bulk_install_outcome_12166_test.go`,
    `sync_bulk_retry_12166_test.go`, and
    `pkg/dataplane/userspace/synced_import_refusal_6785_test.go`.
  - `snapshotZoneOwnership` captures each RG's primary answer and generation,
    the zone-level answers and RG 0 fallback at BulkStart. BulkEnd compares
    answers and generations, then revalidates under the manager read lock before
    every bounded stale-delete batch; a promotion after the first read but
    before enumeration/deletion voids the remaining reconcile and withholds
    `BulkAck`. Otherwise per-session reconcile uses the captured answers.
  - A nil zone map has no ownership answers and takes no snapshot, so the bulk
    deletes nothing and the next one tries again. An installed empty map is a
    valid all-unmapped snapshot and still reconciles
    (`TestAZoneMapNamingNoZoneSkipsTheReconcile_9655`).
  - For an absent zone on the RG 0 secondary, the per-session origin bit
    deletes only peer-synced rows and preserves node-local/promoted rows. On
    the RG 0 primary, the captured fallback keeps all rows in that zone.

  The origin bit is carried in `SessionValue` and the HA wire by #10227, so
  applying the RG 0 fallback does not delete a node-local flow merely because
  its zone has no RETH-backed RG mapping.

  Cells: `sync_zone_snapshot_rg0_9655_test.go`, `sync_zone_rg_11012_test.go`,
  `sync_zone_map_restart_11760_test.go`; origin-gate controls:
  `session_origin_10227_test.go`.

  **Accepted limitation, with its owner (#9626 item 3).** A cold prime carries
  only the redundancy groups this node is PRIMARY for when the bulk is built:
  `storeBulkWalk` filters by each session's ingress RG, and the table-truth
  snapshot comes from the owner-RG export (`primaryOwnerRGIDs`,
  `pkg/daemon/daemon_ha_userspace_export.go`). A survivor that is still
  SECONDARY for an RG when a table-losing replacement reconnects sends none of
  that RG's standby copies. The window is narrow: heartbeat loss (`~1 s`) makes
  the survivor primary for every RG, and `handlePeerTimeout` clears manual
  failover pins, before a restarted peer's sync connects. It stays open only
  when peer loss is not declared first: a table-losing restart faster than
  detection, or a timeout suppressed by the sync-recency or transfer-commit
  guards. Closing it means exporting standby copies on the owner-RG export path.
  That path's owner is the daemon's session export, not this latch.


  **The two classifiers consume each other's evidence (#9636).** `installConn`
  retires an incarnation on a raised heartbeat boot epoch, and the BulkStart arm
  (`classifyPrimeLocked`) retires it on a changed boot id. One reboot produces
  both signals, in either order, and each classifier used to act on its own
  evidence alone:
  - epoch first, then the replacement's second fabric, then its BulkStart: the
    switch advanced the incarnation a second time and evicted that healthy
    second fabric as a corpse;
  - boot id first, then a second fabric that installs after the heartbeat has
    landed: `installConn` read the late raise as a second reboot and evicted the
    fabric the switch had just established;
  - boot id first: the switch dispatched no `OnPeerConnected`, so the new process
    got no DHCP-lease or IPsec-SA sync nudge and no config reconcile.

  The discriminator is the reboot's identity, recorded by whichever classifier
  retires the incarnation (`rebootAwaiting`, keyed to the incarnation, so any
  later advance voids it):
  - the epoch arm records that the incarnation it established awaits its boot id;
  - a switch that retires an incarnation before the raise has landed records
    that the incarnation awaits its epoch.

  The other classifier consumes the record: it adopts the signal without
  advancing, evicting, arming or dispatching. Three rules keep a record from
  swallowing a real reboot:
  - a daemon restart raises the epoch but keeps the boot id, which changes only
    on an OS boot. So a prime with an unchanged boot id from an installed
    connection settles the record. A BulkStart the evicted corpse had already
    read carries the old boot id too, but it is not installed and settles nothing;
  - an epoch that has raised again since the retirement means a newer process
    exists, so the boot-id change is retired as a new reboot;
  - a supersession is independent evidence and still advances on its own.

  When the switch retires an incarnation it dispatches `OnPeerConnected`, unless
  the connection's own install already did. That happens when the replacement
  became the active fabric while a cold prime was owed. The callback is not
  idempotent: on a cold start it bumps the readiness-timer generation outside
  the timer mutex. An epoch-first reboot is announced by its install, and its
  BulkStart is consumed.

  **Residual.** A record the peer never settles can consume a later reboot's
  signal. That takes a daemon restart whose new process never primes, then an OS
  reboot whose BulkStart is handled before its first heartbeat raises the epoch.
  The consumed reboot is then not retired: its corpse stays installed until its
  receive loop gives up, and no cold prime is owed for it.

  A second shape stays open, and it predates this change: a connection from the
  new process that installed before ANY evidence of the reboot is stamped with
  the old incarnation, so whichever classifier retires the incarnation later
  evicts it as a corpse. Nothing it carries at install time names its process,
  so closing it needs a per-connection process identity (#9818). Cells:
  `sync_reboot_classifiers_9636_test.go`, one per ordering, each asserting the
  incarnation advances, the installed connections, `needColdPrime` with the
  number of arms, and the `OnPeerConnected` dispatches. The consumer semantics
  every arm shares (discharge on the peer's `BulkAck`, a generation the ack must
  match, a re-sent table limited to survivor-primary RGs) are #9626.

  **The authoritative identity follows every prime, and dies with the
  incarnation (#15274 C03-02).** `classifyPrimeLocked` originally recorded
  `s.peerIdentity` only on the first incarnated prime, and
  `handleDisconnect` never cleared it. When a restarted process's heartbeat
  epoch landed before its first install, the epoch arm retired the old
  incarnation while `peerIdentity` still named the dead process; a
  same-boot-id prime (daemon restart) then left the stale identity in
  place, so the next retirement ran the #9818 predicate against the wrong
  retired identity — evicting a healthy fabric and re-stamping a corpse
  current. Now every accepted prime whose connection carries a proven
  identity adopts it, and the full-disconnect block clears `peerIdentity`
  beside the other incarnation-scoped state (a partial disconnect does
  not: the survivor is the same process). Cells:
  `sync_peer_identity_15274_test.go` (restart-heartbeat-first adoption with
  token 222, corpse evicted on the next restart, live fabric kept;
  full-vs-partial disconnect clearing), with the #9818/#9636/#14951 cells
  as controls.

  **Atomicity of the ack is bound, not merely asserted (#5718 fold r3).** Every
  scenario test calls `installConn` and `handleMessage` in sequence, so none of
  them opens the window `s.mu` exists to close — an implementation that checks
  under the lock, releases it, and only then stores would pass all of them
  while letting a supersession land in between and resurrect a just-cleared
  capability. `noteHeartbeatAckMidpointHook` (nil in production) widens that
  window so a test can start a competing `installConn` from inside it: under
  the real implementation the competitor BLOCKS on `s.mu` until the ack
  returns, so it cannot interleave. The assertion is on final state, so it is
  deterministic in both shapes, and only the correct implementation depends on
  the (generous) wait EXPIRING.

  **Peer liveness requires semantic acceptance, and every sync type has a
  payload cap (#16041).** `receiveLoop` used to reset `missedHeartbeats`
  and stamp `lastPeerRxMono` for any well-framed frame before
  `handleMessage` judged it, so a keyed but faulty peer sending only
  semantically rejected frames (unknown types, truncated records, stale
  full-sets, impossible clock readings) stayed "healthy" forever and its
  failover trigger never armed. Now `handleMessage` and every receive
  handler report acceptance as the DOWNSTREAM result — an install or
  delete refused by its generation/config guard or the dataplane, an
  ack matching no live waiter, a duplicate barrier ack, and a DHCP
  chunk whose assembly is inconsistent all count as REJECTED even
  though they decoded — and liveness refreshes only on acceptance; the
  retired persistent-NAT types 38/39 are the deliberate exception (an old
  peer sending only those is alive; the frames are ignored by migration
  design). `syncPayloadCap` (`sync_payload_caps_16041.go`) gives every
  dispatched type a cap derived from its encoder, enforced in
  `receiveLoop` from the header before the payload is allocated or read;
  over-cap frames increment `OversizeFramesRefused` (rendered in cluster
  statistics when nonzero) and drop the connection, refining the global
  `maxSyncPayload` posture per type. Unknown types keep only the global
  cap so a newer peer's additive type stays forward-compatible — ignored,
  and never liveness. The read deadline is absolute per connection
  epoch (armed once, re-armed only by a heartbeat-timeout probe or an
  accepted frame), so rejected traffic cannot postpone the teardown.
  Cells: `sync_liveness_caps_16041_test.go`
  (receiveLoop-level rejected/accepted liveness incl. downstream
  refusals, stale full-set, absolute-deadline junk-stream teardown,
  header-only cap refusal, cap-table census over all 44 dispatched
  labels).

  **Session-sync teardown is abortive and names its cause; a stalled
  receive loop is watched (#18521).** A peer whose receive loop stopped
  draining (a synchronous helper install behind the userspace Manager's
  mutex) made this node's 2s-deadline writer tear the connection down, and
  the graceful FIN then queued behind ~1 MB of unsent bytes the stalled peer
  could not accept — the dial side, the only side that redials, stayed
  ESTABLISHED for 56s. A teardown of a connection judged dead now closes
  with `SO_LINGER 0` (`abortSyncConn`, including `handleDisconnect`'s stale
  branch, which used to leave its socket open). `Stop()` is NOT such a
  judgment: it flushes what it already wrote (`flushOnStop`, until the peer
  has acknowledged every byte, bounded by `syncStopFlushTimeout`, 1s) and
  closes normally, aborting only a peer that did not take the bytes in time
  (review of #18525 round 2: the abortive stop discarded a stopping
  primary's newest deltas, which nothing re-sends). That bound does not
  cover a peer reading below line rate: measured on loopback, ~520 KB of
  ~1 MB in flight is still unflushed when it aborts (round 3). A
  per-connection watchdog notices the kernel's report that the peer closed
  the connection (RST or FIN) while the loop is behind: a loop still making
  progress drains what the peer delivered (marked `peerClosed`: writers skip
  it, a writer's failure does not tear it down, the dial side may redial
  its slot, its frames earn no peer liveness); after an RST, a loop with one
  handler call stuck for `syncWriteDeadline` is torn down at once. The drain
  helps only a peer that does not come back before the drain completes
  (stopped for good, or a crash whose restart — systemd's 1s `RestartSec` —
  is slower than the drain): a redial retires the
  drained connection through `handleDisconnect` (`retirePeerClosedSlot`,
  round 3 — a plain supersession read as a peer reboot and evicted the
  healthy other-fabric connection), discarding what was still queued, and
  peer connect/disconnect callbacks run in dispatch order
  (`dispatchPeerEvent`). `fabric N disconnected`
  carries `reason`/`err`/per-connection summary; `receive loop exited` is
  logged once per connection; and a handler that holds the loop for 1s is
  reported with its message type, while blocked and on return, each kind at
  most once per 10s per connection with a `suppressed` tally. Full
  mechanism: `docs/session-sync-architecture.md` "Connection teardown and the
  half-open window". Cells: `sync_conn_halfopen_18521_test.go` (loopback
  TCP: the RST reaches a non-reading peer, the watchdog clears a stuck slot
  and drains a progressing one, Stop flushes to a slow peer and still aborts
  a stalled one, stale-branch close, exit reasons, rate-limited slow-handler
  reports, `syncMsgName` census against `handleMessage`),
  `sync_reprime_storm_18521_test.go` (one fence re-prime per epoch, receiver
  re-request after a skipped reconcile).
