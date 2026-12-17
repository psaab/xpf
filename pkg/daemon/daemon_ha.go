package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/vrrp"
)

// dhcpTunnelNameMapFn is the daemon-side twin of dhcpserver's
// keaTunnelNameMapFn (#15206/#18923): production always holds
// (*config.Config).TunnelNameMap, and the #18941 built-once cell swaps
// it to count builds, because "the resolver builds the map once across
// both families, not once per ref" is a cost property no output
// assertion can observe.
var dhcpTunnelNameMapFn = (*config.Config).TunnelNameMap

// getOrCreateRGState returns the rgStateMachine for the given RG, creating
// one if it doesn't exist yet. A newly created state is seeded with the
// current sync-hold (#15258) so a late-created RG cannot activate before
// its first reconcile pass mirrors the hold.
func (d *Daemon) getOrCreateRGState(rgID int) *rgStateMachine {
	d.rgStatesMu.RLock()
	s, ok := d.rgStates[rgID]
	d.rgStatesMu.RUnlock()
	if ok {
		return s
	}
	d.rgStatesMu.Lock()
	defer d.rgStatesMu.Unlock()
	// Double-check after upgrading to write lock.
	if s, ok = d.rgStates[rgID]; ok {
		return s
	}
	// New() always makes this map, but the fence path (#6530) now reaches
	// here from a Daemon that minimal constructions build as a literal, and
	// a nil-map write panics. Lazily allocating costs nothing on the hot
	// read path (which never gets here) and removes the footgun.
	if d.rgStates == nil {
		d.rgStates = make(map[int]*rgStateMachine)
	}
	s = newRGStateMachine()
	if d.vrrpMgr != nil && d.vrrpMgr.InSyncHold() {
		s.SetSyncHold(true)
	}
	d.rgStates[rgID] = s
	return s
}

// forEachRGState visits every rgStateMachine registered at call time
// (#16124). It snapshots the state pointers under rgStatesMu, releases the
// lock, and only then invokes fn — so fn may safely call back into Daemon
// methods that take rgStatesMu (e.g. getOrCreateRGState) without
// self-deadlocking, and states created during the visit are not visited
// until the next call. Callers are periodic reconcile/hold mirrors, not
// the packet path, so the one snapshot slice per call is not hot.
func (d *Daemon) forEachRGState(fn func(rgID int, s *rgStateMachine)) {
	type entry struct {
		id int
		s  *rgStateMachine
	}
	d.rgStatesMu.RLock()
	entries := make([]entry, 0, len(d.rgStates))
	for id, s := range d.rgStates {
		entries = append(entries, entry{id, s})
	}
	d.rgStatesMu.RUnlock()
	for _, e := range entries {
		fn(e.id, e.s)
	}
}

// syncRGSyncHold mirrors vrrp.Manager.InSyncHold onto every
// rgStateMachine (#15258, A89-02), the #14404 syncRGKernelUpgradeHold
// pattern applied to the #14406 sync-hold. Without it the
// handleClusterEvent backstop lasted at most one reconcile tick:
// reconcileRGState re-derives clusterPri from cluster.IsLocalPrimary
// and fed it straight to Reconcile, writing rg_active=true while
// still held. Mirroring here — called at the top of every
// reconcileRGState pass and whenever a state is created — makes the
// event path and the reconcile path share one predicate. In no-RETH
// modes no VRRP sync-hold is armed (that path has its own
// armNoRethSyncHold readiness term), so InSyncHold is false and this
// is a no-op there. Nil-safe for minimal daemon constructions.
//
// #16692: the returned transitions are load-bearing, not diagnostic.
// SetSyncHold itself can flip desired (clearing re-derives it from the
// retained cluster/VRRP inputs), so a caller that refreshes the mirror
// and then feeds its own input gets Changed=false from that input even
// though the RG just edged. Callers MUST merge the transition for each
// RG they actuate (mergeSyncHoldTransition / the reconcile loop's OR);
// refreshing without merging discards the edge, and with it the
// rg_active write and the tr.Changed-gated services (Kea, IPsec).
func (d *Daemon) syncRGSyncHold() map[int]rgTransition {
	held := d.vrrpMgr != nil && d.vrrpMgr.InSyncHold()
	out := make(map[int]rgTransition)
	d.forEachRGState(func(rgID int, s *rgStateMachine) {
		out[rgID] = s.SetSyncHold(held)
	})
	return out
}

// syncRGSyncHoldTransition refreshes the sync-hold mirror on ONE RG and
// returns the resulting transition (#16692). The event handlers use this
// scoped form rather than syncRGSyncHold so refreshing for the RG being
// handled cannot consume (flip-and-discard) another RG's pending edge:
// an untouched RG keeps its stale mirror until reconcileRGState's
// pass-wide refresh, which merges every RG's transition in its loop.
func (d *Daemon) syncRGSyncHoldTransition(s *rgStateMachine) rgTransition {
	return s.SetSyncHold(d.vrrpMgr != nil && d.vrrpMgr.InSyncHold())
}

// mergeSyncHoldTransition folds a sync-hold mirror refresh into the
// transition produced by the caller's own state-machine input (#16692).
// Active/Epoch/ActivationSeq/InvalidateSeq stay the caller's — they
// describe its state-machine update; only Changed is widened, so the
// edge side effects gated on it (rg_active, blackholes, RETH services)
// run exactly once for a release whose own input no longer moves the machine.
func mergeSyncHoldTransition(tr, mirror rgTransition) rgTransition {
	if mirror.Changed {
		tr.Changed = true
	}
	return tr
}

// syncRGKernelUpgradeHold mirrors the cluster kernel-upgrade hold onto
// every rgStateMachine and the VRRP manager (#14404). Callers: daemon
// bringup (after holdSecondaryIfKernelCandidateArmed, before instances are
// driven), reconcileKernelUpgradeHold release/self-heal paths, and every
// reconcileRGState pass (so a hold armed after an RG state was created
// still lands, and a cleared hold restores desired from retained inputs).
// Nil-safe for minimal daemon constructions.
func (d *Daemon) syncRGKernelUpgradeHold() {
	held := d.cluster != nil && d.cluster.KernelUpgradeHeld()
	if d.vrrpMgr != nil {
		d.vrrpMgr.SetKernelUpgradeHold(held)
	}
	d.forEachRGState(func(_ int, s *rgStateMachine) {
		s.SetKernelUpgradeHold(held)
	})
}

func (d *Daemon) syncRGStrictVIPOwnershipMode(cc *config.ClusterConfig) {
	if cc == nil {
		return
	}
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	strictByDefault := strictVIPOwnershipByDefault(cc, cfg)
	for _, rg := range cc.RedundancyGroups {
		s := d.getOrCreateRGState(rg.ID)
		s.SetStrictVIPOwnership(strictByDefault)
	}
}

func strictVIPOwnershipByDefault(cc *config.ClusterConfig, cfg *config.Config) bool {
	if cc == nil {
		return false
	}
	if !cc.UsesRethVRRP() {
		return false
	}
	// In the userspace dataplane, hot standby depends on the future owner
	// already being forwarding-ready before VIP/MAC ownership moves. Waiting
	// for the VRRP MASTER event to derive rg_active leaves a cutover window
	// where reply packets can hit the promoted node before userspace is active.
	if cfg == nil {
		return false
	}
	return dataplane.EffectiveType(cfg.System.DataplaneType) != dataplane.TypeUserspace
}

func (d *Daemon) setLocalFailoverCommitReady(rgID int, ready bool) {
	d.localFailoverCommitMu.Lock()
	defer d.localFailoverCommitMu.Unlock()
	if d.localFailoverCommitReady == nil {
		d.localFailoverCommitReady = make(map[int]bool)
	}
	d.localFailoverCommitReady[rgID] = ready
}

func (d *Daemon) localFailoverCommitIsReady(rgID int) bool {
	d.localFailoverCommitMu.Lock()
	defer d.localFailoverCommitMu.Unlock()
	if d.localFailoverCommitReady == nil {
		return false
	}
	return d.localFailoverCommitReady[rgID]
}

// legacyNoRethVRRPCommitReady reports whether an RG that has no RETH VRRP
// instance BY CONSTRUCTION may raise local failover commit readiness on
// cluster primary + converged rg_active alone (#15165, B22-03).
//
// Under no-private-rg-election (legacy VRRP-backed mode) the only
// commit-ready setter on the VRRP path requires AllVRRPMaster, and
// AllVRRPMaster is false when the RG has zero instances. RG0 never gets
// a RETH VRRP instance (rethVRID rejects rgID <= 0 and CollectRethInstances
// skips rgID <= 0), so `request chassis cluster failover redundancy-group 0
// node <local>` always timed out at waitLocalFailoverCommitReady and then
// aborted — even though this node had become RG0 primary and converged.
//
// The predicate is deliberately narrow so it cannot fail open for a data
// RG whose VRRP instance merely has not instantiated yet:
//   - affirmatively legacy mode: a committed cluster config exists with
//     neither NoRethVRRP nor PrivateRGElection. (A bare !isNoRethVRRP()
//     is NOT enough: with no store it is also false, which would treat
//     every unconverged-mode RG0 as legacy-ready.)
//   - this node is cluster primary for the RG;
//   - rg_active has converged (!NeedsApply — the same convergence term the
//     direct-mode setters use);
//   - the RG has zero known VRRP instances AND zero config-expected RETH
//     VRRP instances. An RG that expects an instance but has none known
//     yet stays gated on AllVRRPMaster, exactly as before.
func (d *Daemon) legacyNoRethVRRPCommitReady(rgID int, s *rgStateMachine, noRethVRRP bool) bool {
	if noRethVRRP || s == nil {
		return false
	}
	cc := d.clusterConfig()
	if cc == nil || !cc.UsesRethVRRP() {
		return false
	}
	if d.cluster == nil || !d.cluster.IsLocalPrimary(rgID) {
		return false
	}
	if s.NeedsApply() {
		return false
	}
	if s.VRRPInstanceCount() != 0 {
		return false
	}
	return d.expectedRethVRRPCounts()[rgID] == 0
}

// recordRGActiveAppliedIfCurrentOrStable records a completed rg_active write
// against the transition that produced it. #6799: it is now a thin wrapper over
// rgStateMachine.RecordApplied so EVERY apply path — the four cluster/VRRP event
// handlers and the two reconcile-loop arms — reaches ONE decision made under a
// single lock hold. It used to take three separate holds and had no way to see
// that another writer had re-armed the retry debt mid-apply.
func recordRGActiveAppliedIfCurrentOrStable(s *rgStateMachine, tr rgTransition, active bool) bool {
	return s.RecordApplied(tr, active)
}

// #5250 (A7-b1 F4): every wait here is ABORTABLE on daemon stop. It used to
// bare-`time.Sleep` up to localFailoverCommitTimeout (1s) plus the dwell delay
// with no cancellation, so a `systemctl stop xpfd` landing mid-transfer held
// shutdown for the rest of that window. The signal is d.applyCancelCtx(), the
// DAEMON-STOP context (#2926) the archive timer also waits on — NOT d.daemonCtx,
// which is context.Background in production and never cancelled. Taking it here
// rather than threading a ctx through SetLocalTransferCommitReadyHook leaves
// pkg/cluster untouched. A cancelled wait returns an ERROR, the fail-closed
// direction: cluster.requestPeerFailover responds to non-nil by calling
// abortRequestedPeerFailover and sending no commit, so the peer stays
// un-promoted rather than committing a transfer this node can no longer verify.
func (d *Daemon) waitLocalFailoverCommitReady(rgIDs []int) error {
	if len(rgIDs) == 0 {
		return nil
	}
	timeout := d.localFailoverCommitTimeout
	if timeout <= 0 {
		timeout = time.Second
	}
	delay := d.localFailoverCommitDelay
	stop := d.applyCancelCtx().Done()
	// One timer, reset per wait, so a full 1 s of 10 ms polls does not allocate
	// a hundred of them on the failover path.
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()
	wait := func(dur time.Duration) error {
		timer.Reset(dur)
		select {
		case <-stop:
			if !timer.Stop() {
				<-timer.C
			}
			return fmt.Errorf("daemon stopping while waiting for local failover activation settle for redundancy groups %v", rgIDs)
		case <-timer.C:
			return nil
		}
	}
	deadline := time.Now().Add(timeout)
	dwelled := false
	for {
		ready := true
		for _, rgID := range rgIDs {
			if d.cluster != nil && !d.cluster.IsLocalPrimary(rgID) {
				return fmt.Errorf("local redundancy group %d lost primary before peer demotion commit", rgID)
			}
			if !d.localFailoverCommitIsReady(rgID) {
				// #15165: legacy-mode RG with no RETH VRRP instance by
				// construction (RG0) has no VRRP MASTER event to raise
				// the flag. Treat cluster primary + converged
				// rg_active as ready here as well, so a promotion
				// whose cluster event was dropped (or whose flag the
				// event/reconcile arms have not raised yet) still
				// completes instead of timing out. The predicate
				// re-checks expected instances, so a data RG awaiting
				// its VRRP instance stays gated.
				s := d.getOrCreateRGState(rgID)
				if d.legacyNoRethVRRPCommitReady(rgID, s, d.isNoRethVRRP()) {
					d.setLocalFailoverCommitReady(rgID, true)
				} else {
					ready = false
					break
				}
			}
		}
		if ready {
			if !dwelled && delay > 0 {
				dwelled = true
				if err := wait(delay); err != nil {
					return err
				}
				continue
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for local failover activation settle for redundancy groups %v", rgIDs)
		}
		if err := wait(10 * time.Millisecond); err != nil {
			return err
		}
	}
}

// Daemon failover-actuation wrappers (#16124). The barriers themselves live
// in failoverActuationRegistry (daemon_ha_actuation_registry.go); these keep
// the call sites handleClusterEvent, awaitRethVIPRelease, and the session-sync
// closures name while delegating to the one registry the Daemon owns. VIP
// resign (resignRethRG / awaitRethVIPRelease) deliberately stays on Daemon:
// it reaches resignRethRGFn/vrrpMgr, which are not actuation-registry state.

func (d *Daemon) armFailoverActuation(rgID int, reqID uint64) *failoverActuation {
	return d.failoverActuations.arm(rgID, reqID)
}

func (d *Daemon) disarmFailoverActuation(rgID int, reqID uint64, b *failoverActuation) {
	d.failoverActuations.disarm(rgID, reqID, b)
}

// signalFailoverActuated marks rgID's demotion as actuated (VRRP resigned /
// rg_active cleared) and releases any waiter with a success verdict. Safe to
// call for every non-primary cluster event — an unarmed RG simply has no
// barrier to resolve.
func (d *Daemon) signalFailoverActuated(rgID int) {
	d.failoverActuations.resolveRG(rgID, nil)
}

// signalFailoverActuationFailed releases rgID's barrier with a FAILURE verdict:
// the demotion side effects did not land (e.g. the dataplane rejected the
// rg_active clear), so this node may still be forwarding for the RG. The waiter
// surfaces cause and the sync layer downgrades the applied-ack to failed; the
// requester then records the aborted request, the sync layer restores this
// owner, and the requester's election refuses "Peer transfer out" for that
// hold (#16592) — a failed ack alone never held the requester, which promotes
// on the secondary-hold heartbeat. cause must be non-nil; a nil cause would
// be indistinguishable from success.
func (d *Daemon) signalFailoverActuationFailed(rgID int, cause error) {
	if cause == nil {
		cause = fmt.Errorf("redundancy group %d demotion not actuated", rgID)
	}
	d.failoverActuations.resolveRG(rgID, cause)
}

func (d *Daemon) resolveFailoverActuation(rgID int, cause error) {
	d.failoverActuations.resolveRG(rgID, cause)
}

func (d *Daemon) failFailoverActuation(rgID int, reqID uint64, b *failoverActuation, cause error) {
	d.failoverActuations.fail(rgID, reqID, b, cause)
}

func (d *Daemon) waitFailoverActuated(rgID int, reqID uint64) error {
	return d.failoverActuations.wait(rgID, reqID)
}

func (d *Daemon) waitFailoverActuatedBatch(rgIDs []int, reqID uint64) error {
	return d.failoverActuations.waitBatch(rgIDs, reqID)
}

// vipReleaseBarrier is the completion surface awaitRethVIPRelease waits on:
// *vrrp.ResignBarrier in production. Taking the interface rather than the
// concrete type is what lets the deferred-verdict wiring be driven in a unit
// test without real VRRP instances and live netlink.
type vipReleaseBarrier interface {
	// Done closes once every targeted VRRP instance has released its VIPs.
	Done() <-chan struct{}
	// Err is the release verdict, valid once Done has closed.
	Err() error
}

// resignRethRG drives the RETH VRRP resignation for rgID and returns the
// barrier that completes when the virtual addresses are actually off the
// interface (#6177 item 1). A nil return means there is nothing to wait for and
// the caller resolves its fence immediately — the pre-#6177 behaviour, which is
// correct only when no RETH VIP tenure exists to release.
//
// resignRethRGFn is the unit-test seam; production leaves it nil.
func (d *Daemon) resignRethRG(rgID int) vipReleaseBarrier {
	if d.resignRethRGFn != nil {
		return d.resignRethRGFn(rgID)
	}
	if d.vrrpMgr == nil {
		return nil
	}
	return d.vrrpMgr.ResignRG(rgID)
}

// rethVIPReleaseTimeout bounds awaitRethVIPRelease. VIP removal is a handful of
// netlink deletes on the VRRP instance goroutine — sub-millisecond in practice,
// and the whole RETH failover budget is ~60ms — so anything approaching this
// bound means the run loop is not making progress (wedged, or retired between
// the arm and the release). It is deliberately far BELOW the actuation registry timeout
// (3s) so the peer-facing verdict names the VIP release as the thing that did
// not happen instead of surfacing as a generic barrier timeout, and far below
// the initiator's 20s ack timeout so the ack is a decision, not a hang.
const rethVIPReleaseTimeout = 500 * time.Millisecond

// awaitRethVIPRelease resolves rgID's fence barrier on the ACTUAL removal of the
// RETH virtual addresses (#6177 item 1).
//
// #5640 withheld the remote-failover applied-ack until the local demotion was
// actuated, but on the RETH-VRRP path "actuated" meant ResignRG had returned:
// priority-0 written (synchronously — so the resigning node cannot win a
// re-election) and a non-blocking resignCh send performed. The advert burst and
// the becomeBackup VIP removal still ran afterwards on the instance goroutine,
// so the peer could promote — add VIPs, GARP — while this node's addresses were
// still on the interface. A sub-millisecond two-owner residual, but a real one,
// and the reason this issue carries the security label. Direct-VIP mode
// (no-reth-vrrp) never had the gap: reconcileDirectVIPOwnership removes the
// addresses inline on this goroutine.
//
// A failed release, and an expiry, both resolve the barrier with a FAILURE
// verdict: the sync layer downgrades the applied-ack to failed, restores
// this owner, and the requester records the abort so its election refuses
// the secondary-hold heartbeat instead of promoting into a window where
// both nodes answer for the VIP (#16592). That is the safe direction — a
// held failover is recoverable, a duplicate-address window is not — and it
// is not the common case: a VRRP instance that is already BACKUP consumes
// the resign token on its next loop hop and reports a clean release, and
// an RG with no RETH instances at all yields a barrier that is born complete.
func (d *Daemon) awaitRethVIPRelease(rgID int, barrier vipReleaseBarrier) {
	timeout := d.rethVIPReleaseTimeout
	if timeout <= 0 {
		timeout = rethVIPReleaseTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-barrier.Done():
		if err := barrier.Err(); err != nil {
			d.signalFailoverActuationFailed(rgID, fmt.Errorf(
				"redundancy group %d RETH virtual addresses not released on demotion: %w", rgID, err))
			return
		}
		d.signalFailoverActuated(rgID)
	case <-timer.C:
		d.signalFailoverActuationFailed(rgID, fmt.Errorf(
			"timed out after %s waiting for redundancy group %d RETH virtual addresses to be released",
			timeout, rgID))
	}
}

// isRethMasterState returns true when ALL VRRP instances for rgID are MASTER.
// Returns false if no instances exist for the RG.
func (d *Daemon) isRethMasterState(rgID int) bool {
	return d.getOrCreateRGState(rgID).AllVRRPMaster()
}

// snapshotRethMasterState returns per-RG master state derived from all
// per-instance entries. An RG is MASTER only when ALL its instances are MASTER.
func (d *Daemon) snapshotRethMasterState() map[int]bool {
	d.rgStatesMu.RLock()
	defer d.rgStatesMu.RUnlock()
	out := make(map[int]bool, len(d.rgStates))
	for rgID, s := range d.rgStates {
		out[rgID] = s.IsActive()
	}
	return out
}

// rethServicesEdgeStatus is per-RG convergence state, guarded by
// Daemon.rethServicesMu. A generation identifies the latest apply/clear
// invocation; stale completions re-arm pending so they cannot erase newer
// work after enqueueing or otherwise finishing late.
type rethServicesEdgeStatus struct {
	active           bool
	generation       uint64
	staleCompletions uint64
	pending          bool
	inFlight         bool
}

// beginRethServicesEdge atomically claims an unapplied ownership edge before
// service work can block. A duplicate producer (including a stale handler
// transition after convergence) sees the applied marker under the same lock
// and is a no-op. Pending tails remain claimable after the previous attempt
// has finished.
func (d *Daemon) beginRethServicesEdge(rgID int, active bool) (generation, staleCompletions uint64, claim bool) {
	return d.beginRethServicesEdgeWithEpoch(rgID, active, 0)
}

// beginRethServicesEdgeWithEpoch atomically checks an optional direct-mode
// #19050 promotion epoch under rethServicesMu before claiming the edge, so a
// racing demotion or shutdown after directVIPMu.Unlock() cannot leave a stale
// promotion poisoning rethServices[rgID].active (#19268). Lock order is
// rethServicesMu -> directVIPEpochMu (leaf lock).
func (d *Daemon) beginRethServicesEdgeWithEpoch(rgID int, active bool, expectedEpoch uint64) (generation, staleCompletions uint64, claim bool) {
	d.rethServicesMu.Lock()
	defer d.rethServicesMu.Unlock()
	if expectedEpoch != 0 && (d.directVIPShuttingDown.Load() || d.directVIPEpoch19050(rgID) != expectedEpoch) {
		return 0, 0, false
	}
	if d.rethServices == nil {
		d.rethServices = make(map[int]rethServicesEdgeStatus)
	}
	state, exists := d.rethServices[rgID]
	if exists && state.active == active && (!state.pending || state.inFlight) {
		return 0, 0, false
	}
	state.generation++
	state.active = active
	state.inFlight = true
	d.rethServices[rgID] = state
	return state.generation, state.staleCompletions, true
}

// finishRethServicesEdge records whether this invocation skipped its service
// tail. A completion from an older generation always re-arms pending; a
// current completion may clear pending only if no stale invocation completed
// during its service work.
func (d *Daemon) finishRethServicesEdge(rgID int, generation, staleCompletionsAtStart uint64, tailSkipped bool) {
	d.rethServicesMu.Lock()
	defer d.rethServicesMu.Unlock()
	state := d.rethServices[rgID]
	if state.generation != generation {
		state.staleCompletions++
		state.pending = true
		d.rethServices[rgID] = state
		return
	}
	state.inFlight = false
	state.pending = tailSkipped || state.staleCompletions != staleCompletionsAtStart
	d.rethServices[rgID] = state
}

func (d *Daemon) rethServicesStateFor(rgID int) rethServicesEdgeStatus {
	d.rethServicesMu.Lock()
	defer d.rethServicesMu.Unlock()
	return d.rethServices[rgID]
}

// rethServicesAppliedFor reports the last ownership edge driven for rgID;
// absent reads false (never driven / last edge cleared).
func (d *Daemon) rethServicesAppliedFor(rgID int) bool {
	return d.rethServicesStateFor(rgID).active
}

// driveRethServicesEdge runs the per-RG service edge for a transition this
// handler produced (#16696). handleClusterEvent makes rg-state edges in
// legacy non-strict mode (desired = clusterPri || allVrrpMaster) whenever
// the cluster input is the one that flips desired, but previously ran
// neither apply nor clear — the edge was lost permanently because the
// later VRRP/reconcile inputs then report Changed=false. Direct mode
// (noRethVRRP) owns services inside reconcileDirectVIPOwnership and is
// excluded. The service entrypoint atomically checks and advances the
// applied marker, so a delayed Changed=true handler cannot replay an edge
// already consumed by the converger.
func (d *Daemon) driveRethServicesEdge(rgID int, tr rgTransition, noRethVRRP bool) {
	if noRethVRRP || !tr.Changed {
		return
	}
	if tr.Active {
		d.applyRethServicesForRG(rgID)
	} else {
		d.clearRethServicesForRG(rgID)
	}
}

// convergeRethServices repairs a lost per-RG service edge (#16696), retries
// an edge whose service tail was skipped by a reset/config guard, and
// re-drives current desired ownership after a stale completion. A pending
// tail with unchanged ownership is retried only when its prerequisites are
// healthy and no latest-generation invocation is still in flight. A changed
// ownership edge still runs while degraded so clear's proxy-ARP sweep is not
// delayed behind config recovery.
func (d *Daemon) convergeRethServices(rgID int) {
	if d.directVIPShuttingDown.Load() {
		return
	}
	desired := d.snapshotRethMasterState()[rgID]
	state := d.rethServicesStateFor(rgID)
	if desired == state.active && !state.pending {
		return
	}
	if state.pending && desired == state.active {
		if state.inFlight || d.isResetting() || d.store == nil || d.store.ActiveConfig() == nil {
			return
		}
	}
	if desired {
		d.applyRethServicesForRG(rgID)
	} else {
		d.clearRethServicesForRG(rgID)
	}
}

func (d *Daemon) watchClusterEvents(ctx context.Context) {
	// Debounce VRRP updates: coalesce rapid cluster events into a single
	// UpdateInstances call. Without this, every heartbeat-driven state change
	// triggers a separate update before priorities settle.
	var vrrpTimer *time.Timer
	defer func() {
		if vrrpTimer != nil {
			vrrpTimer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-d.cluster.Events():
			batch := d.cluster.DrainReadyEvents(ev)
			vrrpTimer = d.dispatchClusterEvents(ctx, batch, vrrpTimer)
		}
	}
}

// dispatchClusterEvent is watchClusterEvents' per-event body, split out so a
// cell can drive the REAL handler synchronously and observe its effect
// deterministically (#18540) instead of racing the watcher goroutine.
func (d *Daemon) dispatchClusterEvent(ctx context.Context, ev cluster.ClusterEvent, vrrpTimer *time.Timer) *time.Timer {
	// #16692: refresh the sync-hold mirror at the top of per-event
	// handling, before the handler feeds its input, and hand the refresh's
	// transition to the handler so a hold release it produced is actuated,
	// not discarded.
	mirror := d.syncRGSyncHoldTransition(d.getOrCreateRGState(ev.GroupID))
	return d.handleClusterEventMerged(ctx, ev, vrrpTimer, mirror)
}

// handleClusterEvent applies one cluster state-change event: it drives
// rg_active through the unified rgStateMachine, orders the VRRP and blackhole
// side effects around that write, and releases the #5640 fence barrier on a
// demotion.
//
// vrrpTimer is the caller's in-flight VRRP-priority debounce timer (nil when
// none is armed); the possibly re-armed timer is returned so watchClusterEvents
// keeps exactly one pending update and can stop it on exit. Split out of the
// select loop so the handling is reachable from a test without an injectable
// cluster event channel (cluster.Manager only exposes a receive-only Events()).
func (d *Daemon) handleClusterEvent(ctx context.Context, ev cluster.ClusterEvent, vrrpTimer *time.Timer) *time.Timer {
	return d.handleClusterEventMerged(ctx, ev, vrrpTimer, rgTransition{})
}

// handleClusterEventMerged is handleClusterEvent with the caller's
// mirror-refresh transition pre-merged (#16692). watchClusterEvents
// passes the scoped refresh it ran for ev.GroupID; the plain entry point
// runs its own refresh, so no caller can feed a state-machine input
// against a stale sync-hold mirror or discard the edge that clearing it
// produced.
func (d *Daemon) handleClusterEventMerged(ctx context.Context, ev cluster.ClusterEvent, vrrpTimer *time.Timer, mirror rgTransition) *time.Timer {
	noRethVRRP := d.isNoRethVRRP()
	// #15258: refresh the sync-hold mirror before any state-machine
	// input — a state created while held carries syncHold=true, and
	// without this refresh a post-release event would stay suppressed
	// until the next reconcile tick. #16692: the refresh is scoped to
	// this event's RG (a pass-wide refresh here would consume unrelated
	// RGs' pending edges) and its transition is merged below.
	mirror = mergeSyncHoldTransition(mirror, d.syncRGSyncHoldTransition(d.getOrCreateRGState(ev.GroupID)))

	// Dual-active winner reaffirm: no state change but send
	// GARPs to refresh upstream ARP/NDP caches after split-brain.
	if ev.DualActiveWin && noRethVRRP {
		d.scheduleDirectAnnounce(ev.GroupID, "dual-active-win")
		return vrrpTimer
	}

	// Update rg_active through unified state machine.
	//
	// Both cluster and VRRP events funnel through rgStateMachine
	// which determines rg_active = clusterPri || anyVrrpMaster.
	// This prevents the dual-inactive window (both nodes
	// rg_active=false during failover) and eliminates the race
	// between the two independent goroutine writers.
	//
	// Transition ordering safety:
	// - Activation: set rg_active FIRST, then remove blackholes,
	//   then trigger VRRP MASTER (#485). Neighbor readiness is
	//   maintained continuously in the background.
	// - Deactivation: run preflight FIRST, then resign VRRP,
	//   add blackholes, then clear rg_active (#485)
	isPrimary := ev.NewState == cluster.StatePrimary
	clusterDemotionEdge := ev.OldState == cluster.StatePrimary && !isPrimary
	// #14406: sync-hold suppresses a cluster promotion's activation.
	// The load-bearing gate is the InSyncHold term in
	// takeoverReadinessForRG, which keeps election from emitting this
	// event while held; this guard is the backstop for an event already
	// queued (or a degraded/peer-yielded promotion) when the hold is
	// observed here. Returning early leaves the RG secondary/inactive:
	// clusterPri is not recorded on this state, and the #15258 sync-hold
	// mirrored into rgStateMachine (syncRGSyncHold, refreshed at the top
	// of every reconcileRGState pass) keeps desired inactive until
	// ReleaseSyncHold, after which reconcile re-derives promotion from
	// cluster state. Demotions are never gated — resigning during hold
	// is always safe.
	if isPrimary && !noRethVRRP && d.vrrpMgr != nil && d.vrrpMgr.InSyncHold() {
		slog.Info("cluster: sync-hold active, suppressing RG promotion until bulk sync",
			"rg", ev.GroupID)
		return vrrpTimer
	}
	d.setLocalFailoverCommitReady(ev.GroupID, false)
	s := d.getOrCreateRGState(ev.GroupID)
	tr := mergeSyncHoldTransition(s.SetCluster(isPrimary), mirror)
	clusterOwnershipEdge := ev.OldState != ev.NewState &&
		(ev.OldState == cluster.StatePrimary || ev.NewState == cluster.StatePrimary)
	if clusterOwnershipEdge {
		d.recordSNMPRethRGTransition(ev.GroupID, isPrimary)
		d.nudgeRethNeighborSyncImmediate()
		if isPrimary {
			if ss := d.getSessionSync(); ss != nil {
				ss.NotifyPrimaryPromotion()
			}
		}
	}
	if isPrimary {
		// #16270 (option a): synchronously republish connected-RG
		// prefixes before every true rg_active write from this
		// handler, including a sync-hold-release transition merged
		// with an otherwise unchanged cluster event. An ownership-edge
		// async schedule cannot provide this guarantee: it can race
		// forwarding through a stale helper FIB.
		// Activation: enable forwarding first.
		// Re-read desired state to guard against a
		// concurrent VRRP goroutine that may have
		// already superseded this transition.
		if rt := d.dataplane(); tr.Changed && rt != nil {
			cur, _ := s.CurrentDesired()
			republishReady := true
			republishStarted := time.Now()
			if cur {
				republishReady = d.republishConnectedRGSync(ctx, "cluster-state")
			}
			republishTook := time.Since(republishStarted)
			if cur && !republishReady {
				slog.Warn("cluster: connected-route republish failed; skipping rg_active activation until a republish converges",
					"rg", ev.GroupID)
			} else {
				// #18641: per-RG timing of a cluster-event rg_active write.
				// One line per edge (a state transition, hence Info). The
				// crash-takeover A/B reads peer-lost -> the last RG's line;
				// the #16270 republish is timed separately because it has
				// never been measured.
				setStarted := time.Now()
				err := rt.HA().SetRGActive(ctx, ev.GroupID, cur)
				slog.Info("cluster: rg_active write returned",
					"rg", ev.GroupID, "active", cur, "ok", err == nil,
					"republish_ms", float64(republishTook.Microseconds())/1000,
					"set_rg_active_ms", float64(time.Since(setStarted).Microseconds())/1000)
				if err != nil {
					slog.Warn("failed to update rg_active from cluster event",
						"rg", ev.GroupID, "active", cur, "err", err)
				} else {
					recordRGActiveAppliedIfCurrentOrStable(s, tr, cur)
				}
			}
		}
		// Only remove blackholes once this node's desired state is
		// actually active. In strict VIP ownership mode, a cluster
		// primary event alone does not activate the RG until VRRP
		// ownership has moved as well.
		if shouldRemoveBlackholesOnClusterPrimary(s) {
			d.removeBlackholeRoutes(ev.GroupID)
		}

		// VRRP priority + ForceRGMaster AFTER rg_active and
		// blackhole removal (#485). #14404: while the kernel-upgrade hold
		// is armed, do not re-drive priority 200 or force MASTER — the
		// node is cluster-secondary by hold, so this arm is unreachable in
		// the held boot, but ForceRGMaster/UpdateRGPriority also run on
		// any stale primary event; the VRRP manager hold gate is the
		// backstop and this skip keeps priority 0 from being overwritten.
		if !noRethVRRP && (d.cluster == nil || !d.cluster.KernelUpgradeHeld()) {
			if d.vrrpMgr != nil {
				d.vrrpMgr.UpdateRGPriority(ev.GroupID, 200)
			}
			// With preempt=false, VRRP won't self-elect even at
			// higher priority. Force MASTER since cluster state
			// is authoritative (e.g. after failover reset).
			// Only do this for intentional promotions (Secondary →
			// Primary), NOT on initial boot (SecondaryHold → Primary)
			// where VRRP should follow its own election timer.
			// #14406: the boot transition is also Secondary->Primary —
			// fresh groups start StateSecondary (group_state.go), so
			// the first promotion fires this force; there is no
			// SecondaryHold boot exemption in practice. Sync-hold
			// suppression above is what protects the boot/failback
			// window.
			if ev.OldState == cluster.StateSecondary && d.vrrpMgr != nil {
				d.vrrpMgr.ForceRGMaster(ev.GroupID)
			}
		}

		// no-reth-vrrp direct mode: reconcile VIP ownership from
		// actual cluster local/peer state, not just this rg_active
		// edge. This prevents stale VIPs from surviving a demotion
		// when the rg_state machine has already drifted inactive.
		if noRethVRRP {
			d.reconcileDirectVIPOwnership(ev.GroupID, "cluster-primary")
			d.RefreshFabricFwd()
		}
		if noRethVRRP && d.cluster != nil && d.cluster.IsLocalPrimary(ev.GroupID) && (d.dataplane() == nil || !s.NeedsApply()) {
			d.setLocalFailoverCommitReady(ev.GroupID, true)
		}
		// #15165: legacy mode, RG with no RETH VRRP instance by
		// construction (RG0): cluster primary + converged rg_active is
		// the complete readiness signal — no VRRP MASTER event will
		// ever arrive for it.
		if d.legacyNoRethVRRPCommitReady(ev.GroupID, s, noRethVRRP) {
			d.setLocalFailoverCommitReady(ev.GroupID, true)
		}
		// #16696: in legacy non-strict mode this cluster edge may be the
		// one that flipped desired (cluster-first promotion); run the
		// service edge here or it is lost — the later VRRP MASTER and
		// reconcile inputs report Changed=false.
		d.driveRethServicesEdge(ev.GroupID, tr, noRethVRRP)
		// #17052: same consumed-edge hazard for the non-VIP announce.
		// In legacy non-strict mode (the default userspace dataplane)
		// this cluster input may be the one that flipped desired; the
		// ForceRGMaster above then yields Changed=false in
		// handleVRRPEvent, so the VRRP-arm announce never fires. Run
		// the level-triggered converger here too: it claims the
		// activation generation exactly once, and whichever producer
		// runs first wins.
		d.convergeLegacyNonVIPAnnounce(ev.GroupID)
	} else {
		// Demotion: run preflight and resign VRRP BEFORE
		// clearing rg_active (#485). The preflight shifts
		// userspace flow cache entries to FabricRedirect so
		// the demoting node forwards via fabric during the
		// transition window. ResignRG must follow preflight
		// so traffic is already on the fabric path before
		// the VRRP BACKUP transition removes VIPs.
		// #18701: when this node is losing the RG and its own helper is not
		// answering (dead, restarting, not yet forwarding-ready, or wedged:
		// the #18697/#18685 verdict), nothing on this node forwards for the RG,
		// so there is nothing for make-before-break to protect. Every helper
		// round trip below would burn its deadline first while both nodes
		// hold the VIPs: on tcp the old primary kept the LAN VIP ~26 s after
		// the peer took it, and the next ARP re-resolve landed on the dead
		// node. So release the VIPs FIRST (the reconcile also cancels the
		// GARP/NA re-announce and clears the RA/DHCP services), skip the
		// peer-barrier demotion prep (there is no live helper to drain), and
		// bound the helper-side demotion. The healthy path keeps the #18563
		// ordering unchanged. In legacy VRRP mode the VIPs follow the VRRP
		// resign, so the same edge resigns the RETH VRRP FIRST instead
		// (#18716, below).
		//
		// The release covers EVERY RG, not just this event's: cluster events
		// are handled one at a time, so a sibling RG demoted in the same
		// election would otherwise wait behind this handler's helper round
		// trips (#18715 review: on udp RG2's handler started 10 s after
		// RG1's). releaseDirectVIPsHelperDown only removes the VIPs of RGs
		// this node no longer owns.
		//
		// The prep is skipped only when the helper's control socket is not
		// answering (silence, or no helper at all): then it would just burn
		// its 5 s. When the verdict is a frozen worker or a not-yet-armed
		// helper whose control thread still answers, the prep still runs,
		// AFTER the VIP release: it moves this node's flows to fabric
		// redirect, so packets still arriving here are forwarded via the peer
		// instead of dropped (#18715 review).
		//
		// The control socket is sampled ONCE here (#18715 review): that one
		// sample decides both the prep skip and whether the rg_active write
		// below is bounded, so the two cannot disagree. The fence ack after
		// the write re-samples it fresh (helperDownFenceSilentAck), because
		// by then the entry sample may be seconds old.
		//
		// #18716, legacy VRRP mode: there the VIPs follow the RETH VRRP
		// resign, which used to run only AFTER the 5 s prep. Meanwhile the
		// new primary forces MASTER at priority 200 while this node is still
		// MASTER at 200, and the IPv4 tie-break decides: no window, the VIP
		// left on this (wedged) node, or, without a non-VIP IPv4 on the RETH
		// member, both MASTER. So with the helper down, this RG's priority-0
		// resign goes FIRST (a BACKUP peer takes over on it within
		// milliseconds), and then the same prep skip as direct mode. A
		// healthy helper keeps the #485 order: prep, resign, write.
		//
		// Where the write happens (#18716 review P2-1): with this RG's VRRP
		// still MASTER at the edge (the shape this issue is about), legacy
		// desired is cluster || all-MASTER and stays true here, so tr is
		// unchanged and this handler writes nothing. The write then happens
		// in handleVRRPEvent's BACKUP arm once the resign lands, which
		// carries the same helper-down treatment. The bounded write below
		// is reached only when the RG's VRRP was not all MASTER at the edge
		// (the tie-break already lost, or a partially MASTER RG).
		//
		// Only this event's RG (#18716 review). A sibling that is cluster
		// non-primary with VRRP MASTER may be a legitimate takeover: the
		// peer may have died after this event was queued, or this node may
		// have been demoted on local weight 0 with no peer at all, and VRRP
		// takes over before the cluster promotes. Siblings stay on their own
		// events and the 2 s VRRP posture safety net. Nothing here may call
		// GroupStates() either: it runs the transfer-readiness callback for
		// every group (routing/FRR queries, up to 2 s each).
		//
		// The legacy arm keys on the same edge as the resign it moves
		// (primary to secondary or secondary-hold), so it resigns nothing
		// the old order would not have.
		rethResignEdge := ev.OldState == cluster.StatePrimary &&
			(ev.NewState == cluster.StateSecondary || ev.NewState == cluster.StateSecondaryHold)
		helperDown := clusterDemotionEdge && d.helperDownForDemotion()
		helperDownDemotion := helperDown && noRethVRRP
		legacyHelperDown := helperDown && !noRethVRRP && rethResignEdge
		controlSilentAtEntry := helperDown && d.helperControlSilentForPrep()
		if helperDownDemotion {
			slog.Warn("cluster: demoting with an unresponsive helper; releasing VIPs before helper-side demotion (#18701)",
				"rg", ev.GroupID, "helper", d.helperElectionReason(), "control_silent", controlSilentAtEntry)
			d.releaseDirectVIPsHelperDown("cluster-secondary-helper-down")
		}
		// #6177 item 1: capture the RETH resign barrier so the fence verdict
		// below can be released on the VIPs actually leaving the interface,
		// not merely on the resignation having been signalled.
		var rethResign vipReleaseBarrier
		rethResignDone := false
		if legacyHelperDown {
			slog.Warn("cluster: demoting with an unresponsive helper in legacy VRRP mode; resigning RETH VRRP before helper-side demotion (#18716)",
				"rg", ev.GroupID, "helper", d.helperElectionReason(), "control_silent", controlSilentAtEntry)
			// #18716 review P2-2: the stable router link-local is the
			// shared IPv6 default-router identity, and VRRP does not manage
			// it. It used to leave this node only in the VRRP BACKUP arm,
			// after the prep and the write, while the new primary adds it
			// (NODAD) on its MASTER event. It is also this node's VRRP IPv6
			// advert source (it sorts lowest) and the master source the
			// peer learned, so it must still be here for the priority-0
			// burst (fold 2). resignRethRGReleasingLL (fold 3) registers
			// this resign as the link-local's only remover until the VRRP
			// barrier settles, after the burst's send attempts; it then
			// removes the address unless the RG was re-activated in
			// between, and the fence waits for that. The
			// RA/DHCP services are cleared in the VRRP BACKUP arm
			// (handleVRRPEvent), the first point where this RG's state reads
			// inactive; clearRethServicesForRG snapshots that state.
			_, rethResign = d.resignRethRGReleasingLL(ev.GroupID, d.resignRethRG)
			rethResignDone = true
		}
		if clusterDemotionEdge && d.dataplane() != nil && !controlSilentAtEntry {
			d.tryPrepareUserspaceRGDemotion(ev.GroupID)
		}
		if !noRethVRRP && !rethResignDone && rethResignEdge {
			// #18716 fold 3: this resign too owns the stable link-local's
			// removal until its burst ends; the fence keeps the VRRP
			// barrier alone, as before.
			rethResign, _ = d.resignRethRGReleasingLL(ev.GroupID, d.resignRethRG)
		}
		// Deactivation: blackhole routes first (if transitioning
		// to inactive), then clear rg_active.
		if tr.Changed && !tr.Active {
			d.injectBlackholeRoutes(ev.GroupID)
		}
		// #6371: track whether the dataplane accepted the demotion write.
		// A failed rg_active update means this node may still be forwarding
		// for the RG, so the fence below must NOT report actuation.
		var actuateErr error
		if rt := d.dataplane(); tr.Changed && rt != nil {
			cur, _ := s.CurrentDesired()
			republishReady := true
			if cur {
				republishReady = d.republishConnectedRGSync(ctx, "cluster-state-recheck")
			}
			if cur && !republishReady {
				slog.Warn("cluster: connected-route republish failed during demotion recheck; skipping rg_active activation",
					"rg", ev.GroupID)
				actuateErr = fmt.Errorf("redundancy group %d connected-route republish failed before rg_active=true",
					ev.GroupID)
			} else {
				if !cur && !clusterDemotionEdge {
					d.tryPrepareUserspaceRGDemotion(ev.GroupID)
				}
				var err error
				if helperDown {
					// #18701/#18715 (#18716: legacy mode too): bounded only
					// when the control socket was silent at entry, and even
					// then the real result is awaited if the socket answers by
					// the time the bound expires. A failed or abandoned write
					// leaves the apply unrecorded, so the reconcile loop
					// retries it, as for any failed apply.
					err = d.helperDownRGActiveWrite(ctx, rt.HA(), ev.GroupID, cur, controlSilentAtEntry)
				} else {
					err = rt.HA().SetRGActive(ctx, ev.GroupID, cur)
				}
				var silentAck error = errors.New("not a helper-down demotion")
				if err != nil && helperDownDemotion {
					silentAck = d.helperDownFenceSilentAck(ev.GroupID, controlSilentAtEntry)
				}
				if err != nil && legacyHelperDown {
					// #18716: in legacy mode the VIPs are VRRP's. The fence is
					// resolved from their actual release (awaitRethVIPRelease,
					// below) when the control socket was silent at entry and is
					// silent now, as #18715 does with the direct VIPs.
					silentAck = d.legacyHelperDownFenceSilentAck(rethResign, controlSilentAtEntry)
				}
				switch {
				case err != nil && silentAck == nil:
					// #18715 review: the control socket was silent at entry and
					// is silent now (fresh sample), and every direct VIP of the
					// RG is confirmed off the interfaces, so this node forwards
					// nothing for the RG. Report the failover fence ACTUATED so a
					// peer-requested evacuation of this sick node completes
					// instead of aborting into an RG neither node owns (#16592).
					// When the control thread answers (a frozen worker, a
					// not-yet-armed helper, or one that recovered mid-write), the
					// other workers may still forward until the write lands, so
					// an error there is a refusal and keeps the #6371 abort.
					if legacyHelperDown {
						slog.Warn("failed to update rg_active from cluster event; the helper's control socket is silent, so the failover fence follows the RETH VRRP VIP release instead (#18716)",
							"rg", ev.GroupID, "active", cur, "err", err)
					} else {
						slog.Warn("failed to update rg_active from cluster event; failover still reported actuated because the helper's control socket is silent and every VIP of the group is confirmed released (#18701)",
							"rg", ev.GroupID, "active", cur, "err", err)
					}
				case err != nil:
					slog.Warn("failed to update rg_active from cluster event",
						"rg", ev.GroupID, "active", cur, "err", err, "fence_not_acked_because", silentAck)
					actuateErr = fmt.Errorf("redundancy group %d rg_active=%v not applied on demotion: %w",
						ev.GroupID, cur, err)
				default:
					recordRGActiveAppliedIfCurrentOrStable(s, tr, cur)
				}
			}
		}
		// #18620: the demotion twin of #16270. The schedules that WITHDRAW this
		// RG's routes run only after the rg_active=false write above has been
		// attempted. That write's UpdateRGActive acknowledges the helper under
		// m.mu, so it is the point after which the helper no longer forwards
		// the RG. Before #18620 these three were scheduled at the top of the
		// handler, ahead of SetRGActive. The connected-RG republish then raced
		// UpdateRGActive for m.mu, and on loss it won on about one demotion in
		// ten: the helper applied a FIB without the RG's connected rows while
		// it still forwarded the RG.
		//
		// The connected-row verdict is now also held at the manager
		// (routeRGPrimaryLocked keeps an RG the helper last acknowledged as
		// active). This ordering is what makes a withdrawal publish happen at
		// all once the ack has landed, instead of being duplicate-skipped
		// against a racing build that kept the rows.
		//
		// These stay asynchronous; the demotion is not blocked on applySem.
		// The FRR and ip-monitoring reconciles are debounced 250 ms, but a
		// SetRGActive delayed past that (m.mu held by a long apply) used to
		// let them run first. Scheduling them here orders them by
		// construction. injectBlackholeRoutes above is a no-op on the
		// userspace dataplane, so it cannot move the helper FIB first.
		if clusterOwnershipEdge {
			d.scheduleFRRHAReconcile("cluster-state")
			d.scheduleConnectedRGRepublish("cluster-state")
			// #16690: the event already consumed the rg-state edge, so the
			// reconcile safety net will see Changed=false and skip gating.
			d.scheduleIPMonGating("cluster-state")
		}

		// no-reth-vrrp direct mode: always reconcile actual VIP
		// ownership on non-primary transitions. Removal must not
		// depend on a fresh rg_active edge because stale VIPs can
		// survive a failback if the state machine already drifted.
		if noRethVRRP {
			d.reconcileDirectVIPOwnership(ev.GroupID, "cluster-secondary")
		}

		// #5640: the local demotion is now actuated — VRRP has
		// resigned to priority-0 (or direct VIP ownership was
		// reconciled away) and rg_active is cleared. Release any
		// remote-failover applied-ack that is holding for this fence
		// so the peer only promotes AFTER this node stopped owning
		// the RG. Fires for every non-primary edge; unarmed RGs no-op.
		//
		// #6371: when the rg_active write above FAILED, the fence did not
		// complete — resolve the barrier with that error instead, so the
		// applied-ack downgrades to failed; the sync layer then restores
		// this owner and the requester records the aborted request, so
		// its election holds rather than promoting on our secondary-hold
		// heartbeat into a two-owner window (#16592). Reporting the
		// failure (rather than staying silent) keeps the waiter from
		// burning its full timeout on a fence already known not to have landed.
		//
		// #6177 item 1: on the RETH-VRRP path the VIP removal runs on the VRRP
		// instance goroutine, so at this point the resignation is only
		// SIGNALLED (priority-0 is set synchronously, the addresses are not yet
		// off the wire). Hand the verdict to awaitRethVIPRelease, which resolves
		// the barrier from the release itself. It runs on its own goroutine
		// because handleClusterEvent serialises every cluster event — blocking
		// here would stall unrelated RGs' state changes behind one VIP removal.
		switch {
		case actuateErr != nil:
			d.signalFailoverActuationFailed(ev.GroupID, actuateErr)
		case rethResign != nil:
			go d.awaitRethVIPRelease(ev.GroupID, rethResign)
		default:
			d.signalFailoverActuated(ev.GroupID)
		}
		// #16696: in legacy non-strict mode this cluster edge may be the
		// one that flipped desired (VRRP BACKUP arrived while cluster was
		// still primary, so it changed nothing); clear the services here
		// or the old owner keeps its Kea RG groups and RG-anchored SAs.
		d.driveRethServicesEdge(ev.GroupID, tr, noRethVRRP)
		// #17052: explicit deactivation arm for the non-VIP announce
		// marker — drop the claimed activation generation on the cluster
		// demotion edge ONLY when desired is actually inactive here
		// (e.g. VRRP BACKUP flipped it first), so the next activation
		// re-announces. While VRRP remains MASTER desired stays active
		// at the SAME generation, so clearing unconditionally would
		// re-owe that generation and the converger would re-send the
		// full burst on the next tick (Rev18310Glm round 3).
		if !tr.Active {
			d.clearLegacyNonVIPAnnounce(ev.GroupID, tr.ActivationSeq)
		}
	}

	// Strict VIP ownership: suppress GARP on secondary, allow on primary.
	// Not applicable with no-reth-vrrp (no VRRP instances).
	if !noRethVRRP && s.IsStrictVIPOwnership() {
		d.vrrpMgr.SetGARPSuppression(ev.GroupID, !isPrimary)
	}

	// Debounced VRRP priority update — 500ms coalesce window.
	// Skipped in no-reth-vrrp mode (no RETH VRRP instances to update).
	if !noRethVRRP {
		vrrpTimer = d.rearmClusterVRRPTimer(vrrpTimer)
	}

	// RG0-specific: config ownership, plus the RG0 half of IPsec SA
	// re-initiation. #9139: the DATA-RG half lives in applyRethServicesForRG,
	// and each leg is scoped by ownsIPsecConn to the connections whose external
	// interface belongs to an RG this node owns — so the two do not overlap and
	// neither initiates the other's tunnels.
	if ev.GroupID == 0 {
		d.applyRG0OwnershipTransition(ev.NewState, ev.OldState == cluster.StatePrimary)
	}
	if clusterOwnershipEdge && isPrimary {
		// A promotion may need to install RETH addresses before FRR can
		// establish its restored sessions, so reconcile after ownership work.
		d.scheduleFRRHAReconcile("cluster-state")
		d.scheduleConnectedRGRepublish("cluster-state")
		// #16690: re-gate probes + publish gate for the new owner.
		d.scheduleIPMonGating("cluster-state")
	}
	return vrrpTimer
}

// setRGsActiveBatch writes rg_active for one or more RGs through the optional
// dataplane.BatchHAController interface when len(rgIDs) > 1 (#18641), falling
// back to per-RG SetRGActive for single-RG transitions or backends without
// batch support. Returns per-RG errors aligned with rgIDs and whether a
// dataplane was present.
func (d *Daemon) setRGsActiveBatch(ctx context.Context, rgIDs []int, active bool) ([]error, bool) {
	rt := d.dataplane()
	if rt == nil {
		return nil, false
	}
	errs := make([]error, len(rgIDs))
	if len(rgIDs) == 0 {
		return errs, true
	}
	if len(rgIDs) == 1 {
		errs[0] = rt.HA().SetRGActive(ctx, rgIDs[0], active)
		return errs, true
	}
	if batchHA, ok := rt.HA().(dataplane.BatchHAController); ok {
		updates := make([]dataplane.RGActiveUpdate, len(rgIDs))
		for i, rgID := range rgIDs {
			updates[i] = dataplane.RGActiveUpdate{RGID: rgID, Active: active}
		}
		if err := batchHA.SetRGsActive(ctx, updates); err != nil {
			for i := range errs {
				errs[i] = err
			}
		}
		return errs, true
	}
	for i, rgID := range rgIDs {
		errs[i] = rt.HA().SetRGActive(ctx, rgID, active)
	}
	return errs, true
}

// reconcileRG0ConfigOwnership re-derives the config-store read-only gate from
// RG0's authoritative state, correcting a divergence a dropped event left
// behind (#6889).
//
// Transition events are non-blocking and may be dropped. Reconciliation
// therefore drives the same transition handler when the store gate disagrees
// with RG0 state, preserving the handler's promotion side effects as well as
// arming the gate on a secondary that never crossed an event edge. It also
// handles a peer takeover that becomes visible after the gate was already
// armed, but only while a pending confirmation exists.
//
// Confirmation on the secondary path is narrower than gate reconciliation:
// `applyRG0OwnershipTransition` confirms only when this daemon observed RG0
// primary, the event says the old state was primary, or the peer currently owns
// RG0. Initial-secondary seating with no peer still arms the gate but must not
// confirm a recovered commit-confirmed window (#12171).
//
// Only StatePrimary, StateSecondary and StateSecondaryHold drive the gate.
// StateLost and StateDisabled remain untouched: inventing a gate decision for
// a state the transition path never decided would be new behaviour.
func (d *Daemon) reconcileRG0ConfigOwnership() {
	if d.cluster == nil || d.store == nil {
		return
	}
	// #19169: LocalGroupState, not GroupState. This runs at the top of the
	// reconcile pass, ahead of its helper-down VIP release, and GroupState
	// runs the transfer-readiness callback (routing and FRR queries, up to
	// 2 s) for a field this reconcile does not read.
	rg0State, known := d.cluster.LocalGroupState(0)
	if !known {
		// No RG0 in this config — nothing owns the gate, so nothing to
		// reconcile. Not the same as "RG0 exists and is secondary".
		d.rg0WasPrimary.Store(false)
		return
	}
	if d.rg0OwnershipSnapshotHook != nil {
		d.rg0OwnershipSnapshotHook() // the #12171 race cells' injection point
	}

	var wantReadOnly bool
	switch rg0State {
	case cluster.StatePrimary:
		wantReadOnly = false
	case cluster.StateSecondary, cluster.StateSecondaryHold:
		wantReadOnly = true
	default:
		return
	}
	if rg0State == cluster.StatePrimary {
		d.rg0WasPrimary.Store(true)
	}
	// #12171: the state above is a snapshot (taken with no transfer-readiness
	// callback since #19169, but still released before the gate). Recheck
	// ownership so a stale snapshot from a concurrent event makes this
	// reconcile bail in BOTH directions: a stale Secondary snapshot must not consume a promotion
	// latch from a self-election that already opened the gate, and a stale
	// Primary snapshot must not re-open config writes on a node that is now
	// RG0 secondary. The recheck only narrows the race to the final
	// accessor-to-gate span; full serialization of event and reconcile handling
	// is a follow-up.
	if primary, known := d.cluster.LocalGroupPrimary(0); !known || primary != (rg0State == cluster.StatePrimary) {
		return
	}

	if d.store.ClusterReadOnly() == wantReadOnly {
		if wantReadOnly && d.store.IsConfirmPending() && d.cluster.IsPeerPrimary(0) {
			// The peer-primary condition above is the demotion evidence, but
			// pass false so apply re-derives the takeover itself: that sets
			// peerTakeoverObserved and logs the peer-takeover reasons rather
			// than the generic demotion lines.
			d.applyRG0OwnershipTransition(rg0State, false)
		}
		return
	}

	slog.Warn("cluster: config read-only gate disagreed with RG0 state — correcting. "+
		"An RG0 transition event was almost certainly dropped (see the "+
		"\"event channel full\" warning); the node would otherwise have stayed in "+
		"this split state until the next transition.",
		"rg0_state", rg0State.String(), "store_read_only_was", !wantReadOnly,
		"issue", "#6889")
	d.applyRG0OwnershipTransition(rg0State, false)
}

// applyRG0OwnershipTransition reacts to an RG0 ownership change: it toggles
// the store's cluster read-only gate (whose INTENT is that only the RG0 primary
// writes config), and, on promotion, re-initiates synced IPsec SAs and nudges
// DHCP lease-sync.
//
// #4378: on a genuine demotion — this node was RG0 primary or the peer is now
// RG0 primary — it confirms any in-flight `commit confirmed` window BEFORE
// going read-only. The committing node had already pushed the committed config
// to the peer via config-sync, so confirming keeps both nodes on it and avoids
// the demoted standby's rollback timer reverting its store+dataplane.
//
// Reconciliation also calls this function when the gate disagrees with RG0
// state. A recovered RG0 secondary with no peer and no observed local-primary
// state is not a demotion: it must arm the read-only gate without confirming a
// recovered commit-confirmed window (#12171).
func (d *Daemon) applyRG0OwnershipTransition(newState cluster.NodeState, demotionProven bool) {
	switch newState {
	case cluster.StatePrimary:
		d.bumpIPsecRGOwnershipEpoch(0)
		d.rg0WasPrimary.Store(true)
		slog.Info("cluster: became primary for RG0, enabling config writes")
		d.store.SetClusterReadOnly(false)
		if d.eventEngine != nil {
			d.eventEngine.SetPublishEnabled(true)
		}

		// #5863: becoming the RG0 config authority is a desired-state change.
		// A peer that connected while this node was secondary had its config
		// push skipped by the connect edge; now that this node owns config,
		// reconcile so the connected peer receives the authoritative config
		// once (level-triggered, RG0-gated, deduped per epoch/generation) —
		// instead of waiting for an unrelated commit/reconnect.
		d.reconcileConfigSyncToPeer("rg0-promotion")

		// On failover to primary: first reconcile swanctl so RG0-attributed
		// VPNs flip from standby passive to active (#19272), then re-initiate
		// synced IPsec SAs (#16710: scoped to RG0 so a later data-RG edge does
		// not re-run and belt-terminate the names this edge just raised).
		wantReinit := false
		if cc := d.clusterConfig(); cc != nil && cc.IPsecSASync && d.ipsec != nil && d.getSessionSync() != nil {
			wantReinit = true
		}
		if d.ipsec != nil || wantReinit {
			go func() {
				activatedImmediate := d.reconcileClusterIPsecNow()
				if wantReinit {
					d.reinitiateIPsecSAsForRGExcluding(0, activatedImmediate)
				}
			}()
		}

		// #2239: on failover to primary, nudge the lease-sync push loop so
		// this node begins replicating its (now owned) lease set. The actual
		// Kea pre-seed + post-start lease-add seed are tied to the per-RG Kea
		// start in applyRethServicesForRG (where Kea is restarted on the VRRP
		// MASTER transition).
		if cc := d.clusterConfig(); cc != nil && cc.DHCPLeaseSync && d.dhcpServer != nil && d.getSessionSync() != nil {
			d.nudgeDHCPLeaseSync()
		}
		// #20010: on RG0 primary promotion, nudge a PCP lease+epoch snapshot so
		// the peer converges on the newly promoted primary's PCP state.
		d.nudgePCPLeaseSync()
		d.nudgeEVPNLocalExport()

	case cluster.StateSecondary, cluster.StateSecondaryHold:
		// #18648: leaving RG0 primary forces any future re-promotion on this
		// SessionSync to allocate a strictly newer wire generation so a
		// newly-demoted peer cannot treat the push as a duplicate re-ACK.
		d.invalidateConfigSyncWireGen()
		rg0Epoch := d.bumpIPsecRGOwnershipEpoch(0)
		primaryInThisIncarnation := d.rg0WasPrimary.Swap(false)
		genuineDemotion := demotionProven || primaryInThisIncarnation
		peerTakeoverObserved := false
		if !genuineDemotion && d.cluster != nil {
			peerTakeoverObserved = d.cluster.IsPeerPrimary(0)
			genuineDemotion = peerTakeoverObserved
		}
		if d.eventEngine != nil {
			d.eventEngine.SetPublishEnabled(false)
		}
		if peerTakeoverObserved {
			slog.Info("cluster: observed peer takeover of RG0, disabling config writes")
		} else {
			slog.Info("cluster: became secondary for RG0, disabling config writes")
		}
		if genuineDemotion {
			// #4378: confirm before going read-only so the rollback timer does
			// not revert a demoted standby while the peer holds the synced
			// committed config.
			if d.store.ConfirmPendingOnDemotion() {
				if peerTakeoverObserved {
					slog.Info("cluster: confirmed pending commit-confirmed after peer RG0 takeover")
				} else {
					slog.Info("cluster: confirmed pending commit-confirmed on RG0 demotion")
				}
			}
		}
		// #19272 / #15194: reconcile swanctl to mark RG0-attributed VPNs
		// passive (unloading trap/close_action/keyingtries so standby cannot
		// ping-pong or enter a CONNECTING loop), and on genuine demotions also
		// run the epoch-guarded SA teardown sweep.
		if d.ipsec != nil || genuineDemotion {
			go func() {
				d.reconcileClusterIPsecNow()
				if genuineDemotion {
					d.terminateDemotedRGIPsecSAs(0, rg0Epoch)
				}
			}()
		}
		d.store.SetClusterReadOnly(true)
		d.nudgeEVPNLocalExport()
	}
}

// rethVRIDBase is the VRRP GroupID offset for RETH instances.
// RETH instances use GroupID = rethVRIDBase + rgID (set in pkg/vrrp/vrrp.go).
// Standalone VRRP may use any valid VRID, including this numeric range, so
// event classification must also require the empty-family RETH marker.
const rethVRIDBase = 100

// isRethVRID reports whether a VRID is in the numeric RETH convention range;
// it is not sufficient to classify an event without the Family marker.
func isRethVRID(vrid int) bool {
	return vrid >= rethVRIDBase
}

// rgIDFromVRID extracts the redundancy group ID from a VRRP group ID.
// VRID = rethVRIDBase + RG ID (set in pkg/vrrp/vrrp.go).
func rgIDFromVRID(vrid int) int {
	return vrid - rethVRIDBase
}

// isRethVRRPEvent identifies events from the implicit cluster/RETH collector.
// Generic standalone instances always carry inet/inet6; RETH instances leave
// Family empty. The family guard prevents a valid standalone VRID in the
// numeric 100+RG range from driving cluster ownership state (#5083).
func isRethVRRPEvent(ev vrrp.VRRPEvent) bool {
	return ev.Family == "" && isRethVRID(ev.GroupID)
}

// handleVRRPEvent applies one VRRP state-change event (MASTER or
// BACKUP) for an already-classified RETH instance: it drives rg_active
// through the rgStateMachine and runs the edge side effects. Split out
// of watchVRRPEvents' select loop so the handling is reachable from a
// test without driving the manager's event channel.
//
// mirror is the caller's scoped sync-hold refresh transition for this
// RG (#16692); the zero value is fine for tests that never held.
func (d *Daemon) handleVRRPEvent(ctx context.Context, ev vrrp.VRRPEvent, mirror rgTransition) {
	rgID := rgIDFromVRID(ev.GroupID)
	s := d.getOrCreateRGState(rgID)
	// #15258/#16692: refresh the sync-hold mirror BEFORE feeding the
	// event, mirroring handleClusterEvent — ReleaseSyncHold itself
	// triggers the preempt MASTER event, and judging it against a stale
	// held mirror loses the activation edge entirely. The refresh's own
	// transition is merged so a release-only flip is actuated here too.
	mirror = mergeSyncHoldTransition(mirror, d.syncRGSyncHoldTransition(s))
	if ev.State == vrrp.StateMaster {
		tr := mergeSyncHoldTransition(s.SetVRRP(ev.Interface, true), mirror)
		if rt := d.dataplane(); tr.Changed && tr.Active && rt != nil {
			// #16270 (option a): republish the connected RG
			// prefixes synchronously BEFORE SetRGActive, so
			// the helper FIB holds the /24 transit row when
			// the RG reports forwarding-active (see the
			// cluster-event twin in handleClusterEvent).
			// #18927: a republish that ran and failed must not
			// be followed by the rg_active write; the retry
			// stays armed for the next reconcile pass.
			republishReady := d.republishConnectedRGSync(ctx, "vrrp-master")
			cur, _ := s.CurrentDesired()
			if cur && !republishReady {
				slog.Warn("vrrp: connected-route republish failed; skipping rg_active activation until a republish converges",
					"rg", rgID)
			} else if err := rt.HA().SetRGActive(ctx, rgID, cur); err != nil {
				slog.Warn("failed to update rg_active", "rg", rgID, "err", err)
			} else {
				recordRGActiveAppliedIfCurrentOrStable(s, tr, cur)
			}
			d.RefreshFabricFwd()
		}
		// Only remove blackholes and apply services when ALL
		// VRRP instances in the RG are MASTER (#132).
		if tr.Changed && tr.Active {
			d.removeBlackholeRoutes(rgID)
			d.addStableRethLinkLocal(rgID)
			// #17052: legacy VRRP mode — pkg/vrrp announces only the
			// VIPs; the daemon sends the router-LL + pool half of the
			// shared target set so both modes announce identically.
			// Via the converger so a cluster-first activation (which
			// already claimed this epoch on the cluster arm) does not
			// double-burst, and vice versa.
			d.convergeLegacyNonVIPAnnounce(rgID)
			d.applyRethServicesForRG(rgID)
			// #16690: legacy VRRP edge consumed the transition;
			// reconcile will see Changed=false and skip gating.
			d.scheduleIPMonGating("vrrp-master")
		}
		if d.cluster != nil && d.cluster.IsLocalPrimary(rgID) && s.AllVRRPMaster() {
			// Readiness gates a peer failover commit, so it must not
			// be raised when the connected-route republish or rg_active
			// apply left the state machine retry armed (#18927).
			ready := d.dataplane() == nil || !s.NeedsApply()
			d.setLocalFailoverCommitReady(rgID, ready)
		}
	}
	if ev.State == vrrp.StateBackup {
		tr := mergeSyncHoldTransition(s.SetVRRP(ev.Interface, false), mirror)
		if !s.AllVRRPMaster() {
			d.setLocalFailoverCommitReady(rgID, false)
		}
		if tr.Changed && !tr.Active {
			// #17052: explicit deactivation arm — drop the claimed
			// activation generation so the next MASTER re-announces.
			d.clearLegacyNonVIPAnnounce(rgID, tr.ActivationSeq)
			// Deactivation order: inject blackhole routes FIRST,
			// then clear rg_active. Re-read desired state to
			// guard against interleaved cluster goroutine.
			d.injectBlackholeRoutes(rgID)
			// #18716 review P2-1: in legacy VRRP mode this arm, not the
			// cluster handler, is where a demotion's rg_active write
			// happens when the RG was still VRRP MASTER at the cluster edge
			// (desired = cluster || all-MASTER stays true there). With the
			// helper down it gets the cluster path's treatment: the stable
			// router link-local and the RA/DHCP services go FIRST, the prep
			// is skipped when the control socket is silent (one sample
			// decides the prep and the bound), and the write is bounded. A
			// healthy helper keeps prep, write, then link-local and services.
			//
			// Fold 2: only the services move to the front. The stable
			// link-local is the forced resign's priority-0 burst source, and
			// this BACKUP event is emitted BEFORE that burst. Fold 3: the
			// removeStableRethLinkLocal call at the end of this arm does
			// nothing while a resign of this RG is pending; the resign
			// removes the address after its burst.
			desiredActive, _ := s.CurrentDesired()
			helperDown := !desiredActive && d.dataplane() != nil && d.helperDownForDemotion()
			controlSilent := helperDown && d.helperControlSilentForPrep()
			if helperDown {
				slog.Warn("vrrp: demoting with an unresponsive helper; clearing RETH services before helper-side demotion (#18716)",
					"rg", rgID, "helper", d.helperElectionReason(), "control_silent", controlSilent)
				d.clearRethServicesForRG(rgID)
			}
			if rt := d.dataplane(); rt != nil {
				cur, _ := s.CurrentDesired()
				if !cur && !controlSilent {
					d.tryPrepareUserspaceRGDemotion(rgID)
				}
				// The desired-state re-read can observe a concurrent
				// promotion. In that race this BACKUP handler is also
				// an activation writer, so it must preserve the same
				// connected-route-before-rg_active ordering.
				republishReady := true
				if cur {
					republishReady = d.republishConnectedRGSync(ctx, "vrrp-backup-recheck")
				}
				applied := false
				if cur && !republishReady {
					slog.Warn("vrrp: connected-route republish failed during BACKUP recheck; skipping rg_active activation",
						"rg", rgID)
				} else {
					var err error
					if helperDown && !cur {
						// A failed or abandoned write leaves the apply
						// unrecorded, so the reconcile loop retries it.
						err = d.helperDownRGActiveWrite(ctx, rt.HA(), rgID, cur, controlSilent)
					} else {
						err = rt.HA().SetRGActive(ctx, rgID, cur)
					}
					if err != nil {
						slog.Warn("failed to update rg_active", "rg", rgID, "err", err)
					} else {
						applied = recordRGActiveAppliedIfCurrentOrStable(s, tr, cur)
					}
				}
				if cur && d.cluster != nil && d.cluster.IsLocalPrimary(rgID) {
					ready := applied && s.AllVRRPMaster() && !s.NeedsApply()
					d.setLocalFailoverCommitReady(rgID, ready)
				}
				d.RefreshFabricFwd()
			}
			d.removeStableRethLinkLocal(rgID)
			if !helperDown {
				d.clearRethServicesForRG(rgID)
			}
			// #16690: re-gate probes + close publish gate on standby.
			d.scheduleIPMonGating("vrrp-backup")
		}
	}
}

// watchVRRPEvents monitors VRRP state changes and logs transitions.
// On MASTER transition, updates rg_active, removes blackhole routes, and
// refreshes fabric forwarding. Neighbor readiness is maintained in the
// background by runPeriodicNeighborResolution / maintainClusterNeighborReadiness.
// Also starts/stops RA senders and Kea DHCP server per-RG — in
// active/active mode, a BACKUP event for RG1 must not clear services
// started for RG0.
func (d *Daemon) watchVRRPEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-d.vrrpMgr.Events():
			if !ok {
				return
			}
			// Generic standalone instances carry an explicit address family;
			// implicit RETH instances deliberately leave Family empty. Family is
			// authoritative here because a valid standalone VRID may numerically
			// equal rethVRIDBase+RG and must not be commandeered by cluster
			// rg_active/blackhole control (#5083).
			if !isRethVRRPEvent(ev) {
				slog.Info("vrrp: standalone state change (non-RETH)",
					"interface", ev.Interface,
					"family", ev.Family,
					"group", ev.GroupID,
					"state", ev.State.String())
				d.onStandaloneVRRPEvent20933(ev)
				continue
			}
			rgID := rgIDFromVRID(ev.GroupID)
			slog.Info("vrrp: state change",
				"interface", ev.Interface,
				"group", ev.GroupID,
				"rg", rgID,
				"state", ev.State.String())
			// #16692: refresh the sync-hold mirror at the top of
			// per-event handling — before the handler feeds the event —
			// and hand its transition to the handler. ReleaseSyncHold
			// triggers this very preempt MASTER event, so refreshing here
			// is what lets it be judged against the released hold.
			mirror := d.syncRGSyncHoldTransition(d.getOrCreateRGState(rgID))
			d.handleVRRPEvent(ctx, ev, mirror)
		}
	}
}

// reconcileRGStateLoop periodically reads the authoritative cluster and VRRP
// states and reconciles rgStateMachine / rg_active BPF map / blackhole routes /
// VRRP posture / RA+DHCP services.
// This is the safety net for dropped events (non-blocking channel sends).
// Runs every 2s; also wakes immediately on event-drop notifications via
// reconcileNowCh. Skips if cluster or dataplane is nil.
func (d *Daemon) reconcileRGStateLoop(ctx context.Context) {
	// Run immediately on startup. This pass drives every RG to its desired
	// value, but it cannot correct an rg_active a PREVIOUS process left set:
	// a fresh rgStateMachine has desired == applied == false for a secondary
	// RG, so nothing is written. That case is handled where the pin is
	// imported — the userspace Manager treats a slot this process never wrote
	// as inactive (#19093, pkg/dataplane/README.md).
	d.reconcileRGStatePass()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.reconcileRGStatePass()
		case <-d.reconcileNowCh:
			d.reconcileRGStatePass()
		}
	}
}

// reconcileRGStatePass runs one reconcile pass. In production it calls
// reconcileRGState; a non-nil reconcileTickHook (test-only, #5681) substitutes
// for it so the shutdown-ordering regression test can hold a pass in-flight and
// prove the loop is joined before HA ownership cleanup.
func (d *Daemon) reconcileRGStatePass() {
	if d.reconcileTickHook != nil {
		d.reconcileTickHook()
		return
	}
	d.reconcileRGState()
}

// triggerReconcile requests an immediate RG state reconciliation pass.
// Non-blocking: if a reconcile is already pending, the request is coalesced.
func (d *Daemon) triggerReconcile() {
	select {
	case d.reconcileNowCh <- struct{}{}:
	default:
	}
}

// reconcileVRRPInstances recomputes the desired VRRP instance set from the
// active config and re-drives vrrp.UpdateInstances (#2156, B1). It is the
// bounded self-recovery hook for an ifindex rebind that was deferred because a
// member interface was transiently unavailable: the next reconcile retries
// once the interface returns. VIP-set changes are applied in place (#10780),
// so they do not defer a restart or drop the MASTER arm. This mirrors the
// desired-set computation in applyConfig (collect standalone VRRP, then RETH
// VRRP when clustered) so reconcile and commit agree on the canonical set.
// Cheap no-op on a steady config. Nil-guards d.vrrpMgr / d.store so it is safe
// to call from reconcileRGState in minimal (test) daemon constructions.
func (d *Daemon) reconcileVRRPInstances() {
	if d.vrrpMgr == nil || d.store == nil {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	instances := vrrp.CollectInstances(cfg)
	if d.cluster != nil {
		localPri := d.cluster.LocalPriorities()
		instances = append(instances, vrrp.CollectRethInstances(cfg, localPri)...)
	}
	if err := d.vrrpMgr.UpdateInstances(instances); err != nil {
		slog.Warn("reconcile: failed to re-drive VRRP instances", "err", err)
	}
}

func shouldRemoveBlackholesOnClusterPrimary(s *rgStateMachine) bool {
	active, _ := s.CurrentDesired()
	return active
}

// expectedRethVRRPCounts returns the number of RETH VRRP instances the active
// config expects per redundancy group. It mirrors the desired-set computation
// in reconcileVRRPInstances / applyConfig (vrrp.CollectRethInstances) so the
// posture check and the instance builder agree on the canonical set. The
// posture check (CheckVRRPPosture, #5843) uses this to detect an
// expected-but-missing VRRP instance that the instantiated-only inventory
// (rgVRRP) cannot see — one MASTER instance plus one that failed to
// instantiate must not read as complete primary posture.
//
// Returns an empty map (all lookups yield 0 → posture falls back to the
// instantiated count) when config or cluster state is unavailable, or when
// no-reth-vrrp / private-rg-election disables RETH VRRP entirely (in which
// case CollectRethInstances returns nil and the posture check is skipped by
// the noRethVRRP guard in reconcileRGState anyway).
func (d *Daemon) expectedRethVRRPCounts() map[int]int {
	counts := make(map[int]int)
	if d.store == nil || d.cluster == nil {
		return counts
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return counts
	}
	localPri := d.cluster.LocalPriorities()
	for _, inst := range vrrp.CollectRethInstances(cfg, localPri) {
		counts[rgIDFromVRID(inst.GroupID)]++
	}
	return counts
}

func (d *Daemon) reconcileRGState() {
	if d.cluster == nil || d.vrrpMgr == nil {
		return
	}

	// #14404: mirror the kernel-upgrade hold before any desired computation
	// or instance re-drive in this pass — a held RG must stay inactive and
	// its instances must carry priority 0 / refuse MASTER this pass.
	d.syncRGKernelUpgradeHold()
	// #15258 (A89-02): mirror the VRRP sync-hold the same way, so this
	// pass cannot re-activate an RG whose Primary event the #14406
	// backstop suppressed — previously this lasted at most one tick.
	// #16692: keep the transitions; the per-RG loop ORs each into its
	// tr so a release this refresh itself produced still runs the
	// rg_active write and the tr.Changed-gated services below.
	syncHoldTrs := d.syncRGSyncHold()

	// #6889: re-derive the config read-only gate from RG0's authoritative
	// state. Placed FIRST so no later early return in this function can skip
	// it — the gate is an authority boundary, not per-RG actuation.
	d.reconcileRG0ConfigOwnership()

	// #18701/#18711: with an unresponsive local helper, release every
	// non-owned RG's direct VIPs FIRST, before any call in this pass that can
	// wait on the userspace Manager's mu. The per-RG takeover readiness below
	// (takeoverReadinessForRG -> TakeoverReadyForPeerRG) takes it, and its
	// holders can sit in 3 s round trips against the wedged helper (an
	// abandoned UpdateRGActive), so a release placed after that loop (#18701)
	// waited behind them. The predicate reads only lock-free helper state and
	// cluster state.
	//
	// #18716: the prep skip and the bounded write apply in legacy VRRP mode
	// too. There the VIPs follow the RETH VRRP resign, which the demotion
	// event already sent first; a dropped event is resigned by the VRRP
	// posture safety net below.
	reconcileHelperDown := d.helperDownForDemotion()
	if reconcileHelperDown && d.isNoRethVRRP() {
		d.releaseDirectVIPsHelperDown("reconcile-helper-down")
	}

	// #2114: ONE dataplane snapshot per reconcile pass (plan §5.3 rule 1),
	// shared across the per-RG actuation loop below — a mid-pass cell clear
	// must not let one RG actuate through the old backend while a later RG
	// observes nil and skips its deactivation (which could leave
	// rg_active=true set as the peer takes ownership). The userspace-active
	// mode check and the per-RG readiness/blackhole helpers are fed the
	// SAME snapshot (Codex PR #6743 r2-1 — no transitive per-RG reloads).
	reconcileDP := d.dataplane()
	reconcileDPUserspaceActive := d.userspaceDataplaneActiveFor(reconcileDP)

	// #2156 (B1): re-drive the VRRP instance set from the active config on
	// every reconcile pass. Combined with build-before-teardown on ifindex
	// rebinds, this gives bounded (~2s) recovery if a member interface was
	// transiently unavailable. VIP-set changes update the existing instance in
	// place (#10780) and do not defer a restart or disturb MASTERship. On a
	// steady config this is a cheap no-op (UpdateInstances' no-change path
	// continues; priority-only deltas use updateConfig).
	d.reconcileVRRPInstances()

	// Read authoritative VRRP instance states.
	vrrpStates := d.vrrpMgr.InstanceStates()

	// Build per-RG VRRP state map: rgID → { iface → isMaster }. Generic
	// standalone instances carry Family and are excluded even when their VRID
	// falls in the numeric 100+RG range (#5083).
	rgVRRP := make(map[int]map[string]bool)
	for _, ev := range vrrpStates {
		if !isRethVRRPEvent(ev) {
			continue
		}
		rgID := rgIDFromVRID(ev.GroupID)
		if rgVRRP[rgID] == nil {
			rgVRRP[rgID] = make(map[string]bool)
		}
		rgVRRP[rgID][ev.Interface] = (ev.State == vrrp.StateMaster)
	}

	// Expected RETH VRRP instance count per RG, derived from the active
	// config (#5843). rgVRRP above only sees instances that actually
	// instantiated, so an instance that failed to come up is invisible and
	// the posture check would read "all present are MASTER" as complete
	// primary posture. Passing the expected count to CheckVRRPPosture lets
	// it detect an expected-but-missing instance (partial ownership).
	expectedVRRP := d.expectedRethVRRPCounts()

	// Collect all known RG IDs from three sources:
	// 1) existing rgStates (event-driven)
	// 2) cluster-configured groups (may exist before VRRP fires)
	// 3) RETH VRRP instances (may exist before cluster events)
	seen := make(map[int]bool)
	d.rgStatesMu.RLock()
	for rgID := range d.rgStates {
		seen[rgID] = true
	}
	d.rgStatesMu.RUnlock()
	// #19169: IDs only, so no transfer-readiness callbacks. This runs
	// before the helper-down VIP release below.
	for _, rgID := range d.cluster.GroupIDs() {
		seen[rgID] = true
	}
	for rgID := range rgVRRP {
		seen[rgID] = true
	}
	rgIDs := make([]int, 0, len(seen))
	for rgID := range seen {
		rgIDs = append(rgIDs, rgID)
	}
	sort.Ints(rgIDs)

	// Evaluate per-RG readiness for the takeover gate.
	noRethVRRP := d.isNoRethVRRP()

	// #19489: latch peer incarnation onto pinned fabric slots and wake fabric
	// refresh if PeerBootEpoch / PeerBootIncarnation proves a peer restart.
	d.observeFabricPeerIncarnation()

	// Check fabric readiness — only relevant when peer is alive. Either
	// populated fabric suffices: fab1 is a fully forwarding-capable
	// secondary, so fab0-down/fab1-up must not block takeover (#15683).
	// Single-fabric nodes never set slot 1 populated, so this reduces to
	// the fab0-only gate there.
	fabricReady := true
	if d.cluster.PeerAlive() {
		d.fabricMu.RLock()
		fp := d.fabricSlots[0].populated || d.fabricSlots[1].populated
		d.fabricMu.RUnlock()
		if !fp {
			d.triggerFabricRefresh()
			fabricReady = false
		}
	}

	if mon := d.cluster.Monitor(); mon != nil {
		for _, rgID := range rgIDs {
			ifReady, ifReasons := mon.RGInterfaceReady(rgID)
			ready, reasons := d.takeoverReadinessForRG(reconcileDP, rgID, ifReady, ifReasons, fabricReady, noRethVRRP)
			d.cluster.SetRGReady(rgID, ready, reasons)
		}
	}

	// anyRGChanged collects per-RG transitions so the #1827
	// ip-monitoring HA gating (primary-only probes + overlay
	// publication) re-evaluates exactly once per reconcile pass.
	anyRGChanged := false

	// The helper-down VIP release ran at the top of this pass (#18711,
	// #18716, reconcileHelperDown). Without it, an RG that still needs its
	// demotion applied runs the 5 s prep and an unbounded write before its own
	// VIP reconcile, and a later RG waits behind both (#18701).

	for _, rgID := range rgIDs {
		clusterPri := d.cluster.IsLocalPrimary(rgID)
		vrrp := rgVRRP[rgID] // may be nil if no VRRP instances for this RG
		if vrrp == nil {
			vrrp = make(map[string]bool)
		}

		s := d.getOrCreateRGState(rgID)
		tr := mergeSyncHoldTransition(s.Reconcile(clusterPri, vrrp), syncHoldTrs[rgID])

		// Desired-vs-applied retry: even if the state machine didn't
		// change this pass, a prior UpdateRGActive failure may have
		// left applied != desired. Retry unconditionally.
		needsApply := tr.Changed || s.NeedsApply()
		if needsApply && reconcileDP != nil {
			if tr.Changed {
				slog.Info("reconcile: correcting rg_active drift",
					"rg", rgID, "active", tr.Active, "epoch", tr.Epoch)
			} else if s.ShouldLogRetry() {
				// #757: only log retry once per apply streak; subsequent
				// ticks stay silent until MarkApplied() clears the gate.
				slog.Info("reconcile: retrying rg_active apply",
					"rg", rgID, "active", tr.Active)
			}
			if tr.Active {
				// Activation ordering: set rg_active FIRST, then
				// remove blackholes.
				if !d.republishConnectedRGSync(context.Background(), "rg-state-reconcile") {
					if s.ShouldLogApplyError("connected-route republish failed") {
						slog.Warn("reconcile: connected-route republish failed; leaving activation retry armed",
							"rg", rgID)
					}
					if d.cluster != nil && clusterPri && s.AllVRRPMaster() {
						d.setLocalFailoverCommitReady(rgID, false)
					}
				} else if err := reconcileDP.HA().SetRGActive(context.Background(), rgID, true); err != nil {
					if s.ShouldLogApplyError(err.Error()) {
						slog.Warn("reconcile: failed to update rg_active",
							"rg", rgID, "active", true, "err", err)
					}
					if d.cluster != nil && clusterPri && s.AllVRRPMaster() {
						d.setLocalFailoverCommitReady(rgID, false)
					}
				} else if recordRGActiveAppliedIfCurrentOrStable(s, tr, true) {
					// #6799: the record is CONDITIONAL. This arm used to call
					// MarkApplied unconditionally on a value captured before the
					// lock dropped, so a fence that re-armed the retry debt while
					// SetRGActive was in flight had its debt erased and the RG
					// never re-drove. The readiness flag below is inside the
					// accepted branch for the same reason: it gates a PEER
					// FAILOVER COMMIT (waitLocalFailoverCommitReady), so it must
					// never be raised off a convergence the machine refused.
					if noRethVRRP && clusterPri && !s.NeedsApply() {
						d.setLocalFailoverCommitReady(rgID, true)
					}
					// #18927: reconcile can complete a RETH-VRRP
					// promotion whose MASTER event left apply retry
					// armed after a connected-route republish failure.
					// Restore peer-commit readiness only after the
					// accepted active record and current MASTER posture.
					if !noRethVRRP && clusterPri && s.AllVRRPMaster() && !s.NeedsApply() {
						d.setLocalFailoverCommitReady(rgID, true)
					}
					// #15165: legacy-mode RG with no RETH VRRP instance
					// by construction (RG0) — the accepted record IS
					// the convergence, so raise readiness here too;
					// no VRRP MASTER event will ever do it.
					if d.legacyNoRethVRRPCommitReady(rgID, s, noRethVRRP) {
						d.setLocalFailoverCommitReady(rgID, true)
					}
				} else {
					slog.Warn("reconcile: rg_active write completed but the state machine REFUSED "+
						"to record it (another writer re-armed the retry, or the desired state "+
						"moved); leaving the retry armed so the next pass re-drives",
						"rg", rgID, "active", true)
					if d.cluster != nil && clusterPri && s.AllVRRPMaster() {
						d.setLocalFailoverCommitReady(rgID, false)
					}
				}
			} else {
				// Deactivation ordering: blackholes FIRST, then
				// clear rg_active.
				d.injectBlackholeRoutesFor(reconcileDPUserspaceActive, rgID)
				var err error
				if reconcileHelperDown {
					// One control-socket sample decides both the prep and
					// the bound (#18715 review), as on the event path.
					silent := d.helperControlSilentForPrep()
					if !silent {
						d.tryPrepareUserspaceRGDemotion(rgID)
					}
					err = d.helperDownRGActiveWrite(context.Background(), reconcileDP.HA(), rgID, false, silent)
				} else {
					d.tryPrepareUserspaceRGDemotion(rgID)
					err = reconcileDP.HA().SetRGActive(context.Background(), rgID, false)
				}
				if err != nil {
					if s.ShouldLogApplyError(err.Error()) {
						slog.Warn("reconcile: failed to update rg_active",
							"rg", rgID, "active", false, "err", err)
					}
				} else {
					// The deactivation readiness flag is cleared unconditionally:
					// lowering readiness is always safe, and must not depend on
					// whether the convergence record was accepted (#6799).
					d.setLocalFailoverCommitReady(rgID, false)
					if !recordRGActiveAppliedIfCurrentOrStable(s, tr, false) {
						slog.Warn("reconcile: rg_active write completed but the state machine "+
							"REFUSED to record it (another writer re-armed the retry, or the "+
							"desired state moved); leaving the retry armed so the next pass "+
							"re-drives",
							"rg", rgID, "active", false)
					}
				}
			}
		}

		// Declarative blackhole route reconciliation: assert the route
		// set that should exist regardless of prior transition results.
		// Active RGs should NOT have blackholes; inactive RGs SHOULD.
		if tr.Active {
			d.removeBlackholeRoutesFor(reconcileDPUserspaceActive, rgID)
		} else {
			d.injectBlackholeRoutesFor(reconcileDPUserspaceActive, rgID)
		}

		// VRRP posture reconciliation (#86): detect sustained mismatch
		// between cluster state and VRRP state. Only act after 10s+
		// continuous mismatch to avoid fighting transient states (VRRP
		// sync-hold, election timers, hitless restart). Skip entirely
		// during sync-hold when VRRP is intentionally suppressing preempt.
		// Also skip when no-reth-vrrp is active (no RETH VRRP instances).
		//
		// NeedsMaster: only re-send priority update — do NOT call
		// ForceRGMaster here. ForceRGMaster overrides preempt=false,
		// which should only happen from explicit cluster operations
		// (Secondary→Primary in watchClusterEvents). After a reboot
		// the transition is SecondaryHold→Primary, which intentionally
		// skips ForceRGMaster so VRRP respects non-preempt config.
		// The priority update fixes the dropped-event case (#86) while
		// letting VRRP's preempt logic decide whether to transition.
		postureResigned := false
		if d.vrrpMgr != nil && !d.vrrpMgr.InSyncHold() && !noRethVRRP {
			switch s.CheckVRRPPosture(time.Now(), expectedVRRP[rgID]) {
			case vrrpPostureNeedsMaster:
				slog.Warn("reconcile: VRRP posture mismatch — cluster=primary but VRRP!=MASTER, re-sending priority",
					"rg", rgID)
				d.vrrpMgr.UpdateRGPriority(rgID, 200)
			case vrrpPostureNeedsResign:
				slog.Warn("reconcile: VRRP posture mismatch — cluster=secondary but VRRP=MASTER, resigning",
					"rg", rgID)
				// #18716 fold 3: the stable link-local leaves after
				// this resign's burst, not on the BACKUP event.
				// #19177: record postureResigned so the steady-state
				// stable-LL pass below does not re-add or bump tenure
				// in the same reconcile iteration.
				postureResigned = true
				d.resignRethRGReleasingLL(rgID, d.resignRethRG)
			}
		}

		// Direct-mode VIP safety net: reconcile desired ownership on every
		// pass from actual cluster state so stale VIPs are removed even if
		// the rg_state machine already thinks the RG is inactive.
		if noRethVRRP {
			d.reconcileDirectVIPOwnership(rgID, "reconcile")
		}

		// RA/DHCP service reconciliation (#93): VRRP transitions drive services
		// here. Direct-VIP mode already drove the same ownership edge above.
		if tr.Changed {
			if tr.Active {
				if ss := d.getSessionSync(); ss != nil {
					ss.NotifyPrimaryPromotion()
				}
			}
			if !noRethVRRP {
				if tr.Active {
					d.applyRethServicesForRG(rgID)
				} else {
					d.clearRethServicesForRG(rgID)
					// #17052: reconcile deactivation arm — explicitly
					// drop the claimed activation generation so the next
					// activation re-announces.
					d.clearLegacyNonVIPAnnounce(rgID, tr.ActivationSeq)
				}
			} else {
				// #19268: converge any pending/stale service edge in direct
				// mode too (e.g. after a racing demotion or failed-reset exit).
				d.convergeRethServices(rgID)
			}
			anyRGChanged = true
		} else {
			if !noRethVRRP && !tr.Active {
				// #17052: reconcile deactivation arm — explicitly drop
				// the claimed activation generation on any pass that
				// observes the RG inactive, so a deactivation whose
				// event arms were lost still re-arms the next
				// activation's announce. Runs before the converger so
				// an inactive RG never re-claims.
				d.clearLegacyNonVIPAnnounce(rgID, tr.ActivationSeq)
			}
			// #16696 / #19268: level-triggered repair for lost, reset-fenced,
			// or stale-completion service edges in both VRRP and direct modes.
			// No-op once converged.
			d.convergeRethServices(rgID)
			if !noRethVRRP {
				// #17052: same lost-edge repair for the non-VIP announce:
				// covers sync-hold release and any producer whose edge was
				// consumed before it could run. No-op once claimed; keyed to
				// the activation generation, so a steady-state tick at the
				// same activation never re-sends.
				d.convergeLegacyNonVIPAnnounce(rgID)
			}
		}
		// Stable link-local: ensure correct on EVERY reconcile tick.
		// The kernel preserves NODAD addresses across daemon restarts,
		// so stale addresses can exist without a state transition.
		// Direct mode owns this inside reconcileDirectVIPOwnership();
		// VRRP mode keeps the legacy per-tick add/remove behavior here.
		// #19177: only genuine activation edges (tr.Changed && tr.Active)
		// advance tenure via addStableRethLinkLocal; steady-state ticks use
		// ensureStableRethLinkLocal (no tenure bump, no-op while a resign of
		// the current tenure is pending), and a tick that just fired
		// vrrpPostureNeedsResign skips the add/ensure entirely.
		if !noRethVRRP {
			if tr.Active {
				if !postureResigned {
					if tr.Changed {
						d.addStableRethLinkLocal(rgID)
					} else {
						d.ensureStableRethLinkLocal(rgID)
					}
				}
			} else {
				d.removeStableRethLinkLocal(rgID)
			}
		}

		// startupGoodbyeRA tracks whether cold-backup cleanup is complete for each
		// inactive RG. Distinct router identities must successfully receive a
		// goodbye; the shared stable RETH identity is intentionally suppressed so a
		// cold backup cannot withdraw the peer's live router. A send failure leaves
		// the bit unset so the reconcile ticker retries (#5093).
		if tr.Active {
			// A primary RG cannot have cold-backup state to withdraw. Record
			// that the boot-only cleanup is inapplicable, so a later failover
			// does not mistake this runtime demotion for a cold boot.
			d.markStartupGoodbyeDone(rgID)
		} else if d.ra != nil && d.startupGoodbyeNeeded(rgID) {
			cfg := d.store.ActiveConfig()
			if cfg != nil {
				rgIfaces := rethInterfacesForRG(cfg, rgID)
				rgIfaceSet := make(map[string]bool, len(rgIfaces))
				for _, n := range rgIfaces {
					rgIfaceSet[n] = true
				}
				allRA := d.buildRAConfigs(cfg)
				var rgRA []*config.RAInterfaceConfig
				for _, ra := range allRA {
					if rgIfaceSet[ra.Interface] {
						rgRA = append(rgRA, ra)
					}
				}
				if len(rgRA) == 0 {
					d.markStartupGoodbyeDone(rgID)
				} else if d.startupGoodbyeBegin(rgID) {
					// Emit off the reconcile goroutine (bind retry can take ~2s);
					// the sticky bit is set only after the goodbye lands so a
					// failure is retried on the next reconcile tick (#5093).
					go d.runStartupGoodbye(rgID, rgRA)
				}
			}
		}
	}

	// #1827 §4.4: on any RG transition, re-evaluate ip-monitoring HA
	// gating — gated probes run (and the overlay publishes) only on
	// the data-RG primary; the standby reverts to the config baseline.
	if anyRGChanged {
		d.scheduleFRRHAReconcile("rg-state-reconcile")
		d.scheduleConnectedRGRepublish("rg-state-reconcile")
		d.reconcileIPMonGating()
		d.scheduleTailscaleHAReconcile()
		d.scheduleBMPHAReconcile()
	}

	// #5861: dropped-event safety net. A VRRP event that started/stopped RA
	// could be lost (event queue overflow, restart mid-transition), or a day-2
	// RA edit on a stable-active RG could have landed while this node was
	// already MASTER. Reconcile the cluster RA senders to the current active
	// owners every pass — hash-gated, so it is a no-op when the effective RA
	// set did not move, and re-applies (via ra.Apply's safe diff) when it did.
	d.reconcileClusterRAServices("reconcile")
	// #6535: the same dropped-work safety net for the OTHER per-RG service.
	// Unlike RA, Kea had no converger at all — a failed apply was simply
	// lost until the next RG transition or operator commit.
	d.reconcileClusterDHCPServices("reconcile")
}

// startupGoodbyeNeeded reports whether the cold-boot one-shot goodbye still
// needs to run for rgID: not already confirmed sent AND not currently in
// flight. Guarded by startupGoodbyeMu because the in-flight/done state is now
// written from the async goodbye goroutine (#5093).
func (d *Daemon) startupGoodbyeNeeded(rgID int) bool {
	d.startupGoodbyeMu.Lock()
	defer d.startupGoodbyeMu.Unlock()
	return !d.startupGoodbyeRA[rgID] && !d.startupGoodbyeInflight[rgID]
}

// markStartupGoodbyeDone records that the cold-boot cleanup is either complete
// or inapplicable for this RG. The map is shared with the async goodbye worker.
func (d *Daemon) markStartupGoodbyeDone(rgID int) {
	d.startupGoodbyeMu.Lock()
	if d.startupGoodbyeRA == nil {
		d.startupGoodbyeRA = make(map[int]bool)
	}
	d.startupGoodbyeRA[rgID] = true
	d.startupGoodbyeMu.Unlock()
}

// startupGoodbyeBegin atomically claims the in-flight slot for rgID. It returns
// false if the goodbye was completed or claimed by another goroutine between the
// startupGoodbyeNeeded check and here, so at most one goodbye goroutine runs per
// RG at a time (a duplicate would self-skip on the held WithdrawOnce tombstone
// and falsely record success — #5093).
func (d *Daemon) startupGoodbyeBegin(rgID int) bool {
	d.startupGoodbyeMu.Lock()
	defer d.startupGoodbyeMu.Unlock()
	if d.startupGoodbyeRA[rgID] || d.startupGoodbyeInflight[rgID] {
		return false
	}
	if d.startupGoodbyeInflight == nil {
		d.startupGoodbyeInflight = make(map[int]bool)
	}
	d.startupGoodbyeInflight[rgID] = true
	return true
}

// runStartupGoodbye emits the cold-boot one-shot goodbye for an inactive RG and
// marks the RG done ONLY when every distinct-identity interface's lifetime-0 RA
// was written (or intentionally skipped because another owner holds it). A
// cluster's shared stable RETH identity is filtered: a goodbye from this cold
// backup would also withdraw the peer's router. If both members are BACKUP, a
// stale route may remain until Router Lifetime expiry; a future master's RA
// refresh repairs it. On write/bind failure the sticky bit stays unset so the
// next reconcile retries (#5093). Runs in its own goroutine; the in-flight slot
// serializes retries.
func (d *Daemon) runStartupGoodbye(rgID int, rgRA []*config.RAInterfaceConfig) {
	requested := len(rgRA)
	rgRA = d.startupGoodbyeConfigsForRG(rgID, rgRA)
	done := len(rgRA) == 0
	if !done {
		withdraw := d.startupGoodbyeWithdrawFn
		if withdraw == nil {
			withdraw = d.ra.WithdrawOnce
		}
		done = true
		for _, r := range withdraw(rgRA) {
			if r.Err != nil {
				done = false
				slog.Warn("ra: startup goodbye failed; will retry on next reconcile",
					"rg", rgID, "interface", r.Interface, "err", r.Err)
			}
		}
	}

	d.startupGoodbyeMu.Lock()
	delete(d.startupGoodbyeInflight, rgID)
	if done {
		if d.startupGoodbyeRA == nil {
			d.startupGoodbyeRA = make(map[int]bool)
		}
		d.startupGoodbyeRA[rgID] = true
	}
	d.startupGoodbyeMu.Unlock()

	if done && requested > 0 && len(rgRA) == 0 {
		slog.Info("ra: startup goodbye skipped for shared router identity", "rg", rgID)
	} else if done {
		slog.Info("ra: startup goodbye complete", "rg", rgID)
	}
}

// startupGoodbyeConfigs filters shared-identity configs out of a cold-boot
// goodbye set when no config is available to consult for VIP membership
// (rgID <= 0 / nil cfg): only the auto stable pattern is suppressed. The
// production path uses startupGoodbyeConfigsForRG, which also suppresses
// a configured RETH-unit link-local installed as an RG VIP on that same
// interface (#16624).
func startupGoodbyeConfigs(rgRA []*config.RAInterfaceConfig) []*config.RAInterfaceConfig {
	return startupGoodbyeConfigsFiltered(nil, nil, 0, rgRA)
}

func (d *Daemon) startupGoodbyeConfigsForRG(rgID int, rgRA []*config.RAInterfaceConfig) []*config.RAInterfaceConfig {
	var cfg *config.Config
	var peerCfg *config.Config
	if d != nil && d.store != nil {
		cfg = d.store.ActiveConfig()
		peerCfg, _ = d.peerRAConfig(cfg)
	}
	return startupGoodbyeConfigsFiltered(cfg, peerCfg, rgID, rgRA)
}

func startupGoodbyeConfigsFiltered(cfg, peerCfg *config.Config, rgID int, rgRA []*config.RAInterfaceConfig) []*config.RAInterfaceConfig {
	if len(rgRA) == 0 {
		return rgRA
	}
	filtered := make([]*config.RAInterfaceConfig, 0, len(rgRA))
	for _, cfgRA := range rgRA {
		if cfgRA == nil || isSharedRASourceBothViews(cfg, peerCfg, rgID, cfgRA.Interface, cfgRA.SourceLinkLocal) {
			continue
		}
		filtered = append(filtered, cfgRA)
	}
	return filtered
}

// rethInterfacesForRG returns the Linux interface names of RETH interfaces
// belonging to the given redundancy group.
func rethInterfacesForRG(cfg *config.Config, rgID int) []string {
	return rethInterfacesMatchingRG(cfg, func(id int) bool { return id == rgID })
}

// rethInterfacesMatchingRG returns the Linux interface names of every RETH
// interface whose redundancy group satisfies want.
//
// It is the SINGLE source for RG-derived interface sets consumed by cluster
// DHCP filtering and RA reconciliation. The DHCP filter requires two sets —
// "which interfaces does THIS node currently master" and "which interfaces
// are redundancy-group-scoped AT ALL" (#6520). Deriving them from one walker
// is not a style preference: divergence between them is ALWAYS a bug, because
// the filter's keep rule is exactly "RG-scoped implies mastered". If one set
// resolved a RETH member differently from the other, a node-local interface
// would be misread as an unmastered RG member (service dropped) or an RG member
// as node-local (both nodes serve DHCP on one redundant segment).
func rethInterfacesMatchingRG(cfg *config.Config, want func(rgID int) bool) []string {
	var names []string
	rgOwners := cfg.RethRGOwners() // #6781
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		// #6781: RG ownership from the shared predicate, not a name test. The
		// #6520 rationale in this function's doc comment — "a divergence
		// between them is ALWAYS a bug" — is exactly why it must not carry a
		// private reading of its own.
		if owns, ok := rgOwners[name]; ok && want(owns) {
			// Resolve RETH to physical member for Linux-level operations.
			resolved := config.LinuxIfName(cfg.ResolveReth(name))
			for _, unit := range ifc.Units {
				if unit == nil { // #6780
					continue
				}
				if unit.VlanID > 0 {
					names = append(names, resolved+"."+fmt.Sprintf("%d", unit.VlanID))
				} else {
					names = append(names, resolved)
				}
			}
		}
	}
	return names
}

// injectBlackholeRoutes adds blackhole routes for RETH subnets of the given
// RG. Called on VRRP BACKUP transition — prevents bpf_fib_lookup from routing
// return traffic via the default route (which would escape via WAN). Instead,
// FIB returns BLACKHOLE and the BPF failure handler triggers fabric redirect.
func (d *Daemon) injectBlackholeRoutes(rgID int) {
	d.injectBlackholeRoutesFor(d.userspaceDataplaneActive(), rgID)
}

// injectBlackholeRoutesFor is injectBlackholeRoutes with the
// userspace-active mode decision supplied by the caller, so a reconcile
// pass evaluates all RGs against ONE dataplane snapshot (#2114, Codex PR
// #6743 r2-1). Event-path callers keep the per-invocation load via the
// zero-arg wrapper.
func (d *Daemon) injectBlackholeRoutesFor(userspaceActive bool, rgID int) {
	if userspaceActive {
		return
	}
	d.blackholeMu.Lock()
	defer d.blackholeMu.Unlock()

	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}

	var routes []netlink.Route
	rgOwners := cfg.RethRGOwners() // #6781
	for name, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if owns, ok := rgOwners[name]; !ok || owns != rgID { // #6781
			continue
		}
		for _, unit := range ifc.Units {
			if unit == nil { // #6780
				continue
			}
			for _, addr := range unit.Addresses {
				_, ipNet, err := net.ParseCIDR(addr)
				if err != nil {
					slog.Warn("blackhole: failed to parse RETH address",
						"rg", rgID, "iface", name, "addr", addr, "err", err)
					continue
				}
				rt := netlink.Route{
					Dst:      ipNet,
					Type:     unix.RTN_BLACKHOLE,
					Priority: 4242,
				}
				if err := netlink.RouteAdd(&rt); err != nil {
					if errors.Is(err, unix.EEXIST) {
						// Idempotent transition: route already present
						// from a prior BACKUP event. Track it so MASTER
						// cleanup removes it deterministically.
						routes = append(routes, rt)
						slog.Debug("blackhole: route already exists",
							"rg", rgID, "dst", ipNet)
						continue
					}
					slog.Warn("blackhole: failed to add route",
						"rg", rgID, "dst", ipNet, "err", err)
					continue
				}
				routes = append(routes, rt)
				slog.Info("blackhole: injected route for inactive RG",
					"rg", rgID, "dst", ipNet)
			}
		}
	}
	d.blackholeRoutes[rgID] = routes
}

// removeBlackholeRoutes removes blackhole routes previously injected for the
// given RG. Called on VRRP MASTER transition — the connected route returns
// naturally when the VIP is added back.
func (d *Daemon) removeBlackholeRoutes(rgID int) {
	d.removeBlackholeRoutesFor(d.userspaceDataplaneActive(), rgID)
}

// removeBlackholeRoutesFor is removeBlackholeRoutes with the
// userspace-active mode decision supplied by the caller (#2114, Codex PR
// #6743 r2-1 — see injectBlackholeRoutesFor).
func (d *Daemon) removeBlackholeRoutesFor(userspaceActive bool, rgID int) {
	if userspaceActive {
		return
	}
	d.blackholeMu.Lock()
	defer d.blackholeMu.Unlock()

	for _, rt := range d.blackholeRoutes[rgID] {
		if err := netlink.RouteDel(&rt); err != nil {
			if errors.Is(err, unix.ESRCH) {
				// Idempotent transition: route already gone.
				slog.Debug("blackhole: route already removed",
					"rg", rgID, "dst", rt.Dst)
				continue
			}
			slog.Warn("blackhole: failed to remove route",
				"rg", rgID, "dst", rt.Dst, "err", err)
		} else {
			slog.Info("blackhole: removed route for active RG",
				"rg", rgID, "dst", rt.Dst)
		}
	}
	delete(d.blackholeRoutes, rgID)
}

// reconcileBlackholeRoutes removes stale blackhole routes left by a previous
// daemon run. The in-memory blackholeRoutes map is lost on restart, so any
// RTN_BLACKHOLE routes with priority 4242 (our sentinel) survive in the kernel.
// Called once at startup before cluster comms start.
func (d *Daemon) reconcileBlackholeRoutes() {
	d.blackholeMu.Lock()
	defer d.blackholeMu.Unlock()

	families := []int{netlink.FAMILY_V4, netlink.FAMILY_V6}
	for _, family := range families {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{
			Type: unix.RTN_BLACKHOLE,
		}, netlink.RT_FILTER_TYPE)
		if err != nil {
			slog.Warn("blackhole: failed to list routes for reconciliation",
				"family", family, "err", err)
			continue
		}
		for _, rt := range routes {
			if rt.Priority != 4242 {
				continue
			}
			if err := netlink.RouteDel(&rt); err != nil && !errors.Is(err, unix.ESRCH) {
				slog.Warn("blackhole: failed to remove stale route",
					"dst", rt.Dst, "err", err)
			} else {
				slog.Info("blackhole: removed stale route from previous run",
					"dst", rt.Dst)
			}
		}
	}
}

// applyRethServicesForRG starts RA senders and Kea DHCP server only for
// RETH interfaces belonging to the given RG. Called on VRRP MASTER
// transition — these services must only run on the primary to avoid
// dual-router / dual-DHCP issues.
func (d *Daemon) applyRethServicesForRG(rgID int) {
	d.applyRethServicesForRGWithEpoch(rgID, 0)
}

func (d *Daemon) applyRethServicesForRGWithEpoch(rgID int, expectedEpoch uint64) {
	generation, staleCompletions, claimed := d.beginRethServicesEdgeWithEpoch(rgID, true, expectedEpoch)
	if !claimed {
		return
	}
	epochStale := func() bool {
		return expectedEpoch != 0 && (d.directVIPShuttingDown.Load() || d.directVIPEpoch19050(rgID) != expectedEpoch)
	}
	d.bumpIPsecRGOwnershipEpoch(rgID)
	// The VRRP event loop holds no applySem, so a takeover racing factory
	// reset would otherwise pre-seed prior leases and enqueue Kea applies
	// against a half-wiped box. The enqueue is fenced itself; this guard
	// covers the direct memfile pre-seed and the peer-seed goroutine.
	if d.isResetting() || d.directVIPShuttingDown.Load() || epochStale() {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}
	if d.store == nil {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}
	// RA senders (#5861): converge to the union of RA configs for every RG
	// this node is currently the active owner for. reconcileClusterRAServices
	// snapshots ownership + applies under raReconcileMu so this MASTER apply
	// cannot race a concurrent commit/demotion; the state machine already
	// marked rgID active before this call, so the snapshot includes it.
	d.reconcileClusterRAServices(fmt.Sprintf("vrrp-master-rg%d", rgID))
	if epochStale() {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}
	var applyGen uint64
	resetFenced := false
	if d.dhcpServer != nil {
		// Snapshot ownership once and use it for both the filtered Kea config
		// and its lease-authority proof. A transition racing either derivation
		// must not make the applied config and advertised Served scopes disagree.
		masters := d.snapshotRethMasterState()
		dhcpCfg := d.desiredClusterDHCPConfigWithMasters(cfg, masters)
		// #16854: the pre-seed quiesces the live Kea and the enqueued apply
		// force-restarts it, so run that takeover work only when this edge
		// changes the DHCP-served scope set. A MASTER edge for a DHCP-less RG
		// (the canonical WAN RG) on a node already serving another RG must
		// not bounce its Kea or merge the peer's stale rows into its memfile.
		// The apply itself still runs: it is config-gated inside the Manager
		// (an unchanged, already-loaded config needs no restart), and the
		// periodic converger relies on the edge to re-drive a failed apply.
		takeoverWork := dhcpTakeoverWorkNeeded(cfg, rgID, masters)
		if dhcpCfg != nil {
			if _, asyncPreSeed := d.dhcpServer.(dhcpAsyncPreSeeder); asyncPreSeed {
				// #19268: run the takeover memfile pre-seed on dhcpServer's
				// singleton applyAsyncWorker immediately before m.apply rather
				// than inline on the HA event loop. withQuiescedPreSeedForGen
				// takes m.mu (held across up to 15s systemctl restarts) and may
				// shell out to systemctl is-active; running it inline stalled
				// direct-mode takeover, watchClusterEvents, VRRP handlers, and
				// the 2s reconcile loop behind a sibling RG's Kea restart.
				applyGen, resetFenced = d.enqueueDHCPApplyWithPreSeedAndAuthorityState(
					dhcpCfg, fmt.Sprintf("vrrp MASTER rg%d", rgID), cfg, masters, takeoverWork, rgID, expectedEpoch)
			} else {
				if takeoverWork && !epochStale() {
					// Synchronous fallback for test fakes that do not implement
					// dhcpAsyncPreSeeder (production *dhcpserver.Manager always
					// takes the async worker branch above).
					stillMastering := false
					for otherRG, isMaster := range masters {
						if otherRG != rgID && isMaster {
							stillMastering = true
							break
						}
					}
					d.preSeedDHCPLeaseMemfile(stillMastering)
				}
				if !epochStale() {
					// ApplyAsync (#1835 F2): Kea reconcile shells out to
					// systemctl with a 15s bound; running it inline would
					// block this VRRP event loop. Latest-wins coalescing in
					// the manager keeps final state correct; failures are
					// logged by the worker with this reason.
					applyGen, resetFenced = d.enqueueDHCPApplyWithPreSeedAndAuthorityState(
						dhcpCfg, fmt.Sprintf("vrrp MASTER rg%d", rgID), cfg, masters, false, rgID, expectedEpoch)
				}
			}
			if applyGen != 0 {
				slog.Info("vrrp: DHCP server apply enqueued (MASTER)", "rg", rgID)
			}
			// #2239: after the async Kea start, seed the held peer
			// leases via lease{4,6}-add (the reinitiateIPsecSAs
			// precedent). Async so it never blocks this VRRP event
			// loop; #16855: the seed waits for this apply's generation
			// to be marked applied before touching the control socket,
			// so a still-running pre-restart Kea (active/active) cannot
			// reject the adds with "Invalid subnet-id" and lose the
			// backstop. Idempotent with the memfile pre-seed
			// (lease-add → lease-update on collision). Nudge the push
			// loop so this node replicates its now-owned set.
			// #16854: skipped when this edge moves no DHCP scope.
			// The seed wait uses applyCancelCtx so daemon shutdown can cancel
			// an unapplied generation instead of leaving a goroutine behind.
			if takeoverWork && applyGen != 0 && !d.directVIPShuttingDown.Load() && !epochStale() {
				if cc := d.clusterConfig(); cc != nil && cc.DHCPLeaseSync && d.getSessionSync() != nil {
					d.spawnDHCPLeaseSeed(d.applyCancelCtx(), applyGen, dhcpLeaseSeedApplyWaitWarnAfter)
					d.nudgeDHCPLeaseSync()
				}
			}
		}
	}
	if epochStale() {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}
	// #1387 inc-2: nudge the DDNS reconcile loop on MASTER takeover so
	// records are re-published/refreshed within one loop iteration. The
	// gate (ddnsWriterGateOpen) now reports MASTER for this RG, so the
	// nudged pass publishes. Async-takeover ordering is benign: the Kea
	// ApplyAsync above may lag this nudge, so a too-early pass sees fewer
	// leases and only adds on the next cycle — it never deletes on the
	// strength of a not-yet-written lease (daemon_ddns.go nudge note).
	d.nudgeDDNSReconcile()
	// #20010: on RG MASTER takeover, nudge PCP lease+epoch snapshot sync so the
	// peer receives any leases retained across failover.
	d.nudgePCPLeaseSync()
	// #2691 P2: a MASTER takeover changes which RG scopes this node may
	// publish for Surface A too — nudge it to (re)publish its RG records.
	d.nudgeSurfaceADDNSReconcile()

	// #9087: this node now owns rgID, so it must ANSWER proxy-ARP for the pool
	// addresses on that RG's interfaces. Nothing drove that before: the
	// apply-path reconcile runs on a commit and a failover is not a commit, so
	// the new owner stayed silent until the 30s re-assert ticker happened to
	// fire. Measured immediately after a crash-failover plus manual failback:
	// `fw0=0 fw1=1` — the only answerer was the node that no longer owns the
	// address, which mis-steers pool-mode NAT return traffic for the window.
	d.nudgeProxyARPReassert()
	d.nudgeEVPNLocalExport()

	// #9139: re-initiate the peer's IPsec SAs that belong to THIS RG.
	//
	// This leg did not exist. reinitiateIPsecSAsForRG was wired ONLY to
	// applyRG0OwnershipTransition(StatePrimary), so on a DATA-RG failover it
	// never ran — and in the asymmetric case (this node already RG0 primary,
	// taking RG1 from a dead peer) there is no RG0 transition at all, so
	// nothing re-initiated the tunnels anchored on the reth whose VIP just
	// moved here. With anything but `establish-tunnels immediately`
	// charon emits no eager `start_action = trap|start` (the unset default
	// renders `trap`, #14592), so the tunnel then waits for traffic.
	//
	// #16710: scoped to rgID. Ordinary data-RG names must match this
	// edge's RG; declared-RG0 names stay on the RG0 edge. #17784 permits
	// one exception only when the current cluster-config snapshot has no
	// RG0 and exactly one data RG, this is that RG's edge, and the peer's
	// last heartbeat has no RG0 entry. The topology facts come from one
	// snapshot; the peer heartbeat entry fences config-sync lag, while
	// ownsIPsecConn remains the local ownership authority.
	//
	// ASYNC for the reason the DHCP lease seed above is async: this runs on the
	// VRRP event loop, and InitiateConnection shells out to swanctl per
	// connection. Blocking here delays every subsequent VRRP event on the node.
	// #19272: first reconcile swanctl so promoted RG's VPNs switch from standby
	// passive to active (`keyingtries=0`, `start_action=trap|start`,
	// `close_action=start` for immediately; `trap` for on-traffic), then run
	// SA-sync re-initiation if enabled.
	wantReinit := false
	if cc := d.clusterConfig(); cc != nil && cc.IPsecSASync && d.getSessionSync() != nil {
		wantReinit = true
	}
	if d.ipsec != nil || wantReinit {
		go func() {
			activatedImmediate := d.reconcileClusterIPsecNow()
			if wantReinit {
				d.reinitiateIPsecSAsForRGExcluding(rgID, activatedImmediate)
			}
		}()
	}
	d.finishRethServicesEdge(rgID, generation, staleCompletions, resetFenced)
}

type raScopedClearer interface {
	ClearInterfacesWithoutGoodbye([]string) error
	Status() []ra.SenderInfo
}

// configuredRASource returns the configured RA source for interface, or ""
// when the interface has no configured RA or no explicit source.
func configuredRASource(allRA []*config.RAInterfaceConfig, iface string) string {
	for _, cfgRA := range allRA {
		if cfgRA != nil && cfgRA.Interface == iface {
			return cfgRA.SourceLinkLocal
		}
	}
	return ""
}

// sharedStableRAInterfaces returns the subset of ifaces whose RA source is
// a shared router identity on that interface for cfg's rgID — the auto
// stable pattern or a configured RETH-unit link-local installed as an RG
// VIP there (#16624). Status reports an empty SrcAddr until a sender's
// conn opens, so a source check on Status alone misses an unopened shared-
// identity sender and leaves Apply to withdraw the peer's router with a
// graceful goodbye (D34-01).
func sharedStableRAInterfaces(cfg, peerCfg *config.Config, rgID int, ifaces map[string]bool, senders []ra.SenderInfo, allRA []*config.RAInterfaceConfig) []string {
	var names []string
	seen := make(map[string]bool)
	for _, sender := range senders {
		if sender.State != "active" || !ifaces[sender.Interface] {
			continue
		}
		seen[sender.Interface] = true
		source := sender.SrcAddr
		if cfg := configuredRASource(allRA, sender.Interface); cfg != "" {
			source = cfg
		}
		if isSharedRASourceBothViews(cfg, peerCfg, rgID, sender.Interface, source) {
			names = append(names, sender.Interface)
		}
	}
	for _, cfgRA := range allRA {
		if cfgRA == nil || !ifaces[cfgRA.Interface] || seen[cfgRA.Interface] {
			continue
		}
		if isSharedRASourceBothViews(cfg, peerCfg, rgID, cfgRA.Interface, cfgRA.SourceLinkLocal) {
			names = append(names, cfgRA.Interface)
		}
	}
	return names
}

func clearRethRASendersWithoutGoodbye(clearer raScopedClearer, cfg *config.Config, rgID int) error {
	return clearRethRASendersWithoutGoodbyePeer(clearer, cfg, nil, rgID)
}

// clearRethRASendersWithoutGoodbyePeer is the daemon-bound form: peerCfg
// is the peer node's effective view, used to veto a silent clear for a
// `groups nodeN` per-node source (#16624). A nil peerCfg keeps the
// local-only verdict.
func clearRethRASendersWithoutGoodbyePeer(clearer raScopedClearer, cfg, peerCfg *config.Config, rgID int) error {
	if clearer == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	rgIfaces := rethInterfacesForRG(cfg, rgID)
	if len(rgIfaces) == 0 {
		return nil
	}
	rgIfaceSet := make(map[string]bool, len(rgIfaces))
	for _, name := range rgIfaces {
		rgIfaceSet[name] = true
	}
	// peerCfg (possibly nil) refines the verdict: a `groups nodeN`
	// per-node source is a VIP only in the local view and keeps its
	// graceful goodbye; nil keeps the local-only verdict.
	d := &Daemon{}
	names := sharedStableRAInterfaces(cfg, peerCfg, rgID, rgIfaceSet, clearer.Status(), d.buildRAConfigs(cfg))
	if len(names) == 0 {
		return nil
	}
	return clearer.ClearInterfacesWithoutGoodbye(names)
}

// clearRethServicesForRG stops RA senders and stops DHCP server only
// for RETH interfaces belonging to the given RG. Called on VRRP BACKUP
// transition. If other RGs are still MASTER, their services remain active.
func (d *Daemon) clearRethServicesForRG(rgID int) {
	if d.clearRethServicesFn != nil {
		d.clearRethServicesFn(rgID)
		return
	}
	d.clearPendingDHCPPreSeed(rgID)
	generation, staleCompletions, claimed := d.beginRethServicesEdge(rgID, false)
	if !claimed {
		return
	}
	rgEpoch := d.bumpIPsecRGOwnershipEpoch(rgID)
	// #9087: nudged FIRST, and before the early returns, because the demote
	// side of the window is the one that leaves a wrong answerer on the wire.
	// This node no longer owns rgID, so the #8297 gate will now suppress its
	// proxy-ARP entries and the reconcile must SWEEP them; until it runs, the
	// demoted node keeps answering for the pool address. The early returns
	// below are about RA/Kea state and say nothing about whether a sweep is
	// owed, so gating the nudge behind them would drop it on exactly the
	// config-less paths where the stale entry still sits in the kernel.
	d.nudgeProxyARPReassert()
	d.nudgeEVPNLocalExport()
	if d.store == nil {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		d.finishRethServicesEdge(rgID, generation, staleCompletions, true)
		return
	}

	// Reuse this ownership snapshot for both filtered config and lease-authority
	// proof. Node-local DHCP groups must survive even when no RG remains master.
	masters := d.snapshotRethMasterState()

	// Stop only senders bound to the shared stable source without a lifetime-0
	// RA; that would withdraw the router identity the new owner still advertises.
	// Explicit per-node source senders remain for graceful withdrawal below.
	if d.ra != nil {
		// Serialize the hard stop with any older RA snapshot that may have
		// started before this ownership transition. Later reconciles observe the
		// already-inactive RG and cannot re-arm its sender.
		d.raReconcileMu.Lock()
		peerCfgForClear, _ := d.peerRAConfig(cfg)
		err := clearRethRASendersWithoutGoodbyePeer(d.ra, cfg, peerCfgForClear, rgID)
		d.raReconcileMu.Unlock()
		if err != nil {
			slog.Warn("ra: failed to clear demoted RG senders without goodbye",
				"rg", rgID, "err", err)
		}
	}
	// Reconcile the union for any RGs this node still owns. Explicitly configured
	// per-node sources are removed by Apply's normal graceful-withdraw path.
	d.reconcileClusterRAServices(fmt.Sprintf("vrrp-backup-rg%d", rgID))
	resetFenced := false
	if d.dhcpServer != nil {
		// ApplyAsync keeps this VRRP event loop off the 15s-bounded systemctl
		// path and funnels every desired state through the latest-wins mailbox.
		// Derive the desired config from the SSOT even when no RG remains master:
		// it preserves node-local DHCP groups while filtering all inactive RETHs.
		dhcpCfg := d.desiredClusterDHCPConfigWithMasters(cfg, masters)
		_, resetFenced = d.enqueueDHCPApplyWithAuthorityState(dhcpCfg,
			fmt.Sprintf("vrrp BACKUP rg%d", rgID), cfg, masters)
	}
	// #2691 P1b / #2664: nudge the DDNS reconcile loop after a (partial)
	// demotion. This closes the documented "no DDNS nudge on partial demotion"
	// gap: when this node loses RG `rgID` but stays MASTER for another RG, the
	// per-RG writer gate now CLOSES for rgID's scopes — but only a reconcile
	// pass acts on it, so without this nudge the demoted RG's records would keep
	// being re-asserted until the next 30s tick. The nudged pass STOPS
	// publishing rgID's leases (the gate is closed for that RG) and does NOT
	// withdraw them (stop-writing, never withdraw — the peer that became MASTER
	// for rgID refreshes them; a withdraw race would blackhole, plan §5.6). The
	// nudge is benign if it races the async Kea re-apply: a too-early pass sees
	// the unchanged store and only the gate state matters for the demoted RG.
	d.nudgeDDNSReconcile()
	// #2691 P2: a partial demotion changes the per-RG Surface A gate too —
	// nudge so the demoted RG's scopes stop publishing (never withdraw).
	d.nudgeSurfaceADDNSReconcile()
	// #15194: terminate the IKE/CHILD SAs anchored on the demoted RG. The
	// VIP has just been removed (applyDirectVIPOwnership) or is leaving with
	// the VRRP BACKUP transition, but charon keeps the SAs: MOBIKE defers
	// teardown and a non-MOBIKE peer generates no traffic to trigger it.
	// Left in place, the stale SA makes the returning owner's failback
	// initiate fail with "existing duplicate" and black-holes traffic with
	// SPIs the peer already deleted. Async: swanctl shells out per SA and
	// this runs on the VRRP event path. Ungated by IPsecSASync — that flag
	// governs peer advertisement/re-initiation, not local SA hygiene on a
	// node-local demotion edge.
	// #19272 / #15194: first reconcile swanctl so the demoted RG's VPNs switch
	// to passive (unloading kernel XFRM trap policies, close_action=start, and
	// keyingtries=0 so a peer DELETE or packet cannot re-initiate on standby),
	// then run the epoch-guarded SA teardown sweep as belt.
	go func() {
		d.reconcileClusterIPsecNow()
		d.terminateDemotedRGIPsecSAs(rgID, rgEpoch)
	}()
	d.finishRethServicesEdge(rgID, generation, staleCompletions, resetFenced)
}

// stripUntaggedUnitSuffix normalizes a resolved Linux interface name by
// removing a trailing ".0" unit suffix. An untagged reth unit (e.g. `reth1.0`)
// resolves via ResolveReth to "ge-0-0-1.0", but the real kernel interface Kea
// binds to — and the name rethInterfacesForRG emits for a VlanID==0 unit — is
// the bare member "ge-0-0-1" (there is NO ".0" VLAN device for an untagged
// unit). A tagged unit (".100") is left intact so it only matches its tagged
// member.
//
// #4647: the master-RG DHCP filter compared the resolved group interface
// ("ge-0-0-1.0") against the bare master-RG member ("ge-0-0-1") with an exact
// string compare, so the canonical `interface reth1.0` config never matched,
// the group was dropped, and clearFamilyLocked wiped the Kea config even though
// the RG was MASTER — DHCP-server-in-cluster was non-functional. Normalizing the
// untagged ".0" on both sides restores the match while keeping tagged units
// bound to their VLAN member.
func stripUntaggedUnitSuffix(iface string) string {
	return strings.TrimSuffix(iface, ".0")
}

// desiredClusterDHCPConfigWithMasters is the single source of truth for the
// Kea desired state in cluster mode: the master-RG-filtered DHCP config, or nil
// when this node should serve nothing. Every driver — the commit path
// (daemon_apply_routing.go), the RG-transition edge (applyRethServicesForRG /
// clearRethServicesForRG), and the #6535 reconcile converger — derives its
// desired state from here using one mastership snapshot.
//
// It is single-sourced rather than duplicated because a divergence between the
// converger and the edge is ALWAYS a bug: the converger runs every 2s and
// would fight the edge forever, restarting Kea on every tick. Binding two
// copies with a test would not be enough — there is no legitimate reason for
// them to differ.
func (d *Daemon) desiredClusterDHCPConfigWithMasters(cfg *config.Config, masters map[int]bool) *config.DHCPServerConfig {
	if cfg == nil {
		return nil
	}
	if cfg.System.DHCPServer.DHCPLocalServer == nil && cfg.System.DHCPServer.DHCPv6LocalServer == nil {
		return nil
	}
	// filterDHCPConfigForMasterRGsWithMasters resolves RETH interface names into a COPY
	// (resolveDHCPRethInterfaces returns one; the shared active config is never
	// written) and filters the groups into freshly-allocated ones. It returns
	// nil when no group's interfaces belong to a currently-MASTER RG.
	//
	// #9141: this comment previously claimed the function "copies the config",
	// which is what made the in-place rewrite invisible — the copy was a shallow
	// struct copy over pointer/map/slice fields, so the resolve wrote straight
	// through to cfg. The claim is now true.
	return d.filterDHCPConfigForMasterRGsWithMasters(cfg, masters)
}

// reconcileClusterDHCPServices is the periodic converger for the Kea applier
// (#6535). Every other trigger is an EDGE: applyRethServicesForRG /
// clearRethServicesForRG run only under `if tr.Changed`, and the commit path
// runs only when an operator commits. So a Kea apply that FAILED had nowhere
// to be retried from, and the failure survives: the node that should be
// serving stays dark, or the node that should have stopped keeps serving —
// persistent dual-DHCP (or no-DHCP) after a failover, not a transient blip.
//
// This mirrors reconcileClusterRAServices, the converger the RA half of the
// same two services already has, including its central rule — the applied
// marker advances only on a verified success, so a transient error is retried
// on a later pass rather than latched as converged.
//
// It re-drives ONLY when the manager reports the last completed attempt
// failed, and the manager spaces retries (applyRetryInterval). A converged Kea
// costs one atomic-guarded bool read per pass.
func (d *Daemon) reconcileClusterDHCPServices(reason string) {
	if d.dhcpServer == nil || d.store == nil {
		return
	}
	if !d.dhcpServer.ClaimApplyRetry(time.Now()) {
		return
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return
	}
	masters := d.snapshotRethMasterState()
	desired := d.desiredClusterDHCPConfigWithMasters(cfg, masters)
	slog.Info("reconcile: retrying failed DHCP server apply", "reason", reason)
	d.enqueueDHCPApplyWithAuthorityState(desired, "reconcile: "+reason, cfg, masters)
}

// filterDHCPConfigForMasterRGsWithMasters returns the DHCP config this node
// should serve in cluster mode: every group member that is either NODE-LOCAL
// or belongs to a redundancy group this node currently masters. Returns nil
// if nothing survives.
//
// #6520 (a) — mastership scoping applies ONLY to RG-scoped members. Before this
// fix the keep-set was built exclusively from `rethInterfacesForRG` over the
// MASTER RGs, so it could only ever contain RETH members: every interface that
// is not part of a redundancy group — the `fxp0.0` management lifeline, and any
// plain node-local data interface — was removed from every group on BOTH nodes,
// and a group made only of such members disappeared entirely. That silently
// killed DHCP service the operator configured on a node-local segment the
// moment the box was clustered. Redundancy-group mastership says which node
// answers for a REDUNDANT interface; it says nothing about an interface that
// has no redundant peer, and Junos clusters likewise run `fxp0` services per
// node. So an interface that belongs to NO redundancy group is kept
// unconditionally, and only an RG-scoped member is gated on this node holding
// that RG.
//
// The two sets are derived from ONE walker (rethInterfacesMatchingRG) so
// "RG-scoped" and "mastered" cannot resolve a RETH member differently.

// isPeerSlotInterface16685 reports whether norm (a resolved, untagged-unit-
// normalized kernel name) belongs to the PEER node's FPC slot. In a chassis
// cluster node0 names its ports ge-0-0-* and node1 names its ports ge-7-0-*,
// so a shared-section member on the peer's slot does not exist on this node
// (#16685). Names with no FPC slot (reth members resolved to the local member,
// fxp0, fab0, lo, st0, irb) are never peer-slot. When the local node id is
// unknown (no cluster config) nothing is peer-slot.
func isPeerSlotInterface16685(norm string, localNodeID int) bool {
	if localNodeID < 0 {
		return false
	}
	slot := config.InterfaceSlot(norm)
	return slot >= 0 && config.SlotToNodeID(slot) != localNodeID
}

func (d *Daemon) filterDHCPConfigForMasterRGsWithMasters(cfg *config.Config, masters map[int]bool) *config.DHCPServerConfig {
	// Collect all interfaces belonging to master RGs. Normalize the untagged
	// ".0" suffix (#4647) so the set is keyed by the bare member name that the
	// resolved group interface also normalizes to below.
	masterIfaces := make(map[string]bool)
	for rgID, isMaster := range masters {
		if !isMaster {
			continue
		}
		for _, n := range rethInterfacesForRG(cfg, rgID) {
			masterIfaces[stripUntaggedUnitSuffix(n)] = true
		}
	}
	// Every interface that IS redundancy-group-scoped, regardless of which node
	// currently masters it. An interface absent from this set has no redundant
	// peer and is therefore node-local (#6520).
	rgScoped := make(map[string]bool)
	for _, n := range rethInterfacesMatchingRG(cfg, func(int) bool { return true }) {
		rgScoped[stripUntaggedUnitSuffix(n)] = true
	}
	// #16685: the local node id for the peer-slot test. -1 (no cluster
	// config / unknown) disables the test, preserving prior behaviour.
	localNodeID := -1
	if cfg.Chassis.Cluster != nil {
		localNodeID = cfg.Chassis.Cluster.NodeID
	}

	dhcpCfg := resolveDHCPRethInterfaces(cfg.System.DHCPServer, cfg)

	filterGroups := func(groups map[string]*config.DHCPServerGroup) map[string]*config.DHCPServerGroup {
		if groups == nil {
			return nil
		}
		result := make(map[string]*config.DHCPServerGroup)
		for name, group := range groups {
			var kept []string
			for _, iface := range group.Interfaces {
				// #4647: normalize the untagged ".0" so a `reth1.0`
				// group (resolved to "ge-0-0-1.0") matches its master RG
				// member ("ge-0-0-1"). Keep the NORMALIZED name — the
				// bare member is the real kernel interface Kea binds to;
				// "ge-0-0-1.0" is not a device. Tagged units keep their
				// ".<vlan>" and match only the tagged member.
				norm := stripUntaggedUnitSuffix(iface)
				// #16685: a non-RG member on the PEER's FPC slot does not
				// exist on this node. Keeping it makes Kea refuse the whole
				// family file, so the peer serves nothing — including RETH
				// segments after failover. #6520's "node-local is kept
				// unconditionally" holds only for interfaces that exist
				// here: a peer-slot port is node-local to the OTHER node.
				// RG-scoped members are already resolved to the local
				// member, so their slot is local and this test is inert
				// for them.
				if !rgScoped[norm] && isPeerSlotInterface16685(norm, localNodeID) {
					continue
				}
				// #6520: node-local members (no redundancy group) are not
				// mastership-scoped and are always kept; RG-scoped members are
				// kept only while this node masters their RG.
				if masterIfaces[norm] || !rgScoped[norm] {
					kept = append(kept, norm)
				}
			}
			if len(kept) > 0 {
				cp := *group
				cp.Interfaces = kept
				// #6520 (b): DHCPServerGroup carries independent Interfaces and
				// Pools arrays with no semantic edge, so a group whose member
				// list SHRANK here no longer describes which pool belongs to
				// which member. Record that so the Kea renderer suppresses its
				// per-subnet interface selector instead of cross-binding a
				// removed member's pool onto a survivor (dhcpserver.subnetInterface).
				cp.MembersFiltered = len(kept) != len(group.Interfaces)
				result[name] = &cp
			}
		}
		return result
	}

	// #9348: COPY the source and swap only what this function narrows, rather
	// than reconstructing the result field by field.
	//
	// The old shape was `var result config.DHCPServerConfig` plus
	// `&config.DHCPLocalServerConfig{Groups: filtered}`, which names exactly the
	// fields the author knew about and silently drops the rest. Six were being
	// dropped, measured:
	//
	//	v4 SocketType    src="udp" filtered=""
	//	v4 ExpiredLeases src=true  filtered=false
	//	v6 SocketType    src="udp" filtered=""
	//	v6 ExpiredLeases src=true  filtered=false
	//	DynamicDNS       src=true  filtered=false
	//	DynamicDNSv6     src=true  filtered=false
	//
	// The two that MATTER are the family-level Kea scalars: a clustered node
	// rendered Kea WITHOUT the operator's `expired-leases-processing` (#1387,
	// so Kea fell back to its built-in reclamation defaults) and WITHOUT
	// `dhcp-socket-type` (#7318, so Kea fell back to `raw`) — while a
	// standalone node rendered both. #7318 exists precisely because `raw` does
	// not work on some substrates, so on a cluster that leaf read as applied and
	// was not.
	//
	// The DDNS pair is harmless and was checked rather than assumed: this
	// result goes only to dhcpserver.Manager (the Kea render), and the DDNS
	// policy is read straight off the ACTIVE config by
	// ddns.Manager.ReconcileScoped(ctx, &cfg.System.DHCPServer, opts) — pkg/
	// dhcpserver never reads DynamicDNS at all. They ride along here anyway,
	// because the point of the shape is that nobody has to make that judgement
	// per field.
	//
	// The copy is the guard: a field added to either struct is carried by
	// construction instead of needing someone to remember this site. Same shape
	// as #9141's resolveDHCPRethInterfaces — copy the struct, freshly allocate
	// only what is written.
	result := dhcpCfg
	result.DHCPLocalServer = nil
	result.DHCPv6LocalServer = nil
	if src := dhcpCfg.DHCPLocalServer; src != nil {
		if filtered := filterGroups(src.Groups); len(filtered) > 0 {
			cp := *src
			cp.Groups = filtered
			result.DHCPLocalServer = &cp
		}
	}
	if src := dhcpCfg.DHCPv6LocalServer; src != nil {
		if filtered := filterGroups(src.Groups); len(filtered) > 0 {
			cp := *src
			cp.Groups = filtered
			result.DHCPv6LocalServer = &cp
		}
	}
	if result.DHCPLocalServer == nil && result.DHCPv6LocalServer == nil {
		return nil
	}
	// #15206 belt: drop resolved names no declared interface produces
	// before Kea sees them (Kea refuses the whole family file). Runs on
	// the freshly-allocated filtered copy; cfg is never written.
	warn := func(msg string, args ...any) { slog.Warn(msg, args...) }
	if filtered, changed := dhcpserver.FilterKeaInterfaces15206(&result, cfg, "4", warn); changed {
		result = *filtered
	}
	if filtered, changed := dhcpserver.FilterKeaInterfaces15206(&result, cfg, "6", warn); changed {
		result = *filtered
	}
	if result.DHCPLocalServer == nil && result.DHCPv6LocalServer == nil {
		return nil
	}
	return &result
}

// neighborWarmProbeTimeout bounds each warmup send. A UDP send to an
// unconnected socket normally returns immediately (the ARP/ND solicit is
// queued asynchronously), so this deadline effectively never fires; it is a
// defensive per-probe bound matching the pre-#5451 per-dial DialTimeout.
const neighborWarmProbeTimeout = 50 * time.Millisecond

// neighborWarmSocketsPerInterface caps how many datagram sockets
// warmNeighborCache opens per probed interface, regardless of session-table
// size: one reusable unconnected socket per address family. Before #5451 the
// warmup opened one CONNECTED socket per unique session IP; at CGNAT scale
// (tens of thousands of unique destinations) that exhausted ephemeral ports
// and file descriptors and stalled failover convergence. #18617 binds each
// socket to the interface that carries the endpoint's on-link prefix, so the
// high-water mark is two sockets per configured interface that has a probed
// endpoint: bounded by the config, never by the session table.
const neighborWarmSocketsPerInterface = 2

// neighborWarmDialer opens datagram sockets used by warmNeighborCache to
// trigger kernel neighbor (ARP/ND) resolution. It is a seam so tests can count
// sockets opened and capture probed destinations without touching the network
// (#5451).
type neighborWarmDialer interface {
	// open returns one datagram socket for the given network ("udp4"/"udp6"),
	// bound to ifname (#18617) so a probe can only leave through the
	// interface that carries the endpoint's on-link prefix.
	open(network, ifname string) (neighborWarmConn, error)
}

// neighborWarmConn is a single unconnected datagram socket that can probe many
// destinations. probe sends a byte to dst, which triggers neighbor resolution
// for that destination.
type neighborWarmConn interface {
	probe(dst netip.AddrPort) error
	Close() error
}

// udpNeighborWarmDialer is the production neighborWarmDialer: an unconnected
// UDP socket bound to the interface with SO_BINDTODEVICE.
type udpNeighborWarmDialer struct{}

func (udpNeighborWarmDialer) open(network, ifname string) (neighborWarmConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), network, "")
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("neighbor warm: %s socket is %T, not *net.UDPConn", network, pc)
	}
	return &udpNeighborWarmConn{conn: conn}, nil
}

type udpNeighborWarmConn struct{ conn *net.UDPConn }

func (c *udpNeighborWarmConn) probe(dst netip.AddrPort) error {
	// A send is what actually drives ARP/ND: connect() alone only does the
	// route lookup. One byte to (dst, port 1) on the unconnected socket makes
	// the kernel call neigh_resolve_output() for the on-link destination.
	_ = c.conn.SetWriteDeadline(time.Now().Add(neighborWarmProbeTimeout))
	_, err := c.conn.WriteToUDPAddrPort([]byte{0}, dst)
	return err
}

func (c *udpNeighborWarmConn) Close() error { return c.conn.Close() }

func (d *Daemon) warmDialer() neighborWarmDialer {
	if d.neighborWarmDialer != nil {
		return d.neighborWarmDialer
	}
	return udpNeighborWarmDialer{}
}

// neighborWarmCounts is what one warmNeighborCache pass did, by #18617 verdict.
type neighborWarmCounts struct {
	at                               time.Time
	probedV4, probedV6               int
	skippedOwned, skippedNotHeld     int
	skippedRouted, skippedNotUnicast int
	// bindFailures: probe sockets that could not be opened and bound; that
	// interface's endpoints were not probed this pass.
	bindFailures int
	// primaryNotHeld: RETH prefixes of an RG this node is primary for whose
	// interface holds no address in them (nothing there is probed).
	primaryNotHeld int
}

// warmNeighborCache walks synced sessions and probes each unique endpoint that
// is an on-link neighbour of this node, so the kernel neighbour cache (which
// feeds the helper's neighbour snapshot) is warm when this node forwards.
//
// #18617: only endpoints inside a configured prefix this node currently holds
// are probed, from a socket bound to that prefix's interface. Cluster-owned
// addresses (interface/RETH/VRRP addresses, source-NAT pool, proxy-ARP) and
// routed endpoints are skipped; see neighbor_warm_plan_18617.go. Before this,
// a probe to a LAN host from a node holding only the WAN redundancy group left
// through the WAN default route, came back to the cluster's own WAN address,
// and was default-denied as transit on this node.
//
// Sockets: at most neighborWarmSocketsPerInterface per probed interface
// (#5451). Warming stays best-effort: a per-probe error does not abort the
// rest.
func (d *Daemon) warmNeighborCache() {
	var cfg *config.Config
	if d.store != nil {
		cfg = d.store.ActiveConfig()
	}
	d.warmNeighborCacheFor(cfg)
}

// warmNeighborCacheFor is warmNeighborCache against an explicit config; the
// plan is built from cfg (nil probes nothing).
func (d *Daemon) warmNeighborCacheFor(cfg *config.Config) {
	// #2114: snapshot-per-operation (plan §5.3 rule 5) — one load feeds
	// both the v4 and the v6 iteration below.
	rt := d.dataplane()
	if rt == nil {
		return
	}

	seen := make(map[[4]byte]bool)
	seenV6 := make(map[[16]byte]bool)

	// Collect unique endpoints of forward entries: the dst (next hop toward
	// the destination) and the src (the on-link client of the return path).
	_ = rt.Sessions().ForEachV4(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
		if val.IsReverse != 0 {
			return true
		}
		seen[key.DstIP] = true
		seen[key.SrcIP] = true
		return true
	})
	_ = rt.Sessions().ForEachV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		if val.IsReverse != 0 {
			return true
		}
		seenV6[key.DstIP] = true
		seenV6[key.SrcIP] = true
		return true
	})
	if len(seen) == 0 && len(seenV6) == 0 {
		return
	}

	syncHeld := d.neighborWarmVRRPSyncHold(cfg)
	plan := d.neighborWarmPlan(cfg)
	now := d.neighborWarmNow()
	if syncHeld || d.neighborWarmVRRPSyncHold(cfg) {
		// #19011: under legacy RETH VRRP startup sync-hold, VRRP intentionally
		// suppresses VIP preemption/installation for up to 30 s even when
		// cluster election already considers this node primary. Keep the 5 s
		// Warn grace unarmed during the hold so it starts fresh after release.
		d.neighborWarmHealth.resetPrimaryNotHeld()
	} else {
		d.neighborWarmHealth.notePrimaryNotHeld(plan.primaryNotHeld, now)
	}

	counts := neighborWarmCounts{at: now, primaryNotHeld: len(plan.primaryNotHeld)}
	byIfV4 := make(map[string][]netip.Addr)
	byIfV6 := make(map[string][]netip.Addr)
	classify := func(addr netip.Addr, byIf map[string][]netip.Addr) {
		if !addr.IsGlobalUnicast() {
			counts.skippedNotUnicast++
			return
		}
		ifname, verdict := plan.classify(addr)
		switch verdict {
		case neighborWarmProbe:
			byIf[ifname] = append(byIf[ifname], addr)
		case neighborWarmOwned:
			counts.skippedOwned++
		case neighborWarmNotHeld:
			counts.skippedNotHeld++
		default:
			counts.skippedRouted++
		}
	}
	for ip4 := range seen {
		classify(netip.AddrFrom4(ip4), byIfV4)
	}
	for ip6 := range seenV6 {
		classify(netip.AddrFrom16(ip6), byIfV6)
	}

	dialer := d.warmDialer()
	probe := func(network string, byIf map[string][]netip.Addr) int {
		n := 0
		for ifname, addrs := range byIf {
			conn, err := dialer.open(network, ifname)
			// Review of #18625: a bind failure used to be a Debug line and a
			// silent skip. Count it, and Warn on its rising edge.
			d.neighborWarmHealth.noteBind(network, ifname, err)
			if err != nil {
				counts.bindFailures++
				continue
			}
			for _, addr := range addrs {
				if conn.probe(netip.AddrPortFrom(addr, 1)) == nil {
					n++
				}
			}
			conn.Close()
		}
		return n
	}
	counts.probedV4 = probe("udp4", byIfV4)
	counts.probedV6 = probe("udp6", byIfV6)
	d.lastNeighborWarmCounts.Store(&counts)

	// #18617: Debug, not Info. This pass runs on every synced-session install
	// (scheduleStandbyNeighborRefresh, at most once a second), so an Info line
	// here was a per-second log under steady HA load.
	slog.Debug("cluster: neighbor cache warmup complete",
		"ipv4_hosts", counts.probedV4, "ipv6_hosts", counts.probedV6,
		"skipped_owned", counts.skippedOwned, "skipped_not_held", counts.skippedNotHeld,
		"skipped_routed", counts.skippedRouted, "skipped_not_unicast", counts.skippedNotUnicast)
	if counts.probedV4 > 0 || counts.probedV6 > 0 {
		// Brief pause to allow ARP/NDP responses before traffic arrives.
		time.Sleep(200 * time.Millisecond)
	}
}

// clusterConfig returns the current cluster config or nil.
func (d *Daemon) clusterConfig() *config.ClusterConfig {
	if d.store == nil {
		return nil
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	return cfg.Chassis.Cluster
}

// ipsecSAFingerprint returns a stable, order-independent fingerprint of an
// active IPsec connection-name set. The empty set maps to the empty string so
// a never-up node and a torn-down node share the same sentinel (see
// ipsecSASyncAdvertise).
func ipsecSAFingerprint(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	return strings.Join(sorted, "\n")
}

// ipsecSASyncAdvertise decides whether the primary should advertise the current
// active IPsec connection-name set to the standby, given the fingerprint of the
// set it last advertised (lastFP; the empty string means the last advertised
// set was empty or nothing has been advertised yet). It returns whether to push
// and the fingerprint to remember for the next tick.
//
// #4385: a NON-EMPTY set is advertised every tick — a heartbeat re-push so a
// freshly reconnected/restarted standby relearns the full set within one
// interval (this is the ONLY mechanism that seeds a new standby's peer set, so
// it preserves the pre-#4385 reconnect-safety behavior). An EMPTY set is
// advertised exactly ONCE, on the transition down from a previously non-empty
// set — a tunnel was administratively downed or all its SAs were torn down — so
// the standby CLEARS its stale peer set instead of resurrecting the tunnel on
// takeover (reinitiateIPsecSAs). A steady empty set, INCLUDING a node that
// never brought an SA up, is never advertised: no 30s empty-heartbeat churn,
// and the standby's default peer set is already empty so there is nothing to
// clear.
//
// force=true (a peer (re)connected) advertises the CURRENT set regardless —
// empty or not — so a standby that missed the one-shot empty during a
// disconnect gap, or that retained a stale peer set across a same-process blip,
// converges to our actual state immediately (empty -> it clears; non-empty ->
// it re-seeds). This mirrors the DHCP peer-connect nudge (force=true re-push).
func ipsecSASyncAdvertise(names []string, lastFP string, force bool) (push bool, newFP string) {
	fp := ipsecSAFingerprint(names)
	if force {
		return true, fp
	}
	if len(names) > 0 {
		return true, fp
	}
	// Empty set: advertise once to clear the standby ONLY if we previously
	// advertised a non-empty set (downed-but-was-up, not never-up).
	if lastFP != "" {
		return true, ""
	}
	return false, ""
}

// ipsecSANextFP returns the fingerprint to remember after one advertise attempt.
// The last-sent fingerprint advances ONLY when a push was due AND the send was
// confirmed to an active conn (#4385). A push that no-ops on a nil/dropped conn
// leaves lastFP unchanged, so the (empty or changed) advertisement RETRIES on
// the next tick rather than being silently marked as sent — the fix for the
// window where a drop-to-zero empty push lands during a reconnect gap, the
// fingerprint advances anyway, and the standby is left holding a stale set that
// resurrects the tunnel on takeover.
func ipsecSANextFP(push, sendConfirmed bool, fp, lastFP string) string {
	if push && sendConfirmed {
		return fp
	}
	return lastFP
}

// ipsecSAAdvertiseEligible reports whether this node should be advertising its
// active IPsec SA set to the peer at all.
//
// #9139: IsLocalPrimaryAny(), not IsLocalPrimary(0). Active/active is a
// supported configuration, and gating on RG0 meant the node that actually HOLDS
// the SAs — the RG1 primary, when IPsec is anchored on an RG1 reth —
// short-circuited and never advertised, while the RG0 primary advertised its own
// empty set (which ipsecSASyncAdvertise then suppresses). The standby therefore
// learned nothing and re-initiated nothing on failover. This mirrors #3764,
// which replaced a lowest-data-RG gate with IsLocalPrimaryAny() in
// daemon_ipmon.go for the identical reason.
//
// Extracted from advertiseIPsecSAOnce so the GATE can be driven without a live
// swanctl: the rest of that function shells out, and a gate nothing can exercise
// is how this one was wrong for so long.
func (d *Daemon) ipsecSAAdvertiseEligible() bool {
	if d.cluster == nil {
		return false
	}
	return d.cluster.IsLocalPrimaryAny()
}

// advertiseIPsecSAOnce runs one IPsec SA advertise pass on the primary and
// returns the fingerprint to carry into the next pass. force=true (a peer
// (re)connect nudge) re-advertises the current set regardless of change. It is
// a no-op (returns lastFP unchanged) on a non-primary node, when the feature is
// disabled, when the active-SA read fails, or when the send does not reach an
// active conn.
func (d *Daemon) advertiseIPsecSAOnce(lastFP string, force bool) string {
	// The set advertised is this node's WHOLE active set. Attribution to a
	// specific RG happens at INITIATE time (ownsIPsecConn, #9139), because what
	// matters there is whether the RECEIVER owns the interface the connection
	// binds to — a local question the sender cannot answer.
	if !d.ipsecSAAdvertiseEligible() {
		return lastFP
	}
	cc := d.clusterConfig()
	if cc == nil || !cc.IPsecSASync {
		return lastFP
	}
	names, err := d.ipsecActiveNames()
	if err != nil {
		slog.Debug("cluster: failed to get IPsec SA names", "err", err)
		return lastFP
	}
	push, fp := ipsecSASyncAdvertise(names, lastFP, force)
	sendConfirmed := false
	if ss := d.getSessionSync(); push && ss != nil {
		sendConfirmed = ss.QueueIPsecSA(names)
	}
	return ipsecSANextFP(push, sendConfirmed, fp, lastFP)
}

// nudgeIPsecSASync requests an immediate IPsec SA re-advertise (fired when a
// peer sync connection is established). Non-blocking depth-1 send that coalesces
// a burst; safe before the loop starts.
func (d *Daemon) nudgeIPsecSASync() {
	if d.ipsecSANudgeCh == nil {
		return
	}
	select {
	case d.ipsecSANudgeCh <- struct{}{}:
	default:
	}
}

// ipsecFallbackRetryState coalesces peer-fenced fallback retries with ownership
// edges. ownershipEpoch scopes retry claims; fallbackInitiatedEpoch separately
// scopes successful fallback provenance to one tenure for demotion cleanup.
type ipsecFallbackRetryState struct {
	owed                      bool
	inFlight                  bool
	initiated                 bool
	fallbackInitiated         bool
	fallbackInitiatedEpoch    uint64
	fallbackInitiatedSeenLive bool
	seenLive                  bool
	ownershipEpoch            uint64
}

func (d *Daemon) markIPsecFallbackOwed(names []string) {
	if len(names) == 0 {
		return
	}
	d.ipsecFallbackMu.Lock()
	if d.ipsecFallbacks == nil {
		d.ipsecFallbacks = make(map[string]ipsecFallbackRetryState)
	}
	for _, name := range names {
		state := d.ipsecFallbacks[name]
		state.owed = true
		d.ipsecFallbacks[name] = state
	}
	d.ipsecFallbackMu.Unlock()
}

func (d *Daemon) claimIPsecFallback(name string, rg int, local map[string]bool, localKnown bool) bool {
	ownershipEpoch := d.ipsecRGOwnershipEpoch(rg)
	d.ipsecFallbackMu.Lock()
	defer d.ipsecFallbackMu.Unlock()
	if d.ipsecFallbacks == nil {
		d.ipsecFallbacks = make(map[string]ipsecFallbackRetryState)
	}
	state := d.ipsecFallbacks[name]
	if state.inFlight {
		return false
	}
	if state.initiated && state.ownershipEpoch != ownershipEpoch {
		// A new data-RG tenure must retain the #15194 belt, even if the old
		// attempt's local SA is still present from the previous ownership.
		state.initiated = false
		state.seenLive = false
	}
	if state.initiated {
		if !localKnown {
			return false
		}
		if local[name] {
			state.owed = false
			state.seenLive = true
			d.ipsecFallbacks[name] = state
			return false
		}
		// Do not repeat while the active-SA view is still catching up.
		// Once this attempt has been observed live, its disappearance or a
		// later peer fence can reopen the claim.
		if !state.owed && !state.seenLive {
			return false
		}
		state.initiated = false
		state.seenLive = false
	}
	state.inFlight = true
	state.owed = false
	state.ownershipEpoch = ownershipEpoch
	d.ipsecFallbacks[name] = state
	return true
}

func (d *Daemon) finishIPsecFallback(name string, err error) {
	d.ipsecFallbackMu.Lock()
	state := d.ipsecFallbacks[name]
	state.inFlight = false
	if err == nil {
		state.owed = false
		state.initiated = true
		state.fallbackInitiated = true
		state.fallbackInitiatedEpoch = state.ownershipEpoch
		state.fallbackInitiatedSeenLive = false
		state.seenLive = false
	} else {
		state.owed = true
		state.initiated = false
		state.seenLive = false
	}
	d.ipsecFallbacks[name] = state
	d.ipsecFallbackMu.Unlock()
}

// fallbackInitiatedIPsecSAs returns live names successfully initiated through
// the #17784 undeclared-RG0 fallback in the tenure immediately before the
// supplied demotion epoch.
func (d *Daemon) fallbackInitiatedIPsecSAs(names []string, demotionEpoch uint64) []string {
	if demotionEpoch == 0 {
		return nil
	}
	fallbackEpoch := demotionEpoch - 1
	d.ipsecFallbackMu.Lock()
	defer d.ipsecFallbackMu.Unlock()
	var out []string
	for _, name := range names {
		if state, ok := d.ipsecFallbacks[name]; ok &&
			state.fallbackInitiated && state.fallbackInitiatedEpoch == fallbackEpoch {
			out = append(out, name)
		}
	}
	return out
}

func (d *Daemon) observeIPsecFallbackLiveness(names []string) {
	d.ipsecFallbackMu.Lock()
	for name, state := range d.ipsecFallbacks {
		if !state.fallbackInitiated {
			continue
		}
		if containsIPsecSAName(names, name) {
			state.fallbackInitiatedSeenLive = true
		} else if state.fallbackInitiatedSeenLive {
			// A successful active-SA read observed the fallback SA disappear.
			// A later SA with the same name may be trap-established instead.
			state.fallbackInitiated = false
			state.fallbackInitiatedEpoch = 0
			state.fallbackInitiatedSeenLive = false
		}
		d.ipsecFallbacks[name] = state
	}
	d.ipsecFallbackMu.Unlock()
}

func (d *Daemon) clearIPsecFallbackInitiated(name string, expectedEpoch uint64) {
	d.ipsecFallbackMu.Lock()
	state, ok := d.ipsecFallbacks[name]
	if ok && state.fallbackInitiated && state.fallbackInitiatedEpoch == expectedEpoch {
		state.fallbackInitiated = false
		state.fallbackInitiatedEpoch = 0
		state.fallbackInitiatedSeenLive = false
		d.ipsecFallbacks[name] = state
	}
	d.ipsecFallbackMu.Unlock()
}

// scheduleOwedIPsecFallbackRetry claims one retry pass before launching it so
// ticker and reconnect nudges coalesce without waiting on swanctl.
func (d *Daemon) scheduleOwedIPsecFallbackRetry() {
	d.ipsecFallbackMu.Lock()
	if d.ipsecFallbackRetryRunning || len(d.ipsecFallbacks) == 0 {
		d.ipsecFallbackMu.Unlock()
		return
	}
	d.ipsecFallbackRetryRunning = true
	d.ipsecFallbackMu.Unlock()
	go func() {
		defer func() {
			d.ipsecFallbackMu.Lock()
			d.ipsecFallbackRetryRunning = false
			d.ipsecFallbackMu.Unlock()
		}()
		d.retryOwedIPsecFallback()
	}()
}

func (d *Daemon) retryOwedIPsecFallback() {
	d.ipsecFallbackMu.Lock()
	pending := make([]string, 0, len(d.ipsecFallbacks))
	hasStates := len(d.ipsecFallbacks) != 0
	for name, state := range d.ipsecFallbacks {
		if state.owed && !state.inFlight {
			pending = append(pending, name)
		}
	}
	d.ipsecFallbackMu.Unlock()
	if !hasStates {
		return
	}

	soleDataRG, rg0Declared := undeclaredRG0FallbackTopology(d.clusterConfig())
	if d.cluster == nil || soleDataRG == 0 || rg0Declared {
		d.clearIPsecFallbackStates()
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	peerNames := ss.PeerIPsecSAs()
	owedNames := pending
	pending = pending[:0]
	for _, name := range owedNames {
		if !containsIPsecSAName(peerNames, name) {
			continue
		}
		d.ipsecFallbackMu.Lock()
		state, ok := d.ipsecFallbacks[name]
		d.ipsecFallbackMu.Unlock()
		if ok && state.owed && !state.inFlight {
			pending = append(pending, name)
		}
	}
	d.clearIPsecFallbackStatesExceptPeerNames(peerNames)
	if len(pending) == 0 {
		return
	}
	_, fallbackOwned, fallbackBlocked := d.ipsecSAsToReinitiateForRGDetails(pending, soleDataRG)
	d.clearOwedIPsecFallbackExceptHeld(pending, fallbackOwned, fallbackBlocked)
	d.reinitiateIPsecSAsForSelection(fallbackOwned, fallbackOwned, fallbackBlocked, soleDataRG)
}

func (d *Daemon) clearIPsecFallbackStatesExceptPeerNames(peerNames []string) {
	d.ipsecFallbackMu.Lock()
	for name, state := range d.ipsecFallbacks {
		// Successful fallback initiation is provenance for demotion cleanup,
		// not retry work, so keep the record while the fallback topology is
		// eligible even if the peer no longer advertises the name.
		if !state.inFlight && !state.fallbackInitiated &&
			!containsIPsecSAName(peerNames, name) {
			delete(d.ipsecFallbacks, name)
		}
	}
	d.ipsecFallbackMu.Unlock()
}
func (d *Daemon) clearIPsecFallbackStates() {
	d.ipsecFallbackMu.Lock()
	for name, state := range d.ipsecFallbacks {
		if !state.inFlight {
			delete(d.ipsecFallbacks, name)
		}
	}
	d.ipsecFallbackMu.Unlock()
}
func (d *Daemon) clearOwedIPsecFallbackExceptHeld(names, owned, blocked []string) {
	d.ipsecFallbackMu.Lock()
	for _, name := range names {
		if containsIPsecSAName(owned, name) || containsIPsecSAName(blocked, name) {
			continue
		}
		state, ok := d.ipsecFallbacks[name]
		if ok && state.owed && !state.inFlight && !state.fallbackInitiated {
			delete(d.ipsecFallbacks, name)
		}
	}
	d.ipsecFallbackMu.Unlock()
}

func containsIPsecSAName(names []string, name string) bool {
	for _, candidate := range names {
		if candidate == name {
			return true
		}
	}
	return false
}

// undeclaredRG0FallbackTopology reports the sole data-RG edge eligible for
// an unanchored RG0 fallback, using facts from one cluster-config snapshot.
func undeclaredRG0FallbackTopology(cc *config.ClusterConfig) (soleDataRG int, rg0Declared bool) {
	if cc == nil {
		return 0, false
	}
	multipleDataRGs := false
	for _, group := range cc.RedundancyGroups {
		if group.ID == 0 {
			rg0Declared = true
			continue
		}
		if soleDataRG != 0 {
			multipleDataRGs = true
			continue
		}
		soleDataRG = group.ID
	}
	if multipleDataRGs {
		return 0, rg0Declared
	}
	return soleDataRG, rg0Declared
}

// syncIPsecSAPeriodic runs on the primary node, periodically syncing active IPsec
// connection names to the secondary via the session sync channel. It advertises
// the current active set every tick when non-empty (heartbeat re-push) and, per
// #4385, advertises the empty set once when the active set drops to zero so the
// standby does not resurrect an administratively-downed tunnel on takeover. A
// peer-connect nudge forces a re-advertise of the current set (empty or not) so
// a reconnected standby converges even if it missed the one-shot empty.
// The same loop retries an unanchored-RG0 name that was held back by a live
// peer RG0 declaration; it is level-triggered so heartbeat pruning or liveness
// expiry need not race a one-shot edge callback.
// Fallback re-initiation is scheduled through a single-flight goroutine, so
// per-name swanctl commands do not block this publisher loop.
func (d *Daemon) syncIPsecSAPeriodic(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	// lastFP tracks the fingerprint of the last set advertised to the standby
	// (empty string = last advertised set was empty / nothing advertised yet).
	// This goroutine is single-instance per comms lifetime (started once in
	// daemon_ha_sync.go and re-created with a fresh commsCtx only on a
	// transport-field change), so the local is safe without a lock.
	var lastFP string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			lastFP = d.advertiseIPsecSAOnce(lastFP, false)
			d.scheduleOwedIPsecFallbackRetry()
		case <-d.ipsecSANudgeCh:
			// A peer sync connection was (re)established: force a re-advertise
			// of the CURRENT set so a standby that missed the one-shot empty
			// during the gap (or retained a stale set across a blip) converges.
			lastFP = d.advertiseIPsecSAOnce(lastFP, true)
			d.scheduleOwedIPsecFallbackRetry()
		}
	}
}

// reinitiateIPsecSAsForRG re-initiates the IPsec connections synced from
// the peer that belong to redundancy group rg AND are owned by this node.
//
// Called from BOTH takeover edges (#9139): applyRG0OwnershipTransition with
// rg=0 and applyRethServicesForRG with rg=rgID. It used to be wired to the
// RG0 edge alone, which never fires on an asymmetric per-RG failover — the
// node taking RG1 was already RG0 primary, so there was no RG0 transition
// and no tunnel came back.
//
// #16710: the pass is scoped to the TRANSITIONING rg, not merely to
// "everything this node currently owns". Before, every edge re-ran the
// same unscoped owned set, so a later edge's #15194 belt
// (--terminate --ike --force on any owned name already live locally)
// tore down the healthy tunnels an earlier edge of the same takeover
// sequence had just raised, whenever the peer's advertised set still
// listed them. Now each edge initiates/belts only names whose whole RG
// set (ipsecConnRedundancyGroups — every candidate must match, the same
// all-candidates rule ipsecSAsForRG uses) equals that rg. On the RG0 edge,
// only names whose current config declares RG0 may run (including unanchored
// names); on a data-RG edge, only that RG's anchored names run, plus the
// #17784 sole-data-edge exception below.
//
// #17784: only when one current cluster-config snapshot has no RG0 and
// exactly one data RG does that RG's edge admit an unanchored
// (single-candidate RG0) name to ownsIPsecConn. The edge ID must equal the
// sole data-RG ID, so an already-queued edge for a removed RG cannot admit
// the same name after a commit. This exception is also fenced by the peer's
// live heartbeat: an RG0 entry means the peer declares the group (and a
// primary entry means it owns it), even if local config-sync has not caught
// up. Liveness expiry makes retained peer-group history cease to be a fence.
// ownsIPsecConn applies the undeclared-RG0 fallback only after those topology
// and peer checks. Limiting admission to one edge avoids offering the name to
// every edge of a multi-data-RG takeover wave, where the #15194 belt could
// re-terminate a just-raised SA. When current config declares RG0, unanchored
// names remain on the RG0 edge. A name spanning several RGs has no single-RG
// initiation edge: its only recovery is strongSwan trap (traffic-triggered)
// or manual re-initiation. The old code belt-terminated it on every edge.

func (d *Daemon) reinitiateIPsecSAsForRG(rg int) {
	d.reinitiateIPsecSAsForRGExcluding(rg, nil)
}

func (d *Daemon) reinitiateIPsecSAsForRGExcluding(rg int, skipVPNs map[string]bool) {
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	names := ss.PeerIPsecSAs()
	if len(skipVPNs) > 0 && len(names) > 0 {
		cfg := d.ipsecAttributionConfig()
		idx := d.cachedIPsecSANameIndex(cfg)
		filtered := make([]string, 0, len(names))
		for _, name := range names {
			vpns := idx.VPNs(name)
			if len(vpns) > 0 {
				allSkipped := true
				for _, v := range vpns {
					if !skipVPNs[v] {
						allSkipped = false
						break
					}
				}
				if allSkipped {
					continue
				}
			}
			filtered = append(filtered, name)
		}
		names = filtered
	}
	d.reinitiateIPsecSAsForNamesForRG(names, rg)
}

func (d *Daemon) reinitiateIPsecSAsForNamesForRG(names []string, rg int) {
	if len(names) == 0 {
		return
	}
	owned, fallbackOwned, fallbackBlocked := d.ipsecSAsToReinitiateForRGDetails(names, rg)
	d.reinitiateIPsecSAsForSelection(owned, fallbackOwned, fallbackBlocked, rg)
}

func (d *Daemon) reinitiateIPsecSAsForSelection(owned, fallbackOwned, fallbackBlocked []string, rg int) {
	d.markIPsecFallbackOwed(fallbackBlocked)
	if len(owned) == 0 {
		return
	}
	// #15194 belt: terminate any STALE LOCAL duplicate before initiating.
	// The demotion sweep should already have removed this node's SAs for
	// the RG it lost, but a terminate that raced or failed leaves one in
	// charon, and charon then refuses the initiate with "not establishing
	// CHILD_SA ... due to existing duplicate" — the failback black hole.
	// Only names present in the LOCAL live set are terminated; a name with
	// no local SA initiates directly. A failed live read skips the belt
	// (initiate proceeds as before) rather than guessing.
	local := map[string]bool{}
	localKnown := false
	if names2, err := d.ipsecLiveNames(); err == nil {
		localKnown = true
		for _, n := range names2 {
			local[n] = true
		}
	} else {
		slog.Warn("cluster: failed to list local IPsec SAs before re-initiation; duplicate belt skipped", "err", err)
	}
	// An owed fallback can be picked up by the periodic retry and by a late
	// copy of the original ownership edge. The claim suppresses a completed
	// attempt for this data-RG epoch even before the local active-SA view
	// catches up; a later fence event or new epoch can reopen the claim.
	runnable := owned[:0]
	for _, name := range owned {
		if containsIPsecSAName(fallbackOwned, name) &&
			!d.claimIPsecFallback(name, rg, local, localKnown) {
			continue
		}
		runnable = append(runnable, name)
	}
	owned = runnable
	if len(owned) == 0 {
		return
	}
	cfg := d.ipsecAttributionConfig()
	idx := d.cachedIPsecSANameIndex(cfg)
	var connByVPN map[string]string
	if cfg != nil {
		connByVPN = ipsec.GatewayConnectionNames(&cfg.Security.IPsec)
	}
	slog.Info("cluster: re-initiating IPsec SAs after failover", "count", len(owned), "rg", rg)
	initiate := d.ipsecInitiate
	for _, name := range owned {
		if target := d.staleLocalIPsecTerminateTarget(cfg, idx, connByVPN, local, name, rg, containsIPsecSAName(fallbackOwned, name)); target != "" {
			if err := d.ipsecTerminate(target); err != nil {
				slog.Warn("cluster: failed to terminate stale local IPsec SA before re-initiation", "name", name, "target", target, "err", err)
			} else {
				delete(local, target)
			}
		}
		err := initiate(name)
		if containsIPsecSAName(fallbackOwned, name) {
			d.finishIPsecFallback(name, err)
		}
		if err != nil {
			slog.Warn("cluster: failed to initiate IPsec SA", "name", name, "err", err)
		} else {
			slog.Info("cluster: IPsec SA initiated", "name", name)
		}
	}
}

// staleLocalIPsecTerminateTarget finds a stale local SA name matching the
// peer-advertised child name for the #15194 duplicate belt: either the child
// name itself or (when a childless CONNECTING/ESTABLISHED IKE SA sits under
// its #15024 gateway connection name, #19272) that gateway connection name,
// verified to belong strictly to this takeover edge's RG scope.
func (d *Daemon) staleLocalIPsecTerminateTarget(
	cfg *config.Config, idx ipsec.SANameIndex, connByVPN map[string]string,
	local map[string]bool, name string, rg int, isFallback bool,
) string {
	if local[name] {
		return name
	}
	if cfg == nil || len(connByVPN) == 0 || len(local) == 0 {
		return ""
	}
	for _, vpnName := range idx.VPNs(name) {
		connName := connByVPN[vpnName]
		if connName == "" || !local[connName] {
			continue
		}
		rgs := ipsecConnRedundancyGroups(cfg, idx, connName)
		if len(rgs) != 1 {
			continue
		}
		if rgs[0] == rg || (isFallback && rgs[0] == 0) {
			if d.ownsIPsecConn(cfg, idx, connName) {
				return connName
			}
		}
	}
	return ""
}

// ipsecSAsToReinitiate filters the peer's advertised set to the connections
// whose external interface belongs to a redundancy group THIS node owns.
//
// #9139: the peer advertises its whole active set, and on a per-RG failover the
// peer may still be ALIVE and still own another RG — initiating its whole set
// would raise a second IKE SA to the same remote from a different local address.
// Trading a missed re-initiation for a duplicate one is not a fix. This also
// tightens the pre-#9139 RG0 path, which initiated everything the peer
// advertised regardless of what this node holds.
//
// Kept as the unscoped (all currently-owned) form for decision-only tests;
// production takeover passes go through ipsecSAsToReinitiateForRG (#16710).
//
// Split from the effect so the DECISION can be driven without swanctl.
func (d *Daemon) ipsecSAsToReinitiate(names []string) []string {
	// #9511: attribute against the generation strongSwan has LOADED, not the
	// promoted config; they differ after a failed IPsec render or reload.
	cfg := d.ipsecAttributionConfig()
	// #9511: one index per active config, not per name or per pass; building it
	// renders every VPN.
	idx := d.cachedIPsecSANameIndex(cfg)
	owned := make([]string, 0, len(names))
	var skipped []string
	for _, name := range names {
		if d.ownsIPsecConn(cfg, idx, name) {
			owned = append(owned, name)
		} else {
			skipped = append(skipped, name)
		}
	}
	if len(skipped) > 0 {
		// Not a warning: on an asymmetric cluster this is the CORRECT outcome
		// and it fires on every partial failover. It is logged because a tunnel
		// that did not come back is the first thing an operator looks for, and
		// "we deliberately did not initiate it, the peer still owns its RG" is
		// the answer they need.
		slog.Info("cluster: skipping peer IPsec SAs whose redundancy group this "+
			"node does not own", "skipped", skipped)
	}
	return owned
}

// ipsecSAsToReinitiateForRG is ipsecSAsToReinitiate additionally scoped to
// one transitioning redundancy group rg (#16710): a name is in scope only
// when EVERY candidate group from ipsecConnRedundancyGroups equals rg
// (the all-candidates rule ipsecSAsForRG uses), with the #17784 exception:
// only the matching sole-data-RG edge admits a single-candidate RG0 name
// when the same current config snapshot has no RG0 and the peer heartbeat
// has no RG0 entry. The existing ownsIPsecConn fallback remains authoritative;
// a multi-RG name is in scope on no edge. Out-of-scope names are neither
// initiated nor belt-terminated by this edge.
func (d *Daemon) ipsecSAsToReinitiateForRG(names []string, rg int) []string {
	owned, _, _ := d.ipsecSAsToReinitiateForRGDetails(names, rg)
	return owned
}

func (d *Daemon) ipsecSAsToReinitiateForRGDetails(names []string, rg int) (owned, fallbackOwned, fallbackBlocked []string) {
	cfg := d.ipsecAttributionConfig()
	idx := d.cachedIPsecSANameIndex(cfg)
	owned = make([]string, 0, len(names))
	var skipped, outOfScope []string
	// Derive RG0 declaration and the sole data-RG identity from ONE current
	// config snapshot. The attribution config above may be an older loaded
	// IPsec generation, and the cluster Manager's local groups are published
	// later in the apply tail.
	soleDataRG, rg0Declared := undeclaredRG0FallbackTopology(d.clusterConfig())
	// PeerGroupPrimary's known bit is presence in a live peer heartbeat,
	// which advertises every configured RG. Retain its primary result
	// explicitly as the ownership fence for an RG0-primary peer.
	peerRG0Primary, peerRG0Known := false, false
	if d.cluster != nil {
		peerRG0Primary, peerRG0Known = d.cluster.PeerGroupPrimary(0)
	}
	for _, name := range names {
		rgs := ipsecConnRedundancyGroups(cfg, idx, name)
		inScope := len(rgs) > 0
		for _, g := range rgs {
			if g != rg {
				inScope = false
				break
			}
		}
		// An undeclared RG0 candidate is not a normal RG0-edge name. It
		// can only enter through the matching sole-data-edge fallback below.
		if !rg0Declared && len(rgs) == 1 && rgs[0] == 0 {
			inScope = false
		}
		fallback := false
		fallbackCandidate := !inScope && d.cluster != nil && !rg0Declared &&
			soleDataRG != 0 && rg == soleDataRG &&
			len(rgs) == 1 && rgs[0] == 0
		if fallbackCandidate {
			if peerRG0Known || peerRG0Primary {
				// Only locally owned names need a retry after the peer fence
				// clears; do not retain someone else's IPsec name.
				if d.ownsIPsecConn(cfg, idx, name) {
					fallbackBlocked = append(fallbackBlocked, name)
				} else {
					skipped = append(skipped, name)
				}
				continue
			}
			// #17784: only the current sole data edge, with no RG0 in
			// the config snapshot or the live peer heartbeat.
			inScope = true
			fallback = true
		}
		if !inScope {
			outOfScope = append(outOfScope, name)
			continue
		}
		if d.ownsIPsecConn(cfg, idx, name) {
			owned = append(owned, name)
			if fallback {
				fallbackOwned = append(fallbackOwned, name)
			}
		} else {
			skipped = append(skipped, name)
		}
	}
	if len(outOfScope) > 0 {
		slog.Debug("cluster: skipping peer IPsec SAs outside this takeover edge's redundancy group",
			"rg", rg, "skipped", outOfScope)
	}
	if len(skipped) > 0 {
		slog.Info("cluster: skipping peer IPsec SAs whose redundancy group this "+
			"node does not own", "skipped", skipped)
	}
	return owned, fallbackOwned, fallbackBlocked
}

// ipsecSAsForRG filters SA names to those whose connection is attributed
// to rg (every candidate group must equal rg — see ownsIPsecConn's
// all-candidates rule). Split from the terminate effect so the selection
// can be driven without swanctl (#15194).
func (d *Daemon) ipsecSAsForRG(names []string, rg int) []string {
	cfg := d.ipsecAttributionConfig()
	idx := d.cachedIPsecSANameIndex(cfg)
	var out []string
	for _, name := range names {
		rgs := ipsecConnRedundancyGroups(cfg, idx, name)
		match := len(rgs) > 0
		for _, g := range rgs {
			if g != rg {
				match = false
				break
			}
		}
		if match {
			out = append(out, name)
		}
	}
	return out
}

// bumpIPsecRGOwnershipEpoch advances the ownership epoch for rg and
// returns the new value (#16820). Called on every promotion and
// demotion edge for the RG (applyRethServicesForRG,
// clearRethServicesForRG, and both arms of
// applyRG0OwnershipTransition). Any demotion sweep captured under an
// older epoch is stale once this runs.
func (d *Daemon) bumpIPsecRGOwnershipEpoch(rg int) uint64 {
	d.ipsecRGEpochMu.Lock()
	defer d.ipsecRGEpochMu.Unlock()
	if d.ipsecRGOwnershipEpochs == nil {
		d.ipsecRGOwnershipEpochs = make(map[int]uint64)
	}
	d.ipsecRGOwnershipEpochs[rg]++
	return d.ipsecRGOwnershipEpochs[rg]
}

// ipsecRGOwnershipEpoch returns the current ownership epoch for rg
// (0 if no edge has been recorded for it).
func (d *Daemon) ipsecRGOwnershipEpoch(rg int) uint64 {
	d.ipsecRGEpochMu.Lock()
	defer d.ipsecRGEpochMu.Unlock()
	return d.ipsecRGOwnershipEpochs[rg]
}

// terminateDemotedRGIPsecSAs terminates this node's live IKE SAs attributed
// to rg, which this node has just lost (#15194). It reads the live set
// rather than the peer-advertised set: the SAs to kill are LOCAL, and a
// node with SA sync off still holds them. A failed live-SA read terminates
// nothing — guessing connection names could tear down a tunnel another RG
// still owns. Individual terminate failures are logged, not latched: the
// takeover belt in reinitiateIPsecSAsForRG retries the same name before
// initiating (only on an edge for that name's RG, #16710), and the next
// demotion edge re-reads the live set.
//
// #18426: on the sole data-RG demotion when RG0 is undeclared, also sweep
// live names successfully initiated through the #17784 fallback during the
// immediately preceding RG tenure. This provenance has its own initiation
// epoch (distinct from retry ownership), expires after a successful terminate
// or an active-SA read observes the name disappear, and is admitted only when
// current config still attributes every candidate to RG0. Arbitrary live
// unanchored names and names reattributed by config edits remain excluded.
//
// #16820: the sweep is launched as a fire-and-forget goroutine and can
// still be running (the live-SA read and each per-SA terminate shell
// out, so the window grows with SA count) when the same RG fails back
// and this node becomes primary again. Without a re-check, the sweep
// would then force-terminate the SA reinitiateIPsecSAsForRG (or the
// remote peer, via the VIP) just re-established — recreating the
// #15194 failback black hole on the owning node. The caller captures
// the RG ownership epoch at demotion; the sweep re-checks that the
// epoch is unchanged AND that this node is still not primary for rg.
// Either changing aborts the remainder of the sweep. When d.cluster is
// nil (non-clustered test Daemons that drive this function directly)
// only the epoch check applies, so existing direct-call cells keep
// their behaviour.
//
// #17858: the boundary re-check above is necessary but not sufficient.
// ipsecTerminate → TerminateConnection performs ANOTHER blocking
// `swanctl --list-sas` (resolving the gateway-named IKE connection)
// before the terminate exec, so a sweep that passed the boundary check
// and stalled in that inner read survives a COMPLETE failback — epoch
// bump, takeover belt, initiate — and its terminate then lands on the
// replacement SA, which carries the same IKE name; the final operation
// becomes terminate, not initiate. The same ownership predicate is
// therefore evaluated at BOTH decision points: at the loop boundary and
// INSIDE the terminate, via ipsecTerminateGuarded →
// TerminateConnectionGuarded, which runs it after the inner read,
// immediately before the exec, under the manager mutex that
// InitiateConnection also holds. See that method for the ordering
// argument that makes the stale-after-initiate terminate impossible.
func (d *Daemon) terminateDemotedRGIPsecSAs(rg int, epoch uint64) {
	if d.ipsec == nil && d.ipsecTerminateFn == nil {
		return
	}
	names, err := d.ipsecLiveNames()
	if err != nil {
		slog.Warn("cluster: failed to list IPsec SAs on RG demotion; stale SAs may survive until failback belt",
			"rg", rg, "err", err)
		return
	}
	stillDemoted := func() bool {
		return d.ipsecRGOwnershipEpoch(rg) == epoch &&
			!(d.cluster != nil && d.cluster.IsLocalPrimary(rg))
	}
	terminate := d.ipsecSAsForRG(names, rg)
	if rg != 0 {
		// #18426: admit fallback-initiated unanchored SAs orphaned by the
		// absence of an RG0 demotion edge. Bounded to names actually
		// initiated via the fallback; an unanchored name that is merely
		// live (e.g. trap-initiated) is never swept here.
		soleDataRG, rg0Declared := undeclaredRG0FallbackTopology(d.clusterConfig())
		if !rg0Declared && soleDataRG == rg {
			fallbackNames := d.fallbackInitiatedIPsecSAs(names, epoch)
			// Require the current config to still attribute every candidate to
			// RG0; changed or ambiguous names are not fallback sweep targets.
			fallbackNames = d.ipsecSAsForRG(fallbackNames, 0)
			for _, name := range fallbackNames {
				if !containsIPsecSAName(terminate, name) {
					terminate = append(terminate, name)
				}
			}
		}
	}
	for _, name := range terminate {
		if !stillDemoted() {
			slog.Info("cluster: aborting demoted RG IPsec terminate sweep; RG ownership changed during sweep",
				"rg", rg, "name", name)
			return
		}
		aborted, err := d.ipsecTerminateGuarded(name, stillDemoted)
		if aborted {
			slog.Info("cluster: aborting demoted RG IPsec terminate sweep; RG ownership changed during terminate",
				"rg", rg, "name", name)
			return
		}
		if err != nil {
			slog.Warn("cluster: failed to terminate demoted RG IPsec SA", "rg", rg, "name", name, "err", err)
		} else {
			if epoch > 0 {
				d.clearIPsecFallbackInitiated(name, epoch-1)
			}
		}
	}
}

// ipsecActiveNames is the swanctl active-SA read, behind a test seam.
//
// #9139: it is the FIRST thing advertiseIPsecSAOnce touches after the gate, so
// observing whether it was called is how a cell can tell that the gate actually
// ran. Measured: severing the gate's CALL SITE — leaving the gate function
// itself perfectly correct and fully unit-tested — SURVIVED the suite. Binding
// a helper is not binding the wiring that calls it, and this seam is what makes
// the difference falsifiable.
// Successful snapshots also expire fallback provenance after an SA was seen
// live and then disappears, so a later same-name trap SA cannot inherit it.
func (d *Daemon) ipsecActiveNames() ([]string, error) {
	var (
		names []string
		err   error
	)
	if fn := d.ipsecActiveNamesFn; fn != nil {
		names, err = fn()
	} else if d.ipsec != nil {
		names, err = d.ipsec.ActiveConnectionNames()
	}
	if err == nil {
		d.observeIPsecFallbackLiveness(names)
	}
	return names, err
}

// ipsecLiveNames lists all live SA names (including childless CONNECTING IKE
// SAs, #19272) for demotion sweeps and the #15194 takeover duplicate belt.
// Falls back to ipsecActiveNamesFn in tests so existing test doubles drive both
// advertisement and teardown/belt paths identically.
func (d *Daemon) ipsecLiveNames() ([]string, error) {
	var (
		names []string
		err   error
	)
	if fn := d.ipsecActiveNamesFn; fn != nil {
		names, err = fn()
	} else if d.ipsec != nil {
		names, err = d.ipsec.LiveConnectionNames()
	}
	if err == nil {
		d.observeIPsecFallbackLiveness(names)
	}
	return names, err
}

// ipsecInitiate is the swanctl call, behind a test seam.
//
// #9139 added it because BOTH halves of that fix are wiring — an advertise gate
// and a per-RG re-initiate CALL SITE — and neither was drivable: d.ipsec is a
// concrete *ipsec.Manager whose InitiateConnection shells out. Measured, the
// three mutations that matter (revert the gate, delete the per-RG leg, drop the
// scoping) all SURVIVED a suite that tested only the filter function. A seam
// that makes the call site observable is the difference between guarding the
// fix and guarding a helper the fix happens to call.
func (d *Daemon) ipsecInitiate(name string) error {
	if fn := d.ipsecInitiateFn; fn != nil {
		return fn(name)
	}
	return d.ipsec.InitiateConnection(name)
}

// ipsecTerminate is the swanctl terminate call, behind a test seam (#15194).
func (d *Daemon) ipsecTerminate(name string) error {
	if fn := d.ipsecTerminateFn; fn != nil {
		return fn(name)
	}
	if d.ipsec == nil {
		return nil
	}
	return d.ipsec.TerminateConnection(name)
}

// ipsecTerminateGuarded is the demotion sweep's terminate (#17858): the
// ownership guard travels INSIDE the effect and is evaluated by
// TerminateConnectionGuarded after the terminate path's own live-SA read,
// immediately before the swanctl exec — checking here, at the wrapper
// boundary, is exactly the #16820 shape that a blocking inner read
// invalidates. The takeover belt keeps plain ipsecTerminate: it runs on
// the PROMOTION side (post-bump, node primary), where this guard would
// always decline and break the belt. Through the ipsecTerminateFn seam —
// which replaces the whole effect, inner read included — the guard runs
// directly before the seam, the closest equivalent the seam offers.
func (d *Daemon) ipsecTerminateGuarded(name string, guard func() bool) (aborted bool, err error) {
	if fn := d.ipsecTerminateFn; fn != nil {
		if guard != nil && !guard() {
			return true, nil
		}
		return false, fn(name)
	}
	if d.ipsec == nil {
		return false, nil
	}
	return d.ipsec.TerminateConnectionGuarded(name, guard)
}

// desiredStandaloneDHCPConfig returns the DHCP server config the STANDALONE
// (non-cluster) Kea applier should install: the committed stanza with RETH
// logical interface names resolved to their physical member Linux names, in a
// COPY. It is the sibling of desiredClusterDHCPConfigWithMasters, which does
// the same for the clustered path using its single mastership snapshot and
// additionally filters the groups to the RGs this node masters.
//
// It exists as a named function for the reason #9141 exists: the standalone
// site used to inline `resolveDHCPRethInterfaces(&cfg.System.DHCPServer, cfg)`,
// which handed the resolver the shared active config by pointer. Naming the
// derivation gives it a seam a cell can drive, and makes the standalone and
// cluster paths symmetric — both now RETURN a desired config rather than
// editing one in place.
func desiredStandaloneDHCPConfig(cfg *config.Config) config.DHCPServerConfig {
	if cfg == nil {
		return config.DHCPServerConfig{}
	}
	resolved := resolveDHCPRethInterfaces(cfg.System.DHCPServer, cfg)
	// #15206 belt: drop resolved names no declared interface produces
	// before Kea sees them (Kea refuses the whole family file). Runs on
	// the resolved COPY; the shared active config is never written.
	warn := func(msg string, args ...any) { slog.Warn(msg, args...) }
	if filtered, changed := dhcpserver.FilterKeaInterfaces15206(&resolved, cfg, "4", warn); changed {
		resolved = *filtered
	}
	if filtered, changed := dhcpserver.FilterKeaInterfaces15206(&resolved, cfg, "6", warn); changed {
		resolved = *filtered
	}
	return resolved
}

// resolveDHCPRethInterfaces RETURNS a copy of dhcpCfg whose DHCP server group
// interfaces are translated from Junos logical names to the kernel devices Kea
// must bind. It never writes through cfg.
//
// #9407: the translation used to be LinuxIfName(ResolveReth(ref)) — the slash
// rewrite and the RETH member map, and nothing else. That is TWO arms short of
// the canonical resolver, and both gaps produced a name Kea cannot bind:
//
//	reth1.0             -> "ge-0-0-1.0"    a dangling unit suffix; not a device
//	reth1.80 (vlan 180) -> "ge-0-0-1.80"   the UNIT number, not the VLAN device
//
// Only the CLUSTER path papered over the first, with stripUntaggedUnitSuffix
// (#4647), so the STANDALONE builder named a phantom device on identical
// config — different behaviour by topology. Nothing covered the second on
// either topology; it is the #5107 class RA already fixed.
//
// The vlan-id gap did more than misname a device: it silently defeated the
// master-RG filter compares the group's resolved
// interface against rethInterfacesMatchingRG, which ALREADY derives
// `<member>.<vlan-id>` — so a tagged group resolved to `<member>.<unit>`
// matched neither masterIfaces nor rgScoped, and the filter's "not RG-scoped
// implies node-local, always keep" arm kept it on a node that masters nothing.
// Measured before this change, with no RG mastered:
//
//	group reth1.80 -> kept as "ge-0-0-1.80"   (should have been dropped)
//
// Config.ResolveKernelIfName is that canonical resolver, and it is the same one
// rethInterfacesMatchingRG's arms reproduce — so the two sides of the filter
// comparison now derive their names the same way instead of being asserted to
// agree (#8994's doctrine).
//
// #9141: it used to take a *config.DHCPServerConfig and rewrite
// `group.Interfaces[i]` IN PLACE. Every caller looked safe — two of them did
// `dhcpCfg := cfg.System.DHCPServer` first — but that is a SHALLOW struct copy:
// DHCPLocalServer is a pointer, Groups is a map of pointers, and Interfaces is a
// slice, so all three are shared with the daemon's live active config and the
// rewrite landed on it. (The third caller, applyRoutingAndServices in
// daemon_apply_routing.go, passed &cfg.System.DHCPServer with no copy at all.)
//
// Measured harm — the shared config is mutated and an ATTRIBUTION one subsystem
// over flips:
//
//	BEFORE: Groups[g1].Interfaces = [reth1.0]   rgForInterfaces = 1
//	AFTER : Groups[g1].Interfaces = [ge-0-0-1.0] rgForInterfaces = 0
//
// rgForInterfaces (daemon_ddns.go) looks the group's member up in
// cfg.Interfaces.Interfaces, which is keyed by JUNOS names (`reth1`). After the
// rewrite the base name is `ge-0-0-1`, which misses, so the pool is scored RG 0
// = "not HA-owned". buildLeaseSubnetRGMap then reports no RG-owned pool at all,
// ddnsReconcileOptions sees anyRGOwnedPool false, and the unattributable-lease
// branch flips from FAIL-CLOSED to admit — the #2664 per-lease double-write /
// stale-memfile guard is disarmed. It is ORDER-DEPENDENT: the guard behaves
// differently before and after the first apply in a process lifetime, and is
// repaired only by a daemon restart (which recompiles the config from text).
//
// The peer is NOT affected: config sync ships TEXT (ShowActive -> the ConfigTree
// AST), not the compiled struct, so each node recompiles from its own copy.
//
// The copy is deliberately SHALLOW past the fields that are written: the
// family-level scalars ride along on the struct copy, the group's Pools slice is
// shared because nothing here writes it, and only the Interfaces slices — the
// only thing this function rewrites — are freshly allocated.
func resolveDHCPRethInterfaces(dhcpCfg config.DHCPServerConfig, cfg *config.Config) config.DHCPServerConfig {
	var tunMap map[string]string
	tunMapReady := false
	tunnelNameMap := func() map[string]string {
		if !tunMapReady {
			tunMap = dhcpTunnelNameMapFn(cfg)
			tunMapReady = true
		}
		return tunMap
	}

	resolve := func(src *config.DHCPLocalServerConfig) *config.DHCPLocalServerConfig {
		if src == nil {
			return nil
		}
		out := *src
		if src.Groups == nil {
			return &out
		}
		groups := make(map[string]*config.DHCPServerGroup, len(src.Groups))
		for name, group := range src.Groups {
			if group == nil {
				groups[name] = nil
				continue
			}
			cp := *group
			if group.Interfaces != nil {
				ifaces := make([]string, len(group.Interfaces))
				if len(group.Interfaces) > 0 {
					tunMap := tunnelNameMap()
					for i, iface := range group.Interfaces {
						ifaces[i] = cfg.ResolveKernelIfNameWith(iface, tunMap)
					}
				}
				cp.Interfaces = ifaces
			}
			groups[name] = &cp
		}
		out.Groups = groups
		return &out
	}
	out := dhcpCfg
	out.DHCPLocalServer = resolve(dhcpCfg.DHCPLocalServer)
	out.DHCPv6LocalServer = resolve(dhcpCfg.DHCPv6LocalServer)
	return out
}
