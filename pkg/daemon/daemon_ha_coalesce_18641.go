package daemon

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/vrrp"
)

// dispatchClusterEvents processes one or more cluster events drained from
// d.cluster.Events() (#18641).
//
// Single-event bursts go straight to dispatchClusterEvent with zero overhead.
// Multi-event bursts (such as peer-loss takeover or batch failback promoting
// RG0, RG1, RG2 in one election pass) coalesce maximal contiguous runs of
// distinct-RG promotions into handleClusterPromotionBatch so:
//   - #16270 republishConnectedRGSync runs once for the whole burst;
//   - dataplane activation runs as ONE batched SetRGsActive / update_ha_state
//     IPC instead of N serial RPCs + N serial helper prewarm/republish scans;
//   - direct-mode VIPs and GARP/NA bursts are installed for every promoted RG
//     before any RG's synchronous Kea/RA/IPsec service reconciliation runs.
//
// Ordering invariants:
//   - Demotions, non-primary transitions, and DualActiveWin events flush any
//     accumulated promotion run before dispatching via dispatchClusterEvent,
//     so demotion fencing/drain never reorders across a promotion.
//   - A duplicate GroupID within a promotion run flushes first so a single
//     batch never carries two transitions for the same RG.
func (d *Daemon) dispatchClusterEvents(ctx context.Context, events []cluster.ClusterEvent, vrrpTimer *time.Timer) *time.Timer {
	if len(events) == 0 {
		return vrrpTimer
	}
	if len(events) == 1 {
		return d.dispatchClusterEvent(ctx, events[0], vrrpTimer)
	}

	var run []cluster.ClusterEvent
	seenRG := make(map[int]struct{}, len(events))
	flushRun := func() {
		if len(run) == 0 {
			return
		}
		if len(run) == 1 {
			vrrpTimer = d.dispatchClusterEvent(ctx, run[0], vrrpTimer)
		} else {
			vrrpTimer = d.handleClusterPromotionBatch(ctx, run, vrrpTimer)
		}
		run = run[:0]
		clear(seenRG)
	}

	for _, ev := range events {
		isBatchablePromotion := ev.NewState == cluster.StatePrimary && !ev.DualActiveWin
		if !isBatchablePromotion {
			flushRun()
			vrrpTimer = d.dispatchClusterEvent(ctx, ev, vrrpTimer)
			continue
		}
		if _, dup := seenRG[ev.GroupID]; dup {
			flushRun()
		}
		seenRG[ev.GroupID] = struct{}{}
		run = append(run, ev)
	}
	flushRun()
	return vrrpTimer
}

type promotedRGItem18641 struct {
	ev                   cluster.ClusterEvent
	s                    *rgStateMachine
	tr                   rgTransition
	clusterOwnershipEdge bool
}

type directVIPServiceTail18641 struct {
	rgID      int
	fastEpoch uint64
}

func (d *Daemon) handleClusterPromotionBatch(ctx context.Context, events []cluster.ClusterEvent, vrrpTimer *time.Timer) *time.Timer {
	noRethVRRP := d.isNoRethVRRP()

	// Sample sync-hold ONCE and refresh every RG's sync-hold mirror uniformly
	// before feeding state-machine inputs (#15258, #16692), so a concurrent
	// ReleaseSyncHold cannot split the batch across held/released states.
	held := d.vrrpMgr != nil && d.vrrpMgr.InSyncHold()
	mirrors := make([]rgTransition, len(events))
	for i, ev := range events {
		s := d.getOrCreateRGState(ev.GroupID)
		mirrors[i] = s.SetSyncHold(held)
	}

	// #14406: sync-hold backstop for queued promotion events.
	if !noRethVRRP && held {
		for _, ev := range events {
			slog.Info("cluster: sync-hold active, suppressing RG promotion until bulk sync",
				"rg", ev.GroupID)
		}
		return vrrpTimer
	}

	items := make([]promotedRGItem18641, len(events))
	var activateIdx []int
	var deactivateIdx []int
	hasDP := d.dataplane() != nil
	anyOwnershipEdge := false

	for i, ev := range events {
		d.setLocalFailoverCommitReady(ev.GroupID, false)
		s := d.getOrCreateRGState(ev.GroupID)
		tr := mergeSyncHoldTransition(s.SetCluster(true), mirrors[i])
		clusterOwnershipEdge := ev.OldState != ev.NewState &&
			(ev.OldState == cluster.StatePrimary || ev.NewState == cluster.StatePrimary)
		if clusterOwnershipEdge {
			anyOwnershipEdge = true
			d.recordSNMPRethRGTransition(ev.GroupID, true)
		}
		items[i] = promotedRGItem18641{
			ev:                   ev,
			s:                    s,
			tr:                   tr,
			clusterOwnershipEdge: clusterOwnershipEdge,
		}
		if tr.Changed && hasDP {
			if cur, _ := s.CurrentDesired(); cur {
				activateIdx = append(activateIdx, i)
			} else {
				deactivateIdx = append(deactivateIdx, i)
			}
		}
	}

	// #16270 + #18641: republish connected-RG prefixes ONCE synchronously
	// before activating all promoted RGs in a single batched helper IPC.
	if len(activateIdx) > 0 {
		republishStarted := time.Now()
		republishReady := d.republishConnectedRGSync(ctx, "cluster-state")
		republishTook := time.Since(republishStarted)
		if !republishReady {
			for _, idx := range activateIdx {
				slog.Warn("cluster: connected-route republish failed; skipping rg_active activation until a republish converges",
					"rg", items[idx].ev.GroupID)
			}
		} else {
			rgIDs := make([]int, len(activateIdx))
			for i, idx := range activateIdx {
				rgIDs[i] = items[idx].ev.GroupID
			}
			setStarted := time.Now()
			errs, ok := d.setRGsActiveBatch(ctx, rgIDs, true)
			setTook := time.Since(setStarted)
			if ok {
				for i, idx := range activateIdx {
					item := items[idx]
					err := errs[i]
					slog.Info("cluster: rg_active write returned",
						"rg", item.ev.GroupID, "active", true, "ok", err == nil,
						"republish_ms", float64(republishTook.Microseconds())/1000,
						"set_rg_active_ms", float64(setTook.Microseconds())/1000,
						"batch_size", len(rgIDs))
					if err != nil {
						slog.Warn("failed to update rg_active from cluster event",
							"rg", item.ev.GroupID, "active", true, "err", err)
					} else {
						recordRGActiveAppliedIfCurrentOrStable(item.s, item.tr, true)
					}
				}
			}
		}
	}

	// Rare edge case: a concurrent VRRP goroutine flipped desired to false
	// between SetCluster(true) and CurrentDesired(). Drive those individually
	// so activations and deactivations never mix in one batch.
	for _, idx := range deactivateIdx {
		item := items[idx]
		setStarted := time.Now()
		errs, ok := d.setRGsActiveBatch(ctx, []int{item.ev.GroupID}, false)
		if !ok {
			continue
		}
		err := errs[0]
		slog.Info("cluster: rg_active write returned",
			"rg", item.ev.GroupID, "active", false, "ok", err == nil,
			"republish_ms", 0.0,
			"set_rg_active_ms", float64(time.Since(setStarted).Microseconds())/1000)
		if err != nil {
			slog.Warn("failed to update rg_active from cluster event",
				"rg", item.ev.GroupID, "active", false, "err", err)
		} else {
			recordRGActiveAppliedIfCurrentOrStable(item.s, item.tr, false)
		}
	}

	kernelHeld := d.cluster != nil && d.cluster.KernelUpgradeHeld()
	for _, item := range items {
		if shouldRemoveBlackholesOnClusterPrimary(item.s) {
			d.removeBlackholeRoutes(item.ev.GroupID)
		}
		if !noRethVRRP && !kernelHeld {
			if d.vrrpMgr != nil {
				d.vrrpMgr.UpdateRGPriority(item.ev.GroupID, 200)
				if item.ev.OldState == cluster.StateSecondary {
					d.vrrpMgr.ForceRGMaster(item.ev.GroupID)
				}
			}
		}
	}

	// Direct mode (no-reth-vrrp): install VIPs, stable link-locals, FRR
	// fast-installs, and GARP/NA bursts for ALL promoted RGs first, then
	// spawn one neighbor-probe pair and one fabric refresh, and finally run
	// per-RG synchronous Kea/RA/IPsec service reconciliation gated on each
	// RG's #19268 promotion epoch.
	if noRethVRRP {
		var serviceTails []directVIPServiceTail18641
		var probeCfg *config.Config
		for _, item := range items {
			pendingSvc, fastEpoch, cfg := d.reconcileDirectVIPOwnershipFast(item.ev.GroupID, "cluster-primary")
			if cfg != nil && probeCfg == nil {
				probeCfg = cfg
			}
			if pendingSvc {
				serviceTails = append(serviceTails, directVIPServiceTail18641{
					rgID:      item.ev.GroupID,
					fastEpoch: fastEpoch,
				})
			}
		}
		if probeCfg != nil {
			go d.forceProbeNeighbors(probeCfg)
			go d.resolveNeighbors(probeCfg)
		}
		d.RefreshFabricFwd()
		// #2239 Q3 / #10895 / #16854: all promoted RGs already flipped
		// SetCluster(true), so run DHCP-owning RGs' service tails BEFORE
		// DHCP-less RGs; otherwise a DHCP-less RG would enqueue the shared
		// DHCP config with preApply==nil before the DHCP RG pre-seeds the
		// memfile.
		tailRGs := make([]int, len(serviceTails))
		for i, tail := range serviceTails {
			tailRGs[i] = tail.rgID
		}
		for _, idx := range d.orderBatchIndicesDHCPFirst(tailRGs) {
			tail := serviceTails[idx]
			if !d.directVIPShuttingDown.Load() && d.directVIPEpoch19050(tail.rgID) == tail.fastEpoch {
				d.applyRethServicesForRGWithEpoch(tail.rgID, tail.fastEpoch)
			}
		}
	}

	itemRGs := make([]int, len(items))
	for i, item := range items {
		itemRGs[i] = item.ev.GroupID
	}
	serviceOrder := d.orderBatchIndicesDHCPFirst(itemRGs)
	if !noRethVRRP {
		for _, idx := range serviceOrder {
			item := items[idx]
			d.driveRethServicesEdge(item.ev.GroupID, item.tr, noRethVRRP)
		}
	}

	for _, item := range items {
		rgID := item.ev.GroupID
		if noRethVRRP && d.cluster != nil && d.cluster.IsLocalPrimary(rgID) && (d.dataplane() == nil || !item.s.NeedsApply()) {
			d.setLocalFailoverCommitReady(rgID, true)
		}
		if d.legacyNoRethVRRPCommitReady(rgID, item.s, noRethVRRP) {
			d.setLocalFailoverCommitReady(rgID, true)
		}
		d.convergeLegacyNonVIPAnnounce(rgID)
		if !noRethVRRP && item.s.IsStrictVIPOwnership() {
			d.vrrpMgr.SetGARPSuppression(rgID, false)
		}
	}

	if !noRethVRRP {
		vrrpTimer = d.rearmClusterVRRPTimer(vrrpTimer)
	}

	for _, item := range items {
		if item.ev.GroupID == 0 {
			d.applyRG0OwnershipTransition(item.ev.NewState, item.ev.OldState == cluster.StatePrimary)
		}
	}
	if anyOwnershipEdge {
		// #18621, #20344: match handleClusterEvent's RG-transition immediate
		// RETH-neighbor push contract once per coalesced promotion batch.
		d.nudgeRethNeighborSyncImmediate()
		if ss := d.getSessionSync(); ss != nil {
			ss.NotifyPrimaryPromotion()
		}
		d.scheduleFRRHAReconcile("cluster-state")
		d.scheduleConnectedRGRepublish("cluster-state")
		d.scheduleIPMonGating("cluster-state")
	}
	return vrrpTimer
}

// orderBatchIndicesDHCPFirst returns indices into rgIDs ordered so every RG
// requiring DHCP takeover pre-seeding (dhcpTakeoverWorkNeeded == true) runs
// before DHCP-less RGs, preserving ascending RG order within each partition
// (#2239 Q3, #10895, #16854, #18641).
func (d *Daemon) orderBatchIndicesDHCPFirst(rgIDs []int) []int {
	idx := make([]int, len(rgIDs))
	for i := range rgIDs {
		idx[i] = i
	}
	if len(rgIDs) <= 1 || d.store == nil {
		return idx
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return idx
	}
	masters := d.snapshotRethMasterState()
	needsDHCP := make([]bool, len(rgIDs))
	anyDHCP := false
	for i, rgID := range rgIDs {
		if dhcpTakeoverWorkNeeded(cfg, rgID, masters) {
			needsDHCP[i] = true
			anyDHCP = true
		}
	}
	if !anyDHCP {
		return idx
	}
	sort.SliceStable(idx, func(a, b int) bool {
		ia, ib := idx[a], idx[b]
		if needsDHCP[ia] != needsDHCP[ib] {
			return needsDHCP[ia]
		}
		return rgIDs[ia] < rgIDs[ib]
	})
	return idx
}

func (d *Daemon) rearmClusterVRRPTimer(vrrpTimer *time.Timer) *time.Timer {
	if vrrpTimer != nil {
		vrrpTimer.Stop()
	}
	// #5250 (A7-b1 F4): the debounce closure CAPTURES the managers it uses
	// and checks the stop signal before touching them. It used to read
	// d.store / d.cluster / d.vrrpMgr through the receiver at FIRE time,
	// 500ms after arming, and the only thing stopping it is
	// watchClusterEvents' deferred vrrpTimer.Stop() — which for an AfterFunc
	// timer does not wait for a body that has already begun. So the
	// last-armed update could run during or after the shutdown that stopped
	// it, re-reading fields the teardown was tearing down.
	//
	// The stop signal is d.applyCancelCtx(), NOT this function's ctx: the
	// watcher runs as watchClusterEvents(d.daemonCtx) and daemonCtx is
	// context.Background() in production (see its field comment), so gating
	// on ctx would be a branch that can never be taken. The channel is read
	// on the watcher goroutine at ARM time so the field read cannot race
	// the timer.
	stopCh := d.applyCancelCtx().Done()
	clusterRef, storeRef, vrrpRef := d.cluster, d.store, d.vrrpMgr
	return time.AfterFunc(500*time.Millisecond, func() {
		select {
		case <-stopCh:
			return
		default:
		}
		if clusterRef == nil || storeRef == nil || vrrpRef == nil {
			return
		}
		if cfg := storeRef.ActiveConfig(); cfg != nil {
			localPri := clusterRef.LocalPriorities()
			var all []*vrrp.Instance
			all = append(all, vrrp.CollectInstances(cfg)...)
			all = append(all, vrrp.CollectRethInstances(cfg, localPri)...)
			if err := vrrpRef.UpdateInstances(all); err != nil {
				slog.Warn("cluster: failed to update VRRP instances", "err", err)
			}
		}
	})
}
