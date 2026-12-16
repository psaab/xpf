package daemon

import (
	"context"
	"log/slog"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/routing"
)

// #7437: drive a helper-FIB refresh from kernel route events.
//
// THE GAP THIS CLOSES. #7409's ImportLearnedRoutes makes the helper FIB agree
// with the kernel FIB, but the snapshot was only republished on an operator
// commit or an ip-monitoring actuation. A route the kernel learned in between
// stayed absent from the helper FIB, so traffic for it resolved NoRoute and
// took the unadjudicated reinject #7409 exists to stop — forwarded by the
// kernel with no zone policy, session, NAT or screen. The window is bounded by
// "time to the next commit", which on a quiet box with a flapping BGP peer is
// unbounded in practice.
//
// IT MUST NOT PUSH PER EVENT, and that constraint shapes everything here.
// Every publish is a full snapshot replace over a control socket whose
// deadline scales with payload size, and CLAUDE.md's rule is explicit that a
// new caller above 1/s starves session installs during bulk sync. Under BGP
// churn a per-event push is a control-plane brownout, and the failure mode is
// not a visible error. So events only ever MARK; the bounded actuation is
// pkg/coalesce's, whose rate bound is asserted there against an injected clock.
//
// STALE-ABSENT IS THE EXPOSURE. A route the kernel withdrew but the helper
// still holds is self-healing — the helper forwards, gets MissingNeighbor, and
// reinjects, and that arm enforces zone policy (#4024). Both cases mark
// identically here rather than being distinguished, precisely so handling the
// benign one cannot complicate the one that matters.
//
// NOT ADDRESSED HERE: the per-publish snapshot SIZE. This changes how often
// a full snapshot replace happens, not how big one is, and a box holding a
// full BGP table would push hundreds of thousands of entries every time.
// That ceiling needs a measurement nobody has taken and is tracked as #8355;
// the listener's correctness does not depend on its value.

// routeRefreshDebounce / routeRefreshThrottle mirror pkg/ipmon's values, which
// are the in-tree precedent for coalescing an expensive republish rather than
// an independent choice.
const (
	routeRefreshDebounce = coalesce.DefaultDebounce
	routeRefreshThrottle = coalesce.DefaultThrottle
)

// routeEventWarrantsRefresh reports whether a kernel route event should mark
// the helper FIB dirty.
//
// The imported-table set is NOT re-derived here: it comes from
// routing.LearnedRouteTableIDs, the same function buildRouteSnapshots feeds to
// the importer. A second copy of "which tables do we import" is a rule that
// can disagree with the importer, and a listener that marks for a table the
// importer ignores burns publishes for nothing while one that skips a table
// the importer reads leaves exactly the window this issue is about.
func routeEventWarrantsRefresh(tableID int, importedTableIDs []int) bool {
	for _, id := range importedTableIDs {
		if id == tableID {
			return true
		}
	}
	return false
}

// markRouteListenerImmediately preserves keepalive liveness changes even if a
// transition races listener startup.
func (d *Daemon) markRouteListenerImmediately() {
	d.routeListenerCarveoutDirty.Store(true)
	if loop := d.routeListenerLoop.Load(); loop != nil {
		loop.MarkImmediately()
		return
	}
	d.routeListenerPending.Store(true)
	if loop := d.routeListenerLoop.Load(); loop != nil && d.routeListenerPending.Swap(false) {
		loop.MarkImmediately()
	}
}

func (d *Daemon) setRouteListenerLoop(loop *coalesce.Loop) {
	d.routeListenerLoop.Store(loop)
	if d.routeListenerPending.Swap(false) {
		loop.MarkImmediately()
	}
}

// routeListener subscribes to kernel route events and marks the coalescer.
// The lifecycle runs through nlWatch (#17064): OnGap is the #9010 catch-up
// (a live subscription with ListExisting:false replays nothing, so the
// re-establishment itself is a refresh edge — including the first), and
// OnReceiveError is the #8915 mark (an overflow drops the only refresh
// edge; the callback also increments RouteListenerErrors).
func (d *Daemon) routeListener(ctx context.Context, loop *coalesce.Loop) {
	loop.SetTimings(routeRefreshDebounce, routeRefreshThrottle)
	d.setRouteListenerLoop(loop)
	// #17226: derive the loop's actuation context from the daemon run
	// ctx, so cancelling it aborts an actuation parked on applySem
	// immediately instead of holding this goroutine (and shutdown's
	// wg.Wait) for the 30s actuate timeout past TimeoutStopSec=20.
	loop.StartWithContext(ctx)
	defer loop.Stop()

	nlWatch[netlink.RouteUpdate]{
		Name: "route",
		Buf:  256,
		OnGap: func() {
			d.routeListenerCatchUp(loop)
		},
		OnReceiveError: d.routeListenerErrorCallback(loop),
		OnEvent: func(upd netlink.RouteUpdate) {
			if upd.Type == unix.RTM_DELROUTE && int(upd.Route.Protocol) == routing.RTProtoEphemeral {
				if d.routing != nil {
					if rib := d.routing.EphemeralRIB(); rib != nil {
						rib.HandleKernelRouteDelete(upd.Route)
					}
				}
			}
			if !routeEventWarrantsRefresh(upd.Route.Table, d.importedRouteTableIDs()) {
				return
			}
			if !d.routeListenerCarveoutDirty.Load() && d.routeUpdateAffectsCarveouts(upd) {
				d.routeListenerCarveoutDirty.Store(true)
			}
			// MARK only. The publish is the coalescer's decision, never this
			// goroutine's — see the per-event note above.
			d.routeListenerMarks.Add(1)
			loop.Mark()
		},
	}.Run(ctx)
}

// routeUpdateAffectsCarveouts reports whether a kernel route update can add,
// change, or withdraw a next-table main-table carve-out under the active
// config (#19426). Non-main tables, nil/default destinations, zero-leak
// configs, and prefixes outside every admitted leak prefix return false; table
// and destination guards run first to avoid ActiveConfig and slice allocations
// on the nlWatch hot path.
func (d *Daemon) routeUpdateAffectsCarveouts(upd netlink.RouteUpdate) bool {
	if d == nil || d.store == nil || upd.Route.Table != unix.RT_TABLE_MAIN || upd.Route.Dst == nil {
		return false
	}
	cfg := d.store.ActiveConfig()
	if !hasConfiguredNextTableRoute(cfg) {
		return false
	}
	routes, ingressIfaces := nextTableApplyInputs(cfg)
	return routing.RouteUpdateAffectsNextTableCarveouts(
		routes, cfg.RoutingInstances, ingressIfaces,
		upd.Route.Table, upd.Route.Family, upd.Route.Dst)
}

// routeListenerCatchUp marks the coalescer for a post-gap refresh.
//
// Named rather than inlined so cells drive the function production installs.
// A missing loop is a no-op, and a present loop receives exactly one catch-up
// mark for the subscription gap.
func (d *Daemon) routeListenerCatchUp(loop *coalesce.Loop) {
	if d != nil && d.routing != nil {
		if rib := d.routing.EphemeralRIB(); rib != nil {
			rib.RequestKernelVerify()
		}
	}
	if loop == nil {
		return
	}
	d.routeListenerCarveoutDirty.Store(true)
	loop.Mark()
}

// routeListenerErrorCallback is the subscription's ErrorCallback, named rather
// than inlined so a cell can drive the function PRODUCTION installs (#8915).
//
// A hand-rolled `func(err error)` in a test would pass whatever production
// does, which is the failure this extraction exists to prevent: the guard has
// to bind the wiring, not a re-implementation of it.
func (d *Daemon) routeListenerErrorCallback(loop *coalesce.Loop) func(error) {
	return func(err error) {
		// #8915: AN OVERFLOW DROPS THE ONLY REFRESH EDGE THERE IS.
		//
		// `updates` is bounded at 256. When the kernel outruns this
		// goroutine it drops route messages and reports ENOBUFS here --
		// and `loop.Mark()` has exactly ONE call site, the `case upd :=
		// <-updates` arm below. So the dropped messages ARE the refresh
		// edges: nothing else in the daemon can produce one.
		//
		// The coalescer's 100ms ticker is a SWEEP, not a periodic
		// actuate -- `Tick` fires only `if !l.dirtySince.IsZero()`, so an
		// unmarked loop sweeps forever and actuates never. Measured in
		// #8915: 0 actuations across 50 sweeps with no mark, 1 after a
		// single mark. There is no periodic recovery to fall back on.
		//
		// Logging at Debug therefore left the helper FIB stale until the
		// next route event that happened NOT to be dropped -- which on a
		// churning box is exactly when it is least likely to arrive
		// promptly, because the same churn is what overflowed the queue.
		//
		// MARK ON ERROR. The mark is unconditional rather than
		// ENOBUFS-only: this callback's contract is "something went wrong
		// with the subscription", every such condition means the update
		// stream may have gaps, and a refresh is idempotent -- the
		// coalescer decides whether to actuate. Discriminating on the
		// errno would make recovery depend on matching a string the
		// netlink library does not promise.
		// nlWatch already logs the receive error under watcher=route;
		// this callback's job is the counter + the refresh mark.
		d.routeListenerErrors.Add(1)
		if d != nil && d.routing != nil {
			if rib := d.routing.EphemeralRIB(); rib != nil {
				rib.RequestKernelVerify()
			}
		}
		d.routeListenerCarveoutDirty.Store(true)
		loop.Mark()
	}
}

// importedRouteTableIDs returns the tables the learned-route importer reads,
// derived from the active config through the importer's own helper.
func (d *Daemon) importedRouteTableIDs() []int {
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return routing.LearnedRouteTableIDs(nil)
	}
	instance := make([]int, 0, len(cfg.RoutingInstances))
	for _, inst := range cfg.RoutingInstances {
		if inst != nil {
			instance = append(instance, inst.TableID)
		}
	}
	return routing.LearnedRouteTableIDs(instance)
}

// learnedRouteCapShedReporter is the optional surface implemented by
// *dpuserspace.Manager exposing the canonical #8355 shed-group key from its
// most recent route snapshot build (#19426). known is false until the helper
// publisher has actually evaluated a route snapshot.
type learnedRouteCapShedReporter interface {
	LearnedRouteCapShedKey() (key string, known bool)
}

// learnedCapShedParityDiverged reports whether a live helper route snapshot
// and the next-table carve-out reconciler disagree on the #8355 shed-group set
// (#19426). Returns false when the helper has not yet evaluated a route
// snapshot (!known) or when cfg admits zero next-table leaks, preventing retry
// storms when either plane did not evaluate the #8355 cap.
func (d *Daemon) learnedCapShedParityDiverged(cfg *config.Config, pub routeOverlayPublisher) bool {
	if d.routing == nil || !hasConfiguredNextTableRoute(cfg) {
		return false
	}
	rep, ok := pub.(learnedRouteCapShedReporter)
	if !ok {
		return false
	}
	helperKey, known := rep.LearnedRouteCapShedKey()
	if !known || helperKey == d.routing.NextTableLearnedCapShedKey() {
		return false
	}
	routes, ingressIfaces := nextTableApplyInputs(cfg)
	return routing.HasAdmittedNextTableLeaks(routes, cfg.RoutingInstances, ingressIfaces)
}

// actuateLearnedRouteRefresh republishes a routes-only snapshot so the helper
// FIB picks up learned kernel routes and committed tunnel keepalive transitions.
//
// It deliberately does NOT touch FRR and does NOT change the ip-monitoring
// overlay: the overlay is passed through as the ipmon engine currently holds
// it. The publish refreshes learned routes and tunnel endpoint link state;
// duplicate publishes remain idempotent.
//
// Returns whether it CONVERGED, in pkg/coalesce's contract: false keeps the
// state dirty and the loop retries on the next throttle-paced sweep rather
// than losing the event.
func (d *Daemon) actuateLearnedRouteRefresh(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}

	// #19426: perform the read-only live learned-route dump and bounded
	// carve-out derivation OUTSIDE applySem so large routing tables never
	// starve HA transfer pre-activation's 500ms applySem wait budget. Only the
	// fast O(delta) rule reconciliation runs under applySem; zero-leak steady
	// state and non-overlapping refreshes skip both dump and rule list.
	listenerActive := d.routeListenerLoop.Load() != nil
	carveoutDirty := !listenerActive || d.routeListenerCarveoutDirty.Swap(false)
	prepEpoch := d.routingApplyEpoch.Load()
	var preparedCarveouts routing.PreparedNextTableCarveouts
	var preparedCfg *config.Config
	var preparedFlowSnap *flowRoutingSnapshot
	var preparedFlowCfg *config.Config
	if d.store != nil {
		if preCfg := d.store.ActiveConfig(); preCfg != nil {
			if carveoutDirty && d.routing != nil {
				if hasConfiguredNextTableRoute(preCfg) {
					routes, ingressIfaces := nextTableApplyInputs(preCfg)
					prep, err := d.routing.PrepareNextTableCarveouts(routes, preCfg.RoutingInstances, ingressIfaces)
					if err != nil {
						d.routeListenerCarveoutDirty.Store(true)
						slog.Warn("route listener: next-table carve-out prepare failed — staying dirty for retry",
							"err", err)
						return false
					}
					preparedCarveouts = prep
					preparedCfg = preCfg
				} else if d.routing.NextTableCarveoutsMayExist() {
					// Zero-leak transition with lingering carve-outs: schedule a
					// zero-desired teardown under applySem without dumping routes.
					preparedCfg = preCfg
				}
			}
			// #20277 / #20347: build the flow-export routing snapshot (including
			// any dynamic learned-route dump) OUTSIDE applySem so large routing
			// tables never eat HA transfer pre-activation's 500ms applySem budget
			// (#19426), and skip completely when flow export is unconfigured.
			if configHasFlowExport(preCfg) {
				preparedFlowSnap = d.buildFlowRoutingSnapshot(preCfg)
				preparedFlowCfg = preCfg
			}
		}
	}

	permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{who: "actuateLearnedRouteRefresh"})
	if !ok {
		if carveoutDirty {
			d.routeListenerCarveoutDirty.Store(true)
		}
		return false
	}
	defer permit.Release()

	cfg := d.store.ActiveConfig()
	if cfg == nil {
		// Nothing committed yet: nothing to republish, and the first commit
		// will publish anyway. Converged.
		return true
	}
	// #20277 / #20347: publish the off-lock flow-export routing snapshot only
	// when active config and routingApplyEpoch still match the prepare phase;
	// if a commit raced, stay dirty (preserving routeListenerCarveoutDirty so a
	// concurrent non-routing commit cannot drop a pending carve-out refresh) so
	// the next coalesced sweep rebuilds cleanly.
	if preparedFlowSnap != nil {
		if cfg != preparedFlowCfg || d.routingApplyEpoch.Load() != prepEpoch {
			if carveoutDirty {
				d.routeListenerCarveoutDirty.Store(true)
			}
			return false
		}
		d.flowRoutingSnap.Store(preparedFlowSnap)
	} else if configHasFlowExport(cfg) {
		if carveoutDirty {
			d.routeListenerCarveoutDirty.Store(true)
		}
		return false
	} else {
		d.flowRoutingSnap.Store(nil)
	}
	// #17971 / #19426: converge the next-table main-table exception band
	// differentially BEFORE republishing the helper FIB snapshot. If a commit
	// or policy-rule re-apply ran while the read-only dump executed outside
	// applySem, stay dirty so the next sweep prepares against the new state.
	if preparedCfg != nil {
		if cfg != preparedCfg || d.routingApplyEpoch.Load() != prepEpoch {
			d.routeListenerCarveoutDirty.Store(true)
			return false
		}
		if err := d.routing.ReconcilePreparedNextTableCarveouts(preparedCarveouts); err != nil {
			d.routeListenerCarveoutDirty.Store(true)
			slog.Warn("route listener: next-table carve-out refresh failed — staying dirty for retry",
				"err", err)
			return false
		}
	} else if carveoutDirty && d.routing != nil && (hasConfiguredNextTableRoute(cfg) || d.routing.NextTableCarveoutsMayExist()) {
		d.routeListenerCarveoutDirty.Store(true)
		return false
	}
	pub, ok := d.dataplane().(routeOverlayPublisher)
	if !ok {
		// Helperless build: FRR is the only routing consumer. Converged.
		return true
	}
	schedulerState, schedulerFailClosed := policySchedulerPublicationState(d.scheduler.Load(), time.Now())
	// Bounded by the coalescer's throttle (one per 3 s at worst), so this is
	// a state-transition log rather than a per-event one — CLAUDE.md's rule is
	// about the latter. It is also the only operator-visible signal that the
	// listener is doing anything: nothing else exposes the helper's
	// learned-route set.
	slog.Debug("route listener: republishing routes-only snapshot after kernel route change")
	published, err := pub.PublishRouteOverlaySnapshotWithLatch(cfg, d.ipmonActiveOverlay(), schedulerState, schedulerFailClosed)
	if err != nil {
		slog.Warn("route listener: routes-only republish failed — staying dirty for retry",
			"err", err)
		return false
	}
	if !published && !d.pendingFIBBump {
		// Duplicate-skip: the helper routes did not move and no earlier
		// generation bump is still owed. Still check for #8355 shed-state
		// parity in case a prior helper snapshot crossed the cap.
		if d.learnedCapShedParityDiverged(cfg, pub) {
			d.routeListenerCarveoutDirty.Store(true)
			return false
		}
		return true
	}
	if _, err := pub.BumpFIBGeneration(); err != nil {
		d.pendingFIBBump = true
		slog.Warn("route listener: FIB generation bump unconfirmed — staying dirty for retry",
			"err", err)
		return false
	}
	d.pendingFIBBump = false
	if !published {
		slog.Info("route listener: retried FIB generation bump after earlier failure")
	}
	// #19426: if outside-leak or VRF route events caused the helper FIB to
	// cross the #8355 learned-route cap in either direction (or change which
	// groups are shed), arm a follow-up carve-out refresh so kernel carve-outs
	// converge to the identical shed-group state on the next coalesced sweep.
	if d.learnedCapShedParityDiverged(cfg, pub) {
		d.routeListenerCarveoutDirty.Store(true)
		return false
	}
	return true
}

// republishConnectedRG synchronously rebuilds connected prefixes
// from the provider's current verdict and bumps the FIB generation
// (#16270, option a). It runs the same routes-only publisher the
// async path uses, inline, so an activation sequence can order it
// BEFORE the RG reports forwarding-active: once SetRGActive lands,
// the helper FIB already holds the /24 transit row and no arriving
// retransmit can reach the pref-200 cluster-terminal and demote to
// DiscardRoute. Returns true when the FIB moved (published or a
// pending bump landed), duplicate-skipped, or no attempt was needed
// for a benign absent/resetting daemon shape. Returns false only when
// a publish or FIB bump failed. The caller owns applySem.
func (d *Daemon) republishConnectedRG(reason string) bool {
	return d.republishConnectedRGOutcome(reason) != connectedRGRepublishFailed
}

// connectedRGRepublishOutcome is what a connected-RG republish did (#19167
// review). Most callers only need "not failed"; the transfer pre-activation
// must also know whether the helper actually HAS the routes before it opens
// forwarding.
type connectedRGRepublishOutcome int

const (
	// connectedRGRepublished: a snapshot was published and its FIB
	// generation bump confirmed.
	connectedRGRepublished connectedRGRepublishOutcome = iota
	// connectedRGRepublishUnchanged: the rebuilt snapshot equals the one the
	// LIVE helper acknowledged (a duplicate skip with no FIB bump owed), so
	// that helper already holds these routes. The publisher reports this only
	// with a live helper holding a published snapshot, and a helper reset
	// clears its dedup hash (#19167 fold 2).
	connectedRGRepublishUnchanged
	// connectedRGRepublishSkipped: nothing reached a running helper. The
	// daemon is resetting, there is no store or active config, the dataplane
	// is not an overlay publisher, or the publisher only folded the routes
	// into its retained snapshot (helper down, or no snapshot published yet;
	// #19167 fold 2).
	connectedRGRepublishSkipped
	// connectedRGRepublishFailed: the publish or its FIB bump failed.
	connectedRGRepublishFailed
)

// republishConnectedRGOutcome is republishConnectedRG with the outcome kept.
func (d *Daemon) republishConnectedRGOutcome(reason string) connectedRGRepublishOutcome {
	if d == nil || d.store == nil || d.isResetting() {
		return connectedRGRepublishSkipped
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return connectedRGRepublishSkipped
	}
	pub, ok := d.dataplane().(routeOverlayPublisher)
	if !ok {
		return connectedRGRepublishSkipped
	}
	schedulerState, schedulerFailClosed := policySchedulerPublicationState(d.scheduler.Load(), time.Now())
	var routes dpuserspace.RouteOverlayOutcome
	var err error
	if op, ok := pub.(routeOverlayOutcomePublisher); ok {
		routes, err = op.PublishRouteOverlaySnapshotOutcome(cfg, d.ipmonActiveOverlay(), schedulerState, schedulerFailClosed)
	} else {
		var published bool
		published, err = pub.PublishRouteOverlaySnapshotWithLatch(cfg, d.ipmonActiveOverlay(), schedulerState, schedulerFailClosed)
		routes = dpuserspace.RouteOverlayUnchanged
		if published {
			routes = dpuserspace.RouteOverlayPublished
		}
	}
	if err != nil {
		slog.Warn("HA connected-route republish failed; next ownership edge or commit retries",
			"reason", reason, "err", err)
		return connectedRGRepublishFailed
	}
	if routes != dpuserspace.RouteOverlayPublished && !d.pendingFIBBump {
		if routes == dpuserspace.RouteOverlayRetained {
			return connectedRGRepublishSkipped
		}
		return connectedRGRepublishUnchanged
	}
	if _, err := pub.BumpFIBGeneration(); err != nil {
		d.pendingFIBBump = true
		slog.Warn("HA connected-route FIB bump unconfirmed; route listener retry remains armed",
			"reason", reason, "err", err)
		return connectedRGRepublishFailed
	}
	d.pendingFIBBump = false
	if routes == dpuserspace.RouteOverlayRetained {
		return connectedRGRepublishSkipped // the bump settled, but no helper holds the routes
	}
	return connectedRGRepublished
}

// routeOverlayOutcomePublisher is the route publisher's outcome-reporting form
// (#19167 fold 2). A retained-only fold (helper down, no snapshot yet) is
// "skipped", not "unchanged": it is no evidence a running helper holds the
// routes.
type routeOverlayOutcomePublisher interface {
	PublishRouteOverlaySnapshotOutcome(cfg *config.Config, overlay []config.RouteOverlayEntry, schedulerState map[string]bool, failClosed bool) (dpuserspace.RouteOverlayOutcome, error)
}

// scheduleConnectedRGRepublish refreshes helper routes after an RG
// ownership edge (#15742). A nonblocking goroutine takes applySem, then
// the existing routes-only publisher rebuilds connected prefixes from the
// provider's current verdict and duplicate-skips if ownership did not move
// the effective route set. It deliberately mirrors scheduleFRRHAReconcile:
// event handlers do not perform control-socket I/O inline. The
// activation path additionally runs republishConnectedRG synchronously
// (#16270) so forwarding-active is never reported ahead of the FIB.
func (d *Daemon) scheduleConnectedRGRepublish(reason string) {
	if d == nil || d.store == nil || !d.hasApplyLock() || d.isResetting() {
		return
	}
	ctx := d.applyCancelCtx()
	go func() {
		permit, ok := d.acquireApplyForBackground(ctx, applyBgOpts{who: "scheduleConnectedRGRepublish"})
		if !ok {
			return
		}
		defer permit.Release()
		d.republishConnectedRG(reason)
	}()
}

// wireUserspaceRGRouteHooks installs the cluster-ownership hooks of the
// userspace manager's route builders. The RG-primary provider (#15742,
// cleared without a cluster manager) and the #18620 release hook are wired
// at client construction and refreshed on every dataplane apply.
func (d *Daemon) wireUserspaceRGRouteHooks(mgr *dpuserspace.Manager) {
	if d.cluster != nil {
		mgr.SetRGPrimaryProvider(d.cluster.LocalGroupPrimary)
	} else {
		mgr.SetRGPrimaryProvider(nil)
	}
	mgr.SetHeldRGReleaseFunc(d.onHelperReleasedRGs)
}

// onHelperReleasedRGs is the userspace manager's #18620 release hook. An
// acknowledged helper inventory dropped these RGs from the connected-row hold,
// so their connected rows must now leave the helper FIB. The common case is the
// demotion edge's own republish. This hook covers the paths that schedule none:
// the reconcile retry of a failed rg_active=false write, and a watchdog or
// replay inventory. It runs under the manager lock, so it only schedules; the
// publish runs on its own goroutine under applySem.
func (d *Daemon) onHelperReleasedRGs(rgIDs []int) {
	_ = rgIDs // the republish rebuilds every RG's rows from current state
	d.scheduleConnectedRGRepublish("helper-ack-release")
}

// republishConnectedRGSync runs the connected-RG republish inline
// under applySem (#16270). Called from the cluster-primary
// activation sequence before SetRGActive so the helper FIB holds
// the connected row before the RG reports forwarding-active.
//
// The bool is false only when the sync republish failed (a publish
// or FIB bump error, or applySem could not be acquired). Benign
// no-attempt shapes keep their existing skip behavior and return
// true, so they do not newly block activation (#18927).
func (d *Daemon) republishConnectedRGSync(ctx context.Context, reason string) bool {
	if d == nil || d.store == nil || !d.hasApplyLock() || d.isResetting() {
		return true
	}
	if _, ok := d.dataplane().(routeOverlayPublisher); !ok {
		return true
	}
	permit, err := d.acquireApplyForRequest(ctx, false)
	if err != nil {
		slog.Warn("HA connected-route sync republish skipped; apply semaphore unavailable",
			"reason", reason, "err", err)
		return false
	}
	defer permit.Release()
	return d.republishConnectedRG(reason)
}

// RouteListenerMarks and RouteListenerRepublishes surface the #7437 pair for
// the xpf_route_listener_* metrics. Reported together because either alone is
// unreadable: republishes without marks cannot distinguish "no route churn"
// from "the listener is dead", and marks without republishes cannot show the
// coalescing that keeps the control socket safe.
func (d *Daemon) RouteListenerMarks() uint64 { return d.routeListenerMarks.Load() }

// RouteListenerErrors counts netlink subscription errors, each of which now
// forces a FIB refresh (#8915).
//
// Surfaced because a recovery nobody can see is its own problem: before #8915
// the overflow was a Debug line, so the ONLY externally visible symptom of a
// dropped refresh edge was a stale helper FIB with no counter pointing at it.
// A non-zero value here means the update stream had a gap and the daemon
// re-synced past it -- not that routing is broken, but that the 256-deep
// queue is being outrun and the marks below are partly recovery rather than
// route churn.
func (d *Daemon) RouteListenerErrors() uint64 { return d.routeListenerErrors.Load() }

func (d *Daemon) RouteListenerRepublishes() uint64 {
	if l := d.routeListenerLoop.Load(); l != nil {
		return l.Actuations()
	}
	return 0
}
