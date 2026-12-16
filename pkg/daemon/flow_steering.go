// Package daemon implements the xpf daemon lifecycle.
//
// This file implements hardware SIOCETHTOOL ntuple elephant-flow RX-ring
// balancing for the userspace AF_XDP dataplane.
//
// On multi-queue NICs with AF_XDP zero-copy (e.g. mlx5_core ConnectX-6 with
// 6 RX rings), RSS hashing of a modest number of parallel elephant flows
// (such as iperf3 -P 12) frequently lands unevenly across queues (e.g.
// [1, 2, 3, 6, 0, 0]), starving idle cores while piling flows onto a single
// core. Because userspace-dp replicates sessions as WorkerLocalImport across
// all workers, merges sibling counters lock-free, keeps sessions alive across
// worker moves, and relays FIN/RST cleanly, steering an active elephant flow
// to a less-loaded RX ring via native Linux SIOCETHTOOL ntuple ioctls is
// mid-flow safe and incurs zero dataplane hot-path cost or subprocess forks.
//
// Design invariants:
//   - Capability-probed per interface via SIOCETHTOOL (GSSET_INFO / GSTRINGS /
//     GFEATURES / SFEATURES / GRXCLSRLCNT / GRXCLSRLALL) — never gated on
//     driver name (#9040). Permanent unsupported interfaces cache unsupported
//     and incur zero further ioctl or status-socket work; transient probe
//     failures retry with exponential backoff.
//   - Scoped strictly to the userspace-dp binding allowlist (`rssAllowed`),
//     matching `reapplyRSSIndirection`.
//   - Never holds stateMu across SIOCETHTOOL ioctls or `Status()` calls;
//     `Reconcile()` is strictly O(1)/in-memory so `d.applySem` can never wedge.
//   - Deduplicates 1 Hz cached `Manager.Status()` snapshots via measurement /
//     observation sequence + helper PID, and skips GC/rebalancing on stale,
//     unarmed, link-cycle, or truncated snapshots.
//   - Never sets FLOW_EXT / vlan_tci in RX flow specs (mlx5_core rejects VLAN
//     matching with EINVAL and parses inner L3/L4 automatically on the parent
//     physical netdev).
//   - Tracks only rule IDs installed by this balancer (capped at 128 per
//     interface) and deletes ONLY daemon-owned rules on flow GC, unbound/shrink
//     purge, ineffective-rule eviction, interface removal, kill switch, or
//     bounded daemon shutdown (#19108).
package daemon

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const (
	flowSteerTickInterval          = 250 * time.Millisecond
	flowSteerElephantBPS           = 50_000_000.0 // 50 Mbps
	flowSteerCooldown              = 5 * time.Second
	flowSteerMigrationGraceSnaps   = 3                       // survives first target appearance + first target delta
	flowSteerMigrationGraceMaxWall = 3500 * time.Millisecond // wall-clock upper bound (~3.5s)
	flowSteerMissedTicksGC         = 4                       // 4 distinct snapshots absent from FlowWorkerMap
	flowSteerTruncatedIdleTicksGC  = 30                      // bounded idle/omitted snapshots under sustained truncation (#20058)
	flowSteerTruncatedRuleTTL      = 30 * time.Second        // minimum elapsed idle wall time before truncated-mode GC (#20058)
	flowSteerTruncatedBaselineTTL  = 2 * time.Minute         // prune stale omitted prevBytes entries under sustained truncation (#20058)
	flowSteerMaxRulesPerIface      = 128
	flowSteerMaxDeleteRetries      = 5
	flowSteerProbeBackoffInit      = 2 * time.Second
	flowSteerProbeBackoffMax       = 30 * time.Second
	flowSteerInstallBackoffInit    = 2 * time.Second
	flowSteerInstallBackoffMax     = 30 * time.Second
	flowSteerNoSpaceBackoffInit    = 10 * time.Second
	flowSteerNoSpaceBackoffMax     = 60 * time.Second
	flowSteerDeleteRetryInit       = 250 * time.Millisecond
	flowSteerDeleteRetryMax        = 4 * time.Second
	flowSteerIneffectiveBackoff    = 60 * time.Second
)

var errFlowSteerNoUserspaceDP = errors.New("userspace dataplane unavailable")

// userspaceStatusProvider matches the userspace dataplane adapter's live
// Status() method without pulling concrete adapter types into daemon internals.
type userspaceStatusProvider interface {
	Status() (dpuserspace.ProcessStatus, error)
}

// flowSteerStatusFn fetches the live userspace ProcessStatus snapshot.
// Returning errFlowSteerNoUserspaceDP indicates no userspace dataplane is
// currently active (silent no-op).
type flowSteerStatusFn func() (dpuserspace.ProcessStatus, error)

type flowSteerBaselineKey struct {
	iface   string
	queueID uint32
	slot    uint32
	tuple   flowSteerTuple
}

type flowSteerBaseline struct {
	bytes uint64
	at    time.Time
}

type flowSteerWorkerSample struct {
	wallNS   uint64
	activeNS uint64
}

type flowSteerProbeStatus uint8

const (
	flowSteerProbeUnknown flowSteerProbeStatus = iota
	flowSteerProbeSupported
	flowSteerProbeUnsupportedPermanent
	flowSteerProbeTransientFail
)

type flowSteerProbeEntry struct {
	status      flowSteerProbeStatus
	failures    int
	nextAttempt time.Time
}

type flowSteerBackoffEntry struct {
	failures    int
	nextAttempt time.Time
}

type pendingRuleDelete struct {
	iface       string
	ruleID      uint32
	tuple       flowSteerTuple
	targetQueue uint32
	retries     int
	nextAttempt time.Time
}

type ifaceMoveBatch struct {
	iface string
	moves []plannedSteerMove
}

// flowSteeringBalancer periodically inspects userspace-dp FlowWorkerMap and
// WorkerRuntime snapshots and installs/GCs hardware SIOCETHTOOL ntuple rules
// to spread active elephant flows evenly across bound RX queues.
type flowSteeringBalancer struct {
	nic          flowSteerNIC
	statusFn     flowSteerStatusFn
	nowFn        func() time.Time
	tickInterval time.Duration

	// stopped is set atomically by Cancel/Stop so ticks and Reconcile observe
	// shutdown immediately without contending on stateMu.
	stopped atomic.Bool

	// reconcileCh wakes the background goroutine immediately when Reconcile
	// updates desired config or queues rule deletions (buffered depth 1).
	reconcileCh chan struct{}

	// lifecycleMu guards goroutine start/cancel/join state only. Never nested
	// with stateMu. `done` is intentionally retained after Cancel/Stop so any
	// concurrent Stop caller still waits on the same goroutine exit channel.
	lifecycleMu sync.Mutex
	started     bool
	cancel      context.CancelFunc
	done        chan struct{}

	// stateMu guards configuration, capability cache, rate baselines, pending
	// deletions, and managed hardware rules. NEVER held across SIOCETHTOOL
	// ioctls, `statusFn()`, or goroutine joins.
	stateMu               sync.Mutex
	configGen             uint64
	enabled               bool
	workers               int
	allowed               []string
	ifaceProbe            map[string]flowSteerProbeEntry
	installBackoff        map[string]flowSteerBackoffEntry
	installedFlowTypes    map[string]map[string]bool
	unsupportedFlowTypes  map[string]map[string]bool
	ineffectiveUntil      map[string]map[flowSteerTuple]time.Time
	prevBytes             map[flowSteerBaselineKey]flowSteerBaseline
	prevWorkerRuntime     map[uint32]flowSteerWorkerSample
	lastWorkerCPU         map[uint32]float64
	workerCPUEpoch        uint64
	lastCPUMoveEpoch      map[string]map[uint32]uint64
	lastStatusPID         int
	lastStatusHasMeas     bool
	lastStatusMeasSeq     uint64
	lastStatusObsSeq      uint64
	statusSnapCount       uint64
	truncatedSnapCount    uint64
	truncatedActive       bool
	managedRules          map[string]map[flowSteerTuple]*managedFlowRule
	pendingDeletes        []pendingRuleDelete
	ntupleOwned           map[string]bool
	pendingNtupleRestores map[string]struct{}

	// journalMu serializes atomic writes/reads of journalPath off stateMu (#20059).
	journalMu          sync.Mutex
	journalPath        string
	journalReconciled  bool
	journalPIDFn       func() int
	journalProcStartFn func(pid int) (uint64, error)
}

func newFlowSteeringBalancer(nic flowSteerNIC, statusFn flowSteerStatusFn) *flowSteeringBalancer {
	if nic == nil {
		nic = newIoctlFlowSteerNIC()
	}
	return &flowSteeringBalancer{
		nic:                   nic,
		statusFn:              statusFn,
		nowFn:                 time.Now,
		tickInterval:          flowSteerTickInterval,
		reconcileCh:           make(chan struct{}, 1),
		ifaceProbe:            make(map[string]flowSteerProbeEntry),
		installBackoff:        make(map[string]flowSteerBackoffEntry),
		installedFlowTypes:    make(map[string]map[string]bool),
		unsupportedFlowTypes:  make(map[string]map[string]bool),
		ineffectiveUntil:      make(map[string]map[flowSteerTuple]time.Time),
		prevBytes:             make(map[flowSteerBaselineKey]flowSteerBaseline),
		prevWorkerRuntime:     make(map[uint32]flowSteerWorkerSample),
		lastWorkerCPU:         make(map[uint32]float64),
		lastCPUMoveEpoch:      make(map[string]map[uint32]uint64),
		managedRules:          make(map[string]map[flowSteerTuple]*managedFlowRule),
		ntupleOwned:           make(map[string]bool),
		pendingNtupleRestores: make(map[string]struct{}),
	}
}

func (b *flowSteeringBalancer) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func (b *flowSteeringBalancer) signalReconcile() {
	if b == nil || b.reconcileCh == nil {
		return
	}
	select {
	case b.reconcileCh <- struct{}{}:
	default:
	}
}

// Start launches the periodic rebalancing loop bound to parentCtx if it is not
// already running and has not been stopped. Safe to call repeatedly.
func (b *flowSteeringBalancer) Start(parentCtx context.Context) {
	if b == nil || b.stopped.Load() || parentCtx == nil {
		return
	}
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	if b.started || b.stopped.Load() {
		return
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	b.started = true
	b.cancel = cancel
	b.done = done

	interval := b.tickInterval
	if interval <= 0 {
		interval = flowSteerTickInterval
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-b.reconcileCh:
				b.tick(ctx)
			case <-ticker.C:
				b.tick(ctx)
			}
		}
	}()
}

// Cancel non-blockingly latches shutdown and cancels the background loop
// context so no further status polls or rule writes start during teardown.
func (b *flowSteeringBalancer) Cancel() {
	if b == nil {
		return
	}
	b.stopped.Store(true)
	b.lifecycleMu.Lock()
	cancel := b.cancel
	b.cancel = nil
	b.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Stop cancels, joins, and cleans up all daemon-managed hardware rules within
// shutdownFlowSteeringStopCap. Idempotent.
func (b *flowSteeringBalancer) Stop() {
	if b == nil {
		return
	}
	b.StopWithBudget(shutdownFlowSteeringStopCap)
}

// StopWithBudget cancels the background goroutine, joins it, and deletes all
// daemon-managed hardware ntuple rules strictly within budget (#19108). Returns
// true iff both goroutine join and rule cleanup finished before the deadline.
// Keeps b.done intact so concurrent Stop callers never return before exit.
func (b *flowSteeringBalancer) StopWithBudget(budget time.Duration) bool {
	if b == nil {
		return true
	}
	b.stopped.Store(true)
	b.lifecycleMu.Lock()
	cancel := b.cancel
	done := b.done
	b.cancel = nil
	b.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if budget <= 0 {
		return false
	}

	deadline := time.Now().Add(budget)
	if done != nil {
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		timer := time.NewTimer(rem)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			return false
		}
	}

	rem := time.Until(deadline)
	if rem <= 0 {
		return false
	}

	// Snapshot and clear all managed + pending rules and owned ntuple feature
	// bits under stateMu, then run deletions and feature restores off-lock
	// under the remaining shutdown budget (#20281).
	b.stateMu.Lock()
	toDelete := b.collectAllDeletesLocked()
	b.enqueueAllNtupleRestoresLocked()
	toRestore := b.collectAllNtupleRestoresLocked()
	b.enabled = false
	b.workers = 0
	b.allowed = nil
	clear(b.prevBytes)
	clear(b.prevWorkerRuntime)
	clear(b.lastWorkerCPU)
	clear(b.lastCPUMoveEpoch)
	b.stateMu.Unlock()

	if len(toDelete) == 0 && len(toRestore) == 0 {
		b.persistRemainingDeletes(nil)
		return true
	}

	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), rem)
	defer cleanupCancel()
	failedDeleteIface := make(map[string]bool)
	var remainingDeletes []pendingRuleDelete
	for i, del := range toDelete {
		if cleanupCtx.Err() != nil {
			remainingDeletes = append(remainingDeletes, toDelete[i:]...)
			b.persistRemainingDeletes(remainingDeletes)
			return false
		}
		if err := b.nic.deleteRule(cleanupCtx, del.iface, del.ruleID); err != nil {
			if !isEthtoolRuleAbsentErr(err) {
				failedDeleteIface[del.iface] = true
				remainingDeletes = append(remainingDeletes, del)
				slog.Warn("flow-steering: failed to delete ntuple rule during shutdown cleanup",
					"iface", del.iface, "rule_id", del.ruleID, "err", err)
			}
		}
	}
	b.persistRemainingDeletes(remainingDeletes)
	if restorer, ok := b.nic.(flowSteerNtupleRestorer); ok {
		for _, iface := range toRestore {
			if cleanupCtx.Err() != nil {
				return false
			}
			if failedDeleteIface[iface] {
				continue
			}
			if err := restorer.disableNtuple(cleanupCtx, iface); err != nil {
				slog.Warn("flow-steering: failed to restore rx-ntuple-filter during shutdown cleanup",
					"iface", iface, "err", err)
			}
		}
	}
	return cleanupCtx.Err() == nil
}

// Reconcile updates desired balancer config strictly in-memory under stateMu
// (O(1), zero ioctl I/O so d.applySem can never wedge) and wakes
// the background goroutine via reconcileCh to perform any rule teardown or
// interface probing asynchronously.
func (b *flowSteeringBalancer) Reconcile(enabled bool, workers int, allowed []string) {
	if b == nil || b.stopped.Load() {
		return
	}
	b.stateMu.Lock()
	if b.stopped.Load() {
		b.stateMu.Unlock()
		return
	}

	cleanAllowed := normalizeSteeringAllowlist(allowed)
	oldWorkers := b.workers

	if !enabled || workers <= 1 || len(cleanAllowed) == 0 {
		b.configGen++
		b.enqueueAllManagedRulesLocked()
		b.enqueueAllNtupleRestoresLocked()
		b.enabled = false
		b.workers = workers
		b.allowed = nil
		// Clear probe & backoff caches on disable so a subsequent re-enable
		// probes NIC capabilities fresh.
		clear(b.ifaceProbe)
		clear(b.installBackoff)
		clear(b.installedFlowTypes)
		clear(b.unsupportedFlowTypes)
		clear(b.ineffectiveUntil)
		clear(b.prevBytes)
		clear(b.prevWorkerRuntime)
		clear(b.lastWorkerCPU)
		clear(b.lastCPUMoveEpoch)
		b.stateMu.Unlock()
		b.signalReconcile()
		return
	}

	allowedSet := make(map[string]bool, len(cleanAllowed))
	for _, iface := range cleanAllowed {
		allowedSet[iface] = true
	}

	changed := !b.enabled || b.workers != workers || !slices.Equal(b.allowed, cleanAllowed)
	if changed {
		b.configGen++
	}

	// Queue teardown for any interface that left the allowlist.
	for iface := range b.managedRules {
		if !allowedSet[iface] {
			b.enqueueInterfaceManagedRulesLocked(iface)
		}
	}
	for iface := range b.ntupleOwned {
		if !allowedSet[iface] {
			b.enqueueInterfaceNtupleRestoreLocked(iface)
		}
	}
	for iface := range b.ifaceProbe {
		if !allowedSet[iface] {
			delete(b.ifaceProbe, iface)
		}
	}
	for iface := range b.installBackoff {
		if !allowedSet[iface] {
			delete(b.installBackoff, iface)
		}
	}
	for iface := range b.installedFlowTypes {
		if !allowedSet[iface] {
			delete(b.installedFlowTypes, iface)
		}
	}
	for iface := range b.unsupportedFlowTypes {
		if !allowedSet[iface] {
			delete(b.unsupportedFlowTypes, iface)
		}
	}
	for iface := range b.ineffectiveUntil {
		if !allowedSet[iface] {
			delete(b.ineffectiveUntil, iface)
		}
	}
	for iface := range b.lastCPUMoveEpoch {
		if !allowedSet[iface] {
			delete(b.lastCPUMoveEpoch, iface)
		}
	}
	for key := range b.prevBytes {
		if !allowedSet[key.iface] {
			delete(b.prevBytes, key)
		}
	}

	// Worker shrink: immediately purge any managed rule targeting a queue now
	// out of range [0, workers-1].
	if workers < oldWorkers {
		for iface, rules := range b.managedRules {
			var toPurge []flowSteerTuple
			for tuple, rule := range rules {
				if int(rule.targetQueue) >= workers {
					toPurge = append(toPurge, tuple)
				}
			}
			sort.Slice(toPurge, func(i, j int) bool { return flowSteerTupleLess(toPurge[i], toPurge[j]) })
			for _, tuple := range toPurge {
				rule := rules[tuple]
				b.pendingDeletes = append(b.pendingDeletes, pendingRuleDelete{
					iface:       iface,
					ruleID:      rule.ruleID,
					tuple:       tuple,
					targetQueue: rule.targetQueue,
				})
				delete(rules, tuple)
			}
			if len(rules) == 0 {
				delete(b.managedRules, iface)
			}
		}
	}

	b.enabled = true
	b.workers = workers
	b.allowed = cleanAllowed
	b.stateMu.Unlock()
	b.signalReconcile()
}

func normalizeSteeringAllowlist(allowed []string) []string {
	if len(allowed) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(allowed))
	out := make([]string, 0, len(allowed))
	for _, raw := range allowed {
		iface := strings.TrimSpace(raw)
		if iface == "" || iface == "lo" {
			continue
		}
		if _, dup := seen[iface]; dup {
			continue
		}
		seen[iface] = struct{}{}
		out = append(out, iface)
	}
	sort.Strings(out)
	return out
}

// tick executes one off-lock pending-delete drain, capability probe, status
// poll, rule GC/purge, and rebalance pass.
func (b *flowSteeringBalancer) tick(ctx context.Context) {
	if b == nil || b.stopped.Load() {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}

	// Phase 0: reconcile any crash/over-budget orphans persisted by a prior
	// daemon (#20059), then drain queued rule deletions and feature restores
	// off-lock BEFORE checking b.enabled so disables and startup recovery flush
	// immediately.
	b.reconcileJournalOrphans(ctx)
	if ctx.Err() != nil || b.stopped.Load() {
		return
	}
	b.drainPendingDeletes(ctx)
	if ctx.Err() != nil || b.stopped.Load() {
		return
	}
	b.drainPendingNtupleRestores(ctx)
	if ctx.Err() != nil || b.stopped.Load() {
		return
	}

	// Phase 1: snapshot config and identify unprobed or backoff-ready interfaces.
	now := b.now()
	b.stateMu.Lock()
	if !b.enabled || b.workers <= 1 || len(b.allowed) == 0 {
		b.stateMu.Unlock()
		return
	}
	gen := b.configGen
	var toProbe []string
	supportedCount := 0
	for _, iface := range b.allowed {
		entry := b.ifaceProbe[iface]
		switch entry.status {
		case flowSteerProbeSupported:
			supportedCount++
		case flowSteerProbeUnknown:
			toProbe = append(toProbe, iface)
		case flowSteerProbeTransientFail:
			if !now.Before(entry.nextAttempt) {
				toProbe = append(toProbe, iface)
			}
		case flowSteerProbeUnsupportedPermanent:
			// Permanent unsupported: skip forever until cache reset.
		}
	}
	b.stateMu.Unlock()

	// Phase 2: probe interfaces outside stateMu.
	if len(toProbe) > 0 {
		for _, iface := range toProbe {
			if ctx.Err() != nil || b.stopped.Load() {
				return
			}
			outcome := b.probeInterface(ctx, iface, gen)
			b.commitProbeOutcome(iface, gen, outcome, b.now())
		}
		b.stateMu.Lock()
		if b.stopped.Load() || !b.enabled || b.workers <= 1 {
			b.stateMu.Unlock()
			return
		}
		supportedCount = 0
		for _, iface := range b.allowed {
			if b.ifaceProbe[iface].status == flowSteerProbeSupported {
				supportedCount++
			}
		}
		b.stateMu.Unlock()
	}

	if supportedCount == 0 || b.statusFn == nil || ctx.Err() != nil || b.stopped.Load() {
		return
	}

	// Phase 3: fetch read-only userspace ProcessStatus outside stateMu.
	status, err := b.statusFn()
	if err != nil {
		if !errors.Is(err, errFlowSteerNoUserspaceDP) {
			slog.Debug("flow-steering: userspace status poll failed", "err", err)
		}
		return
	}
	if ctx.Err() != nil || b.stopped.Load() {
		return
	}

	// Phase 4: inspect status, plan deletes and moves strictly under stateMu
	// (ZERO ioctl calls while holding stateMu!).
	deletesToRun, moveBatches, planGen, planSnap := b.computeTickPlan(status)
	if ctx.Err() != nil || b.stopped.Load() {
		if len(deletesToRun) > 0 {
			b.stateMu.Lock()
			b.pendingDeletes = append(b.pendingDeletes, deletesToRun...)
			b.stateMu.Unlock()
		}
		return
	}

	// Phase 5: execute planned deletes and moves off-lock with ctx checks.
	if len(deletesToRun) > 0 {
		b.executeDeletesOffLock(ctx, deletesToRun)
	}
	if len(moveBatches) > 0 && ctx.Err() == nil && !b.stopped.Load() {
		b.executeMoveBatchesOffLock(ctx, moveBatches, planGen, planSnap)
	}
}

func (b *flowSteeringBalancer) computeTickPlan(
	status dpuserspace.ProcessStatus,
) ([]pendingRuleDelete, []ifaceMoveBatch, uint64, uint64) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()

	if b.stopped.Load() || !b.enabled || b.workers <= 1 || len(b.allowed) == 0 {
		return nil, nil, 0, 0
	}

	// Detect helper restart via PID change and reset delta baselines.
	if status.PID != 0 && b.lastStatusPID != 0 && status.PID != b.lastStatusPID {
		clear(b.prevBytes)
		clear(b.prevWorkerRuntime)
		clear(b.lastWorkerCPU)
		clear(b.lastCPUMoveEpoch)
		b.lastStatusHasMeas = false
		b.lastStatusMeasSeq = 0
		b.lastStatusObsSeq = 0
	}
	if status.PID != 0 {
		b.lastStatusPID = status.PID
	}

	// Deduplicate 1 Hz cached Manager.Status() snapshots so identical snapshots
	// never inflate bitrates, consume missedTicks, or advance migration grace.
	seq, hasMeas := statusSnapshotSequence(status)
	if seq != 0 {
		if hasMeas {
			if b.lastStatusHasMeas && seq == b.lastStatusMeasSeq {
				return nil, nil, 0, 0
			}
		} else if !b.lastStatusHasMeas && seq == b.lastStatusObsSeq {
			return nil, nil, 0, 0
		}
	}

	// Update sequence watermark before checking readiness so we don't re-process
	// the exact same stale/held snapshot on subsequent 250ms ticks.
	if seq != 0 {
		if hasMeas {
			b.lastStatusHasMeas = true
			b.lastStatusMeasSeq = seq
		} else if !b.lastStatusHasMeas {
			b.lastStatusObsSeq = seq
		}
	}

	// Guard stale, unarmed, or link-cycle-held snapshots: skip GC, baseline
	// updates, and rebalancing so transient control holds never churn rules.
	if !statusControlReady(status) {
		return nil, nil, 0, 0
	}

	now := b.now()
	b.statusSnapCount++
	curSnap := b.statusSnapCount
	planGen := b.configGen

	b.updateWorkerCPULocked(status.WorkerRuntime)

	supportedSet := make(map[string]bool, len(b.allowed))
	supportedList := make([]string, 0, len(b.allowed))
	for _, iface := range b.allowed {
		if b.ifaceProbe[iface].status == flowSteerProbeSupported {
			supportedSet[iface] = true
			supportedList = append(supportedList, iface)
		}
	}
	if len(supportedList) == 0 {
		return nil, nil, 0, 0
	}

	// Build per-interface binding tables (queue_id -> worker_id) and per-interface
	// truncation flags from status.Bindings (#20058).
	bindingsByIface := make(map[string]map[uint32]uint32, len(supportedList))
	ifaceSawAnyBinding := make(map[string]bool, len(supportedList))
	ifaceTruncated := make(map[string]bool, len(supportedList))
	anyPerBindingTrunc := false
	for _, bind := range status.Bindings {
		if bind.FlowWorkerMapTruncated {
			anyPerBindingTrunc = true
		}
		phys, ok := resolveSteeringInterface(bind.Interface, supportedSet)
		if !ok {
			continue
		}
		ifaceSawAnyBinding[phys] = true
		if bind.FlowWorkerMapTruncated {
			ifaceTruncated[phys] = true
		}
		if !bind.Bound {
			continue
		}
		qMap := bindingsByIface[phys]
		if qMap == nil {
			qMap = make(map[uint32]uint32)
			bindingsByIface[phys] = qMap
		}
		qMap[bind.QueueID] = bind.WorkerID
	}
	if status.FlowWorkerMapTruncated && !anyPerBindingTrunc {
		for _, iface := range supportedList {
			ifaceTruncated[iface] = true
		}
	}
	if status.FlowWorkerMapTruncated || anyPerBindingTrunc {
		b.truncatedSnapCount++
		if !b.truncatedActive {
			b.truncatedActive = true
			slog.Warn("flow-steering: FlowWorkerMap truncated; continuing planning on retained top flows with bounded GC",
				"per_binding", anyPerBindingTrunc, "rows", len(status.FlowWorkerMap))
		}
	} else if b.truncatedActive {
		b.truncatedActive = false
		slog.Info("flow-steering: FlowWorkerMap truncation cleared", "truncated_snaps", b.truncatedSnapCount)
	}

	// Compute valid queues per interface and purge any managed rule targeting
	// an unbound or out-of-range queue FIRST (even if FlowWorkerMap is truncated
	// or fewer than 2 valid queues remain).
	var deletesToRun []pendingRuleDelete
	validQueuesByIface := make(map[string][]uint32, len(supportedList))
	validQueueSetByIface := make(map[string]map[uint32]bool, len(supportedList))
	queueToWorkerByIface := make(map[string]map[uint32]uint32, len(supportedList))
	for _, iface := range supportedList {
		validQueues, qToW := b.validQueuesForInterface(iface, bindingsByIface[iface], ifaceSawAnyBinding[iface])
		validQueuesByIface[iface] = validQueues
		queueToWorkerByIface[iface] = qToW
		qSet := make(map[uint32]bool, len(validQueues))
		for _, q := range validQueues {
			qSet[q] = true
		}
		validQueueSetByIface[iface] = qSet

		// Only purge on unbound queues when Bindings explicitly reported this
		// interface (so a missing/empty Bindings slice doesn't blindly wipe).
		if ifaceSawAnyBinding[iface] {
			deletesToRun = append(deletesToRun, b.collectInvalidQueueRuleDeletesLocked(iface, qSet)...)
		}
	}

	// Aggregate ObservedBytes per (iface, queueID, slot, tuple) across all
	// forwarding rows first so co-parented VLAN / multi-VRF duplicate tuples on
	// the same physical binding sum cleanly instead of colliding. Even when
	// FlowWorkerMap is truncated, the helper retains top-observed-bytes rows
	// (the elephants), so we keep computing rates and planning moves (#20058).
	aggBytes := make(map[flowSteerBaselineKey]uint64, len(status.FlowWorkerMap))
	seenTuples := make(map[string]map[flowSteerTuple]struct{}, len(supportedList))
	progressedTuples := make(map[string]map[flowSteerTuple]bool, len(supportedList))
	hadPrevTuples := make(map[string]map[flowSteerTuple]bool, len(supportedList))

	for _, row := range status.FlowWorkerMap {
		// Skip cached deny/discard rows (not forwarded transit traffic).
		if row.EgressIfindex == 0 && row.TxIfindex == 0 {
			continue
		}
		phys, ok := resolveSteeringInterface(row.Interface, supportedSet)
		if !ok {
			continue
		}
		tuple, ok := parseFlowSteerTuple(row.SessionKey)
		if !ok {
			continue
		}
		if seenTuples[phys] == nil {
			seenTuples[phys] = make(map[flowSteerTuple]struct{})
		}
		seenTuples[phys][tuple] = struct{}{}

		baseKey := flowSteerBaselineKey{
			iface:   phys,
			queueID: row.QueueID,
			slot:    row.Slot,
			tuple:   tuple,
		}
		aggBytes[baseKey] += row.ObservedBytes
	}

	nextPrevBytes := make(map[flowSteerBaselineKey]flowSteerBaseline, len(aggBytes))
	bestElephant := make(map[string]map[flowSteerTuple]activeElephant, len(supportedList))
	observedRateByQueue := make(map[string]map[uint32]map[flowSteerTuple]float64, len(supportedList))

	for baseKey, totalBytes := range aggBytes {
		nextPrevBytes[baseKey] = flowSteerBaseline{
			bytes: totalBytes,
			at:    now,
		}
		prev, hadPrev := b.prevBytes[baseKey]
		phys := baseKey.iface
		if hadPrev {
			if hadPrevTuples[phys] == nil {
				hadPrevTuples[phys] = make(map[flowSteerTuple]bool)
			}
			hadPrevTuples[phys][baseKey.tuple] = true
		}
		if !hadPrev || totalBytes <= prev.bytes {
			continue
		}
		if progressedTuples[phys] == nil {
			progressedTuples[phys] = make(map[flowSteerTuple]bool)
		}
		progressedTuples[phys][baseKey.tuple] = true
		dt := now.Sub(prev.at).Seconds()
		if dt <= 0 {
			continue
		}
		rateBPS := float64(totalBytes-prev.bytes) * 8.0 / dt
		if rateBPS < flowSteerElephantBPS {
			continue
		}

		if observedRateByQueue[phys] == nil {
			observedRateByQueue[phys] = make(map[uint32]map[flowSteerTuple]float64)
		}
		if observedRateByQueue[phys][baseKey.queueID] == nil {
			observedRateByQueue[phys][baseKey.queueID] = make(map[flowSteerTuple]float64)
		}
		if rateBPS > observedRateByQueue[phys][baseKey.queueID][baseKey.tuple] {
			observedRateByQueue[phys][baseKey.queueID][baseKey.tuple] = rateBPS
		}

		cand := activeElephant{
			tuple:         baseKey.tuple,
			queueID:       baseKey.queueID,
			rateBPS:       rateBPS,
			observedBytes: totalBytes,
		}
		if bestElephant[phys] == nil {
			bestElephant[phys] = make(map[flowSteerTuple]activeElephant)
		}
		existing, dup := bestElephant[phys][baseKey.tuple]
		if !dup || betterElephantObservation(cand, existing, b.managedRules[phys][baseKey.tuple]) {
			bestElephant[phys][baseKey.tuple] = cand
		}
	}
	// Preserve omitted baselines on truncated interfaces so truncation never
	// wipes rate history for omitted flows, while pruning stale omitted entries
	// past flowSteerTruncatedBaselineTTL (#20058).
	for k, v := range b.prevBytes {
		if _, updated := nextPrevBytes[k]; updated {
			continue
		}
		if ifaceTruncated[k.iface] && now.Sub(v.at) < flowSteerTruncatedBaselineTTL {
			nextPrevBytes[k] = v
		}
	}
	b.prevBytes = nextPrevBytes

	var moveBatches []ifaceMoveBatch
	for _, iface := range supportedList {
		// Garbage-collect absent flows (exact absence GC on complete interfaces;
		// bounded idle/omitted expiry on truncated interfaces, #20058).
		if ifaceTruncated[iface] {
			deletesToRun = append(deletesToRun, b.collectTruncatedGCRuleDeletesLocked(
				iface, seenTuples[iface], progressedTuples[iface], hadPrevTuples[iface], now)...)
		} else {
			deletesToRun = append(deletesToRun, b.collectGCRuleDeletesLocked(iface, seenTuples[iface], now)...)
		}

		// Prune expired ineffective-rule backoff entries.
		if ineff := b.ineffectiveUntil[iface]; len(ineff) > 0 {
			for tup, until := range ineff {
				if !now.Before(until) {
					delete(ineff, tup)
				}
			}
			if len(ineff) == 0 {
				delete(b.ineffectiveUntil, iface)
			}
		}

		validQueues := validQueuesByIface[iface]
		validQueueSet := validQueueSetByIface[iface]

		// Post-grace effectiveness guard: if a managed rule is past migration
		// grace and its active elephant traffic still arrives exclusively on a
		// queue other than targetQueue (e.g. decapped GRE/WG inner tuple),
		// delete the ineffective rule and back off re-steering that tuple.
		if rules := b.managedRules[iface]; len(rules) > 0 {
			var ineffectiveTuples []flowSteerTuple
			for tuple, rule := range rules {
				if b.inMigrationGrace(rule, curSnap, now) {
					continue
				}
				el, active := bestElephant[iface][tuple]
				if !active || el.queueID == rule.targetQueue {
					continue
				}
				// Verify targetQueue did NOT also see elephant traffic for this tuple.
				if observedRateByQueue[iface][rule.targetQueue][tuple] >= flowSteerElephantBPS {
					continue
				}
				ineffectiveTuples = append(ineffectiveTuples, tuple)
			}
			if len(ineffectiveTuples) > 0 {
				sort.Slice(ineffectiveTuples, func(i, j int) bool {
					return flowSteerTupleLess(ineffectiveTuples[i], ineffectiveTuples[j])
				})
				if b.ineffectiveUntil[iface] == nil {
					b.ineffectiveUntil[iface] = make(map[flowSteerTuple]time.Time)
				}
				for _, tuple := range ineffectiveTuples {
					rule := rules[tuple]
					deletesToRun = append(deletesToRun, pendingRuleDelete{
						iface:       iface,
						ruleID:      rule.ruleID,
						tuple:       tuple,
						targetQueue: rule.targetQueue,
					})
					delete(rules, tuple)
					b.ineffectiveUntil[iface][tuple] = now.Add(flowSteerIneffectiveBackoff)
					slog.Debug("flow-steering: evicting ineffective ntuple rule after migration grace",
						"iface", iface, "rule_id", rule.ruleID, "target_queue", rule.targetQueue)
				}
				if len(rules) == 0 {
					delete(b.managedRules, iface)
				}
			}
		}

		if len(validQueues) < 2 {
			continue
		}

		// Respect per-interface install backoff after prior ntuple rule install errors.
		if bo, ok := b.installBackoff[iface]; ok && now.Before(bo.nextAttempt) {
			continue
		}

		elephantsByQueue := make(map[uint32][]activeElephant, len(validQueues))
		countedTuple := make(map[flowSteerTuple]bool, len(bestElephant[iface]))

		// Migration-grace pinning FIRST: while a managed rule is within
		// migration grace and active on this interface, attribute the flow to
		// rule.targetQueue and ignore old-queue tail deltas so stale bytes on
		// Q_old cannot re-charge Q_old and trigger overshoot.
		if rules := b.managedRules[iface]; len(rules) > 0 {
			seenOnIface := seenTuples[iface]
			for tuple, rule := range rules {
				if !validQueueSet[rule.targetQueue] {
					continue
				}
				if !b.inMigrationGrace(rule, curSnap, now) {
					continue
				}
				if _, seen := seenOnIface[tuple]; !seen {
					continue
				}
				rate := observedRateByQueue[iface][rule.targetQueue][tuple]
				if rate < flowSteerElephantBPS {
					if el, ok := bestElephant[iface][tuple]; ok && el.rateBPS >= flowSteerElephantBPS {
						rate = el.rateBPS
					} else {
						rate = flowSteerElephantBPS
					}
				}
				elephantsByQueue[rule.targetQueue] = append(elephantsByQueue[rule.targetQueue], activeElephant{
					tuple:   tuple,
					queueID: rule.targetQueue,
					rateBPS: rate,
				})
				countedTuple[tuple] = true
			}
		}

		for _, el := range bestElephant[iface] {
			if countedTuple[el.tuple] {
				continue
			}
			if !validQueueSet[el.queueID] {
				continue
			}
			elephantsByQueue[el.queueID] = append(elephantsByQueue[el.queueID], el)
			countedTuple[el.tuple] = true
		}

		moves := planRebalanceMoves(
			validQueues,
			queueToWorkerByIface[iface],
			b.lastWorkerCPU,
			b.workerCPUEpoch,
			b.lastCPUMoveEpoch[iface],
			elephantsByQueue,
			b.managedRules[iface],
			b.ineffectiveUntil[iface],
			b.unsupportedFlowTypes[iface],
			now,
		)
		if len(moves) > 0 {
			moveBatches = append(moveBatches, ifaceMoveBatch{
				iface: iface,
				moves: moves,
			})
		}
	}

	return deletesToRun, moveBatches, planGen, curSnap
}

func (b *flowSteeringBalancer) inMigrationGrace(rule *managedFlowRule, curSnap uint64, now time.Time) bool {
	if rule == nil {
		return false
	}
	if curSnap >= rule.steeredSnap && (curSnap-rule.steeredSnap) <= flowSteerMigrationGraceSnaps {
		return now.Sub(rule.steeredAt) < flowSteerMigrationGraceMaxWall
	}
	return false
}

func statusSnapshotSequence(status dpuserspace.ProcessStatus) (uint64, bool) {
	if status.HelperStatusMeasurementSequence != nil && *status.HelperStatusMeasurementSequence != 0 {
		return *status.HelperStatusMeasurementSequence, true
	}
	if status.HelperStatusObservationSequence != 0 {
		return status.HelperStatusObservationSequence, false
	}
	return 0, false
}

func statusControlReady(status dpuserspace.ProcessStatus) bool {
	if status.HelperStatusStale {
		return false
	}
	if !status.CtrlEnabled {
		return false
	}
	for _, reason := range status.CtrlHoldReasons {
		if strings.Contains(strings.ToLower(reason), "link cycle") || strings.EqualFold(reason, "link_cycle") {
			return false
		}
	}
	return true
}

func (b *flowSteeringBalancer) updateWorkerCPULocked(runtime []dpuserspace.WorkerRuntimeStatus) {
	if len(runtime) == 0 {
		clear(b.prevWorkerRuntime)
		clear(b.lastWorkerCPU)
		return
	}
	seenWorkers := make(map[uint32]struct{}, len(runtime))
	advanced := false
	for _, w := range runtime {
		seenWorkers[w.WorkerID] = struct{}{}
		prev, ok := b.prevWorkerRuntime[w.WorkerID]
		b.prevWorkerRuntime[w.WorkerID] = flowSteerWorkerSample{
			wallNS:   w.WallNS,
			activeNS: w.ActiveNS,
		}
		if !ok {
			continue
		}
		if w.WallNS < prev.wallNS || w.ActiveNS < prev.activeNS {
			delete(b.lastWorkerCPU, w.WorkerID)
			continue
		}
		if w.WallNS == prev.wallNS {
			continue
		}
		util := float64(w.ActiveNS-prev.activeNS) / float64(w.WallNS-prev.wallNS)
		if util < 0 {
			util = 0
		} else if util > 1 {
			util = 1
		}
		b.lastWorkerCPU[w.WorkerID] = util
		advanced = true
	}
	if advanced {
		b.workerCPUEpoch++
	}
	for wid := range b.prevWorkerRuntime {
		if _, ok := seenWorkers[wid]; !ok {
			delete(b.prevWorkerRuntime, wid)
			delete(b.lastWorkerCPU, wid)
		}
	}
}

func (b *flowSteeringBalancer) validQueuesForInterface(
	iface string,
	boundQueues map[uint32]uint32,
	sawAnyBinding bool,
) ([]uint32, map[uint32]uint32) {
	// Fail closed: live userspace-dp always reports Bindings; never fabricate
	// target queues when no binding rows were observed for this interface.
	if !sawAnyBinding || len(boundQueues) == 0 {
		return nil, nil
	}
	ifaceQueues, err := b.nic.readQueueCount(iface)
	if err != nil || ifaceQueues <= 0 {
		return nil, nil
	}
	numQueues := b.workers
	if ifaceQueues < numQueues {
		numQueues = ifaceQueues
	}
	if stride := int(dataplane.BindingQueuesPerIface); stride > 0 && numQueues > stride {
		numQueues = stride
	}
	if numQueues <= 0 {
		return nil, nil
	}

	valid := make([]uint32, 0, len(boundQueues))
	qToW := make(map[uint32]uint32, len(boundQueues))
	for q, wid := range boundQueues {
		if int(q) < numQueues {
			valid = append(valid, q)
			qToW[q] = wid
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i] < valid[j] })
	return valid, qToW
}

func (b *flowSteeringBalancer) collectInvalidQueueRuleDeletesLocked(
	iface string,
	validQueueSet map[uint32]bool,
) []pendingRuleDelete {
	rules := b.managedRules[iface]
	if len(rules) == 0 {
		return nil
	}
	var toDelete []flowSteerTuple
	for tuple, rule := range rules {
		if !validQueueSet[rule.targetQueue] {
			toDelete = append(toDelete, tuple)
		}
	}
	if len(toDelete) == 0 {
		return nil
	}
	sort.Slice(toDelete, func(i, j int) bool { return flowSteerTupleLess(toDelete[i], toDelete[j]) })
	out := make([]pendingRuleDelete, 0, len(toDelete))
	for _, tuple := range toDelete {
		rule := rules[tuple]
		out = append(out, pendingRuleDelete{iface: iface, ruleID: rule.ruleID, tuple: tuple, targetQueue: rule.targetQueue})
		delete(rules, tuple)
	}
	if len(rules) == 0 {
		delete(b.managedRules, iface)
	}
	return out
}

func (b *flowSteeringBalancer) collectGCRuleDeletesLocked(
	iface string,
	seen map[flowSteerTuple]struct{},
	now time.Time,
) []pendingRuleDelete {
	rules := b.managedRules[iface]
	if len(rules) == 0 {
		return nil
	}
	var toDelete []flowSteerTuple
	for tuple, rule := range rules {
		if _, ok := seen[tuple]; ok {
			rule.missedTicks = 0
			rule.truncatedIdleTicks = 0
			rule.lastActiveAt = now
			continue
		}
		rule.missedTicks++
		if rule.missedTicks >= flowSteerMissedTicksGC {
			toDelete = append(toDelete, tuple)
		}
	}
	return b.removeManagedTuplesLocked(iface, toDelete)
}

// collectTruncatedGCRuleDeletesLocked performs safe, bounded reclamation while
// an interface's FlowWorkerMap snapshot is truncated (#20058): short omissions
// do not trigger immediate absence deletes, while rules whose flow has made no
// forward byte progress for both flowSteerTruncatedIdleTicksGC snapshots and
// flowSteerTruncatedRuleTTL wall time are reclaimed so slots never leak forever.
func (b *flowSteeringBalancer) collectTruncatedGCRuleDeletesLocked(
	iface string,
	seen map[flowSteerTuple]struct{},
	progressed map[flowSteerTuple]bool,
	hadPrev map[flowSteerTuple]bool,
	now time.Time,
) []pendingRuleDelete {
	rules := b.managedRules[iface]
	if len(rules) == 0 {
		return nil
	}
	var toDelete []flowSteerTuple
	for tuple, rule := range rules {
		if rule.lastActiveAt.IsZero() {
			rule.lastActiveAt = rule.steeredAt
			if rule.lastActiveAt.IsZero() {
				rule.lastActiveAt = now
			}
		}
		if progressed[tuple] {
			rule.missedTicks = 0
			rule.truncatedIdleTicks = 0
			rule.lastActiveAt = now
			continue
		}
		if _, ok := seen[tuple]; ok && !hadPrev[tuple] {
			// First observation of this tuple since baseline reset; establish
			// baseline before counting idle ticks.
			rule.lastActiveAt = now
			continue
		}
		rule.truncatedIdleTicks++
		if rule.truncatedIdleTicks >= flowSteerTruncatedIdleTicksGC &&
			now.Sub(rule.lastActiveAt) >= flowSteerTruncatedRuleTTL {
			toDelete = append(toDelete, tuple)
		}
	}
	return b.removeManagedTuplesLocked(iface, toDelete)
}

func (b *flowSteeringBalancer) removeManagedTuplesLocked(
	iface string,
	toDelete []flowSteerTuple,
) []pendingRuleDelete {
	rules := b.managedRules[iface]
	if len(toDelete) == 0 || len(rules) == 0 {
		return nil
	}
	sort.Slice(toDelete, func(i, j int) bool { return flowSteerTupleLess(toDelete[i], toDelete[j]) })
	out := make([]pendingRuleDelete, 0, len(toDelete))
	for _, tuple := range toDelete {
		rule := rules[tuple]
		out = append(out, pendingRuleDelete{iface: iface, ruleID: rule.ruleID, tuple: tuple, targetQueue: rule.targetQueue})
		delete(rules, tuple)
	}
	if len(rules) == 0 {
		delete(b.managedRules, iface)
	}
	return out
}

func (b *flowSteeringBalancer) enqueueAllManagedRulesLocked() {
	if len(b.managedRules) == 0 {
		return
	}
	ifaces := make([]string, 0, len(b.managedRules))
	for iface := range b.managedRules {
		ifaces = append(ifaces, iface)
	}
	sort.Strings(ifaces)
	for _, iface := range ifaces {
		b.enqueueInterfaceManagedRulesLocked(iface)
	}
}

func (b *flowSteeringBalancer) enqueueInterfaceManagedRulesLocked(iface string) {
	rules := b.managedRules[iface]
	if len(rules) == 0 {
		delete(b.managedRules, iface)
		return
	}
	tuples := make([]flowSteerTuple, 0, len(rules))
	for tuple := range rules {
		tuples = append(tuples, tuple)
	}
	sort.Slice(tuples, func(i, j int) bool { return flowSteerTupleLess(tuples[i], tuples[j]) })
	for _, tuple := range tuples {
		rule := rules[tuple]
		b.pendingDeletes = append(b.pendingDeletes, pendingRuleDelete{
			iface:       iface,
			ruleID:      rule.ruleID,
			tuple:       tuple,
			targetQueue: rule.targetQueue,
		})
	}
	delete(b.managedRules, iface)
}

func (b *flowSteeringBalancer) collectAllDeletesLocked() []pendingRuleDelete {
	b.enqueueAllManagedRulesLocked()
	if len(b.pendingDeletes) == 0 {
		return nil
	}
	out := b.pendingDeletes
	b.pendingDeletes = nil
	return out
}

func (b *flowSteeringBalancer) drainPendingDeletes(ctx context.Context) {
	now := b.now()
	b.stateMu.Lock()
	if len(b.pendingDeletes) == 0 {
		b.stateMu.Unlock()
		return
	}
	var ready, deferred []pendingRuleDelete
	for _, del := range b.pendingDeletes {
		if del.nextAttempt.IsZero() || !now.Before(del.nextAttempt) {
			ready = append(ready, del)
		} else {
			deferred = append(deferred, del)
		}
	}
	b.pendingDeletes = deferred
	b.stateMu.Unlock()

	if len(ready) == 0 {
		return
	}
	b.executeDeletesOffLock(ctx, ready)
}

func (b *flowSteeringBalancer) executeDeletesOffLock(ctx context.Context, deletes []pendingRuleDelete) {
	var requeue []pendingRuleDelete
	for i, del := range deletes {
		if ctx.Err() != nil || b.stopped.Load() {
			// Preserve remaining unattempted deletes for shutdown cleanup.
			requeue = append(requeue, deletes[i:]...)
			break
		}
		err := b.nic.deleteRule(ctx, del.iface, del.ruleID)
		if err == nil {
			slog.Debug("flow-steering: deleted ntuple rule", "iface", del.iface, "rule_id", del.ruleID)
			continue
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			requeue = append(requeue, deletes[i:]...)
			break
		}
		if isEthtoolRuleAbsentErr(err) {
			slog.Debug("flow-steering: ntuple rule already absent on delete",
				"iface", del.iface, "rule_id", del.ruleID)
			continue
		}
		if isEthtoolPermanentUnsupportedErr(err) {
			slog.Warn("flow-steering: ntuple rule delete unsupported on interface, dropping delete",
				"iface", del.iface, "rule_id", del.ruleID, "err", err)
			continue
		}
		del.retries++
		if del.retries < flowSteerMaxDeleteRetries {
			delay := expBackoff(flowSteerDeleteRetryInit, flowSteerDeleteRetryMax, del.retries)
			del.nextAttempt = b.now().Add(delay)
			requeue = append(requeue, del)
			slog.Warn("flow-steering: transient ntuple rule delete failure, scheduling retry",
				"iface", del.iface, "rule_id", del.ruleID, "retry", del.retries, "err", err)
		} else {
			slog.Warn("flow-steering: dropping ntuple rule delete after max retries",
				"iface", del.iface, "rule_id", del.ruleID, "retries", del.retries, "err", err)
		}
	}

	if len(requeue) > 0 {
		b.stateMu.Lock()
		b.pendingDeletes = append(b.pendingDeletes, requeue...)
		b.stateMu.Unlock()
	}
	b.persistJournalSnapshot()
}

func (b *flowSteeringBalancer) executeMoveBatchesOffLock(
	ctx context.Context,
	batches []ifaceMoveBatch,
	planGen uint64,
	planSnap uint64,
) {
	for _, batch := range batches {
		iface := batch.iface
		for _, mv := range batch.moves {
			if ctx.Err() != nil || b.stopped.Load() {
				return
			}
			// Verify config generation is still current before mutating NIC state.
			if !b.configCurrent(planGen, iface) {
				return
			}

			// Re-steer replacement: delete old rule FIRST.
			if mv.hasOldRule {
				if err := b.nic.deleteRule(ctx, iface, mv.oldRuleID); err != nil {
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						return
					}
					if isEthtoolPermanentUnsupportedErr(err) {
						slog.Warn("flow-steering: ntuple rule delete unsupported during replace, disabling interface",
							"iface", iface, "rule_id", mv.oldRuleID, "err", err)
						b.markInterfacePermanentUnsupported(iface, planGen)
						b.drainPendingDeletes(ctx)
						b.drainPendingNtupleRestores(ctx)
						break
					}
					if isEthtoolRuleAbsentErr(err) {
						// Rule already gone from NIC: drop stale entry and proceed to install.
						b.removeManagedRuleIfID(iface, mv.tuple, mv.oldRuleID)
					} else {
						// Transient delete failure: keep retry debt and skip inserting duplicate.
						b.removeManagedRuleIfID(iface, mv.tuple, mv.oldRuleID)
						b.enqueuePendingDelete(pendingRuleDelete{
							iface:       iface,
							ruleID:      mv.oldRuleID,
							tuple:       mv.tuple,
							targetQueue: mv.fromQueue,
							retries:     1,
							nextAttempt: b.now().Add(flowSteerDeleteRetryInit),
						})
						b.persistJournalSnapshot()
						slog.Warn("flow-steering: transient delete failure before re-steer; deferring replace",
							"iface", iface, "rule_id", mv.oldRuleID, "err", err)
						continue
					}
				} else {
					b.removeManagedRuleIfID(iface, mv.tuple, mv.oldRuleID)
				}
			}

			if ctx.Err() != nil || b.stopped.Load() || !b.configCurrent(planGen, iface) {
				return
			}

			ruleID, err := b.nic.addRule(ctx, iface, mv.tuple, mv.toQueue)
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return
				}
				if isEthtoolPermanentUnsupportedErr(err) {
					if b.recordPerFlowTypeUnsupported(iface, planGen, mv.tuple.flowType) {
						slog.Warn("flow-steering: ntuple rule install unsupported for flow type, skipping flow type",
							"iface", iface, "flow_type", mv.tuple.flowType, "err", err)
						continue
					}
					slog.Warn("flow-steering: ntuple rule install unsupported, disabling interface and reclaiming rules",
						"iface", iface, "flow_type", mv.tuple.flowType, "err", err)
					b.markInterfacePermanentUnsupported(iface, planGen)
					b.drainPendingDeletes(ctx)
					b.drainPendingNtupleRestores(ctx)
					break
				}
				if isEthtoolNoSpaceErr(err) {
					b.recordInstallBackoff(iface, flowSteerNoSpaceBackoffInit, flowSteerNoSpaceBackoffMax)
					slog.Warn("flow-steering: ntuple table full (ENOSPC), backing off interface",
						"iface", iface, "err", err)
					break
				}
				b.recordInstallBackoff(iface, flowSteerInstallBackoffInit, flowSteerInstallBackoffMax)
				slog.Warn("flow-steering: ntuple rule install failed, backing off interface",
					"iface", iface, "flow_type", mv.tuple.flowType,
					"from_queue", mv.fromQueue, "to_queue", mv.toQueue, "err", err)
				break
			}

			// Commit the new managed rule under stateMu. If config changed or
			// shutdown began while addRule was in flight, roll back the
			// just-inserted rule immediately via executeDeletesOffLock so any
			// transient rollback error keeps retry debt instead of leaking.
			committed := b.commitInstalledRule(iface, planGen, mv, ruleID, planSnap, b.now())
			if !committed {
				if ctx.Err() == nil {
					b.executeDeletesOffLock(ctx, []pendingRuleDelete{{iface: iface, ruleID: ruleID, tuple: mv.tuple, targetQueue: mv.toQueue}})
				} else {
					b.enqueuePendingDelete(pendingRuleDelete{iface: iface, ruleID: ruleID, tuple: mv.tuple, targetQueue: mv.toQueue})
					b.persistJournalSnapshot()
				}
				return
			}
			b.persistJournalSnapshot()
			slog.Debug("flow-steering: steered elephant flow",
				"iface", iface, "rule_id", ruleID,
				"flow_type", mv.tuple.flowType,
				"src", mv.tuple.srcIP, "src_port", mv.tuple.srcPort,
				"dst", mv.tuple.dstIP, "dst_port", mv.tuple.dstPort,
				"from_queue", mv.fromQueue, "to_queue", mv.toQueue)
		}
	}
}

func (b *flowSteeringBalancer) configCurrent(gen uint64, iface string) bool {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.stopped.Load() || !b.enabled || b.workers <= 1 || b.configGen != gen {
		return false
	}
	return slices.Contains(b.allowed, iface)
}

func (b *flowSteeringBalancer) removeManagedRuleIfID(iface string, tuple flowSteerTuple, ruleID uint32) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if rules := b.managedRules[iface]; rules != nil {
		if cur, ok := rules[tuple]; ok && cur.ruleID == ruleID {
			delete(rules, tuple)
			if len(rules) == 0 {
				delete(b.managedRules, iface)
			}
		}
	}
}

func (b *flowSteeringBalancer) enqueuePendingDelete(del pendingRuleDelete) {
	b.stateMu.Lock()
	b.pendingDeletes = append(b.pendingDeletes, del)
	b.stateMu.Unlock()
}

func (b *flowSteeringBalancer) markInterfacePermanentUnsupported(iface string, gen uint64) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.configGen != gen {
		return
	}
	b.ifaceProbe[iface] = flowSteerProbeEntry{status: flowSteerProbeUnsupportedPermanent}
	// Enqueue any already-managed rules on iface for deletion so disabling the
	// interface never strands rules installed earlier (#20279), and queue
	// rx-ntuple-filter restoration if we turned it on (#20281).
	b.enqueueInterfaceManagedRulesLocked(iface)
	b.enqueueInterfaceNtupleRestoreLocked(iface)
}

func (b *flowSteeringBalancer) enqueueInterfaceNtupleRestoreLocked(iface string) {
	if !b.ntupleOwned[iface] {
		return
	}
	delete(b.ntupleOwned, iface)
	b.pendingNtupleRestores[iface] = struct{}{}
}

func (b *flowSteeringBalancer) enqueueAllNtupleRestoresLocked() {
	for iface := range b.ntupleOwned {
		b.pendingNtupleRestores[iface] = struct{}{}
	}
	clear(b.ntupleOwned)
}

func (b *flowSteeringBalancer) collectAllNtupleRestoresLocked() []string {
	if len(b.pendingNtupleRestores) == 0 {
		return nil
	}
	out := make([]string, 0, len(b.pendingNtupleRestores))
	for iface := range b.pendingNtupleRestores {
		out = append(out, iface)
	}
	sort.Strings(out)
	clear(b.pendingNtupleRestores)
	return out
}

func (b *flowSteeringBalancer) drainPendingNtupleRestores(ctx context.Context) {
	restorer, ok := b.nic.(flowSteerNtupleRestorer)
	if !ok {
		return
	}
	b.stateMu.Lock()
	if len(b.pendingNtupleRestores) == 0 {
		b.stateMu.Unlock()
		return
	}
	pendingDeleteIfaces := make(map[string]bool, len(b.pendingDeletes))
	for _, del := range b.pendingDeletes {
		pendingDeleteIfaces[del.iface] = true
	}
	var ready []string
	for iface := range b.pendingNtupleRestores {
		if len(b.managedRules[iface]) > 0 || pendingDeleteIfaces[iface] {
			// Wait until every daemon-owned rule on iface is deleted first.
			continue
		}
		ready = append(ready, iface)
	}
	sort.Strings(ready)
	for _, iface := range ready {
		delete(b.pendingNtupleRestores, iface)
	}
	b.stateMu.Unlock()

	var requeue []string
	for i, iface := range ready {
		if ctx.Err() != nil || b.stopped.Load() {
			requeue = append(requeue, ready[i:]...)
			break
		}
		if err := restorer.disableNtuple(ctx, iface); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				requeue = append(requeue, ready[i:]...)
				break
			}
			slog.Warn("flow-steering: failed to restore rx-ntuple-filter, retaining retry debt",
				"iface", iface, "err", err)
			requeue = append(requeue, iface)
		} else {
			slog.Debug("flow-steering: restored rx-ntuple-filter to off", "iface", iface)
		}
	}
	if len(requeue) > 0 {
		b.stateMu.Lock()
		for _, iface := range requeue {
			if !b.ntupleOwned[iface] {
				b.pendingNtupleRestores[iface] = struct{}{}
			}
		}
		b.stateMu.Unlock()
	}
}

// recordPerFlowTypeUnsupported distinguishes a per-flow-type driver refusal
// (for example, i40e rejecting UDP after accepting TCP) from whole-interface
// incapacity (#20279). Returns true iff iface has already succeeded on another
// flow type and flowType was recorded as unsupported without disabling iface.
func (b *flowSteeringBalancer) recordPerFlowTypeUnsupported(iface string, gen uint64, flowType string) bool {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.configGen != gen || flowType == "" {
		return false
	}
	installed := b.installedFlowTypes[iface]
	if len(installed) == 0 || installed[flowType] {
		return false
	}
	if b.unsupportedFlowTypes[iface] == nil {
		b.unsupportedFlowTypes[iface] = make(map[string]bool)
	}
	b.unsupportedFlowTypes[iface][flowType] = true
	return true
}

func (b *flowSteeringBalancer) recordInstallBackoff(iface string, initDelay, maxDelay time.Duration) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	entry := b.installBackoff[iface]
	entry.failures++
	entry.nextAttempt = b.now().Add(expBackoff(initDelay, maxDelay, entry.failures))
	b.installBackoff[iface] = entry
}

func (b *flowSteeringBalancer) commitInstalledRule(
	iface string,
	gen uint64,
	mv plannedSteerMove,
	ruleID uint32,
	snap uint64,
	now time.Time,
) bool {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.stopped.Load() || !b.enabled || b.workers <= 1 || b.configGen != gen || !slices.Contains(b.allowed, iface) {
		return false
	}
	if int(mv.toQueue) >= b.workers {
		return false
	}
	rules := b.managedRules[iface]
	if rules == nil {
		rules = make(map[flowSteerTuple]*managedFlowRule)
		b.managedRules[iface] = rules
	}
	if _, exists := rules[mv.tuple]; !exists && len(rules) >= flowSteerMaxRulesPerIface {
		return false
	}
	rules[mv.tuple] = &managedFlowRule{
		ruleID:       ruleID,
		targetQueue:  mv.toQueue,
		steeredAt:    now,
		lastActiveAt: now,
		steeredSnap:  snap,
		missedTicks:  0,
	}
	if b.installedFlowTypes[iface] == nil {
		b.installedFlowTypes[iface] = make(map[string]bool)
	}
	b.installedFlowTypes[iface][mv.tuple.flowType] = true
	delete(b.installBackoff, iface)
	if b.workerCPUEpoch > 0 {
		if b.lastCPUMoveEpoch[iface] == nil {
			b.lastCPUMoveEpoch[iface] = make(map[uint32]uint64)
		}
		b.lastCPUMoveEpoch[iface][mv.fromQueue] = b.workerCPUEpoch
		b.lastCPUMoveEpoch[iface][mv.toQueue] = b.workerCPUEpoch
	}
	return true
}

// probeInterface checks whether iface supports hardware ntuple rules via
// native SIOCETHTOOL capability probing without gating on driver name (#9040).
func (b *flowSteeringBalancer) probeInterface(ctx context.Context, iface string, gen uint64) flowSteerProbeStatus {
	if ctx.Err() != nil || b.stopped.Load() {
		return flowSteerProbeTransientFail
	}
	outcome, err := b.nic.probeAndEnableNtuple(ctx, iface, func() bool {
		return ctx.Err() == nil && !b.stopped.Load() && b.configCurrent(gen, iface)
	})
	switch outcome {
	case flowSteerProbeSupported:
		slog.Info("flow-steering: hardware ntuple flow steering enabled", "iface", iface)
	case flowSteerProbeUnsupportedPermanent:
		slog.Debug("flow-steering: hardware ntuple unsupported, skipping interface",
			"iface", iface, "err", err)
	default:
		slog.Debug("flow-steering: transient hardware ntuple probe error, will retry with backoff",
			"iface", iface, "err", err)
	}
	return outcome
}

func (b *flowSteeringBalancer) commitProbeOutcome(iface string, gen uint64, outcome flowSteerProbeStatus, now time.Time) {
	ownedNow := false
	if restorer, ok := b.nic.(flowSteerNtupleRestorer); ok {
		ownedNow = restorer.ntupleEnabledByUs(iface)
	}

	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.stopped.Load() || !b.enabled || b.configGen != gen || !slices.Contains(b.allowed, iface) {
		if ownedNow {
			b.pendingNtupleRestores[iface] = struct{}{}
		}
		return
	}
	switch outcome {
	case flowSteerProbeSupported:
		b.ifaceProbe[iface] = flowSteerProbeEntry{status: flowSteerProbeSupported}
		if ownedNow {
			b.ntupleOwned[iface] = true
			delete(b.pendingNtupleRestores, iface)
		}
	case flowSteerProbeUnsupportedPermanent:
		b.ifaceProbe[iface] = flowSteerProbeEntry{status: flowSteerProbeUnsupportedPermanent}
		if ownedNow {
			b.pendingNtupleRestores[iface] = struct{}{}
		}
	case flowSteerProbeTransientFail:
		prev := b.ifaceProbe[iface]
		prev.status = flowSteerProbeTransientFail
		prev.failures++
		prev.nextAttempt = now.Add(expBackoff(flowSteerProbeBackoffInit, flowSteerProbeBackoffMax, prev.failures))
		b.ifaceProbe[iface] = prev
		if ownedNow {
			b.pendingNtupleRestores[iface] = struct{}{}
		}
	}
}

func expBackoff(initial, maxDelay time.Duration, failures int) time.Duration {
	if failures <= 1 {
		return initial
	}
	d := initial
	for i := 1; i < failures; i++ {
		if d >= maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	if d > maxDelay {
		return maxDelay
	}
	return d
}

// ─── Daemon lifecycle integration ────────────────────────────────────────────

func (d *Daemon) userspaceDataplaneStatus() (dpuserspace.ProcessStatus, error) {
	if d == nil {
		return dpuserspace.ProcessStatus{}, errFlowSteerNoUserspaceDP
	}
	rt := d.dataplane()
	if rt == nil {
		return dpuserspace.ProcessStatus{}, errFlowSteerNoUserspaceDP
	}
	provider, ok := dataplane.Unwrap(rt).(userspaceStatusProvider)
	if !ok {
		return dpuserspace.ProcessStatus{}, errFlowSteerNoUserspaceDP
	}
	return provider.Status()
}

// reconcileFlowSteering synchronizes the daemon-owned hardware flow-steering
// balancer with the active userspace-dp config (called beside
// reapplyRSSIndirection in daemon_apply_tail.go and on bootstrap entry).
// Runs in O(1) with zero ioctl I/O under d.applySem.
func (d *Daemon) reconcileFlowSteering(enabled bool, workers int, allowed []string) {
	if d == nil {
		return
	}
	d.flowSteeringMu.Lock()
	if d.flowSteeringStopped {
		d.flowSteeringMu.Unlock()
		return
	}
	b := d.flowSteering
	if b == nil {
		if !enabled || workers <= 1 || len(allowed) == 0 {
			parentCtx := d.daemonCtx
			d.flowSteeringMu.Unlock()
			// Even when flow steering starts disabled, reclaim any orphan
			// rules journaled by a prior crashed daemon asynchronously off
			// d.applySem (#20059).
			scheduleDisabledFlowSteerOrphanCleanup(parentCtx, defaultFlowSteerJournalPath)
			return
		}
		b = newFlowSteeringBalancer(newIoctlFlowSteerNIC(), d.userspaceDataplaneStatus)
		b.journalPath = defaultFlowSteerJournalPath
		d.flowSteering = b
	}
	parentCtx := d.daemonCtx
	d.flowSteeringMu.Unlock()

	b.Reconcile(enabled, workers, allowed)
	if enabled && workers > 1 && len(allowed) > 0 && parentCtx != nil {
		b.Start(parentCtx)
	}
}

// cancelFlowSteering non-blockingly cancels the flow-steering loop during
// shutdown Tier 0 so it stops polling the dataplane before Tier 2 closes it.
func (d *Daemon) cancelFlowSteering() {
	if d == nil {
		return
	}
	d.flowSteeringMu.Lock()
	d.flowSteeringStopped = true
	b := d.flowSteering
	d.flowSteeringMu.Unlock()
	if b != nil {
		b.Cancel()
	}
}

// stopFlowSteering cancels, joins, and removes all daemon-managed hardware
// ntuple flow-steering rules within shutdownFlowSteeringStopCap. Safe to call
// repeatedly and guaranteed a 0 ns no-op after stopFlowSteeringWithBudget has
// already latched shutdown (#19108).
func (d *Daemon) stopFlowSteering() {
	d.stopFlowSteeringWithBudget(shutdownFlowSteeringStopCap)
}

// stopFlowSteeringWithBudget latches shutdown, detaches the balancer, cancels
// its loop, and bounds join + rule cleanup to min(budget, shutdownFlowSteeringStopCap)
// (#19108). A non-positive budget still latches and detaches immediately so
// Run()'s defensive defer returns in 0 ns without re-waiting.
func (d *Daemon) stopFlowSteeringWithBudget(budget time.Duration) bool {
	if d == nil {
		return true
	}
	d.flowSteeringMu.Lock()
	if d.flowSteeringStopped && d.flowSteering == nil {
		d.flowSteeringMu.Unlock()
		return true
	}
	d.flowSteeringStopped = true
	b := d.flowSteering
	d.flowSteering = nil
	d.flowSteeringMu.Unlock()

	if b == nil {
		return true
	}
	b.Cancel()

	wait := clampBudget(budget, shutdownFlowSteeringStopCap)
	if wait <= 0 {
		slog.Warn("shutdown: skipping flow-steering stop join because shutdown budget is exhausted",
			"issue", "#19108")
		return false
	}
	return b.StopWithBudget(wait)
}
