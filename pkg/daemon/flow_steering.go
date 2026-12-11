// Package daemon implements the xpf daemon lifecycle.
//
// This file implements hardware ethtool -N / ntuple elephant-flow RX-ring
// balancing for the userspace AF_XDP dataplane.
//
// On multi-queue NICs with AF_XDP zero-copy (e.g. mlx5_core ConnectX-6 with
// 6 RX rings), RSS hashing of a modest number of parallel elephant flows
// (such as iperf3 -P 12) frequently lands unevenly across queues (e.g.
// [1, 2, 3, 6, 0, 0]), starving idle cores while piling flows onto a single
// core. Because userspace-dp replicates sessions as WorkerLocalImport across
// all workers, merges sibling counters lock-free, keeps sessions alive across
// worker moves, and relays FIN/RST cleanly, steering an active elephant flow
// to a less-loaded RX ring via hardware ntuple filtering (`ethtool -N`) is
// mid-flow safe and incurs zero dataplane hot-path cost.
//
// Design invariants:
//   - Capability-probed per interface via `ethtool -k` / `-K` / `-n` — never
//     gated on driver name (#9040). Unsupported / fixed-off interfaces cache
//     unsupported and incur zero further ethtool or status-socket work.
//   - Scoped strictly to the userspace-dp binding allowlist (`rssAllowed`),
//     matching `reapplyRSSIndirection`.
//   - Never passes `vlan <id>` to `ethtool -N` (mlx5_core rejects `vlan` with
//     EINVAL and parses inner L3/L4 automatically on the parent physical netdev).
//   - Tracks only rule IDs installed by this balancer (capped at 128 per
//     interface) and deletes ONLY daemon-owned rules on flow GC, interface
//     removal, kill switch, or daemon shutdown.
package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const (
	flowSteerTickInterval     = 250 * time.Millisecond
	flowSteerElephantBPS      = 50_000_000.0 // 50 Mbps
	flowSteerCooldown         = 5 * time.Second
	flowSteerMigrationGrace   = 3 * flowSteerTickInterval
	flowSteerMissedTicksGC    = 4 // ~1s absent from FlowWorkerMap
	flowSteerMaxRulesPerIface = 128
	flowSteerCPUSatHigh       = 0.80
	flowSteerCPUSatLow        = 0.65
)

var errFlowSteerNoUserspaceDP = errors.New("userspace dataplane unavailable")

// flowSteerExecutor abstracts ethtool invocation and sysfs RX-queue
// enumeration so unit tests can inject a deterministic fake without touching
// the real ethtool binary or sysfs (mirroring rssExecutor in rss_indirection.go).
type flowSteerExecutor interface {
	runEthtool(args ...string) ([]byte, error)
	readQueueCount(iface string) (int, error)
}

// realFlowSteerExecutor is the production implementation of flowSteerExecutor.
type realFlowSteerExecutor struct{}

func (realFlowSteerExecutor) runEthtool(args ...string) ([]byte, error) {
	return runCommandTimeout("ethtool", args...)
}

func (realFlowSteerExecutor) readQueueCount(iface string) (int, error) {
	return (realRSSExecutor{}).readQueueCount(iface)
}

// userspaceStatusProvider matches the userspace dataplane adapter's live
// Status() method without pulling concrete adapter types into daemon internals.
type userspaceStatusProvider interface {
	Status() (dpuserspace.ProcessStatus, error)
}

// flowSteerStatusFn fetches the live userspace ProcessStatus snapshot.
// Returning errFlowSteerNoUserspaceDP indicates no userspace dataplane is
// currently active (silent no-op).
type flowSteerStatusFn func() (dpuserspace.ProcessStatus, error)

// flowSteerTuple is a validated, canonical pre-NAT ingress 5-tuple suitable
// for an `ethtool -N` hardware ntuple rule.
type flowSteerTuple struct {
	flowType string // "tcp4", "udp4", "tcp6", "udp6"
	srcIP    string
	dstIP    string
	srcPort  uint16
	dstPort  uint16
}

func flowSteerTupleLess(a, b flowSteerTuple) bool {
	if a.flowType != b.flowType {
		return a.flowType < b.flowType
	}
	if a.srcIP != b.srcIP {
		return a.srcIP < b.srcIP
	}
	if a.dstIP != b.dstIP {
		return a.dstIP < b.dstIP
	}
	if a.srcPort != b.srcPort {
		return a.srcPort < b.srcPort
	}
	return a.dstPort < b.dstPort
}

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

type managedFlowRule struct {
	ruleID      uint32
	targetQueue uint32
	steeredAt   time.Time
	missedTicks int
}

type activeElephant struct {
	tuple         flowSteerTuple
	queueID       uint32
	rateBPS       float64
	observedBytes uint64
}

type plannedSteerMove struct {
	fromQueue uint32
	toQueue   uint32
	tuple     flowSteerTuple
}

type ntupleFeatureState uint8

const (
	ntupleFeatureUnknown ntupleFeatureState = iota
	ntupleFeatureOn
	ntupleFeatureOff
	ntupleFeatureFixedOff
)

// flowSteeringBalancer periodically inspects userspace-dp FlowWorkerMap and
// WorkerRuntime snapshots and installs/GCs hardware `ethtool -N` ntuple rules
// to spread active elephant flows evenly across bound RX queues.
type flowSteeringBalancer struct {
	execer       flowSteerExecutor
	statusFn     flowSteerStatusFn
	nowFn        func() time.Time
	tickInterval time.Duration

	// stopped is set atomically by Cancel/Stop so ticks and Reconcile observe
	// shutdown immediately without contending on stateMu.
	stopped atomic.Bool

	// lifecycleMu guards goroutine start/cancel/join state only. Never nested
	// with stateMu.
	lifecycleMu sync.Mutex
	started     bool
	cancel      context.CancelFunc
	done        chan struct{}

	// stateMu guards configuration, capability cache, rate baselines, and
	// managed hardware rules. Never held across statusFn() or goroutine joins.
	stateMu           sync.Mutex
	enabled           bool
	workers           int
	allowed           []string
	ifaceCap          map[string]bool
	prevBytes         map[flowSteerBaselineKey]flowSteerBaseline
	prevWorkerRuntime map[uint32]flowSteerWorkerSample
	lastWorkerCPU     map[uint32]float64
	managedRules      map[string]map[flowSteerTuple]*managedFlowRule
}

func newFlowSteeringBalancer(execer flowSteerExecutor, statusFn flowSteerStatusFn) *flowSteeringBalancer {
	if execer == nil {
		execer = realFlowSteerExecutor{}
	}
	return &flowSteeringBalancer{
		execer:            execer,
		statusFn:          statusFn,
		nowFn:             time.Now,
		tickInterval:      flowSteerTickInterval,
		ifaceCap:          make(map[string]bool),
		prevBytes:         make(map[flowSteerBaselineKey]flowSteerBaseline),
		prevWorkerRuntime: make(map[uint32]flowSteerWorkerSample),
		lastWorkerCPU:     make(map[uint32]float64),
		managedRules:      make(map[string]map[flowSteerTuple]*managedFlowRule),
	}
}

func (b *flowSteeringBalancer) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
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
			case <-ticker.C:
				b.tick()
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
	b.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Stop cancels and joins the background goroutine and deletes all
// daemon-managed `ethtool -N` rules across all interfaces. Idempotent.
func (b *flowSteeringBalancer) Stop() {
	if b == nil {
		return
	}
	b.stopped.Store(true)
	b.lifecycleMu.Lock()
	cancel := b.cancel
	done := b.done
	b.cancel = nil
	b.done = nil
	b.started = false
	b.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}

	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	b.deleteAllManagedRulesLocked()
	b.enabled = false
	b.workers = 0
	b.allowed = nil
	clear(b.prevBytes)
	clear(b.prevWorkerRuntime)
	clear(b.lastWorkerCPU)
}

// Reconcile updates the balancer's active configuration from the daemon's
// apply path (beside reapplyRSSIndirection). When disabled, workers <= 1, or
// allowed is empty, all daemon-managed rules are deleted immediately. When an
// interface leaves allowed, its managed rules and cached capability are
// cleared immediately.
func (b *flowSteeringBalancer) Reconcile(enabled bool, workers int, allowed []string) {
	if b == nil || b.stopped.Load() {
		return
	}
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.stopped.Load() {
		return
	}

	cleanAllowed := normalizeSteeringAllowlist(allowed)
	if !enabled || workers <= 1 || len(cleanAllowed) == 0 {
		b.deleteAllManagedRulesLocked()
		b.enabled = false
		b.workers = workers
		b.allowed = nil
		clear(b.prevBytes)
		clear(b.prevWorkerRuntime)
		clear(b.lastWorkerCPU)
		return
	}

	allowedSet := make(map[string]bool, len(cleanAllowed))
	for _, iface := range cleanAllowed {
		allowedSet[iface] = true
	}

	// Clean up any interface that left the allowlist.
	for iface := range b.managedRules {
		if !allowedSet[iface] {
			b.deleteInterfaceRulesLocked(iface)
		}
	}
	for iface := range b.ifaceCap {
		if !allowedSet[iface] {
			delete(b.ifaceCap, iface)
		}
	}
	for key := range b.prevBytes {
		if !allowedSet[key.iface] {
			delete(b.prevBytes, key)
		}
	}

	b.enabled = true
	b.workers = workers
	b.allowed = cleanAllowed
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

// tick executes one probe + status poll + GC + rebalance pass.
func (b *flowSteeringBalancer) tick() {
	if b == nil || b.stopped.Load() {
		return
	}

	// Phase 1: snapshot config and identify unprobed allowlisted interfaces.
	b.stateMu.Lock()
	if !b.enabled || b.workers <= 1 || len(b.allowed) == 0 {
		b.stateMu.Unlock()
		return
	}
	var unprobed []string
	supportedCount := 0
	for _, iface := range b.allowed {
		sup, probed := b.ifaceCap[iface]
		if !probed {
			unprobed = append(unprobed, iface)
		} else if sup {
			supportedCount++
		}
	}
	b.stateMu.Unlock()

	// Phase 2: probe any newly added interfaces outside stateMu.
	if len(unprobed) > 0 {
		probedResults := make(map[string]bool, len(unprobed))
		for _, iface := range unprobed {
			if b.stopped.Load() {
				return
			}
			probedResults[iface] = b.probeInterface(iface)
		}
		b.stateMu.Lock()
		if b.stopped.Load() || !b.enabled || b.workers <= 1 {
			b.stateMu.Unlock()
			return
		}
		allowedSet := make(map[string]bool, len(b.allowed))
		for _, iface := range b.allowed {
			allowedSet[iface] = true
		}
		for iface, sup := range probedResults {
			if allowedSet[iface] {
				b.ifaceCap[iface] = sup
			}
		}
		supportedCount = 0
		for _, iface := range b.allowed {
			if b.ifaceCap[iface] {
				supportedCount++
			}
		}
		b.stateMu.Unlock()
	}

	if supportedCount == 0 || b.statusFn == nil || b.stopped.Load() {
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
	if b.stopped.Load() {
		return
	}

	// Phase 4: compute deltas, run rule GC, and rebalance under stateMu.
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.stopped.Load() || !b.enabled || b.workers <= 1 || len(b.allowed) == 0 {
		return
	}

	now := b.now()
	b.updateWorkerCPULocked(status.WorkerRuntime)

	supportedSet := make(map[string]bool, len(b.allowed))
	supportedList := make([]string, 0, len(b.allowed))
	for _, iface := range b.allowed {
		if b.ifaceCap[iface] {
			supportedSet[iface] = true
			supportedList = append(supportedList, iface)
		}
	}
	if len(supportedList) == 0 {
		return
	}

	// Build per-interface binding tables (queue_id -> worker_id) from status.Bindings.
	bindingsByIface := make(map[string]map[uint32]uint32, len(supportedList))
	ifaceSawAnyBinding := make(map[string]bool, len(supportedList))
	for _, bind := range status.Bindings {
		phys, ok := resolveSteeringInterface(bind.Interface, supportedSet)
		if !ok {
			continue
		}
		ifaceSawAnyBinding[phys] = true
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

	// Scan FlowWorkerMap to compute byte-rate deltas and seen-tuple sets.
	nextPrevBytes := make(map[flowSteerBaselineKey]flowSteerBaseline, len(status.FlowWorkerMap))
	seenTuples := make(map[string]map[flowSteerTuple]struct{}, len(supportedList))
	bestElephant := make(map[string]map[flowSteerTuple]activeElephant, len(supportedList))

	for _, row := range status.FlowWorkerMap {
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
		nextPrevBytes[baseKey] = flowSteerBaseline{
			bytes: row.ObservedBytes,
			at:    now,
		}

		prev, hadPrev := b.prevBytes[baseKey]
		if !hadPrev || row.ObservedBytes <= prev.bytes {
			continue
		}
		dt := now.Sub(prev.at).Seconds()
		if dt <= 0 {
			continue
		}
		rateBPS := float64(row.ObservedBytes-prev.bytes) * 8.0 / dt
		if rateBPS < flowSteerElephantBPS {
			continue
		}

		cand := activeElephant{
			tuple:         tuple,
			queueID:       row.QueueID,
			rateBPS:       rateBPS,
			observedBytes: row.ObservedBytes,
		}
		if bestElephant[phys] == nil {
			bestElephant[phys] = make(map[flowSteerTuple]activeElephant)
		}
		existing, dup := bestElephant[phys][tuple]
		if !dup || betterElephantObservation(cand, existing, b.managedRules[phys][tuple]) {
			bestElephant[phys][tuple] = cand
		}
	}
	b.prevBytes = nextPrevBytes

	// Per-interface GC and rebalancing.
	for _, iface := range supportedList {
		b.gcInterfaceRulesLocked(iface, seenTuples[iface])

		validQueues, queueToWorker := b.validQueuesForInterface(iface, bindingsByIface[iface], ifaceSawAnyBinding[iface])
		if len(validQueues) < 2 {
			continue
		}
		validQueueSet := make(map[uint32]bool, len(validQueues))
		for _, q := range validQueues {
			validQueueSet[q] = true
		}

		elephantsByQueue := make(map[uint32][]activeElephant, len(validQueues))
		countedTuple := make(map[flowSteerTuple]bool, len(bestElephant[iface]))
		for _, el := range bestElephant[iface] {
			if !validQueueSet[el.queueID] {
				continue
			}
			elephantsByQueue[el.queueID] = append(elephantsByQueue[el.queueID], el)
			countedTuple[el.tuple] = true
		}

		// Credit recently-steered flows that are still active on this interface
		// during their first baseline ticks on targetQueue so the next tick
		// after steering does not perceive targetQueue as empty and overshoot.
		if rules := b.managedRules[iface]; len(rules) > 0 {
			seenOnIface := seenTuples[iface]
			for tuple, rule := range rules {
				if countedTuple[tuple] {
					continue
				}
				if !validQueueSet[rule.targetQueue] {
					continue
				}
				if now.Sub(rule.steeredAt) > flowSteerMigrationGrace {
					continue
				}
				if _, seen := seenOnIface[tuple]; !seen {
					continue
				}
				elephantsByQueue[rule.targetQueue] = append(elephantsByQueue[rule.targetQueue], activeElephant{
					tuple:   tuple,
					queueID: rule.targetQueue,
					rateBPS: flowSteerElephantBPS,
				})
				countedTuple[tuple] = true
			}
		}

		moves := planRebalanceMoves(
			validQueues,
			queueToWorker,
			b.lastWorkerCPU,
			elephantsByQueue,
			b.managedRules[iface],
			now,
		)
		if len(moves) == 0 {
			continue
		}
		b.applyPlannedMovesLocked(iface, moves, now)
	}
}

func betterElephantObservation(cand, existing activeElephant, rule *managedFlowRule) bool {
	if cand.rateBPS != existing.rateBPS {
		return cand.rateBPS > existing.rateBPS
	}
	if rule != nil {
		candMatches := cand.queueID == rule.targetQueue
		existingMatches := existing.queueID == rule.targetQueue
		if candMatches != existingMatches {
			return candMatches
		}
	}
	if cand.observedBytes != existing.observedBytes {
		return cand.observedBytes > existing.observedBytes
	}
	return cand.queueID < existing.queueID
}

func (b *flowSteeringBalancer) updateWorkerCPULocked(runtime []dpuserspace.WorkerRuntimeStatus) {
	if len(runtime) == 0 {
		clear(b.prevWorkerRuntime)
		clear(b.lastWorkerCPU)
		return
	}
	seenWorkers := make(map[uint32]struct{}, len(runtime))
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
			// Counter reset (helper restart): discard stale utilization.
			delete(b.lastWorkerCPU, w.WorkerID)
			continue
		}
		if w.WallNS == prev.wallNS {
			// WorkerRuntime publishes at ~1Hz; keep last computed utilization
			// across intermediate 250ms ticks.
			continue
		}
		util := float64(w.ActiveNS-prev.activeNS) / float64(w.WallNS-prev.wallNS)
		if util < 0 {
			util = 0
		} else if util > 1 {
			util = 1
		}
		b.lastWorkerCPU[w.WorkerID] = util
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
	ifaceQueues, err := b.execer.readQueueCount(iface)
	if err != nil || ifaceQueues <= 1 {
		return nil, nil
	}
	numQueues := b.workers
	if ifaceQueues < numQueues {
		numQueues = ifaceQueues
	}
	if stride := int(dataplane.BindingQueuesPerIface); stride > 0 && numQueues > stride {
		numQueues = stride
	}
	if numQueues <= 1 {
		return nil, nil
	}

	if sawAnyBinding {
		if len(boundQueues) < 2 {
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

	// Fallback when status.Bindings omits this interface (e.g. legacy/minimal status).
	valid := make([]uint32, 0, numQueues)
	qToW := make(map[uint32]uint32, numQueues)
	for q := 0; q < numQueues; q++ {
		uq := uint32(q)
		valid = append(valid, uq)
		qToW[uq] = uq
	}
	return valid, qToW
}

// planRebalanceMoves computes up to len(validQueues) greedy elephant-flow
// moves for one physical interface in a single tick.
func planRebalanceMoves(
	validQueues []uint32,
	queueToWorker map[uint32]uint32,
	workerCPU map[uint32]float64,
	elephantsByQueue map[uint32][]activeElephant,
	managed map[flowSteerTuple]*managedFlowRule,
	now time.Time,
) []plannedSteerMove {
	if len(validQueues) < 2 {
		return nil
	}

	simCounts := make(map[uint32]int, len(validQueues))
	candidates := make(map[uint32][]activeElephant, len(validQueues))
	for _, q := range validQueues {
		list := append([]activeElephant(nil), elephantsByQueue[q]...)
		simCounts[q] = len(list)
		sortQueueMoveCandidates(list, q, managed)
		candidates[q] = list
	}

	activeRuleCount := len(managed)
	movedTuples := make(map[flowSteerTuple]bool)
	cpuShedDone := make(map[uint32]bool)
	moves := make([]plannedSteerMove, 0, len(validQueues))

	cpuOf := func(q uint32) (float64, bool) {
		wid, ok := queueToWorker[q]
		if !ok {
			return 0, false
		}
		util, ok := workerCPU[wid]
		return util, ok
	}

	pickMovable := func(q uint32) (activeElephant, bool) {
		for _, el := range candidates[q] {
			if movedTuples[el.tuple] {
				continue
			}
			rule := managed[el.tuple]
			if rule != nil {
				if now.Sub(rule.steeredAt) < flowSteerCooldown {
					continue
				}
				// Replacing an existing rule keeps activeRuleCount unchanged.
				return el, true
			}
			if activeRuleCount >= flowSteerMaxRulesPerIface {
				continue
			}
			return el, true
		}
		return activeElephant{}, false
	}

	for step := 0; step < len(validQueues); step++ {
		// Find minQ: fewest elephants, tie-break by lowest worker CPU, then lowest queueID.
		minQ := validQueues[0]
		minCount := simCounts[minQ]
		minCPU, minCPUKnown := cpuOf(minQ)
		for _, q := range validQueues[1:] {
			c := simCounts[q]
			u, uKnown := cpuOf(q)
			if c < minCount ||
				(c == minCount && uKnown && minCPUKnown && u < minCPU) {
				minQ = q
				minCount = c
				minCPU = u
				minCPUKnown = uKnown
			}
		}

		// Find maxQ among queues with a movable elephant: most elephants,
		// tie-break by highest worker CPU, then lowest queueID.
		var (
			maxQ        uint32
			maxCount    int
			maxCPU      float64
			maxCPUKnown bool
			maxEl       activeElephant
			foundMax    bool
		)
		for _, q := range validQueues {
			if q == minQ {
				continue
			}
			el, ok := pickMovable(q)
			if !ok {
				continue
			}
			c := simCounts[q]
			u, uKnown := cpuOf(q)
			if !foundMax || c > maxCount ||
				(c == maxCount && uKnown && maxCPUKnown && u > maxCPU) {
				maxQ = q
				maxCount = c
				maxCPU = u
				maxCPUKnown = uKnown
				maxEl = el
				foundMax = true
			}
		}
		if !foundMax {
			break
		}

		countSkew := maxCount-minCount >= 2 || (maxCount >= 2 && minCount == 0)
		cpuSkew := !countSkew &&
			!cpuShedDone[maxQ] &&
			maxCount >= 2 &&
			minCount < maxCount &&
			maxCPUKnown && minCPUKnown &&
			maxCPU >= flowSteerCPUSatHigh &&
			minCPU <= flowSteerCPUSatLow
		if !countSkew && !cpuSkew {
			break
		}

		moves = append(moves, plannedSteerMove{
			fromQueue: maxQ,
			toQueue:   minQ,
			tuple:     maxEl.tuple,
		})
		simCounts[maxQ]--
		simCounts[minQ]++
		movedTuples[maxEl.tuple] = true
		if managed[maxEl.tuple] == nil {
			activeRuleCount++
		}
		if cpuSkew {
			cpuShedDone[maxQ] = true
		}
	}

	return moves
}

// sortQueueMoveCandidates orders eligible flows on queue q deterministically:
// unmanaged (RSS-hashed) flows before flows already steered to q, then higher
// observed rate first, then canonical tuple order.
func sortQueueMoveCandidates(list []activeElephant, q uint32, managed map[flowSteerTuple]*managedFlowRule) {
	sort.Slice(list, func(i, j int) bool {
		ri := managed[list[i].tuple]
		rj := managed[list[j].tuple]
		iPinnedHere := ri != nil && ri.targetQueue == q
		jPinnedHere := rj != nil && rj.targetQueue == q
		if iPinnedHere != jPinnedHere {
			return !iPinnedHere
		}
		if list[i].rateBPS != list[j].rateBPS {
			return list[i].rateBPS > list[j].rateBPS
		}
		return flowSteerTupleLess(list[i].tuple, list[j].tuple)
	})
}

func (b *flowSteeringBalancer) applyPlannedMovesLocked(iface string, moves []plannedSteerMove, now time.Time) {
	rules := b.managedRules[iface]
	if rules == nil {
		rules = make(map[flowSteerTuple]*managedFlowRule)
		b.managedRules[iface] = rules
	}

	for _, mv := range moves {
		if oldRule, exists := rules[mv.tuple]; exists {
			if oldRule.targetQueue == mv.toQueue {
				continue
			}
			out, err := b.execer.runEthtool("-N", iface, "delete", strconv.FormatUint(uint64(oldRule.ruleID), 10))
			if err != nil {
				if isExecNotFound(err) {
					slog.Warn("flow-steering: ethtool binary not found during rule replace", "iface", iface)
					return
				}
				slog.Warn("flow-steering: failed to delete previous ntuple rule before re-steer",
					"iface", iface, "rule_id", oldRule.ruleID, "err", err,
					"output", strings.TrimSpace(string(out)))
				continue
			}
			delete(rules, mv.tuple)
		}

		if len(rules) >= flowSteerMaxRulesPerIface {
			slog.Debug("flow-steering: active rule cap reached",
				"iface", iface, "cap", flowSteerMaxRulesPerIface)
			return
		}

		args := buildEthtoolSteerArgs(iface, mv.tuple, mv.toQueue)
		out, err := b.execer.runEthtool(args...)
		if err != nil {
			if isExecNotFound(err) {
				slog.Warn("flow-steering: ethtool binary not found", "iface", iface)
				return
			}
			slog.Warn("flow-steering: ethtool -N rule install failed",
				"iface", iface, "flow_type", mv.tuple.flowType,
				"from_queue", mv.fromQueue, "to_queue", mv.toQueue,
				"err", err, "output", strings.TrimSpace(string(out)))
			continue
		}
		ruleID, ok := parseAddedRuleID(out)
		if !ok {
			slog.Warn("flow-steering: could not parse rule ID from ethtool -N output",
				"iface", iface, "output", strings.TrimSpace(string(out)))
			continue
		}
		rules[mv.tuple] = &managedFlowRule{
			ruleID:      ruleID,
			targetQueue: mv.toQueue,
			steeredAt:   now,
			missedTicks: 0,
		}
		slog.Debug("flow-steering: steered elephant flow",
			"iface", iface, "rule_id", ruleID,
			"flow_type", mv.tuple.flowType,
			"src", mv.tuple.srcIP, "src_port", mv.tuple.srcPort,
			"dst", mv.tuple.dstIP, "dst_port", mv.tuple.dstPort,
			"from_queue", mv.fromQueue, "to_queue", mv.toQueue)
	}
}

func (b *flowSteeringBalancer) gcInterfaceRulesLocked(iface string, seen map[flowSteerTuple]struct{}) {
	rules := b.managedRules[iface]
	if len(rules) == 0 {
		return
	}
	var toDelete []flowSteerTuple
	for tuple, rule := range rules {
		if _, ok := seen[tuple]; ok {
			rule.missedTicks = 0
			continue
		}
		rule.missedTicks++
		if rule.missedTicks >= flowSteerMissedTicksGC {
			toDelete = append(toDelete, tuple)
		}
	}
	if len(toDelete) == 0 {
		return
	}
	sort.Slice(toDelete, func(i, j int) bool {
		return flowSteerTupleLess(toDelete[i], toDelete[j])
	})
	for _, tuple := range toDelete {
		rule := rules[tuple]
		out, err := b.execer.runEthtool("-N", iface, "delete", strconv.FormatUint(uint64(rule.ruleID), 10))
		if err != nil {
			slog.Warn("flow-steering: failed to delete expired ntuple rule",
				"iface", iface, "rule_id", rule.ruleID, "err", err,
				"output", strings.TrimSpace(string(out)))
		} else {
			slog.Debug("flow-steering: garbage-collected expired ntuple rule",
				"iface", iface, "rule_id", rule.ruleID)
		}
		delete(rules, tuple)
	}
	if len(rules) == 0 {
		delete(b.managedRules, iface)
	}
}

func (b *flowSteeringBalancer) deleteAllManagedRulesLocked() {
	if len(b.managedRules) == 0 {
		return
	}
	ifaces := make([]string, 0, len(b.managedRules))
	for iface := range b.managedRules {
		ifaces = append(ifaces, iface)
	}
	sort.Strings(ifaces)
	for _, iface := range ifaces {
		b.deleteInterfaceRulesLocked(iface)
	}
}

func (b *flowSteeringBalancer) deleteInterfaceRulesLocked(iface string) {
	rules := b.managedRules[iface]
	if len(rules) == 0 {
		delete(b.managedRules, iface)
		return
	}
	tuples := make([]flowSteerTuple, 0, len(rules))
	for tuple := range rules {
		tuples = append(tuples, tuple)
	}
	sort.Slice(tuples, func(i, j int) bool {
		return flowSteerTupleLess(tuples[i], tuples[j])
	})
	for _, tuple := range tuples {
		rule := rules[tuple]
		out, err := b.execer.runEthtool("-N", iface, "delete", strconv.FormatUint(uint64(rule.ruleID), 10))
		if err != nil {
			if isExecNotFound(err) {
				slog.Warn("flow-steering: ethtool binary not found during cleanup", "iface", iface)
				break
			}
			slog.Warn("flow-steering: failed to delete ntuple rule during cleanup",
				"iface", iface, "rule_id", rule.ruleID, "err", err,
				"output", strings.TrimSpace(string(out)))
		}
	}
	delete(b.managedRules, iface)
}

// probeInterface checks whether iface supports hardware ntuple rules using
// capability probing (`ethtool -k`, optional `ethtool -K ntuple on`, and
// `ethtool -n`) without gating on driver name (#9040).
func (b *flowSteeringBalancer) probeInterface(iface string) bool {
	out, err := b.execer.runEthtool("-k", iface)
	if err != nil {
		if isExecNotFound(err) {
			slog.Debug("flow-steering: ethtool binary not found, skipping interface", "iface", iface)
			return false
		}
		slog.Debug("flow-steering: ethtool -k probe failed, skipping interface",
			"iface", iface, "err", err, "output", strings.TrimSpace(string(out)))
		return false
	}

	switch parseNtupleFilterFeature(out) {
	case ntupleFeatureOn:
		// Already enabled; confirm rule table readability below.
	case ntupleFeatureOff:
		kOut, kErr := b.execer.runEthtool("-K", iface, "ntuple", "on")
		if kErr != nil {
			slog.Debug("flow-steering: failed to enable ntuple-filters, skipping interface",
				"iface", iface, "err", kErr, "output", strings.TrimSpace(string(kOut)))
			return false
		}
	case ntupleFeatureFixedOff, ntupleFeatureUnknown:
		slog.Debug("flow-steering: ntuple-filters unsupported or fixed-off, skipping interface",
			"iface", iface)
		return false
	}

	nOut, nErr := b.execer.runEthtool("-n", iface)
	if nErr != nil {
		slog.Debug("flow-steering: ethtool -n probe failed, skipping interface",
			"iface", iface, "err", nErr, "output", strings.TrimSpace(string(nOut)))
		return false
	}

	slog.Info("flow-steering: hardware ntuple flow steering enabled", "iface", iface)
	return true
}

func parseNtupleFilterFeature(out []byte) ntupleFeatureState {
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		val, ok := strings.CutPrefix(lower, "ntuple-filters:")
		if !ok {
			continue
		}
		fields := strings.Fields(val)
		if len(fields) == 0 {
			return ntupleFeatureUnknown
		}
		fixed := strings.Contains(val, "[fixed]")
		switch fields[0] {
		case "on":
			return ntupleFeatureOn
		case "off":
			if fixed {
				return ntupleFeatureFixedOff
			}
			return ntupleFeatureOff
		default:
			return ntupleFeatureUnknown
		}
	}
	return ntupleFeatureUnknown
}

func resolveSteeringInterface(rawIface string, allowedSet map[string]bool) (string, bool) {
	rawIface = strings.TrimSpace(rawIface)
	if rawIface == "" {
		return "", false
	}
	if allowedSet[rawIface] {
		return rawIface, true
	}
	if dot := strings.IndexByte(rawIface, '.'); dot > 0 {
		parent := rawIface[:dot]
		if allowedSet[parent] {
			return parent, true
		}
	}
	return "", false
}

func parseFlowSteerTuple(t dpuserspace.FlowTupleStatus) (flowSteerTuple, bool) {
	if t.SrcPort == 0 || t.DstPort == 0 {
		return flowSteerTuple{}, false
	}
	src, err := netip.ParseAddr(strings.TrimSpace(t.SrcIP))
	if err != nil || !src.IsValid() || src.IsUnspecified() || src.Zone() != "" || src.Is4In6() {
		return flowSteerTuple{}, false
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(t.DstIP))
	if err != nil || !dst.IsValid() || dst.IsUnspecified() || dst.Zone() != "" || dst.Is4In6() {
		return flowSteerTuple{}, false
	}
	if src.Is4() != dst.Is4() {
		return flowSteerTuple{}, false
	}

	isV4 := src.Is4()
	if t.AddrFamily != 0 {
		switch t.AddrFamily {
		case syscall.AF_INET:
			if !isV4 {
				return flowSteerTuple{}, false
			}
		case syscall.AF_INET6:
			if isV4 {
				return flowSteerTuple{}, false
			}
		default:
			return flowSteerTuple{}, false
		}
	}

	var flowType string
	switch t.Protocol {
	case syscall.IPPROTO_TCP:
		if isV4 {
			flowType = "tcp4"
		} else {
			flowType = "tcp6"
		}
	case syscall.IPPROTO_UDP:
		if isV4 {
			flowType = "udp4"
		} else {
			flowType = "udp6"
		}
	default:
		return flowSteerTuple{}, false
	}

	return flowSteerTuple{
		flowType: flowType,
		srcIP:    src.String(),
		dstIP:    dst.String(),
		srcPort:  t.SrcPort,
		dstPort:  t.DstPort,
	}, true
}

func buildEthtoolSteerArgs(iface string, tuple flowSteerTuple, queue uint32) []string {
	return []string{
		"-N", iface,
		"flow-type", tuple.flowType,
		"src-ip", tuple.srcIP,
		"dst-ip", tuple.dstIP,
		"src-port", strconv.FormatUint(uint64(tuple.srcPort), 10),
		"dst-port", strconv.FormatUint(uint64(tuple.dstPort), 10),
		"action", strconv.FormatUint(uint64(queue), 10),
	}
}

func parseAddedRuleID(out []byte) (uint32, bool) {
	const prefix = "added rule with id "
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		idx := strings.Index(lower, prefix)
		if idx < 0 {
			continue
		}
		rest := strings.Fields(trimmed[idx+len(prefix):])
		if len(rest) == 0 {
			continue
		}
		id, err := strconv.ParseUint(rest[0], 10, 32)
		if err != nil {
			continue
		}
		return uint32(id), true
	}
	return 0, false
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
	provider, ok := rt.(userspaceStatusProvider)
	if !ok {
		return dpuserspace.ProcessStatus{}, errFlowSteerNoUserspaceDP
	}
	return provider.Status()
}

// reconcileFlowSteering synchronizes the daemon-owned hardware flow-steering
// balancer with the active userspace-dp config (called beside
// reapplyRSSIndirection in daemon_apply_tail.go).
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
			d.flowSteeringMu.Unlock()
			return
		}
		b = newFlowSteeringBalancer(realFlowSteerExecutor{}, d.userspaceDataplaneStatus)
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
// ntuple flow-steering rules. Safe to call repeatedly and on nil/uninitialized
// daemons.
func (d *Daemon) stopFlowSteering() {
	if d == nil {
		return
	}
	d.flowSteeringMu.Lock()
	d.flowSteeringStopped = true
	b := d.flowSteering
	d.flowSteering = nil
	d.flowSteeringMu.Unlock()
	if b != nil {
		b.Stop()
	}
}
