package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/linkstate"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// monitorState tracks the dampened state for a single monitor probe.
type monitorState struct {
	down            bool      // dampened state (what we've reported to SetMonitorWeight)
	consecutiveFail int       // consecutive polls seeing failure
	consecutivePass int       // consecutive polls seeing success
	holdDownUntil   time.Time // earliest allowed next state change

	// Secondary-only peer observation state for unmeasurable IP-monitoring
	// release damping (#19341). Guarded by Monitor.mu; reset whenever this
	// node completes a measurable probe or becomes primary.
	peerHealthyPolls     int  // consecutive unmeasurable polls seeing peer healthy PRIMARY (Weight > arm floor)
	peerConfirmedHealthy bool // peer survived a full probe-detection window as healthy PRIMARY
	sawPeerZeroWeight    bool // peer was observed at Weight <= 0 during this DOWN episode
	lastPeerWeight       int  // last peer Weight observed while peer was healthy PRIMARY (for drop detection)
	ownerlessZeroPolls   int  // consecutive polls seeing both nodes non-primary at Weight <= 0
	unmeasurableHeld     bool // true while this DOWN target is held unmeasurable on a secondary
}

func (st *monitorState) resetSecondaryObservation() {
	st.peerHealthyPolls = 0
	st.peerConfirmedHealthy = false
	st.sawPeerZeroWeight = false
	st.lastPeerWeight = 0
	st.ownerlessZeroPolls = 0
	st.unmeasurableHeld = false
}

// Dampening defaults.
const (
	DefaultMonitorFailThreshold = 3               // consecutive failures before marking down
	DefaultMonitorPassThreshold = 3               // consecutive successes before marking up
	DefaultMonitorHoldDown      = 5 * time.Second // hold-down after state change
)

// IP-probe sweep tuning (#5301). Before this the IP monitors were probed
// SERIALLY, so an all-unreachable sweep blocked for len(targets) × the
// per-socket read deadline (e.g. 64 targets × 800ms ≈ 51s), starving later
// redundancy groups and delaying HA failover detection — and Stop() had to wait
// the whole sweep out. The sweep now probes a per-cycle immutable target
// snapshot through a small bounded worker pool with an overall cycle deadline,
// then applies the results serially in stable RG/target order (the failover
// decision is unchanged — only the probe I/O is parallelized).
const (
	// ipProbeConcurrency bounds how many ICMP probes run at once. A sweep of
	// N targets completes in roughly ceil(N/ipProbeConcurrency) probe
	// deadlines instead of N of them; for the common case (targets ≤ cap) that
	// is a single deadline.
	ipProbeConcurrency = 16

	// ipProbeReadDeadline is the per-socket ICMP read deadline (unchanged from
	// the original inline 800ms). Named so the cycle-budget helper can derive
	// an overall deadline from it.
	ipProbeReadDeadline = 800 * time.Millisecond

	// ipProbeCycleSlack is the headroom added over the computed wave budget so
	// a healthy sweep never trips the overall deadline on scheduling jitter.
	ipProbeCycleSlack = 500 * time.Millisecond
)

// Monitor periodically checks interface link states and IP reachability,
// updating the cluster Manager's monitor weights when changes occur.
// State changes are dampened: an interface must fail/recover for multiple
// consecutive polls before the weight is adjusted, and a hold-down timer
// prevents rapid oscillation after each transition.
type Monitor struct {
	mgr    *Manager
	groups []*config.RedundancyGroup

	mu sync.Mutex
	// lifecycle binds every poll cycle: Start (re)creates it, Stop
	// cancels it. Never-started monitors get a Background-derived
	// lifecycle lazily (see lifecycleContext). wg counts the poll loop
	// AND in-flight PollNow cycles so Stop joins both (#17132 fold).
	// stopped is the explicit stopped state: Stop sets it, only Start
	// clears it. It distinguishes "stopped" from "never started"
	// (both have lifecycle == nil): once stopped, lifecycleContext
	// refuses new cycles until Start, so a post-Stop PollNow cannot
	// lazily resurrect a stopped monitor (#17132 fold).
	lifecycle context.Context
	cancel    context.CancelFunc
	stopped   bool
	wg        sync.WaitGroup

	// Dampened state per interface/IP monitor.
	ifaceState map[monitorKey]*monitorState
	ipState    map[ipMonitorKey]*monitorState
	// missingWarned records, per (rg, interface), that the
	// "local interface missing" warning has already been emitted for the
	// current absence episode (#15210). pollInterfaceMonitors runs every
	// 1s; without this the warning fired every tick for every absent local
	// monitor and flooded the journal. Cleared when the interface is seen
	// again (or dropped by UpdateGroups), so a later absence warns once
	// more. Guarded by mu (touched only in the dampening critical section
	// and UpdateGroups).
	missingWarned map[monitorKey]bool

	// ipDebts is the authoritative record of the ip-monitoring election debts
	// this Monitor currently has installed in the manager, per RG: a map of
	// monitor-name → installed weight. Names are either a per-target
	// "ip:<addr>" (independent mode) or the aggregate ipAggregateMonitorName
	// (global-threshold mode). reconcileRGIPDebts drives the installed set to
	// exactly what the CURRENT mode + dampened reachability dictates each cycle,
	// firing SetMonitorWeight only on a diff. Tracking the installed set (rather
	// than relying on dampening transition-edges) is what lets a live mode
	// switch — global-threshold enabled↔disabled, or ip-monitoring removed —
	// reconcile the OTHER mode's stale debt instead of stranding or
	// double-counting it (#5271, Findings 1 and its symmetric direction).
	ipDebts map[int]map[string]int

	// ipThresholdState mirrors, per RG, whether the aggregate global-weight
	// debt is currently installed (i.e. ipDebts[rg] holds ipAggregateMonitorName).
	// Maintained by reconcileRGIPDebts for readability and tests.
	ipThresholdState map[int]bool

	// localStatuses holds the latest local interface monitor states,
	// rebuilt on every poll cycle. Used to populate heartbeat packets
	// and local `show chassis cluster interfaces` output (#19495).
	localStatuses []InterfaceMonitorInfo

	// groupsGen increments on every UpdateGroups call (under mu) so an
	// in-flight pollCycleMode started against an older group snapshot cannot
	// overwrite UpdateGroups's pruned/updated localStatuses (#19495).
	groupsGen uint64

	// nlHandle is the netlink handle for link state queries.
	// Can be overridden for testing.
	nlHandle nlLinkGetter

	// cachedNlHandle is the production netlink handle created on first use.
	// Stored separately so Stop() can close it. Guarded by mu: getNlHandle()
	// performs the check-create-cache under mu so exactly one handle is
	// created under concurrent callers (the poll loop and RGInterfaceReady)
	// and the write cannot race Stop()'s cachedNlHandle=nil (#4715).
	cachedNlHandle nlHandleCloser

	// newNlHandle creates the production netlink handle. nil means use
	// defaultNlHandle (a real netlink.Handle). Overridable for tests so the
	// lazy-creation path can be exercised with a counting fake.
	newNlHandle func() (nlHandleCloser, error)

	// icmpDialer can be overridden for testing.
	// network is "udp4" or "udp6"; src is the source address to bind
	// ("" = wildcard, the legacy unbound probe).
	icmpDialer func(network, src string) (icmpConn, error)

	// probeFn performs a single reachability probe for one target.
	// It reports (reachable, completed); completed is false only when the
	// probe was aborted by context cancellation (Stop or the overall cycle
	// deadline) or could not be sent from this node's source (#15038)
	// rather than run to a natural conclusion — the caller then
	// skips it this cycle (no dampening advance), keeping the sweep
	// failover-neutral. nil means use probeICMP (the real ICMP path).
	// Overridable for tests so probe latency/cancellation can be injected
	// without real sockets. src is the resolved source address for the
	// target ("" = unbound); device is the Linux device to bind to
	// ("" = none).
	probeFn func(ctx context.Context, target *config.IPMonitorTarget, src, device string) (reachable, completed bool)

	// icmpSeq is a monotonically increasing per-probe ICMP echo sequence
	// counter. Each probe stamps a fresh sequence into its request so a
	// stale reply from an earlier poll cycle is rejected.
	icmpSeq atomic.Uint32

	// Dampening thresholds (0 means use default).
	FailThreshold int
	PassThreshold int
	HoldDown      time.Duration

	// IPMonitorCycleTimeout bounds a single IP-probe sweep. 0 derives a
	// generous per-cycle budget from the target count and the per-socket
	// deadline (ipCycleTimeout), so a healthy sweep bounded by
	// ipProbeConcurrency always completes; a smaller value bounds pathological
	// configs and is set by tests to force the overrun path.
	IPMonitorCycleTimeout time.Duration

	// nowFunc can be overridden for testing time-dependent behavior.
	nowFunc func() time.Time

	// beforeManagerApplyHook is a test seam fired immediately before the poll
	// cycle calls out to the Manager (SetMonitorWeight / RecordEvent). nil in
	// production. It exists so a test can assert that mon.mu is NOT held
	// across that callback (#6550): the lock order in this package is
	// m.mu -> mon.mu (Manager.UpdateConfig holds m.mu and calls
	// Monitor.UpdateGroups), so holding mon.mu while calling into the manager
	// inverts it and deadlocks a commit against a poll cycle. Called with no
	// Monitor lock held.
	beforeManagerApplyHook func()

	// cfg is the full compiled config, used to resolve a target's
	// interface/VIP/secondary source (#15038). Set via SetConfig; nil
	// means targets probe unbound (legacy behavior).
	cfg *config.Config
}

// beforeManagerApply fires the #6550 lock-order test seam. Production installs
// no hook, so this is a nil check on the poll path.
func (mon *Monitor) beforeManagerApply() {
	if mon.beforeManagerApplyHook != nil {
		mon.beforeManagerApplyHook()
	}
}

// nlLinkGetter abstracts netlink.Handle.LinkByName for testing.
type nlLinkGetter interface {
	LinkByName(name string) (netlink.Link, error)
}

// nlLinkLister exposes a complete link enumeration for confirming absence
// after LinkByName reports not found. An interrupted dump cannot verify absence.
type nlLinkLister interface {
	LinkList() ([]netlink.Link, error)
}

// nlAddressLister abstracts the address query used to determine whether a
// configured secondary probe source is actually installed on its interface.
type nlAddressLister interface {
	AddrList(link netlink.Link, family int) ([]netlink.Addr, error)
}

// nlHandleCloser is a queryable netlink handle that can also be closed.
// *netlink.Handle satisfies it; tests inject a counting fake to verify the
// lazy-creation path creates exactly one handle and closes it on Stop.
type nlHandleCloser interface {
	nlLinkGetter
	Close()
}

// defaultNlHandle is the production factory for cachedNlHandle. It creates a
// real netlink handle; *netlink.Handle satisfies nlHandleCloser.
func defaultNlHandle() (nlHandleCloser, error) {
	h, err := netlink.NewHandle()
	if err != nil {
		return nil, err
	}
	return h, nil
}

// icmpConn abstracts an ICMP connection for testing.
type icmpConn interface {
	WriteTo(b []byte, dst net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	SetReadDeadline(t time.Time) error
	// LocalAddr reports the socket's bound address. For the Linux
	// SOCK_DGRAM ICMP socket used by the probe, the port carried here is
	// the value the kernel writes into the ICMP identifier field of every
	// echo request (and demuxes inbound replies by), so it is the
	// identifier a reply must carry to be considered a match.
	LocalAddr() net.Addr
	Close() error
}

type ipMonitorKey struct {
	rgID    int
	address string
}

// NewMonitor creates a monitor that will poll interface and IP states.
func NewMonitor(mgr *Manager, groups []*config.RedundancyGroup) *Monitor {
	return &Monitor{
		mgr:              mgr,
		groups:           groups,
		ifaceState:       make(map[monitorKey]*monitorState),
		ipState:          make(map[ipMonitorKey]*monitorState),
		missingWarned:    make(map[monitorKey]bool),
		ipDebts:          make(map[int]map[string]int),
		ipThresholdState: make(map[int]bool),
	}
}

// SetConfig records the full compiled config so probe source resolution
// (#15038) can map a target's interface to its unit addresses and the RG's
// RETH VIPs. Called on every config apply; safe concurrently with poll.
func (mon *Monitor) SetConfig(cfg *config.Config) {
	mon.mu.Lock()
	mon.cfg = cfg
	mon.mu.Unlock()
}

func (mon *Monitor) config() *config.Config {
	mon.mu.Lock()
	defer mon.mu.Unlock()
	return mon.cfg
}

func (mon *Monitor) failThreshold() int {
	if mon.FailThreshold > 0 {
		return mon.FailThreshold
	}
	return DefaultMonitorFailThreshold
}

func (mon *Monitor) passThreshold() int {
	if mon.PassThreshold > 0 {
		return mon.PassThreshold
	}
	return DefaultMonitorPassThreshold
}

func (mon *Monitor) holdDownDuration() time.Duration {
	if mon.HoldDown > 0 {
		return mon.HoldDown
	}
	return DefaultMonitorHoldDown
}

func (mon *Monitor) now() time.Time {
	if mon.nowFunc != nil {
		return mon.nowFunc()
	}
	return time.Now()
}

// evaluateTransition applies dampening logic and returns true if the
// dampened state has changed (caller should fire SetMonitorWeight).
func (mon *Monitor) evaluateTransition(state *monitorState, currentlyDown bool) bool {
	now := mon.now()

	if currentlyDown {
		state.consecutiveFail++
		state.consecutivePass = 0
		if !state.down && state.consecutiveFail >= mon.failThreshold() && now.After(state.holdDownUntil) {
			state.down = true
			state.holdDownUntil = now.Add(mon.holdDownDuration())
			return true
		}
	} else {
		state.consecutivePass++
		state.consecutiveFail = 0
		if state.down && state.consecutivePass >= mon.passThreshold() && now.After(state.holdDownUntil) {
			state.down = false
			state.holdDownUntil = now.Add(mon.holdDownDuration())
			return true
		}
	}
	return false
}

// Start begins periodic monitoring. Safe to call multiple times (stops previous).
func (mon *Monitor) Start(ctx context.Context) {
	mon.Stop()

	mon.mu.Lock()
	ctx, cancel := context.WithCancel(ctx)
	mon.lifecycle = ctx
	mon.cancel = cancel
	mon.stopped = false
	mon.mu.Unlock()

	mon.wg.Add(1)
	go mon.loop(ctx)
}

// Stop halts the monitoring goroutine, cancels any in-flight commit
// (PollNow) poll, waits for both to exit, then closes the cached
// netlink handle. Stop latches mon.stopped: a PollNow that starts
// after Stop is a no-op (returns ok=false) until Start clears the
// latch — it must NOT lazily resurrect a lifecycle the way a
// never-started monitor may (see lifecycleContext).
func (mon *Monitor) Stop() {
	mon.mu.Lock()
	mon.stopped = true
	mon.lifecycle = nil
	cancel := mon.cancel
	mon.cancel = nil
	nlh := mon.cachedNlHandle
	mon.cachedNlHandle = nil
	mon.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	mon.wg.Wait()
	if nlh != nil {
		nlh.Close()
	}
}

// lifecycleContext returns the monitor's lifecycle context for a
// non-loop poll cycle. A started monitor reuses the Start context (so
// Stop cancels the cycle). A never-started monitor — the shape the
// daemon's boot-load / peer-sync UpdateConfig can hit before Start,
// and the shape component tests construct — lazily installs a
// Background-derived lifecycle so a later Stop still cancels and
// joins it.
//
// A stopped monitor is NOT never-started: Stop latches mon.stopped
// (and clears lifecycle/cancel), and lifecycleContext returns
// ok=false while that latch is set — no new cycle may start until
// Start clears it. Without the explicit latch, a stopped monitor
// (lifecycle == nil && cancel == nil) is indistinguishable from a
// never-started one and a post-Stop PollNow would lazily install a
// fresh lifecycle and resurrect polling/weight writes past Stop.
//
// The caller must Add to wg while still holding mon.mu: Stop sets
// stopped and clears the lifecycle under the same lock before
// Waiting, so the Add is either visible to that Wait or impossible
// (ok=false). Adding after unlocking would race Stop's Wait.
func (mon *Monitor) lifecycleContext() (ctx context.Context, ok bool) {
	mon.mu.Lock()
	defer mon.mu.Unlock()
	if mon.stopped {
		return nil, false
	}
	if mon.cancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		mon.lifecycle = ctx
		mon.cancel = cancel
	}
	mon.wg.Add(1)
	return mon.lifecycle, true
}

// PollNow runs one INTERFACE-ONLY dampened poll cycle immediately
// (#17132, fold). UpdateConfig calls it after releasing m.mu so a
// commit's new monitor set / weights are reflected within this apply
// rather than at the next 1s tick — but only through the dampened
// transition machinery, never a raw sample.
//
// Interface-only: the commit path must not run the ICMP IP-probe
// sweep synchronously — that sweep is bounded only by
// waves*800ms+500ms and would add multi-second latency to every
// commit / boot-load / peer-sync apply. IP-monitor debt is owned by
// the 1s poll loop's full cycle; a commit neither advances IP
// dampening nor reconciles IP debt (the loop does, within ~1s, from
// unchanged dampened state — failover-neutral because a commit
// changes no probe result).
//
// Lifecycle-bound: the cycle runs on the monitor lifecycle context
// and is counted in wg, so Monitor.Stop (via Manager.Stop) cancels
// and joins it — a commit poll racing Stop cannot SetMonitorWeight
// on a stopping manager. After Stop, PollNow is a no-op. Safe before
// Start (lazily installs a cancellable lifecycle) and concurrently
// with the poll loop: dampening state is under mon.mu and
// SetMonitorWeight under m.mu in the established order.
func (mon *Monitor) PollNow() {
	ctx, ok := mon.lifecycleContext()
	if !ok {
		return
	}
	defer mon.wg.Done()
	mon.pollCycleMode(ctx, false)
}

// UpdateGroups replaces the monitored redundancy groups and drops dampening
// state for interface monitors that are no longer in the desired set (removed,
// or the monitored interface was changed). Leaving stale ifaceState behind
// would (a) leak map entries for good, and (b) reuse a stale down/hold-down
// state if the same monitor key is ever re-added — reporting an interface as
// still-failed on the strength of a measurement from a prior config epoch.
//
// It applies the SAME per-RG cleanup to the IP-monitor state (#5990): the
// dampened ipState (keyed by (rgID, address)) is dropped for any target whose
// RG is no longer desired, and the per-RG ipDebts / ipThresholdState
// bookkeeping is dropped for any RG no longer in config. Without this, a
// same-id RG remove/re-add while a monitored target is down leaves stale
// ipDebts[rg.ID] behind: the manager already cleared that RG's monitorWeights
// on removal, but the next reconcileRGIPDebts sees desired==installed by its
// OWN stale record and no-ops the install — the re-added RG silently carries a
// MISSING ip-monitor debt and can stay primary with a dead monitored uplink
// (fail-open). A clean per-RG slate forces the reconcile to re-derive the debt.
//
// The MANAGER-side debt for these removed/changed monitors (monitorWeights and
// each RG's MonitorFails) is cleared separately: interface monitors in
// reconcileMonitorDebtsLocked, and a whole removed RG's keys in UpdateConfig's
// removal loop — both under m.mu (#5080). UpdateGroups deliberately does NOT
// call the locking SetMonitorWeight here: it is invoked from
// Manager.UpdateConfig with m.mu already held, so re-acquiring m.mu would
// self-deadlock. It touches only the Monitor's own maps (guarded by mon.mu).
func (mon *Monitor) UpdateGroups(groups []*config.RedundancyGroup) {
	mon.mu.Lock()
	defer mon.mu.Unlock()

	desired := make(map[monitorKey]*config.InterfaceMonitor)
	desiredRGs := make(map[int]bool)
	desiredIP := make(map[ipMonitorKey]bool)
	for _, rg := range groups {
		desiredRGs[rg.ID] = true
		for _, im := range rg.InterfaceMonitors {
			// Last-wins matching #15036 if a duplicate ever arrives.
			desired[monitorKey{rgID: rg.ID, iface: im.Interface}] = im
		}
		if rg.IPMonitoring != nil {
			for _, t := range rg.IPMonitoring.Targets {
				if t != nil {
					desiredIP[ipMonitorKey{rgID: rg.ID, address: t.Address}] = true
				}
			}
		}
	}
	for key := range mon.ifaceState {
		if _, ok := desired[key]; !ok {
			delete(mon.ifaceState, key)
		}
	}
	for key := range mon.missingWarned {
		if _, ok := desired[key]; !ok {
			delete(mon.missingWarned, key)
		}
	}
	if len(mon.localStatuses) > 0 {
		var kept []InterfaceMonitorInfo
		for _, st := range mon.localStatuses {
			if im, ok := desired[monitorKey{rgID: st.RedundancyGroup, iface: st.Interface}]; ok {
				w, clamped := config.ClampInterfaceMonitorWeight(im.Weight)
				st.Weight = w
				st.ConfiguredWeight = im.Weight
				st.Clamped = clamped
				kept = append(kept, st)
			}
		}
		mon.localStatuses = kept
	}

	// Purge per-target IP-monitor dampening state for removed RGs or removed
	// targets on kept RGs (#5990, #19341), so removing and re-adding a target
	// starts with fresh dampening/observation state. Per-RG ipDebts /
	// ipThresholdState are purged only for removed RGs so reconcileRGIPDebts
	// still observes the diff and clears obsolete target debts on kept RGs.
	for key := range mon.ipState {
		if !desiredIP[key] {
			delete(mon.ipState, key)
		}
	}
	for rgID := range mon.ipDebts {
		if !desiredRGs[rgID] {
			delete(mon.ipDebts, rgID)
		}
	}
	for rgID := range mon.ipThresholdState {
		if !desiredRGs[rgID] {
			delete(mon.ipThresholdState, rgID)
		}
	}

	mon.groups = groups
	mon.groupsGen++
}

func (mon *Monitor) loop(ctx context.Context) {
	defer mon.wg.Done()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	// Run immediately on start.
	mon.pollCycle(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			mon.pollCycle(ctx)
		}
	}
}

// poll runs one FULL monitoring cycle (interface + IP probe sweep)
// with a non-cancellable context. Retained for tests and any caller
// that does not thread a lifecycle context; the production commit
// path uses the interface-only, lifecycle-bound PollNow instead.
func (mon *Monitor) poll() {
	mon.pollCycle(context.Background())
}

// pollCycle runs one monitoring cycle. It splits the IP-monitor work into a
// parallel probe phase and a serial apply phase (#5301):
//
//	Phase 1  snapshot every IP target across all RGs in stable RG/target order
//	Phase 2  probe that snapshot concurrently (bounded pool + overall deadline);
//	         ctx cancellation (Stop) aborts in-flight probes promptly
//	Phase 3  apply results SERIALLY in the SAME interface-then-IP, RG-by-RG,
//	         target-by-target order the pre-parallel code used
//
// Only the probe I/O moves off the owner goroutine; the failover
// decision/weight accumulation in Phase 3 is byte-identical to the old serial
// path, so the change is failover-neutral. Interface link-state checks stay
// serial — they are fast local netlink calls, not the ~800ms-per-target ICMP
// blocking that motivated this.
func (mon *Monitor) pollCycle(ctx context.Context) {
	mon.pollCycleMode(ctx, true)
}

// pollCycleMode runs one monitoring cycle; includeIP=false skips the
// IP-probe phase entirely (no snapshot, no probe, no dampening
// advance, no IP-debt reconcile) for the commit-time PollNow.
func (mon *Monitor) pollCycleMode(ctx context.Context, includeIP bool) {
	mon.mu.Lock()
	groups := mon.groups
	gen := mon.groupsGen
	mon.mu.Unlock()
	// Phase 1+2 are skipped entirely on the interface-only commit path
	// (includeIP=false): no IP snapshot, no ICMP sweep on the commit.
	var ipTasks []ipProbeTask
	var ipResults []ipProbeResult
	if includeIP {
		// Phase 1: immutable IP-target snapshot in stable order. Each task
		// carries the resolved probe source/device/measurability for its
		// RG+target (#15038, #16734): the primary probes from the RG's VIP
		// on the target interface, the secondary from its configured source
		// only if that address is present there; unbound targets keep src=""
		// and stay measurable.
		for _, rg := range groups {
			if rg.IPMonitoring == nil || len(rg.IPMonitoring.Targets) == 0 {
				continue
			}
			for _, target := range rg.IPMonitoring.Targets {
				src, device, canMeasure := mon.probeSourceFor(rg, target)
				ipTasks = append(ipTasks, ipProbeTask{target: target, rgID: rg.ID, src: src, device: device, canMeasure: canMeasure})
			}
		}

		// Phase 2: parallel probe. Unmeasurable tasks (!canMeasure) are
		// skipped without launching goroutines or sockets (#19342).
		ipResults = mon.probeIPTargets(ctx, ipTasks)
	}

	// Phase 3: serial apply in stable order. Rebuild local statuses into a
	// local slice, then swap under lock to avoid racing with
	// LocalInterfaceStatuses().
	var statuses []InterfaceMonitorInfo
	ipIdx := 0
	for _, rg := range groups {
		statuses = mon.pollInterfaceMonitors(ctx, rg, statuses)
		if includeIP && rg.IPMonitoring != nil && len(rg.IPMonitoring.Targets) > 0 {
			// Lazily snapshot peer posture at most ONCE per RG (strictly
			// outside mon.mu) so every unmeasurable target in the RG sees a
			// consistent peer view with zero split-view TOCTOU (#19341).
			var rgPeerView ipMonitorPeerView
			rgPeerViewLoaded := false
			loadPeerView := func() ipMonitorPeerView {
				if !rgPeerViewLoaded {
					mon.beforeManagerApply()
					rgPeerView = mon.mgr.ipMonitorPeerSnapshot(rg.ID)
					rgPeerViewLoaded = true
				}
				return rgPeerView
			}
			for _, target := range rg.IPMonitoring.Targets {
				res := ipResults[ipIdx]
				task := ipTasks[ipIdx]
				ipIdx++
				if !task.canMeasure {
					// #16734 / #19341 / #19342: this node cannot measure this
					// bound target at all (no installed matching-family
					// secondary source) and probeIPTargets did not probe it.
					// Always release any frozen DOWN state (gated on hold-down
					// and peer posture) and never apply a probe result.
					mon.releaseIPTargetState(rg, target, len(ipTasks), loadPeerView)
					continue
				}
				if !res.completed {
					if res.unmeasurable && (mon.mgr == nil || !mon.mgr.IsLocalPrimary(rg.ID)) {
						// #19218 / #19341: unbound target whose non-primary
						// WriteTo failed with an allowlisted routing/source-
						// absence error. Release any frozen DOWN state (gated
						// on hold-down and peer posture). Cycle-deadline /
						// Stop aborts and non-allowlisted send errors arrive
						// with unmeasurable=false and keep the #15038/#5301
						// neutral treatment.
						mon.releaseIPTargetState(rg, target, len(ipTasks), loadPeerView)
					}
					// Otherwise probe deferred or aborted this cycle
					// (cycle deadline or Stop) — leave the dampening
					// state untouched rather than counting an
					// unmeasured target as a failure.
					continue
				}
				mon.updateIPTargetDampenedState(rg, target, res.reachable)
			}
		}
		if includeIP {
			// Reconcile the RG's ip-monitor election debts to exactly what the
			// CURRENT mode (independent vs global-threshold) + dampened reachability
			// dictate (#5271). Run for EVERY RG — including one that disabled or
			// removed ip-monitoring while being kept — so a stale debt from the
			// other mode is cleared rather than stranded or double-counted.
			// Skipped on the commit path: IP dampening did not advance, so
			// the desired set cannot have changed; the 1s loop reconciles.
			mon.reconcileRGIPDebts(rg)
		}
	}

	mon.mu.Lock()
	if mon.groupsGen == gen && ctx.Err() == nil {
		mon.localStatuses = statuses
	}
	mon.mu.Unlock()
}

// LocalInterfaceStatuses returns the latest snapshot of local interface monitor states.
// Used to populate heartbeat packets with per-interface status.
func (mon *Monitor) LocalInterfaceStatuses() []InterfaceMonitorInfo {
	mon.mu.Lock()
	defer mon.mu.Unlock()
	if len(mon.localStatuses) == 0 {
		return nil
	}
	cp := make([]InterfaceMonitorInfo, len(mon.localStatuses))
	copy(cp, mon.localStatuses)
	return cp
}

func (mon *Monitor) pollInterfaceMonitors(ctx context.Context, rg *config.RedundancyGroup, statuses []InterfaceMonitorInfo) []InterfaceMonitorInfo {
	nlh := mon.getNlHandle()

	for _, im := range rg.InterfaceMonitors {
		key := monitorKey{rgID: rg.ID, iface: im.Interface}

		// #6549: bound the configured weight to the [0,255] domain the
		// heartbeat weight fields can carry. The strict commit path already
		// rejected an out-of-range weight; the tolerant load / peer-sync path
		// only warns (#1960 no-brick), so a persisted or peer-pushed config
		// can still reach this poll. Deliberately NOT logged here — this loop
		// runs every poll tick; reconcileMonitorDebtsLocked emits the
		// config-apply-frequency warning.
		weight, weightClamped := config.ClampInterfaceMonitorWeight(im.Weight)

		// Translate Junos name (ge-0/0/0) to Linux name (ge-0-0-0).
		linuxName := config.LinuxIfName(im.Interface)
		link, err := nlh.LinkByName(linuxName)

		// Resolve the observed carrier state. A LinkByName error means the
		// kernel has no such interface.
		var up bool
		missing := false
		if err != nil {
			// A monitor on a PEER's FPC slot is not ours to evaluate — the
			// peer publishes that interface's status via heartbeat. Skip it.
			slot := config.InterfaceSlot(im.Interface)
			if slot >= 0 && config.SlotToNodeID(slot) != mon.mgr.NodeID() {
				continue // peer's interface
			}
			// A configured LOCAL member link that is absent (cold boot, or a
			// delete/recreate between polls) MUST count as DOWN and demote the
			// RG weight — NOT be silently skipped. Skipping fails open: an
			// already-primary node keeps effective weight 255 and stays
			// primary while its data link is missing, blackholing traffic
			// (#5080). Feed the absence through the same dampening machinery a
			// carrier-down link uses so a transient netlink miss is debounced.
			// The warning itself is emitted once per absence episode below
			// (#15210), not on every 1s poll tick.
			missing = true
			up = false
		} else {
			up = LinkAttrsUp(link.Attrs())
		}

		// Track local interface status for heartbeat propagation.
		statuses = append(statuses, InterfaceMonitorInfo{
			Interface:        im.Interface,
			Weight:           weight,
			Up:               up,
			RedundancyGroup:  rg.ID,
			ConfiguredWeight: im.Weight,
			Clamped:          weightClamped,
		})

		// #6550: ifaceState is shared with UpdateGroups, which DELETES from it
		// under mon.mu on every cluster config apply. The map access and the
		// dampening update it feeds are one critical section; the manager
		// callbacks below are deliberately OUTSIDE it (see the lock-order note
		// on beforeManagerApplyHook).
		mon.mu.Lock()
		if mon.missingWarned == nil {
			mon.missingWarned = make(map[monitorKey]bool)
		}
		warnMissing := false
		if missing {
			if !mon.missingWarned[key] {
				mon.missingWarned[key] = true
				warnMissing = true
			}
		} else {
			delete(mon.missingWarned, key)
		}
		state := mon.ifaceState[key]
		if state == nil {
			state = &monitorState{}
			mon.ifaceState[key] = state
		}
		transitioned := mon.evaluateTransition(state, !up)
		nowDown := state.down
		mon.mu.Unlock()

		if warnMissing {
			slog.Warn("cluster monitor: local interface missing, treating as down",
				"rg", rg.ID, "interface", im.Interface)
		}

		if transitioned {
			mon.beforeManagerApply()
			// Lifecycle gate (#17132 fold): Stop cancels ctx while a
			// commit/loop cycle is in flight (e.g. parked in the hook
			// above, or queued behind a slow netlink read). A cancelled
			// cycle must not write weight/event on a stopping manager.
			// The periodic loop re-derives the transition next cycle
			// only if dampening still reports it; a stopped monitor
			// never re-polls, so dropping here is terminal and safe.
			if ctx.Err() != nil {
				continue
			}
			mon.mgr.SetMonitorWeight(rg.ID, im.Interface, nowDown, weight)
			if nowDown {
				mon.mgr.RecordEvent(EventMonitor, rg.ID, fmt.Sprintf(
					"Interface %s state changed to down, weight %d", im.Interface, weight))
			} else {
				mon.mgr.RecordEvent(EventMonitor, rg.ID, fmt.Sprintf(
					"Interface %s state changed to up", im.Interface))
			}
			slog.Info("cluster monitor: interface state changed",
				"rg", rg.ID, "interface", im.Interface,
				"up", up, "weight", weight)
		}
	}
	return statuses
}

// ipProbeResult is one target's probe outcome. completed is false when the
// probe was aborted by the cycle deadline or Stop, or could not be sent
// from this node's source (#15038) — in either case the caller skips it
// for this cycle (no dampening advance). unmeasurable is true when an
// unbound target (target.Interface == "") fails WriteTo on a non-primary
// with an allowlisted routing/source-absence error (ENETUNREACH,
// EHOSTUNREACH, EINVAL on RTN_BLACKHOLE, or EADDRNOTAVAIL), proving this
// node has no usable route or source to measure the target (#19218).
type ipProbeResult struct {
	reachable    bool
	completed    bool
	unmeasurable bool
}

// ipProbeTask is one snapshot entry: the target plus its resolved probe
// source/device for this cycle (#15038).
type ipProbeTask struct {
	target *config.IPMonitorTarget
	rgID   int
	src    string
	device string
	// canMeasure is true when this node holds a source it can probe
	// from for this target (#16734): it is primary for the RG, the
	// target is unbound (legacy, kernel chooses), or the configured
	// secondary source is present on the interface. An inconclusive
	// address lookup preserves the neutral treatment; a confirmed
	// absence makes the target unmeasurable.
	canMeasure bool
}

// ipCycleTimeout returns the overall deadline for one IP-probe sweep. A caller-
// set IPMonitorCycleTimeout wins (tests use it to force the overrun path);
// otherwise it derives a generous budget from the wave count so a healthy sweep
// bounded by ipProbeConcurrency always finishes without tripping the deadline.
func (mon *Monitor) ipCycleTimeout(numTargets int) time.Duration {
	if mon.IPMonitorCycleTimeout > 0 {
		return mon.IPMonitorCycleTimeout
	}
	conc := ipProbeConcurrency
	if numTargets < conc {
		conc = numTargets
	}
	if conc < 1 {
		conc = 1
	}
	waves := (numTargets + conc - 1) / conc
	if waves < 1 {
		waves = 1
	}
	return time.Duration(waves)*ipProbeReadDeadline + ipProbeCycleSlack
}

// probeSourceFor resolves the source address, egress device, and
// measurability a probe of target should use on THIS node (#15038, #16734):
//
//   - No interface configured: ("", "", true) — the legacy unbound probe;
//     the kernel chooses a source, so the node can measure when it has a
//     route (e.g. primary VIP or independent non-RETH route). If WriteTo
//     fails on a non-primary with an allowlisted routing/source-absence
//     error (ENETUNREACH, EHOSTUNREACH, EINVAL, EADDRNOTAVAIL),
//     probeICMPResult flags ipProbeResult.unmeasurable so Phase 3 releases
//     any frozen DOWN state after hold-down (#19218).
//   - This node is primary for the RG: the first unit address (VIP
//     first, then the configured unit addresses) of the TARGET's address
//     family (#16425) on the resolved device, measurable. Without one,
//     ("", device, true) so the probe is device-bound but source-free;
//     strict commit rejects that shape for a bound target, and a
//     leniently-loaded one probes source-free (the kernel picks a
//     same-family source) rather than binding the wrong family's
//     address and never completing.
//   - Otherwise with secondary-ip-address: measurability requires the
//     configured address to be installed on the interface and to match
//     the target's family (#18413). A confirmed absence or family
//     mismatch returns canMeasure=false; an inconclusive lookup preserves
//     the neutral treatment instead of releasing state.
//   - Otherwise (bound target, not primary, no installed secondary source):
//     ("", device, false) — the node holds no source for this target
//     and cannot measure it at all. probeIPTargets skips probing it
//     entirely and pollCycle releases any dampened DOWN state (#16734,
//     #19342) instead of sending an unpinned probe or leaving it frozen.
//
// The device is the Linux name of the target interface with any RETH
// resolved to its local physical member (VLAN sub-interface when the
// unit is tagged), matching RethVIPsForRG's key derivation.
func (mon *Monitor) probeSourceFor(rg *config.RedundancyGroup, target *config.IPMonitorTarget) (src, device string, canMeasure bool) {
	if target == nil || target.Interface == "" {
		return "", "", true
	}
	cfg := mon.config()
	device, unitAddrs := resolveProbeInterface(cfg, target.Interface)
	if mon.mgr != nil && mon.mgr.IsLocalPrimary(rg.ID) {
		if cfg != nil {
			if addr := firstAddrOfFamily(cfg.RethVIPsForRG(rg.ID)[device], target.Address); addr != "" {
				return addr, device, true
			}
		}
		if addr := firstAddrOfFamily(unitAddrs, target.Address); addr != "" {
			return addr, device, true
		}
		return "", device, true
	}
	if target.SecondaryIPAddress != "" {
		present, verified := mon.installedAddress(device, target.SecondaryIPAddress, target.Address)
		// For a same-family source, an inconclusive netlink lookup is not
		// proof of absence; preserve the neutral treatment.
		return target.SecondaryIPAddress, device, present || !verified
	}
	return "", device, false
}

// installedAddress reports whether the configured secondary source is
// installed on device and matches target's family. A family mismatch is
// deterministically unbindable, so it is absence even if netlink is
// unavailable. For compatible families, LinkByName's typed not-found result
// is confirmed only by a clean LinkList, since its legacy dump fallback can
// hide ErrDumpInterrupted. Other lookup failures are inconclusive, so callers
// preserve state rather than treating inspection failures as absence.
func (mon *Monitor) installedAddress(device, address, target string) (present, verified bool) {
	ip := net.ParseIP(stripCIDR(address))
	targetIP := net.ParseIP(target)
	if device == "" || ip == nil {
		return false, true
	}
	// A family-mismatched source can never bind the probe socket, even if
	// netlink cannot confirm whether it is installed.
	if targetIP != nil && (ip.To4() != nil) != (targetIP.To4() != nil) {
		return false, true
	}
	wantV4 := ip.To4() != nil

	nlh := mon.getNlHandle()
	link, err := nlh.LinkByName(device)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			return false, false
		}

		linkLister, ok := nlh.(nlLinkLister)
		if !ok {
			return false, false
		}
		links, err := linkLister.LinkList()
		if err != nil {
			return false, false
		}
		for _, candidate := range links {
			attrs := candidate.Attrs()
			if attrs == nil {
				continue
			}
			if attrs.Name == device {
				link = candidate
				break
			}
			for _, altName := range attrs.AltNames {
				if altName == device {
					link = candidate
					break
				}
			}
			if link != nil {
				break
			}
		}
		if link == nil {
			return false, true
		}
	}

	lister, ok := nlh.(nlAddressLister)
	if !ok {
		return false, false
	}
	addrs, err := lister.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return false, false
	}
	for _, addr := range addrs {
		if addr.IPNet != nil && addr.IPNet.IP != nil &&
			(addr.IPNet.IP.To4() != nil) == wantV4 && addr.IPNet.IP.Equal(ip) {
			return true, true
		}
	}
	return false, true
}

// firstAddrOfFamily returns the address part of the first entry of addrs
// (bare or CIDR spellings) whose address family matches target's, or ""
// when none does (#16425). A dual-stack unit lists its families in
// authoring order, so the first entry overall is the probe's family only
// by accident; binding a udp4 socket to an IPv6 source (or the reverse)
// fails the dial and the probe never completes. The family rule is the
// one probeICMP classifies sockets by — net.IP.To4() != nil — so a
// 4-in-6 literal counts as IPv4 on both sides.
func firstAddrOfFamily(addrs []string, target string) string {
	tip := net.ParseIP(target)
	if tip == nil {
		return ""
	}
	wantV4 := tip.To4() != nil
	for _, a := range addrs {
		ip := net.ParseIP(stripCIDR(a))
		if ip != nil && (ip.To4() != nil) == wantV4 {
			return stripCIDR(a)
		}
	}
	return ""
}

func stripCIDR(s string) string {
	if i := strings.Index(s, "/"); i >= 0 {
		return s[:i]
	}
	return s
}

// resolveProbeInterface maps a Junos unit ref ("reth0.0", "ge-0/0/0.1")
// or a declared dotted interface name ("ge-0/0/0.10", "eth0.100") to its
// Linux device name and configured unit addresses. cfg may be nil.
func resolveProbeInterface(cfg *config.Config, iface string) (device string, addrs []string) {
	base, unit, validUnit := splitUnitRef(cfg, iface)
	if cfg == nil {
		// No config: still device-bind by name so an unsendable probe is
		// classified correctly; RETH resolution needs the config.
		dev := config.LinuxIfName(base)
		if validUnit && unit > 0 {
			dev = dev + "." + itoa(unit)
		}
		return dev, nil
	}
	if !validUnit {
		return config.LinuxIfName(cfg.ResolveReth(iface)), nil
	}
	phys := base
	if p, ok := cfg.RethToPhysical()[base]; ok {
		phys = p
	}
	dev := config.LinuxIfName(phys)
	var unitAddrs []string
	if ifc := cfg.Interfaces.Interfaces[base]; ifc != nil {
		if u := ifc.Units[unit]; u != nil {
			unitAddrs = u.Addresses
			if ifc.TaggingEnabled() && u.VlanID > 0 {
				dev = dev + "." + itoa(u.VlanID)
				return dev, unitAddrs
			}
		}
	}
	if unit > 0 {
		// Non-VLAN logical unit: Linux sub-interface by unit number when
		// the unit is not unit 0. Matches the snapshot fallback shape.
		dev = dev + "." + itoa(unit)
	}
	return dev, unitAddrs
}

// splitUnitRef resolves a Junos or Linux-spelled interface/unit ref with
// exact-declared-first precedence via config.Config.ResolveUnitRefByLinuxName
// (#8994, #9821, #19010), shared with pkg/config's ipMonitorTargetUnitAddresses.
// An exact declared interface (including a dotted name or slash/dash alias)
// stays bare with unit 0 instead of being last-dot split into an unrelated
// base.unit; a unit ref on a declared dotted base splits at the longest
// declared dot-prefix; leading-dot, trailing-dot, non-numeric, or negative
// unit suffixes return validUnit=false so they cannot collapse onto base
// unit 0 or an empty device name.
func splitUnitRef(cfg *config.Config, ref string) (base string, unit int, validUnit bool) {
	return cfg.ResolveUnitRefByLinuxName(ref)
}

func itoa(n int) string { return strconv.Itoa(n) }

// (VIPs for an RG are collected by config.Config.RethVIPsForRG, shared
// with pkg/vrrp's wrapper so the probe source cannot drift from the
// installed set.)

// probe dispatches one reachability probe, honoring the probeFn test seam.
func (mon *Monitor) probe(ctx context.Context, task ipProbeTask) ipProbeResult {
	if mon.probeFn != nil {
		reachable, completed := mon.probeFn(ctx, task.target, task.src, task.device)
		return ipProbeResult{reachable: reachable, completed: completed}
	}
	return mon.probeICMPResult(ctx, task)
}

// probeIPTargets bounds concurrent probes under one cycle deadline. Tasks with
// canMeasure=false are skipped without launching goroutines or sockets
// (#19342) and retain a zero ipProbeResult; probes incomplete at the deadline
// are deferred to the next cycle, keeping the sweep failover-neutral.
func (mon *Monitor) probeIPTargets(ctx context.Context, tasks []ipProbeTask) []ipProbeResult {
	results := make([]ipProbeResult, len(tasks))
	measurable := 0
	for _, task := range tasks {
		if task.canMeasure {
			measurable++
		}
	}
	if measurable == 0 {
		return results
	}
	cycleCtx, cancel := context.WithTimeout(ctx, mon.ipCycleTimeout(measurable))
	defer cancel()
	conc := ipProbeConcurrency
	if measurable < conc {
		conc = measurable
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
launch:
	for i, task := range tasks {
		if !task.canMeasure {
			continue
		}
		select {
		case <-cycleCtx.Done():
			break launch
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int, task ipProbeTask) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = mon.probe(cycleCtx, task)
		}(i, task)
	}
	wg.Wait()
	return results
}

// ipTargetWeight resolves a target's effective monitor weight: its own weight,
// or the RG global-weight when the per-target weight is unset (0). This is the
// value the target contributes both as an independent debt (no global-threshold)
// and to the cumulative failure sum (with global-threshold).
//
// #6549: bounded to the [0,255] weight domain. ip-monitoring weights have NO
// compiled-int commit gate (validateChassisClusterStrict covers interface-monitor
// weights, RG ids and node priorities — not these), so their only commit-side
// defense is the schema's ValidateInteger(0,255), which compileTreeLenient
// downgrades to a warning on Store.Load / Store.SyncApply (#1960 no-brick). An
// out-of-range weight is therefore reachable at runtime, and it breaks BOTH
// consumers of this value:
//
//   - independent mode: a negative weight is negative DEBT — it credits weight
//     back and cancels a sibling target's real unreachability.
//   - global-threshold mode: a negative weight SUBTRACTS from the cumulative
//     failure sum, so a second genuinely unreachable target can push the sum
//     back BELOW global-threshold and drop the aggregate debt that the first
//     failure correctly installed. More failures then produce LESS demotion —
//     the group returns to full weight and PRIMARY with every target dead.
//
// The Manager.SetMonitorWeight chokepoint cannot close the second case: when
// the threshold is masked no debt is desired at all, so SetMonitorWeight is
// never called. Bounding here — the single place both consumers read — is what
// closes it, and it also keeps the weight reported in the RecordEvent /
// ipDebts bookkeeping equal to the weight actually applied.
// ClampedIPWeight is one ip-monitoring weight the runtime bounded (#6589).
// Target is "" for the per-RG aggregate global-weight.
type ClampedIPWeight struct {
	RGID       int
	Target     string
	Configured int
	Effective  int
}

// IPGlobalThreshold reports the configured global-threshold parameters for an
// RG, and whether that RG is in global-threshold mode at all (#7338).
//
// The status renderer needs these to describe the aggregate debt as what it is
// -- a THRESHOLD CROSSING -- rather than as an unreachable address. In
// global-threshold mode there is no per-address debt to name (desiredRGIPDebts
// installs a SINGLE debt and returns), so rendering the aggregate as an address
// would invent a target that does not exist.
//
// ok is false when the RG has no ip-monitoring or is in independent (per-target)
// mode, so a caller cannot mistake a zero threshold for a configured one.
func (mon *Monitor) IPGlobalThreshold(rgID int) (threshold, weight int, ok bool) {
	mon.mu.Lock()
	groups := mon.groups
	mon.mu.Unlock()

	for _, rg := range groups {
		if rg == nil || rg.ID != rgID || rg.IPMonitoring == nil {
			continue
		}
		if rg.IPMonitoring.GlobalThreshold <= 0 {
			return 0, 0, false
		}
		w, _ := config.ClampInterfaceMonitorWeight(rg.IPMonitoring.GlobalWeight)
		// #8597 (muse-004 K71): report the EFFECTIVE threshold, the one the
		// election actually compares against — see desiredRGIPDebts. A status
		// surface showing a threshold the decision does not use is the #6534
		// shape: the screen and the behaviour disagree, and the screen is the
		// only thing the operator can see.
		t, _ := config.ClampInterfaceMonitorWeight(rg.IPMonitoring.GlobalThreshold)
		return t, w, true
	}
	return 0, 0, false
}

// ClampedIPMonitorWeights reports every ip-monitoring weight the runtime had to
// clamp, so an operator-facing surface can show it (#6589).
//
// The interface-monitor class at least reaches journald —
// reconcileMonitorDebtsLocked warns once per config apply. The IP class reached
// NOTHING: ipTargetWeight and the global-threshold aggregate both discarded the
// clamp signal, so an out-of-range ip-monitoring weight was invisible on every
// surface including the log. That is worse than the interface-monitor case
// #6589 was filed about, and it is the same failure shape: a monitor clamped to
// 0 owes no election debt, so its RG never demotes when the probe fails.
func (mon *Monitor) ClampedIPMonitorWeights() []ClampedIPWeight {
	mon.mu.Lock()
	groups := mon.groups
	mon.mu.Unlock()

	var out []ClampedIPWeight
	for _, rg := range groups {
		if rg == nil || rg.IPMonitoring == nil {
			continue
		}
		if w, clamped := config.ClampInterfaceMonitorWeight(rg.IPMonitoring.GlobalWeight); clamped {
			out = append(out, ClampedIPWeight{
				RGID: rg.ID, Configured: rg.IPMonitoring.GlobalWeight, Effective: w,
			})
		}
		for _, target := range rg.IPMonitoring.Targets {
			if target == nil {
				continue
			}
			raw := target.Weight
			if raw == 0 {
				// Mirrors ipTargetWeight: an unset per-target weight inherits
				// the global one, which is reported above on its own.
				continue
			}
			if w, clamped := config.ClampInterfaceMonitorWeight(raw); clamped {
				out = append(out, ClampedIPWeight{
					RGID: rg.ID, Target: target.Address, Configured: raw, Effective: w,
				})
			}
		}
	}
	return out
}

func (mon *Monitor) ipTargetWeight(rg *config.RedundancyGroup, target *config.IPMonitorTarget) int {
	raw := target.Weight
	if raw == 0 {
		raw = rg.IPMonitoring.GlobalWeight
	}
	w, _ := config.ClampInterfaceMonitorWeight(raw)
	return w
}

// updateIPTargetDampenedState folds one target's reachability into its dampened
// per-target state (evaluateTransition owns the consecutive-fail/pass + hold-down
// dampening). It does NOT touch the election debt — that is reconciled per-RG,
// from the dampened state, in reconcileRGIPDebts. Called serially in stable
// RG/target order.
func (mon *Monitor) updateIPTargetDampenedState(rg *config.RedundancyGroup, target *config.IPMonitorTarget, reachable bool) {
	key := ipMonitorKey{rgID: rg.ID, address: target.Address}
	// #6550: ipState is shared with UpdateGroups, which deletes a removed RG's
	// targets from it under mon.mu. This body makes no manager call, so the
	// whole of it can run under the lock.
	mon.mu.Lock()
	state := mon.ipState[key]
	if state == nil {
		state = &monitorState{}
		mon.ipState[key] = state
	}
	// A completed probe means this node is actively measuring the target
	// again; discard any secondary-only peer observation state from a prior
	// unmeasurable epoch (#19341).
	state.resetSecondaryObservation()
	transitioned := mon.evaluateTransition(state, !reachable)
	mon.mu.Unlock()

	if transitioned {
		slog.Info("cluster monitor: IP probe reachability changed",
			"rg", rg.ID, "address", target.Address, "reachable", reachable)
	}
}

// dataplaneArmFloorWeight is the RG weight at the dataplane-arm / startup-sync
// floor (maxRedundancyGroupWeight - DataplaneArmMonitorCost == 1). A peer
// primary at or below this floor is not healthy enough to safely trigger an
// unmeasurable secondary's release (#19341): releasing local debt to 255 would
// immediately invoke #12164 arm-debt yield and ping-pong ownership.
const dataplaneArmFloorWeight = maxRedundancyGroupWeight - DataplaneArmMonitorCost

// peerHealthyReleasePolls returns the minimum number of consecutive
// unmeasurable poll cycles during which a live peer must be observed as
// healthy StatePrimary (Weight > dataplaneArmFloorWeight) before a demoted
// secondary treats the peer as having survived its own failure-detection
// window (#19341). Accounts for:
//   - failThreshold primary probe cycles bounded by
//     max(1s, waves*ipProbeReadDeadline + ipProbeCycleSlack),
//   - 2 polls of ticker phase alignment and VIP-bringup lag,
//   - ceil(2*hbInterval / 1s) of heartbeat propagation, and
//   - +1 fencepost because the first secondary observation lands immediately
//     after demotion.
func (mon *Monitor) peerHealthyReleasePolls(numTargets int, hbInterval time.Duration) int {
	waves := 1
	if numTargets > 0 {
		waves = (numTargets + ipProbeConcurrency - 1) / ipProbeConcurrency
		if waves < 1 {
			waves = 1
		}
	}
	primaryCycle := time.Duration(waves)*ipProbeReadDeadline + ipProbeCycleSlack
	if primaryCycle < time.Second {
		primaryCycle = time.Second
	}
	primaryFailDur := time.Duration(mon.failThreshold()) * primaryCycle
	primaryFailPolls := int((primaryFailDur + time.Second - 1) / time.Second)
	if primaryFailPolls < 1 {
		primaryFailPolls = 1
	}
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	hbPolls := int((2*hbInterval + time.Second - 1) / time.Second)
	if hbPolls < 1 {
		hbPolls = 1
	}
	// primaryFailPolls + 2 (phase/VIP-bringup lag) + hbPolls + 1 (fencepost).
	return primaryFailPolls + 2 + hbPolls + 1
}

// ownerlessZeroReleasePolls returns the bounded grace (in 1s secondary polls)
// to hold an unmeasurable DOWN state when both nodes report non-primary at
// weight 0 (#19341). Allows a genuine #16736 lower-node-ID promotion to
// StatePrimary to propagate over heartbeats before rescuing an ownerless RG
// whose peer is held secondary (e.g., kernelUpgradeHold).
func (mon *Monitor) ownerlessZeroReleasePolls(hbInterval time.Duration) int {
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	hbPolls := int((2*hbInterval + time.Second - 1) / time.Second)
	if hbPolls < 1 {
		hbPolls = 1
	}
	return hbPolls + 2
}

// releaseIPTargetState drops a target's dampened DOWN state when this
// node cannot measure the target at all (#16734, #19218, #19341). It runs on
// the poll goroutine in Phase 3, in the same serial order as
// updateIPTargetDampenedState, and preserves the #6550 m.mu -> mon.mu lock
// order by loading the per-RG ipMonitorPeerSnapshot strictly OUTSIDE mon.mu
// (never holding both locks at once).
func (mon *Monitor) releaseIPTargetState(rg *config.RedundancyGroup, target *config.IPMonitorTarget, totalTargets int, loadPeerView func() ipMonitorPeerView) {
	key := ipMonitorKey{rgID: rg.ID, address: target.Address}

	// Fast path under mon.mu: avoid touching Manager locks when no dampened
	// DOWN state exists (the steady-state secondary case).
	mon.mu.Lock()
	st, ok := mon.ipState[key]
	if !ok {
		mon.mu.Unlock()
		return
	}
	if st == nil || !st.down {
		delete(mon.ipState, key)
		mon.mu.Unlock()
		return
	}
	mon.mu.Unlock()

	peerView := loadPeerView()
	requiredHealthyPolls := mon.peerHealthyReleasePolls(totalTargets, peerView.hbInterval)
	requiredOwnerlessPolls := mon.ownerlessZeroReleasePolls(peerView.hbInterval)

	mon.mu.Lock()
	st, ok = mon.ipState[key]
	if !ok {
		mon.mu.Unlock()
		return
	}
	if st == nil || !st.down {
		delete(mon.ipState, key)
		mon.mu.Unlock()
		return
	}
	if peerView.localPrimary {
		// Promoted between Phase 1 snapshot and Phase 3 apply; reset
		// secondary-only observation state so stale history does not leak
		// across a primary epoch.
		st.resetSecondaryObservation()
		mon.mu.Unlock()
		return
	}
	now := mon.now()

	if !peerView.peerAlive || !peerView.hasPeerGroup ||
		(peerView.peerState == StateSecondaryHold && !peerView.peerStateOverridden) ||
		peerView.peerState == StateDisabled ||
		peerView.peerState == StateLost {
		st.peerHealthyPolls = 0
		st.ownerlessZeroPolls = 0
		st.lastPeerWeight = 0
		if !now.After(st.holdDownUntil) {
			st.unmeasurableHeld = true
			mon.mu.Unlock()
			return
		}
		delete(mon.ipState, key)
		mon.mu.Unlock()
		slog.Info("cluster monitor: IP probe unmeasurable on this node, releasing dampened down state",
			"rg", rg.ID, "address", target.Address)
		return
	}

	if peerView.peerWeight <= 0 {
		if st.peerConfirmedHealthy && now.After(st.holdDownUntil) {
			delete(mon.ipState, key)
			mon.mu.Unlock()
			slog.Info("cluster monitor: IP probe unmeasurable on this node, releasing dampened down state after healthy peer failed",
				"rg", rg.ID, "address", target.Address)
			return
		}
		st.peerHealthyPolls = 0
		st.lastPeerWeight = 0
		st.sawPeerZeroWeight = true
		if peerView.peerState == StatePrimary {
			// Live #16736 both-zero owner holds primary and continues probing:
			// hold indefinitely so this unmeasurable secondary cannot bounce
			// ownership via "Peer weight 0".
			st.ownerlessZeroPolls = 0
			st.unmeasurableHeld = true
			mon.mu.Unlock()
			return
		}
		// Both nodes are non-primary at weight 0 (ownerless, e.g., peer in
		// kernelUpgradeHold advertising StateSecondary/Weight=0). Wait a
		// bounded grace so a genuine #16736 lower-node-ID promotion wins
		// first, then release once hold-down has elapsed.
		if st.ownerlessZeroPolls < requiredOwnerlessPolls {
			st.ownerlessZeroPolls++
		}
		if st.ownerlessZeroPolls < requiredOwnerlessPolls || !now.After(st.holdDownUntil) {
			st.unmeasurableHeld = true
			mon.mu.Unlock()
			return
		}
		delete(mon.ipState, key)
		mon.mu.Unlock()
		slog.Info("cluster monitor: IP probe unmeasurable on this node, releasing dampened down state for ownerless zero-weight RG",
			"rg", rg.ID, "address", target.Address)
		return
	}

	st.ownerlessZeroPolls = 0

	if peerView.peerState != StatePrimary {
		st.peerHealthyPolls = 0
		st.lastPeerWeight = 0
		st.unmeasurableHeld = true
		mon.mu.Unlock()
		return
	}

	if peerView.peerWeight <= dataplaneArmFloorWeight {
		if st.peerConfirmedHealthy && now.After(st.holdDownUntil) {
			delete(mon.ipState, key)
			mon.mu.Unlock()
			slog.Info("cluster monitor: IP probe unmeasurable on this node, releasing dampened down state after healthy peer dropped to arm floor",
				"rg", rg.ID, "address", target.Address)
			return
		}
		st.peerHealthyPolls = 0
		st.lastPeerWeight = peerView.peerWeight
		st.unmeasurableHeld = true
		mon.mu.Unlock()
		return
	}

	// If peer weight decreased since the last observation (e.g., staggered
	// multi-target degradation 255 -> 127 -> 0), reset confirmation so the
	// peer gets a fresh detection window before this secondary can release.
	if st.lastPeerWeight > 0 && peerView.peerWeight < st.lastPeerWeight {
		st.peerHealthyPolls = 0
		st.lastPeerWeight = peerView.peerWeight
		st.unmeasurableHeld = true
		mon.mu.Unlock()
		return
	}
	st.lastPeerWeight = peerView.peerWeight

	if st.peerHealthyPolls < requiredHealthyPolls {
		st.peerHealthyPolls++
	}
	if st.peerHealthyPolls < requiredHealthyPolls || !now.After(st.holdDownUntil) {
		st.unmeasurableHeld = true
		mon.mu.Unlock()
		return
	}
	if !st.sawPeerZeroWeight || peerView.peerWeight >= maxRedundancyGroupWeight {
		st.peerConfirmedHealthy = true
	}

	if peerView.localWouldPreempt && (!st.sawPeerZeroWeight || peerView.peerWeight < maxRedundancyGroupWeight) {
		st.unmeasurableHeld = true
		mon.mu.Unlock()
		return
	}

	delete(mon.ipState, key)
	mon.mu.Unlock()
	slog.Info("cluster monitor: IP probe unmeasurable on this node, releasing dampened down state",
		"rg", rg.ID, "address", target.Address)
}

// clearHeldUnmeasurableIPDebts drops any ipState entries for rgID that are
// currently held unmeasurable on this secondary (st.unmeasurableHeld),
// reconciles mon.ipDebts[rgID] / mon.ipThresholdState[rgID] under mon.mu,
// and returns the manager-side monitor debt names that were removed so the
// caller (holding m.mu) can clear them from m.monitorWeights and
// rg.MonitorFails without re-entering m.mu (#6550, #19341).
func (mon *Monitor) clearHeldUnmeasurableIPDebts(rgID int) []string {
	if mon == nil {
		return nil
	}
	mon.mu.Lock()
	defer mon.mu.Unlock()

	clearedAny := false
	for key, st := range mon.ipState {
		if key.rgID == rgID && st != nil && st.unmeasurableHeld {
			delete(mon.ipState, key)
			clearedAny = true
		}
	}
	if !clearedAny {
		return nil
	}

	var rgCfg *config.RedundancyGroup
	for _, g := range mon.groups {
		if g != nil && g.ID == rgID {
			rgCfg = g
			break
		}
	}
	var desired map[string]int
	if rgCfg != nil {
		desired = mon.desiredRGIPDebts(rgCfg)
	}

	installed := mon.ipDebts[rgID]
	if installed == nil {
		return nil
	}
	var removed []string
	for name := range installed {
		if _, ok := desired[name]; ok {
			continue
		}
		delete(installed, name)
		removed = append(removed, name)
	}
	if len(installed) == 0 {
		delete(mon.ipDebts, rgID)
	}
	_, aggInstalled := installed[ipAggregateMonitorName]
	mon.ipThresholdState[rgID] = aggInstalled
	return removed
}

// ipAggregateMonitorName is the per-RG monitor name under which the aggregate
// global-threshold debt is installed. It is a fixed constant (not derived from
// config) so the debt can be cleared even after ip-monitoring is reconfigured
// or removed — when rg.IPMonitoring (and its GlobalWeight) is no longer
// available. It is deliberately distinct from the per-target "ip:<addr>" debts
// and from interface-monitor names so it never collides with them.
const ipAggregateMonitorName = "ip-monitoring"

// reservedMonitorNames are the exact monitor-key names that do NOT belong to
// the interface-monitor reconciler.
//
// #8338: ONE list, consumed by both `isReservedMonitorName` and the guard test
// that proves each survives a config commit. Every reserved debt must appear
// here — the predicate and test read the same slice and cannot disagree about
// the category.
var reservedMonitorNames = []string{
	ipAggregateMonitorName,
	DataplaneArmMonitorIface,
	HelperCrashLoopMonitorIface,
	RethMemberShimMonitorIface,
	startupSyncHoldMonitorIface,
	PlannedShutdownMonitorIface,
}

// isReservedMonitorName reports whether a monitor key belongs to some owner
// OTHER than the interface-monitor reconciler.
//
// #8338: the category, named once. Before this there was a single exemption for
// the IP class and the surrounding comment described the interface reconciler as
// owning "the rest" — a fail-OPEN default. Both `__dataplane-arm__` and
// `__userspace-helper-crash-loop__` are daemon-owned debts; deleting either on
// an unrelated config commit can leave the RG owned by a node unable to forward.
//
// The default is now inverted: this reconciler owns only keys it can recognise
// as interface monitors, so a future reserved class is safe unless someone
// deliberately makes it interface-shaped.
func isReservedMonitorName(iface string) bool {
	if isIPMonitorName(iface) {
		return true
	}
	for _, reserved := range reservedMonitorNames {
		if iface == reserved {
			return true
		}
	}
	return false
}

// isIPMonitorName reports whether a monitor name in monitorWeights /
// MonitorFails belongs to the IP-MONITORING path rather than an
// interface-monitor. IP-monitor debts are installed by reconcileRGIPDebts under
// two naming conventions — the per-target "ip:<addr>" form (independent mode)
// and the fixed aggregate ipAggregateMonitorName (global-threshold mode). They
// share the monitorWeights / MonitorFails structure with interface-monitor
// debts, so any code that reconciles ONE class must use this discriminator to
// avoid clobbering the other. reconcileRGIPDebts owns the IP class; the
// interface-monitor reconcile (reconcileMonitorDebtsLocked) owns the rest.
func isIPMonitorName(iface string) bool {
	return iface == ipAggregateMonitorName || strings.HasPrefix(iface, "ip:")
}

// desiredRGIPDebts computes the ip-monitor election debts an RG SHOULD carry
// given its current mode and dampened reachability — the single place the two
// modes' semantics are expressed:
//
//   - global-threshold > 0 (aggregate mode, vSRX): each unreachable target's
//     weight accumulates into a cumulative sum; a SINGLE debt equal to
//     global-weight is owed only while that sum is >= global-threshold. No
//     per-target debts.
//   - global-threshold <= 0 (independent mode, historical): each unreachable
//     target owes its own effective weight; no aggregate debt.
//   - ip-monitoring absent: nothing is owed.
//
// Returned as monitor-name → weight.
//
// Callers must hold mon.mu: this reads mon.ipState, which UpdateGroups deletes
// from concurrently (#6550).
func (mon *Monitor) desiredRGIPDebts(rg *config.RedundancyGroup) map[string]int {
	desired := map[string]int{}
	if rg.IPMonitoring == nil {
		return desired
	}
	if rg.IPMonitoring.GlobalThreshold > 0 {
		cumulative := 0
		for _, target := range rg.IPMonitoring.Targets {
			key := ipMonitorKey{rgID: rg.ID, address: target.Address}
			if st := mon.ipState[key]; st != nil && st.down {
				cumulative += mon.ipTargetWeight(rg, target)
			}
		}
		// #8597 (muse-004 K71): clamp the THRESHOLD too, not only the weight.
		//
		// The weight below has been bounded since #6549; the threshold this
		// comparison uses was the raw configured value. Both are bounded to
		// [0,255] by the same strict gate (schema_chassis.go's
		// ValidateInteger(0, 255) and validateChassisClusterStrict), and both
		// reach runtime unbounded on the tolerant load / peer-sync path, so
		// bounding one and not the other left the pair inconsistent in the
		// direction that matters.
		//
		// `cumulative` is a sum of per-target weights that ARE clamped
		// (ipTargetWeight, #6549), so a lenient-loaded threshold of 1000000 can
		// never be reached however many probes fail. The RG never demotes, the
		// status shows no failure, and failover is effectively OFF for that RG
		// while the operator believes they configured protection. A monitor
		// that cannot fire is worse than a missing one: it is a missing one
		// that reports healthy.
		//
		// Binding config.ClampInterfaceMonitorWeight rather than a literal 255
		// keeps this in step with the gate — the threshold and the weights
		// share one domain, which is why one clamp serves both.
		threshold, _ := config.ClampInterfaceMonitorWeight(rg.IPMonitoring.GlobalThreshold)
		if cumulative >= threshold {
			// #6549: same bound as ipTargetWeight — the aggregate debt is the
			// raw configured global-weight, and an out-of-range one reaches
			// runtime on the tolerant load / peer-sync path. Clamping here
			// (not only at the SetMonitorWeight chokepoint) keeps the weight
			// recorded in ipDebts and reported in the RecordEvent equal to the
			// weight the election actually applies.
			w, _ := config.ClampInterfaceMonitorWeight(rg.IPMonitoring.GlobalWeight)
			desired[ipAggregateMonitorName] = w
		}
		return desired
	}
	for _, target := range rg.IPMonitoring.Targets {
		key := ipMonitorKey{rgID: rg.ID, address: target.Address}
		if st := mon.ipState[key]; st != nil && st.down {
			desired["ip:"+target.Address] = mon.ipTargetWeight(rg, target)
		}
	}
	return desired
}

// reconcileRGIPDebts drives the RG's INSTALLED ip-monitor election debts to
// exactly the desired set for the current mode + dampened state (#5271),
// firing SetMonitorWeight only on a diff so steady state produces no churn.
//
// Reconciling the full set each cycle — rather than reacting only to per-target
// dampening transition-edges — is what makes a LIVE mode switch correct in both
// directions:
//
//   - global-threshold enabled→disabled (or ip-monitoring removed) while a
//     target is down: the stale aggregate "ip-monitoring" debt is dropped and
//     the per-target debts (if now in independent mode) installed — otherwise
//     the RG stays stuck demoted at the aggregate weight (fails to fail back).
//   - global-threshold disabled→enabled while a target is down: the stale
//     per-target "ip:<addr>" debts are dropped in favor of the single aggregate
//     debt — otherwise they COEXIST and over-demote the RG (a 100-point
//     over-deduction here → a spurious failover). Because an already-down
//     target produces no new transition, transition-edge cleanup could never
//     fire; the full reconcile does.
//
// Called for EVERY RG each cycle, including one that has dropped ip-monitoring.
//
// #6550: the bookkeeping (ipState, ipDebts, ipThresholdState) is driven to its
// new value under mon.mu — UpdateGroups deletes from all three under that same
// lock — and the resulting manager callbacks are replayed AFTER the lock is
// dropped. They cannot run under it: SetMonitorWeight takes m.mu and
// Manager.UpdateConfig holds m.mu while calling UpdateGroups, so mon.mu held
// across the callback inverts the m.mu -> mon.mu order and deadlocks. The
// emitted sequence is unchanged — all removals, then all installs, in the same
// (map-iteration, i.e. already unordered) order as before.
func (mon *Monitor) reconcileRGIPDebts(rg *config.RedundancyGroup) {
	mon.mu.Lock()
	desired := mon.desiredRGIPDebts(rg)

	installed := mon.ipDebts[rg.ID]
	if installed == nil {
		if len(desired) == 0 {
			mon.mu.Unlock()
			return // nothing installed, nothing desired — no-op
		}
		installed = make(map[string]int)
		mon.ipDebts[rg.ID] = installed
	}

	var pending []ipDebtAction
	// Remove installed debts that are no longer desired.
	for name, w := range installed {
		if _, ok := desired[name]; ok {
			continue
		}
		delete(installed, name)
		pending = append(pending, ipDebtAction{name: name, weight: w, install: false})
	}
	// Install (or reweight) desired debts not already matching.
	for name, w := range desired {
		if cur, ok := installed[name]; ok && cur == w {
			continue
		}
		installed[name] = w
		pending = append(pending, ipDebtAction{name: name, weight: w, install: true})
	}

	if len(installed) == 0 {
		delete(mon.ipDebts, rg.ID)
	}
	// Mirror the aggregate-installed flag for readability/tests.
	_, aggInstalled := installed[ipAggregateMonitorName]
	mon.ipThresholdState[rg.ID] = aggInstalled
	mon.mu.Unlock()

	// Removals first, then installs — the pre-#6550 emission order.
	for _, act := range pending {
		if act.install {
			continue
		}
		mon.beforeManagerApply()
		mon.mgr.SetMonitorWeight(rg.ID, act.name, false, act.weight)
		mon.recordIPDebtChange(rg.ID, act.name, false, act.weight)
	}
	for _, act := range pending {
		if !act.install {
			continue
		}
		mon.beforeManagerApply()
		mon.mgr.SetMonitorWeight(rg.ID, act.name, true, act.weight)
		mon.recordIPDebtChange(rg.ID, act.name, true, act.weight)
	}
}

// ipDebtAction is one pending manager-side ip-monitor debt change: computed by
// reconcileRGIPDebts while it holds mon.mu, applied after it drops it (#6550).
type ipDebtAction struct {
	name    string
	weight  int
	install bool
}

// recordIPDebtChange emits the operator event + log for an ip-monitor debt
// install/clear during reconciliation.
func (mon *Monitor) recordIPDebtChange(rgID int, name string, installed bool, weight int) {
	switch {
	case name == ipAggregateMonitorName && installed:
		mon.mgr.RecordEvent(EventMonitor, rgID, fmt.Sprintf(
			"IP monitoring cumulative failure reached global-threshold, deducting global-weight %d", weight))
	case name == ipAggregateMonitorName && !installed:
		mon.mgr.RecordEvent(EventMonitor, rgID,
			"IP monitoring cumulative failure below global-threshold, clearing global-weight")
	case installed:
		addr := strings.TrimPrefix(name, "ip:")
		mon.mgr.RecordEvent(EventMonitor, rgID, fmt.Sprintf(
			"IP %s unreachable, weight %d", addr, weight))
	default:
		addr := strings.TrimPrefix(name, "ip:")
		mon.mgr.RecordEvent(EventMonitor, rgID, fmt.Sprintf("IP %s reachable", addr))
	}
	slog.Info("cluster monitor: IP monitor debt reconciled",
		"rg", rgID, "monitor", name, "installed", installed, "weight", weight)
}

// probeICMP sends one ICMP echo for task and reports (reachable, completed).
// completed is false when ctx was cancelled (Stop or the overall cycle
// deadline), when the socket could not be opened/bound to the required
// source, or — on a non-primary — when the write fails: the probe never
// reached the wire from an address this node holds, so it is not a path
// measurement (#15038). A natural conclusion — a matching reply, or the
// 800ms read deadline on a probe that WAS sent — reports completed=true.
// The per-socket matching and 800ms read-deadline behavior are unchanged;
// ctx only adds prompt cancellation of the active socket (#5301).
func (mon *Monitor) probeICMP(ctx context.Context, task ipProbeTask) (reachable, completed bool) {
	res := mon.probeICMPResult(ctx, task)
	return res.reachable, res.completed
}

func (mon *Monitor) probeICMPResult(ctx context.Context, task ipProbeTask) ipProbeResult {
	dialer := mon.icmpDialer
	if dialer == nil {
		dialer = defaultICMPDialer
	}
	addr := ""
	if task.target != nil {
		addr = task.target.Address
	}

	ip := net.ParseIP(addr)
	if ip == nil {
		return ipProbeResult{completed: true}
	}

	isIPv6 := ip.To4() == nil

	var network string
	var echoType icmp.Type
	var replyType icmp.Type
	var proto int // IANA protocol number for icmp.ParseMessage

	if isIPv6 {
		network = "udp6"
		echoType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply
		proto = 58 // ICMPv6
	} else {
		network = "udp4"
		echoType = ipv4.ICMPTypeEcho
		replyType = ipv4.ICMPTypeEchoReply
		proto = 1 // ICMPv4
	}

	conn, err := dialer(network, task.src)
	if err != nil {
		// Could not open/bind the probe socket. With a required source
		// this means the node does not hold the address (the #15038
		// secondary case): not a measurement. Without one it is an
		// environment failure; holding state is still the safe choice —
		// a capability regression must not demote the RG.
		return ipProbeResult{}
	}
	defer conn.Close()
	if task.device != "" {
		if bc, ok := conn.(interface{ BindToDevice(string) error }); ok {
			if err := bc.BindToDevice(task.device); err != nil {
				return ipProbeResult{}
			}
		}
	}

	// Cancellation watcher: closing the socket unblocks an in-flight ReadFrom
	// so Stop() (or the overall cycle deadline) aborts this probe promptly
	// instead of waiting out the full 800ms read deadline (#5301). probeDone is
	// closed on return (deferred after this, so LIFO runs it before conn.Close
	// on the normal path), letting the watcher exit without a spurious close.
	probeDone := make(chan struct{})
	defer close(probeDone)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-probeDone:
		}
	}()

	// Identifier the reply must carry. This code uses a Linux SOCK_DGRAM
	// ICMP socket ("udp4"/"udp6"); the kernel OVERWRITES the identifier we
	// marshal with the socket's local port and demuxes inbound replies by
	// that value, so the identifier to match against is the socket port,
	// not the constant placed in the request. Each probe opens a fresh
	// socket, so this identifier is per-probe unique. Fall back to the
	// marshalled constant when a port is unavailable (e.g. a raw-socket or
	// test connection that reports no port).
	const probeID = 0xbf
	wantID := probeID
	if la := conn.LocalAddr(); la != nil {
		if ua, ok := la.(*net.UDPAddr); ok && ua.Port != 0 {
			wantID = ua.Port
		}
	}

	// Per-probe sequence number, cycling 1..0xffff in the 16-bit ICMP
	// sequence space (never 0). The kernel preserves the sequence field, so
	// a matching reply must echo the exact value we sent; a stale reply from
	// an earlier poll cycle carries a different value and is rejected.
	wantSeq := int(mon.icmpSeq.Add(1)%0xffff) + 1

	msg := icmp.Message{
		Type: echoType,
		Code: 0,
		Body: &icmp.Echo{
			ID:   probeID,
			Seq:  wantSeq,
			Data: []byte("xpf"),
		},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return ipProbeResult{completed: true}
	}

	dst := &net.UDPAddr{IP: ip}
	if _, err := conn.WriteTo(b, dst); err != nil {
		if ctx.Err() != nil {
			return ipProbeResult{}
		}
		// #15038: a send failure on a node that is NOT primary for the
		// target's RG means the probe could not be sent from an address
		// this node holds (RETH VIPs live only on the primary) — it never
		// reached the wire as a measurement, so it is NOT completed and
		// must not accrue election debt. On the primary (or with no
		// manager/role information, e.g. unit tests of the probe itself)
		// a write error stays a natural completed failure.
		if task.rgID >= 0 && mon.mgr != nil && !mon.mgr.IsLocalPrimary(task.rgID) {
			// #19218: for an unbound target (Interface == ""),
			// probeSourceFor keeps canMeasure=true because a secondary may
			// have an independent non-RETH route. When WriteTo fails on a
			// non-primary with an allowlisted routing/source-absence error
			// (ENETUNREACH, EHOSTUNREACH, EINVAL on RTN_BLACKHOLE, or
			// EADDRNOTAVAIL), the target is unmeasurable on this node, so
			// Phase 3 releases any frozen DOWN state after hold-down. All
			// other WriteTo errors fail closed (unmeasurable=false, neutral).
			// Bound targets stay governed by probeSourceFor's netlink-
			// verified canMeasure contract (#16734/#17759/#18413).
			unmeasurable := task.target != nil && task.target.Interface == "" && isUnmeasurableICMPWriteErr(err)
			return ipProbeResult{unmeasurable: unmeasurable}
		}
		return ipProbeResult{completed: true}
	}

	// Read replies until one matches the request or the deadline expires.
	// A non-matching reply (wrong responder, identifier, or sequence) must
	// NOT be counted as a successful probe, and must NOT consume the single
	// read and cause a false timeout — so keep reading until the deadline.
	// The deadline is absolute, so subsequent ReadFrom calls inherit it.
	conn.SetReadDeadline(time.Now().Add(ipProbeReadDeadline))
	reply := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(reply)
		if err != nil {
			// Natural 800ms timeout / read error is a completed failure; a
			// read error caused by ctx cancellation (watcher closed the
			// socket) is NOT completed — the caller skips it this cycle.
			return ipProbeResult{completed: ctx.Err() == nil}
		}

		// The responder source address must equal the probed target.
		if !icmpPeerMatchesTarget(peer, ip) {
			continue
		}

		parsed, err := icmp.ParseMessage(proto, reply[:n])
		if err != nil {
			continue
		}
		if parsed.Type != replyType {
			continue
		}
		echo, ok := parsed.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		if echo.ID != wantID || echo.Seq != wantSeq {
			continue
		}
		return ipProbeResult{reachable: true, completed: true}
	}
}

// isUnmeasurableICMPWriteErr reports whether a WriteTo error on an unbound
// ICMP socket proves this non-primary node has no usable route or source
// address for the target (#19218). Fail-closed positive allowlist:
//   - ENETUNREACH / EHOSTUNREACH: no route after RETH VIP removal
//   - EINVAL: Linux route lookup on RTN_BLACKHOLE (FRR cluster Null0 default)
//   - EADDRNOTAVAIL: no usable source address after VIP loss
//
// All other errors (EPERM, EACCES, EMSGSIZE, ENETDOWN, ENOBUFS, ENOMEM,
// EAGAIN, EWOULDBLOCK, EINTR, net.ErrClosed, or unrecognized errors) return
// false so they keep the #15038 neutral treatment and never release real DOWN
// state on a secondary that has an independent route to the target.
func isUnmeasurableICMPWriteErr(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

// icmpPeerMatchesTarget reports whether the source address of a received
// ICMP reply equals the probed target. Datagram ICMP sockets report the
// peer as *net.UDPAddr; raw sockets report *net.IPAddr.
func icmpPeerMatchesTarget(peer net.Addr, target net.IP) bool {
	if peer == nil {
		return false
	}
	var pip net.IP
	switch a := peer.(type) {
	case *net.UDPAddr:
		pip = a.IP
	case *net.IPAddr:
		pip = a.IP
	default:
		return false
	}
	return pip != nil && pip.Equal(target)
}

// deviceBoundICMPConn wraps the production ICMP conn. BindToDevice is a
// no-op success: x/net/icmp offers no socket-option hook for its
// SOCK_DGRAM ping socket, so SO_BINDTODEVICE cannot be applied after
// creation, and the enforceable pin is the source bind (see
// defaultICMPDialer). The type exists so probeICMP's bind seam has a
// concrete production implementation; test fakes implement
// BindToDevice themselves to observe or fail the bind, and a fake that
// reports a bind failure makes the probe not-completed (#15038).
type deviceBoundICMPConn struct {
	icmpConn
}

func (c *deviceBoundICMPConn) BindToDevice(string) error { return nil }

func defaultICMPDialer(network, src string) (icmpConn, error) {
	listenAddr := src
	if listenAddr == "" {
		if network == "udp6" {
			listenAddr = "::"
		} else {
			listenAddr = "0.0.0.0"
		}
	}
	c, err := icmp.ListenPacket(network, listenAddr)
	if err != nil {
		return nil, err
	}
	return &deviceBoundICMPConn{icmpConn: c}, nil
}

// NOTE on device binding: golang.org/x/net/icmp offers no socket-option
// hook for its SOCK_DGRAM ICMP socket, so SO_BINDTODEVICE cannot be
// applied to the production probe socket. The source bind (src) is the
// enforceable pin: binding to the VIP/secondary address fails the dial
// when the node does not hold it (not-completed), and the kernel routes
// the probe out the interface owning that source. The device is still
// resolved and carried so test fakes honor it, and so the unsendable
// classification keys off role+source rather than an unbound send.

// RGInterfaceReady checks if all local required interfaces for the given RG
// exist and are operationally up. Returns (true, nil) if all ready, or
// (false, reasons) with a list of missing/down interface names.
func (mon *Monitor) RGInterfaceReady(rgID int) (bool, []string) {
	mon.mu.Lock()
	groups := mon.groups
	mon.mu.Unlock()

	nlh := mon.getNlHandle()

	var reasons []string
	found := false
	for _, rg := range groups {
		if rg.ID != rgID {
			continue
		}
		found = true
		for _, im := range rg.InterfaceMonitors {
			linuxName := config.LinuxIfName(im.Interface)
			link, err := nlh.LinkByName(linuxName)
			if err != nil {
				// Check if interface belongs to peer based on FPC slot.
				slot := config.InterfaceSlot(im.Interface)
				if slot >= 0 && config.SlotToNodeID(slot) != mon.mgr.NodeID() {
					continue // peer's interface
				}
				reasons = append(reasons, fmt.Sprintf("interface %s missing", im.Interface))
				continue
			}
			up := LinkAttrsUp(link.Attrs())
			if !up {
				reasons = append(reasons, fmt.Sprintf("interface %s down", im.Interface))
			}
		}
	}
	if !found {
		// No RG config found — treat as ready (nothing to check).
		return true, nil
	}
	if len(reasons) > 0 {
		return false, reasons
	}
	return true, nil
}

func (mon *Monitor) getNlHandle() nlLinkGetter {
	// Test injection short-circuits before any locking. nlHandle is set only
	// at construction in tests and never mutated afterward, so this read is
	// race-free.
	if mon.nlHandle != nil {
		return mon.nlHandle
	}

	// The check-create-cache runs under mon.mu so concurrent callers (the
	// poll loop via pollInterfaceMonitors and the daemon HA path via
	// RGInterfaceReady) create exactly one production handle — no leaked
	// netlink socket — and the cachedNlHandle write cannot race Stop()'s
	// cachedNlHandle=nil. Neither caller holds mon.mu at this point: poll()
	// releases it before pollInterfaceMonitors, and RGInterfaceReady()
	// releases it before calling; so this does not deadlock. The handle can
	// still be re-created after Stop() nils cachedNlHandle, matching the
	// prior lazy-recreate contract. (#4715)
	mon.mu.Lock()
	defer mon.mu.Unlock()

	if mon.cachedNlHandle != nil {
		return mon.cachedNlHandle
	}
	factory := mon.newNlHandle
	if factory == nil {
		factory = defaultNlHandle
	}
	h, err := factory()
	if err != nil {
		slog.Warn("cluster monitor: failed to create netlink handle", "err", err)
		return &noopNlHandle{}
	}
	mon.cachedNlHandle = h
	return h
}

// LinkAttrsUp reports whether an interface is operationally up. It is an
// alias of linkstate.Up (#17132: one predicate repo-wide) kept for the
// cluster package's existing callers: the interface-monitor demotion loop
// and the daemon VIP-readiness gate (#2090). See pkg/linkstate for the rule.
func LinkAttrsUp(attrs *netlink.LinkAttrs) bool {
	return linkstate.Up(attrs)
}

type noopNlHandle struct{}

func (n *noopNlHandle) LinkByName(name string) (netlink.Link, error) {
	return nil, net.UnknownNetworkError("no netlink handle")
}
