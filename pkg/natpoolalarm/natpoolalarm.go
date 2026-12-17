// Package natpoolalarm implements the runtime consumer for the Junos
// `set security nat source pool-utilization-alarm raise-threshold/clear-threshold`
// stanza (#2079). The stanza was parsed and stored but had no consumer, so an
// operator who configured it got silent no-op behaviour — contrary to vSRX,
// where crossing the raise threshold raises a system alarm visible in
// `show security alarms` and emits a NAT syslog event, and dropping below the
// clear threshold clears it.
//
// This monitor closes that gap entirely in the control plane: a slow (10s)
// daemon-resident loop reads the helper's LAST-APPLIED NAT pool snapshot
// (config + same-generation pool counters) via an injected sampler, computes
// per-pool port utilization, applies raise/clear hysteresis, maintains an
// in-memory active-alarm set surfaced by both `show security alarms` render
// sites, and emits ONE structured RT_NAT syslog line per raise/clear
// transition (never per tick).
//
// Design constraints (see docs/research/2079-nat-pool-util-alarm/plan.md):
//   - Reuses the helper's 1 Hz `SourceNATPoolStatus` counters and
//     `last_snapshot_generation`; #9902 added `allocator_id` for exhaustion
//     tracking and #19465 added `NAT64RuleSnapshot.pool_name` (v78) plus NAT64
//     `PortAllocator` status export on the slow coordinator status path.
//   - No new control-socket request: the sampler reads the manager's cached
//     status + applied snapshot (AppliedNATView), no socket I/O (CLAUDE.md
//     control-socket-contention rule).
//   - Generation coherency: all raise/clear/prune logic runs only when the
//     sampled view is Available AND HelperCoherent (config and counters are
//     the same applied generation); otherwise the monitor HOLDs all alarms.
package natpoolalarm

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// DefaultTickInterval is the slow evaluation cadence. The alarm is not
// latency-critical and the sampler reads only cached in-memory state, so 10s
// keeps overhead negligible and damps flap near the threshold band.
const DefaultTickInterval = 10 * time.Second

// Syslog severity levels (RFC 3164 numeric) used for transition lines. Raise
// is warning (4, "minor" in Junos alarm terms); clear is notice (5).
const (
	severityRaise = 4
	severityClear = 5
)

// PoolStatus is one source-NAT pool's deduplicated live utilization sample,
// already keyed by pool name (rules sharing a pool report identical UsedPorts
// via a shared allocator, so the sampler takes one entry per pool — never
// summed). It is a dataplane-package-free projection so this package does not
// depend on pkg/dataplane/userspace.
type PoolStatus struct {
	PoolName     string
	AddressCount int
	PortLow      uint16
	PortHigh     uint16
	UsedPorts    uint64
	// ExhaustionTotal is the allocator's cumulative allocator-reported
	// exhaustion events for this pool (#9902 F-026). The monitor watches its
	// rate of change, keyed by (ProcGen, AllocatorID) continuity.
	ExhaustionTotal uint64
	// AllocatorID is the reporting allocator's instance id (#9902 F-026):
	// same id ⇒ same counter instance, deltas comparable; changed id ⇒ the
	// allocator was rebuilt, rebaseline silently. 0 from a helper older
	// than the field.
	AllocatorID uint64
	// LiveFlows is the helper's live tracked-flow count for the pool
	// (live_by_flow.len()). Meaningful only when MaxTrackedFlows > 0.
	LiveFlows uint64
	// PersistentLeases is the helper's idle-lease table occupancy for the
	// pool (persistent_by_source.len()). Fresh-lease admission refuses at
	// the SAME cap as live flows (allocator.rs:2209,2215,4511,4514), so
	// the flow leg evaluates max(LiveFlows, PersistentLeases) — idle-lease
	// accumulation otherwise refuses with the live leg healthy. Meaningful
	// only when MaxTrackedFlows > 0.
	PersistentLeases uint64
	// MaxTrackedFlows is the pool's tracked-flow cap — the constraint that
	// actually refuses new flows (#9896). Zero from a helper predating the
	// counters, which makes the flow leg inapplicable (ports-only alarm).
	MaxTrackedFlows uint64
}

// View is one generation-coherent sample for the monitor. Config and Pools
// both belong to the helper's last-applied generation.
type View struct {
	// Config is the helper's currently applied configuration; may be nil
	// before the first apply lands.
	Config *config.Config
	// Pools is deduplicated by pool name (one entry per pool).
	Pools map[string]PoolStatus
	// HelperCoherent is true when the cached pool counters belong to the same
	// applied generation as Config (no in-flight apply). When false the
	// monitor HOLDs numeric raise/clear for this tick.
	HelperCoherent bool
	// Available is false when the dataplane helper is not running or no apply
	// has landed. When false the monitor HOLDs ALL alarms (no clear): no data
	// is not a decision to clear.
	Available bool
	// StatusSequence is the manager's status-publication sequence at sample
	// time (#9902 F-026). A repeated sequence means no new sample, so the
	// exhaustion pass skips the tick entirely (a re-read cache must not
	// advance clear hysteresis). 0 on synthetic/legacy views ⇒ never
	// skipped.
	StatusSequence uint64
	// ProcGen is the manager's helper-process generation at sample time
	// (#9902 F-026). It joins the exhaustion baseline key so allocator-id
	// reuse across a helper restart cannot alias two incarnations.
	ProcGen uint64
}

// Sampler returns the current generation-coherent NAT view. It must read only
// cached in-memory state (no control-socket I/O).
type Sampler func() View

// Emitter sends one pre-formatted structured syslog line at the given numeric
// severity to all configured syslog streams and local writers. The daemon
// wires this to logging.EventReader.ForwardLogMsg; tests inject a recorder.
type Emitter func(severity int, msg string)

// ActiveAlarm is a thread-safe snapshot of one active NAT pool alarm for the
// `show security alarms` render sites.
type ActiveAlarm struct {
	PoolName       string
	CurrentPct     uint64
	RaiseThreshold int
	ClearThreshold int
	FirstSeen      time.Time
	// LastSample is the last fresh coherent sample for this pool (#10902).
	LastSample time.Time
	// Stale reports the monitor is HOLDing on unavailable/incoherent helper
	// data, so CurrentPct may be unfresh (#10902).
	Stale bool
}

// ActiveExhaustionAlarm is a thread-safe snapshot of one active NAT pool
// exhaustion alarm for the `show security alarms` render sites (#9902 F-026).
// Events is the last NONZERO observed exhaustion-event delta: refreshed only
// on positive deltas, preserved across clean ticks and identity rebases, so
// the display never shows a raised alarm with a zero count.
type ActiveExhaustionAlarm struct {
	PoolName  string
	Events    uint64
	FirstSeen time.Time
	// LastSample is the last fresh coherent sample for this pool (#10902).
	LastSample time.Time
	// Stale reports the monitor is HOLDing on unavailable/incoherent helper
	// data, so Events may be unfresh (#10902).
	Stale bool
}

// alarmState is the per-pool internal record while raised.
type alarmState struct {
	pct        uint64
	raiseThr   int
	clearThr   int
	firstSeen  time.Time
	lastSample time.Time
}

// exhBaseline is the per-pool exhaustion continuity record (#9902 F-026):
// the (procGen, allocatorID) identity the count was baselined against, the
// last observed count, and the fresh-clean-tick streak toward a clear.
type exhBaseline struct {
	procGen     uint64
	allocatorID uint64
	count       uint64
	streak      int
}

// exhAlarmState is the per-pool internal exhaustion record while raised.
type exhAlarmState struct {
	lastEvents uint64
	firstSeen  time.Time
	lastSample time.Time
}

// Monitor evaluates NAT pool utilization on a slow tick and maintains the
// active-alarm set.
type Monitor struct {
	sample Sampler
	emit   Emitter
	tick   time.Duration
	nowFn  func() time.Time

	mu     sync.Mutex
	active map[string]*alarmState
	// #7361: pools whose alarm is STRUCTURALLY INAPPLICABLE, with the reason.
	// Separate from `active` because this is not a raised alarm — it never
	// clears on utilization and must never emit a raise/clear syslog. It is a
	// display fact: `show` renders the alarm config for these pools, and a 0%
	// utilization is indistinguishable from a healthy pool, so an operator who
	// configured a raise-threshold needs to learn it cannot arrive.
	inapplicable map[string]string
	// #9902 F-026: exhaustion-alarm state. lastSeq is the newest status
	// sequence the exhaustion pass has evaluated (a repeated sequence means
	// no new sample — skip the pass); exhBaseline holds the per-pool
	// continuity records; activeExhaustion the raised exhaustion alarms.
	// Separate from `active` because the eligibility sets differ (exhaustion
	// watches every referenced pool class; utilization only PAT).
	lastSeq          uint64
	lastUtilSeq      uint64
	exhBaseline      map[string]*exhBaseline
	activeExhaustion map[string]*exhAlarmState
	// stale marks held alarms as showing unfresh data (#10902): set on every
	// !Available/!HelperCoherent HOLD-all tick, cleared on every coherent
	// tick. Snapshots copy it so `show` can render STALE.
	stale   bool
	started bool // run() launched (guards Stop against an unstarted monitor)

	stopOnce sync.Once // guards close(stop) against concurrent Stop callers
	stop     chan struct{}
	done     chan struct{}
}

// New constructs a Monitor. sample and emit are dependency-injected so the
// monitor is unit-testable without a live dataplane or syslog client. A nil
// emit is tolerated (alarms still surface in `show security alarms`).
func New(sample Sampler, emit Emitter) *Monitor {
	return &Monitor{
		sample:           sample,
		emit:             emit,
		tick:             DefaultTickInterval,
		nowFn:            time.Now,
		active:           make(map[string]*alarmState),
		exhBaseline:      make(map[string]*exhBaseline),
		activeExhaustion: make(map[string]*exhAlarmState),
		stop:             make(chan struct{}),
		done:             make(chan struct{}),
	}
}

// SetTickForTest overrides the evaluation cadence. It MUST be called before
// Start (the running loop captures m.tick once). Intended only for tests that
// need the sampler to fire rapidly — e.g. the #2114 daemon race regression
// test, which drives the monitor's d.dp sampler against a concurrent
// bootstrap-exit d.dp transition under the race detector.
func (m *Monitor) SetTickForTest(d time.Duration) {
	if m == nil || d <= 0 {
		return
	}
	m.mu.Lock()
	if !m.started {
		m.tick = d
	}
	m.mu.Unlock()
}

// Start launches the evaluation loop. It is a no-op if the monitor is nil or
// the sampler is nil, and is safe to call at most once.
func (m *Monitor) Start() {
	if m == nil || m.sample == nil {
		return
	}
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	go m.run()
}

// BeginShutdown non-blockingly signals the monitor loop to exit without
// waiting for it to finish (#19108). Safe to call ahead of Stop; idempotent.
func (m *Monitor) BeginShutdown() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() { close(m.stop) })
}

// Stop terminates the evaluation loop and waits for it to exit. It is safe to
// call whether or not Start was ever called (an unstarted monitor's loop never
// ran, so there is no goroutine to join) and is idempotent.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	started := m.started
	m.mu.Unlock()
	// sync.Once, not a select/default check: the select-default close is racy —
	// two concurrent Stop callers can both observe the channel open, both fall
	// to default, and both call close(m.stop), panicking on the second close
	// (#4909). Once serializes the close so exactly one caller performs it.
	m.stopOnce.Do(func() { close(m.stop) })
	if started {
		<-m.done // join the run() goroutine
	}
}

func (m *Monitor) run() {
	defer close(m.done)
	t := time.NewTicker(m.tick)
	defer t.Stop()
	// Evaluate once promptly so an alarm that is already over threshold at
	// startup surfaces within the first tick rather than after a full period.
	m.evaluate()
	for {
		select {
		case <-t.C:
			m.evaluate()
		case <-m.stop:
			return
		}
	}
}

// evaluate runs one tick of the raise/clear/hysteresis/prune logic. It is the
// unit-test entry point (drive it directly with a synthetic Sampler).
func (m *Monitor) evaluate() {
	view := m.sample()

	// dp nil / helper down → HOLD all alarms (no clear): no data is not a
	// decision to clear. The held alarms are marked STALE so `show` does not
	// present unfresh data as current (#10902).
	if !view.Available {
		m.setStale(true)
		return
	}
	// Mid-apply (status gen != applied gen) → counters/config transiently
	// mismatched → HOLD all this tick, likewise STALE (#10902).
	if !view.HelperCoherent {
		m.setStale(true)
		return
	}
	// #20648: A repeated nonzero StatusSequence means the helper has not
	// published a new status sample since the previous tick. Retain stale
	// state and prior utilization LastSample timestamps instead of presenting
	// an unchanged cached view as freshly sampled. Sequence 0 (legacy/synthetic
	// views) always counts as fresh.
	freshUtilSample := view.StatusSequence == 0 || view.StatusSequence != m.lastUtilizationSeq()
	if freshUtilSample {
		if view.StatusSequence != 0 {
			m.setLastUtilizationSeq(view.StatusSequence)
		}
		// Coherent fresh data: held alarms are current again.
		m.setStale(false)
	}

	cfg := view.Config
	// Fail-closed nil config: clear every active alarm and return.
	if cfg == nil {
		m.clearAll("alarm config unavailable")
		return
	}
	alarmCfg := cfg.Security.NAT.PoolUtilizationAlarm
	if alarmCfg == nil ||
		alarmCfg.RaiseThreshold <= 0 || alarmCfg.RaiseThreshold > 100 ||
		alarmCfg.ClearThreshold <= 0 || alarmCfg.ClearThreshold >= alarmCfg.RaiseThreshold {
		// Feature disabled / unset: clear every active alarm and return.
		m.clearAll("pool-utilization-alarm disabled")
		return
	}

	// Eligibility is RULE-REFERENCED config: a pool is eligible only if a
	// configured `security nat source` rule or `security nat nat64` rule-set
	// references it AND the pool exists (#19465, single-sourced with
	// `natPoolAlarmInapplicableWarnings`). Every class is eligible for the
	// tracked-flow leg (deterministic arms enforce the same cap — only the
	// PORTS leg is class-excluded); a flow-only pool with no flow-cap data is
	// recorded inapplicable below instead. The status producer is rule-derived
	// (both source-NAT rules and NAT64 prefixes export their PortAllocator
	// snapshots), so a pool with no referencing rule never appears in the
	// snapshot — iterating SourcePools directly would HOLD its alarm forever
	// (the prune never fires).
	referenced := config.NATPoolAlarmReferencedPools(cfg)
	detRefs := config.DeterministicPoolReferences(cfg)

	eligible := map[string]bool{}
	for poolName, ref := range referenced {
		p, ok := cfg.Security.NAT.SourcePools[poolName]
		if !ok || p == nil {
			continue // rule references a missing pool → not eligible
		}
		// #9896 (fold 2): the flow leg is evaluated INDEPENDENTLY of the
		// pool class. Deterministic arms enforce the SAME tracked-flow cap
		// (allocate_deterministic_v4/v6 at allocator.rs:2930,3088;
		// reserve_address_only_maybe_persistent at :3731, reached via the
		// deterministic address-only route at match_rules.rs:678-682), so
		// a deterministic pool at the cap — e.g. one address, a /28 of
		// subscribers, 64,512 tracked flows and zero used ports — REFUSES
		// the next flow while aggregate port utilization reads healthy.
		// Only the PORTS leg stays class-excluded: for deterministic pools
		// aggregate utilization cannot predict per-block exhaustion, and
		// for SNAT address-only pools (`port no-translation`) UsedPorts is
		// permanently 0 (`reserve_address_only` never touches occupancy —
		// it records ownership in `live.address_only_owners`). #19465: a
		// NAT64-only pool has no address-only dataplane path (`NAT64RuleSnapshot`
		// carries no `pool_no_translation` field and `nat64_effective_port_range`
		// runs full PAT 1024..=65535), so `PortNoTranslation` excludes the
		// ports leg ONLY when a `security nat source` rule references the pool
		// (`ref.SNAT`). #7361's address-count redefinition stays rejected for
		// the reason it gives: addresses are handed out round-robin and freely
		// REUSED across flows with different destination tuples, so a
		// one-address pool would report 100% after its first flow and stay
		// there while serving thousands more — an alarm that fires on the
		// first packet and never clears. The tracked-flow leg has no such
		// pathology: live/max is monotonic in the resource that actually
		// refuses.
		// #19446: exclude the ports leg as deterministic ONLY when the
		// dataplane actively enforces deterministic blocks for this pool
		// (e.g., a NAT64-only IPv4-host deterministic pool falls back to
		// round-robin PAT and still measures real port utilization).
		detEnforced := config.DeterministicPoolEnforcedWithRef(p, detRefs[poolName])
		addrOnly := p.PortNoTranslation && ref.SNAT
		flowOnly := detEnforced || addrOnly
		eligible[poolName] = true
		if !flowOnly {
			// Port-bearing PAT pools are structurally measurable; a
			// transiently bad/absent sample HOLDs below without touching
			// this record.
			m.clearInapplicable(poolName)
		}

		s, present := view.Pools[poolName]
		if !present {
			continue // eligible but absent this tick → HOLD
		}

		var pct uint64
		measurable := false
		if !flowOnly {
			if s.AddressCount == 0 || uint64(s.PortHigh) < uint64(s.PortLow) {
				continue // bad sample → HOLD
			}
			// Cast operands to uint64 BEFORE the arithmetic so the uint16 port
			// range cannot underflow before promotion.
			capacity := uint64(s.AddressCount) * (uint64(s.PortHigh) - uint64(s.PortLow) + 1)
			if capacity == 0 {
				continue // uncomputable → HOLD (NOT a clear)
			}
			pct = s.UsedPorts * 100 / capacity
			measurable = true
		}
		// #9896: the tracked-flow cap is the constraint that actually
		// refuses new flows (allocator.rs:2036: live_by_flow.len() >=
		// max_tracked_flows → AllocatorExhausted), and for large pools it
		// sits BELOW the nominal capacity (per-pool min(nominal, 262144)
		// at allocator.rs:1387). A pool at the cap with a low ports ratio
		// is refusing while the ports leg reports healthy — so
		// utilization is the max of both legs. The single raise/clear
		// state machine below is unchanged: one transition still emits
		// one line even when both legs cross (no double-syslog).
		//
		// The leg is max(live, leases): fresh-lease admission refuses at
		// the SAME cap (allocator.rs:2209,2215,4511,4514), so idle-lease
		// accumulation otherwise refuses with the live leg healthy. Both
		// tables drain through the same pressure-GC pass before a refusal
		// counts, so a sampled table near max is genuine pressure, not an
		// unreaped-expired artifact (bounded skew at most).
		//
		// MaxTrackedFlows == 0 (a helper predating the counters — serde
		// `default`) makes the flow leg inapplicable: LiveFlows and
		// PersistentLeases are ignored and the ports ratio alone decides —
		// or nothing at all for flow-only pools (see below).
		if s.MaxTrackedFlows > 0 {
			tracked := s.LiveFlows
			if s.PersistentLeases > tracked {
				tracked = s.PersistentLeases
			}
			if flowPct := tracked * 100 / s.MaxTrackedFlows; !measurable || flowPct > pct {
				pct = flowPct
			}
			measurable = true
			m.clearInapplicable(poolName)
		}
		if !measurable {
			// A flow-only (deterministic or address-only) pool with no
			// flow-cap data has NEITHER leg measurable, so the threshold
			// can never fire — record WHY instead of a healthy-looking
			// 0%. (A port-bearing pool always has its ports leg here —
			// bad samples HOLDed above — so this arm is flow-only pools
			// only.) Exhaustion events ARE watched for these classes (see
			// the exhaustion pass below).
			//
			// Deterministic keeps the #7361-era clear-then-mark (the clear
			// preserves the det-convert 1-clear contract — no-op unless
			// raised); address-only keeps the fold-1 silent unlatch (the
			// mark drops the state without a clear syslog — utilization
			// did not fall below the threshold, the measurement is gone).
			// The monitor keeps no measurability history to tell a convert
			// from a flap, and the convert contract is the pinned one.
			if detEnforced {
				m.clear(poolName, "utilization no longer measurable", nil)
				m.markInapplicable(poolName, "deterministic pool (per-subscriber blocks): "+
					"aggregate port utilization cannot predict per-block exhaustion, "+
					"and no tracked-flow cap reported")
			} else {
				m.markInapplicable(poolName, "address-only pool (port no-translation) "+
					"has no port utilization to measure and reports no tracked-flow cap")
			}
			continue
		}

		raised := m.isRaised(poolName)
		switch {
		case !raised && pct >= uint64(alarmCfg.RaiseThreshold):
			m.raise(poolName, pct, alarmCfg.RaiseThreshold, alarmCfg.ClearThreshold)
		case raised && pct < uint64(alarmCfg.ClearThreshold):
			m.clear(poolName, "utilization below clear-threshold", &pct)
		case raised:
			// Held above clear: refresh the displayed pct and thresholds only, no syslog.
			// Advance LastSample only when this tick carries a fresh publication (#20648).
			m.updatePct(poolName, pct, alarmCfg.RaiseThreshold, alarmCfg.ClearThreshold, freshUtilSample)
		}
	}

	// Prune alarms for any pool no longer ELIGIBLE (rule-unreferenced or
	// config-removed). Snapshot the key set under the mutex first, then emit
	// clears WITHOUT holding the mutex across the (blocking) syslog write.
	// This runs unconditionally (eligibility is config-derived) — but here it
	// is already gated behind Available + HelperCoherent, which makes cfg the
	// applied config.
	for _, poolName := range m.activeKeys() {
		if !eligible[poolName] {
			m.clear(poolName, "pool no longer eligible", nil)
		}
	}
	m.pruneInapplicable(eligible)

	// #9902 F-026: exhaustion-event pass. Eligibility here is
	// rule-referenced + pool-exists, CLASS-AGNOSTIC: a deterministic pool's
	// block-full and an address-only pool's reverse-identity collision ARE
	// allocator-reported exhaustion events, even though neither class has a
	// meaningful PORTS percentage. The passes stay separate because
	// utilization and exhaustion are independent state machines with
	// independent clear semantics (threshold hysteresis vs 3-clean-tick
	// hysteresis), not because the sets differ.
	exhEligible := map[string]bool{}
	for poolName := range referenced {
		p, ok := cfg.Security.NAT.SourcePools[poolName]
		if !ok || p == nil {
			continue // rule references a missing pool → not watched
		}
		exhEligible[poolName] = true
	}

	// Freshness: a repeated status sequence means the sampler re-read the
	// same cached sample — no new observation, so the exhaustion pass skips
	// the tick ENTIRELY (evaluation AND prune). Re-evaluating a re-read
	// would credit clear-hysteresis streaks without new data. Sequence 0
	// (synthetic/legacy views) never skips.
	if view.StatusSequence == 0 || view.StatusSequence != m.lastExhaustionSeq() {
		if view.StatusSequence != 0 {
			m.setLastExhaustionSeq(view.StatusSequence)
		}
		for poolName := range exhEligible {
			s, present := view.Pools[poolName]
			if !present {
				continue // eligible but absent this tick → HOLD
			}
			m.evalExhaustion(poolName, view.ProcGen, s.AllocatorID, s.ExhaustionTotal)
		}
		m.pruneExhaustion(exhEligible)
	}
}

// isRaised reports whether the pool currently has an active alarm.
func (m *Monitor) isRaised(poolName string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.active[poolName]
	return ok
}

// activeKeys returns a snapshot of active-alarm pool names taken under the
// mutex, so callers can iterate and emit clears without holding the lock.
func (m *Monitor) activeKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.active))
	for k := range m.active {
		keys = append(keys, k)
	}
	return keys
}

// raise records a new active alarm and emits one raise syslog line.
func (m *Monitor) raise(poolName string, pct uint64, raiseThr, clearThr int) {
	m.mu.Lock()
	if _, ok := m.active[poolName]; ok {
		// Already raised — should not happen (caller gates on !raised), but
		// keep idempotent: refresh pct, no duplicate syslog.
		m.active[poolName].pct = pct
		m.active[poolName].raiseThr = raiseThr
		m.active[poolName].clearThr = clearThr
		m.active[poolName].lastSample = m.nowFn()
		m.mu.Unlock()
		return
	}
	now := m.nowFn()
	m.active[poolName] = &alarmState{
		pct:        pct,
		raiseThr:   raiseThr,
		clearThr:   clearThr,
		firstSeen:  now,
		lastSample: now,
	}
	m.mu.Unlock()

	m.emitLine(severityRaise, fmt.Sprintf(
		"RT_NAT - NAT_POOL_UTILIZATION_ALARM_RAISED pool-name=%q utilization=%d%% raise-threshold=%d%%",
		poolName, pct, raiseThr))
}

// clear removes an active alarm and emits one clear syslog line. It is a
// no-op (no emission) if the pool has no active alarm, so a single transition
// never double-clears. sampledPct is non-nil only when this transition was
// driven by a fresh utilization sample; unsampled clears (for example,
// clearAll on a disabled or unavailable config) retain the held pct rather
// than fabricating a sample.
func (m *Monitor) clear(poolName, reason string, sampledPct *uint64) {
	m.mu.Lock()
	st, ok := m.active[poolName]
	if !ok {
		m.mu.Unlock()
		return
	}
	pct := st.pct
	if sampledPct != nil {
		pct = *sampledPct
	}
	delete(m.active, poolName)
	m.mu.Unlock()

	m.emitLine(severityClear, fmt.Sprintf(
		"RT_NAT - NAT_POOL_UTILIZATION_ALARM_CLEARED pool-name=%q utilization=%d%% reason=%q",
		poolName, pct, reason))
}

// clearAll clears every active alarm (each via clear, so each emits a clear
// line). Used on the feature-disabled / nil-config early returns. #9902
// F-026: also clears every active EXHAUSTION alarm and retires all
// exhaustion baselines — a disabled/absent stanza watches nothing, and the
// next enabled tick must re-baseline silently rather than diff against a
// stale count.
func (m *Monitor) clearAll(reason string) {
	for _, poolName := range m.activeKeys() {
		m.clear(poolName, reason, nil)
	}
	for _, poolName := range m.activeExhaustionKeys() {
		m.clearExhaustion(poolName, reason)
	}
	m.mu.Lock()
	m.exhBaseline = map[string]*exhBaseline{}
	m.inapplicable = nil
	m.mu.Unlock()
}

// updatePct refreshes the displayed pct and thresholds for an already-raised
// pool that stays above the clear threshold. No transition → no syslog.
// When freshSample is false (repeated nonzero StatusSequence), lastSample is
// preserved so cached rereads never advance the observation clock (#20648).
func (m *Monitor) updatePct(poolName string, pct uint64, raiseThr, clearThr int, freshSample bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.active[poolName]; ok {
		st.pct = pct
		st.raiseThr = raiseThr
		st.clearThr = clearThr
		if freshSample {
			st.lastSample = m.nowFn()
		}
	}
}

func (m *Monitor) lastUtilizationSeq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastUtilSeq
}

func (m *Monitor) setLastUtilizationSeq(seq uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastUtilSeq = seq
}

// lastExhaustionSeq returns the newest status sequence the exhaustion pass
// has evaluated (#9902 F-026).
func (m *Monitor) lastExhaustionSeq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastSeq
}

// setLastExhaustionSeq records the newest evaluated status sequence.
func (m *Monitor) setLastExhaustionSeq(seq uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSeq = seq
}

// setStale records whether held alarms are showing unfresh helper data
// (#10902). Called on every tick: true on HOLD-all, false once a coherent
// sample lands.
func (m *Monitor) setStale(stale bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stale = stale
}

// evalExhaustion runs one pool's exhaustion state machine for a fresh tick
// (#9902 F-026). The baseline key is (procGen, allocatorID): a change in
// EITHER means the counter instance was replaced (helper restart or
// allocator rebuild) and the observation is incomparable with the baseline,
// so the tick rebases SILENTLY — no evaluation, no clear, streak reset. On
// an UNCHANGED key the counters are the same instance's monotonic atomics,
// so the delta is genuine: >0 raises (or silently refreshes the displayed
// events), ==0 advances the 3-clean-tick clear hysteresis. For a nonzero
// allocator id, cur<prev is unreachable in production because one allocator's
// counter only grows. A legacy id-0 allocator can be rebuilt without identity
// metadata, so a decrease is a reset signal and defensive rebase.
//
// AllocatorID 0 (a helper older than the field) evaluates like any other id
// (#10902): 0→0 on an unchanged procGen is the same-process legacy allocator,
// so a positive delta raises. A same-process rebuild resets the counter, and
// cur<prev on the unchanged key still defensive-rebases below — only a
// rebuild followed by re-exhaustion past the old count raises, which is a
// true positive (exhaustion did recur) with an approximate magnitude, not a
// phantom. The previous fail-silent tradeoff left flow-only legacy pools (no
// measurable utilization leg, never-raising exhaustion) completely blind.
//
// Lost deltas on rebase are inherent to the 1 Hz poll: events between the
// last tick and a rebuild are unobservable — a rebase neither counts nor
// clears them.
//
// State mutates under the mutex; the at-most-one transition syslog emits
// AFTER unlock (never hold the mutex across the blocking write).
func (m *Monitor) evalExhaustion(poolName string, procGen, allocatorID, cur uint64) {
	m.mu.Lock()
	sev, msg := 0, ""
	emit := false
	b, seen := m.exhBaseline[poolName]
	switch {
	case !seen:
		// First sighting: silent baseline, no evaluation this tick.
		m.exhBaseline[poolName] = &exhBaseline{procGen: procGen, allocatorID: allocatorID, count: cur}
	case procGen != b.procGen || allocatorID != b.allocatorID:
		// Identity change: silent rebase. The new count is stored, the
		// streak resets, and an active alarm is NEITHER cleared (no false
		// credit) NOR refreshed — but its lastSample advances (fresh
		// observation, incomparable count).
		b.procGen, b.allocatorID, b.count, b.streak = procGen, allocatorID, cur, 0
		if st, raised := m.activeExhaustion[poolName]; raised {
			st.lastSample = m.nowFn()
		}
	case cur < b.count:
		// Counter reset: expected for legacy id-0 allocators; otherwise
		// defensive. Rebase without crediting a clear or exhaustion delta.
		b.count, b.streak = cur, 0
		if st, raised := m.activeExhaustion[poolName]; raised {
			st.lastSample = m.nowFn()
		}
	default:
		delta := cur - b.count
		b.count = cur
		if delta > 0 {
			b.streak = 0
			if st, raised := m.activeExhaustion[poolName]; raised {
				st.lastEvents = delta
				st.lastSample = m.nowFn()
			} else {
				now := m.nowFn()
				m.activeExhaustion[poolName] = &exhAlarmState{lastEvents: delta, firstSeen: now, lastSample: now}
				sev, msg, emit = severityRaise, sprintfExhaustionRaised(poolName, delta), true
			}
		} else if st, raised := m.activeExhaustion[poolName]; raised {
			st.lastSample = m.nowFn()
			b.streak++
			if b.streak >= 3 {
				delete(m.activeExhaustion, poolName)
				b.streak = 0
				sev, msg, emit = severityClear, sprintfExhaustionCleared(poolName, "no recently observed exhaustion"), true
			}
		}
	}
	m.mu.Unlock()
	if emit {
		m.emitLine(sev, msg)
	}
}

// pruneExhaustion retires exhaustion state for pools no longer watched
// (rule-unreferenced or config-removed): baseline-only records are dropped
// silently, raised alarms clear WITH syslog. Class changes never reach here
// (every class stays eligible), so exhaustion state survives them.
func (m *Monitor) pruneExhaustion(exhEligible map[string]bool) {
	m.mu.Lock()
	var stale []string
	for poolName := range m.activeExhaustion {
		if !exhEligible[poolName] {
			stale = append(stale, poolName)
		}
	}
	for poolName := range m.exhBaseline {
		if !exhEligible[poolName] {
			delete(m.exhBaseline, poolName)
		}
	}
	m.mu.Unlock()
	for _, poolName := range stale {
		m.clearExhaustion(poolName, "pool no longer referenced")
	}
}

// activeExhaustionKeys snapshots the raised exhaustion-alarm pool names.
func (m *Monitor) activeExhaustionKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.activeExhaustion))
	for poolName := range m.activeExhaustion {
		keys = append(keys, poolName)
	}
	return keys
}

// clearExhaustion removes an active exhaustion alarm and emits one clear
// syslog line. No-op (no emission) without an active alarm.
func (m *Monitor) clearExhaustion(poolName, reason string) {
	m.mu.Lock()
	if _, ok := m.activeExhaustion[poolName]; !ok {
		m.mu.Unlock()
		return
	}
	delete(m.activeExhaustion, poolName)
	m.mu.Unlock()

	m.emitLine(severityClear, sprintfExhaustionCleared(poolName, reason))
}

func sprintfExhaustionRaised(poolName string, events uint64) string {
	return fmt.Sprintf("RT_NAT - NAT_POOL_EXHAUSTION_ALARM_RAISED pool-name=%q events=%d",
		poolName, events)
}

func sprintfExhaustionCleared(poolName, reason string) string {
	return fmt.Sprintf("RT_NAT - NAT_POOL_EXHAUSTION_ALARM_CLEARED pool-name=%q reason=%q",
		poolName, reason)
}
func (m *Monitor) emitLine(severity int, msg string) {
	if m.emit != nil {
		m.emit(severity, msg)
	}
}

// ActiveAlarms returns a sorted, thread-safe snapshot of the active NAT pool
// alarms for the `show security alarms` render sites.
func (m *Monitor) ActiveAlarms() []ActiveAlarm {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := make([]ActiveAlarm, 0, len(m.active))
	for name, st := range m.active {
		out = append(out, ActiveAlarm{
			PoolName:       name,
			CurrentPct:     st.pct,
			RaiseThreshold: st.raiseThr,
			ClearThreshold: st.clearThr,
			FirstSeen:      st.firstSeen,
			LastSample:     st.lastSample,
			Stale:          m.stale,
		})
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].PoolName < out[j].PoolName })
	return out
}

// ActiveExhaustionAlarms returns a sorted, thread-safe snapshot of the active
// NAT pool exhaustion alarms for the `show security alarms` render sites
// (#9902 F-026).
func (m *Monitor) ActiveExhaustionAlarms() []ActiveExhaustionAlarm {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := make([]ActiveExhaustionAlarm, 0, len(m.activeExhaustion))
	for name, st := range m.activeExhaustion {
		out = append(out, ActiveExhaustionAlarm{
			PoolName:   name,
			Events:     st.lastEvents,
			FirstSeen:  st.firstSeen,
			LastSample: st.lastSample,
			Stale:      m.stale,
		})
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].PoolName < out[j].PoolName })
	return out
}

// markInapplicable records that a pool's utilization alarm cannot fire, with
// the reason (#7361).
//
// It emits NO syslog. This is not an alarm transition — it is a statement about
// the alarm's applicability, and raising it would be a permanent alarm on a
// healthy pool, which is exactly the failure mode #7361's proposed denominator
// would have produced.
func (m *Monitor) markInapplicable(poolName, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inapplicable == nil {
		m.inapplicable = map[string]string{}
	}
	m.inapplicable[poolName] = reason
	// A pool that was raised and is now unmeasurable must not stay latched:
	// either the legs it was raised on no longer exist (port-bearing pool
	// flipped to address-only with no flow-cap data), or the measurement is
	// gone (flow leg flapped to MaxTrackedFlows == 0). Drop the state without
	// a clear syslog — the CLEAR would claim utilization fell below the
	// threshold, which is not what happened.
	delete(m.active, poolName)
}

// clearInapplicable drops any inapplicability record for a pool that is now
// measurable again (#7361), e.g. `port no-translation` removed on a commit —
// or, since #9896, a flow-only (deterministic or address-only) pool whose
// helper reports the flow cap.
func (m *Monitor) clearInapplicable(poolName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.inapplicable, poolName)
}

// pruneInapplicable drops inapplicability records for pools no longer in the
// eligible rule-referenced set (source-NAT or NAT64, #19465).
func (m *Monitor) pruneInapplicable(eligible map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for poolName := range m.inapplicable {
		if !eligible[poolName] {
			delete(m.inapplicable, poolName)
		}
	}
}

// InapplicableReason returns why a pool's utilization alarm cannot fire, or ""
// when it can (#7361, #19465). Retained as the monitor's runtime applicability
// record for diagnostics and tests (covering both source-NAT and NAT64
// rule-referenced pools); commit-time advisories are emitted by
// `config.ValidateConfig` (`natPoolAlarmInapplicableWarnings`).
func (m *Monitor) InapplicableReason(poolName string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inapplicable[poolName]
}
