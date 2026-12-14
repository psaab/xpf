package eventengine

import (
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/rpm"
)

// verdict.go — PROBE VERDICT SUPERSESSION (#19381).
//
// Tracks the monotonic sequence of RPM test-level health verdicts
// (ping_test_failed vs ping_test_completed) per probe identity
// (TestOwner, TestName) under e.mu. Any held action — cooldown-parked,
// budget-deferred, queued, lock-retrying, or HA standby-held — carries
// the verdict sequence of its triggering event; if a newer opposing
// verdict for the same probe has arrived before replay or commit, the
// stale action is dropped with staleReasonSupersededVerdict instead of
// reverting a live failover or applying a failover after recovery.

// staleReasonSupersededVerdict is the stale-drop reason recorded when a
// held or queued remediation's triggering probe verdict was superseded by a
// newer opposing verdict for the same probe (#19381).
const staleReasonSupersededVerdict = "superseded_verdict"

// staleReasonMeasurementChanged is the stale-drop reason recorded when a
// queued or held remediation's triggering RPM test was removed or had its
// resolved measurement identity (target/port/source/vrf/next-hop/egress)
// changed before commit (#19756).
const staleReasonMeasurementChanged = "probe measurement changed"

// maxTrackedProbeVerdicts caps probeVerdictTracker.byProbe so long-lived
// daemons with churned RPM probe names cannot grow verdict memory
// unboundedly (#19381).
const maxTrackedProbeVerdicts = 4096

// probeVerdictKey scopes test-level health verdicts to a single RPM probe
// test identity, matching pkg/rpm's (probeName, testName) key (#19381).
type probeVerdictKey struct {
	owner string
	test  string
}

// probeVerdictState records the latest monotonic sequence numbers for
// opposing test-level verdicts observed on one RPM probe (#19381).
// evictedBeforeSeq records the highest evicted verdict sequence at the moment
// this map entry was created, so re-creating an evicted key cannot revive an
// action stamped at or before the eviction boundary (#19754).
type probeVerdictState struct {
	lastFailedSeq    uint64
	lastCompletedSeq uint64
	evictedBeforeSeq uint64
}

// maxSeq returns the most recent verdict sequence recorded for this probe.
func (s probeVerdictState) maxSeq() uint64 {
	if s.lastFailedSeq > s.lastCompletedSeq {
		return s.lastFailedSeq
	}
	return s.lastCompletedSeq
}

// probeMeasurementEntry pairs a configured RPM test's resolved measurement
// identity with a monotonic engine-local generation (#19756). Carrying gen
// forward only while (owner, test) keeps an unchanged identity prevents ABA
// revival across V1 -> V2 -> V1 or remove/re-add transitions.
type probeMeasurementEntry struct {
	identity string
	gen      uint64
}

// parkedDirection records the probe identity, verdict sequence, and bound RPM
// measurement generation of the currently parked cooldown edge or uncommitted
// edge latch for one (policy, event) direction under e.mu (#19381, #19756).
type parkedDirection struct {
	owner               string
	test                string
	verdictSeq          uint64
	measurementIdentity string
	measurementGen      uint64
}

// probeVerdictTracker holds the engine-wide monotonic verdict counter and
// per-probe latest verdict sequences, all guarded by e.mu (#19381).
// It survives Apply/ApplyWithConfig reloads so a failover policy's own
// commit cannot erase the failure verdict that supersedes a restore policy's
// parked ping_test_completed edge.
type probeVerdictTracker struct {
	seq           uint64
	evictedMaxSeq uint64
	byProbe       map[probeVerdictKey]probeVerdictState
}

// opposingVerdictEvent returns the opposing RPM test-level verdict event for
// evName, or "" when evName does not participate in probe-verdict supersession
// (#19381). Only test-level health verdicts (ping_test_failed vs
// ping_test_completed) supersede each other; per-probe loss (ping_probe_failed)
// is not a test-status verdict.
func opposingVerdictEvent(evName string) string {
	switch evName {
	case "ping_test_completed":
		return "ping_test_failed"
	case "ping_test_failed":
		return "ping_test_completed"
	default:
		return ""
	}
}

// recordProbeVerdictLocked records a test-level probe verdict under e.mu and
// returns its monotonic sequence number (0 for non-verdict events) (#19381).
func (e *Engine) recordProbeVerdictLocked(ev rpm.Event) uint64 {
	if opposingVerdictEvent(ev.Name) == "" {
		return 0
	}
	if e.verdicts.byProbe == nil {
		e.verdicts.byProbe = make(map[probeVerdictKey]probeVerdictState)
	}
	key := probeVerdictKey{owner: ev.TestOwner, test: ev.TestName}
	_, exists := e.verdicts.byProbe[key]
	if !exists && len(e.verdicts.byProbe) >= maxTrackedProbeVerdicts {
		e.evictOldestProbeVerdictLocked()
	}
	e.verdicts.seq++
	seq := e.verdicts.seq
	st := e.verdicts.byProbe[key]
	if !exists {
		st.evictedBeforeSeq = e.verdicts.evictedMaxSeq
	}
	if ev.Name == "ping_test_failed" {
		st.lastFailedSeq = seq
	} else {
		st.lastCompletedSeq = seq
	}
	e.verdicts.byProbe[key] = st
	return seq
}

// evictOldestProbeVerdictLocked drops the least-recently-updated probe entry
// under e.mu when probeVerdictTracker.byProbe reaches maxTrackedProbeVerdicts.
func (e *Engine) evictOldestProbeVerdictLocked() {
	var oldestKey probeVerdictKey
	var oldestSeq uint64
	first := true
	for k, st := range e.verdicts.byProbe {
		s := st.maxSeq()
		if first || s < oldestSeq {
			oldestKey = k
			oldestSeq = s
			first = false
		}
	}
	if !first {
		if oldestSeq > e.verdicts.evictedMaxSeq {
			e.verdicts.evictedMaxSeq = oldestSeq
		}
		delete(e.verdicts.byProbe, oldestKey)
	}
}

// isVerdictSupersededLocked reports whether an action triggered by evName on
// (owner, test) at verdictSeq has been superseded by a newer opposing verdict
// for the same probe (#19381), or invalidated because its verdict record was
// evicted from the bounded tracker (#19754). Caller must hold e.mu.
func (e *Engine) isVerdictSupersededLocked(evName, owner, test string, verdictSeq uint64) bool {
	if verdictSeq == 0 {
		return false
	}
	opp := opposingVerdictEvent(evName)
	if opp == "" {
		return false
	}
	st, ok := e.verdicts.byProbe[probeVerdictKey{owner: owner, test: test}]
	if !ok {
		// verdictSeq > 0 always created an entry in byProbe; its absence means
		// the entry was evicted while this action was pending. Fail closed so
		// eviction cannot erase an opposing-verdict proof and revive stale work.
		return true
	}
	if verdictSeq <= st.evictedBeforeSeq {
		// Entry was re-created after an eviction that covered verdictSeq.
		return true
	}
	if opp == "ping_test_failed" {
		return st.lastFailedSeq > verdictSeq
	}
	return st.lastCompletedSeq > verdictSeq
}

// isActionVerdictSuperseded reports whether a's triggering verdict has been
// superseded by a newer opposing probe verdict, acquiring e.mu (#19381).
func (e *Engine) isActionVerdictSuperseded(a plannedAction) bool {
	if a.verdictSeq == 0 || opposingVerdictEvent(a.event) == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isVerdictSupersededLocked(a.event, a.testOwner, a.testName, a.verdictSeq)
}

// buildProbeMeasurementIdentities computes the resolved RPM measurement
// identity and monotonic generation for every configured (probe, test) pair in
// cfg (#19756), matching pkg/rpm's probeMeasurementIdentityWith verbatim.
// Existing entries keep their generation ONLY when (owner, test) remained
// present with an identical measurement identity; any change or re-addition
// allocates a strictly newer generation so ABA reverts (V1 -> V2 -> V1) cannot
// revive actions captured under an earlier incarnation.
func buildProbeMeasurementIdentities(cfg *config.Config, prev map[probeVerdictKey]probeMeasurementEntry, nextGen *uint64) map[probeVerdictKey]probeMeasurementEntry {
	if cfg == nil || cfg.Services.RPM == nil || len(cfg.Services.RPM.Probes) == 0 {
		return map[probeVerdictKey]probeMeasurementEntry{}
	}
	rethMap := cfg.RethToPhysical()
	tunMap := cfg.TunnelNameMap()
	out := make(map[probeVerdictKey]probeMeasurementEntry)
	for probeName, probe := range cfg.Services.RPM.Probes {
		if probe == nil {
			continue
		}
		for testName, test := range probe.Tests {
			if test == nil {
				continue
			}
			key := probeVerdictKey{owner: probeName, test: testName}
			id := rpm.ProbeMeasurementIdentityWith(test, rethMap, cfg, tunMap)
			if old, existed := prev[key]; existed && old.identity == id && old.gen > 0 {
				out[key] = old
				continue
			}
			*nextGen++
			out[key] = probeMeasurementEntry{identity: id, gen: *nextGen}
		}
	}
	return out
}

func isMeasurementStaleMap(identities map[probeVerdictKey]probeMeasurementEntry, owner, test, measID string, measGen uint64) bool {
	if measID == "" && measGen == 0 {
		return false
	}
	cur, ok := identities[probeVerdictKey{owner: owner, test: test}]
	if !ok {
		return true
	}
	if measID != "" && cur.identity != measID {
		return true
	}
	if measGen > 0 && cur.gen != measGen {
		return true
	}
	return false
}

// isActionMeasurementStaleLocked reports whether an action bound to (measID,
// measGen) for (owner, test) no longer matches the live configured RPM
// measurement (#19756). Caller must hold e.mu.
func (e *Engine) isActionMeasurementStaleLocked(owner, test, measID string, measGen uint64) bool {
	if (measID == "" && measGen == 0) || !e.hasProbeIdentities {
		return false
	}
	return isMeasurementStaleMap(e.probeIdentities, owner, test, measID, measGen)
}

// isActionMeasurementStale reports whether a's bound RPM measurement was
// changed or removed, acquiring e.mu (#19756).
func (e *Engine) isActionMeasurementStale(a plannedAction) bool {
	if a.measurementIdentity == "" && a.measurementGen == 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isActionMeasurementStaleLocked(a.testOwner, a.testName, a.measurementIdentity, a.measurementGen)
}

// deferredStaleReasonLocked returns the matching stale-drop reason when a
// deferred or parked action's bound RPM measurement changed or its triggering
// probe verdict was superseded, or "" when still live (#19381, #19756). Caller
// must hold e.mu.
func (e *Engine) deferredStaleReasonLocked(evName, owner, test string, verdictSeq uint64, measID string, measGen uint64) string {
	if e.isActionMeasurementStaleLocked(owner, test, measID, measGen) {
		return staleReasonMeasurementChanged
	}
	if e.isVerdictSupersededLocked(evName, owner, test, verdictSeq) {
		return staleReasonSupersededVerdict
	}
	return ""
}
