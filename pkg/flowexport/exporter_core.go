package flowexport

// #16126: shared FlowRecord enrichment core + exporterCore.
//
// Before #16126 the NetFlow v9 and IPFIX ExportSessionClose bodies were
// byte-for-byte twins (flowStartTime fallback counting, post-NAT
// resolution, route-mask resolution + unresolved counting, FlowRecord
// assembly) and every per-exporter accessor (Stats, batch depth/drop,
// retire/handoff, collector health, close) was duplicated across the two
// structs. A fix applied to one twin and missed on the other silently
// diverged the protocols' view of the same flow.
//
// The narrowed survivor form (validated Codex + Opus + Wonder) shares
// ONLY this enrichment and lifecycle core. The encoders stay separate
// and stateful: NetFlow v9 increments its sequence per MESSAGE while
// IPFIX carries/increments the cumulative data-record count, so a
// unified field table (rejected step 5) or a pure Encode(records, seq)
// (unsound) was deliberately NOT built. Wire identity of both encoders
// is pinned by testdata/golden_16126.txt, captured before this refactor.
//
// exporterCore is embedded by value in both exporters. Embedding (not a
// type alias -- alias types were rejected as unsound) keeps each
// exporter's own state (sequence counter, template bytes, tracker) on
// the outer struct while the shared fields and methods have exactly one
// definition. Methods on the unexported core are promoted, so existing
// call sites (e.batch, e.tracker, e.conns, e.MaskResolver, accessors)
// compile unchanged.
//
// Allocation invariant: buildFlowRecord performs no allocation beyond
// what the two pre-refactor twins performed -- it copies net.IP slice
// headers and values into a FlowRecord by value, exactly as the inline
// struct literals did. BenchmarkBuildFlowRecordAllocation pins the
// per-call allocation count so a future enrichment change cannot add a
// copy per flow unnoticed.

import (
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/logging"
)

// enrichmentStats are the data-quality counters buildFlowRecord reports
// back to each exporter's core. One struct returned by value -- no
// per-flow allocation, no callbacks into the exporter.
type enrichmentStats struct {
	estimatedDurations  uint64 // close records with no creation stamp
	clockSkewClamped    uint64 // creation stamps clamped to close time
	routeMaskUnresolved uint64 // route-mask halves exported as unresolved 0
}

// rejectedFlowNode is an intrusive doubly-linked list node for
// exporterCore.rejectedFlows (#19279): O(1) insert, O(1) close removal,
// and O(1) oldest-first FIFO eviction at 56 bytes/node (one 64B cache line).
type rejectedFlowNode struct {
	key  FlowKey
	prev *rejectedFlowNode
	next *rejectedFlowNode
}

// exporterCore holds the protocol-independent exporter state and the
// shared enrichment pipeline. Both Exporter (NetFlow v9) and
// IPFIXExporter embed it; protocol-specific state (sequence semantics,
// template sets, v9 boot-time anchor, IPFIX sampler options) stays on
// the outer structs because it MUST NOT be unified (#16126).
type exporterCore struct {
	// MaskResolver resolves the per-flow src/dst route prefix length
	// (NetFlow IE 9/13, IPv6 IE 29/30 / IPFIX IE 9/13/29/30) from the FIB
	// at export time. Nil on a zero-value exporter (masks stay 0, the
	// pre-#2866 behaviour); the daemon reconcile path sets it via
	// NewRouteMaskResolver so production records carry the real
	// matching-route prefix length (#2866).
	MaskResolver MaskResolver
	// MetadataEnricher optionally populates IPFIX metadata fields (NextHopIP,
	// SrcAS, DstAS, IngressVRFID, ApplicationID, ApplicationName) at export
	// time (#19588). Nil leaves fields as provided by the event.
	MetadataEnricher func(*FlowRecord)
	// cfg is this exporter's sampling config, used only to derive the
	// tracker-record flowDirection (IE 61) at drain time (#16754).
	// The close path derives Direction in the daemon callback before
	// ExportSessionClose; tracker records never pass that callback, so
	// collectDueExports derives it here from the same config. Nil on
	// zero-value exporters (Direction stays as templated).
	cfg *ExportConfig
	// tracker enforces active/inactive timeouts (#15655); nil means
	// close-only export. collectMu serializes CollectDueExports with
	// QuiesceDueExports (pure in-memory, never held across network writes) so
	// replacement handoff never duplicates counters emitted by a racing tick
	// (#19705).
	tracker     *FlowTracker
	collectMu   sync.Mutex
	dueQuiesced bool
	// sampledFlows remembers flows selected at SESSION_OPEN when this
	// exporter has no active/inactive tracker; rejectedFlows remembers
	// the complementary decision, including interface/zone rejection.
	// Together they distinguish both decided outcomes from a genuinely
	// orphan close, which alone may consume a close-time fallback slot.
	sampledMu         sync.Mutex
	sampledFlows      map[FlowKey]struct{}
	rejectedFlows     map[FlowKey]*rejectedFlowNode
	rejectedHead      *rejectedFlowNode // oldest rejected open decision
	rejectedTail      *rejectedFlowNode // newest rejected open decision
	rejectedMax       int               // <= 0 uses rejectedFlowsMax (test seam)
	rejectedEvictions atomic.Uint64     // cap-driven oldest-first evictions (#19279)
	lastRejWarn       time.Time         // monotonic-safe timestamp of last cap warning

	batch flowBatch
	conns *collectorConns

	exportedFlows atomic.Uint64
	exportedPkts  atomic.Uint64
	// #2465/#11699: close records without a creation timestamp, emitted
	// with zero duration at close time rather than a packet-count estimate.
	estimatedDurations atomic.Uint64
	// #3744: route-mask halves that did not resolve to a FIB route and
	// were exported as an unresolved 0 rather than a real matched-route
	// prefix length.
	routeMaskUnresolved atomic.Uint64
	// #13305: close records whose Created stamp is later than close time,
	// clamped to zero duration.
	clockSkewClamped atomic.Uint64
}

// buildFlowRecord converts one session-close event into the shared
// FlowRecord both encoders consume. It is the single definition of the
// enrichment the two ExportSessionClose twins used to duplicate:
//
//   - flow start: flowStartTime resolves rec.Created (+CreatedNanos);
//     a missing stamp yields StartTime == close time (counted in
//     stats.estimatedDurations), a future stamp clamps to close time
//     (stats.clockSkewClamped) (#2465/#11699/#13305).
//   - post-NAT: resolvePostNAT with pre-NAT fallback so every record
//     carries the RFC 5103/8158 post-NAT fields (post == pre when the
//     flow was not translated) (#2526).
//   - route masks: resolveMasks scoped to the ingress VRF (evt.InIf,
//     evt.OutIf fallback); unresolved halves are counted in
//     stats.routeMaskUnresolved (#2866/#3744).
//   - protocol: rec.ProtocolNum, the raw number the dataplane stamped,
//     NOT evt.Protocol's name-table value (#3939).
//
// includeReverse is the ONLY protocol divergence in enrichment: IPFIX
// exports the RFC 5103 biflow reverse counters (rec.RevSessionPkts /
// RevSessionBytes, PEN 29305) while NetFlow v9 has no standard reverse
// element and leaves RevPackets/RevBytes zero (v9 exports the
// initiator-direction volume only, #3746). Passing it explicitly keeps
// that divergence visible at both call sites instead of hiding it in a
// protocol switch inside the core.
//
// The record is returned by value; no allocation is added over the
// pre-refactor inline literals (IP slice headers are copied, the
// backing arrays are shared with the event, as before).
func (c *exporterCore) buildFlowRecord(rec logging.EventRecord, evt SessionCloseData, includeReverse bool) (FlowRecord, enrichmentStats) {
	startTime, missingCreated, skewClamped := flowStartTime(rec)
	var stats enrichmentStats
	if missingCreated {
		stats.estimatedDurations = 1
	}
	if skewClamped {
		stats.clockSkewClamped = 1
	}
	natSrcIP, natDstIP, natSrcPort, natDstPort := resolvePostNAT(
		evt.SrcIP, evt.DstIP, evt.SrcPort, evt.DstPort,
		evt.NATSrcIP, evt.NATDstIP, evt.NATSrcPort, evt.NATDstPort)
	srcMask, dstMask, maskMisses := resolveMasks(c.MaskResolver, evt.SrcIP, evt.DstIP, evt.InIf, evt.OutIf)
	stats.routeMaskUnresolved = maskMisses

	appName := evt.ApplicationName
	if appName == "" {
		appName = rec.AppName
	}
	endReason := evt.FlowEndReason
	if endReason == 0 {
		endReason = deriveFlowEndReasonFromRecord(rec)
	}
	fwEvent := evt.FirewallEvent
	if fwEvent == 0 {
		fwEvent = deriveFirewallEvent(rec.Type)
	}

	fr := FlowRecord{
		SrcIP:           evt.SrcIP,
		DstIP:           evt.DstIP,
		SrcPort:         evt.SrcPort,
		DstPort:         evt.DstPort,
		Protocol:        rec.ProtocolNum,
		Packets:         rec.SessionPkts,
		Bytes:           rec.SessionBytes,
		StartTime:       startTime,
		EndTime:         rec.Time,
		IsIPv6:          evt.IsIPv6,
		SrcMask:         srcMask,
		DstMask:         dstMask,
		InIf:            evt.InIf,
		TOS:             evt.TOS,
		TCPFlags:        evt.TCPFlags,
		OutIf:           evt.OutIf,
		Direction:       evt.Direction,
		InZone:          rec.InZone,
		OutZone:         rec.OutZone,
		InIface:         rec.IngressIface,
		OutIface:        rec.EgressIface,
		NATSrcIP:        natSrcIP,
		NATDstIP:        natDstIP,
		NATSrcPort:      natSrcPort,
		NATDstPort:      natDstPort,
		NextHopIP:       evt.NextHopIP,
		SrcAS:           evt.SrcAS,
		DstAS:           evt.DstAS,
		IngressVRFID:    evt.IngressVRFID,
		FlowEndReason:   endReason,
		FirewallEvent:   fwEvent,
		ApplicationID:   evt.ApplicationID,
		ApplicationName: appName,
	}
	if includeReverse {
		fr.RevPackets = rec.RevSessionPkts
		fr.RevBytes = rec.RevSessionBytes
	}
	if c.MetadataEnricher != nil {
		c.MetadataEnricher(&fr)
	}
	return fr, stats
}

// deriveFlowEndReasonFromRecord maps a decoded logging.EventRecord to an RFC
// 5102 flowEndReason (IE 136) code (#19700). Real SESSION_CLOSE frames decoded
// by pkg/logging populate rec.CloseReason (leaving rec.Reason empty), so
// SESSION_CLOSE prefers rec.CloseReason when present and meaningful, falling
// back to rec.Reason for legacy/synthetic records before defaulting to
// FlowEndReasonEndOfFlow. Explicit evt.FlowEndReason overrides are handled by
// the caller before consulting this helper.
func deriveFlowEndReasonFromRecord(rec logging.EventRecord) uint8 {
	if rec.Type == "SESSION_CLOSE" && rec.CloseReason != "" && rec.CloseReason != "N/A" {
		if code := deriveFlowEndReasonFromString(rec.CloseReason); code != 0 {
			return code
		}
	}
	return deriveFlowEndReason(rec.Type, rec.Reason)
}

// deriveFlowEndReason maps a logging event type/reason string to an RFC 5102
// flowEndReason (IE 136) code without heap allocations. Checks "active" before
// "timeout" so "active timeout" maps to FlowEndReasonActive rather than Idle.
func deriveFlowEndReason(evType, reason string) uint8 {
	if code := deriveFlowEndReasonFromString(reason); code != 0 {
		return code
	}
	if evType == "SESSION_CLOSE" {
		return FlowEndReasonEndOfFlow
	}
	return 0
}

func deriveFlowEndReasonFromString(reason string) uint8 {
	if reason == "" {
		return 0
	}
	switch {
	case strings.Contains(reason, "active") || strings.Contains(reason, "ACTIVE") || strings.Contains(reason, "Active"):
		return FlowEndReasonActive
	case strings.Contains(reason, "idle") || strings.Contains(reason, "IDLE") || strings.Contains(reason, "Idle") ||
		strings.Contains(reason, "timeout") || strings.Contains(reason, "TIMEOUT") || strings.Contains(reason, "Timeout") ||
		strings.Contains(reason, "aged") || strings.Contains(reason, "AGED") || strings.Contains(reason, "Aged"):
		return FlowEndReasonIdle
	case strings.Contains(reason, "forced") || strings.Contains(reason, "FORCED") || strings.Contains(reason, "Forced") ||
		strings.Contains(reason, "clear") || strings.Contains(reason, "CLEAR") || strings.Contains(reason, "Clear") ||
		strings.Contains(reason, "admin") || strings.Contains(reason, "ADMIN") || strings.Contains(reason, "Admin") ||
		strings.Contains(reason, "delete") || strings.Contains(reason, "DELETE") || strings.Contains(reason, "Delete"):
		return FlowEndReasonForcedEnd
	case strings.Contains(reason, "evict") || strings.Contains(reason, "EVICT") ||
		strings.Contains(reason, "resource") || strings.Contains(reason, "full"):
		return FlowEndReasonLackOfResources
	case strings.Contains(reason, "FIN") || strings.Contains(reason, "RST") ||
		strings.Contains(reason, "fin") || strings.Contains(reason, "rst") ||
		strings.Contains(reason, "close"):
		return FlowEndReasonEndOfFlow
	}
	return 0
}

// deriveFirewallEvent maps a logging event type to an IANA firewallEvent
// (IE 233) value.
func deriveFirewallEvent(evType string) uint8 {
	switch evType {
	case "SESSION_OPEN":
		return FirewallEventFlowCreated
	case "SESSION_CLOSE":
		return FirewallEventFlowDeleted
	case "POLICY_DENY", "SESSION_DENY", "SCREEN_DROP":
		return FirewallEventFlowDenied
	default:
		return FirewallEventIgnore
	}
}

// exportSessionClose is the shared ExportSessionClose body: enrich one
// close event, fold the enrichment counters into this exporter's core,
// and queue the record. includeReverse selects the IPFIX-only biflow
// counters (see buildFlowRecord).
func (c *exporterCore) exportSessionClose(rec logging.EventRecord, evt SessionCloseData, includeReverse bool) {
	c.exportSessionCloseRemainder(rec, evt, includeReverse, CloseBaseline{})
}

// exportSessionCloseRemainder queues a real-close record carrying only
// the counters not already emitted by prior interim/inactive exports
// (#16303 fold 2, #19377): the close event's lifetime counters minus the
// tracker's last-export baselines. Close-only exporters and flows with no
// prior export pass a zero CloseBaseline and keep the full lifetime
// record. Saturating at zero guards a close whose counters raced backwards
// (helper restart) from wrapping. When a prior interim or inactive-final
// export already occurred and all protocol-relevant remainder counters
// saturate to zero, the close record is suppressed rather than emitting a
// duplicate 0-packet/0-octet record. For non-zero post-export remainders,
// StartTime reflects the post-export window (>= base.LastExport, clamped
// to EndTime on clock skew) rather than session creation.
func (c *exporterCore) exportSessionCloseRemainder(rec logging.EventRecord, evt SessionCloseData, includeReverse bool, base CloseBaseline) {
	remPkts := satSub(rec.SessionPkts, base.Packets)
	remBytes := satSub(rec.SessionBytes, base.Bytes)
	var remRevPkts, remRevBytes uint64
	if includeReverse {
		remRevPkts = satSub(rec.RevSessionPkts, base.RevPackets)
		remRevBytes = satSub(rec.RevSessionBytes, base.RevBytes)
	}
	if base.hasPriorExport() && remPkts == 0 && remBytes == 0 && remRevPkts == 0 && remRevBytes == 0 {
		return
	}
	fr, stats := c.buildFlowRecord(rec, evt, includeReverse)
	fr.Packets = remPkts
	fr.Bytes = remBytes
	fr.RevPackets = remRevPkts
	fr.RevBytes = remRevBytes
	if !base.LastExport.IsZero() {
		winStart := base.LastExport.Round(0)
		if stats.estimatedDurations > 0 || stats.clockSkewClamped > 0 || !fr.StartTime.After(winStart) {
			stats.estimatedDurations = 0
			stats.clockSkewClamped = 0
			if winStart.After(fr.EndTime) {
				winStart = fr.EndTime
				stats.clockSkewClamped = 1
			}
			fr.StartTime = winStart
		}
	}
	if stats.estimatedDurations > 0 {
		c.estimatedDurations.Add(stats.estimatedDurations)
	}
	if stats.clockSkewClamped > 0 {
		c.clockSkewClamped.Add(stats.clockSkewClamped)
	}
	if stats.routeMaskUnresolved > 0 {
		c.routeMaskUnresolved.Add(stats.routeMaskUnresolved)
	}
	c.batch.add(fr)
}

func satSub(v, base uint64) uint64 {
	if v <= base {
		return 0
	}
	return v - base
}

// collectDueExports drains due interim/final tracker records into the
// batch (#15655). Shared by both exporters' CollectDueExports wrappers.
//
// #16754: tracker records are copies of the open template the daemon
// built at SESSION_OPEN, which cannot carry route masks or direction
// (the open callback never resolved them), so before this fix every
// interim/final record exported SrcMask/DstMask 0 and Direction 0
// while the same flow's close record carried the resolved values
// (#2866/#3744 masks, #3270 IE 61). Enrich the drained records here,
// at the single shared drain, with the same field pipeline the close
// path uses: Direction, when the open snapshot left it unset (0), is
// derived from this exporter's sampling config via FlowDirectionIface
// for the flow's ingress/egress interfaces, and the route masks are
// resolved with the ingress VRF (InIf, OutIf fallback) exactly as
// resolveMasks scopes the close lookup. Templates that already carry
// a direction (TrackFlowOpenRecord callers / TrackFlowOpenWithMeta)
// keep it: 0 is the ingress value, so an egress-derived 1 would
// otherwise be indistinguishable from unset and silently flipped to
// the config derivation. Unresolved mask halves count into
// routeMaskUnresolved, matching the close path (#3744).
func (c *exporterCore) collectDueExports(now time.Time) []FlowRecord {
	if c.tracker == nil {
		return nil
	}
	c.collectMu.Lock()
	defer c.collectMu.Unlock()
	if c.dueQuiesced {
		return nil
	}
	due := c.tracker.CollectDueExports(now)
	for i := range due {
		// #17845: an explicitly-set Direction (incl. ingress 0) is kept;
		// only an unset template derives from the sampling config.
		if c.cfg != nil && !due[i].DirectionSet {
			due[i].Direction = c.cfg.FlowDirectionIface(due[i].InZone, due[i].OutZone, due[i].IsIPv6, due[i].InIface, due[i].OutIface)
		}
		srcMask, dstMask, misses := resolveMasks(c.MaskResolver, due[i].SrcIP, due[i].DstIP, due[i].InIf, due[i].OutIf)
		due[i].SrcMask, due[i].DstMask = srcMask, dstMask
		if misses > 0 {
			c.routeMaskUnresolved.Add(misses)
		}
		if c.MetadataEnricher != nil {
			c.MetadataEnricher(&due[i])
		}
		c.batch.add(due[i])
	}
	return due
}

// --- Shared lifecycle / stats accessors (one definition, both exporters) ---

// Stats returns export statistics: flow records and data packets
// successfully written to at least one collector. Template-refresh
// packets are not counted.
func (c *exporterCore) Stats() (flows, packets uint64) {
	return c.exportedFlows.Load(), c.exportedPkts.Load()
}

// EstimatedDurations returns the count of exported close records missing
// a creation timestamp (#2465/#11699). Those records use
// StartTime=EndTime rather than a packet-count estimate.
func (c *exporterCore) EstimatedDurations() uint64 {
	return c.estimatedDurations.Load()
}

// RouteMaskUnresolved returns the count of exported route-mask halves
// (#3744) that did not resolve to a FIB route and were exported as an
// unresolved 0 rather than a real matched-route prefix length.
func (c *exporterCore) RouteMaskUnresolved() uint64 {
	return c.routeMaskUnresolved.Load()
}

// ClockSkewClamped returns the number of exported close records whose
// future creation timestamp was clamped to the close time (#13305).
func (c *exporterCore) ClockSkewClamped() uint64 { return c.clockSkewClamped.Load() }

// IdleMarkerEvictions returns the cumulative count of sampled-idle
// markers evicted oldest-first at capacity (#19279).
func (c *exporterCore) IdleMarkerEvictions() uint64 {
	if c.tracker == nil {
		return 0
	}
	return c.tracker.IdleEvictions()
}

// IdleMarkerExpired returns the cumulative count of stale sampled-idle
// markers swept after exceeding the unconfirmed idle-marker max age (#19279).
func (c *exporterCore) IdleMarkerExpired() uint64 {
	if c.tracker == nil {
		return 0
	}
	return c.tracker.IdleExpired()
}

// RejectedFlowEvictions returns the cumulative count of rejected-open
// decisions evicted oldest-first at capacity (#19279).
func (c *exporterCore) RejectedFlowEvictions() uint64 {
	return c.rejectedEvictions.Load()
}

// BatchDepth returns the current number of flow records pending in the
// export batch (both families combined). Normally near 0 -- the Run
// goroutine drains every 100ms (#3747).
func (c *exporterCore) BatchDepth() uint64 { return c.batch.depth() }

// BatchMaxDepth returns the high-water mark of the pending batch depth (#3747).
func (c *exporterCore) BatchMaxDepth() uint64 { return c.batch.MaxDepth() }

// BatchDropped returns the cumulative count of flow records dropped
// because the export batch was at capacity (#3747).
func (c *exporterCore) BatchDropped() uint64 { return c.batch.Dropped() }

// QuiesceDueExports fences further active/inactive due-export ticks on this
// exporter and waits for any in-flight due collection to finish enqueuing into
// c.batch before returning (#19705). Holds only collectMu (pure in-memory,
// never network writes) so lock ordering with flowStateMu stays acyclic.
func (c *exporterCore) QuiesceDueExports() {
	c.collectMu.Lock()
	c.dueQuiesced = true
	c.collectMu.Unlock()
}

// Retire quiesces due-export collection and the exporter's batch admission
// lease ahead of the final flush that Run performs on ctx cancel (#4963,
// #19705). See flowBatch.retire.
func (c *exporterCore) Retire() {
	c.QuiesceDueExports()
	c.batch.retire()
}

// HandoffDropped returns the count of session-close records this
// exporter rejected because they arrived after it was retired (#4963).
func (c *exporterCore) HandoffDropped() uint64 { return c.batch.HandoffDropped() }

// SetHandoffCounter injects the fixed-cardinality family-level counter
// the batch also increments on a handoff reject (#4963). Called once at
// construction before Run starts.
func (c *exporterCore) SetHandoffCounter(counter *atomic.Uint64) {
	c.batch.setSharedHandoff(counter)
}

// CollectorHealth returns a per-collector write-health snapshot (#2464):
// write attempts/failures, last error, and last success/failure
// timestamps for every collector this exporter writes to.
func (c *exporterCore) CollectorHealth() []CollectorHealth {
	return c.conns.health()
}

// Close shuts down all collector connections.
func (c *exporterCore) Close() { c.conns.close() }

// HasFlowState reports whether this exporter holds an open-time sampling
// decision or tracker entry for key without consuming it. A rejected
// decision is state too: the daemon must not reinterpret its close as an
// orphan and give it another sampling opportunity (#17815).
func (c *exporterCore) HasFlowState(key FlowKey) bool {
	if c.tracker != nil && c.tracker.Has(key) {
		return true
	}
	c.sampledMu.Lock()
	_, sampled := c.sampledFlows[key]
	_, rejected := c.rejectedFlows[key]
	c.sampledMu.Unlock()
	return sampled || rejected
}

// CloseFlow forgets a flow on real session close (#15655) and reports
// whether it had been selected at open, together with the tracker's
// last-export baselines and export window metadata (#16303 fold 2, #19377).
// The boolean/baseline pair is the close-side sampling + accounting
// decision: callers must not consume another 1-in-N slot for a flow whose
// open already made the instance's one decision, and a tracked close must
// subtract the baselines from the event's lifetime counters so an already-
// emitted active interim or inactive final is not counted again.
func (c *exporterCore) CloseFlow(key FlowKey) (sampled bool, base CloseBaseline) {
	tracked := false
	if c.tracker != nil {
		base, tracked = c.tracker.CloseWithBaseline(key)
	}
	c.sampledMu.Lock()
	_, inSampledSet := c.sampledFlows[key]
	delete(c.sampledFlows, key)
	c.removeRejectedLocked(key)
	c.sampledMu.Unlock()
	return tracked || inSampledSet, base
}

// CloseFlowOrSample is CloseFlow with the #16742 close-time fallback:
// when this exporter holds no open state for key, make one 1-in-N
// decision via decide (the instance's single close-time decision,
// shared across its groups so it runs at most once). A decided-in
// close exports with a zero CloseBaseline (no interim was emitted for it
// by this exporter). State that was present keeps the #16303 rule:
// no second slot is consumed.
func (c *exporterCore) CloseFlowOrSample(key FlowKey, decide func() bool) (sampled bool, base CloseBaseline) {
	if c.HasFlowState(key) {
		return c.CloseFlow(key)
	}
	if decide != nil && decide() {
		return true, CloseBaseline{}
	}
	// Absorb any state a concurrent open landed after the check so
	// it does not leak past the close.
	_, _ = c.CloseFlow(key)
	return false, CloseBaseline{}
}

// TransferFlowStateTo carries this exporter's open state for key to
// dst (the replacement exporter for the same group key, #16742):
// tracker entries with their interim baselines, positive close-only
// marks, and rejected open decisions. State already present in dst
// wins. The source keeps its copy; the caller retires the source.
func (c *exporterCore) TransferFlowStateTo(dst *exporterCore, key FlowKey) {
	if dst == nil || dst == c {
		return
	}
	if c.tracker != nil && dst.tracker != nil {
		if f := c.tracker.Clone(key); f != nil {
			dst.tracker.Adopt(f)
			return
		}
		// #17834: an idle-expired flow's marker is open state too.
		// Dropping it on rebuild silenced the key's polling and its
		// close baselines: resumed traffic was never re-armed (the
		// #16747 defect again), and the close fell to the #16742
		// fallback, re-exporting the full lifetime the inactive final
		// had already emitted.
		if m, ok := c.tracker.CloneIdleMarker(key); ok {
			dst.tracker.AdoptIdleMarker(key, m)
			return
		}
	}
	c.sampledMu.Lock()
	_, sampled := c.sampledFlows[key]
	_, rejected := c.rejectedFlows[key]
	c.sampledMu.Unlock()
	if sampled {
		if dst.tracker != nil && c.tracker == nil {
			// Close-only source to tracker destination: register tracking
			// so the replacement's tracker-driven close sees the flow.
			dst.TrackFlowOpen(key, time.Time{})
		} else {
			dst.MarkFlowSampledAtOpen(key)
		}
		return
	}
	if rejected {
		dst.MarkFlowRejectedAtOpen(key)
		return
	}
	// Tracker source to close-only destination: selection was implicit
	// in tracking; preserve it as a sampled mark.
	if c.tracker != nil && dst.tracker == nil && c.tracker.Has(key) {
		dst.MarkFlowSampledAtOpen(key)
	}
}

// SampledKeys snapshots the close-only sampled set (nil when empty).
func (c *exporterCore) SampledKeys() []FlowKey {
	c.sampledMu.Lock()
	defer c.sampledMu.Unlock()
	if len(c.sampledFlows) == 0 {
		return nil
	}
	keys := make([]FlowKey, 0, len(c.sampledFlows))
	for k := range c.sampledFlows {
		keys = append(keys, k)
	}
	return keys
}

// RejectedKeys snapshots the open-time rejection set in oldest-to-newest
// order (nil when empty), preserving eviction order across rebuilds (#19279).
func (c *exporterCore) RejectedKeys() []FlowKey {
	c.sampledMu.Lock()
	defer c.sampledMu.Unlock()
	if len(c.rejectedFlows) == 0 {
		return nil
	}
	keys := make([]FlowKey, 0, len(c.rejectedFlows))
	for n := c.rejectedHead; n != nil; n = n.next {
		keys = append(keys, n.key)
	}
	return keys
}

// AbsorbSampledInto bulk-transfers every open-state key this exporter holds
// (tracker live flows + idle markers plus close-only sampled and rejected
// marks) into dst in bounded lock holds with pre-sized empty destination
// maps, preserving #17834 destination-wins precedence and FIFO/LRU order.
// Used when dst replaces this exporter (#16742, #19279).
func (c *exporterCore) AbsorbSampledInto(dst *exporterCore) {
	if dst == nil || dst == c {
		return
	}
	// Quiesce due-export ticks on the source exporter BEFORE copying mutable
	// tracker baselines so a concurrent Run tick cannot advance only the old
	// baseline and export the same unreported delta twice (#19705).
	c.QuiesceDueExports()
	if c.tracker != nil && dst.tracker != nil {
		dst.tracker.absorbFrom(c.tracker)
	} else if c.tracker != nil && dst.tracker == nil {
		if keys := c.tracker.Keys(); len(keys) > 0 {
			dst.absorbSampledKeys(keys)
		}
	}
	if sampled := c.SampledKeys(); len(sampled) > 0 {
		if dst.tracker != nil && c.tracker == nil {
			dst.tracker.absorbSampledKeys(sampled)
		} else {
			dst.absorbSampledKeys(sampled)
		}
	}
	if rejected := c.RejectedKeys(); len(rejected) > 0 {
		dst.absorbRejectedKeys(rejected)
	}
}

func (c *exporterCore) absorbSampledKeys(keys []FlowKey) {
	c.sampledMu.Lock()
	defer c.sampledMu.Unlock()
	if c.tracker == nil && len(c.sampledFlows) == 0 {
		c.sampledFlows = make(map[FlowKey]struct{}, len(keys))
	}
	for _, key := range keys {
		c.removeRejectedLocked(key)
		if c.tracker == nil {
			c.sampledFlows[key] = struct{}{}
		}
	}
}

func (c *exporterCore) absorbRejectedKeys(keys []FlowKey) {
	if c.tracker != nil {
		keys = c.tracker.filterUntracked(keys)
		if len(keys) == 0 {
			return
		}
	}
	var warnEvict bool
	var warnEvictions uint64
	var warnCap int
	func() {
		c.sampledMu.Lock()
		defer c.sampledMu.Unlock()
		limit := c.rejectedCap()
		if len(c.rejectedFlows) == 0 {
			capHint := len(keys)
			if capHint > limit {
				capHint = limit
			}
			c.rejectedFlows = make(map[FlowKey]*rejectedFlowNode, capHint)
		}
		var evicted uint64
		for _, key := range keys {
			if _, sampled := c.sampledFlows[key]; sampled {
				continue
			}
			if _, exists := c.rejectedFlows[key]; exists {
				continue
			}
			for len(c.rejectedFlows) >= limit && c.rejectedHead != nil {
				oldest := c.rejectedHead
				delete(c.rejectedFlows, oldest.key)
				c.unlinkRejectedLocked(oldest)
				evicted++
			}
			node := &rejectedFlowNode{key: key}
			c.rejectedFlows[key] = node
			c.pushRejectedTailLocked(node)
		}
		if evicted > 0 {
			warnEvictions = c.rejectedEvictions.Add(evicted)
			if c.shouldWarnRejEvictLocked() {
				warnEvict = true
				warnCap = limit
			}
		}
	}()
	if warnEvict {
		slog.Warn("flowexport: rejected-flow cache at capacity; evicted oldest entry",
			"cap", warnCap, "evictions", warnEvictions)
	}
}

// MarkFlowSampledAtOpen records that the instance's single sampling
// decision selected this flow at SESSION_OPEN. Tracked flows already
// carry that fact in the tracker; close-only exporters use this set.
func (c *exporterCore) MarkFlowSampledAtOpen(key FlowKey) {
	c.sampledMu.Lock()
	c.removeRejectedLocked(key)
	if c.tracker == nil {
		if c.sampledFlows == nil {
			c.sampledFlows = make(map[FlowKey]struct{})
		}
		c.sampledFlows[key] = struct{}{}
	}
	c.sampledMu.Unlock()
}

// rejectedFlowsMax bounds rejected open decisions retained by one
// exporter (#17815, #19279). Sized to match DEFAULT_MAX_SESSIONS (131072
// in userspace-dp/src/session/mod.rs) so concurrent unselected sessions
// under 1-in-N sampling never exhaust the table under normal operation.
// If the ceiling is exceeded (e.g., lost SESSION_CLOSE events), only the
// oldest entry is evicted in FIFO order (never a wholesale clear), each
// eviction increments rejectedEvictions, and a rate-limited warning is
// logged.
const rejectedFlowsMax = 131072

func (c *exporterCore) rejectedCap() int {
	if c.rejectedMax > 0 {
		return c.rejectedMax
	}
	return rejectedFlowsMax
}

func (c *exporterCore) pushRejectedTailLocked(n *rejectedFlowNode) {
	n.prev = c.rejectedTail
	n.next = nil
	if c.rejectedTail != nil {
		c.rejectedTail.next = n
	} else {
		c.rejectedHead = n
	}
	c.rejectedTail = n
}

func (c *exporterCore) unlinkRejectedLocked(n *rejectedFlowNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		c.rejectedHead = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		c.rejectedTail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (c *exporterCore) removeRejectedLocked(key FlowKey) {
	n, ok := c.rejectedFlows[key]
	if !ok {
		return
	}
	delete(c.rejectedFlows, key)
	c.unlinkRejectedLocked(n)
}

func (c *exporterCore) shouldWarnRejEvictLocked() bool {
	now := time.Now()
	if !c.lastRejWarn.IsZero() && now.Sub(c.lastRejWarn) < capEvictWarnInterval {
		return false
	}
	c.lastRejWarn = now
	return true
}

// MarkFlowRejectedAtOpen remembers that an observed open was not selected
// by this instance. Its close is decided already and must not consume a
// close-fallback slot (#17815). At rejectedCap() only the oldest entry
// is evicted in FIFO order, counted in rejectedEvictions, and logged
// with rate limiting (#19279).
func (c *exporterCore) MarkFlowRejectedAtOpen(key FlowKey) {
	if c.tracker != nil && c.tracker.Has(key) {
		return
	}
	var warnEvict bool
	var warnEvictions uint64
	var warnCap int
	c.sampledMu.Lock()
	if _, sampled := c.sampledFlows[key]; !sampled {
		if c.rejectedFlows == nil {
			c.rejectedFlows = make(map[FlowKey]*rejectedFlowNode)
		}
		if _, exists := c.rejectedFlows[key]; !exists {
			limit := c.rejectedCap()
			var evicted uint64
			for len(c.rejectedFlows) >= limit && c.rejectedHead != nil {
				oldest := c.rejectedHead
				delete(c.rejectedFlows, oldest.key)
				c.unlinkRejectedLocked(oldest)
				evicted++
			}
			if evicted > 0 {
				warnEvictions = c.rejectedEvictions.Add(evicted)
				if c.shouldWarnRejEvictLocked() {
					warnEvict = true
					warnCap = limit
				}
			}
			node := &rejectedFlowNode{key: key}
			c.rejectedFlows[key] = node
			c.pushRejectedTailLocked(node)
		}
	}
	c.sampledMu.Unlock()
	if warnEvict {
		slog.Warn("flowexport: rejected-flow cache at capacity; evicted oldest entry",
			"cap", warnCap, "evictions", warnEvictions)
	}
}

// TrackFlowOpen registers a flow for active/inactive tracking (#15655);
// no-op without timeouts.
func (c *exporterCore) TrackFlowOpen(key FlowKey, start time.Time) {
	if c.tracker != nil {
		c.tracker.TrackFlowOpenSimple(key, start)
	}
}

// TrackFlowOpenWithMeta registers with a template that already carries
// the close-side enrichment the daemon derives at SESSION_OPEN
// (Direction via FlowDirectionIface, #16754). The scalar overload stays
// so no call site needs a dummy template; collectDueExports derives
// Direction from cfg for records whose template left it unset.
func (c *exporterCore) TrackFlowOpenWithMeta(key FlowKey, start time.Time, template FlowRecord) {
	// WithMeta templates carry a caller-chosen Direction (#16754); the
	// preset counts as set even when it is the ingress value 0 (#17845).
	template.DirectionSet = true
	c.TrackFlowOpenRecord(key, start, template)
}

// TrackFlowOpenRecord registers with a full template (#15946: NAT/ifindex/masks).
func (c *exporterCore) TrackFlowOpenRecord(key FlowKey, start time.Time, template FlowRecord) {
	if c.tracker != nil {
		c.tracker.TrackFlowOpen(key, start, template)
	}
}

// TouchFlow updates cumulative counters for a tracked flow (#15655).
func (c *exporterCore) TouchFlow(key FlowKey, now time.Time, packets, bytes uint64) {
	if c.tracker != nil {
		c.tracker.Touch(key, now, packets, bytes)
	}
}

// TouchFlowBidirectional feeds one live session snapshot's cumulative
// forward+reverse counters (#16303 F5).
func (c *exporterCore) TouchFlowBidirectional(key FlowKey, now time.Time, fwdPackets, fwdBytes, revPackets, revBytes uint64) {
	if c.tracker != nil {
		c.tracker.TouchBidirectional(key, now, fwdPackets, fwdBytes, revPackets, revBytes)
	}
}

// TrackedKeys snapshots this exporter's tracked flow keys for the
// daemon live-counter poll; nil when close-only.
func (c *exporterCore) TrackedKeys() []FlowKey {
	if c.tracker == nil {
		return nil
	}
	return c.tracker.Keys()
}

// Tracked reports whether key is currently tracked or was selected at
// open by a close-only exporter.
func (c *exporterCore) Tracked(key FlowKey) bool {
	if c.tracker != nil && c.tracker.Has(key) {
		return true
	}
	c.sampledMu.Lock()
	_, ok := c.sampledFlows[key]
	c.sampledMu.Unlock()
	return ok
}
