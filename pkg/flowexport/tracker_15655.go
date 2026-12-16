package flowexport

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// #15655 V17-02: active/inactive timeout enforcement.
//
// ExportConfig.FlowActiveTimeout / FlowInactiveTimeout were compiled and
// rendered as live but had no consumer: records were exported only on
// session close. FlowTracker is the missing consumer. The daemon feeds it
// session-open events and periodic session snapshots (from `show security
// flow session` polling / SESSION_OPEN+tick), and each exporter's Run loop
// drains due records via CollectDueExports:
//
//   - Active: a flow whose time since its last export (or start) reaches
//     FlowActiveTimeout emits an interim record covering [windowStart, now]
//     with delta counters, and its window resets.
//   - Inactive: a flow with no counter progress for FlowInactiveTimeout
//     emits a final record and leaves the live tracker. A bounded
//     sampled-idle marker (#16747) retains the final-record baselines and
//     the record template so later packets of the same session are still
//     polled: progress re-arms a live entry, and the real SESSION_CLOSE
//     exports only the post-expiry remainder (lifetime minus the final
//     baselines) exactly once instead of reporting not-sampled. A real
//     SESSION_CLOSE with no post-expiry progress finds the marker, so no
//     duplicate final record is produced (ExportSessionClose on tracked
//     flows should be routed through Tracker.Close which suppresses the
//     duplicate).
//
// Counter snapshots are cumulative; interim/final records carry deltas
// since the last export so collector totals sum to the session total.

// FlowKey identifies a tracked flow (the pre-NAT 5-tuple).
type FlowKey struct {
	SrcIP    string
	DstIP    string
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
	IsIPv6   bool
}

// FlowKeyFromClose builds a FlowKey from close data.
func FlowKeyFromClose(srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8, isV6 bool) FlowKey {
	return FlowKey{SrcIP: srcIP.String(), DstIP: dstIP.String(), SrcPort: srcPort, DstPort: dstPort, Protocol: proto, IsIPv6: isV6}
}

type trackedFlow struct {
	key            FlowKey
	start          time.Time
	lastExport     time.Time
	lastActivity   time.Time
	lastPackets    uint64
	lastBytes      uint64
	lastRevPackets uint64
	lastRevBytes   uint64
	priorExport    bool
	// template fields copied onto emitted records
	record FlowRecord
}

// idleMarkerMax bounds the sampled-idle markers retained after inactive
// expiry (#16747, #19279). Sized to match the dataplane's
// DEFAULT_MAX_SESSIONS (131072 in userspace-dp/src/session/mod.rs):
// every tracked flow that goes inactive for FlowInactiveTimeout (default
// 15s) occupies an idle marker while its dataplane session can remain
// open for 60s (UDP/ICMP) to 1800s (TCP established). The previous 8192
// ceiling was 16x below the session table size and performed a silent
// wholesale clear(t.idle), dropping live-feed polling and causing
// SessionClose to re-export full lifetime counters on top of the
// inactive final. At the ceiling, storeIdleMarkerLocked now sweeps stale
// markers first and then evicts only the oldest marker (LRU/FIFO head),
// counting every eviction and logging a rate-limited warning.
const idleMarkerMax = 131072

// defaultIdleMarkerMaxAge bounds how long an unconfirmed idle marker
// (one whose session is no longer refreshed by Touch/TouchBidirectional,
// e.g. because SESSION_CLOSE was lost) is retained before CollectDueExports
// sweeps it from the oldest end of the LRU list. Live idle sessions
// polled by feedLiveCounters refresh lastSeen on every poll and are not
// expired while present in the dataplane session store.
const defaultIdleMarkerMaxAge = 2 * time.Hour

// capEvictWarnInterval rate-limits slog.Warn emissions when the idle
// marker or rejected-flow caches reach capacity and evict oldest entries.
const capEvictWarnInterval = time.Minute

// maxIdleSweepPerCall bounds stale idle-marker removals per
// CollectDueExports tick so t.mu is never held for a full 131,072-entry
// sweep on a single 100ms export tick (#19279).
const maxIdleSweepPerCall = 1024

// idleMarker remembers a flow whose inactive expiry already emitted its
// final record (#16747). record carries both the template copied onto
// later interim records and the cumulative counters emitted by the
// inactive final (baseline for re-arming/close remainder and progress
// comparison for Touch). lastSeen records the monotonic-safe time.Time
// of expiry or the latest live-feed confirmation (for LRU freshness);
// lastExport records the immutable timestamp when the inactive final was
// emitted (#19377), so a later non-zero close remainder starts at or
// after the prior export rather than session creation.
type idleMarker struct {
	record     FlowRecord
	lastSeen   time.Time
	lastExport time.Time
}

// idleMarkerEntry pairs a FlowKey with its idleMarker for bulk snapshot
// transfer across exporter rebuilds (#19279).
type idleMarkerEntry struct {
	key    FlowKey
	marker idleMarker
}

// idleMarkerNode is an intrusive doubly-linked list node so idle markers
// support O(1) insert, O(1) LRU refresh, O(1) removal on close/re-arm,
// and O(1) oldest-first eviction/sweep without container/list interface
// boxing.
type idleMarkerNode struct {
	key    FlowKey
	marker idleMarker
	prev   *idleMarkerNode
	next   *idleMarkerNode
}

// FlowTracker tracks live flows for active/inactive export. Zero value is
// not usable; construct with NewFlowTracker. A nil tracker is safe: all
// methods are no-ops (exporters without timeouts keep close-only behaviour).
type FlowTracker struct {
	mu            sync.Mutex
	active        time.Duration
	inactive      time.Duration
	idleMax       int           // <= 0 uses idleMarkerMax (test seam)
	idleMaxAge    time.Duration // <= 0 uses defaultIdleMarkerMaxAge (test seam)
	flows         map[FlowKey]*trackedFlow
	idle          map[FlowKey]*idleMarkerNode
	idleHead      *idleMarkerNode // oldest / least-recently-confirmed marker
	idleTail      *idleMarkerNode // newest / most-recently-confirmed marker
	idleEvictions atomic.Uint64   // cap-driven oldest-first evictions (#19279)
	idleExpired   atomic.Uint64   // stale-age swept markers (#19279)
	lastEvictWarn time.Time       // monotonic-safe timestamp of last cap warning
}

// NewFlowTracker returns a tracker, or nil when both timeouts are <= 0
// (close-only export, the pre-#15655 behaviour).
func NewFlowTracker(active, inactive time.Duration) *FlowTracker {
	if active <= 0 && inactive <= 0 {
		return nil
	}
	return &FlowTracker{
		active:   active,
		inactive: inactive,
		flows:    make(map[FlowKey]*trackedFlow),
		idle:     make(map[FlowKey]*idleMarkerNode),
	}
}

func (t *FlowTracker) enabled() bool { return t != nil }

// anchorMonotonic attaches ref's Go monotonic reading to a wall-only timestamp
// without altering its wall-clock instant (#19510). Keeping a monotonic
// reading on FlowTracker's initial start / lastExport / lastActivity ensures
// first-window active/inactive timeout checks (`now.Sub(f.lastActivity)`,
// `now.Sub(f.lastExport)`) stay in the monotonic domain across NTP wall-clock
// steps when `now` comes from time.Now(), while preserving exact wall-clock
// subtraction when callers pass synthetic wall-only timestamps.
func anchorMonotonic(t, ref time.Time) time.Time {
	if t.IsZero() || ref.IsZero() {
		return t
	}
	if t != t.Round(0) || ref == ref.Round(0) {
		return t
	}
	anchored := ref.Add(t.Sub(ref.Round(0)))
	if !anchored.Equal(t) {
		return t
	}
	return anchored
}

// TrackFlowOpen registers a newly opened flow. template supplies the
// tuple/NAT/interface fields copied onto interim records; counters start
// at zero. Re-opening an existing key resets its window.
func (t *FlowTracker) TrackFlowOpen(key FlowKey, start time.Time, template FlowRecord) {
	if !t.enabled() {
		return
	}
	start = anchorMonotonic(start, netflowNowFunc())
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flows == nil {
		t.flows = make(map[FlowKey]*trackedFlow)
	}
	template.StartTime = start.Round(0)
	t.removeIdleLocked(key)
	t.flows[key] = &trackedFlow{key: key, start: start, lastExport: start, lastActivity: start, record: template}
}

// TrackFlowOpenSimple registers a flow from its key/start only (used by
// tests and by daemon paths that only have the tuple at open time).
func (t *FlowTracker) TrackFlowOpenSimple(key FlowKey, start time.Time) {
	t.TrackFlowOpen(key, start, FlowRecord{
		SrcIP: net.ParseIP(key.SrcIP), DstIP: net.ParseIP(key.DstIP),
		SrcPort: key.SrcPort, DstPort: key.DstPort, Protocol: key.Protocol, IsIPv6: key.IsIPv6,
		StartTime: start,
	})
}

// Touch records cumulative counters for a flow at `now`; progress counts
// as activity for the inactive timer. The daemon feeds this from live
// session snapshots (#16303 F5), not only at close: without a live feed
// the active timer exported zero counters and the inactive timer
// removed continuously-active flows as if idle.
func (t *FlowTracker) Touch(key FlowKey, now time.Time, packets, bytes uint64) {
	if !t.enabled() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[key]
	if !ok {
		// #16747: an idle-expired flow re-enters on progress. The new
		// entry's baselines are the marker's (the inactive final already
		// emitted that span), so later deltas and the close remainder
		// never recount it. No progress leaves the marker untouched.
		node, idle := t.idle[key]
		if !idle {
			return
		}
		m := node.marker
		if packets <= m.record.Packets && bytes <= m.record.Bytes {
			t.touchIdleMarkerLocked(node, now)
			return
		}
		delete(t.idle, key)
		t.unlinkIdleLocked(node)
		nf := &trackedFlow{key: key, start: now, lastExport: now, lastActivity: now,
			lastPackets: m.record.Packets, lastBytes: m.record.Bytes,
			lastRevPackets: m.record.RevPackets, lastRevBytes: m.record.RevBytes,
			priorExport: true,
			record:      m.record}
		// #17851: keep the per-field maxima (#16750), exactly as the
		// live-flow branch below does. Assigning the incoming snapshot
		// directly let a backwards-racing snapshot lower the stored
		// cumulative below the inactive final's coverage, so the next
		// export re-counted already-exported traffic.
		if packets > nf.record.Packets {
			nf.record.Packets = packets
		}
		if bytes > nf.record.Bytes {
			nf.record.Bytes = bytes
		}
		t.flows[key] = nf
		return
	}
	// #16750: cumulative counters are monotonic per field. A snapshot
	// that raced backwards (helper restart, mirror-row alternation
	// between workers) must not lower the stored cumulative: the next
	// delta would otherwise under-report, and deltaRecord/baseline
	// arithmetic could be driven below its last-export baseline.
	progress := false
	if packets > f.record.Packets {
		f.record.Packets = packets
		progress = true
	}
	if bytes > f.record.Bytes {
		f.record.Bytes = bytes
		progress = true
	}
	if progress {
		// #15946: progress vs cumulative record, not last-export baseline
		// (which CollectDueExports advances, masking activity).
		f.lastActivity = now
	}
}

// TouchBidirectional is Touch with the reverse-direction cumulative
// counters the live session snapshot carries; IPFIX biflow records and
// the close-time totals use the same forward+reverse sum the daemon's
// close path feeds.
func (t *FlowTracker) TouchBidirectional(key FlowKey, now time.Time, fwdPackets, fwdBytes, revPackets, revBytes uint64) {
	if !t.enabled() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[key]
	if !ok {
		// #16747: re-arm on bidirectional progress (see Touch).
		node, idle := t.idle[key]
		if !idle {
			return
		}
		m := node.marker
		// #17804: progress is per-field — any single counter
		// advancing — not the forward+reverse sums. A backwards-
		// racing mirror field (the #16750 reality the #17851 carry
		// below already clamps) can hold both sums flat while
		// another field genuinely progresses, wrongly suppressing
		// the re-arm (resumed traffic stayed outside the live
		// tracker: the #16747 defect again), and summed uint64s
		// wrap near 2^64, flipping the comparison either way.
		// Mirrors the live-path progress test below and Touch's
		// two-field gate.
		if fwdPackets <= m.record.Packets && fwdBytes <= m.record.Bytes &&
			revPackets <= m.record.RevPackets && revBytes <= m.record.RevBytes {
			t.touchIdleMarkerLocked(node, now)
			return
		}
		delete(t.idle, key)
		t.unlinkIdleLocked(node)
		nf := &trackedFlow{key: key, start: now, lastExport: now, lastActivity: now,
			lastPackets: m.record.Packets, lastBytes: m.record.Bytes,
			lastRevPackets: m.record.RevPackets, lastRevBytes: m.record.RevBytes,
			priorExport: true,
			record:      m.record}
		// #17851: per-field maxima, as in Touch above and the live
		// branch below.
		if fwdPackets > nf.record.Packets {
			nf.record.Packets = fwdPackets
		}
		if fwdBytes > nf.record.Bytes {
			nf.record.Bytes = fwdBytes
		}
		if revPackets > nf.record.RevPackets {
			nf.record.RevPackets = revPackets
		}
		if revBytes > nf.record.RevBytes {
			nf.record.RevBytes = revBytes
		}
		t.flows[key] = nf
		return
	}
	// #16750: monotonic per field (see Touch), and activity is any
	// single field advancing — not the forward+reverse sum, which a
	// backward-moving mirror field can hold flat while another field
	// genuinely progresses.
	progress := false
	if fwdPackets > f.record.Packets {
		f.record.Packets = fwdPackets
		progress = true
	}
	if fwdBytes > f.record.Bytes {
		f.record.Bytes = fwdBytes
		progress = true
	}
	if revPackets > f.record.RevPackets {
		f.record.RevPackets = revPackets
		progress = true
	}
	if revBytes > f.record.RevBytes {
		f.record.RevBytes = revBytes
		progress = true
	}
	if progress {
		f.lastActivity = now
	}
}

// CollectDueExports returns interim (active-timeout) and final
// (inactive-timeout) records due at `now`, advancing each flow's export
// window. Interim records remain tracked; inactive flows are removed.
func (t *FlowTracker) CollectDueExports(now time.Time) []FlowRecord {
	if !t.enabled() {
		return nil
	}
	var out []FlowRecord
	var warnEvict bool
	var warnEvictions uint64
	var warnCap int
	func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.sweepExpiredIdleLocked(now, maxIdleSweepPerCall)
		var evictedBatch, expiredBatch uint64
		for key, f := range t.flows {
			// Inactive first: an idle flow gets one final record, not an
			// interim plus a final.
			if t.inactive > 0 && now.Sub(f.lastActivity) >= t.inactive {
				dr := f.deltaRecord(now)
				// #20377: mirror #19377 zero-remainder suppression on the
				// inactive-final path. When a prior active interim already
				// covered every packet/byte (f.priorExport && all saturated
				// deltas == 0), omit the duplicate 0-pkt/0-octet record while
				// retaining the idle marker and last export timestamp.
				suppressZero := f.priorExport && dr.Packets == 0 && dr.Bytes == 0 && dr.RevPackets == 0 && dr.RevBytes == 0
				if !suppressZero {
					if dr.FlowEndReason == 0 {
						dr.FlowEndReason = FlowEndReasonIdle
					}
					if dr.FirewallEvent == 0 {
						dr.FirewallEvent = FirewallEventFlowDeleted
					}
					out = append(out, dr)
				}
				// #16747: the final record's cumulative coverage becomes
				// the baseline (lastExport baselines advanced by this
				// delta == the cumulative counters at expiry). Retain it
				// as a bounded marker so resumed traffic is re-polled and
				// the real close can export the post-expiry remainder.
				markerLastExport := now
				if suppressZero && !f.lastExport.IsZero() {
					markerLastExport = f.lastExport
				}
				ev, ex := t.storeIdleMarkerLocked(key, idleMarker{
					record:     f.record,
					lastSeen:   now,
					lastExport: markerLastExport,
				}, now)
				evictedBatch += ev
				expiredBatch += ex
				delete(t.flows, key)
				continue
			}
			if t.active > 0 && now.Sub(f.lastExport) >= t.active {
				dr := f.deltaRecord(now)
				if dr.FlowEndReason == 0 {
					dr.FlowEndReason = FlowEndReasonActive
				}
				if dr.FirewallEvent == 0 {
					dr.FirewallEvent = FirewallEventFlowUpdate
				}
				out = append(out, dr)
				f.lastExport = now
				f.lastPackets = f.record.Packets
				f.lastBytes = f.record.Bytes
				f.lastRevPackets = f.record.RevPackets
				f.lastRevBytes = f.record.RevBytes
				f.priorExport = true
				// Window start for the next record is this export instant.
				f.start = now
			}
		}
		if expiredBatch > 0 {
			t.idleExpired.Add(expiredBatch)
		}
		if evictedBatch > 0 {
			warnEvictions = t.idleEvictions.Add(evictedBatch)
			if t.shouldWarnEvictLocked() {
				warnEvict = true
				warnCap = t.idleCap()
			}
		}
	}()
	if warnEvict {
		slog.Warn("flowexport: sampled-idle marker cache at capacity; evicted oldest marker",
			"cap", warnCap, "evictions", warnEvictions)
	}
	return out
}

// deltaRecord builds a record covering [windowStart, now] with counters
// since the last export.
func (f *trackedFlow) deltaRecord(now time.Time) FlowRecord {
	r := f.record
	winStart := f.lastExport
	if winStart.IsZero() {
		winStart = f.start
	}
	endWall := now.Round(0)
	if winStart.IsZero() {
		r.StartTime = endWall
	} else {
		// Compute elapsed window duration via Go's monotonic-aware Sub
		// (clamped >= 0) and project both endpoints into `now`'s wall-clock
		// domain (#19510). This prevents a wall-clock step between window
		// start and export from inverting StartTime > EndTime (on both
		// NetFlow v9 and IPFIX) or inflating/deflating the window duration.
		dur := now.Sub(winStart)
		if dur < 0 {
			dur = 0
		}
		r.StartTime = endWall.Add(-dur)
	}
	r.EndTime = endWall
	// #16750: saturate like the close remainder (exporter_core.go
	// satSub): a record that raced below its last-export baseline
	// yields a zero delta, never a ~2^64 wrap that poisons collector
	// aggregates.
	r.Packets = satSub(f.record.Packets, f.lastPackets)
	r.Bytes = satSub(f.record.Bytes, f.lastBytes)
	r.RevPackets = satSub(f.record.RevPackets, f.lastRevPackets)
	r.RevBytes = satSub(f.record.RevBytes, f.lastRevBytes)
	return r
}

// CloseBaseline carries a flow's last-export accounting state returned
// atomically when the tracker/exporter forgets the flow on session close
// (#16303 fold 2, #19377).
type CloseBaseline struct {
	Packets    uint64
	Bytes      uint64
	RevPackets uint64
	RevBytes   uint64
	// LastExport is the wall-clock timestamp of the most recent interim or
	// inactive-final export (or post-idle re-arm window start) emitted for
	// this flow; zero when no prior interim/final export has occurred.
	LastExport time.Time
	// PriorExport reports whether at least one interim or inactive-final
	// record was already emitted for this flow. When true and all
	// protocol-relevant close remainders saturate to zero, the close
	// record is suppressed instead of emitting a duplicate 0-pkt/0-octet
	// record (#19377).
	PriorExport bool
}

func (b CloseBaseline) hasPriorExport() bool {
	return b.PriorExport || !b.LastExport.IsZero() ||
		b.Packets > 0 || b.Bytes > 0 || b.RevPackets > 0 || b.RevBytes > 0
}

// Close removes a flow on real session close and reports whether it was
// tracked.
func (t *FlowTracker) Close(key FlowKey) bool {
	_, tracked := t.CloseWithBaseline(key)
	return tracked
}

// CloseWithBaseline atomically forgets a tracked flow AND returns its
// last-export counter baselines and prior-export window metadata
// (#16303 fold 2, #19377). The real-close export subtracts these from
// the close event's lifetime counters: an active interim or inactive
// final already emitted [0, baseline], so queueing the full lifetime at
// close would count that span twice, and queueing a zero remainder after
// a prior export would emit a duplicate 0-pkt/0-octet record. Returning
// the baseline with the removal keeps the extraction atomic — no window
// where a concurrent collect could emit the same span again.
func (t *FlowTracker) CloseWithBaseline(key FlowKey) (base CloseBaseline, tracked bool) {
	if !t.enabled() {
		return CloseBaseline{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[key]
	if ok {
		delete(t.flows, key)
		t.removeIdleLocked(key)
		b := CloseBaseline{
			Packets:     f.lastPackets,
			Bytes:       f.lastBytes,
			RevPackets:  f.lastRevPackets,
			RevBytes:    f.lastRevBytes,
			PriorExport: f.priorExport,
		}
		if f.priorExport && !f.lastExport.IsZero() {
			b.LastExport = f.lastExport.Round(0)
		}
		return b, true
	}
	// #16747/#19377: the flow idle-expired earlier; its marker proves the
	// open was sampled and carries the final-record baselines and export
	// timestamp. Consuming the marker here keeps a duplicate close
	// reporting not-sampled, while PriorExport lets ExportSessionCloseRemainder
	// suppress zero-volume close remainders and bound resumed StartTime.
	if node, idle := t.removeIdleLocked(key); idle {
		m := node.marker
		return CloseBaseline{
			Packets:     m.record.Packets,
			Bytes:       m.record.Bytes,
			RevPackets:  m.record.RevPackets,
			RevBytes:    m.record.RevBytes,
			LastExport:  m.lastExport.Round(0),
			PriorExport: true,
		}, true
	}
	return CloseBaseline{}, false
}

// Clone returns an independent copy of the tracked flow, or nil.
// Used to carry live state to a replacement exporter (#16742).
func (t *FlowTracker) Clone(key FlowKey) *trackedFlow {
	if !t.enabled() {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[key]
	if !ok {
		return nil
	}
	cp := *f
	return &cp
}

// Adopt installs a previously cloned tracked flow unless one exists.
// Enforces the disjointness invariant t.flows ∩ t.idle == ∅ (#19279).
func (t *FlowTracker) Adopt(f *trackedFlow) bool {
	if !t.enabled() || f == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.flows[f.key]; ok {
		return false
	}
	if t.flows == nil {
		t.flows = make(map[FlowKey]*trackedFlow)
	}
	t.removeIdleLocked(f.key)
	cp := *f
	t.flows[f.key] = &cp
	return true
}

// CloneIdleMarker copies the sampled-idle marker for key (#17834), so a
// replacement exporter can carry the re-admission and close-remainder
// state across a rebuild the way Clone carries live flows. ok is false
// when key holds no marker (live entry or forgotten).
func (t *FlowTracker) CloneIdleMarker(key FlowKey) (idleMarker, bool) {
	if !t.enabled() {
		return idleMarker{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	node, ok := t.idle[key]
	if !ok {
		return idleMarker{}, false
	}
	return node.marker, true
}

// AdoptIdleMarker installs a previously cloned marker unless the key
// already holds state (live entry or marker): state already present in
// the destination wins, mirroring Adopt. The same idleMarkerMax bound
// as ordinary marker storage applies.
func (t *FlowTracker) AdoptIdleMarker(key FlowKey, m idleMarker) bool {
	if !t.enabled() {
		return false
	}
	var warnEvict bool
	var warnEvictions uint64
	var warnCap int
	adopted := false
	func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if _, live := t.flows[key]; live {
			return
		}
		if _, exists := t.idle[key]; exists {
			return
		}
		ev, ex := t.storeIdleMarkerLocked(key, m, time.Time{})
		if ex > 0 {
			t.idleExpired.Add(ex)
		}
		if ev > 0 {
			warnEvictions = t.idleEvictions.Add(ev)
			if t.shouldWarnEvictLocked() {
				warnEvict = true
				warnCap = t.idleCap()
			}
		}
		adopted = true
	}()
	if warnEvict {
		slog.Warn("flowexport: sampled-idle marker cache at capacity; evicted oldest marker",
			"cap", warnCap, "evictions", warnEvictions)
	}
	return adopted
}

// snapshotState copies all live flows and idle markers (oldest-to-newest)
// in one lock hold for bulk exporter-replacement handoff (#19279).
func (t *FlowTracker) snapshotState() (live []trackedFlow, idle []idleMarkerEntry) {
	if !t.enabled() {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.flows) > 0 {
		live = make([]trackedFlow, 0, len(t.flows))
		for _, f := range t.flows {
			live = append(live, *f)
		}
	}
	if len(t.idle) > 0 {
		idle = make([]idleMarkerEntry, 0, len(t.idle))
		for n := t.idleHead; n != nil; n = n.next {
			idle = append(idle, idleMarkerEntry{key: n.key, marker: n.marker})
		}
	}
	return live, idle
}

// absorbFrom bulk-transfers src's live flows and idle markers into t using
// two disjoint single-lock holds (snapshot src, install into dst) so no
// nested locks are held and 131k-scale rebuilds avoid per-key lock/map
// thrashing. Preserves #17834 destination-wins precedence and LRU order (#19279).
func (t *FlowTracker) absorbFrom(src *FlowTracker) {
	if !t.enabled() || !src.enabled() || t == src {
		return
	}
	live, idle := src.snapshotState()
	if len(live) == 0 && len(idle) == 0 {
		return
	}
	var warnEvict bool
	var warnEvictions uint64
	var warnCap int
	func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if len(t.flows) == 0 && len(live) > 0 {
			t.flows = make(map[FlowKey]*trackedFlow, len(live))
		}
		for i := range live {
			f := live[i]
			if _, exists := t.flows[f.key]; exists {
				continue
			}
			t.removeIdleLocked(f.key)
			cp := f
			t.flows[f.key] = &cp
		}
		if len(t.idle) == 0 && len(idle) > 0 {
			capHint := len(idle)
			if lim := t.idleCap(); capHint > lim {
				capHint = lim
			}
			t.idle = make(map[FlowKey]*idleMarkerNode, capHint)
		}
		var evictedBatch, expiredBatch uint64
		for i := range idle {
			entry := idle[i]
			if _, isLive := t.flows[entry.key]; isLive {
				continue
			}
			if _, exists := t.idle[entry.key]; exists {
				continue
			}
			ev, ex := t.storeIdleMarkerLocked(entry.key, entry.marker, time.Time{})
			evictedBatch += ev
			expiredBatch += ex
		}
		if expiredBatch > 0 {
			t.idleExpired.Add(expiredBatch)
		}
		if evictedBatch > 0 {
			warnEvictions = t.idleEvictions.Add(evictedBatch)
			if t.shouldWarnEvictLocked() {
				warnEvict = true
				warnCap = t.idleCap()
			}
		}
	}()
	if warnEvict {
		slog.Warn("flowexport: sampled-idle marker cache at capacity; evicted oldest marker",
			"cap", warnCap, "evictions", warnEvictions)
	}
}

// absorbSampledKeys bulk-registers close-only sampled keys into a tracker
// destination under a single lock hold (#19279).
func (t *FlowTracker) absorbSampledKeys(keys []FlowKey) {
	if !t.enabled() || len(keys) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.flows) == 0 {
		t.flows = make(map[FlowKey]*trackedFlow, len(keys))
	}
	for _, key := range keys {
		if _, live := t.flows[key]; live {
			continue
		}
		if _, idle := t.idle[key]; idle {
			continue
		}
		t.flows[key] = &trackedFlow{
			key: key,
			record: FlowRecord{
				SrcIP: net.ParseIP(key.SrcIP), DstIP: net.ParseIP(key.DstIP),
				SrcPort: key.SrcPort, DstPort: key.DstPort, Protocol: key.Protocol, IsIPv6: key.IsIPv6,
			},
		}
	}
}

// filterUntracked returns the subset of keys absent from both t.flows and
// t.idle in a single lock hold (fast-path returns keys untouched when t
// holds no entries, #19279).
func (t *FlowTracker) filterUntracked(keys []FlowKey) []FlowKey {
	if !t.enabled() || len(keys) == 0 {
		return keys
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.flows) == 0 && len(t.idle) == 0 {
		return keys
	}
	out := make([]FlowKey, 0, len(keys))
	for _, k := range keys {
		if _, live := t.flows[k]; live {
			continue
		}
		if _, idle := t.idle[k]; idle {
			continue
		}
		out = append(out, k)
	}
	return out
}

// Keys returns a snapshot of the currently tracked flow keys, so the
// daemon's live-counter poll can address session lookups to exactly the
// flows this tracker cares about instead of enumerating every session.
func (t *FlowTracker) Keys() []FlowKey {
	if !t.enabled() {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// #16747/#19279: t.flows ∩ t.idle == ∅ is maintained by invariant across
	// every mutator, so walking t.flows and t.idleHead -> next needs no
	// per-marker cross-map probe and preserves oldest-to-newest order.
	keys := make([]FlowKey, 0, len(t.flows)+len(t.idle))
	for k := range t.flows {
		keys = append(keys, k)
	}
	for n := t.idleHead; n != nil; n = n.next {
		keys = append(keys, n.key)
	}
	return keys
}

// Len reports tracked flow count (tests/metrics).
func (t *FlowTracker) Len() int {
	if !t.enabled() {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

// Has reports whether key is tracked (#15946 close-cleanup).
func (t *FlowTracker) Has(key FlowKey) bool {
	if !t.enabled() {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.flows[key]
	if ok {
		return true
	}
	_, idle := t.idle[key]
	return idle
}

// IdleLen reports the sampled-idle marker count (tests/metrics, #16747).
func (t *FlowTracker) IdleLen() int {
	if !t.enabled() {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.idle)
}

// IdleEvictions returns the cumulative count of sampled-idle markers
// evicted oldest-first because the cache reached capacity (#19279).
func (t *FlowTracker) IdleEvictions() uint64 {
	if !t.enabled() {
		return 0
	}
	return t.idleEvictions.Load()
}

// IdleExpired returns the cumulative count of stale sampled-idle markers
// swept after exceeding the unconfirmed idle-marker max age (#19279).
func (t *FlowTracker) IdleExpired() uint64 {
	if !t.enabled() {
		return 0
	}
	return t.idleExpired.Load()
}

func (t *FlowTracker) idleCap() int {
	if t.idleMax > 0 {
		return t.idleMax
	}
	return idleMarkerMax
}

func (t *FlowTracker) idleTTL() time.Duration {
	if t.idleMaxAge > 0 {
		return t.idleMaxAge
	}
	return defaultIdleMarkerMaxAge
}

func (t *FlowTracker) pushIdleTailLocked(n *idleMarkerNode) {
	n.prev = t.idleTail
	n.next = nil
	if t.idleTail != nil {
		t.idleTail.next = n
	} else {
		t.idleHead = n
	}
	t.idleTail = n
}

func (t *FlowTracker) unlinkIdleLocked(n *idleMarkerNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		t.idleHead = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		t.idleTail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (t *FlowTracker) moveIdleToTailLocked(n *idleMarkerNode) {
	if n == t.idleTail {
		return
	}
	t.unlinkIdleLocked(n)
	t.pushIdleTailLocked(n)
}

func (t *FlowTracker) removeIdleLocked(key FlowKey) (*idleMarkerNode, bool) {
	n, ok := t.idle[key]
	if !ok {
		return nil, false
	}
	delete(t.idle, key)
	t.unlinkIdleLocked(n)
	return n, true
}

func (t *FlowTracker) touchIdleMarkerLocked(node *idleMarkerNode, now time.Time) {
	if !now.IsZero() && (node.marker.lastSeen.IsZero() || now.After(node.marker.lastSeen)) {
		node.marker.lastSeen = now
	}
	t.moveIdleToTailLocked(node)
}

// sweepExpiredIdleLocked removes up to maxSteps stale unconfirmed markers
// from idleHead, batching the atomic idleExpired update once per call (#19279).
func (t *FlowTracker) sweepExpiredIdleLocked(now time.Time, maxSteps int) {
	if now.IsZero() || maxSteps <= 0 {
		return
	}
	maxAge := t.idleTTL()
	var swept uint64
	for steps := 0; steps < maxSteps && t.idleHead != nil; steps++ {
		n := t.idleHead
		if n.marker.lastSeen.IsZero() || now.Sub(n.marker.lastSeen) < maxAge {
			break
		}
		delete(t.idle, n.key)
		t.unlinkIdleLocked(n)
		swept++
	}
	if swept > 0 {
		t.idleExpired.Add(swept)
	}
}

func (t *FlowTracker) shouldWarnEvictLocked() bool {
	now := time.Now()
	if !t.lastEvictWarn.IsZero() && now.Sub(t.lastEvictWarn) < capEvictWarnInterval {
		return false
	}
	t.lastEvictWarn = now
	return true
}

// storeIdleMarkerLocked retains m under key in strictly O(1) time, bounding
// the marker set at idleCap() (#16747, #19279). Only when at capacity is
// the oldest marker at idleHead reclaimed (counted into expiredCount if
// already past idleTTL(), otherwise evictedCount — never a wholesale clear).
// Callers batch the returned counts into atomic counters. Caller holds t.mu.
func (t *FlowTracker) storeIdleMarkerLocked(key FlowKey, m idleMarker, now time.Time) (evictedCount, expiredCount uint64) {
	if t.idle == nil {
		t.idle = make(map[FlowKey]*idleMarkerNode)
	}
	if m.lastSeen.IsZero() {
		if !now.IsZero() {
			m.lastSeen = now
		} else {
			m.lastSeen = time.Now()
		}
	} else if !now.IsZero() && now.After(m.lastSeen) {
		m.lastSeen = now
	}
	if existing, exists := t.idle[key]; exists {
		existing.marker = m
		t.moveIdleToTailLocked(existing)
		return 0, 0
	}
	limit := t.idleCap()
	maxAge := t.idleTTL()
	for len(t.idle) >= limit && t.idleHead != nil {
		oldest := t.idleHead
		delete(t.idle, oldest.key)
		t.unlinkIdleLocked(oldest)
		if !now.IsZero() && !oldest.marker.lastSeen.IsZero() && now.Sub(oldest.marker.lastSeen) >= maxAge {
			expiredCount++
		} else {
			evictedCount++
		}
	}
	node := &idleMarkerNode{key: key, marker: m}
	t.idle[key] = node
	t.pushIdleTailLocked(node)
	return evictedCount, expiredCount
}

// CloseFlow / TrackFlowOpen / TouchFlow / CollectDueExports adapters
// live on exporterCore (exporter_core.go, #16126): one definition
// promoted to both exporters, so the daemon drives either family the
// same way. Only the batch-draining CollectDueExports wrapper differs
// per exporter in name only -- it is exporterCore.collectDueExports
// behind these thin promoted wrappers.

// CollectDueExports drains due interim/final records into the v9 batch.
func (e *Exporter) CollectDueExports(now time.Time) []FlowRecord {
	return e.collectDueExports(now)
}

// CollectDueExports drains due interim/final records into the IPFIX batch.
func (e *IPFIXExporter) CollectDueExports(now time.Time) []FlowRecord {
	return e.collectDueExports(now)
}
