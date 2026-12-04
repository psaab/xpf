package daemon

import (
	"container/list"
	"strings"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// userspaceStreamFallbackFenceCap bounds the per-key streamed-event fence
// memory in the daemon (#19045). Matches cluster.genGuardMapDefaultCap.
// FIFO eviction keeps memory strictly O(cap) under high churn.
const userspaceStreamFallbackFenceCap = 200000

// sessionIDWorkerMask extracts the high 16-bit (node_bit<<15 | worker_id)
// prefix stamped by Rust SessionTable::alloc_session_id. Within the same
// prefix, session_id counters are strictly monotonic per helper process.
const sessionIDWorkerMask = uint64(0xFFFF) << 48

func isSameWorkerSessionID(a, b uint64) bool {
	return (a & sessionIDWorkerMask) == (b & sessionIDWorkerMask)
}

type streamFallbackFenceKeyV4 struct {
	key           dataplane.SessionKey
	domain        uint32
	discriminator uint64
}

type streamFallbackFenceKeyV6 struct {
	key           dataplane.SessionKeyV6
	domain        uint32
	discriminator uint64
}

type streamFallbackFenceEntry struct {
	seq            uint64
	sessionID      uint64
	closed         bool
	domainUnstated bool
	elem           *list.Element
}

type streamFallbackFenceOrderItem struct {
	isV6  bool
	keyV4 streamFallbackFenceKeyV4
	keyV6 streamFallbackFenceKeyV6
}

// streamFallbackFenceRecord is a compact record of a FullResync delta that
// passed walkUserspaceSessionDeltas filtering AND was actually enqueued into
// SessionSync (#19045).
type streamFallbackFenceRecord struct {
	isV6           bool
	keyV4          streamFallbackFenceKeyV4
	keyV6          streamFallbackFenceKeyV6
	sessionID      uint64
	closed         bool
	domainUnstated bool
}

// userspaceStreamFallbackFence orders and fences unsequenced (StreamSeq == 0)
// RPC-fallback copies against newer streamed events (#19045, #16627 class).
//
// Protected exclusively by Daemon.userspaceDeltaSyncMu (no extra lock).
// Every streamed Open/Update/Close (StreamSeq != 0) records the latest
// streamed state for its scoped session identity; completed FullResync exports
// record only deltas actually admitted and enqueued into SessionSync.
// Connected and disconnected fallback drains then discard stale StreamSeq == 0
// Open/Update copies that would resurrect a closed session or overwrite a live
// streamed incarnation, and discard stale Close copies naming an older
// incarnation than the live streamed one.
type userspaceStreamFallbackFence struct {
	stream        *dpuserspace.EventStream
	lastStreamSeq uint64
	v4            map[streamFallbackFenceKeyV4]*streamFallbackFenceEntry
	v6            map[streamFallbackFenceKeyV6]*streamFallbackFenceEntry
	order         *list.List
	capOverride   int
}

func (f *userspaceStreamFallbackFence) maxCap() int {
	if f.capOverride > 0 {
		return f.capOverride
	}
	return userspaceStreamFallbackFenceCap
}

// reset clears the sequence watermark and tracked keys while preserving stream
// identity and test cap overrides.
func (f *userspaceStreamFallbackFence) reset() {
	f.lastStreamSeq = 0
	f.v4 = nil
	f.v6 = nil
	f.order = nil
}

// bindStream associates the fence with es. Re-installing callbacks onto the
// SAME *EventStream (e.g. day-2 stopClusterComms -> startClusterComms)
// preserves fenced closes; replacing it with a different *EventStream resets
// the fence for the new stream instance.
func (f *userspaceStreamFallbackFence) bindStream(es *dpuserspace.EventStream) {
	if es == nil {
		return
	}
	if f.stream != nil && f.stream != es {
		f.reset()
	}
	f.stream = es
}

func (f *userspaceStreamFallbackFence) len() int {
	return len(f.v4) + len(f.v6)
}

func (f *userspaceStreamFallbackFence) ensureInit() {
	if f.v4 == nil {
		f.v4 = make(map[streamFallbackFenceKeyV4]*streamFallbackFenceEntry)
	}
	if f.v6 == nil {
		f.v6 = make(map[streamFallbackFenceKeyV6]*streamFallbackFenceEntry)
	}
	if f.order == nil {
		f.order = list.New()
	}
}

func (f *userspaceStreamFallbackFence) evictIfNeeded() {
	limit := f.maxCap()
	for f.len() >= limit && f.order != nil && f.order.Len() > 0 {
		oldest := f.order.Front()
		f.order.Remove(oldest)
		item := oldest.Value.(streamFallbackFenceOrderItem)
		if item.isV6 {
			delete(f.v6, item.keyV6)
		} else {
			delete(f.v4, item.keyV4)
		}
	}
}

func normalizeFallbackFenceDomain(wire uint32) uint32 {
	if wire == 1 {
		return 0
	}
	return wire
}

func fallbackFenceKeyV4(delta dpuserspace.SessionDeltaInfo) (streamFallbackFenceKeyV4, bool) {
	r := userspaceResolveV4(delta)
	if !r.ok {
		return streamFallbackFenceKeyV4{}, false
	}
	return streamFallbackFenceKeyV4{
		key: dataplane.SessionKey{
			SrcIP:    r.src,
			DstIP:    r.dst,
			SrcPort:  userspaceHostToNetwork16(delta.SrcPort),
			DstPort:  userspaceHostToNetwork16(delta.DstPort),
			Protocol: delta.Protocol,
		},
		domain:        normalizeFallbackFenceDomain(delta.RoutingDomain),
		discriminator: delta.TunnelDiscriminator,
	}, true
}

func fallbackFenceKeyV6(delta dpuserspace.SessionDeltaInfo) (streamFallbackFenceKeyV6, bool) {
	r := userspaceResolveV6(delta)
	if !r.ok {
		return streamFallbackFenceKeyV6{}, false
	}
	return streamFallbackFenceKeyV6{
		key: dataplane.SessionKeyV6{
			SrcIP:    r.src,
			DstIP:    r.dst,
			SrcPort:  userspaceHostToNetwork16(delta.SrcPort),
			DstPort:  userspaceHostToNetwork16(delta.DstPort),
			Protocol: delta.Protocol,
		},
		domain:        normalizeFallbackFenceDomain(delta.RoutingDomain),
		discriminator: delta.TunnelDiscriminator,
	}, true
}

func (f *userspaceStreamFallbackFence) upsertV4(k streamFallbackFenceKeyV4, seq, sessionID uint64, closed, domainUnstated bool) {
	f.ensureInit()
	if existing, ok := f.v4[k]; ok {
		// Never let a replayed un-ACKed older frame (e.g. Open at seq=55 on a
		// same-helper transient reconnect) regress a newer fenced state (e.g.
		// Close at seq=58).
		if seq != 0 && existing.seq != 0 && seq < existing.seq {
			return
		}
		if closed && sessionID == 0 {
			sessionID = existing.sessionID
		}
		existing.seq = seq
		existing.sessionID = sessionID
		existing.closed = closed
		existing.domainUnstated = domainUnstated
		f.order.MoveToBack(existing.elem)
		return
	}
	f.evictIfNeeded()
	elem := f.order.PushBack(streamFallbackFenceOrderItem{isV6: false, keyV4: k})
	f.v4[k] = &streamFallbackFenceEntry{
		seq:            seq,
		sessionID:      sessionID,
		closed:         closed,
		domainUnstated: domainUnstated,
		elem:           elem,
	}
}

func (f *userspaceStreamFallbackFence) upsertV6(k streamFallbackFenceKeyV6, seq, sessionID uint64, closed, domainUnstated bool) {
	f.ensureInit()
	if existing, ok := f.v6[k]; ok {
		if seq != 0 && existing.seq != 0 && seq < existing.seq {
			return
		}
		if closed && sessionID == 0 {
			sessionID = existing.sessionID
		}
		existing.seq = seq
		existing.sessionID = sessionID
		existing.closed = closed
		existing.domainUnstated = domainUnstated
		f.order.MoveToBack(existing.elem)
		return
	}
	f.evictIfNeeded()
	elem := f.order.PushBack(streamFallbackFenceOrderItem{isV6: true, keyV6: k})
	f.v6[k] = &streamFallbackFenceEntry{
		seq:            seq,
		sessionID:      sessionID,
		closed:         closed,
		domainUnstated: domainUnstated,
		elem:           elem,
	}
}

// lookupForDelta resolves the effective fence entry for delta. When
// checkUnstatedClose is true and k.domain != 0, an unstated-domain (wire 0)
// closed entry under domain 0 is checked even when an explicit-VRF entry
// exists, and wins whenever !found || bareEntry.seq > entry.seq so a newer
// unstated Close overrides an older explicit-VRF Open while a newer VRF Open
// (entry.seq >= bareEntry.seq) still wins.
func (f *userspaceStreamFallbackFence) lookupForDelta(delta dpuserspace.SessionDeltaInfo, checkUnstatedClose bool) (*streamFallbackFenceEntry, bool) {
	if f.len() == 0 {
		return nil, false
	}
	switch delta.AddrFamily {
	case dataplane.AFInet:
		k, ok := fallbackFenceKeyV4(delta)
		if !ok {
			return nil, false
		}
		entry, found := f.v4[k]
		if checkUnstatedClose && k.domain != 0 {
			bare := k
			bare.domain = 0
			if bareEntry, bareFound := f.v4[bare]; bareFound && bareEntry.closed && bareEntry.domainUnstated {
				if !found || bareEntry.seq > entry.seq {
					return bareEntry, true
				}
			}
		}
		return entry, found
	case dataplane.AFInet6:
		k, ok := fallbackFenceKeyV6(delta)
		if !ok {
			return nil, false
		}
		entry, found := f.v6[k]
		if checkUnstatedClose && k.domain != 0 {
			bare := k
			bare.domain = 0
			if bareEntry, bareFound := f.v6[bare]; bareFound && bareEntry.closed && bareEntry.domainUnstated {
				if !found || bareEntry.seq > entry.seq {
					return bareEntry, true
				}
			}
		}
		return entry, found
	}
	return nil, false
}

func (f *userspaceStreamFallbackFence) recordDelta(delta dpuserspace.SessionDeltaInfo, seq uint64) {
	if seq > f.lastStreamSeq {
		f.lastStreamSeq = seq
	}
	var closed bool
	switch strings.ToLower(delta.Event) {
	case "open", "update":
		closed = false
	case "close":
		closed = true
	default:
		return
	}
	domainUnstated := closed && delta.RoutingDomain == 0
	switch delta.AddrFamily {
	case dataplane.AFInet:
		if k, ok := fallbackFenceKeyV4(delta); ok {
			f.upsertV4(k, seq, delta.RTFlowSessionID, closed, domainUnstated)
		}
	case dataplane.AFInet6:
		if k, ok := fallbackFenceKeyV6(delta); ok {
			f.upsertV6(k, seq, delta.RTFlowSessionID, closed, domainUnstated)
		}
	}
}

func (f *userspaceStreamFallbackFence) recordFallbackOpen(delta dpuserspace.SessionDeltaInfo) {
	switch delta.AddrFamily {
	case dataplane.AFInet:
		if k, ok := fallbackFenceKeyV4(delta); ok {
			f.upsertV4(k, f.lastStreamSeq, delta.RTFlowSessionID, false, false)
		}
	case dataplane.AFInet6:
		if k, ok := fallbackFenceKeyV6(delta); ok {
			f.upsertV6(k, f.lastStreamSeq, delta.RTFlowSessionID, false, false)
		}
	}
}

func (f *userspaceStreamFallbackFence) recordFallbackClose(delta dpuserspace.SessionDeltaInfo) {
	domainUnstated := delta.RoutingDomain == 0
	switch delta.AddrFamily {
	case dataplane.AFInet:
		if k, ok := fallbackFenceKeyV4(delta); ok {
			f.upsertV4(k, f.lastStreamSeq, delta.RTFlowSessionID, true, domainUnstated)
		}
	case dataplane.AFInet6:
		if k, ok := fallbackFenceKeyV6(delta); ok {
			f.upsertV6(k, f.lastStreamSeq, delta.RTFlowSessionID, true, domainUnstated)
		}
	}
}

func (f *userspaceStreamFallbackFence) recordFullResyncRecords(records []streamFallbackFenceRecord) {
	seq := f.lastStreamSeq
	for _, rec := range records {
		if rec.isV6 {
			f.upsertV6(rec.keyV6, seq, rec.sessionID, rec.closed, rec.domainUnstated)
		} else {
			f.upsertV4(rec.keyV4, seq, rec.sessionID, rec.closed, rec.domainUnstated)
		}
	}
}

// shouldDiscardConnectedFallback evaluates whether an unsequenced
// (StreamSeq == 0) fallback delta drained while the event stream is CONNECTED
// is superseded by a newer streamed event for the same session identity.
//
// Rules:
//   - "open": discarded whenever any streamed event already exists for this
//     key (closed -> never resurrect; live -> never overwrite a newer streamed
//     incarnation; any genuinely newer live session whose incremental Open
//     failed on the connected stream armed LossResync on the helper).
//   - "update": discarded if closed, or unless both IDs are non-zero and match
//     the live streamed incarnation.
//   - "close": discarded if already closed for the same/older/unknown
//     incarnation, or if a live streamed incarnation carries a different
//     non-zero session ID (stale Close for S1 must not delete live successor
//     S2). An admitted Close (including on !found) records a closed entry so
//     cross-binding FIFO reordering cannot let a trailing fallback Open
//     resurrect it.
func (f *userspaceStreamFallbackFence) shouldDiscardConnectedFallback(delta dpuserspace.SessionDeltaInfo) bool {
	ev := strings.ToLower(delta.Event)
	checkUnstated := ev == "open" || ev == "update"
	entry, found := f.lookupForDelta(delta, checkUnstated)
	if !found {
		if ev == "close" {
			f.recordFallbackClose(delta)
		}
		return false
	}
	switch ev {
	case "open":
		return true
	case "update":
		if entry.closed {
			return true
		}
		if entry.sessionID == 0 || delta.RTFlowSessionID == 0 || delta.RTFlowSessionID != entry.sessionID {
			return true
		}
		return false
	case "close":
		if entry.closed {
			if delta.RTFlowSessionID == 0 || entry.sessionID == 0 || delta.RTFlowSessionID == entry.sessionID {
				return true
			}
			if isSameWorkerSessionID(delta.RTFlowSessionID, entry.sessionID) && delta.RTFlowSessionID < entry.sessionID {
				return true
			}
			f.recordFallbackClose(delta)
			return false
		}
		if entry.sessionID != 0 && delta.RTFlowSessionID != 0 && delta.RTFlowSessionID != entry.sessionID {
			return true
		}
		f.recordFallbackClose(delta)
		return false
	default:
		return false
	}
}

// filterDisconnectedFallback removes deltas drained while the stream is
// disconnected that are provably superseded by events already applied before
// the disconnect:
//   - StreamSeq != 0 && StreamSeq <= lastStreamSeq (already stream-applied);
//   - StreamSeq == 0 open when entry is closed for the same/older/unknown
//     incarnation (never resurrect dead S1 even if S1's Open missed the stream
//     and only Close(S1) streamed before disconnect);
//   - StreamSeq == 0 open when entry is live with a known sessionID unless it
//     is the same incarnation or a provably newer same-worker incarnation
//     (never let stale Open(S1) overwrite live S2 and clobber its sessionID);
//   - StreamSeq == 0 update when entry is closed or targets a different/unknown
//     incarnation than the live entry;
//   - StreamSeq == 0 close for a different non-zero session ID than the live
//     incarnation, or duplicate/older close of an already-closed entry.
//
// Admitted post-disconnect deltas update the fence on delta's own key (never
// mutating a shared unstated-domain bare entry) because the fallback leg is
// authoritative while the stream is down.
func (f *userspaceStreamFallbackFence) filterDisconnectedFallback(deltas []dpuserspace.SessionDeltaInfo) []dpuserspace.SessionDeltaInfo {
	var out []dpuserspace.SessionDeltaInfo
	for i, delta := range deltas {
		discard := false
		if delta.StreamSeq != 0 && delta.StreamSeq <= f.lastStreamSeq {
			discard = true
		} else if delta.StreamSeq == 0 {
			ev := strings.ToLower(delta.Event)
			checkUnstated := ev == "open" || ev == "update"
			entry, found := f.lookupForDelta(delta, checkUnstated)
			if !found {
				if ev == "close" {
					f.recordFallbackClose(delta)
				}
			} else {
				switch ev {
				case "open":
					if entry.closed {
						if entry.sessionID == 0 ||
							delta.RTFlowSessionID == 0 ||
							delta.RTFlowSessionID == entry.sessionID ||
							(isSameWorkerSessionID(delta.RTFlowSessionID, entry.sessionID) && delta.RTFlowSessionID < entry.sessionID) {
							discard = true
						} else {
							f.recordFallbackOpen(delta)
						}
					} else if entry.sessionID != 0 {
						if delta.RTFlowSessionID == 0 ||
							(delta.RTFlowSessionID != entry.sessionID &&
								!(isSameWorkerSessionID(delta.RTFlowSessionID, entry.sessionID) && delta.RTFlowSessionID > entry.sessionID)) {
							discard = true
						} else {
							f.recordFallbackOpen(delta)
						}
					} else if delta.RTFlowSessionID != 0 {
						f.recordFallbackOpen(delta)
					}
				case "update":
					if entry.closed || (entry.sessionID != 0 && delta.RTFlowSessionID != entry.sessionID) {
						discard = true
					}
				case "close":
					if entry.closed {
						if delta.RTFlowSessionID == 0 ||
							entry.sessionID == 0 ||
							delta.RTFlowSessionID == entry.sessionID ||
							(isSameWorkerSessionID(delta.RTFlowSessionID, entry.sessionID) && delta.RTFlowSessionID < entry.sessionID) {
							discard = true
						} else {
							f.recordFallbackClose(delta)
						}
					} else if entry.sessionID != 0 && delta.RTFlowSessionID != 0 && delta.RTFlowSessionID != entry.sessionID {
						discard = true
					} else {
						f.recordFallbackClose(delta)
					}
				}
			}
		}
		if discard {
			if out == nil {
				out = make([]dpuserspace.SessionDeltaInfo, 0, len(deltas)-1)
				out = append(out, deltas[:i]...)
			}
			continue
		}
		if out != nil {
			out = append(out, delta)
		}
	}
	if out == nil {
		return deltas
	}
	return out
}

func (d *Daemon) bindUserspaceStreamFallbackFence(es *dpuserspace.EventStream) {
	d.userspaceDeltaSyncMu.Lock()
	d.userspaceStreamFallbackFence.bindStream(es)
	d.userspaceDeltaSyncMu.Unlock()
}

func (d *Daemon) recordStreamedDeltaFenceLocked(delta dpuserspace.SessionDeltaInfo) {
	if delta.StreamSeq == 0 {
		return
	}
	d.userspaceStreamFallbackFence.recordDelta(delta, delta.StreamSeq)
}

func (d *Daemon) recordFullResyncFenceRecordsLocked(records []streamFallbackFenceRecord) {
	if len(records) == 0 {
		return
	}
	d.userspaceStreamFallbackFence.recordFullResyncRecords(records)
}
