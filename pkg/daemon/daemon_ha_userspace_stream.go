package daemon

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/logging"
)

type userspaceSessionDeltaDrainer interface {
	DrainSessionDeltas(max uint32) ([]dpuserspace.SessionDeltaInfo, dpuserspace.ProcessStatus, error)
}

type userspaceEventStreamProvider interface {
	EventStream() *dpuserspace.EventStream
}

// shouldSyncUserspaceDelta decides whether a userspace session delta should be
// transientLocalSeedOrigins mirrors the helper's
// `SessionOrigin::is_transient_local_seed` (userspace-dp/src/session/entry.rs).
// A seed is a LOCAL artefact of a decision one node made — it is not a claim of
// authority over the flow, and the authoritative session lives on the other
// node.
//
// Missing-neighbor seeds now produce local telemetry deltas (#13974), so
// fallback session-delta drains can reach this guard. The Rust event-stream
// producer suppresses their HA session-sync leg; this Go filter remains a
// second fence for fallback and any future producers.
//
// The reason for the filter is especially important for FabricPuntSeed:
// #6599 measured what a FabricRedirect-disposition Open delta does when it
// reaches the peer — it can overwrite the owner's authoritative session family
// under latest-generation-wins. A #7770 punt seed has exactly that disposition
// and is NAT-free by construction, so a regression in the helper's suppression
// would land the worst shape of that class on the wire.
//
// It is a LIST rather than two `EqualFold` calls so the pair cannot drift apart
// as the helper's set grows; `TestShouldSyncUserspaceDeltaSkipsTransientLocalSeeds`
// pins every member and carries a non-seed control.
var transientLocalSeedOrigins = []string{
	"missing_neighbor_seed",
	// #7770: the punting node's record of "I redirected this flow across the
	// fabric and my own policy permitted it", which exists so the peer's RETURN
	// is a session hit instead of a `wan -> lan` default deny.
	"fabric_punt_seed",
}

func isTransientLocalSeedOrigin(origin string) bool {
	for _, seed := range transientLocalSeedOrigins {
		if strings.EqualFold(origin, seed) {
			return true
		}
	}
	return false
}

// synced to the peer. ss is the caller's captured session-sync object (#4958):
// the per-delta hot path takes the snapshot once in
// queueUserspaceSessionDeltasLocked rather than re-reading the shared field
// under lock for every delta.
func (d *Daemon) shouldSyncUserspaceDelta(ss *cluster.SessionSync, delta dpuserspace.SessionDeltaInfo, ingressZone uint16) bool {
	// Local-delivery sessions are traffic destined TO the firewall itself
	// (management SSH, BGP peering, DHCP, NDP, ICMP echo, etc.).  These are
	// intentionally excluded from HA session sync because:
	//  1. Each cluster node handles its own host-bound traffic independently;
	//     the peer's kernel stack processes its own local-delivery sessions
	//     after failover with no need for synced state.
	//  2. Local-delivery sessions reference node-local ifindexes and addresses
	//     that are meaningless on the peer.
	//  3. The userspace dataplane already sets track_in_userspace=false for
	//     these (afxdp.rs), so they are not in the session sweep; this guard
	//     covers the helper event-stream path.
	// See #315 for discussion.
	if strings.EqualFold(delta.Disposition, "local_delivery") {
		if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
			src, dst := userspaceDeltaFlowStrings(delta)
			slog.Debug("userspace delta: filtered (local_delivery)", "src", src, "dst", dst)
		}
		return false
	}
	if isTransientLocalSeedOrigin(delta.Origin) {
		if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
			src, dst := userspaceDeltaFlowStrings(delta)
			slog.Debug("userspace delta: filtered (transient local seed)",
				"origin", delta.Origin, "src", src, "dst", dst)
		}
		return false
	}
	// A fabric redirect means the PEER owns the flow's egress side, so
	// delta.OwnerRGID names an RG this node is by construction not primary
	// for. Judging the delta by the owner-RG gate below would therefore refuse
	// every legitimate split-RG handoff (a flow that ingresses on an RG this
	// node owns and leaves via an RG the peer owns), which is why this branch
	// exists at all.
	//
	// #6599: it used to bypass ownership ENTIRELY (`return ss != nil`), which
	// made it the emission channel for the transient-purge re-entry class. On a
	// node that is not the RG owner, a spoofed first packet carrying a
	// peer-owned flow's translated wire tuple drives
	// should_keep_synced_hit_transient -> purge_translated_synced_hit
	// (userspace-dp/src/afxdp/session_glue/promote.rs); the following packet
	// clean-misses and installs a fresh ForwardFlow whose resolution is a
	// FABRIC REDIRECT — precisely because this node does not own the RG, the
	// same condition that fired the purge. The Open delta (and the forward-wire
	// alias the walk emits alongside it) then reached QueueSessionV4 with a
	// fresh #2170 install generation and overwrote the owner's authoritative
	// session family under latest-generation-wins.
	//
	// The fence is ownership of the ingress session, not the zone's aggregate
	// RG membership: a multi-RG zone can span ownership boundaries.
	if delta.FabricRedirect && !delta.FabricIngress {
		ok := false
		if ss != nil && delta.AddrFamily == dataplane.AFInet6 {
			session := dataplane.SessionValueV6{IngressZone: ingressZone, IngressVlanID: delta.IngressVLANID}
			if delta.IngressIfindex > 0 {
				session.IngressIfindex = uint32(delta.IngressIfindex)
			}
			ok = ss.ShouldSyncSessionV6(session)
		} else if ss != nil {
			session := dataplane.SessionValue{IngressZone: ingressZone, IngressVlanID: delta.IngressVLANID}
			if delta.IngressIfindex > 0 {
				session.IngressIfindex = uint32(delta.IngressIfindex)
			}
			ok = ss.ShouldSyncSessionV4(session)
		}
		if !ok {
			if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
				src, dst := userspaceDeltaFlowStrings(delta)
				slog.Debug("userspace delta: filtered (fabric redirect from an ingress session this node does not own)", "zone", ingressZone, "rg", delta.OwnerRGID, "src", src, "dst", dst)
			}
		}
		return ok
	}
	if delta.OwnerRGID > 0 && ss != nil && ss.IsPrimaryForRGFn != nil {
		ok := ss.IsPrimaryForRGFn(delta.OwnerRGID)
		if !ok {
			if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
				src, dst := userspaceDeltaFlowStrings(delta)
				slog.Debug("userspace delta: filtered (not primary for owner RG)", "rg", delta.OwnerRGID, "src", src, "dst", dst)
			}
		}
		return ok
	}
	ok := ss != nil && ss.ShouldSyncZone(ingressZone)
	if !ok {
		if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
			src, dst := userspaceDeltaFlowStrings(delta)
			slog.Debug("userspace delta: filtered (zone not synced)", "zone", ingressZone, "src", src, "dst", dst)
		}
	}
	return ok
}

// runUserspaceEventStream consumes session events from the helper's binary
// event stream, falling back to DrainSessionDeltas polling whenever the
// stream is unavailable or disconnected.
//
// Codex PR #6743 r7-F1b: this used to open with a ONE-SHOT probe —
// `if _, ok := d.dataplane().(userspaceEventStreamProvider); !ok` — and, on
// a miss, hand off permanently to a separate polling loop that had no
// wiring logic at all. An empty cell at that instant (the daemon has not
// armed the helper yet, or a bootstrap-arm failure cleared it) therefore
// LATCHED the daemon into pure polling: a corrected commit could publish a
// perfectly healthy provider afterwards and its callbacks were never
// installed, so every helper event sat in the callback-not-ready queue for
// the rest of the process's life. The per-tick drainer resolution (r7-F1)
// does not reach this one — the decision was already made, and on the
// standalone path the goroutine had already returned.
//
// eventStreamFallbackLoop is now the single loop for both roles: it
// re-resolves the provider, the stream and the drainer from the #2114 cell
// every tick, installs callbacks the first time it sees a stream (passing
// nil for `wired` means "nothing wired yet"), and polls at 100 ms while
// disconnected — which is exactly what the deleted polling loop did. So a
// backend published after entry is picked up on the next tick instead of
// being missed forever.
func (d *Daemon) runUserspaceEventStream(ctx context.Context) {
	if d.cluster == nil || d.getSessionSync() == nil {
		// Standalone: no session sync, so nothing to poll or drain — but
		// the helper's DATAPLANE events (RT_FLOW records into the event
		// buffer) still arrive through these callbacks, so they must be
		// installed, and they must STAY installed across a stream
		// replacement.
		//
		// #7017: this arm used to call wireUserspaceEventStreamCallbacks
		// and RETURN. That helper re-reads the #2114 cell every 500 ms
		// until a provider with a stream appears, so an empty cell at entry
		// was a retry rather than a latch — but it returns the moment it
		// installs, and the arm returned with it. The re-install on a
		// REPLACED stream instance (the `es != wired` block r6-F4 added)
		// lived only in eventStreamFallbackLoop, which this path never
		// runs. So on a standalone daemon, a commit-confirmed rollback that
		// closes the armed backend's stream followed by a corrected re-arm
		// that constructs a new one left the replacement with no callbacks:
		// its dataplane events accumulated in the callback-not-ready queue
		// instead of reaching the event buffer, and RT_FLOW records stopped
		// reaching `show log`, syslog and the flow exporter for the rest of
		// the process's life. Only a restart recovered.
		//
		// watchUserspaceEventStreamCallbacks keeps the same 500 ms cadence
		// and the same first-wire behaviour, but never returns: it applies
		// the fallback loop's `es != wired` re-install on every tick, which
		// is the asymmetry #7017 names.
		d.watchUserspaceEventStreamCallbacks(ctx)
		return
	}

	slog.Info("userspace: event stream consumer started, polling is primary until stream connects")

	// Monitor connection. When the stream is connected, events arrive via
	// callback and polling drops to 5s reconciliation. When disconnected,
	// polling resumes at 100ms.
	d.eventStreamFallbackLoop(ctx, nil)
}

// currentEventStreamProvider re-resolves the event-stream provider from the
// #2114 cell.
//
// Codex PR #6743 r6-F4: this loop used to CAPTURE the provider once, at
// Phase 5 (daemon_run.go), from the constructed-but-unarmed bootstrap
// backend — before any helper socket existed. If the bootstrap arm then
// failed and cleared the cell (daemon_run_naming.go), nothing cancelled
// this goroutine: it kept polling the STALE, disowned backend every 500ms
// for the daemon's lifetime, which is exactly the escape #2114 exists to
// close. Re-resolving per tick means an emptied cell yields no provider
// and a REPLACED backend yields the new one.
func (d *Daemon) currentEventStreamProvider() (userspaceEventStreamProvider, bool) {
	p, ok := d.dataplane().(userspaceEventStreamProvider)
	return p, ok
}

// currentSessionDeltaDrainer re-resolves the session-delta drainer from the
// #2114 cell. Every tick of the two polling loops must call this immediately
// before the drain, for the SAME reason currentEventStreamProvider exists.
//
// Codex PR #6743 r7-F1: r6-F4 made the provider and the stream per-tick but
// left the drainer captured once, at loop entry, in eventStreamFallbackLoop
// and in the (since removed, see runUserspaceEventStream) sibling polling
// loop. The loop is launched with commsCtx (daemon_ha_sync.go), which only
// stopClusterComms cancels — a dataplane disown does not. So after a
// commit-confirmed
// rollback + a failed corrected re-arm cleared the cell
// (daemon_run_naming.go), the provider correctly resolved to nothing, the
// stream reported disconnected, and the loop dropped to its FAST 100 ms
// branch — where the captured `hasDrainer` was still true and it kept
// calling DrainSessionDeltas on the torn-down, disowned backend (taking
// userspaceDeltaSyncMu each time) for the daemon's lifetime. That is the
// escape #2114 exists to close, at 10 Hz.
//
// The reverse arm matters just as much: a cell that is momentarily empty at
// loop entry used to latch hasDrainer=false (and, in the sibling polling
// loop, RETURN outright), so the reconciliation drain stayed dead for the
// goroutine's life even after a healthy backend was republished. Resolving
// per tick makes both directions self-correcting.
func (d *Daemon) currentSessionDeltaDrainer() (userspaceSessionDeltaDrainer, bool) {
	dr, ok := d.dataplane().(userspaceSessionDeltaDrainer)
	return dr, ok
}

// wireUserspaceEventStreamCallbacks waits for a stream to exist on the
// CURRENTLY published backend and installs the callbacks on it. It returns
// the stream it wired, or nil if ctx ended first.
func (d *Daemon) wireUserspaceEventStreamCallbacks(ctx context.Context) *dpuserspace.EventStream {
	// Wait for the event stream to become available (helper may not have started yet).
	for {
		if provider, ok := d.currentEventStreamProvider(); ok {
			if es := provider.EventStream(); es != nil {
				d.installEventStreamCallbacks(es)
				return es
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// watchUserspaceEventStreamCallbacks keeps the callbacks installed on
// WHATEVER stream instance the #2114 cell currently publishes, for as long as
// ctx lives. It is the standalone (no-cluster) counterpart of the
// eventStreamFallbackLoop re-install: same 500 ms cadence as
// wireUserspaceEventStreamCallbacks, same `es != wired` predicate as the
// clustered loop, minus the session-sync drain work there is nothing to do on
// this path.
//
// #7017: the clustered path was fixed for a REPLACED stream in #6743 r6-F4
// and this arm was never converted, so it wired once and returned. A
// commit-confirmed rollback tears the armed backend's stream down
// (pkg/dataplane/userspace/process.go) and the corrected re-arm constructs a
// NEW one; without this loop that replacement never got SetOnEvent /
// SetOnFullResync / the dataplane-event callback, and every helper event from
// that point sat in the callback-not-ready queue.
//
// Installing is idempotent per instance: the guard is instance IDENTITY, so a
// stream that has not been replaced is never re-wired and the callbacks are
// not reinstalled on every tick.
func (d *Daemon) watchUserspaceEventStreamCallbacks(ctx context.Context) {
	var wired *dpuserspace.EventStream
	for {
		var es *dpuserspace.EventStream
		if provider, ok := d.currentEventStreamProvider(); ok {
			es = provider.EventStream()
		}
		if es != nil && es != wired {
			d.installEventStreamCallbacks(es)
			if wired != nil {
				slog.Info("userspace: event stream replaced (rollback/re-arm), callbacks re-installed")
			}
			wired = es
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// installEventStreamCallbacks binds the daemon's handlers onto es.
//
// Split out for r6-F4's rewire: the commit-confirmed rollback CLOSES the
// armed backend's stream (pkg/dataplane/userspace/process.go) and a
// corrected re-arm constructs a NEW one. Before r6 the wiring ran once, at
// startup, on a goroutine that had already returned — so the replacement
// stream had no callbacks and its events accumulated in the
// callback-not-ready queue instead of reaching session sync. The fallback
// loop now re-installs whenever it observes a different stream instance.
func (d *Daemon) installEventStreamCallbacks(es *dpuserspace.EventStream) {
	// #19045: preserve the fallback fence when re-installing callbacks onto the
	// same *EventStream (day-2 cluster-comms restart), and reset it when a
	// brand-new *EventStream instance replaces the previous stream.
	d.bindUserspaceStreamFallbackFence(es)
	es.SetOnEvent(func(eventType uint8, seq uint64, delta dpuserspace.SessionDeltaInfo) bool {
		// #16627: stamp the wire sequence onto the delta so the queued
		// copy and any fallback copy share one identity; the connected
		// drain discards fallback copies at or below LastAppliedSequence.
		delta.StreamSeq = seq
		return d.handleEventStreamDelta(eventType, delta)
	})
	es.SetOnFullResync(func() bool {
		return d.handleEventStreamFullResync()
	})
	if d.eventReader != nil {
		es.SetOnRawDataplaneEvent(func(seq uint64, payload []byte) {
			if !d.eventReader.ProcessRawEvent(payload) {
				slog.Debug("userspace event stream: dropped undecodable dataplane event", "seq", seq)
			}
		})
	} else {
		es.SetOnDataplaneEvent(func(seq uint64, rec logging.EventRecord) {
			if d.eventBuf != nil {
				d.eventBuf.Add(rec)
			}
		})
	}
}

// userspaceWarnThrottle is a lock-free, monotonic warning dampener. The
// deadline keeps the monotonic component of time.Time; unlike UnixNano it
// remains ordered when the wall clock steps backwards. The pointer is only
// allocated for an emission attempt after the fast suppressed path.
type userspaceWarnThrottle struct {
	next       atomic.Pointer[time.Time]
	suppressed atomic.Uint64
}

func (t *userspaceWarnThrottle) shouldLog(now time.Time, interval time.Duration) (bool, uint64) {
	for {
		until := t.next.Load()
		if until != nil && now.Before(*until) {
			t.suppressed.Add(1)
			return false, 0
		}
		next := now.Add(interval)
		if t.next.CompareAndSwap(until, &next) {
			return true, t.suppressed.Swap(0)
		}
	}
}
func userspaceSessionEventName(eventType uint8) string {
	switch eventType {
	case dpuserspace.EventTypeSessionOpen:
		return "session-open"
	case dpuserspace.EventTypeSessionClose:
		return "session-close"
	case dpuserspace.EventTypeSessionUpdate:
		return "session-update"
	default:
		return "unknown"
	}
}

// userspaceDeltaPeerDownWarnInterval bounds the #9631 peer-down drop warning:
// the first drop warns, then at most once per interval, while the
// userspaceDeltaPeerDownDropped counter keeps advancing at delta rate.
const userspaceDeltaPeerDownWarnInterval = time.Minute

// userspaceDeltaDrainStatusWarnInterval bounds the #15217 status-apply
// drain warning: the fallback loop drains at 100ms while the stream is
// down, so an undampened warning would flood the log while the counter
// keeps advancing.
const userspaceDeltaDrainStatusWarnInterval = time.Minute

// UserspaceDeltaDrainStatusErrorCount is the #15217 observable: how many
// fallback drain responses carried deltas together with a helper
// status-apply error. The deltas were queued before the error propagated,
// so a non-zero count signals status divergence to investigate, not lost
// session deltas.
func (d *Daemon) UserspaceDeltaDrainStatusErrorCount() uint64 {
	return d.userspaceDeltaDrainStatusErrors.Load()
}

// UserspaceDeltaPeerDownDroppedCount is the #9631 observable: how many
// session-delta opens/updates were dropped while the HA sync peer was down.
// Non-zero means outage opens were shed instead of being ACK-withheld and
// storming the event stream on the 4096 cap. Reconnect reconciliation is
// expected to restore live state, but this counter alone does not prove that
// reconciliation completed. Closes are not counted here: they fall through
// to the queue path and journal for replay like the drain fallback's.
func (d *Daemon) UserspaceDeltaPeerDownDroppedCount() uint64 {
	return d.userspaceDeltaPeerDownDropped.Load()
}

// UserspaceFullResyncPeerDownDroppedCount is the #9631 observable for helper
// FullResync resyncs shed while the peer was down (wire barriers plus
// refusal-triggered resyncs); each shed barrier arms the owed-repayment
// export instead of wedging the pending queue head.
func (d *Daemon) UserspaceFullResyncPeerDownDroppedCount() uint64 {
	return d.userspaceFullResyncPeerDownDropped.Load()
}

// handleEventStreamDelta processes a single session event from the event
// stream. It returns true when the delta has been handled, including permanent
// non-owner no-op handling on HA backups. It returns false only for transient
// readiness gaps where EventStream should withhold ACK so the helper can replay.
func (d *Daemon) handleEventStreamDelta(eventType uint8, delta dpuserspace.SessionDeltaInfo) bool {
	ss := d.getSessionSync()
	if d.cluster == nil || ss == nil {
		slog.Debug("userspace delta: ignored (no cluster/sync)", "type", eventType)
		return true
	}
	if !d.cluster.IsLocalPrimaryAny() {
		slog.Debug("userspace delta: ignored (not primary for any RG)", "type", eventType)
		return true
	}
	// #9631: while the sync peer is down, deltas fall through the normal
	// conversion/queue path and report handled instead of answering
	// not-ready (which queues one pending frame per delta and storms the
	// event stream on the 4096 cap for the whole outage). The fall-through
	// preserves generation ordering: QueueSession stamps before its
	// disconnected send no-op, so a later close draws a fresh delete
	// generation (never gen-0 unconditional) and QueueDelete journals it
	// for replay. Reconnect reconciliation normally re-derives live state,
	// but this path alone does not prove that reconciliation completed.
	// Opens and updates are counted as shed (pre-filter frames); closes
	// journal and are not counted. The schema gate and sync filter keep running.
	peerDown := !ss.IsConnected()
	if peerDown {
		switch eventType {
		case dpuserspace.EventTypeSessionOpen, dpuserspace.EventTypeSessionUpdate:
			shedTotal := d.userspaceDeltaPeerDownDropped.Add(1)
			if emit, suppressed := d.userspaceDeltaPeerDownWarn.shouldLog(time.Now(), userspaceDeltaPeerDownWarnInterval); emit {
				slog.Warn("userspace delta: shedding opens/updates while sync peer down; reconnect reconciliation normally re-derives live state",
					"event", userspaceSessionEventName(eventType),
					"shed_total", shedTotal, "suppressed_since_last", suppressed)
			} else {
				slog.Debug("userspace delta: dropped (sync not connected)",
					"event", userspaceSessionEventName(eventType))
			}
		case dpuserspace.EventTypeSessionClose:
			slog.Debug("userspace delta: queueing close while sync peer down (journals for replay)",
				"event", userspaceSessionEventName(eventType))
		default:
			slog.Debug("userspace delta: ignored unknown event type while sync peer down",
				"event", userspaceSessionEventName(eventType))
		}
	}
	zoneIDs := d.cachedUserspaceZoneIDs()
	if zoneIDs == nil {
		if peerDown {
			// Nothing is convertible without config, but peer-down events must
			// still shed, never queue. This covers both the bounded boot window
			// and a rollback-to-nil publication; zoneIDs-nil while connected
			// remains a readiness gap below.
			return true
		}
		return false
	}

	// Map binary event type to the string event expected by
	// queueUserspaceSessionDeltasLocked.
	switch eventType {
	case dpuserspace.EventTypeSessionOpen, dpuserspace.EventTypeSessionUpdate:
		delta.Event = "open"
	case dpuserspace.EventTypeSessionClose:
		delta.Event = "close"
	}

	if d.userspaceDeltaBeforeLockForTest != nil {
		d.userspaceDeltaBeforeLockForTest()
	}
	// Hold userspaceDeltaSyncMu from the queue boundary until the queue call
	// completes. FullResync holds the same mutex over its snapshot and paced
	// queue, so a stream close cannot enqueue ahead of the repayment install.
	// Lock order for code nested under this boundary is
	// userspaceDeltaSyncMu > clusterCommsMu > manager.mu(R)/zoneRGMu(R) >
	// genSentMu > recvGenMu; queue helpers must not acquire a reverse edge.
	d.userspaceDeltaSyncMu.Lock()
	if d.userspaceDeltaAfterLockForTest != nil {
		d.userspaceDeltaAfterLockForTest()
	}
	queued := d.queueUserspaceSessionDeltasLocked(zoneIDs, []dpuserspace.SessionDeltaInfo{delta})
	if queued > 0 {
		d.recordStreamedDeltaFenceLocked(delta)
	}
	if d.userspaceDeltaAfterQueueForTest != nil {
		d.userspaceDeltaAfterQueueForTest()
	}
	d.userspaceDeltaSyncMu.Unlock()
	return true
}

// userspaceFullResyncWarnInterval bounds warnings for connected-state
// FullResync readiness gaps. Peer-down shedding has its own once-per-debt
// transition warning below.
const userspaceFullResyncWarnInterval = time.Minute

func (d *Daemon) warnUserspaceFullResyncGap(reason string) {
	if emit, suppressed := d.userspaceFullResyncWarn.shouldLog(time.Now(), userspaceFullResyncWarnInterval); emit {
		slog.Warn("userspace event stream: full resync not ready",
			"reason", reason, "suppressed_since_last", suppressed)
	}
}

// fullResyncAttempt runs the normal FullResync action and reports both the
// callback result and whether an export actually completed. A shed callback is
// handled=true (so the event stream advances) but exported=false; repayment
// must use the second result or it could clear debt after a demotion, config
// gap, or peer flap.
func (d *Daemon) fullResyncAttempt(countShed bool) (handled, exported bool) {
	ss := d.getSessionSync()
	if d.cluster == nil || ss == nil {
		slog.Debug("userspace event stream: full resync ignored (no cluster/sync)")
		return true, false
	}
	if !d.cluster.IsLocalPrimaryAny() {
		slog.Debug("userspace event stream: full resync ignored (not primary for any RG)")
		return true, false
	}
	if !ss.IsConnected() {
		// #9631: shed, don't wedge: a not-ready barrier head-blocks the
		// flush, so one mid-outage barrier re-arms the delta storm. The export
		// it asks for cannot deliver while disconnected; latch debt for
		// post-reconnect repayment instead.
		if countShed {
			shedTotal := d.userspaceFullResyncPeerDownDropped.Add(1)
			if d.userspaceFullResyncOwedWhileDown.CompareAndSwap(false, true) {
				slog.Warn("userspace event stream: shedding full resync while sync peer down; reconnect reconciliation will repay",
					"shed_total", shedTotal)
			}
		} else {
			// A repayment can observe a flap after claiming its debt. Keep the
			// debt armed; the next connected tick retries the export.
			d.userspaceFullResyncOwedWhileDown.Store(true)
		}
		slog.Debug("userspace event stream: full resync shed while sync peer down (owed for reconnect)",
			"shed_total", d.UserspaceFullResyncPeerDownDroppedCount())
		return true, false
	}
	exporter, ok := d.dataplane().(userspaceSessionExporter)
	if !ok {
		d.warnUserspaceFullResyncGap("userspace session exporter unavailable")
		return false, false
	}
	if d.store == nil {
		d.warnUserspaceFullResyncGap("active config store unavailable")
		return false, false
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		d.warnUserspaceFullResyncGap("active config unavailable")
		return false, false
	}
	rgIDs := d.primaryOwnerRGIDs(cfg)
	if len(rgIDs) == 0 {
		d.warnUserspaceFullResyncGap("no locally-primary redundancy groups")
		return false, false
	}
	// #9767: the event stream retries a withheld FullResync on every later frame
	// and every ACK tick. Inside the backoff after a failed attempt, decline
	// without re-running the export.
	if d.fullResyncHeldOff(time.Now()) {
		d.warnUserspaceFullResyncGap("retry backoff active")
		return false, false
	}
	// #9766: hold the fallback loop's drain and stream delta callback off the
	// whole export-and-queue transaction; see full_resync_transaction_9767.go.
	// Recheck and update backoff state under userspaceDeltaSyncMu so concurrent
	// callers (event-stream worker vs owed-resync repayment) cannot bypass a
	// freshly armed backoff or reorder holdOff/clear across unlock (#19401).
	d.userspaceDeltaSyncMu.Lock()
	if d.fullResyncHeldOff(time.Now()) {
		d.userspaceDeltaSyncMu.Unlock()
		d.warnUserspaceFullResyncGap("retry backoff active")
		return false, false
	}
	slog.Info("userspace event stream: full resync requested, triggering bulk export")
	_, err := d.exportUserspaceOwnerRGSessionsWithConfig(exporter, cfg, rgIDs)
	if err != nil {
		d.holdOffFullResync(time.Now())
	} else {
		d.clearFullResyncHoldOff()
	}
	d.userspaceDeltaSyncMu.Unlock()
	if err != nil {
		slog.Warn("userspace event stream: full resync export failed; the frame is not acknowledged",
			"err", err, "retry_after", fullResyncRetryBackoff)
		return false, false
	}
	return true, true
}

// handleEventStreamFullResync handles a FullResync frame from the helper.
// This means the helper's replay buffer was trimmed past our last ack; we need
// a one-shot bulk export to catch up.
func (d *Daemon) handleEventStreamFullResync() bool {
	handled, _ := d.fullResyncAttempt(true)
	return handled
}

// repayOwedFullResyncIfDue repays a FullResync shed during a peer-down outage
// (#9631) once the peer is back. It claims debt before attempting so a barrier
// shed during the export remains visible; it re-arms whenever no export
// completed, including the handled-but-not-exported demotion/config paths.
// Process restart abandons this in-memory latch; the cold-start bulk is an
// authoritative recovery window, but is broader than this paced incremental
// repayment and reconciles the receiver's stale set.
func (d *Daemon) repayOwedFullResyncIfDue() {
	if !d.userspaceFullResyncOwedWhileDown.Load() {
		return
	}
	ss := d.getSessionSync()
	if d.cluster == nil || ss == nil || !d.cluster.IsLocalPrimaryAny() || !ss.IsConnected() {
		return
	}
	if !d.userspaceFullResyncOwedWhileDown.CompareAndSwap(true, false) {
		return
	}
	_, exported := d.fullResyncAttempt(false)
	if exported {
		slog.Info("userspace event stream: repaid full resync owed from peer-down outage")
		return
	}
	// Keep the debt for a later connected tick. This covers both an ordinary
	// export failure and the handler's handled-but-not-exported demotion/config
	// path; clearing on handled alone loses the requested recovery.
	d.userspaceFullResyncOwedWhileDown.Store(true)
}

// eventStreamFallbackLoop monitors the event stream connection and falls back
// to polling via DrainSessionDeltas when the stream is disconnected.
// When the event stream is live, the 5s tick discards only the
// already-applied fallback copies and runs the other per-tick work
// (#16627); when disconnected, polling runs at 100ms to compensate.
// wired is the stream whose callbacks are already installed; a different
// instance observed on a later tick is re-wired in place (r6-F4).
func (d *Daemon) eventStreamFallbackLoop(ctx context.Context, wired *dpuserspace.EventStream) {
	if d.cluster == nil || d.getSessionSync() == nil {
		return
	}

	const (
		fastInterval      = 100 * time.Millisecond // event stream disconnected
		reconcileInterval = 5 * time.Second        // event stream connected
	)
	ticker := time.NewTicker(fastInterval)
	defer ticker.Stop()
	wasConnected := false

	defer d.eventStreamConnected.Store(false)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// r6-F4 / r7-F1: re-resolve the provider, the stream AND the
		// drainer each tick. The provider must come from the cell (a
		// captured one can be a backend the daemon disowned), a stream
		// instance that is not the one we wired is a post-rollback
		// replacement whose callbacks were never installed, and the
		// drainer resolves at each of its two use sites below (see
		// currentSessionDeltaDrainer — a captured one kept draining a
		// disowned backend at 10 Hz).
		var es *dpuserspace.EventStream
		if provider, ok := d.currentEventStreamProvider(); ok {
			es = provider.EventStream()
		}
		if es != nil && es != wired {
			d.installEventStreamCallbacks(es)
			wired = es
			slog.Info("userspace: event stream replaced (rollback/re-arm), callbacks re-installed")
		}
		connected := es != nil && es.IsConnected()

		// Track transitions and adjust cadence.
		if connected != wasConnected {
			wasConnected = connected
			d.eventStreamConnected.Store(connected)
			if connected {
				ticker.Reset(reconcileInterval)
				slog.Info("userspace: event stream connected, polling reduced to reconciliation (5s)")
			} else {
				ticker.Reset(fastInterval)
				slog.Info("userspace: event stream disconnected, polling resumed at 100ms")
			}
		}
		// #9631: repay a FullResync shed during a peer-down outage, if any.
		// Runs once per tick in both arms: repayment is gated on HA sync
		// connectivity, not helper-stream connectivity, so an HA reconnect
		// while the helper stream is down must still repay. No-op unless
		// the owed latch is set (one atomic load per tick).
		d.repayOwedFullResyncIfDue()

		// #9915 F-044: wire helper session capacity into sync guard sizing once
		// per tick (idempotent ratchet). Role/connectivity-independent: the
		// standby's receiver maps need sizing before any bulk lands. Zero or
		// absent status retains previous (unknown, never unbounded).
		if st, ok := d.userspaceDataplaneCachedStatus(); ok && st.MaxSessions > 0 {
			if ss := d.getSessionSync(); ss != nil {
				ss.SetGenGuardSessionCap(st.MaxSessions)
			}
		}

		if connected {
			// #16627: while the stream is live it is the authoritative
			// leg (docs/session-sync-architecture.md: steady state is the
			// stream; DrainSessionDeltas is the fallback "when the stream
			// is down"). The discard drain drops ONLY fallback copies at
			// or below the stream's applied watermark — queueing such a
			// copy re-stamps it with a fresh generation, so a partial
			// replay resurrects sessions the stream already closed and
			// transiently deletes live successors. Copies the stream
			// never carried (StreamSeq 0 or ahead of the watermark) are
			// queued, never discarded on mere connectedness. The drain
			// still clears any covered backlog so a later disconnect
			// falls back to fresh deltas only, records the helper's
			// delta-schema fingerprint on a valid status, and keeps
			// the other per-tick work above (owed FullResync repayment,
			// #9915 capacity wiring) running at the 5 s cadence.
			drainer, hasDrainer := d.currentSessionDeltaDrainer()
			if !hasDrainer {
				continue
			}
			ss := d.getSessionSync()
			if d.cluster == nil || ss == nil {
				return
			}
			if !d.cluster.IsLocalPrimaryAny() || !ss.IsConnected() {
				continue
			}
			cfg := d.store.ActiveConfig()
			if cfg == nil {
				continue
			}
			var appliedSeq uint64
			if es != nil {
				appliedSeq = es.LastAppliedSequence()
			}
			n, _ := d.discardUserspaceSessionDeltasLocked(drainer, cfg, appliedSeq)
			if n > 0 {
				slog.Debug("userspace: discarded already-streamed session deltas from fallback buffer", "count", n)
			}
			continue
		}

		// Stream disconnected — fall back to fast polling.
		drainer, hasDrainer := d.currentSessionDeltaDrainer()
		if !hasDrainer {
			continue
		}
		ss := d.getSessionSync()
		if d.cluster == nil || ss == nil {
			return
		}
		if !d.cluster.IsLocalPrimaryAny() || !ss.IsConnected() {
			continue
		}
		cfg := d.store.ActiveConfig()
		if cfg == nil {
			continue
		}
		_, _ = d.drainUserspaceSessionDeltasLocked(drainer, cfg)
	}
}

// userspaceDeltaSink receives the sessions one helper delta batch resolves to,
// after conversion and the sync-eligibility filter have both run.
//
// #6031: the incremental queue path and the cold-prime table-truth snapshot
// collector are two SINKS over ONE walk, deliberately. The standby must end up
// holding the same session set whichever path delivered it, and the bulk window
// DELETES every eligible session it omits — so a divergence between the two
// filters is always a bug, never a legitimate difference. Single-sourcing the
// walk makes that divergence unrepresentable instead of merely tested.
//
// #7188: the delete arms take the converted VALUE as well as the key. A
// dataplane.SessionKey is a 5-tuple, and protocol 47 carries no L4 ports, so
// two RFC 2890 GRE tunnels between one pair of outer endpoints have EQUAL keys
// and differ only in val.TunnelDiscriminator. A sink that dedupes or retracts
// on the key alone therefore merges them; the value is what tells them apart.
type userspaceDeltaSink interface {
	openV4(key dataplane.SessionKey, val dataplane.SessionValue)
	openV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6)
	deleteV4(key dataplane.SessionKey, val dataplane.SessionValue)
	deleteV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6)
}

// queueDeltaSink forwards each resolved session onto the incremental
// session-sync send queue — the historical behavior of
// queueUserspaceSessionDeltasLocked.
type queueDeltaSink struct{ ss *cluster.SessionSync }

func (q queueDeltaSink) openV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	q.ss.QueueSessionV4(key, val)
}

func (q queueDeltaSink) openV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	q.ss.QueueSessionV6(key, val)
}

// The cluster delete message carries the key and the #2170 delete generation
// only, so the #7188 discriminator on `val` has nowhere to ride here. The peer
// helper reconstructs a delete key with `Delete` intent and resolves an absent
// discriminator to the None class, so such a delete can only UNDER-match: a
// keyed-GRE synced session is retracted by its idle timeout rather than by an
// explicit delete. Under-matching is the safe direction — it never merges two
// identities — which is why the install arm fails closed and this one does not.
func (q queueDeltaSink) deleteV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	// #10512 P1: identity-carrying closes from a stated domain route
	// scoped when the peer decodes them — a bare close under a colliding
	// tuple would kill the survivor's peer row (fresh-drawn delete gens
	// out-rank every install, either arrival order). Flags-nonzero
	// implies learned (bits only land via a capability frame), so
	// Capable alone routes; every fallback preserves current behavior:
	// purge-marked (the marker has no scoped carrier), unstated domain
	// (0 never matches a stated row), missing id, or an incapable peer.
	if val.RTFlowSessionID != 0 && val.RoutingDomain != 0 &&
		!cluster.PurgeRetirementOnly(val.LogFlags) && q.ss.ScopedPolicyDeleteCapable() {
		q.ss.QueueDeleteScopedV4(val.RoutingDomain, key, val.RTFlowSessionID)
		return
	}
	// #9752: forward the purge-retirement marker the converter set from the
	// helper's close: the peer must retract exactly this key, not companions
	// the purge preserved.
	q.ss.QueueDeleteV4(key, cluster.PurgeRetirementOnly(val.LogFlags))
}

func (q queueDeltaSink) deleteV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	if val.RTFlowSessionID != 0 && val.RoutingDomain != 0 &&
		!cluster.PurgeRetirementOnly(val.LogFlags) && q.ss.ScopedPolicyDeleteCapable() {
		q.ss.QueueDeleteScopedV6(val.RoutingDomain, key, val.RTFlowSessionID)
		return
	}
	q.ss.QueueDeleteV6(key, cluster.PurgeRetirementOnly(val.LogFlags))
}

// pacedQueueDeltaSink is queueDeltaSink for the FullResync export. Each install
// waits for room in the send queue, and the sink counts the installs that did
// not reach it. A delete is queued as queueDeltaSink queues it: one that finds
// the queue full is journaled, and the next connected sweep flushes the journal
// (#3926), so it is not lost.
type pacedQueueDeltaSink struct {
	ss       *cluster.SessionSync
	wait     time.Duration
	installs int
	missed   int
	// #16515 streaming: the #7194 schema gate is evaluated once, on the
	// first streamed page; schemaWithheld aborts the window before any
	// install is queued.
	gateChecked    bool
	schemaWithheld bool
	// #19045: deltas that passed walkUserspaceSessionDeltas filtering AND
	// were actually enqueued into SessionSync. Recorded into
	// userspaceStreamFallbackFence only once the FullResync succeeds
	// (sink.missed == 0).
	admitted []streamFallbackFenceRecord
}

// installWait is the next install's wait: none once an install has timed out.
func (p *pacedQueueDeltaSink) installWait() time.Duration {
	if p.missed > 0 {
		return 0
	}
	return p.wait
}

func (p *pacedQueueDeltaSink) openV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	p.installs++
	if !p.ss.QueueSessionV4Paced(key, val, p.installWait()) {
		p.missed++
	}
}

func (p *pacedQueueDeltaSink) openV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	p.installs++
	if !p.ss.QueueSessionV6Paced(key, val, p.installWait()) {
		p.missed++
	}
}

func (p *pacedQueueDeltaSink) deleteV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	if val.RTFlowSessionID != 0 && val.RoutingDomain != 0 &&
		!cluster.PurgeRetirementOnly(val.LogFlags) && p.ss.ScopedPolicyDeleteCapable() {
		p.ss.QueueDeleteScopedV4(val.RoutingDomain, key, val.RTFlowSessionID)
		return
	}
	p.ss.QueueDeleteV4(key, cluster.PurgeRetirementOnly(val.LogFlags))
}

func (p *pacedQueueDeltaSink) deleteV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	if val.RTFlowSessionID != 0 && val.RoutingDomain != 0 &&
		!cluster.PurgeRetirementOnly(val.LogFlags) && p.ss.ScopedPolicyDeleteCapable() {
		p.ss.QueueDeleteScopedV6(val.RoutingDomain, key, val.RTFlowSessionID)
		return
	}
	p.ss.QueueDeleteV6(key, cluster.PurgeRetirementOnly(val.LogFlags))
}

// snapshotDeltaSink accumulates a point-in-time set of LIVE sessions for one
// authoritative bulk window (#6031). A close delta drained alongside the export
// retracts its key: the exported open and the close can both appear in one
// batch, and framing an already-closed session would resurrect it on the peer.
// Keys are accumulated in maps, so a repeated open is idempotent and window
// order is irrelevant (the receiver keys the window by session key).
//
// #7188: the map key is the session key PLUS the tunnel discriminator, not the
// session key alone. A dataplane.SessionKey is a 5-tuple and protocol 47 has no
// L4 ports, so two RFC 2890 GRE tunnels between one pair of outer endpoints
// produce EQUAL keys; deduping on the key alone silently dropped one of them
// from every cold-prime window, and the standby then held one session for two
// tunnels — the same collapse #7188 removes from the helper's own key. The
// emitted BulkSnapshot is a SLICE, so two entries with equal keys and different
// discriminators both ride the window and the peer helper folds each
// discriminator into the key it reconstructs.
type snapshotDeltaSink struct {
	v4 map[snapshotDedupKeyV4]dataplane.SessionValue
	v6 map[snapshotDedupKeyV6]dataplane.SessionValueV6
}

// snapshotDedupKeyV4 is the IDENTITY the cold-prime window dedupes on: the
// 5-tuple the peer's wire key carries plus the #7188 discriminator the peer
// folds into it. Comparable by construction (both members are comparable), so
// it is a valid map key.
type snapshotDedupKeyV4 struct {
	key           dataplane.SessionKey
	discriminator uint64
}

type snapshotDedupKeyV6 struct {
	key           dataplane.SessionKeyV6
	discriminator uint64
}

func newSnapshotDeltaSink() *snapshotDeltaSink {
	return &snapshotDeltaSink{
		v4: make(map[snapshotDedupKeyV4]dataplane.SessionValue),
		v6: make(map[snapshotDedupKeyV6]dataplane.SessionValueV6),
	}
}

func (c *snapshotDeltaSink) openV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	c.v4[snapshotDedupKeyV4{key: key, discriminator: val.TunnelDiscriminator}] = val
}

func (c *snapshotDeltaSink) openV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	c.v6[snapshotDedupKeyV6{key: key, discriminator: val.TunnelDiscriminator}] = val
}

func (c *snapshotDeltaSink) deleteV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	delete(c.v4, snapshotDedupKeyV4{key: key, discriminator: val.TunnelDiscriminator})
}

func (c *snapshotDeltaSink) deleteV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	delete(c.v6, snapshotDedupKeyV6{key: key, discriminator: val.TunnelDiscriminator})
}

func (c *snapshotDeltaSink) snapshot() cluster.BulkSnapshot {
	snap := cluster.BulkSnapshot{
		V4: make([]dataplane.SessionEntryV4, 0, len(c.v4)),
		V6: make([]dataplane.SessionEntryV6, 0, len(c.v6)),
	}
	for dedup, val := range c.v4 {
		snap.V4 = append(snap.V4, dataplane.SessionEntryV4{Key: dedup.key, Value: val})
	}
	for dedup, val := range c.v6 {
		snap.V6 = append(snap.V6, dataplane.SessionEntryV6{Key: dedup.key, Value: val})
	}
	return snap
}

// walkUserspaceSessionDeltas converts each helper delta, applies the
// sync-eligibility filter, and hands every admitted session to sink. It returns
// the number of sink calls made.
func (d *Daemon) walkUserspaceSessionDeltas(
	ss *cluster.SessionSync,
	zoneIDs map[string]uint32,
	deltas []dpuserspace.SessionDeltaInfo,
	sink userspaceDeltaSink,
) int {
	ps, _ := sink.(*pacedQueueDeltaSink)
	n := 0
	for _, delta := range deltas {
		switch strings.ToLower(delta.Event) {
		// #9412: "update" is a close-state update for a live session. It carries
		// the same record as an open and syncs the same way: the peer upserts it
		// with the new close class.
		case "open", "update":
			switch delta.AddrFamily {
			case dataplane.AFInet:
				key, val, ok := userspaceSessionFromDeltaV4(delta, zoneIDs)
				if !ok {
					if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
						src, dst := userspaceDeltaFlowStrings(delta)
						slog.Debug("userspace delta: V4 conversion failed", "src", src, "dst", dst, "disposition", delta.Disposition)
					}
					continue
				}
				if !d.shouldSyncUserspaceDelta(ss, delta, val.IngressZone) {
					continue
				}
				missedBefore := 0
				if ps != nil {
					missedBefore = ps.missed
				}
				sink.openV4(key, val)
				if ps != nil && ps.missed == missedBefore {
					ps.admitted = append(ps.admitted, streamFallbackFenceRecord{
						keyV4: streamFallbackFenceKeyV4{
							key:           key,
							domain:        normalizeFallbackFenceDomain(delta.RoutingDomain),
							discriminator: delta.TunnelDiscriminator,
						},
						sessionID: delta.RTFlowSessionID,
					})
				}
				// #16742: a peer-synced open queued for the peer is
				// also the promoted node's only open signal (no
				// SESSION_CREATE, #15126); register it for flow
				// export without a syslog CREATE.
				d.trackFlowOpenFromSync(delta)
				if slog.Default().Enabled(context.Background(), slog.LevelDebug) {
					src, dst := userspaceDeltaFlowStrings(delta)
					slog.Debug("userspace delta: admitted V4", "src", src, "dst", dst, "ownerRG", delta.OwnerRGID)
				}
				n++
				if delta.FabricRedirect && !delta.FabricIngress {
					if wireKey, wireVal, ok := userspaceForwardWireAliasV4(key, val); ok {
						sink.openV4(wireKey, wireVal)
						n++
					}
				}
			case dataplane.AFInet6:
				key, val, ok := userspaceSessionFromDeltaV6(delta, zoneIDs)
				if !ok || !d.shouldSyncUserspaceDelta(ss, delta, val.IngressZone) {
					continue
				}
				missedBefore := 0
				if ps != nil {
					missedBefore = ps.missed
				}
				sink.openV6(key, val)
				if ps != nil && ps.missed == missedBefore {
					ps.admitted = append(ps.admitted, streamFallbackFenceRecord{
						isV6: true,
						keyV6: streamFallbackFenceKeyV6{
							key:           key,
							domain:        normalizeFallbackFenceDomain(delta.RoutingDomain),
							discriminator: delta.TunnelDiscriminator,
						},
						sessionID: delta.RTFlowSessionID,
					})
				}
				d.trackFlowOpenFromSync(delta)
				n++
				if delta.FabricRedirect && !delta.FabricIngress {
					if wireKey, wireVal, ok := userspaceForwardWireAliasV6(key, val); ok {
						sink.openV6(wireKey, wireVal)
						n++
					}
				}
			}
		case "close":
			switch delta.AddrFamily {
			case dataplane.AFInet:
				key, val, ok := userspaceSessionFromDeltaV4(delta, zoneIDs)
				if ok && d.shouldSyncUserspaceDelta(ss, delta, val.IngressZone) {
					sink.deleteV4(key, val)
					if ps != nil {
						ps.admitted = append(ps.admitted, streamFallbackFenceRecord{
							keyV4: streamFallbackFenceKeyV4{
								key:           key,
								domain:        normalizeFallbackFenceDomain(delta.RoutingDomain),
								discriminator: delta.TunnelDiscriminator,
							},
							sessionID:      delta.RTFlowSessionID,
							closed:         true,
							domainUnstated: delta.RoutingDomain == 0,
						})
					}
					n++
					if delta.FabricRedirect && !delta.FabricIngress {
						wireKey := userspaceForwardWireKeyV4(key, val)
						if wireKey != key {
							sink.deleteV4(wireKey, val)
							n++
						}
					}
				}
			case dataplane.AFInet6:
				key, val, ok := userspaceSessionFromDeltaV6(delta, zoneIDs)
				if ok && d.shouldSyncUserspaceDelta(ss, delta, val.IngressZone) {
					sink.deleteV6(key, val)
					if ps != nil {
						ps.admitted = append(ps.admitted, streamFallbackFenceRecord{
							isV6: true,
							keyV6: streamFallbackFenceKeyV6{
								key:           key,
								domain:        normalizeFallbackFenceDomain(delta.RoutingDomain),
								discriminator: delta.TunnelDiscriminator,
							},
							sessionID:      delta.RTFlowSessionID,
							closed:         true,
							domainUnstated: delta.RoutingDomain == 0,
						})
					}
					n++
					if delta.FabricRedirect && !delta.FabricIngress {
						wireKey := userspaceForwardWireKeyV6(key, val)
						if wireKey != key {
							sink.deleteV6(wireKey, val)
							n++
						}
					}
				}
			}
		}
	}
	return n
}

// queueUserspaceSessionDeltasLocked queues an admitted delta batch while the
// caller holds userspaceDeltaSyncMu. Keeping the lock at this boundary makes
// every producer — event-stream callback, fallback drain, and FullResync —
// participate in one export/delta ordering domain.
func (d *Daemon) queueUserspaceSessionDeltasLocked(
	zoneIDs map[string]uint32,
	deltas []dpuserspace.SessionDeltaInfo,
) int {
	// Snapshot the live session-sync object once for the whole batch (#4958):
	// the per-delta filter and queue calls all operate on this pointer instead
	// of re-reading the shared field, so the hot path never locks per delta and
	// a concurrent stopClusterComms cannot nil the field mid-batch.
	ss := d.getSessionSync()
	if ss == nil {
		return 0
	}
	// #7194 fail-closed gate. The binary event stream and the JSON drain
	// fallback queue through here. The FullResync export queues through
	// queueUserspaceSessionDeltasComplete, which applies the same gate and
	// reports a withheld batch as a failure (#9767).
	if !d.userspaceDeltaSchemaAdmits(len(deltas)) {
		return 0
	}
	return d.walkUserspaceSessionDeltas(ss, zoneIDs, deltas, queueDeltaSink{ss: ss})
}

// drainUserspaceSessionDeltasWithConfig is the unlocked public-to-package
// helper retained for direct callers and tests. Production fallback callers
// use drainUserspaceSessionDeltasLocked so the RPC and every queue operation
// share userspaceDeltaSyncMu.
func (d *Daemon) drainUserspaceSessionDeltasWithConfig(
	drainer userspaceSessionDeltaDrainer,
	cfg *config.Config,
	maxBatches int,
) (int, error) {
	d.userspaceDeltaSyncMu.Lock()
	defer d.userspaceDeltaSyncMu.Unlock()
	return d.drainUserspaceSessionDeltasWithConfigLocked(drainer, cfg, maxBatches)
}

func (d *Daemon) drainUserspaceSessionDeltasWithConfigLocked(
	drainer userspaceSessionDeltaDrainer,
	cfg *config.Config,
	maxBatches int,
) (int, error) {
	if drainer == nil || cfg == nil || maxBatches <= 0 {
		return 0, nil
	}
	zoneIDs := buildZoneIDs(cfg)
	total := 0
	for batch := 0; batch < maxBatches; batch++ {
		deltas, status, err := drainer.DrainSessionDeltas(256)
		if err != nil {
			// #15217: a drain response can carry deltas together with an error:
			// Manager.DrainSessionDeltas already popped the batch from the helper
			// when applyHelperStatusLocked fails after the response arrived
			// (manager_status.go). Returning before queueing discards a batch that
			// will never be replayed incrementally — opens are recoverable via
			// LossResync, closes stay stale until peer GC. Record the status
			// fingerprint, queue what arrived, count/log the status error, and
			// only then propagate it. An empty batch keeps the bare error return.
			if len(deltas) == 0 {
				return total, err
			}
			d.recordUserspaceDeltaSchema(status.SessionDeltaSchemaFingerprint)
			filtered := d.userspaceStreamFallbackFence.filterDisconnectedFallback(deltas)
			total += d.queueUserspaceSessionDeltasLocked(zoneIDs, filtered)
			errTotal := d.userspaceDeltaDrainStatusErrors.Add(1)
			if emit, suppressed := d.userspaceDeltaDrainStatusWarn.shouldLog(time.Now(), userspaceDeltaDrainStatusWarnInterval); emit {
				slog.Warn("userspace: session-delta drain queued deltas despite helper status-apply error",
					"err", err, "deltas_in_batch", len(deltas), "queued_total", total,
					"error_total", errTotal, "suppressed_since_last", suppressed)
			}
			return total, err
		}
		// #7194: the drain already carries the helper's ProcessStatus; record
		// the advertised delta-schema fingerprint so the consumption gate can
		// see it. Also reached while the binary stream is UP, because the
		// fallback loop still reconciles over JSON every 5s.
		d.recordUserspaceDeltaSchema(status.SessionDeltaSchemaFingerprint)
		if len(deltas) == 0 {
			break
		}
		filtered := d.userspaceStreamFallbackFence.filterDisconnectedFallback(deltas)
		total += d.queueUserspaceSessionDeltasLocked(zoneIDs, filtered)
		if len(deltas) < 256 {
			break
		}
	}
	return total, nil
}
