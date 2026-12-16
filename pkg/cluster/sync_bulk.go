package cluster

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

// errBulkFencedForPeer marks a bulk refused by the #9752 install fence: the
// peer cannot take stamped installs, so no authoritative window may complete
// to it. Callers treat it as a quiet skip (the fence already counted and
// warned once), not a failure to retry hot — the latch re-arms on
// disconnect or capable discovery.
var errBulkFencedForPeer = errors.New("bulk sync refused: peer lacks install-table identity")

// errBulkFencedForIpsecPeer marks a bulk refused by the S9.4 IPsec
// discriminator fence (#17113): the peer has not advertised the S9.4
// IPsec tunnel discriminator capability, so no authoritative window
// carrying an IPsec-tagged session may complete to it. It is distinct
// from errBulkFencedForPeer so callers and operators can tell which
// capability is missing; errors.Is matches only this sentinel. Sweep
// callers treat either fence as a quiet skip (each fence already
// counted and warned once), so they check both.
var errBulkFencedForIpsecPeer = errors.New("bulk sync refused: peer lacks S9.4 IPsec tunnel discriminator capability")

// doBulkSync delivers the cold-start / survivor-fabric re-drive bulk session
// snapshot to the peer.
//
// #5085: the RECEIVER's authoritative stale-session reconcile
// (reconcileStaleSessions) runs against exactly the key set delimited by a
// BulkStart -> SessionV4/V6... -> BulkEnd window (bulkRecvV4/bulkRecvV6). It is
// therefore only correct when that window carries a COMPLETE, authoritative
// snapshot: a session merely absent from the window is treated as stale and
// DELETED. The window is built with LOSSLESS direct writes under writeMu (no
// lossy sendCh drops), so doBulkSync ALWAYS ends with one — BulkSyncSnapshot
// when a table-truth source is wired (#6031), BulkSync's store walk otherwise.
//
// BulkSyncOverride, if set, is a best-effort fast-population pre-step (the #418
// event-stream export). It is NO LONGER wired in production (see
// startClusterComms) and is retained only as a test/extension seam. Event-stream
// delivery is async and LOSSY (QueueSessionV4/V6 -> non-blocking sendCh, cap
// 4096): under load it drops session frames, and reconciling against that
// incomplete set would DELETE live peer-owned sessions merely dropped in transit.
// Historically the override path sent an EMPTY BulkStart/BulkEnd here
// (sendBulkMarkers), so the receiver recorded zero keys and skipped stale
// reconciliation entirely — a stale peer-owned session the standby held survived
// cold-prime (the #5085 bug). Whether or not an override runs, the trailing
// BulkSync() now guarantees the receiver always sees an authoritative window.
// #5272 is preserved: BulkSync sends a real BulkStart (sets the receiver's
// bulkInProgress), so only a genuine transfer — never a spurious no-transfer
// BulkEnd — reconciles.
//
// #6031: when BulkSnapshotSource is wired, the authoritative window is framed
// from the caller-supplied TABLE-TRUTH snapshot instead of BulkSync's walk of
// the `sessions`/`sessions_v6` BPF conntrack maps. Those maps are a best-effort
// DISPLAY mirror under the userspace dataplane — the Rust helper's transit
// forward install never publishes there — so the walk cannot see the transit
// sessions that dominate a forwarding node, and since #5085 the receiver
// DELETES every eligible session the window omits. Framing cold prime from the
// mirror therefore wipes the standby's live peer-owned transit sessions.
//
// The source failing is NOT a reason to fall back to the mirror: an incomplete
// authoritative window is destructive, whereas skipping this bulk only defers
// the reconcile and every caller re-arms its cold-prime / resync obligation.
func (s *SessionSync) doBulkSync() error {
	// #19115 (Codex finding 12 on design v3): hold bulkSendMu across the
	// whole bulk AND its result hook, so a caller waiting on the lock sees
	// this bulk's outcome. Before, the window released the lock in its own
	// defer and noteBulkResult ran after it, so a waiting retry could take
	// the lock, read the old deadline and export again at once.
	_, err := s.doBulkSyncAdmitted(nil)
	return err
}

// DoBulkSync runs the authoritative cold-prime / re-drive bulk window for
// callers outside pkg/cluster (#15686). It is doBulkSync under an exported
// name: when BulkSnapshotSource is wired the window is framed from table
// truth, otherwise from the backend session store, and a snapshot-source
// error fails closed with no window framed. Daemon prime-retry must use
// this entry rather than BulkSync, whose store walk alone would frame a
// mirror-sourced window on a userspace node even when a table-truth
// source is wired, and rather than any unframed event-stream export,
// which produces no BulkEnd, no BulkAck, and no cold-prime discharge.
func (s *SessionSync) DoBulkSync() error {
	return s.doBulkSync()
}

// doBulkSyncWithBulkSend runs the authoritative cold-start bulk. When
// bulkSendHeld is true, the caller owns bulkSendMu across this function; that
// scope is used by the survivor re-drive to close the clear-then-replace gap
// before a barrier can be admitted (#10387).
func (s *SessionSync) doBulkSyncWithBulkSend(bulkSendHeld bool) (retErr error) {
	defer func() { s.noteBulkResult(retErr) }()
	if s.BulkSyncOverride != nil {
		slog.Info("cluster sync: running bulk sync override (fast-population pre-step)")
		if err := s.BulkSyncOverride(); err != nil {
			slog.Warn("cluster sync: bulk sync override failed; authoritative BulkSync still runs", "err", err)
		}
	}
	if src := s.BulkSnapshotSource; src != nil {
		// #19115 (design v3 C): a bulk the window would refuse for a capability
		// fence is refused here, BEFORE the table-truth snapshot is read; that
		// read is the expensive part of the attempt. Same predicates as
		// bulkSyncWindow, and no latch is cleared here: the window's
		// revalidate-on-consume stays the authority.
		if err := s.bulkFenceNow(); err != nil {
			return err
		}
		// #10283: the table-truth snapshot is read before bulkSyncWindow can
		// write BulkStart. Hold queued incremental writes across BOTH operations
		// so a gap-opened session cannot land before the receive window and then
		// be deleted by BulkEnd's authoritative reconcile.
		// P1: acquire bulkSendMu BEFORE bulkStartMu. sendLoop takes only
		// bulkStartMu, so this order is cycle-free; a second concurrent bulk
		// then waits on bulkSendMu without holding bulkStartMu and parking
		// sendLoop under the in-window bulk's watermark wait.
		if !bulkSendHeld {
			s.bulkSendMu.Lock()
		}
		s.bulkStartMu.Lock()
		// #19449: capture the pre-snapshot queue-sequence and generation cuts
		// BEFORE reading the table-truth source. Any install already queued or
		// stamped before this point is superseded by the authoritative
		// snapshot (still-live rows are in snap; already-closed rows must not
		// enter BulkStart..BulkEnd). Post-cut gap opens (#10283) draw strictly
		// higher seq and gen and continue to be delivered inside the window.
		preSnapSeq, preSnapGen := s.capturePreBulkInstallCut()
		// #9508: capture the fence BEFORE the snapshot is read; only a snapshot
		// read after the capture holds every delta written before it.
		fence := s.captureBarrierFenceForBulk()
		s.bulkSnapshotGenMu.Lock()
		snap, err := src()
		if err != nil {
			s.bulkSnapshotGenMu.Unlock()
			s.bulkStartMu.Unlock()
			if !bulkSendHeld {
				s.bulkSendMu.Unlock()
			}
			// Fail closed — see the doc comment above.
			return fmt.Errorf("bulk sync table-truth snapshot: %w", err)
		}
		// #10284: serialize the complete source read with queue-time delete
		// generation draws. A close that races a row read waits for this
		// critical section, then draws strictly after every snapshot stamp.
		snap = s.stampBulkSnapshotLocked(snap)
		s.bulkSnapshotGenMu.Unlock()
		if hook := s.testAfterBulkSnapshot; hook != nil {
			hook()
		}
		walk := snapshotBulkWalk(snap)
		walk.fence = fence
		walk.holdBulkStart = true
		walk.holdBulkSend = true
		walk.bulkSendHeldByCaller = bulkSendHeld
		walk.supersededInstallSeq = preSnapSeq
		walk.supersededInstallGen = preSnapGen
		return s.bulkSyncWindow(walk)
	}
	if bulkSendHeld {
		if s.sessions == nil {
			return fmt.Errorf("session store not ready")
		}
		walk := s.storeBulkWalk()
		walk.holdBulkSend = true
		walk.bulkSendHeldByCaller = true
		return s.bulkSyncWindow(walk)
	}
	return s.BulkSync()
}

// BulkSnapshot is a caller-supplied, already-filtered set of locally-owned
// forward sessions for one authoritative bulk window (#6031). Its entries are
// framed verbatim — see SessionSync.BulkSnapshotSource for why the zone filter
// is deliberately NOT re-applied on top of the caller's owner-RG filter.
type BulkSnapshot struct {
	V4 []dataplane.SessionEntryV4
	V6 []dataplane.SessionEntryV6
	// OwnerRGIDs records the exact redundancy-group IDs this snapshot
	// authoritatively covers when HasOwnerRGClaim is true (#19346). An empty
	// slice with HasOwnerRGClaim=true explicitly declares the sender owns 0 RGs
	// (e.g., standby cold-priming primary, #6031), distinguishing it from a
	// snapshot produced without RG-ownership metadata.
	OwnerRGIDs      []int
	HasOwnerRGClaim bool
}

// BulkSync sends all locally-owned forward sessions to the peer inside a
// BulkStart -> sessions -> BulkEnd window, using lossless direct writes so the
// receiver reconciles stale peer-owned sessions against the true snapshot.
//
// The session set comes from the backend session store, filtered by
// ShouldSyncZone. Under the userspace dataplane that store is the BPF conntrack
// DISPLAY mirror and is NOT table truth (#6031) — prefer BulkSyncSnapshot,
// which doBulkSync selects automatically whenever BulkSnapshotSource is wired.
func (s *SessionSync) BulkSync() error {
	if s.sessions == nil {
		return fmt.Errorf("session store not ready")
	}
	return s.bulkSyncWindow(s.storeBulkWalk())
}

// BulkSyncSnapshot frames the caller-supplied table-truth snapshot inside the
// same lossless BulkStart -> sessions -> BulkEnd direct-write window BulkSync
// uses (#6031). It needs no backend session store: the snapshot IS the source.
func (s *SessionSync) BulkSyncSnapshot(snap BulkSnapshot) error {
	s.bulkSnapshotGenMu.Lock()
	snap = s.stampBulkSnapshotLocked(snap)
	s.bulkSnapshotGenMu.Unlock()
	return s.bulkSyncWindow(snapshotBulkWalk(snap))
}

// stampBulkSnapshotLocked requires bulkSnapshotGenMu. Copy the slices first
// so BulkSyncSnapshot does not mutate a caller-owned snapshot backing array.
func (s *SessionSync) stampBulkSnapshotLocked(snap BulkSnapshot) BulkSnapshot {
	if len(snap.V4) != 0 {
		snap.V4 = append([]dataplane.SessionEntryV4(nil), snap.V4...)
		for i := range snap.V4 {
			s.stampInstallGenV4(snap.V4[i].Key, &snap.V4[i].Value)
		}
	}
	if len(snap.V6) != 0 {
		snap.V6 = append([]dataplane.SessionEntryV6(nil), snap.V6...)
		for i := range snap.V6 {
			s.stampInstallGenV6(snap.V6[i].Key, &snap.V6[i].Value)
		}
	}
	return snap
}

// bulkWalk supplies the forward sessions one authoritative window frames. Each
// walk applies its own eligibility filter before yielding: the store walk drops
// reverse entries and zones this node does not own, while a caller-supplied
// snapshot is already filtered and is yielded verbatim.
type bulkWalk struct {
	forEachV4 func(func(dataplane.SessionKey, dataplane.SessionValue) bool) error
	forEachV6 func(func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error
	// source names the walk in the bulk-sync logs so an operator can tell a
	// table-truth window from a mirror-sourced one at a glance.
	source string
	// skipped counts entries the walk's own filter dropped, for the same logs.
	skipped int
	// fence is the #9508 barrier-fence capture this window may discharge
	// (epoch+1; 0 = none). It must be taken BEFORE the source is read: a caller
	// that read its snapshot first gets none unless it captured first, as
	// doBulkSync does. readsDuringWindow walks read after BulkStart, so the
	// window captures for them there.
	fence             uint64
	readsDuringWindow bool
	// holdBulkStart is true only for doBulkSync's table-truth source. The caller
	// has already locked bulkStartMu before reading the source; bulkSyncWindow
	// releases it immediately after the BulkStart write, or on any pre-marker
	// error. Direct BulkSync/BulkSyncSnapshot walks leave it false.
	holdBulkStart bool
	// holdBulkSend is paired with holdBulkStart for doBulkSync. The caller
	// acquires bulkSendMu first, then bulkStartMu, and bulkSyncWindow releases
	// bulkSendMu on every return. Direct walks acquire bulkSendMu in this
	// function.
	holdBulkSend bool
	// bulkSendHeldByCaller keeps bulkSyncWindow from releasing bulkSendMu when
	// a survivor re-drive owns it across pending-bulk abandonment and the full
	// replacement bulk (#10387).
	bulkSendHeldByCaller bool
	// queuedFrameWatermark and queuedFrameFailures are captured with
	// queuedFrameMu while BulkStart is written. They are only populated for
	// the held table-truth source; before BulkEnd that source waits for every
	// pre-marker queued frame to be delivered and aborts if one fails.
	queuedFrameWatermark uint64
	queuedFrameFailures  uint64
	// supersededInstallSeq and supersededInstallGen are the pre-snapshot cuts
	// captured under bulkStartMu before reading the session source (#19449).
	// Published onto SessionSync once BulkStart crosses the wire so sendLoop
	// drops superseded pre-snapshot session installs before writing them into
	// BulkStart..BulkEnd.
	supersededInstallSeq uint64
	supersededInstallGen uint64
	// stampsAuthoritative reports whether yielded values carry true stamps
	// (#9752 round 5 item 1). A table-truth snapshot does (helper deltas);
	// a store-mirror walk rebuilds sync-only fields as (0,0), so its
	// unstamped values are suspect when unannounced (see
	// suppressUnannouncedForPBRActivePeer) rather than genuine.
	stampsAuthoritative bool
	// stampedAtDecision means table-truth rows were assigned their install
	// generation when the snapshot was captured. Store-mirror rows are read
	// during the window and remain stamped at their per-row send decision.
	stampedAtDecision bool
	// hasOwnerRGClaim / ownerRGIDs / ownerRGGens carry the sender's
	// authoritative RG ownership claim for BulkStart (#19346).
	hasOwnerRGClaim      bool
	ownerRGIDs           []int
	ownerRGGens          map[int]uint64
	ownerRG0FromFallback bool
}

func (s *SessionSync) storeBulkWalk() *bulkWalk {
	w := &bulkWalk{source: "store-mirror", readsDuringWindow: true}
	w.forEachV4 = func(yield func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
		return s.sessions.ForEachV4(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
			if val.IsReverse != 0 {
				return true
			}
			if !s.ShouldSyncSessionV4(val) {
				w.skipped++
				return true
			}
			return yield(key, val)
		})
	}
	w.forEachV6 = func(yield func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
		return s.sessions.ForEachV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
			if val.IsReverse != 0 {
				return true
			}
			if !s.ShouldSyncSessionV6(val) {
				w.skipped++
				return true
			}
			return yield(key, val)
		})
	}
	return w
}

func snapshotBulkWalk(snap BulkSnapshot) *bulkWalk {
	w := &bulkWalk{
		source:              "table-truth",
		stampsAuthoritative: true,
		stampedAtDecision:   true,
		hasOwnerRGClaim:     snap.HasOwnerRGClaim,
		ownerRGIDs:          append([]int(nil), snap.OwnerRGIDs...),
	}
	w.forEachV4 = func(yield func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
		for _, e := range snap.V4 {
			if !yield(e.Key, e.Value) {
				return nil
			}
		}
		return nil
	}
	w.forEachV6 = func(yield func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
		for _, e := range snap.V6 {
			if !yield(e.Key, e.Value) {
				return nil
			}
		}
		return nil
	}
	return w
}

// bulkSyncWindow is the single lossless send core behind BulkSync and
// BulkSyncSnapshot: it owns the epoch, the BulkStart/BulkEnd markers, the
// snapshot-decision or per-row install-generation stamping, the record-then-send
// bulk-ack discipline (#3912), and the writeMu direct writes. Only the session
// SOURCE differs.
func (s *SessionSync) bulkSyncWindow(walk *bulkWalk) error {
	releaseBulkSend := walk.holdBulkSend
	if !releaseBulkSend {
		s.bulkSendMu.Lock()
		releaseBulkSend = true
	}
	defer func() {
		if releaseBulkSend && !walk.bulkSendHeldByCaller {
			s.bulkSendMu.Unlock()
		}
	}()
	releaseBulkStart := walk.holdBulkStart
	// Keep a deferred release for every pre-marker return (both table-truth
	// callers that entered holding bulkStartMu and readsDuringWindow walks that
	// acquire it around BulkStart below); the successful BulkStart path
	// releases explicitly immediately after advancing the stale-install cut.
	defer func() {
		if releaseBulkStart {
			s.bulkStartMu.Unlock()
		}
	}()
	// #9752 round 4: latched refusal — a previous window in this peer
	// incarnation already hit the install fence. Skip quietly (no walk, no
	// BulkStart): retrying every tick would burn full-table walks that all
	// abort at the first stamped session.
	if s.peerIncarnationState().bulkFencedForPeer.Load() {
		// #9752 round 5 item 4: revalidate on consume. A refuse→learn+
		// clear→store-true interleave could otherwise latch a capable peer
		// FOREVER (the caps-branch clear lands between the abort decision
		// and the latch store, and ordinary retries keep hitting the
		// stale latch). A peer that proves capable re-arms the bulk here.
		if s.InstallTableIdentityCapable() {
			s.peerIncarnationState().bulkFencedForPeer.Store(false)
		} else {
			return errBulkFencedForPeer
		}
	}
	// S9.4 has a distinct fence: install-table support does not imply that
	// an older peer can preserve IPsec if_id identity.
	if s.peerIncarnationState().bulkFencedForIpsecPeer.Load() {
		if s.peerCapabilitiesLearned() && s.IpsecTunnelDiscriminatorCapable() {
			s.peerIncarnationState().bulkFencedForIpsecPeer.Store(false)
		} else {
			return errBulkFencedForIpsecPeer
		}
	}

	conn := s.getActiveConn()
	if conn == nil {
		return fmt.Errorf("no peer connection")
	}
	// #9626: the cold-prime debt this bulk is sent to pay, taken when it STARTS.
	// An arm that lands after this point is a newer debt, and this bulk's ack
	// must not discharge it.
	owed := s.coldPrimeOwedGen()

	// Assign a monotonically increasing epoch to this bulk transfer.
	epoch := s.bulkSendNext.Add(1)
	var epochBuf [8]byte
	binary.LittleEndian.PutUint64(epochBuf[:], epoch)

	stats := s.Stats()
	slog.Info("cluster sync: bulk sync starting",
		"epoch", epoch,
		"source", walk.source,
		"local", connLocalAddrString(conn),
		"remote", connRemoteAddrString(conn),
		"sessions_sent", stats.SessionsSent,
		"sessions_received", stats.SessionsReceived,
		"sessions_installed", stats.SessionsInstalled,
		"queue_len", len(s.sendCh),
		"queue_cap", cap(s.sendCh))

	// Send bulk start marker with epoch, this node's boot incarnation (#5084),
	// and when RG ownership context is available, the exact set of RGs this
	// sender claims ownership of for this bulk window (#19346). Only
	// readsDuringWindow walks synthesize a live sender claim here; a caller-
	// supplied BulkSnapshot with HasOwnerRGClaim==false is framed without a
	// post-snapshot claim to avoid TOCTOU over-claiming. An old receiver reads
	// payload[:8] + payload[8:24] and ignores the tail (same #2170 discipline
	// as delete frames).
	if !walk.hasOwnerRGClaim && walk.readsDuringWindow {
		walk.ownerRGIDs, walk.ownerRGGens, walk.ownerRG0FromFallback, walk.hasOwnerRGClaim = s.senderOwnerRGClaim()
	}
	startPayload, err := appendBulkStartOwnerClaim(epochBuf[:], localBootIncarnation(), walk.ownerRGIDs, walk.hasOwnerRGClaim)
	if err != nil {
		return fmt.Errorf("encode bulk start owner claim: %w", err)
	}
	if !releaseBulkStart && walk.readsDuringWindow {
		// #19449: store-mirror walks read s.sessions AFTER BulkStart. Take
		// bulkStartMu around BulkStart (still under bulkSendMu — identical
		// lock order to doBulkSyncWithBulkSend) and capture the pre-BulkStart
		// cut so stale queued installs from before this walk cannot be written
		// by sendLoop inside BulkStart..BulkEnd.
		s.bulkStartMu.Lock()
		releaseBulkStart = true
		walk.supersededInstallSeq, walk.supersededInstallGen = s.capturePreBulkInstallCut()
	}
	if walk.holdBulkStart {
		// Producers take queuedFrameMu for the channel send and sequence
		// increment. Snapshot the accepted watermark while bulkStartMu is held;
		// queued frames accepted after this cut are necessarily written after
		// BulkStart because sendLoop still cannot take bulkStartMu. Do not hold
		// queuedFrameMu across network I/O.
		s.queuedFrameMu.Lock()
		walk.queuedFrameWatermark = s.queuedFrameSeq
		walk.queuedFrameFailures = s.queuedFrameFailures
		s.queuedFrameMu.Unlock()
	}
	s.writeMu.Lock()
	moved := s.noteStreamConnLocked(conn) // #9508
	if walk.readsDuringWindow {
		walk.fence = s.fence.epoch.Load() + 1
	}
	err = s.writeFrameLocked(conn, syncMsgBulkStart, startPayload, nil)
	s.writeMu.Unlock()
	if moved {
		s.onStreamMoved(false)
	}
	if err != nil {
		// #20128: BulkStart never crossed the wire, so the stale-install cut
		// was not published; only preserve retry debt if we are clearing a
		// previously pending bulk-ack epoch.
		s.pendingBulkAckMu.Lock()
		if s.pendingBulkAckEpoch.Load() != 0 {
			s.armBulkAckRetryOwedLocked(epoch)
		}
		s.clearPendingBulkAckLocked()
		s.pendingBulkAckMu.Unlock()
		s.disconnectConn(conn, "bulk start write failed", err)
		return err
	}
	if releaseBulkStart {
		// #19449: publish the pre-snapshot stale-install cut BEFORE unlocking
		// bulkStartMu, so sendLoop cannot write any superseded pre-snapshot
		// install after BulkStart.
		s.advanceSupersededInstallCut(walk.supersededInstallSeq, walk.supersededInstallGen)
		// BulkStart is now serialized ahead of every queued incremental. The
		// remainder of this authoritative window may interleave queued frames;
		// the receiver is in bulkInProgress and records them normally.
		s.bulkStartMu.Unlock()
		releaseBulkStart = false
	}
	if hook := s.testBeforeBulkRows; hook != nil {
		hook()
	}

	var count int
	slog.Info("cluster sync: bulk sync iterating v4", "epoch", epoch, "source", walk.source)
	// Send owned v4 forward sessions.
	fenced := false
	fencedByIpsec := false
	var writeErr error
	err = walk.forEachV4(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
		announced := s.installTableAnnouncedV4(key)
		if !walk.stampedAtDecision {
			s.stampInstallGenV4(key, &val)
		}
		// #9752 round 4: the bulk is its own transmission path — it must
		// judge the fence, not bypass it. A refusal ABORTS the window (no
		// BulkEnd): skipping would finish an incomplete authoritative
		// window as successful, and the receiver would reconcile against
		// it. Partial upserts already written are idempotent and safe.
		if s.suppressStampedInstallForIncapablePeer(val.InstallTableDomain, val.InstallTableCheck, "bulk_v4") {
			fenced = true
			return false
		}
		if s.suppressIpsecDiscriminatorInstallForIncapablePeer(val.TunnelDiscriminator, "bulk_v4") {
			fenced = true
			fencedByIpsec = true
			return false
		}
		// #9752 round 5 item 1: on a mirror-sourced walk, an unstamped
		// unannounced row is suspect (in-race delta, foreign row, or
		// post-cap) — same abort. Helper-truth snapshots carry real
		// stamps and never consult this.
		if !walk.stampsAuthoritative && val.InstallTableDomain == 0 && val.InstallTableCheck == 0 &&
			suppressUnannouncedForPBRActivePeer(s, announced, "bulk_v4") {
			fenced = true
			return false
		}
		msg := s.encodeSessionV4PayloadForPeer(key, val)
		s.writeMu.Lock()
		werr := s.writeFrameLocked(conn, syncMsgSessionV4, msg, nil)
		s.writeMu.Unlock()
		if werr != nil {
			writeErr = werr
			s.disconnectConn(conn, "bulk sync v4 session write failed", werr)
			slog.Warn("bulk sync v4 write error", "err", werr)
			return false
		}
		count++
		// Yield briefly every 64 sessions to let barrier/bulk ack
		// writers acquire writeMu. Go's mutex is not fair — a tight
		// lock/unlock loop can starve other goroutines waiting on
		// the same mutex.
		if count%64 == 0 {
			runtime.Gosched()
		}
		return true
	})
	if fenced {
		if fencedByIpsec {
			s.peerIncarnationState().bulkFencedForIpsecPeer.Store(true)
			s.abortPostBulkStartLocked(epoch)
			return fmt.Errorf("bulk sync v4: %w", errBulkFencedForIpsecPeer)
		}
		s.peerIncarnationState().bulkFencedForPeer.Store(true)
		s.abortPostBulkStartLocked(epoch)
		return fmt.Errorf("bulk sync v4: %w", errBulkFencedForPeer)
	}
	if writeErr != nil {
		s.abortPostBulkStartLocked(epoch)
		return fmt.Errorf("bulk sync v4 write: %w", writeErr)
	}
	if err != nil {
		s.abortPostBulkStartLocked(epoch)
		return fmt.Errorf("bulk sync v4 iterate: %w", err)
	}
	slog.Info("cluster sync: bulk sync iterated v4",
		"epoch", epoch,
		"source", walk.source,
		"sessions", count,
		"skipped", walk.skipped)

	// Send owned v6 forward sessions.
	slog.Info("cluster sync: bulk sync iterating v6", "epoch", epoch, "source", walk.source, "sessions", count, "skipped", walk.skipped)
	fenced = false
	fencedByIpsec = false
	writeErr = nil
	err = walk.forEachV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		announced := s.installTableAnnouncedV6(key)
		if !walk.stampedAtDecision {
			s.stampInstallGenV6(key, &val)
		}
		// #9752 round 4: v6 twin of the bulk fence above — refusal aborts.
		if s.suppressStampedInstallForIncapablePeer(val.InstallTableDomain, val.InstallTableCheck, "bulk_v6") {
			fenced = true
			return false
		}
		if s.suppressIpsecDiscriminatorInstallForIncapablePeer(val.TunnelDiscriminator, "bulk_v6") {
			fenced = true
			fencedByIpsec = true
			return false
		}
		// #9752 round 5 item 1: v6 twin of the unannounced rule above.
		if !walk.stampsAuthoritative && val.InstallTableDomain == 0 && val.InstallTableCheck == 0 &&
			suppressUnannouncedForPBRActivePeer(s, announced, "bulk_v6") {
			fenced = true
			return false
		}
		msg := s.encodeSessionV6PayloadForPeer(key, val)
		s.writeMu.Lock()
		werr := s.writeFrameLocked(conn, syncMsgSessionV6, msg, nil)
		s.writeMu.Unlock()
		if werr != nil {
			writeErr = werr
			s.disconnectConn(conn, "bulk sync v6 session write failed", werr)
			slog.Warn("bulk sync v6 write error", "err", werr)
			return false
		}
		count++
		if count%64 == 0 {
			runtime.Gosched()
		}
		return true
	})
	if fenced {
		if fencedByIpsec {
			s.peerIncarnationState().bulkFencedForIpsecPeer.Store(true)
			s.abortPostBulkStartLocked(epoch)
			return fmt.Errorf("bulk sync v6: %w", errBulkFencedForIpsecPeer)
		}
		s.peerIncarnationState().bulkFencedForPeer.Store(true)
		s.abortPostBulkStartLocked(epoch)
		return fmt.Errorf("bulk sync v6: %w", errBulkFencedForPeer)
	}
	if writeErr != nil {
		s.abortPostBulkStartLocked(epoch)
		return fmt.Errorf("bulk sync v6 write: %w", writeErr)
	}
	if err != nil {
		s.abortPostBulkStartLocked(epoch)
		return fmt.Errorf("bulk sync v6 iterate: %w", err)
	}
	slog.Info("cluster sync: bulk sync iterated v6",
		"epoch", epoch,
		"source", walk.source,
		"sessions", count,
		"skipped", walk.skipped)
	if walk.holdBulkStart && !s.waitQueuedFrameWatermark(walk.queuedFrameWatermark, walk.queuedFrameFailures) {
		// #20128 / #10283: stamp retry debt for this aborted epoch without
		// clobbering any prior pending ack epoch; handleBulkAck(E1) for an
		// older E1 < epoch will leave bulkAckRetryOwed armed.
		s.pendingBulkAckMu.Lock()
		s.armBulkAckRetryOwedLocked(epoch)
		s.pendingBulkAckMu.Unlock()
		s.wakeSyncSweep()
		return fmt.Errorf("bulk sync queued incremental watermark did not complete")
	}
	// #19346: for store-mirror walks read AFTER BulkStart, verify the sender
	// still owns every RG it claimed in BulkStart before writing BulkEnd. If an
	// RG demoted mid-walk, abort without BulkEnd so the receiver never prunes
	// against an incomplete walk.
	if walk.readsDuringWindow && walk.hasOwnerRGClaim {
		if err := s.verifySenderClaimedRGsStillOwned(walk.ownerRGIDs, walk.ownerRGGens, walk.ownerRG0FromFallback); err != nil {
			s.abortPostBulkStartLocked(epoch)
			return fmt.Errorf("bulk sync aborted before BulkEnd: %w", err)
		}
	}

	// Record the pending bulk-ack epoch BEFORE writing the BulkEnd marker
	// to the wire (record-then-send, mirroring the #2170/#2198 gen-guard
	// discipline). The peer's ack is processed on the read goroutine
	// (handleMessage, syncMsgBulkAck), which is independent of this send
	// goroutine. If we stored the pending epoch AFTER the write, a fast
	// peer could ack the BulkEnd and have the read goroutine process the
	// ack (seeing pendingBulkAckEpoch==0, so it drops it) before this
	// goroutine recorded the pending state. We would then latch a phantom
	// pending epoch that no future ack ever clears — permanently blocking
	// manual failover (#3912). Recording first guarantees the ack can only
	// ever observe the pending epoch already in place.
	// #9626: the debt stamp BEFORE the epoch, so an ack that observes the epoch
	// also observes the generation this bulk pays.
	// #20128: serialize with handleBulkAck under leaf pendingBulkAckMu.
	s.pendingBulkAckMu.Lock()
	s.pendingBulkOwed.Store(owed)
	s.pendingBulkAckEpoch.Store(epoch)
	s.fence.pendingBulk.Store(walk.fence) // #9508: AFTER the epoch; see barrierFence.pendingBulk
	// #18521 review: MONOTONIC. Every reader computes an age against
	// BulkAckPendingRetryAfter; a wall-clock stamp made a backward clock step
	// of D read as a younger ack (negative ages clamp to 0) and suppressed
	// retries and fence re-primes for D + 35s.
	s.pendingBulkAckSince.Store(s.nowMono())
	// This new pending bulk now carries the retry obligation for all epochs
	// up to epoch. Readiness remains blocked by its ack epoch rather than the
	// separate retry latch.
	if epoch >= s.bulkAckRetryOwedEpoch.Load() {
		s.bulkAckRetryOwed.Store(false)
	}
	s.pendingBulkAckMu.Unlock()

	// Send bulk end marker with matching epoch, plus this node's boot
	// incarnation (#9174 V013). The payload grows 8 -> 24 bytes as a
	// length-gated trailing extension, exactly as BulkStart's did in #5084 and
	// the delete frames' generations did in #2170: an old receiver reads
	// payload[:8] and ignores the tail, so a mixed-version pair keeps working
	// for the whole rolling upgrade. ADDING a field, never redefining one.
	//
	// Why BulkEnd needs it at all: the epoch counter restarts at zero when the
	// peer reboots, so an end marker buffered on a dead boot's socket can carry
	// the SAME epoch as the bulk its own replacement has just started. Matched
	// on epoch alone that frame completes the live transfer, and the standby
	// reconciles against a partly-received table and releases the VRRP sync
	// hold. A node that cannot read its own boot id appends nothing and gets
	// today's epoch-only matching (appendBootIncarnation's fail-open arm).
	endPayload := appendBootIncarnation(epochBuf[:], localBootIncarnation())
	slog.Info("cluster sync: bulk sync writing end marker", "epoch", epoch, "source", walk.source, "sessions", count, "skipped", walk.skipped)
	s.writeMu.Lock()
	err = s.writeFrameLocked(conn, syncMsgBulkEnd, endPayload, nil)
	s.writeMu.Unlock()
	if err != nil {
		s.abortPostBulkStartLocked(epoch)
		s.disconnectConn(conn, "bulk end write failed", err)
		return err
	}
	s.stats.BulkSyncs.Add(1)

	slog.Info("cluster sync: bulk sync complete", "source", walk.source, "sessions", count, "skipped", walk.skipped, "epoch", epoch)
	return nil
}

// waitQueuedFrameWatermark waits until every frame accepted before BulkStart
// has been delivered by sendLoop. A cancellation/failure is terminal for the
// cut: the caller must abort before BulkEnd, because reconciling without that
// frame would turn a transient send failure into a destructive stale delete.
func (s *SessionSync) waitQueuedFrameWatermark(target, failures uint64) bool {
	return s.waitQueuedFrameWatermarkFor(target, failures, syncWriteDeadline)
}

func (s *SessionSync) waitQueuedFrameWatermarkFor(target, failures uint64, timeout time.Duration) bool {
	if target == 0 {
		return true
	}
	deadline := time.Now().Add(timeout)
	for {
		s.queuedFrameMu.Lock()
		resolved := s.queuedFrameResolved
		failed := s.queuedFrameFailures
		s.queuedFrameMu.Unlock()
		if failed != failures || resolved >= target {
			return failed == failures && resolved >= target
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// waitQueuedFrameWriteStartedFor waits until sendLoop owns bulkStartMu and
// writeMu for the accepted frame. The barrier caller keeps bulkSendMu until
// this point, so a replacement bulk cannot acquire bulkStartMu and write its
// BulkStart ahead of the marker; the peer acknowledgement wait remains
// outside the lock.
func (s *SessionSync) waitQueuedFrameWriteStartedFor(target uint64, timeout time.Duration) bool {
	if target == 0 {
		return true
	}
	deadline := time.Now().Add(timeout)
	for {
		s.queuedFrameMu.Lock()
		started := s.queuedFrameStarted
		s.queuedFrameMu.Unlock()
		if started >= target {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// PendingBulkAck reports the latest outbound bulk epoch that is still awaiting
// peer acknowledgement, if any.
func (s *SessionSync) PendingBulkAck() (epoch uint64, age time.Duration, ok bool) {
	epoch = s.pendingBulkAckEpoch.Load()
	if epoch == 0 {
		return 0, 0, false
	}
	since := s.pendingBulkAckSince.Load()
	if since == 0 {
		return epoch, 0, true
	}
	age = time.Duration(s.nowMono() - since)
	if age < 0 {
		age = 0
	}
	return epoch, age, true
}

// BulkAckPendingRetryAfter is how long an outbound bulk may await its BulkAck
// before a retry treats it as lost (#9626). The daemon's bulk-prime retry loop
// (startSessionSyncPrimeRetry) and the sweep's owed cold-prime re-drive both
// wait this long, so there is one number for "the ack is late".
const BulkAckPendingRetryAfter = 35 * time.Second

// clearPendingBulkAck forgets the pending outbound bulk: its epoch, its start
// time, and the cold-prime generation it was sent to pay (#9626). Every path
// that abandons a pending bulk goes through this helper, so a stale stamp
// cannot survive to discharge a later debt.
//
// Survivor clear-plus-replace is serialized by bulkSendMu at its caller. The
// disconnect and BulkAck paths may call this while holding s.mu or from a read
// loop, so this helper intentionally remains lock-free.
func (s *SessionSync) clearPendingBulkAck() {
	s.pendingBulkAckMu.Lock()
	s.clearPendingBulkAckLocked()
	s.pendingBulkAckMu.Unlock()
}

func (s *SessionSync) clearPendingBulkAckLocked() {
	s.pendingBulkAckEpoch.Store(0)
	s.pendingBulkAckSince.Store(0)
	s.pendingBulkOwed.Store(0)
}

func (s *SessionSync) armBulkAckRetryOwedLocked(epoch uint64) {
	if epoch > s.bulkAckRetryOwedEpoch.Load() {
		s.bulkAckRetryOwedEpoch.Store(epoch)
	}
	s.bulkAckRetryOwed.Store(true)
}

// abortPostBulkStartLocked records retry debt for aborted epoch after
// BulkStart crossed the wire (and after advanceSupersededInstallCut may have
// discarded pre-snapshot queued installs) without completing BulkEnd (#20128).
// Serialized under leaf pendingBulkAckMu so a concurrent BulkAck(E1) for an
// older epoch E1 < epoch can never wipe this retry debt.
func (s *SessionSync) abortPostBulkStartLocked(epoch uint64) {
	s.pendingBulkAckMu.Lock()
	s.armBulkAckRetryOwedLocked(epoch)
	s.clearPendingBulkAckLocked()
	s.pendingBulkAckMu.Unlock()
	s.wakeSyncSweep()
}

// armColdPrimeLocked records a cold-prime obligation under a NEW generation
// (#9626). Callers hold s.mu.
//
// Publication order is need-then-generation: needColdPrime is stored before
// coldPrimeGen is bumped, so a lock-free need-first reader (notably
// coldPrimeOwedGenAtomic) can never observe the new generation with
// need==false and mistake a freshly armed debt for no debt. need==false
// therefore implies pre-arm; a need==true read with a stale generation is
// already covered by the predicate's generation re-read plus the barrier
// admission's outer snapshot checks, which retry or refuse on change.
func (s *SessionSync) armColdPrimeLocked() {
	if !s.needColdPrime.Load() {
		s.coldPrimeOwedSince.Store(time.Now().UnixNano())
		s.lastBulkFailure.Store(nil)
		s.coldPrimeLongOwedWarned.Store(false)
	}
	s.needColdPrime.Store(true)
	s.coldPrimeGen.Add(1)
	// #19115: a new debt generation is due coldPrimeFirstRetryDelay from now,
	// whatever an earlier one's failures backed off to; wake the sweep so its
	// timer is lowered to it. Both are leaf operations, safe under s.mu.
	s.bulkRetryArmNewDebt()
	s.wakeSyncSweep()
}

// bulkFailure is the most recent doBulkSync failure (#18752), for display.
type bulkFailure struct {
	err string
	at  time.Time
}

// noteBulkResult records failed bulks for the cold-prime debt display (the
// demotion barrier's refusal, `show chassis cluster information`, and the
// latched long-owed Warn). It also records debt-free bulk failures; arming a
// new debt episode clears those so the display cannot inherit stale history.
// A success leaves the last failure in place while debt is owed: only the
// peer's ack discharges the debt and clears its failure.
func (s *SessionSync) noteBulkResult(err error) {
	if hook := s.testBeforeBulkResult; hook != nil {
		hook(err)
	}
	if err != nil {
		s.lastBulkFailure.Store(&bulkFailure{err: err.Error(), at: time.Now()})
	}
	// #19115: every authoritative bulk ends here, under bulkSendMu
	// (doBulkSyncAdmitted). Apply it to the retry backoff, then wake the
	// sweep for EVERY outcome: a failure makes the debt due at its
	// backed-off deadline, and a success of an OLDER debt generation leaves a
	// newer one owed without pending (#9626 interleaving), which no arm will
	// announce again. err == nil means the window wrote BulkEnd: a send that
	// succeeded, not merely a published pending ack.
	s.noteBulkRetryResult(err)
	s.wakeSyncSweep()
}

// coldPrimeOwedGen is the generation of the outstanding cold-prime debt, or 0
// when none is owed. It is read under s.mu, so it is consistent with the arms.
func (s *SessionSync) coldPrimeOwedGen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.needColdPrime.Load() {
		return 0
	}
	return s.coldPrimeGen.Load()
}

// coldPrimeOwedGenAtomic is the barrier predicate's lock-free debt snapshot.
// It avoids taking s.mu while bulkSendMu is held so the gate sample cannot
// block behind disconnect bookkeeping. The later marker write still takes s.mu
// through getActiveConn, in the consistent bulkSendMu -> s.mu order.
func (s *SessionSync) coldPrimeOwedGenAtomic() uint64 {
	if !s.needColdPrime.Load() {
		return 0
	}
	return s.coldPrimeGen.Load()
}

// dischargeColdPrime clears the cold-prime obligation on the peer's
// acknowledgement of a bulk that was sent to pay generation stamp (#9626). It
// does nothing when that bulk paid no debt (stamp 0), or when a newer arm has
// happened since the bulk started: that debt belongs to a later bulk's ack.
func (s *SessionSync) dischargeColdPrime(stamp uint64) {
	if stamp == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.coldPrimeGen.Load() == stamp {
		s.needColdPrime.Store(false)
		s.coldPrimeOwedSince.Store(0)
		s.lastBulkFailure.Store(nil)
		s.bulkRetryReset() // #19115
	}
}

// coldPrimeAckAwaited reports whether the owed cold prime has already been sent
// and its ack may still be on the way (#9626): the pending bulk was stamped
// with the CURRENT debt and is younger than BulkAckPendingRetryAfter. The
// sweep's owed re-drive skips while it holds, instead of re-bulking the peer
// every tick while a healthy ack is in flight.
func (s *SessionSync) coldPrimeAckAwaited() bool {
	stamp := s.pendingBulkOwed.Load()
	if stamp == 0 || stamp != s.coldPrimeOwedGen() {
		return false
	}
	_, age, ok := s.PendingBulkAck()
	return ok && age < BulkAckPendingRetryAfter
}

// forcedBulkRetryDue reports when a forced-resync bulk (#5450), or another
// unacknowledged authoritative bulk not carrying cold-prime debt, has passed
// the ack retry bound. Cold-prime debt uses coldPrimeAckAwaited instead.
func (s *SessionSync) forcedBulkRetryDue() bool {
	if s.forceResync.Load() || s.needColdPrime.Load() ||
		s.pendingBulkOwed.Load() != 0 {
		return false
	}
	_, age, ok := s.PendingBulkAck()
	return ok && age >= BulkAckPendingRetryAfter
}

// coldPrimeOwedWithoutPendingBulk reports whether a cold-prime debt is
// outstanding with no bulk in flight to pay it (#10387): needColdPrime is
// armed for the current generation but no pending outbound bulk carries that
// generation's stamp (pendingBulkOwed, #9626).
//
// A pending bulk stamped for the current debt preserves the ordered-barrier
// contract — the barrier queues behind the bulk's frames, so its ack proves
// the peer processed them — and is deliberately NOT gated here, even when
// the ack is older than BulkAckPendingRetryAfter (a late ack is the sweep's
// re-drive decision, not the barrier's). Only the absence of any qualifying
// bulk — never queued (bulk-source failure) or already abandoned — requires
// the drain caller to refuse until a prime is queued: without it the ack
// proves nothing about the peer's table and the drain proceeds during
// retry-wait with no prime ever demanded.
//
// It consults the generation-safe debt, never the sticky outboundBulkAcked,
// which an older peer incarnation may have earned. The generation is read
// again after the pending state so an arm racing the read cannot make an
// old bulk look like it pays a newer debt; repeated churn fails closed.
func (s *SessionSync) coldPrimeOwedWithoutPendingBulk() bool {
	const maxGenerationChecks = 3
	for range maxGenerationChecks {
		owed := s.coldPrimeOwedGenAtomic()
		if owed == 0 {
			return false
		}
		pendingOwed := s.pendingBulkOwed.Load()
		_, _, pending := s.PendingBulkAck()
		if hook := s.testAfterColdPrimePendingRead; hook != nil {
			hook()
		}
		if current := s.coldPrimeOwedGenAtomic(); current != owed {
			continue
		}
		return pendingOwed != owed || !pending
	}
	// A peer-incarnation transition is in flight. Refuse the drain rather
	// than admit a barrier on a state whose debt could not be sampled stably.
	return true
}

// ColdPrimeDebtDetail (#18752) describes the outstanding cold-prime debt for
// the demotion barrier's refusal: how long it has been owed, that it clears
// only when a bulk re-drive is acked, and the last bulk failure that kept it
// unpaid. It is "" when no debt is owed. Display only: it never changes what
// the barrier admits.
func (s *SessionSync) ColdPrimeDebtDetail() string {
	if !s.needColdPrime.Load() {
		return ""
	}
	owed := "unknown"
	if since := s.coldPrimeOwedSince.Load(); since != 0 {
		owed = time.Since(time.Unix(0, since)).Round(time.Second).String()
	}
	last := "none recorded"
	if f := s.lastBulkFailure.Load(); f != nil {
		last = fmt.Sprintf("%s (%s ago)", f.err, time.Since(f.at).Round(time.Second))
	}
	return fmt.Sprintf("owed for %s; it clears when a bulk re-drive (1 s after a failure, then 2 s and 4 s; if it keeps failing, 8 s, 16 s, then every 30 s) is acked by the peer; last bulk error: %s",
		owed, last)
}

// coldPrimeLongOwedAfter is when an unpaid cold prime earns its one latched
// Warn (#18752). 60 s is the helper's owner-RG export-window idle expiry
// (EXPORT_WINDOW_IDLE_EXPIRY_NS): the longest stall a single abandoned window
// could cause even on a helper without the abandon verb. It is also about eight
// re-drives at the sweep's cadence, so a debt still owed past it is failing
// for a reason that is not going away by itself, while every failback and
// ISSU drain of this node's RGs is being refused.
const coldPrimeLongOwedAfter = 60 * time.Second

// ColdPrimeDebtStatus (#18752) reports whether the demotion barrier is
// currently refusing for an unpaid cold prime (owed with no qualifying bulk
// in flight) and the ColdPrimeDebtDetail text that explains it. Display only.
func (s *SessionSync) ColdPrimeDebtStatus() (owedWithoutBulk bool, detail string) {
	if !s.coldPrimeOwedWithoutPendingBulk() {
		return false, ""
	}
	return true, s.ColdPrimeDebtDetail()
}

// maybeWarnLongOwedColdPrime logs ONE Warn per debt episode once the debt has
// been owed with no bulk pending for coldPrimeLongOwedAfter. The sweep calls it
// every tick; the latch resets when a new episode is armed (armColdPrimeLocked
// with no debt owed), which is the only way a discharged debt comes back.
func (s *SessionSync) maybeWarnLongOwedColdPrime(now time.Time) bool {
	since := s.coldPrimeOwedSince.Load()
	if since == 0 || now.Sub(time.Unix(0, since)) < coldPrimeLongOwedAfter {
		return false
	}
	owed, detail := s.ColdPrimeDebtStatus()
	if !owed || !s.coldPrimeLongOwedWarned.CompareAndSwap(false, true) {
		return false
	}
	slog.Warn("cluster sync: cold prime owed to peer past the long-owed threshold with no bulk pending; demotion of this node's primary RGs (manual failover/failback and ISSU drain via ForceSecondary) is refused until a re-driven bulk is acked (#18752)",
		"threshold", coldPrimeLongOwedAfter, "debt", detail)
	return true
}

// ColdPrimeOwedWithoutPendingBulk reports whether userspace demotion would
// otherwise admit a vacuous barrier. Callers should perform this readiness
// precheck before the demotion-specific barrier path; that path repeats the
// predicate under bulkSendMu to close the admission race.
func (s *SessionSync) ColdPrimeOwedWithoutPendingBulk() bool {
	return s.coldPrimeOwedWithoutPendingBulk()
}

// TransferReadiness snapshots the sync state that makes manual failover
// timing-sensitive: an unacked outbound bulk, an in-progress inbound bulk, or
// (#5563) a config-stale standby that has received a newer config generation
// from the peer than it has successfully applied.
func (s *SessionSync) TransferReadiness() TransferReadinessSnapshot {
	snap := TransferReadinessSnapshot{
		Connected:        s.stats.Connected.Load(),
		BulkAckRetryOwed: s.bulkAckRetryOwed.Load(),
	}
	if epoch, age, ok := s.PendingBulkAck(); ok {
		snap.PendingBulkAckEpoch = epoch
		snap.PendingBulkAckAge = age
	}
	s.bulkMu.Lock()
	// #16039 fold: an aborted window leaves bulkIncomplete debt; report
	// it as an in-progress bulk until a later bulk reconciles, so the
	// abort cannot clear the manual-failover blocker.
	snap.BulkReceiveInProgress = s.bulkInProgress || s.bulkIncomplete
	snap.BulkIncomplete = s.bulkIncomplete
	snap.BulkReceiveEpoch = s.bulkRecvEpoch
	snap.BulkReceiveSessions = len(s.bulkRecvV4) + len(s.bulkRecvV6)
	s.bulkMu.Unlock()
	// #5563: config-sync generations for the planned-failover staleness gate.
	// PeerConfigGen is the highest generation received from the peer (its
	// current committed config as observed here); AppliedConfigGen is the
	// highest generation successfully applied. A receiver behind the primary
	// (PeerConfigGen > AppliedConfigGen) is refused promotion.
	snap.PeerConfigGen = s.lastRecvConfigGen.Load()
	snap.AppliedConfigGen = s.lastAppliedConfigGen.Load()
	// #18610: refusals made as the RG0 config authority, and whether this node
	// still is that authority.
	snap.RejectedAsAuthorityConfigGen = s.rejectedAsAuthorityConfigGen.Load()
	snap.LocalConfigAuthority = s.localConfigAuthority()
	return snap
}

func (s *SessionSync) sendBarrierAck(conn net.Conn, seq uint64) {
	if conn == nil {
		return
	}
	// Write barrier ack directly under writeMu. If the send loop is
	// blocked behind bulk/session writes, routing the ack through sendCh
	// would delay the response behind traffic that doesn't need FIFO
	// ordering with the ack itself.
	var payload [24]byte
	binary.LittleEndian.PutUint64(payload[:], seq)
	stats := s.Stats()
	binary.LittleEndian.PutUint64(payload[8:16], stats.SessionsReceived)
	binary.LittleEndian.PutUint64(payload[16:24], stats.SessionsInstalled)
	s.writeMu.Lock()
	err := s.writeFrameLocked(conn, syncMsgBarrierAck, payload[:], nil)
	s.writeMu.Unlock()
	if err != nil {
		s.stats.Errors.Add(1)
		slog.Warn("cluster sync: barrier ack write failed", "seq", seq, "err", err)
		s.disconnectIfWriteDesynced(conn, "barrier ack write failed", err)
		return
	}
	slog.Info("cluster sync: barrier ack sent",
		"seq", seq,
		"sessions_received", stats.SessionsReceived,
		"sessions_installed", stats.SessionsInstalled)
}

// barrierWaiter is one pending WaitForPeerBarrier.
//
// #9822: `fenced` records that the waiter was released by the stream-move sweep
// rather than by an ack, so a woken barrier is TOLD why it woke instead of
// inferring it from the fence epoch. The inference had a window. Every caller of
// noteStreamConnLocked bumps the epoch under writeMu, RELEASES writeMu, and only
// then calls onStreamMoved, so the sweep can land arbitrarily late; a barrier
// that starts in that gap — admissible because an acked re-prime discharged the
// fence — captures the ALREADY-BUMPED epoch, sees no change at wake-up, and
// reported "session sync disconnected during barrier wait" for a connection that
// never went away. The caller's remedy for a fenced barrier is to re-prime and
// retry, and its remedy for a disconnect is not, so the misreport is not
// cosmetic.
type barrierWaiter struct {
	ch chan struct{}
	// fenced is written under barrierWaitMu before ch is closed, and read under
	// it after the wake, so the reason cannot race the wake-up.
	fenced bool
}

func (s *SessionSync) completeBarrierWait(seq uint64) bool {
	s.barrierWaitMu.Lock()
	waiter := s.barrierWaiters[seq]
	delete(s.barrierWaiters, seq)
	s.barrierWaitMu.Unlock()
	if waiter == nil {
		return false
	}
	close(waiter.ch)
	return true
}

func (s *SessionSync) sendBulkAck(conn net.Conn, epoch uint64) {
	if conn == nil {
		slog.Debug("cluster sync: skipping bulk ack on nil connection", "epoch", epoch)
		return
	}
	// Write bulk ack directly under writeMu — same rationale as
	// sendBarrierAck.
	var payload [8]byte
	binary.LittleEndian.PutUint64(payload[:], epoch)
	s.writeMu.Lock()
	err := s.writeFrameLocked(conn, syncMsgBulkAck, payload[:], nil)
	s.writeMu.Unlock()
	if err != nil {
		s.stats.Errors.Add(1)
		slog.Warn("cluster sync: bulk ack write failed", "epoch", epoch, "err", err)
		s.disconnectIfWriteDesynced(conn, "bulk ack write failed", err)
		return
	}
	slog.Info("cluster sync: bulk ack sent",
		"epoch", epoch,
		"local", connLocalAddrString(conn),
		"remote", connRemoteAddrString(conn))
}

func (s *SessionSync) writeBarrierMessage(payload []byte, timeout time.Duration) error {
	_, _, err := s.writeBarrierMessageWithWatermark(payload, timeout)
	return err
}

func (s *SessionSync) writeBarrierMessageWithWatermark(payload []byte, timeout time.Duration) (uint64, uint64, error) {
	conn := s.getActiveConn()
	if conn == nil {
		return 0, 0, fmt.Errorf("session sync not connected")
	}
	// Barrier requests go through sendCh to preserve ordering with
	// already-queued session messages. The peer's ack must prove it
	// processed every earlier delta, not just the barrier itself.
	msg := encodeRawMessage(syncMsgBarrier, payload)
	deadline := time.Now().Add(timeout)
	for {
		if watermark, failures, ok := s.enqueueQueuedFrameWithWatermark(msg); ok {
			seq := binary.LittleEndian.Uint64(payload)
			slog.Info("cluster sync: barrier queued (ordered)",
				"seq", seq,
				"local", connLocalAddrString(conn),
				"remote", connRemoteAddrString(conn))
			return watermark, failures, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, 0, fmt.Errorf("timed out queueing session sync barrier")
		}
		poll := remaining
		if poll > pacedQueuePoll {
			poll = pacedQueuePoll
		}
		timer := time.NewTimer(poll)
		<-timer.C
		timer.Stop()
	}
}

// WaitForPeerBarrier queues an ordered marker on the session-sync stream and
// waits until the peer acknowledges that it processed all earlier messages.
// The generic ordered barrier deliberately does not impose userspace cold-prime
// policy; demotion callers use WaitForPeerBarrierAfterColdPrimeGate.
func (s *SessionSync) WaitForPeerBarrier(timeout time.Duration) error {
	return s.waitForPeerBarrier(timeout, false)
}

// WaitForPeerBarrierAfterColdPrimeGate is the demotion-specific barrier path.
// Its cold-prime predicate is revalidated while bulkSendMu is held, immediately
// before marker admission, closing the race between the daemon's readiness
// precheck and the ordered barrier write.
func (s *SessionSync) WaitForPeerBarrierAfterColdPrimeGate(timeout time.Duration) error {
	return s.waitForPeerBarrier(timeout, true)
}

func (s *SessionSync) waitForPeerBarrier(timeout time.Duration, requireColdPrimeGate bool) error {
	if !s.stats.Connected.Load() {
		return fmt.Errorf("session sync not connected")
	}
	if requireColdPrimeGate {
		// Serialize demotion barrier admission with bulk send/re-drive under
		// bulkSendMu. The lock is held only through marker write-start, not
		// the peer acknowledgement wait. The survivor re-drive holds the same
		// lock across pending clear and replacement bulk, so it cannot overtake.
		s.bulkSendMu.Lock()
	}
	// #9508: snapshot the fence epoch BEFORE checking it, so a move between the
	// two is still seen at wake-up.
	fence := s.fence.epoch.Load()
	if s.barrierFenced() {
		if requireColdPrimeGate {
			s.bulkSendMu.Unlock()
		}
		s.scheduleBarrierFenceReprime("barrier refused")
		return barrierFencedError(0)
	}
	var coldPrimeGateGen uint64
	if requireColdPrimeGate {
		coldPrimeGateGen = s.coldPrimeGen.Load()
		if s.coldPrimeOwedWithoutPendingBulk() {
			s.bulkSendMu.Unlock()
			return fmt.Errorf("cold prime owed without pending outbound bulk")
		}
		if s.coldPrimeGen.Load() != coldPrimeGateGen {
			s.bulkSendMu.Unlock()
			return fmt.Errorf("cold prime generation changed during barrier admission")
		}
		if hook := s.testAfterColdPrimeBarrierGate; hook != nil {
			hook()
		}
	}
	seq := s.barrierSeq.Add(1)
	waiter := &barrierWaiter{ch: make(chan struct{})}
	s.barrierWaitMu.Lock()
	if s.barrierWaiters == nil {
		s.barrierWaiters = make(map[uint64]*barrierWaiter)
	}
	s.barrierWaiters[seq] = waiter
	s.barrierWaitMu.Unlock()
	if requireColdPrimeGate && s.coldPrimeGen.Load() != coldPrimeGateGen {
		s.barrierWaitMu.Lock()
		delete(s.barrierWaiters, seq)
		s.barrierWaitMu.Unlock()
		s.bulkSendMu.Unlock()
		return fmt.Errorf("cold prime generation changed before barrier admission")
	}

	var payload [8]byte
	binary.LittleEndian.PutUint64(payload[:], seq)
	stats := s.Stats()
	slog.Info("cluster sync: queueing barrier",
		"seq", seq,
		"sessions_sent", stats.SessionsSent,
		"sessions_received", stats.SessionsReceived,
		"sessions_installed", stats.SessionsInstalled,
		"queue_len", len(s.sendCh),
		"queue_cap", cap(s.sendCh))
	var err error
	if requireColdPrimeGate {
		watermark, _, writeErr := s.writeBarrierMessageWithWatermark(payload[:], timeout/2)
		err = writeErr
		if err == nil && !s.waitQueuedFrameWriteStartedFor(watermark, timeout/2) {
			err = fmt.Errorf("timed out starting session sync barrier write")
		}
		s.bulkSendMu.Unlock()
	} else {
		err = s.writeBarrierMessage(payload[:], timeout/2)
	}
	if err != nil {
		s.barrierWaitMu.Lock()
		delete(s.barrierWaiters, seq)
		s.barrierWaitMu.Unlock()
		return err
	}
	// Record the install fence sequence for status observability (#311).
	s.stats.LastFenceSeq.Store(seq)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waiter.ch:
		// The waiter channel can be closed by either completeBarrierWait
		// (barrier acked) or handleDisconnect (connection lost). Check
		// whether the barrier was actually acknowledged.
		//
		// #9508: an ACK proves the peer processed the stream on ONE connection.
		// If the stream moved while this barrier was pending, earlier frames may
		// be on another connection, unprocessed or lost, so the ACK is not
		// readiness.
		// #9822: the sweep says so directly. The epoch comparison below still
		// catches a move this waiter was registered BEFORE, but it cannot see one
		// whose sweep landed after this barrier captured the bumped epoch.
		s.barrierWaitMu.Lock()
		sweptByMove := waiter.fenced
		s.barrierWaitMu.Unlock()
		if sweptByMove || s.fence.epoch.Load() != fence {
			s.scheduleBarrierFenceReprime("barrier refused")
			return barrierFencedError(seq)
		}
		if s.barrierAckSeq.Load() >= seq {
			if requireColdPrimeGate && s.coldPrimeGen.Load() != coldPrimeGateGen {
				return fmt.Errorf("cold prime generation changed during barrier wait seq=%d", seq)
			}
			return nil
		}
		return fmt.Errorf("session sync disconnected during barrier wait seq=%d", seq)
	case <-timer.C:
		s.barrierWaitMu.Lock()
		delete(s.barrierWaiters, seq)
		s.barrierWaitMu.Unlock()
		stats := s.Stats()
		return fmt.Errorf(
			"timed out waiting for session sync barrier ack seq=%d sessions_sent=%d sessions_received=%d sessions_installed=%d queue_len=%d",
			seq,
			stats.SessionsSent,
			stats.SessionsReceived,
			stats.SessionsInstalled,
			len(s.sendCh),
		)
	}
}

// WaitForPeerBarriersDrained waits until all still-pending barrier waiters have
// been acknowledged by the peer. Timed-out barriers are not treated as
// permanently blocking: a later barrier ack is cumulative, so retries should
// not get stuck on stale sequence numbers after the original waiter was removed.
func (s *SessionSync) WaitForPeerBarriersDrained(timeout time.Duration) error {
	s.barrierWaitMu.Lock()
	target := uint64(0)
	for seq := range s.barrierWaiters {
		if seq > target {
			target = seq
		}
	}
	s.barrierWaitMu.Unlock()
	if target == 0 || s.barrierAckSeq.Load() >= target {
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.barrierAckSeq.Load() >= target {
			return nil
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			return fmt.Errorf(
				"timed out waiting for previous session sync barriers acked through seq=%d last_acked=%d",
				target,
				s.barrierAckSeq.Load(),
			)
		}
	}
}

// bulkStartStaleLocked reports whether an inbound BulkStart must be REFUSED as
// stale. Caller holds s.bulkMu.
//
// #8966 established the within-a-bulk half: BulkEnd refuses an epoch that does
// not match the in-progress one, BulkStart compared nothing, so a delayed or
// reordered start carrying a lower epoch discarded the newer bulk's accumulated
// receive set and the newer BulkEnd was then rejected as mismatched.
//
// #9174 V015 is the half that guard could not reach. `reconcileStaleSessions`
// clears `bulkInProgress` at BulkEnd and leaves `bulkRecvEpoch` standing, so
// BETWEEN two bulks the `s.bulkInProgress` conjunct made the whole condition
// false and any epoch was accepted — reopening a receive window for a transfer
// that had already finished, resetting the accumulators, and driving a reconcile
// against a set that was never received. Two consecutive bulks CAN pin different
// fabrics (`BulkSync` pins `getActiveConn` once), which is the ordinary route to
// a reordered pair.
//
// THE BETWEEN-BULKS ARM REQUIRES AN INCARNATION ON THE FRAME, and that is the
// load-bearing part of this predicate rather than a hedge. Within a bulk,
// refusing a not-newer start costs at most one re-prime, because a bulk is
// already in flight. Between bulks there is nothing in flight, so a wrong
// refusal is terminal for that transfer — and a peer that REBOOTED legitimately
// restarts its epoch counter lower (#2198 F2). `switched` separates the two, but
// only when the peer sends an incarnation at all. With no incarnation on the
// wire, "the peer rebooted and restarted its counter" and "this start is stale"
// are the same bytes, so the answer is today's accept: the #5084 fail-open, for
// the same reason (failing closed strands the standby of a peer on an older
// build for the whole rolling-upgrade window).
//
// `bulkRecvEpoch != 0` keeps a peer that never sent an epoch at all out of the
// arm: its high-water stays 0, so its epoch-0 starts are never compared against
// a value they cannot exceed.
func (s *SessionSync) bulkStartStaleLocked(epoch uint64, inc bootIncarnation, switched bool) bool {
	if switched {
		// #2198 F2: across a boot-incarnation change a LOWER epoch is
		// legitimate — the peer rebooted and its counter restarted — and
		// accept-and-reset is the correct treatment.
		return false
	}
	if epoch > s.bulkRecvEpoch {
		// Strictly newer is always admissible.
		return false
	}
	if s.bulkInProgress {
		// #8966: within one bulk, a start that is not strictly newer is a
		// retransmit or a cross-fabric reorder. `<=` rather than `<` because a
		// duplicate at the SAME epoch resets the accumulators for a bulk
		// already in progress and then fails its own BulkEnd.
		return true
	}
	return s.bulkRecvEpoch != 0 && inc.known()
}
