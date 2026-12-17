package daemon

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/pcp"
)

const (
	pcpHASyncQueueDepth   = 1024
	pcpHASyncPendingLimit = 1024
	pcpHASyncWarnInterval = 30 * time.Second
	maxPCPLeaseCensusKeys = 65536
)

type pcpSnapshotChunkCensus struct {
	recvEpoch       uint64
	incarnation     uint64
	snapshotID      uint64
	chunkTotal      uint32
	nextChunk       uint32
	startLocalGen   uint64
	startRefreshGen uint64
	importFailed    bool
	pruneCapped     bool
	keep            []pcp.SyncLease
}

type queuedPCPLeaseSyncMsg struct {
	msg        cluster.PCPLeaseSyncMsg
	receivedAt time.Time
}

type queuedPCPSyncEvent struct {
	ev         pcp.SyncEvent
	enqueuedAt time.Time
}

// pcpHASyncState coordinates bounded asynchronous HA replication for RFC 6887
// PCP leases and epoch continuity over SessionSync (#20010).
//
// Lock ordering: pcpHASyncState.mu is a leaf lock — it MUST NEVER acquire
// Daemon.pcpMu, pcp.Server.mu, or perform network/control-socket I/O while held.
type pcpHASyncState struct {
	mu           sync.Mutex
	nowFn        func() time.Time
	running      bool
	cancel       context.CancelFunc
	done         chan struct{}
	outCh        chan queuedPCPSyncEvent
	inCh         chan queuedPCPLeaseSyncMsg
	nudgeCh      chan struct{}
	refreshCh    chan struct{}
	peerReqCh    chan struct{}
	pending      []queuedPCPLeaseSyncMsg
	chunkCensus  *pcpSnapshotChunkCensus
	resyncNeeded bool
	dropWarnAt   time.Time
	refresh      pcpStandbyRefreshState
}

func (d *Daemon) pcpHASyncNow() time.Time {
	if d != nil {
		d.pcpHASync.mu.Lock()
		fn := d.pcpHASync.nowFn
		d.pcpHASync.mu.Unlock()
		if fn != nil {
			return fn()
		}
	}
	return time.Now()
}

// adjustPCPLeaseRemaining subtracts monotonic queue residence from an exported
// relative RemainingSec duration (#20633). Immediate delivery (< 1s) retains
// the full grant within second rounding; residence >= RemainingSec marks the
// record elapsed so neither outbound send nor inbound import revives a dead
// lease.
func adjustPCPLeaseRemaining(remSec uint32, enqueuedAt, now time.Time) (uint32, bool) {
	if remSec == 0 {
		return 0, false
	}
	if enqueuedAt.IsZero() {
		return remSec, true
	}
	elapsed := now.Sub(enqueuedAt)
	if elapsed <= 0 {
		return remSec, true
	}
	elapsedSec := uint64(elapsed / time.Second)
	if elapsedSec >= uint64(remSec) {
		return 0, false
	}
	return remSec - uint32(elapsedSec), true
}

func clonePCPLeaseSyncMsg(msg cluster.PCPLeaseSyncMsg) cluster.PCPLeaseSyncMsg {
	out := cluster.PCPLeaseSyncMsg{
		Op:          msg.Op,
		Epoch:       msg.Epoch,
		SnapshotID:  msg.SnapshotID,
		ChunkIndex:  msg.ChunkIndex,
		ChunkTotal:  msg.ChunkTotal,
		RecvEpoch:   msg.RecvEpoch,
		Incarnation: msg.Incarnation,
	}
	if len(msg.Leases) == 0 {
		return out
	}
	leases := make([]pcp.SyncLease, len(msg.Leases))
	for i, rec := range msg.Leases {
		rec.Filters = slices.Clone(rec.Filters)
		leases[i] = rec
	}
	out.Leases = leases
	return out
}

func pcpLeaseKeyOnly(rec pcp.SyncLease) pcp.SyncLease {
	return pcp.SyncLease{
		Opcode:   rec.Opcode,
		Proto:    rec.Proto,
		VRF:      rec.VRF,
		Internal: rec.Internal,
		Remote:   rec.Remote,
	}
}

// pcpLeaseSyncIsPureStandby reports whether this HA cluster node owns zero
// active redundancy groups. A pure standby never pushes local lease expiries or
// empty snapshots back to the primary and may safely prune stale leases absent
// from a complete primary snapshot (#20010).
func (d *Daemon) pcpLeaseSyncIsPureStandby() bool {
	return d != nil && d.cluster != nil && !d.persistentNatLeaseGateOpen()
}

// pcpLeaseSyncOutboundGateOpen reports whether this node is permitted to push
// PCP lease/epoch updates to its HA peer (#20010).
func (d *Daemon) pcpLeaseSyncOutboundGateOpen() bool {
	if d == nil {
		return false
	}
	return !d.pcpLeaseSyncIsPureStandby()
}

// wirePCPLeaseSyncCallbacks installs the non-blocking SessionSync receive
// callback BEFORE ss.Start() (called from wireSessionSyncConfigCallbacks).
// Zero goroutines are spawned here; workers start when reconcilePCP enables
// PCP, while any early boot-order frames are buffered in bounded pending state
// and replayed as soon as d.pcpSrv is created (#20010).
func (d *Daemon) wirePCPLeaseSyncCallbacks(ss *cluster.SessionSync) {
	if d == nil || ss == nil {
		return
	}
	ss.OnPCPLeaseSync = func(msg cluster.PCPLeaseSyncMsg) {
		if d.getSessionSync() != ss {
			return
		}
		d.enqueuePeerPCPLeaseSync(msg)
	}
}

func (d *Daemon) enqueuePeerPCPLeaseSync(msg cluster.PCPLeaseSyncMsg) {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	if msg.Op == cluster.PCPLeaseSyncSnapshotRequest {
		d.handlePeerPCPLeaseSnapshotRequest()
		return
	}
	copied := clonePCPLeaseSyncMsg(msg)
	now := d.pcpHASyncNow()
	item := queuedPCPLeaseSyncMsg{
		msg:        copied,
		receivedAt: now,
	}
	supersedesPrior := copied.Op == cluster.PCPLeaseSyncSnapshot ||
		(copied.Op == cluster.PCPLeaseSyncSnapshotChunkMeta && copied.SnapshotID != 0 && copied.ChunkIndex == 0)
	var warnDrop bool
	d.pcpHASync.mu.Lock()
	if d.pcpHASync.running && d.pcpHASync.inCh != nil {
		select {
		case d.pcpHASync.inCh <- item:
		default:
			if supersedesPrior {
				// A fresh complete snapshot or chunk 0 of a new chunked snapshot
				// supersedes saturated pre-snapshot deltas: drain inCh
				// non-blockingly so it always lands (#20010, #20645).
				for {
					select {
					case <-d.pcpHASync.inCh:
					default:
						goto pushSnap
					}
				}
			pushSnap:
				select {
				case d.pcpHASync.inCh <- item:
				default:
				}
			} else {
				if d.pcpHASync.dropWarnAt.IsZero() || now.Sub(d.pcpHASync.dropWarnAt) >= pcpHASyncWarnInterval {
					d.pcpHASync.dropWarnAt = now
					warnDrop = true
				}
			}
		}
	} else {
		if supersedesPrior {
			d.pcpHASync.pending = []queuedPCPLeaseSyncMsg{item}
		} else if len(d.pcpHASync.pending) < pcpHASyncPendingLimit {
			d.pcpHASync.pending = append(d.pcpHASync.pending, item)
		}
	}
	d.pcpHASync.mu.Unlock()
	if warnDrop {
		slog.Warn("pcp: HA sync inbound queue full; dropping frame to protect receiveLoop",
			"op", copied.Op, "leases", len(copied.Leases))
	}
}

// handleLocalPCPSyncEvent is installed on pcp.Server.SetSyncHook and queues
// local lease mutations to the async HA outbound worker without ever blocking
// packet handling (#20010).
func (d *Daemon) handleLocalPCPSyncEvent(ev pcp.SyncEvent) {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	if ev.Kind == pcp.LeaseSynced {
		return
	}
	if ev.Kind != pcp.LeaseExpired {
		d.discardIncompletePCPLeaseCensus()
	}
	if !d.pcpLeaseSyncOutboundGateOpen() {
		return
	}
	ev.Lease.Filters = slices.Clone(ev.Lease.Filters)
	item := queuedPCPSyncEvent{
		ev:         ev,
		enqueuedAt: d.pcpHASyncNow(),
	}
	d.pcpHASync.mu.Lock()
	if d.pcpHASync.running && d.pcpHASync.outCh != nil {
		select {
		case d.pcpHASync.outCh <- item:
		default:
			// Burst overflow: mark resyncNeeded and nudge a full snapshot so the
			// peer converges without blocking pcp.Server.Handle.
			d.pcpHASync.resyncNeeded = true
			if d.pcpHASync.nudgeCh != nil {
				select {
				case d.pcpHASync.nudgeCh <- struct{}{}:
				default:
				}
			}
		}
	}
	d.pcpHASync.mu.Unlock()
}

// nudgePCPLeaseSync triggers an asynchronous full PCP lease+epoch snapshot push
// to the HA peer (called on SessionSync peer connect and PCP reconcile, #20010).
func (d *Daemon) nudgePCPLeaseSync() {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	if !d.pcpLeaseSyncIsPureStandby() {
		d.discardIncompletePCPLeaseCensus()
		d.clearStandbyPCPLeaseRefreshOnPromotion()
	}
	d.pcpHASync.mu.Lock()
	if d.pcpHASync.running && d.pcpHASync.nudgeCh != nil {
		select {
		case d.pcpHASync.nudgeCh <- struct{}{}:
		default:
		}
	}
	d.pcpHASync.mu.Unlock()
}

// startPCPHASync starts the bounded outbound and inbound PCP HA sync workers
// idempotently. Caller MUST NOT hold d.pcpMu (#20010).
func (d *Daemon) startPCPHASync() {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	d.pcpHASync.mu.Lock()
	if d.pcpHASync.running {
		d.pcpHASync.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	outCh := make(chan queuedPCPSyncEvent, pcpHASyncQueueDepth)
	inCh := make(chan queuedPCPLeaseSyncMsg, pcpHASyncQueueDepth)
	nudgeCh := make(chan struct{}, 1)
	refreshCh := make(chan struct{}, 1)
	peerReqCh := make(chan struct{}, 1)
	done := make(chan struct{})
	pending := d.pcpHASync.pending
	d.pcpHASync.pending = nil
	d.pcpHASync.resyncNeeded = false
	d.pcpHASync.running = true
	d.pcpHASync.cancel = cancel
	d.pcpHASync.done = done
	d.pcpHASync.outCh = outCh
	d.pcpHASync.inCh = inCh
	d.pcpHASync.nudgeCh = nudgeCh
	d.pcpHASync.refreshCh = refreshCh
	d.pcpHASync.peerReqCh = peerReqCh
	if d.pcpHASync.refresh.needed {
		refreshCh <- struct{}{}
	}
	if d.pcpHASync.refresh.peerReqPending {
		peerReqCh <- struct{}{}
	}
	d.pcpHASync.mu.Unlock()

	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			d.pcpHASyncOutLoop(ctx, outCh, nudgeCh, refreshCh, peerReqCh)
		}()
		go func() {
			defer wg.Done()
			d.pcpHASyncInLoop(ctx, inCh, pending)
		}()
		wg.Wait()
	}()
}

// stopPCPHASyncWorkers cancels and joins the PCP HA sync workers.
// Caller MUST NOT hold d.pcpMu (#20010).
func (d *Daemon) stopPCPHASyncWorkers() {
	if d == nil {
		return
	}
	d.pcpHASync.mu.Lock()
	cancel := d.pcpHASync.cancel
	done := d.pcpHASync.done
	d.pcpHASync.running = false
	d.pcpHASync.cancel = nil
	d.pcpHASync.done = nil
	d.pcpHASync.outCh = nil
	d.pcpHASync.inCh = nil
	d.pcpHASync.nudgeCh = nil
	d.pcpHASync.refreshCh = nil
	d.pcpHASync.peerReqCh = nil
	d.pcpHASync.pending = nil
	d.pcpHASync.resyncNeeded = false
	d.pcpHASync.refresh.needed = false
	d.pcpHASync.refresh.attempts = 0
	d.pcpHASync.refresh.nextAt = time.Time{}
	d.pcpHASync.refresh.peerReqPending = false
	d.pcpHASync.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	d.discardIncompletePCPLeaseCensus()
}

func (d *Daemon) discardIncompletePCPLeaseCensus() {
	if d == nil {
		return
	}
	d.pcpHASync.mu.Lock()
	d.pcpHASync.chunkCensus = nil
	d.pcpHASync.mu.Unlock()
}

func (d *Daemon) takePCPLeaseResyncFlag() bool {
	d.pcpHASync.mu.Lock()
	needed := d.pcpHASync.resyncNeeded
	d.pcpHASync.resyncNeeded = false
	d.pcpHASync.mu.Unlock()
	return needed
}

func (d *Daemon) pcpHASyncOutLoop(
	ctx context.Context,
	outCh <-chan queuedPCPSyncEvent,
	nudgeCh <-chan struct{},
	refreshCh <-chan struct{},
	peerReqCh <-chan struct{},
) {
	var refreshTimer *time.Timer
	var refreshTimerC <-chan time.Time
	var peerReqTimer *time.Timer
	var peerReqTimerC <-chan time.Time
	defer func() {
		if refreshTimer != nil {
			refreshTimer.Stop()
		}
		if peerReqTimer != nil {
			peerReqTimer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-nudgeCh:
			// Drain stale incremental events superseded by the fresh snapshot.
			for {
				select {
				case <-outCh:
				default:
					goto snapshot
				}
			}
		snapshot:
			d.takePCPLeaseResyncFlag()
			if d.pushPCPLeaseSnapshot() {
				peerReqTimer = resetPCPLeaseTimer(peerReqTimer, &peerReqTimerC, 0)
			}
		case <-peerReqCh:
			delay := d.maybeServePeerPCPLeaseSnapshotRequest(outCh)
			peerReqTimer = resetPCPLeaseTimer(peerReqTimer, &peerReqTimerC, delay)
		case <-peerReqTimerC:
			peerReqTimerC = nil
			delay := d.maybeServePeerPCPLeaseSnapshotRequest(outCh)
			peerReqTimer = resetPCPLeaseTimer(peerReqTimer, &peerReqTimerC, delay)
		case <-refreshCh:
			delay := d.maybeSendStandbyPCPLeaseRefresh()
			refreshTimer = resetPCPLeaseTimer(refreshTimer, &refreshTimerC, delay)
		case <-refreshTimerC:
			refreshTimerC = nil
			delay := d.maybeSendStandbyPCPLeaseRefresh()
			refreshTimer = resetPCPLeaseTimer(refreshTimer, &refreshTimerC, delay)
		case item := <-outCh:
			if d.takePCPLeaseResyncFlag() {
				for {
					select {
					case <-outCh:
					default:
						goto resyncSnapshot
					}
				}
			resyncSnapshot:
				if d.pushPCPLeaseSnapshot() {
					peerReqTimer = resetPCPLeaseTimer(peerReqTimer, &peerReqTimerC, 0)
				}
				continue
			}
			d.pushPCPLeaseEvent(item)
		}
	}
}

func (d *Daemon) pcpHASyncInLoop(ctx context.Context, inCh <-chan queuedPCPLeaseSyncMsg, initialPending []queuedPCPLeaseSyncMsg) {
	for _, item := range initialPending {
		if ctx.Err() != nil {
			return
		}
		d.applyPeerPCPLeaseSyncMsg(item)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-inCh:
			d.applyPeerPCPLeaseSyncMsg(item)
		}
	}
}

func (d *Daemon) pushPCPLeaseEvent(item queuedPCPSyncEvent) {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	ev := item.ev
	switch ev.Kind {
	case pcp.LeaseCreated, pcp.LeaseRefreshed:
		rem, alive := adjustPCPLeaseRemaining(ev.Lease.RemainingSec, item.enqueuedAt, d.pcpHASyncNow())
		if !alive {
			return
		}
		ev.Lease.RemainingSec = rem
		ss.QueuePCPLeaseUpsert(ev.Lease)
	case pcp.LeaseDeleted, pcp.LeaseExpired, pcp.LeaseCleared:
		ss.QueuePCPLeaseDelete(ev.Lease)
	}
}

func (d *Daemon) pushPCPLeaseSnapshot() bool {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		return false
	}
	ss := d.getSessionSync()
	if ss == nil {
		return false
	}
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return false
	}
	startPeerReqSeq := d.currentPCPPeerReqSeq()
	now := d.pcpHASyncNow()
	epoch := srv.Epoch(now)
	leases := srv.ExportSyncLeases(now)
	if !ss.QueuePCPLeaseSnapshot(epoch, leases) {
		return false
	}
	d.notePCPLeaseSnapshotPushed(d.pcpHASyncNow(), startPeerReqSeq)
	return true
}

func (d *Daemon) applyPeerPCPLeaseSyncMsg(item queuedPCPLeaseSyncMsg) {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	msg := item.msg
	if msg.Op == cluster.PCPLeaseSyncSnapshotRequest {
		d.handlePeerPCPLeaseSnapshotRequest()
		return
	}
	now := d.pcpHASyncNow()
	// #20628: reconcile helper generation before importing peer state so a
	// pending helper restart resets stale pre-restart pins first rather than
	// wiping newly imported leases moments later.
	d.reconcilePCPHelperGenerationAt(now)
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return
	}
	startRefreshGen := d.currentPCPStandbyRefreshGen()
	srv.SyncEpoch(msg.Epoch, now)
	switch msg.Op {
	case cluster.PCPLeaseSyncUpsert:
		// Any live mutation after an unfinished chunked snapshot proves the
		// previous chunk stream was interrupted; discard its partial census
		// without pruning (#20645).
		d.discardIncompletePCPLeaseCensus()
		importFailed := false
		for _, rec := range msg.Leases {
			rem, alive := adjustPCPLeaseRemaining(rec.RemainingSec, item.receivedAt, now)
			if !alive {
				continue
			}
			rec.RemainingSec = rem
			if !srv.ImportSyncLease(now, rec) {
				importFailed = true
			}
		}
		if importFailed {
			d.markStandbyPCPLeaseRefreshNeeded("upsert import failed")
		}
	case cluster.PCPLeaseSyncSnapshotChunk:
		// Legacy pre-#20645 un-metadata'd chunk: upsert-only, cannot prove
		// complete census so discard any open metadata census without pruning.
		d.discardIncompletePCPLeaseCensus()
		importFailed := false
		for _, rec := range msg.Leases {
			rem, alive := adjustPCPLeaseRemaining(rec.RemainingSec, item.receivedAt, now)
			if !alive {
				continue
			}
			rec.RemainingSec = rem
			if !srv.ImportSyncLease(now, rec) {
				importFailed = true
			}
		}
		if importFailed {
			d.markStandbyPCPLeaseRefreshNeeded("legacy snapshot chunk import failed")
		}
	case cluster.PCPLeaseSyncSnapshotChunkMeta:
		pureStandby := d.pcpLeaseSyncIsPureStandby()
		var chunkStartGen uint64
		if pureStandby && msg.ChunkIndex == 0 {
			chunkStartGen = srv.LocalMutationGen()
		}
		chunkKeys := make([]pcp.SyncLease, 0, len(msg.Leases))
		chunkImportFailed := false
		for _, rec := range msg.Leases {
			rem, alive := adjustPCPLeaseRemaining(rec.RemainingSec, item.receivedAt, now)
			if !alive {
				continue
			}
			rec.RemainingSec = rem
			if !srv.ImportSyncLease(now, rec) {
				chunkImportFailed = true
			}
			chunkKeys = append(chunkKeys, pcpLeaseKeyOnly(rec))
		}
		if !pureStandby || !d.pcpLeaseSyncIsPureStandby() {
			d.discardIncompletePCPLeaseCensus()
			return
		}
		var pruneKeep []pcp.SyncLease
		var pruneLocalGen uint64
		var completedRefreshGen uint64
		var completedSnapshot bool
		var completedImportFailed bool
		d.pcpHASync.mu.Lock()
		capKeys := d.pcpHASync.refresh.censusKeyLimit()
		switch {
		case msg.SnapshotID == 0 || msg.ChunkTotal == 0 || msg.ChunkIndex >= msg.ChunkTotal:
			d.pcpHASync.chunkCensus = nil
		case msg.ChunkIndex == 0:
			capped := len(chunkKeys) > capKeys
			if msg.ChunkTotal == 1 {
				d.pcpHASync.chunkCensus = nil
				if !capped {
					pruneKeep = chunkKeys
					pruneLocalGen = chunkStartGen
				}
				completedSnapshot = true
				completedRefreshGen = startRefreshGen
				completedImportFailed = chunkImportFailed
			} else {
				var keep []pcp.SyncLease
				if !capped {
					keep = chunkKeys
				}
				d.pcpHASync.chunkCensus = &pcpSnapshotChunkCensus{
					recvEpoch:       msg.RecvEpoch,
					incarnation:     msg.Incarnation,
					snapshotID:      msg.SnapshotID,
					chunkTotal:      msg.ChunkTotal,
					nextChunk:       1,
					startLocalGen:   chunkStartGen,
					startRefreshGen: startRefreshGen,
					importFailed:    chunkImportFailed,
					pruneCapped:     capped,
					keep:            keep,
				}
			}
		default:
			c := d.pcpHASync.chunkCensus
			if c != nil &&
				c.recvEpoch == msg.RecvEpoch &&
				c.incarnation == msg.Incarnation &&
				c.snapshotID == msg.SnapshotID &&
				c.chunkTotal == msg.ChunkTotal &&
				c.nextChunk == msg.ChunkIndex {
				if !c.pruneCapped {
					if len(c.keep)+len(chunkKeys) > capKeys {
						// Exceeded bounded census cap: drop buffered keys to
						// skip pruning (#20645) while keeping stream completion
						// tracking alive so standby refresh clears (#20628).
						c.pruneCapped = true
						c.keep = nil
					} else {
						c.keep = append(c.keep, chunkKeys...)
					}
				}
				c.importFailed = c.importFailed || chunkImportFailed
				c.nextChunk++
				if c.nextChunk == c.chunkTotal {
					if !c.pruneCapped {
						pruneKeep = c.keep
						pruneLocalGen = c.startLocalGen
					}
					completedSnapshot = true
					completedRefreshGen = c.startRefreshGen
					completedImportFailed = c.importFailed
					d.pcpHASync.chunkCensus = nil
				}
			} else {
				// Out-of-order or cross-disconnect census: discard without
				// pruning so the previous inventory persists (#20645).
				d.pcpHASync.chunkCensus = nil
			}
		}
		d.pcpHASync.mu.Unlock()
		if pruneKeep != nil && d.pcpLeaseSyncIsPureStandby() {
			srv.PruneSyncLeasesIfUnchanged(now, pruneKeep, pruneLocalGen)
		}
		if completedSnapshot {
			if completedImportFailed {
				d.markStandbyPCPLeaseRefreshNeeded("chunked snapshot import failed")
			} else {
				d.completeStandbyPCPLeaseRefresh(completedRefreshGen)
			}
		} else if chunkImportFailed {
			d.markStandbyPCPLeaseRefreshNeeded("snapshot chunk import failed")
		}
	case cluster.PCPLeaseSyncSnapshot:
		d.discardIncompletePCPLeaseCensus()
		startLocalGen := srv.LocalMutationGen()
		liveLeases := make([]pcp.SyncLease, 0, len(msg.Leases))
		importFailed := false
		for _, rec := range msg.Leases {
			rem, alive := adjustPCPLeaseRemaining(rec.RemainingSec, item.receivedAt, now)
			if !alive {
				continue
			}
			rec.RemainingSec = rem
			if !srv.ImportSyncLease(now, rec) {
				importFailed = true
			}
			liveLeases = append(liveLeases, rec)
		}
		if d.pcpLeaseSyncIsPureStandby() {
			srv.PruneSyncLeasesIfUnchanged(now, liveLeases, startLocalGen)
			if importFailed {
				d.markStandbyPCPLeaseRefreshNeeded("snapshot import failed")
			} else {
				d.completeStandbyPCPLeaseRefresh(startRefreshGen)
			}
		}
	case cluster.PCPLeaseSyncDelete:
		d.discardIncompletePCPLeaseCensus()
		for _, rec := range msg.Leases {
			srv.DeleteSyncLease(now, rec)
		}
	}
}
