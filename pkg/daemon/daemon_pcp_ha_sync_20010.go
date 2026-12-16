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
)

// pcpHASyncState coordinates bounded asynchronous HA replication for RFC 6887
// PCP leases and epoch continuity over SessionSync (#20010).
//
// Lock ordering: pcpHASyncState.mu is a leaf lock — it MUST NEVER acquire
// Daemon.pcpMu, pcp.Server.mu, or perform network/control-socket I/O while held.
type pcpHASyncState struct {
	mu           sync.Mutex
	running      bool
	cancel       context.CancelFunc
	done         chan struct{}
	outCh        chan pcp.SyncEvent
	inCh         chan cluster.PCPLeaseSyncMsg
	nudgeCh      chan struct{}
	pending      []cluster.PCPLeaseSyncMsg
	resyncNeeded bool
	dropWarnAt   time.Time
}

func clonePCPLeaseSyncMsg(msg cluster.PCPLeaseSyncMsg) cluster.PCPLeaseSyncMsg {
	if len(msg.Leases) == 0 {
		return cluster.PCPLeaseSyncMsg{Op: msg.Op, Epoch: msg.Epoch}
	}
	leases := make([]pcp.SyncLease, len(msg.Leases))
	for i, rec := range msg.Leases {
		rec.Filters = slices.Clone(rec.Filters)
		leases[i] = rec
	}
	return cluster.PCPLeaseSyncMsg{
		Op:     msg.Op,
		Epoch:  msg.Epoch,
		Leases: leases,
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
	copied := clonePCPLeaseSyncMsg(msg)
	var warnDrop bool
	d.pcpHASync.mu.Lock()
	if d.pcpHASync.running && d.pcpHASync.inCh != nil {
		select {
		case d.pcpHASync.inCh <- copied:
		default:
			if copied.Op == cluster.PCPLeaseSyncSnapshot {
				// A complete snapshot supersedes saturated pre-snapshot deltas:
				// drain inCh non-blockingly so the snapshot always lands (#20010).
				for {
					select {
					case <-d.pcpHASync.inCh:
					default:
						goto pushSnap
					}
				}
			pushSnap:
				select {
				case d.pcpHASync.inCh <- copied:
				default:
				}
			} else {
				now := time.Now()
				if d.pcpHASync.dropWarnAt.IsZero() || now.Sub(d.pcpHASync.dropWarnAt) >= pcpHASyncWarnInterval {
					d.pcpHASync.dropWarnAt = now
					warnDrop = true
				}
			}
		}
	} else {
		if copied.Op == cluster.PCPLeaseSyncSnapshot {
			d.pcpHASync.pending = []cluster.PCPLeaseSyncMsg{copied}
		} else if len(d.pcpHASync.pending) < pcpHASyncPendingLimit {
			d.pcpHASync.pending = append(d.pcpHASync.pending, copied)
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
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		return
	}
	if ev.Kind == pcp.LeaseSynced {
		return
	}
	ev.Lease.Filters = slices.Clone(ev.Lease.Filters)
	d.pcpHASync.mu.Lock()
	if d.pcpHASync.running && d.pcpHASync.outCh != nil {
		select {
		case d.pcpHASync.outCh <- ev:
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
	outCh := make(chan pcp.SyncEvent, pcpHASyncQueueDepth)
	inCh := make(chan cluster.PCPLeaseSyncMsg, pcpHASyncQueueDepth)
	nudgeCh := make(chan struct{}, 1)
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
	d.pcpHASync.mu.Unlock()

	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			d.pcpHASyncOutLoop(ctx, outCh, nudgeCh)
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
	d.pcpHASync.pending = nil
	d.pcpHASync.resyncNeeded = false
	d.pcpHASync.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (d *Daemon) takePCPLeaseResyncFlag() bool {
	d.pcpHASync.mu.Lock()
	needed := d.pcpHASync.resyncNeeded
	d.pcpHASync.resyncNeeded = false
	d.pcpHASync.mu.Unlock()
	return needed
}

func (d *Daemon) pcpHASyncOutLoop(ctx context.Context, outCh <-chan pcp.SyncEvent, nudgeCh <-chan struct{}) {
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
			d.pushPCPLeaseSnapshot()
		case ev := <-outCh:
			if d.takePCPLeaseResyncFlag() {
				for {
					select {
					case <-outCh:
					default:
						goto resyncSnapshot
					}
				}
			resyncSnapshot:
				d.pushPCPLeaseSnapshot()
				continue
			}
			d.pushPCPLeaseEvent(ev)
		}
	}
}

func (d *Daemon) pcpHASyncInLoop(ctx context.Context, inCh <-chan cluster.PCPLeaseSyncMsg, initialPending []cluster.PCPLeaseSyncMsg) {
	for _, msg := range initialPending {
		if ctx.Err() != nil {
			return
		}
		d.applyPeerPCPLeaseSyncMsg(msg)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-inCh:
			d.applyPeerPCPLeaseSyncMsg(msg)
		}
	}
}

func (d *Daemon) pushPCPLeaseEvent(ev pcp.SyncEvent) {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	switch ev.Kind {
	case pcp.LeaseCreated, pcp.LeaseRefreshed:
		ss.QueuePCPLeaseUpsert(ev.Lease)
	case pcp.LeaseDeleted, pcp.LeaseExpired, pcp.LeaseCleared:
		ss.QueuePCPLeaseDelete(ev.Lease)
	}
}

func (d *Daemon) pushPCPLeaseSnapshot() {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return
	}
	now := time.Now()
	epoch := srv.Epoch(now)
	leases := srv.ExportSyncLeases(now)
	ss.QueuePCPLeaseSnapshot(epoch, leases)
}

func (d *Daemon) applyPeerPCPLeaseSyncMsg(msg cluster.PCPLeaseSyncMsg) {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return
	}
	now := time.Now()
	srv.SyncEpoch(msg.Epoch, now)
	switch msg.Op {
	case cluster.PCPLeaseSyncUpsert, cluster.PCPLeaseSyncSnapshotChunk:
		for _, rec := range msg.Leases {
			srv.ImportSyncLease(now, rec)
		}
	case cluster.PCPLeaseSyncSnapshot:
		for _, rec := range msg.Leases {
			srv.ImportSyncLease(now, rec)
		}
		if d.pcpLeaseSyncIsPureStandby() {
			srv.PruneSyncLeases(now, msg.Leases)
		}
	case cluster.PCPLeaseSyncDelete:
		for _, rec := range msg.Leases {
			srv.DeleteSyncLease(now, rec)
		}
	}
}
