package daemon

import (
	"context"
	"encoding/binary"
	"hash/fnv"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #20724: Peer RFC 2890 GRE TX sequence watermark replication over SessionSync.
//
// Primary nodes periodically snapshot initialized GRE TX sequence counters from
// the userspace helper (`export_gre_tx_seqs`) and push changed high-water marks
// to the standby peer over `syncMsgGreTxSeq` (type 59). The standby coalesces
// received watermarks monotonically off the SessionSync read loop and pushes
// them into its helper (`import_gre_tx_seqs`) so RG takeover advances from the
// synced peer frontier plus headroom instead of local zero.
const (
	greTxSeqSyncInterval = 2 * time.Second
	maxDaemonGreTxSeqs   = 4096
)

type greTxSeqDaemonKey struct {
	outerFamily    string
	source         string
	destination    string
	key            uint32
	transportTable string
}

type greTxSeqDaemonState struct {
	immediateCh chan struct{}
	applyCh     chan struct{}

	sendMu     sync.Mutex
	hasSent    bool
	lastSentFP uint64

	recvMu  sync.Mutex
	pending map[greTxSeqDaemonKey]uint32

	// Test seams (nil in production).
	exportFn func() ([]dpuserspace.GreTxSeqWire, error)
	importFn func([]dpuserspace.GreTxSeqWire) error
}

var (
	greTxSeqDaemonMu     sync.Mutex
	greTxSeqDaemonStates = map[*Daemon]*greTxSeqDaemonState{}
)

func (d *Daemon) greTxSeqState(create bool) *greTxSeqDaemonState {
	if d == nil {
		return nil
	}
	greTxSeqDaemonMu.Lock()
	defer greTxSeqDaemonMu.Unlock()
	st := greTxSeqDaemonStates[d]
	if st == nil && create {
		st = &greTxSeqDaemonState{
			immediateCh: make(chan struct{}, 1),
			applyCh:     make(chan struct{}, 1),
		}
		greTxSeqDaemonStates[d] = st
	}
	return st
}

func (d *Daemon) cleanupGreTxSeqState() {
	if d == nil {
		return
	}
	greTxSeqDaemonMu.Lock()
	delete(greTxSeqDaemonStates, d)
	greTxSeqDaemonMu.Unlock()
}

// wireGreTxSeqSyncCallbacks installs the SessionSync receive handler for
// syncMsgGreTxSeq (#20724). Must be called before ss.Start.
//
// The callback only merges into a monotonic coalescing map and signals
// runGreTxSeqApplyLoop so SessionSync.receiveLoop never blocks on helper IPC.
func (d *Daemon) wireGreTxSeqSyncCallbacks(ss *cluster.SessionSync) {
	if d == nil || ss == nil {
		return
	}
	_ = d.greTxSeqState(true)
	ss.OnGreTxSeqsReceived = func(entries []dpuserspace.GreTxSeqWire) error {
		d.enqueueReceivedGreTxSeqs(entries)
		return nil
	}
}

func (d *Daemon) enqueueReceivedGreTxSeqs(entries []dpuserspace.GreTxSeqWire) {
	if d == nil || len(entries) == 0 {
		return
	}
	st := d.greTxSeqState(true)
	st.recvMu.Lock()
	if st.pending == nil {
		st.pending = make(map[greTxSeqDaemonKey]uint32, len(entries))
	}
	for _, e := range entries {
		k := greTxSeqDaemonKey{
			outerFamily:    e.OuterFamily,
			source:         e.Source,
			destination:    e.Destination,
			key:            e.Key,
			transportTable: e.TransportTable,
		}
		if cur, exists := st.pending[k]; exists {
			if int32(e.TxSeq-cur) > 0 {
				st.pending[k] = e.TxSeq
			}
		} else if len(st.pending) < maxDaemonGreTxSeqs {
			st.pending[k] = e.TxSeq
		}
	}
	ch := st.applyCh
	st.recvMu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (d *Daemon) resetGreTxSeqSyncSent() {
	st := d.greTxSeqState(false)
	if st == nil {
		return
	}
	st.sendMu.Lock()
	st.hasSent = false
	st.lastSentFP = 0
	st.sendMu.Unlock()
}

func (d *Daemon) drainPendingGreTxSeqs() {
	st := d.greTxSeqState(false)
	if st == nil {
		return
	}
	for {
		st.recvMu.Lock()
		if len(st.pending) == 0 {
			st.recvMu.Unlock()
			return
		}
		importFn := st.importFn
		st.recvMu.Unlock()

		// #20724: verify dataplane manager is published BEFORE draining
		// st.pending so early peer watermarks received during startup are
		// retained rather than dropped.
		if importFn == nil {
			mgr := d.persistentNatLeaseManager()
			if mgr == nil {
				return
			}
			importFn = mgr.ImportGreTxSeqs
		}

		st.recvMu.Lock()
		if len(st.pending) == 0 {
			st.recvMu.Unlock()
			return
		}
		pending := st.pending
		st.pending = nil
		st.recvMu.Unlock()

		batch := make([]dpuserspace.GreTxSeqWire, 0, len(pending))
		for k, seq := range pending {
			batch = append(batch, dpuserspace.GreTxSeqWire{
				OuterFamily:    k.outerFamily,
				Source:         k.source,
				Destination:    k.destination,
				Key:            k.key,
				TransportTable: k.transportTable,
				TxSeq:          seq,
			})
		}
		sortGreTxSeqWire(batch)

		if err := importFn(batch); err != nil {
			slog.Debug("cluster: standby GRE TX sequence import to helper failed",
				"count", len(batch), "err", err)
		}
	}
}

func (d *Daemon) runGreTxSeqApplyLoop(ctx context.Context) {
	st := d.greTxSeqState(true)
	if st == nil {
		return
	}
	applyCh := st.applyCh
	for {
		select {
		case <-ctx.Done():
			return
		case <-applyCh:
			d.drainPendingGreTxSeqs()
		}
	}
}

func (d *Daemon) nudgeGreTxSeqSyncImmediate() {
	st := d.greTxSeqState(false)
	if st == nil {
		return
	}
	select {
	case st.immediateCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) pushGreTxSeqsOnce(force bool) bool {
	if d == nil {
		return false
	}
	st := d.greTxSeqState(true)
	// #20724: on forced reconnect/bulk-ack push, invalidate the prior
	// last-sent fingerprint BEFORE export/send so a transient failure
	// retries automatically on the next 2s tick until a write succeeds.
	if force {
		st.sendMu.Lock()
		st.hasSent = false
		st.lastSentFP = 0
		st.sendMu.Unlock()
	}
	ss := d.getSessionSync()
	if ss == nil || !ss.IsConnected() {
		return false
	}
	exportFn := st.exportFn
	if exportFn == nil {
		mgr := d.persistentNatLeaseManager()
		if mgr == nil {
			return false
		}
		exportFn = mgr.ExportGreTxSeqs
	}
	entries, err := exportFn()
	if err != nil {
		slog.Debug("cluster: GRE TX sequence export from helper failed", "err", err)
		return false
	}
	if len(entries) == 0 {
		st.sendMu.Lock()
		st.hasSent = false
		st.lastSentFP = 0
		st.sendMu.Unlock()
		return false
	}
	sortGreTxSeqWire(entries)
	fp := fingerprintGreTxSeqs(entries)
	st.sendMu.Lock()
	if !force && st.hasSent && st.lastSentFP == fp {
		st.sendMu.Unlock()
		return false
	}
	st.sendMu.Unlock()

	if !ss.QueueGreTxSeqs(entries) {
		return false
	}
	st.sendMu.Lock()
	st.hasSent = true
	st.lastSentFP = fp
	st.sendMu.Unlock()
	return true
}

func (d *Daemon) runGreTxSeqSyncLoop(ctx context.Context) {
	st := d.greTxSeqState(true)
	if st == nil {
		return
	}
	ticker := time.NewTicker(greTxSeqSyncInterval)
	defer ticker.Stop()
	immediateCh := st.immediateCh
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.pushGreTxSeqsOnce(false)
		case <-immediateCh:
			d.pushGreTxSeqsOnce(true)
		}
	}
}

func sortGreTxSeqWire(entries []dpuserspace.GreTxSeqWire) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].OuterFamily != entries[j].OuterFamily {
			return entries[i].OuterFamily < entries[j].OuterFamily
		}
		if entries[i].Source != entries[j].Source {
			return entries[i].Source < entries[j].Source
		}
		if entries[i].Destination != entries[j].Destination {
			return entries[i].Destination < entries[j].Destination
		}
		if entries[i].Key != entries[j].Key {
			return entries[i].Key < entries[j].Key
		}
		return entries[i].TransportTable < entries[j].TransportTable
	})
}

func fingerprintGreTxSeqs(entries []dpuserspace.GreTxSeqWire) uint64 {
	h := fnv.New64a()
	var buf [8]byte
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(entries)))
	_, _ = h.Write(buf[:4])
	for _, e := range entries {
		_, _ = h.Write([]byte(e.OuterFamily))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(e.Source))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(e.Destination))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(e.TransportTable))
		_, _ = h.Write([]byte{0})
		binary.LittleEndian.PutUint32(buf[0:4], e.Key)
		binary.LittleEndian.PutUint32(buf[4:8], e.TxSeq)
		_, _ = h.Write(buf[:])
	}
	return h.Sum64()
}
