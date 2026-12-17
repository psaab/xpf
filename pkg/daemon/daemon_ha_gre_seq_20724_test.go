package daemon

import (
	"errors"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestDaemonGreTxSeqSyncCoalescingAndCallbackWiring20724(t *testing.T) {
	t.Parallel()

	d := &Daemon{}
	defer d.cleanupGreTxSeqState()

	var mu sync.Mutex
	var imported [][]dpuserspace.GreTxSeqWire
	st := d.greTxSeqState(true)
	st.importFn = func(entries []dpuserspace.GreTxSeqWire) error {
		mu.Lock()
		imported = append(imported, append([]dpuserspace.GreTxSeqWire(nil), entries...))
		mu.Unlock()
		return nil
	}

	ss := &cluster.SessionSync{}
	d.wireGreTxSeqSyncCallbacks(ss)
	if ss.OnGreTxSeqsReceived == nil {
		t.Fatal("wireGreTxSeqSyncCallbacks did not install OnGreTxSeqsReceived")
	}

	// Simulate rapid updates arriving on the SessionSync read loop before the
	// apply loop drains: older sequence must not regress newer 5M watermark.
	if err := ss.OnGreTxSeqsReceived([]dpuserspace.GreTxSeqWire{{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          5_000_000,
	}}); err != nil {
		t.Fatalf("first OnGreTxSeqsReceived: %v", err)
	}
	if err := ss.OnGreTxSeqsReceived([]dpuserspace.GreTxSeqWire{{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          4_000_000,
	}}); err != nil {
		t.Fatalf("stale OnGreTxSeqsReceived: %v", err)
	}
	d.drainPendingGreTxSeqs()

	if len(imported) != 1 || len(imported[0]) != 1 || imported[0][0].TxSeq != 5_000_000 {
		t.Fatalf("imported = %+v, want single batch with TxSeq=5000000", imported)
	}

	// Wraparound across 0xFFFF_FFFF -> 0 advances cleanly.
	if err := ss.OnGreTxSeqsReceived([]dpuserspace.GreTxSeqWire{{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          0xFFFF_FF00,
	}}); err != nil {
		t.Fatalf("near-wrap OnGreTxSeqsReceived: %v", err)
	}
	if err := ss.OnGreTxSeqsReceived([]dpuserspace.GreTxSeqWire{{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          0,
	}}); err != nil {
		t.Fatalf("wrapped-zero OnGreTxSeqsReceived: %v", err)
	}
	d.drainPendingGreTxSeqs()

	if len(imported) != 2 || len(imported[1]) != 1 || imported[1][0].TxSeq != 0 {
		t.Fatalf("second imported batch = %+v, want wrapped TxSeq=0", imported)
	}
}

func TestDaemonGreTxSeqDisconnectFailedNudgeRetriesAndNilManagerRetains20724(t *testing.T) {
	t.Parallel()

	// 1. Nil dataplane manager during startup MUST retain pending peer
	//    watermarks instead of popping and dropping them.
	dNil := &Daemon{}
	defer dNil.cleanupGreTxSeqState()
	w := dpuserspace.GreTxSeqWire{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          5_000_000,
	}
	dNil.enqueueReceivedGreTxSeqs([]dpuserspace.GreTxSeqWire{w})
	dNil.drainPendingGreTxSeqs() // dataplane manager is nil -> must retain

	var delivered [][]dpuserspace.GreTxSeqWire
	dNil.greTxSeqState(true).importFn = func(entries []dpuserspace.GreTxSeqWire) error {
		delivered = append(delivered, append([]dpuserspace.GreTxSeqWire(nil), entries...))
		return nil
	}
	dNil.drainPendingGreTxSeqs()
	if len(delivered) != 1 || len(delivered[0]) != 1 || delivered[0][0].TxSeq != 5_000_000 {
		t.Fatalf("pending watermarks dropped while dataplane manager was nil: delivered=%+v", delivered)
	}

	// 2. Disconnect + failed forced nudge on reconnect MUST NOT suppress the
	//    subsequent 2s periodic non-forced retry for an unchanged idle counter.
	d := &Daemon{}
	defer d.cleanupGreTxSeqState()
	st := d.greTxSeqState(true)

	var exportErr error
	st.exportFn = func() ([]dpuserspace.GreTxSeqWire, error) {
		if exportErr != nil {
			return nil, exportErr
		}
		return []dpuserspace.GreTxSeqWire{w}, nil
	}

	// Simulate an already-sent watermark before a peer disconnect/reconnect.
	st.sendMu.Lock()
	st.hasSent = true
	st.lastSentFP = fingerprintGreTxSeqs([]dpuserspace.GreTxSeqWire{w})
	st.sendMu.Unlock()

	// Forced connect-nudge fails transiently before reaching QueueGreTxSeqs:
	// pushGreTxSeqsOnce(true) MUST clear hasSent BEFORE exportFn/connect check
	// so the next non-forced 2s tick does not suppress the retry.
	exportErr = errors.New("transient helper restart")
	if d.pushGreTxSeqsOnce(true) {
		t.Fatal("pushGreTxSeqsOnce(true) must return false when disconnected/export fails")
	}
	st.sendMu.Lock()
	if st.hasSent || st.lastSentFP != 0 {
		st.sendMu.Unlock()
		t.Fatalf("pushGreTxSeqsOnce(true) must clear hasSent/lastSentFP on entry: hasSent=%v fp=%x", st.hasSent, st.lastSentFP)
	}
	st.sendMu.Unlock()

	// Disconnect hook (onSessionSyncPeerDisconnected -> resetGreTxSeqSyncSent)
	// must likewise clear hasSent and lastSentFP for the reconnecting peer.
	st.sendMu.Lock()
	st.hasSent = true
	st.lastSentFP = fingerprintGreTxSeqs([]dpuserspace.GreTxSeqWire{w})
	st.sendMu.Unlock()
	d.resetGreTxSeqSyncSent()
	st.sendMu.Lock()
	if st.hasSent || st.lastSentFP != 0 {
		st.sendMu.Unlock()
		t.Fatalf("resetGreTxSeqSyncSent did not clear state: hasSent=%v fp=%x", st.hasSent, st.lastSentFP)
	}
	st.sendMu.Unlock()
}
