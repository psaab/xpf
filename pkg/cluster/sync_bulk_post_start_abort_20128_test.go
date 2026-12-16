package cluster

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

type failOnceV4DP20128 struct {
	*mockSweepDP
	failV4 atomic.Bool
}

func (d *failOnceV4DP20128) Sessions() dataplane.SessionStore {
	return dataplane.NewDataPlaneSessionStore(d)
}

func (d *failOnceV4DP20128) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	if d.failV4.CompareAndSwap(true, false) {
		return errors.New("injected mid-walk v4 iterate failure (#20128)")
	}
	return d.mockSweepDP.IterateSessions(fn)
}

func (d *failOnceV4DP20128) BatchIterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	if d.failV4.CompareAndSwap(true, false) {
		return errors.New("injected mid-walk v4 iterate failure (#20128)")
	}
	return d.mockSweepDP.BatchIterateSessions(fn)
}

// TestPostBulkStartAbortPreservesRetryDebtAndHealsCutInstalls20128 pins #20128:
//  1. A debt-free bulk that writes BulkStart (publishing the #19449
//     stale-install cut that discards pre-snapshot queued installs) and then
//     aborts before BulkEnd on a live connection MUST arm bulkAckRetryOwed so
//     the sender does not silently drop those sessions or open failover
//     readiness, and the sweep re-drives an authoritative replacement bulk
//     that delivers the live sessions to the standby.
//  2. If an earlier withheld pendingBulkAckEpoch existed before a
//     request-triggered bulk aborted after BulkStart, clearing pendingBulkAck
//     MUST preserve the retry obligation in bulkAckRetryOwed rather than
//     dropping every sender retry trigger.
//
// Fail-on-revert: calling clearPendingBulkAck without arming bulkAckRetryOwed
// on post-BulkStart aborts leaves BulkAckRetryOwed=false, ReadyForManualFailover=true,
// and syncSweep never re-drives the replacement bulk so session K never reaches
// the standby.
func TestPostBulkStartAbortPreservesRetryDebtAndHealsCutInstalls20128(t *testing.T) {
	kLive := key19449V4(42, 42000)
	vLive := val19449V4(5)

	senderInner := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			kLive: vLive,
		},
		v6sessions:     map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
		sessionCounter: 1,
	}
	senderDP := &failOnceV4DP20128{mockSweepDP: senderInner}
	receiverDP := &mockSweepDP{
		v4sessions:     map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions:     map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
		sessionCounter: 1,
	}

	sender := NewSessionSync(":0", "10.0.0.2:4785", senderDP)
	sender.IsPrimaryFn = func() bool { return true }
	sender.IsPrimaryForRGFn = func(rgID int) bool { return rgID == 5 }
	sender.SetZoneRGMap(map[uint16]int{5: 5})

	receiver := NewSessionSync(":0", "10.0.0.1:4785", receiverDP)
	receiver.IsPrimaryFn = func() bool { return false }
	receiver.IsPrimaryForRGFn = func(rgID int) bool { return rgID == 1 }
	receiver.SetZoneRGMap(map[uint16]int{1: 1, 5: 5})

	startSendLoop, stopLoops := wireBidirectionalPair19449(t, sender, receiver, false)
	defer stopLoops()

	// Ensure NO pre-existing cold-prime or forced-resync debt (the exact
	// debt-free request-triggered shape).
	sender.needColdPrime.Store(false)
	sender.forceResync.Store(false)

	// Queue a pre-snapshot incremental install for kLive BEFORE BulkStart.
	// SendLoop is not started yet so the frame sits in sendCh when BulkStart
	// captures the #19449 cut.
	sender.QueueSessionV4(kLive, vLive)

	// Inject a post-BulkStart non-disconnect abort during ForEachV4.
	senderDP.failV4.Store(true)
	if err := sender.doBulkSync(); err == nil {
		t.Fatal("expected injected post-BulkStart v4 iterate error, got nil")
	}

	// Start sendLoop now: the #19449 cut published at BulkStart discards the
	// pre-snapshot queued install for kLive.
	startSendLoop()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(sender.sendCh) == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Verify #20128 invariant: connection stayed live, pre-cut install was
	// dropped, AND bulkAckRetryOwed is armed (blocking manual failover and
	// obligating the sweep to re-drive an authoritative replacement bulk).
	if !sender.stats.Connected.Load() {
		t.Fatal("fixture: connection unexpectedly disconnected on iterate abort")
	}
	readiness := sender.TransferReadiness()
	if !readiness.BulkAckRetryOwed || readiness.ReadyForManualFailover() {
		t.Fatalf("#20128: post-BulkStart abort did not arm bulkAckRetryOwed: %+v", readiness)
	}

	// Advance backoff open and run one sweep tick: redriveAgedBulk MUST send
	// the replacement authoritative bulk and deliver kLive to the standby!
	sender.bulkRetryReset()
	sender.syncSweep()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sender.stats.BulkSyncs.Load() >= 1 && sender.TransferReadiness().ReadyForManualFailover() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stopLoops()
	if _, present := receiverDP.v4sessions[kLive]; !present {
		t.Fatal("#20128: standby never received kLive after post-BulkStart abort + sweep redrive")
	}
	if r := sender.TransferReadiness(); !r.ReadyForManualFailover() {
		t.Fatalf("#20128: readiness did not clear after replacement bulk ACK: %+v", r)
	}
}

// TestPostBulkStartOwnerDemotionAbortPreservesWithheldAckEpoch20128 pins the
// withheld-epoch half of #20128: when an earlier BulkEnd's ACK is still pending
// (pendingBulkAckEpoch != 0) and a request-triggered bulk aborts after
// BulkStart (e.g. RG ownership changed mid-walk before BulkEnd), clearing the
// old pending epoch MUST leave bulkAckRetryOwed armed rather than erasing the
// sender's re-drive obligation.
func TestPostBulkStartOwnerDemotionAbortPreservesWithheldAckEpoch20128(t *testing.T) {
	senderDP := &mockSweepDP{
		v4sessions:     map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions:     map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
		sessionCounter: 1,
	}
	ss := NewSessionSync(":0", "10.0.0.2:4785", senderDP)
	var ownsRG5 atomic.Bool
	ownsRG5.Store(true)
	ss.IsPrimaryFn = func() bool { return true }
	ss.IsPrimaryForRGFn = func(rgID int) bool { return rgID == 5 && ownsRG5.Load() }
	ss.SetZoneRGMap(map[uint16]int{5: 5})

	conn := newBulkCaptureConn()
	ss.mu.Lock()
	ss.conn0 = conn
	ss.mu.Unlock()
	ss.stats.Connected.Store(true)

	// Simulate an earlier withheld BulkEnd awaiting its ACK.
	ss.pendingBulkAckEpoch.Store(777)
	ss.pendingBulkAckSince.Store(ss.nowMono())

	// Mid-walk (after BulkStart, before BulkEnd) demote RG 5 so
	// verifySenderClaimedRGsStillOwned aborts without BulkEnd.
	ss.testBeforeBulkRows = func() {
		ownsRG5.Store(false)
	}
	if err := ss.doBulkSync(); err == nil {
		t.Fatal("expected mid-walk RG ownership abort, got nil")
	}
	if _, _, pending := ss.PendingBulkAck(); pending {
		t.Fatal("stale pendingBulkAckEpoch should have been cleared on abort")
	}
	if !ss.bulkAckRetryOwed.Load() {
		t.Fatal("#20128: clearing withheld pendingBulkAckEpoch on post-BulkStart abort erased bulkAckRetryOwed")
	}
	if ss.TransferReadiness().ReadyForManualFailover() {
		t.Fatal("#20128: manual failover readiness opened despite aborted post-BulkStart bulk")
	}
}

// TestOlderBulkAckCannotClearWatermarkAbortRetryDebt20128 pins #20128's
// epoch-ordering invariant: when earlier bulk E1 is pending, a newer bulk
// E2 > E1 hits a watermark abort (leaving pendingBulkAckEpoch == E1 per #10283
// while stamping bulkAckRetryOwedEpoch == E2), and an in-flight BulkAck(E1)
// arrives, handleBulkAck(E1) MUST NOT clear bulkAckRetryOwed. Only a later
// replacement bulk E3 >= E2 may clear the retry debt.
func TestOlderBulkAckCannotClearWatermarkAbortRetryDebt20128(t *testing.T) {
	sender := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	sender.IsPrimaryFn = func() bool { return true }
	sender.IsPrimaryForRGFn = func(rgID int) bool { return rgID == 5 }
	sender.SetZoneRGMap(map[uint16]int{5: 5})

	conn := newGapCaptureConn()
	sender.mu.Lock()
	sender.conn0 = conn
	sender.mu.Unlock()
	sender.stats.Connected.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	beforeWrite := make(chan struct{})
	sender.testBeforeQueuedWrite = func() {
		close(beforeWrite)
		cancel()
	}
	go sender.sendLoop(ctx)

	key := key19449V4(88, 44000)
	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		sender.QueueSessionV4(key, val19449V4(5))
		return BulkSnapshot{}, nil
	}

	const oldEpoch = uint64(91)
	sender.pendingBulkAckEpoch.Store(oldEpoch)
	sender.pendingBulkAckSince.Store(sender.nowMono())

	errCh := make(chan error, 1)
	go func() { errCh <- sender.doBulkSync() }()
	select {
	case <-beforeWrite:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for queued-write cancellation")
	}
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected watermark abort error, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watermark abort")
	}

	if got := sender.pendingBulkAckEpoch.Load(); got != oldEpoch {
		t.Fatalf("#10283 regression: watermark abort changed pendingBulkAckEpoch to %d, want %d", got, oldEpoch)
	}
	if !sender.bulkAckRetryOwed.Load() {
		t.Fatal("#20128: watermark abort did not arm bulkAckRetryOwed")
	}
	owedEpoch := sender.bulkAckRetryOwedEpoch.Load()
	if owedEpoch <= oldEpoch {
		t.Fatalf("#20128: bulkAckRetryOwedEpoch = %d, want > oldEpoch (%d)", owedEpoch, oldEpoch)
	}

	// Deliver in-flight BulkAck(E1) for oldEpoch: it MUST clear pendingBulkAckEpoch
	// without clearing bulkAckRetryOwed armed by aborted E2 > E1.
	var ackPayload [8]byte
	binary.LittleEndian.PutUint64(ackPayload[:], oldEpoch)
	if !sender.handleBulkAck(nil, ackPayload[:]) {
		t.Fatal("handleBulkAck(oldEpoch) returned false, want true")
	}
	if !sender.bulkAckRetryOwed.Load() {
		t.Fatal("#20128: in-flight BulkAck(E1) wiped bulkAckRetryOwed armed by newer aborted bulk E2 > E1")
	}
	if sender.TransferReadiness().ReadyForManualFailover() {
		t.Fatal("#20128: ReadyForManualFailover opened after stale BulkAck(E1) despite aborted E2 > E1")
	}

	// Now a replacement bulk E3 > E2 completes cleanly and receives BulkAck(E3).
	sender.BulkSnapshotSource = nil
	if err := sender.doBulkSync(); err != nil {
		t.Fatalf("replacement doBulkSync failed: %v", err)
	}
	newEpoch, _, ok := sender.PendingBulkAck()
	if !ok || newEpoch <= owedEpoch {
		t.Fatalf("replacement PendingBulkAck = (%d, %v), want > %d", newEpoch, ok, owedEpoch)
	}
	if sender.bulkAckRetryOwed.Load() {
		t.Fatal("replacement bulk E3 > E2 should have transferred retry obligation to PendingBulkAck")
	}
	binary.LittleEndian.PutUint64(ackPayload[:], newEpoch)
	if !sender.handleBulkAck(nil, ackPayload[:]) {
		t.Fatal("handleBulkAck(newEpoch) returned false")
	}
	if r := sender.TransferReadiness(); !r.ReadyForManualFailover() {
		t.Fatalf("readiness did not open after BulkAck(E3): %+v", r)
	}
}

// TestConcurrentOlderBulkAckAndPostBulkStartAbortPreservesRetryDebt20128 pins
// the concurrent race between handleBulkAck(E1) and abortPostBulkStartLocked(E2)
// under -race: regardless of goroutine scheduling, bulkAckRetryOwed MUST remain
// armed for E2 > E1.
func TestConcurrentOlderBulkAckAndPostBulkStartAbortPreservesRetryDebt20128(t *testing.T) {
	ss := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	for i := uint64(1); i <= 200; i++ {
		e1 := i * 10
		e2 := e1 + 5
		ss.pendingBulkAckMu.Lock()
		ss.pendingBulkAckEpoch.Store(e1)
		ss.pendingBulkAckSince.Store(ss.nowMono())
		ss.bulkAckRetryOwed.Store(false)
		ss.bulkAckRetryOwedEpoch.Store(0)
		ss.pendingBulkAckMu.Unlock()

		var ackPayload [8]byte
		binary.LittleEndian.PutUint64(ackPayload[:], e1)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			ss.handleBulkAck(nil, ackPayload[:])
		}()
		go func() {
			defer wg.Done()
			ss.abortPostBulkStartLocked(e2)
		}()
		wg.Wait()

		if !ss.bulkAckRetryOwed.Load() {
			t.Fatalf("iter %d: concurrent handleBulkAck(%d) wiped bulkAckRetryOwed armed by abort(%d)", i, e1, e2)
		}
		if got := ss.bulkAckRetryOwedEpoch.Load(); got != e2 {
			t.Fatalf("iter %d: bulkAckRetryOwedEpoch = %d, want %d", i, got, e2)
		}
	}
}
