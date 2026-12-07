package cluster

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

func key19449V4(last byte, sport uint16) dataplane.SessionKey {
	return dataplane.SessionKey{
		SrcIP: [4]byte{10, 49, 19, last}, DstIP: [4]byte{172, 16, 49, 20},
		Protocol: 6, SrcPort: sport, DstPort: 5201,
	}
}

func key19449V6(last byte, sport uint16) dataplane.SessionKeyV6 {
	var src, dst [16]byte
	src[0], src[1], src[15] = 0x20, 0x01, last
	dst[0], dst[1], dst[15] = 0x20, 0x01, 0x99
	return dataplane.SessionKeyV6{
		SrcIP: src, DstIP: dst,
		Protocol: 6, SrcPort: sport, DstPort: 5201,
	}
}

func val19449V4(zone uint16) dataplane.SessionValue {
	return dataplane.SessionValue{
		State:       dataplane.SessStateEstablished,
		IngressZone: zone,
		Created:     100,
		LastSeen:    100,
		Timeout:     300,
	}
}

func val19449V6(zone uint16) dataplane.SessionValueV6 {
	return dataplane.SessionValueV6{
		State:       dataplane.SessStateEstablished,
		IngressZone: zone,
		Created:     100,
		LastSeen:    100,
		Timeout:     300,
	}
}

func newPair19449(t *testing.T, senderDP, receiverDP *mockSweepDP) (*SessionSync, *SessionSync) {
	t.Helper()
	sender := NewSessionSync(":0", "10.0.0.2:4785", senderDP)
	sender.IsPrimaryFn = func() bool { return true }
	sender.IsPrimaryForRGFn = func(rgID int) bool { return rgID == 5 }
	sender.SetZoneRGMap(map[uint16]int{5: 5})

	receiver := NewSessionSync(":0", "10.0.0.1:4785", receiverDP)
	receiver.IsPrimaryFn = func() bool { return false }
	receiver.IsPrimaryForRGFn = func(rgID int) bool { return rgID == 1 }
	receiver.SetZoneRGMap(map[uint16]int{1: 1, 5: 5})
	return sender, receiver
}

// wireBidirectionalPair19449 connects sender and receiver over a real TCP pair
// (optionally wrapped in authenticated authConns) and starts both receiveLoops.
// It returns startSendLoop (which launches sender.sendLoop once) and stopLoops
// (which cancels, closes, and waits for all goroutines to exit so tests can
// inspect mockSweepDP maps race-free).
func wireBidirectionalPair19449(t *testing.T, sender, receiver *SessionSync, authed bool) (startSendLoop, stopLoops func()) {
	t.Helper()
	cSender, cReceiver := tcpPair(t)
	var senderConn, receiverConn net.Conn = cSender, cReceiver
	if authed {
		keyS2R := []byte("19449-s2r-auth-frame-key-32bytes")
		keyR2S := []byte("19449-r2s-auth-frame-key-32bytes")
		senderConn = &authConn{Conn: cSender, writeKey: keyS2R, readKey: keyR2S}
		receiverConn = &authConn{Conn: cReceiver, writeKey: keyR2S, readKey: keyS2R}
	}

	sender.mu.Lock()
	sender.conn0 = senderConn
	sender.stats.Connected.Store(true)
	sender.mu.Unlock()

	receiver.mu.Lock()
	receiver.conn0 = receiverConn
	receiver.stats.Connected.Store(true)
	receiver.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		sender.receiveLoop(ctx, senderConn)
	}()
	go func() {
		defer wg.Done()
		receiver.receiveLoop(ctx, receiverConn)
	}()

	var sendOnce sync.Once
	startSendLoop = func() {
		sendOnce.Do(func() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sender.sendLoop(ctx)
			}()
		})
	}

	var stopOnce sync.Once
	stopLoops = func() {
		stopOnce.Do(func() {
			cancel()
			_ = senderConn.Close()
			_ = receiverConn.Close()
			wg.Wait()
		})
	}
	t.Cleanup(stopLoops)
	return startSendLoop, stopLoops
}

func waitUntil19449(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// TestSessionInstallFrameGenerationOffsets19449 pins that
// sessionInstallFrameGeneration reads the exact #2170 Generation field from
// both V4 and V6 wire frames (including with the PrimaryLiveness marker) and
// returns isSessionInstall=false for every non-session frame type.
func TestSessionInstallFrameGenerationOffsets19449(t *testing.T) {
	k4 := key19449V4(1, 40001)
	v4 := val19449V4(5)
	v4.Generation = 0x0102030405060708
	if gen, ok := sessionInstallFrameGeneration(encodeSessionV4(k4, v4)); !ok || gen != v4.Generation {
		t.Fatalf("V4 session frame: got (gen=%#x, ok=%v), want (%#x, true)", gen, ok, v4.Generation)
	}
	v4.PrimaryLiveness = true
	if gen, ok := sessionInstallFrameGeneration(encodeSessionV4(k4, v4)); !ok || gen != v4.Generation {
		t.Fatalf("V4 primary-liveness session frame: got (gen=%#x, ok=%v), want (%#x, true)", gen, ok, v4.Generation)
	}

	k6 := key19449V6(2, 40002)
	v6 := val19449V6(5)
	v6.Generation = 0x1122334455667788
	if gen, ok := sessionInstallFrameGeneration(encodeSessionV6(k6, v6)); !ok || gen != v6.Generation {
		t.Fatalf("V6 session frame: got (gen=%#x, ok=%v), want (%#x, true)", gen, ok, v6.Generation)
	}
	v6.PrimaryLiveness = true
	if gen, ok := sessionInstallFrameGeneration(encodeSessionV6(k6, v6)); !ok || gen != v6.Generation {
		t.Fatalf("V6 primary-liveness session frame: got (gen=%#x, ok=%v), want (%#x, true)", gen, ok, v6.Generation)
	}

	// Truncated V4/V6 session frames (header present, payload shorter than the
	// Generation field) must still classify as session installs with gen == 0.
	truncatedSessions := []struct {
		name  string
		frame []byte
	}{
		{"v4_empty_payload", encodeRawMessage(syncMsgSessionV4, nil)},
		{"v4_short_before_gen", encodeRawMessage(syncMsgSessionV4, make([]byte, sessionV4GenPayloadOffset+7))},
		{"v6_empty_payload", encodeRawMessage(syncMsgSessionV6, nil)},
		{"v6_short_before_gen", encodeRawMessage(syncMsgSessionV6, make([]byte, sessionV6GenPayloadOffset+7))},
	}
	for _, tc := range truncatedSessions {
		if gen, ok := sessionInstallFrameGeneration(tc.frame); !ok || gen != 0 {
			t.Fatalf("truncated %s: got (gen=%d, ok=%v), want (0, true)", tc.name, gen, ok)
		}
	}

	nonSessions := [][]byte{
		encodeDeleteV4(k4, 99, false),
		encodeDeleteV6(k6, 99, false),
		encodeDeleteScopedV4(k4, 99, false, 100007, 42),
		encodeDeleteScopedV6(k6, 99, false, 100007, 42),
		encodeRawMessage(syncMsgBarrier, make([]byte, 8)),
		encodeRawMessage(syncMsgBulkRequest, nil),
		[]byte{0, 1, 2},
		nil,
	}
	for i, frame := range nonSessions {
		if gen, ok := sessionInstallFrameGeneration(frame); ok || gen != 0 {
			t.Fatalf("non-session frame[%d] misclassified: got (gen=%d, ok=%v), want (0, false)", i, gen, ok)
		}
	}
}

// TestForcedResyncDropsStaleQueuedInstallV4AndV6AfterJournalOverflow19449
// exercises the exact #19449 defect path end-to-end:
//  1. Writer is stalled (sendLoop not draining yet) while Connected=true.
//  2. Stale install(K4) and install(K6) are enqueued into sendCh.
//  3. K4 and K6 close and are absent from BulkSnapshotSource (which holds only
//     live sessions L4 and L6).
//  4. sendCh fills to capacity so QueueDeleteV4(K4) and QueueDeleteV6(K6) fall
//     back to deleteJournal; >deleteJournalDefaultCap deletes overflow the
//     journal, evicting delete(K4) and delete(K6) and arming forceResync (#5450).
//  5. Writer unblocks at testBeforeBulkRows (strictly after BulkStart) on a
//     live sender<->receiver pair and syncSweep() runs the forced bulk resync
//     through BulkAck.
//
// RED on revert: sendLoop writes the surviving pre-snapshot install(K4) and
// install(K6) inside BulkStart..BulkEnd before waitQueuedFrameWatermark releases
// BulkEnd, admitting K4 and K6 to the receiver keep-set and retaining both ghost
// sessions after BulkAck.
func TestForcedResyncDropsStaleQueuedInstallV4AndV6AfterJournalOverflow19449(t *testing.T) {
	staleK4 := key19449V4(10, 41010)
	staleK6 := key19449V6(11, 41011)
	liveL4 := key19449V4(20, 41020)
	liveL6 := key19449V6(21, 41021)
	v4 := val19449V4(5)
	v6 := val19449V6(5)

	senderDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
	}
	receiverDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			staleK4: v4,
			liveL4:  v4,
		},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			staleK6: v6,
			liveL6:  v6,
		},
	}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	// Step 1: Enqueue stale install(K4) and install(K6) into sendCh while writer is stalled.
	sender.QueueSessionV4(staleK4, v4)
	sender.QueueSessionV6(staleK6, v6)

	// Step 2: Fill the remainder of sendCh so subsequent deletes enter deleteJournal.
	for i := 0; len(sender.sendCh) < cap(sender.sendCh); i++ {
		k := key19449V4(byte(100+(i%150)), uint16(50000+i))
		sender.QueueSessionV4(k, v4)
	}

	// Step 3: K4 and K6 close. Their deletes cannot fit in full sendCh, so they
	// enter deleteJournal; overflowing past deleteJournalDefaultCap evicts both
	// deletes and arms forceResync (#5450).
	sender.QueueDeleteV4(staleK4, false)
	sender.QueueDeleteV6(staleK6, false)
	for i := 0; i <= deleteJournalDefaultCap; i++ {
		k := key19449V4(byte(30+(i%60)), uint16(20000+(i%40000)))
		sender.QueueDeleteV4(k, false)
	}
	if !sender.forceResync.Load() {
		t.Fatal("precondition: forceResync was not armed after deleteJournal overflow")
	}

	// Step 4: Table-truth snapshot contains ONLY live L4 and L6 (K4 and K6 are closed).
	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{{Key: liveL4, Value: v4}},
			V6: []dataplane.SessionEntryV6{{Key: liveL6, Value: v6}},
		}, nil
	}

	// Step 5: Connect live sender<->receiver and unblock sendLoop immediately
	// after BulkStart (testBeforeBulkRows), deterministically placing sendCh's
	// drain inside the BulkStart..BulkEnd window.
	startSendLoop, stopLoops := wireBidirectionalPair19449(t, sender, receiver, false)
	sender.testBeforeBulkRows = func() {
		startSendLoop()
	}

	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		sender.syncSweep()
	}()
	t.Cleanup(func() {
		stopLoops()
		<-sweepDone
	})

	select {
	case <-sweepDone:
	case <-time.After(10 * time.Second):
		t.Fatal("syncSweep forced bulk resync timed out")
	}

	waitUntil19449(t, 5*time.Second, "BulkAck received by sender", func() bool {
		return sender.outboundBulkAcked.Load() && sender.pendingBulkAckEpoch.Load() == 0
	})
	if sender.forceResync.Load() {
		t.Fatal("forceResync remained armed after successful forced bulk resync")
	}
	stopLoops()

	if _, exists := receiverDP.v4sessions[staleK4]; exists {
		t.Fatal("#19449: ghost V4 session K4 survived forced bulk resync after BulkAck")
	}
	if _, exists := receiverDP.v6sessions[staleK6]; exists {
		t.Fatal("#19449: ghost V6 session K6 survived forced bulk resync after BulkAck")
	}
	if _, exists := receiverDP.v4sessions[liveL4]; !exists {
		t.Fatal("live V4 session L4 was lost during forced bulk resync")
	}
	if _, exists := receiverDP.v6sessions[liveL6]; !exists {
		t.Fatal("live V6 session L6 was lost during forced bulk resync")
	}
}

// failingOnceConn fails Write immediately so sendLoop pops a frame from sendCh,
// hits a transport error, disconnects, and retains the frame in its local retry slot.
type failingOnceConn struct {
	writeAttempted chan struct{}
	once           sync.Once
	closed         chan struct{}
	closeOnce      sync.Once
}

func newFailingOnceConn() *failingOnceConn {
	return &failingOnceConn{
		writeAttempted: make(chan struct{}),
		closed:         make(chan struct{}),
	}
}

func (c *failingOnceConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}
func (c *failingOnceConn) Write([]byte) (int, error) {
	c.once.Do(func() { close(c.writeAttempted) })
	return 0, errors.New("injected write failure")
}
func (c *failingOnceConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *failingOnceConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4785}
}
func (c *failingOnceConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 4785}
}
func (c *failingOnceConn) SetDeadline(time.Time) error      { return nil }
func (c *failingOnceConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingOnceConn) SetWriteDeadline(time.Time) error { return nil }

// TestBulkResyncDropsStaleInstallInSendLoopRetrySlotAcrossDisconnect19449
// verifies that a stale session install ALREADY popped out of sendCh into
// sendLoop's local retry variable (len(sendCh) == 0!) before a disconnect is
// dropped rather than written inside the reconnect authoritative bulk window.
func TestBulkResyncDropsStaleInstallInSendLoopRetrySlotAcrossDisconnect19449(t *testing.T) {
	staleK := key19449V4(31, 42031)
	liveL := key19449V4(32, 42032)
	v4 := val19449V4(5)

	senderDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{}}
	receiverDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
		staleK: v4,
		liveL:  v4,
	}}
	sender, receiver := newPair19449(t, senderDP, receiverDP)

	failConn := newFailingOnceConn()
	sender.mu.Lock()
	sender.conn0 = failConn
	sender.stats.Connected.Store(true)
	sender.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	sendLoopDone := make(chan struct{})
	go func() {
		defer close(sendLoopDone)
		sender.sendLoop(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = failConn.Close()
		<-sendLoopDone
	})

	// Enqueue staleK; sendLoop pops it, attempts Write on failConn, fails, and
	// enters its disconnected retry loop holding staleK in its local msg var.
	sender.QueueSessionV4(staleK, v4)
	select {
	case <-failConn.writeAttempted:
	case <-time.After(2 * time.Second):
		t.Fatal("sendLoop never attempted to write staleK on failConn")
	}
	waitUntil19449(t, 2*time.Second, "failConn disconnected and sendCh empty", func() bool {
		return sender.getActiveConn() == nil && len(sender.sendCh) == 0
	})

	// Install capConn INSIDE BulkSnapshotSource (while doBulkSync already holds
	// bulkStartMu!), guaranteeing deterministically that sendLoop cannot write
	// staleK before BulkStart.
	capConn := newGapCaptureConn()
	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		sender.mu.Lock()
		sender.conn0 = capConn
		sender.stats.Connected.Store(true)
		sender.mu.Unlock()
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{{Key: liveL, Value: v4}},
		}, nil
	}

	if err := sender.doBulkSync(); err != nil {
		t.Fatalf("doBulkSync: %v", err)
	}

	// Pin the !writeStarted guard: staleK already incremented queuedFrameStarted
	// on its failed initial attempt on failConn, so dropping it on retry must
	// not double-increment queuedFrameStarted past queuedFrameSeq.
	sender.queuedFrameMu.Lock()
	started, seq, resolved := sender.queuedFrameStarted, sender.queuedFrameSeq, sender.queuedFrameResolved
	sender.queuedFrameMu.Unlock()
	if started != seq || resolved != seq {
		t.Fatalf("#19449: retry-slot drop corrupted watermark counters: started=%d resolved=%d want seq=%d",
			started, resolved, seq)
	}

	frames := splitFrames10284(t, capConn.bytes())
	for _, f := range frames {
		if f.typ == syncMsgSessionV4 {
			k, _, ok := decodeSessionV4Payload(f.payload)
			if !ok {
				t.Fatal("failed to decode captured V4 session frame")
			}
			if k == staleK {
				t.Fatal("#19449: staleK from sendLoop retry slot was written on reconnect wire inside bulk window")
			}
		}
	}

	starts, ends := replayBulkFrames(t, receiver, capConn.bytes())
	if starts != 1 || ends != 1 {
		t.Fatalf("expected 1 bulk window, got starts=%d ends=%d", starts, ends)
	}
	if _, exists := receiverDP.v4sessions[staleK]; exists {
		t.Fatal("#19449: ghost staleK from sendLoop retry slot survived BulkEnd on receiver")
	}
	if _, exists := receiverDP.v4sessions[liveL]; !exists {
		t.Fatal("liveL missing on receiver after reconnect bulk")
	}
}

// TestBulkResyncPreservesPostSnapshotLiveInstallsDeletesAndNonSessionFrames19449
// proves that dropping pre-snapshot stale installs:
//  1. Never drops post-snapshot gap-opened V4/V6 live installs (#10283).
//  2. Never drops pre-snapshot or post-snapshot deletes or non-session control
//     frames (syncMsgBarrier).
//  3. Keeps queuedFrameStarted and queuedFrameResolved strictly monotonic so
//     neither waitQueuedFrameWatermark nor WaitForPeerBarrierAfterColdPrimeGate
//     ever stalls behind a skipped stale install.
func TestBulkResyncPreservesPostSnapshotLiveInstallsDeletesAndNonSessionFrames19449(t *testing.T) {
	staleV4 := key19449V4(40, 43040)
	staleV6 := key19449V6(41, 43041)
	gapV4 := key19449V4(42, 43042)
	gapV6 := key19449V6(43, 43043)
	preClosed := key19449V4(44, 43044)
	midClosed := key19449V4(45, 43045)
	liveSnap := key19449V4(46, 43046)
	v4 := val19449V4(5)
	v6 := val19449V6(5)

	senderDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
	}
	receiverDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			staleV4:   v4,
			preClosed: v4,
			midClosed: v4,
		},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			staleV6: v6,
		},
	}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	// Pre-snapshot queue: stale V4, stale V6, a pre-snapshot delete, and a barrier.
	sender.QueueSessionV4(staleV4, v4)
	sender.QueueSessionV6(staleV6, v6)
	sender.QueueDeleteV4(preClosed, false)
	var preBarrierPayload [8]byte
	binary.LittleEndian.PutUint64(preBarrierPayload[:], 77)
	if !sender.enqueueQueuedFrame(encodeRawMessage(syncMsgBarrier, preBarrierPayload[:])) {
		t.Fatal("failed to enqueue pre-snapshot barrier")
	}

	// Snapshot contains liveSnap + midClosed; during snapshot capture, gapV4/gapV6
	// open live and midClosed closes after BulkStart.
	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		sender.QueueSessionV4(gapV4, v4)
		sender.QueueSessionV6(gapV6, v6)
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{
				{Key: liveSnap, Value: v4},
				{Key: midClosed, Value: v4},
			},
		}, nil
	}

	startSendLoop, stopLoops := wireBidirectionalPair19449(t, sender, receiver, false)
	sender.testBeforeBulkRows = func() {
		sender.QueueDeleteV4(midClosed, false)
		startSendLoop()
	}

	if err := sender.doBulkSync(); err != nil {
		t.Fatalf("doBulkSync: %v", err)
	}

	waitUntil19449(t, 5*time.Second, "BulkAck and pre-snapshot barrier ack", func() bool {
		return sender.outboundBulkAcked.Load() &&
			sender.pendingBulkAckEpoch.Load() == 0 &&
			sender.barrierAckSeq.Load() >= 77
	})

	// Follow-up cold-prime-gated barrier must NOT hang on waitQueuedFrameWriteStartedFor
	// even though earlier stale installs were skipped without writing to the socket.
	if err := sender.WaitForPeerBarrierAfterColdPrimeGate(3 * time.Second); err != nil {
		t.Fatalf("WaitForPeerBarrierAfterColdPrimeGate hung or failed after skipped stale installs: %v", err)
	}
	stopLoops()

	if got := receiver.Stats().DeletesReceived; got < 2 {
		t.Fatalf("expected both pre-snapshot and post-snapshot deletes delivered, got DeletesReceived=%d", got)
	}
	if _, exists := receiverDP.v4sessions[staleV4]; exists {
		t.Fatal("#19449: stale pre-snapshot V4 session survived BulkEnd")
	}
	if _, exists := receiverDP.v6sessions[staleV6]; exists {
		t.Fatal("#19449: stale pre-snapshot V6 session survived BulkEnd")
	}
	if _, exists := receiverDP.v4sessions[preClosed]; exists {
		t.Fatal("pre-snapshot delete was lost")
	}
	if _, exists := receiverDP.v4sessions[midClosed]; exists {
		t.Fatal("post-snapshot delete was lost")
	}
	if _, exists := receiverDP.v4sessions[liveSnap]; !exists {
		t.Fatal("live snapshot V4 session missing")
	}
	if _, exists := receiverDP.v4sessions[gapV4]; !exists {
		t.Fatal("#10283 regression: post-snapshot gap-opened V4 session was lost")
	}
	if _, exists := receiverDP.v6sessions[gapV6]; !exists {
		t.Fatal("#10283 regression: post-snapshot gap-opened V6 session was lost")
	}
}

// TestStoreWalkBulkSyncDropsStaleQueuedInstalls19449 verifies that the
// non-snapshot BulkSync() (storeBulkWalk) path ALSO drops stale pre-BulkStart
// queued V4 and V6 installs so sendLoop cannot interleave them into the
// BulkStart..BulkEnd window.
func TestStoreWalkBulkSyncDropsStaleQueuedInstalls19449(t *testing.T) {
	staleV4 := key19449V4(50, 44050)
	staleV6 := key19449V6(51, 44051)
	liveV4 := key19449V4(52, 44052)
	liveV6 := key19449V6(53, 44053)
	v4 := val19449V4(5)
	v6 := val19449V6(5)

	senderDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{liveV4: v4},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{liveV6: v6},
	}
	receiverDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{staleV4: v4, liveV4: v4},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{staleV6: v6, liveV6: v6},
	}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	// Queue stale installs before BulkSync (BulkSnapshotSource is nil -> store walk).
	sender.QueueSessionV4(staleV4, v4)
	sender.QueueSessionV6(staleV6, v6)

	capConn := newGapCaptureConn()
	sender.mu.Lock()
	sender.conn0 = capConn
	sender.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	sendDone := make(chan struct{})
	started := make(chan struct{})
	// Start sendLoop inside testBeforeBulkRows (strictly after BulkStart) and
	// wait for sendLoop to drain sendCh before BulkEnd is written so on a
	// revert the stale frames are guaranteed to land INSIDE BulkStart..BulkEnd.
	sender.testBeforeBulkRows = func() {
		go func() {
			defer close(sendDone)
			sender.sendLoop(ctx)
		}()
		close(started)
		waitUntil19449(t, 2*time.Second, "sendLoop drained stale queued frames", func() bool {
			sender.queuedFrameMu.Lock()
			resolved := sender.queuedFrameResolved
			seq := sender.queuedFrameSeq
			sender.queuedFrameMu.Unlock()
			return resolved >= seq
		})
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-started:
			<-sendDone
		default:
		}
	})

	if err := sender.BulkSync(); err != nil {
		t.Fatalf("BulkSync: %v", err)
	}

	starts, ends := replayBulkFrames(t, receiver, capConn.bytes())
	if starts != 1 || ends != 1 {
		t.Fatalf("expected 1 bulk window, got starts=%d ends=%d", starts, ends)
	}
	if _, exists := receiverDP.v4sessions[staleV4]; exists {
		t.Fatal("#19449: stale V4 install entered store-walk BulkSync window and survived")
	}
	if _, exists := receiverDP.v6sessions[staleV6]; exists {
		t.Fatal("#19449: stale V6 install entered store-walk BulkSync window and survived")
	}
	if _, exists := receiverDP.v4sessions[liveV4]; !exists {
		t.Fatal("live V4 session missing after store-walk BulkSync")
	}
	if _, exists := receiverDP.v6sessions[liveV6]; !exists {
		t.Fatal("live V6 session missing after store-walk BulkSync")
	}
}

// TestAuthenticatedBulkResyncWithStaleQueuedInstallsZeroSeqGap19449 verifies
// that skipping stale pre-snapshot installs on an authenticated connection
// never consumes an authConn.sendSeq number and causes zero #19450 sequence-gap
// disconnects.
func TestAuthenticatedBulkResyncWithStaleQueuedInstallsZeroSeqGap19449(t *testing.T) {
	staleV4 := key19449V4(60, 45060)
	staleV6 := key19449V6(61, 45061)
	liveV4 := key19449V4(62, 45062)
	gapV4 := key19449V4(63, 45063)
	v4 := val19449V4(5)
	v6 := val19449V6(5)

	senderDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
	}
	receiverDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{staleV4: v4},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{staleV6: v6},
	}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	// Queue multiple stale V4 and V6 installs before the authoritative snapshot.
	sender.QueueSessionV4(staleV4, v4)
	sender.QueueSessionV6(staleV6, v6)
	for i := 0; i < 16; i++ {
		sender.QueueSessionV4(key19449V4(byte(120+i), uint16(46000+i)), v4)
	}

	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		sender.QueueSessionV4(gapV4, v4)
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{{Key: liveV4, Value: v4}},
		}, nil
	}

	startSendLoop, stopLoops := wireBidirectionalPair19449(t, sender, receiver, true)
	sender.testBeforeBulkRows = func() {
		startSendLoop()
	}

	if err := sender.doBulkSync(); err != nil {
		t.Fatalf("authenticated doBulkSync failed: %v", err)
	}

	waitUntil19449(t, 5*time.Second, "authenticated BulkAck", func() bool {
		return sender.outboundBulkAcked.Load() && sender.pendingBulkAckEpoch.Load() == 0
	})

	if !sender.IsConnected() || !receiver.IsConnected() {
		t.Fatalf("authenticated connection dropped: senderConnected=%v receiverConnected=%v",
			sender.IsConnected(), receiver.IsConnected())
	}
	if errs := receiver.Stats().Errors; errs != 0 {
		t.Fatalf("#19450 regression: receiver observed %d errors (sequence gap or auth failure)", errs)
	}
	if errs := sender.Stats().Errors; errs != 0 {
		t.Fatalf("sender observed %d errors during authenticated bulk resync", errs)
	}

	// A follow-up authenticated barrier proves the stream remains healthy and contiguous.
	if err := sender.WaitForPeerBarrier(3 * time.Second); err != nil {
		t.Fatalf("post-bulk authenticated barrier failed: %v", err)
	}
	stopLoops()

	if _, exists := receiverDP.v4sessions[staleV4]; exists {
		t.Fatal("#19449: stale V4 survived authenticated bulk resync")
	}
	if _, exists := receiverDP.v6sessions[staleV6]; exists {
		t.Fatal("#19449: stale V6 survived authenticated bulk resync")
	}
	if _, exists := receiverDP.v4sessions[liveV4]; !exists {
		t.Fatal("live V4 missing after authenticated bulk resync")
	}
	if _, exists := receiverDP.v4sessions[gapV4]; !exists {
		t.Fatal("gap-opened V4 missing after authenticated bulk resync")
	}
}

// TestFailedBulkSnapshotDoesNotDiscardQueuedInstalls19449 verifies that when
// BulkSnapshotSource returns an error (fail-closed, no BulkStart written),
// queued installs are NOT superseded or discarded.
func TestFailedBulkSnapshotDoesNotDiscardQueuedInstalls19449(t *testing.T) {
	live := key19449V4(70, 47070)
	v4 := val19449V4(5)

	senderDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{}}
	receiverDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{}}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	sender.QueueSessionV4(live, v4)
	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{}, errors.New("snapshot source unavailable")
	}

	if err := sender.doBulkSync(); err == nil {
		t.Fatal("expected doBulkSync to fail when BulkSnapshotSource errors")
	}

	startSendLoop, stopLoops := wireBidirectionalPair19449(t, sender, receiver, false)
	startSendLoop()
	waitUntil19449(t, 3*time.Second, "queued install delivered after failed bulk", func() bool {
		return receiver.Stats().SessionsInstalled >= 1
	})
	stopLoops()
	if _, ok := receiverDP.v4sessions[live]; !ok {
		t.Fatal("queued install was discarded after failed bulk snapshot")
	}
}

// TestPreemptedPreSnapshotInstallDroppedByGenerationCut19449 verifies that a
// producer (e.g., QueueSessionV4 or syncSweep) that stamped a session install
// BEFORE BulkSnapshotSource started but was preempted until AFTER BulkStart
// (so its queue sequence is > cutSeq, while its stamped Generation is <= cutGen)
// is still dropped by the generation cut and cannot resurrect a closed session
// inside BulkStart..BulkEnd.
func TestPreemptedPreSnapshotInstallDroppedByGenerationCut19449(t *testing.T) {
	staleK := key19449V4(80, 48080)
	liveL := key19449V4(81, 48081)
	v4 := val19449V4(5)

	senderDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{}}
	receiverDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{
		staleK: v4,
		liveL:  v4,
	}}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	// Stamp staleK before snapshot capture, simulating a producer preempted
	// between stampInstallGenV4 and enqueueQueuedFrame.
	preStampedVal := v4
	sender.stampInstallGenV4(staleK, &preStampedVal)
	preEncoded := sender.encodeSessionV4ForPeer(staleK, preStampedVal)

	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{{Key: liveL, Value: v4}},
		}, nil
	}

	capConn := newGapCaptureConn()
	sender.mu.Lock()
	sender.conn0 = capConn
	sender.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	sendDone := make(chan struct{})
	started := make(chan struct{})
	sender.testBeforeBulkRows = func() {
		// Enqueue the preempted pre-stamped install AFTER BulkStart so its
		// queue seq exceeds cutSeq; only the generation cut catches it.
		if !sender.enqueueQueuedFrame(preEncoded) {
			t.Error("failed to enqueue preempted pre-stamped frame")
		}
		go func() {
			defer close(sendDone)
			sender.sendLoop(ctx)
		}()
		close(started)
		waitUntil19449(t, 2*time.Second, "sendLoop resolved preempted frame", func() bool {
			sender.queuedFrameMu.Lock()
			resolved := sender.queuedFrameResolved
			seq := sender.queuedFrameSeq
			sender.queuedFrameMu.Unlock()
			return resolved >= seq
		})
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-started:
			<-sendDone
		default:
		}
	})

	if err := sender.doBulkSync(); err != nil {
		t.Fatalf("doBulkSync: %v", err)
	}

	starts, ends := replayBulkFrames(t, receiver, capConn.bytes())
	if starts != 1 || ends != 1 {
		t.Fatalf("expected 1 bulk window, got starts=%d ends=%d", starts, ends)
	}
	if _, exists := receiverDP.v4sessions[staleK]; exists {
		t.Fatal("#19449: preempted pre-snapshot install survived BulkEnd on receiver")
	}
	if _, exists := receiverDP.v4sessions[liveL]; !exists {
		t.Fatal("liveL missing after bulk sync")
	}
}

// TestFailedBulkStartWriteDoesNotSupersedeOrDeadlock19449 pins that a failed
// BulkStart write on BOTH doBulkSync() (table-truth) and BulkSync()
// (readsDuringWindow store walk):
//  1. Returns an error,
//  2. Leaves queuedSupersededInstallSeq and queuedSupersededInstallGen at 0
//     (does not advance cuts when BulkStart fails),
//  3. Releases bulkStartMu so sendLoop cannot deadlock, and
//  4. Delivers the pre-queued live session intact after reconnect.
func TestFailedBulkStartWriteDoesNotSupersedeOrDeadlock19449(t *testing.T) {
	cases := []struct {
		name       string
		tableTruth bool
	}{
		{"table_truth_doBulkSync", true},
		{"store_walk_BulkSync", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			live := key19449V4(85, 48585)
			v4 := val19449V4(5)

			senderDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{live: v4}}
			receiverDP := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{}}
			sender, receiver := newPair19449(t, senderDP, receiverDP)

			failConn := newFailingOnceConn()
			sender.mu.Lock()
			sender.conn0 = failConn
			sender.stats.Connected.Store(true)
			sender.mu.Unlock()
			t.Cleanup(func() { _ = failConn.Close() })

			// Queue live install while sendLoop is not yet running.
			sender.QueueSessionV4(live, v4)

			var err error
			if tc.tableTruth {
				sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
					return BulkSnapshot{
						V4: []dataplane.SessionEntryV4{{Key: live, Value: v4}},
					}, nil
				}
				err = sender.doBulkSync()
			} else {
				err = sender.BulkSync()
			}
			if err == nil {
				t.Fatalf("%s: expected error on failed BulkStart write, got nil", tc.name)
			}
			if seqCut := sender.queuedSupersededInstallSeq.Load(); seqCut != 0 {
				t.Fatalf("%s: queuedSupersededInstallSeq = %d after failed BulkStart, want 0", tc.name, seqCut)
			}
			if genCut := sender.queuedSupersededInstallGen.Load(); genCut != 0 {
				t.Fatalf("%s: queuedSupersededInstallGen = %d after failed BulkStart, want 0", tc.name, genCut)
			}
			if !sender.bulkStartMu.TryLock() {
				t.Fatalf("%s: bulkStartMu remained locked after failed BulkStart write", tc.name)
			}
			sender.bulkStartMu.Unlock()

			startSendLoop, stopLoops := wireBidirectionalPair19449(t, sender, receiver, false)
			startSendLoop()
			waitUntil19449(t, 3*time.Second, "pre-queued live install delivered after failed BulkStart", func() bool {
				return receiver.Stats().SessionsInstalled >= 1
			})
			stopLoops()
			if _, ok := receiverDP.v4sessions[live]; !ok {
				t.Fatalf("%s: pre-queued live install was discarded after failed BulkStart write", tc.name)
			}
		})
	}
}

// TestUnstampedPreSnapshotInstallDroppedBySequenceCut19449 pins the queue-
// sequence cut (frameSeq <= queuedSupersededInstallSeq) independently of the
// generation cut: unstamped (Generation == 0) pre-snapshot V4 and V6 session
// installs cannot match cutGen, so ONLY currentQueuedFrameSeq + cutSeq drops
// them before BulkStart..BulkEnd.
func TestUnstampedPreSnapshotInstallDroppedBySequenceCut19449(t *testing.T) {
	staleV4 := key19449V4(90, 49090)
	staleV6 := key19449V6(91, 49091)
	liveV4 := key19449V4(92, 49092)
	liveV6 := key19449V6(93, 49093)
	v4 := val19449V4(5) // Generation == 0
	v6 := val19449V6(5) // Generation == 0

	senderDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
	}
	receiverDP := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{staleV4: v4, liveV4: v4},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{staleV6: v6, liveV6: v6},
	}
	sender, receiver := newPair19449(t, senderDP, receiverDP)
	sender.stats.Connected.Store(true)

	// Enqueue unstamped (Generation == 0) installs directly via enqueueQueuedFrame
	// so the queued frames carry gen == 0: shouldDropSupersededQueuedInstall's
	// cutGen arm requires gen != 0, so ONLY frameSeq <= cutSeq can drop them.
	rawV4 := encodeSessionV4(staleV4, v4)
	rawV6 := encodeSessionV6(staleV6, v6)
	if gen, ok := sessionInstallFrameGeneration(rawV4); !ok || gen != 0 {
		t.Fatalf("precondition: unstamped V4 got (gen=%d, ok=%v), want (0, true)", gen, ok)
	}
	if gen, ok := sessionInstallFrameGeneration(rawV6); !ok || gen != 0 {
		t.Fatalf("precondition: unstamped V6 got (gen=%d, ok=%v), want (0, true)", gen, ok)
	}
	if !sender.enqueueQueuedFrame(rawV4) {
		t.Fatal("failed to enqueue unstamped V4 install")
	}
	if !sender.enqueueQueuedFrame(rawV6) {
		t.Fatal("failed to enqueue unstamped V6 install")
	}

	sender.BulkSnapshotSource = func() (BulkSnapshot, error) {
		return BulkSnapshot{
			V4: []dataplane.SessionEntryV4{{Key: liveV4, Value: v4}},
			V6: []dataplane.SessionEntryV6{{Key: liveV6, Value: v6}},
		}, nil
	}

	capConn := newGapCaptureConn()
	sender.mu.Lock()
	sender.conn0 = capConn
	sender.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	sendDone := make(chan struct{})
	started := make(chan struct{})
	sender.testBeforeBulkRows = func() {
		go func() {
			defer close(sendDone)
			sender.sendLoop(ctx)
		}()
		close(started)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-started:
			<-sendDone
		default:
		}
	})

	if err := sender.doBulkSync(); err != nil {
		t.Fatalf("doBulkSync: %v", err)
	}

	if cutSeq := sender.queuedSupersededInstallSeq.Load(); cutSeq != 2 {
		t.Fatalf("queuedSupersededInstallSeq = %d, want 2", cutSeq)
	}

	for _, f := range splitFrames10284(t, capConn.bytes()) {
		switch f.typ {
		case syncMsgSessionV4:
			k, _, ok := decodeSessionV4Payload(f.payload)
			if !ok {
				t.Fatal("failed to decode captured V4 frame")
			}
			if k == staleV4 {
				t.Fatal("#19449: unstamped stale V4 frame was written instead of dropped by cutSeq")
			}
		case syncMsgSessionV6:
			k, _, ok := decodeSessionV6Payload(f.payload)
			if !ok {
				t.Fatal("failed to decode captured V6 frame")
			}
			if k == staleV6 {
				t.Fatal("#19449: unstamped stale V6 frame was written instead of dropped by cutSeq")
			}
		}
	}

	starts, ends := replayBulkFrames(t, receiver, capConn.bytes())
	if starts != 1 || ends != 1 {
		t.Fatalf("expected 1 bulk window, got starts=%d ends=%d", starts, ends)
	}
	if _, exists := receiverDP.v4sessions[staleV4]; exists {
		t.Fatal("#19449: unstamped stale V4 survived BulkEnd on receiver")
	}
	if _, exists := receiverDP.v6sessions[staleV6]; exists {
		t.Fatal("#19449: unstamped stale V6 survived BulkEnd on receiver")
	}
	if _, exists := receiverDP.v4sessions[liveV4]; !exists {
		t.Fatal("liveV4 missing after bulk sync")
	}
	if _, exists := receiverDP.v6sessions[liveV6]; !exists {
		t.Fatal("liveV6 missing after bulk sync")
	}
}
