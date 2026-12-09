package nfqueue

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

func shortTempDir19392(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xpf19392-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// mockRustReinjectServer19392 implements the exact wire protocol of Rust's
// serve_submit_conn + serve_complete_conn (including 0xAC per-frame acks)
// using event-driven wakeup so tests exercise a real SocketReinjectSubmitter
// end-to-end.
type mockRustReinjectServer19392 struct {
	submitPath   string
	completePath string
	submitLn     net.Listener
	completeLn   net.Listener
	stopCh       chan struct{}
	stopOnce     sync.Once
	wg           sync.WaitGroup

	mu           sync.Mutex
	maxBatchSize int
	totalAdmit   int
	requestIDs   []uint64
	ready        []ReinjectCompletion
	readyNotify  chan struct{}
}

func startMockRustReinjectServer19392(t *testing.T) *mockRustReinjectServer19392 {
	t.Helper()
	dir := shortTempDir19392(t)
	submitPath := filepath.Join(dir, "reinject-submit.sock")
	completePath := filepath.Join(dir, "reinject-complete.sock")
	submitLn, err := net.Listen("unix", submitPath)
	if err != nil {
		t.Fatal(err)
	}
	completeLn, err := net.Listen("unix", completePath)
	if err != nil {
		_ = submitLn.Close()
		t.Fatal(err)
	}
	s := &mockRustReinjectServer19392{
		submitPath:   submitPath,
		completePath: completePath,
		submitLn:     submitLn,
		completeLn:   completeLn,
		stopCh:       make(chan struct{}),
		readyNotify:  make(chan struct{}, 1),
	}
	s.wg.Add(2)
	go s.serveSubmit()
	go s.serveComplete()
	t.Cleanup(s.Close)
	return s
}

func (s *mockRustReinjectServer19392) Close() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		_ = s.submitLn.Close()
		_ = s.completeLn.Close()
	})
	s.wg.Wait()
}

func (s *mockRustReinjectServer19392) serveSubmit() {
	defer s.wg.Done()
	for {
		conn, err := s.submitLn.Accept()
		if err != nil {
			return
		}
		go s.handleSubmitConn(conn)
	}
}

func (s *mockRustReinjectServer19392) handleSubmitConn(conn net.Conn) {
	defer conn.Close()
	go func() {
		<-s.stopCh
		_ = conn.Close()
	}()
	for {
		typ, payload, err := readReinjectMessage(conn)
		if err != nil {
			return
		}
		switch typ {
		case reinjectMsgAnnounce, reinjectMsgCancel:
			continue
		case reinjectMsgSubmitBatch:
			admitPayload, completions, count, err := decodeMockSubmitBatch19392(payload)
			if err != nil {
				return
			}
			s.mu.Lock()
			if count > s.maxBatchSize {
				s.maxBatchSize = count
			}
			s.totalAdmit += count
			for _, c := range completions {
				s.requestIDs = append(s.requestIDs, c.RequestID)
			}
			s.ready = append(s.ready, completions...)
			s.mu.Unlock()
			select {
			case s.readyNotify <- struct{}{}:
			default:
			}
			if err := writeReinjectMessage(conn, reinjectMsgAdmit, admitPayload, time.Second); err != nil {
				return
			}
		default:
			return
		}
	}
}

func (s *mockRustReinjectServer19392) serveComplete() {
	defer s.wg.Done()
	for {
		conn, err := s.completeLn.Accept()
		if err != nil {
			return
		}
		s.handleCompleteConn(conn)
	}
}

func (s *mockRustReinjectServer19392) handleCompleteConn(conn net.Conn) {
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-s.stopCh:
			_ = conn.Close()
		case <-done:
		}
	}()
	for {
		s.mu.Lock()
		n := len(s.ready)
		if n > reinjectMaxFrames {
			n = reinjectMaxFrames
		}
		var batch []ReinjectCompletion
		if n > 0 {
			batch = append([]ReinjectCompletion(nil), s.ready[:n]...)
			s.ready = s.ready[n:]
		}
		s.mu.Unlock()

		if len(batch) == 0 {
			select {
			case <-s.stopCh:
				return
			case <-s.readyNotify:
				continue
			}
		}
		payload := encodeMockCompletions19392(batch)
		if err := writeReinjectMessage(conn, reinjectMsgComplete, payload, time.Second); err != nil {
			s.mu.Lock()
			s.ready = append(batch, s.ready...)
			s.mu.Unlock()
			return
		}
		var ack [1]byte
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := conn.Read(ack[:]); err != nil || ack[0] != reinjectCompleteAck {
			s.mu.Lock()
			s.ready = append(batch, s.ready...)
			s.mu.Unlock()
			return
		}
	}
}

func decodeMockSubmitBatch19392(payload []byte) ([]byte, []ReinjectCompletion, int, error) {
	if len(payload) < 2 {
		return nil, nil, 0, fmt.Errorf("short submit batch")
	}
	n := int(binary.BigEndian.Uint16(payload[:2]))
	off := 2
	admit := make([]byte, 2+n*34)
	binary.BigEndian.PutUint16(admit[:2], uint16(n))
	completions := make([]ReinjectCompletion, 0, n)
	for i := 0; i < n; i++ {
		reqID := binary.BigEndian.Uint64(payload[off : off+8])
		off += 8
		permitEpoch := binary.BigEndian.Uint64(payload[off : off+8])
		off += 8
		queueEpoch := binary.BigEndian.Uint64(payload[off : off+8])
		off += 8
		queueNum := binary.BigEndian.Uint16(payload[off : off+2])
		off += 2
		off += 8 // flowTag
		off++    // flags
		family := payload[off]
		off++
		hook := payload[off]
		off++
		ifindex := binary.BigEndian.Uint32(payload[off : off+4])
		off += 4
		ownerLen := int(payload[off])
		off += 1 + ownerLen
		stnLen := int(payload[off])
		off += 1 + stnLen
		dataLen := binary.BigEndian.Uint32(payload[off : off+4])
		off += 4 + int(dataLen)
		off += reinjectSubmitPMechTailLen

		aoff := 2 + i*34
		binary.BigEndian.PutUint64(admit[aoff:aoff+8], reqID)
		binary.BigEndian.PutUint64(admit[aoff+8:aoff+16], permitEpoch)
		binary.BigEndian.PutUint64(admit[aoff+16:aoff+24], queueEpoch)
		binary.BigEndian.PutUint16(admit[aoff+24:aoff+26], queueNum)
		admit[aoff+26] = family
		admit[aoff+27] = hook
		binary.BigEndian.PutUint32(admit[aoff+28:aoff+32], ifindex)
		admit[aoff+32] = 1
		admit[aoff+33] = reinjectAdmitOK

		completions = append(completions, ReinjectCompletion{
			RequestID:    reqID,
			PermitEpoch:  permitEpoch,
			QueueEpoch:   queueEpoch,
			QueueNumber:  queueNum,
			Family:       family,
			Hook:         hook,
			OwnedIfindex: ifindex,
			Outcome:      CompletionWritten,
			BytesWritten: dataLen,
		})
	}
	return admit, completions, n, nil
}

func encodeMockCompletions19392(items []ReinjectCompletion) []byte {
	payload := make([]byte, 2+len(items)*37)
	binary.BigEndian.PutUint16(payload[:2], uint16(len(items)))
	for i, c := range items {
		off := 2 + i*37
		binary.BigEndian.PutUint64(payload[off:off+8], c.RequestID)
		binary.BigEndian.PutUint64(payload[off+8:off+16], c.PermitEpoch)
		binary.BigEndian.PutUint64(payload[off+16:off+24], c.QueueEpoch)
		binary.BigEndian.PutUint16(payload[off+24:off+26], c.QueueNumber)
		payload[off+26] = c.Family
		payload[off+27] = c.Hook
		binary.BigEndian.PutUint32(payload[off+28:off+32], c.OwnedIfindex)
		payload[off+32] = 1 // CompletionWritten
		binary.BigEndian.PutUint32(payload[off+33:off+37], c.BytesWritten)
	}
	return payload
}

// TestIdlePollLatencyUnderOneMillisecond19392 verifies #19392 acceptance
// criterion: idle Poll with a real SocketReinjectSubmitter must complete in
// < 1ms both before any pending submission and after the completion stream is
// connected and idle (no 5ms blocking read stall).
func TestIdlePollLatencyUnderOneMillisecond19392(t *testing.T) {
	srv := startMockRustReinjectServer19392(t)
	submitter, err := NewSocketReinjectSubmitter(srv.submitPath, srv.completePath)
	if err != nil {
		t.Fatal(err)
	}
	defer submitter.Close()

	sink := new(pipelineTestSink)
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      pipelineTestRegistry(t),
		Phase:         PipelineEnforcing,
		Sink:          sink,
		Submitter:     submitter,
		LeaseMinter:   new(pipelineTestMinter),
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		HandoffCap:    256,
		BatchCap:      64,
		AckDeadline:   200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// Phase 1: completely idle Poll (len(p.pending) == 0, never connected).
	preDurations := make([]time.Duration, 0, 10)
	preStart := time.Now()
	for i := 0; i < 10; i++ {
		t0 := time.Now()
		p.Poll(t0)
		preDurations = append(preDurations, time.Since(t0))
	}
	preTotal := time.Since(preStart)
	sort.Slice(preDurations, func(i, j int) bool { return preDurations[i] < preDurations[j] })
	if preDurations[len(preDurations)/2] >= time.Millisecond || preTotal >= 5*time.Millisecond {
		t.Fatalf("pre-connect idle Polls: median=%v total=%v, want median<1ms and total<5ms (5ms idle stall)",
			preDurations[len(preDurations)/2], preTotal)
	}

	// Send one packet through so the completion connection is established.
	if err := p.Enqueue(CaptureFrame{
		Packet: pipelineTestPacket(77, 2, 2, 7, 1), FlowKey: "warmup-flow",
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
		QueueNumber: 77, QueueEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.Drain(16); got != 1 {
		t.Fatalf("warmup Drain = %d, want 1", got)
	}
	deadline := time.Now().Add(time.Second)
	for p.Stats().Written < 1 {
		p.Poll(time.Now())
		if time.Now().After(deadline) {
			t.Fatalf("warmup packet never completed: stats=%+v", p.Stats())
		}
		time.Sleep(100 * time.Microsecond)
	}

	// Phase 2: connected idle Poll (len(p.pending) == 0, s.complete open & idle).
	// Assert median < 1ms and 20-call total < 5ms (20 * 5ms = 100ms on unfixed
	// code) so isolated -race GC pauses cannot flake while keeping the stall
	// strictly fail-on-revert.
	durations := make([]time.Duration, 0, 20)
	totalStart := time.Now()
	for i := 0; i < 20; i++ {
		t0 := time.Now()
		p.Poll(t0)
		durations = append(durations, time.Since(t0))
	}
	totalElapsed := time.Since(totalStart)
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	median := durations[len(durations)/2]
	maxIdle := durations[len(durations)-1]
	t.Logf("20 connected idle Polls: total=%v median=%v max=%v", totalElapsed, median, maxIdle)
	if median >= time.Millisecond || totalElapsed >= 5*time.Millisecond {
		t.Fatalf("connected idle Polls: median=%v total=%v max=%v, want median<1ms and total<5ms (5ms blocking completion read)",
			median, totalElapsed, maxIdle)
	}
}

// TestMultiTunnelDenyFloodCannotStarveForwardTunnel19392 verifies #19392
// handoff fairness and isolation: a deny-only flood on Tunnel A cannot exhaust
// the handoff capacity of unrelated Tunnel B or starve Tunnel B's legitimate
// FORWARD frames behind Tunnel A's flood.
func TestMultiTunnelDenyFloodCannotStarveForwardTunnel19392(t *testing.T) {
	var registry OriginRegistry
	if err := registry.Register(101, CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookInput,
		Owner: "vpn-flood", STN: "st0.1", OwnedIfindex: 11,
	}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(201, CaptureOrigin{
		Family: CaptureFamilyInet, Hook: CaptureHookForward,
		Owner: "vpn-good", STN: "st0.2", OwnedIfindex: 21,
	}); err != nil {
		t.Fatal(err)
	}

	sink := new(pipelineTestSink)
	submitter := new(pipelineTestSubmitter)
	const handoffCap = 256
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      &registry,
		Phase:         PipelineEnforcing,
		Sink:          sink,
		Submitter:     submitter,
		LeaseMinter:   &queueScopedMinter{},
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		HandoffCap:    handoffCap,
		BatchCap:      64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// Flood Tunnel A far past the total handoffCap.
	floodAccepted := 0
	floodRefused := 0
	for i := 0; i < handoffCap*2; i++ {
		err := p.Enqueue(CaptureFrame{
			Packet:     pipelineTestPacket(101, 2, 1, 11, uint32(1000+i)),
			FlowKey:    fmt.Sprintf("flood-%d", i),
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 101, QueueEpoch: 11,
		})
		if err == nil {
			floodAccepted++
		} else if err == ErrHandoffFull {
			floodRefused++
		} else {
			t.Fatalf("unexpected flood enqueue err: %v", err)
		}
	}
	if floodRefused == 0 {
		t.Fatalf("expected flood to hit handoff backpressure, accepted=%d", floodAccepted)
	}

	// Tunnel B MUST still be able to enqueue its guaranteed reservation with
	// zero HandoffRefusals despite Tunnel A's saturation flood.
	const goodBurst = 32
	for i := 0; i < goodBurst; i++ {
		if err := p.Enqueue(CaptureFrame{
			Packet:     pipelineTestPacket(201, 2, 2, 21, uint32(2000+i)),
			FlowKey:    fmt.Sprintf("good-flow-%d", i),
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 201, QueueEpoch: 21,
		}); err != nil {
			t.Fatalf("legitimate Tunnel B packet %d refused (%v) due to Tunnel A deny flood (floodAccepted=%d)", i, err, floodAccepted)
		}
	}

	// A single bounded Drain(64) must round-robin and deliver Tunnel B's
	// FORWARD frames immediately instead of burying them behind Tunnel A's flood.
	if got := p.Drain(64); got != 64 {
		t.Fatalf("Drain(64) = %d, want 64", got)
	}
	if len(submitter.submitted) < 16 {
		t.Fatalf("Tunnel B submitted=%d after Drain(64), want >=16 (starved behind Tunnel A flood)", len(submitter.submitted))
	}
}

// TestSingleFlowPipelinedThroughputAndLatency19392 verifies #19392 single-flow
// throughput and strict FIFO ordering with a real SocketReinjectSubmitter and
// DefaultProductionMaxFlowInFlight pipelining.
func TestSingleFlowPipelinedThroughputAndLatency19392(t *testing.T) {
	srv := startMockRustReinjectServer19392(t)
	submitter, err := NewSocketReinjectSubmitter(srv.submitPath, srv.completePath)
	if err != nil {
		t.Fatal(err)
	}
	defer submitter.Close()

	sink := new(pipelineTestSink)
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:        pipelineTestRegistry(t),
		Phase:           PipelineEnforcing,
		Sink:            sink,
		Submitter:       submitter,
		LeaseMinter:     new(pipelineTestMinter),
		ZoneEvaluator:   passZoneEvaluator9506{},
		ZoneSnapshot:    passZoneSnapshot9506{},
		HandoffCap:      2048,
		BatchCap:        64,
		MaxFlowInFlight: DefaultProductionMaxFlowInFlight,
		AckDeadline:     250 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	compCh := p.StartCompletionReader()
	defer p.StopCompletionReader()

	const total = 512
	for i := 1; i <= total; i++ {
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, uint32(i)), FlowKey: "single-5tuple-flow",
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}

	t0 := time.Now()
	deadline := t0.Add(2 * time.Second)
	for p.Stats().Written < total {
		p.Drain(256)
		p.Poll(time.Now())
		if p.Stats().Written >= total {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("single-flow timed out: stats=%+v", p.Stats())
		}
		select {
		case <-compCh:
		case <-time.After(time.Millisecond):
		}
	}
	elapsed := time.Since(t0)
	kpps := float64(total) / elapsed.Seconds() / 1000.0

	srv.mu.Lock()
	maxBatch := srv.maxBatchSize
	reqIDs := append([]uint64(nil), srv.requestIDs...)
	srv.mu.Unlock()

	t.Logf("single-flow %d pkts (MaxFlowInFlight=%d): elapsed=%v throughput=%.1f kpps maxBatch=%d",
		total, DefaultProductionMaxFlowInFlight, elapsed, kpps, maxBatch)

	stats := p.Stats()
	if stats.Written != total || stats.Reinjected != total || stats.Dropped != total || stats.Uncertain != 0 {
		t.Fatalf("stats=%+v, want Written=Reinjected=Dropped=%d Uncertain=0", stats, total)
	}
	if maxBatch < 2 {
		t.Fatalf("maxBatch=%d, want >=2 (single flow did not pipeline)", maxBatch)
	}
	if len(reqIDs) != total {
		t.Fatalf("admitted=%d, want %d", len(reqIDs), total)
	}
	for i := 1; i < len(reqIDs); i++ {
		if reqIDs[i] <= reqIDs[i-1] {
			t.Fatalf("out-of-order submission at index %d: %d <= %d", i, reqIDs[i], reqIDs[i-1])
		}
	}
	if len(sink.verdicts) != total {
		t.Fatalf("verdicts=%d, want %d", len(sink.verdicts), total)
	}
	for i, v := range sink.verdicts {
		if v.v != VerdictDrop || v.id != uint32(i+1) {
			t.Fatalf("verdict[%d]=%+v, want DROP id=%d (FIFO violation)", i, v, i+1)
		}
	}
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("single-flow %d packets took %v (>=150ms, %.1f kpps)", total, elapsed, kpps)
	}
}

// TestFlowPipeliningUncertainTimeoutRetiresFollowersWithoutDoubleDrop19392
// verifies fail-closed retirement invariants when MaxFlowInFlight > 1: when
// the oldest in-flight frame expires, queued followers are immediately dropped
// once, other still-in-flight frames are NOT double-dropped when their own
// completions arrive, and every packet gets exactly one terminal DROP.
func TestFlowPipeliningUncertainTimeoutRetiresFollowersWithoutDoubleDrop19392(t *testing.T) {
	sink := new(pipelineTestSink)
	submitter := new(pipelineTestSubmitter)
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:        pipelineTestRegistry(t),
		Phase:           PipelineEnforcing,
		Sink:            sink,
		Submitter:       submitter,
		LeaseMinter:     new(pipelineTestMinter),
		ZoneEvaluator:   passZoneEvaluator9506{},
		ZoneSnapshot:    passZoneSnapshot9506{},
		HandoffCap:      16,
		BatchCap:        16,
		MaxFlowInFlight: 3,
		AckDeadline:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	for id := uint32(1); id <= 6; id++ {
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "pipelined-retire",
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := p.Drain(16); got != 6 {
		t.Fatalf("Drain=%d, want 6", got)
	}
	if len(submitter.submitted) != 3 {
		t.Fatalf("submitted=%d, want 3 (window=3)", len(submitter.submitted))
	}

	// Expire only the head (request 1) while requests 2 and 3 remain in-flight.
	headReqID := submitter.submitted[0].Lease.RequestID
	p.mu.Lock()
	p.pending[headReqID].deadlineMonoNS = 1
	p.pending[headReqID].deadlineArmed = true
	p.mu.Unlock()

	if resolved := p.Poll(time.Now()); resolved != 1 {
		t.Fatalf("Poll resolved=%d, want 1 expired head", resolved)
	}
	// Head (1) + queued followers (4, 5, 6) = 4 drops so far; in-flight (2, 3) still pending.
	if len(sink.verdicts) != 4 {
		t.Fatalf("verdicts after head timeout=%+v (len=%d), want 4 (head + 3 followers)", sink.verdicts, len(sink.verdicts))
	}

	// Now deliver completions for the remaining two in-flight requests (2, 3).
	for _, sub := range submitter.submitted[1:] {
		submitter.drain = append(submitter.drain, ReinjectCompletion{
			RequestID: sub.Lease.RequestID, PermitEpoch: sub.Lease.PermitEpoch,
			QueueNumber: sub.Lease.QueueNumber, QueueEpoch: sub.Lease.QueueEpoch,
			Family: 1, Hook: 1, OwnedIfindex: 7,
			Outcome: CompletionWritten, BytesWritten: uint32(len(sub.Frame.Packet.Payload())),
		})
	}
	if resolved := p.Poll(time.Now()); resolved != 2 {
		t.Fatalf("Poll resolved=%d, want 2 remaining in-flight completions", resolved)
	}

	seen := make(map[uint32]int, 6)
	for _, v := range sink.verdicts {
		if v.v != VerdictDrop {
			t.Fatalf("verdict=%+v, want DROP", v)
		}
		seen[v.id]++
	}
	if len(seen) != 6 || len(sink.verdicts) != 6 {
		t.Fatalf("verdicts=%+v seen=%v, want exactly one DROP for each of packets 1..6", sink.verdicts, seen)
	}
	for id := uint32(1); id <= 6; id++ {
		if seen[id] != 1 {
			t.Fatalf("packet %d got %d verdicts, want 1", id, seen[id])
		}
	}
}

// TestSocketReinjectSubmitterDrainsMultipleReadyFramesInOneCall19392 verifies
// that multiple framed completion messages already in the socket buffer are
// drained in one call (each acknowledged with 0xAC) and subsequent idle
// TryDrainReinjectCompletions returns immediately (< 1ms).
func TestSocketReinjectSubmitterDrainsMultipleReadyFramesInOneCall19392(t *testing.T) {
	completePath := filepath.Join(shortTempDir19392(t), "complete.sock")
	ln, err := net.Listen("unix", completePath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	acks := make(chan int, 1)
	serverReady := make(chan struct{})
	stopServer := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for id := uint64(501); id <= 503; id++ {
			payload := completionPayload14678(id)
			if err := writeReinjectMessage(conn, reinjectMsgComplete, payload, time.Second); err != nil {
				return
			}
		}
		close(serverReady)
		var buf [3]byte
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		got := 0
		for got < 3 {
			n, err := conn.Read(buf[got:])
			got += n
			if err != nil {
				break
			}
		}
		acks <- got
		<-stopServer
	}()
	defer close(stopServer)

	client, err := NewSocketReinjectSubmitter(filepath.Join(shortTempDir19392(t), "unused-submit.sock"), completePath)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Dial and establish the connection cleanly before the server writes, or
	// dial once so serverReady signals after all 3 framed messages sit in the
	// kernel socket buffer; then a SINGLE TryDrainReinjectCompletions(16, true)
	// must return all 3 frames in one call.
	conn, err := client.dial(completePath)
	if err != nil {
		t.Fatal(err)
	}
	client.completeMu.Lock()
	client.complete = conn
	client.completeMu.Unlock()

	select {
	case <-serverReady:
	case <-time.After(time.Second):
		t.Fatal("server did not finish writing 3 completion frames in time")
	}

	got, err := client.TryDrainReinjectCompletions(16, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].RequestID != 501 || got[1].RequestID != 502 || got[2].RequestID != 503 {
		t.Fatalf("single TryDrainReinjectCompletions(16, true) returned %+v (len=%d), want all 3 frames [501,502,503] in one call", got, len(got))
	}
	select {
	case ackCount := <-acks:
		if ackCount != 3 {
			t.Fatalf("server received %d acks, want 3", ackCount)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for server to observe 3 acks")
	}

	// Subsequent non-blocking idle drain must return immediately (< 1ms).
	t0 := time.Now()
	idle, err := client.TryDrainReinjectCompletions(16, true)
	dt := time.Since(t0)
	if err != nil || len(idle) != 0 {
		t.Fatalf("idle TryDrain=(%v, %v), want empty nil", idle, err)
	}
	if dt >= time.Millisecond {
		t.Fatalf("idle TryDrain took %v >= 1ms", dt)
	}
}

type failingFirstSink19392 struct {
	mu       sync.Mutex
	failID   uint32
	verdicts []struct {
		id uint32
		v  Verdict
	}
}

func (s *failingFirstSink19392) Verdict(pkt *Packet, v Verdict) error {
	s.mu.Lock()
	s.verdicts = append(s.verdicts, struct {
		id uint32
		v  Verdict
	}{id: pkt.id, v: v})
	shouldFail := pkt.id == s.failID
	s.mu.Unlock()
	if shouldFail {
		return fmt.Errorf("non-retryable sink error on packet %d", pkt.id)
	}
	return nil
}

// TestMultiInFlightSharedDeadlineAndFailPendingNoDoubleDrop19392 pins the
// multi-in-flight retirement invariants (#19392 review blockers):
//  1. Shared-deadline batch expiry of 16 in-flight + 4 queued frames drops each
//     of the 20 packets exactly once.
//  2. failPending on completion drain error drops each of the 20 packets once.
//  3. Partial timeout keeps p.flows[key] alive with the 15 live siblings so
//     new arrivals cannot exceed MaxFlowInFlight.
//  4. Non-retryable sink error on frame 1 of a multi-frame synchronous drop
//     batch in submitEligible does not double-drop retired followers.
func TestMultiInFlightSharedDeadlineAndFailPendingNoDoubleDrop19392(t *testing.T) {
	assertExactOnce := func(t *testing.T, verdicts []struct {
		id uint32
		v  Verdict
	}, startID, endID uint32) {
		t.Helper()
		seen := make(map[uint32]int, int(endID-startID+1))
		for _, v := range verdicts {
			if v.v != VerdictDrop {
				t.Fatalf("verdict=%+v, want DROP", v)
			}
			seen[v.id]++
		}
		want := int(endID - startID + 1)
		if len(verdicts) != want || len(seen) != want {
			t.Fatalf("verdicts=%d unique=%d, want %d exact-once drops (seen=%v)", len(verdicts), len(seen), want, seen)
		}
		for id := startID; id <= endID; id++ {
			if seen[id] != 1 {
				t.Fatalf("packet %d received %d verdicts, want 1", id, seen[id])
			}
		}
	}

	t.Run("shared_deadline_batch_timeout", func(t *testing.T) {
		sink := new(pipelineTestSink)
		submitter := new(pipelineTestSubmitter)
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry:        pipelineTestRegistry(t),
			Phase:           PipelineEnforcing,
			Sink:            sink,
			Submitter:       submitter,
			LeaseMinter:     new(pipelineTestMinter),
			ZoneEvaluator:   passZoneEvaluator9506{},
			ZoneSnapshot:    passZoneSnapshot9506{},
			HandoffCap:      64,
			BatchCap:        64,
			MaxFlowInFlight: 16,
			AckDeadline:     time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		for id := uint32(1); id <= 20; id++ {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "batch-timeout-flow",
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 77, QueueEpoch: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if got := p.Drain(64); got != 20 {
			t.Fatalf("Drain=%d, want 20", got)
		}
		if len(submitter.submitted) != 16 {
			t.Fatalf("submitted=%d, want 16", len(submitter.submitted))
		}
		p.mu.Lock()
		for _, item := range p.pending {
			item.deadlineMonoNS = 1
			item.deadlineArmed = true
		}
		p.mu.Unlock()
		if resolved := p.Poll(time.Now()); resolved != 16 {
			t.Fatalf("Poll resolved=%d, want 16", resolved)
		}
		assertExactOnce(t, sink.verdicts, 1, 20)
		p.mu.Lock()
		flows, pending := len(p.flows), len(p.pending)
		p.mu.Unlock()
		if flows != 0 || pending != 0 {
			t.Fatalf("after batch timeout flows=%d pending=%d, want 0/0", flows, pending)
		}
	})

	t.Run("failPending_drain_error", func(t *testing.T) {
		sink := new(pipelineTestSink)
		submitter := &drainErrSubmitter13975{}
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry:        pipelineTestRegistry(t),
			Phase:           PipelineEnforcing,
			Sink:            sink,
			Submitter:       submitter,
			LeaseMinter:     new(pipelineTestMinter),
			ZoneEvaluator:   passZoneEvaluator9506{},
			ZoneSnapshot:    passZoneSnapshot9506{},
			HandoffCap:      64,
			BatchCap:        64,
			MaxFlowInFlight: 16,
			AckDeadline:     time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		for id := uint32(1); id <= 20; id++ {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "failpending-flow",
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 77, QueueEpoch: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if got := p.Drain(64); got != 20 {
			t.Fatalf("Drain=%d, want 20", got)
		}
		if len(submitter.submitted) != 16 {
			t.Fatalf("submitted=%d, want 16", len(submitter.submitted))
		}
		if resolved := p.Poll(time.Now()); resolved != 16 {
			t.Fatalf("Poll resolved=%d, want 16", resolved)
		}
		assertExactOnce(t, sink.verdicts, 1, 20)
		p.mu.Lock()
		flows, pending := len(p.flows), len(p.pending)
		p.mu.Unlock()
		if flows != 0 || pending != 0 {
			t.Fatalf("after failPending flows=%d pending=%d, want 0/0", flows, pending)
		}
	})

	t.Run("partial_timeout_preserves_flow_window", func(t *testing.T) {
		sink := new(pipelineTestSink)
		submitter := new(pipelineTestSubmitter)
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry:        pipelineTestRegistry(t),
			Phase:           PipelineEnforcing,
			Sink:            sink,
			Submitter:       submitter,
			LeaseMinter:     new(pipelineTestMinter),
			ZoneEvaluator:   passZoneEvaluator9506{},
			ZoneSnapshot:    passZoneSnapshot9506{},
			HandoffCap:      64,
			BatchCap:        64,
			MaxFlowInFlight: 16,
			AckDeadline:     time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		for id := uint32(1); id <= 18; id++ {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "window-keep-flow",
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 77, QueueEpoch: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if got := p.Drain(64); got != 18 {
			t.Fatalf("Drain=%d, want 18", got)
		}
		// Expire only packet 1; packets 2..16 remain live in-flight, 17..18 retired.
		headReq := submitter.submitted[0].Lease.RequestID
		p.mu.Lock()
		p.pending[headReq].deadlineMonoNS = 1
		p.pending[headReq].deadlineArmed = true
		p.mu.Unlock()
		if resolved := p.Poll(time.Now()); resolved != 1 {
			t.Fatalf("Poll resolved=%d, want 1", resolved)
		}
		// Flow must still exist with 15 in-flight siblings; arriving 19..22 can
		// submit only 1 packet (19) to keep total in-flight <= 16.
		for id := uint32(19); id <= 22; id++ {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "window-keep-flow",
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 77, QueueEpoch: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if got := p.Drain(64); got != 4 {
			t.Fatalf("second Drain=%d, want 4", got)
		}
		if len(submitter.submitted) != 17 {
			t.Fatalf("submitted=%d, want 17 (15 live siblings + 1 new slot = 16 window cap)", len(submitter.submitted))
		}
		// Complete all 16 live in-flight packets (2..16 and 19), then 20..22.
		for len(submitter.submitted) < 20 {
			var batch []ReinjectCompletion
			p.mu.Lock()
			for _, item := range p.pending {
				batch = append(batch, ReinjectCompletion{
					RequestID: item.lease.RequestID, PermitEpoch: item.lease.PermitEpoch,
					QueueNumber: item.lease.QueueNumber, QueueEpoch: item.lease.QueueEpoch,
					Family: 1, Hook: 1, OwnedIfindex: 7,
					Outcome: CompletionWritten, BytesWritten: uint32(len(item.frame.Packet.Payload())),
				})
			}
			p.mu.Unlock()
			submitter.drain = batch
			p.Poll(time.Now())
		}
		// Complete final remaining pending entries.
		p.mu.Lock()
		var finalBatch []ReinjectCompletion
		for _, item := range p.pending {
			finalBatch = append(finalBatch, ReinjectCompletion{
				RequestID: item.lease.RequestID, PermitEpoch: item.lease.PermitEpoch,
				QueueNumber: item.lease.QueueNumber, QueueEpoch: item.lease.QueueEpoch,
				Family: 1, Hook: 1, OwnedIfindex: 7,
				Outcome: CompletionWritten, BytesWritten: uint32(len(item.frame.Packet.Payload())),
			})
		}
		p.mu.Unlock()
		submitter.drain = finalBatch
		p.Poll(time.Now())
		assertExactOnce(t, sink.verdicts, 1, 22)
		p.mu.Lock()
		flows, pending := len(p.flows), len(p.pending)
		p.mu.Unlock()
		if flows != 0 || pending != 0 {
			t.Fatalf("after full drain flows=%d pending=%d, want 0/0", flows, pending)
		}
	})

	t.Run("submitEligible_sink_error_no_double_drop", func(t *testing.T) {
		var reg OriginRegistry
		if err := reg.Register(78, CaptureOrigin{
			Family: CaptureFamilyInet, Hook: CaptureHookInput,
			Owner: "owner-a", STN: "st0", OwnedIfindex: 7,
		}); err != nil {
			t.Fatal(err)
		}
		sink := &failingFirstSink19392{failID: 1}
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry:        &reg,
			Phase:           PipelineEnforcing,
			Sink:            sink,
			ZoneEvaluator:   passZoneEvaluator9506{},
			ZoneSnapshot:    passZoneSnapshot9506{},
			HandoffCap:      16,
			BatchCap:        16,
			MaxFlowInFlight: 4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		for id := uint32(1); id <= 4; id++ {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(78, 2, 1, 7, id), FlowKey: "sync-drop-flow",
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 78, QueueEpoch: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if got := p.Drain(16); got != 4 {
			t.Fatalf("Drain=%d, want 4", got)
		}
		assertExactOnce(t, sink.verdicts, 1, 4)
	})
}

// TestFinishPartialFrameRespectsMaxWithTrailingSecondFrame19392 verifies that
// completing Frame 1 while trailing partial bytes of Frame 2 are already in the
// socket buffer returns Frame 1 immediately at max=1 without blocking on a
// 5ms timeout for Frame 2 or tearing down the connection.
func TestFinishPartialFrameRespectsMaxWithTrailingSecondFrame19392(t *testing.T) {
	completePath := filepath.Join(shortTempDir19392(t), "complete.sock")
	ln, err := net.Listen("unix", completePath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	frameBytes := func(id uint64) []byte {
		payload := completionPayload14678(id)
		out := make([]byte, 5+len(payload))
		binary.BigEndian.PutUint32(out[:4], uint32(1+len(payload)))
		out[4] = reinjectMsgComplete
		copy(out[5:], payload)
		return out
	}
	f1 := frameBytes(601)
	f2 := frameBytes(602)

	part1Sent := make(chan struct{})
	sendRestOfF2 := make(chan struct{})
	f2Done := make(chan struct{})
	stopServer := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Send first 2 bytes of Frame 1 so TryDrain enters finishPartialFrameLocked.
		_, _ = conn.Write(f1[:2])
		close(part1Sent)
		time.Sleep(2 * time.Millisecond)
		// Send rest of Frame 1 + first 2 bytes of Frame 2, then stall on Frame 2.
		_, _ = conn.Write(append(append([]byte(nil), f1[2:]...), f2[:2]...))
		<-sendRestOfF2
		_, _ = conn.Write(f2[2:])
		close(f2Done)
		<-stopServer
	}()
	defer close(stopServer)

	client := &SocketReinjectSubmitter{
		completePath: completePath,
		timeout:      50 * time.Millisecond,
	}
	defer client.Close()

	conn, err := client.dial(completePath)
	if err != nil {
		t.Fatal(err)
	}
	client.completeMu.Lock()
	client.complete = conn
	client.completeMu.Unlock()

	<-part1Sent
	t0 := time.Now()
	got1, err := client.TryDrainReinjectCompletions(1, true)
	dt := time.Since(t0)
	if err != nil {
		t.Fatalf("TryDrain(1) failed on trailing Frame 2 bytes: %v (dt=%v)", err, dt)
	}
	if len(got1) != 1 || got1[0].RequestID != 601 {
		t.Fatalf("got1=%+v, want [601]", got1)
	}
	if dt >= 30*time.Millisecond {
		t.Fatalf("TryDrain(1) stalled %v waiting on Frame 2 (max=1 already satisfied)", dt)
	}
	client.completeMu.Lock()
	stillConnected := client.complete != nil
	client.completeMu.Unlock()
	if !stillConnected {
		t.Fatal("connection was unexpectedly closed while Frame 2 was merely buffered")
	}

	// Now finish Frame 2 and verify it is delivered cleanly on the same connection.
	close(sendRestOfF2)
	<-f2Done
	got2, err := client.TryDrainReinjectCompletions(1, true)
	if err != nil || len(got2) != 1 || got2[0].RequestID != 602 {
		t.Fatalf("got2=(%v, %v), want [602], nil", got2, err)
	}
}

// TestAsyncCompletionReaderTimeoutBackpressureAndStop19392 exercises the
// background completion reader's #14678 mid-frame timeout fail-closed path,
// its 4096-entry backpressure cap, and clean StopCompletionReader() teardown
// without deadlock while parked in backpressure.
func TestAsyncCompletionReaderTimeoutBackpressureAndStop19392(t *testing.T) {
	t.Run("mid_frame_timeout_surfaces_error", func(t *testing.T) {
		completePath := filepath.Join(shortTempDir19392(t), "complete-timeout.sock")
		ln, err := net.Listen("unix", completePath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		stopSrv := make(chan struct{})
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = conn.Write([]byte{0, 0}) // 2 partial header bytes, then stall
			<-stopSrv
		}()
		defer func() {
			close(stopSrv)
			<-srvDone
		}()

		client := &SocketReinjectSubmitter{
			completePath: completePath,
			timeout:      20 * time.Millisecond,
		}
		defer client.Close()
		notifyCh := client.StartCompletionReader()
		// Trigger lazy reader start via TryDrain with hasPending=true.
		if _, err := client.TryDrainReinjectCompletions(4, true); err != nil {
			t.Fatalf("initial TryDrain: %v", err)
		}
		select {
		case <-notifyCh:
		case <-time.After(time.Second):
			t.Fatal("async reader did not signal error notification on mid-frame timeout")
		}
		if _, err := client.TryDrainReinjectCompletions(4, true); err == nil {
			t.Fatal("expected mid-frame timeout error from async completion reader, got nil")
		}
		client.StopCompletionReader()
	})

	t.Run("backpressure_and_stop_no_deadlock", func(t *testing.T) {
		completePath := filepath.Join(shortTempDir19392(t), "complete-bp.sock")
		ln, err := net.Listen("unix", completePath)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		stopSrv := make(chan struct{})
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			go func() {
				<-stopSrv
				_ = conn.Close()
			}()
			// Build a 64-completion batch and send 70 batches (4480 > 4096 cap)
			// without Go draining so the reader parks on backpressure.
			batch := make([]ReinjectCompletion, 64)
			for i := range batch {
				batch[i] = ReinjectCompletion{
					RequestID: uint64(i + 1), PermitEpoch: 9, QueueEpoch: 1,
					QueueNumber: 77, Family: reinjectOriginInet, Hook: reinjectOriginForward,
					OwnedIfindex: 7, Outcome: CompletionWritten, BytesWritten: 64,
				}
			}
			payload := encodeMockCompletions19392(batch)
			for b := 0; b < 70; b++ {
				if err := writeReinjectMessage(conn, reinjectMsgComplete, payload, time.Second); err != nil {
					return
				}
				var ack [1]byte
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := conn.Read(ack[:]); err != nil {
					return
				}
			}
		}()
		defer func() {
			close(stopSrv)
			<-srvDone
		}()

		client := &SocketReinjectSubmitter{
			completePath: completePath,
			timeout:      100 * time.Millisecond,
		}
		defer client.Close()
		client.StartCompletionReader()
		_, _ = client.TryDrainReinjectCompletions(4, true)

		// Wait until pendingCompletions hits the 4096 backpressure cap.
		deadline := time.Now().Add(2 * time.Second)
		for {
			client.completeMu.Lock()
			n := len(client.pendingCompletions)
			client.completeMu.Unlock()
			if n >= reinjectMaxPendingCompletions {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("reader did not reach backpressure cap %d (got %d)", reinjectMaxPendingCompletions, n)
			}
			time.Sleep(time.Millisecond)
		}

		// StopCompletionReader must unblock and join promptly while parked in backpressure.
		stopDone := make(chan struct{})
		go func() {
			client.StopCompletionReader()
			close(stopDone)
		}()
		select {
		case <-stopDone:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("StopCompletionReader deadlocked while reader was parked in backpressure")
		}
	})
}

// TestMultiInFlightRetirementFenceBlocksFollowersAcrossBothWindows19392 is the
// #13975 / #19392 regression for MaxFlowInFlight > 1: once an in-flight entry
// enters retirement, followers must remain fenced across BOTH Window A (after
// Poll harvests the expired entry, before finishFrame runs, e.g. during
// OnUncertain/CancelReinject) and Window B (after finishFrame removes P1 and
// drops flow.finishing back to 0, before retirePendingFlow runs — where an
// unfenced Drain would otherwise index flow.frames[1] and submit P3 out of
// order ahead of P2).
func TestMultiInFlightRetirementFenceBlocksFollowersAcrossBothWindows19392(t *testing.T) {
	t.Run("window_a_before_finishFrame", func(t *testing.T) {
		uncertainEntered := make(chan struct{})
		uncertainRelease := make(chan struct{})
		var uncertainOnce sync.Once

		sink := new(pipelineTestSink)
		submitter := new(pipelineTestSubmitter)
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry:        pipelineTestRegistry(t),
			Phase:           PipelineEnforcing,
			Sink:            sink,
			Submitter:       submitter,
			LeaseMinter:     new(pipelineTestMinter),
			ZoneEvaluator:   passZoneEvaluator9506{},
			ZoneSnapshot:    passZoneSnapshot9506{},
			HandoffCap:      16,
			BatchCap:        16,
			MaxFlowInFlight: 16,
			AckDeadline:     time.Second,
			OnUncertain: func(string) {
				uncertainOnce.Do(func() {
					close(uncertainEntered)
					<-uncertainRelease
				})
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		// Submit P1 alone so inFlight=1 < MaxFlowInFlight=16.
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, 1), FlowKey: "retire-window-a",
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
		if got := p.Drain(8); got != 1 {
			t.Fatalf("initial Drain = %d, want 1", got)
		}
		if len(submitter.submitted) != 1 {
			t.Fatalf("initial submitted = %d, want 1", len(submitter.submitted))
		}

		p.mu.Lock()
		head := p.pending[submitter.submitted[0].Lease.RequestID]
		head.deadlineMonoNS = 1
		head.deadlineArmed = true
		p.mu.Unlock()

		pollDone := make(chan int, 1)
		go func() { pollDone <- p.Poll(time.Now()) }()
		select {
		case <-uncertainEntered:
		case <-time.After(time.Second):
			t.Fatal("Poll did not reach OnUncertain hook")
		}

		// Window A: P1 was harvested from p.pending, flow.finishing == 0,
		// inFlight == 1 < 16. Concurrent Drain with P2, P3 must NOT submit them.
		for _, id := range []uint32{2, 3} {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "retire-window-a",
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 77, QueueEpoch: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		if got := p.Drain(8); got != 2 {
			t.Fatalf("racing Drain = %d, want 2", got)
		}
		if len(submitter.submitted) != 1 {
			t.Fatalf("submitted in Window A = %d, want 1 (followers P2/P3 escaped retirement fence)", len(submitter.submitted))
		}

		close(uncertainRelease)
		select {
		case got := <-pollDone:
			if got != 1 {
				t.Fatalf("Poll resolved = %d, want 1", got)
			}
		case <-time.After(time.Second):
			t.Fatal("Poll did not complete after releasing OnUncertain")
		}

		p.mu.Lock()
		flows, pending := len(p.flows), len(p.pending)
		p.mu.Unlock()
		if flows != 0 || pending != 0 {
			t.Fatalf("after retirement flows=%d pending=%d, want 0/0", flows, pending)
		}
		if len(sink.verdicts) != 3 {
			t.Fatalf("verdicts=%+v, want 3 drops (P1, P2, P3)", sink.verdicts)
		}
	})

	t.Run("window_b_between_finishFrame_and_retirePendingFlow", func(t *testing.T) {
		sink := new(pipelineTestSink)
		submitter := new(pipelineTestSubmitter)
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry:        pipelineTestRegistry(t),
			Phase:           PipelineEnforcing,
			Sink:            sink,
			Submitter:       submitter,
			LeaseMinter:     new(pipelineTestMinter),
			ZoneEvaluator:   passZoneEvaluator9506{},
			ZoneSnapshot:    passZoneSnapshot9506{},
			HandoffCap:      16,
			BatchCap:        16,
			MaxFlowInFlight: 16,
			AckDeadline:     time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		// Submit P1 (inFlight=1), then stage P2, P3 in flow.frames behind P1.
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, 1), FlowKey: "retire-window-b",
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
		if got := p.Drain(8); got != 1 {
			t.Fatalf("initial Drain = %d, want 1", got)
		}
		p.mu.Lock()
		head := p.pending[submitter.submitted[0].Lease.RequestID]
		scopedKey := head.frame.FlowKey
		flow := p.flows[scopedKey]
		if flow == nil {
			p.mu.Unlock()
			t.Fatalf("missing flow %q in p.flows", scopedKey)
		}
		for _, id := range []uint32{2, 3} {
			f := CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: scopedKey,
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 77, QueueEpoch: 1,
				origin:    CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st0", OwnedIfindex: 7},
				originSet: true, phase: PipelineEnforcing,
			}
			flow.frames = append(flow.frames, f)
		}
		// Exact Poll harvest step: remove P1 from p.pending and arm retiring fence.
		delete(p.pending, head.lease.RequestID)
		p.markFlowRetiringLocked(head)
		p.mu.Unlock()

		// finishFrame removes P1 from flow.frames -> flow.frames is now [P2, P3]
		// and flow.finishing returns to 0 while flow.inFlight still holds [P1].
		p.finishFrame(head.frame, VerdictDrop)

		// Window B: racing dispatchEligible / Drain must NOT select flow.frames[1]
		// (P3) out of order ahead of P2 or dispatch any follower.
		p.dispatchEligible()
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, 4), FlowKey: "retire-window-b",
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
		if got := p.Drain(8); got != 1 {
			t.Fatalf("Window B Drain = %d, want 1", got)
		}
		if len(submitter.submitted) != 1 {
			t.Fatalf("submitted in Window B = %d, want 1 (P3/P4 bypassed retirement fence out of order: %+v)",
				len(submitter.submitted), submitter.submitted)
		}

		// Now complete retirement and verify clean reap + zero retiring leak.
		p.retirePendingFlow(head)
		p.mu.Lock()
		flows, pending := len(p.flows), len(p.pending)
		p.mu.Unlock()
		if flows != 0 || pending != 0 {
			t.Fatalf("after Window B retire flows=%d pending=%d, want 0/0", flows, pending)
		}
		if len(sink.verdicts) != 4 {
			t.Fatalf("verdicts=%+v, want 4 exact-once drops (P1..P4)", sink.verdicts)
		}

		// Subsequent fresh packet P5 on the same key must submit cleanly (no retiring leak).
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, 5), FlowKey: "retire-window-b",
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
			QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
		if got := p.Drain(8); got != 1 {
			t.Fatalf("fresh Drain = %d, want 1", got)
		}
		if len(submitter.submitted) != 2 {
			t.Fatalf("submitted after fresh packet = %d, want 2 (retiring counter leaked?)", len(submitter.submitted))
		}
	})
}
