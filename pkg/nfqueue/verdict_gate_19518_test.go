package nfqueue

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// readNFQueueTotalIfReadable parses /proc/net/netfilter/nfnetlink_queue and
// returns (queue_total, true) when the proc file is readable in the current
// user namespace. In an unprivileged userns (`unshare -Urn`) the proc entry
// is owned by init-userns root (mode 0440); when XPF_REQUIRE_NFQUEUE_PROC=1
// is set (privileged VM leg), permission errors fail the test instead of
// falling back.
func readNFQueueTotalIfReadable(t *testing.T, queueID uint16) (int, bool) {
	t.Helper()
	data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		if errors.Is(err, os.ErrPermission) && os.Getenv("XPF_REQUIRE_NFQUEUE_PROC") == "" {
			return 0, false
		}
		t.Fatalf("read /proc/net/netfilter/nfnetlink_queue: %v", err)
	}
	want := strconv.Itoa(int(queueID))
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == want {
			total, err := strconv.Atoi(fields[2])
			if err != nil {
				t.Fatalf("parse queue_total from %q: %v", line, err)
			}
			return total, true
		}
	}
	t.Fatalf("queue %d not found in /proc/net/netfilter/nfnetlink_queue:\n%s", queueID, string(data))
	return -1, false
}

func fillSocketpairToEAGAIN(t *testing.T, fd int) int {
	t.Helper()
	fill := make([]byte, 4096)
	filled := 0
	for {
		if err := unix.Send(fd, fill, unix.MSG_DONTWAIT); err != nil {
			if err != unix.EAGAIN && err != unix.EWOULDBLOCK {
				t.Fatalf("fill socket: %v", err)
			}
			break
		}
		filled++
	}
	return filled
}

// TestVerdictContentionOver5msDoesNotStrandPacket19518 verifies that holding
// the queue send mutex for >5ms over a socketpair never times out, never
// poisons pkt.done without a syscall, and delivers every NFQNL verdict.
func TestVerdictContentionOver5msDoesNotStrandPacket19518(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	q := &Queue{id: 61, fd: fds[0]}
	const nPkts = 4
	pkts := make([]*Packet, nPkts)
	for i := range pkts {
		pkts[i] = &Packet{q: q, id: uint32(100 + i)}
	}

	// Hold the send synchronization lock for >5ms (former verdictGateTimeout).
	q.mu.Lock()
	errs := make([]error, nPkts)
	var wg sync.WaitGroup
	for i, pkt := range pkts {
		wg.Add(1)
		go func(idx int, p *Packet) {
			defer wg.Done()
			errs[idx] = p.Verdict(VerdictDrop)
		}(i, pkt)
	}
	time.Sleep(15 * time.Millisecond)
	q.mu.Unlock()
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("pkt[%d] Verdict error = %v (done=%v), want nil (zero stranded packets)",
				i, err, pkts[i].done.Load())
		}
		if !pkts[i].done.Load() {
			t.Errorf("pkt[%d] done=false after successful verdict", i)
		}
		if retryErr := pkts[i].Verdict(VerdictDrop); !errors.Is(retryErr, ErrAlreadyVerdicted) {
			t.Errorf("pkt[%d] second Verdict=%v, want ErrAlreadyVerdicted", i, retryErr)
		}
	}
	if t.Failed() {
		return
	}

	seen := make(map[uint32]bool, nPkts)
	buf := make([]byte, 128)
	for range nPkts {
		n, _, err := unix.Recvfrom(fds[1], buf, unix.MSG_DONTWAIT)
		if err != nil {
			t.Fatalf("recv verdict datagram: %v", err)
		}
		if n != 32 {
			t.Fatalf("verdict datagram len=%d, want 32", n)
		}
		verdict := binary.BigEndian.Uint32(buf[24:28])
		id := binary.BigEndian.Uint32(buf[28:32])
		if verdict != uint32(VerdictDrop) {
			t.Fatalf("verdict=%d, want %d", verdict, VerdictDrop)
		}
		seen[id] = true
	}
	for _, p := range pkts {
		if !seen[p.id] {
			t.Fatalf("missing verdict datagram for packet id=%d", p.id)
		}
	}
	stats := q.Stats()
	if stats.VerdictSuccessful != nPkts || stats.VerdictUncertain != 0 || stats.Dropped != nPkts {
		t.Fatalf("stats=%+v, want successful=%d dropped=%d uncertain=0", stats, nPkts, nPkts)
	}
}

// TestVerdictTransientEAGAINRetriesAndDelivers19518 verifies deterministically
// that local socket backpressure enters sendVerdictLocked's EAGAIN retry path
// and succeeds once the peer drains, with VerdictUncertain == 0.
func TestVerdictTransientEAGAINRetriesAndDelivers19518(t *testing.T) {
	prevTimeout := verdictEAGAINTimeout
	prevHook := onVerdictEAGAINRetry
	verdictEAGAINTimeout = 200 * time.Millisecond
	retryEntered := make(chan struct{})
	var once sync.Once
	onVerdictEAGAINRetry = func() { once.Do(func() { close(retryEntered) }) }
	t.Cleanup(func() {
		verdictEAGAINTimeout = prevTimeout
		onVerdictEAGAINRetry = prevHook
	})

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	filled := fillSocketpairToEAGAIN(t, fds[0])
	q := &Queue{id: 61, fd: fds[0]}
	pkt := &Packet{q: q, id: 777}

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-retryEntered
		sink := make([]byte, 4096)
		for range filled {
			_, _, _ = unix.Recvfrom(fds[1], sink, unix.MSG_DONTWAIT)
		}
	}()

	if err := pkt.Verdict(VerdictDrop); err != nil {
		t.Fatalf("Verdict under transient EAGAIN failed: %v", err)
	}
	select {
	case <-retryEntered:
	default:
		t.Fatal("EAGAIN retry path was never entered")
	}
	<-drained

	buf := make([]byte, 128)
	n, _, err := unix.Recvfrom(fds[1], buf, unix.MSG_DONTWAIT)
	if err != nil {
		t.Fatalf("recv verdict after drain: %v", err)
	}
	if n != 32 || binary.BigEndian.Uint32(buf[28:32]) != 777 {
		t.Fatalf("unexpected verdict datagram len=%d id=%d, want len=32 id=777",
			n, binary.BigEndian.Uint32(buf[28:32]))
	}
	stats := q.Stats()
	if stats.VerdictSuccessful != 1 || stats.VerdictUncertain != 0 || stats.VerdictErrors != 0 {
		t.Fatalf("stats=%+v, want successful=1 uncertain=0 errors=0", stats)
	}
}

// TestVerdictEAGAINDoesNotIncrementUncertain19518 pins that retryable
// ErrVerdictTimeout (sustained EAGAIN) leaves VerdictUncertain at 0 and
// keeps the packet retryable until a subsequent retry succeeds.
func TestVerdictEAGAINDoesNotIncrementUncertain19518(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	filled := fillSocketpairToEAGAIN(t, fds[0])
	q := &Queue{id: 61, fd: fds[0]}
	pkt := &Packet{q: q, id: 888}

	if err := pkt.Verdict(VerdictDrop); !errors.Is(err, ErrVerdictTimeout) {
		t.Fatalf("sustained EAGAIN error=%v, want ErrVerdictTimeout", err)
	}
	if pkt.done.Load() {
		t.Fatal("sustained EAGAIN consumed terminal reservation")
	}
	stats := q.Stats()
	if stats.VerdictUncertain != 0 || stats.VerdictErrors != 1 || stats.VerdictSuccessful != 0 {
		t.Fatalf("after EAGAIN stats=%+v, want uncertain=0 errors=1 successful=0", stats)
	}

	sink := make([]byte, 4096)
	for range filled {
		_, _, _ = unix.Recvfrom(fds[1], sink, unix.MSG_DONTWAIT)
	}
	if err := pkt.Verdict(VerdictDrop); err != nil {
		t.Fatalf("retry after drain failed: %v", err)
	}
	stats = q.Stats()
	if stats.VerdictSuccessful != 1 || stats.VerdictUncertain != 0 || stats.Dropped != 1 {
		t.Fatalf("after retry stats=%+v, want successful=1 dropped=1 uncertain=0", stats)
	}
}

// TestQueueCloseBoundedUnderConcurrentEAGAIN19518 verifies that Queue.Close
// aborts an active EAGAIN retry loop and fast-fails waiting Verdict callers
// in O(1) time instead of stalling for O(K * verdictEAGAINTimeout).
func TestQueueCloseBoundedUnderConcurrentEAGAIN19518(t *testing.T) {
	prevTimeout := verdictEAGAINTimeout
	prevHook := onVerdictEAGAINRetry
	verdictEAGAINTimeout = 500 * time.Millisecond
	retryEntered := make(chan struct{})
	var once sync.Once
	onVerdictEAGAINRetry = func() { once.Do(func() { close(retryEntered) }) }
	t.Cleanup(func() {
		verdictEAGAINTimeout = prevTimeout
		onVerdictEAGAINRetry = prevHook
	})

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[1])

	_ = fillSocketpairToEAGAIN(t, fds[0])
	q := &Queue{id: 61, fd: fds[0]}
	const waiters = 8
	errs := make([]error, waiters)
	var wg sync.WaitGroup
	for i := range waiters {
		wg.Add(1)
		pkt := &Packet{q: q, id: uint32(i + 1)}
		go func(idx int, p *Packet) {
			defer wg.Done()
			errs[idx] = p.Verdict(VerdictDrop)
		}(i, pkt)
	}
	select {
	case <-retryEntered:
	case <-time.After(time.Second):
		t.Fatal("no waiter entered EAGAIN retry loop")
	}

	start := time.Now()
	if err := q.Close(); err != nil {
		t.Fatalf("Queue.Close: %v", err)
	}
	closeDur := time.Since(start)
	wg.Wait()

	// Without closing fast-abort, 8 * 500ms would take up to 4 seconds.
	if closeDur > 150*time.Millisecond {
		t.Fatalf("Queue.Close took %v under %d concurrent EAGAIN waiters, want bounded abort (<150ms)", closeDur, waiters)
	}
	for i, err := range errs {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("waiter[%d] error=%v, want ErrClosed", i, err)
		}
	}
}

// TestVerdictConcurrentCloseRace19518 exercises concurrent Verdict calls on
// multiple packets racing with Queue.Close under -race.
func TestVerdictConcurrentCloseRace19518(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[1])

	q := &Queue{id: 61, fd: fds[0]}
	const nPkts = 32
	pkts := make([]*Packet, nPkts)
	for i := range pkts {
		pkts[i] = &Packet{q: q, id: uint32(i + 1)}
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, p := range pkts {
		wg.Add(1)
		go func(pkt *Packet) {
			defer wg.Done()
			<-start
			err := pkt.Verdict(VerdictDrop)
			if err != nil && !errors.Is(err, ErrClosed) {
				t.Errorf("pkt id=%d unexpected error: %v", pkt.id, err)
			}
		}(p)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_ = q.Close()
	}()
	close(start)
	wg.Wait()
}

// TestVerdictFastPathZeroAllocs19518 pins the HPC invariant that the
// uncontended Packet.Verdict fast path does zero heap allocations (no
// per-verdict time.After timer and no heap-allocated netlink buffer).
func TestVerdictFastPathZeroAllocs19518(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])

	q := &Queue{id: 61, fd: fds[0]}
	pkt := &Packet{q: q, id: 1}
	drainBuf := make([]byte, 64)

	allocs := testing.AllocsPerRun(50, func() {
		pkt.done.Store(false)
		pkt.verdictAt.Store(0)
		if err := pkt.Verdict(VerdictDrop); err != nil {
			t.Fatalf("Verdict: %v", err)
		}
		if _, err := unix.Read(fds[1], drainBuf); err != nil {
			t.Fatalf("drain socketpair: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("Packet.Verdict fast path allocated %.1f allocs/op, want 0", allocs)
	}
}

// TestPipelineRetriesErrVerdictTimeout19518 verifies deterministically (keyed
// by packet ID) that CapturePipeline retries transient ErrVerdictTimeout on
// both Enqueue drop and finishFrame paths while never retrying non-timeout
// sink errors.
func TestPipelineRetriesErrVerdictTimeout19518(t *testing.T) {
	var mu sync.Mutex
	attemptsByID := make(map[uint32]int)
	verdictsByID := make(map[uint32][]Verdict)
	errHard := errors.New("hard sink failure")

	sink := packetVerdictSinkFunc(func(pkt *Packet, v Verdict) error {
		mu.Lock()
		defer mu.Unlock()
		attemptsByID[pkt.PacketID()]++
		verdictsByID[pkt.PacketID()] = append(verdictsByID[pkt.PacketID()], v)
		switch pkt.PacketID() {
		case 1, 2:
			if attemptsByID[pkt.PacketID()] == 1 {
				return ErrVerdictTimeout
			}
			return nil
		case 3:
			return errHard
		default:
			return nil
		}
	})
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:   pipelineTestRegistry(t),
		Phase:      PipelineShadow,
		Sink:       sink,
		HandoffCap: 8,
		BatchCap:   8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// 1. Enqueue provenance-drop path hits ErrVerdictTimeout on attempt 1.
	badPkt := pipelineTestPacket(999, 2, 2, 7, 1)
	if err := p.Enqueue(CaptureFrame{Packet: badPkt, FlowKey: "drop-retry"}); err == nil {
		t.Fatal("expected provenance error for unregistered queue")
	}
	// 2. Normal finishFrame path hits ErrVerdictTimeout on attempt 1.
	goodPkt := pipelineTestPacket(77, 2, 2, 7, 2)
	if err := p.Enqueue(CaptureFrame{Packet: goodPkt, FlowKey: "finish-retry"}); err != nil {
		t.Fatalf("Enqueue valid frame: %v", err)
	}
	// 3. Hard non-timeout sink error must mark Uncertain and NEVER retry.
	hardPkt := pipelineTestPacket(77, 2, 2, 7, 3)
	if err := p.Enqueue(CaptureFrame{Packet: hardPkt, FlowKey: "hard-err"}); err != nil {
		t.Fatalf("Enqueue hard-err frame: %v", err)
	}

	p.Drain(8)
	// Drain flushes badPkt (queued by Enqueue before Drain), then consumes
	// goodPkt (queued for retry on attempt 1) and hardPkt (terminal Uncertain).
	afterDrain := p.Stats()
	if afterDrain.Accepted != 0 {
		t.Fatalf("Accepted right after Drain = %d, want 0 (goodPkt still awaiting Poll retry)", afterDrain.Accepted)
	}
	if afterDrain.Uncertain != 1 {
		t.Fatalf("Uncertain right after Drain = %d, want 1 (hardPkt only)", afterDrain.Uncertain)
	}

	p.Poll(time.Now())
	afterPoll := p.Stats()
	if afterPoll.Accepted != 1 {
		t.Fatalf("Accepted after Poll = %d, want 1", afterPoll.Accepted)
	}
	if afterPoll.Uncertain != 1 {
		t.Fatalf("Uncertain after Poll = %d, want 1", afterPoll.Uncertain)
	}

	mu.Lock()
	defer mu.Unlock()
	if attemptsByID[1] != 2 || len(verdictsByID[1]) != 2 || verdictsByID[1][0] != VerdictDrop || verdictsByID[1][1] != VerdictDrop {
		t.Fatalf("badPkt(id=1) attempts=%d verdicts=%v, want 2 DROPs", attemptsByID[1], verdictsByID[1])
	}
	if attemptsByID[2] != 2 || len(verdictsByID[2]) != 2 || verdictsByID[2][0] != VerdictAccept || verdictsByID[2][1] != VerdictAccept {
		t.Fatalf("goodPkt(id=2) attempts=%d verdicts=%v, want 2 ACCEPTs", attemptsByID[2], verdictsByID[2])
	}
	if attemptsByID[3] != 1 {
		t.Fatalf("hardPkt(id=3) attempts=%d, want 1 (non-timeout error must not retry)", attemptsByID[3])
	}
}

// TestPipelineFailClosedDowngradesQueuedAcceptOnQuarantineCancelClose19518
// verifies that deferred VerdictAccept retries are forcibly downgraded to
// VerdictDrop on EnterQuarantine, scoped Cancel, and Close.
func TestPipelineFailClosedDowngradesQueuedAcceptOnQuarantineCancelClose19518(t *testing.T) {
	newDualQueueRegistry := func(t *testing.T) *OriginRegistry {
		t.Helper()
		r := new(OriginRegistry)
		if err := r.Register(77, CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st0", OwnedIfindex: 7}); err != nil {
			t.Fatal(err)
		}
		if err := r.Register(78, CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st1", OwnedIfindex: 8}); err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("EnterQuarantine", func(t *testing.T) {
		var mu sync.Mutex
		var delivered []Verdict
		first := true
		sink := packetVerdictSinkFunc(func(_ *Packet, v Verdict) error {
			mu.Lock()
			defer mu.Unlock()
			if first {
				first = false
				return ErrVerdictTimeout
			}
			delivered = append(delivered, v)
			return nil
		})
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry: newDualQueueRegistry(t), Phase: PipelineShadow, Sink: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if err := p.Enqueue(CaptureFrame{Packet: pipelineTestPacket(77, 2, 2, 7, 10), FlowKey: "q-quarantine", QueueNumber: 77, QueueEpoch: 1}); err != nil {
			t.Fatal(err)
		}
		p.Drain(4)
		if err := p.EnterQuarantine(); err != nil {
			t.Fatal(err)
		}
		p.Poll(time.Now())
		mu.Lock()
		defer mu.Unlock()
		if len(delivered) != 1 || delivered[0] != VerdictDrop {
			t.Fatalf("delivered after EnterQuarantine = %v, want [DROP]", delivered)
		}
		if stats := p.Stats(); stats.Accepted != 0 || stats.Dropped != 1 {
			t.Fatalf("stats=%+v, want accepted=0 dropped=1", stats)
		}
	})

	t.Run("ScopedCancel", func(t *testing.T) {
		var mu sync.Mutex
		attempts := make(map[uint32]int)
		delivered := make(map[uint32]Verdict)
		sink := packetVerdictSinkFunc(func(pkt *Packet, v Verdict) error {
			mu.Lock()
			defer mu.Unlock()
			attempts[pkt.PacketID()]++
			if attempts[pkt.PacketID()] == 1 {
				return ErrVerdictTimeout
			}
			delivered[pkt.PacketID()] = v
			return nil
		})
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry: newDualQueueRegistry(t), Phase: PipelineShadow, Sink: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if err := p.Enqueue(CaptureFrame{Packet: pipelineTestPacket(77, 2, 2, 7, 21), FlowKey: "q77", QueueNumber: 77, QueueEpoch: 1}); err != nil {
			t.Fatal(err)
		}
		if err := p.Enqueue(CaptureFrame{Packet: pipelineTestPacket(78, 2, 2, 8, 22), FlowKey: "q78", QueueNumber: 78, QueueEpoch: 2}); err != nil {
			t.Fatal(err)
		}
		p.Drain(4)
		// Scoped cancel on queue 77 epoch 1 downgrades only queue 77's retry.
		if err := p.Cancel(0, 77, 1); err != nil {
			t.Fatal(err)
		}
		p.Poll(time.Now())
		mu.Lock()
		defer mu.Unlock()
		if delivered[21] != VerdictDrop {
			t.Fatalf("cancelled queue 77 delivered=%v, want DROP", delivered[21])
		}
		if delivered[22] != VerdictAccept {
			t.Fatalf("untouched queue 78 delivered=%v, want ACCEPT", delivered[22])
		}
	})

	t.Run("Close", func(t *testing.T) {
		var mu sync.Mutex
		var delivered []Verdict
		first := true
		sink := packetVerdictSinkFunc(func(_ *Packet, v Verdict) error {
			mu.Lock()
			defer mu.Unlock()
			if first {
				first = false
				return ErrVerdictTimeout
			}
			delivered = append(delivered, v)
			return nil
		})
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry: newDualQueueRegistry(t), Phase: PipelineShadow, Sink: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Enqueue(CaptureFrame{Packet: pipelineTestPacket(77, 2, 2, 7, 30), FlowKey: "q-close", QueueNumber: 77, QueueEpoch: 1}); err != nil {
			t.Fatal(err)
		}
		p.Drain(4)
		_ = p.Close()
		mu.Lock()
		defer mu.Unlock()
		if len(delivered) != 1 || delivered[0] != VerdictDrop {
			t.Fatalf("delivered on Close = %v, want [DROP]", delivered)
		}
	})
}

// TestPipelineDeferredRetryPreservesFlowFIFOAndRetiresOnFailure19518 verifies
// that a flow head awaiting ErrVerdictTimeout retry fences followers until it
// commits (preserving FIFO order) and retires followers if the retry fails.
func TestPipelineDeferredRetryPreservesFlowFIFOAndRetiresOnFailure19518(t *testing.T) {
	t.Run("FIFOOrdering", func(t *testing.T) {
		var mu sync.Mutex
		var order []uint32
		firstPkt1 := true
		sink := packetVerdictSinkFunc(func(pkt *Packet, _ Verdict) error {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, pkt.PacketID())
			if pkt.PacketID() == 1 && firstPkt1 {
				firstPkt1 = false
				return ErrVerdictTimeout
			}
			return nil
		})
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry: pipelineTestRegistry(t), Phase: PipelineShadow, Sink: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		for _, id := range []uint32{1, 2} {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "same-flow",
			}); err != nil {
				t.Fatal(err)
			}
		}
		p.Drain(4)
		mu.Lock()
		afterDrain := append([]uint32(nil), order...)
		mu.Unlock()
		if len(afterDrain) != 1 || afterDrain[0] != 1 {
			t.Fatalf("after Drain sink calls=%v, want [1] only (follower must not overtake deferred head)", afterDrain)
		}

		p.Poll(time.Now())
		mu.Lock()
		afterPoll := append([]uint32(nil), order...)
		mu.Unlock()
		if len(afterPoll) != 3 || afterPoll[0] != 1 || afterPoll[1] != 1 || afterPoll[2] != 2 {
			t.Fatalf("after Poll sink order=%v, want [1 1 2] (head commits before follower)", afterPoll)
		}
		if stats := p.Stats(); stats.Accepted != 2 || stats.Uncertain != 0 {
			t.Fatalf("stats=%+v, want accepted=2 uncertain=0", stats)
		}
		p.mu.Lock()
		remainingFlows := len(p.flows)
		p.mu.Unlock()
		if remainingFlows != 0 {
			t.Fatalf("flows remaining=%d, want 0", remainingFlows)
		}
	})

	t.Run("RetiresFollowersOnDelayedHardFailure", func(t *testing.T) {
		var mu sync.Mutex
		var pkt1Calls int
		var pkt2Verdicts []Verdict
		sink := packetVerdictSinkFunc(func(pkt *Packet, v Verdict) error {
			mu.Lock()
			defer mu.Unlock()
			if pkt.PacketID() == 1 {
				pkt1Calls++
				if pkt1Calls == 1 {
					return ErrVerdictTimeout
				}
				return errors.New("delayed hard failure")
			}
			pkt2Verdicts = append(pkt2Verdicts, v)
			return nil
		})
		p, err := NewCapturePipeline(CapturePipelineConfig{
			Registry: pipelineTestRegistry(t), Phase: PipelineShadow, Sink: sink,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		for _, id := range []uint32{1, 2} {
			if err := p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "retire-flow",
			}); err != nil {
				t.Fatal(err)
			}
		}
		p.Drain(4)
		p.Poll(time.Now())

		mu.Lock()
		defer mu.Unlock()
		if pkt1Calls != 2 {
			t.Fatalf("pkt1 calls=%d, want 2", pkt1Calls)
		}
		if len(pkt2Verdicts) != 1 || pkt2Verdicts[0] != VerdictDrop {
			t.Fatalf("follower verdicts=%v, want [DROP] (retired after head failure)", pkt2Verdicts)
		}
		if stats := p.Stats(); stats.Uncertain != 1 || stats.Dropped != 1 || stats.Accepted != 0 {
			t.Fatalf("stats=%+v, want uncertain=1 dropped=1 accepted=0", stats)
		}
		p.mu.Lock()
		remainingFlows := len(p.flows)
		p.mu.Unlock()
		if remainingFlows != 0 {
			t.Fatalf("flows remaining=%d, want 0 after retirement", remainingFlows)
		}
	})
}

// TestPipelinePerQueueRetryCapIsolatesHealthyQueue19518 verifies that filling
// one queue's retry queue to verdictRetryCap does not starve or evict retries
// on another healthy queue.
func TestPipelinePerQueueRetryCapIsolatesHealthyQueue19518(t *testing.T) {
	r := new(OriginRegistry)
	if err := r.Register(77, CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st0", OwnedIfindex: 7}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(78, CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st1", OwnedIfindex: 8}); err != nil {
		t.Fatal(err)
	}
	var healthyDelivered atomic.Int32
	var healthyTimeoutOnce atomic.Bool
	sink := packetVerdictSinkFunc(func(pkt *Packet, _ Verdict) error {
		if pkt.QueueID() == 77 {
			return ErrVerdictTimeout
		}
		if !healthyTimeoutOnce.Swap(true) {
			return ErrVerdictTimeout
		}
		healthyDelivered.Add(1)
		return nil
	})
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry: r, Phase: PipelineShadow, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// Fill stalled queue 77 to its full per-queue cap.
	p.mu.Lock()
	p.verdictRetries = map[uint16][]pendingVerdictRetry{
		77: make([]pendingVerdictRetry, verdictRetryCap),
	}
	for i := range p.verdictRetries[77] {
		p.verdictRetries[77][i] = pendingVerdictRetry{
			frame:   CaptureFrame{Packet: pipelineTestPacket(77, 2, 2, 7, uint32(i+1)), QueueNumber: 77},
			verdict: VerdictDrop,
		}
	}
	p.mu.Unlock()

	// Healthy queue 78 hits transient ErrVerdictTimeout and must still enqueue
	// and succeed on Poll despite stalled queue 77 being at cap.
	if err := p.Enqueue(CaptureFrame{
		Packet: pipelineTestPacket(78, 2, 2, 8, 99999), FlowKey: "healthy-78", QueueNumber: 78,
	}); err != nil {
		t.Fatal(err)
	}
	p.Drain(4)
	p.Poll(time.Now())
	if got := healthyDelivered.Load(); got != 1 {
		t.Fatalf("healthy queue 78 delivered=%d, want 1 (stalled queue 77 must not starve queue 78)", got)
	}
}

// TestPipelineConcurrentPollDrainCloseRetryRace19518 exercises concurrent
// Poll, Drain, Enqueue, and Close with retryable ErrVerdictTimeout under -race
// and verifies no OnUncertain callback fires after Close returns.
func TestPipelineConcurrentPollDrainCloseRetryRace19518(t *testing.T) {
	var closedReturned atomic.Bool
	var lateUncertain atomic.Int32
	var nCalls atomic.Int64
	sink := packetVerdictSinkFunc(func(_ *Packet, _ Verdict) error {
		if nCalls.Add(1)%2 == 1 {
			return ErrVerdictTimeout
		}
		return nil
	})
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry: pipelineTestRegistry(t),
		Phase:    PipelineShadow,
		Sink:     sink,
		OnUncertain: func(string) {
			if closedReturned.Load() {
				lateUncertain.Add(1)
			}
		},
		HandoffCap: 64,
		BatchCap:   16,
	})
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for id := uint32(1); ; id++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = p.Enqueue(CaptureFrame{
				Packet: pipelineTestPacket(77, 2, 2, 7, id), FlowKey: "race-flow",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			p.Drain(8)
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			p.Poll(time.Now())
		}
	}()

	time.Sleep(15 * time.Millisecond)
	close(stop)
	wg.Wait()
	_ = p.Close()
	closedReturned.Store(true)
	// Post-close Poll/Drain must not fire late OnUncertain from verdict retries.
	p.Poll(time.Now())
	p.Drain(8)
	if got := lateUncertain.Load(); got != 0 {
		t.Fatalf("late OnUncertain callbacks after Close = %d, want 0", got)
	}
}

// TestPipelineVerdictRetryCloseFinalizesUncertain19518 verifies that deferred
// ErrVerdictTimeout retries that still fail at Close are finalized as Uncertain
// and do not leak packet references.
func TestPipelineVerdictRetryCloseFinalizesUncertain19518(t *testing.T) {
	var uncertainCalls atomic.Int32
	sink := packetVerdictSinkFunc(func(*Packet, Verdict) error {
		return ErrVerdictTimeout
	})
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:    pipelineTestRegistry(t),
		Phase:       PipelineShadow,
		Sink:        sink,
		OnUncertain: func(string) { uncertainCalls.Add(1) },
		HandoffCap:  4,
		BatchCap:    4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Enqueue(CaptureFrame{Packet: pipelineTestPacket(77, 2, 2, 7, 11), FlowKey: "close-retry"}); err != nil {
		t.Fatal(err)
	}
	p.Drain(4)
	if stats := p.Stats(); stats.Uncertain != 0 {
		t.Fatalf("Uncertain before Close = %d, want 0 while queued for retry", stats.Uncertain)
	}
	_ = p.Close()
	if stats := p.Stats(); stats.Uncertain != 1 {
		t.Fatalf("Uncertain after Close = %d, want 1", stats.Uncertain)
	}
	if got := uncertainCalls.Load(); got != 1 {
		t.Fatalf("OnUncertain calls = %d, want 1", got)
	}
}

// TestNfqueueProcQueueTotalReturnsToZeroAfterContention19518 proves in a real
// kernel netns that >5ms send-lock contention never strands kernel-held
// packets: all diverted datagrams are disposed, and when /proc/net/netfilter/
// nfnetlink_queue is readable, queue_total rises to N while held and returns
// to 0 at idle.
func TestNfqueueProcQueueTotalReturnsToZeroAfterContention19518(t *testing.T) {
	if !requireNetNS(t) {
		return
	}
	const queueID = 62
	q, err := Open(queueID)
	if err != nil {
		t.Fatalf("Open(%d): %v", queueID, err)
	}
	defer q.Close()

	release, err := divertTestTraffic(t, q.ID())
	if err != nil {
		t.Fatalf("divertTestTraffic: %v", err)
	}
	defer release()
	defer closeTestReceiver()

	const nPkts = 6
	deadline := time.Now().Add(10 * time.Second)
	for range nPkts {
		if err := sendTestDatagram(deadline); err != nil {
			t.Fatalf("sendTestDatagram: %v", err)
		}
	}
	pkts := make([]*Packet, 0, nPkts)
	for len(pkts) < nPkts {
		pkt, err := q.Recv(deadline)
		if err != nil {
			t.Fatalf("Recv %d/%d: %v", len(pkts), nPkts, err)
		}
		pkts = append(pkts, pkt)
	}
	if held, readable := readNFQueueTotalIfReadable(t, queueID); readable {
		if held != nPkts {
			t.Fatalf("queue_total while held=%d, want %d", held, nPkts)
		}
	}

	q.mu.Lock()
	errs := make([]error, nPkts)
	var wg sync.WaitGroup
	for i, pkt := range pkts {
		wg.Add(1)
		go func(idx int, p *Packet) {
			defer wg.Done()
			errs[idx] = p.Verdict(VerdictAccept)
		}(i, pkt)
	}
	time.Sleep(15 * time.Millisecond)
	q.mu.Unlock()
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("pkt[%d] Verdict error = %v", i, err)
		}
	}
	for range nPkts {
		if err := awaitTestDatagram(deadline); err != nil {
			t.Fatalf("ACCEPTed datagram did not arrive after >5ms contention: %v", err)
		}
	}
	if idle, readable := readNFQueueTotalIfReadable(t, queueID); readable {
		if idle != 0 {
			t.Fatalf("queue_total at idle=%d, want 0 (packets stranded in kernel queue)", idle)
		}
	}
	stats := q.Stats()
	if stats.VerdictSuccessful != nPkts || stats.VerdictUncertain != 0 || stats.Accepted != nPkts {
		t.Fatalf("stats=%+v, want successful=%d accepted=%d uncertain=0", stats, nPkts, nPkts)
	}
}
