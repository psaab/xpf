package flowexport

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type blockingTemplateNATConn struct {
	net.Conn
	mu             sync.Mutex
	writes         [][]byte
	pauseFirst     bool
	firstPaused    chan struct{}
	releaseFirst   chan struct{}
	firstWriteSeen bool
}

func (c *blockingTemplateNATConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	shouldPause := c.pauseFirst && !c.firstWriteSeen
	if shouldPause {
		c.firstWriteSeen = true
	}
	c.mu.Unlock()
	if shouldPause {
		close(c.firstPaused)
		<-c.releaseFirst
	}
	c.mu.Lock()
	c.writes = append(c.writes, cp)
	c.mu.Unlock()
	return len(p), nil
}

func (c *blockingTemplateNATConn) Close() error { return nil }

func (c *blockingTemplateNATConn) snapshotWrites() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.writes))
	copy(out, c.writes)
	return out
}

func sampleNATEvent(i int, ts time.Time) NATAttributionEvent {
	return NATAttributionEvent{
		Kind:         "block-alloc",
		PoolName:     "cgnat-pool",
		SubscriberIP: netip.AddrFrom4([4]byte{100, 64, byte(i / 256), byte(i % 256)}),
		ExternalIP:   netip.MustParseAddr("198.51.100.10"),
		PortLow:      uint16(1024 + (i%30)*64),
		PortHigh:     uint16(1087 + (i%30)*64),
		Timestamp:    ts,
	}
}

func ipfixFirstSetIDAndSeq(pkt []byte) (setID uint16, seq uint32) {
	if len(pkt) < 20 {
		return 0, 0
	}
	seq = binary.BigEndian.Uint32(pkt[8:12])
	setID = binary.BigEndian.Uint16(pkt[16:18])
	return setID, seq
}

// TestNATAttributionConcurrentFlushOrdersTemplateBeforeData20728 verifies #20728:
// pausing the first flush's template Write on a fresh connection while a
// concurrent FlushBatch runs must serialize via sendMu so the template arrives
// first and data packets follow in contiguous sequence order; a subsequent
// serial flush skips redundant templates.
func TestNATAttributionConcurrentFlushOrdersTemplateBeforeData20728(t *testing.T) {
	exp := NewNATAttributionExporter("fw01", NATLogDefaultObservationDomainID, 32)
	defer exp.Close()

	now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	exp.nowFn = func() time.Time { return now }

	conn := &blockingTemplateNATConn{
		pauseFirst:   true,
		firstPaused:  make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
	exp.dialFn = func(network, address string, timeout time.Duration) (net.Conn, error) {
		return conn, nil
	}
	exp.SetCollectors([]string{"192.0.2.50:4739"}, nil)
	// Wait for initial dial to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		exp.mu.RLock()
		ready := len(exp.ipfixConns) == 1
		exp.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(time.Millisecond)
	}

	f1Done := make(chan struct{})
	go func() {
		defer close(f1Done)
		exp.FlushBatch([]NATAttributionEvent{sampleNATEvent(1, now)})
	}()

	<-conn.firstPaused

	f2Done := make(chan struct{})
	go func() {
		defer close(f2Done)
		exp.FlushBatch([]NATAttributionEvent{sampleNATEvent(2, now)})
	}()

	// Give concurrent flush 2 a window to attempt overtaking flush 1.
	time.Sleep(25 * time.Millisecond)
	if writes := conn.snapshotWrites(); len(writes) != 0 {
		t.Fatalf("second flush wrote %d packet(s) before first template write completed", len(writes))
	}

	close(conn.releaseFirst)
	<-f1Done
	<-f2Done

	writes := conn.snapshotWrites()
	if len(writes) != 3 {
		t.Fatalf("got %d writes, want 3 (template + data0 + data1)", len(writes))
	}
	set0, seq0 := ipfixFirstSetIDAndSeq(writes[0])
	set1, seq1 := ipfixFirstSetIDAndSeq(writes[1])
	set2, seq2 := ipfixFirstSetIDAndSeq(writes[2])
	if set0 != 2 {
		t.Fatalf("first packet SetID = %d, want 2 (IPFIX template set)", set0)
	}
	if set1 < 256 || set2 < 256 {
		t.Fatalf("data packet SetIDs = (%d, %d), want >= 256", set1, set2)
	}
	if seq0 != 0 || seq1 != 0 || seq2 != 1 {
		t.Fatalf("sequence numbers = (%d, %d, %d), want (0, 0, 1)", seq0, seq1, seq2)
	}

	// Subsequent serial flush within 60s skips redundant templates.
	exp.FlushBatch([]NATAttributionEvent{sampleNATEvent(3, now)})
	writes = conn.snapshotWrites()
	if len(writes) != 4 {
		t.Fatalf("after serial flush got %d writes, want 4 (no duplicate template)", len(writes))
	}
	set3, seq3 := ipfixFirstSetIDAndSeq(writes[3])
	if set3 < 256 || seq3 != 2 {
		t.Fatalf("serial flush packet = (setID=%d, seq=%d), want data set with seq=2", set3, seq3)
	}
}

// TestNATAttributionEnqueueAfterShutdownRetiresAndCountsDrop20736 verifies #20736:
// Run atomically closes admission before its final drain so pre-cancel queued
// events are flushed while late post-cancel Enqueue calls return false and
// increment Dropped instead of landing silently in a retired channel.
func TestNATAttributionEnqueueAfterShutdownRetiresAndCountsDrop20736(t *testing.T) {
	exp := NewNATAttributionExporter("fw01", NATLogDefaultObservationDomainID, 32)
	now := time.Date(2026, 12, 16, 8, 5, 0, 0, time.UTC)
	exp.nowFn = func() time.Time { return now }

	conn := &blockingTemplateNATConn{}
	exp.dialFn = func(network, address string, timeout time.Duration) (net.Conn, error) {
		return conn, nil
	}
	exp.SetCollectors([]string{"192.0.2.51:4739"}, nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		exp.mu.RLock()
		ready := len(exp.ipfixConns) == 1
		exp.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go exp.Run(ctx)

	// Pre-cancel enqueue must be flushed before Run exits.
	if !exp.Enqueue(sampleNATEvent(1, now)) {
		t.Fatal("pre-cancel Enqueue returned false")
	}
	cancel()
	<-exp.Done()

	if st := exp.Stats(); st.SentIPFIX != 1 || st.Dropped != 0 {
		t.Fatalf("after clean shutdown Stats = %+v, want SentIPFIX=1 Dropped=0", st)
	}

	// Late post-shutdown Enqueue (simulating a blocked DrainNATLogs reply) must
	// be rejected and counted as a drop.
	if exp.Enqueue(sampleNATEvent(2, now)) {
		t.Fatal("post-shutdown Enqueue returned true, want false")
	}
	if st := exp.Stats(); st.Dropped != 1 {
		t.Fatalf("post-shutdown Stats.Dropped = %d, want 1", st.Dropped)
	}
}

// TestNATAttributionMissingTargetSendFailedUnitConsistency20849 verifies #20849:
// identical packed (2 records in 1 datagram) and split (many records across
// multiple datagrams) batches charge the exact same SendFailed increment for
// one missing IPFIX target whether alone or beside a healthy sibling collector.
func TestNATAttributionMissingTargetSendFailedUnitConsistency20849(t *testing.T) {
	now := time.Date(2026, 12, 16, 8, 10, 0, 0, time.UTC)
	packedBatch := []NATAttributionEvent{
		sampleNATEvent(1, now),
		sampleNATEvent(2, now),
	}
	// Build a batch large enough to split across multiple IPFIX datagrams.
	splitBatch := make([]NATAttributionEvent, 100)
	for i := range splitBatch {
		splitBatch[i] = sampleNATEvent(i+1, now)
	}
	expectedSplitPkts, _ := EncodeNATAttributionPackets(NATLogDefaultObservationDomainID, 0, splitBatch, now)
	if len(expectedSplitPkts) < 2 {
		t.Fatalf("test fixture expected >=2 split datagrams, got %d", len(expectedSplitPkts))
	}

	runCase := func(t *testing.T, withSibling bool, batch []NATAttributionEvent) uint64 {
		t.Helper()
		exp := NewNATAttributionExporter("fw01", NATLogDefaultObservationDomainID, 32)
		defer exp.Close()
		exp.nowFn = func() time.Time { return now }

		healthyConn := &blockingTemplateNATConn{}
		exp.dialFn = func(network, address string, timeout time.Duration) (net.Conn, error) {
			if address == "192.0.2.60:4739" {
				return healthyConn, nil
			}
			return nil, errors.New("unreachable")
		}
		targets := []string{"192.0.2.61:4739"}
		if withSibling {
			targets = append([]string{"192.0.2.60:4739"}, targets...)
		}
		exp.SetCollectors(targets, nil)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			exp.mu.RLock()
			inFlight := exp.dialInFlight
			exp.mu.RUnlock()
			if !inFlight {
				break
			}
			time.Sleep(time.Millisecond)
		}

		exp.FlushBatch(batch)
		return exp.Stats().SendFailed
	}

	packedAlone := runCase(t, false, packedBatch)
	packedWithSibling := runCase(t, true, packedBatch)
	if packedAlone != 1 || packedWithSibling != 1 {
		t.Fatalf("packed 2-event batch SendFailed: alone=%d withSibling=%d, want both 1", packedAlone, packedWithSibling)
	}

	splitAlone := runCase(t, false, splitBatch)
	splitWithSibling := runCase(t, true, splitBatch)
	wantSplit := uint64(len(expectedSplitPkts))
	if splitAlone != wantSplit || splitWithSibling != wantSplit {
		t.Fatalf("split %d-event batch SendFailed: alone=%d withSibling=%d, want both %d",
			len(splitBatch), splitAlone, splitWithSibling, wantSplit)
	}
}
