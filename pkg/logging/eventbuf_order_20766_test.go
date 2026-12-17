package logging

import (
	"testing"
	"time"
)

// TestEventBufferConcurrentAddPreservesLiveBufSeqOrder20766 verifies #20766:
// concurrent producers cannot reverse live subscriber BufSeq delivery order
// when channel capacity is available, while full-channel overrun accounting
// remains intact.
func TestEventBufferConcurrentAddPreservesLiveBufSeqOrder20766(t *testing.T) {
	eb := NewEventBuffer(16)
	sub := eb.Subscribe(8)
	defer sub.Close()

	// Pause producer 1 right after ring append (before subscriber fan-out)
	// while launching producer 2. Without pubMu serialization across seq
	// assignment + fan-out, producer 2 delivers BufSeq=2 before producer 1
	// delivers BufSeq=1.
	inHook := make(chan struct{})
	release := make(chan struct{})
	eb.beforeFanoutHook = func(seq uint64) {
		if seq == 1 {
			close(inHook)
			<-release
		}
	}

	p1Done := make(chan struct{})
	go func() {
		defer close(p1Done)
		eb.Add(EventRecord{Type: "FIRST", SrcAddr: "10.0.0.1:1"})
	}()

	<-inHook

	p2Started := make(chan struct{})
	p2Done := make(chan struct{})
	go func() {
		close(p2Started)
		defer close(p2Done)
		eb.Add(EventRecord{Type: "SECOND", SrcAddr: "10.0.0.2:2"})
	}()

	<-p2Started
	// Give producer 2 a moment to contend on pubMu (if serialized, it waits).
	select {
	case rec := <-sub.C:
		t.Fatalf("producer 2 overtook paused producer 1: delivered BufSeq=%d Type=%s before seq 1", rec.BufSeq, rec.Type)
	case <-time.After(25 * time.Millisecond):
	}

	close(release)
	<-p1Done
	<-p2Done

	first := <-sub.C
	second := <-sub.C
	if first.BufSeq != 1 || second.BufSeq != 2 {
		t.Fatalf("live BufSeq order = [%d, %d], want [1, 2]", first.BufSeq, second.BufSeq)
	}
	if first.Overrun || second.Overrun || sub.Dropped() != 0 || eb.DroppedTotal() != 0 {
		t.Fatalf("unexpected drop/overrun: first.Overrun=%v second.Overrun=%v sub.Dropped=%d total=%d",
			first.Overrun, second.Overrun, sub.Dropped(), eb.DroppedTotal())
	}

	// Control: full-channel subscriber still accounts genuine overrun.
	eb.beforeFanoutHook = nil
	smallSub := eb.Subscribe(1)
	defer smallSub.Close()
	eb.Add(EventRecord{Type: "FILL"})
	eb.Add(EventRecord{Type: "DROPPED"})
	if smallSub.Dropped() != 1 {
		t.Fatalf("full-channel control dropped = %d, want 1", smallSub.Dropped())
	}
	got := <-smallSub.C
	if got.Type != "FILL" {
		t.Fatalf("first buffered record = %q, want FILL", got.Type)
	}
	eb.Add(EventRecord{Type: "AFTER_DROP"})
	after := <-smallSub.C
	if !after.Overrun {
		t.Fatalf("expected Overrun=true after genuine channel drop")
	}
}
