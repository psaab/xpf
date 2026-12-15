package logging

import (
	"context"
	"testing"
	"time"
)

// TestSessionAggregatorRejectsAddAfterFinalFlush19943 verifies that once Run
// performs its terminal drain on cancellation, late SESSION_CLOSE events are
// rejected and counted rather than silently written into an aggregator that
// will never flush again, and that the mutex is not held across logging I/O.
func TestSessionAggregatorRejectsAddAfterFinalFlush19943(t *testing.T) {
	sa := NewSessionAggregator(time.Hour, 10)
	logStarted := make(chan struct{})
	releaseLog := make(chan struct{})
	sa.SetLogFunc(func(_ int, _ string) {
		select {
		case <-logStarted:
		default:
			close(logStarted)
		}
		<-releaseLog
	})

	if !sa.TryAdd(EventRecord{
		Type:         "SESSION_CLOSE",
		SrcAddr:      "10.0.1.1:1000",
		DstAddr:      "10.0.2.1:80",
		SessionBytes: 512,
	}) {
		t.Fatal("active aggregator rejected SESSION_CLOSE")
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		sa.Run(ctx)
	}()

	cancel()
	select {
	case <-logStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("final flush did not invoke logFn")
	}

	// While logFn is blocked in I/O, TryAdd must NOT block (mu is released
	// before logging I/O) and must reject + count because closed was latched
	// atomically with the terminal drain.
	addDone := make(chan bool, 1)
	go func() {
		addDone <- sa.TryAdd(EventRecord{
			Type:         "SESSION_CLOSE",
			SrcAddr:      "10.0.9.9:2000",
			DstAddr:      "10.0.9.10:443",
			SessionBytes: 1024,
		})
	}()
	select {
	case ok := <-addDone:
		if ok {
			t.Fatal("TryAdd accepted SESSION_CLOSE during/after terminal drain")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TryAdd blocked while logFn was in I/O (lock held across I/O)")
	}

	close(releaseLog)
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after logFn unblocked")
	}

	if !sa.IsClosed() {
		t.Fatal("IsClosed() = false after Run returned")
	}
	// Non-SESSION_CLOSE after close does not bump RejectedAfterClose.
	if sa.TryAdd(EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.1.1:1"}) {
		t.Fatal("TryAdd accepted SESSION_OPEN after close")
	}
	if got := sa.RejectedAfterClose(); got != 1 {
		t.Fatalf("RejectedAfterClose() = %d, want 1", got)
	}
	// Another late SESSION_CLOSE via HandleEvent is also rejected and counted.
	sa.HandleEvent(EventRecord{
		Type:         "SESSION_CLOSE",
		SrcAddr:      "10.0.8.8:3000",
		DstAddr:      "10.0.8.9:443",
		SessionBytes: 2048,
	}, nil)
	if got := sa.RejectedAfterClose(); got != 2 {
		t.Fatalf("RejectedAfterClose() = %d, want 2", got)
	}
	topSrc, topDst := sa.Flush()
	if len(topSrc) != 0 || len(topDst) != 0 {
		t.Fatalf("retired aggregator retained unflushed state: src=%+v dst=%+v", topSrc, topDst)
	}
}
