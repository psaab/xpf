package daemon

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

func testCloseRec19943(srcIP string, bytes uint64) logging.EventRecord {
	return logging.EventRecord{
		Type:         "SESSION_CLOSE",
		SrcAddr:      srcIP + ":1234",
		DstAddr:      "10.0.2.9:80",
		SessionBytes: bytes,
	}
}

func waitForMsg19943(t *testing.T, mu *sync.Mutex, msgs *[]string, substr string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		mu.Lock()
		for _, m := range *msgs {
			if strings.Contains(m, substr) {
				mu.Unlock()
				return
			}
		}
		mu.Unlock()
		select {
		case <-deadline:
			mu.Lock()
			got := append([]string(nil), (*msgs)...)
			mu.Unlock()
			t.Fatalf("timed out waiting for aggregate report containing %q; got %v", substr, got)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// TestAggregatorRetirePausedCallbackDisable19943 pauses a callback between
// pointer load and TryAdd while applyAggregator disables reporting, verifying
// the paused SESSION_CLOSE lands in the retiring final flush window and late
// direct adds after final drain are explicitly rejected and counted.
func TestAggregatorRetirePausedCallbackDisable19943(t *testing.T) {
	er := logging.NewEventReader(nil, nil)
	d := &Daemon{}

	enabled := &config.Config{}
	enabled.Security.Log.Report = true
	disabled := &config.Config{}

	d.applyAggregator(er, enabled)
	agg := d.aggregatorPtr.Load()
	if agg == nil {
		t.Fatal("expected live aggregator")
	}

	var mu sync.Mutex
	var msgs []string
	agg.SetLogFunc(func(_ int, msg string) {
		mu.Lock()
		msgs = append(msgs, msg)
		mu.Unlock()
	})

	paused := make(chan struct{})
	release := make(chan struct{})
	var hookOnce sync.Once
	d.aggBeforeAddHook = func() {
		hookOnce.Do(func() {
			close(paused)
			<-release
		})
	}

	cbDone := make(chan struct{})
	go func() {
		defer close(cbDone)
		d.aggregationCallback(testCloseRec19943("10.10.10.1", 4096), nil)
	}()

	select {
	case <-paused:
	case <-time.After(2 * time.Second):
		t.Fatal("callback did not reach pause hook")
	}

	retireDone := make(chan struct{})
	go func() {
		defer close(retireDone)
		d.applyAggregator(er, disabled)
	}()

	// While the callback is paused inside the admission fence, retirement must
	// not have completed the final flush yet.
	select {
	case <-retireDone:
		t.Fatal("applyAggregator retired before in-flight callback finished admission")
	case <-time.After(30 * time.Millisecond):
	}

	close(release)
	<-cbDone
	<-retireDone

	waitForMsg19943(t, &mu, &msgs, "10.10.10.1")

	// Wait until Run has exited (aggWg covers retired generations too).
	d.aggWg.Wait()
	if !agg.IsClosed() {
		t.Fatal("retired aggregator is not marked closed after Run exited")
	}
	if agg.TryAdd(testCloseRec19943("10.10.10.2", 1024)) {
		t.Fatal("retired aggregator accepted late SESSION_CLOSE after final drain")
	}
	if got := agg.RejectedAfterClose(); got != 1 {
		t.Fatalf("RejectedAfterClose() = %d, want 1", got)
	}
	if topSrc, topDst := agg.Flush(); len(topSrc) != 0 || len(topDst) != 0 {
		t.Fatalf("retired aggregator retained unflushed state: src=%+v dst=%+v", topSrc, topDst)
	}
}

// TestAggregatorRetirePausedCallbackReplaceAndUnchanged19943 covers replacement
// with an in-flight paused callback and confirms unchanged reconfiguration
// retains the live aggregator and its pending window.
func TestAggregatorRetirePausedCallbackReplaceAndUnchanged19943(t *testing.T) {
	er := logging.NewEventReader(nil, nil)
	d := &Daemon{}
	t.Cleanup(func() { d.stopAggregator() })

	enabled := &config.Config{}
	enabled.Security.Log.Report = true

	d.applyAggregator(er, enabled)
	agg1 := d.aggregatorPtr.Load()
	if agg1 == nil {
		t.Fatal("expected live generation 1 aggregator")
	}

	// Unchanged reconfiguration keeps generation 1 and its pending window.
	d.aggregationCallback(testCloseRec19943("10.20.0.1", 1000), nil)
	d.applyAggregator(er, enabled)
	if d.aggregatorPtr.Load() != agg1 {
		t.Fatal("unchanged re-apply replaced live aggregator")
	}

	var mu1 sync.Mutex
	var msgs1 []string
	agg1.SetLogFunc(func(_ int, msg string) {
		mu1.Lock()
		msgs1 = append(msgs1, msg)
		mu1.Unlock()
	})

	paused := make(chan struct{})
	release := make(chan struct{})
	var hookOnce sync.Once
	d.aggBeforeAddHook = func() {
		hookOnce.Do(func() {
			close(paused)
			<-release
		})
	}

	cbDone := make(chan struct{})
	go func() {
		defer close(cbDone)
		d.aggregationCallback(testCloseRec19943("10.20.0.2", 2000), nil)
	}()
	<-paused

	// Force a genuine signature mismatch so applyAggregator replaces agg1 with agg2.
	d.aggReconMu.Lock()
	d.aggSig.topN = aggregatorTopN + 1
	d.aggReconMu.Unlock()

	replaceDone := make(chan struct{})
	go func() {
		defer close(replaceDone)
		d.applyAggregator(er, enabled)
	}()

	// While replacement is in progress and cb1 is paused on agg1, dispatch a
	// concurrent SESSION_CLOSE (cb2). Because hot-swap publishes agg2 BEFORE
	// fencing and never stores nil, cb2 must land in agg2 with zero silent drops.
	deadline := time.Now().Add(2 * time.Second)
	for d.aggregatorPtr.Load() == agg1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	agg2 := d.aggregatorPtr.Load()
	if agg2 == nil || agg2 == agg1 {
		t.Fatalf("hot-swap failed to publish agg2 before barrier: agg1=%p agg2=%p", agg1, agg2)
	}

	cb2Done := make(chan struct{})
	go func() {
		defer close(cb2Done)
		d.aggregationCallback(testCloseRec19943("10.20.0.4", 4000), nil)
	}()

	select {
	case <-replaceDone:
		t.Fatal("replacement retired agg1 before paused callback completed")
	case <-time.After(30 * time.Millisecond):
	}

	close(release)
	<-cbDone
	<-replaceDone
	<-cb2Done
	d.aggBeforeAddHook = nil

	if d.aggregatorPtr.Load() != agg2 {
		t.Fatalf("published aggregator changed unexpectedly: got %p want %p", d.aggregatorPtr.Load(), agg2)
	}
	waitForMsg19943(t, &mu1, &msgs1, "10.20.0.1")
	waitForMsg19943(t, &mu1, &msgs1, "10.20.0.2")

	// Wait for agg1's Run goroutine to latch closed and verify late TryAdd
	// on agg1 is rejected and counted.
	closeDeadline := time.Now().Add(2 * time.Second)
	for !agg1.IsClosed() && time.Now().Before(closeDeadline) {
		time.Sleep(time.Millisecond)
	}
	if !agg1.IsClosed() {
		t.Fatal("agg1 did not close after hot-swap cancellation")
	}
	if agg1.TryAdd(testCloseRec19943("10.20.0.99", 999)) {
		t.Fatal("retired agg1 accepted late SESSION_CLOSE after close")
	}
	if got := agg1.RejectedAfterClose(); got != 1 {
		t.Fatalf("agg1.RejectedAfterClose() = %d, want 1", got)
	}

	// Subsequent event plus the concurrent hot-swap event (10.20.0.4) must
	// both be present in agg2 (zero silent drops).
	d.aggregationCallback(testCloseRec19943("10.20.0.3", 3000), nil)
	top2, _ := agg2.Flush()
	if len(top2) != 2 || top2[0].IP != "10.20.0.4" || top2[1].IP != "10.20.0.3" {
		t.Fatalf("generation 2 flush = %+v, want [10.20.0.4, 10.20.0.3]", top2)
	}
}

// TestAggregatorBoundedShutdownPausedCallbackAndStalledSink19943 verifies both:
//  1. A paused callback during stopAggregatorWithBudget lands in the final flush.
//  2. A stalled logging sink still honors the bounded shutdown timeout without
//     holding any mutex across logging I/O.
func TestAggregatorBoundedShutdownPausedCallbackAndStalledSink19943(t *testing.T) {
	t.Run("paused callback lands in shutdown final flush", func(t *testing.T) {
		er := logging.NewEventReader(nil, nil)
		d := &Daemon{}
		enabled := &config.Config{}
		enabled.Security.Log.Report = true
		d.applyAggregator(er, enabled)
		agg := d.aggregatorPtr.Load()

		var mu sync.Mutex
		var msgs []string
		agg.SetLogFunc(func(_ int, msg string) {
			mu.Lock()
			msgs = append(msgs, msg)
			mu.Unlock()
		})

		paused := make(chan struct{})
		release := make(chan struct{})
		d.aggBeforeAddHook = func() {
			close(paused)
			<-release
		}

		cbDone := make(chan struct{})
		go func() {
			defer close(cbDone)
			d.aggregationCallback(testCloseRec19943("10.30.0.1", 8192), nil)
		}()
		<-paused

		stopRes := make(chan bool, 1)
		go func() {
			stopRes <- d.stopAggregatorWithBudget(2 * time.Second)
		}()

		select {
		case <-stopRes:
			t.Fatal("stopAggregatorWithBudget finished before paused callback released")
		case <-time.After(30 * time.Millisecond):
		}

		close(release)
		<-cbDone
		if ok := <-stopRes; !ok {
			t.Fatal("stopAggregatorWithBudget timed out unexpectedly")
		}
		waitForMsg19943(t, &mu, &msgs, "10.30.0.1")
		if !agg.IsClosed() {
			t.Fatal("aggregator not closed after shutdown")
		}
	})

	t.Run("bounded shutdown with stalled sink holds no lock across IO", func(t *testing.T) {
		er := logging.NewEventReader(nil, nil)
		d := &Daemon{}
		enabled := &config.Config{}
		enabled.Security.Log.Report = true
		d.applyAggregator(er, enabled)
		agg := d.aggregatorPtr.Load()

		inIO := make(chan struct{})
		unblockIO := make(chan struct{})
		t.Cleanup(func() {
			close(unblockIO)
			d.aggWg.Wait()
		})
		agg.SetLogFunc(func(_ int, _ string) {
			select {
			case <-inIO:
			default:
				close(inIO)
			}
			<-unblockIO
		})

		d.aggregationCallback(testCloseRec19943("10.40.0.1", 4096), nil)

		start := time.Now()
		ok := d.stopAggregatorWithBudget(120 * time.Millisecond)
		elapsed := time.Since(start)
		if ok {
			t.Fatal("stopAggregatorWithBudget returned true despite stalled sink")
		}
		if elapsed > time.Second {
			t.Fatalf("bounded shutdown took %v, exceeded bound", elapsed)
		}
		<-inIO
		// While logFn is blocked in I/O, late TryAdd must return immediately
		// (proving no mutex is held across I/O) and reject + count the event.
		done := make(chan bool, 1)
		go func() {
			done <- agg.TryAdd(testCloseRec19943("10.40.0.2", 512))
		}()
		select {
		case accepted := <-done:
			if accepted {
				t.Fatal("late TryAdd accepted during stalled final flush I/O")
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("TryAdd blocked during stalled final flush I/O")
		}
		if got := agg.RejectedAfterClose(); got != 1 {
			t.Fatalf("RejectedAfterClose() = %d, want 1", got)
		}
	})
}
