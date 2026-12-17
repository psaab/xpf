package eventengine

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestQueueDepthNeverNegativeDuringWorkerHandoff20855(t *testing.T) {
	// 1. Live worker handoff: pause producer immediately after sending to
	// e.actions, wait until actionWorker has received the action, and verify
	// neither the internal counter nor synchronized Stats() is ever negative.
	releaseProducer := make(chan struct{})
	producerPaused := make(chan struct{}, 1)

	e := New(nil, nil)
	e.afterRefillSendFn = func() {
		select {
		case producerPaused <- struct{}{}:
		default:
		}
		<-releaseProducer
	}
	e.startWorker()
	defer e.Close()

	done := make(chan bool, 1)
	go func() {
		done <- e.enqueue(plannedAction{policyName: "p1", event: "TEST"})
	}()

	select {
	case <-producerPaused:
	case <-time.After(2 * time.Second):
		t.Fatal("producer did not reach afterRefillSendFn")
	}

	// Wait until actionWorker has received the directly handed-off action
	// (decrementing queueDepth) while the producer is still paused inside
	// afterRefillSendFn.
	deadline := time.Now().Add(2 * time.Second)
	for e.counters.rejected.Load()+e.counters.droppedStale.Load() == 0 {
		if time.Now().After(deadline) {
			close(releaseProducer)
			t.Fatal("actionWorker did not receive action")
		}
		time.Sleep(time.Millisecond)
	}

	if raw := e.counters.queueDepth.Load(); raw < 0 {
		close(releaseProducer)
		t.Fatalf("queueDepth atomic went negative during handoff: %d", raw)
	}

	// Sample Stats from a separate goroutine while enqueueMu is held inside
	// afterRefillSendFn so it synchronizes behind enqueueMu without
	// self-deadlocking the test goroutine.
	statsCh := make(chan Stats, 1)
	go func() {
		statsCh <- e.Stats()
	}()
	close(releaseProducer)

	select {
	case st := <-statsCh:
		if st.QueueDepth < 0 {
			t.Fatalf("Stats().QueueDepth = %d, want >= 0 during worker handoff", st.QueueDepth)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stats() timed out after producer resumed")
	}
	if !<-done {
		t.Fatal("enqueue unexpectedly failed")
	}

	// 2. Drain/refill coherence: Stats().QueueDepth must serialize behind
	// enqueueMu across supersede's drain/refill window rather than returning a
	// false mid-drain 0 when actions are temporarily drained into the local slice.
	t.Run("stats_serializes_across_drain_refill", func(t *testing.T) {
		eDrain := New(nil, nil)
		if !eDrain.enqueue(plannedAction{policyName: "p1", event: "E"}) {
			t.Fatal("enqueue p1 failed")
		}
		if !eDrain.enqueue(plannedAction{policyName: "p2", event: "E"}) {
			t.Fatal("enqueue p2 failed")
		}
		atDrain := make(chan struct{}, 1)
		releaseDrain := make(chan struct{})
		eDrain.afterDrainFn = func() {
			select {
			case atDrain <- struct{}{}:
			default:
			}
			<-releaseDrain
		}

		enqDone := make(chan bool, 1)
		go func() {
			enqDone <- eDrain.enqueue(plannedAction{policyName: "p3", event: "E"})
		}()

		select {
		case <-atDrain:
		case <-time.After(2 * time.Second):
			t.Fatal("producer did not reach afterDrainFn")
		}

		drainStatsCh := make(chan Stats, 1)
		go func() {
			drainStatsCh <- eDrain.Stats()
		}()

		select {
		case st := <-drainStatsCh:
			close(releaseDrain)
			t.Fatalf("Stats() returned mid-drain (QueueDepth=%d) without serializing on enqueueMu", st.QueueDepth)
		case <-time.After(20 * time.Millisecond):
		}

		close(releaseDrain)
		select {
		case st := <-drainStatsCh:
			if st.QueueDepth != 3 {
				t.Fatalf("Stats().QueueDepth after refill = %d, want 3", st.QueueDepth)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Stats() timed out after drain/refill resumed")
		}
		if !<-enqDone {
			t.Fatal("enqueue p3 failed")
		}
	})

	// 3. Paused-worker control: items queued with no worker started retain positive depth.
	e2 := New(nil, nil)
	if !e2.enqueue(plannedAction{policyName: "a", event: "E"}) {
		t.Fatal("enqueue a failed")
	}
	if !e2.enqueue(plannedAction{policyName: "b", event: "E"}) {
		t.Fatal("enqueue b failed")
	}
	if got := e2.Stats().QueueDepth; got != 2 {
		t.Fatalf("paused-worker QueueDepth = %d, want 2", got)
	}
}

func TestPolicyByNameLockedConstantIndexedResolution20925(t *testing.T) {
	var compares atomic.Int64
	origHook := policyByNameCompareHook
	policyByNameCompareHook = func() {
		compares.Add(1)
	}
	t.Cleanup(func() { policyByNameCompareHook = origHook })

	e := New(nil, nil)
	const n = 64
	policies := make([]*config.EventPolicy, 0, n)
	for i := 0; i < n; i++ {
		policies = append(policies, &config.EventPolicy{
			Name:   fmt.Sprintf("pol-%03d", i),
			Events: []string{"PING_TEST_FAILED"},
		})
	}
	e.Apply(policies)

	e.mu.Lock()
	for _, target := range []string{"pol-000", "pol-031", "pol-063"} {
		compares.Store(0)
		pol := e.policyByNameLocked(target)
		if pol == nil || pol.Name != target {
			e.mu.Unlock()
			t.Fatalf("policyByNameLocked(%q) = %v, want match", target, pol)
		}
		if got := compares.Load(); got != 1 {
			e.mu.Unlock()
			t.Fatalf("policyByNameLocked(%q) performed %d comparisons, want 1 (O(1) indexed)", target, got)
		}
	}
	// Missing name performs zero slice comparisons.
	compares.Store(0)
	if pol := e.policyByNameLocked("does-not-exist"); pol != nil {
		e.mu.Unlock()
		t.Fatalf("missing policy returned %v, want nil", pol)
	}
	if got := compares.Load(); got != 0 {
		e.mu.Unlock()
		t.Fatalf("missing policy performed %d comparisons, want 0", got)
	}
	e.mu.Unlock()

	// Reorder and remove pol-000: policyOrder must reflect the new generation.
	reordered := make([]*config.EventPolicy, 0, n-1)
	for i := n - 1; i >= 1; i-- {
		reordered = append(reordered, policies[i])
	}
	e.Apply(reordered)

	e.mu.Lock()
	defer e.mu.Unlock()
	if pol := e.policyByNameLocked("pol-000"); pol != nil {
		t.Fatalf("removed policy pol-000 still resolved: %v", pol)
	}
	compares.Store(0)
	if pol := e.policyByNameLocked("pol-001"); pol == nil || pol.Name != "pol-001" {
		t.Fatalf("reordered tail policy pol-001 = %v, want match", pol)
	}
	if got := compares.Load(); got != 1 {
		t.Fatalf("reordered policy pol-001 performed %d comparisons, want 1", got)
	}
}
