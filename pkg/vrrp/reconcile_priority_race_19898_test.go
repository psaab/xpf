package vrrp

import (
	"sync"
	"testing"
)

// #19898: Manager.UpdateInstances must read mutable scalar cfg fields (notably
// Priority, which asynchronous commitPendingResign writes under vi.mu without
// holding m.mu) through a vi.mu-synchronized snapshot so no-change comparison
// and in-place update logging are free of Go data races.

func TestUpdateInstancesConcurrentCommitPendingResignNoRace_19898(t *testing.T) {
	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const iface = "reth19898"
	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:         iface,
		GroupID:           101,
		Priority:          200,
		Preempt:           true,
		PreemptHoldTime:   5,
		AdvertiseInterval: 30,
		GARPCount:         3,
		VirtualAddresses:  []string{"10.98.0.1/24"},
	}, 1)
	vi.setState(StateBackup)

	const iters = 300
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)

	// Goroutine 1: run-loop side committing pending resignations under vi.mu.
	go func() {
		defer wg.Done()
		<-start
		for range iters {
			vi.beginResign()
			vi.applyPendingResign()
		}
	}()

	// Goroutine 2: manager side reconciling desired instances under m.mu.
	go func() {
		defer wg.Done()
		<-start
		for i := range iters {
			pri := 200
			if i%3 == 0 {
				pri = 150
			}
			if err := m.UpdateInstances([]*Instance{{
				Interface:         iface,
				GroupID:           101,
				Priority:          pri,
				Preempt:           true,
				PreemptHoldTime:   5,
				AdvertiseInterval: 30,
				GARPCount:         3,
				VirtualAddresses:  []string{"10.98.0.1/24"},
			}}); err != nil {
				t.Errorf("UpdateInstances(%d): %v", i, err)
				return
			}
		}
	}()

	// Goroutine 3: concurrent RGVRRPReady / UpdateRGPriority / SetGARPSuppression
	// callers under m.mu.RLock (covers vi.isReth() vs by-value vi.cfg copy).
	go func() {
		defer wg.Done()
		<-start
		for i := range iters {
			_, _ = m.RGVRRPReady(1, true)
			m.UpdateRGPriority(1, 180+(i%20))
			m.SetGARPSuppression(1, i%2 == 0)
		}
	}()

	close(start)
	wg.Wait()

	// Final reconcile converges cleanly to desired priority 200.
	if err := m.UpdateInstances([]*Instance{{
		Interface:         iface,
		GroupID:           101,
		Priority:          200,
		Preempt:           true,
		PreemptHoldTime:   5,
		AdvertiseInterval: 30,
		GARPCount:         3,
		VirtualAddresses:  []string{"10.98.0.1/24"},
	}}); err != nil {
		t.Fatalf("final UpdateInstances: %v", err)
	}
	if cfgPri, _, _ := vi.prioritySnapshot(); cfgPri != 200 {
		t.Fatalf("final configured priority = %d, want 200", cfgPri)
	}
}
