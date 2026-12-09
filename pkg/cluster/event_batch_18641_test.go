package cluster

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func newThreeRGClusterManager18641(t *testing.T) *Manager {
	t.Helper()
	m := NewManager(1, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID:        1,
		ControlInterface: "fab0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	// Drain any initial config events.
	for {
		select {
		case <-m.Events():
		default:
			goto drained
		}
	}
drained:
	return m
}

// TestPeerLossElectionCoalescesIntoSingleDrainBatch18641 verifies that a
// multi-RG peer-loss electSingleNode pass publishes RG0, RG1, and RG2 under
// eventEmitMu so a consumer already blocked on <-m.Events() drains all 3
// transitions in ONE DrainReadyEvents batch every time (no scheduler race).
func TestPeerLossElectionCoalescesIntoSingleDrainBatch18641(t *testing.T) {
	const iterations = 20
	for iter := 0; iter < iterations; iter++ {
		m := newThreeRGClusterManager18641(t)
		m.mu.Lock()
		m.peerEverSeen = true
		m.peerAlive = false
		for _, rg := range m.groups {
			m.setLocalRGStateLocked(rg, StateSecondary)
			rg.Weight = 255
		}
		m.mu.Unlock()

		// Consumer goroutine already parked on <-m.Events(), matching
		// Daemon.watchClusterEvents in production.
		gotCh := make(chan []ClusterEvent, 1)
		readyCh := make(chan struct{})
		go func() {
			close(readyCh)
			select {
			case ev := <-m.Events():
				gotCh <- m.DrainReadyEvents(ev)
			case <-time.After(eventWait19161):
			}
		}()
		<-readyCh

		m.mu.Lock()
		m.electSingleNode()
		m.mu.Unlock()

		select {
		case batch := <-gotCh:
			if len(batch) != 3 {
				t.Fatalf("iter %d: DrainReadyEvents len = %d (%+v), want 3 (all RGs in one burst)", iter, len(batch), batch)
			}
			for i, wantRG := range []int{0, 1, 2} {
				if batch[i].GroupID != wantRG || batch[i].NewState != StatePrimary {
					t.Fatalf("iter %d: batch[%d] = %+v, want GroupID=%d NewState=Primary", iter, i, batch[i], wantRG)
				}
			}
		case <-time.After(eventWait19161):
			t.Fatalf("iter %d: timed out waiting for peer-loss batch", iter)
		}
	}
}

// TestDrainReadyEventsSynchronizesUnderEventEmitMu18641 deterministically
// proves that DrainReadyEvents acquires and holds eventEmitMu across its drain
// loop (no scheduler dependence):
//   - while a producer holds eventEmitMu after pushing RG0, DrainReadyEvents
//     waits for RG1+RG2 to be pushed and returns all 3 in one batch;
//   - while DrainReadyEvents is draining, a concurrent emitter cannot interleave
//     (bounded drain, no batch tearing);
//   - a closed eventCh terminates DrainReadyEvents immediately without spinning.
func TestDrainReadyEventsSynchronizesUnderEventEmitMu18641(t *testing.T) {
	m := newThreeRGClusterManager18641(t)

	// Hold eventEmitMu as emitEventBatchLocked does mid-batch after sending RG0.
	m.eventEmitMu.Lock()
	ev0 := ClusterEvent{GroupID: 0, OldState: StateSecondary, NewState: StatePrimary}
	m.eventCh <- ev0

	first := recvEvent19161(t, m.Events(), "RG0 event")
	gotCh := make(chan []ClusterEvent, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		gotCh <- m.DrainReadyEvents(first)
	}()
	<-started

	// DrainReadyEvents must remain blocked on eventEmitMu until the rest of
	// the batch lands.
	select {
	case early := <-gotCh:
		m.eventEmitMu.Unlock()
		t.Fatalf("DrainReadyEvents returned %+v before eventEmitMu released (would split multi-RG batch)", early)
	case <-time.After(20 * time.Millisecond):
	}

	m.eventCh <- ClusterEvent{GroupID: 1, OldState: StateSecondary, NewState: StatePrimary}
	m.eventCh <- ClusterEvent{GroupID: 2, OldState: StateSecondary, NewState: StatePrimary}
	m.eventEmitMu.Unlock()

	select {
	case batch := <-gotCh:
		if len(batch) != 3 || batch[0].GroupID != 0 || batch[1].GroupID != 1 || batch[2].GroupID != 2 {
			t.Fatalf("DrainReadyEvents = %+v, want [RG0, RG1, RG2]", batch)
		}
	case <-time.After(eventWait19161):
		t.Fatal("timed out waiting for DrainReadyEvents after eventEmitMu unlock")
	}

	// Verify closed eventCh exits immediately instead of spinning.
	closedMgr := NewManager(1, 1)
	closedCh := make(chan ClusterEvent, 2)
	closedCh <- ClusterEvent{GroupID: 2, OldState: StateSecondary, NewState: StatePrimary}
	close(closedCh)
	closedMgr.eventCh = closedCh

	closedBatch := closedMgr.DrainReadyEvents(ClusterEvent{GroupID: 1, OldState: StateSecondary, NewState: StatePrimary})
	if len(closedBatch) != 2 || closedBatch[0].GroupID != 1 || closedBatch[1].GroupID != 2 {
		t.Fatalf("DrainReadyEvents on closed eventCh = %+v, want [RG1, RG2]", closedBatch)
	}
}

// TestRunElectionMultiRGBatchAndDualActiveWin18641 verifies runElection()
// buffers and emits simultaneous multi-RG promotions and mixed promotion +
// DualActiveWin reaffirms in one deterministic DrainReadyEvents batch.
func TestRunElectionMultiRGBatchAndDualActiveWin18641(t *testing.T) {
	t.Run("simultaneous_promotions", func(t *testing.T) {
		m := newThreeRGClusterManager18641(t)
		m.mu.Lock()
		m.peerAlive = true
		m.peerEverSeen = true
		m.peerGroups = map[int]PeerGroupState{
			0: {GroupID: 0, Priority: 50, Weight: 255, State: StateSecondary},
			1: {GroupID: 1, Priority: 50, Weight: 255, State: StateSecondary},
			2: {GroupID: 2, Priority: 50, Weight: 255, State: StateSecondary},
		}
		for _, rg := range m.groups {
			m.setLocalRGStateLocked(rg, StateSecondary)
			rg.Weight = 255
			rg.Ready = true
			rg.ReadySince = time.Now().Add(-time.Hour)
		}
		m.runElection()
		m.mu.Unlock()

		first := recvEvent19161(t, m.Events(), "runElection multi-RG promotion")
		batch := m.DrainReadyEvents(first)
		if len(batch) != 3 {
			t.Fatalf("runElection promotion batch len = %d (%+v), want 3", len(batch), batch)
		}
		for i, wantRG := range []int{0, 1, 2} {
			if batch[i].GroupID != wantRG || batch[i].NewState != StatePrimary || batch[i].DualActiveWin {
				t.Fatalf("batch[%d] = %+v, want GroupID=%d Primary (non-DualActiveWin)", i, batch[i], wantRG)
			}
		}
	})

	t.Run("mixed_dual_active_win_and_promotions", func(t *testing.T) {
		m := newThreeRGClusterManager18641(t)
		m.mu.Lock()
		m.peerAlive = true
		m.peerEverSeen = true
		// RG0 is dual-active (local wins with higher priority 200 vs 50);
		// RG1 and RG2 promote from secondary to primary in the same pass.
		m.groups[0].LocalPriority = 200
		m.setLocalRGStateLocked(m.groups[0], StatePrimary)
		m.groups[0].Weight = 255
		m.groups[0].Ready = true
		m.groups[0].ReadySince = time.Now().Add(-time.Hour)
		for _, id := range []int{1, 2} {
			m.setLocalRGStateLocked(m.groups[id], StateSecondary)
			m.groups[id].Weight = 255
			m.groups[id].Ready = true
			m.groups[id].ReadySince = time.Now().Add(-time.Hour)
		}
		m.peerGroups = map[int]PeerGroupState{
			0: {GroupID: 0, Priority: 50, Weight: 255, State: StatePrimary},
			1: {GroupID: 1, Priority: 50, Weight: 255, State: StateSecondary},
			2: {GroupID: 2, Priority: 50, Weight: 255, State: StateSecondary},
		}
		m.runElection()
		m.mu.Unlock()

		first := recvEvent19161(t, m.Events(), "runElection mixed dual-active + promotions")
		batch := m.DrainReadyEvents(first)
		if len(batch) != 3 {
			t.Fatalf("runElection mixed batch len = %d (%+v), want 3", len(batch), batch)
		}
		if batch[0].GroupID != 0 || !batch[0].DualActiveWin {
			t.Fatalf("batch[0] = %+v, want RG0 DualActiveWin=true", batch[0])
		}
		for i, wantRG := range []int{1, 2} {
			if batch[i+1].GroupID != wantRG || batch[i+1].NewState != StatePrimary || batch[i+1].DualActiveWin {
				t.Fatalf("batch[%d] = %+v, want GroupID=%d Primary", i+1, batch[i+1], wantRG)
			}
		}
	})
}

// TestDrainReadyEventsSingleEventReturnsImmediately18641 verifies single-RG
// transitions return the single event without waiting for additional events.
func TestDrainReadyEventsSingleEventReturnsImmediately18641(t *testing.T) {
	m := newThreeRGClusterManager18641(t)
	m.mu.Lock()
	m.sendEvent(1, StateSecondary, StatePrimary, "planned single-RG move")
	m.mu.Unlock()

	ev := recvEvent19161(t, m.Events(), "single-RG promotion event")
	batch := m.DrainReadyEvents(ev)
	if len(batch) != 1 || batch[0].GroupID != 1 {
		t.Fatalf("batch = %+v, want single event for RG1", batch)
	}
}

// TestEmitEventBatchDropCallbacksRunOutsideEventEmitMu18641 verifies that a
// saturated eventCh triggers onEventDrop and onDualActiveWinDrop without
// blocking inside eventEmitMu (and DrainReadyEvents remains non-blocking).
func TestEmitEventBatchDropCallbacksRunOutsideEventEmitMu18641(t *testing.T) {
	m := newThreeRGClusterManager18641(t)
	m.eventCh = make(chan ClusterEvent, 1)

	var drops atomic.Int32
	var dualDrops atomic.Int32
	m.SetOnEventDrop(func() {
		drops.Add(1)
		// Prove eventEmitMu is NOT held while callbacks run.
		_ = m.DrainReadyEvents(ClusterEvent{GroupID: 99})
	})
	m.SetOnDualActiveWinDrop(func(rgID int) {
		if rgID == 2 {
			dualDrops.Add(1)
		}
	})

	m.mu.Lock()
	m.emitEventBatchLocked([]pendingClusterEvent{
		{ev: ClusterEvent{GroupID: 0, OldState: StateSecondary, NewState: StatePrimary}, reason: "ok"},
		{ev: ClusterEvent{GroupID: 1, OldState: StateSecondary, NewState: StatePrimary}, reason: "drop"},
		{ev: ClusterEvent{GroupID: 2, OldState: StatePrimary, NewState: StatePrimary, DualActiveWin: true}},
	})
	m.mu.Unlock()

	if drops.Load() != 2 {
		t.Fatalf("onEventDrop count = %d, want 2", drops.Load())
	}
	if dualDrops.Load() != 1 {
		t.Fatalf("onDualActiveWinDrop(2) count = %d, want 1", dualDrops.Load())
	}
}
