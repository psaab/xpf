package userspace

import (
	"errors"
	"testing"
)

func TestSyncStandbyNeighborsDedupReplayAndUnknownVerb18621(t *testing.T) {
	t.Parallel()

	var sent []ControlRequest
	var failErr error
	m := &Manager{
		clusterHA: true,
		procGen:   1,
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			sent = append(sent, req)
			return failErr
		},
	}

	n1 := NeighborSnapshot{
		Interface: "ge-0-0-1", Ifindex: 5, Family: "inet",
		IP: "10.0.61.102", MAC: "02:aa:bb:cc:dd:01", State: "reachable",
	}
	n2 := NeighborSnapshot{
		Interface: "ge-0-0-1", Ifindex: 5, Family: "inet6",
		IP: "2001:db8::102", MAC: "02:aa:bb:cc:dd:02", State: "reachable",
	}

	if err := m.SyncStandbyNeighbors([]int{2, 1, 1, 0, -1}, []NeighborSnapshot{n2, n1}); err != nil {
		t.Fatalf("first SyncStandbyNeighbors: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("sent = %d, want 1", len(sent))
	}
	if sent[0].Type != "sync_standby_neighbors" || !sent[0].SuppressStatus {
		t.Fatalf("req = %+v, want type=sync_standby_neighbors suppress_status=true", sent[0])
	}
	if len(sent[0].StandbyNeighborRGIDs) != 2 || sent[0].StandbyNeighborRGIDs[0] != 1 || sent[0].StandbyNeighborRGIDs[1] != 2 {
		t.Fatalf("StandbyNeighborRGIDs = %v, want [1 2]", sent[0].StandbyNeighborRGIDs)
	}
	if len(sent[0].StandbyNeighbors) != 2 {
		t.Fatalf("StandbyNeighbors len = %d, want 2", len(sent[0].StandbyNeighbors))
	}

	// Same content in different order is deduplicated.
	if err := m.SyncStandbyNeighbors([]int{1, 2}, []NeighborSnapshot{n1, n2}); err != nil {
		t.Fatalf("dedup SyncStandbyNeighbors: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("unchanged set sent %d requests, want 1", len(sent))
	}

	// Replay after helper apply_snapshot / restart sends cached set again.
	m.mu.Lock()
	m.procGen = 2
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 2 {
		t.Fatalf("replay sent total = %d, want 2", len(sent))
	}

	// Sticky ignore on pre-#18621 helper ("unknown request type"): returns nil
	// and does not re-send for the same procGen, then retries on new procGen.
	failErr = errors.New("unknown request type sync_standby_neighbors")
	n3 := NeighborSnapshot{
		Interface: "ge-0-0-1", Ifindex: 5, Family: "inet",
		IP: "10.0.61.103", MAC: "02:aa:bb:cc:dd:03", State: "reachable",
	}
	if err := m.SyncStandbyNeighbors([]int{1}, []NeighborSnapshot{n3}); err != nil {
		t.Fatalf("unknown verb must return nil, got %v", err)
	}
	if len(sent) != 3 {
		t.Fatalf("after first unknown verb, sent = %d, want 3", len(sent))
	}
	// Another update on the same helper procGen must be suppressed (sticky).
	if err := m.SyncStandbyNeighbors([]int{1}, []NeighborSnapshot{n1}); err != nil {
		t.Fatalf("sticky unknown verb must return nil, got %v", err)
	}
	if len(sent) != 3 {
		t.Fatalf("sticky unknown verb sent %d requests, want 3", len(sent))
	}
	// Upgrade helper (procGen advances) -> retries and succeeds.
	failErr = nil
	m.mu.Lock()
	m.procGen = 3
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 4 {
		t.Fatalf("after helper upgrade (procGen=3), sent = %d, want 4", len(sent))
	}

	// Transition to standalone clears cache so replay sends nothing.
	m.mu.Lock()
	m.clusterHA = false
	m.clearStandbyNeighborsCacheLocked()
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 4 {
		t.Fatalf("after standalone clear, sent = %d, want 4", len(sent))
	}
}
