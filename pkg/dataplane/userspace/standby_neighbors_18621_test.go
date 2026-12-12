package userspace

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSyncStandbyNeighborsDedupReplayAndUnknownVerb18621(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	var sentMu sync.Mutex
	var sent []ControlRequest
	var failErr error
	var m *Manager
	m = &Manager{
		clusterHA:           true,
		procGen:             1,
		standbyNeighborsNow: func() time.Time { return now },
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			sentMu.Lock()
			sent = append(sent, req)
			err := failErr
			sentMu.Unlock()
			return err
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

	// Same content in different order within the 25s refresh window is deduped.
	now = now.Add(10 * time.Second)
	if err := m.SyncStandbyNeighbors([]int{1, 2}, []NeighborSnapshot{n1, n2}); err != nil {
		t.Fatalf("dedup SyncStandbyNeighbors: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("unchanged set within refresh window sent %d requests, want 1", len(sent))
	}

	// Finding 1: unchanged set past standbyNeighborsRefreshInterval (25s) MUST
	// re-send so Rust's 90s PEER_SYNCED TTL never starves on a quiet cluster.
	now = now.Add(standbyNeighborsRefreshInterval)
	if err := m.SyncStandbyNeighbors([]int{1, 2}, []NeighborSnapshot{n1, n2}); err != nil {
		t.Fatalf("refresh SyncStandbyNeighbors: %v", err)
	}
	if len(sent) != 2 {
		t.Fatalf("unchanged set past refresh interval sent %d requests, want 2", len(sent))
	}

	// Replay after helper apply_snapshot / restart sends cached set again while fresh.
	m.mu.Lock()
	m.procGen = 2
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 3 {
		t.Fatalf("replay sent total = %d, want 3", len(sent))
	}

	// Finding 2: stale cached entries (>= 90s since receipt) must NOT be
	// replayed across apply_snapshot and must be evicted from the cache.
	now = now.Add(standbyNeighborsMaxAge)
	m.mu.Lock()
	m.replayStandbyNeighborsLocked()
	stillValid := m.standbyNeighborsValid
	m.mu.Unlock()
	if len(sent) != 3 {
		t.Fatalf("stale replay sent %d requests, want 3", len(sent))
	}
	if stillValid {
		t.Fatal("stale replay must evict standbyNeighborsValid")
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
	if len(sent) != 4 {
		t.Fatalf("after first unknown verb, sent = %d, want 4", len(sent))
	}
	// Another update on the same helper procGen must be suppressed (sticky).
	if err := m.SyncStandbyNeighbors([]int{1}, []NeighborSnapshot{n1}); err != nil {
		t.Fatalf("sticky unknown verb must return nil, got %v", err)
	}
	if len(sent) != 4 {
		t.Fatalf("sticky unknown verb sent %d requests, want 4", len(sent))
	}
	// Upgrade helper (procGen advances) -> retries and succeeds.
	failErr = nil
	m.mu.Lock()
	m.procGen = 3
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 5 {
		t.Fatalf("after helper upgrade (procGen=3), sent = %d, want 5", len(sent))
	}

	// Finding 2: ClearStandbyNeighbors drops cache so replay sends nothing.
	m.ClearStandbyNeighbors()
	m.mu.Lock()
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 5 {
		t.Fatalf("after ClearStandbyNeighbors, sent = %d, want 5", len(sent))
	}
}

func TestSyncStandbyNeighborsReleasesMutexAcrossIPCAndDisconnectClear18621(t *testing.T) {
	t.Parallel()

	inHook := make(chan struct{})
	releaseHook := make(chan struct{})
	var m *Manager
	m = &Manager{
		clusterHA: true,
		procGen:   1,
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			// Finding 3: prove m.mu is NOT held during control-socket IPC.
			m.mu.Lock()
			m.mu.Unlock()
			close(inHook)
			<-releaseHook
			return nil
		},
	}

	n1 := NeighborSnapshot{
		Interface: "ge-0-0-1", Ifindex: 5, Family: "inet",
		IP: "10.0.61.102", MAC: "02:aa:bb:cc:dd:01", State: "reachable",
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- m.SyncStandbyNeighbors([]int{1}, []NeighborSnapshot{n1})
	}()

	select {
	case <-inHook:
	case <-time.After(2 * time.Second):
		t.Fatal("SyncStandbyNeighbors deadlocked or did not release m.mu before IPC")
	}

	// ClearStandbyNeighbors must complete immediately while IPC is in flight
	// and invalidate the cache sequence so the finishing RPC cannot re-arm Sent.
	m.ClearStandbyNeighbors()
	close(releaseHook)

	if err := <-errCh; err != nil {
		t.Fatalf("SyncStandbyNeighbors: %v", err)
	}
	m.mu.Lock()
	valid := m.standbyNeighborsValid
	sent := m.standbyNeighborsSent
	m.mu.Unlock()
	if valid || sent {
		t.Fatalf("after concurrent ClearStandbyNeighbors: valid=%v sent=%v, want false/false", valid, sent)
	}
}
