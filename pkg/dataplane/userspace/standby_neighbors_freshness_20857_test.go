package userspace

import (
	"sync"
	"testing"
	"time"
)

func TestStandbyNeighborReplayCarriesRemainingTTLAndFreshRefreshExtends20857(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	var sentMu sync.Mutex
	var sent []ControlRequest
	m := &Manager{
		clusterHA:           true,
		procGen:             1,
		standbyNeighborsNow: func() time.Time { return now },
		lastSnapshot: &ConfigSnapshot{
			Interfaces: []InterfaceSnapshot{
				{Name: "reth0.10", Ifindex: 10, RedundancyGroup: 1},
				{Name: "reth1.20", Ifindex: 20, RedundancyGroup: 2},
			},
		},
		controlRequestHook: func(req ControlRequest, _ *ProcessStatus) error {
			sentMu.Lock()
			sent = append(sent, req)
			sentMu.Unlock()
			return nil
		},
	}

	nRG1 := NeighborSnapshot{Interface: "reth0.10", Ifindex: 10, Family: "inet", IP: "10.1.0.10", MAC: "02:00:00:00:01:01", State: "reachable"}
	nRG2 := NeighborSnapshot{Interface: "reth1.20", Ifindex: 20, Family: "inet", IP: "10.2.0.20", MAC: "02:00:00:00:02:02", State: "reachable"}

	// 1. Fresh observation of RG1+RG2 at t=0 omits StandbyNeighborRGTTLMS (full 90s).
	if err := m.SyncStandbyNeighbors([]int{1, 2}, []NeighborSnapshot{nRG1, nRG2}); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if len(sent) != 1 || len(sent[0].StandbyNeighborRGTTLMS) != 0 {
		t.Fatalf("fresh sync must omit StandbyNeighborRGTTLMS, got %+v", sent[0].StandbyNeighborRGTTLMS)
	}

	// 2. Fresh observation of RG2 only at t=60s (RG1 stays anchored at t=0).
	now = now.Add(60 * time.Second)
	if err := m.SyncStandbyNeighbors([]int{2}, []NeighborSnapshot{nRG2}); err != nil {
		t.Fatalf("RG2 refresh: %v", err)
	}
	if len(sent) != 2 || len(sent[1].StandbyNeighborRGTTLMS) != 0 {
		t.Fatalf("fresh RG2 sync must omit StandbyNeighborRGTTLMS, got %+v", sent[1].StandbyNeighborRGTTLMS)
	}

	// 3. Replay at t=89s: RG1 has 1000ms remaining, RG2 has 61000ms remaining.
	now = now.Add(29 * time.Second)
	m.mu.Lock()
	m.procGen = 2
	m.replayStandbyNeighborsLocked()
	m.mu.Unlock()
	if len(sent) != 3 {
		t.Fatalf("replay sent = %d, want 3", len(sent))
	}
	rep := sent[2]
	if len(rep.StandbyNeighborRGIDs) != 2 || rep.StandbyNeighborRGIDs[0] != 1 || rep.StandbyNeighborRGIDs[1] != 2 {
		t.Fatalf("replay RGIDs = %v, want [1 2]", rep.StandbyNeighborRGIDs)
	}
	if len(rep.StandbyNeighborRGTTLMS) != 2 || rep.StandbyNeighborRGTTLMS[0] != 1000 || rep.StandbyNeighborRGTTLMS[1] != 61000 {
		t.Fatalf("replay RGTTLMS = %v, want [1000 61000] (#20857)", rep.StandbyNeighborRGTTLMS)
	}

	// 4. Genuinely new identical peer snapshot for RG1 arriving at t=89.5s (0.5s
	//    after the aged replay!) MUST NOT be deduplicated and MUST send a fresh
	//    sync (StandbyNeighborRGTTLMS == nil) to restore a full 90s period.
	now = now.Add(500 * time.Millisecond)
	if err := m.SyncStandbyNeighbors([]int{1}, []NeighborSnapshot{nRG1}); err != nil {
		t.Fatalf("fresh RG1 after aged replay: %v", err)
	}
	if len(sent) != 4 {
		t.Fatalf("fresh RG1 after aged replay was wrongly deduplicated (sent=%d, want 4)", len(sent))
	}
	if len(sent[3].StandbyNeighborRGTTLMS) != 0 {
		t.Fatalf("fresh RG1 sync must omit StandbyNeighborRGTTLMS, got %v", sent[3].StandbyNeighborRGTTLMS)
	}

	// 5. Sub-millisecond remaining validity (< 1ms) and >= 90s both evict without
	//    replaying as fresh.
	now = now.Add(89*time.Second + 999*time.Millisecond + 500*time.Microsecond)
	m.mu.Lock()
	m.procGen = 3
	m.replayStandbyNeighborsLocked()
	valid := m.standbyNeighborsValid
	m.mu.Unlock()
	if len(sent) != 4 {
		t.Fatalf("sub-ms expired cache must not replay (sent=%d, want 4)", len(sent))
	}
	if valid {
		t.Fatal("expired standby neighbor cache must be evicted")
	}
}
