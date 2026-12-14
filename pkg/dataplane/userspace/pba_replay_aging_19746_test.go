package userspace

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestPBAReplayAgesRemainingDurationsAndOmitsExpiredHoldDown19746(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu       sync.Mutex
		failNext bool
		reqs     []ControlRequest
	)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req ControlRequest
				if err := json.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				mu.Lock()
				reqs = append(reqs, req)
				shouldFail := failNext
				failNext = false
				mu.Unlock()
				if shouldFail {
					_ = json.NewEncoder(conn).Encode(ControlResponse{OK: false, Error: "injected replay failure"})
					return
				}
				_ = json.NewEncoder(conn).Encode(ControlResponse{
					OK:              true,
					PBASyncImported: uint64(len(req.PBASyncImport)),
				})
			}()
		}
	}()

	now := time.Date(2026, 12, 14, 22, 0, 0, 0, time.UTC)
	m := New()
	m.nowFn = func() time.Time { return now }
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.publishedSnapshot = 1

	initial := []PBABlockSyncWire{
		{
			PoolName:            "pba-pool",
			SubscriberIP:        "10.0.1.1",
			ExternalIP:          "198.51.100.1",
			PortLow:             1024,
			PortHigh:            1087,
			Generation:          10,
			State:               pbaWireStateHoldDown,
			RemainingHoldDownNS: uint64((5 * time.Second).Nanoseconds()),
		},
		{
			PoolName:          "pba-pool",
			SubscriberIP:      "10.0.1.2",
			ExternalIP:        "198.51.100.1",
			PortLow:           1088,
			PortHigh:          1151,
			Generation:        11,
			State:             pbaWireStateActive,
			RemainingActiveNS: uint64((10 * time.Second).Nanoseconds()),
		},
		{
			PoolName:          "pba-pool",
			SubscriberIP:      "10.0.1.3",
			ExternalIP:        "198.51.100.1",
			PortLow:           1152,
			PortHigh:          1215,
			Generation:        12,
			State:             pbaWireStateActive,
			RemainingActiveNS: uint64((4 * time.Second).Nanoseconds()),
		},
	}

	if _, err := m.PBAImportSyncLeases(initial); err != nil {
		t.Fatalf("initial PBAImportSyncLeases failed: %v", err)
	}

	// Case 1: Helper respawns 3s later (before the 5s hold-down deadline).
	// Replay must age remaining durations to 2s hold-down, 7s active, 1s active.
	now = now.Add(3 * time.Second)
	m.mu.Lock()
	m.pbaSyncPending = true
	m.replayCachedPBALeasesLocked()
	m.mu.Unlock()

	mu.Lock()
	if len(reqs) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 RPCs after first replay, got %d", len(reqs))
	}
	replay1 := reqs[1].PBASyncImport
	mu.Unlock()

	if len(replay1) != 3 {
		t.Fatalf("replay before deadline returned %d records, want 3", len(replay1))
	}
	if replay1[0].RemainingHoldDownNS != uint64((2 * time.Second).Nanoseconds()) {
		t.Fatalf("hold-down remaining after 3s = %d ns, want %d ns",
			replay1[0].RemainingHoldDownNS, uint64((2 * time.Second).Nanoseconds()))
	}
	if replay1[1].RemainingActiveNS != uint64((7 * time.Second).Nanoseconds()) {
		t.Fatalf("active[1] remaining after 3s = %d ns, want %d ns",
			replay1[1].RemainingActiveNS, uint64((7 * time.Second).Nanoseconds()))
	}
	if replay1[2].RemainingActiveNS != uint64((1 * time.Second).Nanoseconds()) {
		t.Fatalf("active[2] remaining after 3s = %d ns, want %d ns",
			replay1[2].RemainingActiveNS, uint64((1 * time.Second).Nanoseconds()))
	}

	// Case 2: Failed replay at +4s followed by succeeded replay at +6s (past the
	// 5s hold-down deadline and past active[2]'s 4s idle deadline). Must age
	// from original receipt time (no double subtraction, no resurrection).
	now = now.Add(1 * time.Second) // t+4s
	mu.Lock()
	failNext = true
	mu.Unlock()
	m.mu.Lock()
	m.pbaSyncPending = true
	m.replayCachedPBALeasesLocked()
	pendingAfterFail := m.pbaSyncPending
	m.mu.Unlock()
	if !pendingAfterFail {
		t.Fatal("expected pbaSyncPending=true after failed replay")
	}

	now = now.Add(2 * time.Second) // t+6s
	m.mu.Lock()
	m.replayCachedPBALeasesLocked()
	pendingAfterRetry := m.pbaSyncPending
	m.mu.Unlock()
	if pendingAfterRetry {
		t.Fatal("expected pbaSyncPending=false after retry succeeded")
	}

	mu.Lock()
	replay2 := reqs[len(reqs)-1].PBASyncImport
	mu.Unlock()
	if len(replay2) != 2 {
		t.Fatalf("replay at t+6s returned %d records, want 2 (expired hold-down omitted)", len(replay2))
	}
	if replay2[0].SubscriberIP != "10.0.1.2" || replay2[0].RemainingActiveNS != uint64((4*time.Second).Nanoseconds()) {
		t.Fatalf("active[1] at t+6s = (%s, %d ns), want (10.0.1.2, 4s)",
			replay2[0].SubscriberIP, replay2[0].RemainingActiveNS)
	}
	if replay2[1].SubscriberIP != "10.0.1.3" || replay2[1].RemainingActiveNS != 0 {
		t.Fatalf("active[2] at t+6s = (%s, %d ns), want (10.0.1.3, 0)",
			replay2[1].SubscriberIP, replay2[1].RemainingActiveNS)
	}

	// Case 3: Hold-down-only snapshot replayed after deadline emits an empty
	// full-set flush instead of resurrecting expired quarantine state.
	if _, err := m.PBAImportSyncLeases([]PBABlockSyncWire{{
		PoolName:            "pba-pool",
		SubscriberIP:        "10.0.2.1",
		ExternalIP:          "198.51.100.2",
		PortLow:             2048,
		PortHigh:            2111,
		Generation:          20,
		State:               pbaWireStateHoldDown,
		RemainingHoldDownNS: uint64((5 * time.Second).Nanoseconds()),
	}}); err != nil {
		t.Fatalf("hold-down-only PBAImportSyncLeases failed: %v", err)
	}
	now = now.Add(6 * time.Second)
	m.mu.Lock()
	m.pbaSyncPending = true
	m.replayCachedPBALeasesLocked()
	m.mu.Unlock()

	mu.Lock()
	last := reqs[len(reqs)-1]
	mu.Unlock()
	if len(last.PBASyncImport) != 0 || !last.PBASyncSnapshotBegin || !last.PBASyncSnapshotEnd {
		t.Fatalf("expected empty full-set flush after all hold-down leases expired, got len=%d begin=%v end=%v",
			len(last.PBASyncImport), last.PBASyncSnapshotBegin, last.PBASyncSnapshotEnd)
	}
}
