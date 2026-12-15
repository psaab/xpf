package userspace

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestPBAMultipartImportExpiryRetainsPendingAndReplaysFresh19846(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu           sync.Mutex
		failFirstEnd = true
		reqs         []ControlRequest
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
				reject := false
				if req.Type == "pba_sync_import" && req.PBASyncSnapshotEnd && !req.PBASyncSnapshotBegin && failFirstEnd {
					failFirstEnd = false
					reject = true
				}
				mu.Unlock()
				if reject {
					_ = json.NewEncoder(conn).Encode(ControlResponse{
						OK:    false,
						Error: "pba sync import snapshot transaction expired",
					})
					return
				}
				_ = json.NewEncoder(conn).Encode(ControlResponse{
					OK:              true,
					PBASyncImported: uint64(len(req.PBASyncImport)),
				})
			}()
		}
	}()

	m := New()
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.publishedSnapshot = 1

	// Build 2050 records -> 2 chunks (2048 + 2).
	records := make([]PBABlockSyncWire, pbaSyncImportBatchSize+2)
	for i := range records {
		records[i] = PBABlockSyncWire{
			PoolName:     "pba-pool",
			SubscriberIP: fmt.Sprintf("100.64.%d.%d", i/256, i%256),
			ExternalIP:   "198.51.100.1",
			PortLow:      uint16(1024 + i),
			PortHigh:     uint16(1024 + i),
			Generation:   uint64(i + 1),
			State:        pbaWireStateActive,
		}
	}

	if _, err := m.PBAImportSyncLeases(records); err == nil {
		t.Fatal("expected error when final multipart chunk expires")
	}
	m.mu.Lock()
	pendingAfterErr := m.pbaSyncPending
	m.mu.Unlock()
	if !pendingAfterErr {
		t.Fatal("expected pbaSyncPending=true after expired multipart final chunk")
	}

	// Subsequent replay must send a fresh full multipart sequence (begin=true..end=true)
	// and clear pbaSyncPending once it completes.
	m.mu.Lock()
	m.replayCachedPBALeasesLocked()
	pendingAfterReplay := m.pbaSyncPending
	m.mu.Unlock()
	if pendingAfterReplay {
		t.Fatal("expected pbaSyncPending=false after fresh replay succeeded")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 4 {
		t.Fatalf("expected 4 chunk RPCs (2 initial + 2 fresh replay), got %d", len(reqs))
	}
	if !reqs[2].PBASyncSnapshotBegin || reqs[2].PBASyncSnapshotEnd {
		t.Fatalf("replay chunk 1 flags = (begin=%v, end=%v), want (true, false)",
			reqs[2].PBASyncSnapshotBegin, reqs[2].PBASyncSnapshotEnd)
	}
	if reqs[3].PBASyncSnapshotBegin || !reqs[3].PBASyncSnapshotEnd {
		t.Fatalf("replay chunk 2 flags = (begin=%v, end=%v), want (false, true)",
			reqs[3].PBASyncSnapshotBegin, reqs[3].PBASyncSnapshotEnd)
	}
}

func TestPBAFirstImportAgesQueueResidence19875(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu   sync.Mutex
		reqs []ControlRequest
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
				mu.Unlock()
				_ = json.NewEncoder(conn).Encode(ControlResponse{
					OK:              true,
					PBASyncImported: uint64(len(req.PBASyncImport)),
				})
			}()
		}
	}()

	t0 := time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC)
	now := t0
	m := New()
	m.nowFn = func() time.Time { return now }
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.publishedSnapshot = 1

	// Case 1: 2s hold-down queued for 3s -> first import MUST send authoritative empty full-set flush.
	now = t0.Add(3 * time.Second)
	if _, err := m.PBAImportSyncLeasesAt([]PBABlockSyncWire{{
		PoolName:            "pba-pool",
		SubscriberIP:        "100.64.0.1",
		ExternalIP:          "198.51.100.1",
		PortLow:             1024,
		PortHigh:            1087,
		Generation:          1,
		State:               pbaWireStateHoldDown,
		RemainingHoldDownNS: uint64((2 * time.Second).Nanoseconds()),
	}}, t0); err != nil {
		t.Fatalf("PBAImportSyncLeasesAt (2s held 3s) failed: %v", err)
	}

	mu.Lock()
	if len(reqs) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 RPC, got %d", len(reqs))
	}
	first := reqs[0]
	mu.Unlock()
	if len(first.PBASyncImport) != 0 || !first.PBASyncSnapshotBegin || !first.PBASyncSnapshotEnd {
		t.Fatalf("2s hold-down queued 3s = (len=%d, begin=%v, end=%v), want empty authoritative full-set (0, true, true)",
			len(first.PBASyncImport), first.PBASyncSnapshotBegin, first.PBASyncSnapshotEnd)
	}

	// Case 2: 5s hold-down queued for 3s -> first import MUST arrive with 2s remaining.
	t1 := t0.Add(10 * time.Second)
	now = t1.Add(3 * time.Second)
	if _, err := m.PBAImportSyncLeasesAt([]PBABlockSyncWire{{
		PoolName:            "pba-pool",
		SubscriberIP:        "100.64.0.2",
		ExternalIP:          "198.51.100.1",
		PortLow:             1088,
		PortHigh:            1151,
		Generation:          2,
		State:               pbaWireStateHoldDown,
		RemainingHoldDownNS: uint64((5 * time.Second).Nanoseconds()),
	}}, t1); err != nil {
		t.Fatalf("PBAImportSyncLeasesAt (5s held 3s) failed: %v", err)
	}

	mu.Lock()
	second := reqs[1]
	mu.Unlock()
	if len(second.PBASyncImport) != 1 {
		t.Fatalf("expected 1 surviving lease, got %d", len(second.PBASyncImport))
	}
	if got, want := second.PBASyncImport[0].RemainingHoldDownNS, uint64((2 * time.Second).Nanoseconds()); got != want {
		t.Fatalf("first import remaining hold-down = %d ns, want %d ns", got, want)
	}

	// Case 3: Replay 1s later (t1 + 4s) MUST arrive with 1s remaining (no double subtraction).
	now = t1.Add(4 * time.Second)
	m.mu.Lock()
	m.pbaSyncPending = true
	m.replayCachedPBALeasesLocked()
	m.mu.Unlock()

	mu.Lock()
	third := reqs[2]
	mu.Unlock()
	if len(third.PBASyncImport) != 1 {
		t.Fatalf("expected 1 surviving lease on replay at t1+4s, got %d", len(third.PBASyncImport))
	}
	if got, want := third.PBASyncImport[0].RemainingHoldDownNS, uint64((1 * time.Second).Nanoseconds()); got != want {
		t.Fatalf("replay remaining hold-down = %d ns, want %d ns (double-subtraction check)", got, want)
	}
}
