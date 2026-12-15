package userspace

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestPBAEmptyImportFailureRetriedOnStatusTick19745(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu             sync.Mutex
		failNextEmpty  = true
		importedBlocks = map[string]PBABlockSyncWire{}
		reqs           []ControlRequest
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
				resp := ControlResponse{OK: true}
				if req.Type == "pba_sync_import" {
					if len(req.PBASyncImport) == 0 {
						if failNextEmpty {
							failNextEmpty = false
							resp = ControlResponse{OK: false, Error: "transient helper socket error"}
						} else {
							clear(importedBlocks)
							resp = ControlResponse{OK: true, PBASyncImported: 0}
						}
					} else {
						for _, rec := range req.PBASyncImport {
							importedBlocks[rec.PoolName+"/"+rec.SubscriberIP] = rec
						}
						resp = ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}
					}
				}
				mu.Unlock()
				_ = json.NewEncoder(conn).Encode(resp)
			}()
		}
	}()

	m := New()
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.publishedSnapshot = 1

	// Step 1: Install an active imported block on the standby helper.
	if _, err := m.PBAImportSyncLeases([]PBABlockSyncWire{{
		PoolName:          "pba-pool",
		SubscriberIP:      "10.0.1.10",
		ExternalIP:        "198.51.100.1",
		PortLow:           1024,
		PortHigh:          1087,
		State:             1,
		RemainingActiveNS: 300_000_000_000,
	}}); err != nil {
		t.Fatalf("initial nonempty PBAImportSyncLeases failed: %v", err)
	}

	// Step 2: Primary frees its last block; empty flush RPC fails once with the
	// helper still alive and holding the stale imported block.
	if _, err := m.PBAImportSyncLeases(nil); err == nil {
		t.Fatal("expected injected error on first empty PBAImportSyncLeases")
	}

	mu.Lock()
	staleBeforeRetry := len(importedBlocks)
	mu.Unlock()
	if staleBeforeRetry != 1 {
		t.Fatalf("expected stale imported block to remain after failed empty RPC, got %d", staleBeforeRetry)
	}

	m.mu.Lock()
	if !m.pbaSyncHasSnapshot || !m.pbaSyncPending {
		m.mu.Unlock()
		t.Fatalf("expected pbaSyncHasSnapshot=true and pbaSyncPending=true after failed empty import, got has=%v pending=%v",
			m.pbaSyncHasSnapshot, m.pbaSyncPending)
	}
	// Step 3: Next healthy status tick runs syncSnapshotLocked without peer
	// reconnect. It must retry the authoritative empty flush and clear pending
	// only after the helper acknowledges it.
	if err := m.syncSnapshotLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("syncSnapshotLocked retry failed: %v", err)
	}
	pendingAfterRetry := m.pbaSyncPending
	m.mu.Unlock()

	if pendingAfterRetry {
		t.Fatal("expected pbaSyncPending to clear after successful empty flush retry")
	}

	mu.Lock()
	remainingAfterRetry := len(importedBlocks)
	reqCountAfterRetry := len(reqs)
	lastReq := reqs[len(reqs)-1]
	mu.Unlock()
	if remainingAfterRetry != 0 {
		t.Fatalf("expected stale imported block to be flushed on retry, got %d remaining", remainingAfterRetry)
	}
	if reqCountAfterRetry != 3 {
		t.Fatalf("expected 3 pba_sync_import RPCs (initial, failed empty, retried empty), got %d", reqCountAfterRetry)
	}
	if !lastReq.PBASyncSnapshotBegin || !lastReq.PBASyncSnapshotEnd || len(lastReq.PBASyncImport) != 0 {
		t.Fatalf("retried empty flush wire flags = (%v, %v, len=%d), want (true, true, 0)",
			lastReq.PBASyncSnapshotBegin, lastReq.PBASyncSnapshotEnd, len(lastReq.PBASyncImport))
	}

	// Step 4: Subsequent status tick must not resend once acknowledged.
	m.mu.Lock()
	if err := m.syncSnapshotLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("second syncSnapshotLocked failed: %v", err)
	}
	m.mu.Unlock()

	mu.Lock()
	reqCountAfterNoop := len(reqs)
	mu.Unlock()
	if reqCountAfterNoop != reqCountAfterRetry {
		t.Fatalf("expected no duplicate flush after acknowledgment, got %d RPCs", reqCountAfterNoop)
	}

	// Step 5: Fresh manager with no cached snapshot must not send a spurious
	// empty flush when replayCachedPBALeasesLocked is invoked.
	fresh := New()
	fresh.cfg.ControlSocket = sockPath
	fresh.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	fresh.pbaSyncPending = true
	fresh.mu.Lock()
	fresh.replayCachedPBALeasesLocked()
	freshPending := fresh.pbaSyncPending
	fresh.mu.Unlock()
	if freshPending {
		t.Fatal("expected fresh manager without snapshot to clear pbaSyncPending")
	}
	mu.Lock()
	reqCountAfterFresh := len(reqs)
	mu.Unlock()
	if reqCountAfterFresh != reqCountAfterNoop {
		t.Fatalf("fresh manager sent unexpected RPC (%d -> %d)", reqCountAfterNoop, reqCountAfterFresh)
	}
}

func TestPBAExportSyncLeasesRejectsTruncatedOrStuckCursor19743(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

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
				// Claim more=true with a non-advancing cursor (0 <= 0): must error
				// rather than returning a truncated full set!
				_ = json.NewEncoder(conn).Encode(ControlResponse{
					OK:                true,
					PBASyncLeases:     []PBABlockSyncWire{{PoolName: "pba", SubscriberIP: "10.0.0.1", ExternalIP: "198.51.100.1", PortLow: 1024, PortHigh: 1087, State: 1}},
					PBASyncMore:       true,
					PBASyncNextCursor: 0,
				})
			}()
		}
	}()

	m := New()
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	if _, err := m.PBAExportSyncLeases(); err == nil {
		t.Fatal("expected error when PBASyncMore=true with non-advancing cursor, got nil (silent truncation)")
	}
}

func TestPBAImportSyncLeasesDefersBeforeApplySnapshotAndReplaysAfter19744(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu          sync.Mutex
		importCalls int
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
				if req.Type == "pba_sync_import" {
					importCalls++
				}
				mu.Unlock()
				_ = json.NewEncoder(conn).Encode(ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))})
			}()
		}
	}()

	m := New()
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	// Helper restarted: lastSnapshot is staged but publishedSnapshot is still 0.
	m.lastSnapshot = &ConfigSnapshot{Generation: 2}
	m.publishedSnapshot = 0

	if _, err := m.PBAImportSyncLeases([]PBABlockSyncWire{{
		PoolName:     "pba-pool",
		SubscriberIP: "10.0.1.10",
		ExternalIP:   "198.51.100.1",
		PortLow:      1024,
		PortHigh:     1087,
		State:        1,
	}}); err != nil {
		t.Fatalf("deferred PBAImportSyncLeases returned error: %v", err)
	}

	mu.Lock()
	callsBeforePublish := importCalls
	mu.Unlock()
	if callsBeforePublish != 0 {
		t.Fatalf("sent %d live pba_sync_import RPCs before apply_snapshot, want 0", callsBeforePublish)
	}
	m.mu.Lock()
	if !m.pbaSyncPending {
		m.mu.Unlock()
		t.Fatal("expected pbaSyncPending=true while awaiting apply_snapshot")
	}
	// Once snapshot is published, replay delivers the cached PBA snapshot.
	m.publishedSnapshot = 2
	m.replayCachedPBALeasesLocked()
	pendingAfter := m.pbaSyncPending
	m.mu.Unlock()

	if pendingAfter {
		t.Fatal("expected pbaSyncPending=false after replay")
	}
	mu.Lock()
	callsAfterPublish := importCalls
	mu.Unlock()
	if callsAfterPublish != 1 {
		t.Fatalf("expected 1 replayed pba_sync_import after publish, got %d", callsAfterPublish)
	}
}
