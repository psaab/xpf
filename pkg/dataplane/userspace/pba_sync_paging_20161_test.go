package userspace

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPBASyncExportAndImportReleaseManagerLockPerPage20161 pins #20161:
//   - PBAExportSyncLeases releases m.mu across control-socket page RPCs so an
//     independent m.mu caller completes while page 2 is blocked in flight.
//   - A procGen change mid-paging aborts PBAExportSyncLeases instead of mixing
//     snapshots from two helper incarnations.
//   - PBAImportSyncLeasesAt likewise releases m.mu across multi-batch imports
//     and aborts cleanly (keeping pbaSyncPending=true) if procGen changes
//     between batches.
func TestPBASyncExportAndImportReleaseManagerLockPerPage20161(t *testing.T) {
	// 1. Export: block page 2 and prove an independent m.mu user progresses.
	page2Entered := make(chan struct{})
	releasePage2 := make(chan struct{})
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.procGen = 1
	m.generation = 10
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type != "pba_sync_export" {
			return ControlResponse{OK: true}, nil
		}
		if req.PBASyncCursor == 0 {
			return ControlResponse{
				OK:                true,
				PBASyncLeases:     []PBABlockSyncWire{{PoolName: "p1", SubscriberIP: "100.64.0.1", PortLow: 1024, PortHigh: 1279, State: pbaWireStateActive}},
				PBASyncMore:       true,
				PBASyncNextCursor: 1,
			}, nil
		}
		close(page2Entered)
		<-releasePage2
		return ControlResponse{
			OK:            true,
			PBASyncLeases: []PBABlockSyncWire{{PoolName: "p1", SubscriberIP: "100.64.0.2", PortLow: 1280, PortHigh: 1535, State: pbaWireStateActive}},
			PBASyncMore:   false,
		}, nil
	}

	type exportRes struct {
		leases []PBABlockSyncWire
		err    error
	}
	exportDone := make(chan exportRes, 1)
	go func() {
		leases, err := m.PBAExportSyncLeases()
		exportDone <- exportRes{leases: leases, err: err}
	}()

	select {
	case <-page2Entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for export page 2")
	}

	// Independent m.mu acquirer must complete while page 2 is blocked.
	lockDone := make(chan struct{})
	go func() {
		_, _, _ = m.GeoIPSyncGenerations()
		close(lockDone)
	}()
	select {
	case <-lockDone:
	case <-time.After(1 * time.Second):
		close(releasePage2)
		t.Fatal("m.mu remained blocked while PBAExportSyncLeases page 2 was in flight")
	}

	close(releasePage2)
	res := <-exportDone
	if res.err != nil {
		t.Fatalf("PBAExportSyncLeases failed: %v", res.err)
	}
	if len(res.leases) != 2 {
		t.Fatalf("exported leases = %d, want 2", len(res.leases))
	}

	// 2. Export: procGen bump mid-paging aborts instead of mixing snapshots.
	m2 := New()
	m2.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m2.procGen = 5
	m2.generation = 2
	m2.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.PBASyncCursor == 0 {
			m2.mu.Lock()
			m2.procGen = 6
			m2.mu.Unlock()
			return ControlResponse{
				OK:                true,
				PBASyncLeases:     []PBABlockSyncWire{{PoolName: "p1", SubscriberIP: "100.64.0.1", PortLow: 1024, PortHigh: 1279, State: pbaWireStateActive}},
				PBASyncMore:       true,
				PBASyncNextCursor: 1,
			}, nil
		}
		return ControlResponse{OK: true}, nil
	}
	if _, err := m2.PBAExportSyncLeases(); err == nil || !strings.Contains(err.Error(), "generation changed") {
		t.Fatalf("PBAExportSyncLeases after mid-paging procGen bump: err = %v, want generation changed error", err)
	}

	// 3. Import: block batch 2 (> pbaSyncImportBatchSize records) and prove m.mu is free.
	records := make([]PBABlockSyncWire, pbaSyncImportBatchSize+10)
	for i := range records {
		records[i] = PBABlockSyncWire{
			PoolName:     "p1",
			SubscriberIP: "100.64.0.1",
			PortLow:      uint16(1024 + (i % 60000)),
			PortHigh:     uint16(1024 + (i % 60000) + 63),
			State:        pbaWireStateActive,
		}
	}
	batch2Entered := make(chan struct{})
	releaseBatch2 := make(chan struct{})
	var batchCalls int
	m3 := New()
	m3.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m3.procGen = 3
	m3.generation = 7
	m3.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type != "pba_sync_import" {
			return ControlResponse{OK: true}, nil
		}
		batchCalls++
		if batchCalls == 2 {
			close(batch2Entered)
			<-releaseBatch2
		}
		return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
	}

	type importRes struct {
		count uint64
		err   error
	}
	importDone := make(chan importRes, 1)
	go func() {
		n, err := m3.PBAImportSyncLeases(records)
		importDone <- importRes{count: n, err: err}
	}()

	select {
	case <-batch2Entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for import batch 2")
	}

	lockDone3 := make(chan struct{})
	go func() {
		_, _, _ = m3.GeoIPSyncGenerations()
		close(lockDone3)
	}()
	select {
	case <-lockDone3:
	case <-time.After(1 * time.Second):
		close(releaseBatch2)
		t.Fatal("m.mu remained blocked while PBAImportSyncLeasesAt batch 2 was in flight")
	}

	close(releaseBatch2)
	ires := <-importDone
	if ires.err != nil {
		t.Fatalf("PBAImportSyncLeases failed: %v", ires.err)
	}
	if ires.count != uint64(len(records)) {
		t.Fatalf("imported count = %d, want %d", ires.count, len(records))
	}
}

// TestPBAImportSyncLeasesMidBatchProcGenDriftAndReplayFence20161 pins the two
// Seat 1 review invariants for #20161:
//  1. A procGen change mid-batch during PBAImportSyncLeasesAt aborts before
//     sending subsequent batches, returns an error, keeps pbaSyncPending=true,
//     and clears pbaSyncImportInFlight.
//  2. While PBAImportSyncLeasesAt is running off m.mu across batches, an
//     on-lock replayCachedPBALeasesLocked call skips replay (no interleaved
//     PBASyncSnapshotBegin); once the import completes, a standalone replay
//     executes and bumps pbaSyncSeq.
func TestPBAImportSyncLeasesMidBatchProcGenDriftAndReplayFence20161(t *testing.T) {
	records := make([]PBABlockSyncWire, pbaSyncImportBatchSize+10)
	for i := range records {
		records[i] = PBABlockSyncWire{
			PoolName:     "p1",
			SubscriberIP: "100.64.0.1",
			PortLow:      uint16(1024 + (i % 60000)),
			PortHigh:     uint16(1024 + (i % 60000) + 63),
			State:        pbaWireStateActive,
		}
	}

	// 1. Mid-batch procGen drift aborts before batch 2 and keeps pbaSyncPending=true.
	mDrift := New()
	mDrift.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	mDrift.procGen = 10
	mDrift.generation = 4
	driftBatches := 0
	mDrift.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type != "pba_sync_import" {
			return ControlResponse{OK: true}, nil
		}
		driftBatches++
		if driftBatches == 1 {
			mDrift.mu.Lock()
			mDrift.procGen = 11
			mDrift.mu.Unlock()
		}
		return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
	}
	if _, err := mDrift.PBAImportSyncLeases(records); err == nil || !strings.Contains(err.Error(), "generation changed") {
		t.Fatalf("mid-batch procGen drift err = %v, want generation changed", err)
	}
	if driftBatches != 1 {
		t.Fatalf("driftBatches = %d, want 1 (must abort before batch 2)", driftBatches)
	}
	mDrift.mu.Lock()
	driftPending := mDrift.pbaSyncPending
	driftInFlight := mDrift.pbaSyncImportInFlight
	mDrift.mu.Unlock()
	if !driftPending || driftInFlight {
		t.Fatalf("after mid-batch drift: pbaSyncPending=%v pbaSyncImportInFlight=%v, want true/false", driftPending, driftInFlight)
	}

	// 2. Concurrent replayCachedPBALeasesLocked during off-lock multi-batch import is skipped.
	mRace := New()
	mRace.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	mRace.procGen = 20
	mRace.generation = 8
	batch1Paused := make(chan struct{})
	releaseBatch1 := make(chan struct{})
	var beginCalls int
	var totalCalls int
	mRace.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type != "pba_sync_import" {
			return ControlResponse{OK: true}, nil
		}
		totalCalls++
		if req.PBASyncSnapshotBegin {
			beginCalls++
		}
		if totalCalls == 1 {
			close(batch1Paused)
			<-releaseBatch1
		}
		return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
	}

	done := make(chan error, 1)
	go func() {
		_, err := mRace.PBAImportSyncLeases(records)
		done <- err
	}()

	select {
	case <-batch1Paused:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for import batch 1")
	}

	// Trigger on-lock replay while batch 1 is in flight off m.mu: must be skipped.
	mRace.mu.Lock()
	if !mRace.pbaSyncImportInFlight {
		mRace.mu.Unlock()
		close(releaseBatch1)
		t.Fatal("pbaSyncImportInFlight must be true during off-lock import")
	}
	seqBeforeSkippedReplay := mRace.pbaSyncSeq
	mRace.replayCachedPBALeasesLocked()
	seqAfterSkippedReplay := mRace.pbaSyncSeq
	mRace.mu.Unlock()
	if seqAfterSkippedReplay != seqBeforeSkippedReplay {
		close(releaseBatch1)
		t.Fatalf("skipped replay mutated pbaSyncSeq (%d -> %d)", seqBeforeSkippedReplay, seqAfterSkippedReplay)
	}

	close(releaseBatch1)
	if err := <-done; err != nil {
		t.Fatalf("PBAImportSyncLeases failed after concurrent replay attempt: %v", err)
	}
	if beginCalls != 1 || totalCalls != 2 {
		t.Fatalf("expected exactly 1 begin and 2 batches with zero replay interleaving; got begin=%d total=%d", beginCalls, totalCalls)
	}

	// Standalone replay after import completes must execute and bump pbaSyncSeq.
	mRace.mu.Lock()
	if mRace.pbaSyncImportInFlight {
		mRace.mu.Unlock()
		t.Fatal("pbaSyncImportInFlight remained true after import returned")
	}
	seqBeforeReplay := mRace.pbaSyncSeq
	mRace.replayCachedPBALeasesLocked()
	seqAfterReplay := mRace.pbaSyncSeq
	mRace.mu.Unlock()
	if seqAfterReplay <= seqBeforeReplay {
		t.Fatalf("standalone replay did not bump pbaSyncSeq (%d -> %d)", seqBeforeReplay, seqAfterReplay)
	}
	if beginCalls != 2 {
		t.Fatalf("standalone replay did not send PBASyncSnapshotBegin: beginCalls=%d, want 2", beginCalls)
	}
}
