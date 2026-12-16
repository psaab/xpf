package userspace

import (
	"os"
	"os/exec"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

// TestPromotedNodeDoesNotReplayStandbyPBALeasesOnHelperRestart20178 pins #20178:
//   - A standby node caches imported PBA block leases and replays them on
//     helper restart while it remains standby.
//   - Once the node promotes an RG to Active via UpdateRGsActive, the standby
//     PBA cache is cleared so a subsequent helper crash/restart does NOT replay
//     standby-era ACTIVE leases into the fresh empty grid.
//   - Even if a stale cache somehow survives into an active master state,
//     armPBASyncReplayOnBringUpLocked and replayCachedPBALeasesLocked fence
//     and discard it rather than importing stale ownership.
func TestPromotedNodeDoesNotReplayStandbyPBALeasesOnHelperRestart20178(t *testing.T) {
	var importCalls int
	m := New()
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.haGroups = map[int]HAGroupStatus{1: {RGID: 1, Active: false}}
	m.haRGActiveMapWrite = func(int, bool) error { return nil }
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type == "pba_sync_import" {
			importCalls++
			return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
		}
		return ControlResponse{OK: true}, nil
	}

	standbyLeases := []PBABlockSyncWire{
		{
			PoolName:     "cgnat",
			SubscriberIP: "100.64.0.10",
			ExternalIP:   "203.0.113.10",
			PortLow:      1024,
			PortHigh:     1279,
			Generation:   1,
			State:        pbaWireStateActive,
		},
	}

	// 1. Standby receives PBA import -> cached.
	if _, err := m.PBAImportSyncLeases(standbyLeases); err != nil {
		t.Fatalf("standby PBAImportSyncLeases failed: %v", err)
	}
	if importCalls != 1 {
		t.Fatalf("importCalls after standby import = %d, want 1", importCalls)
	}

	// 2. While still standby, helper restart arms and replays standby leases.
	m.mu.Lock()
	m.procGen++
	m.armPBASyncReplayOnBringUpLocked()
	if !m.pbaSyncPending {
		m.mu.Unlock()
		t.Fatal("still-standby restart must arm pbaSyncPending")
	}
	m.replayCachedPBALeasesLocked()
	m.mu.Unlock()
	if importCalls != 2 {
		t.Fatalf("importCalls after standby replay = %d, want 2", importCalls)
	}

	// 3. Node promotes RG 1 to Active -> standby PBA cache is cleared.
	if err := m.UpdateRGsActive([]dataplane.RGActiveUpdate{{RGID: 1, Active: true}}); err != nil {
		t.Fatalf("UpdateRGsActive(1, true) failed: %v", err)
	}
	m.mu.Lock()
	if m.pbaSyncHasSnapshot || m.pbaSyncPending || len(m.lastPBASyncLeases) != 0 {
		m.mu.Unlock()
		t.Fatalf("promotion must clear standby PBA cache: has=%v pending=%v len=%d",
			m.pbaSyncHasSnapshot, m.pbaSyncPending, len(m.lastPBASyncLeases))
	}

	// 4. Promoted node helper restart must NOT replay standby-era leases.
	m.procGen++
	m.armPBASyncReplayOnBringUpLocked()
	m.replayCachedPBALeasesLocked()
	m.mu.Unlock()
	if importCalls != 2 {
		t.Fatalf("promoted helper restart replayed standby PBA leases: importCalls = %d, want 2", importCalls)
	}

	// 5. Defense-in-depth: even if pbaSyncHasSnapshot is manually populated on
	// an already-active master, bring-up arm and replay both fence and clear it.
	m.mu.Lock()
	m.lastPBASyncLeases = standbyLeases
	m.pbaSyncHasSnapshot = true
	m.pbaSyncPending = true
	m.armPBASyncReplayOnBringUpLocked()
	if m.pbaSyncHasSnapshot || m.pbaSyncPending {
		m.mu.Unlock()
		t.Fatal("armPBASyncReplayOnBringUpLocked failed to fence active master")
	}
	m.lastPBASyncLeases = standbyLeases
	m.pbaSyncHasSnapshot = true
	m.pbaSyncPending = true
	m.replayCachedPBALeasesLocked()
	if m.pbaSyncHasSnapshot || m.pbaSyncPending {
		m.mu.Unlock()
		t.Fatal("replayCachedPBALeasesLocked failed to fence active master")
	}
	m.mu.Unlock()
	if importCalls != 2 {
		t.Fatalf("fenced replay sent RPCs: importCalls = %d, want 2", importCalls)
	}
}

// TestSplitRGRG0ActivePreservesStandbyPBAAndLateImportFencesMaster20178 pins
// the Seat 1 review invariants for #20178:
//  1. In a split-RG cluster where RG 0 (RE/control) is Active while data RG 1
//     is Standby, standby PBA sync and helper-restart replay stay intact.
//  2. Once data RG 1 promotes to Active, a late PBAImportSyncLeasesAt call is
//     fenced: it discards any standby cache and sends zero helper RPCs.
func TestSplitRGRG0ActivePreservesStandbyPBAAndLateImportFencesMaster20178(t *testing.T) {
	var importCalls int
	m := New()
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.haGroups = map[int]HAGroupStatus{
		0: {RGID: 0, Active: false},
		1: {RGID: 1, Active: false},
	}
	m.haRGActiveMapWrite = func(int, bool) error { return nil }
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type == "pba_sync_import" {
			importCalls++
			return ControlResponse{OK: true, PBASyncImported: uint64(len(req.PBASyncImport))}, nil
		}
		return ControlResponse{OK: true}, nil
	}

	standbyLeases := []PBABlockSyncWire{
		{
			PoolName:     "cgnat",
			SubscriberIP: "100.64.0.20",
			ExternalIP:   "203.0.113.20",
			PortLow:      2048,
			PortHigh:     2303,
			Generation:   1,
			State:        pbaWireStateActive,
		},
	}

	// Activate RG 0 (control/RE) while data RG 1 remains standby.
	if err := m.UpdateRGsActive([]dataplane.RGActiveUpdate{{RGID: 0, Active: true}}); err != nil {
		t.Fatalf("UpdateRGsActive(0, true) failed: %v", err)
	}
	if _, err := m.PBAImportSyncLeases(standbyLeases); err != nil {
		t.Fatalf("split-RG standby PBAImportSyncLeases failed: %v", err)
	}
	if importCalls != 1 {
		t.Fatalf("split-RG standby importCalls = %d, want 1", importCalls)
	}
	// Helper restart while {RG0=active, RG1=standby} must still arm & replay standby leases.
	m.mu.Lock()
	m.procGen++
	m.armPBASyncReplayOnBringUpLocked()
	if !m.pbaSyncPending || !m.pbaSyncHasSnapshot {
		m.mu.Unlock()
		t.Fatalf("split-RG {RG0=active, RG1=standby} must preserve & arm standby cache: has=%v pending=%v",
			m.pbaSyncHasSnapshot, m.pbaSyncPending)
	}
	m.replayCachedPBALeasesLocked()
	m.mu.Unlock()
	if importCalls != 2 {
		t.Fatalf("split-RG standby replay importCalls = %d, want 2", importCalls)
	}

	// Promote data RG 1 to Active -> late standby PBAImportSyncLeases must be fenced.
	if err := m.UpdateRGsActive([]dataplane.RGActiveUpdate{{RGID: 1, Active: true}}); err != nil {
		t.Fatalf("UpdateRGsActive(1, true) failed: %v", err)
	}
	imported, err := m.PBAImportSyncLeases(standbyLeases)
	if err != nil {
		t.Fatalf("late PBAImportSyncLeases after data RG promotion err = %v, want nil", err)
	}
	if imported != 0 || importCalls != 2 {
		t.Fatalf("late import after promotion must send 0 RPCs: imported=%d importCalls=%d", imported, importCalls)
	}
	m.mu.Lock()
	hasSnap, pending, nCached := m.pbaSyncHasSnapshot, m.pbaSyncPending, len(m.lastPBASyncLeases)
	m.mu.Unlock()
	if hasSnap || pending || nCached != 0 {
		t.Fatalf("late import after promotion left cache populated: has=%v pending=%v len=%d", hasSnap, pending, nCached)
	}
}
