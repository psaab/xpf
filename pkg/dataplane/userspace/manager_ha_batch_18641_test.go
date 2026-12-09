package userspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

func newBatchHAManager18641(t *testing.T) (*Manager, *[]dataplane.RGActiveUpdate, *[][]HAGroupStatus, *[]bool) {
	t.Helper()
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.clusterHA = true
	m.haGroups = map[int]HAGroupStatus{
		0: {RGID: 0, Active: false},
		1: {RGID: 1, Active: false},
		2: {RGID: 2, Active: false},
	}
	m.publishedSnapshot = 1
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }

	var mu sync.Mutex
	var mapWrites []dataplane.RGActiveUpdate
	var ipcSends [][]HAGroupStatus
	var inFlightDuringIPC []bool

	m.haRGActiveMapWrite = func(rgID int, active bool) error {
		mu.Lock()
		mapWrites = append(mapWrites, dataplane.RGActiveUpdate{RGID: rgID, Active: active})
		mu.Unlock()
		return nil
	}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		if req.Type == "update_ha_state" && req.HAState != nil {
			mu.Lock()
			ipcSends = append(ipcSends, append([]HAGroupStatus(nil), req.HAState.Groups...))
			inFlightDuringIPC = append(inFlightDuringIPC, m.rgTransitionInFlight.Load())
			mu.Unlock()
		}
		return nil
	}
	return m, &mapWrites, &ipcSends, &inFlightDuringIPC
}

// TestUpdateRGsActiveSendsSingleUpdateHAStateIPC18641 pins the #18641 batch
// activation contract: activating RG0, RG1, and RG2 through
// BatchHAController.SetRGsActive writes all 3 BPF rg_active slots under one
// m.mu+sessionMu hold, marks all 3 #19093 boundary bits, and issues EXACTLY
// ONE update_ha_state IPC with all 3 RGs active simultaneously.
func TestUpdateRGsActiveSendsSingleUpdateHAStateIPC18641(t *testing.T) {
	m, mapWrites, ipcSends, inFlightDuringIPC := newBatchHAManager18641(t)

	batchHA, ok := m.HA().(dataplane.BatchHAController)
	if !ok {
		t.Fatalf("Manager.HA() (%T) does not implement dataplane.BatchHAController", m.HA())
	}

	updates := []dataplane.RGActiveUpdate{
		{RGID: 0, Active: true},
		{RGID: 1, Active: true},
		{RGID: 2, Active: true},
	}
	genBefore := m.haWatchdogIntentGen.Load()
	// applyHelperStatusLocked may return a map-free error when no ctrl map is
	// loaded; the IPC and state adoption assertions below run before that tail.
	_ = batchHA.SetRGsActive(context.Background(), updates)

	if !reflect.DeepEqual(*mapWrites, updates) {
		t.Fatalf("BPF rg_active map writes = %+v, want %+v", *mapWrites, updates)
	}
	if len(*ipcSends) != 1 {
		t.Fatalf("update_ha_state IPC count = %d, want 1 (batched multi-RG activation)", len(*ipcSends))
	}
	if len(*inFlightDuringIPC) != 1 || !(*inFlightDuringIPC)[0] {
		t.Fatalf("rgTransitionInFlight during activation IPC = %v, want [true]", *inFlightDuringIPC)
	}
	if m.rgTransitionInFlight.Load() {
		t.Fatal("rgTransitionInFlight remained true after UpdateRGsActive returned")
	}
	if got := m.haWatchdogIntentGen.Load(); got != genBefore+1 {
		t.Fatalf("haWatchdogIntentGen = %d, want %d (single batched intent step)", got, genBefore+1)
	}

	gotActive := make(map[int]bool)
	for _, g := range (*ipcSends)[0] {
		gotActive[g.RGID] = g.Active
	}
	for _, rgID := range []int{0, 1, 2} {
		if !gotActive[rgID] {
			t.Errorf("update_ha_state payload RG%d active=false, want true (payload=%+v)", rgID, (*ipcSends)[0])
		}
		if !m.haGroups[rgID].Active {
			t.Errorf("m.haGroups[%d].Active = false, want true", rgID)
		}
		if !m.rgActiveWritten[rgID] {
			t.Errorf("m.rgActiveWritten[%d] = false, want true (#19093 boundary mark)", rgID)
		}
	}
}

// TestUpdateRGsActivePartialMapFailureSkipsHelperIPC18641 verifies that if a
// BPF map write fails mid-batch, UpdateRGsActive returns the error without
// sending update_ha_state, while keeping haGroups, haWatchdogIntentGen, and
// haWatchdogSnapshot consistent with the slots already written to BPF.
func TestUpdateRGsActivePartialMapFailureSkipsHelperIPC18641(t *testing.T) {
	m, _, ipcSends, _ := newBatchHAManager18641(t)
	m.haGroups[0] = HAGroupStatus{RGID: 0, Active: true}
	m.haGroups[1] = HAGroupStatus{RGID: 1, Active: true}
	m.haGroups[2] = HAGroupStatus{RGID: 2, Active: true}
	m.helperHAStatePublished = true
	m.haWatchdogHelperInventory = []HAGroupStatus{
		{RGID: 0, Active: true},
		{RGID: 1, Active: true},
		{RGID: 2, Active: true},
	}
	mapErr := errors.New("injected rg_active write failure on RG1")
	m.haRGActiveMapWrite = func(rgID int, _ bool) error {
		if rgID == 1 {
			return mapErr
		}
		return nil
	}

	genBefore := m.haWatchdogIntentGen.Load()
	err := m.UpdateRGsActive([]dataplane.RGActiveUpdate{
		{RGID: 0, Active: false},
		{RGID: 1, Active: false},
		{RGID: 2, Active: false},
	})
	if !errors.Is(err, mapErr) {
		t.Fatalf("UpdateRGsActive err = %v, want %v", err, mapErr)
	}
	if len(*ipcSends) != 0 {
		t.Fatalf("update_ha_state IPC count = %d, want 0 after mid-batch map error", len(*ipcSends))
	}
	if m.haGroups[0].Active || !m.rgActiveWritten[0] {
		t.Fatalf("RG0 state lost consistency after already succeeding in BPF: active=%v written=%v",
			m.haGroups[0].Active, m.rgActiveWritten[0])
	}
	if !m.haGroups[1].Active || !m.haGroups[2].Active {
		t.Fatalf("unwritten RGs mutated on error: RG1=%v RG2=%v", m.haGroups[1].Active, m.haGroups[2].Active)
	}
	if got := m.haWatchdogIntentGen.Load(); got != genBefore+1 {
		t.Fatalf("haWatchdogIntentGen after partial map write = %d, want %d", got, genBefore+1)
	}
	snap := m.haWatchdogSnapshot.Load()
	if snap == nil {
		t.Fatal("haWatchdogSnapshot is nil after partial map write; expected snapshot reflecting demoted RG0")
	}
	if snap.intentGen != genBefore+1 {
		t.Fatalf("haWatchdogSnapshot.intentGen = %d, want %d", snap.intentGen, genBefore+1)
	}
	snapActive := make(map[int]bool)
	for _, g := range snap.groups {
		snapActive[g.RGID] = g.Active
	}
	if snapActive[0] || !snapActive[1] || !snapActive[2] {
		t.Fatalf("haWatchdogSnapshot active map = %v, want RG0=false RG1=true RG2=true", snapActive)
	}
}

// TestUpdateRGsActivePureDemotionDoesNotSuppressCtrl18641 preserves #457:
// a demotion-only batch must not set rgTransitionInFlight.
func TestUpdateRGsActivePureDemotionDoesNotSuppressCtrl18641(t *testing.T) {
	m, _, ipcSends, inFlightDuringIPC := newBatchHAManager18641(t)
	m.haGroups[1] = HAGroupStatus{RGID: 1, Active: true}
	m.haGroups[2] = HAGroupStatus{RGID: 2, Active: true}

	_ = m.UpdateRGsActive([]dataplane.RGActiveUpdate{
		{RGID: 1, Active: false},
		{RGID: 2, Active: false},
	})
	if len(*ipcSends) != 1 {
		t.Fatalf("update_ha_state IPC count = %d, want 1", len(*ipcSends))
	}
	if len(*inFlightDuringIPC) != 1 || (*inFlightDuringIPC)[0] {
		t.Fatalf("rgTransitionInFlight during pure-demotion IPC = %v, want [false] (#457)", *inFlightDuringIPC)
	}
	if m.haGroups[1].Active || m.haGroups[2].Active {
		t.Fatalf("expected RG1/RG2 inactive after demotion batch, got RG1=%v RG2=%v",
			m.haGroups[1].Active, m.haGroups[2].Active)
	}
}

// TestUpdateRGsActiveHelperIPCErrorResetsInFlightAndPreservesReplay18641
// verifies that a failed update_ha_state IPC resets rgTransitionInFlight and
// preserves pendingHAStateReplay (#10034) so the next status tick replays.
func TestUpdateRGsActiveHelperIPCErrorResetsInFlightAndPreservesReplay18641(t *testing.T) {
	m, _, _, _ := newBatchHAManager18641(t)
	m.pendingHAStateReplay = true
	ipcErr := errors.New("injected helper update_ha_state IPC failure")
	sawInFlight := false
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		if req.Type == "update_ha_state" {
			sawInFlight = m.rgTransitionInFlight.Load()
			return ipcErr
		}
		return nil
	}

	err := m.UpdateRGsActive([]dataplane.RGActiveUpdate{
		{RGID: 0, Active: true},
		{RGID: 1, Active: true},
	})
	if !errors.Is(err, ipcErr) {
		t.Fatalf("UpdateRGsActive err = %v, want %v", err, ipcErr)
	}
	if !sawInFlight {
		t.Fatal("rgTransitionInFlight was not true during activation IPC attempt")
	}
	if m.rgTransitionInFlight.Load() {
		t.Fatal("rgTransitionInFlight remained true after failed update_ha_state IPC")
	}
	if !m.pendingHAStateReplay {
		t.Fatal("pendingHAStateReplay was cleared despite failed update_ha_state IPC (#10034)")
	}
}

// TestUpdateRGsActiveEmptyIsNoOp18641 verifies empty update slices return nil
// without touching BPF maps or issuing helper IPCs.
func TestUpdateRGsActiveEmptyIsNoOp18641(t *testing.T) {
	m, mapWrites, ipcSends, _ := newBatchHAManager18641(t)
	if err := m.UpdateRGsActive(nil); err != nil {
		t.Fatalf("UpdateRGsActive(nil) = %v, want nil", err)
	}
	if err := m.UpdateRGsActive([]dataplane.RGActiveUpdate{}); err != nil {
		t.Fatalf("UpdateRGsActive(empty) = %v, want nil", err)
	}
	if len(*mapWrites) != 0 || len(*ipcSends) != 0 {
		t.Fatalf("empty UpdateRGsActive had side effects: mapWrites=%d ipcSends=%d", len(*mapWrites), len(*ipcSends))
	}
}
