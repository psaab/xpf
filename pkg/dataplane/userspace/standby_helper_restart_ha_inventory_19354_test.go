package userspace

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// standbyHelper19354 simulates the Rust userspace-dp helper's HA state and
// forwarding-arm lifecycle on a passive standby node owning zero active RGs.
// Like userspace-dp/src/afxdp/ha/session_domain.rs, its session fast path
// rejects lease refreshes with errHARefreshNeedsControlSocket whenever
// storedHA is empty (as immediately after a helper crash/restart).
type standbyHelper19354 struct {
	mu               sync.Mutex
	storedHA         []HAGroupStatus
	lastSnapshotGen  uint64
	armed            bool
	controlTypes     []string
	updateHARequests [][]HAGroupStatus
	sessionCalls     int
	armedCh          chan struct{}
	armedOnce        sync.Once
}

func newStandbyHelper19354() *standbyHelper19354 {
	return &standbyHelper19354{
		armedCh: make(chan struct{}),
	}
}

func (h *standbyHelper19354) resetForRespawn() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.storedHA = nil
	h.lastSnapshotGen = 0
	h.armed = false
	h.controlTypes = nil
	h.updateHARequests = nil
	h.sessionCalls = 0
	h.armedCh = make(chan struct{})
	h.armedOnce = sync.Once{}
}

func (h *standbyHelper19354) statusLocked() ProcessStatus {
	var bindings []BindingStatus
	var neighborGen uint64
	if h.lastSnapshotGen > 0 {
		neighborGen = 1
		var rx uint64
		if h.armed {
			rx = 1
		}
		bindings = []BindingStatus{{
			Slot:       0,
			QueueID:    0,
			WorkerID:   0,
			Interface:  "ge-0-0-0",
			Ifindex:    10,
			Bound:      true,
			Registered: true,
			Armed:      h.armed,
			Ready:      true,
			RXPackets:  rx,
		}}
	}
	return ProcessStatus{
		PID:                           os.Getpid(),
		Enabled:                       h.lastSnapshotGen > 0,
		ForwardingArmed:               h.armed,
		LastSnapshotGeneration:        h.lastSnapshotGen,
		NeighborGeneration:            neighborGen,
		ConfigSnapshotProtocolVersion: ProtocolVersion,
		HaSessionRefreshSupported:     true,
		Capabilities: UserspaceCapabilities{
			ForwardingSupported: h.lastSnapshotGen > 0,
		},
		Bindings: bindings,
		HAGroups: append([]HAGroupStatus(nil), h.storedHA...),
	}
}

func (h *standbyHelper19354) controlHook(req ControlRequest, status *ProcessStatus) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.controlTypes = append(h.controlTypes, req.Type)
	switch req.Type {
	case "apply_snapshot":
		if req.Snapshot != nil {
			h.lastSnapshotGen = req.Snapshot.Generation
		}
	case "update_ha_state":
		if req.HAState != nil {
			cp := append([]HAGroupStatus(nil), req.HAState.Groups...)
			h.storedHA = cp
			h.updateHARequests = append(h.updateHARequests, cp)
		}
	case "set_forwarding_state":
		if req.Forwarding != nil {
			h.armed = req.Forwarding.Armed
			if h.armed {
				h.armedOnce.Do(func() { close(h.armedCh) })
			}
		}
	}
	if status != nil {
		*status = h.statusLocked()
	}
	return nil
}

func (h *standbyHelper19354) sessionHook(req ControlRequest, _ *ProcessStatus) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessionCalls++
	// Mirror Rust try_refresh_ha_leases: an empty stored HA map always returns
	// NeedsLock so the control socket publishes the initial inventory.
	if len(h.storedHA) == 0 {
		return errHARefreshNeedsControlSocket
	}
	if req.HAState != nil && len(req.HAState.Groups) != len(h.storedHA) {
		return errHARefreshNeedsControlSocket
	}
	return nil
}

func standbyClusterConfig19354() *config.Config {
	return &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 0},
					{ID: 1},
				},
			},
		},
	}
}

func newStandbyManager19354(t *testing.T, clustered bool, helper *standbyHelper19354) (*Manager, *fakeCtrlMap) {
	t.Helper()
	cfg := &config.Config{}
	if clustered {
		cfg = standbyClusterConfig19354()
	}
	m := New()
	ctrl := &fakeCtrlMap{}
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.procGen = 1
	m.clusterHA = clustered
	m.setModeLocked(ModeUserspaceCompat)
	m.generation = 7
	m.lastSnapshot = &ConfigSnapshot{
		Version:    ProtocolVersion,
		Generation: 7,
		Config:     cfg,
		Capabilities: UserspaceCapabilities{
			ForwardingSupported: true,
		},
	}
	m.publishedSnapshot = 7
	m.publishedPlanKey = snapshotBindingPlanKey(m.lastSnapshot)
	m.helperStatusObserved = true
	m.lastStatus = ProcessStatus{
		PID:                           os.Getpid(),
		Enabled:                       true,
		ForwardingArmed:               true,
		LastSnapshotGeneration:        7,
		ConfigSnapshotProtocolVersion: ProtocolVersion,
		HaSessionRefreshSupported:     true,
		Capabilities: UserspaceCapabilities{
			ForwardingSupported: true,
		},
	}
	m.xskLivenessProven = true
	m.neighborsPrewarmed = true
	m.eventStream = boundEventStream(t)
	m.helperStatusCtrlMapHook = ctrl
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.haWatchdogMapWrite = func(int, uint64) error { return nil }
	m.refreshHAStateFromMapsHook = func() error { return nil }
	m.neighborPrewarmScan = func(context.Context, *config.Config) {}
	m.controlRequestHook = helper.controlHook
	m.sessionRequestHook = helper.sessionHook
	if clustered {
		m.SetRGPrimaryProvider(func(int) (bool, bool) { return false, true })
		m.haGroups = map[int]HAGroupStatus{
			0: {RGID: 0, Active: false, WatchdogTimestamp: 1000},
			1: {RGID: 1, Active: false, WatchdogTimestamp: 1000},
		}
		m.helperHAStatePublished = true
		m.haWatchdogHelperInventory = []HAGroupStatus{
			{RGID: 0, Active: false, WatchdogTimestamp: 1000},
			{RGID: 1, Active: false, WatchdogTimestamp: 1000},
		}
		m.markHAWatchdogIPCSyncedLocked()
		m.publishHAWatchdogSnapshotLocked()
	}
	return m, ctrl
}

// TestStandbyHelperRestartRepublishesHAInventoryArmsAndRequestsSessionBulk19354
// reproduces the full #19354 failure chain on a passive standby node owning
// zero active RGs (RG0 and RG1 both inactive): helper crash ->
// resetAfterHelperGoneLocked -> helper respawn -> first statusLoop pass ->
// snapshot republish + HA inventory replay + #7465 arm gate + #18791
// helperDownUnexpected clear + #12160 peer session-inventory bulk re-request.
//
// RED-on-revert: without the #19354 fix in syncSnapshotLocked /
// pollHABackstopLocked / UpdateHAWatchdog, the respawned standby helper never
// receives update_ha_state, stays blocked at the #7465 arm gate forever, never
// clears helperDownUnexpected, and never triggers #12160 bulk session replay.
func TestStandbyHelperRestartRepublishesHAInventoryArmsAndRequestsSessionBulk19354(t *testing.T) {
	helper := newStandbyHelper19354()
	m, ctrl := newStandbyManager19354(t, true, helper)

	// Simulate unexpected helper exit on the passive standby node.
	exitTime := time.Now()
	m.mu.Lock()
	m.exitGraceAfterFunc = func(time.Duration, func()) {}
	m.noteUnexpectedExitGraceLocked(exitTime)
	m.helperDownUnexpected.Store(true)
	m.proc = nil
	m.resetAfterHelperGoneLocked()
	if m.publishedSnapshot != 0 {
		m.mu.Unlock()
		t.Fatalf("resetAfterHelperGoneLocked left publishedSnapshot = %d, want 0", m.publishedSnapshot)
	}
	if m.helperHAStatePublished {
		m.mu.Unlock()
		t.Fatal("resetAfterHelperGoneLocked left helperHAStatePublished = true")
	}
	if !m.sessionInventoryDebtOwed {
		m.mu.Unlock()
		t.Fatal("resetAfterHelperGoneLocked did not mark sessionInventoryDebtOwed")
	}
	if len(m.haWatchdogIPCSynced) != 0 {
		m.mu.Unlock()
		t.Fatalf("resetAfterHelperGoneLocked left stale haWatchdogIPCSynced entries: %+v", m.haWatchdogIPCSynced)
	}

	// Simulate helper respawn with an empty helper-side HA map and snapshot.
	helper.resetForRespawn()
	armedCh := helper.armedCh
	m.procGen++
	m.haWatchdogProcessGen.Add(1)
	m.bindOwedInventoryDebtLocked()
	m.handOffExitVerdictLocked(m.procGen, exitTime)
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.eventStream = boundEventStream(t)
	// Model ensureProcessLocked's initial readiness ping observing capability.
	m.helperStatusObserved = true
	m.lastStatus = helper.statusLocked()
	m.publishHAWatchdogSnapshotLocked()
	// Drive the real statusLoop first-pass reconcile (same entry point
	// restartHelperAfterCrash uses).
	m.ensureStatusLoopFirstPassNowLocked()
	m.mu.Unlock()

	t.Cleanup(func() {
		m.mu.Lock()
		cancel := m.syncCancel
		done := m.syncDone
		m.syncCancel = nil
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
	})

	select {
	case <-armedCh:
	case <-time.After(5 * time.Second):
		m.mu.Lock()
		pub := m.helperHAStatePublished
		pend := m.pendingHAStateReplay
		armed := m.lastStatus.ForwardingArmed
		m.mu.Unlock()
		t.Fatalf("standby helper never armed after restart (#19354): helperHAStatePublished=%v pendingHAStateReplay=%v ForwardingArmed=%v",
			pub, pend, armed)
	}

	// Stop the status loop cleanly so all post-arm state assertions are race-free.
	m.mu.Lock()
	cancel := m.syncCancel
	done := m.syncDone
	m.syncCancel = nil
	m.mu.Unlock()
	cancel()
	<-done

	// Verify update_ha_state delivered the full standby inventory (0 active RGs)
	// and control RPCs landed in apply_snapshot -> update_ha_state ->
	// set_forwarding_state order.
	helper.mu.Lock()
	controlTypes := append([]string(nil), helper.controlTypes...)
	haReqs := append([][]HAGroupStatus(nil), helper.updateHARequests...)
	storedHA := append([]HAGroupStatus(nil), helper.storedHA...)
	helper.mu.Unlock()
	applyIdx := slices.Index(controlTypes, "apply_snapshot")
	haIdx := slices.Index(controlTypes, "update_ha_state")
	armIdx := slices.Index(controlTypes, "set_forwarding_state")
	if applyIdx < 0 || haIdx < 0 || armIdx < 0 || !(applyIdx < haIdx && haIdx < armIdx) {
		t.Fatalf("control RPC order = %v, want apply_snapshot < update_ha_state < set_forwarding_state", controlTypes)
	}
	if len(haReqs) == 0 {
		t.Fatal("respawned standby helper received zero update_ha_state requests")
	}
	if len(storedHA) != 2 || storedHA[0].RGID != 0 || storedHA[0].Active || storedHA[1].RGID != 1 || storedHA[1].Active {
		t.Fatalf("respawned standby helper HA inventory = %+v, want inactive RG0 and RG1", storedHA)
	}

	m.mu.Lock()
	publishedSnap := m.publishedSnapshot
	haPublished := m.helperHAStatePublished
	pendingReplay := m.pendingHAStateReplay
	armed := m.lastStatus.ForwardingArmed
	xskProven := m.xskLivenessProven
	debtGen := m.sessionInventoryDebtGen
	procGen := m.procGen
	m.mu.Unlock()

	if publishedSnap != 7 {
		t.Fatalf("publishedSnapshot = %d, want 7", publishedSnap)
	}
	if !haPublished {
		t.Fatal("helperHAStatePublished = false after standby restart convergence")
	}
	if pendingReplay {
		t.Fatal("pendingHAStateReplay = true after standby HA inventory ACK")
	}
	if !armed {
		t.Fatal("ForwardingArmed = false after standby HA inventory ACK (#7465 gate still blocking)")
	}
	if !xskProven {
		t.Fatal("xskLivenessProven = false on fully bound idle standby")
	}
	if !ctrl.haveStored || ctrl.stored.Enabled != 1 {
		t.Fatalf("userspace_ctrl was not enabled after standby helper armed (haveStored=%v enabled=%d)",
			ctrl.haveStored, ctrl.stored.Enabled)
	}
	if m.HelperExitedUnexpectedly() {
		t.Fatal("HelperExitedUnexpectedly() = true after armed standby status applied (#18791)")
	}

	// Verify #12160 peer session-inventory bulk re-request fires and clears
	// takeover readiness once completed.
	var bulkReqs []inventoryRequest18661
	m.SetSessionInventoryRequester(func(generation, token uint64) bool {
		bulkReqs = append(bulkReqs, inventoryRequest18661{generation: generation, token: token})
		return true
	})
	ready, reasons := m.TakeoverReadyForPeerRG(true, 1)
	if ready {
		t.Fatal("TakeoverReadyForPeerRG returned ready before #12160 session bulk completed")
	}
	joined := strings.Join(reasons, "; ")
	if strings.Contains(joined, "not armed") || strings.Contains(joined, "HA state replay pending") {
		t.Fatalf("TakeoverReadyForPeerRG still blocked on arm/HA-replay after restart: %v", reasons)
	}
	if len(bulkReqs) != 1 || bulkReqs[0].generation != procGen || bulkReqs[0].generation != debtGen || bulkReqs[0].token == 0 {
		t.Fatalf("peer bulk requests = %+v, want one nonzero-token request for generation %d (debt=%d)",
			bulkReqs, procGen, debtGen)
	}
	if !m.MarkSessionInventoryReconciled(bulkReqs[0].generation, bulkReqs[0].token) {
		t.Fatalf("MarkSessionInventoryReconciled(%d, %d) returned false", bulkReqs[0].generation, bulkReqs[0].token)
	}
	if ready, reasons := m.TakeoverReadyForPeerRG(true, 1); !ready {
		t.Fatalf("TakeoverReadyForPeerRG(true, 1) = false after session bulk completion: %v", reasons)
	}
}

// TestUpdateHAWatchdogPublishesInitialInventoryOverControlSocket19354 pins the
// UpdateHAWatchdog leg of #19354:
//  1. When HaSessionRefreshSupported=true and helperHAStatePublished=false
//     (e.g., immediately after resetAfterHelperGoneLocked and respawn),
//     UpdateHAWatchdog must NOT throttle against the dead helper's baseline and
//     must NOT take the session socket (which would get NeedsLock and swallow
//     it); it must publish update_ha_state over the control socket, set
//     helperHAStatePublished=true, and only then switch to the session fast
//     path on subsequent backstop ticks.
//  2. If helperHAStatePublished flips false while an in-flight session refresh
//     receives errHARefreshNeedsControlSocket for the same live generation,
//     UpdateHAWatchdog falls back to the control socket instead of swallowing
//     NeedsLock and stranding the helper unpublished.
func TestUpdateHAWatchdogPublishesInitialInventoryOverControlSocket19354(t *testing.T) {
	t.Run("unpublished-helper-routes-to-control-socket", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		// Crash reset clears helperHAStatePublished and haWatchdogIPCSynced.
		m.mu.Lock()
		m.resetAfterHelperGoneLocked()
		helper.resetForRespawn()
		// Helper has accepted snapshot but has NOT yet received HA inventory.
		helper.lastSnapshotGen = 7
		m.procGen++
		m.haWatchdogProcessGen.Add(1)
		m.publishedSnapshot = 7
		m.helperStatusObserved = true
		m.lastStatus = helper.statusLocked()
		m.publishHAWatchdogSnapshotLocked()
		m.mu.Unlock()

		// Next watchdog tick arrives only 1s after the dead helper's t=1000
		// baseline (< 3s haWatchdogIPCBackstopSecs). It must publish at once
		// over the control socket, not throttle and not swallow NeedsLock.
		if err := m.UpdateHAWatchdog(1, 1001); err != nil {
			t.Fatalf("UpdateHAWatchdog(1, 1001): %v", err)
		}

		helper.mu.Lock()
		sessionAfterFirst := helper.sessionCalls
		controlHAReqsAfterFirst := len(helper.updateHARequests)
		stored := append([]HAGroupStatus(nil), helper.storedHA...)
		armed := helper.armed
		helper.mu.Unlock()

		if sessionAfterFirst != 0 {
			t.Fatalf("sessionCalls = %d for unpublished helper, want 0 (must use control socket)", sessionAfterFirst)
		}
		if controlHAReqsAfterFirst != 1 {
			t.Fatalf("control update_ha_state calls = %d, want 1", controlHAReqsAfterFirst)
		}
		if len(stored) != 2 || stored[0].RGID != 0 || stored[0].Active || stored[1].RGID != 1 || stored[1].Active {
			t.Fatalf("control-published inventory = %+v, want inactive RG0 and RG1", stored)
		}
		if !armed {
			t.Fatal("standby helper did not arm after control-socket HA inventory publish")
		}
		m.mu.Lock()
		published := m.helperHAStatePublished
		snap := m.haWatchdogSnapshot.Load()
		m.mu.Unlock()
		if !published {
			t.Fatal("helperHAStatePublished = false after control-socket UpdateHAWatchdog publish")
		}
		if snap == nil || !snap.sessionFastPath {
			t.Fatalf("haWatchdogSnapshot = %+v, want sessionFastPath=true after publish", snap)
		}

		// Subsequent backstop tick (+3s) now uses the steady-state session fast path.
		if err := m.UpdateHAWatchdog(1, 1004); err != nil {
			t.Fatalf("UpdateHAWatchdog(1, 1004): %v", err)
		}
		helper.mu.Lock()
		sessionAfterSecond := helper.sessionCalls
		controlHAReqsAfterSecond := len(helper.updateHARequests)
		helper.mu.Unlock()
		if sessionAfterSecond != 1 {
			t.Fatalf("post-publish sessionCalls = %d, want 1", sessionAfterSecond)
		}
		if controlHAReqsAfterSecond != 1 {
			t.Fatalf("post-publish control update_ha_state calls = %d, want 1 (no extra control IPC)", controlHAReqsAfterSecond)
		}
	})

	t.Run("mid-flight-unpublished-needslock-falls-back-to-control-socket", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		helper.lastSnapshotGen = 7
		clear(m.haWatchdogIPCSynced)
		m.mu.Unlock()

		// Simulate helperHAStatePublished clearing while the session request
		// is in flight and the helper answering NeedsLock (empty stored map).
		sessionCalls := 0
		m.sessionRequestHook = func(ControlRequest, *ProcessStatus) error {
			sessionCalls++
			m.mu.Lock()
			m.helperHAStatePublished = false
			m.haWatchdogHelperInventory = nil
			m.mu.Unlock()
			return errHARefreshNeedsControlSocket
		}

		if err := m.UpdateHAWatchdog(1, 1010); err != nil {
			t.Fatalf("UpdateHAWatchdog mid-flight NeedsLock fallback: %v", err)
		}
		if sessionCalls != 1 {
			t.Fatalf("sessionCalls = %d, want 1", sessionCalls)
		}
		helper.mu.Lock()
		controlHAReqs := len(helper.updateHARequests)
		helper.mu.Unlock()
		if controlHAReqs != 1 {
			t.Fatalf("control fallback update_ha_state calls = %d, want 1", controlHAReqs)
		}
		m.mu.Lock()
		published := m.helperHAStatePublished
		m.mu.Unlock()
		if !published {
			t.Fatal("helperHAStatePublished = false after NeedsLock control-socket fallback")
		}
	})

	t.Run("mid-flight-needslock-skips-fallback-when-demotion-pending", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		helper.lastSnapshotGen = 7
		m.haGroups[1] = HAGroupStatus{RGID: 1, Active: true, WatchdogTimestamp: 1000}
		m.haWatchdogHelperInventory = []HAGroupStatus{
			{RGID: 0, Active: false, WatchdogTimestamp: 1000},
			{RGID: 1, Active: true, WatchdogTimestamp: 1000},
		}
		clear(m.haWatchdogIPCSynced)
		m.publishHAWatchdogSnapshotLocked()
		m.mu.Unlock()

		// While RG0's session send is in flight, RG1 queues a demotion and
		// helperHAStatePublished clears. The NeedsLock fallback must NOT jump
		// ahead of RG1's queued demotion and push stale Active=true.
		m.sessionRequestHook = func(ControlRequest, *ProcessStatus) error {
			m.haWatchdogPendingDemotions.add(1)
			m.mu.Lock()
			m.helperHAStatePublished = false
			m.haWatchdogHelperInventory = nil
			m.mu.Unlock()
			return errHARefreshNeedsControlSocket
		}
		defer m.haWatchdogPendingDemotions.done(1)

		if err := m.UpdateHAWatchdog(0, 1010); err != nil {
			t.Fatalf("UpdateHAWatchdog with pending demotion: %v", err)
		}
		helper.mu.Lock()
		controlHAReqs := len(helper.updateHARequests)
		helper.mu.Unlock()
		if controlHAReqs != 0 {
			t.Fatalf("NeedsLock fallback sent %d control update_ha_state calls despite pending RG1 demotion, want 0", controlHAReqs)
		}
	})

	t.Run("mid-flight-needslock-honors-pending-ha-replay-map-refresh", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		refreshCalls := 0
		m.refreshHAStateFromMapsHook = func() error {
			refreshCalls++
			return nil
		}
		m.mu.Lock()
		helper.lastSnapshotGen = 7
		clear(m.haWatchdogIPCSynced)
		m.mu.Unlock()

		m.sessionRequestHook = func(ControlRequest, *ProcessStatus) error {
			m.mu.Lock()
			m.pendingHAStateReplay = true
			m.helperHAStatePublished = false
			m.haWatchdogHelperInventory = nil
			m.mu.Unlock()
			return errHARefreshNeedsControlSocket
		}

		if err := m.UpdateHAWatchdog(1, 1010); err != nil {
			t.Fatalf("UpdateHAWatchdog pending-replay NeedsLock fallback: %v", err)
		}
		if refreshCalls != 1 {
			t.Fatalf("refreshHAStateFromMapsHook calls = %d, want 1 via retryPendingHAStateReplayLocked", refreshCalls)
		}
		m.mu.Lock()
		pending := m.pendingHAStateReplay
		published := m.helperHAStatePublished
		m.mu.Unlock()
		if pending || !published {
			t.Fatalf("after pending-replay fallback: pending=%v published=%v, want false/true", pending, published)
		}
	})
}

// TestClusterToStandaloneUpdateHAWatchdogDoesNotUndoClear19354 pins the
// #1928/#19354 standalone CLEAR-undo guard: after cluster->standalone reconfig
// clears m.clusterHA, m.haGroups, and helperHAStatePublished, a late
// UpdateHAWatchdog from the 500ms HA heartbeat goroutine must NOT synthesize
// phantom m.haGroups entries or push update_ha_state over the control socket.
func TestClusterToStandaloneUpdateHAWatchdogDoesNotUndoClear19354(t *testing.T) {
	t.Run("after-standalone-clear-with-snapshot", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		m.clusterHA = false
		m.seedHAGroupInventoryLocked(nil)
		if err := m.clearHelperHAStateLocked(); err != nil {
			m.mu.Unlock()
			t.Fatalf("clearHelperHAStateLocked: %v", err)
		}
		helper.mu.Lock()
		helper.updateHARequests = nil
		helper.sessionCalls = 0
		helper.mu.Unlock()
		m.mu.Unlock()

		if err := m.UpdateHAWatchdog(1, 1010); err != nil {
			t.Fatalf("late standalone UpdateHAWatchdog: %v", err)
		}

		helper.mu.Lock()
		controlReqs := len(helper.updateHARequests)
		sessionCalls := helper.sessionCalls
		helper.mu.Unlock()
		if controlReqs != 0 || sessionCalls != 0 {
			t.Fatalf("standalone UpdateHAWatchdog sent control=%d session=%d update_ha_state calls, want 0/0",
				controlReqs, sessionCalls)
		}
		m.mu.Lock()
		groupCount := len(m.haGroups)
		published := m.helperHAStatePublished
		m.mu.Unlock()
		if groupCount != 0 {
			t.Fatalf("standalone UpdateHAWatchdog synthesized %d phantom haGroups entries, want 0", groupCount)
		}
		if published {
			t.Fatal("standalone UpdateHAWatchdog set helperHAStatePublished = true")
		}
	})

	t.Run("with-pending-ha-state-clear-and-nil-snapshot", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		m.clusterHA = false
		m.lastSnapshot = nil
		m.pendingHAStateClear = true
		m.seedHAGroupInventoryLocked(nil)
		m.helperHAStatePublished = false
		m.haWatchdogHelperInventory = nil
		clear(m.haWatchdogIPCSynced)
		helper.mu.Lock()
		helper.updateHARequests = nil
		helper.sessionCalls = 0
		helper.mu.Unlock()
		m.mu.Unlock()

		if err := m.UpdateHAWatchdog(1, 1010); err != nil {
			t.Fatalf("pending-clear standalone UpdateHAWatchdog: %v", err)
		}

		helper.mu.Lock()
		controlReqs := len(helper.updateHARequests)
		sessionCalls := helper.sessionCalls
		helper.mu.Unlock()
		if controlReqs != 0 || sessionCalls != 0 {
			t.Fatalf("pending-clear standalone UpdateHAWatchdog sent control=%d session=%d, want 0/0",
				controlReqs, sessionCalls)
		}
		m.mu.Lock()
		groupCount := len(m.haGroups)
		m.mu.Unlock()
		if groupCount != 0 {
			t.Fatalf("pending-clear standalone UpdateHAWatchdog synthesized %d haGroups entries, want 0", groupCount)
		}
	})
}

// TestSyncSnapshotArmsHAReplayOnFreshClusteredHelper19354 pins the
// syncSnapshotLocked arm leg independently of pollHABackstopLocked and
// UpdateHAWatchdog: after resetAfterHelperGoneLocked clears publishedSnapshot
// and helperHAStatePublished on a clustered standby (retryDebtConvergence ==
// false), calling syncSnapshotLocked directly must arm pendingHAStateReplay
// before any backstop or watchdog tick runs, and must NOT latch it when
// m.haGroups is empty.
func TestSyncSnapshotArmsHAReplayOnFreshClusteredHelper19354(t *testing.T) {
	t.Run("fresh-clustered-helper-arms-replay", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		m.resetAfterHelperGoneLocked()
		helper.resetForRespawn()
		m.procGen++
		m.lastStatus = helper.statusLocked()
		if m.snapshotRetryDebtLocked() {
			m.mu.Unlock()
			t.Fatal("setup: retryDebtConvergence must be false for this leg")
		}
		if err := m.syncSnapshotLocked(); err != nil {
			m.mu.Unlock()
			t.Fatalf("syncSnapshotLocked on fresh clustered helper: %v", err)
		}
		pending := m.pendingHAStateReplay
		published := m.publishedSnapshot
		haPublished := m.helperHAStatePublished
		m.mu.Unlock()

		if published != 7 {
			t.Fatalf("publishedSnapshot = %d, want 7", published)
		}
		if !pending {
			t.Fatal("syncSnapshotLocked did not arm pendingHAStateReplay for fresh clustered helper (#19354)")
		}
		if haPublished {
			t.Fatal("syncSnapshotLocked prematurely set helperHAStatePublished before update_ha_state")
		}
	})

	t.Run("fresh-clustered-helper-empty-ha-groups-does-not-latch", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		m.resetAfterHelperGoneLocked()
		m.haGroups = map[int]HAGroupStatus{}
		helper.resetForRespawn()
		m.procGen++
		m.lastStatus = helper.statusLocked()
		if err := m.syncSnapshotLocked(); err != nil {
			m.mu.Unlock()
			t.Fatalf("syncSnapshotLocked with empty haGroups: %v", err)
		}
		pending := m.pendingHAStateReplay
		m.mu.Unlock()

		if pending {
			t.Fatal("syncSnapshotLocked latched pendingHAStateReplay with empty m.haGroups")
		}
	})
}

// TestAdoptPublishedSnapshotArmsHAReplayOnFreshClusteredHelper19354 pins the
// adoptPublishedSnapshotLocked arm leg independently of syncSnapshotLocked:
// a direct partial republish landing on a fresh clustered helper
// (publishedSnapshot == 0 && !helperHAStatePublished && len(haGroups) > 0)
// with wasDebt == false must arm pendingHAStateReplay, while standalone,
// empty-haGroups, and already-published helpers remain unaffected.
func TestAdoptPublishedSnapshotArmsHAReplayOnFreshClusteredHelper19354(t *testing.T) {
	runAdopt := func(t *testing.T, clustered bool, publishedBefore uint64, haPublished bool, groups map[int]HAGroupStatus) bool {
		t.Helper()
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, clustered, helper)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.publishedSnapshot = publishedBefore
		m.helperHAStatePublished = haPublished
		m.pendingHAStateReplay = false
		m.haGroups = groups
		next := *m.lastSnapshot
		next.Generation = 8
		pub := prehashedPublish{snap: next}
		m.adoptPublishedSnapshotLocked(&next, pub, "test-partial", false, 0)
		return m.pendingHAStateReplay
	}

	standbyGroups := map[int]HAGroupStatus{
		0: {RGID: 0, Active: false},
		1: {RGID: 1, Active: false},
	}
	if !runAdopt(t, true, 0, false, standbyGroups) {
		t.Fatal("adoptPublishedSnapshotLocked did not arm pendingHAStateReplay for fresh clustered helper (#19354)")
	}
	if runAdopt(t, false, 0, false, nil) {
		t.Fatal("adoptPublishedSnapshotLocked armed pendingHAStateReplay on standalone manager")
	}
	if runAdopt(t, true, 0, false, map[int]HAGroupStatus{}) {
		t.Fatal("adoptPublishedSnapshotLocked armed pendingHAStateReplay with empty m.haGroups")
	}
	if runAdopt(t, true, 7, false, standbyGroups) {
		t.Fatal("adoptPublishedSnapshotLocked armed pendingHAStateReplay when publishedSnapshot != 0 and wasDebt == false")
	}
	if runAdopt(t, true, 0, true, standbyGroups) {
		t.Fatal("adoptPublishedSnapshotLocked armed pendingHAStateReplay when helperHAStatePublished already true")
	}
}

// TestStopInternalNilProcClearsHAWatchdogIPCSynced19354 pins the m.proc == nil
// arm of stopInternalLocked independently of resetAfterHelperGoneLocked.
func TestStopInternalNilProcClearsHAWatchdogIPCSynced19354(t *testing.T) {
	helper := newStandbyHelper19354()
	m, _ := newStandbyManager19354(t, true, helper)

	m.mu.Lock()
	if len(m.haWatchdogIPCSynced) == 0 {
		m.mu.Unlock()
		t.Fatal("setup: haWatchdogIPCSynced must be populated before stopInternalLocked")
	}
	m.proc = nil
	m.stopInternalLocked(true)
	remaining := len(m.haWatchdogIPCSynced)
	m.mu.Unlock()

	if remaining != 0 {
		t.Fatalf("stopInternalLocked(proc==nil) left %d haWatchdogIPCSynced entries, want 0 (#19354)", remaining)
	}
}

// TestPollHABackstopPublishesInitialInventoryWithZeroActiveRGs19354 pins the
// pollHABackstopLocked defense-in-depth leg of #19354: when a clustered helper
// holds a published snapshot (publishedSnapshot > 0) and has never acknowledged
// an HA inventory (!helperHAStatePublished), pollHABackstopLocked must publish
// update_ha_state even when all active signatures are "" (0 active RGs) and
// even inside the steady-state post-activate / 5s throttles. Once published,
// matching "" == "" signatures return to steady-state silence.
func TestPollHABackstopPublishesInitialInventoryWithZeroActiveRGs19354(t *testing.T) {
	helper := newStandbyHelper19354()
	m, _ := newStandbyManager19354(t, true, helper)

	m.mu.Lock()
	helper.lastSnapshotGen = 7
	m.helperHAStatePublished = false
	m.haWatchdogHelperInventory = nil
	// Set both steady-state throttles to "just fired" to verify initial
	// inventory publication is exempt.
	m.lastRGActivateTime = time.Now()
	m.lastHASyncTime = time.Now()
	m.pollHABackstopLocked(nil, "", false)
	published := m.helperHAStatePublished
	m.mu.Unlock()

	if !published {
		t.Fatal("pollHABackstopLocked did not publish initial HA inventory for 0-active-RG standby")
	}
	helper.mu.Lock()
	firstCount := len(helper.updateHARequests)
	storedCopy := append([]HAGroupStatus(nil), helper.storedHA...)
	helper.mu.Unlock()
	if firstCount != 1 {
		t.Fatalf("initial pollHABackstopLocked sent %d update_ha_state requests, want 1", firstCount)
	}

	// Steady-state control: once helperHAStatePublished=true, matching "" == ""
	// signatures must not send redundant control-socket IPCs.
	m.mu.Lock()
	m.lastRGActivateTime = time.Time{}
	m.lastHASyncTime = time.Time{}
	m.pollHABackstopLocked(storedCopy, "", false)
	m.mu.Unlock()

	helper.mu.Lock()
	secondCount := len(helper.updateHARequests)
	helper.mu.Unlock()
	if secondCount != 1 {
		t.Fatalf("steady-state pollHABackstopLocked sent %d update_ha_state requests, want still 1", secondCount)
	}
}

// TestStandaloneAndActiveRGUnaffected19354 verifies that #19354 leaves
// standalone (!clusterHA) restarts untouched and keeps steady-state active-RG
// heartbeat refreshes on the off-lock session fast path.
func TestStandaloneAndActiveRGUnaffected19354(t *testing.T) {
	t.Run("standalone-restart-never-arms-ha-replay-or-sends-ha-state", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, false, helper)

		m.mu.Lock()
		m.resetAfterHelperGoneLocked()
		helper.resetForRespawn()
		m.procGen++
		m.lastStatus = helper.statusLocked()
		if err := m.syncSnapshotLocked(); err != nil {
			m.mu.Unlock()
			t.Fatalf("standalone syncSnapshotLocked after restart: %v", err)
		}
		m.pollHABackstopLocked(nil, "", false)
		if err := m.syncDesiredForwardingStateLocked(); err != nil {
			m.mu.Unlock()
			t.Fatalf("standalone syncDesiredForwardingStateLocked: %v", err)
		}
		pending := m.pendingHAStateReplay
		haPublished := m.helperHAStatePublished
		armed := m.lastStatus.ForwardingArmed
		m.mu.Unlock()

		if pending {
			t.Fatal("standalone restart unexpectedly armed pendingHAStateReplay")
		}
		if haPublished {
			t.Fatal("standalone restart unexpectedly set helperHAStatePublished")
		}
		if !armed {
			t.Fatal("standalone restart did not arm forwarding")
		}
		helper.mu.Lock()
		haCount := len(helper.updateHARequests)
		helper.mu.Unlock()
		if haCount != 0 {
			t.Fatalf("standalone restart sent %d update_ha_state requests, want 0", haCount)
		}
	})

	t.Run("active-rg-steady-state-stays-on-session-fast-path", func(t *testing.T) {
		helper := newStandbyHelper19354()
		m, _ := newStandbyManager19354(t, true, helper)

		m.mu.Lock()
		helper.lastSnapshotGen = 7
		helper.storedHA = []HAGroupStatus{
			{RGID: 0, Active: false, WatchdogTimestamp: 1000},
			{RGID: 1, Active: true, WatchdogTimestamp: 1000},
		}
		m.haGroups[1] = HAGroupStatus{RGID: 1, Active: true, WatchdogTimestamp: 1000}
		m.haWatchdogHelperInventory = append([]HAGroupStatus(nil), helper.storedHA...)
		m.markHAWatchdogIPCSyncedLocked()
		m.publishHAWatchdogSnapshotLocked()
		m.mu.Unlock()

		if err := m.UpdateHAWatchdog(1, 1004); err != nil {
			t.Fatalf("active-RG steady-state UpdateHAWatchdog: %v", err)
		}
		helper.mu.Lock()
		sessionCalls := helper.sessionCalls
		controlHACalls := len(helper.updateHARequests)
		helper.mu.Unlock()
		if sessionCalls != 1 {
			t.Fatalf("active-RG steady-state sessionCalls = %d, want 1", sessionCalls)
		}
		if controlHACalls != 0 {
			t.Fatalf("active-RG steady-state control update_ha_state calls = %d, want 0", controlHACalls)
		}
	})
}
