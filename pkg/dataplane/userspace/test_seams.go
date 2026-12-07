package userspace

import (
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
)

// NewSessionInventoryOverflowManagerForTest creates a ready-shaped manager
// with one latched worker repair overflow. It lets cluster tests drive the
// real inventory-request and replay callbacks without starting a helper.
func NewSessionInventoryOverflowManagerForTest(eventStream *EventStream) *Manager {
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.procGen = 19
	m.clusterHA = true
	m.setModeLocked(ModeUserspaceCompat)
	m.lastStatus = ProcessStatus{
		Enabled:         true,
		ForwardingArmed: true,
		Capabilities:    UserspaceCapabilities{ForwardingSupported: true},
	}
	m.xskLivenessProven = true
	m.eventStream = eventStream
	m.helperHAStatePublished = true
	m.haGroups = map[int]HAGroupStatus{1: {RGID: 1, Active: false}}
	m.sessionRepairOverflowErr = "test worker repair overflow"
	m.sessionRepairOverflowGen = m.procGen
	m.publishXSKLivenessProvenLocked()
	return m
}

const policySnapshotRecoveryApplySnapshotTypeForTest = "apply_snapshot"

// PolicySnapshotRecoveryFixtureForTest drives a Manager synchronously with a
// scripted helper. This file exists only for cross-package tests; constructing
// or calling the fixture from a test explicitly drives its isolated Manager.
type PolicySnapshotRecoveryFixtureForTest struct {
	manager *Manager
	ctrl    *policyRecoveryCtrlMapForTest

	sends            int
	neighborSends    int
	helperGeneration uint64
	loseNextAck      bool
	neighborChanged  bool
}

// PolicySnapshotRecoveryStateForTest is the observable state of the recovery
// fixture, limited to publication, control-gate, and neighbor-update results.
type PolicySnapshotRecoveryStateForTest struct {
	Sends         int
	NeighborSends int
	Unknown       bool
	Pending       bool
	CtrlHeld      bool
	Published     uint64
	Retained      uint64
	Stamp         uint64
	CtrlEnabled   uint32
}

type policyRecoveryCtrlMapForTest struct {
	value userspaceCtrlValue
	have  bool
}

func (m *policyRecoveryCtrlMapForTest) Lookup(_ interface{}, valueOut interface{}) error {
	if !m.have {
		return ebpf.ErrKeyNotExist
	}
	*valueOut.(*userspaceCtrlValue) = m.value
	return nil
}

func (m *policyRecoveryCtrlMapForTest) Update(_ interface{}, value interface{}, _ ebpf.MapUpdateFlags) error {
	m.value = value.(userspaceCtrlValue)
	m.have = true
	return nil
}

type policyRecoveryBindingsMapForTest struct{}

func (*policyRecoveryBindingsMapForTest) Lookup(_, _ interface{}) error {
	return ebpf.ErrKeyNotExist
}

func (*policyRecoveryBindingsMapForTest) Update(_, _ interface{}, _ ebpf.MapUpdateFlags) error {
	return nil
}

func (f *PolicySnapshotRecoveryFixtureForTest) statusLocked() ProcessStatus {
	return ProcessStatus{
		Enabled: true,
		Workers: 1,
		Bindings: []BindingStatus{{
			Slot: 0, QueueID: 0, WorkerID: 0, Interface: "ge-0-0-1",
			Ifindex: 7, Registered: true, Armed: true, Ready: true, Bound: true,
			RXPackets: 1000,
		}},
		NeighborGeneration:            1,
		ConfigSnapshotProtocolVersion: ProtocolVersion,
		LastSnapshotGeneration:        f.helperGeneration,
	}
}

// NewPolicySnapshotRecoveryFixtureForTest creates a map-free Manager with an
// initial published generation and a retained full snapshot. The supplied
// socket is used only by the real session-list request path.
func NewPolicySnapshotRecoveryFixtureForTest(oldCfg, nextCfg *config.Config, socket string) *PolicySnapshotRecoveryFixtureForTest {
	m := New()
	f := &PolicySnapshotRecoveryFixtureForTest{
		manager:          m,
		ctrl:             &policyRecoveryCtrlMapForTest{},
		helperGeneration: 6,
	}
	m.proc = &exec.Cmd{Process: &os.Process{}}
	m.cfg.ControlSocket = socket
	m.syncCancel = func() {}
	m.helperStatusCtrlMapHook = f.ctrl
	m.helperStatusBindingsMapHook = &policyRecoveryBindingsMapForTest{}
	m.failClosedCtrlMapHook = f.ctrl
	m.disableCtrlMapHook = f.ctrl
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.xskLivenessProven = true
	m.neighborsPrewarmed = true
	m.initialCtrlCleanupDone = true
	m.appliedSnapshot = appliedSnapshot{Config: oldCfg, Generation: 6}
	m.lastSnapshot = &ConfigSnapshot{Version: ProtocolVersion, Generation: 7, Config: nextCfg}
	m.generation = 7
	m.publishedSnapshot = 6
	m.publishXSKLivenessProvenLocked()
	m.pendingFullSnapshotMetadata = true
	m.lastStatus = f.statusLocked()
	m.helperStatusObserved = true
	m.neighborSnapshotBuilder = func(*config.Config) []NeighborSnapshot {
		if !f.neighborChanged {
			return nil
		}
		return []NeighborSnapshot{{
			Ifindex: 7, IP: "192.0.2.2", MAC: "02:00:00:00:00:02", State: "reachable",
		}}
	}
	m.controlRequestHook = func(req ControlRequest, out *ProcessStatus) error {
		if req.Type == policySnapshotRecoveryApplySnapshotTypeForTest {
			f.sends++
			f.helperGeneration = req.Snapshot.Generation
			if f.loseNextAck {
				f.loseNextAck = false
				return io.ErrUnexpectedEOF
			}
		}
		if req.Type == "update_neighbors" {
			f.neighborSends++
		}
		if out != nil {
			*out = f.statusLocked()
			if req.Type == "update_neighbors" {
				applied := true
				out.ManagerNeighborGeneration = req.NeighborGeneration
				out.NeighborReplaceApplied = &applied
			}
		}
		return nil
	}
	return f
}

// ManagerForTest returns the fixture Manager so a daemon test can attach the
// actual Manager to its local RuntimeDataPlane adapter and install the real
// prepublish callback.
func (f *PolicySnapshotRecoveryFixtureForTest) ManagerForTest() *Manager {
	return f.manager
}

// ScriptLostNextApplyAckForTest makes the next apply_snapshot request reach
// the scripted helper but lose its acknowledgement.
func (f *PolicySnapshotRecoveryFixtureForTest) ScriptLostNextApplyAckForTest() {
	f.manager.mu.Lock()
	f.loseNextAck = true
	f.manager.mu.Unlock()
}

// TickForTest runs one real Manager status and deferred-publication turn
// synchronously, without starting its background status loop.
func (f *PolicySnapshotRecoveryFixtureForTest) TickForTest() (bool, error) {
	m := f.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	status := f.statusLocked()
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return false, err
	}
	prepared := m.prepareDeferredPolicySnapshotLocked()
	if !prepared {
		return false, nil
	}
	return true, m.syncSnapshotLocked()
}

// RegenerateNeighborForTest performs a real neighbor snapshot regeneration
// using a newly reachable row and the scripted successful update response.
func (f *PolicySnapshotRecoveryFixtureForTest) RegenerateNeighborForTest() {
	f.manager.mu.Lock()
	f.neighborChanged = true
	f.manager.mu.Unlock()
	f.manager.RegenerateNeighborSnapshot()
}

// StateForTest snapshots the fixture's recovery state under Manager.mu.
func (f *PolicySnapshotRecoveryFixtureForTest) StateForTest() PolicySnapshotRecoveryStateForTest {
	m := f.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	return PolicySnapshotRecoveryStateForTest{
		Sends:         f.sends,
		NeighborSends: f.neighborSends,
		Unknown:       m.applySnapshotOutcomeUnknown,
		Pending:       m.pendingFullSnapshotMetadata,
		CtrlHeld:      m.ctrlMustStayDisabledLocked(true),
		Published:     m.publishedSnapshot,
		Retained:      m.lastSnapshot.Generation,
		Stamp:         m.policySnapshotPrepublishGeneration,
		CtrlEnabled:   f.ctrl.value.Enabled,
	}
}

// ResolveIngressFoldForTesting resolves a peer fold through the currently
// installed ingress fold resolver under Manager.mu, exactly as the import
// path does (including the #15263 snapshot fence). It lets daemon-level
// cells observe that a link-refresh rebuild replaced the apply-time
// closure without a helper round trip.
func (m *Manager) ResolveIngressFoldForTesting(fold uint32) (uint32, uint16, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolveIngressFoldLocked(fold)
}

// ReleaseHeldRGsForTesting fires the wired #18620 release hook for rgIDs
// under Manager.mu, exactly as adoptHelperInventoryLocked does when an
// acknowledged inventory drops them from the connected-row hold. It lets
// daemon-level cells prove the hook is wired and republishes, without a
// helper round trip. A Manager with no hook wired does nothing.
func (m *Manager) ReleaseHeldRGsForTesting(rgIDs []int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.heldRGReleaseFn != nil {
		m.heldRGReleaseFn(rgIDs)
	}
}

// NewModeManagerForTest returns a fresh Manager whose runtime mode is mode,
// published through setModeLocked like every production writer (#18711).
func NewModeManagerForTest(mode DataplaneMode) *Manager {
	m := New()
	m.mu.Lock()
	m.setModeLocked(mode)
	m.mu.Unlock()
	return m
}

// HoldMuForTest takes the Manager's mu and returns its release, so a cell can
// stand in for a holder sitting in a round trip against a wedged helper (an
// abandoned UpdateRGActive, #18711).
func (m *Manager) HoldMuForTest() (release func()) {
	m.mu.Lock()
	return m.mu.Unlock
}

// BringUpRetryFixtureForTest drives a real Manager through a failed
// syncSnapshotLocked binding-plan restart so cross-package daemon tests can
// verify LegacyDataPlaneAdapter -> reassertTransitGate -> cluster RG weights
// and helper-down demotion surfaces end-to-end without mocks (#19267).
type BringUpRetryFixtureForTest struct {
	manager    *Manager
	mu         sync.Mutex
	bringUpErr error
	retries    []func()
	nextIdx    int
}

// NewBringUpRetryFixtureForTest builds a Manager with a live supervised
// stand-in child, a published snapshot whose binding plan differs from the
// retained snapshot, and a failing restartBringupHook.
func NewBringUpRetryFixtureForTest(bringUpErr error) (*BringUpRetryFixtureForTest, error) {
	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	m := New()
	m.setModeLocked(ModeUserspaceCompat)
	m.disableCtrlMapHook = &policyRecoveryCtrlMapForTest{
		value: userspaceCtrlValue{Enabled: 1},
		have:  true,
	}
	f := &BringUpRetryFixtureForTest{
		manager:    m,
		bringUpErr: bringUpErr,
	}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		if req.Type == "shutdown" && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return nil
	}
	m.restartBringupHook = func(config.UserspaceConfig) error {
		f.mu.Lock()
		err := f.bringUpErr
		f.mu.Unlock()
		return err
	}
	m.restartTimerFn = func(_ time.Duration, fn func()) {
		f.mu.Lock()
		f.retries = append(f.retries, fn)
		f.mu.Unlock()
	}
	m.mu.Lock()
	m.proc = cmd
	m.startHelperSupervisorLocked(cmd)
	m.publishedSnapshot = 8
	m.publishedPlanKey = "plan-before-restart"
	m.xskLivenessProven = true
	m.lastSnapshot = &ConfigSnapshot{
		Generation: 9,
		Userspace:  config.UserspaceConfig{Workers: 2},
	}
	m.mu.Unlock()
	return f, nil
}

// ManagerForTest returns the fixture's real Manager.
func (f *BringUpRetryFixtureForTest) ManagerForTest() *Manager {
	return f.manager
}

// TriggerBindingPlanRestartForTest runs the real syncSnapshotLocked binding-plan
// restart path under Manager.mu.
func (f *BringUpRetryFixtureForTest) TriggerBindingPlanRestartForTest() error {
	f.manager.mu.Lock()
	defer f.manager.mu.Unlock()
	return f.manager.syncSnapshotLocked()
}

// FireNextRetryForTest invokes the next captured supervisor retry callback
// synchronously, returning false when no unconsumed retry is pending.
func (f *BringUpRetryFixtureForTest) FireNextRetryForTest() bool {
	f.mu.Lock()
	if f.nextIdx >= len(f.retries) {
		f.mu.Unlock()
		return false
	}
	fn := f.retries[f.nextIdx]
	f.nextIdx++
	f.mu.Unlock()
	fn()
	return true
}

// FireLastRetryForTest re-invokes the most recently captured supervisor retry
// callback so tests can verify generation fencing after Manager.Close().
func (f *BringUpRetryFixtureForTest) FireLastRetryForTest() bool {
	f.mu.Lock()
	if len(f.retries) == 0 {
		f.mu.Unlock()
		return false
	}
	fn := f.retries[len(f.retries)-1]
	f.mu.Unlock()
	fn()
	return true
}

// SeedInterfaceCountersStateForTest seeds a Manager's cached helper status and
// retained config snapshot so cross-package tests (e.g., pkg/api Prometheus
// collector regressions) can exercise the real LegacyDataPlaneAdapter ->
// Manager.ReadInterfaceCounters path without spawning a helper process.
func (m *Manager) SeedInterfaceCountersStateForTest(status *ProcessStatus, snapshot *ConfigSnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSnapshot = snapshot
	m.publishBindingIfindexViewLocked()
	if status == nil {
		m.helperStatusView.Store(nil)
		return
	}
	cp := *status
	m.helperStatusView.Store(&cp)
}

// SeedPolicyCountersStateForTest seeds a Manager's retained config snapshot
// and helper-published per-rule policy counters (with bpfShim cleared) so
// cross-package tests (CLI, gRPC, REST, Prometheus) can exercise the real
// ReadAllPolicyCounters and ReadPolicyCounters paths without spawning a
// helper process (#19413).
func (m *Manager) SeedPolicyCountersStateForTest(cfg *config.Config, counters []PolicyRuleCounterStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bpfShim = nil
	if cfg != nil {
		m.lastSnapshot = &ConfigSnapshot{Config: cfg}
	} else {
		m.lastSnapshot = nil
	}
	m.lastStatus.PolicyRuleCounters = append([]PolicyRuleCounterStatus(nil), counters...)
}
