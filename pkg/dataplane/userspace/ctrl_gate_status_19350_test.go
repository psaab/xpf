package userspace

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func armedFreshHelperStatus19350(now time.Time) ProcessStatus {
	st := *readyHelperStatus()
	st.PID = 4242
	st.Enabled = true
	st.ForwardingArmed = true
	st.Capabilities.ForwardingSupported = true
	st.WorkerHeartbeats = []time.Time{now.Add(-100 * time.Millisecond)}
	return st
}

func TestManagerStatusStampsCtrlGateHolds19350(t *testing.T) {
	t.Run("healthy enabled", func(t *testing.T) {
		now := time.Now()
		m, ctrl := seamedManager(t)
		m.mu.Lock()
		m.xskLivenessProven = true
		st := armedFreshHelperStatus19350(now)
		err := m.applyHelperStatusLocked(&st)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusLocked: %v", err)
		}
		if ctrl.stored.Enabled != 1 {
			t.Fatalf("ctrl.Enabled = %d, want 1", ctrl.stored.Enabled)
		}
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !got.CtrlGateKnown || !got.CtrlEnabled || !got.XSKLivenessProven ||
			got.XSKLivenessFailed || got.PendingHAStateReplay || got.IntentionalStandby ||
			len(got.CtrlHoldReasons) != 0 {
			t.Fatalf("healthy Status ctrl gate = known:%v enabled:%v proven:%v failed:%v replay:%v standby:%v reasons:%v",
				got.CtrlGateKnown, got.CtrlEnabled, got.XSKLivenessProven,
				got.XSKLivenessFailed, got.PendingHAStateReplay, got.IntentionalStandby, got.CtrlHoldReasons)
		}
	})

	t.Run("xsk liveness failed holds ctrl disabled and stamps reason", func(t *testing.T) {
		now := time.Now()
		m, ctrl := seamedManager(t)
		m.mu.Lock()
		m.xskLivenessFailed = true
		st := armedFreshHelperStatus19350(now)
		err := m.applyHelperStatusLocked(&st)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusLocked: %v", err)
		}
		if ctrl.stored.Enabled != 0 {
			t.Fatalf("ctrl.Enabled = %d, want 0", ctrl.stored.Enabled)
		}
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !got.CtrlGateKnown || got.CtrlEnabled || !got.XSKLivenessFailed {
			t.Fatalf("Status ctrl gate = known:%v enabled:%v xskFailed:%v, want true/false/true",
				got.CtrlGateKnown, got.CtrlEnabled, got.XSKLivenessFailed)
		}
		if !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonXSKLivenessFailed) {
			t.Fatalf("CtrlHoldReasons = %v, want %q", got.CtrlHoldReasons, ctrlHoldReasonXSKLivenessFailed)
		}
	})

	t.Run("snapshot retry debt holds ctrl disabled and stamps generation", func(t *testing.T) {
		now := time.Now()
		m, ctrl := seamedManager(t)
		m.mu.Lock()
		m.xskLivenessProven = true
		m.applySnapshotOutcomeUnknown = true
		m.lastSnapshot = &ConfigSnapshot{Generation: 9}
		m.publishedSnapshot = 8
		st := armedFreshHelperStatus19350(now)
		err := m.applyHelperStatusLocked(&st)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusLocked: %v", err)
		}
		if ctrl.stored.Enabled != 0 {
			t.Fatalf("ctrl.Enabled = %d, want 0", ctrl.stored.Enabled)
		}
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !got.CtrlGateKnown || got.CtrlEnabled || !got.SnapshotRetryDebt || got.SnapshotRetryDebtGeneration != 9 {
			t.Fatalf("Status = known:%v enabled:%v debt:%v gen:%d",
				got.CtrlGateKnown, got.CtrlEnabled, got.SnapshotRetryDebt, got.SnapshotRetryDebtGeneration)
		}
		if !hasReasonSubstr(got.CtrlHoldReasons, "generation 9 unpublished") {
			t.Fatalf("CtrlHoldReasons = %v, want generation 9 unpublished", got.CtrlHoldReasons)
		}
	})

	t.Run("pending HA state replay holds ctrl disabled and stamps flag", func(t *testing.T) {
		now := time.Now()
		m, ctrl := seamedManager(t)
		m.mu.Lock()
		m.xskLivenessProven = true
		m.pendingHAStateReplay = true
		st := armedFreshHelperStatus19350(now)
		err := m.applyHelperStatusLocked(&st)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusLocked: %v", err)
		}
		if ctrl.stored.Enabled != 0 {
			t.Fatalf("ctrl.Enabled = %d, want 0", ctrl.stored.Enabled)
		}
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !got.CtrlGateKnown || got.CtrlEnabled || !got.PendingHAStateReplay {
			t.Fatalf("Status = known:%v enabled:%v replay:%v, want true/false/true",
				got.CtrlGateKnown, got.CtrlEnabled, got.PendingHAStateReplay)
		}
		if !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonPendingHAReplay) {
			t.Fatalf("CtrlHoldReasons = %v, want %q", got.CtrlHoldReasons, ctrlHoldReasonPendingHAReplay)
		}
	})

	t.Run("RG transition and unmet readiness stamp explicit hold reasons", func(t *testing.T) {
		now := time.Now()
		m, ctrl := seamedManager(t)
		m.mu.Lock()
		m.rgTransitionInFlight.Store(true)
		st := armedFreshHelperStatus19350(now)
		err := m.applyHelperStatusLocked(&st)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusLocked: %v", err)
		}
		if ctrl.stored.Enabled != 0 {
			t.Fatalf("ctrl.Enabled = %d, want 0 during RG transition", ctrl.stored.Enabled)
		}
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonRGTransition) {
			t.Fatalf("CtrlHoldReasons = %v, want %q", got.CtrlHoldReasons, ctrlHoldReasonRGTransition)
		}

		// Clear RG transition, drop neighbor sync -> unmet readiness reason.
		m.mu.Lock()
		m.rgTransitionInFlight.Store(false)
		st2 := armedFreshHelperStatus19350(now)
		st2.NeighborGeneration = 0
		err = m.applyHelperStatusLocked(&st2)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusLocked (neighbor=0): %v", err)
		}
		if ctrl.stored.Enabled != 0 {
			t.Fatalf("ctrl.Enabled = %d, want 0 before neighbor sync", ctrl.stored.Enabled)
		}
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonNeighborsNotReady) {
			t.Fatalf("CtrlHoldReasons = %v, want %q", got.CtrlHoldReasons, ctrlHoldReasonNeighborsNotReady)
		}
	})

	t.Run("fail-closed apply error surfaces immediately on Status and CachedStatus", func(t *testing.T) {
		now := time.Now()
		m, _ := seamedManager(t)
		bindingsMap := &toggleFailBindingsMap19492{}
		m.helperStatusBindingsMapHook = bindingsMap
		m.mu.Lock()
		m.xskLivenessProven = true
		st := armedFreshHelperStatus19350(now)
		if err := m.applyHelperStatusLocked(&st); err != nil {
			m.mu.Unlock()
			t.Fatalf("initial apply: %v", err)
		}
		bindingsMap.fail.Store(true)
		st2 := armedFreshHelperStatus19350(now)
		err := m.applyHelperStatusLocked(&st2)
		m.mu.Unlock()
		if err == nil {
			t.Fatal("expected apply error when bindingsMap fails")
		}
		got, sErr := m.Status()
		if sErr != nil {
			t.Fatalf("Status: %v", sErr)
		}
		if !got.CtrlGateKnown || got.CtrlEnabled {
			t.Fatalf("Status after fail-closed apply = known:%v enabled:%v, want true/false",
				got.CtrlGateKnown, got.CtrlEnabled)
		}
		if !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonFailedClosed) {
			t.Fatalf("CtrlHoldReasons = %v, want %q", got.CtrlHoldReasons, ctrlHoldReasonFailedClosed)
		}
		cached, ok := m.CachedStatus()
		if !ok || cached.CtrlEnabled || !slices.Contains(cached.CtrlHoldReasons, ctrlHoldReasonFailedClosed) {
			t.Fatalf("CachedStatus after fail-closed apply = ok:%v enabled:%v reasons:%v",
				ok, cached.CtrlEnabled, cached.CtrlHoldReasons)
		}
		// Recovery clears ctrlFailedClosed and restores CtrlEnabled=true.
		bindingsMap.fail.Store(false)
		m.mu.Lock()
		st3 := armedFreshHelperStatus19350(now)
		err = m.applyHelperStatusLocked(&st3)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("recovery apply: %v", err)
		}
		got, sErr = m.Status()
		if sErr != nil {
			t.Fatalf("Status after recovery: %v", sErr)
		}
		if !got.CtrlEnabled || len(got.CtrlHoldReasons) != 0 {
			t.Fatalf("Status after recovery = enabled:%v reasons:%v, want true/empty",
				got.CtrlEnabled, got.CtrlHoldReasons)
		}
	})

	t.Run("intentional healthy passive HA standby vs incomplete or degraded standby", func(t *testing.T) {
		m, ctrl := seamedManager(t)
		m.mu.Lock()
		m.clusterHA = true
		m.helperHAStatePublished = true
		m.lastSnapshot = &ConfigSnapshot{
			Generation: 1,
			Config:     &config.Config{},
		}
		m.publishedSnapshot = 1
		m.haGroups[0] = HAGroupStatus{RGID: 0, Active: false}
		st := ProcessStatus{
			PID:              4242,
			Workers:          1,
			Enabled:          false,
			ForwardingArmed:  false,
			Capabilities:     UserspaceCapabilities{ForwardingSupported: true},
			WorkerHeartbeats: nil, // real disarmed standby stops AF_XDP workers
		}
		err := m.applyHelperStatusLocked(&st)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("standby apply: %v", err)
		}
		if ctrl.stored.Enabled != 0 {
			t.Fatalf("standby ctrl.Enabled = %d, want 0", ctrl.stored.Enabled)
		}
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !got.CtrlGateKnown || got.CtrlEnabled || !got.IntentionalStandby || len(got.CtrlHoldReasons) != 0 {
			t.Fatalf("healthy passive standby = known:%v enabled:%v standby:%v reasons:%v",
				got.CtrlGateKnown, got.CtrlEnabled, got.IntentionalStandby, got.CtrlHoldReasons)
		}

		// Before HA inventory is published: MUST NOT mark IntentionalStandby.
		m.mu.Lock()
		m.helperHAStatePublished = false
		stNoHA := st
		err = m.applyHelperStatusLocked(&stNoHA)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("no-HA-inventory apply: %v", err)
		}
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if got.IntentionalStandby || len(got.CtrlHoldReasons) == 0 {
			t.Fatalf("unacked HA inventory standby = standby:%v reasons:%v, want false/non-empty",
				got.IntentionalStandby, got.CtrlHoldReasons)
		}

		// Before snapshot is published (lastSnapshot==nil) with data RG present:
		// MUST NOT mark IntentionalStandby.
		m.mu.Lock()
		m.helperHAStatePublished = true
		m.lastSnapshot = nil
		m.publishedSnapshot = 0
		m.haGroups[1] = HAGroupStatus{RGID: 1, Active: false}
		stNoSnap := st
		err = m.applyHelperStatusLocked(&stNoSnap)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("no-snapshot data-RG apply: %v", err)
		}
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if got.IntentionalStandby || len(got.CtrlHoldReasons) == 0 {
			t.Fatalf("pre-snapshot data-RG standby = standby:%v reasons:%v, want false/non-empty",
				got.IntentionalStandby, got.CtrlHoldReasons)
		}

		// With published snapshot + RG1 in haGroups (even without cluster config on
		// snapshot): RGID > 0 rejects IntentionalStandby.
		m.mu.Lock()
		m.lastSnapshot = &ConfigSnapshot{Generation: 2, Config: &config.Config{}}
		m.publishedSnapshot = 2
		stRG1 := st
		err = m.applyHelperStatusLocked(&stRG1)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("RG1 standby apply: %v", err)
		}
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if got.IntentionalStandby || len(got.CtrlHoldReasons) == 0 {
			t.Fatalf("RG1 standby = standby:%v reasons:%v, want false/non-empty",
				got.IntentionalStandby, got.CtrlHoldReasons)
		}

		// With configured data RG on snapshot, passive standby MUST be armed.
		m.mu.Lock()
		delete(m.haGroups, 1)
		m.lastSnapshot = &ConfigSnapshot{
			Generation: 3,
			Config: &config.Config{
				Chassis: config.ChassisConfig{
					Cluster: &config.ClusterConfig{
						RedundancyGroups: []*config.RedundancyGroup{{ID: 1}},
					},
				},
			},
		}
		m.publishedSnapshot = 3
		stWithDataRG := st
		err = m.applyHelperStatusLocked(&stWithDataRG)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("data-RG standby apply: %v", err)
		}
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if got.IntentionalStandby || len(got.CtrlHoldReasons) == 0 {
			t.Fatalf("disarmed data-RG standby = standby:%v reasons:%v, want false/non-empty",
				got.IntentionalStandby, got.CtrlHoldReasons)
		}

		// Unsupported capabilities on passive standby must NOT read as healthy standby.
		m.mu.Lock()
		m.lastSnapshot = &ConfigSnapshot{Generation: 4, Config: &config.Config{}}
		m.publishedSnapshot = 4
		stUnsupported := st
		stUnsupported.Capabilities = UserspaceCapabilities{
			ForwardingSupported: false,
			UnsupportedReasons:  []string{"persistent SNAT under HA"},
		}
		err = m.applyHelperStatusLocked(&stUnsupported)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("unsupported standby apply: %v", err)
		}
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if got.IntentionalStandby {
			t.Fatal("unsupported capabilities standby wrongly marked IntentionalStandby")
		}
		if !hasReasonSubstr(got.CtrlHoldReasons, "persistent SNAT under HA") {
			t.Fatalf("CtrlHoldReasons = %v, want unsupported reason", got.CtrlHoldReasons)
		}
	})
}

func TestManagerStatusCtrlFailedClosedClassifierError19350(t *testing.T) {
	now := time.Now()
	m, _ := seamedManager(t)
	failClassifier := false
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error {
		if failClassifier {
			return errors.New("injected classifier error")
		}
		return nil
	}
	m.mu.Lock()
	m.xskLivenessProven = true
	st := armedFreshHelperStatus19350(now)
	if err := m.applyHelperStatusLocked(&st); err != nil {
		m.mu.Unlock()
		t.Fatalf("initial apply: %v", err)
	}
	failClassifier = true
	st2 := armedFreshHelperStatus19350(now)
	err := m.applyHelperStatusLocked(&st2)
	m.mu.Unlock()
	if err == nil {
		t.Fatal("expected classifier error")
	}
	got, sErr := m.Status()
	if sErr != nil {
		t.Fatalf("Status: %v", sErr)
	}
	if got.CtrlEnabled || !strings.Contains(strings.Join(got.CtrlHoldReasons, "; "), ctrlHoldReasonFailedClosed) {
		t.Fatalf("Status after classifier fail-closed = enabled:%v reasons:%v", got.CtrlEnabled, got.CtrlHoldReasons)
	}
}

func TestDisableAndResetClearCtrlWasEnabledAndLinkCycleOverlays19350(t *testing.T) {
	now := time.Now()

	t.Run("disableUserspaceCtrlLocked clears ctrlWasEnabled", func(t *testing.T) {
		m, ctrl := seamedManager(t)
		m.disableCtrlMapHook = ctrl
		m.mu.Lock()
		m.xskLivenessProven = true
		st := armedFreshHelperStatus19350(now)
		if err := m.applyHelperStatusLocked(&st); err != nil {
			m.mu.Unlock()
			t.Fatalf("initial apply: %v", err)
		}
		if !m.ctrlWasEnabled {
			m.mu.Unlock()
			t.Fatal("premise broken: ctrlWasEnabled should be true after healthy apply")
		}
		if err := m.disableUserspaceCtrlLocked(); err != nil {
			m.mu.Unlock()
			t.Fatalf("disableUserspaceCtrlLocked: %v", err)
		}
		if m.ctrlWasEnabled {
			m.mu.Unlock()
			t.Fatal("disableUserspaceCtrlLocked left ctrlWasEnabled=true")
		}
		// Subsequent status publication must see CtrlEnabled=false.
		st2 := armedFreshHelperStatus19350(now)
		m.recordHelperStatusLocked(&st2)
		m.mu.Unlock()
		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if got.CtrlEnabled || len(got.CtrlHoldReasons) == 0 {
			t.Fatalf("Status after disableUserspaceCtrlLocked = enabled:%v reasons:%v, want false/non-empty",
				got.CtrlEnabled, got.CtrlHoldReasons)
		}
	})

	t.Run("disableCtrlBeforeTeardownLocked clears ctrlWasEnabled on error fallback", func(t *testing.T) {
		m, _ := seamedManager(t)
		m.disableCtrlMapHook = &fakeCtrlMap{updateErr: errors.New("ctrl write failed")}
		m.mu.Lock()
		m.ctrlWasEnabled = true
		err := m.disableCtrlBeforeTeardownLocked()
		stillEnabled := m.ctrlWasEnabled
		m.mu.Unlock()
		if err == nil {
			t.Fatal("expected error from disableCtrlBeforeTeardownLocked")
		}
		if stillEnabled {
			t.Fatal("disableCtrlBeforeTeardownLocked fallback left ctrlWasEnabled=true")
		}
	})

	t.Run("resetAfterHelperGoneLocked clears ctrlWasEnabled", func(t *testing.T) {
		m, _ := seamedManager(t)
		m.mu.Lock()
		m.ctrlWasEnabled = true
		m.resetAfterHelperGoneLocked()
		stillEnabled := m.ctrlWasEnabled
		m.mu.Unlock()
		if stillEnabled {
			t.Fatal("resetAfterHelperGoneLocked left ctrlWasEnabled=true")
		}
	})

	t.Run("active linkCycleLeaseUntil overlays degraded on Status and CachedStatus", func(t *testing.T) {
		m, _ := seamedManager(t)
		t.Cleanup(func() { m.releaseLinkCycleLease() })
		m.mu.Lock()
		m.xskLivenessProven = true
		st := armedFreshHelperStatus19350(now)
		if err := m.applyHelperStatusLocked(&st); err != nil {
			m.mu.Unlock()
			t.Fatalf("initial apply: %v", err)
		}
		m.acquireLinkCycleLease()
		m.mu.Unlock()

		got, err := m.Status()
		if err != nil {
			t.Fatalf("Status during link cycle: %v", err)
		}
		if !got.CtrlGateKnown || got.CtrlEnabled || !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonLinkCycle) {
			t.Fatalf("Status during link cycle = known:%v enabled:%v reasons:%v, want true/false/[%q]",
				got.CtrlGateKnown, got.CtrlEnabled, got.CtrlHoldReasons, ctrlHoldReasonLinkCycle)
		}
		cached, ok := m.CachedStatus()
		if !ok || cached.CtrlEnabled || !slices.Contains(cached.CtrlHoldReasons, ctrlHoldReasonLinkCycle) {
			t.Fatalf("CachedStatus during link cycle = ok:%v enabled:%v reasons:%v",
				ok, cached.CtrlEnabled, cached.CtrlHoldReasons)
		}

		// Releasing the lease restores the underlying cached healthy state.
		m.releaseLinkCycleLease()
		got, err = m.Status()
		if err != nil {
			t.Fatalf("Status after lease release: %v", err)
		}
		if !got.CtrlEnabled || slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonLinkCycle) {
			t.Fatalf("Status after lease release = enabled:%v reasons:%v, want true/no link-cycle reason",
				got.CtrlEnabled, got.CtrlHoldReasons)
		}
	})
}

func TestEnsureProcessPingStampsManagerCtrlState19350(t *testing.T) {
	now := time.Now()
	m, _ := seamedManager(t)
	m.mu.Lock()
	m.proc = selfProc(t)
	m.cfg = config.UserspaceConfig{ControlSocket: "/tmp/unused-19350.sock"}
	m.setModeLocked(ModeUserspaceStrict)
	m.configuredMode = ModeUserspaceStrict
	m.xskLivenessFailed = true
	m.pendingHAStateReplay = true
	m.applySnapshotOutcomeUnknown = true
	m.lastSnapshot = &ConfigSnapshot{Generation: 11}
	m.publishedSnapshot = 10
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type != "ping" {
			return errors.New("unexpected request: " + req.Type)
		}
		*status = armedFreshHelperStatus19350(now)
		return nil
	}
	err := m.ensureProcessLocked(m.cfg)
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("ensureProcessLocked warm ping: %v", err)
	}
	got, sErr := m.Status()
	if sErr != nil {
		t.Fatalf("Status after warm ping: %v", sErr)
	}
	if !got.CtrlGateKnown || got.CtrlEnabled || !got.XSKLivenessFailed ||
		!got.PendingHAStateReplay || !got.SnapshotRetryDebt || got.SnapshotRetryDebtGeneration != 11 {
		t.Fatalf("Status after warm ping lost manager ctrl state: known:%v enabled:%v xskFailed:%v replay:%v debt:%v gen:%d",
			got.CtrlGateKnown, got.CtrlEnabled, got.XSKLivenessFailed,
			got.PendingHAStateReplay, got.SnapshotRetryDebt, got.SnapshotRetryDebtGeneration)
	}
	if !slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonXSKLivenessFailed) ||
		!slices.Contains(got.CtrlHoldReasons, ctrlHoldReasonPendingHAReplay) ||
		!hasReasonSubstr(got.CtrlHoldReasons, "generation 11 unpublished") {
		t.Fatalf("CtrlHoldReasons after warm ping = %v, want xsk/replay/debt reasons", got.CtrlHoldReasons)
	}
}
