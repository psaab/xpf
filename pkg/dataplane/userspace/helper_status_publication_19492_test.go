package userspace

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

type toggleFailBindingsMap19492 struct {
	fail atomic.Bool
}

func (f *toggleFailBindingsMap19492) Lookup(_, _ interface{}) error { return ebpf.ErrKeyNotExist }
func (f *toggleFailBindingsMap19492) Update(_, _ interface{}, _ ebpf.MapUpdateFlags) error {
	if f.fail.Load() {
		return errors.New("injected userspace_bindings update failure")
	}
	return nil
}

func healthyAppliedStatus19492(pid int) ProcessStatus {
	st := *readyHelperStatus()
	st.PID = pid
	st.ForwardingArmed = true
	st.Capabilities.ForwardingSupported = true
	return st
}

// TestApplyFailureFailsClosedAndAgesCachedStatus19492 verifies #19492:
// when the helper keeps answering status polls cleanly but
// applyHelperStatusLocked persistently fails (bindingsMap.Update or
// classifier-map sync error) and drives userspace_ctrl.Enabled=0:
//   - cache-publication freshness (HelperStatusAgeAndStale / Status /
//     CachedStatus / LegacyDataPlaneAdapter) ages past helperWedgeMinSpan and
//     flips HelperStatusStale=true instead of stamping the frozen status fresh;
//   - answered-poll liveness (statusAnswerAge) stays fresh and no silence or
//     spurious wedge kill occurs;
//   - takeoverReadyForRGLocked / HATakeoverReadiness refuse takeover while
//     userspace_ctrl is failed closed even though frozen m.lastStatus.Enabled
//     remains true;
//   - once the error clears and a subsequent poll applies cleanly, ctrl
//     re-enables, publication freshness resets, and takeover readiness recovers.
func TestApplyFailureFailsClosedAndAgesCachedStatus19492(t *testing.T) {
	oldInterval := statusLoopInterval
	statusLoopInterval = 5 * time.Millisecond
	t.Cleanup(func() { statusLoopInterval = oldInterval })

	for _, tc := range []struct {
		name           string
		failBindings   bool
		failClassifier bool
	}{
		{name: "bindings_map_update_error", failBindings: true},
		{name: "classifier_map_sync_error", failClassifier: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, ctrl := seamedManager(t)
			m.proc = selfProc(t)
			m.procGen = 1
			m.eventStream = boundEventStream(t)
			m.setModeLocked(ModeUserspaceCompat)
			m.liveTrack.reset(m.procGen, time.Now().Add(-2*helperWedgeMinSpan), false)

			bindingsMap := &toggleFailBindingsMap19492{}
			m.helperStatusBindingsMapHook = bindingsMap
			var classifierFail atomic.Bool
			m.syncClassifierMapsHook = func(*ConfigSnapshot) error {
				if classifierFail.Load() {
					return errors.New("injected classifier map sync failure")
				}
				return nil
			}

			// Step 1: initial healthy status applies and enables userspace_ctrl.
			initial := healthyAppliedStatus19492(4242)
			m.mu.Lock()
			if err := m.applyHelperStatusLocked(&initial); err != nil {
				m.mu.Unlock()
				t.Fatalf("initial applyHelperStatusLocked: %v", err)
			}
			if !ctrl.haveStored || ctrl.stored.Enabled != 1 || !m.ctrlWasEnabled || m.ctrlFailedClosed {
				m.mu.Unlock()
				t.Fatalf("after initial apply: haveStored=%v ctrl.Enabled=%d ctrlWasEnabled=%v ctrlFailedClosed=%v, want enabled",
					ctrl.haveStored, ctrl.stored.Enabled, m.ctrlWasEnabled, m.ctrlFailedClosed)
			}
			m.mu.Unlock()

			if ready, reasons := m.TakeoverReady(); !ready {
				t.Fatalf("premise broken: healthy applied manager not takeover-ready: %v", reasons)
			}
			if age, stale := m.HelperStatusAgeAndStale(); age < 0 || stale {
				t.Fatalf("after initial apply age/stale = %s/%v, want fresh", age, stale)
			}

			// Step 2: inject persistent apply failure and backdate publication
			// past helperWedgeMinSpan (>30s elapsed without a new publication),
			// then drive real statusLoop polls that keep answering pollErr==nil.
			if tc.failBindings {
				bindingsMap.fail.Store(true)
			}
			if tc.failClassifier {
				classifierFail.Store(true)
			}
			m.liveTrack.notePublishedStatus(m.procGen, time.Now().Add(-helperWedgeMinSpan-time.Second))

			var wantPID atomic.Int32
			wantPID.Store(4242)
			var polls atomic.Int32
			m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
				if req.Type != "status" {
					return nil
				}
				*status = healthyAppliedStatus19492(int(wantPID.Load()))
				polls.Add(1)
				return nil
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.statusLoop(ctx, false)
			}()
			t.Cleanup(func() {
				cancel()
				<-done
			})

			deadline := time.Now().Add(2 * time.Second)
			for polls.Load() < 5 {
				if time.Now().After(deadline) {
					t.Fatalf("statusLoop only ran %d polls before timeout", polls.Load())
				}
				time.Sleep(2 * time.Millisecond)
			}

			// Verify fail-closed ctrl state under m.mu.
			m.mu.Lock()
			ctrlEnabled := ctrl.stored.Enabled
			ctrlWasEnabled := m.ctrlWasEnabled
			ctrlFailedClosed := m.ctrlFailedClosed
			cachedEnabled := m.lastStatus.Enabled
			m.mu.Unlock()
			if ctrlEnabled != 0 || ctrlWasEnabled || !ctrlFailedClosed {
				t.Fatalf("after persistent apply failure: ctrl.Enabled=%d ctrlWasEnabled=%v ctrlFailedClosed=%v, want 0/false/true",
					ctrlEnabled, ctrlWasEnabled, ctrlFailedClosed)
			}
			if !cachedEnabled {
				t.Fatal("premise broken: frozen cached status unexpectedly lost Enabled=true")
			}

			// Helper answered polls cleanly -> no wedge silence/kill, and
			// statusAnswerAge remains fresh.
			m.liveTrack.mu.Lock()
			silentTrips := m.liveTrack.silentTrips
			m.liveTrack.mu.Unlock()
			if silentTrips != 0 || m.HelperWedgeKills() != 0 {
				t.Fatalf("answered-but-unapplied polls triggered wedge evidence: silentTrips=%d kills=%d",
					silentTrips, m.HelperWedgeKills())
			}
			if ansAge := m.liveTrack.statusAnswerAge(time.Now(), true); ansAge < 0 || helperStatusStale(ansAge) {
				t.Fatalf("statusAnswerAge = %s, want fresh answered-poll liveness", ansAge)
			}

			// Cache publication freshness must report STALE on Manager,
			// LegacyDataPlaneAdapter, Status(), and CachedStatus().
			if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
				t.Fatalf("HelperStatusAgeAndStale() = %s/%v, want >=%s and stale=true",
					age, stale, helperWedgeMinSpan)
			}
			adapter := NewLegacyDataPlaneAdapter(m)
			if age, stale := adapter.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
				t.Fatalf("adapter.HelperStatusAgeAndStale() = %s/%v, want >=%s and stale=true",
					age, stale, helperWedgeMinSpan)
			}
			st, err := m.Status()
			if err != nil {
				t.Fatalf("Status(): %v", err)
			}
			if st.PID != 4242 || !st.HelperStatusAgeKnown || !st.HelperStatusStale || st.HelperStatusAge < helperWedgeMinSpan {
				t.Fatalf("Status() = pid:%d known:%v stale:%v age:%s, want frozen pid 4242 marked stale",
					st.PID, st.HelperStatusAgeKnown, st.HelperStatusStale, st.HelperStatusAge)
			}
			cached, ok := m.CachedStatus()
			if !ok || !cached.HelperStatusAgeKnown || !cached.HelperStatusStale || cached.HelperStatusAge < helperWedgeMinSpan {
				t.Fatalf("CachedStatus() = ok:%v known:%v stale:%v age:%s, want known/stale",
					ok, cached.HelperStatusAgeKnown, cached.HelperStatusStale, cached.HelperStatusAge)
			}

			// HA takeover readiness must refuse takeover while userspace_ctrl
			// is failed closed, using the bounded not_enabled blocker vocab.
			ready, reasons := m.TakeoverReady()
			if ready {
				t.Fatalf("TakeoverReady() = true while userspace_ctrl is failed closed (frozen lastStatus.Enabled=true)")
			}
			if !hasReasonSubstr(reasons, "not enabled") {
				t.Fatalf("TakeoverReady() reasons = %v, want a fail-closed not-enabled reason", reasons)
			}
			ha := m.HATakeoverReadiness()
			if ha.Ready {
				t.Fatalf("HATakeoverReadiness().Ready = true while ctrl failed closed: %+v", ha)
			}
			if !slices.Contains(ha.Blockers, HATakeoverBlockerNotEnabled) {
				t.Fatalf("HATakeoverReadiness().Blockers = %v, want %q", ha.Blockers, HATakeoverBlockerNotEnabled)
			}
			assertBlockersInVocab16730(t, ha.Blockers)

			// Step 3: clear the error and verify recovery on the next applied poll.
			wantPID.Store(5151)
			bindingsMap.fail.Store(false)
			classifierFail.Store(false)

			recoverDeadline := time.Now().Add(2 * time.Second)
			for {
				s, ok := m.CachedStatus()
				if ok && s.PID == 5151 && !s.HelperStatusStale {
					break
				}
				if time.Now().After(recoverDeadline) {
					t.Fatalf("status did not recover after apply error cleared: ok=%v pid=%d stale=%v age=%s",
						ok, s.PID, s.HelperStatusStale, s.HelperStatusAge)
				}
				time.Sleep(2 * time.Millisecond)
			}
			if age, stale := m.HelperStatusAgeAndStale(); age < 0 || stale {
				t.Fatalf("after recovery HelperStatusAgeAndStale() = %s/%v, want fresh", age, stale)
			}
			m.mu.Lock()
			recoveredCtrl := ctrl.stored.Enabled
			recoveredFailedClosed := m.ctrlFailedClosed
			m.mu.Unlock()
			if recoveredCtrl != 1 || recoveredFailedClosed {
				t.Fatalf("after recovery ctrl.Enabled=%d ctrlFailedClosed=%v, want 1/false",
					recoveredCtrl, recoveredFailedClosed)
			}
			if ready, reasons := m.TakeoverReady(); !ready {
				t.Fatalf("TakeoverReady() = false after recovery: %v", reasons)
			}
		})
	}
}

// TestRepeatedStatusDecodeErrorsAgeCachedStatusWithoutWedgeKill19492 drives
// the real unix-socket decode path inside statusLoop:
//   - repeated errStatusDecode replies over >30s do NOT falsely stamp frozen
//     cached status as fresh (HelperStatusAge ages and HelperStatusStale flips
//     true on HelperStatusAgeAndStale, Status, and CachedStatus);
//   - wedge-watchdog liveness is preserved (zero silentTrips, zero kills, and
//     statusAnswerAge remains fresh);
//   - a subsequent decodable status that applies cleanly publishes the new
//     status and clears staleness.
func TestRepeatedStatusDecodeErrorsAgeCachedStatusWithoutWedgeKill19492(t *testing.T) {
	oldInterval := statusLoopInterval
	statusLoopInterval = 5 * time.Millisecond
	t.Cleanup(func() { statusLoopInterval = oldInterval })

	goodStatus := healthyAppliedStatus19492(5151)
	goodRespBytes, err := json.Marshal(ControlResponse{OK: true, Status: &goodStatus})
	if err != nil {
		t.Fatalf("marshal good status response: %v", err)
	}
	goodPayload := string(goodRespBytes) + "\n"

	var payloadMu sync.RWMutex
	currentPayload := undecodableStatusPayload18293
	dir := shortSockDir9322(t)
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var srvWG sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		srvWG.Wait()
	})
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				var req ControlRequest
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				payloadMu.RLock()
				p := currentPayload
				payloadMu.RUnlock()
				_, _ = c.Write([]byte(p))
			}(conn)
		}
	}()

	m, _ := seamedManager(t)
	m.cfg.ControlSocket = sock
	m.proc = selfProc(t)
	m.procGen = 1
	m.liveTrack.reset(m.procGen, time.Now().Add(-2*helperWedgeMinSpan), false)

	// Seed a previously published healthy status, then backdate publication
	// past the 30s stale bound to model >30s of undecodable replies.
	initial := healthyAppliedStatus19492(4242)
	m.mu.Lock()
	if err := m.applyHelperStatusLocked(&initial); err != nil {
		m.mu.Unlock()
		t.Fatalf("initial applyHelperStatusLocked: %v", err)
	}
	m.mu.Unlock()
	m.liveTrack.notePublishedStatus(m.procGen, time.Now().Add(-helperWedgeMinSpan-time.Second))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.statusLoop(ctx, false)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		m.mu.Lock()
		dec := m.liveness.decodeErrors
		m.mu.Unlock()
		if dec >= 10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("decodeErrors = %d after 5s, want >= 10", dec)
		}
		time.Sleep(5 * time.Millisecond)
	}

	m.liveTrack.mu.Lock()
	silentTrips := m.liveTrack.silentTrips
	m.liveTrack.mu.Unlock()
	if silentTrips != 0 || m.HelperWedgeKills() != 0 {
		t.Fatalf("undecodable polls caused wedge silence/kill: silentTrips=%d kills=%d",
			silentTrips, m.HelperWedgeKills())
	}
	if ansAge := m.liveTrack.statusAnswerAge(time.Now(), true); ansAge < 0 || helperStatusStale(ansAge) {
		t.Fatalf("statusAnswerAge = %s after undecodable answers, want fresh", ansAge)
	}
	if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
		t.Fatalf("HelperStatusAgeAndStale() = %s/%v after repeated errStatusDecode, want stale", age, stale)
	}
	st, err := m.Status()
	if err != nil {
		t.Fatalf("Status(): %v", err)
	}
	if st.PID != 4242 || !st.HelperStatusAgeKnown || !st.HelperStatusStale {
		t.Fatalf("Status() = pid:%d known:%v stale:%v, want frozen pid 4242 marked stale",
			st.PID, st.HelperStatusAgeKnown, st.HelperStatusStale)
	}
	cached, ok := m.CachedStatus()
	if !ok || cached.PID != 4242 || !cached.HelperStatusAgeKnown || !cached.HelperStatusStale {
		t.Fatalf("CachedStatus() = ok:%v pid:%d known:%v stale:%v, want frozen pid 4242 marked stale",
			ok, cached.PID, cached.HelperStatusAgeKnown, cached.HelperStatusStale)
	}

	// Switch the helper reply back to a valid status and confirm publication
	// resets age and clears staleness.
	payloadMu.Lock()
	currentPayload = goodPayload
	payloadMu.Unlock()

	recoverDeadline := time.Now().Add(5 * time.Second)
	for {
		s, ok := m.CachedStatus()
		if ok && s.PID == 5151 && !s.HelperStatusStale {
			break
		}
		if time.Now().After(recoverDeadline) {
			t.Fatalf("valid status did not clear staleness: ok=%v pid=%d stale=%v age=%s",
				ok, s.PID, s.HelperStatusStale, s.HelperStatusAge)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if age, stale := m.HelperStatusAgeAndStale(); age < 0 || stale {
		t.Fatalf("after valid status publication age/stale = %s/%v, want fresh", age, stale)
	}
}

func TestClearLastStatusResetsPublicationAgeAndFailClosed19492(t *testing.T) {
	m := New()
	m.procGen = 1
	started := time.Now().Add(-helperWedgeMinSpan - time.Second)
	m.liveTrack.reset(m.procGen, started, false)

	m.mu.Lock()
	st := ProcessStatus{PID: 4242, Enabled: true}
	m.recordHelperStatusLocked(&st)
	m.ctrlFailedClosed = true
	m.mu.Unlock()

	if age, stale := m.HelperStatusAgeAndStale(); age < 0 || stale {
		t.Fatalf("after recordHelperStatusLocked age/stale = %s/%v, want fresh", age, stale)
	}

	m.mu.Lock()
	m.clearLastStatusLocked()
	failedClosed := m.ctrlFailedClosed
	m.mu.Unlock()

	if failedClosed {
		t.Fatal("clearLastStatusLocked did not clear ctrlFailedClosed")
	}
	if age, stale := m.HelperStatusAgeAndStale(); age >= 0 || stale {
		t.Fatalf("after clearLastStatusLocked age/stale = %s/%v, want undefined/false", age, stale)
	}

	// Re-seeding a startup-ping status via setLastStatusLocked must fall back
	// to generation start rather than reusing the cleared publication anchor.
	m.mu.Lock()
	m.setLastStatusLocked(ProcessStatus{PID: 4242})
	m.mu.Unlock()
	if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
		t.Fatalf("startup-ping after clearLastStatusLocked age/stale = %s/%v, want stale from generation start", age, stale)
	}
}

func TestHATakeoverBlockerMappingForFailClosedCtrl19492(t *testing.T) {
	reason := "userspace ctrl not enabled (failed closed after status sync error)"
	got := MapHATakeoverBlocker(reason)
	if got != HATakeoverBlockerNotEnabled {
		t.Fatalf("MapHATakeoverBlocker(%q) = %q, want %q", reason, got, HATakeoverBlockerNotEnabled)
	}
	assertBlockersInVocab16730(t, []string{got})
}

// TestStatusClockClampsNegativeAgeToZero19492 verifies that concurrent
// timestamp skew (caller's sampled now earlier than startedAt, answeredAt,
// or publishedAt) clamps to 0 instead of returning a negative duration that
// collides with the <0 undefined sentinel.
func TestStatusClockClampsNegativeAgeToZero19492(t *testing.T) {
	var tr helperLivenessTracker
	startedAt := time.Now()
	tr.reset(1, startedAt, false)

	// Before any answer or publication, now earlier than startedAt still
	// clamps to 0 for a cached status (not <0 undefined).
	earlierThanStart := startedAt.Add(-5 * time.Millisecond)
	if got := tr.statusPublishAge(earlierThanStart, true); got != 0 {
		t.Fatalf("statusPublishAge(before startedAt, hasCached=true) = %s, want 0", got)
	}
	if got := tr.statusAnswerAge(earlierThanStart, true); got != 0 {
		t.Fatalf("statusAnswerAge(before startedAt, hasCached=true) = %s, want 0", got)
	}

	// After notePublishedStatus / noteAnsweredStatus at T1 > T0, reading at T0
	// must return 0 rather than a negative duration.
	t1 := startedAt.Add(10 * time.Millisecond)
	t0 := startedAt.Add(5 * time.Millisecond)
	tr.noteAnsweredStatus(1, t1)
	tr.notePublishedStatus(1, t1)
	if got := tr.statusAnswerAge(t0, false); got != 0 {
		t.Fatalf("statusAnswerAge(before answeredAt) = %s, want 0", got)
	}
	if got := tr.statusPublishAge(t0, true); got != 0 {
		t.Fatalf("statusPublishAge(before publishedAt) = %s, want 0", got)
	}
}

// TestCtrlFailedClosedClearsOnCleanStandbyAndDisarmApply19492 verifies that
// any clean applyHelperStatusAtLocked completion clears m.ctrlFailedClosed:
//   - a standby HA node (standbyBindingsReadyLocked()==true, NeighborGeneration==0
//     so ctrl.Enabled==0) recovers TakeoverReady()==true after a transient apply
//     failure;
//   - a clean disarm (status.Enabled==false, ctrl.Enabled==0) clears
//     ctrlFailedClosed rather than leaking it across disarms.
func TestCtrlFailedClosedClearsOnCleanStandbyAndDisarmApply19492(t *testing.T) {
	t.Run("standby_recovery_with_ctrl_disabled", func(t *testing.T) {
		m, ctrl := seamedManager(t)
		m.proc = selfProc(t)
		m.procGen = 1
		m.eventStream = boundEventStream(t)
		m.xskLivenessProven = false
		m.clusterHA = true
		m.setModeLocked(ModeUserspaceCompat)
		m.liveTrack.reset(m.procGen, time.Now(), false)

		bindingsMap := &toggleFailBindingsMap19492{}
		m.helperStatusBindingsMapHook = bindingsMap

		standbyStatus := func() ProcessStatus {
			st := healthyAppliedStatus19492(4242)
			st.NeighborGeneration = 0 // standby with no neighbor sync yet -> ctrl.Enabled=0
			st.Queues = []QueueStatus{{QueueID: 0, WorkerID: 0, Registered: true, Armed: true, Ready: true}}
			return st
		}

		// Initial clean standby apply: ctrl.Enabled=0, takeover-ready via standbyBindingsReadyLocked.
		st := standbyStatus()
		m.mu.Lock()
		if err := m.applyHelperStatusLocked(&st); err != nil {
			m.mu.Unlock()
			t.Fatalf("initial standby applyHelperStatusLocked: %v", err)
		}
		if ctrl.stored.Enabled != 0 || m.ctrlFailedClosed {
			m.mu.Unlock()
			t.Fatalf("initial standby ctrl.Enabled=%d ctrlFailedClosed=%v, want 0/false",
				ctrl.stored.Enabled, m.ctrlFailedClosed)
		}
		m.mu.Unlock()
		if ready, reasons := m.TakeoverReady(); !ready {
			t.Fatalf("premise broken: standby node not takeover-ready before error: %v", reasons)
		}

		// Transient bindings update failure sets ctrlFailedClosed and blocks takeover.
		bindingsMap.fail.Store(true)
		stFail := standbyStatus()
		m.mu.Lock()
		if err := m.applyHelperStatusLocked(&stFail); err == nil {
			m.mu.Unlock()
			t.Fatal("expected injected bindings error during standby apply")
		}
		failedClosed := m.ctrlFailedClosed
		m.mu.Unlock()
		if !failedClosed {
			t.Fatal("ctrlFailedClosed = false after standby apply error, want true")
		}
		if ready, _ := m.TakeoverReady(); ready {
			t.Fatal("TakeoverReady() = true while ctrlFailedClosed after standby apply error")
		}

		// Next clean standby apply (still ctrl.Enabled == 0) must clear ctrlFailedClosed
		// and restore TakeoverReady() == true.
		bindingsMap.fail.Store(false)
		stRecover := standbyStatus()
		m.mu.Lock()
		if err := m.applyHelperStatusLocked(&stRecover); err != nil {
			m.mu.Unlock()
			t.Fatalf("recovery standby applyHelperStatusLocked: %v", err)
		}
		stillFailedClosed := m.ctrlFailedClosed
		ctrlEnabled := ctrl.stored.Enabled
		m.mu.Unlock()
		if ctrlEnabled != 0 || stillFailedClosed {
			t.Fatalf("after standby recovery ctrl.Enabled=%d ctrlFailedClosed=%v, want 0/false",
				ctrlEnabled, stillFailedClosed)
		}
		if ready, reasons := m.TakeoverReady(); !ready {
			t.Fatalf("TakeoverReady() = false after clean standby recovery: %v", reasons)
		}
	})

	t.Run("clean_disarm_clears_ctrl_failed_closed", func(t *testing.T) {
		m, ctrl := seamedManager(t)
		m.proc = selfProc(t)
		m.procGen = 1
		m.liveTrack.reset(m.procGen, time.Now(), false)
		m.ctrlFailedClosed = true

		disarmed := healthyAppliedStatus19492(4242)
		disarmed.Enabled = false
		disarmed.ForwardingArmed = false
		m.mu.Lock()
		if err := m.applyHelperStatusLocked(&disarmed); err != nil {
			m.mu.Unlock()
			t.Fatalf("disarm applyHelperStatusLocked: %v", err)
		}
		failedClosed := m.ctrlFailedClosed
		ctrlEnabled := ctrl.stored.Enabled
		lastEnabled := m.lastStatus.Enabled
		m.mu.Unlock()
		if ctrlEnabled != 0 || failedClosed || lastEnabled {
			t.Fatalf("after clean disarm ctrl.Enabled=%d ctrlFailedClosed=%v lastStatus.Enabled=%v, want 0/false/false",
				ctrlEnabled, failedClosed, lastEnabled)
		}
	})
}

// TestRepublishLastStatusDoesNotRefreshPublicationAge19492 pins that a
// manager-local cache republish (e.g. offline counter clear) does not advance
// statusPublishAge or clear STALE.
func TestRepublishLastStatusDoesNotRefreshPublicationAge19492(t *testing.T) {
	m := New()
	m.procGen = 1
	m.liveTrack.reset(m.procGen, time.Now().Add(-2*helperWedgeMinSpan), false)

	m.mu.Lock()
	st := ProcessStatus{PID: 4242, Enabled: true}
	m.recordHelperStatusLocked(&st)
	m.liveTrack.notePublishedStatus(m.procGen, time.Now().Add(-helperWedgeMinSpan-time.Second))
	m.republishLastStatusLocked()
	m.mu.Unlock()

	if age, stale := m.HelperStatusAgeAndStale(); age < helperWedgeMinSpan || !stale {
		t.Fatalf("republishLastStatusLocked refreshed publication age: age=%s stale=%v, want stale", age, stale)
	}
}
