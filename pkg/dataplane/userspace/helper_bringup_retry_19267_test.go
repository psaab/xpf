package userspace

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// #19267: Failed helper bring-up after an intentional stop (such as
// syncSnapshotLocked's binding-plan restart, applyCompiledSnapshot's
// stopForNewGenerationLocked restart, or ensureProcessLocked's replacement
// restart) must arm a bounded supervisor retry owner and publish HA election
// debt immediately rather than leaving the helper dead with weight 255 and no
// recovery owner.

func shortTempDir19267(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "u19267")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func setupBindingPlanMismatch19267(t *testing.T) (*Manager, *debtHarness9642) {
	t.Helper()
	h := newDebtHarness9642(t)
	t.Cleanup(func() {
		h.stopLoop(t)
		h.m.mu.Lock()
		if h.m.proc != nil && h.m.proc.Process != nil && h.m.proc.Process.Pid == os.Getpid() {
			h.m.proc = nil
		}
		h.m.stopLocked()
		h.m.mu.Unlock()
	})
	retained, attempted := buildDebtPair9642(t, true)
	h.seedPublished(t, retained)
	sleepProc := exec.Command("sleep", "300")
	if err := sleepProc.Start(); err != nil {
		t.Fatalf("start sleep stand-in: %v", err)
	}
	// Do NOT call sleepProc.Process.Wait() in cleanup: startHelperSupervisorLocked
	// starts the single superviseHelper goroutine that owns cmd.Wait(), and
	// stopLocked() in cleanup above stops and reaps it cleanly.
	h.m.mu.Lock()
	h.m.proc = sleepProc
	h.m.startHelperSupervisorLocked(sleepProc)
	h.m.mu.Unlock()

	h.mu.Lock()
	h.applyErr = transportTimeout9642()
	h.statusGen = 9
	h.mu.Unlock()

	h.m.mu.Lock()
	var status ProcessStatus
	h.m.prepareSnapshotForApply(attempted)
	if err := h.m.publishPreparedSnapshotFailClosedLocked(attempted, &status, false); err == nil {
		h.m.mu.Unlock()
		t.Fatal("premise: transport timeout must fail publish and adopt changed-plan debt")
	}
	h.m.mu.Unlock()
	h.stopLoop(t)
	return h.m, h
}

func TestSyncSnapshotBindingPlanRestartFailureArmsRetryAndElectionDebt19267(t *testing.T) {
	oldBase, oldMax := helperRestartBackoffBase, helperRestartBackoffMax
	helperRestartBackoffBase = 10 * time.Millisecond
	helperRestartBackoffMax = 40 * time.Millisecond
	t.Cleanup(func() {
		helperRestartBackoffBase = oldBase
		helperRestartBackoffMax = oldMax
	})

	m, h := setupBindingPlanMismatch19267(t)

	var mu sync.Mutex
	var delays []time.Duration
	var callbacks []func()
	m.restartTimerFn = func(d time.Duration, fn func()) {
		mu.Lock()
		delays = append(delays, d)
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}

	wakes := 0
	m.SetHelperSupervisorObserver(func() {
		mu.Lock()
		wakes++
		mu.Unlock()
	})

	bringUpErr := errors.New("simulated helper bring-up failure")
	bringUpCalls := 0
	m.restartBringupHook = func(config.UserspaceConfig) error {
		bringUpCalls++
		if bringUpCalls <= 3 {
			return bringUpErr
		}
		cmd := exec.Command("sleep", "300")
		if err := cmd.Start(); err != nil {
			return err
		}
		m.proc = cmd
		m.startHelperSupervisorLocked(cmd)
		return nil
	}

	// Trigger the binding-plan mismatch restart in syncSnapshotLocked.
	m.mu.Lock()
	err := m.syncSnapshotLocked()
	loopDead := m.syncCancel == nil
	procNil := m.proc == nil
	m.mu.Unlock()
	if err == nil {
		t.Fatal("syncSnapshotLocked unexpectedly succeeded when restartBringupHook failed")
	}
	if !procNil {
		t.Fatal("failed binding-plan restart left m.proc non-nil")
	}
	if !loopDead {
		t.Fatal("failed binding-plan restart left syncCancel non-nil with m.proc == nil")
	}

	// #19267: election debt and control-unresponsive signal must be raised
	// immediately, and a bounded retry timer must be armed.
	if !m.HelperElectionNotReady() {
		t.Fatal("HelperElectionNotReady() = false after failed binding-plan restart; HA primary would keep weight 255 with transit closed")
	}
	if reason := m.HelperElectionReason(); reason == "" {
		t.Fatal("HelperElectionReason() is empty after failed binding-plan restart")
	}
	if !m.HelperControlUnresponsive() {
		t.Fatal("HelperControlUnresponsive() = false with dead helper after failed bring-up; HA demotion fence would stall")
	}
	if running, looping := m.HelperSupervisorState(); running || looping {
		t.Fatalf("initial bring-up failure supervisor state = (running=%v, crashLooping=%v), want (false, false)", running, looping)
	}
	// #18394: ordinary bring-up failure must not fabricate crash exits.
	if got := m.HelperCrashExitCount(); got != 0 {
		t.Fatalf("HelperCrashExitCount() = %d, want 0 (#18394)", got)
	}
	if rec := m.HelperCrashState(); rec.LastExitWasCrash {
		t.Fatalf("HelperCrashState().LastExitWasCrash = true after bring-up failure, want false: %+v", rec)
	}

	mu.Lock()
	if len(callbacks) != 1 {
		mu.Unlock()
		t.Fatalf("armed retry timers = %d, want 1", len(callbacks))
	}
	if delays[0] != helperRestartBackoffBase {
		mu.Unlock()
		t.Fatalf("first retry delay = %v, want %v", delays[0], helperRestartBackoffBase)
	}
	if wakes == 0 {
		mu.Unlock()
		t.Fatal("supervisor observer was not notified on bring-up failure")
	}
	cb1 := callbacks[0]
	mu.Unlock()

	// Retry #1 fails -> backoff doubles to 2*base, still not at cap (40ms).
	cb1()
	mu.Lock()
	if len(callbacks) != 2 || delays[1] != 2*helperRestartBackoffBase {
		mu.Unlock()
		t.Fatalf("after 2nd failure: timers=%d delays=%v, want 2 timers with 2nd=%v", len(callbacks), delays, 2*helperRestartBackoffBase)
	}
	cb2 := callbacks[1]
	mu.Unlock()
	if running, looping := m.HelperSupervisorState(); running || looping {
		t.Fatalf("pre-cap retry state = (running=%v, crashLooping=%v), want (false, false)", running, looping)
	}

	// Retry #2 fails -> backoff hits cap (40ms) -> crashLooping becomes true
	// so even a non-preempt HA incumbent demotes to weight 0.
	cb2()
	mu.Lock()
	if len(callbacks) != 3 || delays[2] != helperRestartBackoffMax {
		mu.Unlock()
		t.Fatalf("after 3rd failure: timers=%d delays=%v, want 3 timers capped at %v", len(callbacks), delays, helperRestartBackoffMax)
	}
	cb3 := callbacks[2]
	mu.Unlock()
	if running, looping := m.HelperSupervisorState(); running || !looping {
		t.Fatalf("at-cap retry state = (running=%v, crashLooping=%v), want (false, true)", running, looping)
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("HelperElectionNotReady() cleared while bring-up retry is looping")
	}

	// Retry #3 succeeds -> helper is running, crashLooping clears, statusLoop
	// resumes immediately, and election debt stays held until forwarding-ready
	// plus healthy hysteresis.
	h.mu.Lock()
	h.applyErr = nil
	h.mu.Unlock()
	cb3()

	if running, looping := m.HelperSupervisorState(); !running || looping {
		t.Fatalf("recovered helper supervisor state = (running=%v, crashLooping=%v), want (true, false)", running, looping)
	}
	m.mu.Lock()
	loopResumed := m.syncCancel != nil
	gen := m.procGen
	m.mu.Unlock()
	if !loopResumed {
		t.Fatal("successful bring-up retry did not restart statusLoop")
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("successful bring-up retry cleared election debt before forwarding-ready proof")
	}

	// Stop the background status loop before driving deterministic liveness
	// recovery steps so ticks cannot race the test's synthetic timestamps.
	h.stopLoop(t)

	now := time.Now()
	m.mu.Lock()
	m.xskLivenessProven = true
	status := readyHelperStatus()
	status.ForwardingArmed = true
	m.noteHelperStatus(gen, now, heartbeats18685(4, now), true)
	m.noteHelperForwardingReady(gen, now, status, nil)
	m.mu.Unlock()

	// Debt stays through healthy hysteresis after forwarding-ready, and the
	// inherited tracker reason must accurately name failed bring-up rather than
	// an unexpected exit.
	if !m.HelperElectionNotReady() {
		t.Fatal("forwarding-ready cleared inherited bring-up debt before healthy hysteresis")
	}
	if reason := m.HelperElectionReason(); !strings.Contains(reason, "failed bring-up") {
		t.Fatalf("post-recovery hysteresis HelperElectionReason() = %q, want mention of failed bring-up", reason)
	}
	for range helperWedgeClearTrips {
		m.liveTrack.noteAnswered(gen, now.Add(helperWedgeClearAfter+time.Nanosecond))
	}
	if m.HelperElectionNotReady() {
		t.Fatal("healthy forwarding-ready replacement kept election debt after hysteresis")
	}
}

func TestSyncSnapshotBindingPlanRestartFailureCancelledByIntentionalStop19267(t *testing.T) {
	m, _ := setupBindingPlanMismatch19267(t)

	var mu sync.Mutex
	var callbacks []func()
	m.restartTimerFn = func(_ time.Duration, fn func()) {
		mu.Lock()
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}

	bringUpCalls := 0
	m.restartBringupHook = func(config.UserspaceConfig) error {
		bringUpCalls++
		return errors.New("bring-up failed")
	}

	m.mu.Lock()
	err := m.syncSnapshotLocked()
	m.mu.Unlock()
	if err == nil {
		t.Fatal("premise: binding-plan restart must fail")
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("premise: failed bring-up must raise election debt")
	}

	// Terminal intentional shutdown cancels retry and clears election debt.
	m.mu.Lock()
	m.stopLocked()
	m.mu.Unlock()

	if m.HelperElectionNotReady() {
		t.Fatal("intentional stopLocked left bring-up election debt raised")
	}
	if running, looping := m.HelperSupervisorState(); running || looping {
		t.Fatalf("intentional stopLocked left supervisor state (%v, %v), want (false, false)", running, looping)
	}

	mu.Lock()
	if len(callbacks) != 1 {
		mu.Unlock()
		t.Fatalf("armed timers = %d, want 1", len(callbacks))
	}
	stale := callbacks[0]
	mu.Unlock()

	// Firing the orphaned timer must be a complete no-op.
	stale()
	if bringUpCalls != 1 {
		t.Fatalf("cancelled bring-up retry fired after intentional stop: calls=%d, want 1", bringUpCalls)
	}
	if m.HelperElectionNotReady() {
		t.Fatal("stale bring-up retry re-raised election debt after intentional stop")
	}
}

func TestCloseCancelsActiveBringUpRetryAndClearsDebt19267(t *testing.T) {
	oldBase, oldMax := helperRestartBackoffBase, helperRestartBackoffMax
	helperRestartBackoffBase = 5 * time.Millisecond
	helperRestartBackoffMax = 5 * time.Millisecond
	t.Cleanup(func() {
		helperRestartBackoffBase = oldBase
		helperRestartBackoffMax = oldMax
	})

	m, _ := setupBindingPlanMismatch19267(t)
	var mu sync.Mutex
	var callbacks []func()
	m.restartTimerFn = func(_ time.Duration, fn func()) {
		mu.Lock()
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}
	bringUpCalls := 0
	m.restartBringupHook = func(config.UserspaceConfig) error {
		bringUpCalls++
		return errors.New("persistent bring-up failure")
	}

	m.mu.Lock()
	err := m.syncSnapshotLocked()
	m.mu.Unlock()
	if err == nil {
		t.Fatal("premise: binding-plan restart must fail")
	}
	if running, looping := m.HelperSupervisorState(); running || !looping {
		t.Fatalf("premise: expected capped retry state (false, true), got (%v, %v)", running, looping)
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("premise: failed bring-up must raise election debt")
	}

	// Real Manager.Close() must cancel the armed retry timer and clear both
	// crashLooping and HelperElectionNotReady.
	if err := m.Close(); err != nil {
		t.Fatalf("m.Close(): %v", err)
	}
	if m.HelperElectionNotReady() {
		t.Fatal("m.Close() left HelperElectionNotReady() = true")
	}
	if running, looping := m.HelperSupervisorState(); running || looping {
		t.Fatalf("m.Close() left supervisor state (%v, %v), want (false, false)", running, looping)
	}

	mu.Lock()
	stale := callbacks[len(callbacks)-1]
	mu.Unlock()
	stale()
	if bringUpCalls != 1 {
		t.Fatalf("stale retry fired after m.Close(): bringUpCalls=%d, want 1", bringUpCalls)
	}
	if m.HelperElectionNotReady() {
		t.Fatal("stale retry re-raised election debt after m.Close()")
	}
}

func TestEnsureProcessRestartFailureAfterIntentionalStopArmsRetryAndDebt19267(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	t.Run("restart failure after stopping running helper arms retry and debt", func(t *testing.T) {
		m, _, _ := spawnSupervisedChild(t)
		t.Cleanup(func() {
			m.mu.Lock()
			m.stopLocked()
			m.mu.Unlock()
		})

		var mu sync.Mutex
		var callbacks []func()
		var delays []time.Duration
		m.restartTimerFn = func(d time.Duration, fn func()) {
			mu.Lock()
			delays = append(delays, d)
			callbacks = append(callbacks, fn)
			mu.Unlock()
		}

		dir := shortTempDir19267(t)
		cfg := config.UserspaceConfig{
			Binary:        failingHelper18394(t, dir),
			ControlSocket: filepath.Join(dir, "c.sock"),
			StateFile:     filepath.Join(dir, "s.json"),
			EventSocket:   filepath.Join(dir, "e.sock"),
		}

		// Config differs from m.cfg, so ensureProcessLocked calls
		// stopForNewGenerationLocked (stopping the running helper), then
		// spawns the failing replacement helper.
		m.mu.Lock()
		err := m.ensureProcessLocked(cfg)
		m.mu.Unlock()
		if err == nil {
			t.Fatal("ensureProcessLocked succeeded for a helper that exits before ready")
		}
		if !m.HelperElectionNotReady() {
			t.Fatal("failed replacement bring-up in ensureProcessLocked raised no election debt")
		}
		if !m.HelperControlUnresponsive() {
			t.Fatal("failed replacement bring-up left HelperControlUnresponsive=false")
		}
		if got := m.HelperCrashExitCount(); got != 0 {
			t.Fatalf("HelperCrashExitCount() = %d, want 0 (#18394)", got)
		}
		mu.Lock()
		n := len(callbacks)
		var firstDelay time.Duration
		if n > 0 {
			firstDelay = delays[0]
		}
		mu.Unlock()
		if n != 1 || firstDelay != helperRestartBackoffBase {
			t.Fatalf("armed timers = %d (delay %v), want 1 timer with delay %v", n, firstDelay, helperRestartBackoffBase)
		}
	})

	t.Run("cold boot failure without prior running helper does not arm retry or debt", func(t *testing.T) {
		m := New()
		m.setModeLocked(ModeUserspaceCompat)
		var armed int
		m.restartTimerFn = func(time.Duration, func()) { armed++ }

		dir := shortTempDir19267(t)
		cfg := config.UserspaceConfig{
			Binary:        filepath.Join(dir, "missing-helper"),
			ControlSocket: filepath.Join(dir, "c.sock"),
			StateFile:     filepath.Join(dir, "s.json"),
			EventSocket:   filepath.Join(dir, "e.sock"),
		}
		m.mu.Lock()
		err := m.ensureProcessLocked(cfg)
		m.mu.Unlock()
		if err == nil {
			t.Fatal("cold boot with missing binary unexpectedly succeeded")
		}
		if armed != 0 {
			t.Fatalf("cold boot failure armed %d retry timer(s), want 0", armed)
		}
		if m.HelperElectionNotReady() {
			t.Fatal("cold boot failure raised bring-up election debt without stopping a running helper")
		}
	})

	t.Run("preflight refusal sparing running helper does not arm retry or debt", func(t *testing.T) {
		m, _, _ := spawnSupervisedChild(t)
		t.Cleanup(func() {
			m.mu.Lock()
			m.stopLocked()
			m.mu.Unlock()
		})
		var armed int
		m.restartTimerFn = func(time.Duration, func()) { armed++ }

		dir := shortTempDir19267(t)
		notSock := filepath.Join(dir, "c.sock")
		if err := os.WriteFile(notSock, []byte("not-a-socket"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := config.UserspaceConfig{
			Binary:        "/bin/sleep",
			ControlSocket: notSock,
			StateFile:     filepath.Join(dir, "s.json"),
		}
		m.mu.Lock()
		err := m.ensureProcessLocked(cfg)
		stillRunning := m.proc != nil
		m.mu.Unlock()
		if err == nil || !stillRunning {
			t.Fatalf("premise: preflight must fail while sparing running helper: err=%v stillRunning=%v", err, stillRunning)
		}
		if armed != 0 {
			t.Fatalf("preflight refusal armed %d retry timer(s), want 0", armed)
		}
		if m.HelperElectionNotReady() {
			t.Fatal("preflight refusal raised election debt while previous helper kept running")
		}
	})
}

func TestInternalRestartWhileRecoveredHelperUnarmedPreservesBringUpDebt19267(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	for _, tc := range []struct {
		name        string
		succeedNext bool
	}{
		{name: "succeeding replacement keeps debt until forwarding-ready", succeedNext: true},
		{name: "failing replacement keeps debt and re-arms retry", succeedNext: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := spawnSupervisedChild(t)
			t.Cleanup(func() {
				m.mu.Lock()
				m.stopLocked()
				m.mu.Unlock()
			})

			var mu sync.Mutex
			var callbacks []func()
			m.restartTimerFn = func(_ time.Duration, fn func()) {
				mu.Lock()
				callbacks = append(callbacks, fn)
				mu.Unlock()
			}

			dir := shortTempDir19267(t)
			readyBin := filepath.Join(dir, "helper-ready")
			if err := os.WriteFile(readyBin, []byte(major3bReadyHelper12159), 0o755); err != nil {
				t.Fatal(err)
			}
			failBin := failingHelper18394(t, dir)
			m.controlRequestHook = func(_ ControlRequest, status *ProcessStatus) error {
				if status != nil {
					status.PID = 4242
				}
				return nil
			}

			// Step 1: stop G1 and fail bring-up -> arms retry + raises bring-up debt.
			m.mu.Lock()
			m.cfg = config.UserspaceConfig{
				Binary:        readyBin,
				ControlSocket: filepath.Join(dir, "good.sock"),
				StateFile:     filepath.Join(dir, "good.json"),
				EventSocket:   filepath.Join(dir, "good-e.sock"),
				Workers:       1,
			}
			err := m.ensureProcessLocked(config.UserspaceConfig{
				Binary:        failBin,
				ControlSocket: filepath.Join(dir, "fail.sock"),
				StateFile:     filepath.Join(dir, "fail.json"),
				EventSocket:   filepath.Join(dir, "fail-e.sock"),
				Workers:       1,
			})
			m.mu.Unlock()
			if err == nil {
				t.Fatal("premise: initial replacement bring-up must fail")
			}

			// Step 2: retry recovers G2 (bringUpGen == 0), NOT yet forwarding-ready.
			mu.Lock()
			retry1 := callbacks[0]
			mu.Unlock()
			retry1()
			m.mu.Lock()
			if m.syncCancel != nil {
				m.syncCancel()
				m.syncCancel = nil
			}
			bringUpGen := m.bringUpGen
			m.mu.Unlock()
			if bringUpGen != 0 {
				t.Fatalf("premise: recovered G2 left bringUpGen=%d, want 0", bringUpGen)
			}
			if !m.HelperElectionNotReady() {
				t.Fatal("premise: unarmed recovered G2 must hold bring-up election debt")
			}

			// Step 3: while G2 is unarmed, an internal restart (different Workers)
			// stops G2 via stopForNewGenerationLocked -> stopForRestartLocked and
			// brings up G3. Debt must NEVER drop during or after the restart.
			nextCfg := config.UserspaceConfig{
				Binary:        failBin,
				ControlSocket: filepath.Join(dir, "g3.sock"),
				StateFile:     filepath.Join(dir, "g3.json"),
				EventSocket:   filepath.Join(dir, "g3-e.sock"),
				Workers:       2,
			}
			if tc.succeedNext {
				nextCfg.Binary = readyBin
			}
			m.mu.Lock()
			err = m.ensureProcessLocked(nextCfg)
			g3Gen := m.procGen
			m.mu.Unlock()

			if tc.succeedNext {
				if err != nil {
					t.Fatalf("succeeding G3 bring-up failed: %v", err)
				}
				if !m.HelperElectionNotReady() {
					t.Fatal("internal restart of unarmed recovered helper cleared election debt prematurely before forwarding-ready")
				}
				now := time.Now()
				m.mu.Lock()
				m.xskLivenessProven = true
				st := readyHelperStatus()
				st.ForwardingArmed = true
				m.noteHelperStatus(g3Gen, now, heartbeats18685(4, now), true)
				m.noteHelperForwardingReady(g3Gen, now, st, nil)
				m.mu.Unlock()
				if !m.HelperElectionNotReady() {
					t.Fatal("G3 cleared inherited debt before healthy hysteresis")
				}
				for range helperWedgeClearTrips {
					m.liveTrack.noteAnswered(g3Gen, now.Add(helperWedgeClearAfter+time.Nanosecond))
				}
				if m.HelperElectionNotReady() {
					t.Fatal("G3 kept election debt after forwarding-ready + healthy hysteresis")
				}
			} else {
				if err == nil {
					t.Fatal("failing G3 bring-up unexpectedly succeeded")
				}
				if !m.HelperElectionNotReady() {
					t.Fatal("failing G3 restart cleared bring-up election debt")
				}
				mu.Lock()
				n := len(callbacks)
				mu.Unlock()
				if n < 2 {
					t.Fatalf("failing G3 restart did not re-arm bring-up retry: timers=%d", n)
				}
			}
		})
	}
}

func TestActiveBringUpRetrySurvivesInterveningFailedCompileBadCfg19267(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	m, _, _ := spawnSupervisedChild(t)
	t.Cleanup(func() {
		m.mu.Lock()
		m.stopLocked()
		m.mu.Unlock()
	})

	var mu sync.Mutex
	var callbacks []func()
	m.restartTimerFn = func(_ time.Duration, fn func()) {
		mu.Lock()
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}
	m.controlRequestHook = func(_ ControlRequest, status *ProcessStatus) error {
		if status != nil {
			status.PID = 4242
		}
		return nil
	}

	dir := shortTempDir19267(t)
	readyBin := filepath.Join(dir, "helper-ready")
	if err := os.WriteFile(readyBin, []byte(major3bReadyHelper12159), 0o755); err != nil {
		t.Fatal(err)
	}
	goodCfg := config.UserspaceConfig{
		Binary:        readyBin,
		ControlSocket: filepath.Join(dir, "good.sock"),
		StateFile:     filepath.Join(dir, "good.json"),
		EventSocket:   filepath.Join(dir, "good-e.sock"),
		Workers:       1,
	}
	badCfg := config.UserspaceConfig{
		Binary:        failingHelper18394(t, dir),
		ControlSocket: filepath.Join(dir, "bad.sock"),
		StateFile:     filepath.Join(dir, "bad.json"),
		EventSocket:   filepath.Join(dir, "bad-e.sock"),
		Workers:       2,
	}

	// Start with goodCfg recorded on Manager, then stop running helper and fail
	// replacement bring-up with badCfg -> m.cfg must stay goodCfg!
	m.mu.Lock()
	m.cfg = goodCfg
	err := m.ensureProcessLocked(badCfg)
	afterFirstFailCfg := m.cfg
	m.mu.Unlock()
	if err == nil {
		t.Fatal("premise: badCfg bring-up must fail")
	}
	if !configEqual(afterFirstFailCfg, goodCfg) {
		t.Fatalf("failed bring-up poisoned m.cfg: got %+v, want %+v", afterFirstFailCfg, goodCfg)
	}

	// Intervening operator Compile also tries badCfg and fails pre-ready -> must
	// still preserve goodCfg, keep election debt, and re-fence the retry timer.
	m.mu.Lock()
	err = m.ensureProcessLocked(badCfg)
	afterSecondFailCfg := m.cfg
	m.mu.Unlock()
	if err == nil {
		t.Fatal("premise: intervening badCfg Compile must fail")
	}
	if !configEqual(afterSecondFailCfg, goodCfg) {
		t.Fatalf("intervening failed Compile poisoned m.cfg: got %+v, want %+v", afterSecondFailCfg, goodCfg)
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("intervening failed Compile cleared bring-up election debt")
	}

	mu.Lock()
	if len(callbacks) != 2 {
		mu.Unlock()
		t.Fatalf("timers = %d, want 2 (initial + re-fenced)", len(callbacks))
	}
	stale1, retry2 := callbacks[0], callbacks[1]
	mu.Unlock()

	// Stale timer #1 must be fenced out.
	stale1()
	if running, _ := m.HelperSupervisorState(); running {
		t.Fatal("stale timer #1 escaped its generation fence")
	}

	// Re-fenced timer #2 recovers goodCfg automatically!
	retry2()
	m.mu.Lock()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	recoveredCfg := m.cfg
	m.mu.Unlock()
	if running, looping := m.HelperSupervisorState(); !running || looping {
		t.Fatalf("re-fenced retry supervisor state = (%v, %v), want (true, false)", running, looping)
	}
	if !configEqual(recoveredCfg, goodCfg) {
		t.Fatalf("retry recovered config %+v, want goodCfg %+v", recoveredCfg, goodCfg)
	}
}

func TestOperatorCompileRecoveryCancelsPendingBringUpRetry19267(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	m, _, _ := spawnSupervisedChild(t)
	t.Cleanup(func() {
		m.mu.Lock()
		m.stopLocked()
		m.mu.Unlock()
	})

	var mu sync.Mutex
	var callbacks []func()
	m.restartTimerFn = func(_ time.Duration, fn func()) {
		mu.Lock()
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}
	m.controlRequestHook = func(_ ControlRequest, status *ProcessStatus) error {
		if status != nil {
			status.PID = 4242
		}
		return nil
	}

	dir := shortTempDir19267(t)
	failCfg := config.UserspaceConfig{
		Binary:        failingHelper18394(t, dir),
		ControlSocket: filepath.Join(dir, "fail.sock"),
		StateFile:     filepath.Join(dir, "fail.json"),
		EventSocket:   filepath.Join(dir, "fail-e.sock"),
	}
	m.mu.Lock()
	if err := m.ensureProcessLocked(failCfg); err == nil {
		m.mu.Unlock()
		t.Fatal("premise: initial replacement bring-up must fail")
	}
	m.mu.Unlock()

	readyBin := filepath.Join(dir, "helper-ready")
	if err := os.WriteFile(readyBin, []byte(major3bReadyHelper12159), 0o755); err != nil {
		t.Fatal(err)
	}
	readyCfg := config.UserspaceConfig{
		Binary:        readyBin,
		ControlSocket: filepath.Join(dir, "ready.sock"),
		StateFile:     filepath.Join(dir, "ready.json"),
		EventSocket:   filepath.Join(dir, "ready-e.sock"),
	}
	m.mu.Lock()
	err := m.ensureProcessLocked(readyCfg)
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("operator Compile recovery failed: %v", err)
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("operator Compile recovery cleared bring-up election debt before forwarding-ready")
	}
	mu.Lock()
	stale := callbacks[0]
	mu.Unlock()
	stale()
	if running, looping := m.HelperSupervisorState(); !running || looping {
		t.Fatalf("supervisor state after firing cancelled retry = (%v, %v), want (true, false)", running, looping)
	}
}

func TestApplyCompiledSnapshotRestartFailureArmsRetryPreservesCfgAndReprogramsBootstrap19267(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	m, _, _ := spawnSupervisedChild(t)
	t.Cleanup(func() {
		m.mu.Lock()
		m.stopLocked()
		m.mu.Unlock()
	})

	var mu sync.Mutex
	var callbacks []func()
	m.restartTimerFn = func(_ time.Duration, fn func()) {
		mu.Lock()
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}
	m.controlRequestHook = func(_ ControlRequest, status *ProcessStatus) error {
		if status != nil {
			status.PID = 4242
		}
		return nil
	}

	dir := shortTempDir19267(t)
	readyBin := filepath.Join(dir, "helper-ready")
	if err := os.WriteFile(readyBin, []byte(major3bReadyHelper12159), 0o755); err != nil {
		t.Fatal(err)
	}
	goodUcfg := config.UserspaceConfig{
		Binary:        readyBin,
		ControlSocket: filepath.Join(dir, "good.sock"),
		StateFile:     filepath.Join(dir, "good.json"),
		EventSocket:   filepath.Join(dir, "good-e.sock"),
		Workers:       1,
	}
	badUcfg := config.UserspaceConfig{
		Binary:        failingHelper18394(t, dir),
		ControlSocket: filepath.Join(dir, "bad.sock"),
		StateFile:     filepath.Join(dir, "bad.json"),
		EventSocket:   filepath.Join(dir, "bad-e.sock"),
		Workers:       2,
	}

	goodSnap, err := buildSnapshot(&config.Config{}, goodUcfg, 8, 0)
	if err != nil {
		t.Fatalf("buildSnapshot(good): %v", err)
	}
	badSnap, err := buildSnapshot(&config.Config{}, badUcfg, 9, 0)
	if err != nil {
		t.Fatalf("buildSnapshot(bad): %v", err)
	}

	var bootstrapCalls []config.UserspaceConfig
	m.programBootstrapMapsHook = func(_ *ConfigSnapshot, cfg config.UserspaceConfig) error {
		bootstrapCalls = append(bootstrapCalls, cfg)
		return nil
	}

	// Put Manager in pendingXSKStartup (publishedSnapshot != 0, xskLivenessProven == false)
	// so applyCompiledSnapshot enters its stopForNewGenerationLocked startup-restart branch.
	m.mu.Lock()
	m.cfg = goodUcfg
	m.lastSnapshot = goodSnap
	m.publishedSnapshot = goodSnap.Generation
	m.publishedPlanKey = snapshotBindingPlanKey(goodSnap)
	m.xskLivenessProven = false
	m.xskLivenessFailed = false
	m.mu.Unlock()

	_, applyErr := m.applyCompiledSnapshot(&config.Config{}, &dataplane.CompileResult{}, badSnap, badUcfg, UserspaceCapabilities{ForwardingSupported: true})
	if applyErr == nil {
		t.Fatal("applyCompiledSnapshot unexpectedly succeeded with failing helper binary")
	}

	if !m.HelperElectionNotReady() {
		t.Fatal("applyCompiledSnapshot restart failure raised no election debt")
	}
	m.mu.Lock()
	dirty := m.bringUpBootstrapMapsDirty
	curCfg := m.cfg
	m.mu.Unlock()
	if !dirty {
		t.Fatal("applyCompiledSnapshot failure after programBootstrapMapsLocked did not mark bringUpBootstrapMapsDirty")
	}
	if !configEqual(curCfg, goodUcfg) {
		t.Fatalf("applyCompiledSnapshot failure clobbered m.cfg: got %+v, want %+v", curCfg, goodUcfg)
	}
	if len(bootstrapCalls) != 1 || !configEqual(bootstrapCalls[0], badUcfg) {
		t.Fatalf("bootstrap calls after failed Compile = %+v, want 1 call for badUcfg", bootstrapCalls)
	}

	mu.Lock()
	if len(callbacks) != 1 {
		mu.Unlock()
		t.Fatalf("armed retry timers = %d, want 1", len(callbacks))
	}
	retry := callbacks[0]
	mu.Unlock()

	// Firing the supervisor retry must FIRST reprogram bootstrap maps back to
	// (m.lastSnapshot, goodUcfg) and then recover goodUcfg!
	retry()
	m.mu.Lock()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	dirtyAfter := m.bringUpBootstrapMapsDirty
	m.mu.Unlock()
	if dirtyAfter {
		t.Fatal("bringUpBootstrapMapsDirty remained true after successful retry")
	}
	if len(bootstrapCalls) != 2 || !configEqual(bootstrapCalls[1], goodUcfg) {
		t.Fatalf("retry did not reprogram bootstrap maps back to goodUcfg: calls=%+v", bootstrapCalls)
	}
	if running, looping := m.HelperSupervisorState(); !running || looping {
		t.Fatalf("recovered supervisor state = (%v, %v), want (true, false)", running, looping)
	}
}

func TestBringUpRetryConcurrentStopNoRace19267(t *testing.T) {
	oldBase, oldMax := helperRestartBackoffBase, helperRestartBackoffMax
	helperRestartBackoffBase = 5 * time.Millisecond
	helperRestartBackoffMax = 20 * time.Millisecond
	t.Cleanup(func() {
		helperRestartBackoffBase = oldBase
		helperRestartBackoffMax = oldMax
	})

	m, _ := setupBindingPlanMismatch19267(t)
	var callsMu sync.Mutex
	calls := 0
	twoRetriesFired := make(chan struct{})
	m.restartBringupHook = func(config.UserspaceConfig) error {
		callsMu.Lock()
		calls++
		if calls == 3 {
			close(twoRetriesFired)
		}
		callsMu.Unlock()
		return errors.New("transient failure")
	}

	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()

	// Concurrently read all lock-free surfaces while real timers fire at least
	// two retries and then stopLocked tears the manager down. Must be race-free.
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				_ = m.HelperElectionNotReady()
				_ = m.HelperElectionReason()
				_ = m.HelperControlUnresponsive()
				_, _ = m.HelperSupervisorState()
			}
		}
	}()

	select {
	case <-twoRetriesFired:
	case <-time.After(5 * time.Second):
		close(done)
		wg.Wait()
		t.Fatal("timed out waiting for two real bring-up retries to fire")
	}
	m.mu.Lock()
	m.stopLocked()
	m.mu.Unlock()
	close(done)
	wg.Wait()

	if m.HelperElectionNotReady() {
		t.Fatal("HelperElectionNotReady() remained true after stopLocked")
	}
}

func TestSyncSnapshotBindingPlanRestartRealEnsureProcessFailure19267(t *testing.T) {
	trustUserNSOverflowAncestors(t)

	m, h := setupBindingPlanMismatch19267(t)
	var mu sync.Mutex
	var callbacks []func()
	var delays []time.Duration
	m.restartTimerFn = func(d time.Duration, fn func()) {
		mu.Lock()
		delays = append(delays, d)
		callbacks = append(callbacks, fn)
		mu.Unlock()
	}

	dir := shortTempDir19267(t)
	m.mu.Lock()
	m.cfg = config.UserspaceConfig{
		Binary:        failingHelper18394(t, dir),
		ControlSocket: filepath.Join(dir, "c.sock"),
		StateFile:     filepath.Join(dir, "s.json"),
		EventSocket:   filepath.Join(dir, "e.sock"),
	}
	err := m.syncSnapshotLocked()
	bringUpGen := m.bringUpGen
	m.mu.Unlock()
	if err == nil {
		t.Fatal("syncSnapshotLocked succeeded with a pre-ready exiting helper")
	}
	if bringUpGen != 0 {
		t.Fatalf("failed bring-up left bringUpGen=%d, want 0", bringUpGen)
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("real ensureProcessLocked failure in syncSnapshotLocked raised no election debt")
	}
	if !m.HelperControlUnresponsive() {
		t.Fatal("real ensureProcessLocked failure left HelperControlUnresponsive=false")
	}
	// #18394: pre-ready exit on ordinary bring-up must not increment crash exits.
	if got := m.HelperCrashExitCount(); got != 0 {
		t.Fatalf("HelperCrashExitCount() = %d, want 0 (#18394)", got)
	}
	mu.Lock()
	if len(callbacks) != 1 || delays[0] != helperRestartBackoffBase {
		mu.Unlock()
		t.Fatalf("armed timers=%d delays=%v, want 1 timer at %v", len(callbacks), delays, helperRestartBackoffBase)
	}
	retry1 := callbacks[0]
	mu.Unlock()

	// Point m.cfg at a ready helper and fire the retry callback through real
	// ensureProcessLocked.
	readyBin := filepath.Join(dir, "helper-ready")
	if err := os.WriteFile(readyBin, []byte(major3bReadyHelper12159), 0o755); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.cfg.Binary = readyBin
	m.controlRequestHook = func(_ ControlRequest, status *ProcessStatus) error {
		if status != nil {
			status.PID = 4242
		}
		return nil
	}
	m.mu.Unlock()

	retry1()

	if running, looping := m.HelperSupervisorState(); !running || looping {
		t.Fatalf("recovered supervisor state = (%v, %v), want (true, false)", running, looping)
	}
	m.mu.Lock()
	loopResumed := m.syncCancel != nil
	gen := m.procGen
	m.mu.Unlock()
	if !loopResumed {
		t.Fatal("real ensureProcessLocked recovery did not restart statusLoop")
	}
	if !m.HelperElectionNotReady() {
		t.Fatal("recovered helper cleared election debt before forwarding-ready proof")
	}
	if got := m.HelperCrashExitCount(); got != 0 {
		t.Fatalf("HelperCrashExitCount() after bring-up recovery = %d, want 0 (#18394)", got)
	}

	// Stop the status loop before driving deterministic forwarding-ready +
	// healthy hysteresis recovery on the real recovered generation.
	h.stopLoop(t)
	now := time.Now()
	m.mu.Lock()
	m.xskLivenessProven = true
	st := readyHelperStatus()
	st.ForwardingArmed = true
	m.noteHelperStatus(gen, now, heartbeats18685(4, now), true)
	m.noteHelperForwardingReady(gen, now, st, nil)
	m.mu.Unlock()
	if !m.HelperElectionNotReady() {
		t.Fatal("real recovered helper cleared debt before healthy hysteresis")
	}
	if reason := m.HelperElectionReason(); !strings.Contains(reason, "failed bring-up") {
		t.Fatalf("real recovered helper hysteresis reason = %q, want mention of failed bring-up", reason)
	}
	for range helperWedgeClearTrips {
		m.liveTrack.noteAnswered(gen, now.Add(helperWedgeClearAfter+time.Nanosecond))
	}
	if m.HelperElectionNotReady() {
		t.Fatal("real recovered helper retained election debt after forwarding-ready + hysteresis")
	}
}
