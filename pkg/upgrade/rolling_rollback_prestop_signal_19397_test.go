package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// #19397: twin of #17840's TestRollingPreStopSignalStillFailsBack17840 on the
// rolling ROLLBACK path. Both pre-STOP SignalGuard.MayAbort(true) checks in
// RollbackTo (at entry and immediately before saveJournal) and a fresh
// StateInit pre-STOP saveJournal failure previously returned plain fmt.Errorf
// without wrapping errRollbackRefusedBeforeStop. Because runRollingRollbackWith
// only fails back when errors.Is(err, errRollbackRefusedBeforeStop), a
// pre-STOP signal or journal-write failure skipped failbackAfterRollbackRefusal
// and left the healthy drained node ForceSecondary-pinned on every RG.

type preStopTraceCluster19397 struct {
	*fakeCluster
	pinned           bool
	events           []string
	onForceSecondary func()
	onDrainComplete  func()
}

func (c *preStopTraceCluster19397) ForceSecondary() error {
	c.pinned = true
	c.events = append(c.events, "force-secondary")
	if c.onForceSecondary != nil {
		fn := c.onForceSecondary
		c.onForceSecondary = nil
		fn()
	}
	return c.fakeCluster.ForceSecondary()
}

func (c *preStopTraceCluster19397) DrainComplete() (bool, error) {
	ok, err := c.fakeCluster.DrainComplete()
	if ok && err == nil {
		c.events = append(c.events, "drain-complete")
		if c.onDrainComplete != nil {
			fn := c.onDrainComplete
			c.onDrainComplete = nil
			fn()
		}
	}
	return ok, err
}

func (c *preStopTraceCluster19397) ResetFailover() error {
	c.events = append(c.events, "reset-failover")
	err := c.fakeCluster.ResetFailover()
	if err == nil {
		c.pinned = false
	}
	return err
}

func (c *preStopTraceCluster19397) LocalRejoinComplete() (bool, error) {
	c.events = append(c.events, "local-rejoin")
	if c.pinned {
		c.rejoinChecks++
		return false, nil
	}
	return c.fakeCluster.LocalRejoinComplete()
}

func newPreStopTraceCluster19397() *preStopTraceCluster19397 {
	return &preStopTraceCluster19397{
		fakeCluster: &fakeCluster{
			peerAlive:  true,
			synced:     true,
			compatible: true,
			peerReady:  true,
			drainAfter: 1,
		},
	}
}

type envelopeHookSystem19397 struct {
	System
	calls       int
	triggerCall int
	onTrigger   func()
}

func (s *envelopeHookSystem19397) EnvelopeReaderVersion(bin string) (int, error) {
	s.calls++
	if s.calls == s.triggerCall && s.onTrigger != nil {
		fn := s.onTrigger
		s.onTrigger = nil
		fn()
	}
	return s.System.EnvelopeReaderVersion(bin)
}

// TestRollingRollbackPreStopSignalFailsBack19397 is the rollback twin of
// TestRollingPreStopSignalStillFailsBack17840. A signal captured before
// RollbackTo (before the run, during ForceSecondary, or during DrainComplete)
// must abort before STOP, wrap errRollbackRefusedBeforeStop, invoke
// failbackAfterRollbackRefusal (ResetFailover + LocalRejoinComplete) without
// being aborted by the already-latched signal, mention the signal in the
// returned error, and leave zero ForceSecondary pin.
// RED pre-fix: RollbackTo returned plain fmt.Errorf without
// errRollbackRefusedBeforeStop, so ResetFailover/LocalRejoinComplete never ran
// and cl.pinned remained true.
func TestRollingRollbackPreStopSignalFailsBack19397(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sig       syscall.Signal
		when      string
		wantMatch string
	}{
		{name: "before-run-SIGHUP", sig: syscall.SIGHUP, when: "before", wantMatch: syscall.SIGHUP.String()},
		{name: "during-ForceSecondary-SIGINT", sig: syscall.SIGINT, when: "force", wantMatch: syscall.SIGINT.String()},
		{name: "during-DrainComplete-SIGTERM", sig: syscall.SIGTERM, when: "drain", wantMatch: syscall.SIGTERM.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			cl := newPreStopTraceCluster19397()
			g, stop := InstallSignalGuard(nil)
			defer stop()

			switch tc.when {
			case "before":
				g.DeliverForTest(tc.sig)
			case "force":
				cl.onForceSecondary = func() { g.DeliverForTest(tc.sig) }
			case "drain":
				cl.onDrainComplete = func() { g.DeliverForTest(tc.sig) }
			}

			rc := rejoinRC()
			rc.SignalGuard = g
			err := runRollingRollbackWith(fx.r, cl, rc, "")
			if err == nil {
				t.Fatalf("rolling rollback with pre-STOP %s returned nil; want refused-before-STOP failback error", tc.sig)
			}
			if !errors.Is(err, errRollbackRefusedBeforeStop) {
				t.Fatalf("err = %v, want wrapping errRollbackRefusedBeforeStop", err)
			}
			for _, want := range []string{"refused before STOP", "confirmed by per-RG readback", tc.wantMatch} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, missing %q", err, want)
				}
			}
			assertNoDestructiveCalls(t, fx.fs)
			if got := currentTarget(t, fx.cfg); got != "2.0.0" {
				t.Fatalf("current = %q, want 2.0.0 (no rollback on pre-STOP abort)", got)
			}
			if _, serr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(serr) {
				t.Fatalf("journal written on pre-STOP signal abort (stat err=%v)", serr)
			}
			if !cl.forced {
				t.Error("ForceSecondary was not called")
			}
			if !cl.resetCalled {
				t.Error("ResetFailover was not called — node left ForceSecondary-pinned (#19397 defect)")
			}
			if cl.rejoinChecks != 1 {
				t.Errorf("LocalRejoinComplete called %d times, want 1 (failback readback)", cl.rejoinChecks)
			}
			if cl.pinned {
				t.Error("node still ForceSecondary-pinned after pre-STOP signal abort (#19397 defect)")
			}
			if cl.syncPolls != 1 {
				t.Errorf("SyncEstablished polled %d times, want 1 (precondition only; post-cut sync wait must not run)", cl.syncPolls)
			}
			wantEvents := "force-secondary,drain-complete,reset-failover,local-rejoin"
			if got := strings.Join(cl.events, ","); got != wantEvents {
				t.Errorf("cluster event order = %q, want %q", got, wantEvents)
			}
		})
	}
}

// TestRollingRollbackSecondPreStopSignalCheckFailsBack19397 delivers a signal
// AFTER RollbackTo's entry check passes (during RollbackTo's internal
// rollbackInvocationPlan -> EnvelopeReaderVersion probe), exercising the
// second pre-STOP MayAbort(true) check immediately before saveJournal.
// RED pre-fix: the second MayAbort(true) returned plain fmt.Errorf without
// errRollbackRefusedBeforeStop, stranding the ForceSecondary drain hold.
func TestRollingRollbackSecondPreStopSignalCheckFailsBack19397(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			cl := newPreStopTraceCluster19397()
			g, stop := InstallSignalGuard(nil)
			defer stop()

			// Call #1 is pre-drain rollbackInvocationPlan inside
			// runRollingRollbackWith; call #2 is RollbackTo's post-drain
			// rollbackInvocationPlan (after entry MayAbort passed, before the
			// second pre-STOP MayAbort and saveJournal).
			hookSys := &envelopeHookSystem19397{
				System:      fx.fs,
				triggerCall: 2,
				onTrigger:   func() { g.DeliverForTest(sig) },
			}
			fx.r.cfg.Sys = hookSys

			rc := rejoinRC()
			rc.SignalGuard = g
			err := runRollingRollbackWith(fx.r, cl, rc, "")
			if err == nil {
				t.Fatalf("rolling rollback with second-check %s returned nil; want refused-before-STOP failback error", sig)
			}
			if hookSys.calls != 2 {
				t.Fatalf("EnvelopeReaderVersion calls = %d, want 2 (proving entry check passed and 2nd pre-STOP check fired)", hookSys.calls)
			}
			if !errors.Is(err, errRollbackRefusedBeforeStop) {
				t.Fatalf("err = %v, want wrapping errRollbackRefusedBeforeStop", err)
			}
			for _, want := range []string{"refused before STOP", "confirmed by per-RG readback", sig.String()} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, missing %q", err, want)
				}
			}
			assertNoDestructiveCalls(t, fx.fs)
			if got := currentTarget(t, fx.cfg); got != "2.0.0" {
				t.Fatalf("current = %q, want 2.0.0", got)
			}
			if _, serr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(serr) {
				t.Fatalf("journal written despite pre-STOP abort before saveJournal (stat err=%v)", serr)
			}
			if !cl.resetCalled || cl.rejoinChecks != 1 || cl.pinned {
				t.Errorf("failback incomplete: resetCalled=%v rejoinChecks=%d pinned=%v",
					cl.resetCalled, cl.rejoinChecks, cl.pinned)
			}
			if cl.syncPolls != 1 {
				t.Errorf("SyncEstablished polled %d times, want 1", cl.syncPolls)
			}
		})
	}
}

// TestRollingRollbackPreStopSaveJournalFailureFailsBack19397 verifies that a
// pre-STOP saveJournal failure on a fresh StateInit rollback (when no
// ROLLINGBACK journal landed on disk and StopUnit was never called) wraps
// errRollbackRefusedBeforeStop and triggers failback, while a saveJournal
// failure on a parked post-STOP forward journal OR after the journal landed on
// disk (e.g. post-rename SyncDir failure) keeps the drain hold fail-closed.
func TestRollingRollbackPreStopSaveJournalFailureFailsBack19397(t *testing.T) {
	t.Run("fresh-StateInit-no-journal-on-disk-fails-back", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		cl := newPreStopTraceCluster19397()
		saveErr := errors.New("injected ENOSPC writing rollback journal")

		origWrite := writeUpgradeJournal
		writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
			return saveErr
		}
		t.Cleanup(func() { writeUpgradeJournal = origWrite })

		err := runRollingRollbackWith(fx.r, cl, fastRC(), "")
		if err == nil {
			t.Fatal("expected pre-STOP saveJournal failure, got nil")
		}
		if !errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("err = %v, want wrapping errRollbackRefusedBeforeStop", err)
		}
		if !errors.Is(err, saveErr) {
			t.Fatalf("err = %v, want wrapping underlying saveJournal error %v", err, saveErr)
		}
		assertNoDestructiveCalls(t, fx.fs)
		if _, serr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(serr) {
			t.Fatalf("unexpected journal on disk (stat err=%v)", serr)
		}
		if !cl.resetCalled || cl.rejoinChecks != 1 || cl.pinned {
			t.Errorf("failback incomplete: resetCalled=%v rejoinChecks=%d pinned=%v",
				cl.resetCalled, cl.rejoinChecks, cl.pinned)
		}
		if cl.syncPolls != 1 {
			t.Errorf("SyncEstablished polled %d times, want 1", cl.syncPolls)
		}
	})

	t.Run("fresh-StateInit-post-rename-sync-error-keeps-hold", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		cl := newPreStopTraceCluster19397()
		syncErr := errors.New("injected post-rename dir fsync failure")

		origWrite := writeUpgradeJournal
		writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
			// Simulate the journal file landing on disk before dir fsync fails.
			if err := os.WriteFile(path, data, mode); err != nil {
				return err
			}
			return syncErr
		}
		t.Cleanup(func() { writeUpgradeJournal = origWrite })

		err := runRollingRollbackWith(fx.r, cl, fastRC(), "")
		if err == nil || !errors.Is(err, syncErr) {
			t.Fatalf("err = %v, want wrapping %v", err, syncErr)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("post-rename journal write failure misclassified as errRollbackRefusedBeforeStop: %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
		if cl.resetCalled || !cl.pinned {
			t.Errorf("node should remain held secondary when ROLLINGBACK journal landed on disk: resetCalled=%v pinned=%v",
				cl.resetCalled, cl.pinned)
		}
	})

	t.Run("parked-STOPPED-adoption-saveJournal-failure-keeps-hold", func(t *testing.T) {
		r, cfg, fs, _ := seedParkedHAForwardCut(t, "flip-failed")
		// Restarted previous version forces needsDrain=true while adopting the
		// parked StateStopped forward journal (#19289).
		fs.unitRunning = true
		fs.runningUnitExe = filepath.Join(cfg.VersionsDir, "1.0.0", "xpfd")
		cl := newPreStopTraceCluster19397()
		saveErr := errors.New("injected saveJournal failure during parked adoption")

		origWrite := writeUpgradeJournal
		writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
			return saveErr
		}
		t.Cleanup(func() { writeUpgradeJournal = origWrite })

		err := runRollingRollbackWith(r, cl, fastRC(), "")
		if err == nil || !errors.Is(err, saveErr) {
			t.Fatalf("err = %v, want wrapping %v", err, saveErr)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("parked STOPPED adoption saveJournal failure must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		if !cl.forced {
			t.Fatal("premise: ForceSecondary should have run for restarted previous version")
		}
		if cl.resetCalled || !cl.pinned {
			t.Errorf("parked STOPPED adoption failure must keep drain hold: resetCalled=%v pinned=%v",
				cl.resetCalled, cl.pinned)
		}
	})
}

// TestRollingRollbackResumedAndPostStopSignalControls19397 pins the
// neighbouring arms so the #19397 pre-STOP sentinel widening cannot regress:
//  1. Post-STOP signal still commits rollback, returns
//     *rollbackCommittedDeferredError (never errRollbackRefusedBeforeStop),
//     and runs sync + rejoin.
//  2. Resumed StateRollingBack journal with a pre-existing signal (even when
//     needsDrain == true) defers the signal, completes rollback, and rejoins.
//  3. Corrupt/unreadable journal, unknown journal state (order() < 0), and
//     non-adopted post-STOP forward journals (atLeast(StateStopped)) with a
//     pending signal fall through fail-closed without claiming "the daemon
//     was not stopped", without wrapping errRollbackRefusedBeforeStop, and
//     keep the drain hold.
//  4. Pre-STOP non-StateInit forward journal (StateCopied) with a pending
//     signal takes rollbackSignalAbortBeforeStop's non-StateInit arm (aborts
//     before STOP without wrapping errRollbackRefusedBeforeStop) and keeps
//     the drain hold.
func TestRollingRollbackResumedAndPostStopSignalControls19397(t *testing.T) {
	t.Run("post-STOP-signal-commits-and-rejoins", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		cl := newPreStopTraceCluster19397()
		g, stop := InstallSignalGuard(nil)
		defer stop()
		fx.fs.stopHook = func() { g.DeliverForTest(syscall.SIGINT) }

		rc := fastRC()
		rc.SignalGuard = g
		err := runRollingRollbackWith(fx.r, cl, rc, "")
		var committedDeferred *rollbackCommittedDeferredError
		if !errors.As(err, &committedDeferred) {
			t.Fatalf("post-STOP SIGINT: err = %v, want *rollbackCommittedDeferredError", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("post-STOP SIGINT must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		if got := currentTarget(t, fx.cfg); got != "1.0.0" {
			t.Fatalf("current = %q, want 1.0.0", got)
		}
		if !cl.resetCalled || cl.rejoinChecks == 0 || cl.pinned {
			t.Errorf("post-STOP committed rollback did not rejoin: resetCalled=%v rejoinChecks=%d pinned=%v",
				cl.resetCalled, cl.rejoinChecks, cl.pinned)
		}
	})

	t.Run("resumed-ROLLINGBACK-with-pending-signal-defers-and-completes", func(t *testing.T) {
		fx := seedFailedStopRollback12175(t)
		cl := newPreStopTraceCluster19397()
		g, stop := InstallSignalGuard(nil)
		defer stop()
		g.DeliverForTest(syscall.SIGTERM)

		rc := fastRC()
		rc.SignalGuard = g
		err := runRollingRollbackWith(fx.r, cl, rc, "")
		var committedDeferred *rollbackCommittedDeferredError
		if !errors.As(err, &committedDeferred) {
			t.Fatalf("resumed ROLLINGBACK with pending SIGTERM: err = %v, want *rollbackCommittedDeferredError", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("resumed ROLLINGBACK must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		if !cl.forced {
			t.Fatal("premise: ForceSecondary should have run (needsDrain == true for running primary daemon)")
		}
		if got := currentTarget(t, fx.cfg); got != "1.0.0" {
			t.Fatalf("current = %q, want 1.0.0", got)
		}
		if !cl.resetCalled || cl.rejoinChecks == 0 || cl.pinned {
			t.Errorf("resumed ROLLINGBACK did not rejoin: resetCalled=%v rejoinChecks=%d pinned=%v",
				cl.resetCalled, cl.rejoinChecks, cl.pinned)
		}
	})

	t.Run("corrupt-journal-with-pending-signal-fails-closed-and-keeps-hold", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		g, stop := InstallSignalGuard(nil)
		defer stop()
		cl := newPreStopTraceCluster19397()
		cl.onDrainComplete = func() {
			if err := os.WriteFile(fx.cfg.JournalPath, []byte("{corrupt-json"), 0644); err != nil {
				t.Errorf("corrupt journal: %v", err)
			}
			g.DeliverForTest(syscall.SIGINT)
		}

		rc := fastRC()
		rc.SignalGuard = g
		err := runRollingRollbackWith(fx.r, cl, rc, "")
		if err == nil || !strings.Contains(err.Error(), "parse upgrade journal") {
			t.Fatalf("corrupt journal + SIGINT: err = %v, want journal parse error (not fake pre-STOP abort)", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("corrupt journal must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
		if cl.resetCalled || !cl.pinned {
			t.Errorf("corrupt journal must keep drain hold: resetCalled=%v pinned=%v",
				cl.resetCalled, cl.pinned)
		}
	})

	t.Run("unknown-journal-state-with-pending-signal-fails-closed-and-keeps-hold", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		g, stop := InstallSignalGuard(nil)
		defer stop()
		cl := newPreStopTraceCluster19397()
		cl.onDrainComplete = func() {
			raw := []byte(`{"state":"UNKNOWN_POST_STOP","target_version":"3.0.0","previous_version":"2.0.0"}`)
			if err := os.WriteFile(fx.cfg.JournalPath, raw, 0644); err != nil {
				t.Errorf("write unknown-state journal: %v", err)
			}
			g.DeliverForTest(syscall.SIGINT)
		}

		rc := fastRC()
		rc.SignalGuard = g
		err := runRollingRollbackWith(fx.r, cl, rc, "")
		if err == nil || !strings.Contains(err.Error(), "refusing while upgrade journal is in-flight") {
			t.Fatalf("unknown journal state + SIGINT: err = %v, want in-flight journal refusal", err)
		}
		if strings.Contains(err.Error(), "the daemon was not stopped") {
			t.Fatalf("unknown journal state must not claim daemon was not stopped: %v", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("unknown journal state must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
		if !cl.forced || cl.resetCalled || !cl.pinned {
			t.Errorf("unknown journal state must keep drain hold: forced=%v resetCalled=%v pinned=%v",
				cl.forced, cl.resetCalled, cl.pinned)
		}
	})

	t.Run("non-adopted-post-STOP-StateStarted-mid-drain-fails-closed", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		g, stop := InstallSignalGuard(nil)
		defer stop()
		cl := newPreStopTraceCluster19397()
		cl.onDrainComplete = func() {
			if err := fx.r.saveJournal(&Journal{
				State:           StateStarted,
				TargetVersion:   "3.0.0",
				PreviousVersion: "2.0.0",
			}); err != nil {
				t.Errorf("save StateStarted journal: %v", err)
			}
			g.DeliverForTest(syscall.SIGINT)
		}

		rc := fastRC()
		rc.SignalGuard = g
		err := runRollingRollbackWith(fx.r, cl, rc, "")
		if err == nil || !strings.Contains(err.Error(), "refusing while upgrade journal is in-flight") {
			t.Fatalf("StateStarted mid-drain + SIGINT: err = %v, want in-flight journal refusal", err)
		}
		if strings.Contains(err.Error(), "the daemon was not stopped") {
			t.Fatalf("StateStarted journal must not claim daemon was not stopped: %v", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("StateStarted journal must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
		if !cl.forced || cl.resetCalled || !cl.pinned {
			t.Errorf("StateStarted journal must keep drain hold: forced=%v resetCalled=%v pinned=%v",
				cl.forced, cl.resetCalled, cl.pinned)
		}
	})

	t.Run("standalone-STOPPED-forward-journal-with-pending-signal-refuses-inflight", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		if err := fx.r.saveJournal(&Journal{
			State:           StateStopped,
			TargetVersion:   "3.0.0",
			PreviousVersion: "2.0.0",
		}); err != nil {
			t.Fatalf("save StateStopped journal: %v", err)
		}
		g, stop := InstallSignalGuard(nil)
		defer stop()
		g.DeliverForTest(syscall.SIGINT)

		err := fx.r.RollbackTo("", RollbackOptions{ClusterCoordinated: false, SignalGuard: g})
		if err == nil || !strings.Contains(err.Error(), "refusing while upgrade journal is in-flight") {
			t.Fatalf("standalone StateStopped + SIGINT: err = %v, want in-flight journal refusal", err)
		}
		if strings.Contains(err.Error(), "the daemon was not stopped") {
			t.Fatalf("standalone StateStopped must not claim daemon was not stopped: %v", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("standalone StateStopped must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
	})

	t.Run("pre-STOP-non-StateInit-StateCopied-with-pending-signal-aborts-without-failback", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		g, stop := InstallSignalGuard(nil)
		defer stop()
		cl := newPreStopTraceCluster19397()
		cl.onDrainComplete = func() {
			if err := fx.r.saveJournal(&Journal{
				State:           StateCopied,
				TargetVersion:   "3.0.0",
				PreviousVersion: "2.0.0",
			}); err != nil {
				t.Errorf("save StateCopied journal: %v", err)
			}
			g.DeliverForTest(syscall.SIGHUP)
		}

		rc := fastRC()
		rc.SignalGuard = g
		err := runRollingRollbackWith(fx.r, cl, rc, "")
		if err == nil || !strings.Contains(err.Error(), "aborted by hangup before STOP; the daemon was not stopped (#16796)") {
			t.Fatalf("StateCopied mid-drain + SIGHUP: err = %v, want non-StateInit pre-STOP signal abort", err)
		}
		if errors.Is(err, errRollbackRefusedBeforeStop) {
			t.Fatalf("StateCopied pre-STOP signal abort must not wrap errRollbackRefusedBeforeStop: %v", err)
		}
		assertNoDestructiveCalls(t, fx.fs)
		if !cl.forced || cl.resetCalled || !cl.pinned {
			t.Errorf("StateCopied pre-STOP signal abort must keep drain hold: forced=%v resetCalled=%v pinned=%v",
				cl.forced, cl.resetCalled, cl.pinned)
		}
	})
}
