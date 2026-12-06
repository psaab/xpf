package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRequireUnitActive_RefusesInactivePreInit_19531 proves that an automated
// postinst cut (RequireUnitActive=true, wired to `xpfd upgrade --if-active`)
// refuses before writing any journal or stopping/starting the unit when the
// systemd unit is inactive (#19531).
func TestRequireUnitActive_RefusesInactivePreInit_19531(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	fs.unitRunning = false
	fs.runningUnitExe = ""
	fs.calls = nil

	err := r.Run(Options{RequireUnitActive: true})
	if err == nil {
		t.Fatal("expected inactive unit refusal with RequireUnitActive=true, got nil")
	}
	if !errors.Is(err, ErrUnitInactiveBeforeStop) {
		t.Fatalf("expected ErrUnitInactiveBeforeStop, got: %v", err)
	}
	if errors.Is(err, ErrUnitActiveProbeFailed) {
		t.Fatalf("definitive inactivity must not report ErrUnitActiveProbeFailed: %v", err)
	}
	var beforeStop *cutBeforeStopError
	if !errors.As(err, &beforeStop) {
		t.Fatalf("expected error wrapped as cutBeforeStopError, got: %v", err)
	}
	for _, c := range fs.calls {
		if c == "stop" || c == "start" || c == "dropin" || c == "daemon-reload" {
			t.Errorf("live mutation %q occurred despite RequireUnitActive refusal", c)
		}
	}
	if fs.unitRunning {
		t.Error("administratively stopped unit was started despite RequireUnitActive=true")
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Error("journal was written despite pre-INIT inactive refusal")
	}
	target, _ := os.Readlink(filepath.Join(cfg.VersionsDir, "current"))
	if filepath.Base(target) != "1.0.0" {
		t.Errorf("versions/current moved off 1.0.0: %q", target)
	}
}

// TestRequireUnitActive_RefusesProbeErrorFailClosed_19531 proves that an
// indeterminate UnitActive probe error fails closed with
// ErrUnitActiveProbeFailed (distinct from ErrUnitInactiveBeforeStop so
// postinst records cut-failed while still skipping `systemctl start`) even
// when the unit is running (#19531).
func TestRequireUnitActive_RefusesProbeErrorFailClosed_19531(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	fs.unitRunning = true // probe error alone must cause the refusal
	fs.unitActiveErr = errors.New("systemd dbus unavailable")
	fs.calls = nil

	err := r.Run(Options{RequireUnitActive: true})
	if !errors.Is(err, ErrUnitActiveProbeFailed) {
		t.Fatalf("expected ErrUnitActiveProbeFailed on probe error, got: %v", err)
	}
	if errors.Is(err, ErrUnitInactiveBeforeStop) {
		t.Fatalf("probe error must not collapse into ErrUnitInactiveBeforeStop: %v", err)
	}
	if !strings.Contains(err.Error(), "systemd dbus unavailable") {
		t.Fatalf("expected underlying probe error in message, got: %v", err)
	}
	var beforeStop *cutBeforeStopError
	if !errors.As(err, &beforeStop) {
		t.Fatalf("expected probe error wrapped as cutBeforeStopError, got: %v", err)
	}
	for _, c := range fs.calls {
		if c == "stop" || c == "start" || c == "dropin" || c == "daemon-reload" {
			t.Errorf("live mutation %q occurred despite UnitActive probe error", c)
		}
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Error("journal was written despite pre-INIT probe error")
	}
}

// TestRequireUnitActive_ClosesTOCTOUDuringVerify_19531 proves the pre-STOP
// re-check catches an operator stopping/disabling xpfd while COPY/VERIFY is in
// flight, aborts before StopUnit/flip/StartUnit, clears the StateVerified
// journal and orphan target .dbsnap, and leaves a subsequent fresh cut
// re-running verify-dataplane cleanly (#19531).
func TestRequireUnitActive_ClosesTOCTOUDuringVerify_19531(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	fs.unitRunning = true
	fs.calls = nil
	fs.verifyHook = func() {
		// Simulate operator running `systemctl disable --now xpfd` mid-verify.
		fs.unitRunning = false
		fs.runningUnitExe = ""
	}

	err := r.Run(Options{RequireUnitActive: true})
	if !errors.Is(err, ErrUnitInactiveBeforeStop) {
		t.Fatalf("expected ErrUnitInactiveBeforeStop after mid-verify stop, got: %v", err)
	}
	var beforeStop *cutBeforeStopError
	if !errors.As(err, &beforeStop) {
		t.Fatalf("expected error wrapped as cutBeforeStopError, got: %v", err)
	}
	for _, c := range fs.calls {
		if c == "stop" || c == "start" || c == "dropin" || c == "daemon-reload" {
			t.Errorf("live mutation %q occurred after mid-verify stop", c)
		}
	}
	if fs.unitRunning {
		t.Error("unit was started after becoming inactive during verify")
	}
	target, _ := os.Readlink(filepath.Join(cfg.VersionsDir, "current"))
	if filepath.Base(target) != "1.0.0" {
		t.Errorf("versions/current moved off 1.0.0: %q", target)
	}
	// Journal and orphan target DB snapshot MUST be cleared so neither
	// RollbackTo nor a subsequent fresh cut is wedged on StateVerified.
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Fatalf("upgrade journal was left behind after pre-STOP TOCTOU refusal: %v", serr)
	}
	orphanSnap := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
	if _, serr := os.Stat(orphanSnap); !os.IsNotExist(serr) {
		t.Fatalf("orphan target DB snapshot %s was left behind after pre-STOP TOCTOU refusal", orphanSnap)
	}

	// Follow-up fresh cut after the operator re-starts xpfd MUST re-run
	// verify-dataplane (proving it did not resume a stale StateVerified journal).
	fs.unitRunning = true
	fs.verifyHook = nil
	fs.calls = nil
	if err := r.Run(Options{RequireUnitActive: true}); err != nil {
		t.Fatalf("follow-up fresh cut after TOCTOU refusal failed: %v", err)
	}
	sawVerify := false
	for _, c := range fs.calls {
		if c == "verify" {
			sawVerify = true
			break
		}
	}
	if !sawVerify {
		t.Fatalf("follow-up cut skipped verify-dataplane (stale journal resumed?): calls=%v", fs.calls)
	}
}

// TestRequireUnitActive_TOCTOURefusalDoesNotWedgeRollback_19531 proves that
// after a mid-verify pre-STOP refusal (inactive or probe error), operator
// `RollbackTo` is NOT wedged by an in-flight StateVerified journal (#19531).
func TestRequireUnitActive_TOCTOURefusalDoesNotWedgeRollback_19531(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")

	// Commit 2.0.0 so 1.0.0 is a committed predecessor eligible for RollbackTo.
	if err := r.Run(Options{RequireUnitActive: true}); err != nil {
		t.Fatalf("initial cut to 2.0.0 failed: %v", err)
	}

	// Stage 3.0.0 and fail the pre-STOP probe during verify.
	fs.stagedVersion = "3.0.0"
	for _, b := range managedBins {
		writeFakeBin(t, filepath.Join(cfg.StagedDir, b), "binary-"+b+"-3.0.0")
	}
	publishStagedGen(t, r)
	fs.verifyHook = func() {
		fs.unitActiveErr = errors.New("dbus timed out mid-verify")
	}

	err := r.Run(Options{RequireUnitActive: true})
	if !errors.Is(err, ErrUnitActiveProbeFailed) {
		t.Fatalf("expected ErrUnitActiveProbeFailed, got: %v", err)
	}
	if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
		t.Fatalf("upgrade journal was left behind after mid-verify probe failure: %v", serr)
	}

	// Clear the synthetic probe fault and verify RollbackTo(1.0.0) succeeds.
	fs.unitActiveErr = nil
	fs.verifyHook = nil
	if err := r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
		t.Fatalf("RollbackTo was wedged after pre-STOP TOCTOU refusal: %v", err)
	}
	target, _ := os.Readlink(filepath.Join(cfg.VersionsDir, "current"))
	if filepath.Base(target) != "1.0.0" {
		t.Errorf("versions/current = %q after rollback, want 1.0.0", target)
	}
}

// TestRequireUnitActive_AllowsActiveUnit_19531 is the positive no-regression
// check: an active standalone unit cuts over cleanly under RequireUnitActive.
func TestRequireUnitActive_AllowsActiveUnit_19531(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	fs.unitRunning = true

	if err := r.Run(Options{RequireUnitActive: true}); err != nil {
		t.Fatalf("active standalone cut with RequireUnitActive failed: %v", err)
	}
	if !fs.unitRunning {
		t.Error("unit should be running after completed cut")
	}
	target, _ := os.Readlink(filepath.Join(cfg.VersionsDir, "current"))
	if filepath.Base(target) != "2.0.0" {
		t.Errorf("versions/current = %q, want 2.0.0", target)
	}
}

// TestManualUpgrade_AllowsInactiveRecovery_19531 preserves the operator
// recovery path: a manual `xpfd upgrade` (RequireUnitActive=false) still cuts
// over and brings up a stopped/crashed daemon.
func TestManualUpgrade_AllowsInactiveRecovery_19531(t *testing.T) {
	fs := newFakeSystem(t, "2.0.0")
	r, cfg := testEnv(t, fs)
	seedInitialCurrent(t, r, cfg, "1.0.0")
	fs.unitRunning = false
	fs.runningUnitExe = ""

	if err := r.Run(Options{}); err != nil {
		t.Fatalf("manual recovery cut on inactive unit failed: %v", err)
	}
	if !fs.unitRunning {
		t.Error("manual recovery cut did not start new daemon")
	}
	target, _ := os.Readlink(filepath.Join(cfg.VersionsDir, "current"))
	if filepath.Base(target) != "2.0.0" {
		t.Errorf("versions/current = %q, want 2.0.0", target)
	}
}
