package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestStoppedTransitionPreRenameFailureRestartsRunningUnit19837 pins #19837:
// after Runner stops a previously running daemon and persists the cut-boundary
// snapshot, a definitive pre-rename failure persisting the STOPPED journal
// transition must restart the old daemon exactly once, perform no flip, and
// leave the durable journal at VERIFIED so a retry cuts cleanly.
func TestStoppedTransitionPreRenameFailureRestartsRunningUnit19837(t *testing.T) {
	fs := newFakeSystem(t, "1.0.0")
	r, cfg := testEnv(t, fs)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("first cut: %v", err)
	}
	stageSecondCut(t, r, cfg, fs)

	renameErr := errors.New("injected pre-rename STOPPED journal failure")
	stoppedWrites := 0
	origWrite := writeUpgradeJournal
	t.Cleanup(func() { writeUpgradeJournal = origWrite })
	writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
		var j Journal
		if err := json.Unmarshal(data, &j); err == nil && j.State == StateStopped {
			stoppedWrites++
			if stoppedWrites == 1 {
				restore := fsatomic.SetRenameFileForTesting(func(string, string) error {
					return renameErr
				})
				err := origWrite(path, data, mode)
				restore()
				return err
			}
		}
		return origWrite(path, data, mode)
	}

	fs.calls = nil
	err := r.Run(Options{})
	if err == nil || !errors.Is(err, renameErr) {
		t.Fatalf("Run error = %v, want wrapped %v", err, renameErr)
	}
	var post *fsatomic.PostRenameSyncError
	if errors.As(err, &post) {
		t.Fatalf("pre-rename STOPPED failure must not classify as PostRenameSyncError: %v", err)
	}
	if stoppedWrites != 1 {
		t.Fatalf("STOPPED journal write attempts = %d, want 1", stoppedWrites)
	}
	if !fs.unitRunning {
		t.Fatal("old daemon remained stopped after pre-rename STOPPED transition failure")
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Fatalf("current -> %q after STOPPED transition failure, want old 1.0.0 (no flip)", got)
	}
	stops, starts, dropins, reloads := 0, 0, 0, 0
	lastStop, lastStart := -1, -1
	for i, call := range fs.calls {
		switch call {
		case "stop":
			stops++
			lastStop = i
		case "start":
			starts++
			lastStart = i
		case "dropin":
			dropins++
		case "daemon-reload":
			reloads++
		}
	}
	if stops != 1 || starts != 1 || lastStop >= lastStart {
		t.Fatalf("want 1 stop followed by 1 recovery start, got stops=%d starts=%d calls=%v", stops, starts, fs.calls)
	}
	if dropins != 0 || reloads != 0 {
		t.Fatalf("flip ran despite STOPPED transition failure: dropins=%d reloads=%d calls=%v", dropins, reloads, fs.calls)
	}
	j, loadErr := r.loadJournal()
	if loadErr != nil {
		t.Fatalf("load journal: %v", loadErr)
	}
	if j.State != StateVerified {
		t.Fatalf("durable journal state = %s, want VERIFIED (pre-STOP)", j.State)
	}

	// Retry recovers cleanly and commits 2.0.0.
	if err := r.Run(Options{}); err != nil {
		t.Fatalf("retry Run after pre-rename STOPPED failure: %v", err)
	}
	if got := currentTarget(t, cfg); got != "2.0.0" {
		t.Fatalf("current -> %q after retry, want 2.0.0", got)
	}
}

// TestStoppedTransitionPreRenameFailureDoesNotStartStoppedUnit19837 verifies
// both administrative-stop shapes: neither UnitAlreadyStopped=true nor a unit
// already inactive before StopUnit may be started when the STOPPED journal
// write fails pre-rename.
func TestStoppedTransitionPreRenameFailureDoesNotStartStoppedUnit19837(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"unit-already-stopped-opt", Options{UnitAlreadyStopped: true}},
		{"administratively-inactive-unit", Options{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := newFakeSystem(t, "1.0.0")
			r, cfg := testEnv(t, fs)
			if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
				t.Fatalf("first cut: %v", err)
			}
			stageSecondCut(t, r, cfg, fs)
			fs.unitRunning = false
			fs.runningUnitExe = ""

			renameErr := errors.New("injected pre-rename STOPPED journal failure")
			origWrite := writeUpgradeJournal
			t.Cleanup(func() { writeUpgradeJournal = origWrite })
			writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
				var j Journal
				if err := json.Unmarshal(data, &j); err == nil && j.State == StateStopped {
					restore := fsatomic.SetRenameFileForTesting(func(string, string) error {
						return renameErr
					})
					err := origWrite(path, data, mode)
					restore()
					return err
				}
				return origWrite(path, data, mode)
			}

			fs.calls = nil
			err := r.Run(tc.opts)
			if err == nil || !errors.Is(err, renameErr) {
				t.Fatalf("Run error = %v, want wrapped %v", err, renameErr)
			}
			if fs.unitRunning {
				t.Fatalf("administratively stopped unit was started on STOPPED transition failure: calls=%v", fs.calls)
			}
			for _, call := range fs.calls {
				if call == "start" || call == "dropin" || call == "daemon-reload" {
					t.Fatalf("unexpected %q call for administratively stopped unit: calls=%v", call, fs.calls)
				}
			}
			if got := currentTarget(t, cfg); got != "1.0.0" {
				t.Fatalf("current -> %q, want 1.0.0 (no flip)", got)
			}
			j, loadErr := r.loadJournal()
			if loadErr != nil {
				t.Fatalf("load journal: %v", loadErr)
			}
			if j.State != StateVerified {
				t.Fatalf("durable journal state = %s, want VERIFIED", j.State)
			}
		})
	}
}

// TestStoppedTransitionPostRenameSyncErrorReconciles19837 injects a post-rename
// directory-fsync error specifically on the STOPPED journal write: the rename
// already landed visibly as STOPPED while durability is unproven. Runner must
// not flip and must not blindly restart the old daemon against a visibly landed
// STOPPED journal; it leaves the unit stopped and journal at STOPPED so a
// subsequent Run resumes cleanly through STOPPED recovery.
func TestStoppedTransitionPostRenameSyncErrorReconciles19837(t *testing.T) {
	fs := newFakeSystem(t, "1.0.0")
	r, cfg := testEnv(t, fs)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("first cut: %v", err)
	}
	stageSecondCut(t, r, cfg, fs)

	dirSyncErr := errors.New("injected STOPPED post-rename dir fsync failure")
	stoppedWrites := 0
	origWrite := writeUpgradeJournal
	t.Cleanup(func() { writeUpgradeJournal = origWrite })
	writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
		var j Journal
		if err := json.Unmarshal(data, &j); err == nil && j.State == StateStopped {
			stoppedWrites++
			if stoppedWrites == 1 {
				restore := fsatomic.SetAfterRenameSyncDirForTesting(func(string) error {
					return dirSyncErr
				})
				err := origWrite(path, data, mode)
				restore()
				return err
			}
		}
		return origWrite(path, data, mode)
	}

	fs.calls = nil
	err := r.Run(Options{})
	if err == nil {
		t.Fatal("Run returned nil on STOPPED post-rename dir sync failure, want error")
	}
	var post *fsatomic.PostRenameSyncError
	if !errors.As(err, &post) {
		t.Fatalf("Run error = %v, want wrapped *fsatomic.PostRenameSyncError", err)
	}
	if !errors.Is(err, dirSyncErr) {
		t.Fatalf("Run error = %v, want wrapped %v", err, dirSyncErr)
	}
	if !strings.Contains(err.Error(), "post-rename sync unproven") {
		t.Fatalf("Run error = %v, want explicit ambiguous-publication message", err)
	}
	if fs.unitRunning {
		t.Fatalf("unit was restarted despite visibly landed STOPPED journal: calls=%v", fs.calls)
	}
	for _, call := range fs.calls {
		if call == "start" || call == "dropin" || call == "daemon-reload" {
			t.Fatalf("unexpected %q after STOPPED post-rename sync failure: calls=%v", call, fs.calls)
		}
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Fatalf("current -> %q after post-rename STOPPED failure, want 1.0.0 (no flip)", got)
	}
	j, loadErr := r.loadJournal()
	if loadErr != nil {
		t.Fatalf("load journal: %v", loadErr)
	}
	if j.State != StateStopped {
		t.Fatalf("visible journal state = %s, want STOPPED (matching landed rename and stopped unit)", j.State)
	}

	// Subsequent Run resumes cleanly from STOPPED and commits 2.0.0.
	if err := r.Run(Options{}); err != nil {
		t.Fatalf("resume Run from STOPPED after post-rename sync failure: %v", err)
	}
	if got := currentTarget(t, cfg); got != "2.0.0" {
		t.Fatalf("current -> %q after resume, want 2.0.0", got)
	}
	if !fs.unitRunning {
		t.Fatal("new daemon not running after resume")
	}
}

// TestStoppedTransitionPreRenameFailureUnitActiveProbeErrorFallback19837 pins
// the conservative fallback in cutover.go: when Sys.UnitActive fails with a
// probe error immediately before StopUnit, Runner assumes the unit may have
// been active (stoppedByRun=true) so a pre-rename STOPPED journal failure
// restarts the old daemon once instead of stranding a previously running unit.
func TestStoppedTransitionPreRenameFailureUnitActiveProbeErrorFallback19837(t *testing.T) {
	fs := newFakeSystem(t, "1.0.0")
	r, cfg := testEnv(t, fs)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("first cut: %v", err)
	}
	stageSecondCut(t, r, cfg, fs)

	fs.unitActiveErr = errors.New("injected dbus timeout on UnitActive")
	renameErr := errors.New("injected pre-rename STOPPED journal failure")
	origWrite := writeUpgradeJournal
	t.Cleanup(func() { writeUpgradeJournal = origWrite })
	writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
		var j Journal
		if err := json.Unmarshal(data, &j); err == nil && j.State == StateStopped {
			restore := fsatomic.SetRenameFileForTesting(func(string, string) error {
				return renameErr
			})
			err := origWrite(path, data, mode)
			restore()
			return err
		}
		return origWrite(path, data, mode)
	}

	fs.calls = nil
	err := r.Run(Options{})
	if err == nil || !errors.Is(err, renameErr) {
		t.Fatalf("Run error = %v, want wrapped %v", err, renameErr)
	}
	if !fs.unitRunning {
		t.Fatal("conservative fallback on UnitActive probe error must restart the old daemon")
	}
	starts := 0
	for _, call := range fs.calls {
		if call == "start" {
			starts++
		}
		if call == "dropin" || call == "daemon-reload" {
			t.Fatalf("unexpected flip call %q on STOPPED journal failure: calls=%v", call, fs.calls)
		}
	}
	if starts != 1 {
		t.Fatalf("recovery start count = %d, want 1 (calls=%v)", starts, fs.calls)
	}
	if got := currentTarget(t, cfg); got != "1.0.0" {
		t.Fatalf("current -> %q, want 1.0.0 (no flip)", got)
	}
}
