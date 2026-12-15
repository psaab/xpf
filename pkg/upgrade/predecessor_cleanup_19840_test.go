package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepeatedPreflightJournalFailureLeavesNoPredbak19840 pins #19840:
// failing only the StatePreflight journal save on repeated eligible attempts
// must never leak unclaimed .predbak-* directories, while preserving the
// canonical predecessor snapshot bytes.
func TestRepeatedPreflightJournalFailureLeavesNoPredbak19840(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	origSnap := append([]byte(nil), predecessorDBSnap14720(t, cfg, "1.0.0")...)
	plantLiveMarker16765(t, cfg)
	stagePredecessor14720(t, r, cfg, fs, true)

	preflightSaveErr := errors.New("injected StatePreflight journal write failure")
	origWrite := writeUpgradeJournal
	t.Cleanup(func() { writeUpgradeJournal = origWrite })
	writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
		var j Journal
		if err := json.Unmarshal(data, &j); err == nil && j.State == StatePreflight {
			return preflightSaveErr
		}
		return origWrite(path, data, mode)
	}

	for attempt := 1; attempt <= 3; attempt++ {
		err := r.Run(Options{})
		if err == nil || !errors.Is(err, preflightSaveErr) {
			t.Fatalf("attempt %d: Run error = %v, want wrapped %v", attempt, err, preflightSaveErr)
		}
		assertNoPredbakLeftover14720(t, cfg)
		assertPredecessorSnapshotContent14720(t, cfg, origSnap)
	}
}

// TestJournalTransitionErrorsAcrossPhasesLeaveNoPredbak19840 verifies the
// scoped owner disposes unconsumed .predbak-* copies on every ordinary
// journal-save error exit (COPIED, VERIFIED, STOPPED).
func TestJournalTransitionErrorsAcrossPhasesLeaveNoPredbak19840(t *testing.T) {
	for _, failState := range []State{StatePreflight, StateCopied, StateVerified, StateStopped} {
		t.Run(string(failState), func(t *testing.T) {
			r, cfg, fs := setupCommittedPredecessor14720(t)
			stagePredecessor14720(t, r, cfg, fs, true)

			injected := fmt.Errorf("injected %s journal write failure", failState)
			origWrite := writeUpgradeJournal
			t.Cleanup(func() { writeUpgradeJournal = origWrite })
			writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
				var j Journal
				if err := json.Unmarshal(data, &j); err == nil && j.State == failState {
					return injected
				}
				return origWrite(path, data, mode)
			}

			err := r.Run(Options{})
			if err == nil || !errors.Is(err, injected) {
				t.Fatalf("Run error = %v, want wrapped %v", err, injected)
			}
			assertNoPredbakLeftover14720(t, cfg)
		})
	}
}

// TestPredbakCleanupFailureLogsRetainedPath19840 verifies that when discarding
// an unconsumed .predbak-* copy fails at os.RemoveAll, the warning explicitly
// names the retained path on disk rather than failing silently.
func TestPredbakCleanupFailureLogsRetainedPath19840(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	stagePredecessor14720(t, r, cfg, fs, true)

	var logs []string
	r.cfg.Logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	preflightSaveErr := errors.New("injected StatePreflight journal write failure")
	origWrite := writeUpgradeJournal
	t.Cleanup(func() { writeUpgradeJournal = origWrite })
	writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
		var j Journal
		if err := json.Unmarshal(data, &j); err == nil && j.State == StatePreflight {
			return preflightSaveErr
		}
		return origWrite(path, data, mode)
	}

	removeErr := errors.New("injected removeAll EBUSY")
	origRemove := removePredecessorBackupDir
	removePredecessorBackupDir = func(string) error { return removeErr }
	t.Cleanup(func() { removePredecessorBackupDir = origRemove })

	err := r.Run(Options{})
	if err == nil || !errors.Is(err, preflightSaveErr) {
		t.Fatalf("Run error = %v, want wrapped %v", err, preflightSaveErr)
	}

	matches, gerr := filepath.Glob(filepath.Join(cfg.VersionsDir, ".predbak-*"))
	if gerr != nil {
		t.Fatalf("glob .predbak-*: %v", gerr)
	}
	if len(matches) != 1 {
		t.Fatalf("expected 1 retained .predbak-* after injected remove failure, got %v", matches)
	}
	retained := matches[0]
	foundLog := false
	for _, line := range logs {
		if strings.Contains(line, retained) && strings.Contains(line, removeErr.Error()) {
			foundLog = true
			break
		}
	}
	if !foundLog {
		t.Fatalf("cleanup failure must log retained path %s and error %v; logs=%v", retained, removeErr, logs)
	}

	// Clean up test fixture cleanly.
	removePredecessorBackupDir = origRemove
	if err := os.RemoveAll(retained); err != nil {
		t.Fatalf("cleanup retained dir: %v", err)
	}
}
