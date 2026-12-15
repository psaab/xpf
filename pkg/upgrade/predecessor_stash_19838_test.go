package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// failingSecondFileCopyTree copies the first regular file from src into dst
// (creating a genuinely partial destination directory) and then fails on the
// second file, modeling a mid-copy I/O fault in CopyTreeDurable without
// relying on root-bypassable chmod tricks.
func failingSecondFileCopyTree(injected error) func(src, dst string) (string, error) {
	return func(src, dst string) (string, error) {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return "", err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return "", err
		}
		copied := 0
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			copied++
			if copied == 2 {
				return "", injected
			}
			data, rerr := os.ReadFile(filepath.Join(src, e.Name()))
			if rerr != nil {
				return "", rerr
			}
			if werr := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o600); werr != nil {
				return "", werr
			}
		}
		return "", injected
	}
}

// TestSnapshotConfigDB_StashSecondFileFailurePreservesFreshAndErrors19838 pins
// #19838 at the snapshotConfigDB boundary: when a predecessor snapshot stash
// fails on the second file, the staging directory is cleaned up, the complete
// fresh snapshot at .<ver>.dbsnap remains intact (neither absent nor partial),
// j.DBSnapshotPath is cleared, and snapshotConfigDB returns the stash error.
func TestSnapshotConfigDB_StashSecondFileFailurePreservesFreshAndErrors19838(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
	// Populate a multi-file predecessor snapshot and a distinct multi-file live DB.
	const (
		predActive  = liveEnvelope16765 + `{"Children":[{"Keys":["system","host-name","PRED-1.0.0-ACTIVE"]}]}`
		predSecond  = `{"rollback":1,"era":"pred-1.0.0"}`
		freshActive = liveEnvelope16765 + `{"Children":[{"Keys":["system","host-name","FRESH-2.0.0-ACTIVE"]}]}`
		freshSecond = `{"rollback":1,"era":"fresh-2.0.0"}`
	)
	mkfile(t, filepath.Join(snapDir, "active.json"), predActive)
	mkfile(t, filepath.Join(snapDir, "rollback-1.json"), predSecond)
	mkfile(t, filepath.Join(cfg.ConfigDBDir, "active.json"), freshActive)
	mkfile(t, filepath.Join(cfg.ConfigDBDir, "rollback-1.json"), freshSecond)
	genid := stagePredecessor14720(t, r, cfg, fs, true)

	j := &Journal{
		State:            StateStaged,
		TargetVersion:    "1.0.0",
		PreviousVersion:  "2.0.0",
		SourceGeneration: genid,
	}
	backup, err := r.backupCommittedPredecessor(j, j.TargetVersion)
	if err != nil || backup == nil {
		t.Fatalf("backupCommittedPredecessor = (%v, %v), want non-nil", backup, err)
	}
	backup.stashImmune = true
	t.Cleanup(func() { r.discardPredecessorBackup(backup) })

	stashErr := errors.New("injected second-file stash copy EIO")
	origStash := stashSnapshotCopyTree
	stashSnapshotCopyTree = failingSecondFileCopyTree(stashErr)
	t.Cleanup(func() { stashSnapshotCopyTree = origStash })

	err = r.snapshotConfigDB(j, backup)
	if err == nil || !errors.Is(err, stashErr) {
		t.Fatalf("snapshotConfigDB error = %v, want wrapped %v", err, stashErr)
	}
	if j.DBSnapshotPath != "" || j.AdvancedStateFloor {
		t.Fatalf("failed stash left journal advertising snapshot: path=%q advanced=%v",
			j.DBSnapshotPath, j.AdvancedStateFloor)
	}

	// Canonical tree must still hold the COMPLETE fresh snapshot (both files).
	gotActive, err := os.ReadFile(filepath.Join(snapDir, "active.json"))
	if err != nil || string(gotActive) != freshActive {
		t.Fatalf("canonical active.json = (%q, %v), want intact fresh %q", gotActive, err, freshActive)
	}
	gotSecond, err := os.ReadFile(filepath.Join(snapDir, "rollback-1.json"))
	if err != nil || string(gotSecond) != freshSecond {
		t.Fatalf("canonical rollback-1.json = (%q, %v), want intact fresh %q", gotSecond, err, freshSecond)
	}
	stageMatches, gerr := filepath.Glob(snapDir + ".stage-*" + partialSuffix)
	if gerr != nil {
		t.Fatalf("glob staging partials: %v", gerr)
	}
	if len(stageMatches) != 0 {
		t.Fatalf("staging partial left behind: %v", stageMatches)
	}

	// Control: once copy succeeds, stash adopts the exact complete predecessor bytes.
	stashSnapshotCopyTree = origStash
	if err := r.snapshotConfigDB(j, backup); err != nil {
		t.Fatalf("healthy snapshotConfigDB stash failed: %v", err)
	}
	if j.DBSnapshotPath != snapDir || !j.AdvancedStateFloor {
		t.Fatalf("successful stash journal = (path=%q advanced=%v), want (%q, true)",
			j.DBSnapshotPath, j.AdvancedStateFloor, snapDir)
	}
	gotActive, err = os.ReadFile(filepath.Join(snapDir, "active.json"))
	if err != nil || string(gotActive) != predActive {
		t.Fatalf("stashed active.json = (%q, %v), want predecessor %q", gotActive, err, predActive)
	}
	gotSecond, err = os.ReadFile(filepath.Join(snapDir, "rollback-1.json"))
	if err != nil || string(gotSecond) != predSecond {
		t.Fatalf("stashed rollback-1.json = (%q, %v), want predecessor %q", gotSecond, err, predSecond)
	}
}

// TestRun_PreflightStashSecondFileFailureDoesNotPublishPreflight19838 drives
// the full Run() path: a second-file failure in applySnapshotStash must fail
// preflight (journal remains STAGED, never PREFLIGHT), return the error, and
// leave the canonical snapshot completely intact (restored to predecessor bytes
// when restore succeeds, with zero .predbak-* leaks).
func TestRun_PreflightStashSecondFileFailureDoesNotPublishPreflight19838(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
	const (
		predActive = liveEnvelope16765 + `{"Children":[{"Keys":["system","host-name","PRED-RUN-ACTIVE"]}]}`
		predSecond = `{"rollback":1,"era":"pred-run"}`
	)
	mkfile(t, filepath.Join(snapDir, "active.json"), predActive)
	mkfile(t, filepath.Join(snapDir, "rollback-1.json"), predSecond)
	plantLiveMarker16765(t, cfg)
	mkfile(t, filepath.Join(cfg.ConfigDBDir, "rollback-1.json"), `{"rollback":1,"era":"live-2.0.0"}`)
	stagePredecessor14720(t, r, cfg, fs, true)

	stashErr := errors.New("injected preflight stash second-file failure")
	origStash := stashSnapshotCopyTree
	stashSnapshotCopyTree = failingSecondFileCopyTree(stashErr)
	t.Cleanup(func() { stashSnapshotCopyTree = origStash })

	err := r.Run(Options{})
	if err == nil || !errors.Is(err, stashErr) || !strings.Contains(err.Error(), "preflight:") {
		t.Fatalf("Run error = %v, want preflight error wrapping %v", err, stashErr)
	}
	j, loadErr := r.loadJournal()
	if loadErr != nil {
		t.Fatalf("load journal: %v", loadErr)
	}
	if j.State != StateStaged {
		t.Fatalf("journal state after failed stash = %s, want STAGED (must not advance to PREFLIGHT)", j.State)
	}
	if j.DBSnapshotPath != "" {
		t.Fatalf("journal DBSnapshotPath = %q after failed preflight stash, want empty", j.DBSnapshotPath)
	}
	// Failure-arm restore reinstated the complete original predecessor tree.
	gotActive, rerr := os.ReadFile(filepath.Join(snapDir, "active.json"))
	if rerr != nil || string(gotActive) != predActive {
		t.Fatalf("canonical active.json = (%q, %v), want restored predecessor %q", gotActive, rerr, predActive)
	}
	gotSecond, rerr := os.ReadFile(filepath.Join(snapDir, "rollback-1.json"))
	if rerr != nil || string(gotSecond) != predSecond {
		t.Fatalf("canonical rollback-1.json = (%q, %v), want restored predecessor %q", gotSecond, rerr, predSecond)
	}
	assertNoPredbakLeftover14720(t, cfg)
}

// TestReplaceSnapshotDirDurable_InterruptedSwapRecoveryAndRollback19838 pins
// crash-window protection and rollback ordering in replaceSnapshotDirDurable:
//  1. A displaced .dbsnap.prev tree survives removeAllPartials() and is
//     restored back to .dbsnap if a crash occurs before the second rename.
//  2. When the second rename (stageDir -> dst) fails, prevDir -> dst rollback
//     and parent SyncDir run BEFORE stageParent is removed, keeping dst intact.
func TestReplaceSnapshotDirDurable_InterruptedSwapRecoveryAndRollback19838(t *testing.T) {
	r, cfg, _ := setupCommittedPredecessor14720(t)
	snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
	prevDir := snapDir + snapshotPrevSuffix
	const origContent = liveEnvelope16765 + `{"Children":[{"Keys":["system","host-name","ORIG-PREV-19838"]}]}`
	mkfile(t, filepath.Join(snapDir, "active.json"), origContent)

	// Model a crash between Rename(dst, prevDir) and Rename(stageDir, dst).
	if err := os.Rename(snapDir, prevDir); err != nil {
		t.Fatalf("simulate mid-swap rename: %v", err)
	}
	// removeAllPartials must NOT delete .prev.
	r.removeAllPartials()
	if _, err := os.Stat(prevDir); err != nil {
		t.Fatalf("removeAllPartials deleted crash-protected %s: %v", prevDir, err)
	}
	// Recovery restores prevDir -> snapDir cleanly.
	if err := r.recoverInterruptedSnapshotSwap(snapDir); err != nil {
		t.Fatalf("recoverInterruptedSnapshotSwap: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(snapDir, "active.json"))
	if err != nil || string(got) != origContent {
		t.Fatalf("recovered snapshot = (%q, %v), want %q", got, err, origContent)
	}
	if _, err := os.Stat(prevDir); !os.IsNotExist(err) {
		t.Fatalf("prevDir still present after recovery: %v", err)
	}

	// Inject failure on Rename(stageDir, dst): verify prevDir -> dst rollback
	// and parent sync run while stageParent still exists, and dst stays intact.
	srcDir := filepath.Join(t.TempDir(), "src")
	mkfile(t, filepath.Join(srcDir, "active.json"), "NEW-CONTENT")

	publishErr := errors.New("injected stage->dst rename EIO")
	rollbackSyncErr := errors.New("injected rollback sync EIO")
	stagePresentAtRollback := false
	origRename := renameSnapshotDir
	origSync := replaceSnapshotSyncDir
	t.Cleanup(func() {
		renameSnapshotDir = origRename
		replaceSnapshotSyncDir = origSync
	})
	renameCalls := 0
	renameSnapshotDir = func(oldpath, newpath string) error {
		renameCalls++
		if renameCalls == 2 && newpath == snapDir {
			return publishErr
		}
		if renameCalls == 3 && oldpath == prevDir && newpath == snapDir {
			matches, _ := filepath.Glob(snapDir + ".stage-*" + partialSuffix)
			stagePresentAtRollback = len(matches) == 1
		}
		return origRename(oldpath, newpath)
	}
	replaceSnapshotSyncDir = func(string) error { return rollbackSyncErr }

	err = r.replaceSnapshotDirDurable(srcDir, snapDir, copyTree)
	if !errors.Is(err, publishErr) || !errors.Is(err, rollbackSyncErr) {
		t.Fatalf("replaceSnapshotDirDurable error = %v, want both %v and %v wrapped via %%w", err, publishErr, rollbackSyncErr)
	}
	if !stagePresentAtRollback {
		t.Fatal("stageParent was removed BEFORE prevDir -> dst rollback completed")
	}
	got, rerr := os.ReadFile(filepath.Join(snapDir, "active.json"))
	if rerr != nil || string(got) != origContent {
		t.Fatalf("snapshot after rollback = (%q, %v), want original %q", got, rerr, origContent)
	}
	stageMatches, _ := filepath.Glob(snapDir + ".stage-*" + partialSuffix)
	if len(stageMatches) != 0 {
		t.Fatalf("failed staging dir left behind after rollback: %v", stageMatches)
	}
}
