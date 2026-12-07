package upgrade

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// staleOldSys19393 wraps fakeSystem to let #19393 regression tests intercept
// StartUnit/StopUnit deterministically (mutating ConfigDBDir to model a failed
// target writing an N+1 envelope, recording the DB content visible when
// PreviousVersion starts, or injecting a StopUnit failure on rollback).
type staleOldSys19393 struct {
	*fakeSystem
	onStart func(unit string) error
	onStop  func(unit string) error
}

func (s *staleOldSys19393) StartUnit(unit string) error {
	if s.onStart != nil {
		return s.onStart(unit)
	}
	return s.fakeSystem.StartUnit(unit)
}

func (s *staleOldSys19393) StopUnit(unit string) error {
	if s.onStop != nil {
		return s.onStop(unit)
	}
	return s.fakeSystem.StopUnit(unit)
}

func stageVersion19393(t *testing.T, r *Runner, fs *fakeSystem, cfg Config, ver string) {
	t.Helper()
	fs.stagedVersion = ver
	for _, b := range managedBins {
		writeFakeBin(t, filepath.Join(cfg.StagedDir, b), "binary-"+b+"-"+ver)
	}
	publishStagedGen(t, r)
}

// #19393: Every successful operator rollback (`xpfd upgrade --rollback`)
// retains <ConfigDBDir>.old and clears the journal. On a subsequent standalone
// forward cut whose target mutates ConfigDBDir and fails StartUnit or
// HelperHealthy, the first-attempt auto-rollback MUST restore the cut-boundary
// snapshot before starting PreviousVersion rather than misclassifying the
// stale .old as an already-completed restore.
func TestFirstAttemptAutoRollbackRestoresDBDespiteOperatorRollbackOld19393(t *testing.T) {
	const (
		v1PreCutDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-pre-cut"]}]}`
		failedTargetDB = "#xpf-config-envelope v=2 writer=3.0.0 ast=2 min-reader=99 rollback-fmt=2\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"failed-v3\"]}]}"
	)

	for _, mode := range []string{"HelperHealthyFail", "StartUnitFail"} {
		t.Run(mode, func(t *testing.T) {
			fs := newFakeSystem(t, "1.0.0")
			r, cfg := testEnv(t, fs)
			dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
			mkfile(t, dbFile, rollbackV1Snap+`{"Children":[{"Keys":["system","host-name","v1-initial"]}]}`)
			if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
				t.Fatalf("first cut 1.0.0: %v", err)
			}

			// Forward cut 1.0.0 -> 2.0.0, mutate DB on 2.0.0, then perform a
			// real operator rollback back to 1.0.0. Operator rollback retains
			// <ConfigDBDir>.old and clears the journal.
			stageVersion19393(t, r, fs, cfg, "2.0.0")
			if err := r.Run(Options{}); err != nil {
				t.Fatalf("forward cut 2.0.0: %v", err)
			}
			mkfile(t, dbFile, rollbackV1Snap+`{"Children":[{"Keys":["system","host-name","v2-live"]}]}`)
			if err := r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
				t.Fatalf("operator RollbackTo 1.0.0: %v", err)
			}
			if _, err := os.Stat(cfg.ConfigDBDir + ".old"); err != nil {
				t.Fatalf("operator rollback must retain %s.old: %v", cfg.ConfigDBDir, err)
			}
			if _, err := os.Stat(cfg.JournalPath); !os.IsNotExist(err) {
				t.Fatalf("operator rollback must clear journal (err=%v)", err)
			}

			// Land the pre-cut 1.0.0 config and stage 3.0.0.
			mkfile(t, dbFile, v1PreCutDB)
			stageVersion19393(t, r, fs, cfg, "3.0.0")

			var dbSeenByRollbackStart string
			var rollbackStartObserved bool
			sys := &staleOldSys19393{fakeSystem: fs}
			sys.onStart = func(unit string) error {
				cur, _ := r.readCurrentVersion()
				if cur == "3.0.0" {
					// Model 3.0.0 mutating ConfigDBDir to an N+1 envelope on start.
					mkfile(t, dbFile, failedTargetDB)
					if mode == "StartUnitFail" {
						return fmt.Errorf("synthetic 3.0.0 start failure after DB migration")
					}
					return fs.StartUnit(unit)
				}
				if cur == "1.0.0" {
					got, rerr := os.ReadFile(dbFile)
					if rerr != nil {
						t.Errorf("read active.json when starting rollback target 1.0.0: %v", rerr)
					}
					dbSeenByRollbackStart = string(got)
					rollbackStartObserved = true
				}
				return fs.StartUnit(unit)
			}
			if mode == "HelperHealthyFail" {
				fs.healthFailVersions["3.0.0"] = true
			}
			r.cfg.Sys = sys

			err := r.Run(Options{})
			if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
				t.Fatalf("Run() = %v; want auto-rollback to 1.0.0", err)
			}
			if !rollbackStartObserved {
				t.Fatal("rollback never started 1.0.0")
			}
			if dbSeenByRollbackStart != v1PreCutDB {
				t.Fatalf("1.0.0 started against wrong DB (stale .old caused rollback to skip DB restore):\n got=%q\nwant=%q",
					dbSeenByRollbackStart, v1PreCutDB)
			}
			got, rerr := os.ReadFile(dbFile)
			if rerr != nil {
				t.Fatalf("read final active.json: %v", rerr)
			}
			if string(got) != v1PreCutDB {
				t.Fatalf("final active.json = %q, want pre-cut snapshot %q", got, v1PreCutDB)
			}
			cur, cerr := r.readCurrentVersion()
			if cerr != nil || cur != "1.0.0" {
				t.Fatalf("current = %q (err=%v), want 1.0.0", cur, cerr)
			}
			if _, jerr := os.Stat(cfg.JournalPath); !os.IsNotExist(jerr) {
				t.Fatalf("journal not cleared after healthy auto-rollback (err=%v)", jerr)
			}
		})
	}
}

// #19393 (resumed pre-restore cell): if attempt 1 of auto-rollback persists
// StateRollingBack (AutoRollbackDBRestored=false) and then fails or crashes at
// StopUnit before restoring the DB, a resumed auto-rollback in the presence of
// a stale <ConfigDBDir>.old from an earlier operator rollback MUST still
// restore DBSnapshotPath rather than short-circuiting on bare .old existence.
func TestResumedAutoRollbackPreRestoreRestoresDBDespiteStaleOld19393(t *testing.T) {
	const (
		v1PreCutDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-pre-cut"]}]}`
		failedTargetDB = "#xpf-config-envelope v=2 writer=2.0.0 ast=2 min-reader=99 rollback-fmt=2\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"failed-v2\"]}]}"
		staleOldDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","stale-operator-old"]}]}`
	)

	fs := newFakeSystem(t, "1.0.0")
	r, cfg := testEnv(t, fs)
	dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
	mkfile(t, dbFile, v1PreCutDB)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("first cut 1.0.0: %v", err)
	}

	// Pre-existing <ConfigDBDir>.old retained by an earlier operator rollback.
	mkfile(t, filepath.Join(cfg.ConfigDBDir+".old", "active.json"), staleOldDB)

	stageVersion19393(t, r, fs, cfg, "2.0.0")
	fs.healthFailVersions["2.0.0"] = true
	fs.healthHook = func() {
		// Failed 2.0.0 daemon writes N+1 envelope before failing health.
		mkfile(t, dbFile, failedTargetDB)
	}

	stopCount := 0
	var dbSeenByRollbackStart string
	var rollbackStartObserved bool
	sys := &staleOldSys19393{fakeSystem: fs}
	sys.onStop = func(unit string) error {
		stopCount++
		if stopCount == 2 {
			// Fail StopUnit on attempt 1 of auto-rollback (after rollback()
			// persisted StateRollingBack with AutoRollbackDBRestored=false,
			// before Step 2 DB restore).
			return fmt.Errorf("synthetic rollback stop failure before DB restore")
		}
		return fs.StopUnit(unit)
	}
	sys.onStart = func(unit string) error {
		cur, _ := r.readCurrentVersion()
		if cur == "1.0.0" {
			got, rerr := os.ReadFile(dbFile)
			if rerr != nil {
				t.Errorf("read active.json when starting 1.0.0 on resume: %v", rerr)
			}
			dbSeenByRollbackStart = string(got)
			rollbackStartObserved = true
		}
		return fs.StartUnit(unit)
	}
	r.cfg.Sys = sys

	// Attempt 1 fails during rollback's StopUnit.
	err := r.Run(Options{})
	if err == nil || !strings.Contains(err.Error(), "synthetic rollback stop failure") {
		t.Fatalf("attempt 1 Run() = %v; want synthetic rollback stop failure", err)
	}
	j, jerr := r.loadJournal()
	if jerr != nil {
		t.Fatalf("load preserved rollback journal: %v", jerr)
	}
	if j.State != StateRollingBack || j.AutoRollbackDBRestored {
		t.Fatalf("attempt 1 journal = %+v; want StateRollingBack with AutoRollbackDBRestored=false", j)
	}
	if _, serr := os.Stat(cfg.ConfigDBDir + ".old"); serr != nil {
		t.Fatalf("stale .old should still exist before resume: %v", serr)
	}

	// Attempt 2 resumes the ROLLINGBACK journal; StopUnit now succeeds.
	fs.healthHook = nil
	err = r.Run(Options{})
	if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
		t.Fatalf("attempt 2 resume Run() = %v; want rolled back to 1.0.0", err)
	}
	if !rollbackStartObserved {
		t.Fatal("resumed rollback never started 1.0.0")
	}
	if dbSeenByRollbackStart != v1PreCutDB {
		t.Fatalf("resumed rollback started 1.0.0 against wrong DB:\n got=%q\nwant=%q",
			dbSeenByRollbackStart, v1PreCutDB)
	}
	got, rerr := os.ReadFile(dbFile)
	if rerr != nil {
		t.Fatalf("read active.json after resume: %v", rerr)
	}
	if string(got) != v1PreCutDB {
		t.Fatalf("final active.json = %q, want %q", got, v1PreCutDB)
	}
	if _, jerr := os.Stat(cfg.JournalPath); !os.IsNotExist(jerr) {
		t.Fatalf("journal not cleared after resumed auto-rollback (err=%v)", jerr)
	}
}

// #19393 (post-STOP checksum timing): on a pre-restore ROLLINGBACK resume where
// the failed target daemon is still running at entry and has not yet mutated
// ConfigDBDir, a shutdown flush written during StopUnit MUST be overwritten by
// the snapshot restore rather than bypassed by a pre-STOP byte-identity check.
func TestResumedAutoRollbackStopShutdownMutationRestoresDB19393(t *testing.T) {
	const (
		v1PreCutDB        = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-pre-cut"]}]}`
		shutdownFlushedDB = "#xpf-config-envelope v=2 writer=2.0.0 ast=2 min-reader=99 rollback-fmt=2\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"flushed-on-stop\"]}]}"
	)

	fs := newFakeSystem(t, "1.0.0")
	r, cfg := testEnv(t, fs)
	dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
	mkfile(t, dbFile, v1PreCutDB)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("first cut 1.0.0: %v", err)
	}

	stageVersion19393(t, r, fs, cfg, "2.0.0")
	fs.healthFailVersions["2.0.0"] = true

	stopCount := 0
	sys := &staleOldSys19393{fakeSystem: fs}
	sys.onStop = func(unit string) error {
		stopCount++
		if stopCount == 2 {
			return fmt.Errorf("synthetic stop failure on attempt 1")
		}
		if stopCount == 3 {
			// Attempt 2 StopUnit: failed 2.0.0 daemon flushes an N+1 DB while
			// shutting down.
			mkfile(t, dbFile, shutdownFlushedDB)
		}
		return fs.StopUnit(unit)
	}
	r.cfg.Sys = sys

	if err := r.Run(Options{}); err == nil || !strings.Contains(err.Error(), "synthetic stop failure") {
		t.Fatalf("attempt 1 Run() = %v; want synthetic stop failure", err)
	}

	// Live DB still matches snapshot BEFORE attempt 2's StopUnit runs.
	err := r.Run(Options{})
	if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
		t.Fatalf("attempt 2 Run() = %v; want rolled back to 1.0.0", err)
	}
	got, rerr := os.ReadFile(dbFile)
	if rerr != nil {
		t.Fatalf("read active.json after resume: %v", rerr)
	}
	if string(got) != v1PreCutDB {
		t.Fatalf("shutdown-flushed DB survived resumed rollback:\n got=%q\nwant=%q", got, v1PreCutDB)
	}
}

// #19393 (legacy mid-swap crash): a legacy ROLLINGBACK journal
// (AutoRollbackDBRestored=false) that crashed between Rename(ConfigDBDir, .old)
// and Rename(.restore.partial, ConfigDBDir) leaves ConfigDBDir absent while
// .old and .restore.partial exist. Resume MUST NOT treat bare .old as already
// restored — it must invoke restoreDBSnapshot to complete the swap before
// flipping and starting PreviousVersion.
func TestResumedAutoRollbackMidSwapLegacyCompletesSwap19393(t *testing.T) {
	const (
		v1PreCutDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-snap"]}]}`
		failedTargetDB = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v2-failed"]}]}`
	)

	fs := newFakeSystem(t, "1.0.0")
	r, cfg := testEnv(t, fs)
	dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
	mkfile(t, dbFile, v1PreCutDB)
	if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
		t.Fatalf("first cut 1.0.0: %v", err)
	}
	stageVersion19393(t, r, fs, cfg, "2.0.0")
	if err := r.Run(Options{}); err != nil {
		t.Fatalf("forward cut 2.0.0: %v", err)
	}

	// Seed a legacy mid-swap crash state: journal at ROLLINGBACK with
	// AutoRollbackDBRestored=false, current still at 2.0.0, ConfigDBDir absent,
	// .old holding failed 2.0.0 DB, and .restore.partial holding the staged
	// 1.0.0 snapshot.
	snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
	mkfile(t, filepath.Join(snapDir, "active.json"), v1PreCutDB)
	must(t, os.RemoveAll(cfg.ConfigDBDir))
	mkfile(t, filepath.Join(cfg.ConfigDBDir+".old", "active.json"), failedTargetDB)
	mkfile(t, filepath.Join(cfg.ConfigDBDir+".restore.partial", "active.json"), v1PreCutDB)
	must(t, r.saveJournal(&Journal{
		TargetVersion:          "2.0.0",
		PreviousVersion:        "1.0.0",
		State:                  StateRollingBack,
		DBSnapshotPath:         snapDir,
		AdvancedStateFloor:     true,
		AutoRollbackDBRestored: false,
	}))

	err := r.Run(Options{})
	if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
		t.Fatalf("resume Run() = %v; want rolled back to 1.0.0", err)
	}
	got, rerr := os.ReadFile(dbFile)
	if rerr != nil {
		t.Fatalf("ConfigDBDir not restored from .restore.partial: %v", rerr)
	}
	if string(got) != v1PreCutDB {
		t.Fatalf("restored active.json = %q, want %q", got, v1PreCutDB)
	}
	if _, oerr := os.Stat(cfg.ConfigDBDir + ".old"); !os.IsNotExist(oerr) {
		t.Errorf("auto-rollback should clean .old after completing interrupted swap (err=%v)", oerr)
	}
	if _, perr := os.Stat(cfg.ConfigDBDir + ".restore.partial"); !os.IsNotExist(perr) {
		t.Errorf(".restore.partial still present after completing swap (err=%v)", perr)
	}
}
