package upgrade

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// observeStartSys19394 wraps fakeSystem to observe the live config DB contents
// at StartUnit time and optionally intercept StopUnit.
type observeStartSys19394 struct {
	*fakeSystem
	onStart func(unit string) error
	onStop  func(unit string) error
}

func (s *observeStartSys19394) StartUnit(unit string) error {
	if s.onStart != nil {
		return s.onStart(unit)
	}
	return s.fakeSystem.StartUnit(unit)
}

func (s *observeStartSys19394) StopUnit(unit string) error {
	if s.onStop != nil {
		return s.onStop(unit)
	}
	return s.fakeSystem.StopUnit(unit)
}

func stageVersion19394(t *testing.T, r *Runner, fs *fakeSystem, cfg Config, ver string) {
	t.Helper()
	fs.stagedVersion = ver
	for _, b := range managedBins {
		writeFakeBin(t, filepath.Join(cfg.StagedDir, b), "binary-"+b+"-"+ver)
	}
	publishStagedGen(t, r)
}

// #19394 (Leg 1 — restoreDBSnapshot failure before swap):
// If restoreDBSnapshot fails during auto-rollback (e.g. ENOSPC while staging
// .restore.partial), AutoRollbackDBRestored MUST remain false on disk so a
// subsequent Runner.Run resume re-runs restoreDBSnapshot and restores the
// pre-cut snapshot BEFORE StartUnit instead of skipping the restore and
// booting PreviousVersion against the failed target's DB.
func TestAutoRollbackRestoreFailureResumesAndRestoresDB19394(t *testing.T) {
	const (
		v1PreCutDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-pre-cut"]}]}`
		failedTargetDB = "#xpf-config-envelope v=2 writer=2.0.0 ast=2 min-reader=99 rollback-fmt=2\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"failed-v2\"]}]}"
	)

	t.Run("auto_copyTree_ENOSPC_then_resume", func(t *testing.T) {
		fs := newFakeSystem(t, "1.0.0")
		r, cfg := testEnv(t, fs)
		dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
		mkfile(t, dbFile, v1PreCutDB)
		if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
			t.Fatalf("first cut 1.0.0: %v", err)
		}

		stageVersion19394(t, r, fs, cfg, "2.0.0")
		fs.healthFailVersions["2.0.0"] = true
		fs.healthHook = func() {
			// Failed 2.0.0 writes an N+1 envelope before failing HelperHealthy.
			mkfile(t, dbFile, failedTargetDB)
		}

		// Inject a deterministic ENOSPC inside copyTree for the rollback's
		// .restore.partial staging copy on attempt 1.
		origSyncDir := copyTreeSyncDir
		t.Cleanup(func() { copyTreeSyncDir = origSyncDir })
		injected := false
		copyTreeSyncDir = func(dir string) error {
			if !injected && strings.HasSuffix(dir, ".restore.partial") {
				injected = true
				midJ, midErr := r.loadJournal()
				if midErr != nil {
					t.Errorf("load journal mid-copyTree: %v", midErr)
				} else if midJ.AutoRollbackDBRestored {
					t.Errorf("AutoRollbackDBRestored was already persisted true before DB swap completed: %+v", midJ)
				}
				return syscall.ENOSPC
			}
			return origSyncDir(dir)
		}

		var dbSeenByStart string
		var sawRollbackStart bool
		sys := &observeStartSys19394{fakeSystem: fs}
		sys.onStart = func(unit string) error {
			cur, _ := r.readCurrentVersion()
			if cur == "1.0.0" {
				got, rerr := os.ReadFile(dbFile)
				if rerr != nil {
					t.Errorf("read active.json when starting 1.0.0: %v", rerr)
				}
				dbSeenByStart = string(got)
				sawRollbackStart = true
			}
			return fs.StartUnit(unit)
		}
		r.cfg.Sys = sys

		err := r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "restore config DB snapshot") {
			t.Fatalf("attempt 1 Run() = %v; want restore config DB snapshot error", err)
		}
		if !injected {
			t.Fatal("test setup error: ENOSPC was never injected into .restore.partial copyTree")
		}
		if sawRollbackStart {
			t.Fatal("attempt 1 started 1.0.0 despite failed DB restore")
		}
		j, jerr := r.loadJournal()
		if jerr != nil {
			t.Fatalf("load journal after failed restore: %v", jerr)
		}
		if j.State != StateRollingBack || j.AutoRollbackDBRestored {
			t.Fatalf("journal after failed restore = %+v; want StateRollingBack with AutoRollbackDBRestored=false", j)
		}

		// Attempt 2: space is freed, resume completes the rollback.
		fs.healthHook = nil
		err = r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
			t.Fatalf("attempt 2 resume Run() = %v; want rolled back to 1.0.0", err)
		}
		if !sawRollbackStart {
			t.Fatal("attempt 2 never started 1.0.0")
		}
		if dbSeenByStart != v1PreCutDB {
			t.Fatalf("1.0.0 started against wrong DB after restore retry:\n got=%q\nwant=%q", dbSeenByStart, v1PreCutDB)
		}
		got, rerr := os.ReadFile(dbFile)
		if rerr != nil || string(got) != v1PreCutDB {
			t.Fatalf("final active.json = %q (err=%v), want %q", got, rerr, v1PreCutDB)
		}
		if cur, cerr := r.readCurrentVersion(); cerr != nil || cur != "1.0.0" {
			t.Fatalf("current = %q (err=%v), want 1.0.0", cur, cerr)
		}
		if _, serr := os.Stat(cfg.JournalPath); !os.IsNotExist(serr) {
			t.Fatalf("journal not cleared after resumed rollback (err=%v)", serr)
		}
		if _, perr := os.Stat(cfg.ConfigDBDir + ".restore.partial"); !os.IsNotExist(perr) {
			t.Errorf(".restore.partial survived retry (err=%v)", perr)
		}
		if _, oerr := os.Stat(cfg.ConfigDBDir + ".old"); !os.IsNotExist(oerr) {
			t.Errorf("auto-rollback left .old behind after retry (err=%v)", oerr)
		}
	})

	t.Run("operator_copyTree_ENOSPC_then_resume", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		wantSnap, err := os.ReadFile(fx.snapActive)
		if err != nil {
			t.Fatal(err)
		}
		wantOld, err := os.ReadFile(fx.liveActive)
		if err != nil {
			t.Fatal(err)
		}

		origSyncDir := copyTreeSyncDir
		t.Cleanup(func() { copyTreeSyncDir = origSyncDir })
		injected := false
		copyTreeSyncDir = func(dir string) error {
			if !injected && strings.HasSuffix(dir, ".restore.partial") {
				injected = true
				midJ, midErr := fx.r.loadJournal()
				if midErr != nil {
					t.Errorf("load journal mid-copyTree: %v", midErr)
				} else if midJ.RollbackDBRestored {
					t.Errorf("RollbackDBRestored was already persisted true before DB swap completed: %+v", midJ)
				}
				return syscall.ENOSPC
			}
			return origSyncDir(dir)
		}

		var dbSeenByStart string
		var sawStart bool
		sys := &observeStartSys19394{fakeSystem: fx.fs}
		sys.onStart = func(unit string) error {
			got, rerr := os.ReadFile(fx.liveActive)
			if rerr != nil {
				t.Errorf("read active.json when starting 1.0.0: %v", rerr)
			}
			dbSeenByStart = string(got)
			sawStart = true
			return fx.fs.StartUnit(unit)
		}
		fx.r.cfg.Sys = sys

		if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err == nil || !strings.Contains(err.Error(), "restore config DB snapshot") {
			t.Fatalf("attempt 1 RollbackTo() = %v; want restore config DB snapshot error", err)
		}
		if !injected || sawStart {
			t.Fatalf("attempt 1 unexpected state: injected=%v sawStart=%v", injected, sawStart)
		}
		j, jerr := fx.r.loadJournal()
		if jerr != nil {
			t.Fatalf("load journal: %v", jerr)
		}
		if j.State != StateRollingBack || !j.OperatorRollback || j.RollbackDBRestored {
			t.Fatalf("journal after failed operator restore = %+v; want ROLLINGBACK RollbackDBRestored=false", j)
		}

		if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
			t.Fatalf("attempt 2 RollbackTo() = %v", err)
		}
		if !sawStart || dbSeenByStart != string(wantSnap) {
			t.Fatalf("1.0.0 started against wrong DB: sawStart=%v got=%q want=%q", sawStart, dbSeenByStart, wantSnap)
		}
		gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
		if oerr != nil || string(gotOld) != string(wantOld) {
			t.Fatalf("retained .old = %q (err=%v), want %q", gotOld, oerr, wantOld)
		}
		if _, serr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(serr) {
			t.Fatalf("journal not cleared (err=%v)", serr)
		}
	})
}

// #19394 (Leg 2 — mid-swap crash with restored bit already set):
// Seed a mid-swap crash layout (ConfigDBDir absent, .old + .restore.partial
// present) with a ROLLINGBACK journal carrying AutoRollbackDBRestored=true
// (auto) or RollbackDBRestored=true (operator). Resume MUST complete
// .restore.partial -> ConfigDBDir BEFORE StartUnit (and never take the no-stop
// fast path or start the daemon with ConfigDBDir absent).
func TestMidSwapCrashCompletesSwapDespiteDBRestoredBit19394(t *testing.T) {
	const (
		v1SnapDB   = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-snap"]}]}`
		v2FailedDB = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v2-failed"]}]}`
	)

	for _, currentVer := range []string{"2.0.0", "1.0.0"} {
		t.Run("auto_RunnerRun_current_"+currentVer, func(t *testing.T) {
			fs := newFakeSystem(t, "1.0.0")
			r, cfg := testEnv(t, fs)
			dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
			mkfile(t, dbFile, v1SnapDB)
			if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
				t.Fatalf("first cut 1.0.0: %v", err)
			}
			stageVersion19394(t, r, fs, cfg, "2.0.0")
			if err := r.Run(Options{}); err != nil {
				t.Fatalf("forward cut 2.0.0: %v", err)
			}
			if currentVer == "1.0.0" {
				must(t, r.flip("1.0.0"))
			}

			snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
			mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
			must(t, os.RemoveAll(cfg.ConfigDBDir))
			mkfile(t, filepath.Join(cfg.ConfigDBDir+".old", "active.json"), v2FailedDB)
			mkfile(t, filepath.Join(cfg.ConfigDBDir+".restore.partial", "active.json"), v1SnapDB)
			must(t, r.saveJournal(&Journal{
				TargetVersion:          "2.0.0",
				PreviousVersion:        "1.0.0",
				State:                  StateRollingBack,
				DBSnapshotPath:         snapDir,
				AdvancedStateFloor:     true,
				AutoRollbackDBRestored: true,
			}))

			var dbSeenByStart string
			var sawStart bool
			sys := &observeStartSys19394{fakeSystem: fs}
			sys.onStart = func(unit string) error {
				got, rerr := os.ReadFile(dbFile)
				if rerr != nil {
					t.Errorf("ConfigDBDir absent at StartUnit time: %v", rerr)
				}
				dbSeenByStart = string(got)
				sawStart = true
				return fs.StartUnit(unit)
			}
			r.cfg.Sys = sys

			err := r.Run(Options{})
			if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
				t.Fatalf("resume Run() = %v; want rolled back to 1.0.0", err)
			}
			if !sawStart {
				t.Fatal("mid-swap auto resume skipped StartUnit (took fast path with ConfigDBDir absent)")
			}
			if dbSeenByStart != v1SnapDB {
				t.Fatalf("1.0.0 started with wrong DB:\n got=%q\nwant=%q", dbSeenByStart, v1SnapDB)
			}
			if _, perr := os.Stat(cfg.ConfigDBDir + ".restore.partial"); !os.IsNotExist(perr) {
				t.Errorf(".restore.partial still present after completing swap (err=%v)", perr)
			}
			if _, oerr := os.Stat(cfg.ConfigDBDir + ".old"); !os.IsNotExist(oerr) {
				t.Errorf("auto-rollback should clean .old after completing swap (err=%v)", oerr)
			}
			if _, jerr := os.Stat(cfg.JournalPath); !os.IsNotExist(jerr) {
				t.Errorf("journal not cleared (err=%v)", jerr)
			}
		})
	}

	for _, entry := range []string{"RollbackTo", "RunnerRun"} {
		for _, currentVer := range []string{"2.0.0", "1.0.0"} {
			t.Run("operator_"+entry+"_current_"+currentVer, func(t *testing.T) {
				fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
				if currentVer == "1.0.0" {
					must(t, fx.r.flip("1.0.0"))
					fx.fs.runningUnitExe = filepath.Join(fx.cfg.VersionsDir, "1.0.0", "xpfd")
				}
				snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
				mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
				must(t, os.RemoveAll(fx.cfg.ConfigDBDir))
				mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"), v2FailedDB)
				mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".restore.partial", "active.json"), v1SnapDB)
				must(t, fx.r.saveJournal(&Journal{
					TargetVersion:      "2.0.0",
					PreviousVersion:    "1.0.0",
					State:              StateRollingBack,
					DBSnapshotPath:     snapDir,
					AdvancedStateFloor: true,
					OperatorRollback:   true,
					RollbackDBRestored: true,
				}))

				var dbSeenByStart string
				var sawStart bool
				sys := &observeStartSys19394{fakeSystem: fx.fs}
				sys.onStart = func(unit string) error {
					got, rerr := os.ReadFile(fx.liveActive)
					if rerr != nil {
						t.Errorf("ConfigDBDir absent at StartUnit time: %v", rerr)
					}
					dbSeenByStart = string(got)
					sawStart = true
					return fx.fs.StartUnit(unit)
				}
				fx.r.cfg.Sys = sys

				if entry == "RollbackTo" {
					if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
						t.Fatalf("resume RollbackTo() = %v", err)
					}
				} else {
					err := fx.r.Run(Options{})
					if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
						t.Fatalf("resume Run() = %v; want rolled back to 1.0.0", err)
					}
				}
				if !sawStart {
					t.Fatal("mid-swap operator resume skipped StartUnit (took fast path with ConfigDBDir absent)")
				}
				if dbSeenByStart != v1SnapDB {
					t.Fatalf("1.0.0 started with wrong DB:\n got=%q\nwant=%q", dbSeenByStart, v1SnapDB)
				}
				gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
				if oerr != nil || string(gotOld) != v2FailedDB {
					t.Fatalf("operator rollback must retain .old=%q, got %q (err=%v)", v2FailedDB, gotOld, oerr)
				}
				if _, perr := os.Stat(fx.cfg.ConfigDBDir + ".restore.partial"); !os.IsNotExist(perr) {
					t.Errorf(".restore.partial still present after completing swap (err=%v)", perr)
				}
				if _, jerr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(jerr) {
					t.Errorf("journal not cleared (err=%v)", jerr)
				}
			})
		}
	}
}

// #19394 (Leg 3 — crash before first rename + crash after swap before journal save):
// Seed crash-before-first-rename layouts for BOTH auto and operator flavours
// (ConfigDBDir still intact at pre-rollback contents, .restore.partial partial
// or absent, .old absent or stale) and verify resume recovers and restores the
// snapshot instead of permanently refusing or skipping restore. Also verify
// crash point (c) (after swap, before saveJournal(Restored=true)) heals without
// clobbering .old.
func TestCrashBeforeFirstRenameRecoversAndRestoresDB19394(t *testing.T) {
	const (
		v1SnapDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-snap"]}]}`
		v2LiveDB     = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v2-live-pre-rollback"]}]}`
		staleOldDB   = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","stale-prior-old"]}]}`
		partialTrash = `{"truncated":true`
	)

	type crashCase struct {
		name           string
		operator       bool
		useRunnerRun   bool
		restoredBitSet bool
		partialPresent bool
		staleOld       bool
	}
	cases := []crashCase{
		// New-binary crash-before-first-rename (bit=false) across all 4 disk combos:
		{name: "auto_bitFalse_partialPresent_oldAbsent", operator: false, useRunnerRun: true, restoredBitSet: false, partialPresent: true, staleOld: false},
		{name: "auto_bitFalse_partialPresent_oldStale", operator: false, useRunnerRun: true, restoredBitSet: false, partialPresent: true, staleOld: true},
		{name: "auto_bitFalse_partialAbsent_oldAbsent", operator: false, useRunnerRun: true, restoredBitSet: false, partialPresent: false, staleOld: false},
		{name: "auto_bitFalse_partialAbsent_oldStale", operator: false, useRunnerRun: true, restoredBitSet: false, partialPresent: false, staleOld: true},
		// Pre-#19394 auto journal with premature bit=true before flip:
		{name: "auto_bitTrue_partialPresent_oldAbsent", operator: false, useRunnerRun: true, restoredBitSet: true, partialPresent: true, staleOld: false},
		{name: "auto_bitTrue_partialPresent_oldStale", operator: false, useRunnerRun: true, restoredBitSet: true, partialPresent: true, staleOld: true},
		{name: "auto_bitTrue_partialAbsent_oldAbsent", operator: false, useRunnerRun: true, restoredBitSet: true, partialPresent: false, staleOld: false},
		{name: "auto_bitTrue_partialAbsent_oldStale", operator: false, useRunnerRun: true, restoredBitSet: true, partialPresent: false, staleOld: true},
		// New-binary operator crash-before-first-rename (bit=false) across all 4 disk combos:
		{name: "opRollbackTo_bitFalse_partialPresent_oldAbsent", operator: true, useRunnerRun: false, restoredBitSet: false, partialPresent: true, staleOld: false},
		{name: "opRollbackTo_bitFalse_partialPresent_oldStale", operator: true, useRunnerRun: false, restoredBitSet: false, partialPresent: true, staleOld: true},
		{name: "opRollbackTo_bitFalse_partialAbsent_oldAbsent", operator: true, useRunnerRun: false, restoredBitSet: false, partialPresent: false, staleOld: false},
		{name: "opRollbackTo_bitFalse_partialAbsent_oldStale", operator: true, useRunnerRun: false, restoredBitSet: false, partialPresent: false, staleOld: true},
		{name: "opRunnerRun_bitFalse_partialPresent_oldAbsent", operator: true, useRunnerRun: true, restoredBitSet: false, partialPresent: true, staleOld: false},
		// Pre-#19394 operator journal with premature bit=true and partial present:
		{name: "opRollbackTo_bitTrue_partialPresent_oldAbsent", operator: true, useRunnerRun: false, restoredBitSet: true, partialPresent: true, staleOld: false},
		{name: "opRunnerRun_bitTrue_partialPresent_oldAbsent", operator: true, useRunnerRun: true, restoredBitSet: true, partialPresent: true, staleOld: false},
		{name: "opRollbackTo_bitTrue_partialPresent_oldStale", operator: true, useRunnerRun: false, restoredBitSet: true, partialPresent: true, staleOld: true},
		// Pre-#19394 operator journal with premature bit=true, partial absent, and stale .old:
		{name: "opRollbackTo_bitTrue_partialAbsent_oldStale", operator: true, useRunnerRun: false, restoredBitSet: true, partialPresent: false, staleOld: true},
		{name: "opRunnerRun_bitTrue_partialAbsent_oldStale", operator: true, useRunnerRun: true, restoredBitSet: true, partialPresent: false, staleOld: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
			mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
			mkfile(t, fx.liveActive, v2LiveDB)
			if tc.partialPresent {
				mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".restore.partial", "active.json"), partialTrash)
			}
			if tc.staleOld {
				mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"), staleOldDB)
			}
			j := &Journal{
				TargetVersion:      "2.0.0",
				PreviousVersion:    "1.0.0",
				State:              StateRollingBack,
				DBSnapshotPath:     snapDir,
				AdvancedStateFloor: true,
				OperatorRollback:   tc.operator,
			}
			if tc.operator {
				j.RollbackDBRestored = tc.restoredBitSet
			} else {
				j.AutoRollbackDBRestored = tc.restoredBitSet
			}
			must(t, fx.r.saveJournal(j))

			var dbSeenByStart string
			var sawStart bool
			sys := &observeStartSys19394{fakeSystem: fx.fs}
			sys.onStart = func(unit string) error {
				got, rerr := os.ReadFile(fx.liveActive)
				if rerr != nil {
					t.Errorf("read active.json at StartUnit: %v", rerr)
				}
				dbSeenByStart = string(got)
				sawStart = true
				return fx.fs.StartUnit(unit)
			}
			fx.r.cfg.Sys = sys

			if tc.useRunnerRun {
				err := fx.r.Run(Options{})
				if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
					t.Fatalf("resume Run() = %v; want rolled back to 1.0.0", err)
				}
			} else {
				if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
					t.Fatalf("resume RollbackTo() = %v", err)
				}
			}

			if !sawStart {
				t.Fatal("resume never started 1.0.0")
			}
			if dbSeenByStart != v1SnapDB {
				t.Fatalf("1.0.0 started with wrong DB:\n got=%q\nwant=%q", dbSeenByStart, v1SnapDB)
			}
			if _, perr := os.Stat(fx.cfg.ConfigDBDir + ".restore.partial"); !os.IsNotExist(perr) {
				t.Errorf(".restore.partial survived recovery (err=%v)", perr)
			}
			if tc.operator {
				gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
				if oerr != nil || string(gotOld) != v2LiveDB {
					t.Fatalf("operator rollback .old = %q (err=%v), want rotated pre-rollback live DB %q", gotOld, oerr, v2LiveDB)
				}
			} else {
				if _, oerr := os.Stat(fx.cfg.ConfigDBDir + ".old"); !os.IsNotExist(oerr) {
					t.Errorf("auto-rollback left .old behind (err=%v)", oerr)
				}
			}
			if _, jerr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(jerr) {
				t.Errorf("journal not cleared (err=%v)", jerr)
			}
		})
	}

	// Crash point (c): swap completed (live == snapshot, .restore.partial
	// absent, .old holds failed v2 live DB), crash landed BEFORE
	// saveJournal(*DBRestored = true). Operator resume MUST adopt the bit
	// without rotating v1SnapDB over .old; auto resume MUST adopt the bit and
	// finish flipping + starting 1.0.0.
	t.Run("crash_after_swap_before_journal_save_operator_keeps_old", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
		mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
		mkfile(t, fx.liveActive, v1SnapDB)
		mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"), v2LiveDB)
		must(t, fx.r.saveJournal(&Journal{
			TargetVersion:      "2.0.0",
			PreviousVersion:    "1.0.0",
			State:              StateRollingBack,
			DBSnapshotPath:     snapDir,
			AdvancedStateFloor: true,
			OperatorRollback:   true,
			RollbackDBRestored: false,
		}))

		if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
			t.Fatalf("resume RollbackTo after crash point (c): %v", err)
		}
		gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
		if oerr != nil || string(gotOld) != v2LiveDB {
			t.Fatalf(".old clobbered on crash point (c) resume: got=%q err=%v want=%q", gotOld, oerr, v2LiveDB)
		}
		gotLive, lerr := os.ReadFile(fx.liveActive)
		if lerr != nil || string(gotLive) != v1SnapDB {
			t.Fatalf("live DB = %q (err=%v), want %q", gotLive, lerr, v1SnapDB)
		}
	})

	t.Run("crash_after_swap_before_journal_save_auto", func(t *testing.T) {
		fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
		snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
		mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
		mkfile(t, fx.liveActive, v1SnapDB)
		must(t, fx.r.saveJournal(&Journal{
			TargetVersion:          "2.0.0",
			PreviousVersion:        "1.0.0",
			State:                  StateRollingBack,
			DBSnapshotPath:         snapDir,
			AdvancedStateFloor:     true,
			OperatorRollback:       false,
			AutoRollbackDBRestored: false,
		}))

		err := fx.r.Run(Options{})
		if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
			t.Fatalf("resume Run after crash point (c) = %v; want rolled back to 1.0.0", err)
		}
		gotLive, lerr := os.ReadFile(fx.liveActive)
		if lerr != nil || string(gotLive) != v1SnapDB {
			t.Fatalf("live DB = %q (err=%v), want %q", gotLive, lerr, v1SnapDB)
		}
	})

	// Fail-closed guard: operator journal with BOTH ConfigDBDir and
	// .restore.partial absent must refuse pre-STOP regardless of whether
	// RollbackDBRestored is true or false, preserving .old instead of
	// deleting it or starting 1.0.0 with no ConfigDBDir.
	for _, bit := range []bool{true, false} {
		for _, useRun := range []bool{false, true} {
			bitLabel := "bitFalse"
			if bit {
				bitLabel = "bitTrue"
			}
			entryLabel := "RollbackTo"
			if useRun {
				entryLabel = "RunnerRun"
			}
			t.Run("operator_"+entryLabel+"_"+bitLabel+"_liveAbsent_partialAbsent_refuses_preStop", func(t *testing.T) {
				fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
				snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
				mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
				must(t, os.RemoveAll(fx.cfg.ConfigDBDir))
				mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"), v2LiveDB)
				must(t, fx.r.saveJournal(&Journal{
					TargetVersion:      "2.0.0",
					PreviousVersion:    "1.0.0",
					State:              StateRollingBack,
					DBSnapshotPath:     snapDir,
					AdvancedStateFloor: true,
					OperatorRollback:   true,
					RollbackDBRestored: bit,
				}))

				var err error
				if useRun {
					err = fx.r.Run(Options{})
				} else {
					err = fx.r.RollbackTo("1.0.0", RollbackOptions{})
				}
				if err == nil || !strings.Contains(err.Error(), ".restore.partial") {
					t.Fatalf("%s with live+partial both absent (bit=%v) = %v; want fail-closed refusal naming .restore.partial", entryLabel, bit, err)
				}
				assertNoDestructiveCalls(t, fx.fs)
				gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
				if oerr != nil || string(gotOld) != v2LiveDB {
					t.Fatalf(".old altered on pre-STOP refusal: got=%q err=%v", gotOld, oerr)
				}
			})
		}
	}
}

// #19394 (R2 — post-STOP operator healing / shutdown-flush protection):
// When a stale <ConfigDBDir>.old exists from an earlier operator rollback and
// attempt 1 of a new operator rollback fails StopUnit while live ConfigDBDir
// still matches DBSnapshotPath, validateOperatorRollbackJournal MUST NOT adopt
// RollbackDBRestored=true before StopUnit. If the running target flushes an
// N+1 envelope during attempt 2's StopUnit, executeRollback must overwrite it
// with DBSnapshotPath before starting 1.0.0.
func TestResumedOperatorRollbackStopShutdownMutationRestoresDB19394(t *testing.T) {
	const (
		v1SnapDB          = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-pre-cut"]}]}`
		staleOldDB        = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","stale-prior-old"]}]}`
		shutdownFlushedDB = "#xpf-config-envelope v=2 writer=2.0.0 ast=2 min-reader=99 rollback-fmt=2\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"flushed-on-stop\"]}]}"
	)

	for _, entry := range []string{"RollbackTo", "RunnerRun"} {
		t.Run(entry, func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			snapDir := filepath.Join(fx.cfg.VersionsDir, ".2.0.0.dbsnap")
			mkfile(t, filepath.Join(snapDir, "active.json"), v1SnapDB)
			// Live DB initially matches snapshot while 2.0.0 is still running,
			// and a stale .old survives from a prior operator rollback.
			mkfile(t, fx.liveActive, v1SnapDB)
			mkfile(t, filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"), staleOldDB)

			stopCount := 0
			var dbSeenByStart string
			var sawStart bool
			sys := &observeStartSys19394{fakeSystem: fx.fs}
			sys.onStop = func(unit string) error {
				stopCount++
				if stopCount == 1 {
					return fmt.Errorf("synthetic stop failure on attempt 1")
				}
				if stopCount == 2 {
					// Attempt 2 StopUnit: stopping 2.0.0 flushes an N+1 DB.
					mkfile(t, fx.liveActive, shutdownFlushedDB)
				}
				return fx.fs.StopUnit(unit)
			}
			sys.onStart = func(unit string) error {
				got, rerr := os.ReadFile(fx.liveActive)
				if rerr != nil {
					t.Errorf("read active.json at StartUnit: %v", rerr)
				}
				dbSeenByStart = string(got)
				sawStart = true
				return fx.fs.StartUnit(unit)
			}
			fx.r.cfg.Sys = sys

			// Attempt 1 journals StateRollingBack (RollbackDBRestored=false)
			// and fails StopUnit.
			if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err == nil || !strings.Contains(err.Error(), "synthetic stop failure") {
				t.Fatalf("attempt 1 RollbackTo() = %v; want synthetic stop failure", err)
			}
			j, jerr := fx.r.loadJournal()
			if jerr != nil || j.State != StateRollingBack || !j.OperatorRollback || j.RollbackDBRestored {
				t.Fatalf("attempt 1 journal = %+v (err=%v); want ROLLINGBACK OperatorRollback=true RollbackDBRestored=false", j, jerr)
			}

			// Attempt 2 resumes; StopUnit flushes shutdownFlushedDB.
			if entry == "RollbackTo" {
				if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
					t.Fatalf("attempt 2 RollbackTo() = %v", err)
				}
			} else {
				err := fx.r.Run(Options{})
				if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
					t.Fatalf("attempt 2 Run() = %v; want rolled back to 1.0.0", err)
				}
			}
			if !sawStart {
				t.Fatal("attempt 2 never started 1.0.0")
			}
			if dbSeenByStart != v1SnapDB {
				t.Fatalf("1.0.0 started against shutdown-flushed DB (pre-STOP adoption skipped restore):\n got=%q\nwant=%q", dbSeenByStart, v1SnapDB)
			}
			gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
			if oerr != nil || string(gotOld) != shutdownFlushedDB {
				t.Fatalf("retained .old = %q (err=%v), want rotated shutdown-flushed DB %q", gotOld, oerr, shutdownFlushedDB)
			}
			if _, jerr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(jerr) {
				t.Errorf("journal not cleared (err=%v)", jerr)
			}
		})
	}
}

// #19394 (R2 — inspectDBSwapDiskState directory-type fail-closed checks):
// Verify a non-directory ConfigDBDir or a non-directory .restore.partial when
// ConfigDBDir is absent fails closed, while a stray non-directory
// .restore.partial alongside a valid ConfigDBDir directory classifies as
// dbSwapInterruptedPreSwap so os.RemoveAll cleans it.
func TestInspectDBSwapDiskStateNonDirFailsClosed19394(t *testing.T) {
	t.Run("non_dir_live_fails_closed", func(t *testing.T) {
		fs := newFakeSystem(t, "1.0.0")
		r, cfg := testEnv(t, fs)
		must(t, os.RemoveAll(cfg.ConfigDBDir))
		mkfile(t, cfg.ConfigDBDir, "not-a-directory")
		if _, err := r.inspectDBSwapDiskState(); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("inspectDBSwapDiskState with file at ConfigDBDir = %v; want not-a-directory error", err)
		}
	})

	t.Run("absent_live_non_dir_partial_fails_closed", func(t *testing.T) {
		fs := newFakeSystem(t, "1.0.0")
		r, cfg := testEnv(t, fs)
		must(t, os.RemoveAll(cfg.ConfigDBDir))
		mkfile(t, cfg.ConfigDBDir+".restore.partial", "not-a-directory")
		if _, err := r.inspectDBSwapDiskState(); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("inspectDBSwapDiskState with absent live and file at .restore.partial = %v; want not-a-directory error", err)
		}
	})

	t.Run("dir_live_non_dir_partial_is_pre_swap", func(t *testing.T) {
		fs := newFakeSystem(t, "1.0.0")
		r, cfg := testEnv(t, fs)
		mkfile(t, cfg.ConfigDBDir+".restore.partial", "stray-file")
		st, err := r.inspectDBSwapDiskState()
		if err != nil {
			t.Fatalf("inspectDBSwapDiskState with valid live dir and file .restore.partial: %v", err)
		}
		if st != dbSwapInterruptedPreSwap {
			t.Fatalf("state = %v, want dbSwapInterruptedPreSwap", st)
		}
	})
}

// #19394 (Leg 4 — #16529 invariant preserved across both flavours and both
// fast-path and restart-path resumes):
// After the DB swap completes and PreviousVersion starts and accepts a new
// operator commit in ConfigDBDir, a resumed rollback (whether healthy fast-path
// or stopped/restarting) MUST NEVER overwrite the post-restore operator config.
func TestPostRestoreOperatorCommitsPreserved19394(t *testing.T) {
	const (
		v1PreCutDB = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","v1-pre-cut"]}]}`
		postCommit = rollbackV1Snap + `{"Children":[{"Keys":["system","host-name","post-restore-operator-commit"]}]}`
	)

	for _, restartPath := range []bool{false, true} {
		mode := "fast_path"
		if restartPath {
			mode = "restart_path"
		}
		t.Run("auto_"+mode, func(t *testing.T) {
			fs := newFakeSystem(t, "1.0.0")
			r, cfg := testEnv(t, fs)
			dbFile := filepath.Join(cfg.ConfigDBDir, "active.json")
			mkfile(t, dbFile, v1PreCutDB)
			if err := r.Run(Options{AllowNoRollbackFirstCut: true}); err != nil {
				t.Fatalf("first cut 1.0.0: %v", err)
			}

			stageVersion19394(t, r, fs, cfg, "2.0.0")
			fs.healthFailVersions["2.0.0"] = true
			fs.healthFailVersions["1.0.0"] = true
			if err := r.Run(Options{}); err == nil {
				t.Fatal("expected preserved rollback journal on 1.0.0 health failure")
			}

			j, jerr := r.loadJournal()
			if jerr != nil || j.State != StateRollingBack || !j.AutoRollbackDBRestored {
				t.Fatalf("preserved journal = %+v (err=%v), want StateRollingBack AutoRollbackDBRestored=true", j, jerr)
			}

			// Operator commits new config on the running rolled-back 1.0.0 daemon.
			mkfile(t, dbFile, postCommit)
			fs.calls = nil
			if restartPath {
				// Force the fast path's health probe to fail so rollback()
				// runs StopUnit -> (must skip restore!) -> flip -> StartUnit -> healthy.
				fs.healthFailVersions["1.0.0"] = true
				sys := &observeStartSys19394{fakeSystem: fs}
				sys.onStart = func(unit string) error {
					fs.healthFailVersions["1.0.0"] = false
					return fs.StartUnit(unit)
				}
				r.cfg.Sys = sys
			} else {
				fs.healthFailVersions["1.0.0"] = false
			}

			err := r.Run(Options{})
			if err == nil || !strings.Contains(err.Error(), "rolled back to 1.0.0") {
				t.Fatalf("resume Run() = %v; want rolled back to 1.0.0", err)
			}
			got, rerr := os.ReadFile(dbFile)
			if rerr != nil || string(got) != postCommit {
				t.Fatalf("post-restore operator commit lost:\n got=%q (err=%v)\nwant=%q", got, rerr, postCommit)
			}
			if !restartPath {
				assertNoStop16529(t, fs)
			}
			if _, jerr := os.Stat(cfg.JournalPath); !os.IsNotExist(jerr) {
				t.Errorf("journal not cleared (err=%v)", jerr)
			}
		})

		t.Run("operator_"+mode, func(t *testing.T) {
			fx := setupRollback(t, "2.0.0", "1.0.0", rollbackV1Snap)
			wantOld, err := os.ReadFile(fx.liveActive)
			if err != nil {
				t.Fatal(err)
			}
			fx.fs.healthFailVersions["1.0.0"] = true
			if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err == nil {
				t.Fatal("expected preserved operator rollback journal on 1.0.0 health failure")
			}
			j, jerr := fx.r.loadJournal()
			if jerr != nil || j.State != StateRollingBack || !j.OperatorRollback || !j.RollbackDBRestored {
				t.Fatalf("preserved operator journal = %+v (err=%v), want ROLLINGBACK RollbackDBRestored=true", j, jerr)
			}

			mkfile(t, fx.liveActive, postCommit)
			fx.fs.calls = nil
			if restartPath {
				fx.fs.unitRunning = false
				fx.fs.healthFailVersions["1.0.0"] = false
			} else {
				fx.fs.healthFailVersions["1.0.0"] = false
			}

			if err := fx.r.RollbackTo("1.0.0", RollbackOptions{}); err != nil {
				t.Fatalf("resume RollbackTo() = %v", err)
			}
			got, rerr := os.ReadFile(fx.liveActive)
			if rerr != nil || string(got) != postCommit {
				t.Fatalf("post-restore operator commit lost:\n got=%q (err=%v)\nwant=%q", got, rerr, postCommit)
			}
			gotOld, oerr := os.ReadFile(filepath.Join(fx.cfg.ConfigDBDir+".old", "active.json"))
			if oerr != nil || string(gotOld) != string(wantOld) {
				t.Fatalf("retained .old clobbered:\n got=%q (err=%v)\nwant=%q", gotOld, oerr, wantOld)
			}
			if !restartPath {
				assertNoStop16529(t, fx.fs)
			}
			if _, jerr := os.Stat(fx.cfg.JournalPath); !os.IsNotExist(jerr) {
				t.Errorf("journal not cleared (err=%v)", jerr)
			}
		})
	}
}
