package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPredecessorRecoveryMetadataFaultRetryAndManualDisposition20601 verifies #20601:
//  1. Initial durable recovery.json is written during backup creation, so if a
//     common-mode storage fault fails both restore and the failure-arm metadata
//     update, RestoreRetainedPredecessorBackup still succeeds once storage recovers.
//  2. If recovery.json is absent/unusable and the failure-arm metadata write
//     also fails, restoreCommittedPredecessorBackup explicitly reports a
//     manual-only recovery disposition instead of silently discarding the write error.
func TestPredecessorRecoveryMetadataFaultRetryAndManualDisposition20601(t *testing.T) {
	t.Run("failure_arm_metadata_fault_still_retryable", func(t *testing.T) {
		r, cfg, fs := setupCommittedPredecessor14720(t)
		snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
		mkfile(t, filepath.Join(snapDir, "active.json"), liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","PRED-20601"]}]}`)
		mkfile(t, filepath.Join(snapDir, "rollback-1.json"), `{"rollback":1}`)
		wantHash, err := copyTreeChecksum(snapDir)
		if err != nil {
			t.Fatalf("checksum original snapshot: %v", err)
		}

		stagePredecessor14720(t, r, cfg, fs, true)
		if fs.readerVersionsByDir == nil {
			fs.readerVersionsByDir = make(map[string]int)
		}
		fs.readerVersionsByDir["1.0.0"] = 1
		active := filepath.Join(cfg.ConfigDBDir, "active.json")
		mkfile(t, active, liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","pre"]}]}`)
		const risen = "#xpf-config-envelope v=3 writer=test ast=1 min-reader=3 rollback-fmt=1\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"risen\"]}]}"
		fs.verifyHook = func() { mkfile(t, active, risen) }

		restoreErr := errors.New("injected restore copy EIO")
		origRestore := restoreSnapshotCopyTree
		restoreSnapshotCopyTree = failingSecondFileCopyTree(restoreErr)
		t.Cleanup(func() { restoreSnapshotCopyTree = origRestore })

		metaErr := errors.New("injected metadata write EIO before rename")
		origMeta := writePredecessorRecoveryMetaFile
		metaWrites := 0
		writePredecessorRecoveryMetaFile = func(path string, data []byte, perm os.FileMode) error {
			metaWrites++
			if metaWrites == 1 {
				// Initial backup creation succeeds durably.
				return origMeta(path, data, perm)
			}
			// Failure-arm metadata update fails before rename.
			return metaErr
		}
		t.Cleanup(func() { writePredecessorRecoveryMetaFile = origMeta })

		err = r.Run(Options{})
		if err == nil || !errors.Is(err, restoreErr) {
			t.Fatalf("Run error = %v, want restore error %v", err, restoreErr)
		}
		if metaWrites < 2 {
			t.Fatalf("expected initial + failure-arm metadata writes, got %d", metaWrites)
		}

		matches, gerr := filepath.Glob(filepath.Join(cfg.VersionsDir, ".predbak-*"))
		if gerr != nil || len(matches) != 1 {
			t.Fatalf("retained .predbak-* = %v (err=%v), want 1", matches, gerr)
		}
		retainedDir := matches[0]

		// Clear faults and prove programmatic retry succeeds against original bytes.
		restoreSnapshotCopyTree = origRestore
		writePredecessorRecoveryMetaFile = origMeta
		mkfile(t, filepath.Join(snapDir, "active.json"), "corrupted-before-retry")
		if err := r.RestoreRetainedPredecessorBackup(retainedDir); err != nil {
			t.Fatalf("RestoreRetainedPredecessorBackup failed: %v", err)
		}
		gotHash, err := copyTreeChecksum(snapDir)
		if err != nil {
			t.Fatalf("checksum restored snapshot: %v", err)
		}
		if gotHash != wantHash {
			t.Fatalf("restored snapshot hash = %s, want %s", gotHash, wantHash)
		}
		assertNoPredbakLeftover14720(t, cfg)
	})

	t.Run("missing_metadata_returns_manual_only_disposition", func(t *testing.T) {
		r, cfg, _ := setupCommittedPredecessor14720(t)
		backupDir, err := os.MkdirTemp(cfg.VersionsDir, ".predbak-")
		if err != nil {
			t.Fatal(err)
		}
		mkfile(t, filepath.Join(backupDir, "dbsnap", "active.json"), "a")
		mkfile(t, filepath.Join(backupDir, "dbsnap", "rollback-1.json"), "b")

		restoreErr := errors.New("injected restore EIO")
		origRestore := restoreSnapshotCopyTree
		restoreSnapshotCopyTree = failingSecondFileCopyTree(restoreErr)
		t.Cleanup(func() { restoreSnapshotCopyTree = origRestore })

		metaErr := errors.New("injected pre-rename metadata EIO")
		origMeta := writePredecessorRecoveryMetaFile
		writePredecessorRecoveryMetaFile = func(string, []byte, os.FileMode) error {
			return metaErr
		}
		t.Cleanup(func() { writePredecessorRecoveryMetaFile = origMeta })

		b := &predecessorStampBackup{
			version:   "1.0.0",
			backupDir: backupDir,
			dbsnapDir: filepath.Join(backupDir, "dbsnap"),
		}
		err = r.restoreCommittedPredecessorBackup(b)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, restoreErr) || !errors.Is(err, metaErr) {
			t.Fatalf("error = %v, want both restoreErr and metaErr wrapped", err)
		}
		if !strings.Contains(err.Error(), "manual-only recovery required") {
			t.Fatalf("error = %v, want explicit manual-only recovery disposition", err)
		}
	})
}

// TestPredecessorRestorePostRemoveSyncFailureDoesNotClaimRetained20806 verifies #20806:
// after restore succeeds and the private backup directory is removed, a parent
// directory fsync failure must NOT claim "recovery copy retained at <dir>".
// A genuine restore failure must still claim retention.
func TestPredecessorRestorePostRemoveSyncFailureDoesNotClaimRetained20806(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
	mkfile(t, filepath.Join(snapDir, "active.json"), liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","PRED-20806"]}]}`)
	wantHash, err := copyTreeChecksum(snapDir)
	if err != nil {
		t.Fatalf("checksum original snapshot: %v", err)
	}

	stagePredecessor14720(t, r, cfg, fs, true)
	if fs.readerVersionsByDir == nil {
		fs.readerVersionsByDir = make(map[string]int)
	}
	fs.readerVersionsByDir["1.0.0"] = 1
	active := filepath.Join(cfg.ConfigDBDir, "active.json")
	mkfile(t, active, liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","pre"]}]}`)
	const risen = "#xpf-config-envelope v=3 writer=test ast=1 min-reader=3 rollback-fmt=1\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"risen\"]}]}"
	fs.verifyHook = func() { mkfile(t, active, risen) }

	syncErr := errors.New("injected post-remove parent fsync EIO")
	origRemove := removePredecessorBackupDir
	removed := false
	removePredecessorBackupDir = func(path string) error {
		removed = true
		return origRemove(path)
	}
	t.Cleanup(func() { removePredecessorBackupDir = origRemove })

	origSync := partialSweepSyncDir
	syncFailed := false
	partialSweepSyncDir = func(dir string) error {
		if removed && !syncFailed && filepath.Clean(dir) == filepath.Clean(cfg.VersionsDir) {
			syncFailed = true
			return syncErr
		}
		return origSync(dir)
	}
	t.Cleanup(func() { partialSweepSyncDir = origSync })

	err = r.Run(Options{})
	if err == nil {
		t.Fatal("Run returned nil, want refusal + cleanup sync error")
	}
	if !syncFailed {
		t.Fatal("expected post-remove parent sync fault to trigger")
	}
	if !errors.Is(err, syncErr) {
		t.Fatalf("Run error = %v, want wrapped syncErr %v", err, syncErr)
	}
	if strings.Contains(err.Error(), "recovery copy retained at") {
		t.Fatalf("Run error falsely claims retained recovery copy after directory removal: %v", err)
	}
	// Canonical snapshot bytes were restored intact and no .predbak-* remains.
	gotHash, err := copyTreeChecksum(snapDir)
	if err != nil {
		t.Fatalf("checksum restored snapshot: %v", err)
	}
	if gotHash != wantHash {
		t.Fatalf("restored snapshot hash = %s, want %s", gotHash, wantHash)
	}
	assertNoPredbakLeftover14720(t, cfg)
}

// TestSnapshotConfigDBAbsentChecksRemovalAndSync20816 verifies #20816:
// when the live config DB is absent and a stale canonical snapshot exists,
// snapshotConfigDB must check both RemoveAll and parent-directory fsync rather
// than discarding errors and reporting a clean absent state.
func TestSnapshotConfigDBAbsentChecksRemovalAndSync20816(t *testing.T) {
	r, cfg, _ := setupCommittedPredecessor14720(t)
	if err := os.RemoveAll(cfg.ConfigDBDir); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(cfg.VersionsDir, ".2.0.0.dbsnap")
	mkfile(t, filepath.Join(snapDir, "active.json"), `{"stale":true}`)

	// 1. Injected removal failure must propagate an error and leave stale bytes visible.
	rmErr := errors.New("injected stale snapshot remove EIO")
	origRemove := removeConfigDBSnapshotDir
	removeConfigDBSnapshotDir = func(string) error { return rmErr }
	t.Cleanup(func() { removeConfigDBSnapshotDir = origRemove })

	j := &Journal{TargetVersion: "2.0.0"}
	if err := r.snapshotConfigDB(j); !errors.Is(err, rmErr) {
		t.Fatalf("snapshotConfigDB removal error = %v, want %v", err, rmErr)
	}
	if _, err := os.Stat(snapDir); err != nil {
		t.Fatalf("stale snapshot should still exist after failed remove: %v", err)
	}

	// 2. Injected parent-sync failure after removal must also propagate an error.
	removeConfigDBSnapshotDir = origRemove
	syncErr := errors.New("injected versions dir sync EIO")
	origSync := partialSweepSyncDir
	failSync := true
	partialSweepSyncDir = func(dir string) error {
		if failSync && filepath.Clean(dir) == filepath.Clean(cfg.VersionsDir) {
			failSync = false
			return syncErr
		}
		return origSync(dir)
	}
	t.Cleanup(func() { partialSweepSyncDir = origSync })

	if err := r.snapshotConfigDB(j); !errors.Is(err, syncErr) {
		t.Fatalf("snapshotConfigDB sync error = %v, want %v", err, syncErr)
	}

	// 3. Clean absent snapshot stays idempotent.
	if err := r.snapshotConfigDB(j); err != nil {
		t.Fatalf("idempotent absent-DB snapshotConfigDB: %v", err)
	}
	if j.DBSnapshotPath != "" || j.AdvancedStateFloor {
		t.Fatalf("absent-DB journal fields = (%q, %v), want empty/false", j.DBSnapshotPath, j.AdvancedStateFloor)
	}

	// 4. Stale snapshot removal succeeds cleanly on retry when unblocked.
	mkfile(t, filepath.Join(snapDir, "active.json"), `{"stale":true}`)
	if err := r.snapshotConfigDB(j); err != nil {
		t.Fatalf("retry snapshotConfigDB with stale snapshot: %v", err)
	}
	if _, err := os.Lstat(snapDir); !os.IsNotExist(err) {
		t.Fatalf("stale snapshot survived clean retry: err=%v", err)
	}
}

// TestDemotedPredecessorNeverResurrectsStaleCommittedStamp20601 verifies the
// #20601/#12177 invariant: once COPY demotes a predecessor backup due to
// replacement bytes, durable recovery.json is rewritten with
// DemotedByReplacement=true and StampData=nil BEFORE replacing the version dir;
// and if a later restore + failure-arm metadata write fail while stale
// recovery.json is present, stale recovery.json is removed and marked
// manual-only so RestoreRetainedPredecessorBackup fails closed and never
// resurrects the old committed stamp onto replaced binaries.
func TestDemotedPredecessorNeverResurrectsStaleCommittedStamp20601(t *testing.T) {
	t.Run("mark_demoted_rewrites_recovery_json_and_blocks_stamp_resurrection", func(t *testing.T) {
		r, cfg, _ := setupCommittedPredecessor14720(t)
		snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
		mkfile(t, filepath.Join(snapDir, "active.json"), liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","ORIG-12177"]}]}`)
		wantHash, err := copyTreeChecksum(snapDir)
		if err != nil {
			t.Fatalf("checksum original snapshot: %v", err)
		}

		j := &Journal{PreviousVersion: "2.0.0", TargetVersion: "1.0.0"}
		b, err := r.backupCommittedPredecessor(j, "1.0.0")
		if err != nil || b == nil {
			t.Fatalf("backupCommittedPredecessor: b=%+v err=%v", b, err)
		}
		if err := r.markPredecessorDemoted(b); err != nil {
			t.Fatalf("markPredecessorDemoted: %v", err)
		}
		// Simulate COPY replacing version dir with an in-flight uncommitted stamp
		// and overwriting canonical snapshot with wrong-era bytes.
		if err := r.stampInFlightVersion("1.0.0"); err != nil {
			t.Fatalf("stampInFlightVersion: %v", err)
		}
		mkfile(t, filepath.Join(snapDir, "active.json"), liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","WRONG-ERA"]}]}`)

		// Inject both restore failure and failure-arm metadata write failure:
		// the pre-updated demoted recovery.json stays usable, so retry restores
		// ONLY dbsnap and leaves .committed UNCOMMITTED.
		origRestore := restoreSnapshotCopyTree
		origMeta := writePredecessorRecoveryMetaFile
		restoreSnapshotCopyTree = func(string, string) (string, error) { return "", errors.New("restore ENOSPC") }
		writePredecessorRecoveryMetaFile = func(string, []byte, os.FileMode) error { return errors.New("meta EROFS") }
		t.Cleanup(func() {
			restoreSnapshotCopyTree = origRestore
			writePredecessorRecoveryMetaFile = origMeta
		})
		if err := r.restoreCommittedPredecessorBackup(b); err == nil {
			t.Fatal("expected restoreCommittedPredecessorBackup error")
		}
		if b.outcome != predecessorBackupRetained {
			t.Fatalf("outcome = %v, want predecessorBackupRetained", b.outcome)
		}

		restoreSnapshotCopyTree = origRestore
		writePredecessorRecoveryMetaFile = origMeta
		if err := r.restoreRetainedPredecessorBackup(b.backupDir); err != nil {
			t.Fatalf("restoreRetainedPredecessorBackup: %v", err)
		}
		gotHash, err := copyTreeChecksum(snapDir)
		if err != nil || gotHash != wantHash {
			t.Fatalf("restored snapshot hash = %q (err=%v), want %q", gotHash, err, wantHash)
		}
		stamp, present, err := r.readCommittedStamp("1.0.0")
		if err != nil || !present || stamp == nil || stamp.Committed {
			t.Fatalf("demoted predecessor stamp was wrongly resurrected: present=%v stamp=%+v err=%v", present, stamp, err)
		}
	})

	t.Run("stale_undemoted_recovery_json_removed_and_marked_manual_only", func(t *testing.T) {
		r, cfg, _ := setupCommittedPredecessor14720(t)
		snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
		mkfile(t, filepath.Join(snapDir, "active.json"), liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","STALE-12177"]}]}`)

		j := &Journal{PreviousVersion: "2.0.0", TargetVersion: "1.0.0"}
		b, err := r.backupCommittedPredecessor(j, "1.0.0")
		if err != nil || b == nil {
			t.Fatalf("backupCommittedPredecessor: b=%+v err=%v", b, err)
		}
		if err := r.stampInFlightVersion("1.0.0"); err != nil {
			t.Fatalf("stampInFlightVersion: %v", err)
		}

		// Simulate markPredecessorDemoted failing on read-only storage: b is now
		// demoted in memory while stale recovery.json on disk still has
		// DemotedByReplacement=false + old StampData.
		origRestore := restoreSnapshotCopyTree
		origMeta := writePredecessorRecoveryMetaFile
		metaErr := errors.New("injected recovery.json EROFS")
		restoreSnapshotCopyTree = func(string, string) (string, error) { return "", errors.New("injected restore EIO") }
		writePredecessorRecoveryMetaFile = func(string, []byte, os.FileMode) error { return metaErr }
		t.Cleanup(func() {
			restoreSnapshotCopyTree = origRestore
			writePredecessorRecoveryMetaFile = origMeta
		})
		if err := r.markPredecessorDemoted(b); !errors.Is(err, metaErr) {
			t.Fatalf("markPredecessorDemoted = %v, want wrapped %v", err, metaErr)
		}

		restoreErr := r.restoreCommittedPredecessorBackup(b)
		if restoreErr == nil {
			t.Fatal("expected restoreCommittedPredecessorBackup error")
		}
		if b.outcome != predecessorBackupManualOnly {
			t.Fatalf("outcome = %v, want predecessorBackupManualOnly", b.outcome)
		}
		wrapped := wrapPredecessorRestoreError(errors.New("cut failed"), b, restoreErr)
		if strings.Contains(wrapped.Error(), "recovery copy retained at") {
			t.Fatalf("manual-only error falsely claims retryable recovery copy: %v", wrapped)
		}
		if !strings.Contains(wrapped.Error(), "manual-only recovery required at") {
			t.Fatalf("wrapped error missing manual-only disposition: %v", wrapped)
		}
		// Stale recovery.json must have been removed so RestoreRetainedPredecessorBackup fails closed.
		restoreSnapshotCopyTree = origRestore
		writePredecessorRecoveryMetaFile = origMeta
		if err := r.restoreRetainedPredecessorBackup(b.backupDir); err == nil {
			t.Fatal("RestoreRetainedPredecessorBackup succeeded despite stale/removed metadata")
		}
		stamp, present, err := r.readCommittedStamp("1.0.0")
		if err != nil || !present || stamp == nil || stamp.Committed {
			t.Fatalf("committed stamp resurrected after manual-only failure: present=%v stamp=%+v err=%v", present, stamp, err)
		}
	})
}
