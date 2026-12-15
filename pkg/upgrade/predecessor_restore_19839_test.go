package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPredecessorRestoreFailureRetainsPrivateCopyAndRetries19839 pins #19839:
// when a compensating predecessor restore fails during a pre-STOP refusal, the
// intact private .predbak-* copy must NOT be deleted. It must survive on disk
// with recovery metadata, Run must preserve the primary refusal error while
// reporting the restore failure and retained path, and a subsequent retry must
// restore the exact original snapshot hash and then remove the private copy.
func TestPredecessorRestoreFailureRetainsPrivateCopyAndRetries19839(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
	const (
		predActive = liveEnvelope16765 + `{"Children":[{"Keys":["system","host-name","PRED-19839-ACTIVE"]}]}`
		predSecond = `{"rollback":1,"era":"pred-19839"}`
	)
	mkfile(t, filepath.Join(snapDir, "active.json"), predActive)
	mkfile(t, filepath.Join(snapDir, "rollback-1.json"), predSecond)
	wantHash, err := copyTreeChecksum(snapDir)
	if err != nil {
		t.Fatalf("checksum original predecessor snapshot: %v", err)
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

	// Inject a transient second-file copy failure on the compensating restore.
	restoreErr := errors.New("injected transient restore copy EIO")
	origRestore := restoreSnapshotCopyTree
	restoreSnapshotCopyTree = failingSecondFileCopyTree(restoreErr)
	t.Cleanup(func() { restoreSnapshotCopyTree = origRestore })

	err = r.Run(Options{})
	if err == nil || !strings.Contains(err.Error(), "refuse-before-STOP") {
		t.Fatalf("Run error = %v, want primary refuse-before-STOP preserved", err)
	}
	if !isForwardEnvelopeGateRefusal(err) {
		t.Fatalf("Run error = %v, must preserve forwardEnvelopeGateRefusal via %%w", err)
	}
	if !strings.Contains(err.Error(), "predecessor backup restore failed") || !strings.Contains(err.Error(), ".predbak-") {
		t.Fatalf("Run error = %v, want restore failure naming retained .predbak-* path", err)
	}

	// Private backup must have survived on disk with complete dbsnap + recovery.json.
	matches, gerr := filepath.Glob(filepath.Join(cfg.VersionsDir, ".predbak-*"))
	if gerr != nil {
		t.Fatalf("glob .predbak-*: %v", gerr)
	}
	if len(matches) != 1 {
		t.Fatalf("retained .predbak-* count = %d (%v), want exactly 1 surviving private recovery copy", len(matches), matches)
	}
	retainedDir := matches[0]
	backupHash, herr := copyTreeChecksum(filepath.Join(retainedDir, "dbsnap"))
	if herr != nil {
		t.Fatalf("checksum surviving private backup: %v", herr)
	}
	if backupHash != wantHash {
		t.Fatalf("surviving private backup hash = %s, want %s", backupHash, wantHash)
	}
	metaRaw, merr := os.ReadFile(filepath.Join(retainedDir, predecessorBackupRecoveryFile))
	if merr != nil {
		t.Fatalf("recovery.json missing in retained backup %s: %v", retainedDir, merr)
	}
	var rec predecessorBackupRecovery
	if err := json.Unmarshal(metaRaw, &rec); err != nil {
		t.Fatalf("parse recovery.json: %v", err)
	}
	if rec.Version != "1.0.0" || rec.TargetSnapshotPath != snapDir || !strings.Contains(rec.Failure, restoreErr.Error()) {
		t.Fatalf("unexpected recovery metadata: %+v", rec)
	}

	// Clear the transient copy fault, corrupt the canonical snapshot to prove
	// retry genuinely reinstalls from the private backup, and retry restore.
	restoreSnapshotCopyTree = origRestore
	mkfile(t, filepath.Join(snapDir, "active.json"), "wrong-era-overwrite")
	if err := os.Remove(filepath.Join(snapDir, "rollback-1.json")); err != nil {
		t.Fatalf("remove second file before retry: %v", err)
	}

	if err := r.restoreRetainedPredecessorBackup(retainedDir); err != nil {
		t.Fatalf("retry restoreRetainedPredecessorBackup(%s): %v", retainedDir, err)
	}
	gotHash, herr := copyTreeChecksum(snapDir)
	if herr != nil {
		t.Fatalf("checksum restored canonical snapshot: %v", herr)
	}
	if gotHash != wantHash {
		t.Fatalf("restored snapshot hash = %s, want %s", gotHash, wantHash)
	}
	// Only after verified durable restore is the private copy removed.
	assertNoPredbakLeftover14720(t, cfg)
}

// TestPredecessorRestoreParentSyncFailureRetainsPrivateCopy19839 verifies that
// even if the copy and rename succeed, a parent-directory fsync failure keeps
// the private recovery copy intact until durability is proven, and explicit
// abandonment removes it cleanly.
func TestPredecessorRestoreParentSyncFailureRetainsPrivateCopy19839(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	snapDir := filepath.Join(cfg.VersionsDir, ".1.0.0.dbsnap")
	wantHash, err := copyTreeChecksum(snapDir)
	if err != nil {
		t.Fatalf("checksum original snapshot: %v", err)
	}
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

	syncErr := errors.New("injected parent sync EIO after restore rename")
	origSync := replaceSnapshotSyncDir
	replaceSnapshotSyncDir = func(string) error { return syncErr }
	t.Cleanup(func() { replaceSnapshotSyncDir = origSync })

	err = r.restoreCommittedPredecessorBackup(backup)
	if err == nil || !errors.Is(err, syncErr) {
		t.Fatalf("restore error = %v, want wrapped %v", err, syncErr)
	}
	if backup.outcome != predecessorBackupRetained || backup.backupDir == "" {
		t.Fatalf("backup state = (outcome=%v dir=%q), want retained with non-empty dir",
			backup.outcome, backup.backupDir)
	}
	retainedDir := backup.backupDir
	// Calling closePredecessorBackup / discardPredecessorBackup must NOT delete
	// a retained recovery copy.
	r.closePredecessorBackup(backup)
	if _, serr := os.Stat(filepath.Join(retainedDir, "dbsnap")); serr != nil {
		t.Fatalf("retained backup was deleted by closePredecessorBackup: %v", serr)
	}
	gotBackupHash, err := copyTreeChecksum(filepath.Join(retainedDir, "dbsnap"))
	if err != nil || gotBackupHash != wantHash {
		t.Fatalf("retained backup hash = (%s, %v), want %s", gotBackupHash, err, wantHash)
	}

	// Explicit abandonment removes the retained backup cleanly.
	replaceSnapshotSyncDir = origSync
	if err := r.abandonRetainedPredecessorBackup(retainedDir); err != nil {
		t.Fatalf("abandonRetainedPredecessorBackup: %v", err)
	}
	assertNoPredbakLeftover14720(t, cfg)
}

// TestPredecessorRestoreSuccessRemovesPrivateCopyAndPreservesPrimaryError19839
// is the positive control: successful restore removes .predbak-* and returns
// the primary cut error verbatim (no restore-failure suffix).
func TestPredecessorRestoreSuccessRemovesPrivateCopyAndPreservesPrimaryError19839(t *testing.T) {
	r, cfg, fs := setupCommittedPredecessor14720(t)
	stagePredecessor14720(t, r, cfg, fs, true)
	if fs.readerVersionsByDir == nil {
		fs.readerVersionsByDir = make(map[string]int)
	}
	fs.readerVersionsByDir["1.0.0"] = 1
	active := filepath.Join(cfg.ConfigDBDir, "active.json")
	mkfile(t, active, liveEnvelope16765+`{"Children":[{"Keys":["system","host-name","pre"]}]}`)
	const risen = "#xpf-config-envelope v=3 writer=test ast=1 min-reader=3 rollback-fmt=1\n{\"Children\":[{\"Keys\":[\"system\",\"host-name\",\"risen\"]}]}"
	fs.verifyHook = func() { mkfile(t, active, risen) }

	err := r.Run(Options{})
	if err == nil || !isForwardEnvelopeGateRefusal(err) {
		t.Fatalf("Run error = %v, want forwardEnvelopeGateRefusal", err)
	}
	if strings.Contains(err.Error(), "predecessor backup restore failed") {
		t.Fatalf("successful restore must not annotate primary error: %v", err)
	}
	assertNoPredbakLeftover14720(t, cfg)
}
