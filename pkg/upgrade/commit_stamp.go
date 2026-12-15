package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// committedFile is the dotfile stamped INSIDE versions/<ver>/ at COMMIT,
// recording the journal-derived predecessor + commit time. It lives inside
// the version dir so GC removes it with the dir. A present non-committed
// record identifies a copied target that did not reach COMMIT (#10851).
const committedFile = ".committed"

// committedStamp is the journal-derived commit record persisted at COMMIT.
// Version is a self-check: a dir copied sideways (cp -a) carries a stamp
// naming another version and is treated as non-committed, never trusted.
type committedStamp struct {
	Version             string `json:"version"`
	Predecessor         string `json:"predecessor,omitempty"`
	Committed           bool   `json:"committed"`
	CommittedAtUnixNano int64  `json:"committed_at_unix_nano,omitempty"`
}

// committedStampPath returns the path of the commit record inside
// versions/<ver>/.
func (r *Runner) committedStampPath(ver string) string {
	return filepath.Join(r.versionDir(ver), committedFile)
}

// writeCommitStamp durably replaces versions/<ver>/.committed.
func (r *Runner) writeCommitStamp(stamp committedStamp) error {
	return r.writeCommitStampTo(r.versionDir(stamp.Version), stamp)
}

// writeCommitStampTo durably writes a record in a version tree, including a
// not-yet-renamed copy partial.
func (r *Runner) writeCommitStampTo(dir string, stamp committedStamp) error {
	data, err := json.Marshal(stamp)
	if err != nil {
		return fmt.Errorf("marshal commit record for %s: %w", stamp.Version, err)
	}
	data = append(data, '\n')
	path := filepath.Join(dir, committedFile)
	if err := fsatomic.WriteFileDurable(path, data, 0o644); err != nil {
		return fmt.Errorf("persist commit record for %s: %w", stamp.Version, err)
	}
	if err := fsatomic.SyncDir(dir); err != nil {
		return fmt.Errorf("fsync version dir after commit record for %s: %w", stamp.Version, err)
	}
	return nil
}

// stampCommittedVersion persists the journal-derived commit record for a
// cut that reached COMMIT (flipped + started + health-confirmed). It is
// idempotent: re-stamping a resumed COMMIT overwrites the same record.
// A write failure fails the COMMIT — the journal stays pre-COMMITTED so a
// re-run retries — because silently committing without the record would
// leave the next bare --rollback on the mtime fallback (#10851).
func (r *Runner) stampCommittedVersion(j *Journal) error {
	if j.TargetVersion == "" {
		return fmt.Errorf("cannot stamp a commit record without a target version")
	}
	// #15186 defence in depth: never write Predecessor == Version. A
	// same-version cut (PreviousVersion == TargetVersion) has no distinct
	// predecessor to record; the reader rejects a self-predecessor, which
	// would erase the real predecessor from rollback history. Omit it.
	predecessor := j.PreviousVersion
	if predecessor == j.TargetVersion {
		predecessor = ""
	}
	return r.writeCommitStamp(committedStamp{
		Version:             j.TargetVersion,
		Predecessor:         predecessor,
		Committed:           true,
		CommittedAtUnixNano: r.cfg.Sys.Now().UnixNano(),
	})
}

// committedPredecessorStamp returns target's committed stamp only when the
// current version's commit record names it as its predecessor. A same-tag
// downgrade may recopy that target before the pre-STOP envelope recheck; keep
// its history until the recheck passes so a refusal does not erase the known-
// good rollback target.
func (r *Runner) committedPredecessorStamp(j *Journal, target string) (*committedStamp, error) {
	if j == nil || j.PreviousVersion == "" || target == "" || target == j.PreviousVersion {
		return nil, nil
	}
	targetStamp, targetPresent, err := r.readCommittedStamp(target)
	if err != nil {
		return nil, fmt.Errorf("read committed stamp: %w", err)
	}
	currentStamp, currentPresent, err := r.readCommittedStamp(j.PreviousVersion)
	if err != nil {
		return nil, fmt.Errorf("read current committed stamp: %w", err)
	}
	if !targetPresent || targetStamp == nil || !targetStamp.Committed ||
		!currentPresent || currentStamp == nil || !currentStamp.Committed ||
		currentStamp.Predecessor != target {
		return nil, nil
	}
	return targetStamp, nil
}

// predecessorBackupOutcome records the terminal disposition of an
// invocation-owned predecessorStampBackup (#19839, #19840).
type predecessorBackupOutcome int

const (
	// predecessorBackupActive means the backup is live for this Run. Any
	// ordinary or journal-error exit disposes its private .predbak-* tree so
	// repeated failed runs never leak snapshot copies (#19840).
	predecessorBackupActive predecessorBackupOutcome = iota
	// predecessorBackupRestored means restoreCommittedPredecessorBackup
	// durably restored the canonical artifacts and removed the private tree.
	predecessorBackupRestored
	// predecessorBackupDisposed means the backup was explicitly discarded
	// without restoring.
	predecessorBackupDisposed
	// predecessorBackupRetained means a compensating restore failed, so the
	// private .predbak-* tree (with recovery.json) is intentionally kept on
	// disk for recovery and must not be deleted by the scoped finalizer (#19839).
	predecessorBackupRetained
)

const predecessorBackupRecoveryFile = "recovery.json"

// predecessorBackupRecovery persists recovery metadata inside a retained
// .predbak-* directory when a compensating restore fails (#19839).
type predecessorBackupRecovery struct {
	Version              string `json:"version"`
	TargetSnapshotPath   string `json:"target_snapshot_path"`
	SourceSnapshotDir    string `json:"source_snapshot_dir"`
	StampData            []byte `json:"stamp_data,omitempty"`
	DemotedByReplacement bool   `json:"demoted_by_replacement,omitempty"`
	Failure              string `json:"failure"`
	RetainedAtUnixNano   int64  `json:"retained_at_unix_nano"`
}

// predecessorStampBackup captures a committed predecessor's stamp file and
// DB snapshot so a failed recopy can restore them. A nil field means the
// corresponding artifact did not exist when the backup was taken. The
// backup must be taken BEFORE PREFLIGHT (and before any resume or
// cut-boundary re-snapshot): each of those rewrites .<target>.dbsnap from
// the live DB, so a backup taken afterwards would preserve the wrong-era
// DB (#16765).
type predecessorStampBackup struct {
	version   string
	stampData []byte
	dbsnapDir string
	backupDir string
	// demotedByReplacement is set when COPY replaced the predecessor with
	// different (or unverifiable) bytes: the old committed history no
	// longer describes the bytes on disk, so a later failure must NOT
	// resurrect it (#12177 demotion survives; #14720 Case C).
	demotedByReplacement bool
	// stashImmune is set on a backup taken before PREFLIGHT: any
	// snapshotConfigDB call during the run may stash and adopt this backup
	// in place of the wrong-era .<target>.dbsnap it just wrote in
	// applySnapshotStash. A COPY-demoted backup is never stashed (#12177).
	stashImmune bool
	// outcome tracks the invocation-scoped owner disposition (#19839, #19840).
	outcome predecessorBackupOutcome
}

// Test seams for deterministic predecessor snapshot backup/stash/restore/cleanup
// fault injection (#17817, #19838, #19839, #19840). Production never mutates these.
var (
	backupSnapshotCopyTree     = copyTree
	stashSnapshotCopyTree      = copyTree
	restoreSnapshotCopyTree    = copyTree
	replaceSnapshotSyncDir     func(string) error
	removePredecessorBackupDir = os.RemoveAll
)

// backupCommittedPredecessor preserves the committed stamp bytes and the
// .<ver>.dbsnap tree of a committed predecessor before a recopy demotes or
// replaces it (#14720). Returns (nil, nil) when target is not a committed
// predecessor, and an error if an existing rollback artifact cannot be
// secured before snapshot mutation.
func (r *Runner) backupCommittedPredecessor(j *Journal, target string) (*predecessorStampBackup, error) {
	pred, err := r.committedPredecessorStamp(j, target)
	if err != nil {
		return nil, err
	}
	if pred == nil {
		return nil, nil
	}
	b := &predecessorStampBackup{version: target}
	data, err := os.ReadFile(r.committedStampPath(target))
	if err != nil {
		return nil, fmt.Errorf("read committed stamp: %w", err)
	}
	b.stampData = data

	snap := filepath.Join(r.cfg.VersionsDir, "."+target+".dbsnap")
	if _, err := os.Stat(snap); os.IsNotExist(err) {
		return b, nil
	} else if err != nil {
		return nil, fmt.Errorf("stat committed snapshot %s: %w", snap, err)
	}
	tmp, err := os.MkdirTemp(r.cfg.VersionsDir, ".predbak-*")
	if err != nil {
		return nil, fmt.Errorf("create committed snapshot backup: %w", err)
	}
	b.backupDir = tmp
	b.dbsnapDir = filepath.Join(tmp, "dbsnap")
	if _, err := backupSnapshotCopyTree(snap, b.dbsnapDir); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, fmt.Errorf("copy committed snapshot backup: %w", err)
	}
	return b, nil
}

// discardPredecessorBackup removes the temporary backup copy without
// restoring it. Called on Run exits that do not restore (COMMIT, copy-stage
// failures, ordinary journal-error exits via closePredecessorBackup) so a
// .predbak-* tree is never leaked in VersionsDir (#19840). It refuses to
// remove a backup intentionally retained for recovery after a failed restore
// (#19839). Cleanup failures log the retained path loudly.
func (r *Runner) discardPredecessorBackup(b *predecessorStampBackup) {
	if b == nil {
		return
	}
	if b.outcome == predecessorBackupRetained {
		return
	}
	if b.backupDir == "" {
		b.outcome = predecessorBackupDisposed
		return
	}
	dir := b.backupDir
	if err := removePredecessorBackupDir(dir); err != nil {
		r.logf("upgrade: WARN cleanup of predecessor backup %s failed (path retained on disk): %v", dir, err)
		return
	}
	if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
		r.logf("upgrade: WARN fsync versions dir after predecessor backup discard (%s): %v", dir, serr)
	}
	b.backupDir = ""
	b.dbsnapDir = ""
	b.outcome = predecessorBackupDisposed
}

// closePredecessorBackup is the single invocation-scoped finalizer for a
// predecessorStampBackup acquired by Run (#19840). Every Run exit passes
// through it:
//   - restored / disposed: already handled; no-op
//   - retained: compensating restore failed; keep the named private recovery
//     tree intact on disk (#19839)
//   - active (default, including ordinary journal-save error exits): dispose
//     the unconsumed private copy so repeated failed runs never leak .predbak-*
func (r *Runner) closePredecessorBackup(b *predecessorStampBackup) {
	if b == nil {
		return
	}
	switch b.outcome {
	case predecessorBackupRestored, predecessorBackupDisposed:
		return
	case predecessorBackupRetained:
		if b.backupDir != "" {
			r.logf("upgrade: retaining predecessor recovery backup at %s (restore incomplete)", b.backupDir)
		}
		return
	default:
		r.discardPredecessorBackup(b)
	}
}

// discardAdoptedSnapshotDir clears dbsnapDir WITHOUT touching backupDir:
// after applySnapshotStash installs the backup copy at .<ver>.dbsnap,
// dbsnapDir keeps aliasing that live path while backupDir still names the
// private copy. A later unconditional restore must first drop the alias
// (it would otherwise copyTree the live dir onto itself); the private
// copy in backupDir remains the source of truth.
func (b *predecessorStampBackup) discardAdoptedSnapshotDir() {
	b.dbsnapDir = ""
}

// replaceSnapshotDirDurable stages a complete copy of src into a sibling
// .stage.partial directory inside dst's parent, fsyncs it, and swaps it into
// dst recoverably (#19838, #19839):
//   - Any copy failure cleans up .stage.partial and leaves dst completely
//     untouched (never absent or partial).
//   - If dst exists, it is moved aside to .old.partial before renaming
//     .stage.partial -> dst; if the second rename fails, .old.partial is
//     renamed back to dst before returning the error.
//   - The parent directory is fsynced before .old.partial is removed so the
//     published replacement is durable before the prior copy gives way.
func (r *Runner) replaceSnapshotDirDurable(src, dst string, copyFn func(string, string) (string, error)) error {
	dst = filepath.Clean(dst)
	parentDir := filepath.Dir(dst)
	stageDir := dst + ".stage" + partialSuffix
	oldDir := dst + ".old" + partialSuffix
	_ = os.RemoveAll(stageDir)
	_ = os.RemoveAll(oldDir)

	if _, err := copyFn(src, stageDir); err != nil {
		_ = os.RemoveAll(stageDir)
		return err
	}
	if err := fsatomic.SyncDir(stageDir); err != nil {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("fsync staged snapshot %s: %w", stageDir, err)
	}
	syncParent := func(dir string) error {
		if replaceSnapshotSyncDir != nil {
			return replaceSnapshotSyncDir(dir)
		}
		return fsatomic.SyncDir(dir)
	}

	hadOld := false
	if _, err := os.Lstat(dst); err == nil {
		if rerr := os.Rename(dst, oldDir); rerr != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("move previous snapshot %s aside: %w", dst, rerr)
		}
		hadOld = true
	} else if !os.IsNotExist(err) {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("stat destination snapshot %s: %w", dst, err)
	}

	if err := os.Rename(stageDir, dst); err != nil {
		_ = os.RemoveAll(stageDir)
		if hadOld {
			if rerr := os.Rename(oldDir, dst); rerr != nil {
				return fmt.Errorf("publish staged snapshot %s: %w (rollback of previous snapshot also failed: %v)", dst, err, rerr)
			}
			_ = syncParent(parentDir)
		}
		return fmt.Errorf("publish staged snapshot %s: %w", dst, err)
	}
	if err := syncParent(parentDir); err != nil {
		return fmt.Errorf("fsync parent dir %s after snapshot replacement: %w", parentDir, err)
	}
	if hadOld {
		_ = os.RemoveAll(oldDir)
		_ = syncParent(parentDir)
	}
	return nil
}

// applySnapshotStash replaces a just-written config-DB snapshot with the
// backed-up predecessor snapshot via a sibling staging swap (#19838), so the
// journal's DBSnapshotPath keeps pointing at the canonical .<target>.dbsnap
// while its CONTENT stays the pre-cut (pre-PREFLIGHT) bytes. Called from
// snapshotConfigDB whenever this run is re-staging the committed predecessor.
// The backup's private copy is RETAINED (backupDir) so a later unconditional
// restore on a failure arm can still reinstall it; dbsnapDir is repointed at
// the canonical snapshot only after durable replacement succeeds. A failure
// leaves the just-written complete snapshot untouched at snapDir and returns
// the error to snapshotConfigDB so preflight never reports success with an
// absent or partial canonical tree.
func (r *Runner) applySnapshotStash(b *predecessorStampBackup, snapDir string) error {
	if b == nil || b.backupDir == "" || b.demotedByReplacement {
		return nil
	}
	src := filepath.Join(b.backupDir, "dbsnap")
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("stat committed predecessor %s snapshot backup %s: %w", b.version, src, err)
	}
	if err := r.replaceSnapshotDirDurable(src, snapDir, stashSnapshotCopyTree); err != nil {
		return fmt.Errorf("stash committed predecessor %s snapshot: %w", b.version, err)
	}
	b.dbsnapDir = snapDir
	return nil
}

// writePredecessorRecoveryMetadata records recovery.json inside a retained
// .predbak-* directory so a later retry (even after Run exits) can restore the
// exact predecessor snapshot and stamp (#19839).
func (r *Runner) writePredecessorRecoveryMetadata(b *predecessorStampBackup, snapPath string, cause error) {
	if b == nil || b.backupDir == "" {
		return
	}
	rec := predecessorBackupRecovery{
		Version:              b.version,
		TargetSnapshotPath:   snapPath,
		SourceSnapshotDir:    filepath.Join(b.backupDir, "dbsnap"),
		DemotedByReplacement: b.demotedByReplacement,
		Failure:              cause.Error(),
		RetainedAtUnixNano:   r.cfg.Sys.Now().UnixNano(),
	}
	if !b.demotedByReplacement && len(b.stampData) > 0 {
		rec.StampData = append([]byte(nil), b.stampData...)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		r.logf("upgrade: WARN marshal predecessor recovery metadata for %s: %v", b.backupDir, err)
		return
	}
	data = append(data, '\n')
	metaPath := filepath.Join(b.backupDir, predecessorBackupRecoveryFile)
	if err := fsatomic.WriteFileDurable(metaPath, data, 0o644); err != nil {
		r.logf("upgrade: WARN persist predecessor recovery metadata %s: %v", metaPath, err)
	}
}

// restoreCommittedPredecessorBackup restores the backed-up committed stamp
// and DB snapshot after a failed recopy of the predecessor. The snapshot
// is restored UNCONDITIONALLY (#16765) via replaceSnapshotDirDurable (#19839):
// PREFLIGHT/resume re-snapshots overwrite it with the live DB's content, so an
// existence-only check would keep the wrong-era copy. Restoring replaces
// whatever this cut wrote with the pre-cut bytes; when the backup has no
// snapshot (none existed at backup time) a snapshot written by this cut
// for the predecessor's version is removed. A backup whose bytes were
// replaced (demotedByReplacement) is never restored in full: the old
// committed history does not describe the replacement bytes (#12177),
// but the snapshot is still restored unconditionally — demotion is about
// stamp candidacy, not DB-snapshot ownership, and the wrong-era snapshot
// was written by this cut, not by the replacement.
//
// Outcome contract (#19839): the private backupDir is removed ONLY after every
// applicable restore is verified durable. On any failure, backupDir is
// retained intact on disk with recovery.json, marked predecessorBackupRetained
// so closePredecessorBackup will not delete it, logged with its exact path,
// and returned as an error so callers can propagate the restore outcome while
// preserving the primary cut error.
func (r *Runner) restoreCommittedPredecessorBackup(b *predecessorStampBackup) error {
	if b == nil || b.version == "" {
		return nil
	}
	var restoreErrs []error
	if !b.demotedByReplacement && len(b.stampData) > 0 {
		if _, err := os.Stat(r.versionDir(b.version)); err == nil {
			var stamp committedStamp
			if err := json.Unmarshal(b.stampData, &stamp); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("parse backed-up committed stamp for %s: %w", b.version, err))
			} else if err := r.writeCommitStamp(stamp); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("restore committed predecessor %s stamp: %w", b.version, err))
			}
		} else if !os.IsNotExist(err) {
			restoreErrs = append(restoreErrs, fmt.Errorf("stat predecessor version dir %s: %w", b.version, err))
		}
	}
	snap := filepath.Join(r.cfg.VersionsDir, "."+b.version+".dbsnap")
	if b.dbsnapDir != "" || b.backupDir != "" {
		// The private copy under backupDir is the source of truth.
		// dbsnapDir may alias the live .<ver>.dbsnap after a stash, so it
		// must not be copied onto itself; discard that alias first.
		b.discardAdoptedSnapshotDir()
		if b.backupDir == "" {
			restoreErrs = append(restoreErrs, fmt.Errorf("restore committed predecessor %s snapshot: private backup dir missing", b.version))
		} else {
			src := filepath.Join(b.backupDir, "dbsnap")
			if _, err := os.Stat(src); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("stat committed predecessor %s backup %s: %w", b.version, src, err))
			} else if err := r.replaceSnapshotDirDurable(src, snap, restoreSnapshotCopyTree); err != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("restore committed predecessor %s snapshot: %w", b.version, err))
			}
		}
	} else {
		// No snapshot existed when the backup was taken: drop any
		// wrong-era snapshot this cut's PREFLIGHT wrote for the
		// predecessor's version (#16765).
		if _, err := os.Lstat(snap); err == nil {
			if rerr := os.RemoveAll(snap); rerr != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("remove wrong-era snapshot %s: %w", snap, rerr))
			} else if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
				restoreErrs = append(restoreErrs, fmt.Errorf("fsync versions dir after removing wrong-era snapshot %s: %w", snap, serr))
			}
		} else if !os.IsNotExist(err) {
			restoreErrs = append(restoreErrs, fmt.Errorf("stat wrong-era snapshot %s: %w", snap, err))
		}
	}

	if len(restoreErrs) > 0 {
		restoreErr := errors.Join(restoreErrs...)
		if b.backupDir != "" {
			b.outcome = predecessorBackupRetained
			r.writePredecessorRecoveryMetadata(b, snap, restoreErr)
			r.logf("upgrade: WARN restore committed predecessor %s failed (%v); retaining private recovery backup at %s",
				b.version, restoreErr, b.backupDir)
		} else {
			r.logf("upgrade: WARN restore committed predecessor %s failed: %v", b.version, restoreErr)
		}
		return restoreErr
	}

	// Destination is verified durable; clear retained state (if this was a retry)
	// and remove the temporary private backup tree.
	b.outcome = predecessorBackupActive
	r.discardPredecessorBackup(b)
	if b.backupDir == "" {
		b.outcome = predecessorBackupRestored
	}
	return nil
}

func (r *Runner) validateRetainedPredecessorBackupDir(backupDir string) (string, error) {
	if backupDir == "" {
		return "", fmt.Errorf("predecessor recovery backup path is empty")
	}
	cleanVersions := filepath.Clean(r.cfg.VersionsDir)
	cleanDir := filepath.Clean(backupDir)
	if filepath.Dir(cleanDir) != cleanVersions || !strings.HasPrefix(filepath.Base(cleanDir), ".predbak-") {
		return "", fmt.Errorf("path %s is not a predecessor recovery backup under %s", backupDir, r.cfg.VersionsDir)
	}
	return cleanDir, nil
}

// restoreRetainedPredecessorBackup retries restoration from a .predbak-*
// directory retained on disk after a previous restore failure (#19839). The
// private directory is removed only after restoration is verified durable.
func (r *Runner) restoreRetainedPredecessorBackup(backupDir string) error {
	cleanDir, err := r.validateRetainedPredecessorBackupDir(backupDir)
	if err != nil {
		return err
	}
	metaPath := filepath.Join(cleanDir, predecessorBackupRecoveryFile)
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return fmt.Errorf("read predecessor recovery metadata %s: %w", metaPath, err)
	}
	var rec predecessorBackupRecovery
	if err := json.Unmarshal(data, &rec); err != nil {
		return fmt.Errorf("parse predecessor recovery metadata %s: %w", metaPath, err)
	}
	if err := ValidateVersionSegment(rec.Version); err != nil {
		return fmt.Errorf("invalid predecessor recovery version %q: %w", rec.Version, err)
	}
	b := &predecessorStampBackup{
		version:              rec.Version,
		stampData:            rec.StampData,
		backupDir:            cleanDir,
		demotedByReplacement: rec.DemotedByReplacement,
		outcome:              predecessorBackupRetained,
	}
	return r.restoreCommittedPredecessorBackup(b)
}

// abandonRetainedPredecessorBackup explicitly removes a retained .predbak-*
// recovery copy once an operator decides not to retry restoration (#19839).
func (r *Runner) abandonRetainedPredecessorBackup(backupDir string) error {
	cleanDir, err := r.validateRetainedPredecessorBackupDir(backupDir)
	if err != nil {
		return err
	}
	if err := removePredecessorBackupDir(cleanDir); err != nil {
		return fmt.Errorf("abandon predecessor recovery backup %s: %w", cleanDir, err)
	}
	if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
		return fmt.Errorf("fsync versions dir after abandoning predecessor backup %s: %w", cleanDir, serr)
	}
	return nil
}

// wrapPredecessorRestoreError preserves the primary cut error via %w while
// propagating a compensating restore failure and the retained recovery path
// (#19839). When restoreErr is nil, primary is returned verbatim.
func wrapPredecessorRestoreError(primary error, b *predecessorStampBackup, restoreErr error) error {
	if restoreErr == nil {
		return primary
	}
	if b != nil && b.backupDir != "" {
		return fmt.Errorf("%w; predecessor backup restore failed (recovery copy retained at %s): %v",
			primary, b.backupDir, restoreErr)
	}
	return fmt.Errorf("%w; predecessor backup restore failed: %v", primary, restoreErr)
}

// stampInFlightVersion marks a copied target as non-committed until the cut
// reaches COMMIT. The durable marker survives an auto-rollback, excluding a
// complete but just-failed runtime from default rollback selection.
func (r *Runner) stampInFlightVersion(ver string) error {
	return r.writeCommitStamp(committedStamp{Version: ver})
}

// readCommittedStamp returns (record, present, error). An absent record is a
// legacy version and may use the loudly logged mtime fallback. A present
// uncommitted or invalid record is excluded from rollback selection. I/O
// failures are returned so callers protecting a rollback artifact can fail
// closed instead of treating an unreadable record as absent. A committed
// record's self-check and predecessor are validated before trust.
func (r *Runner) readCommittedStamp(ver string) (*committedStamp, bool, error) {
	path := r.committedStampPath(ver)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		r.logf("upgrade: WARN commit record %s unreadable (%v); excluding %s as uncommitted", path, err, ver)
		return nil, true, err
	}
	var stamp committedStamp
	if err := json.Unmarshal(data, &stamp); err != nil {
		r.logf("upgrade: WARN commit record %s is corrupt (%v); excluding %s as uncommitted", path, err, ver)
		return nil, true, nil
	}
	if stamp.Version != ver {
		r.logf("upgrade: WARN commit record %s names version %q, not %q (copied dir?); excluding %s as uncommitted", path, stamp.Version, ver, ver)
		return nil, true, nil
	}
	if stamp.Committed {
		if stamp.CommittedAtUnixNano <= 0 {
			r.logf("upgrade: WARN commit record %s has invalid commit time %d; excluding %s as uncommitted", path, stamp.CommittedAtUnixNano, ver)
			return nil, true, nil
		}
		if stamp.Predecessor != "" && (ValidateVersionSegment(stamp.Predecessor) != nil || stamp.Predecessor == ver) {
			r.logf("upgrade: WARN commit record %s has invalid predecessor %q; excluding %s as uncommitted", path, stamp.Predecessor, ver)
			return nil, true, nil
		}
	}
	return &stamp, true, nil
}
