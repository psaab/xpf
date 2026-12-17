package upgrade

import (
	"bytes"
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
	// predecessorBackupRemovedSyncPending means the canonical restore succeeded
	// and the private .predbak-* directory was already removed from disk, but
	// the parent-directory fsync failed (#20806). The directory is gone, so
	// callers must NOT report it as a retained recovery copy.
	predecessorBackupRemovedSyncPending
	// predecessorBackupManualOnly means a compensating restore failed AND
	// durable recovery.json matching the backup's current state is unavailable
	// (#20601). Any stale/mismatched recovery.json is removed so
	// RestoreRetainedPredecessorBackup fails closed, while the raw dbsnap copy
	// stays on disk for manual inspection.
	predecessorBackupManualOnly
)

const (
	predecessorBackupRecoveryFile = "recovery.json"
	// snapshotPrevSuffix names the displaced previous canonical snapshot
	// during replaceSnapshotDirDurable (#19838, #19839). Deliberately NOT
	// ending in partialSuffix (".partial") so removeAllPartials() never
	// deletes an interrupted swap's sole intact previous snapshot before
	// recoverInterruptedSnapshotSwap restores it back to dst.
	snapshotPrevSuffix = ".prev"
)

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
	backupSnapshotCopyTree           = copyTree
	stashSnapshotCopyTree            = copyTree
	restoreSnapshotCopyTree          = copyTree
	replaceSnapshotSyncDir           func(string) error
	renameSnapshotDir                = os.Rename
	removePredecessorBackupDir       = os.RemoveAll
	removeConfigDBSnapshotDir        = os.RemoveAll
	writePredecessorRecoveryMetaFile = func(path string, data []byte, perm os.FileMode) error {
		return fsatomic.WriteFileDurable(path, data, perm)
	}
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
	if err := r.recoverInterruptedSnapshotSwap(snap); err != nil {
		return nil, fmt.Errorf("recover interrupted snapshot swap for %s: %w", snap, err)
	}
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
		if rerr := os.RemoveAll(tmp); rerr != nil {
			r.logf("upgrade: WARN remove failed predecessor backup %s: %v", tmp, rerr)
		} else if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
			r.logf("upgrade: WARN fsync versions dir after failed backup cleanup %s: %v", tmp, serr)
		}
		return nil, fmt.Errorf("copy committed snapshot backup: %w", err)
	}
	// Persist initial minimal retry identity inside the private backup tree
	// BEFORE returning so a later common-mode storage fault during restore
	// cannot leave an un-retryable retained backup (#20601).
	if err := r.writePredecessorRecoveryMetadata(b, snap, nil); err != nil {
		_ = os.RemoveAll(tmp)
		_ = partialSweepSyncDir(r.cfg.VersionsDir)
		return nil, fmt.Errorf("persist committed snapshot recovery metadata %s: %w", tmp, err)
	}
	// Durably link both dbsnap inside .predbak-* and .predbak-* itself inside
	// VersionsDir so a later retained recovery copy survives power loss (#19839).
	if err := fsatomic.SyncDir(tmp); err != nil {
		_ = os.RemoveAll(tmp)
		_ = partialSweepSyncDir(r.cfg.VersionsDir)
		return nil, fmt.Errorf("fsync committed snapshot backup dir %s: %w", tmp, err)
	}
	if err := fsatomic.SyncDir(r.cfg.VersionsDir); err != nil {
		_ = os.RemoveAll(tmp)
		_ = partialSweepSyncDir(r.cfg.VersionsDir)
		return nil, fmt.Errorf("fsync versions dir after committed snapshot backup %s: %w", tmp, err)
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
	_ = r.discardPredecessorBackupErr(b)
}

func (r *Runner) discardPredecessorBackupErr(b *predecessorStampBackup) error {
	if b == nil {
		return nil
	}
	if b.outcome == predecessorBackupRetained || b.outcome == predecessorBackupManualOnly {
		return nil
	}
	if b.backupDir == "" {
		b.outcome = predecessorBackupDisposed
		return nil
	}
	dir := b.backupDir
	if err := removePredecessorBackupDir(dir); err != nil {
		r.logf("upgrade: WARN cleanup of predecessor backup %s failed (path retained on disk): %v", dir, err)
		return fmt.Errorf("remove predecessor backup %s: %w", dir, err)
	}
	// Directory is removed from the live namespace; clear backupDir before the
	// parent fsync so a sync failure never reports a removed directory as a
	// retained recovery copy (#20806).
	b.backupDir = ""
	b.dbsnapDir = ""
	if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
		b.outcome = predecessorBackupRemovedSyncPending
		r.logf("upgrade: WARN fsync versions dir after predecessor backup discard (%s): %v", dir, serr)
		return fmt.Errorf("fsync versions dir after removing predecessor backup %s: %w", dir, serr)
	}
	b.outcome = predecessorBackupDisposed
	return nil
}

// closePredecessorBackup is the single invocation-scoped finalizer for a
// predecessorStampBackup acquired by Run (#19840). Every Run exit passes
// through it:
//   - restored / disposed / removed-sync-pending: already handled; no-op
//   - retained: compensating restore failed; keep the named private recovery
//     tree intact on disk (#19839)
//   - active (default, including ordinary journal-save error exits): dispose
//     the unconsumed private copy so repeated failed runs never leak .predbak-*
func (r *Runner) closePredecessorBackup(b *predecessorStampBackup) {
	if b == nil {
		return
	}
	switch b.outcome {
	case predecessorBackupRestored, predecessorBackupDisposed, predecessorBackupRemovedSyncPending:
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

func (r *Runner) snapshotSwapSyncParent(parentDir string) error {
	if replaceSnapshotSyncDir != nil {
		return replaceSnapshotSyncDir(parentDir)
	}
	return fsatomic.SyncDir(parentDir)
}

// recoverInterruptedSnapshotSwap reconciles a leftover dst.prev directory left
// behind if a prior replaceSnapshotDirDurable crashed mid-swap (#19838, #19839):
//   - If dst is absent, rename dst.prev back to dst and fsync parentDir so the
//     sole intact prior snapshot is restored before any subsequent mutation.
//   - If dst already exists, dst.prev was superseded; remove it fail-closed
//     and fsync parentDir.
func (r *Runner) recoverInterruptedSnapshotSwap(dst string) error {
	dst = filepath.Clean(dst)
	parentDir := filepath.Dir(dst)
	prevDir := dst + snapshotPrevSuffix
	if _, perr := os.Lstat(prevDir); os.IsNotExist(perr) {
		return nil
	} else if perr != nil {
		return fmt.Errorf("stat displaced snapshot %s: %w", prevDir, perr)
	}
	if _, derr := os.Lstat(dst); os.IsNotExist(derr) {
		if rerr := renameSnapshotDir(prevDir, dst); rerr != nil {
			return fmt.Errorf("restore displaced snapshot %s -> %s: %w", prevDir, dst, rerr)
		}
		if serr := r.snapshotSwapSyncParent(parentDir); serr != nil {
			return fmt.Errorf("fsync parent dir %s after restoring displaced snapshot %s: %w", parentDir, dst, serr)
		}
		return nil
	} else if derr != nil {
		return fmt.Errorf("stat destination snapshot %s during swap recovery: %w", dst, derr)
	}
	if rerr := os.RemoveAll(prevDir); rerr != nil {
		return fmt.Errorf("remove superseded displaced snapshot %s: %w", prevDir, rerr)
	}
	if serr := r.snapshotSwapSyncParent(parentDir); serr != nil {
		return fmt.Errorf("fsync parent dir %s after removing superseded snapshot %s: %w", parentDir, prevDir, serr)
	}
	return nil
}

// replaceSnapshotDirDurable stages a complete copy of src into a fresh unique
// sibling staging directory inside dst's parent, fsyncs it, and swaps it into
// dst recoverably (#19838, #19839):
//   - Staging uses a fresh os.MkdirTemp wrapper (.<ver>.dbsnap.stage-*.partial)
//     so stale files from a previous failed attempt can never mix into the copy.
//   - Any copy failure cleans up the staging dir and leaves dst untouched.
//   - If dst exists, it is moved aside to dst.prev (protected from
//     removeAllPartials) before promoting stage -> dst; if promotion fails,
//     dst.prev -> dst + parent SyncDir run FIRST (with %w error wrapping)
//     before cleaning up the failed staging directory.
//   - The parent directory is fsynced before dst.prev is removed so the
//     published replacement is durable before the prior copy gives way.
func (r *Runner) replaceSnapshotDirDurable(src, dst string, copyFn func(string, string) (string, error)) error {
	dst = filepath.Clean(dst)
	parentDir := filepath.Dir(dst)
	prevDir := dst + snapshotPrevSuffix

	if err := r.recoverInterruptedSnapshotSwap(dst); err != nil {
		return err
	}

	stageParent, err := os.MkdirTemp(parentDir, filepath.Base(dst)+".stage-*"+partialSuffix)
	if err != nil {
		return fmt.Errorf("create snapshot staging dir in %s: %w", parentDir, err)
	}
	stageDir := filepath.Join(stageParent, "tree")

	if _, err := copyFn(src, stageDir); err != nil {
		if cerr := os.RemoveAll(stageParent); cerr != nil {
			r.logf("upgrade: WARN remove failed snapshot staging dir %s: %v", stageParent, cerr)
		}
		return err
	}
	if err := fsatomic.SyncDir(stageDir); err != nil {
		if cerr := os.RemoveAll(stageParent); cerr != nil {
			r.logf("upgrade: WARN remove failed snapshot staging dir %s: %v", stageParent, cerr)
		}
		return fmt.Errorf("fsync staged snapshot %s: %w", stageDir, err)
	}
	if err := fsatomic.SyncDir(stageParent); err != nil {
		if cerr := os.RemoveAll(stageParent); cerr != nil {
			r.logf("upgrade: WARN remove failed snapshot staging dir %s: %v", stageParent, cerr)
		}
		return fmt.Errorf("fsync snapshot staging wrapper %s: %w", stageParent, err)
	}

	hadOld := false
	if _, err := os.Lstat(dst); err == nil {
		if rerr := renameSnapshotDir(dst, prevDir); rerr != nil {
			if cerr := os.RemoveAll(stageParent); cerr != nil {
				r.logf("upgrade: WARN remove failed snapshot staging dir %s: %v", stageParent, cerr)
			}
			return fmt.Errorf("move previous snapshot %s aside: %w", dst, rerr)
		}
		hadOld = true
	} else if !os.IsNotExist(err) {
		if cerr := os.RemoveAll(stageParent); cerr != nil {
			r.logf("upgrade: WARN remove failed snapshot staging dir %s: %v", stageParent, cerr)
		}
		return fmt.Errorf("stat destination snapshot %s: %w", dst, err)
	}

	if err := renameSnapshotDir(stageDir, dst); err != nil {
		// Restore the displaced previous snapshot FIRST (and fsync parentDir)
		// before removing the failed staging directory so a crash during
		// cleanup cannot leave dst absent (#19838, #19839).
		var rollbackErr error
		if hadOld {
			if rerr := renameSnapshotDir(prevDir, dst); rerr != nil {
				rollbackErr = fmt.Errorf("rollback previous snapshot %s -> %s: %w", prevDir, dst, rerr)
			} else if serr := r.snapshotSwapSyncParent(parentDir); serr != nil {
				rollbackErr = fmt.Errorf("fsync parent dir %s after rollback: %w", parentDir, serr)
			}
		}
		if cerr := os.RemoveAll(stageParent); cerr != nil {
			r.logf("upgrade: WARN remove failed snapshot staging dir %s: %v", stageParent, cerr)
		}
		if rollbackErr != nil {
			return fmt.Errorf("publish staged snapshot %s: %w (%w)", dst, err, rollbackErr)
		}
		return fmt.Errorf("publish staged snapshot %s: %w", dst, err)
	}
	if err := r.snapshotSwapSyncParent(parentDir); err != nil {
		return fmt.Errorf("fsync parent dir %s after snapshot replacement: %w", parentDir, err)
	}
	if cerr := os.RemoveAll(stageParent); cerr != nil {
		r.logf("upgrade: WARN remove empty snapshot staging wrapper %s: %v", stageParent, cerr)
	}
	if hadOld {
		if rerr := os.RemoveAll(prevDir); rerr != nil {
			r.logf("upgrade: WARN remove displaced previous snapshot %s: %v", prevDir, rerr)
		} else if serr := r.snapshotSwapSyncParent(parentDir); serr != nil {
			r.logf("upgrade: WARN fsync parent dir %s after removing displaced snapshot %s: %v", parentDir, prevDir, serr)
		}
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

// writePredecessorRecoveryMetadata records recovery.json inside a .predbak-*
// directory so a later retry (even after Run exits) can restore the exact
// predecessor snapshot and stamp (#19839, #20601).
func (r *Runner) writePredecessorRecoveryMetadata(b *predecessorStampBackup, snapPath string, cause error) error {
	if b == nil || b.backupDir == "" {
		return nil
	}
	failureMsg := ""
	if cause != nil {
		failureMsg = cause.Error()
	}
	rec := predecessorBackupRecovery{
		Version:              b.version,
		TargetSnapshotPath:   snapPath,
		SourceSnapshotDir:    filepath.Join(b.backupDir, "dbsnap"),
		DemotedByReplacement: b.demotedByReplacement,
		Failure:              failureMsg,
		RetainedAtUnixNano:   r.cfg.Sys.Now().UnixNano(),
	}
	if !b.demotedByReplacement && len(b.stampData) > 0 {
		rec.StampData = append([]byte(nil), b.stampData...)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		r.logf("upgrade: WARN marshal predecessor recovery metadata for %s: %v", b.backupDir, err)
		return fmt.Errorf("marshal predecessor recovery metadata: %w", err)
	}
	data = append(data, '\n')
	metaPath := filepath.Join(b.backupDir, predecessorBackupRecoveryFile)
	if err := writePredecessorRecoveryMetaFile(metaPath, data, 0o644); err != nil {
		r.logf("upgrade: WARN persist predecessor recovery metadata %s: %v", metaPath, err)
		return fmt.Errorf("persist predecessor recovery metadata %s: %w", metaPath, err)
	}
	if serr := fsatomic.SyncDir(r.cfg.VersionsDir); serr != nil {
		r.logf("upgrade: WARN fsync versions dir after persisting predecessor recovery metadata %s: %v", metaPath, serr)
	}
	return nil
}

// markPredecessorDemoted durably records that COPY replaced the predecessor
// with different or unverifiable bytes so a retained recovery.json can NEVER
// resurrect the old committed stamp onto replacement binaries (#12177, #20601).
// Must be called BEFORE replacing the version directory; returns an error if
// the durable metadata update fails so callers fail closed.
func (r *Runner) markPredecessorDemoted(b *predecessorStampBackup) error {
	if b == nil {
		return nil
	}
	b.demotedByReplacement = true
	b.stampData = nil
	if b.backupDir == "" {
		return nil
	}
	snap := filepath.Join(r.cfg.VersionsDir, "."+b.version+".dbsnap")
	if err := r.writePredecessorRecoveryMetadata(b, snap, nil); err != nil {
		return fmt.Errorf("update predecessor recovery metadata for demoted %s: %w", b.version, err)
	}
	return nil
}

// hasUsablePredecessorRecoveryMetadata checks whether backupDir already holds
// a readable recovery.json matching b's version, target snapshot path, demotion
// state, and expected stamp bytes (#20601).
func hasUsablePredecessorRecoveryMetadata(b *predecessorStampBackup, snapPath string) bool {
	if b == nil || b.backupDir == "" {
		return false
	}
	data, err := os.ReadFile(filepath.Join(b.backupDir, predecessorBackupRecoveryFile))
	if err != nil {
		return false
	}
	var rec predecessorBackupRecovery
	if err := json.Unmarshal(data, &rec); err != nil {
		return false
	}
	if rec.Version != b.version || rec.TargetSnapshotPath != snapPath || rec.DemotedByReplacement != b.demotedByReplacement {
		return false
	}
	var wantStamp []byte
	if !b.demotedByReplacement && len(b.stampData) > 0 {
		wantStamp = b.stampData
	}
	return bytes.Equal(rec.StampData, wantStamp)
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
			if metaErr := r.writePredecessorRecoveryMetadata(b, snap, restoreErr); metaErr != nil && !hasUsablePredecessorRecoveryMetadata(b, snap) {
				// Best-effort remove any stale/mismatched recovery.json so
				// RestoreRetainedPredecessorBackup fails closed instead of
				// resurrecting stale committed metadata (#20601).
				metaPath := filepath.Join(b.backupDir, predecessorBackupRecoveryFile)
				if rmErr := os.Remove(metaPath); rmErr != nil && !os.IsNotExist(rmErr) {
					r.logf("upgrade: WARN remove stale predecessor recovery metadata %s failed: %v", metaPath, rmErr)
				} else if rmErr == nil {
					_ = fsatomic.SyncDir(b.backupDir)
				}
				b.outcome = predecessorBackupManualOnly
				r.logf("upgrade: WARN restore committed predecessor %s failed (%v) and recovery metadata unavailable (%v); manual-only recovery at %s",
					b.version, restoreErr, metaErr, b.backupDir)
				return fmt.Errorf("%w; manual-only recovery required at %s (recovery metadata unavailable: %w)", restoreErr, b.backupDir, metaErr)
			}
			b.outcome = predecessorBackupRetained
			r.logf("upgrade: WARN restore committed predecessor %s failed (%v); retaining private recovery backup at %s",
				b.version, restoreErr, b.backupDir)
		} else {
			r.logf("upgrade: WARN restore committed predecessor %s failed: %v", b.version, restoreErr)
		}
		return restoreErr
	}

	// Destination is verified durable; clear retained state (if this was a retry)
	// and remove the temporary private backup tree. Surface any cleanup error so
	// callers (including RestoreRetainedPredecessorBackup) do not mistake a
	// leftover .predbak-* dir for a fully cleaned restore (#19839).
	dir := b.backupDir
	b.outcome = predecessorBackupActive
	if cleanupErr := r.discardPredecessorBackupErr(b); cleanupErr != nil {
		return fmt.Errorf("predecessor %s restored, but cleanup of private backup %s failed: %w", b.version, dir, cleanupErr)
	}
	b.outcome = predecessorBackupRestored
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

// RestoreRetainedPredecessorBackup acquires the host-wide upgrade lock and
// retries restoration from a .predbak-* directory retained on disk after a
// previous restore failure (#19839). The private directory is removed only
// after restoration is verified durable; a cleanup failure after restore is
// returned as an error (symmetric with AbandonRetainedPredecessorBackup).
func (r *Runner) RestoreRetainedPredecessorBackup(backupDir string) error {
	h, err := acquireUpgradeLock("upgrade", "")
	if err != nil {
		return fmt.Errorf("restore retained predecessor backup: %w", err)
	}
	defer func() { _ = h.Release() }()
	return r.restoreRetainedPredecessorBackup(backupDir)
}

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

// AbandonRetainedPredecessorBackup acquires the host-wide upgrade lock and
// explicitly removes a retained .predbak-* recovery copy once an operator
// decides not to retry restoration (#19839).
func (r *Runner) AbandonRetainedPredecessorBackup(backupDir string) error {
	h, err := acquireUpgradeLock("upgrade", "")
	if err != nil {
		return fmt.Errorf("abandon retained predecessor backup: %w", err)
	}
	defer func() { _ = h.Release() }()
	return r.abandonRetainedPredecessorBackup(backupDir)
}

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

// wrapPredecessorRestoreError preserves both the primary cut error and the
// compensating restore failure via %w while naming the retained recovery path
// only when the private copy was genuinely retained for recovery (#19839, #20806).
// When restoreErr is nil, primary is returned verbatim.
func wrapPredecessorRestoreError(primary error, b *predecessorStampBackup, restoreErr error) error {
	if restoreErr == nil {
		return primary
	}
	if b != nil && b.outcome == predecessorBackupRetained && b.backupDir != "" {
		return fmt.Errorf("%w; predecessor backup restore failed (recovery copy retained at %s): %w",
			primary, b.backupDir, restoreErr)
	}
	if b != nil && b.outcome == predecessorBackupManualOnly && b.backupDir != "" {
		return fmt.Errorf("%w; predecessor backup restore failed (manual-only recovery required at %s): %w",
			primary, b.backupDir, restoreErr)
	}
	if b != nil && b.outcome == predecessorBackupRemovedSyncPending {
		return fmt.Errorf("%w; predecessor backup cleanup durability unverified after restore: %w",
			primary, restoreErr)
	}
	return fmt.Errorf("%w; predecessor backup restore failed: %w", primary, restoreErr)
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
