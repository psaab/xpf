package configstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// FactoryResetPendingBase reuses the day-0 success-stamp name as the loader
// gate while a factory reset is in progress.
const FactoryResetPendingBase = Day0ConfigAppliedBase

// FactoryResetPendingPrefix distinguishes a zeroize intent record from the
// normal day-0 success stamp stored at FactoryResetPendingBase.
const FactoryResetPendingPrefix = "#xpf-zeroize-pending v=1\n"

// FactoryResetPendingPath is the day-0 loader's fixed stamp path. A zeroize
// must gate that loader even when xpfd uses a non-default config root, and
// Store.Load checks it while the configured-root marker is being cleared.
var FactoryResetPendingPath = filepath.Join("/etc/xpf", FactoryResetPendingBase)

func hasFactoryResetPendingMarker(path string) (bool, error) {
	prefix, err := ReadBoundedPrefix(path, len(FactoryResetPendingPrefix))
	if err != nil {
		return false, err
	}
	return string(prefix) == FactoryResetPendingPrefix, nil
}

// IsFactoryResetPending reports whether configDir's day-0 stamp carries a
// zeroize-intent prefix rather than its ordinary successful-apply content.
func IsFactoryResetPending(configDir string) (bool, error) {
	pending, err := hasFactoryResetPendingMarker(filepath.Join(configDir, FactoryResetPendingBase))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return pending, err
}

// factoryResetPendingError is also an ErrConfigAbsentWithHistory for boot
// classification: both conditions must suppress day-0 import and takeover.
type factoryResetPendingError struct{}

func (factoryResetPendingError) Error() string { return "factory reset is pending" }
func (factoryResetPendingError) Is(target error) bool {
	return target == ErrConfigAbsentWithHistory
}

// ErrFactoryResetPending marks a durable interrupted factory reset.
var ErrFactoryResetPending error = factoryResetPendingError{}

// Load validates a saved rescue config for operator-driven recovery only
// before any config has been committed: on a marker-free absent active DB, or
// after first-commit recovery leaves an empty committed=0 active state. It never
// installs rescue as active and reports ErrConfigRescueFallback to the daemon.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// The configured-root intent survives removal of its config DB. Check it
	// before loading active.json or text bootstrap so an interrupted zeroize
	// cannot boot as a pristine, never-configured appliance.
	if s.filePath != "" {
		configDir := filepath.Dir(s.filePath)
		pending, err := IsFactoryResetPending(configDir)
		if err == nil && pending {
			return fmt.Errorf("%w: retry zeroize to complete the interrupted factory reset", ErrFactoryResetPending)
		} else if err != nil {
			pendingPath := filepath.Join(configDir, FactoryResetPendingBase)
			return fmt.Errorf("%w: inspect marker %s: %v", ErrFactoryResetPending, pendingPath, err)
		}
		// The loader-root copy keeps custom-root stores gated after the
		// configured-root marker is durably removed. Load may run unprivileged,
		// so only a readable intent prefix gates here; inaccessible or absent
		// loader markers are not treated as reset intent.
		if pending, err := hasFactoryResetPendingMarker(FactoryResetPendingPath); err == nil && pending {
			return fmt.Errorf("%w: retry zeroize to complete the interrupted factory reset", ErrFactoryResetPending)
		}
	}

	// A durable FIRST-rollback teardown marker survives process exit between
	// this store recovery and the daemon's later teardown phase.
	s.loadFirstCommitTeardownLocked()

	tree, committed, err := s.db.ReadActiveMeta()
	if err != nil {
		// A read/parse/decrypt/envelope failure on a PRESENT active.json is
		// the fail-closed case (#1917 increment B, D1): an unparseable or
		// too-new DB must NOT be silently overwritten by a blind bootstrap.
		// Tag it with ErrConfigDBUnreadable so the daemon can make it fatal
		// (daemon_run.go), distinct from a compile error (handled leniently
		// below) or an absent DB (handled above as start-fresh).
		return fmt.Errorf("read config: %w: %w", ErrConfigDBUnreadable, err)
	}
	if tree == nil {
		s.loadRawActiveHash = ""
		s.activeTimestamp = time.Time{}
		s.activeComment = ""
		s.activeSyncProduced = false
		s.clearLoadedConfirmPrevLocked()
		// An absent active.json is the genuine fresh-store signal ONLY when
		// no rollback/.configdb markers survive. A numbered text rollback
		// slot (the canonical history) or a .configdb recovery marker
		// (historyArtifactNames: confirm.json, first-commit-teardown.json,
		// api-auth-migration.json) proves this store previously
		// persisted configuration.
		// Treating that deleted active DB as fresh would import the stale
		// day-0 xpf.conf and the next commit would overwrite surviving history
		// (#10297). A master.key alone is deliberately NOT a marker: encrypted
		// first-boot persistence creates it before the active write, so a
		// failed first write must not brick the next genuine bootstrap.
		if s.absentActiveHasRecoveryMarkers() {
			s.everCommitted = true
			s.persistMarkerCommitted = true
			s.activeAbsent = true
			if err := s.migrateRescueAPIAuthSecrets(); err != nil {
				return err
			}
			purgeAPIAuthArchives(s.apiAuthArchiveMigrationDir)
			s.journal.ScrubLegacyPayloads() // #15143 journal arm of #10826
			// #16492: a durable promotion already superseded the staged
			// transition — retire it instead of stranding the boot.
			s.retireSupersededAPIAuthMigrationStaging()
			if !s.apiAuthMigrationStagingConsistent() {
				slog.Warn("cannot safely migrate staged api-auth rollback history without its matching active config; preserving recovery files",
					"path", s.apiAuthMigrationStagingPath(), "issue", "#10826")
				return ErrConfigAbsentWithHistory
			}
			s.loadRollbackHistory()
			if err := s.migrateRollbackAPIAuthSecrets(); err != nil {
				return err
			}
			return ErrConfigAbsentWithHistory
		}
		// No persisted marker: this is a never-booted store. A saved rescue
		// may be validated as a file-only recovery source before the daemon
		// considers day-0 import; invalid rescue remains an ordinary fresh boot.
		s.activeAbsent = false
		if err := s.migrateRescueAPIAuthSecrets(); err != nil {
			return err
		}
		purgeAPIAuthArchives(s.apiAuthArchiveMigrationDir)
		s.journal.ScrubLegacyPayloads() // #15143 journal arm of #10826
		return s.loadRescueFallbackLocked()
	}
	// #1922 step-0 marker: record whether the on-disk DB represents a
	// successfully-committed config. A legacy/older-build DB (no envelope
	// field) reads committed=true (migration rule C3), so an upgrade never
	// misclassifies an existing active config into bootstrap.
	s.everCommitted = committed
	s.activeAbsent = false
	// Seed the degraded-retry marker from the on-disk state too (Copilot
	// finding): if Load reads a never-committed DB (committed=0) and a later
	// persist failure triggers the #1799 retry loop BEFORE any commit/sync
	// resets the marker, the retry must re-write committed=0 — not the
	// New() default of true, which would silently heal the never-committed
	// marker into an operator-committed-empty DB and re-enable takeover.
	s.persistMarkerCommitted = committed

	// Rolling-upgrade tolerance (#1373 / #1525): a node may boot
	// with `system dataplane-type ebpf` or `... dpdk` persisted
	// from before the retirement-strict validator landed. Without
	// this rewrite, compileTree below returns
	// ErrEBPFDataplaneRetired / ErrDPDKDataplaneRetired, the daemon
	// gets nil active config, and bootstraps blind. Rewriting the
	// leaf to absent (defaults to userspace) lets the daemon come
	// up so the operator can fix the config from CLI.
	// #14168: capture the RAW on-disk hash BEFORE the tolerant-load repairs
	// below normalize the tree. Pending-confirm records armed by an older
	// build bind this raw generation; recovery must evaluate them against
	// it (and against the effective hash) rather than the normalized tree
	// alone, or a guarded generation that needed a rewrite is misread as
	// superseded.
	activeHashOnDisk := guardedConfigHash(tree)
	rawActiveHashOnDisk := activeHashOnDisk
	rawActiveDigestOnDisk := activeTreeDigest(tree)
	s.discardSupersededFirstCommitTeardownLocked(activeHashOnDisk)

	rewriteRetiredDataplaneType(tree, LoadCaller)

	// #1798 migration: a persisted free-text value carrying control
	// characters (e.g. a "lan\nDHCP=ipv4" description committed before
	// the strict commit-time gate landed) must neither fail boot now
	// nor make the operator's next unrelated commit fail mysteriously.
	// Scrub the tree in place with a warning — this tree becomes the
	// active config (and the candidate clones from it), so the next
	// strict commit sees only clean values.
	for _, p := range config.SanitizeTreeControlChars(tree) {
		slog.Warn("sanitized control characters in persisted config value",
			"path", p, "issue", "#1798")
	}
	// #19479: canonicalize persisted annotations from pre-fix active.json
	// builds identically to the hierarchical lexer so active.Format() is
	// idempotent across HA sync and rollback slots. Runs after capturing
	// rawActiveHashOnDisk and rawActiveDigestOnDisk so pre-fix confirm.json,
	// rollback-meta, and unshared.json bindings remain valid (#14168, #16064,
	// #9530).
	config.NormalizeTreeAnnotations(tree)
	if guardedConfigHash(tree) != rawActiveHashOnDisk {
		s.loadRawActiveHash = rawActiveHashOnDisk
	} else {
		s.loadRawActiveHash = ""
	}
	// #10826: read generation-bound history before changing active.json. The
	// staged transition below preserves this snapshot through every durable
	// boundary, including a restart after active replacement but before the
	// rollback manifest is rebound.
	s.active = tree
	s.loadRollbackHistory()
	// #16492: a durable promotion between the deferred boot and this one
	// (plain commit, commit-confirmed, SyncApply, rollback) supersedes the
	// staged transition: its sidecar now binds the new disk generation
	// exactly, so retire the staging record instead of bricking this boot.
	// A promotion that could not retire it in-process (crash, failed
	// delete) is healed here, before the consistency gate below.
	s.retireSupersededAPIAuthMigrationStaging()
	if !s.apiAuthMigrationStagingConsistent() {
		return fmt.Errorf("staged api-auth migration in %s does not match active rollback generation: %w",
			s.apiAuthMigrationStagingPath(), ErrConfigDBUnreadable)
	}

	rollbackChanged, err := s.hashRollbackAPIAuthSecrets()
	if err != nil {
		return err
	}
	migrationDeferred, err := s.migrateActiveAPIAuthSecrets(tree, committed, rollbackChanged, activeHashOnDisk)
	if err != nil {
		return err
	}
	if _, staged := s.readAPIAuthMigrationStaging(); rollbackChanged || staged {
		// The rollback sidecar must bind the bytes actually on disk, not a tree
		// that boot compatibility rewrites may have normalized in memory.
		activeForLoad := s.active
		diskActive, err := s.db.ReadActive()
		if err != nil || diskActive == nil {
			return fmt.Errorf("read active config while saving migrated rollback history: %w: %v",
				ErrConfigDBUnreadable, err)
		}
		s.active = diskActive
		s.saveRollbackFiles()
		s.active = activeForLoad
		if s.rollbackPersistDegraded {
			return fmt.Errorf("persist hashed rollback api-auth credentials: %w", ErrConfigDBUnreadable)
		}
	}
	// #15273: while the active rewrite is deferred, keep the staging record
	// and the pre-migration sidecar binding intact for the next boot; do not
	// converge/delete staging or rebind the manifest to the in-memory hash.
	if !migrationDeferred {
		if err := s.convergeAPIAuthMigrationStaging(); err != nil {
			return fmt.Errorf("complete api-auth rollback migration: %w: %v", ErrConfigDBUnreadable, err)
		}
	}
	if err := s.migrateRescueAPIAuthSecrets(); err != nil {
		return err
	}
	purgeAPIAuthArchives(s.apiAuthArchiveMigrationDir)
	s.journal.ScrubLegacyPayloads() // #15143 journal arm of #10826
	// Tolerant compile: an already-persisted config must boot through
	// (see compileTreeLenient for the validator downgrades).
	compiled, err := s.compileTreeLenient(tree)
	if err != nil {
		// #1960 fail-closed: the bytes read+parsed fine (this is NOT
		// ErrConfigDBUnreadable) but a PRESENT, previously-committed config
		// no longer compiles. s.everCommitted was already set true above, so
		// the daemon could otherwise see ActiveConfig()==nil + everCommitted
		// and resolve to NORMAL boot — positional claim-all interface naming.
		// Tag the error with ErrConfigCompile so the daemon can detect this
		// edge with errors.Is and refuse takeover (enter the #1922
		// bootstrap/lifeline safe state) instead.
		//
		// s.compiled stays nil on this path — ActiveConfig() returns
		// s.compiled — unless the #9884 expired recovery below heals it to
		// a compilable rollback target. Either way the bootstrap authority
		// is the ErrConfigCompile CLASSIFICATION of the returned error
		// (classifyLoadError → loadCompileFailed), not the nilness of the
		// pointer: the healed arm returns the same tag, so takeover stays
		// refused until an authorized recovery transition.
		// BUT retain the parsed-but-broken tree as s.active and load rollback
		// history, so the recovery the daemon advertises ("fix the config from
		// the CLI/gRPC and commit, or roll back") actually works (Codex #1991
		// r1): EnterConfigure clones s.active into the candidate, so `configure`
		// + `show | compare` surface the broken stanza for the operator to fix,
		// and Rollback(n) / `show | compare rollback n` reach the on-disk
		// history. Without this, s.active stayed the empty New() tree and the
		// history was never loaded — the operator saw an empty config and no
		// rollbacks, with no in-band way to recover. s.active is always non-nil
		// (New seeds an empty tree), so the (active non-nil, compiled nil) shape
		// here is the same one a fresh boot already has — no new invariant.
		// History and managed credentials were migrated before compilation.
		// #9884: a compile-failed Load must still resolve a pending
		// commit-confirmed window — an expired record rolls back to the prev
		// tree (persisted, record cleared), a live one re-arms its timer —
		// instead of stranding the record on disk with no in-memory timer.
		// The original compile error is always returned (joined with any
		// recovery error) so the #1960/#1922 fail-closed boot class is
		// preserved even when the rollback healed the store.
		origErr := fmt.Errorf("compile config: %w: %w", ErrConfigCompile, err)
		if recErr := s.recoverPendingConfirmLocked(rawActiveHashOnDisk); recErr != nil {
			return errors.Join(origErr, recErr)
		}
		return origErr
	}

	s.active = tree
	s.compiled = compiled
	s.publishActiveLocked() // #9905: publish the new active snapshot
	// #6538: the recovery can leave the store with a nil compiled config (its
	// rollback target failed even the lenient compile). Load MUST NOT report
	// success in that state — see recoverPendingConfirmLocked.
	s.loadUnsharedMarkLocked(rawActiveDigestOnDisk) // #9530
	if err := s.recoverPendingConfirmLocked(rawActiveHashOnDisk); err != nil {
		return err
	}
	// A first-commit timeout can leave a committed=0 empty active DB. A valid
	// rescue takes precedence over day-0 import in that never-committed state,
	// just as it does when active.json is absent. Recovery markers have already
	// been resolved above; an active committed config never reaches this branch.
	if !s.everCommitted && (s.active == nil || len(s.active.Children) == 0) {
		return s.loadRescueFallbackLocked()
	}
	return nil

}

// loadRescueFallbackLocked validates a saved rescue config for operator-driven
// recovery. It never installs the rescue tree as active or marks it committed:
// `load rescue` is the explicit candidate-only promotion path. For a
// committed=0 empty active DB, callers invoke this after confirm recovery and
// before day-0 import, so the valid rescue has explicit precedence.
func (s *Store) loadRescueFallbackLocked() error {
	path := s.rescuePath()
	data, err := ReadBoundedFile(path, MaxConfigSize)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("ignoring unreadable saved rescue config during never-committed boot", "issue", "#11802")
		}
		return nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		slog.Warn("ignoring empty saved rescue config in never-committed state", "issue", "#11802")
		return nil
	}
	tree, parseErr := parseRescueContent(string(data))
	if parseErr != nil || tree == nil || len(tree.Children) == 0 {
		slog.Warn("ignoring invalid saved rescue config in never-committed state", "issue", "#11802")
		return nil
	}
	if _, err := s.compileTreeLenient(tree); err != nil {
		slog.Warn("ignoring uncompilable saved rescue config in never-committed state", "issue", "#11802")
		return nil
	}

	// Selection is not promotion. Keep the durable/in-memory provenance as
	// never-committed and leave the rescue bytes reachable only by `load rescue`.
	s.active = &config.ConfigTree{}
	s.activeTimestamp = time.Time{}
	s.activeComment = ""
	s.activeSyncProduced = false
	s.clearLoadedConfirmPrevLocked()
	s.loadRawActiveHash = ""
	s.everCommitted = false
	s.persistMarkerCommitted = false
	s.compiled = nil
	s.publishActiveLocked()
	s.loadUnsharedMarkLocked("")
	return ErrConfigRescueFallback
}

// confirmFileExists reports whether a confirm.json file is present in the
// store's .configdb dir. A stat error other than not-exist also reads as
// present so the migration path fails closed (defers the active rewrite)
// rather than assuming no record is at risk (#15273).
func (s *Store) confirmFileExists() bool {
	if _, err := os.Stat(s.db.confirmPath()); err == nil {
		return true
	} else if !os.IsNotExist(err) {
		return true
	}
	return false
}

// apiAuthMigrationConfirmAlias returns the staging file's old->new hash
// pair (old, new, ok). ok is false when no staging record is present.
func (s *Store) apiAuthMigrationConfirmAlias() (string, string, bool) {
	f, ok := s.readAPIAuthMigrationStaging()
	if !ok {
		return "", "", false
	}
	return f.OldHash, f.NewHash, true
}

// migrateActiveAPIAuthSecrets hashes active credentials while preserving a
// pending confirm record and staging the exact rollback outputs before any
// active-generation change. The staging record makes each durable boundary
// restartable without relaxing the ordinary generation checks.
//
// #15273: when ReadConfirm fails AND a confirm.json file is present, the
// active-tree rewrite on disk is DEFERRED to a later boot (see the
// confirmReadFailed arm below).
func (s *Store) migrateActiveAPIAuthSecrets(tree *config.ConfigTree, committed, rollbackChanged bool, activeHashOnDisk string) (bool, error) {
	hashed := tree.Clone()
	activeChanged, err := config.HashAPIAuthSecrets(hashed)
	if err != nil {
		return false, fmt.Errorf("hash persisted api-auth credentials: %w: %v", ErrConfigDBUnreadable, err)
	}

	confirmReadFailed := false
	rec, err := s.db.ReadConfirm()
	if err != nil {
		// #8566: retain the unreadable record and let the tail of Load
		// report degraded recovery; do not make legacy credentials fatal.
		rec = nil
		confirmReadFailed = s.confirmFileExists()
	}
	prevChanged := false
	if rec != nil && rec.PrevTree != nil {
		prevChanged, err = config.HashAPIAuthSecrets(rec.PrevTree)
		if err != nil {
			return false, fmt.Errorf("hash confirm rollback api-auth credentials: %w: %v", ErrConfigDBUnreadable, err)
		}
	}

	oldHash := activeHashOnDisk
	newHash := guardedConfigHash(hashed)
	liveRecord := activeChanged && rec != nil && !rec.Resolved &&
		(rec.GuardedHash == "" || rec.GuardedHash == oldHash || rec.PreviousHash == oldHash)
	if liveRecord {
		deadline := rec.Deadline
		if rec.PreviousHash == oldHash && !rec.PreviousDeadline.IsZero() {
			deadline = rec.PreviousDeadline
			rec.Deadline = deadline
		}
		rec.GuardedHash = newHash
		rec.PreviousHash = oldHash
		rec.PreviousDeadline = deadline
	}
	if rec != nil && (prevChanged || liveRecord) {
		if err := s.writeConfirmState(rec); err != nil {
			return false, fmt.Errorf("persist confirm record for api-auth migration: %w: %v", ErrConfigDBUnreadable, err)
		}
	}

	staging, stagingExists := s.readAPIAuthMigrationStaging()
	if activeChanged || rollbackChanged || stagingExists {
		stageOldHash := activeHashOnDisk
		stageOldIdentity, _ := rollbackSlotIdentityForPath(s.rollbackActivePath())
		stageNewHash := activeHashOnDisk
		if activeChanged {
			stageNewHash = newHash
		}
		originalGeneration, _, _, originalEntries := s.readRollbackMetadataSnapshot()
		if !stagingExists && originalGeneration == 0 {
			originalEntries = s.snapshotLegacyRollbackMigrationMetadata(originalEntries)
		}
		if stagingExists {
			stageOldHash = staging.OldHash
			stageOldIdentity = rollbackSlotIdentity{
				Device: staging.OldDevice, Inode: staging.OldInode, ModTime: staging.OldModTime,
			}
			originalGeneration = staging.OriginalGeneration
			originalEntries = staging.OriginalSlotMetadata
			if !activeChanged {
				stageNewHash = staging.NewHash
			}
		}
		slotHashes, slotTombstones := s.rollbackMigrationSlotHashes()
		if err := s.writeAPIAuthMigrationStaging(
			stageOldHash, stageOldIdentity, stageNewHash,
			originalGeneration, originalEntries, slotHashes, slotTombstones); err != nil {
			return false, fmt.Errorf("stage api-auth credential migration: %w: %v", ErrConfigDBUnreadable, err)
		}
	}

	if !activeChanged {
		return false, nil
	}
	if confirmReadFailed {
		// #15273: defer ONLY the durable active rewrite (and the
		// PreviousHash finalize that pairs with it). Keep the hashed
		// tree in memory so this boot's compiled config carries
		// verifiers, but leave active.json at the pre-migration
		// generation so the retained unreadable confirm record still
		// binds it on the next boot, where it can be read, rebound
		// (GuardedHash=hashed, PreviousHash=old), finalized, and only
		// then stale-checked. The staging record above already carries
		// OldHash->NewHash, so recovery also accepts that exact alias.
		tree.Children = hashed.Children
		slog.Warn("deferring durable api-auth active rewrite because the pending "+
			"commit-confirmed record is unreadable; active.json keeps its "+
			"pre-migration generation so the retained record is not stale-dropped "+
			"on the next boot", "issue", "#15273")
		return true, nil
	}
	tree.Children = hashed.Children
	if err := s.writeActiveMarker(tree, committed); err != nil {
		return false, fmt.Errorf("persist hashed api-auth credentials: %w: %v", ErrConfigDBUnreadable, err)
	}
	s.loadRawActiveHash = ""
	if liveRecord {
		rec.PreviousHash = ""
		rec.PreviousDeadline = time.Time{}
		if err := s.writeConfirmState(rec); err != nil {
			return false, fmt.Errorf("finalize confirm record for api-auth migration: %w: %v", ErrConfigDBUnreadable, err)
		}
	}
	return false, nil
}

func (s *Store) rollbackMigrationSlotHashes() ([]string, []bool) {
	entries := s.history.List()
	hashes := make([]string, len(entries))
	tombstones := make([]bool, len(entries))
	for i, entry := range entries {
		text := rollbackTombstoneMarker
		tombstones[i] = entry == nil || entry.Config == nil
		if entry != nil && entry.Config != nil {
			text = entry.Config.Format()
		}
		hashes[i] = rollbackSlotHash([]byte(text))
	}
	return hashes, tombstones
}

// snapshotLegacyRollbackMigrationMetadata records the exact pre-migration slot
// bytes and their loaded timestamp/comment for legacy histories without a
// generation manifest. This lets a restart recognize untouched slots and
// retain their original presentation metadata if only some slots were rewritten.
func (s *Store) snapshotLegacyRollbackMigrationMetadata(existing []rollbackSlotMetadataEntry) []rollbackSlotMetadataEntry {
	history := s.history.List()
	snapshot := make([]rollbackSlotMetadataEntry, len(history))
	copy(snapshot, existing)
	for i, entry := range history {
		data, err := ReadBoundedFile(s.rollbackPath(i+1), MaxConfigSize)
		identity, identityOK := rollbackSlotIdentityForPath(s.rollbackPath(i + 1))
		if err != nil || !identityOK {
			continue
		}
		timestamp := identity.ModTime
		comment := ""
		syncProduced := false
		if entry != nil {
			if !entry.Timestamp.IsZero() {
				timestamp = entry.Timestamp
			}
			comment = entry.Comment
			syncProduced = entry.SyncProduced
		}
		snapshot[i] = rollbackSlotMetadataEntry{
			Hash:         rollbackSlotHash(data),
			Generation:   0,
			Timestamp:    timestamp,
			Comment:      comment,
			SyncProduced: syncProduced,
			Device:       identity.Device,
			Inode:        identity.Inode,
			ModTime:      identity.ModTime,
		}
	}
	return snapshot
}

func (s *Store) hashRollbackAPIAuthSecrets() (bool, error) {
	changed := false
	for _, entry := range s.history.List() {
		if entry == nil || entry.Config == nil {
			continue
		}
		entryChanged, err := config.HashAPIAuthSecrets(entry.Config)
		if err != nil {
			return false, fmt.Errorf("hash rollback api-auth credentials: %w: %v", ErrConfigDBUnreadable, err)
		}
		changed = changed || entryChanged
	}
	return changed, nil
}

// migrateRollbackAPIAuthSecrets upgrades legacy rollback text before it can be
// exposed through rollback operations or left in a database dump.
func (s *Store) migrateRollbackAPIAuthSecrets() error {
	changed, err := s.hashRollbackAPIAuthSecrets()
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	s.saveRollbackFiles()
	if s.rollbackPersistDegraded {
		return fmt.Errorf("persist hashed rollback api-auth credentials: %w", ErrConfigDBUnreadable)
	}
	return nil
}

// migrateRescueAPIAuthSecrets upgrades parseable local rescue configurations.
// Unreadable, empty, or non-config files are intentionally left byte-for-byte
// untouched; migration never turns an unknown file into an empty config.
func (s *Store) migrateRescueAPIAuthSecrets() error {
	path := s.rescuePath()
	data, err := ReadBoundedFile(path, MaxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		slog.Warn("leaving unreadable rescue configuration unchanged during api-auth migration",
			"path", path, "err", err, "issue", "#10825")
		return nil
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	tree, parseErr := parseRescueContent(string(data))
	if parseErr != nil || tree == nil || len(tree.Children) == 0 {
		slog.Warn("leaving malformed rescue configuration unchanged during api-auth migration",
			"path", path, "issue", "#10825")
		return nil
	}
	if config.HasMalformedAPIAuthSecretTag(tree) {
		slog.Warn("leaving rescue configuration unchanged because it contains malformed reserved api-auth tags; repair or rotate credentials before restoring it",
			"path", path, "issue", "#10825")
		return nil
	}
	changed, err := config.HashAPIAuthSecrets(tree)
	if err != nil {
		slog.Warn("leaving rescue configuration unchanged because api-auth credentials could not be safely migrated; rotate credentials before restoring it",
			"path", path, "err", err, "issue", "#10825")
		return nil
	}
	if !changed {
		return nil
	}
	text := tree.Format()
	if err := checkPersistSize(path, len(text)); err != nil {
		slog.Warn("could not persist migrated rescue configuration; rescue bytes remain unchanged, rotate credentials before restoring it, and retry on a later Load",
			"path", path, "err", err, "issue", "#10825")
		return nil
	}
	if err := fsatomic.WriteFileDurable(path, []byte(text), 0600); err != nil {
		slog.Warn("could not persist migrated rescue configuration; rescue bytes may still contain legacy api-auth credentials, rotate them before restoring and retry on a later Load",
			"path", path, "err", err, "issue", "#10825")
		return nil
	}
	return nil
}

// purgeAPIAuthArchives removes only regular, recognized xpf snapshots from the
// explicitly opted-in xpf-owned local archive root when api-auth material is
// cleartext or malformed. Unreadable destinations are warned and retried on a
// later Load; custom destinations are never inferred from store archive config.
func purgeAPIAuthArchives(dir string) {
	if dir == "" {
		return
	}
	if symlink, ok := SymlinkTarget(dir); ok {
		slog.Warn("cannot safely inspect xpf api-auth archive directory symlink; rotate any api-auth credentials archived there",
			"path", symlink.Path, "target", symlink.Target, "issue", "#10825")
		return
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("cannot inspect xpf api-auth archive directory; cleanup will retry on a later Load, rotate credentials if archived copies remain",
				"path", dir, "err", err, "issue", "#10825")
		}
		return
	}
	if !info.IsDir() {
		slog.Warn("xpf api-auth archive cleanup path is not a directory; rotate credentials if archived copies remain",
			"path", dir, "issue", "#10825")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		slog.Warn("cannot read xpf api-auth archive directory; cleanup will retry on a later Load, rotate credentials if archived copies remain",
			"path", dir, "err", err, "issue", "#10825")
		return
	}

	removed := false
	for _, entry := range entries {
		if !isXPFConfigArchiveSnapshot(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		fileInfo, err := os.Lstat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				slog.Warn("cannot inspect xpf api-auth archive snapshot; cleanup will retry on a later Load, rotate credentials if archived copies remain",
					"path", path, "err", err, "issue", "#10825")
			}
			continue
		}
		if !fileInfo.Mode().IsRegular() {
			slog.Warn("preserving non-regular xpf archive entry; rotate credentials if its target contains api-auth material",
				"path", path, "issue", "#10825")
			continue
		}
		// #16487: pre-#4056 archives were written 0644. A recognized
		// snapshot that survives the purge (already-hashed or malformed)
		// still carries the full config text, so tighten it to 0600
		// tighten-only, mirroring the journal repair. The chmod runs
		// before the api-auth classification so a malformed snapshot is
		// tightened too; failure is warned and retried on a later Load.
		if fileInfo.Mode().Perm()&^0o600 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				slog.Warn("cannot tighten xpf archive snapshot permissions; cleanup will retry on a later Load",
					"path", path, "err", err, "issue", "#16487")
			}
		}
		data, err := ReadBoundedFile(path, MaxConfigSize)
		if err != nil {
			if !os.IsNotExist(err) {
				slog.Warn("cannot inspect bounded xpf api-auth archive snapshot; cleanup will retry on a later Load, rotate credentials if archived copies remain",
					"path", path, "err", err, "issue", "#10825")
			}
			continue
		}
		tree, parseErrs := config.NewParser(string(data)).Parse()
		if len(parseErrs) != 0 || tree == nil || len(tree.Children) == 0 {
			slog.Warn("preserving malformed or non-config xpf archive snapshot; rotate credentials manually if it contains api-auth material",
				"path", path, "issue", "#10825")
			continue
		}
		changed, hashErr := config.HashAPIAuthSecrets(tree)
		if hashErr == nil && !changed && !config.HasMalformedAPIAuthSecretTag(tree) {
			continue
		}
		if err := os.Remove(path); err != nil {
			if !os.IsNotExist(err) {
				slog.Warn("failed to remove xpf archive with legacy or malformed api-auth credentials; cleanup will retry on a later Load, rotate affected credentials because archived copies may remain",
					"path", path, "err", err, "issue", "#10825")
			}
			continue
		}
		removed = true
		slog.Warn("removed xpf archive containing legacy or malformed api-auth credentials; rotate affected credentials because archived copies may already exist",
			"path", path, "issue", "#10825")
	}
	if removed {
		if err := rbSyncDir(dir); err != nil {
			slog.Warn("xpf api-auth archive purge directory sync failed; cleanup will retry on a later Load, rotate affected credentials if archived copies remain",
				"path", dir, "err", err, "issue", "#10825")
		}
	}
}

// isXPFConfigArchiveSnapshot recognizes the current sequenced filename,
// the legacy pre-sequence nanosecond timestamp filename, and the
// seconds-only timestamp filename written by 2026-02-14..06-28 builds
// (#16487); foreign config-*.conf names are left untouched.
func isXPFConfigArchiveSnapshot(name string) bool {
	if !strings.HasPrefix(name, "config-") || !strings.HasSuffix(name, ".conf") {
		return false
	}
	core := strings.TrimSuffix(name, ".conf")
	stampAndSequence := core[len("config-"):]
	// Seconds-only legacy (#16487): config-YYYYMMDD-HHMMSS.conf, no dot.
	// time.Parse is exact here: the layout has no fractional field, so
	// any trailing ".N" suffix fails the parse instead of matching.
	if !strings.ContainsRune(stampAndSequence, '.') {
		_, err := time.Parse("20060102-150405", stampAndSequence)
		return err == nil
	}
	// Legacy pre-sequence nanosecond stamp. The length guard matters:
	// time.Parse accepts a variable-length fraction for a trailing
	// fractional layout, so config-<stamp>.1.conf would otherwise be
	// mis-recognized; a real nanosecond stamp is exactly 9 digits.
	if len(stampAndSequence) == len("20060102-150405.000000000") {
		_, err := time.Parse("20060102-150405.000000000", stampAndSequence)
		return err == nil
	}
	// Current sequenced: config-<stamp>.<20-digit seq>.conf.
	sequenceDot := strings.LastIndexByte(stampAndSequence, '.')
	if sequenceDot < 0 || len(stampAndSequence[sequenceDot+1:]) != 20 {
		return false
	}
	if len(stampAndSequence[:sequenceDot]) != len("20060102-150405.000000000") {
		return false
	}
	if _, err := time.Parse("20060102-150405.000000000", stampAndSequence[:sequenceDot]); err != nil {
		return false
	}
	for _, digit := range stampAndSequence[sequenceDot+1:] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(stampAndSequence[sequenceDot+1:], 10, 64)
	return err == nil
}

// absentActiveHasRecoveryMarkers reports whether an absent active.json is
// distinguishable from a never-created DB. It deliberately checks both the
// canonical numbered text rollback slots and the .configdb recovery artifacts:
// older/current deployments can leave either set behind after active.json is
// deleted. An error while checking a marker is treated as present so a
// permission/namespace failure cannot be laundered into a blind bootstrap.
func (s *Store) absentActiveHasRecoveryMarkers() bool {
	if hasSlot, _ := hasNumberedRollbackSlotsReadOnly(filepath.Dir(s.filePath), filepath.Base(s.filePath), s.history.MaxSize()); hasSlot {
		return true
	}
	entries, err := os.ReadDir(s.db.dir)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if isHistoryArtifactName(entry.Name()) {
			return true
		}
	}
	return false
}

// TransitOwnershipRecordPath is the #14620 durable ownership record the
// daemon writes when the transit gate first latches. A package var so tests
// repoint the read-only probe; production keeps the /var/lib/xpf default.
var TransitOwnershipRecordPath = "/var/lib/xpf/transit-gate-owned"

// TransitGateOwnedOnDisk reports, READ-ONLY, whether durable on-disk state
// proves xpf owns this host's transit forwarding posture (#15147): the
// #14620 ownership record, a committed (or history-bearing) config DB, or
// FIRST-rollback teardown debt. It never creates, chmods, or sweeps the
// .configdb directory (unlike New/NewDB), so the pre-networkd boot barrier
// can consult it on a foreign, never-committed host without mutating host
// state. Absent state reads unowned; a present-but-unreadable marker or an
// unreadable committed bit reads owned (fail-closed), mirroring Load's
// absent-with-history handling. configFile is the daemon's -config path
// (/etc/xpf/xpf.conf in production); its directory holds .configdb. An
// empty path reads unowned.
func TransitGateOwnedOnDisk(configFile string) bool {
	if configFile == "" {
		return false
	}
	dir := filepath.Dir(configFile)
	if ownedOnDisk(TransitOwnershipRecordPath) {
		return true
	}
	dbDir := dbDirFor(configFile)
	if entries, err := os.ReadDir(dbDir); err == nil {
		for _, entry := range entries {
			if isHistoryArtifactName(entry.Name()) {
				return true
			}
		}
	} else if !os.IsNotExist(err) {
		return true
	}
	if hasSlot, _ := hasNumberedRollbackSlotsReadOnly(dir, filepath.Base(configFile), defaultRollbackHistoryMax); hasSlot {
		return true
	}
	present, committed, err := readActiveCommittedMarker(dbDir)
	if err != nil {
		return true
	}
	return present && committed
}

// ownedOnDisk reports whether path exists; a stat error other than
// not-exist also reads owned so an unobservable marker fails closed.
func ownedOnDisk(path string) bool {
	if _, err := os.Stat(path); err == nil {
		return true
	} else if !os.IsNotExist(err) {
		return true
	}
	return false
}

// readActiveCommittedMarker inspects .configdb/active.json's envelope
// committed bit WITHOUT decrypting or parsing the config body, creating
// directories, or touching the key. Absent reads (false, false, nil); a
// present non-enveloped (legacy) DB reads committed per migration rule C3.
func readActiveCommittedMarker(dbDir string) (present, committed bool, err error) {
	data, err := ReadBoundedFile(ActiveDBPath(dbDir), MaxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, err
	}
	if !hasEnvelope(data) {
		return true, true, nil
	}
	_, hdr, err := stripEnvelope(data)
	if err != nil {
		return false, false, err
	}
	return true, hdr.Committed, nil
}

// SetConfirmRecoveryClockSkewCheck installs the daemon's pre-recovery clock
// alarm check. Set it before Load. The callback runs under the Store lock with
// the just-loaded compiled config, and must not call back into Store.
func (s *Store) SetConfirmRecoveryClockSkewCheck(check func(*config.Config) bool) {
	if s == nil {
		return
	}
	s.db.confirmRecoveryClockSkewCheck = check
}

// recoveredConfirmDelay bounds the boot timer by the duration recorded at arm
// time. Records predating ArmedAt still receive the maximum duration accepted
// by CommitConfirmed rather than an unbounded wall-clock-derived delay.
func recoveredConfirmDelay(deadline, now, armedAt time.Time) time.Duration {
	remaining := deadline.Sub(now)
	if remaining <= 0 {
		return 0
	}

	maxDelay := time.Duration(MaxCommitConfirmedMinutes) * time.Minute
	if !armedAt.IsZero() {
		originalWindow := deadline.Sub(armedAt)
		if originalWindow > 0 && originalWindow < maxDelay {
			maxDelay = originalWindow
		}
	}
	if remaining > maxDelay {
		return maxDelay
	}
	return remaining
}

// normalizePendingConfirmTree applies the same tolerant-load repairs
// Store.Load applies to the active tree (retired dataplane-type rewrite,
// #1798 control-character scrub, #19479 annotation whitespace normalization)
// to a pending-confirm rollback target. It returns true when it changed the
// tree. A first-commit empty target is untouched in practice: none of the
// repairs fires on an empty tree.
func normalizePendingConfirmTree(tree *config.ConfigTree) bool {
	if tree == nil {
		return false
	}
	changed := rewriteRetiredDataplaneType(tree, LoadCaller) > 0
	for _, p := range config.SanitizeTreeControlChars(tree) {
		slog.Warn("sanitized control characters in pending commit-confirmed rollback target",
			"path", p, "issue", "#14168")
		changed = true
	}
	if config.NormalizeTreeAnnotations(tree) {
		changed = true
	}
	return changed
}

// recoverPendingConfirmLocked restores a commit-confirmed window that was
// still pending when the daemon last stopped (#4577). The in-memory
// time.AfterFunc rollback timer does not survive a process restart, so without
// this an UNCONFIRMED config that the operator armed with `commit confirmed`
// (relying on it to auto-revert) becomes PERMANENT after a crash/reboot inside
// the window — the safety hatch is silently lost and a management-stranding
// config can lock the operator out. Junos persists the pending confirm across
// a reboot and rolls back if it is not confirmed; this gives xpf the same
// property.
//
// Runs at the tail of Load once active.json is read — on the success path
// and on the compile-failed path (#9884) — under s.mu. Recovery rolls back
// when the deadline has passed, the daemon's clock-skew alarm is active, or
// the current wall clock precedes a persisted non-zero ArmedAt. Otherwise it
// re-arms for the lesser of the deadline's remaining duration and the
// original duration recorded at arm time (or the maximum accepted window
// for legacy records without ArmedAt).
//
// #6538: it returns an error so Load can FAIL CLOSED when the recovery leaves
// no compiled config. The rollback target here is a previously-committed
// config; since #14168 it is normalized with the same repairs Load applies
// to the tree it reads from active.json (normalizePendingConfirmTree:
// rewriteRetiredDataplaneType, SanitizeTreeControlChars), but a target that
// is genuinely uncompilable even after those repairs — e.g. an
// `apply-groups` reference to a group no longer defined — still fails even
// the LENIENT compile. Warning and continuing assigned the
// nil into s.compiled while marking everCommitted, which the daemon resolves
// to a NORMAL boot with NO policy: positional claim-all interface naming on a
// box with no compiled configuration. The returned error is tagged
// ErrConfigCompile so classifyLoadError routes it to the same #1922
// bootstrap/lifeline safe state the #1960 main-path compile failure gets. The
// rollback itself still runs to completion first — reverting the unconfirmed
// config is the safety property, and the operator needs the reverted tree
// reachable to fix it from the CLI.
func (s *Store) recoverPendingConfirmLocked(rawActiveHash string) error {
	defer s.clearLoadedConfirmPrevLocked()
	rec, err := s.db.ReadConfirm()
	if err != nil {
		// #8566: this used to be a bare WARN + `return nil`, so `Load` reported
		// success and the box came up with the rollback window silently gone —
		// no timer, no debt, and `ConfigPersistDegraded()` false, so /health
		// returned 200. Every OTHER way the store ends a boot unsafe raises
		// degraded health; this one did not, so nothing alerted on it.
		//
		// `Load` still succeeds: refusing to boot on an unreadable TRANSIENT
		// recovery file would turn a corrupt 200-byte file into an outage,
		// which is the #1960 no-brick posture. The state is made VISIBLE
		// instead, and the record is left in place — a decrypt failure can be a
		// transient master-key problem and the window may be readable on a
		// later boot.
		//
		// Deliberately NOT added here: a bounded in-`Load` retry split by error
		// class. That is a startup-latency and taxonomy change with its own
		// design (the #7675 seed's TRANSIENT/PERMANENT split) and belongs in its
		// own review, not folded into making the state legible.
		slog.Error("failed to read persisted commit-confirmed state; the pending auto-rollback "+
			"window is LOST for this process and the unconfirmed config now stands with no "+
			"timer — configuration persistence is degraded until a commit or confirm clears it",
			"err", err, "issue", "#8566")
		s.confirmRecoveryReadFailed = true
		s.journalLog(&JournalEntry{
			Action:    "confirm_recovery_read_error",
			Detail:    fmt.Sprintf("pending commit-confirmed record unreadable on boot; auto-rollback window lost: %v", err),
			Principal: "system:configstore",
		})
		return nil
	}
	if rec == nil {
		return nil
	}
	// #14172: guarded-tree second opinion on unexpected plaintext.
	// ReadConfirm warned when the rollback target (PrevTree) declares a
	// master-password; the GUARDED tree never reaches the record (only its
	// hash does), so recovery judges the same plaintext body against the
	// active tree it just loaded. A legacy plaintext record whose guarded
	// (active) config declares a master-password — the pre-#14172 shape
	// when a master-password was ADDED by the guarded commit over a
	// plaintext rollback target — warns here even though PrevTree is
	// plaintext. The record stays READABLE and recoverable: rejecting it
	// would strand the window across upgrade, and the GuardedHash /
	// PreviousHash / Resolved / deadline checks below contain a tampered
	// record (a record that no longer binds the active config is
	// stale-dropped, never rolled back). Encrypted records never reach
	// this warn: ReadConfirm decrypted them and PrevTree's declaration
	// already matched the envelope. The warn is suppressed when PrevTree
	// already declared, so one plaintext record warns once per boot.
	if masterPasswordPRF(rec.PrevTree) == "" && masterPasswordPRF(s.active) != "" {
		slog.Warn("pending commit-confirmed record was read as UNENCRYPTED plaintext "+
			"but the active config it guards declares a master-password (expected an "+
			"AES-GCM envelope) — the record may have been written before the guarded-tree "+
			"cover, downgraded, restored from an unencrypted backup, or tampered with; "+
			"its secrets are exposed at rest",
			"issue", "#14172")
	}
	// #8565: a RESOLUTION TOMBSTONE. The window was confirmed, superseded or
	// rolled back and only the durable deletion was still owed, so there is
	// nothing to re-arm and nothing to revert to — finish the deletion and move
	// on. #5835's staleness check below cannot substitute for this: it fires
	// only when the resolution CHANGED the active config, and a confirmation
	// changes nothing (`ConfirmCommit` / `ConfirmPendingOnDemotion` replace no
	// tree), so the hash still matches and the record would be treated as live.
	// `ConfirmPendingOnDemotion` returns a bool and has no channel to warn
	// anyone on, so the operator's confirmation would be reverted here with no
	// diagnostic anywhere.
	if rec.Resolved {
		slog.Warn("ignoring a RESOLVED pending commit-confirmed record on boot: its window was "+
			"already confirmed or superseded and only the durable removal was owed; not "+
			"resurrecting its rollback", "issue", "#8565")
		s.resolveConfirmRemovalLocked("resolved_tombstone_recovery")
		return nil
	}
	// #5835: a stale record must not resurrect a rollback of an unrelated,
	// already-confirmed generation. GuardedHash binds the record to the
	// unconfirmed config it was armed for. The active config was already loaded
	// into s.active above; if it no longer matches, a later commit / confirm
	// advanced the active config while this record's durable removal had failed
	// — the pending window it describes is long resolved. Ignore it (do NOT
	// roll back or re-arm) and best-effort remove it, retaining retry debt so
	// the stale record still converges to deletion. A legacy record (empty
	// GuardedHash, written before #5835) skips this check and recovers exactly
	// as #4577 so the cross-upgrade auto-rollback hatch is preserved.
	// #8564: the CANONICAL basis, paired with the arm site. Note this end is
	// IDEMPOTENT today and a mutation of it alone escapes the suite: `s.active`
	// here was decoded from disk by `Load` immediately above, so it has already
	// been round-tripped and canonicalizing it again changes nothing. It is
	// written anyway so the two ends name the SAME function — swapping this back
	// to `journalConfigHash` encodes the unwritten assumption "the tree here is
	// always disk-derived", which a future recovery path that seeds `s.active`
	// from memory would silently falsify. The arm site is the one the #8564
	// cells bind; do not "simplify" this one away on the grounds that it is
	// provably a no-op.
	// A provisional transition record may bind PreviousHash while a nested
	// window or a prior rollback persistence is being superseded. Until the new
	// active file is durable, recovery accepts the previous disk generation.
	activeHash := guardedConfigHash(s.active)
	// #15273: when a durable api-auth migration staging record exists, its
	// exact OldHash->NewHash pair aliases the same generation either side
	// of the deferred active rewrite. Accept a record binding OldHash while
	// disk is at NewHash (and vice versa) so a record that was unreadable on
	// the migration boot is not stale-dropped on the next boot. This is
	// bounded to the staging record's exact pair: an unrelated generation
	// matches neither side and is still stale (#5835).
	stagingOldHash, stagingNewHash, stagingAliasOK := s.apiAuthMigrationConfirmAlias()
	// #14168: Load normalized s.active (retired dataplane-type rewrite and
	// control-character scrub) after capturing rawActiveHash from the bytes
	// actually on disk. A record armed by an older build binds that raw
	// generation, so the generation checks below accept EITHER hash of the
	// same on-disk config. This is deliberately a second hash of the same
	// tree, not a normalization of the record's hashes: an unrelated
	// generation matches neither and is still stale (#5835).
	matchesActive := func(h string) bool {
		if h == "" {
			return false
		}
		if h == activeHash || h == rawActiveHash {
			return true
		}
		if stagingAliasOK {
			if h == stagingOldHash && (activeHash == stagingNewHash || rawActiveHash == stagingNewHash) {
				return true
			}
			if h == stagingNewHash && (activeHash == stagingOldHash || rawActiveHash == stagingOldHash) {
				return true
			}
		}
		return false
	}
	// A FIRST rollback may have written the active rollback marker and died
	// before publishing the teardown marker. The retained expired confirm
	// record is the recovery evidence; committed=0 plus a different guarded
	// hash proves the active rollback already landed. A backward-clock FIRST
	// rollback (#12167) lands while the wall clock is still before the
	// deadline, so a clock still behind ArmedAt is the same evidence.
	if rec.FirstCommit && !s.everCommitted && rec.GuardedHash != "" &&
		rec.GuardedHash != activeHash && (confirmWallNow().After(rec.Deadline) ||
		(!rec.ArmedAt.IsZero() && confirmWallNow().Before(rec.ArmedAt))) {
		s.firstCommitTeardownOwed = true
		s.firstCommitTeardownGeneration = rec.GuardedHash
		s.firstCommitTeardownRollbackHash = activeHash
		s.firstCommitTeardownRollbackDurable = true
		if err := s.noteFirstCommitTeardownLocked(); err != nil {
			s.deferFirstCommitTeardownMarkerLocked(err)
			return nil
		}
		s.resolveConfirmRemovalLocked("first_commit_teardown_marker_recovery")
		return nil
	}
	if rec.GuardedHash != "" && !matchesActive(rec.GuardedHash) && !matchesActive(rec.PreviousHash) {
		slog.Warn("ignoring a stale pending commit-confirmed record on boot: it guards a config "+
			"that is no longer active (a later commit/confirm superseded it); not resurrecting its "+
			"rollback", "issue", "#5835")
		s.resolveConfirmRemovalLocked("stale_confirm_recovery")
		return nil
	}
	deadline := rec.Deadline
	// A provisional record carries distinct expiries for its candidate and
	// previous active generation. When the previous generation matches the
	// active file, preserve that generation's original timeout; the candidate
	// uses the new arm's deadline only when the record binds nothing older.
	// #10967: no GuardedHash conjunct here. A nested no-op re-arm (candidate
	// identical to active) writes GuardedHash == PreviousHash, so requiring
	// GuardedHash != activeHash deselected the alias exactly when the prior
	// window's (possibly expired) deadline must govern — crash recovery then
	// re-armed an expired window on the candidate's future deadline instead
	// of rolling back to Base.
	if matchesActive(rec.PreviousHash) && !rec.PreviousDeadline.IsZero() {
		deadline = rec.PreviousDeadline
	}
	prevTree := rec.PrevTree
	if prevTree == nil {
		prevTree = &config.ConfigTree{}
	}
	// #19487: capture pre-normalization hashes of prevTree BEFORE
	// normalizePendingConfirmTree mutates it (#14168), so recovery can still
	// match pre-normalization sidecar, rollback-history, and journal entries.
	rawPrevGuardedHash := guardedConfigHash(prevTree)
	rawPrevJournalHash := journalConfigHash(prevTree)
	// #14168: normalize the rollback target exactly as Load normalized the
	// active tree. Without this a target committed on an older build — a
	// retired dataplane-type leaf is the concrete case — reached the
	// lenient compile below unrepaired and failed even though the same
	// bytes in active.json would have booted. prevChanged records whether
	// recovery actually rewrote the persisted target; the rebind below
	// persists that repair so a still-live record does not re-carry the
	// raw target (a raw target that later becomes active through a plain
	// commit would otherwise never see Load's rewrite).
	prevChanged := normalizePendingConfirmTree(prevTree)

	recoveryNow := confirmWallNow()
	deadlineExpired := recoveryNow.After(deadline)
	clockMovedBackward := !rec.ArmedAt.IsZero() && recoveryNow.Before(rec.ArmedAt)
	clockSkewAlarm := false
	if !deadlineExpired && !clockMovedBackward && s.db.confirmRecoveryClockSkewCheck != nil {
		clockSkewAlarm = s.db.confirmRecoveryClockSkewCheck(s.compiled)
		if !clockSkewAlarm {
			recoveryNow = confirmWallNow()
			deadlineExpired = recoveryNow.After(deadline)
			clockMovedBackward = !rec.ArmedAt.IsZero() && recoveryNow.Before(rec.ArmedAt)
		}
	}
	// #14168 / #19479: rebind a LIVE record recognized only through the raw
	// on-disk hash (or carrying an unnormalized PrevTree) to the effective
	// generation. Skip the rebind write when the window is already expired:
	// the expired branch rolls back immediately below, and overwriting
	// GuardedHash on disk before writeActive(prevTree) would break disk-active
	// binding if writeActive fails degraded.
	guardedNeedsRebind := rec.GuardedHash != "" && rec.GuardedHash != activeHash && matchesActive(rec.GuardedHash)
	previousNeedsRebind := rec.PreviousHash != "" && rec.PreviousHash != activeHash && matchesActive(rec.PreviousHash)
	if !(deadlineExpired || clockSkewAlarm || clockMovedBackward) &&
		(prevChanged || guardedNeedsRebind || previousNeedsRebind) && !rec.Resolved {
		rebound := *rec
		rebound.PrevTree = prevTree
		if guardedNeedsRebind {
			rebound.GuardedHash = activeHash
		}
		if previousNeedsRebind {
			rebound.PreviousHash = activeHash
		}
		if err := s.writeConfirmState(&rebound); err != nil {
			slog.Warn("could not persist the normalized pending commit-confirmed record; "+
				"continuing recovery with the original record", "err", err, "issue", "#14168")
		} else {
			rec = &rebound
		}
	}

	if deadlineExpired || clockSkewAlarm || clockMovedBackward {
		// The operator never confirmed, so the unconfirmed config on disk
		// must NOT stand. Revert to the prev tree with the same persistence
		// semantics as PromoteRollback.
		var sentinelErr error
		if rec.FirstCommit {
			// #12167: persist a clock-independent rollback intent before the
			// active rollback write. If marker publication is interrupted, the
			// next Load must recognize the retained record even if the wall
			// clock was corrected or a #10875 alarm triggered this rollback.
			//
			// A failed sentinel write must not abort recovery before the
			// in-memory rollback below. Keep the active marker untouched until
			// retry has durably published the sentinel, so a crash always leaves
			// the original confirm record as valid recovery evidence.
			pastDeadline := time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC)
			rec.Deadline = pastDeadline
			if !rec.PreviousDeadline.IsZero() {
				rec.PreviousDeadline = pastDeadline
			}
			if err := s.db.WriteConfirm(rec); err != nil {
				sentinelErr = err
				s.firstCommitRecoveryIntent = rec
				s.journalLog(&JournalEntry{
					Action:    "persist_error",
					Detail:    fmt.Sprintf("persist FIRST-rollback recovery intent failed; retrying before active rollback: %v", err),
					Principal: "system:configstore",
				})
				slog.Error("failed to persist FIRST-rollback recovery intent; retaining the original active marker and retrying before rollback",
					"err", err, "issue", "#12167")
			} else {
				s.firstCommitRecoveryIntent = nil
			}
		}
		var revertedTree *config.ConfigTree
		if s.active != nil {
			revertedTree = s.active.Clone()
		}
		targetTree := prevTree
		var targetTimestamp time.Time
		var targetComment string
		var targetSyncProduced bool
		if !rec.FirstCommit && !rec.PrevAbsent {
			targetTimestamp, targetComment, targetSyncProduced = s.resolveConfirmPrevMetadataLocked(prevTree, rawPrevGuardedHash, rawPrevJournalHash)
		}
		s.clearLoadedConfirmPrevLocked()
		if rec.PrevAbsent {
			targetTree = &config.ConfigTree{}
		}
		if !rec.PrevAbsent && sentinelErr == nil {
			// #16064 / #19480: publish the old-history/next-active dual
			// binding before active.json is rewritten and before
			// s.active/s.history shift.
			if err := s.prepareRollbackForCommitWithOrigin(targetTree, targetTimestamp, targetComment, targetSyncProduced, rollbackPrepareConfirmPrev{}); err != nil {
				slog.Warn("failed to prepare rollback metadata for commit-confirmed boot recovery", "err", err)
			}
		}
		if revertedTree != nil {
			// #19480 / #19487 / #19598: preserve the timed-out unconfirmed
			// configuration in rollback slot 1 on boot recovery with ITS OWN
			// commit metadata, matching runtime PromoteRollback.
			s.history.Push(&HistoryEntry{
				Config:       revertedTree,
				Timestamp:    s.activeTimestamp,
				Comment:      s.activeComment,
				SyncProduced: s.activeSyncProduced,
			})
		}
		s.active = targetTree
		s.activeTimestamp = targetTimestamp
		s.activeComment = targetComment
		s.activeSyncProduced = targetSyncProduced
		s.loadRawActiveHash = ""
		var perr error
		activeWriteAttempted := true
		// recoverErr is the #6538 fail-closed signal, returned at the end of
		// this branch so the rollback's persistence/journal/record-removal all
		// still run first.
		var recoverErr error
		var teardownMarkerErr error
		if rec.FirstCommit {
			// #1922 Item 1b: the rollback target is the empty bootstrap tree;
			// persist committed=0 and clear everCommitted so a later restart
			// re-classifies into bootstrap, not operator-committed-empty.
			// #12155: keep this boot fail-closed even if the active rollback
			// write fails; confirm.json remains the retry source, and the
			// durable marker is published only after the active write lands.
			// Bind cleanup to the abandoned config and the durable rollback
			// target so a later commit cannot reuse this debt.
			s.firstCommitTeardownGeneration = rec.GuardedHash
			s.firstCommitTeardownRollbackHash = guardedConfigHash(prevTree)
			s.firstCommitTeardownOwed = true
			s.compiled = nil
			s.publishActiveLocked() // #9905: publish the new active snapshot
			s.persistMarkerCommitted = false
			s.everCommitted = false
			s.activeAbsent = false
			if sentinelErr != nil {
				// Keep the durable FIRST active marker untouched until retry
				// has made the clock-independent confirm sentinel durable.
				activeWriteAttempted = false
				perr = sentinelErr
			} else {
				perr = s.writeActiveMarker(prevTree, false)
			}
		} else if rec.PrevAbsent {
			// #19261: this expired window was armed out of a #10297 absent-active
			// fail-closed state. Reverting must remove active.json and keep
			// compiled=nil / ErrConfigAbsentWithHistory rather than writing an
			// empty committed=1 active.json that boots into bootClassNormal.
			s.compiled = nil
			s.publishActiveLocked() // #9905: publish the new active snapshot
			s.persistMarkerCommitted = true
			s.everCommitted = true
			s.activeAbsent = true
			perr = s.deleteActive()
			recoverErr = ErrConfigAbsentWithHistory
		} else {
			compiled, cerr := s.compileTreeLenient(prevTree)
			if cerr != nil {
				// #6538: s.compiled is about to become nil while everCommitted
				// stays true — the exact (ActiveConfig()==nil, everCommitted)
				// shape #1960 fails closed on. Record it so Load returns an
				// ErrConfigCompile-tagged error at the end of this branch
				// instead of reporting success; the daemon then enters the
				// #1922 bootstrap/lifeline safe state rather than a NORMAL
				// boot with no policy. The rollback below still completes:
				// reverting the unconfirmed config is the safety property, and
				// the reverted tree must stay reachable so the operator can
				// fix it from the CLI.
				slog.Error("recovered commit-confirmed rollback target failed to compile; "+
					"reverting to it anyway and refusing config-driven takeover — fix the "+
					"configuration from the CLI or roll back",
					"err", cerr, "issue", "#6538")
				recoverErr = fmt.Errorf("compile commit-confirmed rollback target: %w: %w",
					ErrConfigCompile, cerr)
			}
			s.compiled = compiled
			s.publishActiveLocked() // #9905: publish the new active snapshot
			s.persistMarkerCommitted = true
			s.everCommitted = true
			s.activeAbsent = false
			perr = s.writeActive(prevTree)
		}
		// #5473: confirm.json removal is a DURABLE transition. Remove the
		// crash-recovery record ONLY when the boot rollback to prevTree is
		// durable (writeActive above SUCCEEDED). On failure keep it — the
		// degrade-not-fail retry re-drives the rollback, and if the daemon
		// crashes again first, the NEXT boot re-reads confirm.json (deadline
		// still past) and reverts to prevTree again. Removing it here on a
		// failed write would boot the un-reverted config with no record.
		if perr != nil {
			s.noteActivePersistFailureLocked("confirm_recovery_rollback", perr)
			s.confirmResolvePendingPersist = true
			if (!rec.PrevAbsent && activeWriteAttempted && isPostRenameDurabilityFailure(perr)) ||
				(rec.PrevAbsent && isPostRemoveDurabilityFailure(perr)) {
				s.saveRollbackFiles()
			} else {
				s.rollbackPersistDelayed = true
			}
		} else {
			s.persistDegraded = false
			s.confirmResolvePendingPersist = false
			// #19480 / #14578: persist the shifted rollback ladder (including
			// the timed-out unconfirmed config at slot 1) and bind
			// rollback-meta.json to the new active.json inode (or absent-active
			// slot hashes for #19261).
			s.saveRollbackFiles()
			// #16492: the durable boot-recovery rollback supersedes a
			// deferred api-auth migration; retire its staging record.
			s.retireSupersededAPIAuthMigrationStaging()
			if rec.FirstCommit {
				// #12155: confirm.json is the retry source until teardown debt
				// is durable. Do not remove it if the marker write fails.
				if err := s.noteFirstCommitTeardownLocked(); err != nil {
					teardownMarkerErr = err
					s.deferFirstCommitTeardownMarkerLocked(err)
				}
			}
		}
		if s.candidate != nil {
			s.candidate = s.active.Clone()
			s.bumpCandidateGenLocked() // #5848: candidate reset by confirm-recovery rollback
		}
		if perr == nil && teardownMarkerErr == nil {
			// #5835: remove confirm.json only after the active rollback is
			// durable, retaining normal removal debt if unlink does not converge.
			// On FIRST rollback the teardown marker is durable before removal,
			// so either debt survives a crash before daemon teardown.
			s.resolveConfirmRemovalLocked("confirm_recovery_remove")
		}
		detail := "commit-confirmed window expired during daemon downtime; reverted on boot (#4577)"
		principal := "system:commit-confirmed-timeout"
		switch {
		case clockMovedBackward:
			detail = "wall clock precedes persisted commit-confirmed arm time; rolled back pending config on boot (#12167)"
			principal = "system:commit-confirmed-clock-skew"
		case clockSkewAlarm:
			detail = "clock-skew alarm active during confirm recovery; rolled back pending config on boot (#10875)"
			principal = "system:commit-confirmed-clock-skew"
		}
		s.journalLog(&JournalEntry{
			Action:     "auto_rollback",
			Detail:     detail,
			ConfigHash: journalConfigHash(s.active),
			Principal:  principal,
		})
		if clockMovedBackward {
			slog.Warn("wall clock precedes persisted commit-confirmed arm time; "+
				"configuration rolled back to the pre-confirm state on boot",
				"armed_at", rec.ArmedAt, "armed_boot_id", rec.ArmedBootID,
				"current_wall_time", recoveryNow, "current_boot_id", confirmBootID(),
				"issue", "#12167")
		} else if clockSkewAlarm {
			slog.Warn("clock-skew alarm active while recovering a pending commit-confirmed window; "+
				"configuration rolled back to the pre-confirm state on boot",
				"armed_at", rec.ArmedAt, "armed_boot_id", rec.ArmedBootID,
				"current_boot_id", confirmBootID(), "issue", "#10875")
		} else {
			slog.Warn("commit-confirmed window expired while the daemon was down; configuration "+
				"rolled back to the pre-confirm state on boot", "issue", "#4577")
		}
		return recoverErr
	}

	// Still within the window: re-arm the timer for the remaining duration so
	// the original auto-rollback still fires. The active config loaded above
	// stays the unconfirmed tree; only confirmPrevTree/confirmPrevCfg (the
	// rollback target) are restored so a subsequent expiry / plain-commit /
	// sync resolves correctly. confirm.json is left in place until the window
	// is resolved.
	s.confirmPrevTree = prevTree
	// #6538: first-commit-ness comes from the PERSISTED record, which is the
	// only authority on whether PrevTree is the empty bootstrap tree. It must
	// NOT be re-derived from confirmPrevCfg below, which goes nil on a compile
	// failure too.
	s.confirmPrevFirst = rec.FirstCommit
	s.confirmPrevAbsent = rec.PrevAbsent
	if rec.FirstCommit || rec.PrevAbsent {
		s.confirmPrevTimestamp = time.Time{}
		s.confirmPrevComment = ""
		s.confirmPrevSyncProduced = false
	} else {
		s.confirmPrevTimestamp, s.confirmPrevComment, s.confirmPrevSyncProduced = s.resolveConfirmPrevMetadataLocked(prevTree, rawPrevGuardedHash, rawPrevJournalHash)
	}
	if rec.FirstCommit || rec.PrevAbsent {
		s.confirmPrevCfg = nil
	} else {
		compiled, cerr := s.compileTreeLenient(prevTree)
		if cerr != nil {
			// The window's rollback can still revert store state and the
			// on-disk tree, but there is no compiled config to re-apply, so
			// the daemon will fall back to the bootstrap/lifeline safe state
			// if the timer fires. confirmPrevFirst stays false, so the
			// rollback persists the target as COMMITTED (#6538) rather than
			// writing the never-committed marker over a real config.
			slog.Error("recovered commit-confirmed rollback target failed to compile; the "+
				"pending auto-rollback will revert store state and disk only, and the "+
				"daemon will drop to the bootstrap/lifeline safe state if it fires",
				"err", cerr, "issue", "#6538")
		}
		s.confirmPrevCfg = compiled
	}
	s.confirmGen++
	gen := s.confirmGen
	remaining := recoveredConfirmDelay(deadline, confirmWallNow(), rec.ArmedAt)
	s.confirmTimer = time.AfterFunc(remaining, func() {
		s.fireConfirmTimer(gen)
	})
	// #9615: this window was armed by an earlier process (possibly an older
	// build), so its target was never pre-flighted here. The daemon checks it.
	s.confirmDeadline = deadline
	s.confirmRecovered = true
	s.confirmAlarm = ""
	slog.Info("restored pending commit-confirmed window after restart; auto-rollback re-armed",
		"remaining", remaining.String(), "issue", "#4577")
	return nil
}

// writeActive persists tree as the on-disk active configuration.
// Routes through the writeActiveFn test seam when set (#1799);
// otherwise uses the DB's durable temp + fsync + rename + dir-fsync
// write (#1894). Caller must hold s.mu (read or write lock).
func (s *Store) writeActive(tree *config.ConfigTree) error {
	if s.writeActiveFn != nil {
		return s.writeActiveFn(tree)
	}
	return s.db.WriteActive(tree)
}

// deleteActive durably removes active.json when restoring a #10297
// absent-active fail-closed state (#19261). Caller holds s.mu.
func (s *Store) deleteActive() error {
	if s.deleteActiveFn != nil {
		return s.deleteActiveFn()
	}
	return s.db.DeleteActive()
}

// writeActiveMarker persists tree as the on-disk active config with an
// explicit #1922 step-0 committed marker. committed=false writes the
// never-committed marker (Item 1b first-commit rollback). Routes through
// the writeActiveMarkerFn test seam when set; otherwise the production
// DB.WriteActiveMarker. Caller must hold s.mu. When only the legacy
// writeActiveFn seam is set (older tests), the marker degrades to that seam
// (the committed bit is not observable through it, which is acceptable for
// those tests — the marker behavior has dedicated coverage via the DB seam).
func (s *Store) writeActiveMarker(tree *config.ConfigTree, committed bool) error {
	if s.writeActiveMarkerFn != nil {
		return s.writeActiveMarkerFn(tree, committed)
	}
	if s.writeActiveFn != nil {
		return s.writeActiveFn(tree)
	}
	return s.db.WriteActiveMarker(tree, committed)
}

// journalLog appends an audit entry; a failure is surfaced as a
// warning only — journaling must never fail a commit/sync/rollback,
// and the persist_error path must not recurse into journaling its own
// failure (#1896).
func (s *Store) journalLog(e *JournalEntry) {
	if s.journalFenced.Load() {
		return
	}
	// #4891 boundary belt: never hand the journal a Detail larger than the
	// commit-description cap. An oversized JSONL line would be discarded by
	// the journal's bounded reverse-tail scanner (maxTailLineBytes), silently
	// dropping a real audit record. The operator commit path already rejects
	// an over-cap description with a clear error; this bounds every OTHER
	// Detail source (sync notes, error text) so the "no journal line poisons
	// the tail scanner" invariant holds structurally regardless of caller.
	if len(e.Detail) > maxCommitDescriptionBytes {
		e.Detail = truncateDetail(e.Detail, maxCommitDescriptionBytes)
	}
	if err := s.journal.Log(e); err != nil {
		slog.Warn("config journal append failed", "action", e.Action, "err", err)
	}
}

// QuiesceJournal fences the audit journal before a factory reset erases
// it (#15281 D08-03). The journal was the one store writer the reset did
// not fence: ArchiveConfig and SaveRescueConfig are fenced by
// QuiesceArchival/QuiesceRescueWrites, but journalLog appended with
// O_CREATE, so a reboot/halt/power-off SystemAction arriving in the
// daemon's stop window (after the wipe, before systemctl stop) recreated
// .config.journal with the prior tenant's principal (username, UID,
// login class, session, action — audit-only, no secrets). QuiesceJournal
// closes that window in two layers: it latches Store.journalFenced (new
// journalLog calls no-op) and fences the journal itself under j.mu (an
// append already past the Store check but not yet written is refused
// inside appendLocked). An append already past BOTH checks has its bytes
// in the page cache before the fence can latch; the wipe, which runs
// after this returns, erases those bytes. It is idempotent and a no-op
// on a nil journal. The daemon's factory-reset transaction calls it
// AFTER entering the terminal reset generation and BEFORE the wipe,
// alongside QuiesceRescueWrites/QuiesceArchival.
func (s *Store) QuiesceJournal() {
	s.journalFenced.Store(true)
	if s.journal != nil {
		s.journal.Fence()
	}
}

// ResumeJournal clears the journal fence set by QuiesceJournal (#15281
// D08-03). It is called ONLY on the fail-closed recoverable-wipe path:
// daemon.factoryReset exits the terminal reset generation on a wipe
// error so the box stays up and normal config work resumes, and without
// re-enabling journaling a failed zeroize would permanently silence the
// audit trail. On a SUCCESSFUL wipe the daemon is stopped, so the fence
// is deliberately left latched and this is never called.
func (s *Store) ResumeJournal() {
	s.journalFenced.Store(false)
	if s.journal != nil {
		s.journal.Unfence()
	}
}

// truncateDetail bounds an audit Detail to at most max content bytes, backing
// off to a valid UTF-8 boundary, and appends an explicit marker so a reader
// sees the record was clipped rather than silently losing tail bytes (#4891).
func truncateDetail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := s[:max]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + fmt.Sprintf("…[truncated %d bytes]", len(s)-len(cut))
}

// journalConfigHash returns the sha256 hex of the tree's Format() text
// — the same text saveRollbackFiles writes to rollback slots, so a
// retained rollback file can be correlated to its journal entry with
// `sha256sum` (#1896). Best-effort correlation: slots shift on every
// commit and only history.MaxSize() of them are kept.
func journalConfigHash(tree *config.ConfigTree) string {
	if tree == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(tree.Format()))
	return hex.EncodeToString(sum[:])
}

// guardedConfigHash returns the hash used to bind a pending commit-confirmed
// record to the config it guards (`confirmRecord.GuardedHash`, #5835), over the
// tree's CANONICAL text: the text it has after ONE JSON round-trip (#8564).
//
// The two ends of that binding never saw the same tree. It is computed at ARM
// time over the IN-MEMORY promoted tree and re-computed at BOOT over the tree
// DECODED FROM DISK, so any value the JSON encoding normalizes makes the two
// hashes differ and recovery classifies a LIVE record as stale — dropping it,
// leaving the UNCONFIRMED config standing with no rollback timer, and logging
// that "a later commit/confirm superseded it" when nothing did.
//
// One such value is reachable from ordinary config: `hasControlChars` rejects
// only C0/DEL, so a raw invalid-UTF-8 byte in a free-text leaf commits cleanly,
// and `json.MarshalIndent` (the DB persistence format) coerces it to U+FFFD.
//
// Canonicalizing makes the two bases equal BY CONSTRUCTION rather than by the
// absence of any normalizing value: the round trip is idempotent, so the
// arm-time hash of the in-memory tree already equals the boot-time hash of the
// tree that comes back. For every config the encoding does NOT normalize —
// which is every config that works today — this is byte-identical to
// `journalConfigHash`, so records written by an older build still match and no
// #1917-style versioned basis is needed. The journal's own `ConfigHash` keeps
// the plain basis: it records what was committed, not what will be read back.
func guardedConfigHash(tree *config.ConfigTree) string {
	if tree == nil {
		return ""
	}
	return journalConfigHash(canonicalizeTree(tree))
}

// canonicalizeTree returns tree as it will be after a persist/load round trip:
// marshalled and decoded exactly as `writeTreeMarked`/`readTreeMeta` do. On a
// marshal/decode failure it returns tree unchanged, which degrades to the
// pre-#8564 basis rather than to an empty tree — a wrong-but-stable hash
// stale-drops one record, an empty tree would match every config.
func canonicalizeTree(tree *config.ConfigTree) *config.ConfigTree {
	data, err := json.Marshal(tree)
	if err != nil {
		return tree
	}
	var round config.ConfigTree
	if err := json.Unmarshal(data, &round); err != nil {
		return tree
	}
	return &round
}

// ConfigPersistDegraded reports whether the running active config
// failed to persist to disk on an Option-B path (SyncApply /
// performAutoRollback) and the background retry has not yet succeeded
// (#1799), OR a resolved commit-confirmed window's confirm.json removal is not
// yet durable (#5835), OR boot recovery could not READ confirm.json and the
// pending rollback window was lost (#8566), OR a durable record still needs
// finalization after a candidate became active (#10696). While true, a daemon
// restart could load a STALE config or resurrect a resolved rollback, and
// /health returns 503 with xpf_daemon_config_persist_degraded reading 1.
func (s *Store) ConfigPersistDegraded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.persistDegraded || s.confirmRemoveDegraded || s.confirmRecoveryReadFailed ||
		s.confirmArmDegraded
}

// ConfirmRecoveryReadFailed reports specifically whether boot recovery could not
// read confirm.json and therefore lost the pending commit-confirmed rollback
// window (#8566). A strict subset of ConfigPersistDegraded, exposed separately
// so a caller can distinguish "the window is gone" from a write-side debt that
// the background retry will heal on its own — this one will not: it clears only
// when a later arm or removal of a confirm record succeeds (a superseding
// plain commit or config-sync performs that removal, #9887).
func (s *Store) ConfirmRecoveryReadFailed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.confirmRecoveryReadFailed
}

// ConfirmRemovalDegraded reports specifically whether a RESOLVED
// commit-confirmed window's confirm.json removal is not yet durable (#5835) —
// the stale crash-recovery record still lingers and the background retry has
// not yet deleted it. It is a strict subset of ConfigPersistDegraded, exposed
// separately so a caller (and the tests) can distinguish a confirm-removal
// debt from an active-config persist failure.
func (s *Store) ConfirmRemovalDegraded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.confirmRemoveDegraded
}

// noteActivePersistFailureLocked records a WriteActive failure on an
// Option-B path (#1799): the in-memory apply already happened (HA
// convergence / auto-rollback safety win over disk trouble), so the
// failure must become visible and self-healing instead of fatal.
// Flips the degraded flag, writes a journal ERROR entry, and starts
// the singleton retry goroutine. Must be called with s.mu held
// (write lock).
func (s *Store) noteActivePersistFailureLocked(action string, err error) {
	slog.Error("active config persist failed — running config is not durable; restart would load stale config",
		"action", action, "err", err, "issue", "#1799")
	wasDegraded := s.persistDegraded
	s.persistDegraded = true
	// The retry loop re-writes s.active with the marker last requested by the
	// failing path. Callers that need the never-committed marker (Item 1b)
	// set s.persistMarkerCommitted=false BEFORE invoking this; all other
	// paths leave it at the default true.
	// #19486: edge-trigger persist_error on transition into persistDegraded
	// (matching rollback_persist_error / archive_persist_error) so repeated
	// HA retries during a persistent disk fault do not flood the journal.
	if !wasDegraded {
		s.journalLog(&JournalEntry{
			Action:    "persist_error",
			Detail:    fmt.Sprintf("%s: write active config failed: %v", action, err),
			Principal: "system:configstore",
		})
	}
	s.ensurePersistRetryLoopLocked()
}

// persistRetryLoop retries persisting the CURRENT active config with
// doubling backoff until a write succeeds or the degraded flag is
// cleared by a successful write on another path (#1799). Each attempt
// re-reads s.active under s.mu and writes while holding the lock —
// never a stale captured tree — so rapid successive syncs cannot
// persist out-of-order state (the commit paths themselves write under
// s.mu, so lock-held writes are the existing serialization).
//
// Shutdown safety: Close() signals persistRetryStop to wake any sleeping
// loop immediately and waits on persistRetryDone for the goroutine to exit
// (#17335), preventing a degraded Store in a test from leaking a retry
// goroutine that logs into a later test's slog default (#7075). Production
// callers that do not call Close() keep the prior behavior: the goroutine
// sits outside any WaitGroup and holds s.mu only for the duration of one
// atomic temp-file write, so it cannot block daemon shutdown; process exit
// simply abandons it.
func (s *Store) persistRetryLoop(backoff, maxBackoff time.Duration, stop <-chan struct{}, done chan struct{}) {
	defer close(done)
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	for {
		select {
		case <-stop:
			s.mu.Lock()
			s.persistRetryActive = false
			s.mu.Unlock()
			return
		case <-timer.C:
		}
		s.mu.Lock()
		if s.closed {
			s.persistRetryActive = false
			s.mu.Unlock()
			return
		}
		if !s.persistDegraded && !s.confirmRemoveDegraded && !s.confirmArmDegraded {
			// A successful write on a commit/sync path already persisted the
			// current active config, no stale confirm.json removal is owed, and
			// no confirm-record finalization is outstanding.
			s.persistRefusedTree = nil // #9617: a heal between ticks exits here
			s.persistRetryActive = false
			s.mu.Unlock()
			return
		}

		if s.confirmArmDegraded {
			switch {
			case s.confirmTimer == nil || s.confirmArmGen != s.confirmGen:
				// The window this finalization belongs to was confirmed,
				// superseded, or rolled back while its write was still owed.
				// Re-driving that record would resurrect a rollback for a window
				// that no longer exists.
				s.confirmArmDegraded = false
				s.confirmArmRec = nil
				s.journalLog(&JournalEntry{
					Action:    "confirm_arm_superseded",
					Detail:    "commit-confirmed record finalization debt cleared: its window was resolved or replaced",
					Principal: "system:configstore",
				})
				slog.Info("commit-confirmed record finalization debt cleared: its window was no longer pending",
					"issue", "#10696")
			case s.confirmArmRec == nil:
				// Nothing to re-drive; do not hold health down on a debt that
				// cannot be paid.
				s.confirmArmDegraded = false
			default:
				if err := s.db.WriteConfirm(s.confirmArmRec); err == nil {
					s.confirmArmDegraded = false
					s.confirmArmRec = nil
					// A readable record exists again, so #8566's "boot lost the
					// window" state is over for the same reason the arm path clears
					// it on a successful finalization.
					s.confirmRecoveryReadFailed = false
					s.journalLog(&JournalEntry{
						Action:    "confirm_arm_recovered",
						Detail:    "commit-confirmed record finalized after an earlier write failure",
						Principal: "system:configstore",
					})
					slog.Info("commit-confirmed record finalized after an earlier write failure",
						"issue", "#10696")
				} else {
					slog.Warn("commit-confirmed record finalization retry failed", "err", err,
						"retry_in", backoff*2, "issue", "#10696")
				}
			}
		}

		// #9617: the refused tree is only needed while it is still the active
		// one. Drop the reference as soon as a different tree is installed, so a
		// rejected multi-MiB AST is not kept alive by the skip that exists to
		// avoid re-serializing it. (The bottom exit needs no clear: the loop
		// holds s.mu from the top check to it, so a heal reaching it went
		// through this line first.)
		if s.persistRefusedTree != nil && s.persistRefusedTree != s.active {
			s.persistRefusedTree = nil
		}
		s.retryActiveConfigPersistLocked(backoff)

		if s.confirmRemoveDegraded && s.confirmRemovalSupersededLocked() {
			// #7675: a NEWER `commit confirmed` durably replaced the record this
			// debt was taken for. WriteConfirm is temp+fsync+rename+dir-fsync, so
			// the record we owed a removal for is already gone and the debt is
			// satisfied by construction: the retry clears the debt instead of
			// deleting whatever confirm.json now contains.
			s.confirmRemoveDegraded = false
			s.confirmRemoveDebtID = ""
			s.journalLog(&JournalEntry{
				Action:    "confirm_remove_superseded",
				Detail:    "pending commit-confirmed removal debt cleared: a newer armed window durably replaced the record",
				Principal: "system:configstore",
			})
			slog.Info("pending commit-confirmed removal debt cleared: a newer armed window "+
				"durably replaced the record it was owed for", "issue", "#7675")
		} else if s.confirmRemoveDegraded {
			// #9887/GPT: NEVER re-drive the delete while a window is ARMED.
			// A successful re-arm clears the read-failure/arm flags but
			// leaves removal debt outstanding, and the supersede check above
			// reports "not superseded" on ANY read error — so a transient
			// ReadConfirm failure here would delete the NEWER live window's
			// crash-recovery file while its timer REMAINS ARMED (#4577: a
			// restart then leaves the unconfirmed config standing with no
			// rollback). Unreadable is not proof of not-a-fresh-arm; only
			// the in-memory liveness (armed timer) is authoritative. Keep
			// the debt and re-check on a later tick: a readable tick clears
			// it via supersession, and window resolution removes the record
			// itself. Bounded by window expiry — the firing rollback
			if s.confirmTimer != nil {
				slog.Info("skipping commit-confirmed record removal retry while a window is armed; " +
					"the on-disk record may be the live window's")
			} else if err := s.removeConfirmState(); err == nil {
				s.confirmRemoveDegraded = false
				s.confirmRemoveDebtID = ""
				// #9887: the record is durably gone, so the #8566 flag's
				// condition is over too. The flag can only still be set here
				// for this same single file — every ARM WriteConfirm success
				// clears it (the #8565 tombstone WriteConfirm does not, but
				// it is a no-op when the flag is set since the record then
				// reads nil) — and this loop's debt set does not include it,
				// so without this a healed removal would exit the loop with
				// the flag latched and /health stuck at 503.
				s.confirmRecoveryReadFailed = false
				s.journalLog(&JournalEntry{
					Action:    "confirm_remove_recovered",
					Detail:    "stale pending commit-confirmed record removed after earlier failure",
					Principal: "system:configstore",
				})
				slog.Info("stale pending commit-confirmed record removed after earlier failure", "issue", "#5835")
			} else {
				slog.Warn("commit-confirmed record removal retry failed", "err", err, "retry_in", backoff*2)
			}
		}

		// #9625: the SAME debt set as the top check. This exit used to omit
		// confirmArmDegraded, so a record-finalization retry that failed again
		// could return with its debt outstanding and health degraded for the
		// rest of the window.
		if !s.persistDegraded && !s.confirmRemoveDegraded && !s.confirmArmDegraded {
			s.persistRetryActive = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
		timer.Reset(backoff)
	}
}

// retryActiveConfigPersistLocked publishes a deferred FIRST-rollback
// sentinel before the active marker; a failed sentinel write leaves the intent
// non-nil, so the marker retry remains blocked. The caller holds s.mu.
func (s *Store) retryActiveConfigPersistLocked(backoff time.Duration) {
	if s.persistDegraded && s.persistRefusedTree != s.active &&
		s.firstCommitRecoveryIntent != nil {
		if err := s.db.WriteConfirm(s.firstCommitRecoveryIntent); err != nil {
			slog.Warn("FIRST-rollback recovery intent retry failed", "err", err,
				"retry_in", backoff*2, "issue", "#12167")
		} else {
			s.firstCommitRecoveryIntent = nil
		}
	}
	if s.persistDegraded && s.persistRefusedTree != s.active &&
		s.firstCommitRecoveryIntent == nil {
		// #1922: re-write with the marker the failing path requested
		// (committed=false only for a first-commit rollback). #19261: when
		// restoring a #10297 absent-active fail-closed state, retry removing
		// active.json instead of materializing an empty committed DB.
		var err error
		if s.activeAbsent {
			err = s.deleteActive()
		} else {
			err = s.writeActiveMarker(s.active, s.persistMarkerCommitted)
		}
		if err == nil {
			s.reconcilePersistedUnsharedLocked() // #15142: replacement now durable
			s.persistDegraded = false
			if s.rollbackPersistDelayed {
				// #15190 / #19480: a failed SyncApply or commit-confirmed
				// timeout/recovery rollback deferred its shifted rollback
				// save; the replacement active state is now durable, so
				// persist the shifted ladder (clears the flag on success;
				// a failure sets rollbackPersistDegraded).
				s.saveRollbackFiles()
			} else if !s.activeAbsent {
				// #14578: the retry just created a new active.json inode. If the
				// original writer was a commit/sync, its saveRollbackFiles already
				// bound that generation — but a non-shifting heal binds nothing,
				// and even a commit heal races a newer active rewrite. Rebinding
				// unconditionally is idempotent (history unchanged, generation
				// bumps) and guarantees sidecar matches disk.
				s.rebindRollbackMetadataLocked()
			}
			// #16492: the healed generation is now durable with its
			// sidecar rebound (or its deferred ladder saved); retire a
			// deferred api-auth migration it superseded.
			s.retireSupersededAPIAuthMigrationStaging()
			// resolution (rollback / boot recovery / sync supersede) deferred
			// its confirm.json removal because the resolving write failed, that
			// replacement target is exactly what just landed durably — drop the
			// crash-recovery record now. No-op unless a removal was deferred.
			s.clearConfirmResolutionPendingLocked()
			s.journalLog(&JournalEntry{
				Action:    "persist_recovered",
				Detail:    "active config persisted after earlier write failure",
				Principal: "system:configstore",
			})
			slog.Info("active config persisted after earlier write failure", "issue", "#1799")
		} else if errors.Is(err, ErrPersistExceedsReadCeiling) {
			// #9617: a size refusal is deterministic for this tree, so
			// retrying it only re-serializes a >16 MiB config every tick
			// and warns each time. Record the refused tree and stop
			// attempting it; persistence stays degraded until a DIFFERENT
			// active config is written. Every promotion installs a new tree
			// object, so the pointer compare resumes retries on its own.
			s.persistRefusedTree = s.active
			slog.Error("active config cannot be persisted: it serializes past the read ceiling, so no retry can succeed; persistence stays degraded until a smaller config is applied",
				"err", err, "issue", "#9617")
		} else {
			// #20335: when a deferred rollback retry reaches the post-unlink
			// or post-rename durability boundary (active.json already removed
			// or replaced on disk, only parent-directory fsync failed),
			// persist the shifted rollback ladder now so a restart before the
			// next retry heals does not lose the shifted slot.
			if s.rollbackPersistDelayed &&
				((s.activeAbsent && isPostRemoveDurabilityFailure(err)) ||
					(!s.activeAbsent && isPostRenameDurabilityFailure(err))) {
				s.saveRollbackFiles()
			}
			slog.Warn("active config persist retry failed", "err", err, "retry_in", backoff*2)
		}
	}
}

// ArchiveDir returns the archive directory currently configured on this store,
// or "" when archival is disabled.
//
// #7173: zeroize needs the CONFIGURED directory, not the compiled-in default.
// It previously erased DefaultArchiveDir unconditionally, so on a box with a
// custom `system archival archive-dir` it wiped a path that held nothing and
// left the real archive — with its cleartext PSKs — untouched, reporting a
// clean reset.
func (s *Store) ArchiveDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.archiveDir
}

// SetAPIAuthArchiveMigrationDir opts an explicitly xpf-owned local archive
// directory into legacy api-auth cleanup during Load. Callers must not pass a
// custom, remote, or compliance-retention destination.
func (s *Store) SetAPIAuthArchiveMigrationDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiAuthArchiveMigrationDir = dir
}

// SetArchiveConfig configures automatic archival on commit.
//
// #5523 C179-060: it also SEEDS the monotonic archive sequence from the highest
// seq already present on disk, so config-<ts>.<seq>.conf filenames stay
// GLOBALLY monotonic across daemon restarts. archiveSeq is otherwise a fresh
// per-process counter that restarts at 0; because rotateArchives now prunes by
// seq (not lexical/ts order), a restart that reset seq to 0 would let a stale
// high-seq archive from the PRIOR process outrank — and evict — the fresh
// low-seq archives of the NEW process. Seeding to max(existing seq) keeps the
// newest commit's seq strictly highest so retention order is correct across
// restarts. The scan runs whenever the target dir differs from the one last
// successfully seeded (archiveSeedDir) — process start (archiveSeedDir=="") and
// a runtime dir switch both qualify (#6396: a switch to a previously-used dir
// must re-seed from that dir's existing max, else this process's lower counter
// would let the pre-existing archives outrank the new ones). A scan that fails
// to READ the dir does NOT mark the dir seeded — it leaves archiveSeedDir unset
// (#6404 clears it on a genuine error) so the next attempt rescans, rather than
// pinning the counter below the on-disk max (#6396 Codex MINOR 4); and while the
// counter is unconfirmed the readiness gate makes an archiving commit SKIP its
// archive rather than write a below-max seq (see ensureArchiveSeededLocked).
//
// #6404 edge 2: disabling archival (dir=="") INVALIDATES archiveSeedDir, so a
// later re-enable to the SAME dir re-scans it. Without the invalidation
// A→""→A left archiveSeedDir==A and the re-enable skipped the rescan; if the
// on-disk max in A advanced while archival was off (another process/tenant
// wrote there), the counter would stay low and every fresh archive would be
// pruned as stale. The seed retry the commit path performs (#6404 edge 1,
// ensureArchiveSeededLocked) rests on the same invariant: archiveSeedDir names
// a dir this process has actually scanned, never a stale disabled one.
func (s *Store) SetArchiveConfig(dir string, max int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.archiveDir = dir
	s.archiveMax = max
	if dir == "" {
		// #6404 edge 2: archival disabled. Clear archiveSeedDir so a later
		// re-enable to a previously-seeded dir re-scans it (the on-disk max may
		// have advanced while archival was off). A disabled store writes no
		// archives, so clearing the marker only forces the rescan the re-enable
		// must do — it never rewinds the monotonic counter itself.
		s.archiveSeedDir = ""
		return
	}
	// Seed the monotonic archive seq from the highest seq already on disk in
	// the target dir (see ensureArchiveSeededLocked for the full rationale).
	s.ensureArchiveSeededLocked()
}

// ensureArchiveSeededLocked seeds the monotonic archive counter (archiveSeq)
// from the highest seq present in the active archive dir, when that dir has not
// yet been SUCCESSFULLY scanned (archiveSeedDir != archiveDir). It returns
// whether the counter is CONFIRMED relative to the active dir — true when
// seeding is moot or succeeded, false only when a genuine scan failure leaves
// the on-disk max UNKNOWN. The caller MUST hold s.mu for WRITING — it may store
// archiveSeedDir.
//
// Switching to a previously-used directory whose existing archives carry HIGHER
// seqs than this process's counter would otherwise let those pre-existing
// archives outrank — and evict — the archives this process is about to write,
// the same across-restart hazard #5523 C179-060 closed but reached via a live
// dir switch (#6396). The seed is monotonic-up only (max of the current counter
// and the on-disk max), so switching to an empty or lower-seq dir never rewinds
// the counter.
//
// Readiness (#6404 Codex MAJOR round 2): the archiving commit path calls this
// BEFORE it captures a seq and SKIPS the archive when it returns false. A commit
// that lands in the window AFTER a failed SetArchiveConfig scan re-attempts the
// reseed here (edge 1); if that rescan ALSO fails the on-disk max is still
// unknown, so writing at the low counter would drop a below-max archive that
// rotateArchives prunes as stale — skipping this commit's archive (it archives
// on the next successful commit) is strictly safer than writing a mis-seq'd one.
//
// Result cases:
//   - dir=="" (archival off) or archiveSeedDir==dir (already confirmed): ready,
//     no scan (the common case is a cheap string compare — no per-commit ReadDir).
//   - dir does not exist yet (first use, os.ErrNotExist): CONFIRMED empty —
//     there are no pre-existing archives to outrank, so seq 0 is correct and the
//     write path's MkdirAll creates the dir. Recorded as seeded, ready.
//   - scan succeeds (including a readable empty dir → seed 0): seeded, ready.
//   - genuine READ error (mount/permission): UNCONFIRMED. archiveSeedDir is
//     CLEARED (#6404 adjacent) so we never retain confidence in a dir we have
//     navigated away from — A→failed-B→A then re-scans A — and a later call
//     retries. Returns false so the commit path skips this archive.
func (s *Store) ensureArchiveSeededLocked() bool {
	dir := s.archiveDir
	if dir == "" || s.archiveSeedDir == dir {
		return true
	}
	res, ok := s.awaitArchiveScanLocked(dir)
	if !ok {
		// #6776: the scan did not answer within archiveScanBudget. The archive
		// filesystem is unresponsive, so the on-disk max is UNKNOWN — the SAME
		// epistemic state a genuine read error leaves, and handled identically:
		// do NOT reseed to 0, clear archiveSeedDir so a later call retries, and
		// return false so the commit path SKIPS this commit's archive rather
		// than writing a below-max seq rotateArchives would prune as stale.
		//
		// This is the deliberate FAIL-OPEN choice for the boot path. Config
		// archival is a DR/compliance convenience; refusing to bring the
		// firewall up because a directory did not answer would convert a
		// degraded-storage event into a total outage. So bring-up proceeds and
		// archival — and only archival — is suspended until a scan lands.
		slog.Warn("archive seq reseed scan did not complete within budget; "+
			"counter unconfirmed, archival suspended until the scan lands",
			"dir", dir, "budget", archiveScanBudget)
		s.archiveSeedDir = ""
		return false
	}
	seed, err := res.seq, res.err
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// First use: the archive dir does not exist yet. This is NOT a scan
			// failure — a nonexistent dir holds no pre-existing archives, so seq
			// 0 is confirmed-correct and the write path's MkdirAll creates it.
			// Treat exactly like a readable empty dir: record as seeded, ready.
			s.archiveSeedDir = dir
			return true
		}
		// #6396 Codex MINOR 4 + #6404: a genuine scan failure (mount/permission)
		// must NOT reseed the counter to 0. The on-disk max is UNKNOWN, so the
		// counter is unconfirmed. Clear archiveSeedDir (#6404 adjacent) so a
		// stale marker for a previously-confirmed dir is not trusted after we
		// navigate to a new dir, and so the next call retries. Return false so
		// the commit path skips this archive rather than writing a below-max seq
		// that rotateArchives would prune as stale.
		slog.Warn("archive seq reseed scan failed; counter unconfirmed, will retry",
			"dir", dir, "err", err)
		s.archiveSeedDir = ""
		return false
	}
	if seed > s.archiveSeq.Load() {
		s.archiveSeq.Store(seed)
	}
	s.archiveSeedDir = dir
	return true
}

// parseArchiveSeq extracts the monotonic sequence number from a current-format
// archive filename of the form config-<ts>.<seq>.conf. The ts itself embeds a
// dot (seconds.nanoseconds), so the seq is the LAST dot-delimited field before
// the .conf suffix. Returns (0, false) for legacy snapshots and other names;
// rotation treats legacy snapshots as oldest after filtering for XPF ownership.
func parseArchiveSeq(name string) (uint64, bool) {
	if !strings.HasPrefix(name, "config-") || !strings.HasSuffix(name, ".conf") {
		return 0, false
	}
	core := strings.TrimSuffix(name, ".conf")
	dot := strings.LastIndexByte(core, '.')
	if dot < 0 {
		return 0, false
	}
	// #6396: a current-format archive is config-<ts>.<seq>.conf where <ts>
	// itself embeds a dot (seconds.nanoseconds), so core has TWO dots and the
	// portion before the seq dot still contains one. A legacy pre-#3441
	// config-<ts>.conf name has only the ts's single dot, whose trailing
	// nanoseconds ("20240101-120000.123456789") would otherwise be mis-read as
	// a huge sequence — corrupting the seq-ordered retention of a MIXED
	// legacy+current archive dir. Require the ts dot to be present so a legacy
	// name is treated as unparseable (oldest, pruned first, lexical-by-ts among
	// its peers), matching a config-<ts>.conf with no subsecond ts (which has
	// no dot in core and already returns false).
	if strings.IndexByte(core[:dot], '.') < 0 {
		return 0, false
	}
	seq, err := strconv.ParseUint(core[dot+1:], 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}

// archiveDirReader reads an archive directory. It is a package-level seam
// (defaulting to os.ReadDir) so a test can drive the reseed scan-failure path
// deterministically (#6396 Codex MINOR 4) — a live os.ReadDir cannot be
// reliably forced to fail from a unit test, least of all when tests run as root.
var archiveDirReader = os.ReadDir

// archiveRotateDirReader reads archive names during rotation. It is separate
// from archiveDirReader, which reads the directory for seq reseeding, so tests
// can distinguish the two failure surfaces.
var archiveRotateDirReader = os.ReadDir

// archiveScanBudget bounds how long the archive-seq reseed scan may hold the
// global store mutex waiting for the archive directory to answer (#6776).
//
// WHY A BUDGET AND NOT A CONTEXT. The scan is os.ReadDir — a readdir(2)
// syscall. A context cannot cancel it: a thread parked in an uninterruptible
// filesystem wait is not reachable from userspace, so "pass a ctx" would add a
// parameter that never fires. The only mechanism that actually bounds the wait
// is to run the syscall on a throwaway goroutine and stop waiting for it. That
// is what awaitArchiveScanLocked does.
//
// WHY 5s. The directory being scanned is the local config archive, which the
// retention policy caps at max-archives entries (default 10) — a readdir of it
// costs microseconds on any healthy storage. 5s is more than three orders of
// magnitude of headroom, so the budget cannot fire on a merely loaded disk; it
// fires only when the filesystem has genuinely stopped answering. It is also
// short relative to daemon bring-up: the boot apply runs before the gRPC/REST/
// CLI listeners start (daemon PHASE 4 precedes PHASE 5), so this is the most
// bring-up can be delayed by an unresponsive archive filesystem — once, not per
// commit (see archiveScanCh).
//
// Overridable for tests only.
var archiveScanBudget = 5 * time.Second

// archiveScanResult is one completed archive-directory scan: the highest
// on-disk sequence number, or the error that made it unknowable.
type archiveScanResult struct {
	seq uint64
	err error
}

// awaitArchiveScanLocked returns the result of an archive-directory scan of
// dir, waiting at most archiveScanBudget for it. ok is false when the budget
// expired with no result — the on-disk max is UNKNOWN, exactly as it is after a
// genuine read error, and callers must treat it that way.
//
// The caller MUST hold s.mu for WRITING: this reads and stores the pending-scan
// fields. It deliberately keeps the lock across the wait (bounded by the budget)
// rather than dropping and re-taking it — see #6403, which established that
// widening this critical section around the archive WRITE is the hazard, while
// the scan+claim belongs inside it: releasing s.mu here would let a concurrent
// SetArchiveConfig switch archiveDir out from under a seed the caller is about
// to store against the old dir.
//
// Two paths:
//
//   - No scan outstanding for dir: launch one on a throwaway goroutine and wait
//     up to the budget. The goroutine gets a buffered channel and the
//     already-sampled directory reader, so it never blocks on the send and never
//     touches Store state or a package var — it cannot race with anything, and
//     abandoning it is safe.
//   - A scan for dir is already outstanding (a previous call abandoned it at the
//     budget): poll it WITHOUT blocking. A caller must not pay a second full
//     budget for a filesystem already known to be unresponsive, so this returns
//     ok=false immediately when the earlier scan still has not landed. When it
//     HAS landed, its result is consumed here — that is the retry the reseed
//     contract promises, arriving on the first call after the filesystem
//     recovers rather than needing a fresh scan.
//
// The pending scan is keyed by dir: a call for a DIFFERENT dir drops the
// reference and launches its own scan (the abandoned goroutine still completes
// into its buffered channel and exits). A scan is therefore leaked at most once
// per distinct directory, never once per commit.
func (s *Store) awaitArchiveScanLocked(dir string) (archiveScanResult, bool) {
	if s.archiveScanCh != nil && s.archiveScanDir == dir {
		select {
		case res := <-s.archiveScanCh:
			s.archiveScanCh = nil
			s.archiveScanDir = ""
			return res, true
		default:
			return archiveScanResult{}, false
		}
	}

	// Sample the reader seam HERE, on the goroutine that holds the lock, and
	// hand it to the scan — see maxArchiveSeqWith.
	read := archiveDirReader
	ch := make(chan archiveScanResult, 1)
	s.archiveScanCh = ch
	s.archiveScanDir = dir
	go func() {
		seq, err := maxArchiveSeq(read, dir)
		ch <- archiveScanResult{seq: seq, err: err}
	}()

	timer := time.NewTimer(archiveScanBudget)
	defer timer.Stop()
	select {
	case res := <-ch:
		s.archiveScanCh = nil
		s.archiveScanDir = ""
		return res, true
	case <-timer.C:
		// Abandon the scan. The goroutine keeps ch (buffered, capacity 1), so it
		// completes and exits on its own whenever the filesystem answers, and the
		// reference retained in s.archiveScanCh lets the next call collect it.
		return archiveScanResult{}, false
	}
}

// maxArchiveSeq returns the highest config-<ts>.<seq>.conf sequence number
// present in dir. It returns a non-nil error when the directory is UNREADABLE,
// distinct from a readable directory that holds no well-formed archive (which
// returns 0, nil). The caller MUST NOT treat a scan error as an empty
// directory: seeding the monotonic counter to 0 on a transient failure would
// pin it below the on-disk max and prune every fresh archive as stale
// (#6396 Codex MINOR 4). Reached from SetArchiveConfig / the archiving commit
// path via awaitArchiveScanLocked, which seeds archiveSeq.
//
// #6776: the directory reader is passed in rather than read from the
// archiveDirReader package var, because this now runs on a throwaway scan
// goroutine. The seam must be sampled ONCE on the goroutine that holds s.mu and
// handed in — a test that restores the seam while an abandoned scan is still
// parked in readdir(2) would otherwise be a data race on the package var.
func maxArchiveSeq(read func(string) ([]os.DirEntry, error), dir string) (uint64, error) {
	entries, err := read(dir)
	if err != nil {
		return 0, err
	}
	var maxSeq uint64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if seq, ok := parseArchiveSeq(e.Name()); ok && seq > maxSeq {
			maxSeq = seq
		}
	}
	return maxSeq, nil
}

// QuiesceArchival fences and drains the async auto-archive writers so a
// factory-reset caller can guarantee the archive directory it is about to erase
// is not recreated by a resumed writer (#5869). Auto-archive launches a
// fire-and-forget writer goroutine per commit (commitWithDescriptionLocked);
// the #5281 terminal reset generation gates the daemon's config writers but NOT
// this configstore-owned goroutine, so a writer that resumes after
// FactoryResetArchiveDir removed /var/lib/xpf/archive would MkdirAll it again
// and drop a config-<ts>.<seq>.conf snapshot of the PRIOR tenant's full config
// text (cleartext IKE PSKs, WireGuard keys, SNMP communities) — zeroize secret
// residue on a re-tenanted device. QuiesceArchival closes that window in two
// steps:
//
//  1. Set the archive fence under s.mu, so no NEW writer is launched by a later
//     commit (the launch guard reads it under the same lock) and an
//     already-launched writer that has not yet written no-ops.
//  2. Wait for every in-flight writer that has already passed the fence check
//     (a mid-write writer executing writeArchive's MkdirAll + atomic write) to
//     finish, so none is still running when the caller erases the archive
//     directory. This JOIN is what defeats the write-after-wipe race the fence
//     alone cannot: a writer already past the fence check would otherwise
//     recreate the archive concurrently with, or after, the wipe.
//
// The Add/Wait ordering is race-free: every archiveWG.Add(1) runs under s.mu
// guarded by !archiveFenced, and this method sets archiveFenced under s.mu
// before Wait, so the WaitGroup counter can never rise from zero concurrently
// with Wait. It is idempotent and a no-op when no writer is outstanding. The
// daemon's factory-reset transaction (daemon.factoryReset) calls it AFTER
// entering the terminal reset generation (which blocks new commits) and BEFORE
// the wipe, so once it returns the archive directory can be erased with no
// writer left to recreate it.
func (s *Store) QuiesceArchival() {
	s.mu.Lock()
	s.archiveFenced.Store(true)
	s.mu.Unlock()
	s.archiveWG.Wait()
}

// ResumeArchival clears the archive fence set by QuiesceArchival (#5869). It is
// called ONLY on the fail-closed recoverable-wipe path: daemon.factoryReset
// exits the terminal reset generation on a wipe error so the box stays up and
// normal config work resumes, and without re-enabling archival a failed zeroize
// would permanently disable config archival on a still-running daemon. On a
// SUCCESSFUL wipe the daemon is stopped, so the fence is deliberately left
// latched and this is never called.
func (s *Store) ResumeArchival() {
	s.archiveFenced.Store(false)
}

// ErrRescueSaveFenced reports that a factory reset has fenced rescue.conf
// writers. An explicit rescue-save command must report this state instead of
// claiming a safety net was written when it was not.
var ErrRescueSaveFenced = errors.New("factory reset in progress: rescue configuration saves are rejected")

// ErrRescueSaveNoCommittedConfig reports that there is no non-empty committed
// configuration to save as the rescue configuration.
var ErrRescueSaveNoCommittedConfig = errors.New("no non-empty committed configuration to save as rescue")

// ErrRescueSaveSuperseded reports that a rescue save was displaced by a
// newer rescue operation (a later save or a DeleteRescueConfig) while it
// was in flight, so it did not write rescue.conf (#14722 D18-05). It is
// distinct from ErrRescueSaveFenced: the save was admitted, then lost
// the race for the file. Callers that map ErrRescueSaveFenced to a
// failed-precondition response should do the same for this error rather
// than reporting a save that never landed as a server failure.
var ErrRescueSaveSuperseded = errors.New("rescue configuration save superseded by a newer rescue operation")

// ErrRescueDeleteSuperseded reports that a newer rescue operation applied
// before DeleteRescueConfig could unlink the file.
var ErrRescueDeleteSuperseded = errors.New("rescue configuration deletion superseded by a newer rescue operation")

// rescueDeleteClaimBarrier is a test seam invoked by DeleteRescueConfig
// after claiming its generation under s.mu and before taking rescueMu.
// Production is a no-op. It exposes the claim-to-lock window (#17825)
// that rescueWriteBarrier cannot exercise.
var rescueDeleteClaimBarrier = func() {}

// rescueWriteBarrier is a test seam invoked by SaveRescueConfig after it has
// registered in rescueWG and before its durable write. Production is a no-op.
var rescueWriteBarrier = func() {}

// QuiesceRescueWrites fences and drains rescue.conf saves before a factory
// reset erases the file (#10769 d05-F8). The fence is set under s.mu so the
// check+WaitGroup Add in SaveRescueConfig cannot race with Wait: every save
// that registered before this lock is acquired is joined, and every later save
// is rejected with ErrRescueSaveFenced. This closes both the in-wipe race and
// the post-wipe stop-grace window.
func (s *Store) QuiesceRescueWrites() {
	s.mu.Lock()
	s.rescueFenced.Store(true)
	s.mu.Unlock()
	s.rescueWG.Wait()
}

// ResumeRescueWrites clears the rescue-save fence only when a factory-reset
// wipe fails and the daemon remains available for normal operation. Successful
// resets leave it latched for the daemon's remaining lifetime.
func (s *Store) ResumeRescueWrites() {
	s.rescueFenced.Store(false)
}

// ArchiveConfig saves a timestamped copy of the active config. The active
// text and the timestamp are captured together under the lock so the
// written archive matches the config that was active at the call (#3441 H4),
// then the actual write happens off-lock via writeArchive.
//
// #6185: this SYNCHRONOUS archive path honors the #5869/#6182 archive fence
// exactly like the async auto-archive launch guard. It has zero production
// callers today, but if it is ever wired to an operator command (e.g.
// `request system configuration archive`) an unfenced call could run AFTER a
// factory reset (zeroize) has set the fence and erased the archive directory —
// writeArchive would MkdirAll it back and drop a config-<ts>.<seq>.conf
// snapshot of the PRIOR tenant's full config text (cleartext IKE PSKs,
// WireGuard keys, SNMP communities) on a re-tenanted device, reopening the
// exact residue #5869 closed for the async path. So it (1) no-ops when the
// fence is set and (2) registers itself in archiveWG when it is not, so a
// concurrent QuiesceArchival JOINs an in-flight synchronous write before the
// wipe — the fence alone cannot close the write-after-wipe window.
func (s *Store) ArchiveConfig(archiveDir string, maxArchives int) error {
	// Capture the fence check, the seed scan, the text, timestamp, the monotonic
	// seq AND the writer registration (archiveWG.Add) together under the store
	// WRITE lock. The seq/ts capture matches the commit path (#3441 H4, Codex
	// MAJOR): the previous code called time.Now() AFTER releasing the lock, an
	// ordering race that could mislabel the archive relative to a concurrent
	// commit.
	//
	// #6403: hold the WRITE lock (not RLock) across the seed scan + seq claim,
	// and seed the shared monotonic counter from THIS dir's on-disk max BEFORE
	// claiming a seq, so the archive we write always outranks every pre-existing
	// archive in the same dir. Two coupled hazards this closes:
	//
	//   1. Off-lock reseed overtakes the claimed seq. Under the old RLock the
	//      seq was claimed and the lock released, then the actual write ran
	//      off-lock. A concurrent SetArchiveConfig (write lock) that switched to
	//      a dir with a higher on-disk max reseeds archiveSeq UPWARD; because
	//      the shared counter is process-global, a subsequent writer to THIS dir
	//      would then claim a seq far above ours, and rotateArchives (#5523
	//      seq-ordered retention) prunes our fresh-but-low-seq archive as stale.
	//      Claiming under the write lock makes the seed+claim mutually exclusive
	//      with that reseed — the counter cannot be bumped between our seed and
	//      our claim, and two concurrent ArchiveConfig calls no longer race the
	//      Load→Store→Add seed as they could under a shared RLock.
	//   2. Stale shared counter vs THIS dir. archiveSeq tracks whatever dir
	//      SetArchiveConfig last seeded (possibly a different or empty dir), so
	//      it can sit BELOW the on-disk max of the dir passed here — which is a
	//      PARAMETER, decoupled from s.archiveDir. Writing at that low seq drops
	//      a below-max archive that rotateArchives immediately prunes as stale.
	//      Seeding from archiveDir here — monotonic-up, mirroring
	//      ensureArchiveSeededLocked / #6404 for the commit path — guarantees the
	//      claimed seq outranks the dir's existing contents.
	//
	// The seed scan is a bounded ReadDir under the lock, exactly what the commit
	// path already does via ensureArchiveSeededLocked; only the WRITE stays
	// off-lock (below), so a long archival I/O still never blocks
	// reconcile/QuiesceArchival (#6185) — the lock-widening #6403 warns against
	// is holding s.mu across the WRITE, not this scan+claim.
	//
	// #6185: the fence read and the Add(1) run under s.mu guarded by
	// !archiveFenced, exactly like the async launch guard, so the Add/Wait
	// ordering stays race-free: QuiesceArchival sets archiveFenced under s.mu
	// (write lock) before it Wait()s, and that write lock is mutually exclusive
	// with the lock we hold here — so a concurrent QuiesceArchival either
	// observes this writer in archiveWG and JOINs it (we Added before it took
	// the lock) or sets the fence first and we no-op (we read fenced=true and
	// never Add). The counter can never rise from zero concurrently with Wait.
	s.mu.Lock()
	if s.archiveFenced.Load() {
		// A factory reset is erasing the archive directory; do not recreate it.
		s.mu.Unlock()
		return nil
	}
	// #6403: seed the shared counter from THIS dir before claiming the seq.
	// #6776: bounded by archiveScanBudget — this is the "bounded ReadDir under
	// the lock" the comment above promises, which before #6776 it was not. A
	// budget expiry is reported to this SYNCHRONOUS caller as an error, the same
	// as a genuine read error below: both leave the on-disk max unknown, so the
	// caller must learn it could not safely archive.
	scan, ok := s.awaitArchiveScanLocked(archiveDir)
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("archive seq reseed scan of %s: did not complete within %s",
			archiveDir, archiveScanBudget)
	}
	if seed, err := scan.seq, scan.err; err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// A genuine scan error (mount/permission) leaves the on-disk max
			// UNKNOWN, so a claimed seq cannot be guaranteed to outrank the
			// dir's contents; writing anyway could drop a below-max archive that
			// rotateArchives prunes as stale. Fail the SYNCHRONOUS call so the
			// caller learns it could not safely archive, and register NO writer
			// in archiveWG (none runs). A nonexistent dir is NOT an error — first
			// use holds no pre-existing archives, so seq 0 is correct and
			// writeArchive's MkdirAll creates the dir.
			s.mu.Unlock()
			return fmt.Errorf("archive seq reseed scan of %s: %w", archiveDir, err)
		}
	} else if seed > s.archiveSeq.Load() {
		s.archiveSeq.Store(seed)
	}
	data := s.active.Format()
	ts := time.Now()
	seq := s.archiveSeq.Add(1)
	s.archiveWG.Add(1)
	s.mu.Unlock()
	// The write happens off-lock (writeArchive never touches s.mu, so a
	// concurrent QuiesceArchival Wait()ing on archiveWG cannot deadlock on the
	// store lock), and Done fires only after it completes so the JOIN covers
	// the whole MkdirAll + atomic write.
	defer s.archiveWG.Done()
	// #6185: the same test-only seam the async writer uses, letting a test hold
	// this synchronous writer MID-FLIGHT (past the fence check) to prove
	// QuiesceArchival JOINS it before a wipe. Production is a no-op.
	archiveWriteBarrier()
	return writeArchive(archiveDir, maxArchives, data, ts, seq)
}

// writeArchive writes the captured config text to a uniquely-named archive
// file and rotates old archives. data, ts and seq are immutable values
// captured by the caller under the store lock; writeArchive never reads
// shared store state, so it is safe to call from the async auto-archive
// goroutine.
//
// #3441 H4: the filename is config-<ts>.<seq>.conf — a
// nanosecond-resolution timestamp PLUS a monotonic per-process sequence
// number (Codex MAJOR fix). The timestamp alone is not a unique key: two
// successive commits (serialized by the store mutex, so never concurrent)
// can still format the SAME wall-clock nanosecond under a coarse clock or
// an NTP step-back, and the later atomic write would overwrite the earlier
// archive. The seq always advances, so the filename is unique even on an
// identical timestamp. The ts is kept first so a human `ls` reads
// chronologically; retention order does NOT rely on that lexical order —
// rotateArchives prunes by the parsed seq (#5523 C179-060), which is robust
// to a backward wall-clock step that a ts-lexical sort would mis-order.
func writeArchive(archiveDir string, maxArchives int, data string, ts time.Time, seq uint64) error {
	// Owner-only 0700 (#4056): the archive directory holds only timestamped
	// copies of the full config text (each with cleartext secrets), so it
	// must not be world-traversable. MkdirAll does not chmod an existing
	// dir, so an upgrade keeps its old mode; the archive FILES are 0600
	// regardless, which is the load-bearing protection.
	if err := os.MkdirAll(archiveDir, 0700); err != nil {
		return fmt.Errorf("create archive dir: %w", err)
	}

	filename := fmt.Sprintf("config-%s.%020d.conf", ts.Format("20060102-150405.000000000"), seq)
	path := filepath.Join(archiveDir, filename)
	// AtomicGeneratedConfig (#1894): archives are best-effort history
	// copies — atomic so a crash never leaves a torn archive, but not
	// worth an fsync.
	//
	// Owner-only 0600 (#4056): an archive is the full committed config TEXT
	// with cleartext secret leaves (IKE PSK, auth keys); 0644 leaked them to
	// any local user.
	if err := rbWriteFileAtomic(path, []byte(data), 0600); err != nil {
		return fmt.Errorf("write archive: %w", err)
	}

	slog.Info("config archived", "path", path)

	// Rotate old archives. A failed scan/removal means retention is incomplete,
	// so surface it to the caller instead of reporting a full success.
	if maxArchives > 0 {
		if err := rotateArchives(archiveDir, maxArchives); err != nil {
			return fmt.Errorf("rotate archives: %w", err)
		}
	}
	return nil
}

// RollbackHistoryDegraded reports whether the most recent commit failed to
// durably persist its text rollback history files (#3441 L1). The commit
// itself still succeeded — the canonical active config persisted via the
// #1799 path — but loadRollbackHistory would read a stale/lossy history
// after a restart. Surfaced so callers (status/health) can report the loss
// instead of it being warning-only.
func (s *Store) RollbackHistoryDegraded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rollbackPersistDegraded
}

// ArchiveDegraded reports whether the latest auto-archive attempt failed.
// The active config commit itself succeeded; only its best-effort archive
// copy was lost. A fully-successful later archive (including rotation) clears
// the bit.
func (s *Store) ArchiveDegraded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.archivePersistDegraded
}

// ArchiveFailureCount returns the cumulative number of failed auto-archive
// attempts since this process started. Success clears ArchiveDegraded but
// never rewinds this monotonic counter.
func (s *Store) ArchiveFailureCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.archiveFailureCount
}

// noteArchiveResultLocked records the completion of an archive attempt.
// The caller holds s.mu. Health updates are fenced against the newest SETTLED
// attempt (archiveSettledAttempt) rather than the newest launched attempt
// (#19954): a pending newer launch does not mask an earlier completed failure,
// while a later completion still heals degradation and an older late completion
// cannot regress a newer settled outcome.
func (s *Store) noteArchiveResultLocked(attempt uint64, err error) {
	if err != nil {
		s.archiveFailureCount++
	}
	if attempt <= s.archiveSettledAttempt {
		return
	}
	s.archiveSettledAttempt = attempt
	if err == nil {
		s.archivePersistDegraded = false
		return
	}
	if !s.archivePersistDegraded {
		s.journalLog(&JournalEntry{
			Action:    "archive_persist_error",
			Detail:    "auto-archive scan, write, or rotation failed; the committed config copy is missing or retention is incomplete",
			Principal: "system:configstore",
		})
	}
	s.archivePersistDegraded = true
}

// JournalPermsDegraded reports whether journal permission repair is in a
// failed state: a pre-0600 segment could not be tightened and
// world-readable history (which may carry operator free text) may still be
// exposed (#9898 F-113). Poll-through to the journal, which owns the state
// and retries the repair on every use; getter-only like
// RollbackHistoryDegraded (non-critical degradation does not trip /health).
func (s *Store) JournalPermsDegraded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.journal.PermRepairDegraded()
}

// JournalLegacyScrubDegraded reports whether the #15143 legacy-payload
// scrub is in a failed state: a pre-#1896 journal segment could not be
// rewritten or purged and may still carry cleartext api-auth
// credentials. Poll-through to the journal like JournalPermsDegraded.
func (s *Store) JournalLegacyScrubDegraded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.journal.LegacyScrubDegraded()
}

// rotateArchives keeps at most maxArchives recognized XPF snapshots and leaves
// unrelated files in a shared archive directory untouched. A failed scan or
// removal is returned so an archive is not reported healthy when retention
// could not be completed.
func rotateArchives(dir string, maxArchives int) error {
	entries, err := archiveRotateDirReader(dir)
	if err != nil {
		return fmt.Errorf("scan archive directory for rotation: %w", err)
	}

	var archives []string
	for _, e := range entries {
		if !e.IsDir() && isXPFConfigArchiveSnapshot(e.Name()) {
			archives = append(archives, e.Name())
		}
	}

	if len(archives) <= maxArchives {
		return nil
	}

	// Sort by the monotonic per-filename SEQ (#5523 C179-060), NOT lexically by
	// filename. The name is config-<ts>.<seq>.conf with the ts FIRST, so a
	// lexical sort is ts-dominated: a backward wall-clock step (an NTP
	// correction) makes the NEWEST commit format an EARLIER ts and sort first,
	// so the ts-lexical prune would evict that newest archive as if it were the
	// oldest. The seq always advances in commit order — and SetArchiveConfig
	// seeds it across restarts, so it is globally monotonic — hence seq order is
	// the true retention order. A legacy pre-sequence archive has no parseable
	// seq and sorts as oldest (pruned first), with lexical tiebreaks among legacy
	// names and among equal sequences.
	sort.Slice(archives, func(i, j int) bool {
		si, oki := parseArchiveSeq(archives[i])
		sj, okj := parseArchiveSeq(archives[j])
		if oki != okj {
			// A parseable seq always outranks a legacy name, so the legacy one
			// sorts first as oldest.
			return okj
		}
		if oki && okj && si != sj {
			return si < sj
		}
		return archives[i] < archives[j]
	})

	// Remove oldest. Concurrent commits can race to remove the same file;
	// archiveRemoveErr suppresses the benign loser-side ENOENT.
	var removeErrors []error
	for _, name := range archives[:len(archives)-maxArchives] {
		path := filepath.Join(dir, name)
		if err := archiveRemoveErr(path); err != nil {
			slog.Warn("failed to remove old archive", "path", path, "err", err)
			removeErrors = append(removeErrors, fmt.Errorf("remove old archive %s: %w", path, err))
		}
	}
	return errors.Join(removeErrors...)
}

// archiveRemoveErr removes a single rotated archive file and returns the error
// that warrants a warning, or nil when the file was removed or was already
// gone.
//
// ENOENT-tolerant (#4689, mirroring the #3441 L3 cleanupRollbackFiles
// pattern): rotateArchives is spawned per commit and reads the archive
// directory without a per-store archive lock, so two rapid back-to-back
// commits can each pick the same oldest archive and race to remove it. The
// loser's os.Remove then fails with ENOENT — a benign already-gone, not a real
// cleanup failure — so it is suppressed. Any other error (e.g. EACCES) is
// still returned so the caller logs it.
func archiveRemoveErr(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// rescuePath returns the path for the rescue configuration file. The base name
// is RescueConfigBase (KEEP IN SYNC): the factory-reset wipe's ownership-scoped
// top-level match (#5768) deletes exactly this name.
func (s *Store) rescuePath() string {
	return filepath.Join(filepath.Dir(s.filePath), RescueConfigBase)
}

// SaveRescueConfig saves the active config as rescue configuration.
//
// #11803: a save is rejected with ErrRescueSaveNoCommittedConfig if the active
// config has never been committed or its formatted text is empty; an operator
// rescue command must not replace the last good copy with bootstrap state.
// #10769 d05-F8: the save honors the rescue fence set by QuiesceRescueWrites
// at the start of a factory reset. A fenced save is REJECTED with
// ErrRescueSaveFenced — never a silent no-op, because this is an explicit
// operator command and reporting success without writing would lie about the
// safety net — and an unfenced save registers itself in rescueWG so a
// concurrent QuiesceRescueWrites JOINs it before the wipe erases rescue.conf.
// The fence read, generation claim and Add(1) run under s.mu's write lock:
// exclusivity prevents concurrent saves from racing on rescueSeq, and also
// ensures QuiesceRescueWrites either observes this save in rescueWG or sets
// the fence first so this save rejects — the counter cannot rise from zero
// concurrently with Wait. Only the WRITE itself runs off-lock, so a long
// durable write never blocks reconcile/QuiesceRescueWrites (#6185).
//
// #14722 D18-05: the save also claims a rescue generation under s.mu
// (together with the snapshot above) and, after rescueWriteBarrier,
// takes rescueMu and refuses to write if it has been superseded — a
// DeleteRescueConfig claimed/applied a later generation (in-flight
// save must not resurrect a deleted rescue.conf) or a newer save has
// already claimed/written (stale snapshot must not overwrite it). A
// superseded save reports ErrRescueSaveSuperseded; it never writes.
// A save started after the delete claims a later generation and
// legitimately recreates rescue.conf if it applies after the delete.
// If it applies first, DeleteRescueConfig observes its newer applied
// generation and skips its unlink (#17825).
func (s *Store) SaveRescueConfig() error {
	s.mu.Lock()
	if s.rescueFenced.Load() {
		// A factory reset is erasing (or has erased) rescue.conf; do not
		// recreate it.
		s.mu.Unlock()
		return fmt.Errorf("save rescue config: %w", ErrRescueSaveFenced)
	}
	data := s.active.Format()
	if !s.everCommitted || strings.TrimSpace(data) == "" {
		// A rescue save is a safety net, not a way to replace the last good
		// copy with a fresh bootstrap tree or an empty configuration.
		s.mu.Unlock()
		return fmt.Errorf("save rescue config: %w", ErrRescueSaveNoCommittedConfig)
	}
	// #14722 D18-05: claim this save's generation together with the data
	// snapshot, the fence check and the rescueWG registration, so
	// generation order matches snapshot order and a concurrent
	// DeleteRescueConfig (which claims its generation under s.mu)
	// orders unambiguously against this save.
	s.rescueSeq++
	myGen := s.rescueSeq
	s.rescueWG.Add(1)
	s.mu.Unlock()
	defer s.rescueWG.Done()
	rescueWriteBarrier()

	// #14722 D18-05: serialize rescue.conf writers among themselves.
	// rescueMu is taken AFTER the barrier so a writer held at the
	// barrier never blocks a concurrent writer or deleter from
	// superseding it. DeleteRescueConfig also takes rescueMu (for its
	// applied-generation bump and, since #16783, its unlink), but a
	// writer held at the barrier has not yet taken rescueMu, so the
	// delete still supersedes it without waiting for it.
	s.rescueMu.Lock()
	defer s.rescueMu.Unlock()
	if myGen <= s.rescueAppliedGen || myGen < s.rescueSeqSnapshot() {
		// A delete or a newer save claimed/applied a later generation
		// while this save was in flight. Writing now would resurrect
		// a rescue.conf the operator deleted or overwrite the newer
		// save with this stale snapshot.
		return fmt.Errorf("save rescue config: %w", ErrRescueSaveSuperseded)
	}

	path := s.rescuePath()
	// DurableState (#1894): the rescue config is the operator's
	// explicitly-requested safety net — it must survive power loss.
	//
	// Owner-only 0600 (#4056): rescue.conf is the full active config TEXT
	// with cleartext secret leaves (IKE PSK, auth keys, SNMP community);
	// 0644 exposed them to any local user. The daemon owns the file, so
	// LoadRescueConfig still reads it back.
	if err := fsatomic.WriteFileDurable(path, []byte(data), 0600); err != nil {
		return fmt.Errorf("save rescue config: %w", err)
	}
	s.rescueAppliedGen = myGen
	slog.Info("rescue configuration saved", "path", path)
	return nil
}

// DeleteRescueConfig removes the rescue configuration unless a newer rescue
// operation has already applied, in which case it returns
// ErrRescueDeleteSuperseded and leaves the newer state intact. The removal is
// a DURABLE transition (#5197 A4-b1-F10). SaveRescueConfig
// persists rescue.conf through fsatomic.WriteFileDurable (temp + fsync +
// rename + parent-dir fsync), so the delete must match that dir-sync
// discipline — mirroring DB.DeleteConfirm (#4864). A bare os.Remove is not
// durable: after a successful unlink the directory-entry removal lives only in
// the page cache, so a power loss in that window can replay the deleted
// rescue.conf on reboot. rescue.conf is the full active config TEXT with
// cleartext secret leaves (IKE PSK, SNMP community, auth-keys, #4056), so a
// resurrected copy re-exposes secrets the operator explicitly deleted. fsync
// the parent directory after the unlink so the removal survives power loss.
// Routes through fsatomic.RemoveDurable (#17283), which unconditionally fsyncs
// the parent directory even on ENOENT (#5835) so a retry after an unlink-ok /
// dir-sync-failed call cannot launder an undurable deletion into "no rescue
// configuration exists".
//
// #14722 D18-05: the delete first claims a rescue generation under
// s.mu. That claim fences any older save still in flight, so it cannot
// recreate rescue.conf after the delete returns. rescueAppliedGen is
// advanced only after the unlink and directory sync succeed; a failed
// delete attempt does not count as an applied rescue operation. The
// generation claim does not wait for an in-flight save's durable write,
// so the delete succeeds promptly even during a save held at
// rescueWriteBarrier.
//
// #16783: rescueMu covers the generation check, unlink and dir fsync. If
// a later-generation save applies before this delete gets rescueMu,
// #17825's generation check skips the unlink; if the delete gets the
// lock first, it applies before that later save writes. Thus a save
// cannot report success and then be removed by an older delete. This
// does not deadlock against a save held at rescueWriteBarrier: that
// writer has not yet taken rescueMu, so the delete still succeeds
// promptly; the writer is superseded when it later checks the generation
// claim. The cost is that a delete now waits for a save already inside its
// critical section to finish its write — the same serialization saves
// already have among themselves.
func (s *Store) DeleteRescueConfig() error {
	path := s.rescuePath()
	// #14722 D18-05: claim the delete's generation under s.mu BEFORE
	// unlinking. This fences saves with an earlier claimed generation
	// while the delete is in flight. A save claiming a later generation
	// recreates rescue.conf if it applies after this delete; if it applies
	// first, the higher applied generation makes this delete skip its
	// unlink (#17825). Once the delete's unlink and directory sync succeed,
	// record its generation as applied, under rescueMu. Holding rescueMu
	// through the unlink and dir fsync orders the delete against a writer
	// already inside its critical section. It does not wait on a writer
	// held at rescueWriteBarrier because that writer has not yet taken
	// rescueMu.
	s.mu.Lock()
	s.rescueSeq++
	myGen := s.rescueSeq
	s.mu.Unlock()
	rescueDeleteClaimBarrier()
	s.rescueMu.Lock()
	defer s.rescueMu.Unlock()
	if myGen < s.rescueAppliedGen {
		// A newer rescue operation applied while this delete was between
		// claiming its generation and taking rescueMu. Do not remove state
		// that was saved successfully after this delete began (#17825).
		slog.Info("rescue configuration deletion superseded",
			"path", path, "generation", myGen, "applied_generation", s.rescueAppliedGen)
		return fmt.Errorf("delete rescue config: %w", ErrRescueDeleteSuperseded)
	}
	existed, err := fsatomic.RemoveDurable(path)
	if err != nil {
		return fmt.Errorf("delete rescue config: %w", err)
	}
	if !existed {
		return fmt.Errorf("no rescue configuration exists")
	}
	if myGen > s.rescueAppliedGen {
		s.rescueAppliedGen = myGen
	}
	slog.Info("rescue configuration deleted", "path", path)
	return nil
}

// rescueSeqSnapshot returns the latest claimed rescue generation. It
// takes s.mu because rescueSeq is only mutated under s.mu; it is never
// called while holding s.mu.
func (s *Store) rescueSeqSnapshot() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rescueSeq
}

// LoadRescueConfig returns the rescue configuration text, or "" if none.
func (s *Store) LoadRescueConfig() (string, error) {
	path := s.rescuePath()
	// #8597 (muse-004 K70): the rescue config is a configuration TEXT and gets
	// the same ceiling every other configuration ingress gets. Not named by the
	// finding, which listed two sites; a census of os.ReadFile in this package
	// found six.
	data, err := ReadBoundedFile(path, MaxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read rescue config: %w", err)
	}
	return string(data), nil
}

// LoadRescueConfigRedacted returns the rescue configuration text with secret
// leaves masked by config.SecretDataPlaceholder, for the on-box CLI display
// path (#4099). rescue.conf is the full active config TEXT with cleartext
// secret leaves (#4056), so `show system configuration rescue` — a PermView
// command — would otherwise leak IKE PSKs, SNMP communities and auth-keys to a
// read-only / config-viewer login class exactly as the raw-AST `show
// configuration` renderers did before they were routed through the #4051
// RedactedClone path. This reparses the saved text into an AST, redacts a
// clone, and re-renders it as hierarchical text. It fails CLOSED: an empty
// file returns "" (no rescue config), and a parse failure returns an error
// rather than falling back to the cleartext bytes, so a malformed rescue file
// can never leak a secret.
//
// The parse-failure error is deliberately GENERIC: config.ParseError.Error()
// embeds ParseError.Message, which the lexer/parser can populate with the
// OFFENDING TOKEN VALUE (e.g. an unterminated `pre-shared-key "SECRET…`). If
// that token were echoed back to the VIEW-only CLI caller it would defeat the
// whole "never leak a secret" guarantee, so the returned error carries only
// the position (Line/Column are ints and cannot hold a token) — never the
// ParseError itself, its .Message, or any token text (#4099 Copilot follow-up).
func (s *Store) LoadRescueConfigRedacted() (string, error) {
	text, err := s.LoadRescueConfig()
	if err != nil {
		return "", err
	}
	if text == "" {
		return "", nil
	}
	tree, parseErr := parseRescueContent(text)
	if parseErr != nil {
		position := parseErr.(rescueParseError)
		return "", fmt.Errorf("rescue configuration is malformed and cannot be safely displayed "+
			"(parse failed at line %d, column %d)", position.line, position.column)
	}
	return tree.RedactedClone().Format(), nil
}
