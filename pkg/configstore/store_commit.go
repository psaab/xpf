package configstore

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/termsafe"
)

// isPostRenameDurabilityFailure reports whether err is fsatomic's
// post-rename directory-fsync failure (#5185). At that point the NEW
// content is already VISIBLE on disk (a daemon restart would load it),
// only its durability across power loss is unknown — categorically
// different from a pre-rename failure, which leaves the OLD content intact.
// The commit paths use it to converge to the new content on a post-rename
// failure instead of reporting a clean rejection while the new content is
// durable on disk (durable(C) != in-memory/applied(A)).
func isPostRenameDurabilityFailure(err error) bool {
	var e *fsatomic.PostRenameSyncError
	return errors.As(err, &e)
}

// Rollback/archive persistence seams (#3441, following the #1916
// pkg/api/tls_test.go pattern). Production code must never mutate these;
// tests override them to record durability calls (so a test fails RED if a
// WriteFileDurable is downgraded to atomic or a SyncDir is dropped) and to
// inject write failures. nil-free: each aliases the real fsatomic writer.
var (
	rbWriteFileDurable = fsatomic.WriteFileDurable
	rbWriteFileAtomic  = fsatomic.WriteFileAtomic
	rbSyncDir          = fsatomic.SyncDir
	rbRemove           = os.Remove
	// rbReadBoundedFile routes ONLY DB.ReadConfirm's bounded read (#9887:
	// transient-read-error coverage for the armed-timer removal gate). Every
	// other ReadBoundedFile caller uses the func directly; tests scope the
	// override to confirm.json by basename, as installConfirmDeleteSeams does.
	rbReadBoundedFile = ReadBoundedFile
)

// archiveWriteBarrier is a test-only seam (#5869) invoked AFTER the archive
// fence check and BEFORE the actual write by BOTH archive writers: the async
// auto-archive goroutine and the synchronous Store.ArchiveConfig path (#6185).
// Production is a no-op. A test overrides it to hold a writer MID-FLIGHT —
// deliberately PAST the fence check, so the fence cannot mask it — to prove
// QuiesceArchival JOINS an in-flight writer (not merely fences future ones)
// before a factory reset erases the archive directory. Never mutated by
// production code.
var archiveWriteBarrier = func() {}

type commitConfirmedCrashStage string

const (
	commitConfirmedStageRecord  commitConfirmedCrashStage = "record"
	commitConfirmedStageActive  commitConfirmedCrashStage = "active"
	commitConfirmedStagePromote commitConfirmedCrashStage = "promote"
	commitConfirmedStageJournal commitConfirmedCrashStage = "journal"
	commitConfirmedStageHistory commitConfirmedCrashStage = "rollback"
	commitConfirmedStageArm     commitConfirmedCrashStage = "arm"
	commitConfirmedStageBind    commitConfirmedCrashStage = "bind"
)

// commitConfirmedCrashHook is a package-local fault seam used to emulate a
// process crash between durable commit-confirmed stages. Production leaves it
// nil; callers must never install it outside tests.
var commitConfirmedCrashHook func(commitConfirmedCrashStage)

func runCommitConfirmedCrashHook(stage commitConfirmedCrashStage) {
	if commitConfirmedCrashHook != nil {
		commitConfirmedCrashHook(stage)
	}
}

// maxCommitDescriptionBytes bounds the operator-supplied commit description
// (the `commit comment` text) that is recorded verbatim in the in-memory
// history entry and the durable JSONL audit journal.
//
// #4891: an unbounded description marshals into a single oversized JSONL line.
// The journal's bounded reverse-tail scanner (journal.maxTailLineBytes, 16 MiB)
// treats any line past its cap as a poisoned newline-free fragment and discards
// it — so an oversized-but-valid commit record would VANISH from bounded
// history / `show system commit` views after allocating memory and disk
// proportional to its size. 4 KiB is far above any human-authored commit
// comment while keeping every journal line orders of magnitude below the
// tail-scanner cap. Enforced strictly on the operator commit path (fail the
// commit with a clear error before anything is persisted — the #1960 strict-at-
// commit doctrine) and, as a structural belt at the journal boundary,
// defensively truncated in journalLog so no Detail from any caller can poison
// the tail scanner.
const maxCommitDescriptionBytes = 4 << 10

// ErrCommitCheckBusy is returned by CommitCheckAs when a compile is already
// in flight (#16070). Callers map it to their surface's overload signal:
// HTTP 429 (REST) / codes.ResourceExhausted (gRPC).
var ErrCommitCheckBusy = errors.New("commit check already in progress; retry shortly")

// CommitCheck validates the candidate configuration without applying it.
// It is the internal/system form: no holder check (sessionID "" bypass,
// matching ensureHolderLocked) but still admission-bounded, so internal
// callers (in-process CLI, event engine) cannot drive unbounded compiles
// either.
func (s *Store) CommitCheck() (*config.Config, error) {
	return s.CommitCheckAs("")
}

// CommitCheckAs is CommitCheck scoped to a config-lock holder session
// (#16070): a non-holder session must not obtain compile diagnostics about
// another session's staged candidate, nor trigger a full compile of it at
// will. sessionID == "" bypasses ownership (internal/system caller, e.g.
// the in-process CLI or the event engine, which holds the lock itself via
// EnterConfigure()). The holder check runs under s.mu before any compile,
// so a rejected caller pays no compile cost and learns nothing about the
// candidate. Admission is a single-slot fail-fast semaphore: a second
// concurrent check — even from the holder — returns ErrCommitCheckBusy
// rather than queueing another full compile.
func (s *Store) CommitCheckAs(sessionID string) (*config.Config, error) {
	s.mu.RLock()
	if err := s.ensureHolderLocked(sessionID); err != nil {
		s.mu.RUnlock()
		return nil, err
	}
	if s.candidate == nil {
		s.mu.RUnlock()
		return nil, fmt.Errorf("not in configuration mode")
	}
	// Take the single compile slot while still holding the read lock, so
	// the holder verdict and the admission verdict describe the same
	// moment. The compile itself runs under the read lock as before
	// (compileTree only reads the candidate tree), preserving the
	// existing concurrency with readers; the slot bounds how many such
	// compiles run at once. New() pre-creates the semaphore; the nil
	// branch below only covers zero-value Stores in tests and upgrades
	// to the write lock to initialize it race-free.
	if s.commitCheckSem == nil {
		s.mu.RUnlock()
		s.mu.Lock()
		if s.commitCheckSem == nil {
			s.commitCheckSem = make(chan struct{}, 1)
		}
		s.mu.Unlock()
		s.mu.RLock()
		// Re-verify after re-acquiring: the holder or candidate may have
		// changed while the lock was dropped.
		if err := s.ensureHolderLocked(sessionID); err != nil {
			s.mu.RUnlock()
			return nil, err
		}
		if s.candidate == nil {
			s.mu.RUnlock()
			return nil, fmt.Errorf("not in configuration mode")
		}
	}
	select {
	case s.commitCheckSem <- struct{}{}:
	default:
		s.mu.RUnlock()
		return nil, ErrCommitCheckBusy
	}
	defer func() { <-s.commitCheckSem }()
	defer s.mu.RUnlock()

	// #18771: commit check surfaces the packed-tail gate's DROP
	// diagnostics (eligible=true) so it never reports clean on a
	// candidate the commit will refuse; refusal itself stays at
	// promotion (compileAuthSafeCandidate).
	compiled, err := s.compileTreeWithPackedTailGate18771(s.candidate, true)
	if err != nil {
		return nil, err
	}

	return compiled, nil
}

// HoldCommitCheckSlotForTest occupies the single CommitCheck compile slot
// until the returned release is called, simulating an in-flight full
// compile. Test-only (#16070): it lets pkg/eventengine's tests drive a real
// ErrCommitCheckBusy out of CommitCheckAs without a compile hook. The
// release is idempotent. Never called by production code.
func HoldCommitCheckSlotForTest(s *Store) (release func()) {
	if s.commitCheckSem == nil {
		s.mu.Lock()
		if s.commitCheckSem == nil {
			s.commitCheckSem = make(chan struct{}, 1)
		}
		s.mu.Unlock()
	}
	s.commitCheckSem <- struct{}{}
	var once sync.Once
	return func() { once.Do(func() { <-s.commitCheckSem }) }
}

// Commit validates, compiles, and applies the candidate configuration.
// Returns the compiled config for the caller to apply to the dataplane.
// Identical to CommitWithDescription with an empty description (the two
// were verbatim duplicates before #1799 unified them).
func (s *Store) Commit() (*config.Config, error) {
	return s.CommitWithDescription("")
}

// CommitWithDescription validates, compiles, and applies the candidate configuration
// with an optional comment/description attached to the history and journal entries.
//
// Persistence contract (#1799, Option A — persist-before-promote): the
// candidate tree is written to the on-disk active config BEFORE any
// in-memory promotion. WriteActive is temp-file + rename atomic
// (db.go), so a persist failure leaves the previous active config
// intact on disk; the commit then fails with the candidate left
// intact and NOTHING mutated — no active/candidate/compiled/dirty
// change, no history push, no journal entry, no rollback-file save.
// A commit that reports success can therefore never silently revert
// to the previous config on daemon restart.
func (s *Store) CommitWithDescription(description string) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitWithDescriptionLocked(description, UnknownPrincipal, false)
}

// CommitWithDescriptionAs is the standalone caller variant with an explicit
// journal principal.
func (s *Store) CommitWithDescriptionAs(principal, description string) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitWithDescriptionLocked(description, principal, false)
}

// CommitWithDescriptionGen is CommitWithDescription bound to an expected
// candidate generation (#5848). It promotes the candidate ONLY if the current
// candidate generation still equals expectedGen — the token the caller captured
// (via CompileCandidateGen) before running its external device-map pre-flight.
// A concurrent set/delete/load/rollback/enter-exit between snapshot and promote
// bumps the generation, so this returns ErrCandidateGenerationConflict WITHOUT
// mutating any store state, and the caller re-runs the whole
// snapshot→pre-flight→commit against the new generation. This closes the
// examined-generation-vs-promoted-generation race: the compiled config the
// daemon pre-flighted against live hardware is exactly the one promoted, or the
// commit conflicts — never a silent substitution.
func (s *Store) CommitWithDescriptionGen(description string, expectedGen uint64) (*config.Config, error) {
	return s.CommitWithDescriptionGenAs(InternalCommitter(), description, expectedGen)
}

// CommitWithDescriptionGenAs is CommitWithDescriptionGen additionally bound to
// the AUTHORITY the commit was granted under (#6808).
//
// It verifies BOTH tokens under one acquisition of s.mu, immediately before
// promotion, because they answer different questions and neither implies the
// other:
//
//   - expectedGen answers "is the candidate CONTENT the one that was examined?"
//   - authority answers "is the SESSION that was authorized to commit still the
//     one holding the lock?"
//
// A holder turnover that completes before the caller's snapshot produces a
// perfectly consistent generation pair — describing the NEW holder's candidate.
// Only the authority check rejects that.
//
// On turnover it returns ErrConfigHolderTurnover, NOT
// ErrCandidateGenerationConflict, so it can never be swept into the caller's
// generation-conflict retry: retrying would re-snapshot the new holder's
// candidate and promote it under the old holder's authorization, which is
// precisely the substitution being closed.
func (s *Store) CommitWithDescriptionGenAs(
	authority CommitAuthority, description string, expectedGen uint64,
) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyCommitAuthorityLocked(authority); err != nil {
		return nil, err
	}
	if s.candidateGen != expectedGen {
		return nil, fmt.Errorf("%w (examined generation %d, current %d)",
			ErrCandidateGenerationConflict, expectedGen, s.candidateGen)
	}
	return s.commitWithDescriptionLocked(description, authority.JournalPrincipal(), authority.isBootstrapImport())
}

// commitWithDescriptionLocked is the shared body of CommitWithDescription and
// the generation-bound CommitWithDescriptionGen. Caller holds s.mu.Lock.
// bootstrapImport is true only for the daemon's bootstrap import, identified
// by its authority (CommitAuthority.isBootstrapImport): an internal authority
// named BootstrapPrincipal. The session paths (CommitWithDescriptionAs takes a
// principal string, not an authority) never set it. Any INTERNAL caller that
// names BootstrapPrincipal would, so only daemon.bootstrapFromFile does.
func (s *Store) commitWithDescriptionLocked(description, principal string, bootstrapImport bool) (*config.Config, error) {
	// #3893: reject a user-session commit on a read-only secondary. The
	// internal HA-sync ingress (SyncApply) and the commit-confirmed timeout
	// revert (PromoteRollback) promote the active config directly and never
	// reach here, so they are unaffected by this gate.
	if err := s.ensureWritableLocked(); err != nil {
		return nil, err
	}
	if s.candidate == nil {
		return nil, fmt.Errorf("not in configuration mode")
	}

	// #4891: reject an over-cap commit description BEFORE anything is
	// persisted or promoted. Fail-fast with a clear error (the #1960
	// strict-at-commit doctrine) so an oversized comment never bloats the
	// journal nor hides itself behind the tail scanner's corrupt-line defense.
	if len(description) > maxCommitDescriptionBytes {
		return nil, fmt.Errorf("commit description too long: %d bytes (max %d)",
			len(description), maxCommitDescriptionBytes)
	}
	// #15144 (B01-03): reject control characters in the commit description
	// at the same boundary. A description is a single-line field rendered
	// verbatim into `show system commit history` rows; an embedded LF
	// forges a history row and ESC/C1 bytes inject terminal escapes into
	// the viewer's terminal. termsafe.DisplaySafe is exactly the
	// predicate SanitizeForDisplay escapes on (C0/DEL/C1 controls,
	// U+2028/U+2029, invalid UTF-8), so admitting only display-safe
	// descriptions keeps the stored Detail identical to its rendered form.
	if !termsafe.DisplaySafe(description) {
		return nil, fmt.Errorf("commit description contains control characters " +
			"(newlines and other control characters are not allowed in commit descriptions)")
	}

	committedTree, compiled, err := s.compileAuthSafeCandidate(s.candidate, bootstrapImport)
	if err != nil {
		return nil, fmt.Errorf("commit check failed: %w", err)
	}
	// #18719: a constraint reminder (the #10105/#13967 fabric advisories)
	// is reported on a commit that changes the config it is about, not on
	// every commit, measured against the last OPERATOR commit's config
	// (scopedAdvisoryBaselineLocked). CommitCheckAs deliberately does not
	// scope.
	config.DropUnchangedScopedAdvisories(s.scopedAdvisoryBaselineLocked(), compiled)

	// #1799 Option A: persist BEFORE promote. On a PRE-rename failure the
	// old active stays on disk and in memory; the operator sees the error
	// and the candidate is still there to retry.
	//
	// #5185: a POST-rename directory-fsync failure is categorically
	// different — the candidate (C) is already VISIBLE on disk (a restart
	// would load C), only its durability across power loss is unknown.
	// Returning a plain "commit failed" there would leave
	// durable(C) != in-memory/applied(A): the operator is told REJECTED
	// while a restart activates C — the reported-rejected-but-durable
	// divergence. So on a post-rename failure CONVERGE instead of rejecting:
	// promote C in memory and return the compiled config so the daemon
	// APPLIES it, restoring durable==memory==applied, and flag the
	// durability uncertainty through the Option-B degraded machinery
	// (health 503, gauge, journal ERROR, background re-fsync retry via
	// noteActivePersistFailureLocked). Converge-to-C is chosen over
	// durably-restoring-A because restoring A needs ANOTHER rename that can
	// itself fail post-rename — fsatomic cannot guarantee an atomic restore
	// — whereas C is already the durable content, so converging to it needs
	// no further write to hold the invariant.
	resolutionDrained := false
	// #19487: capture the incoming commit timestamp once so activeTimestamp,
	// #16064 NextActiveTimestamp, and the audit journal entry agree to the
	// nanosecond.
	commitTime := s.commitNowLocked()
	// #16064: publish the old-history/next-active dual binding before the active
	// rename. This is best-effort history protection only; active.json remains
	// canonical and a preparation write failure must not reject the commit.
	if err := s.prepareRollbackForCommit(committedTree, commitTime, description); err != nil {
		slog.Warn("failed to prepare rollback metadata for commit", "err", err)
	}
	if err := s.writeActive(committedTree); err != nil {
		if !isPostRenameDurabilityFailure(err) {
			return nil, fmt.Errorf("commit failed: persist active config: %w", err)
		}
		// Post-rename: converge memory+applied to C (fall through to the
		// promotion below), but keep the degraded signal. everCommitted /
		// persistMarkerCommitted are set BEFORE noteActivePersistFailureLocked
		// so the background retry re-writes committed=1 for C.
		s.everCommitted = true
		s.persistMarkerCommitted = true
		s.activeAbsent = false
		s.noteActivePersistFailureLocked("commit_postrename", err)
		// #5473: this commit's config C is VISIBLE on disk (post-rename: the
		// rename landed, only the dir-fsync is uncertain) and supersedes any
		// commit-confirmed window whose earlier resolution write failed. Finalize
		// the deferred (retained) confirm.json removal now — symmetric with the
		// success branch. Without this the stale flag persists into the degraded
		// retry, whose heal would then delete a LATER-armed window's fresh record
		// (or, for a plain commit, a stale PrevTree=A record lingers and a crash
		// reverts this just-committed C back to A). No-op unless a removal was
		// deferred.
		resolutionDrained = s.clearConfirmResolutionPendingLocked()
	} else {
		s.persistDegraded = false       // disk now holds the current config
		s.everCommitted = true          // #1922 step-0: a real commit has succeeded
		s.persistMarkerCommitted = true // #1922: degraded-retry writes committed=1
		s.activeAbsent = false
		// #5473: this commit's config is now durable and supersedes any
		// commit-confirmed window whose earlier resolution write failed. Drop
		// the deferred (retained) confirm.json so a reboot does not re-drive a
		// stale rollback that this commit has replaced. No-op unless a removal
		// was deferred.
		resolutionDrained = s.clearConfirmResolutionPendingLocked()
	}

	// #14993: this commit's config is now the active generation (durable,
	// or visible post-rename) and supersedes any FIRST-rollback teardown
	// debt a recovered window left behind. Discard it in-process — the
	// Load-time discard alone never runs again in this process, so the
	// daemon teardown gate would keep authorizing teardown against the
	// replacement. Runs after writeActive so everCommitted reflects the
	// new commit; a no-op when no debt is owed.
	s.discardSupersededFirstCommitTeardownLocked(guardedConfigHash(committedTree))

	// Push current active to history with ITS OWN commit timestamp, comment,
	// and sync-origin marker (#19487, #19598), then promote candidate to active
	// with the new commit metadata.
	s.history.Push(&HistoryEntry{
		Config:       s.active.Clone(),
		Timestamp:    s.activeTimestamp,
		Comment:      s.activeComment,
		SyncProduced: s.activeSyncProduced,
	})

	// Promote candidate to active
	s.active = committedTree
	s.activeTimestamp = commitTime
	s.activeComment = description
	s.activeSyncProduced = false
	s.clearLoadedConfirmPrevLocked()
	s.loadRawActiveHash = ""
	s.advisoryBaselineTree = committedTree // #18719: callers invalidate if reminders were not presented
	s.candidate = s.active.Clone()
	s.bumpCandidatePromotionLocked() // #5848: fresh candidate retains apply lineage
	s.compiled = compiled
	s.publishActiveLocked() // #9905: publish the new active snapshot
	s.dirty = false
	s.touchConfigLockLocked()          // #4476: a commit is activity — refresh the lease
	s.noteLocalActivePromotionLocked() // #9530

	// #3861: a PLAIN commit during a pending commit-confirmed window is
	// the confirmation (Junos semantics: any subsequent explicit commit
	// confirms a pending `commit confirmed`). The frontend `commit` path
	// intercepts a pending confirm and calls ConfirmCommit before it ever
	// reaches here, but NON-frontend callers (the eventengine remediation
	// commit, cli/gRPC/REST commit handlers) reach CommitWithDescription
	// directly. Without clearing the armed timer, its rollback target (the
	// pre-confirm T0 tree) stays live and reverts THIS just-promoted
	// config when it fires — silently discarding the background commit.
	// clearPendingConfirmLocked cancels the timer AND bumps confirmGen so a
	// callback that already fired and is blocked on s.mu no-ops instead of
	// reverting. Runs only AFTER the persist+promote succeeded, so a failed
	// commit leaves the pending confirm fully intact.
	// #5835: a plain commit is non-interactive here (the frontend confirm path
	// already returned an error to the operator when applicable); a durable
	// confirm.json-removal failure is retained as retry debt + degraded health
	// inside clearPendingConfirmLocked and converges autonomously.
	cleared, _ := s.clearPendingConfirmLocked()
	if cleared {
		// #16721: a plain commit that confirms a pending window is a
		// confirmation path — journal it with this commit's principal
		// (in addition to the commit row below).
		s.journalCommitConfirmLocked(principal)
		slog.Info("plain commit confirmed a pending commit-confirmed window")
	} else if s.confirmRecoveryReadFailed && !resolutionDrained {
		// #9887: a plain commit ALSO supersedes the #8566 lost window. No
		// timer was ever armed in that state, so clearPendingConfirmLocked
		// above no-ops — but the just-promoted config replaces the
		// unconfirmed one that stood with no rollback, so the flag's
		// condition is gone. Best-effort remove the unreadable record: on
		// success the flag clears (the record is durably gone); on failure
		// resolveConfirmRemovalLocked retains removal debt + degraded health
		// and the retry loop converges. Deliberately NOT folded into
		// clearPendingConfirmLocked itself: that helper's cleared bit is the
		// "a window was pending" contract ConfirmCommit (error) and
		// ConfirmPendingOnDemotion (bool) report, and an erroring caller
		// supersedes nothing. Skipped when the deferred finalize above
		// already drained the same single file (SPARK-F2: one attempt per
		// op — its retained debt already owns convergence on failure).
		s.resolveConfirmRemovalLocked("plain_commit_supersede")
	}

	// Log to journal with description
	s.journalLog(&JournalEntry{
		Timestamp:  commitTime,
		Action:     "commit",
		Detail:     description,
		ConfigHash: journalConfigHash(s.active),
		Principal:  principal,
	})

	s.saveRollbackFiles()
	// #16492: this durable promotion supersedes a deferred api-auth
	// migration; retire its staging record now that the sidecar binds the
	// new active generation.
	s.retireSupersededAPIAuthMigrationStaging()

	// Auto-archive if configured (#3441 H4). Capture the JUST-COMMITTED
	// text, directory, max, and a nanosecond-resolution timestamp INSIDE
	// the commit critical section, then hand only those immutable values
	// to the async writer. The previous code passed nothing and let the
	// goroutine read s.active.Format() whenever it eventually ran: two
	// rapid commits raced so goroutine A could archive commit B's tree
	// (mislabeled archive), and the second-resolution filename meant two
	// same-second commits wrote the same path (later overwrote earlier).
	// The nanosecond timestamp makes the filename unique per commit (no
	// overwrite) and correctly labels the captured tree.
	//
	// #5869: skip launching a writer once the archive fence is set (a factory
	// reset is erasing the archive directory) and TRACK every writer we do
	// launch in s.archiveWG so QuiesceArchival can JOIN it before the wipe. The
	// launch guard and the Add(1) run under s.mu (held across
	// commitWithDescriptionLocked), and QuiesceArchival sets the fence under the
	// same lock before it Wait()s — so no Add can start after the fence, and the
	// WaitGroup counter never rises from zero concurrently with Wait.
	if s.archiveDir != "" && !s.archiveFenced.Load() {
		// Each commit owns one local archive attempt. Completion is async, so
		// the attempt number prevents an older writer from overwriting the
		// health result of a newer commit.
		s.archiveAttempt++
		archiveAttempt := s.archiveAttempt
		// #6404: re-attempt the archive-seq reseed if a prior SetArchiveConfig
		// scan of this dir failed (archiveSeedDir != archiveDir).
		// commitWithDescriptionLocked runs under s.mu.Lock (write), so
		// ensureArchiveSeededLocked may safely store archiveSeedDir. Edge 1: a
		// commit that lands in the window between a failed scan and the next
		// SetArchiveConfig retry re-scans here instead of capturing the still-low
		// seq. When the dir is already seeded the readiness check is a cheap
		// string compare — no per-commit ReadDir.
		if !s.ensureArchiveSeededLocked() {
			// Codex round-2 MAJOR: the commit-time rescan ALSO failed
			// (persistent scan error), so the on-disk max is unknown and the
			// counter is unconfirmed. Writing at the low counter would drop a
			// below-max archive that rotateArchives prunes as stale once the
			// scan recovers, LOSING this config version's archive. Skip this
			// commit's archive entirely — the next commit after the scan
			// recovers archives correctly. Skipping one archive during a
			// scan-failure window is strictly safer than writing a mis-seq'd one.
			s.noteArchiveResultLocked(archiveAttempt, fmt.Errorf("archive sequence reseed scan failed"))
			slog.Warn("archive seq unconfirmed after scan failure; skipping this commit's archive, will archive on the next successful commit",
				"dir", s.archiveDir)
		} else {
			dir := s.archiveDir
			max := s.archiveMax
			if max <= 0 {
				max = 10
			}
			data := s.active.Format()
			ts := time.Now()
			seq := s.archiveSeq.Add(1)
			s.archiveWG.Add(1)
			go func() {
				defer s.archiveWG.Done()
				// #5869: re-check the fence inside the goroutine. A writer that
				// observes it (a factory reset began after this commit launched the
				// writer, before it reached the write) MUST NOT recreate the archive
				// directory the wipe is about to erase — that would resurrect the
				// prior tenant's config secrets on a re-tenanted device.
				if s.archiveFenced.Load() {
					return
				}
				archiveWriteBarrier()
				err := writeArchive(dir, max, data, ts, seq)
				if err != nil {
					slog.Warn("auto-archive failed", "err", err)
				}
				s.noteArchiveResult(archiveAttempt, err)
			}()
		}
	}

	return compiled, nil
}

// SetRollbackExecutor registers the daemon's commit-confirmed timeout
// rollback transaction (#1922 Item 1a). The executor is invoked (on the
// timer's own goroutine, never under s.mu) with the confirm generation
// that armed the timer. It MUST acquire the daemon apply semaphore
// first, then call PromoteRollback(gen) + re-apply the returned config,
// so store promotion and dataplane re-apply are atomic under the same
// lock that serializes commits. Registering nil disables the executor
// and reverts to the self-contained performAutoRollback fallback.
func (s *Store) SetRollbackExecutor(fn func(gen uint64)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rollbackExecutor = fn
}

// SetFirstCommitConfirmedHook registers a daemon notification for when the
// first commit-confirmed window is resolved without rollback. The hook runs
// under the Store lock and must not call Store methods.
func (s *Store) SetFirstCommitConfirmedHook(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.firstCommitConfirmedHook = fn
}

func (s *Store) notifyFirstCommitConfirmedLocked(first bool) {
	if first && s.firstCommitConfirmedHook != nil {
		s.firstCommitConfirmedHook()
	}
}

// CommitConfirmed validates, compiles, and applies the candidate with an
// automatic rollback timer. If minutes is 0, defaults to 10.
// If a bare "commit" is not issued within the timeout, the config auto-reverts.
//
// Persistence contract (#1799, Option A + confirm-state ordering): the
// candidate is persisted BEFORE any in-memory promotion AND before any
// confirm state is touched. On persist failure nothing changes: no
// promotion, no timer armed, and an EXISTING pending confirm (its
// timer and rollback target) is left fully intact — the prior ordering
// cancelled the pending timer and overwrote the rollback target before
// the write, so a persist failure could strand a pending confirmed
// commit with no auto-rollback.
//
// Nested confirmed commits (a second CommitConfirmed while one is
// still pending) PRESERVE the existing confirmPrevTree/confirmPrevCfg:
// the rollback target must stay the last truly CONFIRMED config.
// Overwriting it with s.active (the unconfirmed commit-1 tree, as the
// code did before #1799) meant a commit-2 timeout "rolled back" to the
// equally-unconfirmed commit 1 and stayed there forever, because
// commit 1's own timer had been cancelled.
// MaxCommitConfirmedMinutes is the inclusive upper bound on a
// `commit confirmed <minutes>` auto-rollback window, matching the Junos
// range (1..65535 minutes). It bounds the timer so
// `time.Duration(minutes)*time.Minute` cannot overflow int64 nanoseconds
// (#4868). CLI parse sites enforce the same bound before the RPC.
const MaxCommitConfirmedMinutes = 65535

func (s *Store) CommitConfirmed(minutes int) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitConfirmedLocked(minutes, UnknownPrincipal)
}

// CommitConfirmedAs is the standalone caller variant with an explicit journal
// principal.
func (s *Store) CommitConfirmedAs(principal string, minutes int) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitConfirmedLocked(minutes, principal)
}

// CommitConfirmedGen is CommitConfirmed bound to an expected candidate
// generation (#5848), the commit-confirmed analogue of CommitWithDescriptionGen.
// It promotes+arms the auto-rollback timer ONLY if the candidate generation
// still equals expectedGen, else returns ErrCandidateGenerationConflict without
// mutating state.
func (s *Store) CommitConfirmedGen(minutes int, expectedGen uint64) (*config.Config, error) {
	return s.CommitConfirmedGenAs(InternalCommitter(), minutes, expectedGen)
}

// CommitConfirmedGenAs is CommitConfirmedGen additionally bound to the commit
// AUTHORITY (#6808) — the commit-confirmed analogue of
// CommitWithDescriptionGenAs, with the same both-tokens-under-one-lock
// discipline and the same distinct turnover sentinel.
//
// Commit-confirmed is the higher-consequence half: promoting another holder's
// candidate ALSO arms an auto-rollback timer against it, so a substituted
// commit-confirmed both applies work its author never approved and schedules a
// revert the authorized operator does not know is pending.
func (s *Store) CommitConfirmedGenAs(
	authority CommitAuthority, minutes int, expectedGen uint64,
) (*config.Config, error) {
	return s.commitConfirmedGenAs(authority, minutes, expectedGen, 0, false)
}

// CommitConfirmedGenAndConfirmAs additionally binds the rollback-window
// generation captured with the daemon's rollback-target pre-flight. A
// concurrent ConfirmCommit can clear that window without taking the daemon's
// apply semaphore; rejecting a stale window here ensures the arm cannot save a
// replacement target that the daemon did not examine.
func (s *Store) CommitConfirmedGenAndConfirmAs(
	authority CommitAuthority, minutes int, expectedCandidateGen, expectedConfirmGen uint64,
) (*config.Config, error) {
	return s.commitConfirmedGenAs(authority, minutes, expectedCandidateGen, expectedConfirmGen, true)
}

func (s *Store) commitConfirmedGenAs(
	authority CommitAuthority, minutes int, expectedCandidateGen, expectedConfirmGen uint64, bindConfirmGen bool,
) (*config.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyCommitAuthorityLocked(authority); err != nil {
		return nil, err
	}
	if s.candidateGen != expectedCandidateGen {
		return nil, fmt.Errorf("%w (examined generation %d, current %d)",
			ErrCandidateGenerationConflict, expectedCandidateGen, s.candidateGen)
	}
	if bindConfirmGen && s.confirmGen != expectedConfirmGen {
		return nil, fmt.Errorf("%w (examined rollback-window generation %d, current %d)",
			ErrRollbackTargetChanged, expectedConfirmGen, s.confirmGen)
	}
	return s.commitConfirmedLocked(minutes, authority.JournalPrincipal())
}

// commitConfirmedLocked is the shared body of CommitConfirmed and the
// generation-bound CommitConfirmedGen. Caller holds s.mu.Lock.
func (s *Store) commitConfirmedLocked(minutes int, principal string) (*config.Config, error) {
	// #3893: reject a user-session commit-confirmed on a read-only secondary
	// (same gate as CommitWithDescription).
	if err := s.ensureWritableLocked(); err != nil {
		return nil, err
	}
	if s.candidate == nil {
		return nil, fmt.Errorf("not in configuration mode")
	}

	committedTree, compiled, err := s.compileAuthSafeCandidate(s.candidate, false)
	if err != nil {
		return nil, fmt.Errorf("commit check failed: %w", err)
	}
	// #18719: a constraint reminder (the #10105/#13967 fabric advisories)
	// is reported on a commit that changes the config it is about, not on
	// every commit, measured against the last OPERATOR commit's config
	// (scopedAdvisoryBaselineLocked). CommitCheckAs deliberately does not
	// scope.
	config.DropUnchangedScopedAdvisories(s.scopedAdvisoryBaselineLocked(), compiled)

	if minutes < 0 {
		return nil, fmt.Errorf("commit confirmed: timeout must be non-negative")
	}
	if minutes == 0 {
		minutes = 10
	}
	// overflows `time.Duration(minutes)*time.Minute` (int64 nanoseconds) below,
	// yielding a wrapped/negative deadline that fires an immediate or wrong
	// auto-rollback AFTER the candidate has already been promoted. Reject
	// out-of-range values here (defense in depth — the CLIs validate first, and
	// the gRPC handler maps this to InvalidArgument) rather than silently
	// wrapping. `minutes` never reaches the AfterFunc unclamped.
	if minutes > MaxCommitConfirmedMinutes {
		return nil, fmt.Errorf("commit confirmed: timeout %d exceeds maximum %d minutes",
			minutes, MaxCommitConfirmedMinutes)
	}

	// #7291: capture the DURABLE never-committed state before anything below
	// sets it. Both the post-rename-converge branch and the success branch set
	// s.everCommitted = true ahead of the arm site, so by the time the rollback
	// target is recorded the flag no longer says what it said on entry.
	everCommittedOnEntry := s.everCommitted
	activeAbsentOnEntry := s.activeAbsent

	// #10696: persist the crash-recovery record before active.json. A crash
	// after the durable active write must never leave an unconfirmed tree with
	// no record to recover. Preflight the largest record shape first, then
	// write the provisional record with the candidate's guarded hash.
	duration := time.Duration(minutes) * time.Minute
	provisionalArmedAt := confirmWallNow()
	provisionalDeadline := provisionalArmedAt.Add(duration)
	armBootID := confirmBootID()
	prevTree, prevFirst, prevAbsent := s.active, !everCommittedOnEntry, activeAbsentOnEntry
	if s.confirmTimer != nil {
		prevTree, prevFirst, prevAbsent = s.confirmPrevTree, s.confirmPrevFirst, s.confirmPrevAbsent
	}
	previousHash := ""
	previousDeadline := time.Time{}
	if s.confirmTimer != nil {
		// The previous live window must survive a crash after the new record
		// lands but before the candidate becomes active.
		previousHash = guardedConfigHash(s.active)
		previousDeadline = s.confirmDeadline
	} else if s.confirmResolvePendingPersist {
		// A prior rollback may still be owed. Bind both generations to their
		// own deadlines: the new arm's provisional deadline belongs to the
		// candidate, while the old record's effective deadline belongs to the
		// currently active file. If a failed FIRST sentinel write left an
		// in-memory recovery intent, it is newer than the untouched on-disk
		// record and carries the past deadline that must remain bound here.
		previous := s.firstCommitRecoveryIntent
		var err error
		if previous == nil {
			previous, err = s.db.ReadConfirm()
		}
		if err != nil || previous == nil {
			if err == nil {
				err = fmt.Errorf("pending rollback record is absent")
			}
			return nil, fmt.Errorf("commit confirmed failed: cannot preserve prior rollback recovery state: %w", err)
		}
		diskActive, err := s.db.ReadActive()
		if err != nil || diskActive == nil {
			if err == nil {
				err = fmt.Errorf("active config is absent")
			}
			return nil, fmt.Errorf("commit confirmed failed: cannot bind prior rollback generation: %w", err)
		}
		previousHash = guardedConfigHash(diskActive)
		normalizedDiskHash := previousHash
		if normalizePendingConfirmTree(diskActive) {
			normalizedDiskHash = guardedConfigHash(diskActive)
		}
		matchesDiskActive := func(h string) bool {
			return h != "" && (h == previousHash || h == normalizedDiskHash)
		}
		switch {
		case matchesDiskActive(previous.GuardedHash):
			previousDeadline = previous.Deadline
		case matchesDiskActive(previous.PreviousHash):
			previousDeadline = previous.PreviousDeadline
			if previousDeadline.IsZero() {
				previousDeadline = previous.Deadline
			}
		case previous.GuardedHash == "":
			previousDeadline = previous.Deadline
		default:
			return nil, fmt.Errorf("commit confirmed failed: prior rollback record does not bind the active config on disk")
		}
	}
	// #14172: the confirm record carries no guarded tree, so the DB
	// carries its encryption profile for this arm. A guarded tree that
	// ADDS a master-password over a plaintext rollback target must
	// seal confirm.json (see confirmEncryptionCover). Armed under
	// s.mu like every other record write below; cleared on return —
	// later writers recover the armed profile from the on-disk
	// record's self-describing envelope (#14719), so clearing the
	// transient field no longer strips their encryption.
	s.db.writeConfirmCover = confirmEncryptionCover{profile: masterPasswordPRF(committedTree)}
	defer func() { s.db.writeConfirmCover = confirmEncryptionCover{} }()
	if _, err := s.db.encodeConfirm(&confirmRecord{
		Deadline:         widestConfirmDeadline,
		ArmedAt:          widestConfirmDeadline,
		ArmedBootID:      "00000000-0000-0000-0000-000000000000",
		PrevTree:         prevTree,
		FirstCommit:      prevFirst,
		PrevAbsent:       prevAbsent,
		GuardedHash:      guardedConfigHash(committedTree),
		PreviousHash:     previousHash,
		PreviousDeadline: widestConfirmDeadline,
		Resolved:         true,
	}); err != nil {
		return nil, fmt.Errorf("commit confirmed failed: the rollback record would not survive a restart: %w", err)
	}
	provisional := &confirmRecord{
		Deadline:         provisionalDeadline,
		ArmedAt:          provisionalArmedAt,
		ArmedBootID:      armBootID,
		PrevTree:         prevTree,
		FirstCommit:      prevFirst,
		PrevAbsent:       prevAbsent,
		GuardedHash:      guardedConfigHash(committedTree),
		PreviousHash:     previousHash,
		PreviousDeadline: previousDeadline,
	}
	if err := s.writeConfirmState(provisional); err != nil {
		if isPostRenameDurabilityFailure(err) && s.confirmTimer == nil && !s.confirmResolvePendingPersist {
			s.resolveConfirmRemovalLocked("commit_confirmed_record_reject")
		}
		return nil, fmt.Errorf("commit confirmed failed: persist rollback record before active config: %w", err)
	}
	runCommitConfirmedCrashHook(commitConfirmedStageRecord)
	// #19487: capture the incoming commit-confirmed timestamp once so
	// activeTimestamp, #16064 NextActiveTimestamp, and the journal entry match.
	// Also publish the rollback target's confirm_prev_timestamp / comment into
	// the #16064 preparation record before WriteActive so a crash between
	// WriteActive and saveRollbackFiles still recovers the exact rollback target
	// metadata on boot.
	commitTime := s.commitNowLocked()
	var nextConfirmPrev rollbackPrepareConfirmPrev
	nextConfirmPrev.override = true
	if s.confirmTimer != nil {
		nextConfirmPrev.timestamp = s.confirmPrevTimestamp
		nextConfirmPrev.comment = s.confirmPrevComment
		nextConfirmPrev.syncProduced = s.confirmPrevSyncProduced
	} else if everCommittedOnEntry && !activeAbsentOnEntry {
		nextConfirmPrev.timestamp = s.activeTimestamp
		nextConfirmPrev.comment = s.activeComment
		nextConfirmPrev.syncProduced = s.activeSyncProduced
	}
	// #16064: same best-effort rollback preparation as the plain commit path,
	// after the durable confirm record and immediately before active rename.
	if err := s.prepareRollbackForCommitWithConfirmPrev(committedTree, commitTime, "", nextConfirmPrev); err != nil {
		slog.Warn("failed to prepare rollback metadata for commit confirmed", "err", err)
	}
	if err := s.writeActive(committedTree); err != nil {
		if !isPostRenameDurabilityFailure(err) {
			if s.confirmTimer == nil && !s.confirmResolvePendingPersist {
				s.resolveConfirmRemovalLocked("commit_confirmed_active_reject")
			}
			return nil, fmt.Errorf("commit confirmed failed: persist active config: %w", err)
		}
		s.everCommitted = true
		s.persistMarkerCommitted = true
		s.activeAbsent = false
		s.noteActivePersistFailureLocked("commit_confirmed_postrename", err)
	} else {
		s.persistDegraded = false // disk now holds the current config
		// #1922 step-0: the active DB is now an operator commit. If this was
		// the first commit and the timer later fires, rollback writes the
		// never-committed marker again.
		s.everCommitted = true
		s.persistMarkerCommitted = true
		s.activeAbsent = false
	}
	// #14993: the candidate is now the active generation and supersedes
	// any FIRST-rollback teardown debt (see commitWithDescriptionLocked).
	// If this window itself later expires as a FIRST rollback, recovery
	// re-arms fresh debt bound to this generation.
	s.discardSupersededFirstCommitTeardownLocked(guardedConfigHash(committedTree))
	runCommitConfirmedCrashHook(commitConfirmedStageActive)
	// The candidate is active; its provisional record still preserves the old
	// disk generation as an alias until finalization. This supersedes a deferred
	// rollback write. Drop the older in-memory FIRST sentinel as well, so retry
	// cannot overwrite this newer recovery record.
	s.confirmResolvePendingPersist = false
	s.firstCommitRecoveryIntent = nil

	if s.confirmTimer != nil {
		// Nested confirmed commit: cancel the pending timer but keep
		// the original rollback target (last confirmed config).
		s.confirmTimer.Stop()
		s.confirmTimer = nil
	} else {
		// Save current active state for potential rollback.
		s.confirmPrevTree = s.active.Clone()
		s.confirmPrevCfg = s.compiled
		s.confirmPrevTimestamp = s.activeTimestamp
		s.confirmPrevComment = s.activeComment
		s.confirmPrevSyncProduced = s.activeSyncProduced
		// #6538 records first-commit-ness HERE, where it is known, instead of
		// re-deriving it later from confirmPrevCfg==nil. #7291 corrects WHAT is
		// recorded: the durable never-committed marker, not the compiled
		// pointer.
		//
		// `s.compiled == nil` was an incidental proxy for "first commit" and it
		// is wrong in BOTH directions, because the two states are independent:
		//
		//   everCommitted=false, compiled != nil — after a #1922 Item 1b
		//   first-commit rollback the DB holds committed=0 with the EMPTY tree.
		//   The empty tree COMPILES, so the next Load leaves a never-committed
		//   store with a non-nil compiled config. The proxy said "not first",
		//   the rollback took the non-first branch, and it persisted
		//   committed=1 over a never-committed DB — the operator-committed-empty
		//   state, which computeBootClass resolves to NORMAL. The restart after
		//   that runs the positional claim-all interface rename on an empty
		//   config: precisely the #1922 Item 2 case-5 hazard the Item 1b marker
		//   exists to prevent.
		//
		//   everCommitted=true, compiled == nil — the #1960 broken-config load.
		//   The operator repairs the config and commits confirmed; the proxy
		//   said "first", so the rollback would write committed=0 over a box
		//   that HAS a committed config.
		//
		// everCommittedOnEntry is the durable marker as it stood before this
		// commit touched it, which is the authority the rollback branch needs.
		s.confirmPrevFirst = !everCommittedOnEntry
		s.confirmPrevAbsent = activeAbsentOnEntry
	}

	// Push current active to history with ITS OWN commit timestamp, comment,
	// and sync-origin marker (#19487, #19598), then promote candidate to active
	// with the new commit metadata.
	s.history.Push(&HistoryEntry{
		Config:       s.active.Clone(),
		Timestamp:    s.activeTimestamp,
		Comment:      s.activeComment,
		SyncProduced: s.activeSyncProduced,
	})

	// Promote candidate to active
	s.active = committedTree
	s.activeTimestamp = commitTime
	s.activeComment = ""
	s.activeSyncProduced = false
	s.clearLoadedConfirmPrevLocked()
	s.loadRawActiveHash = ""
	s.advisoryBaselineTree = committedTree // #18719: callers invalidate if reminders were not presented
	s.candidate = s.active.Clone()
	s.bumpCandidatePromotionLocked() // #5848: fresh candidate retains apply lineage
	s.compiled = compiled
	s.publishActiveLocked() // #9905: publish the new active snapshot
	s.dirty = false
	s.touchConfigLockLocked()          // #4476: a commit is activity — refresh the lease
	s.noteLocalActivePromotionLocked() // #9530
	runCommitConfirmedCrashHook(commitConfirmedStagePromote)

	// Log to journal
	s.journalLog(&JournalEntry{
		Timestamp:  commitTime,
		Action:     "commit_confirmed",
		ConfigHash: journalConfigHash(s.active),
		Principal:  principal,
	})
	runCommitConfirmedCrashHook(commitConfirmedStageJournal)

	s.saveRollbackFiles()
	// #16492: a durable confirmed promotion supersedes a deferred api-auth
	// migration just like a plain commit does.
	s.retireSupersededAPIAuthMigrationStaging()
	runCommitConfirmedCrashHook(commitConfirmedStageHistory)

	// Start auto-rollback with the deadline recorded after commit work. The
	// prewritten record remains recoverable if a crash happened before this
	// finalization, and the live timer uses the same remaining interval.
	s.confirmGen++
	gen := s.confirmGen
	armedAt := confirmWallNow()
	deadline := armedAt.Add(duration)
	s.confirmTimer = time.AfterFunc(deadline.Sub(confirmWallNow()), func() {
		s.fireConfirmTimer(gen)
	})
	s.confirmDeadline = deadline // #9615
	s.confirmRecovered = false
	s.confirmAlarm = ""
	runCommitConfirmedCrashHook(commitConfirmedStageArm)

	// Finalize the prewritten record: the candidate is active now, so the
	// temporary previous-generation alias can be removed and the full window
	// can start at the end of commit work.
	finalRecord := &confirmRecord{
		Deadline:    deadline,
		ArmedAt:     armedAt,
		ArmedBootID: armBootID,
		PrevTree:    s.confirmPrevTree,
		FirstCommit: s.confirmPrevFirst,
		PrevAbsent:  s.confirmPrevAbsent,
		GuardedHash: guardedConfigHash(s.active),
	}
	if err := s.writeConfirmState(finalRecord); err != nil {
		s.noteConfirmArmFailureLocked(finalRecord, err)
	} else {
		s.confirmRecoveryReadFailed = false
		s.confirmArmDegraded = false
		s.confirmArmRec = nil
	}
	runCommitConfirmedCrashHook(commitConfirmedStageBind)

	slog.Info("commit confirmed started", "timeout_minutes", minutes)
	return compiled, nil
}

// writeConfirmState durably persists a supplied commit-confirmed record. The
// caller controls whether it is the pre-active provisional record or the
// post-promotion finalized record. Caller holds s.mu.
func (s *Store) writeConfirmState(rec *confirmRecord) error {
	return s.db.WriteConfirm(rec)
}

// noteConfirmArmFailureLocked records failure to finalize an already-durable
// commit-confirmed record and starts the self-healing retry. The candidate is
// active and the provisional record still protects its rollback window.
// Caller holds s.mu (write lock).
func (s *Store) noteConfirmArmFailureLocked(rec *confirmRecord, err error) {
	slog.Error("failed to finalize the durable commit-confirmed record; the current "+
		"rollback window remains recoverable, but configuration persistence is degraded "+
		"until the record retry lands or the window is resolved",
		"err", err, "issue", "#10696")
	s.confirmArmDegraded = true
	s.confirmArmRec = rec
	s.confirmArmGen = s.confirmGen
	s.journalLog(&JournalEntry{
		Action:    "confirm_arm_error",
		Detail:    fmt.Sprintf("finalizing the durable commit-confirmed record failed; retrying: %v", err),
		Principal: "system:configstore",
	})
	s.ensurePersistRetryLoopLocked()
}

// removeConfirmState deletes the persisted pending commit-confirmed state
// (#4577/#5835). Called whenever a pending confirm is RESOLVED — confirmed
// (plain commit / HA sync / explicit confirm / demotion) or rolled back (timer
// fired). It now RETURNS the DeleteConfirm error (a durable-removal failure)
// instead of only logging it, so a caller that can act on it does — an explicit
// ConfirmCommit surfaces it to the operator; the non-returning resolution paths
// route it through resolveConfirmRemovalLocked to retain retry debt. Caller holds s.mu.
func (s *Store) removeConfirmState() error {
	if err := s.db.DeleteConfirm(); err != nil {
		slog.Warn("failed to remove persisted commit-confirmed state", "err", err, "issue", "#5835")
		return err
	}
	return nil
}

// resolveConfirmRemovalLocked durably removes confirm.json for a RESOLVED
// pending window and, on failure, RETAINS retry debt: it flips
// confirmRemoveDegraded (surfaced via ConfigPersistDegraded → /health) and
// starts the singleton persist-retry loop so the stale record is eventually
// deleted and health stays degraded until it is (#5835). On success it clears
// the flag. It returns the removal error so callers that ALSO propagate it (the
// explicit ConfirmCommit path) can — the non-returning resolution paths (plain
// commit, HA sync, demotion, timeout rollback, boot recovery) ignore the return
// and rely on the retained retry debt to converge. Caller holds s.mu.
func (s *Store) resolveConfirmRemovalLocked(action string) error {
	// #7675: capture WHICH record this removal is for BEFORE deleting it, so a
	// retained debt cannot later delete a DIFFERENT (newer) record. An empty id
	// means the record was already absent or unreadable — the debt is then only
	// the #4864 directory barrier, never a delete of a present file.
	rec := s.readConfirmRecordLocked()
	id := confirmRecordIdentity(rec)
	// #8565: TOMBSTONE BEFORE DELETE. If the delete does not become durable, the
	// record that survives must say it was already RESOLVED — otherwise recovery
	// cannot tell it from a live pending window and re-arms (or, past the
	// deadline, reverts) a config the operator confirmed. Best-effort: a failed
	// tombstone write degrades to exactly the pre-#8565 behaviour.
	s.markConfirmResolvedLocked(rec)
	if err := s.removeConfirmState(); err != nil {
		s.confirmRemoveDebtID = id
		s.noteConfirmRemoveFailureLocked(action, err)
		return err
	}
	s.confirmRemoveDegraded = false
	s.confirmRemoveDebtID = ""
	// #8566: an unreadable record that has now been removed is no longer
	// standing between the operator and a clean state.
	s.confirmRecoveryReadFailed = false
	return nil
}

// confirmRecordIdentity returns a stable identity for a persisted
// commit-confirmed record (#7675). Two records are the SAME arm iff they agree
// on the config they guard, the deadline they expire at, and whether the
// rollback target is the empty bootstrap tree. `writeConfirmState` is the sole
// production `WriteConfirm` caller and every arm / nested re-arm goes through
// it with a freshly computed deadline, so a later arm always yields a different
// identity. Returns "" for a nil record.
func confirmRecordIdentity(rec *confirmRecord) string {
	if rec == nil {
		return ""
	}
	return fmt.Sprintf("%s|%d|%t|%t", rec.GuardedHash, rec.Deadline.UnixNano(), rec.FirstCommit, rec.PrevAbsent)
}

// readConfirmRecordLocked reads the persisted record, or nil when there is
// none or it cannot be read. Caller holds s.mu.
func (s *Store) readConfirmRecordLocked() *confirmRecord {
	rec, err := s.db.ReadConfirm()
	if err != nil {
		return nil
	}
	return rec
}

// markConfirmResolvedLocked writes the #8565 resolution tombstone: the same
// record with Resolved set, persisted durably so a delete that does not land
// leaves behind a record recovery can recognise as already-resolved.
//
// Best-effort by design. A failed tombstone write leaves the unmarked record
// exactly as the pre-#8565 code did, so this can only shrink the window in
// which a resolved record is mistaken for a pending one, never widen it. Caller
// holds s.mu.
func (s *Store) markConfirmResolvedLocked(rec *confirmRecord) {
	if rec == nil || rec.Resolved {
		return
	}
	tombstone := *rec
	tombstone.Resolved = true
	if err := s.db.WriteConfirm(&tombstone); err != nil {
		slog.Warn("failed to tombstone the resolved commit-confirmed record before removing it; "+
			"a restart before the removal lands may resurrect its rollback",
			"err", err, "issue", "#8565")
	}
}

// confirmRemovalSupersededLocked reports whether the record whose removal is
// owed has already been durably REPLACED by a newer arm (#7675), in which case
// the debt is satisfied by construction and re-driving the delete would destroy
// the NEW window's crash-recovery file.
//
// Absent or unreadable is deliberately NOT superseded: an absent record leaves
// the #4864 directory barrier owed, and an unreadable one cannot be a fresh arm
// (`writeConfirmState` always writes a record `ReadConfirm` accepts), so
// re-driving the delete is correct for both. Caller holds s.mu.
func (s *Store) confirmRemovalSupersededLocked() bool {
	rec, err := s.db.ReadConfirm()
	if err != nil || rec == nil {
		return false
	}
	return confirmRecordIdentity(rec) != s.confirmRemoveDebtID
}

// noteConfirmRemoveFailureLocked records that a resolved window's confirm.json
// removal failed to become durable and starts the self-healing retry (#5835).
// It sets confirmRemoveDegraded (the "removal not durable" operation state,
// surfaced to /health), journals an ERROR, and ensures the singleton retry loop
// is running so the removal is re-driven with backoff until it lands. Must be
// called with s.mu held.
func (s *Store) noteConfirmRemoveFailureLocked(action string, err error) {
	slog.Error("failed to durably remove the resolved commit-confirmed record; a restart "+
		"before the background retry heals could resurrect a stale rollback",
		"action", action, "err", err, "issue", "#5835")
	wasDegraded := s.confirmRemoveDegraded
	s.confirmRemoveDegraded = true
	// #19486: edge-trigger confirm_remove_error on transition into
	// confirmRemoveDegraded so repeated retries while confirm.json removal is
	// failing do not flood the audit journal.
	if !wasDegraded {
		s.journalLog(&JournalEntry{
			Action:    "confirm_remove_error",
			Detail:    fmt.Sprintf("%s: durable removal of pending commit-confirmed record failed: %v", action, err),
			Principal: "system:configstore",
		})
	}
	s.ensurePersistRetryLoopLocked()
}

// ensurePersistRetryLoopLocked starts the singleton background persist-retry
// goroutine if one is not already running (#1799/#5835). The loop re-drives
// both a degraded active-config write AND a degraded confirm.json removal until
// both are durable. Caller holds s.mu (write lock).
func (s *Store) ensurePersistRetryLoopLocked() {
	if s.closed || s.persistRetryActive {
		return
	}
	if s.persistRetryStop == nil {
		s.persistRetryStop = make(chan struct{})
	}
	done := make(chan struct{})
	s.persistRetryActive = true
	s.persistRetryDone = done
	initial := s.persistRetryInitialBackoff
	if initial <= 0 {
		initial = time.Second
	}
	maxBackoff := s.persistRetryMaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = 60 * time.Second
	}
	stop := s.persistRetryStop
	go s.persistRetryLoop(initial, maxBackoff, stop, done)
}

// clearConfirmResolutionPendingLocked finalizes a #5473 DEFERRED confirm.json
// removal: it drops the crash-recovery record once the replacement config is
// durable on disk. A commit-confirmed window that was resolved in memory
// (timeout auto-rollback, boot recovery, or an HA config-sync supersede) but
// whose resolving active write FAILED keeps confirm.json (fail-closed) and
// marks the removal pending via confirmResolvePendingPersist. This is called
// from every path that lands a DURABLE active-config write — the persist-retry
// heal and every superseding commit/sync — so the retained record is dropped
// exactly when the replacement it was guarding becomes durable, never before.
// No-op unless a removal was deferred. It reports whether a deferral was
// pending (and thus a removal attempted) so a caller that ALSO resolves the
// same single file later in the same operation can skip its own attempt
// (#9887/SPARK-F2: one drain per op, not two journals for one record).
// Caller holds s.mu (write lock).
func (s *Store) clearConfirmResolutionPendingLocked() bool {
	if !s.confirmResolvePendingPersist {
		return false
	}
	if s.firstCommitTeardownOwed {
		// The active rollback target has just become durable. For a FIRST
		// rollback, publish teardown debt before clearing the retained
		// confirm.json recovery record.
		if err := s.noteFirstCommitTeardownLocked(); err != nil {
			s.deferFirstCommitTeardownMarkerLocked(err)
			return true
		}
	}
	// The replacement active marker is durable, so this boot-recovery intent
	// no longer needs replay; do not let it overwrite a later confirm record.
	s.firstCommitRecoveryIntent = nil
	s.confirmResolvePendingPersist = false
	// #5835: the replacement config is durable, so remove the retained record.
	// A durable-removal failure here retains retry debt (degraded health +
	// background retry) rather than being swallowed — the loop re-drives it.
	s.resolveConfirmRemovalLocked("confirm_resolution_finalize")
	return true
}

// clearPendingConfirmLocked cancels an armed commit-confirmed rollback
// timer and discards its rollback target, treating whatever the caller is
// about to promote (a plain commit, an HA config-sync apply, or the
// operator's explicit confirmation) as the CONFIRMATION of the pending
// confirmed commit. This is Junos semantics: any subsequent explicit
// `commit` confirms a pending `commit confirmed`. It is a no-op when no
// timer is armed and returns true only when a pending timer was cleared.
// Must be called under s.mu.
//
// The confirmGen bump is load-bearing (#1817): time.Timer.Stop() cannot
// un-fire a callback that has already started and is blocked on s.mu.
// Bumping the generation makes that already-fired-but-blocked callback a
// no-op in PromoteRollback (gen mismatch), so it cannot revert the newer
// config the caller just promoted.
//
// A nested `commit confirmed` (CommitConfirmed while one is pending) does
// NOT go through here — it re-arms its own timer and PRESERVES the
// original rollback target — so this only fires on a PLAIN commit / sync /
// explicit confirm, never on a confirmed→confirmed re-arm.
// It returns (cleared, removeErr): cleared is true iff a pending timer was
// cancelled; removeErr is the durable confirm.json-removal failure, if any.
// The removal ALWAYS retains retry debt on failure (degraded health +
// background retry) regardless of caller, so the stale record converges to
// deletion; removeErr is returned in addition so an EXPLICIT ConfirmCommit can
// surface it to the operator (#5835). The non-returning callers (plain commit,
// demotion) ignore removeErr and rely on the retained retry debt.
func (s *Store) clearPendingConfirmLocked() (cleared bool, removeErr error) {
	firstCommit := s.confirmPrevFirst
	if !s.cancelPendingConfirmTimerLocked() {
		return false, nil
	}
	s.notifyFirstCommitConfirmedLocked(firstCommit)
	// #4577: the pending confirm is now confirmed (plain commit / HA sync /
	// explicit confirm / demotion) — drop the persisted crash-recovery state
	// so a later restart does not resurrect a stale rollback window. A nested
	// confirmed re-arm does NOT pass through here (it re-writes confirm.json
	// with the extended deadline in CommitConfirmed), so this only fires on a
	// genuine confirmation.
	//
	// #5473: the callers that reach here have ALREADY made the confirming
	// config durable (CommitWithDescription/CommitConfirmed persist-before-
	// promote; ConfirmCommit/ConfirmPendingOnDemotion do not replace the active
	// config at all), so removing confirm.json now is the durable transition.
	// The degrade-not-fail sync path does NOT use this helper — it cancels the
	// timer with cancelPendingConfirmTimerLocked and orders confirm.json removal
	// AFTER its (possibly failing) write.
	//
	// #5835: a durable-removal failure is no longer swallowed — it retains retry
	// debt (degraded health + background retry) AND is returned so an explicit
	// ConfirmCommit surfaces it. Before this fix removeConfirmState was void, so
	// a confirmation reported success while confirm.json lingered and a restart
	// resurrected the stale rollback.
	return true, s.resolveConfirmRemovalLocked("confirm_resolve")
}

// cancelPendingConfirmTimerLocked cancels an armed commit-confirmed rollback
// timer and discards its in-memory rollback target WITHOUT touching the
// persisted confirm.json. Returns true iff a timer was armed. This is the
// timer-half of clearPendingConfirmLocked; a caller that resolves the window
// with a DEGRADE-NOT-FAIL active write (SyncApply) uses this so confirm.json
// removal can be ordered AFTER the replacement write is durable (#5473) rather
// than removed up front and lost if that write fails. Caller holds s.mu.
//
// The confirmGen bump is load-bearing (#1817): time.Timer.Stop() cannot un-fire
// a callback that has already started and is blocked on s.mu. Bumping the
// generation makes that already-fired-but-blocked callback a no-op in
// PromoteRollback (gen mismatch).
func (s *Store) cancelPendingConfirmTimerLocked() bool {
	if s.confirmTimer == nil {
		return false
	}
	s.confirmTimer.Stop()
	s.confirmGen++ // invalidate a callback that already fired and is blocked on s.mu
	s.confirmTimer = nil
	s.confirmPrevTree = nil
	s.confirmPrevCfg = nil
	s.confirmPrevTimestamp = time.Time{}
	s.confirmPrevComment = ""
	s.confirmPrevSyncProduced = false
	s.confirmPrevFirst = false
	s.confirmPrevAbsent = false
	s.confirmDeadline = time.Time{} // #9615
	s.confirmRecovered = false
	s.confirmAlarm = ""
	return true
}

// journalCommitConfirmLocked records a confirmation of a pending
// commit-confirmed window (#16721). Every path that clears a pending
// window through clearPendingConfirmLocked — explicit confirm, plain
// commit, HA sync supersede, demotion — journals exactly one
// commit_confirm row with its principal, so `show system commit
// history` can show that the window was confirmed and by whom. The
// row carries the active config hash at confirmation time. Caller
// holds s.mu; journalLog never fails the caller.
func (s *Store) journalCommitConfirmLocked(principal string) {
	if principal == "" {
		principal = UnknownPrincipal
	}
	s.journalLog(&JournalEntry{
		Action:     "commit_confirm",
		ConfigHash: journalConfigHash(s.active),
		Principal:  principal,
	})
}

// ConfirmCommit cancels the auto-rollback timer, confirming the config.
func (s *Store) ConfirmCommit() error { return s.ConfirmCommitAs("") }

// ConfirmCommitAs is ConfirmCommit scoped to a config-lock holder session
// (#5059): a non-holder session must not confirm (and thereby cancel the
// auto-rollback of) another session's pending commit-confirmed. sessionID == ""
// bypasses ownership (internal/system caller, e.g. the confirm-on-sync path).
//
// #14985 (D36-05): a session-scoped caller must HOLD the lock, not merely
// avoid conflicting with a recorded holder. ensureHolderLocked's deliberate
// bypasses for OTHER mutators — "not in config mode" (short-circuit on
// !s.configDir) and "no recorded holder" (the internal/local
// EnterConfigure() state) — are fail-open here: a pending confirm window
// SURVIVES ExitConfigure, so after the owner exits (or disconnects, or is
// reclaimed) any well-formed session token could confirm a window it never
// armed, permanently cancelling the auto-rollback. The extra check below
// requires a recorded holder equal to the caller whenever a window is
// actually pending. When nothing is pending the call still reaches the
// "no pending confirmed commit" error, preserving existing behaviour for
// holder and non-holder alike; when nothing is pending there is nothing
// to protect. The internal ("") caller keeps its bypass.
func (s *Store) ConfirmCommitAs(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureHolderLocked(sessionID); err != nil {
		return err
	}
	if sessionID != "" && s.confirmTimer != nil && s.effectiveHolderLocked() != sessionID {
		return fmt.Errorf("%w", ErrConfigLockedByOther)
	}
	cleared, removeErr := s.clearPendingConfirmLocked()
	if !cleared {
		return fmt.Errorf("no pending confirmed commit")
	}
	// #16721: journal the confirmation. sessionID is the bearer-like
	// lock token and must never be persisted, so this session-scoped
	// entry point records the explicit unknown sentinel;
	// ConfirmCommitPrincipalAs carries a redacted transport principal.
	s.journalCommitConfirmLocked(UnknownPrincipal)

	slog.Info("commit confirmed")
	// #5835: the timer is cancelled and the config is confirmed IN MEMORY, but
	// the durable removal of confirm.json failed. Surface it: a restart before
	// the retained background retry heals could resurrect the stale rollback.
	// The retry debt + degraded health were already retained inside
	// clearPendingConfirmLocked; returning the error lets the operator act.
	if removeErr != nil {
		return fmt.Errorf("commit confirmed in memory, but durably clearing the pending "+
			"commit-confirmed record failed (persistence degraded; a restart before the "+
			"background retry heals may roll back): %w", removeErr)
	}
	return nil
}

// ConfirmCommitPrincipalAs is ConfirmCommitAs with an explicit journal
// principal (#16721): transport handlers that already derived a
// redacted principal (FormatJournalPrincipal) pass it so the
// commit_confirm journal row names who confirmed. sessionID remains
// the holder-scope token only and is never journaled.
func (s *Store) ConfirmCommitPrincipalAs(sessionID, principal string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureHolderLocked(sessionID); err != nil {
		return err
	}
	if sessionID != "" && s.confirmTimer != nil && s.effectiveHolderLocked() != sessionID {
		return fmt.Errorf("%w", ErrConfigLockedByOther)
	}
	cleared, removeErr := s.clearPendingConfirmLocked()
	if !cleared {
		return fmt.Errorf("no pending confirmed commit")
	}
	if principal == "" {
		principal = UnknownPrincipal
	}
	s.journalCommitConfirmLocked(principal)
	slog.Info("commit confirmed")
	if removeErr != nil {
		return fmt.Errorf("commit confirmed in memory, but durably clearing the pending "+
			"commit-confirmed record failed (persistence degraded; a restart before the "+
			"background retry heals may roll back): %w", removeErr)
	}
	return nil
}

// ConfirmPendingOnDemotion confirms any pending `commit confirmed` window
// because this node is being DEMOTED from RG0 primary (#4378). It is the
// demotion-event analogue of #3861's confirm-on-plain-commit / confirm-on-sync:
// it cancels the armed rollback timer and bumps confirmGen (via
// clearPendingConfirmLocked) so an already-fired-but-blocked callback no-ops in
// PromoteRollback, and returns true iff a pending window was cleared. Unlike
// ConfirmCommit it does NOT return an error when nothing is pending — demotion
// fires on every clean weight-based failover and the common case is no pending
// commit-confirmed.
//
// CONFIRM (keep the committed config), not roll back: the committing node
// pushed the committed config to the peer via config-sync at commit-confirmed
// time (commitConfirmedAndApply -> applyAndSyncCommitted ->
// pushCommittedConfigToPeer). The peer — now RG0 primary — is therefore
// already running that committed config. Rolling THIS node's store back to the
// pre-confirm tree while the primary keeps the commit would diverge the two
// nodes (the #4378 bug, surfacing at the next failover). Confirming keeps both
// nodes converged on the committed config.
func (s *Store) ConfirmPendingOnDemotion() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	cleared, _ := s.clearPendingConfirmLocked()
	if !cleared {
		return false
	}
	// #16721: demotion is a confirmation path with no operator
	// principal; record it under the system demotion label.
	s.journalCommitConfirmLocked("system:rg-demotion")

	// #5835: demotion is an event with no operator to return an error to; a
	// durable-removal failure is already retained as retry debt + degraded
	// health inside clearPendingConfirmLocked, so it converges autonomously.
	slog.Info("commit confirmed: confirmed on RG0 demotion (peer holds the synced config)")
	return true
}

// IsConfirmPending returns true if a commit confirmed is awaiting confirmation.
func (s *Store) IsConfirmPending() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.confirmTimer != nil
}

// fireConfirmTimer is the commit-confirmed auto-rollback timer's expiry
// dispatch (#1922 Item 1a). It runs on the timer's own goroutine.
//
// It prefers the daemon-owned rollback transaction (rollbackExecutor) so
// store promotion + dataplane re-apply run atomically under the daemon
// apply semaphore — and so SERVICE-mode (gRPC/REST/remote-cli) timeouts
// re-apply the dataplane at all, which the old interactive-only callback
// never did. The executor is read under s.mu but invoked WITHOUT holding
// s.mu (it acquires applySem then re-enters the store via PromoteRollback;
// holding s.mu across that would invert the applySem->s.mu lock order).
// When no executor is registered (tests / non-daemon embedders) it falls
// back to the self-contained performAutoRollback (store-state only).
func (s *Store) fireConfirmTimer(gen uint64) {
	s.mu.Lock()
	exec := s.rollbackExecutor
	s.mu.Unlock()
	if exec != nil {
		exec(gen)
	} else {
		s.performAutoRollback(gen)
	}
}

// RetryConfirmedRollback dispatches a retry of the commit-confirmed rollback
// for gen exactly as the confirm timer dispatches the first attempt
// (fireConfirmTimer): through the executor registered with
// SetRollbackExecutor, called outside s.mu, or performAutoRollback when none
// is registered. The daemon's executor schedules it when a rollback must be
// retried (#19089). That retry used to call the daemon's executor function
// directly, so it was the one rollback execution that bypassed whatever the
// store had registered: a test fixture that wraps the registered executor to
// admit and join every rollback could not see it. In production the
// registered executor IS the daemon's executeConfirmedRollback (registered
// at daemon init, before any commit can be issued), so the retry runs the
// same function as before.
func (s *Store) RetryConfirmedRollback(gen uint64) {
	s.fireConfirmTimer(gen)
}

// PromoteRollback performs ONLY the store-state half of a commit-confirmed
// timeout rollback, atomically under s.mu, and returns the compiled
// pre-confirmed config so the caller can re-apply it to the dataplane
// (#1922 Item 1a, Path Option B). The store is the single owner of the
// promotion primitive; the daemon's rollback executor holds the apply
// semaphore around this call + its own re-apply so promotion and re-apply
// are one critical section relative to a concurrent commit.
//
// gen must be the confirmGen captured when the calling timer was armed.
// A mismatch means the callback was superseded (nested CommitConfirmed
// re-armed, or ConfirmCommit confirmed) after it fired but before it took
// s.mu; rolling back would revert a NEWER commit to an older tree (Codex
// review on PR #1817). On mismatch — or when there is no pending rollback
// target (confirmPrevTree==nil, e.g. a stale/double timer fire) — this
// returns (nil, false) and mutates nothing.
//
// IMPORTANT: ok=true means "store state was promoted", NOT "prevCfg is
// non-nil". On a FIRST commit confirmed (fresh store) the rollback target
// tree is the empty pre-config tree (confirmPrevTree != nil) but the
// compiled config recorded at arm time is nil (a fresh store has
// active=&ConfigTree{} but compiled=nil). PromoteRollback then promotes
// the store back to the empty tree exactly as the prior performAutoRollback
// did and returns (nil, true). The caller MUST nil-check prevCfg before
// applying it to the dataplane — exactly as the old code's
// `if fn != nil && prevCfg != nil` guard did. Re-applying that
// first-commit-to-bootstrap case to the dataplane (and not persisting an
// empty *committed* tree) is #1922 Item 1b, DEFERRED to PR-2; this PR
// leaves that path's behavior unchanged (store reverts, dataplane is not
// re-applied). The #1817 confirmGen guard and #1799 persist-failure
// semantics are preserved verbatim.
//
// Before this promotion, the daemon's first-commit timeout path durably writes
// a host-auth closeout obligation through BeginFirstCommitHostAuthCloseout.
// The ordering is intentional: once the empty never-committed active state is
// durable, a crash between host-auth owners must still leave replay intent.
func (s *Store) PromoteRollback(gen uint64) (prevCfg *config.Config, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if gen != s.confirmGen {
		return nil, false
	}
	if s.confirmPrevTree == nil {
		return nil, false
	}

	// #16719: capture whether this rollback discards a dirty candidate
	// BEFORE the reset below clears the flag. A commit authorized over
	// that candidate (AuthorizeCommit before the timeout, parked on
	// applySem) must not promote the reset candidate and report
	// success: the staged edits it was authorized for no longer exist.
	discardedDirty := s.dirty

	prevAbsentRollback := s.confirmPrevAbsent
	s.confirmPrevAbsent = false
	targetTree := s.confirmPrevTree
	targetTimestamp := s.confirmPrevTimestamp
	targetComment := s.confirmPrevComment
	targetSyncProduced := s.confirmPrevSyncProduced
	if prevAbsentRollback || s.confirmPrevFirst {
		targetTimestamp = time.Time{}
		targetComment = ""
		targetSyncProduced = false
	}
	if prevAbsentRollback {
		targetTree = &config.ConfigTree{}
	}
	var revertedTree *config.ConfigTree
	if s.active != nil {
		revertedTree = s.active.Clone()
	}
	if !prevAbsentRollback {
		// #16064 / #19480: publish the old-history/next-active dual binding
		// before active.json is rewritten and before s.active/s.history shift,
		// so a crash between active rename and saveRollbackFiles still recovers
		// byte-verifiable history instead of mass-tombstoning the ladder.
		if err := s.prepareRollbackForCommitWithOrigin(targetTree, targetTimestamp, targetComment, targetSyncProduced, rollbackPrepareConfirmPrev{}); err != nil {
			slog.Warn("failed to prepare rollback metadata for commit-confirmed timeout", "err", err)
		}
	}
	if revertedTree != nil {
		// #19480 / #19487 / #19598: preserve the timed-out unconfirmed
		// configuration in rollback slot 1 with ITS OWN commit metadata.
		s.history.Push(&HistoryEntry{
			Config:       revertedTree,
			Timestamp:    s.activeTimestamp,
			Comment:      s.activeComment,
			SyncProduced: s.activeSyncProduced,
		})
	}
	targetCompiled := s.confirmPrevCfg
	if prevAbsentRollback {
		targetCompiled = nil
	}
	s.active = targetTree
	s.activeTimestamp = targetTimestamp
	s.activeComment = targetComment
	s.activeSyncProduced = targetSyncProduced
	s.clearLoadedConfirmPrevLocked()
	s.loadRawActiveHash = ""
	s.compiled = targetCompiled
	s.publishActiveLocked() // #9905: publish the new active snapshot
	if s.candidate != nil {
		s.candidate = s.active.Clone()
		s.bumpCandidateGenLocked() // #5848: candidate reset on auto-rollback
	}
	s.dirty = false
	if discardedDirty {
		// Invalidate every authority minted before this discard by
		// advancing the dedicated discard counter each such authority
		// recorded at mint time. This extends the #15055 first-commit
		// invalidation to the non-first dirty case its predicate
		// excluded; a clean (non-dirty) rollback discards nothing and
		// must not invalidate the holder (pinned by the #15055
		// control). The counter is NOT holderEpoch: the holder did
		// not change here, so pre- and post-discard mints by the same
		// holder share a holderEpoch (see rollbackDiscardGen).
		s.rollbackDiscardGen++
	}
	s.noteLocalActivePromotionLocked() // #9530: the timeout revert is a local promotion too

	s.confirmTimer = nil
	s.confirmPrevTree = nil
	s.confirmPrevTimestamp = time.Time{}
	s.confirmPrevComment = ""
	s.confirmPrevSyncProduced = false
	// #1922 Item 1b: first-commit rollback target. On a fresh-store FIRST
	// commit confirmed, confirmPrevCfg is nil here, so prevCfg below is nil
	// and ok is true — the store reverts to the empty tree. The caller
	// (the daemon executor) detects prevCfg==nil and rolls the dataplane
	// back via enterBootstrapMode rather than applying an empty config.
	prevCfg = s.compiled
	s.confirmPrevCfg = nil
	// #6538: the recorded flag, not `prevCfg == nil`. A nil prevCfg ALSO
	// happens when recoverPendingConfirmLocked could not compile the recovered
	// rollback target, and treating that as a first commit persists
	// committed=0 over a real config — which durably re-classifies the next
	// boot into bootstrap.
	firstCommitRollback := s.confirmPrevFirst
	s.confirmPrevFirst = false
	s.confirmDeadline = time.Time{} // #9615
	s.confirmRecovered = false
	s.confirmAlarm = ""

	// Persist reverted config to disk. Option B (#1799): the rollback
	// ALWAYS proceeds in memory — reverting the running config is the
	// safety property — but a persist failure here used to leave the
	// UNCONFIRMED candidate on disk, so a reboot would load the config
	// the operator never confirmed. The degraded flag + singleton
	// retry make the failure visible (/health 503, gauge, journal
	// ERROR) and heal the disk in the background.
	//
	// #1922 Item 1b: on a first-commit rollback the reverted tree is the
	// empty bootstrap tree. It MUST be persisted with the never-committed
	// marker (committed=0), NOT as an operator-committed-empty config —
	// otherwise a subsequent restart would classify committed-empty =>
	// normal (Item 2 case 5) and take over interfaces on an empty config.
	// everCommitted is cleared so the in-memory predicate also reads
	// never-committed without a restart.
	var perr error
	if firstCommitRollback {
		// #15055 (A32-02): the candidate was just reset to the empty
		// rollback tree above. Advance the holder epoch so a commit
		// authority minted for the pre-rollback holder (AuthorizeCommit
		// before the timeout fired, e.g. while its daemon commit waited
		// on applySem) fails verification at promotion instead of
		// promoting the reset candidate under the old holder's authority.
		// Scoped to the first-commit branch: an ordinary rollback over a
		// CLEAN candidate restores a real prior config and must not
		// invalidate the holder. #16719: a NON-first rollback that
		// DISCARDs a dirty candidate is invalidated separately above
		// via the rollbackDiscardGen counter (not holderEpoch — the
		// holder did not change, only its staged edits were discarded).
		s.holderEpoch++
		// Record the never-committed marker for BOTH the immediate write
		// and the degraded-retry loop, so a failed-then-healed write still
		// persists committed=0 (Codex r1 release-blocker).
		s.persistMarkerCommitted = false
		s.everCommitted = false
		s.activeAbsent = false
		perr = s.writeActiveMarker(s.active, false)
	} else if prevAbsentRollback {
		// #19261: this window was armed out of a #10297 absent-active
		// fail-closed state. Restoring it must remove active.json instead of
		// materializing a committed-empty active.json that would boot into
		// bootClassNormal on the next restart.
		s.persistMarkerCommitted = true
		s.everCommitted = true
		s.activeAbsent = true
		perr = s.deleteActive()
	} else {
		s.persistMarkerCommitted = true
		s.activeAbsent = false
		perr = s.writeActive(s.active)
	}
	// #5473: model confirm.json removal as a DURABLE transition. The record is
	// the crash-recovery intent that re-drives this rollback to the target
	// (confirmPrevTree). It may be removed ONLY once that target is durable on
	// disk — i.e. only when the writeActive above SUCCEEDED.
	if perr != nil {
		// The rollback to the target is NOT durable (disk still holds the
		// pre-rollback config). Removing confirm.json here would delete the only
		// record that would re-drive the rollback on the next boot: a crash
		// before the degraded retry heals would then boot the pre-rollback
		// config with NO recovery record (the #5473 crash-window loss). Instead
		// keep confirm.json and defer its removal until the retry lands the
		// rollback target durably (clearConfirmResolutionPendingLocked).
		s.noteActivePersistFailureLocked("auto_rollback", perr)
		s.confirmResolvePendingPersist = true
		if !prevAbsentRollback && isPostRenameDurabilityFailure(perr) {
			// #15190 / #19480: a post-rename durability failure already made
			// the reverted active.json visible on disk, so persist the shifted
			// ladder immediately to stay bound to it across a crash.
			s.saveRollbackFiles()
		} else {
			// #15190 / #19480: on a pre-rename active write (or deleteActive)
			// failure, disk still holds the unconfirmed active.json. Defer
			// saving the shifted ladder until persist retry lands the rollback
			// target durably so a pre-heal restart keeps its readable ladder.
			s.rollbackPersistDelayed = true
		}
	} else {
		// The rollback target is durable — drop the crash-recovery record now.
		// #4577: idempotent on the residual crash window between the successful
		// writeActive above and this remove (a Load recovery re-runs the
		// now-no-op rollback to the already-persisted target).
		s.persistDegraded = false
		s.confirmResolvePendingPersist = false
		// Defense in depth; clearConfirmResolutionPendingLocked is the primary clear.
		s.firstCommitRecoveryIntent = nil
		// #19480 / #14578: persist the shifted rollback ladder (including the
		// timed-out unconfirmed config at slot 1) and bind rollback-meta.json
		// to the new active.json inode (or absent-active slot hashes for #19261).
		s.saveRollbackFiles()
		// #16492: the durable rollback target supersedes a deferred
		// api-auth migration; retire its staging record.
		s.retireSupersededAPIAuthMigrationStaging()
		// #5835: removal is durable-or-retry — a failed DeleteConfirm retains
		// retry debt + degraded health rather than being swallowed, so a crash
		// before the retry heals cannot leave a stale record that re-reverts.
		s.resolveConfirmRemovalLocked("auto_rollback_remove")
	}

	// Log to journal
	s.journalLog(&JournalEntry{
		Action:     "auto_rollback",
		ConfigHash: journalConfigHash(s.active),
		Principal:  "system:commit-confirmed-timeout",
	})

	return prevCfg, true
}

// performAutoRollback is the self-contained fallback rollback used when no
// daemon rollback executor is registered (tests / non-daemon embedders).
// It promotes store state via PromoteRollback (the single promotion
// primitive); it does NOT re-apply the dataplane — a non-daemon embedder
// has no dataplane to re-apply, and the daemon path goes through
// SetRollbackExecutor + executeConfirmedRollback instead (#1922 Item 1a).
// gen must be the confirmGen captured when the calling timer was armed.
func (s *Store) performAutoRollback(gen uint64) {
	if _, ok := s.PromoteRollback(gen); !ok {
		return
	}
	slog.Warn("commit confirmed timed out, configuration rolled back")
}

// Rollback reverts the candidate to a previous configuration.
// n=0 reverts to active; n>0 reverts to the nth previous commit.
func (s *Store) Rollback(n int) error { return s.RollbackAs("", n) }

// RollbackAs is Rollback scoped to a config-lock holder session (#5059).
// sessionID == "" bypasses ownership (internal/system caller).
func (s *Store) RollbackAs(sessionID string, n int) error {
	return s.RollbackAsPlantClass(sessionID, "", n)
}

// RollbackAsPlantClass binds the authenticated planting class atomically with
// the restored candidate so historical payloads cannot retain stale authority.
func (s *Store) RollbackAsPlantClass(sessionID, plantClass string, n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// #3893: `rollback N` mutates the candidate; reject it on a read-only
	// secondary. This is the user-session verb, distinct from the internal
	// commit-confirmed timeout revert PromoteRollback (which promotes the
	// active config directly and is intentionally NOT gated).
	if err := s.ensureWritableLocked(); err != nil {
		return err
	}
	// #5059: reject a rollback issued by a session that is not the config-lock
	// holder — it mutates the shared candidate.
	if err := s.ensureHolderLocked(sessionID); err != nil {
		return err
	}
	if s.candidate == nil {
		return fmt.Errorf("not in configuration mode")
	}
	s.touchConfigLockLocked() // #4476: a rollback is activity — refresh the lease

	if n == 0 {
		s.candidate = s.active.Clone()
		s.bumpCandidateGenLocked() // #5848: candidate replaced by rollback 0
		s.dirty = false
		return nil
	}

	entry, err := s.rollbackEntry(n)
	if err != nil {
		return err
	}
	target := entry.Config.Clone()
	config.StampChangedEventPlantClasses(s.candidate, target, plantClass)
	s.candidate = target
	s.bumpCandidateGenLocked() // #5848: candidate replaced by rollback n
	s.dirty = true
	return nil
}

// rollbackTree resolves rollback slot n to its config tree (#15657
// V45-03). Junos rollback 0 is the active configuration, so n == 0
// returns s.active; n >= 1 resolves the 1-based history slot via
// rollbackEntry (including its tombstone refusal). Callers must hold
// s.mu (read or write). Show-path callers use this so `show ...
// rollback 0` and `compare 0` render/diff the active config instead
// of failing on history.Get(-1); the mutation path keeps its own
// explicit n == 0 arm in RollbackAsPlantClass.
func (s *Store) rollbackTree(n int) (*config.ConfigTree, error) {
	if n == 0 {
		return s.active, nil
	}
	entry, err := s.rollbackEntry(n)
	if err != nil {
		return nil, err
	}
	return entry.Config, nil
}

// rollbackEntry resolves rollback slot n (1-based) to its HistoryEntry.
// It returns a clear error both when n is out of range and when the slot
// was tombstoned at load time because its on-disk file could not be read
// or parsed (#4810) — the caller must never silently fall through to a
// DIFFERENT slot's config just because an intermediate slot was skipped.
// See loadRollbackHistory: a tombstone (HistoryEntry with a nil Config)
// occupies the slot's exact position so `rollback N` / `show ... rollback
// N` always resolve slot N, never slot N+1. Callers must hold s.mu (read
// or write — History reads are not independently synchronized).
func (s *Store) rollbackEntry(n int) (*HistoryEntry, error) {
	entry, err := s.history.Get(n - 1)
	if err != nil {
		return nil, err
	}
	if entry.Config == nil {
		return nil, fmt.Errorf("rollback slot %d is unreadable (failed to load at startup); see log for detail", n)
	}
	return entry, nil
}

// ListHistory returns all history entries, most recent first (goroutine-safe).
func (s *Store) ListHistory() []*HistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.history.List()
}

// CommitHistoryRow is one row of `show system commit history` (#16721).
// RollbackSlot is the row's Junos rollback label: 0 for the live
// (most recent) commit (`rollback 0` = the active config), k>=1 for
// the commit whose tree `rollback k` restores (slot k holds that
// commit's promoted tree), and -1 when the row carries no label (a
// commit_confirm or auto_rollback record, or a commit whose tree has
// rotated out of the retained ladder). Renderers print the label
// only when it is >= 0, so label k names the commit `rollback k`
// restores.
type CommitHistoryRow struct {
	Entry        *JournalEntry
	RollbackSlot int // -1 = no label
}

// ListCommitHistory returns recent commit journal entries in journal
// order (most recent last). MEMORY is bounded by limit (#1896, #19486): when
// limit > 0, the reverse scan stops after collecting limit commit-family rows
// (commit, commit_confirmed, commit_confirm, auto_rollback), skipping
// interleaved non-commit actions (config_sync, persist_error, system_action,
// etc.) so non-commit bursts cannot starve commit history — work is still
// O(scanned suffix), up to O(segment) per segment when commit rows are sparse,
// all under the journal lock (#9898). limit <= 0 reads everything subject to
// the per-segment byte cap (persist_failure_test relies on it).
// ListCommitHistory obtains the rows from ListCommitHistoryRows, which holds
// Store.mu while pairing the journal scan with the active tree and retained
// ladder, so concurrent commits cannot mix generations across those sources.
func (s *Store) ListCommitHistory(limit int) ([]*JournalEntry, error) {
	rows, err := s.ListCommitHistoryRows(limit)
	if err != nil {
		return nil, err
	}
	commits := make([]*JournalEntry, len(rows))
	for i, r := range rows {
		commits[i] = r.Entry
	}
	return commits, nil
}

// syncGapSummary summarizes all config_sync entries observed between two
// adjacent rendered commit-history rows in O(1) memory during a reverse
// journal scan (#19486).
type syncGapSummary struct {
	present       bool
	alwaysBarrier bool
	uniformHash   string
	lastHash      string
}

func (g *syncGapSummary) observeReverse(configHash string) {
	if !g.present {
		g.present = true
		g.lastHash = configHash
		if configHash == "" {
			g.alwaysBarrier = true
		} else {
			g.uniformHash = configHash
		}
		return
	}
	if configHash == "" || configHash != g.uniformHash {
		g.alwaysBarrier = true
	}
}

// ListCommitHistoryRows is ListCommitHistory plus the Junos rollback
// label of each row (#16721). Rows stay in journal order (most recent
// last); rendering most-recent-first is the renderer's job.
//
// Labels are reconciled against the actual active tree and retained ladder
// using each commit row's ConfigHash, the hash of the same Format() text
// stored in rollback slots. Rows with no matching active/retained tree stay
// unlabelled. Matching is one-to-one and newest-first per hash, preserving
// distinct commit rows even when consecutive commits have identical trees.
// commit_confirm and auto_rollback rows never receive labels. Because a
// timed-out commit_confirmed tree is pushed onto the rollback ladder (#19480),
// a reverted commit_confirmed row remains eligible for its retained rollback
// slot (e.g. slot 1 immediately after timeout, or deeper after later commits)
// while being disqualified from claiming live slot 0 (even when its config
// hash matched the pre-confirm active config).
//
// A config_sync that changes the active hash is a generation barrier: its
// active generation has no commit row, so older same-hash commit rows may
// match retained slots but cannot claim live slot 0. An equivalent sync
// creates no barrier. This also avoids positional skew after sync pushes
// without commit rows or journal-tail truncation. When limit > 0, the scan
// collects up to limit commit-family rows post-filter (#19486) while
// preserving sync-barrier and confirm-window-break semantics; generations with
// no matching row stay unlabelled.
func (s *Store) ListCommitHistoryRows(limit int) ([]CommitHistoryRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var rows []CommitHistoryRow
	syncBoundary := 0
	// windowBreaks records row-index boundaries where a non-rendered journal
	// event (an unreadable confirm.json on boot (#8566) or a config_sync)
	// terminated any prior pending commit_confirmed window. Walking backward
	// across such a boundary must clear inRevertedWindow so an earlier
	// surviving commit_confirmed row is never misclassified as reverted by a
	// later auto_rollback.
	windowBreaks := make(map[int]bool)

	if limit <= 0 {
		entries, err := s.journal.Tail(0)
		if err != nil {
			return nil, err
		}
		activeHash := ""
		for _, e := range entries {
			switch e.Action {
			case "commit", "commit_confirmed", "auto_rollback":
				rows = append(rows, CommitHistoryRow{Entry: e, RollbackSlot: -1})
				activeHash = e.ConfigHash
			case "commit_confirm":
				rows = append(rows, CommitHistoryRow{Entry: e, RollbackSlot: -1})
			case "confirm_recovery_read_error":
				windowBreaks[len(rows)] = true
			case "config_sync":
				windowBreaks[len(rows)] = true
				if e.ConfigHash == "" || activeHash == "" || e.ConfigHash != activeHash {
					syncBoundary = len(rows)
				}
				activeHash = e.ConfigHash
			}
		}
	} else {
		// #19486: reverse-scan until limit commit-family rows are collected
		// rather than slicing raw Tail(limit) pre-filter, so bursts of
		// non-commit entries cannot starve commit history while memory stays
		// O(limit) and syncBoundary/windowBreaks remain exact.
		newestFirst := make([]*JournalEntry, 0, min(limit, 64))
		revSyncGaps := make(map[int]*syncGapSummary)
		revWindowBreaks := make(map[int]bool)
		err := s.journal.ScanReverse(func(e *JournalEntry) bool {
			gapIdx := len(newestFirst)
			switch e.Action {
			case "commit", "commit_confirmed", "auto_rollback", "commit_confirm":
				newestFirst = append(newestFirst, e)
				return len(newestFirst) < limit
			case "confirm_recovery_read_error":
				revWindowBreaks[gapIdx] = true
			case "config_sync":
				revWindowBreaks[gapIdx] = true
				gap := revSyncGaps[gapIdx]
				if gap == nil {
					gap = &syncGapSummary{}
					revSyncGaps[gapIdx] = gap
				}
				gap.observeReverse(e.ConfigHash)
			}
			return true
		})
		if err != nil {
			return nil, err
		}

		n := len(newestFirst)
		if n > 0 {
			rows = make([]CommitHistoryRow, n)
			activeHash := ""
			applyGap := func(pos int) {
				revIdx := n - pos
				if revWindowBreaks[revIdx] {
					windowBreaks[pos] = true
				}
				if gap := revSyncGaps[revIdx]; gap != nil && gap.present {
					if gap.alwaysBarrier || activeHash == "" || gap.uniformHash != activeHash {
						syncBoundary = pos
					}
					activeHash = gap.lastHash
				}
			}
			applyGap(0)
			for pos := 0; pos < n; pos++ {
				e := newestFirst[n-1-pos]
				rows[pos] = CommitHistoryRow{Entry: e, RollbackSlot: -1}
				switch e.Action {
				case "commit", "commit_confirmed", "auto_rollback":
					activeHash = e.ConfigHash
				}
				applyGap(pos + 1)
			}
		}
	}

	// Index eligible commit rows newest-first by their post-commit tree
	// hash. Any commit_confirmed row (including a nested chain) that was
	// rolled back by a following auto_rollback is retained in the rollback
	// ladder (#19480), so it stays eligible for slot >= 1 while being
	// marked reverted so it can never claim live slot 0.
	byHash := make(map[string][]int)
	reverted := make(map[int]bool)
	inRevertedWindow := false
	for i := len(rows) - 1; i >= 0; i-- {
		if windowBreaks[i+1] {
			inRevertedWindow = false
		}
		e := rows[i].Entry
		switch e.Action {
		case "auto_rollback":
			inRevertedWindow = true
		case "commit_confirmed":
			if inRevertedWindow {
				reverted[i] = true
			}
			if e.ConfigHash != "" {
				byHash[e.ConfigHash] = append(byHash[e.ConfigHash], i)
			}
		case "commit":
			inRevertedWindow = false
			if e.ConfigHash != "" {
				byHash[e.ConfigHash] = append(byHash[e.ConfigHash], i)
			}
		case "commit_confirm":
			inRevertedWindow = false
		}
	}

	// Consume one matching row per real config generation. An active-tree
	// match must be at or after the latest changed-sync boundary and cannot
	// be a commit_confirmed row that timed out; older rows cannot stand in
	// for a sync-produced active generation. Empty hashes and unreadable
	// tombstone slots cannot be labeled.
	labelTree := func(tree *config.ConfigTree, slot, minimumRow int) {
		hash := journalConfigHash(tree)
		matches := byHash[hash]
		if hash == "" || len(matches) == 0 {
			return
		}
		pick := -1
		for j, rowIdx := range matches {
			if rowIdx < minimumRow {
				break
			}
			if slot == 0 && reverted[rowIdx] {
				continue
			}
			pick = j
			break
		}
		if pick < 0 {
			return
		}
		rows[matches[pick]].RollbackSlot = slot
		byHash[hash] = append(matches[:pick], matches[pick+1:]...)
	}
	if !s.activeSyncProduced {
		labelTree(s.active, 0, syncBoundary)
	}
	for slot := 1; slot <= s.history.Len(); slot++ {
		entry, err := s.history.Get(slot - 1)
		if err == nil && entry != nil && !entry.SyncProduced {
			labelTree(entry.Config, slot, 0)
		}
	}
	return rows, nil
}

// LogSystemAction appends an unattributed system-action entry for legacy and
// direct callers. Transport handlers that already know the authenticated
// principal use LogSystemActionAs instead.
func (s *Store) LogSystemAction(action string) {
	s.LogSystemActionAs(action, UnknownPrincipal)
}

// LogSystemActionAs appends a destructive-maintenance audit entry with the
// explicit actor/source label supplied by the caller.
func (s *Store) LogSystemActionAs(action, principal string) {
	s.journalLog(&JournalEntry{
		Action:    "system_action",
		Detail:    action,
		Principal: principal,
	})
}

// CommitDiffSummary returns a human-readable summary of changes between
// the active and candidate configs. Must be called while in config mode.
func (s *Store) CommitDiffSummary() string {
	s.mu.RLock()
	if s.candidate == nil {
		s.mu.RUnlock()
		return ""
	}
	// Render while the store read lock protects tree traversal. Returned line
	// strings remain valid after unlock, so diffing can run without cloning
	// either tree or building the full formatted strings.
	activeLines, err := s.active.FormatSetLinesBounded(nil, config.MaxFormatSetBytes, config.MaxFormatSetLines)
	if err != nil {
		s.mu.RUnlock()
		return fmt.Sprintf("diff summary unavailable: %v", err)
	}
	candidateLines, err := s.candidate.FormatSetLinesBounded(activeLines, config.MaxFormatSetBytes, config.MaxFormatSetLines)
	if err != nil {
		s.mu.RUnlock()
		return fmt.Sprintf("diff summary unavailable: %v", err)
	}
	s.mu.RUnlock()

	// Order-aware sequence diff (#15168, B24-01): the previous code sorted
	// both line lists, so a pure reorder of first-match policies counted as
	// zero changes. Compute an LCS over the ordered lines; lines off the LCS
	// are removed (old side) or added (new side). A moved line therefore
	// counts as one removal plus one addition, duplicate lines are handled
	// positionally, and identical order yields zero.
	added, removed := sequenceLineDiffCounts(activeLines, candidateLines)

	total := added + removed
	if total == 0 {
		return ""
	}
	return fmt.Sprintf("%d statement(s) changed (%d added, %d removed)", total, added, removed)
}

// maxExactLCSCells bounds the exact LCS work in sequenceLineDiffCounts.
// Above this many (old x new) middle-section cells the function falls
// back to multiset counts so a pathological full rewrite or reorder of
// a very large config cannot stall a commit for seconds; the fallback
// preserves added/removed multiplicities but not order sensitivity for
// that oversized middle section.
const maxExactLCSCells = 1 << 22

// sequenceLineDiffCounts returns (added, removed) between two ordered line
// lists via an LCS alignment (#15168). Lines on the LCS are unchanged;
// every other old line is a removal and every other new line is an addition,
// so a moved line counts once on each side and duplicates align positionally.
//
// #16718: the previous implementation allocated a full (lo+1)x(ln+1) int
// table — 1.1 GiB at 12k lines — on every CLI/gRPC commit. This version
// trims the common prefix and suffix (the common case is a small edit to a
// large config, which then costs almost nothing), computes the exact LCS
// length of the remaining middle with only two DP rows (O(min) memory), and
// only for a middle whose cell count exceeds maxExactLCSCells falls back to
// multiset difference counts (see maxExactLCSCells).
func sequenceLineDiffCounts(oldLines, newLines []string) (added, removed int) {
	lo, ln := len(oldLines), len(newLines)
	if lo == 0 {
		return ln, 0
	}
	if ln == 0 {
		return 0, lo
	}
	start := 0
	for start < lo && start < ln && oldLines[start] == newLines[start] {
		start++
	}
	endOld, endNew := lo, ln
	for endOld > start && endNew > start && oldLines[endOld-1] == newLines[endNew-1] {
		endOld--
		endNew--
	}
	oldMid := oldLines[start:endOld]
	newMid := newLines[start:endNew]
	if len(oldMid) == 0 {
		return len(newMid), 0
	}
	if len(newMid) == 0 {
		return 0, len(oldMid)
	}
	if int64(len(oldMid))*int64(len(newMid)) > maxExactLCSCells {
		return multisetLineDiffCounts(oldMid, newMid)
	}
	lcs := lcsLengthLinear(oldMid, newMid)
	return len(newMid) - lcs, len(oldMid) - lcs
}

// lcsLengthLinear returns the LCS length of a and b using two DP rows.
// The shorter slice is used as the row axis to bound memory.
func lcsLengthLinear(a, b []string) int {
	if len(b) > len(a) {
		a, b = b, a
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		curr[0] = 0
		ai := a[i-1]
		for j := 1; j <= len(b); j++ {
			if ai == b[j-1] {
				curr[j] = prev[j-1] + 1
			} else if prev[j] >= curr[j-1] {
				curr[j] = prev[j]
			} else {
				curr[j] = curr[j-1]
			}
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

// multisetLineDiffCounts returns added/removed by line multiplicity:
// lines present the same number of times on both sides cancel, regardless
// of position. Used only for oversized middle sections where an exact
// order-aware LCS would be too slow (see maxExactLCSCells).
func multisetLineDiffCounts(oldLines, newLines []string) (added, removed int) {
	counts := make(map[string]int, len(oldLines))
	for _, line := range oldLines {
		counts[line]++
	}
	matched := 0
	for _, line := range newLines {
		if counts[line] > 0 {
			counts[line]--
			matched++
		}
	}
	return len(newLines) - matched, len(oldLines) - matched
}

// clearLoadedConfirmPrevLocked drops transient confirm-prev and skew-active
// metadata cached by loadRollbackHistory once boot recovery completes or any
// subsequent promotion advances s.active (#19487). Caller holds s.mu.
func (s *Store) clearLoadedConfirmPrevLocked() {
	s.loadedConfirmPrevValid = false
	s.loadedConfirmPrevTimestamp = time.Time{}
	s.loadedConfirmPrevComment = ""
	s.loadedConfirmPrevSyncProduced = false
	s.loadedSkewPrevActiveHash = ""
	s.loadedSkewPrevActiveTimestamp = time.Time{}
	s.loadedSkewPrevActiveComment = ""
	s.loadedSkewPrevActiveSyncProduced = false
}

// historyMetadataForHashesLocked finds the most recent live rollback history
// entry matching any non-empty journal config hash in hashes (#19487). Caller
// holds s.mu.
func (s *Store) historyMetadataForHashesLocked(hashes ...string) (time.Time, string, bool, bool) {
	matches := func(h string) bool {
		if h == "" {
			return false
		}
		for _, want := range hashes {
			if want != "" && h == want {
				return true
			}
		}
		return false
	}
	for _, entry := range s.history.List() {
		if entry != nil && entry.Config != nil && matches(journalConfigHash(entry.Config)) {
			return entry.Timestamp, entry.Comment, entry.SyncProduced, true
		}
	}
	return time.Time{}, "", false, false
}

// resolveConfirmPrevMetadataLocked recovers the original commit timestamp,
// comment, and sync-origin marker for a pending commit-confirmed rollback
// target during boot recovery (#19487, #19598) without modifying confirm.json's
// strict schema:
//  1. persisted confirm_prev_timestamp / confirm_prev_comment /
//     confirm_prev_sync_produced from rollback-meta.json (captured by
//     loadRollbackHistory when the sidecar matched active, including #16064
//     pendingSkew and #10825 migrationAlias);
//  2. #16064 pendingSkew sidecar ActiveTimestamp/ActiveComment/ActiveSyncProduced
//     when ActiveHash matches prevTree (pre- or post-normalization);
//  3. legacy pre-#19487 fallback: newest live rollback history slot matching
//     prevTree (pre- or post-normalization), then newest commit-producing
//     journal entry (commit, commit_confirmed, config_sync) matching either
//     hash (covering tombstoned/rotated-out/empty slots).
//
// Caller holds s.mu.
func (s *Store) resolveConfirmPrevMetadataLocked(prevTree *config.ConfigTree, rawPrevGuardedHash, rawPrevJournalHash string) (time.Time, string, bool) {
	if s.loadedConfirmPrevValid {
		return s.loadedConfirmPrevTimestamp, s.loadedConfirmPrevComment, s.loadedConfirmPrevSyncProduced
	}
	normPrevGuardedHash := guardedConfigHash(prevTree)
	if s.loadedSkewPrevActiveHash != "" &&
		(s.loadedSkewPrevActiveHash == rawPrevGuardedHash ||
			(normPrevGuardedHash != "" && s.loadedSkewPrevActiveHash == normPrevGuardedHash)) &&
		(!s.loadedSkewPrevActiveTimestamp.IsZero() || s.loadedSkewPrevActiveComment != "" || s.loadedSkewPrevActiveSyncProduced) {
		return s.loadedSkewPrevActiveTimestamp, s.loadedSkewPrevActiveComment, s.loadedSkewPrevActiveSyncProduced
	}
	normPrevJournalHash := journalConfigHash(prevTree)
	if ts, comment, syncProduced, ok := s.historyMetadataForHashesLocked(rawPrevJournalHash, normPrevJournalHash); ok {
		return ts, comment, syncProduced
	}
	if s.journal != nil {
		if entries, err := s.journal.Tail(0); err == nil {
			for i := len(entries) - 1; i >= 0; i-- {
				e := entries[i]
				if e == nil || e.ConfigHash == "" {
					continue
				}
				switch e.Action {
				case "commit", "commit_confirmed", "config_sync":
					if (rawPrevJournalHash != "" && e.ConfigHash == rawPrevJournalHash) ||
						(normPrevJournalHash != "" && e.ConfigHash == normPrevJournalHash) {
						comment := ""
						if e.Action == "commit" {
							comment = e.Detail
						}
						return e.Timestamp, comment, e.Action == "config_sync"
					}
				}
			}
		}
	}
	return time.Time{}, "", false
}

// rollbackPath returns the file path for rollback slot n (1-based).
func (s *Store) rollbackPath(n int) string {
	return filepath.Join(filepath.Dir(s.filePath), fmt.Sprintf("%s.%d", filepath.Base(s.filePath), n))
}

// saveRollbackFiles writes rollback history entries to numbered files.
// Must be called under write lock.
//
// All slots are canonical rollback history (loadRollbackHistory reads them
// at boot; the unused DB rollback API was removed in #13469). Every slot is
// written durably so a successful commit cannot leave any rollback target
// as a zero-length or otherwise unsynced file after a power cut. One trailing
// SyncDir also makes the whole shuffle and stale-slot unlinks durable.
func (s *Store) saveRollbackFiles() {
	if s.filePath == "" {
		return
	}

	entries := s.history.List() // most-recent-first
	snap := s.readRollbackMetadataSnapshotFull()
	previousGeneration := snap.Generation
	generation := previousGeneration + 1
	if generation == 0 {
		generation = 1
	}
	metadata := make([]rollbackSlotMetadataEntry, len(entries))
	degraded := false
	for i, entry := range entries {
		path := s.rollbackPath(i + 1)
		var data []byte
		if entry.Config == nil {
			// #4810: a tombstoned slot (unreadable/corrupt at load, see
			// loadRollbackHistory) has no config text to persist, and removing
			// the file would let a NEXT boot's os.IsNotExist break() truncate
			// every slot after it. So the file must keep existing.
			//
			// #7176 (C179-056): it must NOT keep its OLD CONTENT. Leaving the
			// file untouched was the defect: history is most-recent-first and
			// shifts by one on every commit, so the bytes still sitting in slot
			// i+1 came from the PREVIOUS generation's slot i+1 — a different
			// entry. Next boot they parse cleanly and the slot presents as
			// healthy, so `rollback i+1` hands the operator a config from
			// another generation with nothing in the load path able to detect
			// it. A wrong answer to a recovery command is worse than a refused
			// one.
			//
			// Writing the marker preserves #4810's file-must-exist requirement
			// while guaranteeing the slot cannot masquerade as healthy config.
			data = []byte(rollbackTombstoneMarker)
		} else {
			data = []byte(entry.Config.Format())
		}
		// Owner-only 0600 (#4056): the rollback slots (xpf.conf.N) hold the
		// full committed config TEXT, which always includes cleartext secret
		// leaves (IKE PSK, auth keys, SNMP community) — Format() does not
		// redact or encrypt. World-readable 0644 exposed every firewall
		// secret to any local user; 0600 keeps them owner-only. The daemon
		// owns the files, so loadRollbackHistory still reads them back.
		writeErr := rbWriteFileDurable(path, data, 0600)
		identity := rollbackSlotIdentity{}
		identityOK := false
		if writeErr != nil {
			slog.Warn("failed to write rollback file", "path", path, "err", writeErr)
			degraded = true
			// A post-rename fsync failure leaves the new inode visible.
			// Capture it so the metadata can still be used after restart;
			// pre-rename failures deliberately retain an invalid identity,
			// never the old inode's identity.
			if isPostRenameDurabilityFailure(writeErr) {
				identity, identityOK = rollbackSlotIdentityForPath(path)
			}
		} else {
			identity, identityOK = rollbackSlotIdentityForPath(path)
		}
		if !identityOK {
			slog.Warn("failed to stat rollback file for metadata", "path", path)
			degraded = true
		}
		metadata[i] = rollbackSlotMetadataEntry{
			Hash:         rollbackSlotHash(data),
			Device:       identity.Device,
			Inode:        identity.Inode,
			ModTime:      identity.ModTime,
			Timestamp:    entry.Timestamp,
			Comment:      entry.Comment,
			SyncProduced: entry.SyncProduced,
			Generation:   generation,
		}
	}
	removedAny, cleanupFailed := s.cleanupRollbackFiles(len(entries) + 1)
	if cleanupFailed {
		degraded = true
	}
	if err := s.writeRollbackMetadataGeneration(generation, metadata); err != nil {
		slog.Warn("failed to write rollback metadata", "path", s.rollbackMetadataPath(), "err", err)
		degraded = true
	}
	if len(entries) > 0 || removedAny {
		if err := rbSyncDir(filepath.Dir(s.filePath)); err != nil {
			slog.Warn("failed to sync rollback directory", "err", err)
			degraded = true
		}
	}
	// #3441 L1: a rollback-slot write or dir-sync failure used to be
	// warning-only — the commit reported success and health stayed green
	// while xpf.conf.1 silently went missing/stale, so a restart loaded a
	// degraded text rollback history with no signal. Record the loss in a
	// degraded bit (surfaced via RollbackHistoryDegraded) and a journal
	// entry. The commit still succeeds: the canonical active config already
	// persisted durably via the #1799 persist-before-promote path; only the
	// best-effort text rollback copies are affected.
	if degraded && !s.rollbackPersistDegraded {
		s.journalLog(&JournalEntry{
			Action:    "rollback_persist_error",
			Detail:    "one or more rollback history files failed to persist; rollback history may be stale after restart",
			Principal: "system:configstore",
		})
	}
	s.rollbackPersistDegraded = degraded
	if !degraded {
		// #15190: a fully successful save persists the current (possibly
		// previously deferred) ladder, so the deferred-shift debt is paid.
		s.rollbackPersistDelayed = false
	}
}

// cleanupRollbackFiles removes stale rollback files starting at startN.
//
// #3441 L3: stop only when a slot is genuinely absent (os.IsNotExist) — the
// contiguous-sequence invariant the loader assumes. A non-not-found remove
// error (e.g. EACCES, EBUSY) used to break the loop and leave higher slots
// behind, which then violated that invariant on the next boot; log and keep
// going so every reachable stale slot is cleared.
// Returns whether any directory entry was removed and whether any unlink
// failed, allowing saveRollbackFiles to sync and report incomplete cleanup.
func (s *Store) cleanupRollbackFiles(startN int) (removedAny bool, failed bool) {
	for i := startN; i <= s.history.MaxSize()+1; i++ {
		path := s.rollbackPath(i)
		if err := rbRemove(path); err != nil {
			if os.IsNotExist(err) {
				break // genuinely absent: contiguous sequence ends here
			}
			slog.Warn("failed to remove stale rollback file, continuing", "path", path, "err", err)
			failed = true
			continue
		}
		removedAny = true
	}
	return removedAny, failed
}

// loadRollbackHistory reads numbered rollback files and populates the history.
// Must be called under write lock.
func (s *Store) loadRollbackHistory() {
	if s.filePath == "" {
		return
	}

	var entries []*HistoryEntry

	snap := s.readRollbackMetadataSnapshotFull()
	generation, metadataActiveHash, metadataActiveIdentity, metadata := snap.Generation, snap.ActiveHash, snap.Identity, snap.Entries
	currentActiveHash, currentActiveIdentity, currentActiveCommitted, currentActiveOK := s.rollbackActiveBindingFromDiskWithMeta()

	migrationStage, migrationStageOK := s.readAPIAuthMigrationStaging()
	migrationAlias := currentActiveOK && apiAuthMigrationAliasMatches(
		migrationStage, migrationStageOK, metadataActiveHash, metadataActiveIdentity,
		currentActiveHash, currentActiveIdentity)
	strictMismatch := generation != 0 && metadataActiveIdentity.Inode != 0 && currentActiveOK &&
		(metadataActiveHash != currentActiveHash ||
			metadataActiveIdentity.Device != currentActiveIdentity.Device ||
			metadataActiveIdentity.Inode != currentActiveIdentity.Inode ||
			!metadataActiveIdentity.ModTime.Equal(currentActiveIdentity.ModTime))
	// #16064: a durable preparation record certifies exactly one skew: the
	// sidecar still binds the previous active hash, while active.json now holds
	// the recorded next-active hash. Any other mismatch remains fail-closed.
	nextActiveCertifiesDisk := snap.NextActiveHash != "" && currentActiveOK &&
		snap.NextActiveHash == currentActiveHash
	generationMismatch := strictMismatch && !migrationAlias && !nextActiveCertifiesDisk
	pendingSkew := strictMismatch && nextActiveCertifiesDisk

	// #19487: restore the active generation's own commit timestamp and comment.
	// Never-committed (committed=0) and absent-active stores keep zero/empty.
	// On a certified #16064 crash skew, active.json holds the prepared next
	// generation so restore NextActive*; on normal load restore Active* when
	// the sidecar matches; on legacy pre-#19487 sidecars (or uncertified
	// active rewrites) fall back to active.json's own mtime.
	s.activeTimestamp = time.Time{}
	s.activeComment = ""
	s.activeSyncProduced = false
	s.clearLoadedConfirmPrevLocked()
	if currentActiveOK && currentActiveCommitted {
		sidecarMatchesActive := !generationMismatch &&
			(pendingSkew || migrationAlias || snap.ActiveHash == "" || snap.ActiveHash == currentActiveHash)
		if sidecarMatchesActive && (!snap.ConfirmPrevTimestamp.IsZero() || snap.ConfirmPrevComment != "" || snap.ConfirmPrevSyncProduced) {
			s.loadedConfirmPrevValid = true
			s.loadedConfirmPrevTimestamp = snap.ConfirmPrevTimestamp
			s.loadedConfirmPrevComment = snap.ConfirmPrevComment
			s.loadedConfirmPrevSyncProduced = snap.ConfirmPrevSyncProduced
		}
		if pendingSkew && snap.ActiveHash != "" && (!snap.ActiveTimestamp.IsZero() || snap.ActiveComment != "" || snap.ActiveSyncProduced) {
			s.loadedSkewPrevActiveHash = snap.ActiveHash
			s.loadedSkewPrevActiveTimestamp = snap.ActiveTimestamp
			s.loadedSkewPrevActiveComment = snap.ActiveComment
			s.loadedSkewPrevActiveSyncProduced = snap.ActiveSyncProduced
		}
		switch {
		case pendingSkew:
			if !snap.NextActiveTimestamp.IsZero() || snap.NextActiveComment != "" || snap.NextActiveSyncProduced {
				s.activeTimestamp = snap.NextActiveTimestamp
				s.activeComment = snap.NextActiveComment
				s.activeSyncProduced = snap.NextActiveSyncProduced
			} else {
				s.activeTimestamp = currentActiveIdentity.ModTime
			}
		case generationMismatch:
			s.activeTimestamp = currentActiveIdentity.ModTime
		case (snap.ActiveHash == "" || snap.ActiveHash == currentActiveHash || migrationAlias) &&
			(!snap.ActiveTimestamp.IsZero() || snap.ActiveComment != "" || snap.ActiveSyncProduced):
			s.activeTimestamp = snap.ActiveTimestamp
			s.activeComment = snap.ActiveComment
			s.activeSyncProduced = snap.ActiveSyncProduced
		default:
			s.activeTimestamp = currentActiveIdentity.ModTime
		}
	}
	for i := 1; i <= s.history.MaxSize(); i++ {
		path := s.rollbackPath(i)
		// #8597 (muse-004 K70): bounded, like every other authoritative read in
		// this package.
		data, err := ReadBoundedFile(path, MaxConfigSize)
		if err != nil {
			// A genuinely missing slot terminates the contiguous history.
			if os.IsNotExist(err) {
				break
			}
			// #13225: bounded reads reject oversized slots before their bytes
			// can be hashed. Recover saved audit metadata only after validating
			// the full file hash, identity, and active manifest generation.
			slog.Warn("error reading rollback file, continuing", "path", path, "err", err)
			slotTimestamp := time.Now()
			slotComment := ""
			slotSyncProduced := false
			slotGenerationValid := generation == 0 ||
				(i-1 < len(metadata) && metadata[i-1].Generation == generation)
			if !generationMismatch && slotGenerationValid {
				if ts, comment, syncProduced, ok := rollbackMetadataForOversizedSlot(metadata, i-1, path); ok {
					slotTimestamp = ts
					slotComment = comment
					slotSyncProduced = syncProduced
				}
			}
			entries = append(entries, &HistoryEntry{Timestamp: slotTimestamp, Comment: slotComment, SyncProduced: slotSyncProduced})
			continue
		}

		slotTimestamp := time.Now()
		slotComment := ""
		slotSyncProduced := false
		identity, identityOK := rollbackSlotIdentityForPath(path)
		metadataValid := false
		slotGenerationValid := generation == 0 ||
			(i-1 < len(metadata) && metadata[i-1].Generation == generation)
		if ts, comment, syncProduced, ok := rollbackMetadataForSlot(metadata, i-1, data, identity, identityOK); ok &&
			slotGenerationValid {
			metadataValid = true
			slotTimestamp = ts
			slotComment = comment
			slotSyncProduced = syncProduced
		}
		migrationSlotValid := migrationAlias && slotGenerationValid &&
			apiAuthMigrationSlotMatches(migrationStage, i-1, data, identity, identityOK)
		if !metadataValid && migrationSlotValid {
			// Prefer the staged pre-migration metadata, which remains authoritative
			// even if a partial slot rewrite made the current manifest stale.
			if ts, comment, syncProduced, ok := rollbackMetadataTimestampForSlot(migrationStage.OriginalSlotMetadata, i-1); ok {
				slotTimestamp = ts
				slotComment = comment
				slotSyncProduced = syncProduced
			} else if ts, comment, syncProduced, ok := rollbackMetadataTimestampForSlot(metadata, i-1); ok {
				slotTimestamp = ts
				slotComment = comment
				slotSyncProduced = syncProduced
			}
		}
		// #16064 pending recovery at PRE-SHIFT positions. When active.json is
		// the recorded next active, slots were not renumbered by the crashed
		// commit: the old slot bytes still sit at their pre-crash indices.
		// Slot 1 survives when it is the old active tree (it hashes to the
		// sidecar's committed active hash); slot i>1 survives when its bytes
		// are old slot i's bytes, which hash to the committed entry at i-2 in
		// the shifted history [old active, old slot 1, ...] — equivalently
		// pending[i-1] — or when the partially completed rewrite already
		// placed the prepared future bytes at this position (PendingHash).
		skewSlotValid := false
		if pendingSkew {
			if valid, ts, comment, syncProduced := rollbackSkewSlotAdmissionWithOrigin(snap, pendingSkew, i, rollbackSlotHash(data), identity, identityOK); valid {
				skewSlotValid = true
				if i-1 < len(metadata) || !ts.IsZero() || comment != "" || syncProduced {
					slotTimestamp = ts
					slotComment = comment
					slotSyncProduced = syncProduced
				}
			}
		}
		// A changed active hash or file identity means the sidecar predates the
		// active generation, so every old numbered slot may now occupy the wrong
		// index. A staged api-auth migration is the sole exception: it changes
		// credentials without shifting slots, and only exact staged slot bytes
		// may bypass the old per-slot hash while that transition converges.
		// The #16064 preparation record is the second exception, gated on
		// next_active_hash being exactly the durable active hash.
		if (generationMismatch && !skewSlotValid) || (generation != 0 && !metadataValid && !migrationSlotValid && !skewSlotValid) {
			slog.Warn("rollback slot does not match its saved generation; refusing this slot",
				"path", path, "slot", i, "generation", generation)
			entries = append(entries, &HistoryEntry{Timestamp: slotTimestamp, Comment: slotComment, SyncProduced: slotSyncProduced})
			continue
		}
		if generation == 0 && !metadataValid && identityOK {
			slotTimestamp = identity.ModTime
		}

		// #10296: empty files and whitespace-only files are not valid rollback
		// targets; keeping their position prevents a later slot from shifting.
		if len(bytes.TrimSpace(data)) == 0 {
			slog.Warn("skipping empty rollback file", "path", path)
			entries = append(entries, &HistoryEntry{Timestamp: slotTimestamp, Comment: slotComment, SyncProduced: slotSyncProduced})
			continue
		}

		// #7176: a recorded tombstone is distinct from an unrecorded parse
		// failure for diagnostics. Its malformed brace also protects older
		// readers that do not recognize the explicit marker.
		if bytes.HasPrefix(data, []byte(rollbackTombstoneMarkerPrefix)) {
			slog.Info("rollback slot is a recorded tombstone", "path", path)
			entries = append(entries, &HistoryEntry{Timestamp: slotTimestamp, Comment: slotComment, SyncProduced: slotSyncProduced})
			continue
		}
		tree, errs := config.NewParser(string(data)).Parse()
		if len(errs) > 0 {
			// Log POSITION only (#4690, #4099); parser messages may contain
			// secret-bearing token values from a corrupt rollback file.
			slog.Warn("skipping corrupt rollback file",
				"path", path, "line", errs[0].Line, "column", errs[0].Column)
			entries = append(entries, &HistoryEntry{Timestamp: slotTimestamp, Comment: slotComment, SyncProduced: slotSyncProduced})
			continue
		}
		if tree == nil || len(tree.Children) == 0 {
			slog.Warn("skipping empty rollback configuration", "path", path)
			entries = append(entries, &HistoryEntry{Timestamp: slotTimestamp, Comment: slotComment, SyncProduced: slotSyncProduced})
			continue
		}

		entries = append(entries, &HistoryEntry{
			Config:       tree,
			Timestamp:    slotTimestamp,
			Comment:      slotComment,
			SyncProduced: slotSyncProduced,
		})
	}

	// Push oldest-first so History ordering is correct.
	for i := len(entries) - 1; i >= 0; i-- {
		s.history.Push(entries[i])
	}

	if len(entries) > 0 {
		slog.Info("loaded rollback history", "entries", len(entries))
	}
}

// Rollback-slot tombstone marker (#7176 C179-056).
//
// Written into a slot whose history entry is a tombstone, so the file keeps
// existing (the #4810 sequence-contiguity requirement) without keeping the
// PREVIOUS generation's config text, which would re-load as a healthy slot at a
// shifted index.
//
// The two lines do different jobs. The first is a human-readable comment naming
// the file, and is what loadRollbackHistory prefix-matches. The second is a
// stray closing brace that guarantees a PARSE ERROR — which is what makes the
// marker safe on a reader predating the prefix check, since that reader
// tombstones it through the corrupt-file branch. Without the brace the file is a
// comment-only config that parses cleanly into an EMPTY tree, and an old reader
// would offer it as a valid rollback target that wipes the configuration.
const (
	rollbackTombstoneMarkerPrefix = "# xpf-rollback-tombstone"
	rollbackTombstoneMarker       = rollbackTombstoneMarkerPrefix + "\n}\n"
)
