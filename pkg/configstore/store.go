// Package configstore implements the Junos-style candidate/active
// configuration management with commit and rollback support.
//
// The Store type is split across several same-package files for
// readability (#2158 code-motion, no behavior change):
//   - store.go         — Store struct, New, node/cluster accessors, the
//     compile/schema-validate pipeline, SyncApply
//   - store_persist.go — Load, writeActive*, journal helpers, the
//     #1799 degrade-and-retry persist machinery,
//     config archival, and rescue config
//   - store_lock.go    — config-mode enter/exit locking + edit-path nav
//   - store_command.go — candidate edit verbs (set/delete/copy/...) and
//     the flat-line replay (LoadSet/LoadMerge/...)
//   - store_commit.go  — commit / commit-confirmed / rollback, the
//     confirm-timer machinery, and rollback-history
//     file persistence
//   - store_format.go  — the Show* render family + read-only accessors
package configstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore/journal"
)

// JournalEntry is the audit-log record type, owned by the journal
// subpackage since #1896 (compact v2 entries: no config payloads —
// full trees live in the rollback slots; see journal.Entry).
type JournalEntry = journal.Entry

// UnknownPrincipal is the explicit attribution used when a caller cannot
// know who or what initiated an action. It is never replaced with a guess.
const UnknownPrincipal = journal.UnknownPrincipal

// FormatJournalPrincipal builds the redacted actor label carried by a
// transport-bound commit authority. User/class/source are non-secret identity
// metadata; the session token is represented only by a short SHA-256 prefix
// so the audit journal cannot become a bearer-token leak.
func FormatJournalPrincipal(source string, uid uint32, user, class, sessionID string) string {
	source = strings.TrimSpace(source)
	user = strings.TrimSpace(user)
	class = strings.TrimSpace(class)
	sessionID = strings.TrimSpace(sessionID)
	if source == "" && uid == 0 && user == "" && class == "" && sessionID == "" {
		return UnknownPrincipal
	}
	session := "none"
	if sessionID != "" {
		sum := sha256.Sum256([]byte(sessionID))
		session = "sha256:" + hex.EncodeToString(sum[:])[:16]
	}
	return fmt.Sprintf("source=%s;uid=%d;user=%s;class=%s;session=%s",
		escapeJournalPrincipalComponent(source),
		uid,
		escapeJournalPrincipalComponent(user),
		escapeJournalPrincipalComponent(class),
		session)
}

func escapeJournalPrincipalComponent(component string) string {
	if component == "" {
		return UnknownPrincipal
	}
	return strings.NewReplacer("%", "%25", ";", "%3B", "=", "%3D").Replace(component)
}

type journalPrincipalContextKey struct{}

// WithJournalPrincipal carries an already-derived, non-secret actor label
// across an in-process commit callback boundary.
func WithJournalPrincipal(ctx context.Context, principal string) context.Context {
	return context.WithValue(ctx, journalPrincipalContextKey{}, principal)
}

// JournalPrincipalFromContext returns the actor label carried by
// WithJournalPrincipal, or UnknownPrincipal when absent.
func JournalPrincipalFromContext(ctx context.Context) string {
	if principal, ok := ctx.Value(journalPrincipalContextKey{}).(string); ok &&
		strings.TrimSpace(principal) != "" {
		return principal
	}
	return UnknownPrincipal
}

// MaxConfigSize bounds a single configuration payload accepted by any parse
// entry point: LoadOverride, LoadMerge, LoadSet, and the HA SyncApply ingress.
// Real configurations are well under 1 MiB; this generous 16 MiB ceiling
// rejects a hostile or corrupt payload with a clean error before the parser
// runs, so a pathological input cannot exhaust memory or (together with the
// pkg/config lexer/depth guards) the goroutine stack. It is the
// transport-independent backstop for the grpc.MaxRecvMsgSize / http
// .MaxBytesReader caps, covering any caller — a future one, or an HA peer —
// that reaches these methods without passing through the gRPC/REST limits
// (fable-review-164 H-2).
const MaxConfigSize = 16 << 20 // 16 MiB

// checkConfigSize rejects an over-large payload before it reaches the parser.
func checkConfigSize(content string) error {
	if len(content) > MaxConfigSize {
		return fmt.Errorf("config too large: %d bytes exceeds maximum %d bytes",
			len(content), MaxConfigSize)
	}
	return nil
}

// Store manages the candidate and active configuration.
type Store struct {
	mu        sync.RWMutex
	active    *config.ConfigTree
	candidate *config.ConfigTree
	compiled  *config.Config // compiled active config
	history   *History
	dirty     bool
	configDir bool // true if in configuration mode
	filePath  string

	// advisoryBaselineTree is the active tree whose change-scoped reminders
	// were presented to the operator (or whose commit emitted none). A
	// promoted commit whose reminders were not shown invalidates it so the
	// next operator commit reports them again (#18719, #18751 review).
	// Reminders are dropped only while s.active is still exactly that tree:
	// boot load, config-sync apply, auto-rollback and every other writer of
	// s.active install a different tree. A DNS refresh swaps s.compiled but
	// not s.active, so it does not reset the baseline. Nil until presentation.
	advisoryBaselineTree *config.ConfigTree

	// candidateGen is a MONOTONIC token that changes whenever the candidate
	// tree changes identity or content — every set/delete/load/rename/copy/
	// insert/annotate/(de)activate mutation, every rollback, every
	// enter/exit/reclaim of configuration mode, the peer-sync candidate reset,
	// and the post-commit candidate reset. It backs the #5848 generation-bound
	// commit transaction: the daemon snapshots+compiles the candidate and reads
	// this token atomically (CompileCandidateGen), runs its external
	// device-map hardware pre-flight on that immutable snapshot OUTSIDE the store
	// lock, then commits ONLY if the token is unchanged (CommitWithDescriptionGen
	// / CommitConfirmedGen). A concurrent candidate edit between snapshot and
	// promote bumps the token, so the commit returns
	// ErrCandidateGenerationConflict instead of silently promoting an unexamined
	// generation. It is authoritative over content: a candidate edited and then
	// reverted to byte-identical content still yields a new token (the examined
	// generation is gone), so the conservative outcome is a conflict/retry.
	// ALWAYS bumped via bumpCandidateGenLocked under s.mu.Lock.
	candidateGen uint64
	// afterCandidateGateSampleForTesting runs after CandidateTree or
	// CandidateGateSample releases its read lock. It is a deterministic
	// concurrency seam for commit-gate binding tests only.
	afterCandidateGateSampleForTesting func()

	// syncApplyPreparedForTesting receives the prepared classification and
	// rollback-history entry before SyncApplyGated's final gate. It pins the
	// authority-check ordering in deterministic tests only.
	syncApplyPreparedForTesting func(syncClassification, *HistoryEntry)

	// pendingRenameAncestry records candidate Rename operations by the
	// candidate generation that produced them. The daemon binds only the
	// exact generation it compiled/promoted, so an old failed apply cannot be
	// attached to a later candidate.
	pendingRenameAncestry map[uint64][]RenameDescriptor

	// completionCache* hold the last candidate compile for reference-value
	// completion (#15272 B24-04), keyed by candidateGen. Guarded by
	// completionMu (not s.mu): CandidateConfigForCompletion compiles under
	// s.mu.RLock, so the cache must not need the write lock. A stale-gen
	// entry is never served; it is overwritten on the next compile.
	completionMu       sync.Mutex
	completionCache    *config.Config
	completionCacheGen uint64
	completionCacheOK  bool

	// activeGen is the writer-side counter behind the published active
	// snapshot (#9905). Advanced on every compiled-active swap — commit,
	// commit-confirmed, auto-rollback, peer sync, load, and boot recovery —
	// via publishActiveLocked, under s.mu write lock. Readers never touch
	// it directly; they load activeSnap (below), whose immutable {gen, cfg}
	// pair is always mutually consistent, unlike a separately-loaded
	// generation + RLock-read pointer (which can straddle a commit).
	activeGen atomic.Uint64
	// activeSnap is the lock-free publication of the current active
	// generation + compiled config (#9905): one immutable snapshot per
	// swap. A reader's single atomic load observes exactly one
	// publication, so the daemon's cached per-commit derivations (zone-id
	// map) reuse on an unchanged snapshot with zero store locks and
	// rebuild on any change. nil on a fresh store (no publication yet).
	activeSnap atomic.Pointer[activeSnapshot]

	// Persistent storage
	db      *DB
	journal *journal.Journal

	// writeActiveFn is a test seam for active-config persistence
	// (#1799). nil (production) means s.db.WriteActive. Set via
	// SetWriteActiveForTesting; never assigned on production paths.
	writeActiveFn func(*config.ConfigTree) error

	// writeActiveMarkerFn is the marker-aware test seam for the #1922
	// step-0 committed marker. nil (production) routes to
	// db.WriteActiveMarker. Set via SetWriteActiveMarkerForTesting.
	writeActiveMarkerFn func(*config.ConfigTree, bool) error
	deleteActiveFn      func() error

	// everCommitted is the #1922 step-0 marker as loaded/observed in
	// memory: true once a config has been successfully committed or
	// synced to this store (or loaded from a committed/legacy DB), false
	// on a fresh store and after the Item 1b first-commit rollback writes
	// the never-committed marker. The boot predicate (BootClassify) reads
	// it to disambiguate operator-committed-empty (normal) from
	// never-committed (bootstrap). Default false on a new Store; Load sets
	// it from the on-disk envelope marker (absent/legacy DB => true).
	everCommitted bool
	// activeAbsent records that this previously-committed store is in the
	// #10297 absent-active fail-closed state (active.json is absent while
	// rollback/.configdb markers survive, #19261). Cleared once an active
	// config is persisted by commit/sync or loaded from a present active.json.
	activeAbsent bool

	// #1799 Option B (degrade-not-fail) state for the persist paths
	// that must proceed in memory even when the disk write fails
	// (SyncApply HA convergence, performAutoRollback safety revert).
	// persistDegraded is surfaced via ConfigPersistDegraded() to the
	// /health 503 check and the xpf_daemon_config_persist_degraded
	// gauge. persistRetryActive is the singleton guard for the
	// background retry goroutine (exactly one loop at a time). The
	// backoff fields are test seams; zero means the production
	// defaults (1s initial, doubling to a 60s cap).
	persistDegraded bool
	// rollbackPersistDelayed records that a degrade-not-fail promotion
	// (SyncApply or commit-confirmed timeout/recovery rollback) shifted
	// s.history but its saveRollbackFiles was deferred because the
	// replacement active.json change never landed (#15190, #19480):
	// writing the shifted slots/sidecar then would bind rollback-meta.json
	// to the unwritten tree and a pre-heal restart would refuse every slot.
	// The persist retry saves the shifted ladder once the replacement
	// active state is durable (its rebind covers the no-shift case; this
	// flag covers the shift). Guarded by mu; cleared by any successful
	// saveRollbackFiles.
	rollbackPersistDelayed     bool
	persistRetryActive         bool
	persistRetryInitialBackoff time.Duration
	// closed records that Close() has been called on this Store (#17335).
	// Once true, ensurePersistRetryLoopLocked will not spawn a new
	// persistRetryLoop goroutine. Guarded by mu.
	closed bool
	// persistRetryStop is closed by Close() to wake a sleeping
	// persistRetryLoop immediately instead of waiting out its backoff.
	// Lazily allocated so zero-value Stores remain safe to Close(). Guarded by mu.
	persistRetryStop chan struct{}
	// persistRetryDone is closed by persistRetryLoop on return (via defer) so
	// Close() can wait for the goroutine to exit completely. Guarded by mu.
	persistRetryDone chan struct{}
	// persistRefusedTree is the active tree the persist retry loop last saw
	// refused by the read ceiling (#9617). The loop does not re-attempt that
	// tree; any promotion installs a new tree object and resumes retries.
	// Guarded by mu.
	persistRefusedTree     *config.ConfigTree
	persistRetryMaxBackoff time.Duration

	// persistMarkerCommitted records the #1922 step-0 committed flag the
	// degraded-persist retry loop must re-write. Defaults true; set false
	// ONLY by the Item 1b first-commit rollback so a FAILED never-committed
	// marker write that later heals via the retry loop persists committed=0
	// (never-committed), NOT committed=1 — otherwise a restart would
	// misclassify the rolled-back box as operator-committed-empty (normal)
	// and take over interfaces on an empty config (Codex r1 release-blocker).
	// Every successful committed write resets it to true.
	persistMarkerCommitted bool

	// #9530: peerReachableFn reports whether the cluster peer can currently be
	// shown a commit (nil for a standalone store). unshared marks an active
	// config holding a local commit the peer has not been shown to hold, and is
	// persisted in .configdb/unshared.json. divergence is the last peer sync that
	// replaced such a config. All guarded by mu; see unshared_9530.go.
	peerReachableFn func() bool
	unshared        *unsharedRecord
	divergence      *SyncDivergence

	// confirmResolvePendingPersist records that a commit-confirmed window was
	// RESOLVED in memory (timeout auto-rollback, boot recovery, or an HA
	// config-sync that superseded it) but the resolving active-config write
	// FAILED, so confirm.json — the crash-recovery record that re-drives the
	// rollback/replacement to its target — must NOT be removed yet (#5473).
	// The durable-transition invariant: the recovery record survives until the
	// replacement config is DURABLE on disk, so a crash before the degraded
	// retry heals boots into a state that RE-RUNS the rollback rather than
	// stranding the pre-rollback config with no record. Cleared (and confirm.json
	// removed) by the next durable active write — the persist-retry heal or any
	// superseding commit/sync — via clearConfirmResolutionPendingLocked. Default
	// false; only the degrade-not-fail resolution paths set it.
	confirmResolvePendingPersist bool
	// firstCommitRecoveryIntent retains the past-deadline FIRST rollback
	// sentinel when its initial write failed. The retry publishes it before
	// the active marker; clear it when newer durable state supersedes rollback.
	firstCommitRecoveryIntent *confirmRecord

	// firstCommitTeardownOwed records that a FIRST commit-confirmed window
	// expired during daemon downtime and its daemon-side takeover teardown is
	// still owed (#12155). The debt is scoped to the abandoned generation and
	// its rollback generation so a later durable config cannot authorize cleanup
	// of replacement output. Protected by mu.
	firstCommitTeardownOwed         bool
	firstCommitTeardownGeneration   string
	firstCommitTeardownRollbackHash string
	// firstCommitTeardownMarkerDurable distinguishes an on-disk debt marker
	// from the in-memory signal retained when marker persistence fails.
	firstCommitTeardownMarkerDurable bool
	// firstCommitTeardownRollbackDurable prevents clearing debt while a
	// rollback active write is still pending. The retained confirm record
	// remains the retry source until this becomes true.
	firstCommitTeardownRollbackDurable bool

	// confirmRemoveDegraded records that a RESOLVED pending commit-confirmed
	// window's confirm.json REMOVAL failed to become durable (#5835): either the
	// unlink failed, or the post-unlink parent-dir fsync failed so the dirent
	// removal is not yet durable on disk. UNLIKE confirmResolvePendingPersist
	// (which waits for a replacement active WRITE to land before removing the
	// record) this is a debt to re-run DeleteConfirm itself — the resolving
	// config is already durable, but the stale crash-recovery record still
	// lingers and a crash+restart could resurrect its rollback of an
	// already-confirmed config. This is the operation state that distinguishes
	// "removal durable / never existed" (false) from "unlink succeeded, dir sync
	// still owed" (true), so an absent-file retry re-drives the #4864 dir fsync
	// rather than reporting a false success. Surfaced via ConfigPersistDegraded()
	// (and ConfirmRemovalDegraded()) until the singleton persist-retry loop lands
	// the removal durably. Default false.
	confirmRemoveDegraded bool

	// confirmRecoveryReadFailed records that boot recovery could NOT READ
	// confirm.json (#8566): the file exists but the read, the decrypt, or the
	// #5637 structural validation failed. `Load` still SUCCEEDS — a corrupt
	// transient recovery file must not brick a boot (#1960) — but the pending
	// commit-confirmed rollback window is GONE for the lifetime of this process:
	// no timer is armed and the still-UNCONFIRMED config now stands
	// indefinitely, which is exactly the #4577 failure the record exists to
	// prevent. Before this flag that outcome was reported by a single WARN line
	// and nothing else: `ConfigPersistDegraded()` was false, so /health returned
	// 200 and `xpf_daemon_config_persist_degraded` read 0. The box came up
	// looking fine.
	//
	// The record is deliberately NOT deleted — a decrypt failure can be a
	// transient master-key problem and the window may be readable on a later
	// boot — so this state clears on operator action instead: the next
	// successful arm or removal of a confirm record.
	confirmRecoveryReadFailed bool

	// confirmRemoveDebtID identifies WHICH commit-confirmed record the two
	// removal debts above are owed for (#7675). Both debts used to be UNKEYED:
	// the retry loop and the deferred finalize called DeleteConfirm()
	// unconditionally, deleting whatever confirm.json happened to be on disk.
	// An operator who armed a BRAND-NEW `commit confirmed` while a debt was
	// outstanding therefore had the NEW window's crash-recovery file deleted by
	// a retry that believed it was clearing the old one — measured deterministic
	// on master, not a race: the in-memory timer stays armed so nothing looks
	// wrong, and a restart before the new deadline then leaves the UNCONFIRMED
	// config standing with no rollback, the exact #4577 failure the record
	// exists to prevent. A newer arm durably REPLACES the file
	// (WriteConfirm is temp+fsync+rename+dir-fsync), so the older record is
	// already gone and its removal debt is satisfied by construction: the retry
	// clears the debt instead of deleting. Empty when no debt is held, or when
	// the record could not be identified at debt time (already unlinked with the
	// directory barrier still owed) — in which case ANY present readable record
	// is a newer one and must not be deleted.
	confirmRemoveDebtID string

	// Commit confirmed state. confirmGen is a generation token
	// guarding the auto-rollback callback against staleness: a timer
	// that has already fired and is blocked on s.mu when a nested
	// CommitConfirmed (or ConfirmCommit) supersedes it must become a
	// no-op — time.Timer.Stop() cannot un-fire a callback that has
	// started (Codex review on PR #1817). Every arm/confirm bumps the
	// generation; the callback carries the value at arm time and
	// performAutoRollback rejects mismatches.
	confirmGen   uint64
	confirmTimer *time.Timer
	// confirmArmDegraded records that finalizing or restoring a durable
	// commit-confirmed record failed after the candidate became active. A
	// first-arm record is written before active.json, so its write failure
	// rejects the commit and never creates this debt.
	//
	// confirmArmGen pins WHICH live window the retry belongs to. Re-driving
	// after that window is resolved or replaced must not resurrect its
	// rollback record.
	confirmArmDegraded bool
	confirmArmRec      *confirmRecord
	confirmArmGen      uint64
	confirmPrevTree    *config.ConfigTree // active tree before confirmed commit
	confirmPrevCfg     *config.Config     // compiled config before confirmed commit
	// confirmPrevFirst records whether confirmPrevTree is the EMPTY BOOTSTRAP
	// TREE — i.e. the pending commit-confirmed was the first commit on a fresh
	// store, so its rollback must re-enter never-committed state (#1922 Item
	// 1b: committed=0 marker, everCommitted cleared).
	//
	// #6538: this used to be DERIVED from `confirmPrevCfg == nil` at each
	// consumer. That nil carries two unrelated meanings — "there was no
	// compiled config to stash because this genuinely is the first commit" and
	// "the recovered rollback target failed even the lenient compile"
	// (recoverPendingConfirmLocked) — and the action taken on the first is
	// destructive for the second: committed=0 persisted over a REAL config, so
	// the next restart re-classifies the box into bootstrap (day-0 /
	// claim-all). Recording the fact at the moment it is known, instead of
	// inferring it later from a value that means two things, is what makes the
	// two states distinguishable to every consumer.
	confirmPrevFirst bool
	// confirmPrevAbsent records that the pending commit-confirmed window was
	// armed out of a #10297 absent-active fail-closed state (#19261). Rollback
	// must remove active.json and restore activeAbsent=true / compiled=nil
	// rather than persisting an empty committed=1 active.json.
	confirmPrevAbsent bool
	// #9615: the pending window's deadline, whether Load re-armed it from
	// confirm.json (so the daemon never pre-flighted its target), and the
	// operator alarm raised about that target. All cleared with the window.
	confirmDeadline  time.Time
	confirmRecovered bool
	confirmAlarm     string

	// rollbackExecutor is the daemon-registered transaction that owns
	// the WHOLE commit-confirmed timeout rollback (#1922 Item 1a). When
	// set, the auto-rollback timer hands it the confirm generation and
	// the executor acquires the daemon's apply semaphore FIRST, then
	// calls PromoteRollback (store-state promotion) + the dataplane
	// re-apply inside that one critical section. This makes promotion and
	// re-apply atomic with respect to a concurrent commit (which also
	// holds applySem), closing the store-vs-kernel split-brain window of
	// the old centralRollbackFn callback. It also wires the rollback in
	// SERVICE mode (gRPC/REST/remote-cli), where no interactive CLI.Run
	// ever registered the old callback. When nil (tests, non-daemon
	// embedders such as the standalone `cli` binary) the timer falls back
	// to performAutoRollback, which stays self-contained and correct for
	// that path.
	rollbackExecutor func(gen uint64)
	// firstCommitConfirmedHook is notified when a first-commit rollback window
	// is resolved by confirmation (not timeout). It runs under s.mu and must
	// not call back into Store.
	firstCommitConfirmedHook func()

	// Exclusive configuration mode
	exclusiveHolder string // who holds exclusive lock (empty = unlocked)

	// Config lock tracking: session ID of the holder (for auto-release on disconnect)
	configHolder string // unique session ID of the config lock holder
	// reclaimedHolders records the sessions whose lock reclaimStaleLockLocked
	// took on the idle lease (#9632) or ForceExitConfigure evicted (#14990).
	// ensureHolderLocked refuses them while the
	// lock has no recorded holder: that empty holder is the internal / local
	// EnterConfigure() path, and #5059 deliberately lets OTHER user sessions
	// edit it. The session that was reclaimed must not ride that pass straight
	// back into the candidate that replaced its own. A session leaves the set
	// when it re-enters configure. Bounded by reclaimedHoldersCap.
	reclaimedHolders map[string]struct{}
	configLockAt     time.Time // when the lock was acquired

	// holderEpoch advances on every config-lock ACQUISITION and RELEASE, so a
	// commit authorized for one holder can detect that the lock turned over
	// before it reached promotion (#6808). It is deliberately separate from
	// candidateGen, which tracks candidate CONTENT: a turnover can leave
	// content-consistent state (B enters and stages edits, bumping candidateGen
	// in ways A's in-flight commit re-reads consistently), and configLockAt is a
	// wall-clock stamp that cannot distinguish a still-held lock from a
	// released-and-retaken one. Only a counter keyed to acquisition can.
	holderEpoch uint64

	// rollbackDiscardGen is a monotonic counter advanced on EVERY
	// commit-confirmed rollback (PromoteRollback) that discards a
	// dirty candidate (#16719). It is deliberately NOT holderEpoch:
	// in the #16719 shape the holder never turns over, so a
	// pre-discard mint and a post-discard mint by the same holder
	// record the SAME holderEpoch and no comparison on that counter
	// can separate them — a strict < misses the stale mint, a <=
	// wedges every later commit by that holder until it re-enters.
	// A dedicated counter separates them exactly: every store-minted
	// authority records the value at mint time, and
	// verifyCommitAuthorityLocked refuses a mint whose recorded
	// value differs from the current one. Directly-constructed
	// internal authorities record no mint value and are covered by
	// the daemon's PromotionStale fence instead (sampled before
	// applySem, re-checked inside commitWithGenBinding).
	rollbackDiscardGen uint64

	// commitCheckSem bounds concurrent full compiles driven by
	// CommitCheckAs (#16070). CommitCheck runs a full strict compile of the
	// shared candidate; without a bound a holder could queue unbounded
	// compiles and starve the control plane. Only one compile runs at a
	// time; excess checks fail fast with ErrCommitCheckBusy. It is a
	// counting semaphore independent of s.mu so the holder check and the
	// compile itself stay decoupled. Lazily initialized under s.mu (see
	// commitCheckSlotLocked) so a zero-value Store does not panic.
	commitCheckSem chan struct{}

	// Cluster read-only mode: secondary nodes reject config mutations
	clusterReadOnly bool

	// Cluster node ID for ${node} variable expansion in apply-groups.
	// -1 means non-cluster (use CompileConfig), >= 0 means use CompileConfigForNode.
	nodeID int

	// Edit path for hierarchical navigation (edit/top/up)
	editPath []string

	// Archival settings
	archiveDir string // configured archive directory (empty = disabled)
	archiveMax int    // max archives to keep
	// apiAuthArchiveMigrationDir is an explicit xpf-owned local archive root
	// opted into api-auth legacy cleanup during Load. Custom/remote destinations
	// are never inferred from archiveDir and remain outside the migration.
	apiAuthArchiveMigrationDir string
	// archiveSeedDir is the archive dir for which the archiveSeq reseed scan
	// last SUCCEEDED (#6396 Codex MINOR 4). ensureArchiveSeededLocked scans a
	// dir only when it differs from this. #6404: the reseed retry is driven not
	// only by an explicit SetArchiveConfig call but by the archiving commit path
	// itself (edge 1), which re-scans before capturing its seq; and if that scan
	// is still failing the commit SKIPS its archive (the counter is unconfirmed)
	// rather than write a below-max seq rotation would prune. This marker is
	// CLEARED on every genuine scan failure (so a stale marker is never trusted
	// after navigating to a dir that fails to scan — A→failed-B→A re-scans A) and
	// on disable (SetArchiveConfig("") — so a disable→re-enable to the same dir
	// re-scans to pick up any on-disk max that advanced while archival was off,
	// edge 2). A nonexistent dir (first use) is recorded here as CONFIRMED-empty,
	// not a failure — seq 0 is correct and the write path creates the dir.
	archiveSeedDir string

	// archiveScanCh / archiveScanDir hold the result channel of a reseed
	// directory scan that has been LAUNCHED but whose result has not been
	// consumed yet (#6776). The scan itself is a readdir(2) — an
	// UNINTERRUPTIBLE syscall that no context or deadline can cancel — so
	// ensureArchiveSeededLocked runs it on a throwaway goroutine and waits only
	// archiveScanBudget for it, rather than blocking the global store mutex
	// (and, at boot, the whole daemon bring-up) for however long the filesystem
	// takes to answer. When the budget expires the goroutine is ABANDONED, not
	// cancelled: it keeps its buffered channel, eventually completes, and the
	// reference kept here lets the NEXT call pick that result up with a
	// non-blocking poll instead of launching a second scan. That is what bounds
	// the cost of a wedged archive filesystem to exactly one budget-length stall
	// per process rather than one per commit, and bounds the leaked goroutine
	// count to one per distinct dir. The abandoned goroutine never touches Store
	// state — it only sends on its buffered channel — so it needs no lock and
	// can race with nothing. Both fields are guarded by s.mu.
	archiveScanCh  chan archiveScanResult
	archiveScanDir string

	// archiveSeq is a monotonic counter appended to every archive filename
	// (#3441 H4, Codex MAJOR). The wall-clock timestamp alone is not a unique
	// key: two successive (mutex-serialized) commits can format the SAME
	// nanosecond under a coarse clock or an NTP step-back, and the later atomic
	// write would overwrite the earlier archive. The seq always advances, so
	// config-<ts>.<seq>.conf is unique even on an identical timestamp; the seq
	// (not the ts) is the retention/prune key rotateArchives uses (#5523
	// C179-060). It is a per-PROCESS counter that restarts at 0, so
	// SetArchiveConfig seeds it from the highest seq on disk at startup, making
	// it globally monotonic across restarts — otherwise a fresh process's
	// low-seq archives would be pruned in favor of a prior process's stale
	// high-seq ones.
	archiveSeq atomic.Uint64

	// archiveWG tracks the in-flight async auto-archive writer goroutines
	// (#5869). Each archiving commit Add(1)s before it launches the
	// fire-and-forget writer; QuiesceArchival Wait()s on it so a factory reset
	// can JOIN every writer that has already started before it erases the
	// archive directory. Without the join an untracked writer could resume
	// AFTER FactoryResetArchiveDir removed /var/lib/xpf/archive and recreate a
	// config-<ts>.<seq>.conf snapshot of the PRIOR tenant's full config text
	// (cleartext IKE PSKs, WireGuard keys, SNMP communities) — zeroize secret
	// residue on a re-tenanted device.
	archiveWG sync.WaitGroup

	// archiveFenced is set true by QuiesceArchival at the start of a factory
	// reset (#5869). Once set, no NEW archive writer is launched (the commit
	// launch guard reads it under s.mu, so the Add/Wait ordering is race-free)
	// and an already-launched writer that has not yet written no-ops instead of
	// recreating the archive the zeroize is about to erase. It is a one-way
	// latch for the terminal reset path; ResumeArchival clears it only on the
	// fail-closed recoverable-wipe path so a daemon that stays up keeps
	// archiving normally.
	archiveFenced atomic.Bool

	// rescueWG tracks the in-flight synchronous rescue.conf writers (#10769
	// d05-F8). SaveRescueConfig Add(1)s under s.mu guarded by !rescueFenced
	// before it writes; QuiesceRescueWrites Wait()s on it so a factory reset
	// can JOIN every save that has already started before it erases
	// rescue.conf. Without the join an untracked save could resume AFTER the
	// wipe removed rescue.conf and recreate the PRIOR tenant's full
	// active-config text (cleartext IKE PSKs, WireGuard keys, SNMP
	// communities) — zeroize secret residue on a re-tenanted device, the
	// rescue-file instance of the #5869/#6185 archive-writer class.
	rescueWG sync.WaitGroup

	// rescueFenced is set true by QuiesceRescueWrites at the start of a
	// factory reset (#10769 d05-F8). Once set, SaveRescueConfig is REJECTED
	// with ErrRescueSaveFenced instead of recreating the rescue.conf the
	// zeroize erased (or is erasing). Unlike the archive fence — whose fenced
	// path is a silent no-op because archival is a background side-effect of
	// an already-succeeded commit — a rescue save is an explicit operator
	// command, so silencing it would lie about the safety net. It is a
	// one-way latch for the terminal reset path; ResumeRescueWrites clears it
	// only on the fail-closed recoverable-wipe path so a daemon that stays up
	// keeps serving rescue saves normally.
	rescueFenced atomic.Bool

	// journalFenced is set true by QuiesceJournal at the start of a factory
	// reset (#15281 D08-03). Once set, journalLog is a no-op instead of
	// recreating the .config.journal the zeroize erased (or is erasing)
	// with the prior tenant's principal. Unlike the rescue fence — whose
	// fenced path REJECTS an explicit operator command — journaling is
	// a best-effort side-effect of an already-decided action, so silencing
	// it is the honest behaviour (mirrors the archive fence). It is a
	// one-way latch for the terminal reset path; ResumeJournal clears it
	// only on the fail-closed recoverable-wipe path so a daemon that stays
	// up keeps journaling normally.
	journalFenced atomic.Bool

	// rescueMu serializes the off-lock rescue.conf filesystem mutations
	// among SaveRescueConfig writers themselves (#14722 D18-05). It is
	// acquired AFTER rescueWriteBarrier, so a test holding a writer at
	// the barrier never blocks a concurrent writer or deleter from
	// superseding it. DeleteRescueConfig holds rescueMu across its
	// applied-generation update, unlink and dir fsync (#16783), and
	// skips its unlink and returns ErrRescueDeleteSuperseded if a newer
	// operation already applied (#17825). Thus whichever operation applies
	// first stays: a delete cannot unlink a save that already succeeded, and
	// a save after a completed delete can recreate rescue.conf.
	// A writer held at rescueWriteBarrier has not yet taken rescueMu, so a
	// delete still succeeds promptly during an in-flight save.
	rescueMu sync.Mutex

	// rescueSeq is the monotonic generation source for rescue.conf
	// operations (#14722 D18-05). SaveRescueConfig claims a generation
	// under s.mu (together with its data snapshot and rescueWG
	// registration); DeleteRescueConfig claims a generation under
	// s.mu before it unlinks. Accessed only under s.mu.
	rescueSeq uint64

	// rescueAppliedGen is the highest rescue generation already applied
	// to disk (written by a save or unlinked by a delete). Accessed
	// only under rescueMu. A writer whose generation is <= the applied
	// generation, or below the latest claimed rescueSeq, has been
	// superseded and must not touch rescue.conf.
	rescueAppliedGen uint64

	// rollbackPersistDegraded records that the most recent
	// saveRollbackFiles() failed to durably write a rollback slot or sync
	// the directory (#3441 L1). The commit itself still succeeds — the
	// canonical active config persisted via the #1799 persist-before-promote
	// path — but the text rollback history (loadRollbackHistory reads it at
	// boot, #1894) is now stale/lossy. Surfaced via RollbackHistoryDegraded()
	// and a journal entry so the loss is visible instead of warning-only.
	// Cleared by the next fully-successful saveRollbackFiles().
	rollbackPersistDegraded bool
	// archivePersistDegraded records that the most recent auto-archive attempt
	// failed to durably write its timestamped config copy (#11805). The commit
	// itself still succeeds — the canonical active config persisted via the
	// #1799 persist-before-promote path — but the on-box archive of that
	// version is missing (scan failure skipped the write, the write failed, or
	// rotation failed). Surfaced via ArchiveDegraded() and a journal entry so
	// the loss is visible instead of warning-only. Cleared by the next
	// fully-successful archive (write plus rotation both succeeded).
	archivePersistDegraded bool
	// archiveFailureCount counts every auto-archive failure since process
	// start (scan skip, write error, rotation error). Monotonic: a later
	// success clears archivePersistDegraded but never rewinds this total.
	// Surfaced via ArchiveFailureCount() and the
	// xpf_config_archive_failures_total counter. Guarded by s.mu with the bit
	// above so a scrape observes a consistent pair.
	archiveFailureCount uint64
	// archiveAttempt and archiveSettledAttempt order async writer completions so
	// an older commit cannot regress the settled outcome of a newer archive.
	archiveAttempt        uint64
	archiveSettledAttempt uint64
	archiveAdmission      archiveAdmissionState

	// appliedDigest is the digest of the active config TEXT that most recently
	// completed a full apply to the dataplane/kernel (#4957). The daemon writes
	// it only after successful applies: boot/committed configs use
	// MarkActiveApplied; config-sync and #9811 retries stamp a captured digest
	// via MarkAppliedDigest. The #12073 rollback invalidation discharge stamps
	// its captured digest only after the policy-session debt is cleared.
	// appliedDigest is INTENTIONALLY not reset by a bare promotion: SyncApply
	// (and Commit/Load) promote s.active BEFORE the apply runs and, under the #1799
	// degrade-not-fail doctrine, do NOT roll s.active back when the subsequent apply
	// FAILS. So a config can be the active tree yet never have converged on the
	// dataplane. handleConfigSync's active-text convergence shortcut therefore ANDs
	// ActiveApplied() with its active==incoming check: a promoted-but-unapplied
	// synced config is NOT treated as converged, so the config high-water does not
	// advance past it and the primary's same-generation re-push re-attempts the
	// apply instead of being swallowed as a duplicate (the #4957 fail-open). Because
	// the marker is keyed on the config text, a stale value can only make the
	// shortcut MORE conservative (one idempotent re-apply), never falsely converged.
	appliedDigest string

	// loadRawActiveHash records the raw on-disk guardedConfigHash(tree) captured
	// in Store.Load before tolerant-load normalizations (retired dataplane-type
	// rewrite, #1798 control-character scrub, #19479 annotation whitespace
	// normalization) altered the in-memory active tree (#19479). Empty when the
	// on-disk active already matched the effective in-memory tree or after any
	// subsequent active promotion / durable active write replaces active.json.
	loadRawActiveHash string

	// activeTimestamp and activeComment record when the current s.active
	// generation was committed (or synced/promoted) and its commit description
	// (#19487). When a later commit, commit-confirmed, sync, or timeout
	// auto-rollback supersedes s.active, these attributes are pushed onto
	// s.history alongside s.active.Clone() so rollback slot N carries the
	// commit time and comment of the generation stored in slot N, not the
	// next-newer generation that superseded it. Zero/empty for the initial
	// pre-first-commit empty tree or absent-active placeholder. Guarded by mu.
	activeTimestamp    time.Time
	activeComment      string
	activeSyncProduced bool

	// confirmPrevTimestamp and confirmPrevComment preserve the activeTimestamp
	// and activeComment of confirmPrevTree while a commit-confirmed window is
	// pending (kept intact across nested commit-confirmed arms, matching
	// confirmPrevTree) so PromoteRollback restores the rollback target's own
	// commit metadata onto s.active (#19487). Guarded by mu.
	confirmPrevTimestamp    time.Time
	confirmPrevComment      string
	confirmPrevSyncProduced bool

	// loadedConfirmPrev* and loadedSkewPrevActive* cache the persisted
	// confirm-prev and pre-skew active metadata captured from rollback-meta.json
	// by loadRollbackHistory before Store.Load runs any api-auth migration
	// rewrite and before recoverPendingConfirmLocked consumes them (#19487).
	// Always cleared once recoverPendingConfirmLocked finishes or any promotion
	// advances s.active. Guarded by mu.
	loadedConfirmPrevValid           bool
	loadedConfirmPrevTimestamp       time.Time
	loadedConfirmPrevComment         string
	loadedConfirmPrevSyncProduced    bool
	loadedSkewPrevActiveHash         string
	loadedSkewPrevActiveTimestamp    time.Time
	loadedSkewPrevActiveComment      string
	loadedSkewPrevActiveSyncProduced bool

	// commitClock overrides time.Now when stamping commit, commit-confirmed,
	// and sync generations (SetCommitClockForTesting, #19487). Nil in
	// production. Guarded by mu.
	commitClock func() time.Time
}

// commitNowLocked returns the wall-clock timestamp for a new active
// generation. Caller holds s.mu.
func (s *Store) commitNowLocked() time.Time {
	if s.commitClock != nil {
		return s.commitClock()
	}
	return time.Now()
}

// SetCommitClockForTesting overrides the wall clock used to stamp commit,
// commit-confirmed, and sync generations on this Store (#19487). Per-Store so
// parallel tests across packages can pin deterministic timestamps without
// sleeping or mutating package globals. Nil restores time.Now.
func (s *Store) SetCommitClockForTesting(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitClock = fn
}

// New creates a new config store. It fails closed when the .configdb
// directory cannot be created (#1893): there is no file-only fallback
// backend — every persistence path (Load, writeActive, the #1799
// persist-retry goroutine) dereferences the DB, so constructing a Store
// without one would trade this precise boot-time error for a delayed
// nil-pointer panic on the first Load/Save/commit.
func New(filePath string) (*Store, error) {
	dbDir := dbDirFor(filePath)
	db, err := NewDB(dbDir)
	if err != nil {
		return nil, fmt.Errorf("config db %s unusable: %w (no file-only fallback exists; refusing to run without config persistence)", dbDir, err)
	}

	journalPath := filepath.Join(filepath.Dir(filePath), ".config.journal")

	return &Store{
		active:                 &config.ConfigTree{},
		history:                NewHistory(defaultRollbackHistoryMax),
		filePath:               filePath,
		db:                     db,
		journal:                journal.New(journalPath),
		nodeID:                 -1,
		persistMarkerCommitted: true,
		commitCheckSem:         make(chan struct{}, 1),
	}, nil
}

// Close stops any running background persist-retry goroutine and cancels any
// pending commit-confirmed timer (#17335). Close is idempotent, safe even if
// persistRetryLoop was never started (including on a zero-value Store), and
// waits for any active persistRetryLoop goroutine to exit before returning.
// Subsequent degraded persist attempts on a closed Store record degraded state
// in memory without spawning a new retry goroutine.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		if s.persistRetryStop != nil {
			close(s.persistRetryStop)
		}
	}
	s.cancelPendingConfirmTimerLocked()
	done := s.persistRetryDone
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

// ConfigPath returns the absolute path of the primary config file this Store
// loads from and persists to — the daemon's `-config` path (New's filePath).
// Its DIRECTORY is the configuration ROOT that holds the on-disk state a factory
// reset must erase: the `.configdb` SSOT + master.key (built via
// dbDirFor(filePath)), the numbered text
// rollback slots (`<base>.N`), and the audit journal
// (filepath.Join(filepath.Dir(filePath), ".config.journal")). The grpcapi
// zeroize handler reads it so the wipe targets the ACTUAL configured root rather
// than a hardcoded /etc/xpf (#5280): a daemon started with
// `-config /srv/xpf/site.conf` must have /srv/xpf erased, not /etc/xpf. filePath
// is set once by New and never mutated, so this needs no lock. Empty only on a
// zero-value Store never constructed via New.
func (s *Store) ConfigPath() string {
	return s.filePath
}

// SetConfigDBWriterVersion sets the xpf build version stamped into the
// config-DB compatibility-envelope header on write (#1917 increment B).
// Call once at startup before any Commit/Save; the daemon's single init
// path is the only caller.
func (s *Store) SetConfigDBWriterVersion(v string) {
	s.db.SetWriterVersion(v)
}

// SetClusterReadOnly toggles cluster read-only mode. When enabled, config
// mutations (EnterConfigure, Commit, Load, Set, Delete) are rejected.
// Used to prevent config changes on secondary cluster nodes.
func (s *Store) SetClusterReadOnly(ro bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clusterReadOnly = ro
}

// ClusterReadOnly returns whether the store is in cluster read-only mode.
func (s *Store) ClusterReadOnly() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clusterReadOnly
}

// SetNodeID sets the cluster node ID for ${node} variable expansion in
// apply-groups. Use -1 (default) for non-cluster mode.
func (s *Store) SetNodeID(id int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodeID = id
}

// compileTree compiles a config tree using the appropriate method based on
// whether the store is in cluster mode (nodeID >= 0) or standalone.
//
// Order of operations (#1319): the typed-leaf SchemaValidate gate runs
// BEFORE compile, but against the same apply-groups-expanded view the
// compiler consumes. Running on the raw candidate tree would let invalid
// typed leaves inside `groups { ... }` bypass the gate while still reaching
// the compiler after expansion. We still validate at commit time rather
// than at `set` time so the candidate-edit flow stays permissive —
// operators can stage half-typed values without each `set` line being
// rejected — and `commit check` is the one place that fails loud on garbage
// like `transmit-rate asd`. The tolerant Load/SyncApply ingress goes through
// compileTreeLenient below, which downgrades the same gate to a warning
// (#1319 PR 2 boot safety). cfg is nil at this point because we haven't
// compiled yet; the typed-leaf validators shipped so far don't need it.
func (s *Store) compileTree(tree *config.ConfigTree) (*config.Config, error) {
	return s.compileTreeWithPackedTailGate18771(tree, false)
}

func (s *Store) compileTreeWithPackedTailGate18771(tree *config.ConfigTree, eligible bool) (*config.Config, error) {
	return s.compileTreeAsWithPackedTailGate18771(tree, false, eligible)
}

// compileTreeAsWithPackedTailGate18771 is compileTree for a commit whose
// committer is known. bootstrapImport is true only for the daemon's bootstrap
// import (an internal authority named BootstrapPrincipal); see
// placeholderJudgedLocked.
func (s *Store) compileTreeAsWithPackedTailGate18771(tree *config.ConfigTree, bootstrapImport, eligible bool) (*config.Config, error) {
	compiled, _, err := s.compileTreeAsDrops18771(tree, bootstrapImport, eligible)
	return compiled, err
}

// compileTreeAsDrops18771 additionally returns the packed-tail gate's
// adjudicated findings from the LOCAL compile (peer views' findings
// are computed separately inside the judged compile and discarded
// there — peer findings never refuse).
func (s *Store) compileTreeAsDrops18771(tree *config.ConfigTree, bootstrapImport, eligible bool) (*config.Config, []config.PackedTailGateFinding18771, error) {
	return compileTreeStrictJudgedDrops18771(tree, s.nodeID, s.compiled, s.placeholderJudgedLocked(bootstrapImport), eligible)
}

// placeholderJudgedLocked decides whether a strict compile judges the #18744
// published-placeholder gate. Caller holds s.mu (read or write).
//
//   - A store that has committed judges against its compiled active config,
//     whoever commits. If that config no longer compiles (#1960, compiled
//     nil while everCommitted), its accepted set is unknown, so a repair
//     commit is not judged. That is the documented residual.
//   - A store that has never committed (fresh, or a #1922 Item 1b store
//     whose first commit was confirmed-rolled-back) judges every committer
//     except the bootstrap import, against an empty accepted set. So an
//     interactive first commit refuses any placeholder, and the unattended
//     first-boot import only warns. It also covers a reimaged node's day-0
//     conf, which must still yield an active config.
//
// The decision is keyed on the store's commit history, not on s.compiled:
// an Item 1b store compiles the empty tree without ever having committed
// (#7291 documents that pointer as an unreliable "first commit" stand-in).
func (s *Store) placeholderJudgedLocked(bootstrapImport bool) bool {
	if s.everCommitted {
		return s.compiled != nil
	}
	return !bootstrapImport
}

// compileTreeStrictWithPackedTailGate18771 compiles with no active config
// (current nil). Only Store candidate paths pass a non-nil current, the config
// active immediately before the candidate, for the #16025 fold-2 staged-rotation
// gate; CheckText/day-0 callers use this one, so a fresh candidate cannot claim
// the migration exception.
func compileTreeStrictWithPackedTailGate18771(tree *config.ConfigTree, nodeID int, eligible bool) (*config.Config, error) {
	return compileTreeStrictWithCurrentAndPackedTailGate18771(tree, nodeID, nil, eligible)
}

// compileTreeStrictWithCurrentAndPackedTailGate18771 judges the #18744
// placeholder gate iff current is non-nil, the config package's default. Store
// commit paths use compileTreeStrictJudgedWithPackedTailGate18771 with the
// store's own decision.
func compileTreeStrictWithCurrentAndPackedTailGate18771(tree *config.ConfigTree, nodeID int, current *config.Config, eligible bool) (*config.Config, error) {
	return compileTreeStrictJudgedWithPackedTailGate18771(tree, nodeID, current, current != nil, eligible)
}

func compileTreeStrictJudgedWithPackedTailGate18771(tree *config.ConfigTree, nodeID int, current *config.Config, judgePlaceholders, eligible bool) (*config.Config, error) {
	compiled, _, err := compileTreeStrictJudgedDrops18771(tree, nodeID, current, judgePlaceholders, eligible)
	return compiled, err
}

func compileTreeStrictJudgedDrops18771(tree *config.ConfigTree, nodeID int, current *config.Config, judgePlaceholders, eligible bool) (*config.Config, []config.PackedTailGateFinding18771, error) {
	if err := schemaValidateExpandedTreeForNode(tree, nodeID, false); err != nil {
		return nil, nil, err
	}
	var compiled *config.Config
	var findings []config.PackedTailGateFinding18771
	var err error
	if nodeID >= 0 {
		compiled, findings, err = config.CompileConfigForNodeJudgingPlaceholdersDrops18771(tree, nodeID, current, judgePlaceholders, eligible)
	} else {
		compiled, findings, err = config.CompileConfigJudgingPlaceholdersDrops18771(tree, current, judgePlaceholders, eligible)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := crossCheckNodeID(compiled, nodeID); err != nil {
		return nil, nil, err
	}
	if err := crossCheckRAIntervals(compiled); err != nil {
		return nil, nil, err
	}
	if err := crossCheckLoginIdleTimeout10828(compiled); err != nil {
		return nil, nil, err
	}
	// #5876 + #4785: a chassis-cluster commit must adjudicate the REGISTERED
	// peer-effective concerns on BOTH node-effective views before promotion, not
	// only the submitting node's. "The registered concerns", because the registry
	// holds exactly two subjects (source NAT and the emitted-IPIP endpoint), and
	// the registry on its own is conditional on the peer view COMPILING — a peer
	// view that does not compile is left unadjudicated by
	// ValidatePeerEffectiveStrict (see the #6861 F2 paragraph further down for
	// the case where that swallow bit). #9619 closes both limits at this call
	// site: validatePeerStrictPipeline, after the registry, runs every strict
	// step of this function on the peer's view, so neither an unregistered gate
	// nor an uncompilable peer view passes a shared commit.
	// This gate compiles for the local node alone (CompileConfigForNode above),
	// so a ${node} apply-group substitution / per-node rewrite that selects a
	// source-NAT pool valid on the origin but invalid on the peer — or a
	// peer-only `ip-*` interface whose inferred `mode ipip` the dataplane drops
	// in both directions — passes green. What synchronises is the RAW group
	// tree, and the standby ingests it leniently (Store.SyncApply), so the
	// defect installs on the peer with no strict check anywhere. Re-run the
	// registered strict subjects against the peer's effective compile (the same
	// CompileConfigForNodeLenient transform the standby applies) so a peer-only
	// error is rejected here, at the one strict gate that ever sees this config.
	// Standalone (nodeID < 0) has no peer and is a no-op.
	//
	// #6861 F2: the gate must be handed the tree the PEER will actually
	// compile, not the raw candidate. Store.SyncApply runs
	// rewriteRetiredDataplaneType BEFORE compileTreeLenient, so a peer
	// `groups nodeN` block carrying a retired `system dataplane-type` leaf
	// compiles fine on the standby but fails the unconditional retirement
	// validator here. ValidatePeerEffectiveStrict treats a peer view that
	// will not compile as out of scope and returns nil — so the gate
	// returned SUCCESS WITHOUT EVER RUNNING ITS IPIP SUBJECT, and the
	// standby then stripped the retired leaf and installed the dead tunnel.
	// Reproduced end-to-end before this fix: node0 committed green, node1's
	// SyncApply installed `ip-0/0/0` mode ipip.
	//
	// The rewrite is applied to a CLONE. Mutating the candidate here would
	// silently strip the operator's own leaf out of the tree being
	// committed — the strict local path must keep rejecting it, and the
	// peer group's leaf must survive to sync so the standby's own
	// tolerance is what handles it.
	// #19841: skip peer-tree cloning and retired-dataplane rewriting when no
	// peer node exists (standalone nodeID < 0 or any non-cluster ID).
	if _, ok := config.PeerNodeID(nodeID); !ok || tree == nil {
		return compiled, findings, nil
	}
	if strictPeerPrepareHook != nil {
		strictPeerPrepareHook()
	}
	peerTree := tree.Clone()
	// #19842: use the quiet rewrite on this hypothetical local peer view so
	// local validation never logs an HA peer-sync ingestion warning before any
	// configuration has been synchronized (SyncApplyGated still uses SyncCaller).
	RewriteRetiredDataplaneTypeReadOnly(peerTree)
	if err := config.ValidatePeerEffectiveStrictWithPackedTailGate18771(peerTree, nodeID, eligible); err != nil {
		return nil, nil, err
	}
	// #9619: the registry above runs FIRST so its two subjects keep their
	// specific messages; this then runs the whole strict pipeline on the same
	// rewritten peer tree, which covers every other strict gate and also the
	// peer view that does not compile at all (the registry's skip arm).
	// #16025 fold 3: the peer compile receives the same persisted current
	// config as the local compile — in a synced cluster both nodes persist
	// the same active primary, so the peer's staged-rotation exception is
	// judged against the peer's own persisted primary derived from that
	// active config, not left nil (which rejected every clustered staged
	// migration at the peer gate even when the local gate admitted it).
	if err := validatePeerStrictPipelineJudgedWithPackedTailGate18771(peerTree, nodeID, current, judgePlaceholders, eligible); err != nil {
		return nil, nil, err
	}
	return compiled, findings, nil
}

// crossCheckNodeID rejects a config whose compiled `chassis cluster node`
// leaf disagrees with the effective node identity (#4185). nodeID is the
// SSOT node identity: the /etc/xpf/node-id file value on an operator commit
// (Store.compileTree passes s.nodeID) or the `-node-id` flag on
// `xpfd check-config` (CheckText). The file drives ${node} apply-group
// expansion + boot class; the leaf drives FPC naming + heartbeat identity —
// a divergence yields two half-identities (node 0's per-node IPs duplicated
// on the wire) with no diagnostic. We reject the commit/check while the
// operator can still fix it rather than let it boot half-standalone.
//
// This runs ONLY on the strict commit/commit-check path (compileTreeStrict).
// The tolerant Store.Load / Store.SyncApply ingress uses compileTreeLenient,
// which is deliberately NOT cross-checked: a config-sync push carries the
// primary's expanded text, and the standby re-expands ${node} for its own
// node, so the leaf already agrees with the standby's file after expansion —
// and even a legacy/laxly-authored synced config must not blackout-boot the
// standby (same doctrine as the #1319/#1798 lenient gates).
//
// Standalone (nodeID < 0) and configs without an explicit node leaf
// (NodeIDSet false) never cross-check — an absent leaf on a node-1 box must
// not false-reject as "node 0".
func crossCheckNodeID(compiled *config.Config, nodeID int) error {
	if compiled == nil || nodeID < 0 {
		return nil
	}
	cc := compiled.Chassis.Cluster
	if cc == nil || !cc.NodeIDSet {
		return nil
	}
	if cc.NodeID != nodeID {
		return fmt.Errorf("node identity mismatch: the node-id file / -node-id is %d but "+
			"'chassis cluster node' resolves to %d after ${node} expansion — these MUST agree "+
			"(the file drives ${node} apply-group expansion and boot class; the leaf drives FPC "+
			"naming and heartbeat identity). Fix one so both name the same node", nodeID, cc.NodeID)
	}
	return nil
}

// crossCheckRAIntervals enforces the RFC 4861 §6.2.1 constraints the
// per-leaf schema validators cannot express (#4525, #14605):
//
//   - When BOTH min- and max-advertisement-interval are configured,
//     MinRtrAdvInterval MUST be <= 0.75 * MaxRtrAdvInterval.
//   - AdvDefaultLifetime MUST be either zero or between the effective
//     MaxRtrAdvInterval and 9000 seconds. The effective max is the
//     configured max-advertisement-interval, or 600s when unset, so an
//     explicit default-lifetime is checked even with no max leaf. An
//     unset default-lifetime needs no check: the sender derives
//     min(3*effective max, 9000), which is always in range.
//
// The per-leaf gate (schema_routing.go) already bounds each leaf on its
// own — max in [4,1800], min in [3,1350], default-lifetime in
// [0,65535] per the 16-bit wire field — but only the compiled view sees
// the siblings (and the unset-max default) together, so the cross-field
// checks live here (mirroring crossCheckNodeID's strict-only placement).
// An inverted or over-narrowed min/max window defeats the
// desynchronizing jitter; a positive default-lifetime below the max
// interval lets hosts' default routes (and inherited RDNSS/PREF64
// lifetimes) expire between RAs.
//
// Strict on the operator commit / commit-check path (compileTreeStrict);
// downgraded to a warning on the tolerant Store.Load / Store.SyncApply
// ingress (compileTreeLenient) so a legacy or peer-synced config cannot
// blackout-boot the node or alarm-loop HA config sync (#1960 doctrine).
// The runtime derivations in pkg/ra (randomAdvInterval floor, derived
// unset lifetime, inherited-option floor) are the belt for anything
// that reaches the sender through the lenient path.
func crossCheckRAIntervals(compiled *config.Config) error {
	if compiled == nil {
		return nil
	}
	for _, ra := range compiled.Protocols.RouterAdvertisement {
		if ra == nil {
			continue
		}
		effectiveMax := ra.EffectiveMaxAdvInterval()
		if ra.MinAdvInterval > 0 {
			// Integer form of min <= 0.75 * effectiveMax (avoids float rounding):
			// min*4 <= effectiveMax*3. Validate against effectiveMax (600s when
			// max-advertisement-interval is unset) so minimum-only configs above
			// 450s are rejected strictly rather than silently clamped at runtime
			// (#19905).
			if int64(ra.MinAdvInterval)*4 > int64(effectiveMax)*3 {
				return fmt.Errorf("router-advertisement interface %q: min-advertisement-interval "+
					"%d must be <= 0.75 * max-advertisement-interval %d per RFC 4861 §6.2.1 — "+
					"lower min-advertisement-interval or raise max-advertisement-interval",
					ra.Interface, ra.MinAdvInterval, effectiveMax)
			}
		}
		if ra.DefaultLifetimeSet && ra.DefaultLifetime != 0 {
			if ra.DefaultLifetime < effectiveMax || ra.DefaultLifetime > config.RADefaultLifetimeMaxSeconds {
				return fmt.Errorf("router-advertisement interface %q: default-lifetime "+
					"%d must be 0 or between max-advertisement-interval %d and %d per RFC 4861 §6.2.1 — "+
					"raise default-lifetime, lower max-advertisement-interval, or set default-lifetime 0 if this router is not a default router",
					ra.Interface, ra.DefaultLifetime, effectiveMax, config.RADefaultLifetimeMaxSeconds)
			}
		}
	}
	return nil
}

// crossCheckLoginIdleTimeout10828 rejects an explicitly configured
// login-class idle-timeout because no supported session surface enforces its
// deadline. It checks compiled leaf presence because schema validation can miss
// some flat chained leaves; IdleTimeoutSet also distinguishes explicit zero
// from an absent leaf. Strict commit callers reject this error, while tolerant
// load/sync callers only warn so legacy configs continue to work.
func crossCheckLoginIdleTimeout10828(compiled *config.Config) error {
	if compiled == nil || compiled.System.Login == nil {
		return nil
	}
	for _, class := range compiled.System.Login.Classes {
		if class != nil && class.IdleTimeoutSet {
			return fmt.Errorf("system login class %q: idle-timeout is not enforced by xpf "+
				"(configured value %d minutes) on CLI, REST/gRPC, or SSH; refusing commit "+
				"rather than silently accepting it",
				class.Name, class.IdleTimeout)
		}
	}
	return nil
}

// compileTreeLenient is compileTree with the tolerant-path validator
// downgrades enabled (config.CompileConfigLenient /
// CompileConfigForNodeLenient: #1798 control-char sanitize, lenient
// VRRP track duplicates). It is used ONLY by the passive load
// (Store.Load) and HA peer-sync (Store.SyncApply) ingress paths, and by
// RetainedGeneration (#9641) to recompile a retained tree that one of those
// paths or a commit already accepted, NOT by any operator-driven candidate
// commit / commit-check path.
//
// Rationale: Store.Load and Store.SyncApply compile a config the operator
// did NOT just author — a persisted active config on local boot, or a
// config pushed from a possibly-un-upgraded cluster primary. Rejecting
// legacy typed values here could (a) fail Store.Load on an upgraded node
// carrying a legacy config, leaving the daemon with no active config, or
// (b) fail Store.SyncApply on an upgraded standby, alarm-looping HA sync.
// The raw-AST redaction placeholder is the exception: RedactedClone emits it
// only for display, so it can never be a valid persisted secret.
//
// (The original #1733 equal-flow worker-cap downgrade that motivated
// this split was retired in #1830 (e) — the dataplane no longer caps
// equal-flow-enforcement at 32 workers.)
func (s *Store) compileTreeLenient(tree *config.ConfigTree) (*config.Config, error) {
	// #1319 PR 2: typed-leaf SchemaValidate findings are normally STRICT only
	// on the operator-driven commit / commit-check path (compileTree). The
	// tolerant Store.Load / Store.SyncApply ingress downgrades legacy typed-leaf
	// violations to warnings because older binaries may have committed them.
	// #17241's nested-list refusal is the narrow exception: leniently compiling
	// it would install a truncated list because the nested values are unread.
	// A display-only redaction placeholder is also not a legacy value and cannot
	// be promoted as a secret, so preserve that specific guard error below.
	// Every other typed-leaf violation retains the #1733/#1798/#1814 lenient
	// policy; see freetext.go.
	// #18962: the tolerant ingress walk selects the lenient commit-outcome
	// wording; its ordinary valueless/typed-leaf findings are logged and
	// downgraded below. Two hard exceptions are still returned as refusals:
	// the #4060 redaction-placeholder ingest error (extended by #15209) and the #17241/#18325
	// nested-list-content refusal (promoted below whether the first-error
	// walk or the collect scan finds it).
	schemaErr := schemaValidateExpandedTreeForNode(tree, s.nodeID, true)
	// #16012: collect every independent typed-leaf violation for the
	// tolerant log + persisted warnings. The first-error schemaErr above
	// still drives the normal classification; the collect error is retained
	// because #17241 can be found there even if an unrelated error stopped
	// the first-error walk.
	typedErrs16012, collectErr16012 := s.schemaValidateExpandedTreeCollect16012(tree)
	if config.IsRedactionPlaceholderIngestError(schemaErr) {
		return nil, schemaErr
	}
	// #17241/#18325: this refusal is a correctness boundary, not a legacy
	// typed value whose compiled interpretation can be retained. The
	// nestedListContentSchemaError class covers every value-list reader
	// opted in via refuseNonLeafBlockChildren (allowed-ips, VRRP, and the
	// other schema-declared direct-child value lists): those readers never
	// read nested block grandchildren, so tolerating the error would
	// install a truncated value list on boot or peer sync. Preserve
	// tolerance for every other schema error by promoting only this
	// dedicated class.
	if config.IsNestedListContentSchemaError(schemaErr) {
		return nil, schemaErr
	}
	if config.IsNestedListContentSchemaError(collectErr16012) {
		return nil, collectErr16012
	}
	for _, te := range typedErrs16012 {
		if config.IsNestedListContentSchemaError(te) {
			return nil, te
		}
	}
	if len(typedErrs16012) > 1 {
		for _, te := range typedErrs16012 {
			slog.Warn("typed-leaf schema violation in tolerated config; continuing (a strict commit would reject this)",
				"err", te, "issue", "#16012")
		}
	}
	if schemaErr != nil {
		switch {
		case config.IsUnknownSecurityZoneChildSchemaError(schemaErr):
			slog.Warn("unknown security-zone child in tolerated config; continuing (a strict commit would reject this)",
				"err", schemaErr, "issue", "#11575")
		case config.IsUnknownSecurityPoliciesChildSchemaError12217(schemaErr):
			slog.Warn("unknown security-policies child in tolerated config; continuing (a strict commit would reject this)",
				"err", schemaErr, "issue", "#12217")
		case config.IsUnknownTopLevelStanzaSchemaError(schemaErr):
			slog.Warn("unknown top-level stanza in tolerated config; continuing (a strict commit would reject this)",
				"err", schemaErr, "issue", "#11576")
		default:
			slog.Warn("typed-leaf schema violation in tolerated config; continuing (a strict commit would reject this)",
				"err", schemaErr, "issue", "#1319")
		}
	}
	var compiled *config.Config
	var err error
	if s.nodeID >= 0 {
		compiled, err = config.CompileConfigForNodeLenient(tree, s.nodeID)
	} else {
		compiled, err = config.CompileConfigLenient(tree)
	}
	if err == nil && compiled != nil {
		if config.IsTypedLeafSchemaError(schemaErr) || len(typedErrs16012) > 0 {
			// Keep the pre-compile typed-leaf error on the compiled object. The
			// typed compiler may discard the offending token while preserving
			// tolerant no-brick behaviour. Schema validation owns redaction for
			// secret leaves (#8441/#8434).
			if len(typedErrs16012) > 0 {
				for _, te := range typedErrs16012 {
					if !config.IsTypedLeafSchemaError(te) {
						continue
					}
					compiled.Warnings = append(compiled.Warnings, fmt.Sprintf(
						"%s %s (strict commit would reject this; issue #10515)",
						config.ToleratedTypedLeafWarningPrefix, te.Error()))
				}
			} else {
				compiled.Warnings = append(compiled.Warnings, fmt.Sprintf(
					"%s %s (strict commit would reject this; issue #10515)",
					config.ToleratedTypedLeafWarningPrefix, schemaErr.Error()))
			}
		}
		seenWarnings := make(map[string]struct{}, len(compiled.Warnings))
		for _, existing := range compiled.Warnings {
			seenWarnings[existing] = struct{}{}
		}
		if config.IsUnknownTopLevelStanzaSchemaError(schemaErr) {
			// compileSections records the same warning for direct lenient callers;
			// avoid duplicating it on Store.Load / Store.SyncApply.
			warning := config.ToleratedUnknownTopLevelStanzaWarning(schemaErr)
			if _, exists := seenWarnings[warning]; !exists {
				compiled.Warnings = append(compiled.Warnings, warning)
				seenWarnings[warning] = struct{}{}
			}
		}
		// The schema walk reports only its first closed-world violation. The
		// compiled zone records every unknown direct child, so recover all
		// zone+keyword warnings, deduplicating the uniform compiler gate.
		for _, warning := range config.ToleratedUnknownSecurityZoneChildWarnings(compiled) {
			if _, exists := seenWarnings[warning]; exists {
				continue
			}
			compiled.Warnings = append(compiled.Warnings, warning)
			seenWarnings[warning] = struct{}{}
		}
	}
	// #4185 (review Finding 2): the lenient Load/SyncApply path must NOT
	// hard-reject a node-id mismatch (that would blackout-boot the node or
	// alarm-loop HA config sync — the #1960 doctrine), but a silent literal
	// `chassis cluster node` leaf that disagrees with this node's identity
	// (e.g. leaf 0 reaching a node-1 box via config-sync) causes a heartbeat-id
	// collision + wrong FPC naming with no diagnostic. Warn (non-fatal) so the
	// observability hole is closed without bricking the standby. The operator's
	// next strict commit rejects it outright (crossCheckNodeID).
	if err == nil {
		if mismatch := crossCheckNodeID(compiled, s.nodeID); mismatch != nil {
			slog.Warn("node identity mismatch in tolerated config; continuing (a strict commit would "+
				"reject this) — heartbeat identity and FPC naming may diverge from ${node} expansion",
				"err", mismatch, "issue", "#4185")
		}
		if raErr := crossCheckRAIntervals(compiled); raErr != nil {
			slog.Warn("router-advertisement interval violation in tolerated config; continuing "+
				"(a strict commit would reject this) — the RA sender floors the periodic timer at 1s",
				"err", raErr, "issue", "#4525")
		}
		if timeoutErr := crossCheckLoginIdleTimeout10828(compiled); timeoutErr != nil {
			slog.Warn("login-class idle-timeout in tolerated config; continuing "+
				"(a strict commit would reject this)",
				"err", timeoutErr, "issue", "#10828")
		}
	}
	return compiled, err
}

// schemaValidateExpandedTreeCollect16012 mirrors schemaValidateExpandedTree
// but collects independent typed-leaf findings. Its second return carries
// non-typed schema errors separately from those findings. A #17241 nested-list
// refusal remains hard, and an earlier structural diagnostic is joined with
// it when both are present.
func (s *Store) schemaValidateExpandedTreeCollect16012(tree *config.ConfigTree) ([]error, error) {
	if tree == nil {
		return nil, nil
	}
	stripped := config.NormalizeCompactForScan(tree.WithoutInactive())
	expanded := stripped.Clone()
	if s.nodeID >= 0 {
		vars := map[string]string{"node": fmt.Sprintf("node%d", s.nodeID)}
		if err := expanded.ExpandGroupsWithVars(vars); err != nil {
			return nil, fmt.Errorf("apply-groups: %w", err)
		}
		return config.SchemaValidateCollectTypedLeaves(expanded, stripped)
	}
	if _, err := expanded.ExpandGroupsNodeFallback15031(false); err != nil {
		return nil, fmt.Errorf("apply-groups: %w", err)
	}
	return config.SchemaValidateCollectTypedLeaves(expanded, stripped)
}

// The lenient flag (#18962) selects the walk's commit-outcome wording: the
// tolerant Load / peer-sync ingress keeps the drop wording that is true where
// the error is logged-and-continued; every commit, commit-check, auth-safe
// and peer-strict caller passes false and its errors refuse the commit.
func schemaValidateExpandedTreeForNode(tree *config.ConfigTree, nodeID int, lenient bool) error {
	if tree == nil {
		return nil
	}
	// #2008 H1: strip `inactive:` subtrees BEFORE group expansion so the
	// schema/check path agrees with the compile path (strip -> expand ->
	// validate; see compileTree in compiler.go). ExpandGroups
	// (ast_groups.go) collects every `apply-groups` node by name WITHOUT
	// checking Inactive, so without this an `inactive: apply-groups foo`
	// would still expand group foo (false-validating inherited content the
	// compiler will never apply) and an `inactive: apply-groups missing`
	// would still fail commit-check as an undefined group. Stripping here —
	// not only inside SchemaValidateWithDefinitions, which runs AFTER
	// expansion — makes the marker actually deactivate group inheritance.
	// WithoutInactive is a no-op (no clone) on the all-active path; the
	// stripped, normalized PRE-EXPANSION tree is passed as defsSource so a
	// definition living only in an un-applied peer-node group keeps
	// satisfying shared-section references (#1319 PR 3), and is collected in
	// whichever spelling it was authored (#8921).
	// #8921: normalize brace-elided statements BEFORE expansion and AFTER
	// stripping inactive nodes -- the order the compile path uses
	// (compileTree: strip -> normalize -> expand). ExpandGroups merges a group body into inline config by the
	// statement's SHAPE, so a group spelling `neighbor 192.0.2.1 hold-time 2;`
	// packed failed to meet an inline `neighbor 192.0.2.1 { hold-time 30; }`,
	// was appended beside it instead of being overridden, and was then
	// normalized and REFUSED as an invalid hold-time -- while the braced group
	// body merged, the override won, and the same config validated clean. The
	// compiler, which already normalized first, accepted both, so commit-check
	// and compile disagreed about one config. The definitions source is
	// normalized for the same reason: collectSchemaRefs reads definitions by
	// shape too. NormalizeCompactForScan clones before rewriting, so the
	// caller's tree is untouched.
	//
	// STRIP FIRST, and it is not cosmetic: the fold declines when the NEXT
	// sibling continues the container it would build (#8880), so an inactive
	// sibling the compiler never sees -- `neighbor 192.0.2.1 hold-time 30;
	// inactive: hold-time 9;` -- made commit-check decline a fold the compiler
	// performs, and the same override failed to merge again.
	stripped := config.NormalizeCompactForScan(tree.WithoutInactive())
	expanded := stripped.Clone()
	// #18962: the walk entry fixes the commit-outcome wording arm.
	validate := config.SchemaValidateWithDefinitions
	if lenient {
		validate = config.SchemaValidateWithDefinitionsLenient
	}
	if nodeID >= 0 {
		vars := map[string]string{"node": fmt.Sprintf("node%d", nodeID)}
		if err := expanded.ExpandGroupsWithVars(vars); err != nil {
			return fmt.Errorf("apply-groups: %w", err)
		}
		// Pass the PRE-expansion candidate as the cross-reference
		// definitions source: expansion removes the groups stanza, and
		// definitions living only in un-applied peer-node groups must
		// keep satisfying shared-section references (#1319 PR 3).
		return validate(expanded, stripped)
	}
	// #15031: expand exactly once — a failed plain pass has already
	// partially merged `expanded`, and retrying with node0 vars on that
	// same tree would schema-validate a different (provenance-stripped)
	// tree than the fresh node0 expansion the compiler produces.
	if _, err := expanded.ExpandGroupsNodeFallback15031(false); err != nil {
		return fmt.Errorf("apply-groups: %w", err)
	}
	return validate(expanded, stripped)
}

// SyncApply applies a config received from the cluster primary.
// Bypasses cluster read-only checks. The chassisPreserve function, if set,
// lets the caller patch the parsed tree before compiling (e.g. to preserve
// local chassis cluster settings).
func (s *Store) SyncApply(content string, chassisPreserve func(*config.ConfigTree)) (*config.Config, error) {
	return s.SyncApplyGated(context.Background(), content, chassisPreserve, nil)
}

// SyncApplyGated is SyncApply with a gate that sees the compiled peer config
// BEFORE anything is promoted (#18606). The context is carried from the
// admission path so provenance-sensitive gates can recheck their authority at
// this final promotion boundary. A non-nil error from gate is returned
// unchanged and the store is left exactly as it was: no active swap, no
// rollback-history push, nothing persisted. gate runs under the store lock and
// must not call back into the Store.
func (s *Store) SyncApplyGated(ctx context.Context, content string, chassisPreserve func(*config.ConfigTree), gate func(context.Context, *config.Config) error) (*config.Config, error) {
	// H-2: the HA peer config-sync ingress is a network-reachable parse entry
	// point (a hostile/corrupt peer config over the fabric). Reject an
	// over-large payload before parsing so one bad peer cannot crash the
	// standby.
	if err := checkConfigSize(content); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tree, errs := config.NewParser(content).Parse()
	if len(errs) > 0 {
		return nil, fmt.Errorf("sync config parse error: %v", errs[0])
	}
	// Tolerant HA peer-sync ingress (#1960/#1476/#1798/#19328): never reject a
	// peer-synced tree solely on flat-set lowering budget (which SyncApplyGated
	// does not invoke), or a standby could enter a permanent HA config-sync
	// divergence loop during rolling upgrades. Downstream show/diff/authz paths
	// on the standby enforce MaxFormatSetBytes/MaxFormatSetLines independently.
	if err := tree.CheckFormatSetBudget(config.MaxFormatSetBytes, config.MaxFormatSetLines); err != nil {
		slog.Warn("peer-synced config exceeds flat set lowering budget; proceeding under tolerant HA sync ingress",
			"err", err, "issue", "#19328")
	}

	// Let caller patch the tree (e.g. preserve local chassis cluster settings).
	if chassisPreserve != nil {
		chassisPreserve(tree)
	}

	// Rolling-upgrade tolerance (AGY r4 finding on #1476): an
	// un-upgraded primary may push a config that still selects
	// the retired DPDK or eBPF dataplane. Strict-validator-driven
	// sync rejection would alarm-loop the cluster. Rewrite the
	// retired leaf so the standby boots through cleanly while the
	// operator updates the primary.
	rewriteRetiredDataplaneType(tree, SyncCaller)

	// #1798 migration: same tolerance as Load — a peer-synced config
	// from a possibly-un-upgraded primary may carry control characters
	// in free-text values. Scrub the tree in place with a warning so
	// HA config sync does not alarm-loop and the standby's stored tree
	// stays clean for any later strict commit.
	for _, p := range config.SanitizeTreeControlChars(tree) {
		slog.Warn("sanitized control characters in peer-synced config value",
			"path", p, "issue", "#1798")
	}
	// #19479: keep any annotation preserved by chassisPreserve or scrubbed by
	// control-character sanitization in canonical lexer form.
	config.NormalizeTreeAnnotations(tree)

	// #12163: capture legacy credential equivalence before #10826 replaces
	// cleartext secrets with fresh salted verifiers. This signal affects only
	// the rollback-history decision; SyncApply still promotes, persists, and
	// returns the compiled config so the caller retries every failed apply.
	syncEquivalentToActive := config.ConfigTreesEquivalentForSync(s.active, tree)
	if syncEquivalentToActive && s.active != nil {
		// #19486: reuse the standing active tree's verified bcrypt hashes on
		// equivalent legacy cleartext retries so repeated syncs do not re-salt
		// s.active away from the logged config_sync / commit ConfigHash.
		tree = s.active.Clone()
	}

	// #10826: lenient compilers hash a private expansion clone for runtime
	// credentials, but SyncApply persists this source tree below. Hash the
	// peer-supplied tree itself before compile/promotion so an older primary
	// cannot reintroduce cleartext credentials into active or rollback storage.
	if _, err := config.HashAPIAuthSecrets(tree); err != nil {
		return nil, fmt.Errorf("sync config api-auth hash error: %w", err)
	}

	// Tolerant compile: a config peer-synced from a possibly-un-upgraded
	// primary must not alarm-loop HA sync (see compileTreeLenient for
	// the validator downgrades).
	compiled, err := s.compileTreeLenient(tree)
	if err != nil {
		return nil, fmt.Errorf("sync config compile error: %w", err)
	}
	// #9530: classify BEFORE the active config is replaced, while it can still
	// be compared with the unshared-commit mark. Classification itself is pure;
	// its state transition is deferred until the final gate accepts promotion.
	incomingFormat := tree.Format()
	activeFormat := s.active.Format()
	incomingDigest := configTextDigest(incomingFormat)
	activeDigest := configTextDigest(activeFormat)
	classification := s.classifySyncLocked(incomingDigest, activeDigest)

	// #12163: a repeated peer sync carries no new rollback target. The digest
	// handles canonical-identical retries; the pre-hash equivalence check
	// handles legacy cleartext credentials whose fresh salts change the
	// rendered digest. Real credential changes fail verification, and real
	// non-credential changes fail structural equivalence, so both still push.
	syncTime := s.commitNowLocked()
	syncShiftedHistory := incomingDigest != activeDigest && !syncEquivalentToActive
	var historyEntry *HistoryEntry
	if syncShiftedHistory {
		// #19487 / #19598: stamp the outgoing active generation with its own
		// commit timestamp, comment, and sync-origin marker, not the incoming
		// sync time.
		historyEntry = &HistoryEntry{
			Config:       s.active.Clone(),
			Timestamp:    s.activeTimestamp,
			Comment:      s.activeComment,
			SyncProduced: s.activeSyncProduced,
		}
	}
	var candidate *config.ConfigTree
	if s.configDir {
		candidate = tree.Clone()
	}
	nextSnapshot := &activeSnapshot{gen: s.activeGen.Load() + 1, cfg: compiled}

	// Prepare every config-derived value used by promotion, journaling, and
	// teardown before the final authority recheck. A refusal therefore leaves
	// rollback history, candidate snapshots, and the unshared mark untouched.
	nextJournalHash := journalConfigHash(tree)
	nextGuardedHash := guardedConfigHash(tree)
	if s.syncApplyPreparedForTesting != nil {
		s.syncApplyPreparedForTesting(classification, historyEntry)
	}
	if gate != nil {
		if err := gate(ctx, compiled); err != nil {
			return nil, err
		}
	}

	// #19487 / #19486: advance active metadata and append a config_sync audit
	// record when sync installs a new generation, initializes a never-committed
	// store, or materializes active.json over a #10297 absent-active store; an
	// idempotent repeat sync (#12163) over an already-present committed active
	// generation preserves its commit metadata and avoids flooding the journal.
	syncAdvancedGeneration := syncShiftedHistory || !s.everCommitted || s.activeAbsent
	nextActiveTime := s.activeTimestamp
	nextActiveComment := s.activeComment
	nextActiveSyncProduced := s.activeSyncProduced
	if syncAdvancedGeneration {
		nextActiveTime = syncTime
		nextActiveComment = ""
		nextActiveSyncProduced = true
	}

	// #20334 / #16064: publish the old-history/next-active dual binding BEFORE
	// s.history shifts and BEFORE writeActive replaces active.json's inode.
	// Without this preparation, a crash between writeActive's rename and
	// saveRollbackFiles leaves rollback-meta.json naming the pre-sync active
	// inode with empty NextActiveHash, causing the next Load to refuse every
	// slot and tombstone the standby's entire rollback ladder. Best-effort
	// history protection only: sync follows the degrade-not-fail contract.
	if err := s.prepareRollbackForSync(tree, nextActiveTime, nextActiveComment, nextActiveSyncProduced, syncShiftedHistory); err != nil {
		slog.Warn("failed to prepare rollback metadata for config sync", "err", err)
	}

	if historyEntry != nil {
		s.history.Push(historyEntry)
	}

	if syncAdvancedGeneration {
		s.activeTimestamp = nextActiveTime
		s.activeComment = nextActiveComment
		s.activeSyncProduced = nextActiveSyncProduced
	}
	s.clearLoadedConfirmPrevLocked()
	s.active = tree
	s.loadRawActiveHash = ""
	s.compiled = compiled
	s.publishPreparedActiveLocked(nextSnapshot) // #9905: publish the prepared active snapshot
	// Clearing an unshared mark durably removes its record. Do that only
	// after the active snapshot is promoted so filesystem latency cannot
	// leave a post-gate pause before authority-bearing state becomes active.
	s.applySyncClassificationLocked(classification)
	s.recordSyncDivergenceLocked(classification.divergence, incomingDigest)
	s.dirty = false

	// If in config mode, update candidate too.
	if candidate != nil {
		s.candidate = candidate
		s.bumpCandidateGenLocked() // #5848: candidate reset by authoritative load/sync
	}

	// #3861: an authoritative config synced from the cluster primary
	// supersedes any commit-confirmed window still pending on THIS node
	// (e.g. a node that armed `commit confirmed`, failed over to standby,
	// then received a sync from the new primary). The pending timer's
	// rollback target is the local pre-confirm tree — now stale; letting
	// it fire would silently revert this node to a pre-sync config and
	// diverge it from the cluster. Treat the sync as the confirmation:
	// cancel the timer and bump confirmGen so an already-fired-but-blocked
	// callback no-ops in PromoteRollback. This runs with the in-memory
	// promotion (Option B: the apply stands even if the disk write below
	// fails), matching SyncApply's degrade-not-fail contract.
	//
	// #5473: cancel the timer here but DO NOT remove confirm.json yet — order
	// its removal AFTER the writeActive below so the crash-recovery record is
	// dropped only once the synced (replacement) config is durable. If the
	// degrade-not-fail write fails and we had removed confirm.json up front, a
	// crash before the retry heals would boot the pre-sync config with no
	// record; the re-armed rollback would then be lost. cancelPending returns
	// true iff a window was actually pending, so confirm.json is touched only
	// when there was one to resolve.
	firstCommitConfirm := s.confirmPrevFirst
	syncSupersededConfirm := s.cancelPendingConfirmTimerLocked()
	if syncSupersededConfirm {
		s.notifyFirstCommitConfirmedLocked(firstCommitConfirm)
		// #16721: an HA sync that supersedes a pending window is a
		// confirmation path; journal it under the cluster-sync label.
		s.journalLog(&JournalEntry{
			Action:     "commit_confirm",
			ConfigHash: nextJournalHash,
			Principal:  "system:cluster-sync",
		})
		slog.Info("HA config-sync apply confirmed a pending commit-confirmed window")
	}
	// #9887: the sync ALSO supersedes the #8566 lost window. No timer was
	// ever armed in that state, so the cancel above reports nothing — but the
	// synced config replaces the unconfirmed one standing with no rollback.
	// It folds into the SAME #5473 ordering below: the unreadable record is
	// removed only once the synced replacement is durable, and deferred (not
	// dropped) while it is not.
	syncSupersededLostWindow := s.confirmRecoveryReadFailed

	// #1799 Option B (degrade-not-fail): the in-memory apply above
	// MUST stand even if the disk write fails — failing the
	// secondary's apply on local disk trouble would silently diverge
	// the cluster (sync is one-way fire-and-forget; the primary is
	// already running the new config and is never notified). The
	// failure becomes visible (degraded flag → /health 503 +
	// Prometheus gauge + journal ERROR) and self-healing (singleton
	// background retry with backoff).
	//
	// #1922 step-0: a successful config sync from the primary counts as a
	// commit for the never-vs-empty disambiguation — a synced secondary has
	// an authoritative config and must never read as never-committed. Set
	// the markers BEFORE the persist so a failed-then-healed write (the
	// retry loop) also stamps committed=1.
	s.everCommitted = true
	s.persistMarkerCommitted = true
	s.activeAbsent = false
	syncPersisted := true
	syncActiveVisible := false
	if err := s.writeActive(s.active); err != nil {
		syncPersisted = false
		// #15190: a post-rename failure means the new tree IS visible on
		// disk (a restart loads it); only pre-rename failures leave the
		// old active.json in place.
		syncActiveVisible = isPostRenameDurabilityFailure(err)
		s.noteActivePersistFailureLocked("config_sync", err)
		// #5473: the synced config that supersedes the pending confirm window
		// is NOT durable. Keep confirm.json and defer its removal until the
		// retry lands the synced config durably — a crash before then boots
		// into a state where the persisted rollback still fires.
		if syncSupersededConfirm || syncSupersededLostWindow {
			s.confirmResolvePendingPersist = true
		}
	} else {
		s.reconcilePersistedUnsharedLocked() // #15142: replacement durable; reduce pending discard to bare alarm form
		s.persistDegraded = false
		// The synced config is durable. Drop the confirm.json this sync
		// superseded now that the replacement is on disk.
		if syncSupersededConfirm || syncSupersededLostWindow {
			// #5835: a failed removal retains retry debt + degraded health
			// rather than being swallowed.
			s.resolveConfirmRemovalLocked("config_sync_remove")
			// #9887/SPARK-F2: the direct resolve above already drained the
			// same single file — on failure its retained debt owns
			// convergence — so consume any stale defer without a second
			// attempt (and second confirm_remove_error journal) for it.
			s.confirmResolvePendingPersist = false
			// The synced replacement is durable; clear the older FIRST intent as defense in depth.
			s.firstCommitRecoveryIntent = nil
		} else {
			// Finalize any removal deferred by an EARLIER failed resolution
			// write (e.g. a prior rollback whose persist failed): the synced
			// config is durable, so that stale window is definitively
			// superseded too. No-op unless such a removal was pending.
			s.clearConfirmResolutionPendingLocked()
		}
		// #14993: the synced config is durable and supersedes any
		// FIRST-rollback teardown debt in-process (a sync that superseded
		// a live window already discarded it via the confirm hook; this
		// covers debt owed with no window pending). When the sync
		// superseded a window, the drain above already noted fresh debt
		// if the rollback write had been deferred — re-noting it from
		// the retained confirm.json, so the discard below must not
		// erase that fresh debt: skip it in that case.
		if !s.confirmResolvePendingPersist {
			s.discardSupersededFirstCommitTeardownLocked(nextGuardedHash)
		}
	}

	if syncAdvancedGeneration {
		s.journalLog(&JournalEntry{
			Timestamp:  syncTime,
			Action:     "config_sync",
			ConfigHash: nextJournalHash,
			Principal:  "system:cluster-sync",
		})
	}

	// #15190: on a pre-rename writeActive failure the synced tree never
	// landed, so writing the shifted slots now would bind
	// rollback-meta.json (via rollbackActiveBindingForWrite, which reads
	// s.active) to the unwritten tree while active.json still holds the
	// old tree — a pre-heal restart then refuses every slot. Defer the
	// shifted save until the persist retry lands the synced config; the
	// on-disk slots/sidecar still describe the old active, so a pre-heal
	// restart yields its readable ladder. A post-rename failure already
	// made the new tree visible, so the shifted save binds correctly.
	if syncPersisted || syncActiveVisible {
		s.saveRollbackFiles()
		// #16492: the synced generation is durable (or visible post-
		// rename) and its sidecar now binds it, so a deferred api-auth
		// migration's staging record is superseded. On a pre-rename
		// failure the shifted save is deferred and so is this retirement;
		// the persist-retry heal retires it once the sync lands.
		s.retireSupersededAPIAuthMigrationStaging()
	} else if syncShiftedHistory {
		s.rollbackPersistDelayed = true
	}
	return compiled, nil
}

// configTextDigest returns a stable hex digest of a rendered config's text,
// whitespace-normalized so it matches the ShowActive()/incoming-text comparison
// handleConfigSync already performs (both sides are the canonical hierarchical
// render a primary pushes via ShowActive).
func configTextDigest(text string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
	return hex.EncodeToString(sum[:])
}

// MarkActiveApplied records that the CURRENT active config has completed a full
// apply to the dataplane/kernel (#4957). The daemon calls it after a successful
// applyConfigLocked for the active config — the boot apply, a committed config,
// and a peer config-sync. It stamps the digest of the active text so a later
// ActiveApplied() can tell whether the tree that is active NOW is the one that
// converged. A no-op is safe if active is nil (nothing to have applied).
func (s *Store) MarkActiveApplied() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		s.appliedDigest = ""
		return
	}
	s.appliedDigest = configTextDigest(s.active.Format())
}

// ActiveApplied reports whether the CURRENT active config is the one that most
// recently completed a full apply (#4957). It is FALSE in the window after active
// has been promoted (SyncApply/Commit/Load) but before the subsequent apply
// succeeds — including the #4957 case where a peer-synced config was promoted to
// active but its apply FAILED and was never rolled back (degrade-not-fail). A nil
// active, or a never-applied store, reads as not-applied.
func (s *Store) ActiveApplied() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil || s.appliedDigest == "" {
		return false
	}
	return s.appliedDigest == configTextDigest(s.active.Format())
}

// ActiveDigest returns the convergence digest of the CURRENT active config
// text — exactly the value ActiveApplied() compares appliedDigest against
// (configTextDigest(s.active.Format()), the ShowActive render). It lets a
// caller CAPTURE the digest of the config it is about to apply, under its own
// apply serialization, and stamp that captured value later via
// MarkAppliedDigest — instead of re-reading s.active at stamp time. A concurrent
// promoter (a local commit / commit-confirmed rollback) that mutated s.active
// between the apply and a post-serialization stamp would otherwise make
// MarkActiveApplied key the marker to a different, never-applied tree (the #6296
// TOCTOU). Empty when active is nil (nothing to have applied).
func (s *Store) ActiveDigest() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active == nil {
		return ""
	}
	return configTextDigest(s.active.Format())
}

// MarkAppliedDigest records that the config whose convergence digest is
// `digest` has completed a full apply to the dataplane/kernel (#6296). Unlike
// MarkActiveApplied — which re-reads s.active at call time — it stamps a digest
// the caller captured earlier (via ActiveDigest) for the exact tree it applied.
// So a stamp taken after the apply serialization is released, or one racing a
// concurrent promoter that mutated s.active in that window, cannot key the
// marker to a different, never-applied tree. The cluster config-sync path
// (daemon.syncAndApply) captures the digest right after SyncApply promotes the
// peer config — while still holding the apply semaphore — and replays it here on
// full success. An empty digest is a no-op (nothing was captured / applied); it
// deliberately does NOT clear a prior digest.
func (s *Store) MarkAppliedDigest(digest string) {
	if digest == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appliedDigest = digest
}

// InvalidateAppliedDigest clears the applied marker because an apply FAILED
// (#9175). It is the missing counterpart to the two stamps above: they were the
// only writers, so the digest recorded a success and nothing ever unrecorded it.
//
// Why "keyed on the config text" was not enough. A promotion moves the active
// text away from a stale digest, so in a FORWARD sequence the marker can only be
// over-conservative — which is what the field comment claimed and what #4957
// relied on. Re-promotion breaks that: if A applied, B was promoted and failed,
// and A is promoted again and ALSO fails, the digest from A's original success
// still matches the active text and `ActiveApplied()` reports converged for a
// dataplane that never took the config.
//
// The invalidation is deliberately UNCONDITIONAL rather than conditioned on the
// failing config being the stamped one. Deciding "which text failed" needs a
// digest the failing path does not always hold (a context abort bails before any
// capture), and being wrong in THAT direction is exactly the falsely-converged
// state this exists to prevent. Being wrong in the other direction costs one
// idempotent re-apply — the same cost the #4957 shortcut avoids, and the correct
// side to be wrong on.
//
// Called from `applyConfigLocked`'s error path, the single choke point every
// apply in the daemon goes through. Putting it there rather than at each
// caller's failure branch is what keeps a future apply site from silently
// inheriting the defect.
func (s *Store) InvalidateAppliedDigest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appliedDigest = ""
}
