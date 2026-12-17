// Package eventengine implements Junos-style event-options policy execution.
// It watches RPM probe events and applies configuration changes when policies match.
//
// Robustness contract (#2139/#2140/#2141/#2157):
//
//   - #2139 transactional batch: a change-configuration action either commits
//     in full or applies nothing. ThenCommands are pre-classified into a typed
//     plan BEFORE the candidate is touched, applied to the candidate,
//     validated with CommitCheck, then committed; ANY failure discards the
//     candidate (ExitConfigure) — never a half-applied config.
//   - #2140 cooldown survives reload: per-policy runtime state (sliding
//     windows + last-trigger) is reconciled (not recreated) on every Apply,
//     carried forward when (policy name, semantic revision) is unchanged.
//     The cooldown is armed on a SUCCESSFUL commit, not at evaluate time, so a
//     dropped/queued action does not consume the cooldown.
//   - #2141 fail-closed matcher: a malformed/unknown attributes-match line is
//     rejected at commit (config.ValidateEventAttributesMatchStrict); on the
//     legacy lenient-load path the runtime matcher fails CLOSED (the policy
//     does not fire) rather than dropping the constraint and over-firing.
//   - #3751 fail-closed temporal gate: a `within <seconds> { trigger
//     (on|until) <count>; }` numeric typo is rejected at commit
//     (config.validateEventOptionsWithinAST); on the legacy lenient-load path
//     a within clause with no usable positive threshold (a leftover 0 from an
//     older binary that silently coerced the typo) fails CLOSED in
//     withinMatches (the policy does not fire) rather than treating the 0 as
//     an unconditional match and always-firing the remediation.
//   - #2157 fail-safe queue: actions run on a single serialized worker
//     goroutine (removing the cross-probe EnterConfigure race) with bounded
//     backoff retry on a held config lock (configstore.ErrConfigLocked) and
//     drop/retry/commit counters, instead of silently dropping on lock-held.
//   - #10874 HA publication gate: an RG0 secondary keeps accepted event-options
//     remediation actions pending until promotion reopens publication. A
//     read-only rejection is deferred, not consumed; this is necessary because
//     RPM emits failure events on status edges, not on every failed cycle.
//   - #3750 revalidate-before-commit: a pre-classified action carries the
//     policy's semantic revision AS OF EVALUATE TIME. Immediately before it
//     commits — under e.mu and while holding the config lock (EnterConfigure),
//     so no operator commit can interleave — the worker revalidates it against
//     live engine state and DROPS it (counted dropped_stale) if the policy was
//     removed, was redefined (semRev mismatch), or is now inside its cooldown.
//     This folds three fail-opens into one gate: a removed policy's stale batch,
//     a same-name redefine's OLD command set, and a queued duplicate that raced
//     the arm-on-commit cooldown all stop firing instead of mutating config no
//     active policy authorizes.
//   - #5311 revision-aware cooldown arm: the arm-on-commit stamp is CONDITIONAL
//     on the live runtime still being the same generation (semantic revision)
//     that authorized the action. A remediation whose own commit redefines the
//     triggering policy (R1 -> R2) reconciles a FRESH re-armed runtime through
//     the commit callback's Apply; armCooldown must not stamp that successor R2
//     with R1's completion time (a name-based ABA that would suppress the
//     re-armed R2 for the whole cooldown, contradicting the "a redefined policy
//     re-arms" contract). The identity check and stamp run together under e.mu
//     so a concurrent Apply cannot swap the runtime between them.
package eventengine

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/rpm"
)

// CommitFn atomically promotes the candidate to active and applies
// it to the dataplane. The daemon's commitAndApply implementation
// holds the apply semaphore across both steps so the engine's
// commit can't interleave with another caller's commit/apply pair.
//
// Its return is TRI-STATE (#5063), and the returned *config.Config — not
// the error — is the authority on whether the generation was promoted:
//
//   - (compiled != nil, nil): committed, active, dataplane armed. Success.
//   - (compiled != nil, err): committed, active, dataplane armed, but a
//     BEST-EFFORT subsystem (networkd write / Kea restart / host-inbound nft;
//     daemon_apply.go applyAndSyncCommitted) is in DEBT. The generation is
//     live — this is NOT a rejection. The engine records it as committed
//     (arms cooldown) and additionally counts the debt (#5063).
//   - (nil, err): the commit did NOT promote (bootstrap gate, compile/commit
//     failure, or a required-protocol-gate that DISARMED the dataplane). This
//     is the only genuine rejection.
type CommitFn func(ctx context.Context, comment string) (*config.Config, error)

// AuthorizedCommitFn is the authority-bearing counterpart of CommitFn (#19262).
// Production daemon wiring uses NewWithAuthority so applyOnce hands its
// holder-bound, epoch-bound, candidate-generation-pinned CommitAuthority
// directly into commitAndApply — closing both empty-holder candidate
// interference and lock-turnover substitution.
type AuthorizedCommitFn func(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error)

// Maximum promoted event-options commits in a rolling window, shared
// across all policies (#10871). A budget-denied action is deferred until
// the oldest slot expires instead of being dropped (#15021).
// Non-promoting attempts are separately bounded per policy by
// failureBackoff (#16774).
const (
	globalActionBudget       = 4
	globalActionBudgetWindow = time.Minute
)

// Minimum time between successive triggers of the same policy.
const policyCooldown = 30 * time.Second

// Per-policy failure backoff (#16774): a non-promoting post-CommitCheck
// commit failure (commitFn/standalone commit returning an error without
// promoting, excluding the HA read-only deferral) arms this cooldown for
// that policy. While it is active, evaluate suppresses (and parks, when
// the edge is a genuine crossing) further triggers of the policy and the
// commit-time gate drops queued duplicates as stale — exactly the
// successful-commit cooldown path, with its own anchor so a failure never
// masquerades as a commit. One failing policy therefore attempts at most
// one commit per failureBackoff plus one per global-budget refill, instead
// of one per event edge, while the refunded global slot (#14724) remains
// available to healthy policies immediately. The duration reuses
// policyCooldown so both throttles share one operator-visible cadence.
const failureBackoff = policyCooldown

// Backoff schedule for a held config lock (#2157). The worker retries an
// action whose EnterConfigure fails with ErrConfigLocked — or whose
// CommitCheck fails transiently with ErrCommitCheckBusy (#16070) — until
// the deadline, then drops it (counted). A non-lock, non-busy error is
// permanent (no retry).
const (
	lockRetryInitial  = 200 * time.Millisecond
	lockRetryMax      = 5 * time.Second
	lockRetryDeadline = 60 * time.Second
)

// Stats is the observable counter snapshot surfaced to pkg/api (#2157). All
// fields are cumulative since daemon start except QueueDepth, which is the
// instantaneous number of queued-but-not-yet-applied actions.
type Stats struct {
	Committed           uint64 // actions whose batch committed successfully (INCLUDES committed-with-apply-debt, #5063)
	CommittedWithDebt   uint64 // subset of Committed that promoted+armed but left a best-effort subsystem in debt (#5063)
	Rejected            uint64 // actions rejected (bad plan / CommitCheck / commit not promoted)
	Retried             uint64 // retry attempts after a held config lock
	DroppedQueueFull    uint64 // actions genuinely dropped: the queue was full of OTHER policies (a distinct policy could not fit, or a survivor was lost) — capacity loss, alert-worthy
	Superseded          uint64 // same-policy queued actions REPLACED by a newer trigger (benign dedup; nothing lost — the newer equivalent action runs) (#5853)
	DroppedLockHeld     uint64 // actions dropped after the lock-retry deadline elapsed
	DroppedStale        uint64 // actions dropped at commit: policy removed/redefined or cooldown active (#3750)
	DroppedGlobalBudget uint64 // actions still dropped at commit-time budget reservation after deferral/revalidation (residual; pre-commit denials defer, #15021)
	SkippedNoChange     uint64 // actions whose post-batch candidate equalled active: commit skipped, no history/budget spent, cooldown still armed (#15022)
	// DroppedShutdown counts queued or in-flight-retry actions abandoned by Close
	// (#9916 F-131). Deliberately NOT surfaced to Prometheus: it increments at
	// process exit and would never be scraped. Explicit accounting (test-observable
	// via Stats) plus the shutdown INFO log are the operator signal.
	DroppedShutdown    uint64 // actions abandoned on shutdown (queued at Close + in-flight retries)
	DeferredBudget     uint64 // pre-commit budget denials deferred for replay after the oldest slot expires (#15021)
	CooldownSuppressed uint64 // evaluate-time cooldown suppressions, incl. deferred-edge replays (#15021)
	PendingDeferred    int64  // currently deferred (budget/cooldown) actions awaiting replay
	AttributesInvalid  uint64 // runtime fail-closed: malformed/unknown attributes-match line
	PlantClassInvalid  uint64 // payloads refused for missing/denied planting class (#9984)
	QueueDepth         int64  // currently queued actions
}

// engineCounters holds the atomic counters behind Stats.
type engineCounters struct {
	committed           atomic.Uint64
	committedWithDebt   atomic.Uint64
	rejected            atomic.Uint64
	retried             atomic.Uint64
	droppedQueueFull    atomic.Uint64
	superseded          atomic.Uint64
	droppedLockHeld     atomic.Uint64
	droppedStale        atomic.Uint64
	skippedNoChange     atomic.Uint64
	droppedGlobalBudget atomic.Uint64
	droppedShutdown     atomic.Uint64
	deferredBudget      atomic.Uint64
	cooldownSuppressed  atomic.Uint64
	pendingDeferred     atomic.Int64
	attributesInvalid   atomic.Uint64
	plantClassInvalid   atomic.Uint64
	queueDepth          atomic.Int64
}

// plannedOp is one classified ThenCommand: a candidate set or delete.
type plannedOp struct {
	isDelete bool
	// critical marks mutations under security or firewall; they may pass
	// ordinary queued actions to bound security-remediation latency.
	critical bool
	// raw "set" input (without the leading "set ") for store.SetFromInput.
	setInput string
	// parsed delete path for store.Delete.
	delPath []string
	// per-token bracket grouping for delPath (#14174): whether each token
	// was authored inside a `[ ... ]` list, from ParseSetCommandGrouped.
	// Without it DeleteAsGroupedPlantClass re-splits a bracketed container
	// key group at schema arity, misses the configured node, and the
	// tolerated-missing-delete carve-out swallows the intended delete.
	delGrouped []bool
	raw        string // original command text, for logging
}

// plannedAction is a fully pre-classified remediation enqueued for the worker.
// It carries no engine lock and no live runtime state — only the policy
// identity (name + the semantic revision observed AT EVALUATE TIME) and the
// typed plan. The worker applies the plan without re-reading it, but it DOES
// revalidate the identity against live engine state immediately before commit
// (#3750): a queued action for a policy that was removed, redefined, or is now
// in its cooldown must NOT commit — it is dropped as stale. Before #3750 the
// worker committed the batch unconditionally, so a removed/redefined policy's
// stale command set still mutated config, and a cooldown-window duplicate
type plannedAction struct {
	policyName string
	// semRev is the policy's semantic revision (policySemanticRevision) as of
	// the evaluate that enqueued the action. The worker drops the action if the
	// live revision no longer matches (policy redefined) or is absent (removed).
	semRev      string
	policyOrder int
	// plantClass is the authenticated class that authored this payload. It is
	// checked again immediately before any candidate mutation.
	plantClass string
	// Triggering-event context, captured at evaluate time so the worker can
	// stamp a deterministic audit description on the remediation commit (#3754).
	// A security appliance that mutates its own config autonomously must record
	// in commit/rollback history WHICH policy fired and WHY.
	event     string
	testOwner string
	testName  string
	// verdictSeq is the monotonic probe-verdict sequence assigned to the
	// triggering ping_test_failed or ping_test_completed event at evaluate time
	// (#19381); 0 for non-verdict events or synthetic actions.
	verdictSeq uint64
	// measurementIdentity and measurementGen bind this action to the resolved
	// RPM measurement identity and engine-local monotonic generation of
	// (testOwner, testName) at evaluate time (#19756); empty/0 when unbound.
	measurementIdentity string
	measurementGen      uint64
	ops                 []plannedOp
	// checkTriggerUntilCeiling marks a cooldown replay that must recheck its
	// trigger-until ceiling under staleReason immediately before commit (#17696).
	checkTriggerUntilCeiling bool
	// budgetReplay marks an action released from e.pending.budget whose
	// in-flight slot claim is tracked in e.pending.budgetInFlight (#19382).
	// Every terminal exit (runAction return, supersede/evict drop, enqueue
	// failure, or Close drain) releases that claim via finishBudgetReplays.
	budgetReplay bool
	// deferredBudgetDelay is the timer duration to wait for this budget replay
	// (0 means compute from the oldest budget slot). Tests shorten it.
	deferredBudgetDelay time.Duration
	// deferredDelay, when >0, shortens the effective deferral wake for this
	// action's replay (test seam for evaluateEvent cooldown parking).
	deferredDelay time.Duration
}

// triggeredPolicy pairs a policy that should fire with the semantic revision its
// runtime carried at evaluate time (#3750). evaluateEvent returns these so
// HandleEvent can stamp each enqueued action with the revision the worker
// revalidates against before committing.
type triggeredPolicy struct {
	pol                 *config.EventPolicy
	semRev              string
	order               int
	verdictSeq          uint64
	measurementIdentity string
	measurementGen      uint64
}

// policyRuntime is the per-policy temporal/cooldown state. It is split from the
// immutable EventPolicy config so it can be carried forward across an Apply
// (reconcile-not-recreate, #2140) keyed by (name, semantic revision).
// deferredEdge is the preserved original event for a cooldown-suppressed edge
// (#15021). Direction is the event name itself: a failed edge never suppresses
// a completed edge and vice versa. triggers is the latch captured BEFORE the
// deferred cooldown commit armed it.
type deferredEdge struct {
	action   plannedAction
	evName   string
	triggers bool
	// matched is the evaluate-time withinMatches verdict recorded when
	// this edge was parked (#16848). Production cooldown parks always
	// set hasMatched; a direct synthetic parkage in tests may omit it.
	matched bool
	// hasMatched distinguishes a recorded verdict (including a recorded
	// false) from a synthetic edge with no recorded verdict, for which the
	// drain keeps the #15945 live-window re-check.
	hasMatched bool
}

// pendingDeferred bundles the deferred sets under one lock (#15021).
// Invariants: at most one budget hold per policy; at most one cooldown hold
// per (policy,eventName); a cooldown hold never has slotReserved=true;
// pendingDeferred gauge == len(budget)+len(cooldown).
type pendingDeferred struct {
	budget   map[string]plannedAction
	cooldown map[string]deferredEdge
	wakeAt   time.Time
	// budgetInFlight counts actions released from budget into e.actions that
	// have not yet finished runAction or been dropped/evicted from e.actions
	// (#19382). Atomic so queue.go can decrement it without taking pendingMu.
	budgetInFlight atomic.Int64
}

type policyRuntime struct {
	// event name -> sliding window of trigger timestamps.
	windows map[string][]time.Time
	// committedTrigger is the cooldown anchor (#2157): zero = never triggered,
	// armed by the worker after a successful commit. pendingTrigger is the
	// optimistic stamp from a deferred edge, adopted on committed replay.
	committedTrigger time.Time
	pendingTrigger   time.Time
	// failedTrigger is the per-policy failure-backoff anchor (#16774):
	// stamped by the worker when a post-CommitCheck commit fails without
	// promoting (excluding the HA read-only deferral, which refunds and
	// defers without backing off). Kept separate from committedTrigger so
	// a failure never masquerades as a commit; cleared on a successful
	// commit so a recovered policy is throttled only by its commit
	// cooldown.
	failedTrigger time.Time
	// event name -> edge latch for a `within { trigger on N }` clause
	// (#3756 M1). Set (true) after the policy fires on a threshold CROSSING;
	// cleared (re-armed) by withinMatches the moment the in-window count
	// EXCLUDING the just-appended event drops back below N (#15020: for
	// N=1 the inclusive count is always >= 1, so an inclusive test could
	// never re-arm). So a SUSTAINED above-threshold level fires the
	// remediation ONCE per crossing instead of re-firing every cooldown
	// (Junos `trigger on` is edge-, not level-triggered).
	onLatched map[string]bool
	// pendingLatch records the uncommitted crossing provenance for each armed
	// onLatched entry under e.mu (#19381). Cleared when a commit promotes
	// (armCooldownForEvent) so a committed #3756 M1 latch stays intact, and
	// consulted in evaluateEventLocked and releaseEdgeLatchLocked so a
	// superseded uncommitted crossing never suppresses a newer live edge and a
	// delayed stale rollback cannot clear a newer crossing's latch.
	pendingLatch map[string]parkedDirection
	// suppressedDirection maps each parked event direction to the probe
	// identity and verdict sequence that parked it under e.mu (#15021, #19381).
	suppressedDirection map[string]parkedDirection
}

// lastTrigger returns the effective throttle anchor: the latest of the
// committed-commit cooldown and the failure backoff (#16774), falling
// back to the optimistic deferred-edge stamp. Evaluate, the deferred
// drain, and the commit-time stale gate all consult this one anchor, so
// a failure suppresses re-fire for failureBackoff exactly as a commit
// suppresses it for policyCooldown.
func (rt *policyRuntime) lastTrigger() time.Time {
	anchor := rt.committedTrigger
	if rt.failedTrigger.After(anchor) {
		anchor = rt.failedTrigger
	}
	if anchor.IsZero() {
		anchor = rt.pendingTrigger
	}
	return anchor
}
func newPolicyRuntime() *policyRuntime {
	return &policyRuntime{
		windows:             make(map[string][]time.Time),
		onLatched:           make(map[string]bool),
		pendingLatch:        make(map[string]parkedDirection),
		suppressedDirection: make(map[string]parkedDirection),
	}
}

// Engine evaluates event-options policies against RPM events.
type Engine struct {
	mu           sync.Mutex
	policies     []*config.EventPolicy
	store        *configstore.Store
	commitFn     CommitFn
	commitAuthFn AuthorizedCommitFn

	// authzCfg and enforcePlantClass are refreshed atomically with Apply. The
	// worker snapshots them under e.mu immediately before candidate mutation so
	// a policy cannot use an authorization decision from enqueue time.
	authzCfg          *config.Config
	enforcePlantClass bool

	// runtime holds per-policy temporal/cooldown state keyed by policy NAME.
	// Reconciled (carried forward) on Apply when the policy semantic revision
	// is unchanged (#2140).
	runtime map[string]*policyRuntime
	// semRev records the policy semantic revision each runtime was built
	// for, so Apply can decide carry-forward vs reset.
	semRev map[string]string

	// Compiled attributes-match regexes, keyed by the raw pattern string.
	regexCache map[string]*regexp.Regexp

	// eventIndex maps an event NAME to the policies that list it.
	eventIndex  map[string][]*config.EventPolicy
	policyOrder map[string]int

	// verdicts tracks per-probe test-level health verdict sequences under e.mu
	// and survives Apply reloads (#19381).
	verdicts probeVerdictTracker

	// probeIdentities maps each currently configured RPM (probe, test) to its
	// resolved measurement identity and monotonic generation under e.mu
	// (#19756). Populated whenever ApplyWithConfig receives a non-nil cfg.
	probeIdentities    map[probeVerdictKey]probeMeasurementEntry
	probeIdentityGen   uint64
	hasProbeIdentities bool

	counters engineCounters

	// Global commit budget (#10871). The fixed-size timestamp ring is protected
	// by budgetMu; at most globalActionBudget timestamps are retained.
	// budgetCursor rotates policy order so a sustained multi-policy storm cannot
	// permanently favor the first policies in the config.
	budgetMu     sync.Mutex
	budgetTimes  [globalActionBudget]time.Time
	budgetStart  int
	budgetCount  int
	budgetCursor int

	// Action queue + single worker (#2157). actions is bounded; the worker is
	// the ONLY goroutine that enters configure mode on the engine's behalf, so
	// the cross-probe EnterConfigure race cannot occur.
	actions   chan plannedAction
	workerWG  sync.WaitGroup
	stopOnce  sync.Once
	stopCh    chan struct{}
	startOnce sync.Once

	// enqueueMu serializes ALL producer-side queue mutation (#5062). HandleEvent
	// releases e.mu (evaluateEvent returns) BEFORE it enqueues, so many RPM-probe
	// goroutines run enqueue concurrently. Every enqueue runs supersede (#5853),
	// which DRAINS the accepted actions into a private slice (opening slots),
	// drops any same-policy entry, and then best-effort re-enqueues the survivors.
	// Without a producer lock a SECOND concurrent producer — via its own supersede
	// — takes those drain-freed slots between the drain and the re-enqueue, so
	// supersede's refill `default` branch DROPS a survivor (an already-accepted
	// action for a DIFFERENT policy), losing it and its FIFO position (miscounted
	// droppedQueueFull). Holding enqueueMu across the WHOLE enqueue (the supersede
	// drain+refill) makes the drain->re-enqueue atomic w.r.t. other producers: the
	// only concurrent actor left is the consumer (actionWorker), which only
	// REMOVES items, so a drain-freed slot can never be re-filled by anyone but
	// supersede itself and a survivor is preserved exactly once, in FIFO order.
	//
	// Lock ordering (no cycle, no deadlock): enqueueMu is a producer-only LEAF
	// lock. It is NEVER held while e.mu is held (enqueue runs after evaluateEvent
	// has released e.mu), and the consumer/worker path (runAction -> staleReason /
	// armCooldown, which take e.mu) NEVER takes enqueueMu — the two locks are
	// never nested in either order. Every channel op performed under enqueueMu is
	// a non-blocking select-with-default, and the consumer never holds enqueueMu,
	// so the queue always drains and no producer can block indefinitely.
	//
	// #7636: the two sides of this invariant now live in DIFFERENT FILES —
	// enqueueMu's users in queue.go, e.mu's in evaluate.go and here. That makes
	// the rule easier to break by accident, because the locks are no longer
	// visible on one screen, so it is restated at the top of both files. If you
	// are adding a call from one to the other, that is the invariant you are
	// about to test.
	enqueueMu sync.Mutex

	// lifeCtx is the engine-lifetime context threaded into the remediation
	// commit (#2868). It is cancelled by Close() at the same time stopCh is
	// closed, so a remediation commit in flight at daemon shutdown (which
	// drives netlink updates, an FRR reload, and Rust dataplane sync — seconds
	// of work) is cancelled cleanly instead of blocking termination past the
	// systemd TimeoutStopSec SIGKILL. lifeCancel is its cancel func.
	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	// Per-policy throttle for the runtime fail-closed warning so a flapping
	// probe with a legacy malformed line cannot flood the log. Keyed by policy
	// name (#4423 M11): a single global throttle let a bad line on ONE policy
	// swallow the FIRST warning about a DIFFERENT policy's distinct bad line, so
	// a real second problem could stay silent for the whole 10s window. Guarded
	// by its own mutex (not e.mu) so it is safe even when attributesMatch is
	// exercised directly by a matcher-only test that does not hold e.mu.
	invalidWarnMu sync.Mutex
	invalidWarnAt map[string]time.Time

	// Injectable clock for tests; nil means time.Now.
	nowFn func() time.Time

	// beforePendingPurgeFn is a test-only seam immediately before Apply takes
	// pendingMu for the #16650 parked-entry purge. It permits deterministic
	// coverage of event insertion in the unlocked publication/purge window.
	beforePendingPurgeFn func()

	// afterDrainFn is a test-only seam (#5062). When non-nil, supersede invokes
	// it exactly at the drain->re-enqueue boundary (after the queue has been
	// drained into the private survivor slice, before the survivors are
	// re-enqueued) so a test can deterministically drive a concurrent producer
	// into the freed slots and assert the fix serializes it. nil in production —
	// supersede is not a hot path (it fires only on a full-queue overflow), so a
	// single nil-check is negligible.
	afterDrainFn      func()
	afterRefillSendFn func()

	// beforeCandidateCheckFn is a test-only seam (#19262). When non-nil,
	// applyOnce invokes it after CommitCheckAs and before
	// CandidateEqualsActiveAs while holding its exclusive system config lock,
	// allowing deterministic tests of concurrent API/gRPC/CLI mutation,
	// rollback attempts, or opposing RPM verdicts mid-batch (#19755).
	beforeCandidateCheckFn func()

	// beforePromoteFn is a test-only seam (#19755). When non-nil, applyOnce
	// invokes it after reserveGlobalCommit and AuthorizeSystemCommitAs and
	// immediately before the final freshness fence prior to promotion.
	beforePromoteFn func()

	// Injectable retry-backoff timer for tests; nil means newRetryTimer
	// (backed by time.NewTimer). Returns the fire channel plus a stop func
	// that releases the underlying timer when the retry is cancelled before
	// the backoff elapses (#2890 — a plain time.After cannot be stopped, so
	// its runtime timer leaks until it fires). A test can substitute this to
	// assert the stop func is invoked on the stopCh branch.
	newTimerFn func(time.Duration) (<-chan time.Time, func() bool)

	// Lock-retry tuning, overridable in tests. Zero means the package
	// defaults (lockRetryInitial/Max/Deadline).
	retryInitial  time.Duration
	retryMax      time.Duration
	retryDeadline time.Duration
	// publishEnabled is the HA publication gate. A standby keeps accepted
	// remediations pending until RG0 promotion opens the gate.
	publishEnabled atomic.Bool
	publishWake    chan struct{}
	// Deferred action parking (#15021, #19382). pendingMu guards pending;
	// pendingWake is buffered(1) and nudged edge-triggered on every mutation.
	// Lock order (matching deferred.go): deferredWorker / drainDeferred take
	// pendingMu -> {e.mu, budgetMu}; budget drain unlocks pendingMu before
	// calling enqueue (enqueueMu); enqueue / supersede (enqueueMu) never
	// acquire pendingMu or e.mu.
	pendingMu        sync.Mutex
	pending          pendingDeferred
	pendingWake      chan struct{}
	deferredWorkerWG sync.WaitGroup
	deferredOnce     sync.Once
	// budgetWakeAtFn overrides the deferred budget wake delay (tests).
	budgetWakeAtFn func(time.Time) time.Time
	// budgetSlotAvailableFn overrides the pre-commit budget gate (tests).
	budgetSlotAvailableFn func() bool
}

func (e *Engine) lockRetryInitial() time.Duration {
	if e.retryInitial > 0 {
		return e.retryInitial
	}
	return lockRetryInitial
}

func (e *Engine) lockRetryMax() time.Duration {
	if e.retryMax > 0 {
		return e.retryMax
	}
	return lockRetryMax
}

func (e *Engine) lockRetryDeadline() time.Duration {
	if e.retryDeadline > 0 {
		return e.retryDeadline
	}
	return lockRetryDeadline
}

// New creates an event engine. commitFn is the daemon's atomic
// commit+apply callback (see #846); when non-nil, the engine routes
// its committed configs through it so they serialize with HTTP/gRPC
// commits. When nil (tests), commits succeed but no apply runs.
//
// The action worker is started lazily on the first HandleEvent so a
// matcher-only test (New(nil, nil) + attributesMatch) never spawns a
// goroutine. Call Close() from the daemon shutdown path to stop it.
func New(store *configstore.Store, commitFn CommitFn) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		store:         store,
		commitFn:      commitFn,
		runtime:       make(map[string]*policyRuntime),
		semRev:        make(map[string]string),
		regexCache:    make(map[string]*regexp.Regexp),
		eventIndex:    make(map[string][]*config.EventPolicy),
		policyOrder:   make(map[string]int),
		invalidWarnAt: make(map[string]time.Time),
		actions:       make(chan plannedAction, actionQueueDepth),
		stopCh:        make(chan struct{}),
		publishWake:   make(chan struct{}, 1),
		pendingWake:   make(chan struct{}, 1),
		pending:       pendingDeferred{budget: make(map[string]plannedAction), cooldown: make(map[string]deferredEdge)},
		lifeCtx:       ctx,
		lifeCancel:    cancel,
	}
	e.publishEnabled.Store(true)
	return e
}

// NewWithAuthority creates an event engine whose daemon commit callback
// receives the holder- and candidate-generation-pinned CommitAuthority minted
// by applyOnce (#19262). Production daemon wiring uses this constructor;
// New(store, commitFn) stays available for legacy callers and unit tests.
func NewWithAuthority(store *configstore.Store, commitFn AuthorizedCommitFn) *Engine {
	e := New(store, nil)
	e.commitAuthFn = commitFn
	return e
}

func (e *Engine) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

// pruneGlobalBudgetLocked expires commit attempts outside the rolling window.
// The caller holds budgetMu.
func (e *Engine) pruneGlobalBudgetLocked(now time.Time) {
	for e.budgetCount > 0 {
		oldest := e.budgetTimes[e.budgetStart]
		if now.Sub(oldest) < globalActionBudgetWindow {
			break
		}
		e.budgetTimes[e.budgetStart] = time.Time{}
		e.budgetStart = (e.budgetStart + 1) % globalActionBudget
		e.budgetCount--
	}
}

func (e *Engine) globalBudgetAvailable() bool {
	if e.budgetSlotAvailableFn != nil {
		return e.budgetSlotAvailableFn()
	}
	return e.globalBudgetAvailableReal()
}

func (e *Engine) globalBudgetAvailableReal() bool {
	e.budgetMu.Lock()
	defer e.budgetMu.Unlock()
	e.pruneGlobalBudgetLocked(e.now())
	return e.budgetCount < globalActionBudget
}

// oldestBudgetExpiry returns when the oldest budget slot expires.
func (e *Engine) oldestBudgetExpiry() (time.Time, bool) {
	e.budgetMu.Lock()
	defer e.budgetMu.Unlock()
	e.pruneGlobalBudgetLocked(e.now())
	if e.budgetCount == 0 {
		return time.Time{}, false
	}
	return e.budgetTimes[e.budgetStart].Add(globalActionBudgetWindow), true
}

// reserveGlobalCommit accounts one commit attempt. The worker is serialized,
// so a reservation is made only when it is ready to enter the commit callback.
// It returns the reserved slot timestamp (zero on denial) so a commit that
// never promotes can refund exactly that slot (#14724); a promoted commit
// (including committed-with-debt) keeps the slot.
func (e *Engine) reserveGlobalCommit(policyOrder int) (time.Time, bool) {
	e.budgetMu.Lock()
	defer e.budgetMu.Unlock()
	now := e.now()
	e.pruneGlobalBudgetLocked(now)
	if e.budgetCount == globalActionBudget {
		return time.Time{}, false
	}
	next := (e.budgetStart + e.budgetCount) % globalActionBudget
	e.budgetTimes[next] = now
	e.budgetCount++
	e.budgetCursor = policyOrder + 1
	return now, true
}

// refundGlobalCommit removes the slot reserved at ts (#14724). Failure to
// promote must not consume the rolling promoted-commit budget: a transient
// commitFn (nil, err) or an ErrClusterReadOnly deferral otherwise burns all
// four slots and dropGlobalBudget then discards healthy policies' actions.
// #16774: the refund is paired with a per-policy failure backoff (armed by
// the caller for non-read-only failures), so the refunded slot stays
// available to healthy policies without letting the failing policy retry
// on every edge. The newest matching slot is removed so interleaved
// successes keep theirs; a slot already pruned (window expired) or
// refunded is a no-op. budgetCursor is not rewound: it is a fairness
// hint, not accounting.
func (e *Engine) refundGlobalCommit(ts time.Time) {
	if ts.IsZero() {
		return
	}
	refunded := false
	e.budgetMu.Lock()
	for i := e.budgetCount - 1; i >= 0; i-- {
		idx := (e.budgetStart + i) % globalActionBudget
		if !e.budgetTimes[idx].Equal(ts) {
			continue
		}
		// Remove idx, preserving chronological order of the rest.
		for j := i; j < e.budgetCount-1; j++ {
			dst := (e.budgetStart + j) % globalActionBudget
			src := (e.budgetStart + j + 1) % globalActionBudget
			e.budgetTimes[dst] = e.budgetTimes[src]
		}
		e.budgetTimes[(e.budgetStart+e.budgetCount-1)%globalActionBudget] = time.Time{}
		e.budgetCount--
		refunded = true
		break
	}
	e.budgetMu.Unlock()
	if refunded {
		// Wake deferredWorker so a parked budget hold claims the refunded
		// slot immediately instead of waiting for the next slot expiry (#19382).
		e.nudgePending()
	}
}

// newRetryTimer returns the backoff fire channel plus a stop func for the
// runAction retry select (#2890). Using an explicit time.NewTimer (rather than
// time.After) lets the retry release the runtime timer immediately when stopCh
// fires before the backoff elapses, instead of leaking an armed timer until it
// fires on shutdown/restart churn. The stop func reports whether it stopped the
// timer before it fired (so a caller may drain a fired-but-unread channel),
// mirroring time.Timer.Stop. Overridable in tests via newTimerFn.
func (e *Engine) newRetryTimer(d time.Duration) (<-chan time.Time, func() bool) {
	if e.newTimerFn != nil {
		return e.newTimerFn(d)
	}
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// Apply loads new event-options policies, RECONCILING per-policy runtime state
// rather than recreating it (#2140): cooldown/window memory is carried forward
// for any policy whose (name, semantic revision) is unchanged, and dropped for
// removed or semantically-changed policies. This is the proven pkg/ipmon
// pattern. It also fixes the self-wipe: the engine's own remediation commit
// re-enters Apply with the SAME policy set (same revision) → state survives →
// the cooldown holds.
//
// Rebuilds the compiled-regex cache for every attributes-match pattern so the
// event hot path (HandleEvent) never compiles a regex per event; the cache is
// derived purely from config (not runtime state) so rebuilding it is cheap and
// correct.
// Apply is the strict execution API. It has no authorization snapshot, so
// only an explicitly stamped superuser payload can fire; legacy payloads are
// quarantined. Production daemon wiring uses ApplyWithConfig to also resolve
// the active login-class policy at fire time.
func (e *Engine) Apply(policies []*config.EventPolicy) {
	e.apply(policies, nil, true)
}

// ApplyWithConfig loads policies and the active login-class configuration.
// The worker reuses the latest snapshot at fire time, immediately before any
// candidate mutation.
func (e *Engine) ApplyWithConfig(policies []*config.EventPolicy, cfg *config.Config) {
	e.apply(policies, cfg, true)
}

func (e *Engine) apply(policies []*config.EventPolicy, cfg *config.Config, enforcePlantClass bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.authzCfg = cfg
	e.enforcePlantClass = enforcePlantClass
	e.policies = policies

	nextRuntime := make(map[string]*policyRuntime, len(policies))
	nextRev := make(map[string]string, len(policies))
	for _, pol := range policies {
		if pol == nil {
			continue
		}
		rev := policySemanticRevision(pol)
		if prev, ok := e.runtime[pol.Name]; ok && e.semRev[pol.Name] == rev {
			// Same policy, unchanged semantics: carry forward live state.
			nextRuntime[pol.Name] = prev
		} else {
			// New, removed-and-readded, or redefined policy: re-arm.
			nextRuntime[pol.Name] = newPolicyRuntime()
		}
		nextRev[pol.Name] = rev
	}

	// #17848: build the successor generation's derived structures BEFORE
	// publishing anything. Previously apply assigned e.runtime/e.semRev,
	// dropped e.mu for the #16650 pending purge, and only then rebuilt
	// e.eventIndex/e.policyOrder/e.regexCache — an evaluation landing in
	// that window read the predecessor policy out of the old index and
	// stamped it with the successor revision (evaluate.go stamps
	// e.semRev[pol.Name]), reopening the old-policy/new-revision pairing
	// #16645 closed. Building first and assigning every generation field
	// together under the one e.mu hold makes the pairing unobservable.
	nextRegexCache := make(map[string]*regexp.Regexp)
	for _, pol := range policies {
		if pol == nil {
			continue
		}
		for _, attr := range pol.AttributesMatch {
			pattern, ok := config.EventAttributesMatchPattern(attr)
			if !ok {
				continue
			}
			if _, cached := nextRegexCache[pattern]; cached {
				continue
			}
			// Patterns are validated at commit; a compile failure here
			// should not happen. Log and skip so a single bad pattern
			// can never wedge the engine.
			re, err := regexp.Compile(pattern)
			if err != nil {
				slog.Warn("event-options: skipping uncompilable attributes-match pattern",
					"policy", pol.Name, "pattern", pattern, "err", err)
				continue
			}
			nextRegexCache[pattern] = re
		}
	}

	// Rebuild the event-name -> policies index (#4423 M6) so evaluateEvent
	// touches only the policies that list the fired event. Dedup per policy so a
	// policy that (legacy config) lists the same event name twice is still
	// evaluated once — matching the old eventMatches "return on first match".
	nextEventIndex := make(map[string][]*config.EventPolicy)
	nextPolicyOrder := make(map[string]int, len(policies))
	for order, pol := range policies {
		if pol == nil {
			continue
		}
		nextPolicyOrder[pol.Name] = order
		seen := make(map[string]struct{}, len(pol.Events))
		for _, ev := range pol.Events {
			if _, dup := seen[ev]; dup {
				continue
			}
			seen[ev] = struct{}{}
			nextEventIndex[ev] = append(nextEventIndex[ev], pol)
		}
	}

	// Publish the whole generation atomically (still under the one e.mu
	// hold): policies, runtime, revisions, index, order, and regex cache
	// are never observed mixed across generations.
	e.runtime = nextRuntime
	e.semRev = nextRev
	e.eventIndex = nextEventIndex
	e.policyOrder = nextPolicyOrder
	e.regexCache = nextRegexCache

	var nextProbeIdentities map[probeVerdictKey]probeMeasurementEntry
	if cfg != nil {
		nextProbeIdentities = buildProbeMeasurementIdentities(cfg, e.probeIdentities, &e.probeIdentityGen)
		e.probeIdentities = nextProbeIdentities
		e.hasProbeIdentities = true
		for _, rt := range nextRuntime {
			if rt == nil {
				continue
			}
			for evName, pd := range rt.suppressedDirection {
				if isMeasurementStaleMap(nextProbeIdentities, pd.owner, pd.test, pd.measurementIdentity, pd.measurementGen) {
					delete(rt.suppressedDirection, evName)
				}
			}
			for evName, pl := range rt.pendingLatch {
				if isMeasurementStaleMap(nextProbeIdentities, pl.owner, pl.test, pl.measurementIdentity, pl.measurementGen) {
					rt.onLatched[evName] = false
					delete(rt.pendingLatch, evName)
				}
			}
		}
	}

	// #16650: reconcile parked deferred edges against the new live set.
	// The pending maps are keyed by policy name (cooldown also by event)
	// with no generation, so predecessor entries can occupy a key across a
	// same-name redefine. Purge every parked entry whose stamped semRev no
	// longer matches the live revision (redefined or removed policies),
	// decrementing the gauge by the number removed. Cooldown insertion also
	// validates its captured revision and replaces a stale same-key entry,
	// closing the unlock-before-purge lost-successor-edge window (#17709).
	// Entries for unchanged policies keep their stamp == live rev and
	// survive, preserving the #15021 replay.
	// Lock order: pendingMu -> e.mu is the deferred worker's order, so
	// taking pendingMu while holding e.mu would invert it and can
	// deadlock against drainDeferred/deferredWorker (which hold
	// pendingMu while taking e.mu). Bound the purge to an unlock/relock
	// window instead, preserving that order. A cooldown park inserted there
	// must compare its stamped revision to the live generation and replace a
	// stale same-key entry; the purge then preserves the successor park while
	// removing any remaining predecessor entries. nextRev is a fresh local
	// map, so reading it after unlocking is race-free.
	func() {
		e.mu.Unlock()
		defer e.mu.Lock()
		if e.beforePendingPurgeFn != nil {
			e.beforePendingPurgeFn()
		}
		e.pendingMu.Lock()
		defer e.pendingMu.Unlock()
		var purged int64
		for key, de := range e.pending.cooldown {
			if rev, ok := nextRev[de.action.policyName]; !ok || rev != de.action.semRev ||
				(nextProbeIdentities != nil && isMeasurementStaleMap(nextProbeIdentities, de.action.testOwner, de.action.testName, de.action.measurementIdentity, de.action.measurementGen)) {
				delete(e.pending.cooldown, key)
				purged++
			}
		}
		for name, a := range e.pending.budget {
			if rev, ok := nextRev[name]; !ok || rev != a.semRev ||
				(nextProbeIdentities != nil && isMeasurementStaleMap(nextProbeIdentities, a.testOwner, a.testName, a.measurementIdentity, a.measurementGen)) {
				delete(e.pending.budget, name)
				purged++
			}
		}
		if purged > 0 {
			e.counters.pendingDeferred.Add(-purged)
		}
	}()

	// #4423 (review follow-up): drop the per-policy invalid-warning throttle
	// entries for policies no longer present, so the map stays bounded to the
	// live policy set instead of accumulating a stamp per name ever seen. The
	// map is config-name-bounded either way; this keeps it tidy across churn.
	// Lock order matches the evaluate path (e.mu already held, then
	// invalidWarnMu — a leaf lock never held while acquiring e.mu).
	e.invalidWarnMu.Lock()
	for name := range e.invalidWarnAt {
		if _, ok := nextRev[name]; !ok {
			delete(e.invalidWarnAt, name)
		}
	}
	e.invalidWarnMu.Unlock()

}

// policySemanticRevision is a cheap deterministic hash of the match/action
// fields that define a policy's behavior (#2140). If it is unchanged across an
// Apply, the policy is "the same policy" and its cooldown/window memory is
// preserved; if any of these change, the policy is treated as redefined and
// re-arms. Fields included: Events, AttributesMatch (sorted — order does not
// change semantics), WithinClauses, ThenCommands. The policy NAME is the map
// key and is therefore not hashed.
func policySemanticRevision(pol *config.EventPolicy) string {
	h := sha256.New()
	writeField := func(s string) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	writeField("events")
	// Sort the event names before hashing (#4423 L4): the event list is a SET —
	// `events [ a b ]` and `events [ b a ]` are the same policy — so a bare
	// reorder must NOT change the semantic revision and re-arm (wiping the live
	// cooldown/window state carried forward across an Apply). This mirrors the
	// AttributesMatch treatment below; ThenCommands stay ordered because command
	// order IS semantic.
	events := append([]string(nil), pol.Events...)
	sort.Strings(events)
	for _, ev := range events {
		writeField(ev)
	}
	writeField("attrs")
	attrs := append([]string(nil), pol.AttributesMatch...)
	sort.Strings(attrs)
	for _, a := range attrs {
		writeField(a)
	}
	writeField("within")
	for _, wc := range pol.WithinClauses {
		if wc == nil {
			writeField("nil")
			continue
		}
		writeField(strconv.Itoa(wc.Seconds) + "/" +
			strconv.Itoa(wc.TriggerOn) + "/" +
			strconv.Itoa(wc.TriggerUntil))
	}
	writeField("then")
	for _, cmd := range pol.ThenCommands {
		writeField(cmd)
	}
	writeField("plant-class")
	writeField(pol.PlantClass)
	sum := h.Sum(nil)
	return string(sum)
}

// HandleEvent is the callback for RPM events. It evaluates policies under lock,
// pre-classifies the ThenCommands of every triggered policy into a typed plan
// (rejecting a malformed plan BEFORE it can occupy a queue slot), and enqueues
// the validated actions onto the single worker (#2139/#2157). The actual
// configure/commit happens off this caller goroutine on the worker, so many
// probe goroutines may call HandleEvent concurrently without racing on the
// config lock. Concurrent enqueues are serialized by enqueueMu so a full-queue
// supersede cannot lose an already-accepted action to a racing producer (#5062).
// Within each event, policy order rotates after every budgeted commit to avoid
// permanently favoring the same policies in a sustained cross-policy flap.
func (e *Engine) HandleEvent(ev rpm.Event) {
	e.startOnce.Do(e.startWorker)
	e.startDeferredWorker()
	triggered := e.evaluateEvent(ev)
	if len(triggered) == 0 {
		return
	}

	e.budgetMu.Lock()
	cursor := e.budgetCursor
	e.budgetMu.Unlock()
	start := 0
	for i, tp := range triggered {
		if tp.order >= cursor {
			start = i
			break
		}
	}
	for offset := range triggered {
		tp := triggered[(start+offset)%len(triggered)]
		ops, ok := e.classifyPlan(tp.pol)
		if !ok {
			// Malformed/unknown command: reject the whole batch before it can
			// take a queue slot or a lock (#2139 pre-classify). #14724: the
			// crossing produced no remediation, so release its edge latch.
			e.counters.rejected.Add(1)
			e.releaseEdgeLatchWithMeas(tp.pol.Name, ev.Name, tp.semRev, tp.verdictSeq, tp.measurementGen)
			continue
		}
		if len(ops) == 0 {
			// Nothing to do, and nothing fired: release the latch (#14724).
			e.releaseEdgeLatchWithMeas(tp.pol.Name, ev.Name, tp.semRev, tp.verdictSeq, tp.measurementGen)
			continue
		}
		// Stamp the action with the policy's semantic revision as of this
		// evaluate (#3750) so the worker can revalidate it against live engine
		// state before committing, plus the triggering-event context (#3754)
		// for the remediation commit's audit description.
		if !e.enqueue(plannedAction{
			policyName:          tp.pol.Name,
			semRev:              tp.semRev,
			policyOrder:         tp.order,
			plantClass:          tp.pol.PlantClass,
			event:               ev.Name,
			testOwner:           ev.TestOwner,
			testName:            ev.TestName,
			verdictSeq:          tp.verdictSeq,
			measurementIdentity: tp.measurementIdentity,
			measurementGen:      tp.measurementGen,
			ops:                 ops,
		}) {
			// fire. evaluateEvent already armed the edge latch for it; leaving
			// it armed makes withinMatches suppress every later at/above-
			// threshold event until some clause drops below its threshold —
			// which, for the sustained fault the remediation exists to fix,
			// never happens. Roll it back so the next event retries.
			e.releaseEdgeLatchWithMeas(tp.pol.Name, ev.Name, tp.semRev, tp.verdictSeq, tp.measurementGen)
		}
	}
}

// startWorker launches the single action worker. Idempotent via startOnce.
func (e *Engine) startWorker() {
	e.workerWG.Add(1)
	go e.actionWorker()
}

// BeginShutdown non-blockingly closes stopCh and cancels the engine's lifetime
// context so no new remediation actions start and any in-flight commitFn aborts
// immediately (#19108). Safe to call ahead of Close; Close still joins workers
// and accounts abandoned actions.
func (e *Engine) BeginShutdown() {
	if e == nil {
		return
	}
	e.stopOnce.Do(func() {
		close(e.stopCh)
		// Cancel the lifetime context so a remediation commit in flight
		// (commitFn) aborts cleanly on shutdown (#2868).
		if e.lifeCancel != nil {
			e.lifeCancel()
		}
	})
}

// Close stops the action worker and explicitly abandons any queued or in-flight
// actions (#9916 F-131). Safe to call even if the worker was never started, and
// safe to call twice (the second drain finds an empty queue). Called from the
// daemon shutdown path.
//
// Shutdown does NOT run the queued remediations: up to 64 serial commits (each
// with a 60s lock-retry deadline plus FRR reload and Rust sync) would risk the
// systemd TimeoutStopSec, and the lifetime context is already cancelled so the
// commits would abort anyway. Instead every abandoned action is counted in
// DroppedShutdown, the queue gauge is reset to zero, and a single INFO log names
// the count — the drain the old docstring claimed, made honest.
func (e *Engine) Close() {
	e.BeginShutdown()
	e.workerWG.Wait()
	e.deferredWorkerWG.Wait()
	// Count parked deferred actions as shutdown-abandoned (#15021).
	e.pendingMu.Lock()
	if n := len(e.pending.budget) + len(e.pending.cooldown); n > 0 {
		e.counters.droppedShutdown.Add(uint64(n))
		e.counters.pendingDeferred.Store(0)
		e.pending.budget = make(map[string]plannedAction)
		e.pending.cooldown = make(map[string]deferredEdge)
	}
	e.pendingMu.Unlock()
	// Single drainer: the worker already exited (it returns on stopCh without
	// draining), so Close owns the remaining buffered actions. Held under
	// enqueueMu so no placer can land post-drain: any enqueue that passed the
	// stopCh fast-exit check completes before this critical section, and any
	// after blocks then sees the closed stopCh and refuses. enqueueMu is a
	// producer-only leaf (never with e.mu), the drain is non-blocking, and the
	// worker is gone — no deadlock, no shutdown delay.
	e.enqueueMu.Lock()
	var abandoned uint64
drain:
	for {
		select {
		case a := <-e.actions:
			e.counters.queueDepth.Add(-1)
			if a.budgetReplay {
				e.pending.budgetInFlight.Add(-1)
			}
			abandoned++
		default:
			break drain
		}
	}
	e.enqueueMu.Unlock()
	if abandoned > 0 {
		e.counters.droppedShutdown.Add(abandoned)
		slog.Info("event-options: remediations abandoned on shutdown",
			"count", abandoned)
	}
}

// PolicyCount returns the number of event-options policies the engine
// currently has loaded. It is the observable seam for the daemon reconcile
// tests (#3752): after the first policy is enabled on a running daemon the
// engine must hold it, so a day-2 enable actually takes effect.
func (e *Engine) PolicyCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.policies)
}

// Stats returns a snapshot of the observable counters (#2157), surfaced to
// pkg/api for the xpf_event_actions_* metric family.
func (e *Engine) Stats() Stats {
	return Stats{
		Committed:           e.counters.committed.Load(),
		CommittedWithDebt:   e.counters.committedWithDebt.Load(),
		Rejected:            e.counters.rejected.Load(),
		Retried:             e.counters.retried.Load(),
		DroppedQueueFull:    e.counters.droppedQueueFull.Load(),
		Superseded:          e.counters.superseded.Load(),
		DroppedLockHeld:     e.counters.droppedLockHeld.Load(),
		DroppedStale:        e.counters.droppedStale.Load(),
		DroppedGlobalBudget: e.counters.droppedGlobalBudget.Load(),
		SkippedNoChange:     e.counters.skippedNoChange.Load(),
		DroppedShutdown:     e.counters.droppedShutdown.Load(),
		DeferredBudget:      e.counters.deferredBudget.Load(),
		CooldownSuppressed:  e.counters.cooldownSuppressed.Load(),
		PendingDeferred:     e.counters.pendingDeferred.Load(),
		AttributesInvalid:   e.counters.attributesInvalid.Load(),
		PlantClassInvalid:   e.counters.plantClassInvalid.Load(),
		QueueDepth:          e.queueDepth(),
	}
}

// actionWorker is the single goroutine that applies remediation actions.
func (e *Engine) actionWorker() {
	defer e.workerWG.Done()
	for {
		select {
		case <-e.stopCh:
			return
		case a := <-e.actions:
			e.counters.queueDepth.Add(-1)
			e.runAction(a)
		}
	}
}

// policyByNameCompareHook is an optional test-only seam that counts name
// comparisons performed by policyByNameLocked (#20925).
var policyByNameCompareHook func()

// policyByNameLocked returns the live policy with the given name, or nil.
// Caller holds e.mu. Uses e.policyOrder for O(1) resolution (#20925).
func (e *Engine) policyByNameLocked(name string) *config.EventPolicy {
	idx, ok := e.policyOrder[name]
	if !ok || idx < 0 || idx >= len(e.policies) {
		return nil
	}
	pol := e.policies[idx]
	if policyByNameCompareHook != nil {
		policyByNameCompareHook()
	}
	if pol != nil && pol.Name == name {
		return pol
	}
	return nil
}

// runAction applies one pre-classified action transactionally (#2139) with
// bounded lock-held retry (#2157). On a successful commit it arms the policy's
// cooldown (#2140 SMR finding 3 — arm on commit, not at evaluate, so a
// dropped/rejected action never consumes the cooldown).
func (e *Engine) runAction(a plannedAction) {
	if a.budgetReplay {
		defer e.finishBudgetReplays(1)
	}
	deadline := time.Time{}
	budgetChecked := false
	backoff := e.lockRetryInitial()
	maxBackoff := e.lockRetryMax()
	for {
		if !e.waitForPublishEnabled() {
			e.counters.droppedShutdown.Add(1)
			slog.Info("event-options: remediation abandoned on shutdown (HA publication gate)",
				"policy", a.policyName)
			return
		}
		if e.isActionMeasurementStale(a) {
			e.counters.droppedStale.Add(1)
			e.releaseActionEdgeLatch(a)
			slog.Info("event-options: remediation dropped (stale queued action)",
				"policy", a.policyName, "event", a.event,
				"test-owner", a.testOwner, "test-name", a.testName,
				"reason", staleReasonMeasurementChanged)
			return
		}
		if e.isActionVerdictSuperseded(a) {
			// #19381: drop a superseded probe verdict immediately on wake or
			// before budget deferral so a stale action neither consumes a
			// pending.budget slot nor enters configure mode.
			e.counters.droppedStale.Add(1)
			e.releaseActionEdgeLatch(a)
			slog.Info("event-options: remediation dropped (stale queued action)",
				"policy", a.policyName, "event", a.event,
				"test-owner", a.testOwner, "test-name", a.testName,
				"reason", staleReasonSupersededVerdict)
			return
		}
		if !budgetChecked {
			if !e.globalBudgetAvailable() {
				if !e.deferBudget(a) {
					e.dropGlobalBudget(a)
				}
				return
			}
			budgetChecked = true
		}
		if deadline.IsZero() {
			// Read-only HA deferral is unbounded and must not consume the
			// separate deadline for a transient operator-held config lock.
			deadline = e.now().Add(e.lockRetryDeadline())
			backoff = e.lockRetryInitial()
		}
		err := e.applyOnce(e.commitContext(), a)
		if err == nil {
			e.counters.committed.Add(1)
			// Arm the cooldown against the SAME generation that authorized this
			// action (#5311). a.semRev is the policy's semantic revision as of
			// the evaluate that enqueued the action; staleReason already proved
			// it still matched live state at commit time. Passing it lets
			// armCooldown skip the stamp if this action's OWN commit redefined
			// the policy (R1 -> R2), which reconciled a fresh re-armed runtime.
			e.armCooldownForAction(a)
			slog.Info("event-options: configuration committed",
				"policy", a.policyName, "commands", len(a.ops))
			return
		}
		// #5063: committed-with-apply-debt. The generation was promoted, is active,
		// and the dataplane is armed — a best-effort subsystem (networkd / Kea /
		// host-inbound nft) is in debt. This is NOT a rejection: record it as
		// committed and arm the SAME-generation cooldown exactly as the clean-commit
		// path, so the live autonomous change is not miscounted rejected and the
		// same event cannot immediately re-commit during an incident. Also bump the
		// distinct debt counter and log a WARN so the operator sees the subsystem
		// debt. Terminal like the clean commit — no retry.
		var debt *commitDebtError
		if errors.As(err, &debt) {
			e.counters.committed.Add(1)
			e.counters.committedWithDebt.Add(1)
			e.armCooldownForAction(a)
			slog.Warn("event-options: configuration committed with apply debt",
				"policy", a.policyName, "commands", len(a.ops), "err", debt.err)
			return
		}
		if errors.Is(err, errStaleAction) {
			// #3750: the policy was removed/redefined, or a sibling commit armed
			// the cooldown, while this action waited (on a held lock or in the
			// queue). Drop it — do NOT commit a batch no active policy authorizes,
			// and do NOT retry (the staleness is terminal for this action).
			// #14724: release the latch — for removed/redefined the release is
			// a revision-guarded no-op, for cooldown-stale the sibling commit
			// (not this crossing) armed the cooldown, which still throttles
			// re-fire until it expires.
			e.counters.droppedStale.Add(1)
			e.releaseActionEdgeLatch(a)
			slog.Info("event-options: remediation dropped (stale queued action)",
				"policy", a.policyName, "err", err)
			return
		}
		if errors.Is(err, configstore.ErrClusterReadOnly) {
			// A standby may remain read-only longer than the normal config-lock
			// retry deadline. Start a fresh bounded lock-retry window after
			// publication resumes.
			deadline = time.Time{}
			backoff = e.lockRetryInitial()
			budgetChecked = false
			// A read-only secondary is not a permanent remediation failure.
			// Keep this accepted action in flight until RG0 promotion reopens
			// the publication gate; a still-FAILING probe emits no new edge.
			if e.store.ClusterReadOnly() {
				e.SetPublishEnabled(false)
				if e.store.ClusterReadOnly() {
					slog.Info("event-options: remediation deferred on read-only secondary",
						"policy", a.policyName)
					continue
				}
				// Promotion may have raced the gate close. Reopen on the
				// current writable state rather than stranding the action.
				e.SetPublishEnabled(true)
			}
			continue
		}
		if errors.Is(err, errGlobalActionBudget) {
			e.dropGlobalBudget(a)
			return
		}
		if errors.Is(err, configstore.ErrConfigLocked) || errors.Is(err, configstore.ErrCommitCheckBusy) {
			// #16070: a transient CommitCheck-busy refusal (an operator's
			// commit-check holds the single compile slot) is the same class
			// as a held config lock: the batch is valid but cannot be
			// validated right now. Retrying with the same bounded backoff
			// lets a valid remediation commit once the slot frees, instead
			// of discarding it as a permanent CommitCheck reject.
			if e.now().After(deadline) {
				e.counters.droppedLockHeld.Add(1)
				e.releaseActionEdgeLatch(a)
				slog.Warn("event-options: remediation dropped (config lock held past deadline)",
					"policy", a.policyName, "err", err)
				return
			}
			e.counters.retried.Add(1)
			slog.Debug("event-options: config lock held, will retry",
				"policy", a.policyName, "backoff", backoff)
			// Explicit timer (NOT time.After) so the runtime timer is
			// released the instant stopCh fires before the backoff elapses,
			// rather than leaking an armed timer until it fires (#2890). The
			// stop func is only meaningful on the stopCh branch; on the timer
			// branch the timer has already fired and stopping is a no-op.
			timerC, stopTimer := e.newRetryTimer(backoff)
			select {
			case <-e.stopCh:
				stopTimer()
				// #9916 F-131: an in-flight lock retry abandoned on shutdown is
				// an explicit drop, not a silent return.
				e.counters.droppedShutdown.Add(1)
				slog.Info("event-options: remediation abandoned on shutdown (in-flight retry)",
					"policy", a.policyName)
				return
			case <-timerC:
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		// Permanent failure (bad apply / CommitCheck reject): do not retry
		// this action. #14724: release the latch — a transient commitFn
		// (nil, err) is classed permanent here, and wedging the latch would
		// suppress every later sustained-fault event. #16774: a
		// post-CommitCheck commit failure additionally armed the
		// per-policy failure backoff in applyOnce, so later edges are
		// cooldown-suppressed/parked for failureBackoff instead of
		// re-attempting a full commit per edge; pre-reservation failures
		// (bad apply / CommitCheck reject) keep the per-event re-count.
		e.counters.rejected.Add(1)
		e.releaseActionEdgeLatch(a)
		slog.Warn("event-options: remediation rejected",
			"policy", a.policyName, "err", err)
		return
	}
}

// commitContext returns the engine-lifetime context threaded into the
// remediation commit (#2868). An Engine built via New always has lifeCtx set;
// the nil guard covers a zero-value Engine (defensive — no test constructs one)
// so callers never pass a nil context to commitFn.
func (e *Engine) commitContext() context.Context {
	if e.lifeCtx != nil {
		return e.lifeCtx
	}
	return context.Background()
}

// validatePlantClass re-evaluates every set/delete target against the login
// class policy captured by ApplyWithConfig while the configure lock is held.
// It runs before the first candidate mutation, so a denied target cannot leave
// a partial batch.
func (e *Engine) validatePlantClass(a plannedAction) error {
	e.mu.Lock()
	enforce := e.enforcePlantClass
	cfg := e.authzCfg
	e.mu.Unlock()
	if !enforce {
		return nil
	}
	if a.plantClass == "" {
		return errBatch("legacy change-configuration payload has no planting class")
	}
	if a.plantClass == config.EventPlantClassSuperuser {
		return nil
	}
	if cfg == nil {
		return errBatch("planting class %q cannot be resolved without an authorization snapshot", a.plantClass)
	}
	if !config.LoginClassExists(cfg, a.plantClass) {
		return errBatch("planting class %q no longer exists in the authorization snapshot", a.plantClass)
	}
	if !config.ClassHasPermission(cfg, a.plantClass, config.PermConfig) {
		return errBatch("planting class %q no longer has configure permission", a.plantClass)
	}
	for _, op := range a.ops {
		if err := config.AuthorizeConfigMutation(cfg, a.plantClass, nil, op.raw); err != nil {
			return errBatch("planting class %q refused a configuration target: %v", a.plantClass, err)
		}
	}
	return nil
}

// validateStagedCandidatePlantClass adjudicates the full post-staging
// candidate (after group inheritance and interface-range expansion, including
// deny-configuration regexes and the #16080 credential surcharge) against the
// recorded planting class before CommitCheckAs or system promotion (#20000).
func (e *Engine) validateStagedCandidatePlantClass(a plannedAction) error {
	e.mu.Lock()
	enforce := e.enforcePlantClass
	cfg := e.authzCfg
	e.mu.Unlock()
	if !enforce {
		return nil
	}
	if a.plantClass == "" {
		return errBatch("legacy change-configuration payload has no planting class")
	}
	if a.plantClass == config.EventPlantClassSuperuser {
		return nil
	}
	if cfg == nil {
		return errBatch("planting class %q cannot be resolved without an authorization snapshot", a.plantClass)
	}
	candidate := e.store.CandidateTree()
	if candidate == nil {
		return errBatch("planting class %q cannot adjudicate expanded candidate without candidate tree", a.plantClass)
	}
	active := e.store.ActiveTree()
	if err := config.AuthorizeExpandedCandidate(cfg, a.plantClass, candidate, active); err != nil {
		return errBatch("planting class %q refused expanded candidate: %v", a.plantClass, err)
	}
	return nil
}

// applyOnce is the transactional batch (#2139): enter configure (the candidate
// IS the rollback), apply every planned op, validate the WHOLE candidate with
// CommitCheck, then commit. ANY failure discards the candidate (ExitConfigure)
// — never a half-applied config. Returns ErrConfigLocked (and, wrapped by
// errBatch, ErrCommitCheckBusy — #16070) for bounded retry, and
// ErrClusterReadOnly for HA deferral until the publication gate reopens.
func (e *Engine) applyOnce(ctx context.Context, a plannedAction) error {
	// #4423 L7: a matcher-only Engine (New(nil, nil)) has no store. A policy
	// that both matches AND triggers would otherwise nil-panic on EnterConfigure
	// inside the worker goroutine, taking down the daemon on a config an operator
	// could plausibly commit. Fail the batch permanently (counted rejected)
	// instead — a store is required to mutate config.
	if e.store == nil {
		return errBatch("no config store: cannot apply event-options remediation")
	}
	// #19262: acquire an exclusive config lock under a unique, non-empty
	// reserved system holder ("system:event-engine:<32hex>") rather than
	// empty-holder EnterConfigure(). Leaving effectiveHolderLocked()=="" let
	// any named gRPC/REST session pass ensureHolderLocked mid-batch to inject
	// edits (later promoted as system:event-engine) or rollback 0 to suppress
	// remediation.
	holder, err := e.store.EnterConfigureSystem(configstore.EventEnginePrincipal)
	if err != nil {
		// ErrConfigLocked is retried; ErrClusterReadOnly is deferred until the
		// daemon reopens the publication gate on RG0 promotion.
		return err
	}
	// Always release ONLY this batch's reserved holder on return, error,
	// cancellation, or panic: discarding our candidate cleanly while never
	// touching a successor operator's lock if ForceExitConfigure evicted us.
	defer e.store.ExitConfigureSession(holder)
	enterDiscardGen := e.store.RollbackDiscardGen()

	// #3750 revalidate-before-commit: now that we hold the config lock, no
	// operator commit — and therefore no Apply() that could remove or redefine
	// the policy — can interleave until we ExitConfigure. Check the action's
	// identity against live engine state and drop it (do NOT mutate the
	// candidate) if the policy was removed, was redefined since it was enqueued,
	// or is now inside its cooldown (a sibling commit armed it after this action
	// was queued but before it ran). This folds H1/H2/H3 into one gate.
	if reason := e.staleReason(a); reason != "" {
		return staleErr(reason)
	}
	if err := e.validatePlantClass(a); err != nil {
		e.counters.plantClassInvalid.Add(1)
		slog.Warn("event-options: remediation refused by planting-class authorization",
			"policy", a.policyName, "plant-class", a.plantClass, "err", err)
		return err
	}
	for _, op := range a.ops {
		if op.isDelete {
			if err := e.store.DeleteAsGroupedPlantClass(holder, a.plantClass, op.delPath, op.delGrouped); err != nil {
				// A delete of a missing path is a TOLERATED exception (Junos
				// change-configuration semantics; #2139 documented carve-out):
				// it is not a half-applied batch. Any other delete error
				// aborts the batch. #4423 M9: match the typed sentinel
				// config.ErrPathNotFound (which DeletePath now wraps) instead of
				// substring-matching the error text — a future reword of the
				// message no longer silently turns a tolerated missing-delete
				// into a batch-aborting hard reject.
				if errors.Is(err, config.ErrPathNotFound) {
					slog.Debug("event-options: delete skipped (path not found)",
						"policy", a.policyName)
					continue
				}
				return errBatch("delete target failed: %w", err)
			}
			continue
		}
		if err := e.store.SetFromInputAsPlantClass(holder, a.plantClass, op.setInput); err != nil {
			return errBatch("set target failed: %w", err)
		}
	}

	// Capture the post-staging candidate generation so CandidateEqualsActiveAs
	// detects any intervening PromoteRollback or SyncApplyGated reset instead
	// of mistaking a wiped candidate==active for a #15022 no-op (#19262).
	stagedGen := e.store.CandidateGeneration()

	// #20000: adjudicate the expanded post-staging candidate (groups,
	// apply-groups, interface-ranges, deny-configuration, and #16080
	// credential surcharge) against the planting class before CommitCheckAs
	// or system-authority promotion.
	if err := e.validateStagedCandidatePlantClass(a); err != nil {
		e.counters.plantClassInvalid.Add(1)
		slog.Warn("event-options: remediation refused by expanded planting-class authorization (#20000)",
			"policy", a.policyName, "plant-class", a.plantClass, "err", err)
		return err
	}

	// Validate the whole candidate before committing so a bad batch discards
	// cleanly instead of relying on Commit's failure path.
	if _, err := e.store.CommitCheckAs(holder); err != nil {
		return errBatch("commit-check: %w", err)
	}

	if e.beforeCandidateCheckFn != nil {
		e.beforeCandidateCheckFn()
	}

	// #19755: re-check freshness after staging and CommitCheckAs so an opposing
	// RPM verdict that arrived during candidate validation aborts before
	// CandidateEqualsActiveAs (avoiding a bogus no-op cooldown arm) and before
	// reserving global commit budget.
	if reason := e.staleReason(a); reason != "" {
		return staleErr(reason)
	}

	// #15022 (A14-03): a batch that restores values already active (the
	// ordinary restore-on-success shape — a no-within policy on
	// ping_test_completed re-setting what the active config already carries)
	// leaves the candidate identical to active. Committing it would push an
	// identical rollback-history entry, spend the cross-policy budget, and
	// run a full commit+apply on every probe cycle — throttled only by the
	// 30s cooldown, evicting the bounded rollback ladder in ~24 minutes.
	// Skip the commit entirely: no history, no budget, no commitFn. Return
	// nil so runAction counts the action committed and arms the cooldown
	// exactly as for a real commit, throttling the repeat.
	unchanged, err := e.store.CandidateEqualsActiveAs(holder, enterDiscardGen, stagedGen)
	if err != nil {
		if errors.Is(err, configstore.ErrClusterReadOnly) {
			return fmt.Errorf("candidate check: %w", configstore.ErrClusterReadOnly)
		}
		return errBatch("candidate check: %w", err)
	}
	if unchanged {
		e.counters.skippedNoChange.Add(1)
		slog.Info("event-options: remediation skipped (candidate unchanged)",
			"policy", a.policyName)
		return nil
	}

	// Reserve the cross-policy budget only when this action is ready to commit.
	// Queue-time admission would let a held worker accumulate expired budget
	// timestamps and then release an unbounded commit burst. #14724: a commit
	// that never promotes refunds the slot below — only a promoted commit
	// (clean or committed-with-debt) consumes the rolling budget.
	reservedAt, ok := e.reserveGlobalCommit(a.policyOrder)
	if !ok {
		return errGlobalActionBudget
	}

	// #19262: mint a holder-bound, epoch-bound, candidate-generation-pinned
	// CommitAuthority under s.mu before promoting. Any lock turnover (clear
	// system config-lock) or post-check candidate mutation refuses promotion
	// instead of committing foreign edits under system:event-engine.
	authority, authGen, err := e.store.AuthorizeSystemCommitAs(holder, configstore.EventEnginePrincipal)
	if err != nil {
		e.refundGlobalCommit(reservedAt)
		if errors.Is(err, configstore.ErrClusterReadOnly) {
			return fmt.Errorf("authorize commit: %w", configstore.ErrClusterReadOnly)
		}
		if !isTransientBatchInterrupt(err) {
			e.armFailureBackoff(a.policyName, a.semRev)
		}
		return errBatch("authorize commit: %w", err)
	}
	if authGen != stagedGen {
		e.refundGlobalCommit(reservedAt)
		if e.store.RollbackDiscardGen() != enterDiscardGen {
			return errBatch("authorize commit: %w", configstore.ErrCommitConfirmedRolledBack)
		}
		return errBatch("authorize commit: %w", configstore.ErrCommitCandidateChanged)
	}

	if e.beforePromoteFn != nil {
		e.beforePromoteFn()
	}

	// #19755: final freshness fence immediately before promotion without
	// holding e.mu across commit/apply. Refund the reserved global budget slot
	// if an opposing verdict (or policy change) arrived after authorization.
	if reason := e.staleReason(a); reason != "" {
		e.refundGlobalCommit(reservedAt)
		return staleErr(reason)
	}

	// #3754: stamp a deterministic audit description so the autonomous
	// remediation lands in commit/rollback history attributed to the policy and
	// its triggering event, not as an anonymous unattributed commit.
	desc := remediationDescription(a)
	if e.commitAuthFn == nil && e.commitFn == nil {
		// Standalone (tests): just commit; no apply. Still record the
		// description and enforce the pinned authority so the journal/history
		// attribution and lock/generation guarantees match the daemon path.
		if _, err := e.store.CommitWithDescriptionGenAs(authority, desc, authGen); err != nil {
			e.refundGlobalCommit(reservedAt)
			if errors.Is(err, configstore.ErrClusterReadOnly) {
				// Preserve HA deferral on the standalone path too (#14724):
				// wrapped, the read-only error classified the action rejected.
				// #16774: the read-only refund keeps deferral without backoff.
				return fmt.Errorf("commit: %w", configstore.ErrClusterReadOnly)
			}
			if !isTransientBatchInterrupt(err) {
				e.armFailureBackoff(a.policyName, a.semRev)
			}
			return errBatch("commit: %w", err)
		}
		return nil
	}
	var compiled *config.Config
	if e.commitAuthFn != nil {
		compiled, err = e.commitAuthFn(ctx, authority, desc)
	} else {
		compiled, err = e.commitFn(ctx, desc)
	}
	if err != nil {
		// #5063: the returned *config.Config, not the error, decides whether the
		// generation was promoted. A non-nil compiled means the config committed,
		// is active, and the dataplane is armed — a best-effort subsystem is just
		// in debt (see CommitFn). That is committed-with-debt, NOT a rejection:
		// signal it so runAction arms the cooldown and counts it committed instead
		// of re-committing the same event and inflating the rejected counter. Only
		// a nil compiled (commit never promoted / dataplane disarmed) is a genuine
		// permanent rejection.
		if compiled != nil {
			return &commitDebtError{err: err}
		}
		e.refundGlobalCommit(reservedAt)
		if errors.Is(err, configstore.ErrClusterReadOnly) {
			// Preserve the sentinel for runAction's HA deferral (#14724):
			// errBatch would hide it and class the standby action rejected.
			return fmt.Errorf("commit: %w", configstore.ErrClusterReadOnly)
		}
		if !isTransientBatchInterrupt(err) {
			e.armFailureBackoff(a.policyName, a.semRev)
		}
		return errBatch("commit: %w", err)
	}
	return nil
}

// remediationDescription builds the deterministic audit string stamped on an
// autonomous event-options remediation commit (#3754). It names the policy,
// the triggering event/owner/test, the command-batch size, and the deliberate
// node-local/non-peer-synced scope so operators can identify HA divergence in
// commit history.
func remediationDescription(a plannedAction) string {
	return fmt.Sprintf("event-options policy %s: %s/%s/%s (%d commands) [local-only; not peer-synced]",
		a.policyName, a.event, a.testOwner, a.testName, len(a.ops))
}

// errBatch builds a permanent (non-retryable) batch failure error.
func errBatch(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}

// isTransientBatchInterrupt reports whether an authorize/commit failure came
// from an external lock/rollback interruption rather than a persistent policy
// or config failure that merits #16774's 30s per-policy failure backoff
// (#19262).
func isTransientBatchInterrupt(err error) bool {
	return errors.Is(err, configstore.ErrConfigLockedByOther) ||
		errors.Is(err, configstore.ErrConfigHolderTurnover) ||
		errors.Is(err, configstore.ErrCommitConfirmedRolledBack)
}

// commitDebtError is returned by applyOnce when commitFn promoted the generation
// (non-nil *config.Config) but a best-effort subsystem apply failed (#5063): the
// config is committed, active, and the dataplane armed, so it is committed — NOT
// rejected — with the wrapped subsystem error as apply debt. runAction detects it
// via errors.As, counts committed + committedWithDebt, and arms the cooldown.
// Unwrap exposes the underlying subsystem error for logging / errors.Is.
type commitDebtError struct{ err error }

func (e *commitDebtError) Error() string { return "committed with apply debt: " + e.err.Error() }
func (e *commitDebtError) Unwrap() error { return e.err }

// errStaleAction is the sentinel returned by applyOnce when the pre-classified
// action is no longer valid to commit (#3750): its policy was removed or
// redefined, or the policy's cooldown is now active. runAction recognizes it via
// errors.Is, counts it as dropped_stale, and does NOT retry (staleness is
// terminal for that action).
var errStaleAction = errors.New("stale queued remediation")
var errGlobalActionBudget = errors.New("global event action budget exhausted")

// staleErr wraps errStaleAction with a human-readable reason for logging.
func staleErr(reason string) error {
	return fmt.Errorf("%w: %s", errStaleAction, reason)
}

// staleReason revalidates a pre-classified action against live engine state
// under e.mu (#3750) and returns a non-empty reason if it must NOT commit:
//
//   - "policy removed"   : e.semRev has no entry for the policy (H1). The
//     operator committed a config that dropped this event-options policy while
//     the action was queued/retrying; its stale command batch is unauthorized.
//   - "policy redefined" : the live semantic revision differs from the one the
//     action was stamped with at evaluate time (H2). A same-name redefinition
//     changed the policy's meaning; the OLD command set must not commit.
//   - "superseded_verdict": a newer opposing RPM test-level verdict
//     (ping_test_failed vs ping_test_completed) arrived for the same probe
//     before commit (#19381).
//   - "cooldown active"  : a successful commit of the SAME policy is within the
//     30s cooldown window (H3). The enqueue-time cooldown check in evaluateEvent
//     races the arm-on-commit timing, so a duplicate can slip into the queue
//     while the worker is blocked; the cooldown is re-enforced here at commit
//     time so a within-window duplicate is suppressed, not double-committed.
//   - "trigger-until ceiling exceeded": a deferred cooldown crossing was
//     queued below its ceiling, but the live window crossed it while the
//     worker was blocked.
//
// The empty string means the action is safe to commit. Called by applyOnce
// while it holds the config lock, so the check reflects the last committed Apply
// and no operator commit can race it until ExitConfigure.
func (e *Engine) staleReason(a plannedAction) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	rev, ok := e.semRev[a.policyName]
	if !ok {
		return "policy removed"
	}
	if rev != a.semRev {
		return "policy redefined"
	}
	if e.isActionMeasurementStaleLocked(a.testOwner, a.testName, a.measurementIdentity, a.measurementGen) {
		return staleReasonMeasurementChanged
	}
	if e.isVerdictSupersededLocked(a.event, a.testOwner, a.testName, a.verdictSeq) {
		return staleReasonSupersededVerdict
	}
	if rt := e.runtime[a.policyName]; rt != nil && !rt.lastTrigger().IsZero() &&
		e.now().Sub(rt.lastTrigger()) < policyCooldown {
		return "cooldown active"
	}
	if a.checkTriggerUntilCeiling {
		pol := e.policyByNameLocked(a.policyName)
		rt := e.runtime[a.policyName]
		if !e.withinUntilCeilingsMatch(pol, rt, a.event, e.now()) {
			return "trigger-until ceiling exceeded"
		}
	}
	return ""
}

// armCooldown records a successful-commit timestamp for the policy under lock
// (#2140 / #2157). Done on the worker after commit so a dropped/rejected
// action does not consume the cooldown.
//
// Revision-aware ABA guard (#5311): the stamp is CONDITIONAL on the live
// runtime still being the SAME generation that authorized this action. authRev
// is the action's semantic revision (plannedAction.semRev). A remediation whose
// own commit redefined the triggering policy (R1 -> R2) reconciles through the
// commitFn callback -> Apply, which installs a FRESH re-armed runtime for the
// successor because the semantic revision changed. That successor R2 must NOT be
// stamped with R1's completion time: doing so is a name-based ABA that would
// suppress the re-armed R2 for the whole ~30s cooldown, contradicting the
// documented "a redefined policy re-arms" contract (README, reconcile section).
// When authRev no longer matches e.semRev[name] (successor installed, or policy
// removed — no entry), skip the stamp; the successor keeps its zero lastTrigger.
// The identity check and the stamp are performed under e.mu in one critical
// section so a concurrent Apply cannot swap the runtime between them (no TOCTOU).
func (e *Engine) armCooldown(name, authRev string) {
	e.armCooldownForEventWithMeas(name, authRev, "", 0, 0)
}

// armCooldownForAction records a successful commit for a and clears its
// uncommitted pendingLatch entry (#19381, #19756).
func (e *Engine) armCooldownForAction(a plannedAction) {
	e.armCooldownForEventWithMeas(a.policyName, a.semRev, a.event, a.verdictSeq, a.measurementGen)
}

// armCooldownForEvent records a successful-commit timestamp under e.mu (#5311)
// and clears the committed event's uncommitted pendingLatch provenance (#19381)
// so a promoted #3756 M1 edge latch stays intact and cannot be cleared by a
// superseded predecessor action's delayed releaseEdgeLatch call.
func (e *Engine) armCooldownForEvent(name, authRev, eventName string, verdictSeq uint64) {
	e.armCooldownForEventWithMeas(name, authRev, eventName, verdictSeq, 0)
}

func (e *Engine) armCooldownForEventWithMeas(name, authRev, eventName string, verdictSeq, measGen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.semRev[name] != authRev {
		// A successor generation was installed (or the policy was removed) while
		// this action committed. Do not throttle the successor with the
		// predecessor's completion time.
		return
	}
	if rt := e.runtime[name]; rt != nil {
		rt.committedTrigger = e.now()
		rt.failedTrigger = time.Time{}
		if !rt.pendingTrigger.IsZero() && rt.pendingTrigger.Before(rt.committedTrigger) {
			rt.pendingTrigger = time.Time{}
		}
		if eventName != "" {
			if pl, ok := rt.pendingLatch[eventName]; ok &&
				(verdictSeq == 0 || pl.verdictSeq <= verdictSeq) &&
				(measGen == 0 || pl.measurementGen <= measGen) {
				delete(rt.pendingLatch, eventName)
			}
		}
	}
}

// armFailureBackoff stamps the per-policy failure-backoff anchor (#16774)
// after a non-promoting post-CommitCheck commit failure. The same
// revision-aware ABA guard as armCooldown applies: a successor generation
// installed while this action failed keeps its fresh, unthrottled runtime.
// The stamp and check run together under e.mu.
func (e *Engine) armFailureBackoff(name, authRev string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.semRev[name] != authRev {
		return
	}
	if rt := e.runtime[name]; rt != nil {
		rt.failedTrigger = e.now()
	}
}
