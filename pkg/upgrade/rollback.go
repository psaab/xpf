package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/configstore"
)

// errRollbackRefusedBeforeStop marks a fresh (StateInit) RollbackTo abort or
// refusal raised before the unit was stopped and before any ROLLINGBACK
// journal was committed — covering StateInit plan/envelope refusals (#12175),
// fresh pre-STOP #16796 signal aborts, and fresh pre-STOP saveJournal failures
// when no journal landed on disk (#19397). The rolling driver fails those back;
// ROLLINGBACK/parked-forward resume refusals, unreadable-journal errors, and
// anything past this point stay passive for inspection. It must wrap with %w
// (never %v) so errors.Is survives the "upgrade --rollback" prefix.
var errRollbackRefusedBeforeStop = errors.New("refused before STOP")

// rollbackCommittedDeferredError marks a RollbackTo failure that is not a
// rollback failure: the destination is live and health-confirmed, the
// rollback journal is cleared, and only then was a #16796 deferred signal
// honoured. The rolling driver must complete sync and rejoin before
// surfacing this outcome, or the committed rollback leaves the node
// ForceSecondary-drained (#17957).
type rollbackCommittedDeferredError struct {
	err error
}

func (e *rollbackCommittedDeferredError) Error() string { return e.err.Error() }
func (e *rollbackCommittedDeferredError) Unwrap() error { return e.err }

// RollbackOptions controls a single operator rollback. ClusterCoordinated is
// set only by the rolling driver after it has drained this node to its peer;
// LockAlreadyHeld is set by that driver while it holds the host-wide lock.
type RollbackOptions struct {
	ClusterCoordinated bool
	LockAlreadyHeld    bool
	// SkipHealthCheck is test-only plumbing for a caller that supplies its own
	// post-start readiness gate. The production CLI leaves it false; HA uses
	// the normal target-version helper-health gate before rejoining.
	SkipHealthCheck bool
	// SignalGuard is the #16796 interrupt capture for this rollback
	// (may be nil). A pending signal aborts only before StopUnit;
	// at/after STOP it is deferred until StartUnit/health complete.
	SignalGuard *SignalGuard
}

type rollbackPlan struct {
	fromVersion string
	toVersion   string
	snapshotDir string
}

// isParkedForwardRollbackState reports whether s is a post-STOP forward-cut
// state that HA rolling upgrades deliberately park for operator-driven
// rollback (SkipStartHealthRollback: flip failure -> StateStopped;
// StartUnit/HelperHealthy failure -> StateFlipped; #19289).
func isParkedForwardRollbackState(s State) bool {
	return s == StateStopped || s == StateFlipped
}

// rollbackJournalPastStop reports whether a persisted journal already passed
// StopUnit on a prior attempt, so a pending #16796 signal must defer to
// completion instead of aborting with "the daemon was not stopped".
func rollbackJournalPastStop(s State, allowParkedForward bool) bool {
	return s == StateRollingBack || (allowParkedForward && isParkedForwardRollbackState(s))
}

// rollbackSignalAbortBeforeStop formats a #16796 pre-STOP signal abort error.
// Fresh (StateInit) rollbacks wrap errRollbackRefusedBeforeStop so the rolling
// driver releases its ForceSecondary drain hold (#19397); non-StateInit
// journals omit the sentinel so the driver fails closed.
func rollbackSignalAbortBeforeStop(state State, sig os.Signal) error {
	if state == StateInit {
		return fmt.Errorf("upgrade --rollback: %w: aborted by %s before STOP; the daemon was not stopped (#16796)", errRollbackRefusedBeforeStop, sig)
	}
	return fmt.Errorf("upgrade --rollback: aborted by %s before STOP; the daemon was not stopped (#16796)", sig)
}

// RollbackTo performs the operator-facing binary+DB atomic rollback. It is
// deliberately separate from rollback(), which is the forward-cut failure
// recovery path and receives a journal describing the failed cut. This method
// owns the complete pre-STOP policy gate, then composes the same proven
// stop -> restore -> flip -> start sequence.
//
// Journal field semantics remain identical to the existing StateRollingBack
// invariant: TargetVersion is the version being rolled back FROM and
// PreviousVersion is the rollback destination. A crash resume through the
// ordinary Runner.Run therefore continues toward the destination rather than
// undoing the operator rollback.
func (r *Runner) RollbackTo(target string, opts RollbackOptions) error {
	r.resetCommittedCut()
	if herr := r.cfg.checkStartHealthDeadline("upgrade --rollback"); herr != nil {
		return fmt.Errorf("%w: %w", errRollbackRefusedBeforeStop, herr)
	}
	// #16796/#19397: abort only before STOP. A ROLLINGBACK journal — or a
	// parked post-STOP HA forward journal being adopted under
	// ClusterCoordinated (#19289) — means a prior attempt already stopped the
	// unit, so the signal check that can abort runs only for a pre-STOP
	// invocation. An unreadable/corrupt journal (lerr != nil) or a non-adopted
	// post-STOP/unknown journal state falls through to rollbackInvocationPlan
	// so the driver fails closed without claiming "the daemon was not stopped".
	if sig, abort := opts.SignalGuard.MayAbort(true); abort {
		if lj, lerr := r.loadJournal(); lerr == nil && !rollbackJournalPastStop(lj.State, opts.ClusterCoordinated) && lj.State.order() >= 0 && !lj.State.atLeast(StateStopped) {
			return rollbackSignalAbortBeforeStop(lj.State, sig)
		}
	}
	if !opts.ClusterCoordinated {
		membership, err := r.checkClusterMembership()
		if err != nil {
			return fmt.Errorf("upgrade --rollback: refusing standalone rollback with indeterminate cluster membership (%w); resolve the marker/config-DB failure or run `xpfd upgrade --rollback --rolling`; the unit was NOT stopped", err)
		}
		if membership.Clustered {
			return fmt.Errorf("upgrade --rollback: refusing standalone rollback on clustered node (%s); use `xpfd upgrade --rollback --rolling` for a coordinated drain; the unit was NOT stopped", membership.Reason)
		}
	}

	if !opts.LockAlreadyHeld {
		h, err := acquireUpgradeLock("upgrade --rollback", target)
		if err != nil {
			return fmt.Errorf("upgrade --rollback: %w", err)
		}
		defer func() { _ = h.Release() }()
	}
	r.beginStatusGeneration()

	plan, j, err := r.rollbackInvocationPlan(target, opts.ClusterCoordinated)
	if err != nil {
		// Fresh-plan (StateInit) refusals fire before any STOP: mark them
		// so the rolling driver can fail back instead of stranding the
		// drain. Refusals on a ROLLINGBACK journal resume — or while
		// adopting a parked post-STOP HA forward journal (#19289) — keep
		// the hold: the forward driver treats ROLLINGBACK/STOPPED/FLIPPED
		// as stop-attempted (cutover.go classifier), and the twin must
		// match it, not invert it: a prior attempt may have STOPped already.
		if lj, lerr := r.loadJournal(); lerr == nil && lj.State == StateInit {
			return fmt.Errorf("upgrade --rollback: %w: %w", errRollbackRefusedBeforeStop, err)
		}
		return fmt.Errorf("upgrade --rollback: %w", err)
	}
	// #16796/#19397 boundary (fresh rollback, immediately before the journal
	// write that precedes STOP): a pending signal aborts here and wraps
	// errRollbackRefusedBeforeStop for StateInit so the rolling driver fails
	// back instead of leaving the node ForceSecondary-pinned. Resuming
	// ROLLINGBACK or adopting a parked post-STOP HA forward journal skips
	// this — STOP already ran, so its signal defers inside executeRollback.
	if !rollbackJournalPastStop(j.State, opts.ClusterCoordinated) {
		if sig, abort := opts.SignalGuard.MayAbort(true); abort {
			return rollbackSignalAbortBeforeStop(j.State, sig)
		}
	}
	if j.State == StateRollingBack {
		if !j.OperatorRollback {
			// #20148: journal belongs to an automatic forward-cut rollback
			// (flip.go), which tracks DB restoration in AutoRollbackDBRestored
			// and removes .old on swap completion rather than OperatorRollback /
			// RollbackDBRestored / retained-.old. Delegate to the auto-rollback
			// resume path so a healthy already-rolled-back daemon completes via
			// the no-stop fast path and post-rollback commits survive.
			return r.rollbackWithOptions(j, opts)
		}
		return r.executeRollback(plan, j, opts)
	}
	priorState := j.State
	if isParkedForwardRollbackState(priorState) {
		r.logf("upgrade: adopting parked %s forward journal (%s -> %s) into %s for HA operator rollback",
			priorState, plan.fromVersion, plan.toVersion, StateRollingBack)
	}
	j = &Journal{
		// Preserve StateRollingBack's established source/destination meaning.
		TargetVersion:      plan.fromVersion,
		PreviousVersion:    plan.toVersion,
		DBSnapshotPath:     plan.snapshotDir,
		AdvancedStateFloor: true,
		OperatorRollback:   true,
		State:              StateRollingBack,
	}
	if err := r.saveJournal(j); err != nil {
		// #19397: if this was a fresh StateInit rollback and no ROLLINGBACK
		// journal landed on disk, StopUnit was never called and live state is
		// untouched — wrap errRollbackRefusedBeforeStop so the rolling driver
		// fails back instead of stranding the ForceSecondary drain. Parked
		// post-STOP forward adoptions (priorState != StateInit) or a journal
		// that did land on disk (e.g. post-rename SyncDir failure) keep the
		// hold fail-closed.
		if priorState == StateInit {
			if lj, lerr := r.loadJournal(); lerr == nil && lj.State == StateInit {
				return fmt.Errorf("upgrade --rollback: %w: journal rollback intent: %w", errRollbackRefusedBeforeStop, err)
			}
		}
		return fmt.Errorf("upgrade --rollback: journal rollback intent: %w", err)
	}
	return r.executeRollback(plan, j, opts)
}

// rollbackInvocationPlan resolves a fresh rollback, validates an existing
// StateRollingBack journal, or — when allowParkedForward is true (HA rolling
// rollback, #19289) — validates adopting a parked post-STOP forward journal
// (StateStopped / StateFlipped) into a rollback toward PreviousVersion.
// Keeping this resolver journal-aware is essential after a crash post-FLIP:
// current already points at the destination then, so selecting from the live
// symlink would otherwise lose the persisted plan.
func (r *Runner) rollbackInvocationPlan(target string, allowParkedForward bool) (rollbackPlan, *Journal, error) {
	j, err := r.loadJournal()
	if err != nil {
		return rollbackPlan{}, nil, err
	}
	if j.State == StateRollingBack {
		if j.TargetVersion == "" || j.PreviousVersion == "" {
			return rollbackPlan{}, nil, fmt.Errorf("journal records an incomplete rollback without both source and destination versions; operator intervention required")
		}
		if target != "" && target != j.PreviousVersion {
			return rollbackPlan{}, nil, fmt.Errorf("rollback journal is already targeting %s (requested %s); resume the journaled rollback first", j.PreviousVersion, target)
		}
		if !j.OperatorRollback {
			if err := ValidateVersionSegment(j.TargetVersion); err != nil {
				return rollbackPlan{}, nil, fmt.Errorf("rollback journal target version unsafe: %w", err)
			}
			if err := ValidateVersionSegment(j.PreviousVersion); err != nil {
				return rollbackPlan{}, nil, fmt.Errorf("rollback journal previous version unsafe: %w", err)
			}
			if err := r.validateRestorableVersion(j.PreviousVersion); err != nil {
				return rollbackPlan{}, nil, fmt.Errorf("refusing auto-rollback journal resume: target %s is not restorable (%w)", j.PreviousVersion, err)
			}
			return rollbackPlan{fromVersion: j.TargetVersion, toVersion: j.PreviousVersion, snapshotDir: j.DBSnapshotPath}, j, nil
		}
		if err := r.validateOperatorRollbackJournal(j); err != nil {
			return rollbackPlan{}, nil, err
		}
		plan := rollbackPlan{fromVersion: j.TargetVersion, toVersion: j.PreviousVersion, snapshotDir: j.DBSnapshotPath}
		if err := r.validateRollbackPlan(plan); err != nil {
			return rollbackPlan{}, nil, fmt.Errorf("refusing journal resume: %w", err)
		}
		return plan, j, nil
	}
	if allowParkedForward && isParkedForwardRollbackState(j.State) {
		if j.TargetVersion == "" || j.PreviousVersion == "" {
			return rollbackPlan{}, nil, fmt.Errorf("in-flight %s upgrade journal is missing source or previous version (target=%q previous=%q); operator intervention required", j.State, j.TargetVersion, j.PreviousVersion)
		}
		if err := ValidateVersionSegment(j.TargetVersion); err != nil {
			return rollbackPlan{}, nil, fmt.Errorf("in-flight %s upgrade journal target version unsafe: %w", j.State, err)
		}
		if err := ValidateVersionSegment(j.PreviousVersion); err != nil {
			return rollbackPlan{}, nil, fmt.Errorf("in-flight %s upgrade journal previous version unsafe: %w", j.State, err)
		}
		if target != "" && target != j.PreviousVersion {
			return rollbackPlan{}, nil, fmt.Errorf("in-flight %s upgrade journal from %s to %s can only roll back to recorded previous version %s (requested %s)", j.State, j.PreviousVersion, j.TargetVersion, j.PreviousVersion, target)
		}
		plan := rollbackPlan{fromVersion: j.TargetVersion, toVersion: j.PreviousVersion, snapshotDir: j.DBSnapshotPath}
		if err := r.validateRollbackPlan(plan); err != nil {
			return rollbackPlan{}, nil, fmt.Errorf("refusing parked %s forward journal adoption: %w", j.State, err)
		}
		return plan, j, nil
	}
	if j.State != StateInit {
		return rollbackPlan{}, nil, fmt.Errorf("refusing while upgrade journal is in-flight (state=%s target=%s previous=%s); complete or recover that cut before rolling back", j.State, j.TargetVersion, j.PreviousVersion)
	}
	plan, err := r.prepareRollback(target)
	if err != nil {
		return rollbackPlan{}, nil, err
	}

	return plan, j, nil
}

// validateOperatorRollbackJournal validates the persisted RollbackDBRestored
// state and on-disk swap layout of a resumed operator ROLLINGBACK journal
// before StopUnit (#16529, #19394).
//
// Because executeRollback persists RollbackDBRestored=true only AFTER
// restoreDBSnapshotRetainOld completes its atomic swap, any crash before or
// inside the swap normally resumes with RollbackDBRestored=false. Crash point
// (c) (swap completed, crash before saveJournal(RollbackDBRestored=true)) is
// healed post-STOP inside executeRollback (via restoreDBSnapshotRetainOld's
// quiescent live==snap identity guard), NEVER pre-STOP here — pre-STOP
// byte-identity adoption could latch RollbackDBRestored=true over a stale .old
// before StopUnit stops a running target poised to flush on shutdown.
//
// Pre-STOP checks:
//   - ConfigDBDir absent + .restore.partial absent (regardless of
//     RollbackDBRestored): refuse fail-closed rather than clobbering .old or
//     starting the target with no config DB;
//   - Pre-#19394 RollbackDBRestored=true with ConfigDBDir + .restore.partial
//     both present (pre-swap crash): clear the premature bit and persist so
//     executeRollback re-runs the restore cleanly;
//   - Pre-#19394 RollbackDBRestored=true with ConfigDBDir absent +
//     .restore.partial present (mid-swap crash): verify .old exists and allow
//     resume so executeRollback completes the swap;
//   - RollbackDBRestored=true with ConfigDBDir present + .restore.partial
//     absent + .old absent: refuse pre-STOP because the journal claims a
//     retained-old restore completed.
func (r *Runner) validateOperatorRollbackJournal(j *Journal) error {
	swapState, err := r.inspectDBSwapDiskState()
	if err != nil {
		return fmt.Errorf("inspect config DB restore state: %w", err)
	}
	if swapState == dbSwapLiveAbsentNoPartial {
		return fmt.Errorf("cannot resume operator rollback: %s is absent and no %s.restore.partial exists to complete the swap; refusing to stop the daemon", r.cfg.ConfigDBDir, r.cfg.ConfigDBDir)
	}
	if !j.RollbackDBRestored {
		return nil
	}
	switch swapState {
	case dbSwapInterruptedPreSwap:
		r.logf("upgrade: rollback: clearing premature RollbackDBRestored bit (%s)", swapState)
		j.RollbackDBRestored = false
		if err := r.saveJournal(j); err != nil {
			return fmt.Errorf("clear premature RollbackDBRestored bit: %w", err)
		}
		return nil
	case dbSwapInterruptedMidSwap:
		if _, err := os.Stat(r.cfg.ConfigDBDir + ".old"); err != nil {
			return fmt.Errorf("rollback journal says config DB was restored with interrupted swap (%s) but %s is missing: %w; refusing to stop the daemon", swapState, r.cfg.ConfigDBDir+".old", err)
		}
		return nil
	default:
		if _, err := os.Stat(r.cfg.ConfigDBDir + ".old"); err != nil {
			return fmt.Errorf("rollback journal says config DB was restored but %s is missing: %w; refusing to stop the daemon", r.cfg.ConfigDBDir+".old", err)
		}
		return nil
	}
}

// prepareRollback performs all refusal checks before the first live mutation.
func (r *Runner) prepareRollback(target string) (rollbackPlan, error) {
	from, present := r.restorableCurrentTarget()
	if !present || from == "" {
		return rollbackPlan{}, fmt.Errorf("current runtime is not a restorable version; re-seed the versioned runtime and retry; refusing to stop the daemon")
	}

	to := target
	if to == "" {
		var err error
		to, err = r.defaultRollbackTarget(from)
		if err != nil {
			return rollbackPlan{}, err
		}
	}
	if to == from {
		return rollbackPlan{}, fmt.Errorf("rollback target %s is already current; choose a different restorable version", to)
	}
	if err := r.validateRestorableVersion(to); err != nil {
		return rollbackPlan{}, fmt.Errorf("rollback target %s is not restorable (%w); re-seed the versioned runtime and retry", to, err)
	}

	snapshotDir := filepath.Join(r.cfg.VersionsDir, "."+from+".dbsnap")
	if err := validateDBSnapshot(snapshotDir); err != nil {
		return rollbackPlan{}, fmt.Errorf("config DB snapshot for current version %s is unavailable (%w); re-stage a compatible target and retry", from, err)
	}
	plan := rollbackPlan{fromVersion: from, toVersion: to, snapshotDir: snapshotDir}
	if err := r.validateEnvelopeCompatibility(plan); err != nil {
		return rollbackPlan{}, err
	}
	return plan, nil
}

func (r *Runner) validateRollbackPlan(plan rollbackPlan) error {
	if plan.fromVersion == "" || plan.toVersion == "" || plan.snapshotDir == "" {
		return fmt.Errorf("rollback journal is missing source, destination, or DB snapshot")
	}
	if plan.fromVersion == plan.toVersion {
		return fmt.Errorf("rollback source and destination are both %s", plan.fromVersion)
	}
	if err := r.validateRestorableVersion(plan.toVersion); err != nil {
		return fmt.Errorf("target %s is not restorable (%w); re-seed the versioned runtime and retry", plan.toVersion, err)
	}
	if err := validateDBSnapshot(plan.snapshotDir); err != nil {
		return fmt.Errorf("config DB snapshot %s is unavailable: %w", plan.snapshotDir, err)
	}
	return r.validateEnvelopeCompatibility(plan)
}

func validateDBSnapshot(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("snapshot path is not a directory")
	}
	active := configstore.ActiveDBPath(dir)
	if _, err := os.Stat(active); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(active), err)
	}
	return nil
}

func (r *Runner) validateEnvelopeCompatibility(plan rollbackPlan) error {
	compat, enveloped, err := configstore.ReadActiveEnvelopeHeader(plan.snapshotDir)
	if err != nil {
		if !enveloped {
			return fmt.Errorf("read rollback snapshot envelope: %w", err)
		}
		return fmt.Errorf("refusing rollback from current %s to target %s: malformed snapshot envelope (%w); roll forward or re-stage an envelope-compatible rollback target", plan.fromVersion, plan.toVersion, err)
	}
	if !enveloped {
		return nil
	}
	targetBin := filepath.Join(r.versionDir(plan.toVersion), "xpfd")
	reader, err := r.cfg.Sys.EnvelopeReaderVersion(targetBin)
	if err != nil {
		return fmt.Errorf("refusing rollback from current %s to target %s: cannot prove target envelope reader (snapshot v=%d min-reader=%d): %w; roll forward or re-stage an envelope-compatible rollback target", plan.fromVersion, plan.toVersion, compat.FormatVersion, compat.MinReader, err)
	}
	if !envelopeCompatibleWithReader(compat, reader) {
		return fmt.Errorf("refusing rollback from current %s to target %s: snapshot envelope v=%d min-reader=%d exceeds target reader v=%d; booting the target would fail closed; roll forward or re-stage an envelope-compatible rollback target", plan.fromVersion, plan.toVersion, compat.FormatVersion, compat.MinReader, reader)
	}
	return nil
}

func (r *Runner) finishCommittedRollback(toVersion string, guard *SignalGuard) error {
	if sig, pending := guard.Pending(); pending {
		r.logf("upgrade: rollback to %s complete; deferred %s now honoured with the daemon running (#16796)", toVersion, sig)
		return &rollbackCommittedDeferredError{err: fmt.Errorf("upgrade --rollback: rolled back to %s, then honoured deferred %s (#16796)", toVersion, sig)}
	}
	return nil
}

// executeRollback runs the post-preflight operator rollback sequence: optional
// no-stop fast path for a healthy resumed destination, StopUnit, retained-.old
// DB restore (or mid-swap .restore.partial completion), flip, StartUnit,
// HelperHealthy, journal clear, and deferred-signal honouring (#10024, #16529,
// #19394).
func (r *Runner) executeRollback(plan rollbackPlan, j *Journal, opts RollbackOptions) error {
	// #16529 / #19394 fast path (mirrors rollback()): a RESUMED operator
	// rollback whose DB restore already completed CLEANLY (swapState ==
	// dbSwapClean) may find the destination daemon still running
	// (executeRollback started it, then the health gate preserved the
	// journal). If current already names the destination and it re-proves
	// healthy — or the caller supplies its own readiness gate
	// (SkipHealthCheck) — complete WITHOUT stopping the daemon or touching
	// its DB, so commits made since survive. Guarded on swapState ==
	// dbSwapClean so a mid-swap crash can never take the fast path.
	if j.RollbackDBRestored {
		swapState, serr := r.inspectDBSwapDiskState()
		if serr != nil {
			return fmt.Errorf("upgrade --rollback: inspect config DB restore state: %w", serr)
		}
		if swapState == dbSwapClean {
			if cur, cerr := r.readCurrentVersion(); cerr == nil && cur == plan.toVersion {
				// Only take the no-stop fast path when the running process is
				// actually executing plan.toVersion: a stopped unit (crash or
				// StartUnit failure after DB restore + flip) or a stale process
				// still running plan.fromVersion must proceed through stop/start.
				if exe, rerr := r.cfg.Sys.RunningUnitExe(r.cfg.Unit); rerr == nil && r.exeMatchesVersion(exe, plan.toVersion) {
					if opts.SkipHealthCheck {
						r.releaseUnsupportedBootBarriersForRollback(plan.toVersion)
						r.logf("upgrade: rollback: destination daemon %s is already running; completing the resumed rollback without stopping it", plan.toVersion)
						if err := r.clearJournal(); err != nil {
							return fmt.Errorf("upgrade --rollback: clear rollback journal: %w", err)
						}
						return r.finishCommittedRollback(plan.toVersion, opts.SignalGuard)
					}
					if herr := r.cfg.Sys.HelperHealthy(plan.toVersion, r.cfg.StartHealthDeadline); herr == nil {
						r.releaseUnsupportedBootBarriersForRollback(plan.toVersion)
						r.logf("upgrade: rollback: destination daemon %s is already running and healthy; completing the resumed rollback without stopping it", plan.toVersion)
						if err := r.clearJournal(); err != nil {
							return fmt.Errorf("upgrade --rollback: clear rollback journal: %w", err)
						}
						return r.finishCommittedRollback(plan.toVersion, opts.SignalGuard)
					} else {
						r.logf("upgrade: rollback: destination daemon %s did not re-prove healthy (%v); resuming the full rollback", plan.toVersion, herr)
					}
				}
			}
		}
	}
	// #16796: past this StopUnit any pending signal defers until
	// StartUnit + health complete (see the completion honour below).
	r.logDeferredSignal(opts.SignalGuard, "rollback STOP")
	if err := r.cfg.Sys.StopUnit(r.cfg.Unit); err != nil {
		return fmt.Errorf("upgrade --rollback: stop current daemon %s: %w", plan.fromVersion, err)
	}
	if j.RollbackDBRestored {
		if _, err := os.Stat(r.cfg.ConfigDBDir + ".old"); err != nil {
			return fmt.Errorf("upgrade --rollback: rollback journal says config DB was restored but %s is missing: %w", r.cfg.ConfigDBDir+".old", err)
		}
		postStopSwapState, serr := r.inspectDBSwapDiskState()
		if serr != nil {
			return fmt.Errorf("upgrade --rollback: inspect config DB restore state: %w", serr)
		}
		switch postStopSwapState {
		case dbSwapClean:
			// #19394 pre-flip bit verification (symmetric with rollback()):
			// if a pre-#19394 journal carried RollbackDBRestored=true from
			// before a failed/interrupted restore (with a stale .old on disk
			// and no .restore.partial) while current has NOT yet flipped to
			// plan.toVersion (so plan.toVersion never started and no post-
			// rollback commits can exist), check quiescent byte-identity
			// after StopUnit. A definite mismatch proves the restore never
			// ran: clear the stale bit and fall through to restore below.
			if cur, cerr := r.readCurrentVersion(); cerr == nil && cur != "" && cur != plan.toVersion {
				liveSum, liveErr := copyTreeChecksum(r.cfg.ConfigDBDir)
				snapSum, snapErr := copyTreeChecksum(plan.snapshotDir)
				if liveErr == nil && snapErr == nil && liveSum != snapSum {
					r.logf("upgrade: rollback: RollbackDBRestored was set before flip to %s (current=%s) but quiescent live DB does not match snapshot %s; clearing stale bit and restoring snapshot", plan.toVersion, cur, plan.snapshotDir)
					j.RollbackDBRestored = false
					if err := r.saveJournal(j); err != nil {
						return fmt.Errorf("upgrade --rollback: clear stale DB-restored bit: %w", err)
					}
				}
			}
			if j.RollbackDBRestored {
				r.logf("upgrade: resuming rollback with restored config DB from %s", plan.snapshotDir)
			}
		case dbSwapInterruptedMidSwap:
			if err := r.restoreDBSnapshotRetainOld(plan.snapshotDir); err != nil {
				return fmt.Errorf("upgrade --rollback: complete interrupted config DB restore swap: %w", err)
			}
			r.logf("upgrade: resuming rollback completed interrupted config DB restore swap from %s", plan.snapshotDir)
		default:
			return fmt.Errorf("upgrade --rollback: rollback journal says config DB was restored but on-disk swap state is inconsistent (%s)", postStopSwapState)
		}
	}
	if !j.RollbackDBRestored {
		// #19394: perform the crash-safe retained-.old swap FIRST and persist
		// RollbackDBRestored=true ONLY AFTER the swap completes (still before
		// flip and StartUnit). A restore error or crash before/mid-swap leaves
		// RollbackDBRestored=false so resume re-runs restoreDBSnapshotRetainOld
		// (or its .restore.partial completion branch) instead of refusing on
		// missing .old; a crash between swap completion and saveJournal leaves
		// .old present and quiescent live==snapshot, so
		// restoreDBSnapshotRetainOld's identity guard no-ops without
		// clobbering .old and saveJournal below heals the bit; once
		// saveJournal lands, post-start commits on the target are protected
		// (#16529).
		if err := r.restoreDBSnapshotRetainOld(plan.snapshotDir); err != nil {
			return fmt.Errorf("upgrade --rollback: restore config DB snapshot: %w", err)
		}
		r.logf("upgrade: rollback restored config DB from %s", plan.snapshotDir)
		j.RollbackDBRestored = true
		if err := r.saveJournal(j); err != nil {
			return fmt.Errorf("upgrade --rollback: journal restored config DB: %w", err)
		}
	}
	if err := r.flipToleratingKernelArmRestamp(plan.toVersion); err != nil {
		return fmt.Errorf("upgrade --rollback: re-flip to target %s: %w", plan.toVersion, err)
	}
	r.releaseUnsupportedBootBarriersForRollback(plan.toVersion)
	if err := r.cfg.Sys.StartUnit(r.cfg.Unit); err != nil {
		return fmt.Errorf("upgrade --rollback: start target daemon %s: %w", plan.toVersion, err)
	}
	if !opts.SkipHealthCheck {
		if err := r.cfg.Sys.HelperHealthy(plan.toVersion, r.cfg.StartHealthDeadline); err != nil {
			return fmt.Errorf("upgrade --rollback: target %s started but helper health did not confirm: %w; rollback state is preserved for operator recovery", plan.toVersion, err)
		}
	}
	if err := r.clearJournal(); err != nil {
		return fmt.Errorf("upgrade --rollback: clear rollback journal: %w", err)
	}
	_ = j // j documents the persisted invariant; execute uses the immutable plan.
	return r.finishCommittedRollback(plan.toVersion, opts.SignalGuard)
}

func (r *Runner) defaultRollbackTarget(current string) (string, error) {
	entries, err := os.ReadDir(r.cfg.VersionsDir)
	if err != nil {
		return "", fmt.Errorf("cannot enumerate rollback targets: %w", err)
	}
	type candidate struct {
		name  string
		mod   int64
		stamp *committedStamp
	}
	byName := make(map[string]candidate)
	var committed, legacy []candidate
	for _, entry := range entries {
		name := entry.Name()
		if name == current || name == currentLink || strings.HasPrefix(name, ".") || !entry.IsDir() {
			continue
		}
		if err := r.validateRestorableVersion(name); err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		stamp, present, stampErr := r.readCommittedStamp(name)
		if stampErr != nil || (present && (stamp == nil || !stamp.Committed)) {
			continue
		}
		c := candidate{name: name, mod: info.ModTime().UnixNano(), stamp: stamp}
		byName[name] = c
		if stamp == nil {
			legacy = append(legacy, c)
		} else {
			committed = append(committed, c)
		}
	}
	sort.Slice(committed, func(i, j int) bool {
		if committed[i].stamp.CommittedAtUnixNano != committed[j].stamp.CommittedAtUnixNano {
			return committed[i].stamp.CommittedAtUnixNano > committed[j].stamp.CommittedAtUnixNano
		}
		if committed[i].mod != committed[j].mod {
			return committed[i].mod > committed[j].mod
		}
		return committed[i].name < committed[j].name
	})
	sort.Slice(legacy, func(i, j int) bool {
		if legacy[i].mod != legacy[j].mod {
			return legacy[i].mod > legacy[j].mod
		}
		return legacy[i].name < legacy[j].name
	})
	var listing []string
	for _, c := range committed {
		listing = append(listing, fmt.Sprintf("%s(commit=%d mtime=%d)", c.name, c.stamp.CommittedAtUnixNano, c.mod))
	}
	for _, c := range legacy {
		listing = append(listing, fmt.Sprintf("%s(legacy mtime=%d)", c.name, c.mod))
	}
	currentStamp, currentHasRecord, _ := r.readCommittedStamp(current)
	if currentHasRecord && currentStamp != nil && currentStamp.Committed && currentStamp.Predecessor != "" {
		if predecessor, ok := byName[currentStamp.Predecessor]; ok {
			r.logf("upgrade: rollback candidates ordered by committed history (mtime tie-break only): %s; default selects committed predecessor %s of current %s",
				strings.Join(listing, ", "), predecessor.name, current)
			return predecessor.name, nil
		}
		// #16525: the committed predecessor is no longer restorable (e.g.
		// GC removed it after repeated rollbacks). NEVER fall back to the
		// newest committed version: that set includes versions committed
		// AFTER current (the release the operator rolled away from), so a
		// bare rollback would move FORWARD onto a rejected release and
		// report success. Refuse and require an explicit --target.
		return "", fmt.Errorf("committed predecessor %s of current %s is not restorable; refusing bare rollback (would require selecting a non-predecessor target); re-run with --target <version> naming an older restorable version, or re-seed the predecessor", currentStamp.Predecessor, current)
	}
	// No usable committed predecessor record for current. A fallback is
	// only safe when it cannot move forward: restrict committed
	// candidates to those committed strictly before current (when
	// current has a commit time to compare against). Legacy (no-stamp)
	// versions carry no commit time at all, so their mtime-only fallback
	// is retained only when current itself has no committed record.
	if currentHasRecord && currentStamp != nil && currentStamp.Committed {
		for _, c := range committed {
			if c.stamp.CommittedAtUnixNano < currentStamp.CommittedAtUnixNano {
				r.logf("upgrade: WARN current %s has no usable committed predecessor; selecting newest committed version older than current: %s (ordered candidates: %s)",
					current, c.name, strings.Join(listing, ", "))
				return c.name, nil
			}
		}
		return "", fmt.Errorf("no committed rollback target older than current %s found; refusing bare rollback; re-run with --target <version> naming an older restorable version", current)
	}
	if currentHasRecord {
		r.logf("upgrade: WARN current %s has no usable committed predecessor; ordered fallback candidates: %s",
			current, strings.Join(listing, ", "))
	}
	if len(committed) > 0 {
		r.logf("upgrade: rollback candidates ordered by committed time (mtime tie-break only): %s; selecting %s",
			strings.Join(listing, ", "), committed[0].name)
		return committed[0].name, nil
	}
	if len(legacy) > 0 {
		r.logf("upgrade: WARN no committed history is available; using legacy mtime-only rollback fallback (review candidate listing): %s; selecting %s",
			strings.Join(listing, ", "), legacy[0].name)
		return legacy[0].name, nil
	}
	return "", fmt.Errorf("no restorable committed or legacy rollback target found; re-seed a compatible version and retry")
}
