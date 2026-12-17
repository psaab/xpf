package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/upgrade/manifest"
	"github.com/psaab/xpf/pkg/upgrade/stagedgen"
)

// cutBeforeStopError marks a Run failure that occurred before StopUnit was
// attempted. The rolling driver may safely release its ForceSecondary hold
// only for this class; failures at or after STOP must leave the node passive
// for operator inspection.
type cutBeforeStopError struct {
	err error
}

func (e *cutBeforeStopError) Error() string { return e.err.Error() }
func (e *cutBeforeStopError) Unwrap() error { return e.err }

// cutCommittedDeferredError marks a Run failure that is not a cut
// failure at all: the cut reached COMMIT (target live and
// health-confirmed, journal cleared, committed-cut evidence recorded)
// and only then honoured a signal that #16796 deferred in the STOP
// window. The rolling driver must still run its post-cut rejoin
// (steps 6-7) before surfacing this error; treating it like a
// destructive cut failure would leave the node ForceSecondary-drained
// on a version that is already running (#17840).
type cutCommittedDeferredError struct {
	err error
}

func (e *cutCommittedDeferredError) Error() string { return e.err.Error() }
func (e *cutCommittedDeferredError) Unwrap() error { return e.err }

// Options modify a single Run.
//
// SignalGuard, when set, is the #16796 interrupt capture consulted at
// phase boundaries (see signal_defer_16796.go). The CLI installs one
// for the whole verb; tests install one to deliver a signal mid-run.
// Nil leaves the run without a capture (library callers that manage
// their own disposition), matching pre-#16796 behaviour for them.
type Options struct {
	// SkipStartHealthRollback disables the post-start auto-rollback (used
	// by the HA path, where rollback is operator-driven, plan §8 inv. 8).
	SkipStartHealthRollback bool

	// UnitAlreadyStopped tells Run to SKIP the STOP step because the caller
	// already stopped the unit. Default false => Run owns the stop (the
	// standalone single-node flow). The HA rolling driver currently does
	// NOT set this — Runner.Run performs the stop after the node has been
	// drained to its peer via the cluster state machine, so the cluster
	// keeps forwarding regardless.
	UnitAlreadyStopped bool

	// LockAlreadyHeld tells Run NOT to acquire the host-wide upgrade lock
	// because a caller higher in the stack already holds it (#1965). The
	// `--rolling` driver (RunRolling) acquires the lock at its entry and
	// holds it through the peer-check + drain + cut + rejoin; the inner
	// r.Run() it invokes MUST set this, because a second flock on a fresh
	// fd of the same file returns EWOULDBLOCK and would abort the rolling
	// upgrade. The standalone single-node flow (and the postinst cut) leave
	// it false so Run owns the lock.
	LockAlreadyHeld bool

	// AllowNoRollbackFirstCut sanctions a cut whose PreviousVersion is empty
	// (#1964 mechanism C). C is an UNCONDITIONAL pre-STOP invariant (plan §8
	// inv. C): the cut NEVER calls StopUnit unless either a restorable
	// rollback target exists (PreviousVersion != "" — flip/start failure can
	// recover by re-flipping the previous version) OR this flag explicitly
	// sanctions a no-rollback first cut (no prior daemon to preserve). In the
	// sanctioned case a flip failure still restarts the first-install binary
	// from versions/current so the daemon is never left offline.
	//
	// With the #1964 first-install seed (A) and legacy-migration snapshot
	// (B), versions/current — and therefore a non-empty PreviousVersion —
	// exists on every field host, so an unsanctioned PreviousVersion=="" cut
	// is refused as an unexpected loss of the rollback target rather than
	// silently stopping a daemon it cannot recover. This flag is set only by
	// the deliberate first-cut path (e.g. seeding failed and the operator
	// chose to proceed), never by the routine postinst/operator cut.
	AllowNoRollbackFirstCut bool

	// ClusterCoordinated marks this cut as driven by the COORDINATED rolling
	// upgrade driver (RunRolling), which has already drained the local node
	// to its peer (ForceSecondary + the strong drain predicate) before
	// invoking this per-node cut. It is the ONLY sanctioned way to run the
	// standalone STOP->FLIP->START flow on a CLUSTERED node (/etc/xpf/node-id
	// present, #5284). The bare standalone entrypoints (the `xpfd upgrade`
	// CLI verb, the postinst deferred-publish recovery hint, the recovery
	// docs) leave it false, so the pre-STOP cluster gate in Run refuses their
	// uncoordinated cut — a stop with no peer/RG-ownership transfer or
	// readiness fence would blackhole a not-ready peer. Set EXCLUSIVELY by
	// runRollingWith; never plumb it through the CLI or the postinst.
	ClusterCoordinated bool

	// SignalGuard is the #16796 interrupt capture for this run (may be
	// nil). Consulted at phase boundaries: pre-STOP it aborts the run,
	// at/after STOP it only logs deferral and the run completes.
	SignalGuard *SignalGuard

	// RequireUnitActive (#19531), when true (wired to `xpfd upgrade
	// --if-active` for debian/xpf.postinst), refuses pre-STOP with
	// ErrUnitInactiveBeforeStop if the systemd unit is definitively inactive,
	// or ErrUnitActiveProbeFailed if Sys.UnitActive fails with a probe error.
	// Checked both before writing any journal/DB snapshot and again
	// immediately before STOP (closing the TOCTOU window during COPY/VERIFY).
	// Manual operator `xpfd upgrade` leaves this false so an operator can
	// still cut over and recover a stopped/failed daemon.
	RequireUnitActive bool
}

// ErrUnitInactiveBeforeStop is returned by Runner.Run when
// Options.RequireUnitActive is true and Sys.UnitActive definitively reports
// that the systemd unit is not active before STOP (#19531). Automated callers
// such as debian/xpf.postinst treat this (exit 4) as an intentional stage-only
// deferral and MUST NOT run a fallback `systemctl start` or record a cut
// failure.
var ErrUnitInactiveBeforeStop = errors.New("refuse-before-STOP: systemd unit is not active")

// ErrUnitActiveProbeFailed is returned by Runner.Run when
// Options.RequireUnitActive is true and Sys.UnitActive returns a probe error
// (e.g. timeout, DBus failure, missing systemctl) before STOP (#19531). The
// runner fails closed without stopping or starting the unit, while signaling
// callers (exit 5) to record durable cut-failed status without invoking the
// post-STOP `systemctl start` safety net.
var ErrUnitActiveProbeFailed = errors.New("refuse-before-STOP: systemd unit active probe failed")

// errNoSourceGeneration is the INIT sentinel for "no published staged
// generation to cut from" (#1981 Option B). The caller refuses pre-PREFLIGHT
// with no journal written and no DB snapshot taken.
var errNoSourceGeneration = fmt.Errorf("no published staged generation")

// resolveSource determines the VERSION-COMPARISON source and the source
// generation a FRESH cut would pin (#1981 Option B). The returned dir is used
// only to read the staged version (which keys the resume-vs-fresh decision);
// the COPY itself reads j.SourceGeneration (pinned at INIT) — copyStaged
// resolves that independently. The returned genid is what the INIT block pins
// into j.SourceGeneration for a fresh cut.
//
// Resolution prefers the LATEST published generation (current-gen) for BOTH
// fresh and resume, so that a newer apt install that PUBLISHED a new generation
// is detected by the resume-vs-fresh version compare (a superseded cut then
// recovers + starts fresh against the new generation) rather than silently
// resuming the abandoned one. A same-version republish leaves the version
// unchanged, so the resume-vs-fresh compare does NOT trip and the resume keeps
// its ORIGINALLY-pinned generation (B-P3: a resume never switches sources
// mid-cut — copyStaged still reads j.SourceGeneration).
//
//   - current-gen present: comparison source = current-gen dir; the genid a
//     FRESH cut would pin = current-gen.
//   - current-gen ABSENT but the journal pinned a generation that still exists
//     (a resume whose generation has not been GC'd): comparison source = the
//     pinned generation dir, so a resume is NOT blocked by a missing
//     current-gen. genid = the pinned generation.
//   - current-gen ABSENT, no pinned generation, but an already-COPIED journal:
//     the pre-#1981 legacy in-flight case — comparison source = live staged/,
//     genid = "" (copyStaged keeps reading live staged/). Back-compat so the
//     runner never blocks recovery of an in-flight pre-B cut (plan §10 AGY r4).
//   - current-gen ABSENT, fresh cut: errNoSourceGeneration (the caller refuses
//     pre-PREFLIGHT — no journal, no DB snapshot).
func (r *Runner) resolveSource(j *Journal) (genid, dir string, err error) {
	sg := r.stagedGenConfig()

	if j.SourceGeneration != "" && !stagedgen.ValidGenID(j.SourceGeneration) {
		return "", "", fmt.Errorf("journal source generation %q is not a safe path segment",
			j.SourceGeneration)
	}

	cur, rerr := sg.ResolveCurrent()
	if rerr != nil {
		return "", "", fmt.Errorf("resolve staged generation: %w", rerr)
	}
	if cur != "" {
		// Latest published generation drives the version compare AND the
		// fresh-INIT pin.
		return cur, sg.GenDir(cur), nil
	}

	// No current-gen. Do not block a resume whose pinned generation still
	// exists (defensive: it is protected from GC while journaled).
	if j.SourceGeneration != "" {
		d := sg.GenDir(j.SourceGeneration)
		if fi, serr := os.Stat(d); serr == nil && fi.IsDir() {
			return j.SourceGeneration, d, nil
		}
		// No %w-with-nil: the error is the same whether Stat failed or the path
		// is not a directory — the pinned generation is unusable and there is no
		// current-gen to fall back to.
		return "", "", fmt.Errorf("pinned source generation %s missing or not a directory "+
			"and no current-gen (re-run after re-publishing the staged set)", j.SourceGeneration)
	}

	// Pre-#1981 legacy in-flight journal that already copied from live staged/.
	if j.State.atLeast(StateCopied) {
		return "", r.cfg.StagedDir, nil
	}

	// Fresh cut with no published generation.
	return "", "", errNoSourceGeneration
}

// Run executes (or resumes) the cut-over to the staged version. It is
// idempotent: a crashed run re-invokes Run and resumes from the journal.
//
// The standalone single-node flow. The HA rolling driver wraps this with
// a controlled drain (rolling.go).
func (r *Runner) Run(opts Options) (err error) {
	r.resetCommittedCut()
	stopAttempted := opts.UnitAlreadyStopped
	defer func() {
		if err != nil && !stopAttempted {
			err = &cutBeforeStopError{err: err}
		}
	}()
	if herr := r.cfg.checkStartHealthDeadline("upgrade"); herr != nil {
		return herr
	}
	// #16796/#17831: a captured interrupt aborts only before STOP, but
	// whether STOP already happened in a PRIOR attempt is proven only by
	// the persisted journal — read below, under the upgrade lock, after
	// the cluster gate. There is deliberately NO entry-time abort here:
	// aborting on a signal pending from pre-Run work would exit a
	// STOPPED/ROLLINGBACK resume claiming "the daemon was not stopped"
	// while the unit sits down (#17831). The single pre-STOP interrupt
	// boundary is the post-journal check below, which classifies the
	// persisted stop state before honouring the signal.

	// ---- CLUSTER GATE (#5284, #5573, #19402): refuse an UNCOORDINATED
	// standalone cut on a clustered node. This is the FINAL privileged boundary
	// — evaluated BEFORE the host-wide upgrade lock and BEFORE any journal read
	// or live mutation — so EVERY caller of the standalone flow is caught, not
	// just the `xpfd upgrade` CLI arg path: the postinst deferred-publish
	// recovery hint and the recovery docs both emit the bare verb, and #4869
	// only rejects leftover POSITIONAL args (a valid empty arg set still
	// selects Runner.Run purely because `--rolling` was omitted).
	//
	// A node is HA-managed whenever EITHER /etc/xpf/node-id is present OR the
	// committed active config DB compiles with Chassis.Cluster != nil (covering
	// file-less cluster members running the node0 fallback or explicit
	// `chassis cluster node` leaves, #19402). The standalone STOP->FLIP->START
	// flow reaches StopUnit after only the host-local upgrade lock, with NO
	// peer/RG-ownership transfer or peer-readiness fence — so stopping the
	// local daemon can blackhole traffic when the peer is not ready to take
	// over. The coordinated rolling driver (RunRolling) drains the node to its
	// peer first, then invokes THIS Run with ClusterCoordinated=true; that is
	// the only sanctioned path on a clustered node. Fail CLOSED with guidance
	// (do NOT auto-reroute), and do NOT stop the unit. Standalone nodes (no
	// node-id and no clustered config DB) are unaffected.
	if !opts.ClusterCoordinated {
		membership, cerr := r.checkClusterMembership()
		if cerr != nil {
			// #5573/#19402: cluster-membership determination FAILED (non-ENOENT
			// node-id stat error OR present-but-unreadable/corrupt/uncompilable
			// active config DB). We cannot prove this is a standalone node, so
			// we CANNOT safely take the uncoordinated STOP->FLIP->START path —
			// assuming standalone when membership is unprovable would blackhole
			// a real HA node whose peer is not ready to take over. Fail CLOSED
			// here at the same pre-lock/pre-journal/pre-mutation boundary as
			// the clustered refusal below; do NOT stop the unit.
			return fmt.Errorf("refuse-standalone-cut-indeterminate-cluster-membership: "+
				"cannot determine whether this node is a cluster member (%w). The "+
				"UNCOORDINATED standalone STOP->FLIP->START cut is refused because "+
				"assuming standalone when cluster membership cannot be proven "+
				"would blackhole traffic if this is in fact an HA node whose peer is "+
				"not ready. Resolve the marker/config-DB failure, or run "+
				"`xpfd upgrade --rolling` for a coordinated per-node drain, then "+
				"retry. The unit was NOT stopped", cerr)
		}
		if membership.Clustered {
			return fmt.Errorf("refuse-standalone-cut-on-clustered-node: this node is a "+
				"cluster member (%s) but the upgrade was invoked as an "+
				"UNCOORDINATED standalone cut (no --rolling). The standalone "+
				"STOP->FLIP->START flow stops the local daemon WITHOUT draining to the "+
				"peer or fencing on peer readiness, which blackholes traffic if the peer "+
				"is not ready to take over. Use the coordinated rolling upgrade instead: "+
				"`xpfd upgrade --rolling` (drains this node to its peer, cuts, then "+
				"rejoins election so the cluster keeps forwarding). The unit was NOT "+
				"stopped", membership.Reason)
		}
	}

	// Acquire the host-wide upgrade lock BEFORE any journal read or live
	// mutation, unless a caller higher in the stack already holds it (the
	// --rolling driver — #1965). Holding the lock from here through return
	// serializes this cut against a concurrent operator cut, the postinst
	// cut, and a `kernel arm`. Release on every exit path (normal, error,
	// panic) via defer. The standalone single-node flow owns the lock; the
	// rolling driver sets LockAlreadyHeld so the inner cut does not try to
	// re-flock the same file (which would EWOULDBLOCK and abort).
	if !opts.LockAlreadyHeld {
		h, lerr := acquireUpgradeLock("upgrade", "")
		if lerr != nil {
			return fmt.Errorf("upgrade: %w", lerr)
		}
		defer func() { _ = h.Release() }()
	}
	r.beginStatusGeneration()

	j, err := r.loadJournal()
	if err != nil {
		return err
	}
	// A ROLLINGBACK journal resumes through executeRollback/rollback below,
	// both of which STOP the unit — so it counts as stop-attempted even
	// though StateRollingBack orders below StateStopped (MAJOR-1). Preserve
	// the UnitAlreadyStopped seed from entry (MINOR-1): with the STOP block
	// skipped, later flip/start failures must not read as pre-STOP.
	stopAttempted = stopAttempted || j.State == StateRollingBack || j.State.atLeast(StateStopped)
	// #16796 boundary (post-journal, the ONLY pre-STOP abort point —
	// #17831): a journal at/after STOPPED (or ROLLINGBACK) means a prior
	// attempt already stopped the unit, so a pending signal — including
	// one captured before Run was invoked — must defer, never abort this
	// resume. A fresh or pre-STOP journal aborts here before any phase
	// runs, so an entry-pending signal still stops a cut nobody wants.
	if sig, abort := opts.SignalGuard.MayAbort(!stopAttempted); abort {
		return fmt.Errorf("upgrade: aborted by %s before STOP; the daemon was not stopped (#16796)", sig)
	}
	if sig, pending := opts.SignalGuard.Pending(); pending && stopAttempted {
		r.logf("upgrade: %s deferred: the unit was already stopped by an earlier attempt; finishing START/rollback before honouring it (#16796)", sig)
	}
	// #19531 pre-journal active-unit guard: when called via postinst
	// (--if-active), refuse before mutating any journal/DB state if the unit
	// is not active (and no prior attempt already stopped it).
	if opts.RequireUnitActive && !stopAttempted {
		if err := r.requireUnitActiveBeforeStop("pre-INIT"); err != nil {
			return err
		}
	}

	// A loaded journal's version fields key versions/<ver>, the .dbsnap
	// dotfile, the `current` symlink, and the unit drop-in (#1964 C1). A
	// crafted/format-drifted journal must not escape VersionsDir, so validate
	// them BEFORE any path use — including the rollback-resume below, whose
	// flip(j.PreviousVersion) keys paths by the previous version. An empty
	// PreviousVersion is the legitimate first-cut case, so it is exempt here
	// (the refuse-before-STOP guard handles "no previous").
	if j.TargetVersion != "" {
		if verr := ValidateVersionSegment(j.TargetVersion); verr != nil {
			return fmt.Errorf("journal target version unsafe: %w", verr)
		}
	}
	if j.PreviousVersion != "" {
		if verr := ValidateVersionSegment(j.PreviousVersion); verr != nil {
			return fmt.Errorf("journal previous version unsafe: %w", verr)
		}
	}

	// Resume an interrupted rollback FIRST (Codex r1 Critical#1): a crash
	// mid-rollback must complete the rollback to PreviousVersion, not resume
	// the failed forward cut. Operator rollback journals use the retained-DB
	// path so a retry cannot destroy ConfigDBDir+".old". Auto-rollback
	// journals resume through rollback(), which persists
	// AutoRollbackDBRestored only after its DB swap completes (and before
	// flip/StartUnit, #19394) and heals legacy ROLLINGBACK journals from
	// current==PreviousVersion or post-STOP byte-identity, so a resume never
	// re-restores over commits made on a running rolled-back daemon and never
	// stops a daemon that re-proves healthy (#16529).
	if j.State == StateRollingBack {
		r.logf("upgrade: resuming interrupted rollback to %s", j.PreviousVersion)
		if j.OperatorRollback {
			if err := r.validateOperatorRollbackJournal(j); err != nil {
				return fmt.Errorf("resume operator rollback: %w", err)
			}
			plan := rollbackPlan{
				fromVersion: j.TargetVersion,
				toVersion:   j.PreviousVersion,
				snapshotDir: j.DBSnapshotPath,
			}
			if err := r.validateRollbackPlan(plan); err != nil {
				return fmt.Errorf("resume operator rollback: %w", err)
			}
			if err := r.executeRollback(plan, j, RollbackOptions{}); err != nil {
				return fmt.Errorf("resume operator rollback: %w", err)
			}
		} else if rbErr := r.rollback(j); rbErr != nil {
			return fmt.Errorf("resume rollback: %w", rbErr)
		}
		// #14721: a completed rollback is NOT a successful forward cut.
		// Returning nil here let callers treat the run as a completed cut:
		// the standalone CLI printed "upgrade complete" and exited 0,
		// and runRollingWith proceeded to re-sync +
		// RejoinAndConfirm/ResetFailover, logging "cut complete" while
		// the node runs the OLD version. Report the rollback outcome as
		// a non-nil error (mirroring the uninterrupted auto-rollback at
		// the START phase, which returns "rolled back to %s"). The
		// rollback itself succeeded and its journal is already cleared;
		// LastCommittedCut stays empty so no caller can mistake this for
		// committed-cut evidence. stopAttempted is already true for this
		// branch, so the rolling driver keeps the node passive instead
		// of failing back.
		return fmt.Errorf("resumed an interrupted rollback: rolled back to %s (the cut to %s was abandoned; re-stage and re-run to retry the upgrade)", j.PreviousVersion, j.TargetVersion)
	}

	// Resolve the SOURCE the cut copies from (#1981 Option B). A B-aware cut
	// reads a PINNED, immutable staged-gen/<genid>/ that dpkg is NOT rewriting,
	// never live staged/. resolveSource returns:
	//   - a non-empty srcGen + its directory when current-gen is present (a
	//     fresh cut) or the journal already pinned a generation (a resume);
	//   - ("", StagedDir, nil) for a pre-#1981 legacy in-flight journal that
	//     was already copied from live staged/ — back-compat so a B-aware
	//     runner never blocks recovery of an old cut (plan §10 AGY r4);
	//   - noSrcGen for a fresh cut with NO published generation — the caller
	//     refuses pre-PREFLIGHT (no journal, no DB snapshot).
	srcGen, srcDir, srcErr := r.resolveSource(j)
	if srcErr == errNoSourceGeneration {
		// REFUSE-AT-INIT, no source generation: a fresh cut cannot proceed
		// without a published staged-gen/current-gen. Refuse BEFORE any journal
		// write or DB snapshot (Codex r1-#3 closed by construction). Clear any
		// lingering on-disk journal from a just-completed resume-vs-fresh
		// recovery so a re-run starts clean.
		if cerr := r.clearJournal(); cerr != nil {
			r.logf("upgrade: WARN clear stale journal on no-source refuse: %v", cerr)
		}
		return fmt.Errorf("refuse-before-PREFLIGHT: no published staged generation "+
			"(%s/%s is absent); the package operation has not finished publishing the "+
			"staged set, or the runtime needs seeding. Let `apt`/`dpkg` finish, run "+
			"`xpfd publish-generation` (or `dpkg-reconfigure xpf`), then re-run the "+
			"upgrade", r.cfg.StagedGenDir, stagedgen.CurrentGenLink)
	}
	if srcErr != nil {
		return srcErr
	}

	// Re-pin a pre-#1981 legacy resume that has NOT yet copied (Codex r5-#4):
	// a journal at STAGED/PREFLIGHT with an empty SourceGeneration was written
	// by an old (pre-B) binary. If a generation is now published, adopt it as
	// the pinned source (and persist) so copyStaged reads the pinned generation
	// rather than falling back to live staged/. A State >= COPIED legacy
	// journal already copied from live staged/, so it keeps the legacy source
	// (its bytes are already on disk); only the not-yet-copied case is re-pinned.
	if srcGen != "" && j.SourceGeneration == "" && j.State.atLeast(StateStaged) && !j.State.atLeast(StateCopied) {
		r.logf("upgrade: re-pinning a pre-#1981 resume (state %s) to published generation %s", j.State, srcGen)
		j.SourceGeneration = srcGen
		if serr := r.saveJournal(j); serr != nil {
			return fmt.Errorf("persist re-pinned source generation: %w", serr)
		}
	}

	// Identify the staged version from the RESOLVED source (the pinned
	// generation, never live staged/). It keys versions/<ver> et al. on a
	// fresh cut, so validate it as a safe single path segment BEFORE any path
	// use (#1964 C1) — `git describe`-derived versions can carry a `/` (a
	// branch-named tag), which would otherwise escape VersionsDir.
	stagedXpfd := filepath.Join(srcDir, "xpfd")
	stagedVer, err := r.cfg.Sys.BinaryVersion(stagedXpfd)
	if err != nil {
		return fmt.Errorf("read staged version (%s): %w", stagedXpfd, err)
	}
	if verr := ValidateVersionSegment(stagedVer); verr != nil {
		return fmt.Errorf("staged version is not a safe path segment "+
			"(refusing to key versions/ by it): %w", verr)
	}

	// Resume-vs-fresh: if a journal exists for a DIFFERENT target than the
	// now-staged version, the previous attempt was superseded by a newer
	// apt install. Recover the live system to a consistent state BEFORE
	// starting fresh, so the new cut's PreviousVersion (read from `current`)
	// is always a verified-live version, never an unstarted half-cut
	// (Codex r1 High#2 / r2 High).
	if j.State != StateInit && j.TargetVersion != stagedVer {
		if j.State.atLeast(StateFlipped) && !j.State.atLeast(StateStarted) {
			// The stale cut already flipped `current` + the unit to its
			// target but never health-confirmed it. FINISH that cut
			// (start + health-confirm) to completion so `current` is a
			// known-good version. If it is unhealthy, fall through to its
			// own auto-rollback — we do NOT silently adopt an unstarted
			// half-cut as the next rollback base.
			r.logf("upgrade: finishing a stale half-cut to %s before the new %s cut",
				j.TargetVersion, stagedVer)
			// C3 diagnostic (#1967): if the stale half-cut's flipped-in dir
			// vanished (GC/disk event) starting it is doomed; treat that exactly
			// like an unhealthy half-cut and route to its auto-rollback rather
			// than letting systemd exec a missing binary. Skip the doomed
			// StartUnit and reuse the unhealthy path below.
			startErr := r.versionDirComplete(j.TargetVersion)
			if startErr == nil {
				startErr = r.cfg.Sys.StartUnit(r.cfg.Unit)
			}
			var healthErr error
			if startErr == nil {
				healthErr = r.cfg.Sys.HelperHealthy(j.TargetVersion, r.cfg.StartHealthDeadline)
			}
			if finishErr := firstNonNil(startErr, healthErr); finishErr != nil {
				r.logf("upgrade: stale half-cut %s failed to come up (%v); AUTO-ROLLBACK before the new cut",
					j.TargetVersion, finishErr)
				if rbErr := r.rollback(j); rbErr != nil {
					return fmt.Errorf("stale half-cut unhealthy (%v) AND rollback failed: %w", finishErr, rbErr)
				}
				// Rollback cleared the journal and restored PreviousVersion;
				// re-enter fresh for the new staged version.
				j = &Journal{State: StateInit}
			} else {
				// The stale cut reached a verified healthy start; persist its
				// predecessor before GC and journal cleanup.
				if err := r.advanceBinaryFloor(j); err != nil {
					return fmt.Errorf("commit stale version %s: %w", j.TargetVersion, err)
				}
				if err := r.stampCommittedVersion(j); err != nil {
					return fmt.Errorf("commit stale version %s: %w", j.TargetVersion, err)
				}
				// Stale cut healthy: commit it (GC) then start fresh.
				if err := r.gc(j); err != nil {
					r.logf("upgrade: WARN gc of finished stale cut failed: %v", err)
				}
				if err := r.clearJournal(); err != nil {
					return fmt.Errorf("clear stale cut journal: %w", err)
				}
				r.recordCommittedCut(j.TargetVersion)
				r.removeAllPartials()
				j = &Journal{State: StateInit}
			}
		} else if j.State.atLeast(StateStarted) && !j.State.atLeast(StateCommitted) {
			// #15280 (D05-02): a STARTED journal already health-confirmed its
			// target (StateStarted is only transitioned after StartUnit +
			// HelperHealthy pass) but the process died, or the COMMIT stamp
			// write failed, before the journal reached COMMITTED — so the
			// target still carries only its in-flight (committed:false)
			// record. It is a verified-healthy stale cut, exactly like the
			// finished FLIPPED arm above: stamp it committed, GC, and clear
			// before starting fresh. Without this the version stays
			// committed:false, so the fresh cut's committed predecessor chain
			// skips it and defaultRollbackTarget from the newer version picks
			// the version two steps back.
			//
			// The journal alone does not prove the target is still live:
			// refuse (preserving the journal for operator recovery) if
			// `current` no longer names it — stamping a non-live version
			// committed would mint a rollback candidate that was never the
			// verified-live base of the next cut.
			current, currentErr := r.readCurrentVersion()
			if currentErr != nil {
				return fmt.Errorf("stale STARTED recovery: read current version: %w", currentErr)
			}
			if current != j.TargetVersion {
				return fmt.Errorf("stale STARTED recovery: current version %q is not the "+
					"health-confirmed target %q (previous %q); preserving journal for operator recovery",
					current, j.TargetVersion, j.PreviousVersion)
			}
			r.logf("upgrade: committing health-confirmed stale cut to %s before the new %s cut",
				j.TargetVersion, stagedVer)
			if err := r.advanceBinaryFloor(j); err != nil {
				return fmt.Errorf("commit stale version %s: %w", j.TargetVersion, err)
			}
			if err := r.stampCommittedVersion(j); err != nil {
				return fmt.Errorf("commit stale version %s: %w", j.TargetVersion, err)
			}
			if err := r.gc(j); err != nil {
				r.logf("upgrade: WARN gc of committed stale cut failed: %v", err)
			}
			if err := r.clearJournal(); err != nil {
				return fmt.Errorf("clear stale cut journal: %w", err)
			}
			r.recordCommittedCut(j.TargetVersion)
			r.removeAllPartials()
			j = &Journal{State: StateInit}
		} else {
			// STOPPED normally means current still names PreviousVersion, but
			// FLIP 6a may have repointed it before the process was interrupted.
			// If this stale cut is superseded, that target has not passed health
			// and must not become the fresh cut's rollback base. Restore the
			// journaled known-good version without restoring the old DB snapshot:
			// a restarted old daemon may have committed changes since STOP. The
			// target may also have run since 6a (Restart=, boot, or the postinst
			// safety net) and migrated the DB beyond PreviousVersion's reader, so
			// every path below that restarts PreviousVersion first proves it can
			// read the live DB, and fails closed otherwise.
			if j.State == StateStopped {
				current, currentErr := r.readCurrentVersion()
				if currentErr != nil {
					return fmt.Errorf("stale STOPPED recovery: read current version: %w", currentErr)
				}
				switch current {
				case j.TargetVersion:
					if err := r.restoreStaleStoppedPrevious(j); err != nil {
						return err
					}
				case j.PreviousVersion:
					// A prior recovery may have repointed current to PreviousVersion
					// but failed before daemon-reload, and the postinst safety net
					// may since have started the still-loaded target. Do not restart
					// with the stale target ExecStart; prove systemd's loaded command
					// and any running process are no longer the unverified target
					// first.
					loadedVersion, runningVersion, err := r.stoppedResumeExecutionVersions(j)
					if err != nil {
						return fmt.Errorf("stale STOPPED recovery: inspect unit execution after restoring current: %w", err)
					}
					if loadedVersion == j.TargetVersion || runningVersion == j.TargetVersion {
						if err := r.restoreStaleStoppedPrevious(j); err != nil {
							return err
						}
					} else if j.PreviousVersion != "" {
						// systemd does not name the target (it never did, or e.g.
						// a reboot loaded a restored drop-in), but a target that
						// ran after an earlier flip may still have migrated the DB.
						if err := r.requireStaleStoppedPreviousReadsDB(j, "the unit was not restarted"); err != nil {
							return err
						}
					}
				default:
					return fmt.Errorf("stale STOPPED recovery: current version %q is neither journaled previous %q nor unverified target %q; preserving journal for operator recovery",
						current, j.PreviousVersion, j.TargetVersion)
				}
			}
			// STAGED/PREFLIGHT/COPIED/VERIFIED (pure, live untouched) or
			// STOPPED with current at the known-good previous version (never
			// flipped, or restored above). Restart the unit if it was stopped,
			// sweep partials, begin anew.
			r.logf("upgrade: staged version %s differs from journaled target %s; "+
				"recovering and starting fresh", stagedVer, j.TargetVersion)
			if j.State == StateStopped {
				if j.PreviousVersion != "" {
					r.releaseUnsupportedBootBarriersForRollback(j.PreviousVersion)
				}
				if startErr := r.cfg.Sys.StartUnit(r.cfg.Unit); startErr != nil {
					// #5846: the KNOWN-GOOD daemon (current names PreviousVersion:
					// the stopped cut never flipped it, or the recovery above
					// restored it) FAILED to restart. Do NOT swallow this and fall
					// through to a fresh cut: proceeding would
					// removeAllPartials + reset the journal (destroying the
					// stale-recovery evidence) and start a NEW cut whose rollback
					// target (PreviousVersion, read from `current` below) is the very
					// version that just failed to restart — all while the control
					// plane is DOWN. Abort fail-closed: PRESERVE the stale journal
					// and partials so an operator (or the next-boot re-run) retries
					// recovery, and surface the error. This mirrors the
					// fail-closed-on-lifecycle-error posture of the sibling drain
					// paths (#5845 rolling.go / kernel_drain.go). Recovery only
					// proceeds to the fresh cut once the known-good daemon is
					// confirmed restarted (StartUnit == nil).
					return fmt.Errorf("stale-stop recovery: the known-good daemon failed "+
						"to restart after a superseded stopped cut (journaled target %s); "+
						"refusing to start a new cut with an unverified rollback target while "+
						"the control plane is down — preserving the stale journal and partials "+
						"for recovery: %w", j.TargetVersion, startErr)
				}
			}
			r.removeAllPartials()
			j = &Journal{State: StateInit}
		}
	}

	// Initialize a fresh journal entry.
	if j.State == StateInit {
		// Always validate the staged .package-version before STOP — even when
		// XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=1 waives the monotonic floor
		// comparison — so a corrupt, symlinked, or unorderable stamp fails
		// closed pre-cut instead of stranding StateStarted at COMMIT (#20475).
		packageVersion, perr := readStagedPackageVersion(srcDir)
		if perr != nil {
			return fmt.Errorf("read staged Debian package version: %w", perr)
		}
		if BinaryFloorDowngradeOverrideEnabled() {
			r.logf("WARNING binary anti-rollback floor check overridden (%s=1); allowing below-floor binary cut",
				BinaryFloorDowngradeOverrideEnv)
		} else {
			floor, ferr := loadHighWaterFloor(r.cfg.BinaryFloorPath)
			if ferr != nil {
				return fmt.Errorf("read binary anti-rollback floor: %w", ferr)
			}
			if ferr := floor.checkForward("binary upgrade target", packageVersion, "STOP"); ferr != nil {
				if cerr := r.clearJournal(); cerr != nil {
					return fmt.Errorf("%w; failed to clear INIT journal: %v", ferr, cerr)
				}
				return ferr
			}
		}
	}
	if j.State == StateInit {
		prev, perr := r.readCurrentVersion()
		if perr != nil {
			return perr
		}
		if prev != "" {
			if verr := ValidateVersionSegment(prev); verr != nil {
				return fmt.Errorf("current version (rollback target) is not a safe "+
					"path segment: %w", verr)
			}
		}
		// The rollback target RECORDED as PreviousVersion must be a genuinely
		// restorable version, not merely a nonempty basename (#6374). A
		// dangling / pathful / incomplete `current` yields a nonempty `prev`
		// above (os.Readlink succeeds on a broken link, filepath.Base strips
		// path components) yet cannot be flipped back to; recording it would let
		// a flip/start failure STOP the daemon with an unrestorable rollback
		// target and strand it offline. restorableCurrentTarget returns ver=""
		// for those corrupt layouts AND reports whether `current` was PRESENT.
		// `prev` (raw) is still used for the live-dir-replace identity guard,
		// which must protect a present-but-incomplete live dir from deletion.
		restorablePrev, prevPresent := r.restorableCurrentTarget()
		// The first-cut sanction (AllowNoRollbackFirstCut) is ONLY for a
		// GENUINELY ABSENT `current` — a real first install with no prior
		// runtime. A PRESENT-but-unrestorable `current` (dangling / pathful /
		// not-a-symlink / incomplete / I/O-unreadable) still had a rollback
		// target and it is now broken: stopping the daemon would strand it, so
		// it must REFUSE regardless of the sanction (#6374). Gate the sanction
		// on ABSENCE (!prevPresent), never on restorablePrev=="" alone.
		sanctionedFirstCut := !prevPresent && opts.AllowNoRollbackFirstCut
		// REFUSE-AT-INIT (mechanism C, Codex r2): an unsanctioned cut with no
		// rollback target must be refused BEFORE any journal is persisted. If
		// we instead let it run preflight/copy/verify and only refused at the
		// pre-STOP guard, the journal would be left at StateVerified with
		// PreviousVersion=="" — and a re-run (even after the operator re-seeds
		// versions/current as the error advises) would RESUME that stale
		// journal, never re-read `current`, and stay refused forever (stuck).
		// Refusing here writes no journal, so a post-seed re-run starts fresh,
		// reads the new `current`, and proceeds with a real rollback target.
		// Also clear any lingering on-disk journal from a just-completed
		// resume-vs-fresh recovery (which resets j in memory but does not
		// remove the stale on-disk record), so the refuse leaves a fully
		// clean state and a re-run does not re-run recovery.
		if restorablePrev == "" && !sanctionedFirstCut {
			if cerr := r.clearJournal(); cerr != nil {
				r.logf("upgrade: WARN clear stale journal on refuse: %v", cerr)
			}
			return fmt.Errorf("refuse-before-STOP: no restorable previous version to roll "+
				"back to (versions/current is absent, unreadable, not a symlink, or names a "+
				"missing/incomplete runtime) and this is not a sanctioned first cut; refusing "+
				"the %s cut because a flip/start failure would leave the daemon offline with "+
				"no recovery target. Seed the versioned runtime (xpfd seed-runtime), then "+
				"re-run the upgrade", stagedVer)
		}
		// REFUSE-AT-INIT (#1981 B-P3b OPT1, Codex r5-#2 / r6): a same-version cut
		// whose target version dir already EXISTS, is the LIVE current or the
		// rollback target, and does NOT match this cut's source generation
		// cannot be safely replaced (RemoveAll-ing a live/rollback dir mid-cut
		// violates #1967). Refuse HERE, pre-PREFLIGHT, so no journal is persisted
		// and no .dbsnap is taken — a re-run then starts fresh and re-resolves
		// the source rather than RESUMING a journal that re-refuses forever.
		//
		// "Does not match" covers BOTH a different stamp AND an ABSENT stamp (a
		// pre-#1981 live dir) when this cut pins a generation (srcGen != "").
		// The previous `existingGen != ""` exclusion left the absent-stamp live
		// case to the copyStaged backstop, which runs AFTER PREFLIGHT/.dbsnap and
		// thus re-wedged on resume (Codex r6). A legacy cut (srcGen == "") over
		// an unstamped live dir matches (existingGen == "" == srcGen) and is a
		// true resume — not refused.
		// `prev` was just read authoritatively from readCurrentVersion() above
		// (errors handled), so it IS the live `current` version here (we hold
		// the upgrade lock, so it cannot change under us). Use `prev` for the
		// live/rollback test rather than re-reading via an error-discarding
		// helper — that would return "" on a transient unreadable `current` and
		// SKIP this guard, letting the run persist a journal + take a .dbsnap
		// before refusing in copyStaged (re-introducing the wedge this guard
		// prevents). `prev` is both the rollback target AND the live current
		// here, so a single comparison covers both (Copilot r4).
		// #15186 (D05-01): bare re-run when the staged version is already the
		// live, committed version. If the pinned generation's managed binaries
		// are byte-identical to the live dir and a valid committed stamp
		// exists, there is nothing to cut: return before writing a journal or
		// a snapshot, and without STOP/START. If the bytes differ (different
		// generation, absent stamp, or any managed-binary mismatch), refuse
		// with re-version guidance only — dpkg-reconfigure always mints a new
		// generation and would be refused again, so it is not advice.
		// An unreadable live dir / stamp lookup that cannot prove identity
		// falls through to the mismatch refusal (fail closed, no journal).
		if stagedVer == prev {
			if _, statErr := os.Stat(r.versionDir(stagedVer)); statErr == nil {
				existingGen, gerr := r.readSrcGen(stagedVer)
				if gerr != nil {
					if cerr := r.clearJournal(); cerr != nil {
						r.logf("upgrade: WARN clear stale journal on same-version refuse: %v", cerr)
					}
					return fmt.Errorf("refuse-before-PREFLIGHT: cannot prove the live version dir %s matches this cut (read source-generation stamp: %v); re-stage under a DISTINCT version tag", r.versionDir(stagedVer), gerr)
				}
				sameVersionNoOp := false
				if existingGen == srcGen {
					if stamp, present, stampErr := r.readCommittedStamp(stagedVer); stampErr == nil && present && stamp != nil && stamp.Committed {
						if srcGen == "" {
							sameVersionNoOp = true
						} else if mismatch, merr := r.mismatchedManagedBinary(stagedVer, srcDir); merr == nil && mismatch == "" {
							// A sanctioned first cut records no predecessor. When the
							// operator re-runs WITH the first-cut flag, this may be the
							// flip-failure retry that must do a real STOP/flip, not a
							// no-op; only re-runs without the flag no-op here.
							sameVersionNoOp = !(stamp.Predecessor == "" && opts.AllowNoRollbackFirstCut)
						} else if merr != nil {
							r.logf("upgrade: same-version live dir %s cannot be proven identical to pinned generation %q: %v", r.versionDir(stagedVer), srcGen, merr)
						}
					}
				}
				if sameVersionNoOp {
					if cerr := r.clearJournal(); cerr != nil {
						r.logf("upgrade: WARN clear stale journal on already-live no-op: %v", cerr)
					}
					r.logf("upgrade: already at %s; nothing to do", stagedVer)
					// Deliberately no recordCommittedCut: this run health-confirmed
					// nothing, so it must not mint fresh committed-cut evidence
					// that could clear a pending deferred-status record (#12143).
					return nil
				}
				// Sanctioned first-cut retry (see above): fall through to a
				// real fresh cut rather than refusing the only sanctioned path.
				// sanctionedFirstCut is false here (current is present, so the
				// INIT sanction gate above does not apply); the retry carries
				// the invocation flag itself (TestFlipFailure_FirstCutRestartsDaemon).
				if !(existingGen == srcGen && opts.AllowNoRollbackFirstCut) {
					if cerr := r.clearJournal(); cerr != nil {
						r.logf("upgrade: WARN clear stale journal on live-dir-replace refuse: %v", cerr)
					}
					return fmt.Errorf("refuse-before-PREFLIGHT: cannot replace the live/rollback "+
						"version dir %s (its bytes come from source generation %q but this cut pins "+
						"%q); re-stage under a DISTINCT version tag", r.versionDir(stagedVer), existingGen, srcGen)
				}
			}
		}
		// REFUSE-AT-INIT: prove the staged binary can read the live config DB
		// before persisting STAGED. Otherwise a clean envelope refusal would
		// leave an in-flight journal that blocks operator rollback.
		if err := r.validateForwardEnvelopeCompatibility(stagedVer, stagedXpfd); err != nil {
			refusal := &forwardEnvelopeGateRefusal{phase: "PREFLIGHT", err: err}
			if cerr := r.clearJournal(); cerr != nil {
				r.logf("upgrade: WARN clear stale journal on envelope refuse: %v", cerr)
				return fmt.Errorf("%w; failed to clear stale journal: %v", refusal, cerr)
			}
			return refusal
		}
		j.TargetVersion = stagedVer
		// Record the RESTORABLE current, not the raw basename: a dangling /
		// pathful / incomplete `current` must be recorded as "" (no rollback
		// target), which the refuse-before-STOP guard above already required
		// for an unsanctioned cut (#6374).
		j.PreviousVersion = restorablePrev
		j.StartedAtUnixNano = r.cfg.Sys.Now().UnixNano()
		// Pin the source generation NOW (#1981 Option B, B-P3): the cut copies
		// from staged-gen/<SourceGeneration>/ — the resolved DIRECTORY, never
		// re-reading current-gen — so a concurrent publish that advances
		// current-gen cannot redirect this in-flight cut. srcGen is "" only on
		// the pre-#1981 legacy-staged fallback (no published generation exists
		// yet on a freshly-seeded host whose seed predates B); in that case the
		// copy reads live staged/, the documented one-hop bootstrap window.
		j.SourceGeneration = srcGen
		// Record the sanctioned-first-cut decision NOW (#1964 mechanism C,
		// Codex r1): a no-previous cut is sanctioned only when the caller
		// passes AllowNoRollbackFirstCut. Persisting it means a crash-resume
		// PAST the STOP step (where the refuse guard no longer re-runs) still
		// honors the original sanction, and recoverFromFlipFailure can prove
		// the empty-previous flip-failure restart is legitimate.
		// Persist the sanction ONLY for a genuinely-absent `current`
		// (sanctionedFirstCut == !prevPresent && AllowNoRollbackFirstCut). A
		// present-but-unrestorable `current` already refused above, so it never
		// reaches here; gating on sanctionedFirstCut (not restorablePrev=="")
		// makes that explicit and guarantees FirstCutSanctioned is set only for
		// a real first install — never for a broken rollback target that a
		// crash-resume could then wave through the pre-STOP guard (#6374).
		if sanctionedFirstCut {
			j.FirstCutSanctioned = true
		}
		if err := r.transition(j, StateStaged); err != nil {
			return err
		}
	}

	// Idempotent no-op: target already live and committed. Backfill the
	// commit record too, covering a crash from a pre-record COMMITTED journal.
	if j.State == StateCommitted {
		r.logf("upgrade: version %s already committed; nothing to do", j.TargetVersion)
		if err := r.advanceBinaryFloor(j); err != nil {
			return fmt.Errorf("persist anti-rollback floor for resumed version %s: %w", j.TargetVersion, err)
		}
		if err := r.stampCommittedVersion(j); err != nil {
			return fmt.Errorf("persist commit record for resumed version %s: %w", j.TargetVersion, err)
		}
		if err := r.clearJournal(); err != nil {
			return err
		}
		r.recordCommittedCut(j.TargetVersion)
		return nil
	}

	// #14720/#16765: if this cut re-stages the live version's committed
	// predecessor, preserve its committed stamp + DB snapshot BEFORE
	// PREFLIGHT. PREFLIGHT (and the #6556 resume re-snapshot below, and the
	// cut-boundary re-snapshot after STOP) all rewrite .<TargetVersion>.dbsnap
	// from the live DB; a backup taken afterwards would preserve the
	// wrong-era DB, and the existence-only restore kept it (#16765). The
	// backup is restored unconditionally on every failure arm below.
	var predecessorBackup *predecessorStampBackup
	if !j.State.atLeast(StateStopped) {
		var backupErr error
		predecessorBackup, backupErr = r.backupCommittedPredecessor(j, j.TargetVersion)
		if backupErr != nil {
			return fmt.Errorf("backup committed predecessor: %w", backupErr)
		}
		if predecessorBackup != nil {
			predecessorBackup.stashImmune = true
			// Single invocation-scoped owner (#19840): dispose any unconsumed
			// .predbak-* tree on ordinary/journal-error exits while keeping
			// backups explicitly retained after a failed restore (#19839).
			defer r.closePredecessorBackup(predecessorBackup)
		}
	}

	// ---- PREFLIGHT (pure) ----
	if !j.State.atLeast(StatePreflight) {
		if err := r.preflight(j, predecessorBackup); err != nil {
			var restoreErr error
			if predecessorBackup != nil {
				restoreErr = r.restoreCommittedPredecessorBackup(predecessorBackup)
			}
			if isForwardEnvelopeGateRefusal(err) {
				if cerr := r.clearJournal(); cerr != nil {
					r.logf("upgrade: WARN clear journal on resumed envelope refuse: %v", cerr)
					return wrapPredecessorRestoreError(
						fmt.Errorf("preflight: %w; failed to clear refusal journal: %v", err, cerr),
						predecessorBackup, restoreErr)
				}
			}
			return wrapPredecessorRestoreError(fmt.Errorf("preflight: %w", err), predecessorBackup, restoreErr)
		}
		if err := r.transition(j, StatePreflight); err != nil {
			return err
		}
	} else if !j.State.atLeast(StateStopped) {
		// #6556: a RESUMED cut must not carry the config-DB snapshot taken at
		// the ORIGINAL preflight.
		//
		// PREFLIGHT, COPY and VERIFY are pure (state.go invariants): the daemon
		// stays LIVE and accepting commits across them. So an interruption
		// anywhere in that span opens a window in which the operator can commit
		// -- and does not even know a cut is pending, since the upgrade lock is
		// NOT held across the interruption (runner.go: "the journal is durable;
		// the host-wide lock ... is NOT held across a crash"). Resuming on the
		// old snapshot means a later auto-rollback restores the pre-interruption
		// DB and SILENTLY reverts every commit made in that window.
		//
		// The code already documented this exact hazard for its sibling and
		// closed it there only: cleanupFailedVerifyCopy rewinds a verify failure
		// to INIT and clears DBSnapshotPath precisely because "the daemon stays
		// LIVE across a verify failure (verify is pure), so an operator may
		// change the config DB before the retry" (#1967, deepened by #1981).
		// A resumed cut is the same argument with a crash in place of a verify
		// failure.
		//
		// This preflight-resume snapshot is intentionally limited to
		// PREFLIGHT/COPY/VERIFY: STOPPED is the cut boundary, and once FLIP
		// repoints versions/current the new daemon may already have migrated
		// the DB. The STOPPED-resume path below resolves current plus systemd's
		// loaded ExecStart and running MainPID executable: in non-contradictory
		// combinations it keeps the unit stopped, refreshes the snapshot when
		// current still names PreviousVersion or either execution signal names
		// PreviousVersion (even when current already names the target), and
		// preserves the original snapshot otherwise.
		if err := r.snapshotConfigDB(j, predecessorBackup); err != nil {
			var restoreErr error
			if predecessorBackup != nil {
				restoreErr = r.restoreCommittedPredecessorBackup(predecessorBackup)
			}
			return wrapPredecessorRestoreError(
				fmt.Errorf("resume: re-snapshot config DB: %w", err),
				predecessorBackup, restoreErr)
		}
		// Persist immediately: DBSnapshotPath and AdvancedStateFloor can BOTH
		// change here (a DB deleted during the window flips AdvancedStateFloor
		// to false), and a crash between the re-snapshot and the next
		// transition must not leave the journal describing the snapshot this
		// call just replaced.
		if err := r.saveJournal(j); err != nil {
			return fmt.Errorf("resume: persist re-snapshotted journal: %w", err)
		}
		r.logf("upgrade: resumed at %s; re-took the config-DB snapshot so a later "+
			"rollback cannot revert commits made during the interruption", j.State)
	}

	// ---- COPY (pure) ----
	if !j.State.atLeast(StateCopied) {
		if err := r.copyStaged(j, predecessorBackup); err != nil {
			r.discardPredecessorBackup(predecessorBackup)
			return fmt.Errorf("copy: %w", err)
		}
		if err := r.transition(j, StateCopied); err != nil {
			return err
		}
	}
	// COPY is complete in this run, or the persisted state says a previous
	// run completed it. From this point onward the cut-boundary snapshot is
	// this cut's rollback source and must not be replaced by the predecessor
	// backup (#17817).
	if predecessorBackup != nil {
		predecessorBackup.stashImmune = false
	}

	// ---- VERIFY (pure) ----
	if !j.State.atLeast(StateVerified) {
		if err := r.verify(j); err != nil {
			// A REJECT or verify failure leaves live state untouched. Clean up
			// the just-copied versions/<ver> so a same-version retry recopies
			// a corrected staged binary instead of re-verifying the stale
			// failing copy (#1967 verify-fail cleanup). A committed
			// predecessor re-staged as the target is NOT cleaned up: it is
			// the live version's rollback target (#14720).
			restoreErr := r.cleanupFailedVerifyCopy(j, predecessorBackup)
			return wrapPredecessorRestoreError(fmt.Errorf("verify-dataplane: %w", err), predecessorBackup, restoreErr)
		}
		if err := r.transition(j, StateVerified); err != nil {
			return err
		}
	}

	// ---- REFUSE-BEFORE-STOP (mechanism C, plan §8 inv. C) ----
	// The UNCONDITIONAL pre-STOP invariant: never proceed into a STOP/FLIP/
	// START path for a cut with no restorable target (PreviousVersion=="")
	// unless it is an explicitly sanctioned no-rollback first cut.
	//
	// This check is NOT gated on the cut not-yet-having-stopped (Copilot r2):
	// a corrupted / hand-edited / older-version journal that resumes at
	// StateStopped (or later) with PreviousVersion=="" AND
	// FirstCutSanctioned==false would otherwise sail past STOP straight into
	// FLIP/START, silently completing an UNSANCTIONED no-rollback cut. By
	// evaluating it on every Run — even a post-STOP resume — an unsanctioned
	// empty-previous cut is always refused, while a legitimately sanctioned
	// resume passes (its FirstCutSanctioned was persisted at INIT). With the
	// #1964 seed/migration PreviousVersion is non-empty on every field host,
	// so this fires only on an unexpected loss of the rollback target.
	//
	// Sanctioned either by THIS invocation's flag or by the persisted journal
	// decision from the original run (so a crash-resume re-entering without
	// the flag is still honored).
	//
	// REVALIDATE the persisted rollback target (#6374). The sanction is
	// ASYMMETRIC by design, and — like the INIT gate — is honored ONLY when
	// `current` is genuinely absent RIGHT NOW, never for a present-but-corrupt
	// one:
	//
	//   - j.PreviousVersion == "" is the recorded-empty case (a genuinely
	//     absent `current` at INIT). It is refused UNLESS sanctioned AND
	//     `current` is STILL genuinely absent at resume. The sanction alone is
	//     NOT enough: re-resolve `current` here and refuse if it is now
	//     present-but-unrestorable (dangling / not-a-symlink / incomplete / I/O
	//     error) even under a persisted OR invocation sanction. This mirrors the
	//     INIT gate onto the symmetric resume path (Codex r3) and defends
	//     against a poisoned pre-#6374 journal whose FirstCutSanctioned=true was
	//     set for a present-but-corrupt current, or a `current` that corrupted
	//     after a genuinely-sanctioned INIT. A `current` that resolves to a
	//     RESTORABLE version (ver != "" — e.g. a post-flip first-cut resume
	//     whose flip already pointed `current` at the target) is NOT corrupt and
	//     must still proceed, so the guard keys on "present AND unrestorable",
	//     not merely "present".
	//   - j.PreviousVersion != "" means a rollback target WAS recorded. It must
	//     still be restorable NOW: a journal written by an older (pre-#6374) run
	//     could carry a dangling basename, or the dir could have been damaged /
	//     GC'd between INIT and this resume. If it is no longer restorable there
	//     IS a broken rollback target, and a STOP followed by a rollback flip to
	//     the missing runtime would strand the daemon offline — so REFUSE
	//     regardless of any first-cut sanction. The sanction is for a
	//     genuinely-absent first install, NEVER a broken recorded target.
	//
	// Sanctioned either by THIS invocation's flag or by the persisted journal
	// decision from the original run (so a crash-resume re-entering without the
	// flag is still honored).
	sanctioned := opts.AllowNoRollbackFirstCut || j.FirstCutSanctioned
	refuseNoTarget := false
	switch {
	case j.PreviousVersion == "":
		// Re-resolve `current` at resume time; a sanction proceeds only if
		// `current` is genuinely absent (or already points at a restorable
		// version), never if it is present-but-corrupt.
		curVer, curPresent := r.restorableCurrentTarget()
		currentPresentButBroken := curPresent && curVer == ""
		if currentPresentButBroken {
			r.logf("upgrade: resumed empty-previous cut but `current` is present and " +
				"NOT restorable; refusing before STOP regardless of any first-cut " +
				"sanction (#6374)")
		}
		refuseNoTarget = !sanctioned || currentPresentButBroken
	default:
		if verr := r.validateRestorableVersion(j.PreviousVersion); verr != nil {
			r.logf("upgrade: recorded rollback target %s is not restorable before "+
				"STOP: %v; refusing regardless of any first-cut sanction (#6374)",
				j.PreviousVersion, verr)
			refuseNoTarget = true
		}
	}
	if j.State.atLeast(StateStaged) && refuseNoTarget {
		restoreErr := r.restoreCommittedPredecessorBackup(predecessorBackup)
		return wrapPredecessorRestoreError(fmt.Errorf("refuse-before-STOP: no restorable previous version to roll "+
			"back to (versions/current is absent, unreadable, or names a "+
			"missing/incomplete runtime) and this is not a sanctioned first cut; "+
			"refusing to proceed past STOP for the %s cut because a flip/start failure "+
			"would leave the daemon offline with no recovery target. Re-seed the "+
			"versioned runtime (xpfd seed-runtime), then re-run the upgrade", j.TargetVersion), predecessorBackup, restoreErr)
	}
	// ---- KERNEL-ARM RE-STAMP PRE-STOP GATE (#15170, B17-01) ----
	// Probe the #6639 6d re-stamp BEFORE STOP on every Run that has not yet
	// stopped — fresh and pre-STOP resumes alike. A corrupt/unreadable
	// kernel journal (or an ARMED gate binary that is not usable) refuses
	// here with the daemon live; without this gate the same condition was
	// discovered at 6d, after STOP, and the rollback re-flip hit it again.
	if !j.State.atLeast(StateStopped) {
		if err := r.validateKernelArmRestampPreStop(j); err != nil {
			restoreErr := r.restoreCommittedPredecessorBackup(predecessorBackup)
			return wrapPredecessorRestoreError(err, predecessorBackup, restoreErr)
		}
	}
	if !j.State.atLeast(StateStopped) {
		if err := r.validateForwardEnvelopeCompatibility(j.TargetVersion,
			filepath.Join(r.versionDir(j.TargetVersion), "xpfd")); err != nil {
			refusal := &forwardEnvelopeGateRefusal{phase: "STOP", err: err}
			if cerr := r.clearJournal(); cerr != nil {
				r.logf("upgrade: WARN clear journal on pre-STOP envelope refuse: %v", cerr)
				restoreErr := r.restoreCommittedPredecessorBackup(predecessorBackup)
				return wrapPredecessorRestoreError(
					fmt.Errorf("%w; failed to clear refusal journal: %v", refusal, cerr),
					predecessorBackup, restoreErr)
			}
			restoreErr := r.restoreCommittedPredecessorBackup(predecessorBackup)
			return wrapPredecessorRestoreError(refusal, predecessorBackup, restoreErr)
		}
		// #19531 pre-STOP active-unit re-check: closes the TOCTOU window where
		// an operator stops/disables xpfd during PREFLIGHT/COPY/VERIFY. Runs
		// before stampInFlightVersion and StopUnit so live state and any
		// reused predecessor stamp remain untouched on refusal. Clear the
		// persisted StateVerified journal (and any orphan non-live target
		// .dbsnap once the journal is cleared) so neither operator rollback nor
		// a subsequent fresh cut is wedged on stale state (#12177 pattern).
		if opts.RequireUnitActive && !opts.UnitAlreadyStopped {
			if err := r.requireUnitActiveBeforeStop("pre-STOP"); err != nil {
				if cerr := r.clearJournal(); cerr != nil {
					r.logf("upgrade: WARN clear journal on pre-STOP unit-active refuse: %v", cerr)
					restoreErr := r.restoreCommittedPredecessorBackup(predecessorBackup)
					return wrapPredecessorRestoreError(
						fmt.Errorf("%w; failed to clear refusal journal: %v", err, cerr),
						predecessorBackup, restoreErr)
				}
				restoreErr := r.restoreCommittedPredecessorBackup(predecessorBackup)
				if predecessorBackup == nil && j.TargetVersion != "" {
					if cur, curErr := r.readCurrentVersion(); curErr == nil &&
						j.TargetVersion != cur && j.TargetVersion != j.PreviousVersion {
						_ = os.RemoveAll(filepath.Join(r.cfg.VersionsDir, "."+j.TargetVersion+".dbsnap"))
					}
				}
				return wrapPredecessorRestoreError(err, predecessorBackup, restoreErr)
			}
		}
		// A committed predecessor reused as the staged target remains a
		// rollback candidate until the final live-DB gate passes.
		predecessorStamp, stampErr := r.committedPredecessorStamp(j, j.TargetVersion)
		if stampErr != nil {
			r.discardPredecessorBackup(predecessorBackup)
			return fmt.Errorf("check committed predecessor stamp: %w", stampErr)
		}
		if predecessorStamp != nil {
			if err := r.stampInFlightVersion(j.TargetVersion); err != nil {
				r.discardPredecessorBackup(predecessorBackup)
				return fmt.Errorf("mark version %s non-committed after pre-STOP check: %w",
					j.TargetVersion, err)
			}
		}
	}
	resumingStopped := j.State == StateStopped
	// #16796 boundary (immediately before STOP): the last abortable
	// point. Past here StopUnit runs and any pending signal defers.
	if !j.State.atLeast(StateStopped) {
		if sig, abort := opts.SignalGuard.MayAbort(!stopAttempted); abort {
			r.discardPredecessorBackup(predecessorBackup)
			return fmt.Errorf("upgrade: aborted by %s before STOP; the daemon was not stopped (#16796)", sig)
		}
	}
	// ---- STOP + CUT-BOUNDARY DB SNAPSHOT (live mutation #1) ----
	//
	// PREFLIGHT, COPY and VERIFY all run while the old daemon is live, so a
	// commit can land after PREFLIGHT's snapshot even on an uninterrupted run.
	// Stop the daemon first, then re-take the snapshot while it cannot accept
	// another commit. Do not move the snapshot later: FLIP/START may migrate
	// the DB to a format the previous binary cannot read.
	if !j.State.atLeast(StateStopped) {
		stoppedByRun := false
		if !opts.UnitAlreadyStopped {
			wasActive, activeErr := r.cfg.Sys.UnitActive(r.cfg.Unit)
			if activeErr != nil {
				// Indeterminate active probe: conservatively treat StopUnit as
				// having stopped a live unit so cut-boundary failure recovery
				// does not strand a previously running daemon.
				wasActive = true
				r.logf("upgrade: WARN probe %s active state before STOP failed (%v); assuming active for boundary-failure recovery", r.cfg.Unit, activeErr)
			}
			r.logf("upgrade: stopping %s before cut-boundary snapshot and flip", r.cfg.Unit)
			stopAttempted = true
			if err := r.cfg.Sys.StopUnit(r.cfg.Unit); err != nil {
				r.discardPredecessorBackup(predecessorBackup)
				return fmt.Errorf("stop unit: %w", err)
			}
			stoppedByRun = wasActive
		}
		restartAfterBoundaryFailure := func(cause error) error {
			if !stoppedByRun {
				return cause
			}
			if err := r.cfg.Sys.StartUnit(r.cfg.Unit); err != nil {
				return fmt.Errorf("%w; restart old daemon after cut-boundary failure: %v", cause, err)
			}
			r.logf("upgrade: restarted old daemon after cut-boundary failure")
			return cause
		}
		if err := r.snapshotConfigDB(j, predecessorBackup); err != nil {
			return restartAfterBoundaryFailure(fmt.Errorf("cut-boundary snapshot config DB: %w", err))
		}
		if err := r.saveJournal(j); err != nil {
			return restartAfterBoundaryFailure(fmt.Errorf("cut-boundary persist DB snapshot: %w", err))
		}
		r.logf("upgrade: captured cut-boundary config-DB snapshot after STOP")
		prevState := j.State
		if err := r.transition(j, StateStopped); err != nil {
			if isPostRenameJournalError(err) {
				// Ambiguous publication (#19837): the STOPPED journal rename
				// landed visibly on disk and only its parent-directory fsync
				// failed. Do not flip with unproven durability and do not
				// blindly restart the old daemon against a visibly landed
				// STOPPED journal; leave the unit stopped and journal at
				// STOPPED so a subsequent Run resumes cleanly.
				r.logf("upgrade: WARN STOPPED journal rename landed with unproven directory durability (%v); leaving unit stopped at STOPPED for recovery", err)
				return fmt.Errorf("cut-boundary persist STOPPED journal (post-rename sync unproven; unit left stopped at STOPPED): %w", err)
			}
			// Definitive pre-rename publication failure (#19837): the on-disk
			// journal was not replaced and remains at prevState (pre-STOP).
			// Restore the in-memory phase and restart the old daemon only when
			// this invocation stopped a previously active unit.
			j.State = prevState
			return restartAfterBoundaryFailure(fmt.Errorf("cut-boundary persist STOPPED journal: %w", err))
		}
	}
	// STOPPED is durable before FLIP, but it is not proof that the daemon
	// stayed down across an interruption: an enabled old unit may start again
	// on reboot or by an external restart. Resolve current, systemd's loaded
	// ExecStart, and the running MainPID executable. A daemon-reload changes
	// loaded ExecStart but does not replace an already-running old daemon.
	// Either old signal requires a fresh snapshot; target execution means the
	// target may have migrated DB and the original snapshot must be preserved.
	if resumingStopped {
		currentVersion, err := r.readCurrentVersion()
		if err != nil {
			return fmt.Errorf("resume STOPPED: read current version: %w", err)
		}
		execStartVersion, runningVersion, err := r.stoppedResumeExecutionVersions(j)
		if err != nil {
			return err
		}
		if opts.UnitAlreadyStopped && runningVersion != "" {
			return fmt.Errorf("resume STOPPED: caller marked unit already stopped but MainPID still runs %s; verify it is inactive before retrying",
				runningVersion)
		}

		stoppedByResume := false
		restorePreviousExecStartBeforeRestart := false
		stopForResume := func() error {
			if opts.UnitAlreadyStopped {
				return nil
			}
			r.logf("upgrade: re-stopping %s on STOPPED resume before flip", r.cfg.Unit)
			if err := r.cfg.Sys.StopUnit(r.cfg.Unit); err != nil {
				return fmt.Errorf("resume STOPPED: stop unit before flip: %w", err)
			}
			stoppedByResume = true
			return nil
		}
		restartOldAfterSnapshotFailure := func(cause error) error {
			if !stoppedByResume {
				return cause
			}
			if restorePreviousExecStartBeforeRestart {
				if err := r.writeUnitDropin(j.PreviousVersion); err != nil {
					return fmt.Errorf("%w; old ExecStart restore failed and unit remains stopped: %v",
						cause, err)
				}
				if err := r.cfg.Sys.DaemonReload(); err != nil {
					return fmt.Errorf("%w; old ExecStart reload failed and unit remains stopped: %v",
						cause, err)
				}
			}
			if err := r.cfg.Sys.StartUnit(r.cfg.Unit); err != nil {
				return fmt.Errorf("%w; restart old daemon after STOPPED-resume snapshot failure: %v",
					cause, err)
			}
			r.logf("upgrade: restarted old daemon after STOPPED-resume snapshot failure")
			return cause
		}
		refreshSnapshot := func() error {
			if err := r.snapshotConfigDB(j, predecessorBackup); err != nil {
				return restartOldAfterSnapshotFailure(
					fmt.Errorf("resume STOPPED: fresh cut-boundary snapshot config DB: %w", err))
			}
			if err := r.saveJournal(j); err != nil {
				return restartOldAfterSnapshotFailure(
					fmt.Errorf("resume STOPPED: persist fresh cut-boundary snapshot: %w", err))
			}
			r.logf("upgrade: refreshed the cut-boundary config-DB snapshot after ensuring the unit is stopped")
			return nil
		}

		switch {
		case currentVersion == j.PreviousVersion:
			if j.TargetVersion != j.PreviousVersion &&
				(execStartVersion == j.TargetVersion || runningVersion == j.TargetVersion) {
				return fmt.Errorf("resume STOPPED: versions/current names previous version %q but unit execution names target %q; inspect the journal and unit state, restore a known-good runtime, then retry without deleting the journal or snapshot",
					currentVersion, j.TargetVersion)
			}
			if err := stopForResume(); err != nil {
				return err
			}
			if err := refreshSnapshot(); err != nil {
				return err
			}
		case currentVersion == j.TargetVersion:
			if j.PreviousVersion != j.TargetVersion &&
				execStartVersion == j.PreviousVersion && runningVersion == j.TargetVersion {
				return fmt.Errorf("resume STOPPED: current and running executable name target %q but loaded ExecStart still pins previous %q; inspect the journal and unit state, restore a known-good runtime, then retry without deleting the journal or snapshot",
					j.TargetVersion, j.PreviousVersion)
			}
			if j.PreviousVersion != j.TargetVersion &&
				(execStartVersion == j.PreviousVersion || runningVersion == j.PreviousVersion) {
				r.logf("upgrade: current names target %s but the loaded or running unit still uses previous %s; refreshing the cut-boundary snapshot",
					j.TargetVersion, j.PreviousVersion)
				restorePreviousExecStartBeforeRestart =
					runningVersion == j.PreviousVersion && execStartVersion != j.PreviousVersion
				if err := stopForResume(); err != nil {
					return err
				}
				if err := refreshSnapshot(); err != nil {
					return err
				}
			} else {
				// FLIP may have completed substeps before the interruption.
				// Preserve the original rollback snapshot because the target
				// may already have migrated the DB.
				if err := stopForResume(); err != nil {
					return fmt.Errorf("resume STOPPED after FLIP began: %w", err)
				}
			}
		default:
			return fmt.Errorf("resume STOPPED: current version %q is neither recorded previous version %q nor target version %q; inspect versions/current and the loaded unit ExecStart, restore a known-good runtime, then retry without deleting the journal or snapshot",
				currentVersion, j.PreviousVersion, j.TargetVersion)
		}
	}

	// ---- FLIP (live mutation #2; three journaled-idempotent substeps) ----
	// A flip failure leaves the unit STOPPED (the STOP step above already
	// ran). The daemon must not be left offline (AGY-5): recover by rolling
	// back to the previous version, or — for a sanctioned first cut with no
	// previous version — by restarting the first-install binary already
	// present in versions/current (the flip's 6a current-repoint is the only
	// substep that could have run; current still resolves to a launchable
	// version either way).
	r.logDeferredSignal(opts.SignalGuard, "FLIP")
	if !j.State.atLeast(StateFlipped) {
		if err := r.flip(j.TargetVersion); err != nil {
			r.discardPredecessorBackup(predecessorBackup)
			return r.recoverFromFlipFailure(j, opts, err)
		}
		if err := r.transition(j, StateFlipped); err != nil {
			return err
		}
	}

	// ---- START ----
	if !j.State.atLeast(StateStarted) {
		// C3 (diagnostic): confirm the flipped-in version dir is still
		// complete before StartUnit (#1967). A concurrent GC or disk event in
		// the FLIP->START window could remove versions/<ver>/xpfd, making
		// systemd exec a missing binary. The outcome is ALREADY covered by the
		// START-failure auto-rollback below (a missing ExecStart fails the
		// start), so this is not a new correctness path — it only converts an
		// opaque systemd "exec format/no such file" into a clear, actionable
		// error and lets the rollback fire from a known cause. Routed through
		// the SAME firstNonNil/rollback machinery so HA semantics are
		// unchanged.
		preStartErr := r.versionDirComplete(j.TargetVersion)
		// A StartUnit exec failure is treated the SAME as an unhealthy
		// start (AGY r3 Medium): the binary is already flipped-in, so a
		// failure to start leaves the daemon OFFLINE unless we roll back.
		// Both the start-exec error and the health error route through the
		// standalone auto-rollback (or surface for operator-driven HA
		// rollback when SkipStartHealthRollback is set).
		var startErr error
		if preStartErr != nil {
			// Skip the doomed StartUnit; surface the concrete missing-binary
			// cause and let the shared failure path roll back.
			startErr = preStartErr
		} else {
			startErr = r.cfg.Sys.StartUnit(r.cfg.Unit)
		}
		var healthErr error
		if startErr == nil {
			healthErr = r.cfg.Sys.HelperHealthy(j.TargetVersion, r.cfg.StartHealthDeadline)
		}
		if failErr := firstNonNil(startErr, healthErr); failErr != nil {
			if opts.SkipStartHealthRollback {
				r.discardPredecessorBackup(predecessorBackup)
				return fmt.Errorf("new version %s failed to come up after flip (HA: "+
					"rollback is operator-driven): %w", j.TargetVersion, failErr)
			}
			r.logf("upgrade: new version %s failed to come up after start (%v); AUTO-ROLLBACK",
				j.TargetVersion, failErr)
			if rbErr := r.rollback(j); rbErr != nil {
				r.discardPredecessorBackup(predecessorBackup)
				return fmt.Errorf("new version failed (%v) AND rollback failed: %w", failErr, rbErr)
			}
			r.discardPredecessorBackup(predecessorBackup)
			return fmt.Errorf("new version %s failed to come up; rolled back to %s: %w",
				j.TargetVersion, j.PreviousVersion, failErr)
		}
		if err := r.transition(j, StateStarted); err != nil {
			return err
		}
	}

	// ---- COMMIT ----
	// Persist the commit/predecessor record before GC so retention ranks
	// versions by committed history rather than mutable directory mtimes.
	if err := r.advanceBinaryFloor(j); err != nil {
		return fmt.Errorf("commit version %s: %w", j.TargetVersion, err)
	}
	if err := r.stampCommittedVersion(j); err != nil {
		return fmt.Errorf("commit version %s: %w", j.TargetVersion, err)
	}
	if err := r.gc(j); err != nil {
		// GC failure is non-fatal to the cut-over (the new version is live
		// and healthy); log and proceed.
		r.logf("upgrade: WARN gc failed: %v", err)
	}
	if err := r.transition(j, StateCommitted); err != nil {
		return err
	}
	r.logf("upgrade: committed version %s", j.TargetVersion)
	if err := r.clearJournal(); err != nil {
		return err
	}
	r.recordCommittedCut(j.TargetVersion)
	r.discardPredecessorBackup(predecessorBackup)
	if sig, pending := opts.SignalGuard.Pending(); pending {
		r.logf("upgrade: cut committed; deferred %s now honoured — exiting so the operator interrupt takes effect with the daemon running (#16796)", sig)
		return &cutCommittedDeferredError{err: fmt.Errorf("upgrade: cut to %s committed, then honoured deferred %s (#16796)", j.TargetVersion, sig)}
	}
	return nil
}

// requireUnitActiveBeforeStop checks Sys.UnitActive for the #19531
// RequireUnitActive pre-STOP guard. Definitive inactivity returns
// ErrUnitInactiveBeforeStop (exit 4, intentional stage-only); probe errors
// fail closed with ErrUnitActiveProbeFailed (exit 5, durable cut-failed
// without restarting an unverified unit).
func (r *Runner) requireUnitActiveBeforeStop(phase string) error {
	active, err := r.cfg.Sys.UnitActive(r.cfg.Unit)
	if err != nil {
		return fmt.Errorf("%w (%s): cannot verify %s.service active state (%w); "+
			"failing closed without stopping or starting the unit",
			ErrUnitActiveProbeFailed, phase, r.cfg.Unit, err)
	}
	if !active {
		return fmt.Errorf("%w (%s): %s.service is inactive; "+
			"refusing automated cut-over to avoid starting an administratively stopped/disabled daemon",
			ErrUnitInactiveBeforeStop, phase, r.cfg.Unit)
	}
	return nil
}

// restoreStaleStoppedPrevious returns a superseded STOPPED cut whose unit may
// execute its unverified target (current, loaded ExecStart, or MainPID names
// it) to the journaled known-good PreviousVersion before recovery restarts the
// unit. The stale cut-boundary snapshot is deliberately not restored: a
// restarted old daemon may have committed since STOP. The live DB must instead
// remain readable by PreviousVersion. That is proven before the stop, so a
// refusal leaves the unit untouched, and again after it, because a running
// target can commit a newer envelope until it is stopped.
func (r *Runner) restoreStaleStoppedPrevious(j *Journal) error {
	if j.PreviousVersion == "" {
		return fmt.Errorf("stale STOPPED recovery: unit state names unverified target %s but journal has no known-good previous version; refusing to start a fresh cut",
			j.TargetVersion)
	}
	if err := r.validateRestorableVersion(j.PreviousVersion); err != nil {
		return fmt.Errorf("stale STOPPED recovery: known-good previous version %s is not restorable: %w",
			j.PreviousVersion, err)
	}
	if err := r.requireStaleStoppedPreviousReadsDB(j, "the unit was not stopped"); err != nil {
		return err
	}
	if err := r.cfg.Sys.StopUnit(r.cfg.Unit); err != nil {
		return fmt.Errorf("stale STOPPED recovery: stop unit before restoring known-good version %s: %w",
			j.PreviousVersion, err)
	}
	if err := r.requireStaleStoppedPreviousReadsDB(j, "the unit was stopped and is left down"); err != nil {
		return err
	}
	if err := r.flipToleratingKernelArmRestamp(j.PreviousVersion); err != nil {
		return fmt.Errorf("stale STOPPED recovery: restore known-good version %s: %w",
			j.PreviousVersion, err)
	}
	loadedVersion, runningVersion, err := r.stoppedResumeExecutionVersions(j)
	if err != nil {
		return fmt.Errorf("stale STOPPED recovery: verify known-good unit execution: %w", err)
	}
	if loadedVersion != j.PreviousVersion || runningVersion == j.TargetVersion {
		return fmt.Errorf("stale STOPPED recovery: unit execution remains unverified after restoring %s (loaded=%q running=%q); preserving journal",
			j.PreviousVersion, loadedVersion, runningVersion)
	}
	return nil
}

// requireStaleStoppedPreviousReadsDB fails closed unless the journaled
// known-good version can read the live config DB. Once FLIP 6a named the
// unverified target, systemd may have run it and it may have migrated the DB
// envelope beyond PreviousVersion's reader. Restarting PreviousVersion there
// fails closed at boot, yet the fresh cut would record it as its rollback
// target and a later rollback would report success on a DB it cannot read.
func (r *Runner) requireStaleStoppedPreviousReadsDB(j *Journal, unitState string) error {
	err := r.validateForwardEnvelopeCompatibility(j.PreviousVersion,
		filepath.Join(r.versionDir(j.PreviousVersion), "xpfd"))
	if err == nil {
		return nil
	}
	return fmt.Errorf("stale STOPPED recovery: known-good previous version %s cannot be proven to read the live config DB, which unverified target %s may have migrated (%w); refusing to restart %s (%s) and preserving current, the stale journal and partials for operator recovery",
		j.PreviousVersion, j.TargetVersion, err, j.PreviousVersion, unitState)
}

// stoppedResumeExecutionVersions resolves both the version systemd currently
// has loaded for ExecStart and the executable of its MainPID. The on-disk
// drop-in alone is insufficient: flip writes it before DaemonReload, and a
// successful reload still does not replace a previously running process.
// The base unit's sbin path follows the managed current symlink and returns
// an empty loaded version; an inactive unit returns an empty running version.
// MainPID's executable comes from /proc/<pid>/exe, which the kernel resolves
// through the sbin and current symlinks, so it has no unattributable sbin form.
func (r *Runner) stoppedResumeExecutionVersions(j *Journal) (string, string, error) {
	value, err := r.cfg.Sys.UnitExecStart(r.cfg.Unit)
	if err != nil {
		return "", "", fmt.Errorf("resume STOPPED: read loaded unit ExecStart: %w", err)
	}
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "\n") {
		return "", "", fmt.Errorf("resume STOPPED: loaded unit ExecStart %q is empty or ambiguous; inspect the unit and restore a known-good runtime before retrying",
			value)
	}
	matchesLoaded := func(binary string) bool {
		prefix := fmt.Sprintf("{ path=%s ; argv[]=%s ;", binary, binary)
		return strings.HasPrefix(value, prefix)
	}
	loadedVersion := ""
	switch {
	case j.PreviousVersion != "" && matchesLoaded(filepath.Join(r.versionDir(j.PreviousVersion), "xpfd")):
		loadedVersion = j.PreviousVersion
	case j.TargetVersion != "" && matchesLoaded(filepath.Join(r.versionDir(j.TargetVersion), "xpfd")):
		loadedVersion = j.TargetVersion
	case matchesLoaded(filepath.Join(r.cfg.SbinDir, "xpfd")):
	default:
		return "", "", fmt.Errorf("resume STOPPED: loaded unit ExecStart %q matches neither recorded previous version %q, target version %q, nor the managed sbin path; inspect the unit and restore a known-good runtime before retrying",
			value, j.PreviousVersion, j.TargetVersion)
	}

	runningExe, err := r.cfg.Sys.RunningUnitExe(r.cfg.Unit)
	if err != nil {
		return "", "", fmt.Errorf("resume STOPPED: resolve running unit executable: %w", err)
	}
	runningVersion := ""
	switch {
	case runningExe == "":
	case j.PreviousVersion != "" && runningExe == filepath.Join(r.versionDir(j.PreviousVersion), "xpfd"):
		runningVersion = j.PreviousVersion
	case j.TargetVersion != "" && runningExe == filepath.Join(r.versionDir(j.TargetVersion), "xpfd"):
		runningVersion = j.TargetVersion
	default:
		return "", "", fmt.Errorf("resume STOPPED: running unit executable %q matches neither recorded previous version %q nor target version %q; inspect the unit and restore a known-good runtime before retrying",
			runningExe, j.PreviousVersion, j.TargetVersion)
	}
	return loadedVersion, runningVersion, nil
}

// versionDirComplete reports a diagnostic error if the flipped-in version
// dir is missing a managed lockstep binary just before StartUnit (#1967 C3).
// A concurrent GC or disk event in the FLIP->START window could remove
// versions/<ver>/{xpfd,xpf-userspace-dp}, making systemd exec a missing
// binary. Returning a clear cause here (rather than relying on an opaque
// systemd exec failure) lets the caller's existing START-failure rollback
// fire from a known cause. The outcome was already covered by that rollback,
// so this is diagnostic-only — it never changes which recovery path runs.
// Returns nil when the dir is complete.
func (r *Runner) versionDirComplete(ver string) error {
	// The lockstep set (xpfd, xpf-userspace-dp) comes from the manifest SSOT
	// (#1982) rather than a hardcoded list, so it cannot silently drift from
	// the managed-binary declaration.
	for _, b := range manifest.LockstepNames() {
		p := filepath.Join(r.versionDir(ver), b)
		if _, serr := os.Stat(p); serr != nil {
			return fmt.Errorf("flipped-in version dir incomplete before start: "+
				"%s: %w (versions/%s vanished in the FLIP->START window?)", p, serr, ver)
		}
	}
	return nil
}

// envelopeCompatibleWithReader applies the same grammar and minimum-reader
// floors used by forward cuts and operator rollback.
func envelopeCompatibleWithReader(compat configstore.EnvelopeCompatibility, reader int) bool {
	return compat.FormatVersion <= reader && compat.MinReader <= reader
}

func (r *Runner) validateForwardEnvelopeCompatibility(targetVersion, targetBin string) error {
	compat, enveloped, err := configstore.ReadActiveEnvelopeHeader(r.cfg.ConfigDBDir)
	if err != nil {
		if !enveloped {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("read live config DB envelope: %w", err)
		}
		return fmt.Errorf("malformed live config DB envelope: %w", err)
	}
	if !enveloped {
		return nil
	}
	reader, err := r.cfg.Sys.EnvelopeReaderVersion(targetBin)
	if err != nil {
		return fmt.Errorf("cannot prove target %s envelope reader (live envelope v=%d min-reader=%d): %w",
			targetVersion, compat.FormatVersion, compat.MinReader, err)
	}
	if !envelopeCompatibleWithReader(compat, reader) {
		return fmt.Errorf("live config DB envelope v=%d min-reader=%d exceeds target %s reader v=%d; "+
			"booting the target would fail closed", compat.FormatVersion, compat.MinReader, targetVersion, reader)
	}
	return nil
}

// logDeferredSignal records a pending #16796 interrupt that arrived
// at/after STOP: it is NOT honoured until the run completes or rolls
// back with the unit running. Called at post-STOP boundaries so the
// deferral is visible even when the signal raced in between checks.
func (r *Runner) logDeferredSignal(g *SignalGuard, where string) {
	if sig, pending := g.Pending(); pending {
		r.logf("upgrade: %s deferred at %s: finishing START/rollback so the daemon is not left stopped (#16796)", sig, where)
	}
}

// firstNonNil returns the first non-nil error.
func firstNonNil(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// statConfigDBDir stats the pre-upgrade config-DB directory during preflight.
// It is a package var so tests can inject a non-ENOENT stat error (EACCES/
// EIO/stale mount) and exercise the #5074 fail-closed path deterministically
// without root-only permission tricks. Production is os.Stat. Only preflight
// uses this seam; the flip.go rollback-restore stats are unaffected.
var statConfigDBDir = os.Stat

type forwardEnvelopeGateRefusal struct {
	phase string
	err   error
}

func (e *forwardEnvelopeGateRefusal) Error() string {
	return fmt.Sprintf("refuse-before-%s: %v; the unit was not stopped; re-stage an "+
		"envelope-compatible target or run `xpfd upgrade --rollback "+
		"[--target <compatible-version>]` after this refusal journal is cleared", e.phase, e.err)
}

func (e *forwardEnvelopeGateRefusal) Unwrap() error { return e.err }

func isForwardEnvelopeGateRefusal(err error) bool {
	var refusal *forwardEnvelopeGateRefusal
	return errors.As(err, &refusal)
}

// preflight checks disk space (incl. the rollback DB snapshot), GCs
// eligible versions if short, and takes the pre-upgrade DB snapshot. Pure:
// no live mutation.
func (r *Runner) preflight(j *Journal, predecessorBackups ...*predecessorStampBackup) error {
	if err := r.validateForwardEnvelopeCompatibility(j.TargetVersion,
		filepath.Join(r.sourceDir(j), "xpfd")); err != nil {
		return &forwardEnvelopeGateRefusal{phase: "PREFLIGHT", err: err}
	}
	if err := fsatomic.MkdirAllDurable(r.cfg.VersionsDir, 0755); err != nil {
		return fmt.Errorf("create versions dir: %w", err)
	}
	r.removeAllPartials()

	// Size the ACTUAL copy source (the pinned generation, #1981), not live
	// staged/ — the cut copies the pinned generation into versions/<ver>
	// (Codex r5-#4b).
	stagedSize, err := dirSize(r.sourceDir(j))
	if err != nil {
		return fmt.Errorf("size staged: %w", err)
	}

	// Classify the pre-upgrade config-DB directory ONCE, FAIL-CLOSED (#5074).
	// The DB snapshot underpins binary+DB-atomic rollback: if a transient or
	// permission stat error (EACCES/EIO/stale mount) were misread as "DB
	// absent", the cut would proceed with DBSnapshotPath empty and a later
	// rollback would have no pre-upgrade DB to restore. Branch the stat
	// EXPLICITLY: nil -> present (snapshot below); os.IsNotExist -> the only
	// legitimate skip; ANY OTHER error -> abort the pure preflight before any
	// live mutation.
	var dbSize uint64
	if _, serr := statConfigDBDir(r.cfg.ConfigDBDir); serr == nil {
		// A present DB must be sized for the space check. A walk error here
		// (EIO on a subfile, EACCES on a subdir) is a real storage fault and
		// must be surfaced, never silently treated as size 0.
		if dbSize, err = dirSize(r.cfg.ConfigDBDir); err != nil {
			return fmt.Errorf("size config DB %s: %w", r.cfg.ConfigDBDir, err)
		}
	} else if !os.IsNotExist(serr) {
		return fmt.Errorf("stat config DB %s: %w", r.cfg.ConfigDBDir, serr)
	}

	need := stagedSize + dbSize + r.cfg.DiskMarginBytes

	free, err := r.cfg.Sys.FreeBytes(r.cfg.VersionsDir)
	if err != nil {
		return fmt.Errorf("statfs versions dir: %w", err)
	}
	if free < need {
		r.logf("upgrade: preflight short on space (free=%d need=%d); GC-before-copy", free, need)
		if err := r.gc(j); err != nil {
			r.logf("upgrade: WARN gc-before-copy failed: %v", err)
		}
		free, err = r.cfg.Sys.FreeBytes(r.cfg.VersionsDir)
		if err != nil {
			return fmt.Errorf("statfs versions dir (post-gc): %w", err)
		}
		if free < need {
			return fmt.Errorf("insufficient space on %s: free=%d bytes, need=%d "+
				"(staged=%d + dbsnap=%d + margin=%d); aborting before any live "+
				"mutation", r.cfg.VersionsDir, free, need, stagedSize, dbSize, r.cfg.DiskMarginBytes)
		}
	}

	// Take the pre-upgrade config-DB snapshot for binary+DB-atomic rollback.
	return r.snapshotConfigDB(j, predecessorBackups...)
}

// snapshotConfigDB takes (or RE-takes) the rollback config-DB snapshot and
// stamps DBSnapshotPath / AdvancedStateFloor. PREFLIGHT takes the initial
// snapshot; the cut boundary calls this again after STOP so uninterrupted
// runs include every commit made while the old daemon was live. Extracted
// from preflight in #6556 because the resume path needs exactly this step and
// nothing else around it.
// It re-classifies the config-DB directory itself rather than taking a
// dbPresent argument: on a RE-snapshot the answer can legitimately have
// changed since the original preflight, and a stale "present" would leave
// DBSnapshotPath pointing at a snapshot this call did not write. The stat is
// FAIL-CLOSED for the #5074 reason — a transient or permission error
// (EACCES/EIO/stale mount) misread as "DB absent" would leave the cut with no
// pre-upgrade DB to restore.
//
// ORDERING, changed from the pre-#6556 inline version. That code removed the
// live snapshot BEFORE copying the replacement, which is harmless on a first
// preflight (there is nothing to lose) and NOT harmless on a re-snapshot: a
// crash mid-copy would leave the journal naming a snapshot directory that no
// longer exists, and the later rollback fails at restore time instead of
// simply using the older snapshot. The replacement is now made durable in
// .partial FIRST, and only then does the old one give way — so the window in
// which no snapshot exists is two adjacent metadata operations in one
// directory. The cost is that peak disk briefly holds both copies; the config
// DB is a handful of JSON files, and preflight's space check already budgets
// a full dbSize.
//
// #16765: when this run re-stages the committed predecessor, the backup
// taken before PREFLIGHT is stashed IN PLACE of the just-written snapshot
// (the private backup copy is retained for failure-arm restores), so the
// journal's DBSnapshotPath keeps naming .<target>.dbsnap while its content
// stays the pre-cut bytes. The stash applies only while the backup is
// stash-immune (before COPY lands); afterwards the snapshot is this cut's
// own and an auto-rollback restores it.
func (r *Runner) snapshotConfigDB(j *Journal, predecessorBackups ...*predecessorStampBackup) error {
	dbPresent := false
	if _, serr := statConfigDBDir(r.cfg.ConfigDBDir); serr == nil {
		dbPresent = true
	} else if !os.IsNotExist(serr) {
		return fmt.Errorf("stat config DB %s: %w", r.cfg.ConfigDBDir, serr)
	}

	snapDir := filepath.Join(r.cfg.VersionsDir, "."+j.TargetVersion+".dbsnap")
	snapPartial := snapDir + partialSuffix
	_ = os.RemoveAll(snapPartial)
	j.DBSnapshotPath = ""

	if dbPresent {
		if _, cerr := copyTree(r.cfg.ConfigDBDir, snapPartial); cerr != nil {
			return fmt.Errorf("snapshot config DB: %w", cerr)
		}
		if err := fsatomic.SyncDir(snapPartial); err != nil {
			return fmt.Errorf("fsync db snapshot: %w", err)
		}
		_ = os.RemoveAll(snapDir)
		if err := os.Rename(snapPartial, snapDir); err != nil {
			return fmt.Errorf("commit db snapshot: %w", err)
		}
		if err := fsatomic.SyncDir(r.cfg.VersionsDir); err != nil {
			return fmt.Errorf("fsync versions dir after snapshot: %w", err)
		}
		j.DBSnapshotPath = snapDir
	} else {
		// A DB that is absent NOW must not leave a stale snapshot behind: it
		// would be restored over a deliberately-empty config root (#20816).
		if _, lerr := os.Lstat(snapDir); lerr == nil {
			if rerr := removeConfigDBSnapshotDir(snapDir); rerr != nil {
				return fmt.Errorf("remove stale config DB snapshot %s: %w", snapDir, rerr)
			}
			if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
				return fmt.Errorf("fsync versions dir after removing stale config DB snapshot %s: %w", snapDir, serr)
			}
		} else if !os.IsNotExist(lerr) {
			return fmt.Errorf("stat stale config DB snapshot %s: %w", snapDir, lerr)
		}
		r.logf("upgrade: no config DB at %s; skipping DB snapshot", r.cfg.ConfigDBDir)
	}

	if b := firstPredecessorBackup(predecessorBackups); b != nil && b.stashImmune && !b.demotedByReplacement {
		if err := r.applySnapshotStash(b, snapDir); err != nil {
			// #19838: stash failed before atomic replacement; clear journal
			// snapshot fields so we never report success advertising a
			// wrong-era or incomplete snapshot.
			j.DBSnapshotPath = ""
			j.AdvancedStateFloor = false
			return err
		}
		if b.dbsnapDir == snapDir {
			j.DBSnapshotPath = snapDir
		}
	}

	// Determine whether the new version raises the state-format floor.
	// Conservative default: assume it may (the rollback restores the DB
	// unconditionally when a snapshot exists, which is always safe).
	j.AdvancedStateFloor = j.DBSnapshotPath != ""
	return nil
}

// sourceDir returns the directory the cut copies FROM for journal j: the
// pinned staged-gen/<SourceGeneration>/ (#1981 Option B) or, on the pre-B
// legacy path (empty SourceGeneration), live staged/. It does NOT validate
// existence; copyStaged stats it.
func (r *Runner) sourceDir(j *Journal) string {
	if j.SourceGeneration != "" {
		return r.stagedGenConfig().GenDir(j.SourceGeneration)
	}
	return r.cfg.StagedDir
}

// copyStaged copies the PINNED source generation
// (staged-gen/<SourceGeneration>/, never live staged/) -> .<ver>.partial/ then
// atomic-renames it to versions/<ver>/ and stamps the source generation into
// versions/<ver>/.srcgen. Pure: leaves live untouched.
//
// Source resolution (#1981 Option B): the cut reads from the generation pinned
// at INIT — a directory dpkg is NOT rewriting — so the copy is internally a
// single generation by construction. j.SourceGeneration == "" is the
// documented pre-B legacy/bootstrap fallback (copy from live staged/).
//
// Same-version destination identity + SAFE replacement (B-P3b OPT1): the
// version-keyed skip is GENERATION-AWARE.
//
//   - An existing versions/<ver> whose .srcgen MATCHES this cut's source
//     generation (or both are empty on the legacy same-cut resume) is a true
//     resume — skip the copy.
//   - Otherwise the existing dir's bytes may NOT match this cut's source —
//     whether it carries a different .srcgen stamp OR no stamp at all (a stale
//     pre-#1981 dir, or a legacy cut over a now-stamped dir). It must be
//     REPLACED. If it is the live `current` or rollback (PreviousVersion)
//     target, REFUSE (cannot safely RemoveAll a live version dir mid-cut,
//     #1967) — though the primary refusal for a stamped-different live dir is
//     pre-PREFLIGHT at INIT; this is the backstop for a resume and for the
//     unstamped-live case. Otherwise it is a stale non-live dir and is safe to
//     RemoveAll + recopy via the proven guarded-delete shape (Codex r5-#1: an
//     unstamped STALE dir must be replaced, NOT reused — a pre-fix torn
//     versions/<ver> must not be committed under a fresh generation).
func (r *Runner) copyStaged(j *Journal, predecessorBackups ...*predecessorStampBackup) error {
	ver := j.TargetVersion
	dst := r.versionDir(ver)
	partial := r.partialDir(ver)

	srcDir := r.cfg.StagedDir
	if j.SourceGeneration != "" {
		if !stagedgen.ValidGenID(j.SourceGeneration) {
			return fmt.Errorf("journal source generation %q is not a safe path segment",
				j.SourceGeneration)
		}
		srcDir = r.stagedGenConfig().GenDir(j.SourceGeneration)
		fi, serr := os.Stat(srcDir)
		if serr != nil {
			return fmt.Errorf("pinned source generation %s missing at %s: %w "+
				"(it may have been GC'd — re-run after re-publishing)", j.SourceGeneration, srcDir, serr)
		}
		if !fi.IsDir() {
			return fmt.Errorf("pinned source generation %s at %s is not a directory",
				j.SourceGeneration, srcDir)
		}
	}
	preservedPredecessorStamp, err := r.committedPredecessorStamp(j, ver)
	if err != nil {
		return fmt.Errorf("check committed predecessor stamp: %w", err)
	}

	// Other existing non-live targets are no longer committed candidates once
	// a cut uses their version tag. A committed predecessor of the live version
	// is the exception: retain its stamp until the pre-STOP envelope recheck.
	if _, err := os.Stat(dst); err == nil && ver != j.PreviousVersion &&
		preservedPredecessorStamp == nil {
		if err := r.stampInFlightVersion(ver); err != nil {
			return fmt.Errorf("mark version %s non-committed before copy: %w", ver, err)
		}
	}

	// Resume / same-version replacement decision (B-P3b OPT1).
	if _, err := os.Stat(dst); err == nil {
		existingGen, gerr := r.readSrcGen(ver)
		if gerr != nil {
			return fmt.Errorf("read source-generation stamp of %s: %w", dst, gerr)
		}
		if existingGen == j.SourceGeneration {
			// True resume (same generation, or both empty on the legacy path):
			// the copy already landed; skip the copy. On the stamped path the
			// stamp alone does not prove the bytes survived bitrot/tamper, so
			// re-verify every managed binary against the pinned staged source
			// before treating the copy as landed (#10727 A10-F7). The legacy
			// path has no content identity (live staged/ is mutable), so there
			// is nothing exact to compare against — it skips unverified as
			// before.
			if j.SourceGeneration != "" {
				if err := r.verifyVersionDirMatchesStaged(ver, srcDir); err != nil {
					return err
				}
			}
			r.logf("upgrade: version dir %s already present (same source generation); skipping copy", dst)
			return nil
		}
		// The existing dir does NOT match this cut's source (different stamp, or
		// an unstamped pre-#1981 dir vs a stamped cut, or vice-versa). Replace
		// it — unless it is live/rollback, in which case refuse (backstop; the
		// stamped-different live case is already refused at INIT).
		//
		// FAIL-SAFE on an unreadable `current` (Copilot): if we cannot determine
		// the live version, REFUSE rather than risk RemoveAll-ing a dir that may
		// be live — an ignored read error here could destroy the running
		// daemon's binaries.
		cur, curErr := r.readCurrentVersion()
		if curErr != nil {
			return fmt.Errorf("refuse: cannot determine the live `current` version while "+
				"deciding whether to replace %s (its source generation %q differs from this "+
				"cut's %q); refusing to risk deleting a live version dir: %w",
				dst, existingGen, j.SourceGeneration, curErr)
		}
		if ver == cur || ver == j.PreviousVersion {
			return fmt.Errorf("refuse: cannot replace the live/rollback version dir %s "+
				"(its bytes come from source generation %q but this cut pins %q); re-stage "+
				"under a DISTINCT version tag", dst, existingGen, j.SourceGeneration)
		}
		// Stale non-live: reuse the proven guarded delete, then recopy.
		r.logf("upgrade: replacing stale version dir %s (source generation %q -> %q)",
			dst, existingGen, j.SourceGeneration)
		if preservedPredecessorStamp != nil {
			mismatch, merr := r.mismatchedManagedBinary(ver, srcDir)
			if merr != nil {
				// An unreadable predecessor (e.g. a binary unlinked by a
				// crashed removeStaleVersionDir while .committed survived)
				// cannot be proven byte-identical: demote it as changed
				// bytes instead of refusing, so a crash-resumed replace
				// cannot wedge the PREFLIGHT journal (#12177 F1).
				r.logf("upgrade: cannot hash committed predecessor %s before replace (%v); demoting as changed bytes",
					ver, merr)
				mismatch = "unverifiable"
			}
			if mismatch != "" {
				if err := r.stampInFlightVersion(ver); err != nil {
					return fmt.Errorf("mark changed predecessor %s non-committed before replace: %w",
						ver, err)
				}
				preservedPredecessorStamp = nil
				if b := firstPredecessorBackup(predecessorBackups); b != nil {
					if err := r.markPredecessorDemoted(b); err != nil {
						return fmt.Errorf("demote predecessor recovery metadata %s before replace: %w", ver, err)
					}
				}
			}
		}
		if rerr := r.removeStaleVersionDir(ver); rerr != nil {
			return rerr
		}
	}

	_ = os.RemoveAll(partial)
	sum, err := copyTree(srcDir, partial)
	if err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("copy source -> partial: %w", err)
	}
	// Re-checksum the partial to confirm the copy is intact.
	verifySum, err := copyTreeChecksum(partial)
	if err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("checksum partial: %w", err)
	}
	if verifySum != sum {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("partial checksum mismatch (copy corrupted)")
	}
	// Include an in-flight marker in the atomic directory rename so a crash
	// after COPY but before COMMIT cannot make an attempted target eligible
	// for default rollback. Preserve a committed predecessor's stamp until the
	// pre-STOP envelope recheck has passed.
	if ver != j.PreviousVersion {
		stamp := committedStamp{Version: ver}
		if preservedPredecessorStamp != nil {
			stamp = *preservedPredecessorStamp
		}
		if werr := r.writeCommitStampTo(partial, stamp); werr != nil {
			_ = os.RemoveAll(partial)
			return fmt.Errorf("stamp copied version %s before commit: %w", ver, werr)
		}
	}
	// Stamp the source generation INSIDE the partial (B-P3b OPT1) so it lands
	// atomically with the version dir. Skip the stamp on the legacy path (empty
	// SourceGeneration) so a pre-B dir stays stamp-free and is recognized as
	// legacy on a later resume.
	if j.SourceGeneration != "" {
		stampPath := filepath.Join(partial, stagedgen.SrcGenFile)
		if werr := fsatomic.WriteFileDurable(stampPath, []byte(j.SourceGeneration+"\n"), 0o644); werr != nil {
			_ = os.RemoveAll(partial)
			return fmt.Errorf("stamp source generation into partial: %w", werr)
		}
	}
	if err := fsatomic.SyncDir(partial); err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("fsync partial: %w", err)
	}
	if err := os.Rename(partial, dst); err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("atomic rename partial -> version dir: %w", err)
	}
	if err := fsatomic.SyncDir(r.cfg.VersionsDir); err != nil {
		return fmt.Errorf("fsync versions dir after rename: %w", err)
	}
	return nil
}

// verifyVersionDirMatchesStaged re-verifies a same-generation version dir
// against its pinned staged source before a resume skip treats the copy as
// landed (#10727 A10-F7). The stamp proves the copy's provenance, not that
// its bytes survived; every managed binary (including the non-lockstep
// cli/day0-config the flip repoints) is hash-compared staged-vs-versioned.
func (r *Runner) verifyVersionDirMatchesStaged(ver, srcDir string) error {
	mismatch, err := r.mismatchedManagedBinary(ver, srcDir)
	if err != nil {
		return err
	}
	if mismatch != "" {
		return fmt.Errorf("REFUSE: version dir %s binary %s differs from pinned staged source %s "+
			"(bitrot, tamper, or same-stamp restage); re-stage under a DISTINCT version tag",
			r.versionDir(ver), mismatch, srcDir)
	}
	return nil
}

// mismatchedManagedBinary compares each managed binary across a version dir
// and its pinned source, returning the first name with different bytes.
func (r *Runner) mismatchedManagedBinary(ver, srcDir string) (string, error) {
	dst := r.versionDir(ver)
	for _, name := range manifest.Names() {
		want, err := fileSHA256Hex(filepath.Join(srcDir, name))
		if err != nil {
			return "", fmt.Errorf("hash staged %s: %w", name, err)
		}
		got, err := fileSHA256Hex(filepath.Join(dst, name))
		if err != nil {
			return "", fmt.Errorf("hash version-dir %s: %w", name, err)
		}
		if want != got {
			return name, nil
		}
	}
	return "", nil
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// removeStaleVersionDir removes a NON-live versions/<ver> (B-P3b OPT1
// guarded-replace) so a same-version-different-generation cut can recopy. The
// caller has ALREADY proven ver is neither `current` nor PreviousVersion; this
// mirrors the durable-unlink shape of cleanupFailedVerifyCopy.
func (r *Runner) removeStaleVersionDir(ver string) error {
	if err := os.RemoveAll(r.versionDir(ver)); err != nil {
		return fmt.Errorf("remove stale version dir %s: %w", r.versionDir(ver), err)
	}
	if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
		r.logf("upgrade: WARN fsync versions dir after stale-version removal: %v", serr)
	}
	return nil
}

// verify runs the kernel verify-dataplane gate against the COPIED binary
// (#17333). `verify-dataplane` loads the embedded shim against anonymous maps,
// reads live pins for ABI compatibility, and writes nothing.
func (r *Runner) verify(j *Journal) error {
	bin := filepath.Join(r.versionDir(j.TargetVersion), "xpfd")
	pass, err := r.cfg.Sys.VerifyDataplane(bin)
	if err != nil {
		return err
	}
	if !pass {
		return fmt.Errorf("REJECT: kernel verifier rejected the staged dataplane; "+
			"refusing to cut over to %s (live dataplane untouched)", j.TargetVersion)
	}
	return nil
}

// cleanupFailedVerifyCopy removes the just-copied versions/<TargetVersion>
// after a VERIFY failure so a subsequent run keyed by the SAME version string
// recopies the (presumably corrected) staged tree rather than re-verifying the
// stale failing copy (#1967 verify-fail cleanup). copyStaged skips the copy
// when versions/<ver> already exists, so without this a dev/test/reinstall
// retry under the same version would re-verify the bad copy forever.
//
// Two MANDATORY guards (plan §6 AGY-r4-2/3):
//
//   - NEVER delete the active version. Removing it would destroy the RUNNING
//     daemon's binaries. We only remove versions/<TargetVersion> when it is
//     neither the previous (rollback) version NOR the live `current` target.
//     VERIFY is a pure pre-STOP step, so the only way TargetVersion could be
//     active is a degenerate same-version re-stage; the guard makes that safe.
//   - RESET the journal so the next run re-runs copyStaged. After a successful
//     COPY the journal is at StateCopied; if we delete the dir but leave the
//     journal there, the next run SKIPS copyStaged (state already >= Copied)
//     and VERIFY then fails file-not-found. We rewind to INIT and clear the
//     DB-snapshot fields AND the pinned SourceGeneration so the retry re-runs
//     INIT (re-resolving staged-gen/current-gen), preflight (FRESH config-DB
//     snapshot), and copyStaged. Rewinding only to PREFLIGHT would reuse the
//     snapshot taken at the original preflight; but the daemon stays LIVE
//     across a verify failure (verify is pure), so an operator may change the
//     config DB before the retry — a later rollback would then restore the
//     stale pre-failure snapshot and silently lose those changes (Codex r1
//     High). Clearing SourceGeneration is the #1981 addition: an operator who
//     re-stages CORRECTED bytes publishes a NEW generation, so the retry must
//     re-resolve current-gen rather than re-cutting the failed generation.
//     The orphan snapshot is removed here; GC also sweeps orphan .dbsnap
//     dotfiles defensively.
//
// Best-effort: a cleanup failure is logged, never masking the verify error
// the caller is about to return. If the dir was protected (active), we still
// reset the journal so a retry re-enters cleanly.
func (r *Runner) cleanupFailedVerifyCopy(j *Journal, predecessorBackups ...*predecessorStampBackup) error {
	ver := j.TargetVersion
	if ver == "" {
		return nil
	}
	var restoreErr error
	// Fail closed on an indeterminate live version (#14166): if `current`
	// cannot be read (EIO, EINVAL when it is not a symlink, ...) we cannot
	// prove ver is not the live dir, so NEVER delete it. Still rewind the
	// journal below so a retry re-enters cleanly once the lookup recovers.
	cur, curErr := r.readCurrentVersion()
	if predecessorBackup := firstPredecessorBackup(predecessorBackups); predecessorBackup != nil {
		// Guard (#14720, #19839): the target is the committed predecessor of
		// the live version — the rollback target defaultRollbackTarget would
		// restore. NEVER delete it; always restore its committed
		// stamp/snapshot unconditionally, even if readCurrentVersion() failed.
		r.logf("upgrade: verify-fail cleanup SKIPPED for %s (it is the committed "+
			"predecessor of live %s; preserving the rollback target)", ver, j.PreviousVersion)
		restoreErr = r.restoreCommittedPredecessorBackup(predecessorBackup)
	} else if curErr != nil {
		r.logf("upgrade: verify-fail cleanup SKIPPED for %s (cannot determine "+
			"the live `current` version, so it cannot be proven non-live: %v)", ver, curErr)
	} else if ver == j.PreviousVersion || ver == cur {
		// Guard (a): the target version is the rollback target or the live
		// `current` — its dir backs a runnable daemon. NEVER delete it. A
		// same-version re-stage that fails verify against the active version
		// is a no-op for the running daemon; nothing to clean.
		r.logf("upgrade: verify-fail cleanup SKIPPED for %s (it is the active/"+
			"rollback version; refusing to delete a live version dir)", ver)
	} else if err := os.RemoveAll(r.versionDir(ver)); err != nil {
		r.logf("upgrade: WARN verify-fail cleanup of %s failed: %v", r.versionDir(ver), err)
	} else {
		// Make the unlink durable so a crash cannot resurrect the failing copy
		// and re-trip the copyStaged-skip on a retry.
		if serr := partialSweepSyncDir(r.cfg.VersionsDir); serr != nil {
			r.logf("upgrade: WARN fsync versions dir after verify-fail cleanup: %v", serr)
		}
		r.logf("upgrade: removed copied version dir %s after verify failure "+
			"(a retry will recopy from staged)", r.versionDir(ver))
	}
	// Guard (b): rewind the journal to INIT so the retry re-runs INIT
	// (re-resolving current-gen), preflight (fresh DB snapshot), AND
	// copyStaged, and PERSIST it FIRST (Codex r2): the journal rewrite is the
	// durable source of truth. If we instead removed the snapshot before
	// persisting, a crash (or a saveJournal failure) in between would leave the
	// persisted journal at StateCopied / AdvancedStateFloor=true pointing at an
	// already-removed snapshot — exactly the stale-snapshot bug this fix
	// targets. By clearing the fields and persisting first, the on-disk journal
	// never references a snapshot we are about to delete. SourceGeneration is
	// cleared too (#1981): a corrected re-stage publishes a new generation, so
	// the retry must re-resolve current-gen, not re-cut the failed generation.
	j.State = StateInit
	j.SourceGeneration = ""
	j.DBSnapshotPath = ""
	j.AdvancedStateFloor = false
	if err := r.saveJournal(j); err != nil {
		// The journal rewrite did NOT persist (Codex r3): the on-disk record
		// may still be StateCopied with DBSnapshotPath set. Do NOT delete the
		// snapshot now — that would leave the persisted journal referencing a
		// removed snapshot (the exact bug the persist-before-remove ordering
		// closes). Leave the snapshot in place; the next run re-runs cleanup
		// (verify will fail again), and gc() also sweeps orphan .dbsnap
		// dotfiles defensively.
		r.logf("upgrade: WARN reset journal after verify-fail cleanup failed (%v); "+
			"leaving the DB snapshot in place to avoid a journal->removed-snapshot "+
			"reference", err)
		return restoreErr
	}
	// Drop the now-orphan DB snapshot taken at the original preflight (the
	// retry re-snapshots from the possibly-changed live DB). Best-effort, and
	// done AFTER the journal is durably rewound so it no longer references the
	// snapshot. Derive the path from the validated TargetVersion rather than
	// trusting the persisted DBSnapshotPath as an os.RemoveAll target (Codex
	// r2): ver is validated as a safe path segment in Run() before any cut, so
	// this is the same path preflight wrote. gc() also sweeps orphan .dbsnap
	// dotfiles defensively. A committed predecessor's snapshot is NOT an
	// orphan: it is the live version's rollback snapshot (#14720). The
	// restore above unconditionally reinstalled the backup copy (taken
	// before PREFLIGHT, #16765), replacing whatever this cut's PREFLIGHT
	// overwrote it with; skipping the removal keeps that restore.
	// the journal's PreviousVersion (the rollback target) — a same-version
	// VERIFY failure must not delete the live .<ver>.dbsnap while claiming
	// the live dataplane is untouched. `cur` is "" when indeterminate, in
	// which case the guarded branch above already skipped dir removal and
	// this check still protects ver == j.PreviousVersion.
	if firstPredecessorBackup(predecessorBackups) == nil && ver != cur && ver != j.PreviousVersion {
		_ = os.RemoveAll(filepath.Join(r.cfg.VersionsDir, "."+ver+".dbsnap"))
	}
	return restoreErr
}

func firstPredecessorBackup(backups []*predecessorStampBackup) *predecessorStampBackup {
	for _, b := range backups {
		if b != nil {
			return b
		}
	}
	return nil
}
