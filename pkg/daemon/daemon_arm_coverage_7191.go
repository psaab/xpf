package daemon

import (
	"fmt"
	"log/slog"
)

// #7191: make the arm-coverage proof GATE instead of only logging.
//
// THE HOLE THIS CLOSES. Daemon.dataplaneArmed tracks the rt.Start() /
// LoadUserspaceShim boundary and nothing after it. The per-interface AF_XDP
// attach happens later, inside the first ApplyConfig, and its failure modes do
// not reach the arm state at all:
//
//   - a NATIVE attach failure is a slog.Warn and the loop CONTINUES
//     (attachUserspaceShimXDP), falling back to generic;
//   - even a GENERIC failure, which does return an error, is joined as a
//     deferred commit error rather than an abort, and never touches
//     dataplaneArmed.
//
// So a box where Start succeeded but an interface never got a shim reported
// itself ARMED and kept ip_forward=1 with nothing adjudicating that interface's
// transit. Measured on a live node while writing this: ip_forward=1 and
// `nft list ruleset | grep -c "hook forward"` == 0, so the per-interface XDP
// program was the only adjudication there was.
//
// ONE SOURCE. The verdict feeds the SAME markDataplaneArmFailed path that a
// Start failure uses, so there is exactly one notion of "armed" and one set of
// side effects (sysctls, #7191 barrier, #7178 RG weight). This deliberately
// does NOT introduce a second arm flag.
//
// BOUNDED APPLY-BOUNDARY RE-ARM (#19118, refining #7191).
// #7191 forbade re-arming "from a diagnostic" (such as the #9725 periodic
// transit tick), because that would create a second, independently derived
// notion of armed. That invariant stays intact:
//
//   - A Start/boot failure, retired-backend failure, deliberate not-armed
//     state, or rxvlan-audit quarantine remains strictly one-way latched
//     against apply recovery (Start owns arming there).
//   - Diagnostic ticks (#9725) NEVER re-arm.
//   - ONLY when the disarm came from the apply-stage coverage gate itself
//     (dataplaneDisarmApplyCoverage), a later full apply that completes
//     cleanly is itself an arm boundary. When that apply proves:
//       1. complete arm-coverage proof from that apply (uncovered == 0,
//          ran && seen),
//       2. helper supervisor healthy (running, not crash-looping, and not
//          helper-election-not-ready per #18697/#18685), and
//       3. XSK liveness gate proven (for userspace runtimes),
//     it re-arms through rearmDataplaneFromApply("apply-recovered"), which
//     invokes the same markDataplaneArmedLocked transition, re-evaluates the
//     transit gate, and clears DataplaneArmMonitorIface debt.
//
// KNOWN SHARP EDGE, recorded rather than hidden. ProveArmCoverage's coverDirect
// collapses "no tracked link" and "the link's identity could not be read" into
// the same uncovered verdict ("no shim instance attached"), because its lookup
// returns not-ok for both. This gate therefore treats a readback failure as an
// attach failure. That is the conservative direction and matches the proof's
// own stated stance ("a tracked link whose identity cannot be read is NOT proof
// of coverage"), but it means a readback fault disarms a box whose shim is
// actually attached — and blocks re-arming until a later apply's readback
// succeeds. Distinguishing them belongs in coverDirect, not here — splitting
// the verdict at the consumer would put the classification in two places.

// armCoverageSource is the narrow optional capability the gate needs. It is a
// type assertion rather than a method on RuntimeDataPlane so the broad runtime
// interface (and every fake implementing it) is untouched; a runtime that does
// not provide coverage simply is not gated.
// It returns PRIMITIVES rather than the dataplane report type so this file does
// not import pkg/dataplane at all — the #1451 retirement-boundary allowlist
// exists to shrink, and adding an entry for a four-number verdict would be the
// wrong direction.
type armCoverageSource interface {
	ArmCoverageSummary() (uncovered, total int, ran, seen bool)
}

// xskLivenessSource is the narrow optional capability implemented by userspace
// runtimes that gate AF_XDP forwarding readiness on XSK liveness (#19118).
// Non-userspace runtimes do not have an XSK liveness gate and satisfy this
// condition by default.
type xskLivenessSource interface {
	XSKLivenessProven() bool
}

// xskLivenessProven reports whether the runtime's XSK liveness gate is proven.
// A nil daemon or nil dataplane returns false (fail-closed); a non-nil runtime
// that does not implement xskLivenessSource (non-userspace / minimal test
// fakes) has no XSK gate and returns true.
func (d *Daemon) xskLivenessProven() bool {
	if d == nil {
		return false
	}
	dp := d.dataplane()
	if dp == nil {
		return false
	}
	src, ok := dp.(xskLivenessSource)
	if !ok {
		return true
	}
	return src.XSKLivenessProven()
}

// helperExitedUnexpectedly reports the lock-free #18791 unexpected-exit signal
// (true during the 2.5 s restart grace and until the replacement becomes
// forwarding-ready, even while HelperElectionNotReady is suppressed).
func (d *Daemon) helperExitedUnexpectedly() bool {
	if d == nil {
		return false
	}
	src, ok := d.dataplane().(helperExitSource)
	return ok && src != nil && src.HelperExitedUnexpectedly()
}

// applyRearmPreconditionsMet checks every precondition required to re-arm an
// apply-stage coverage disarm (#19118). Every check is lock-free or leaf-locked
// (never acquires userspace Manager.mu), so the same predicate is safe both in
// applyRearmReady() and atomically under d.transitGateMu inside
// rearmDataplaneFromApply().
func (d *Daemon) applyRearmPreconditionsMet() (bool, string) {
	if d == nil {
		return false, "nil daemon"
	}
	dp := d.dataplane()
	if dp == nil {
		return false, "nil dataplane"
	}
	src, ok := dp.(armCoverageSource)
	if !ok || src == nil {
		return false, "no arm-coverage source"
	}
	uncovered, total, ran, seen := src.ArmCoverageSummary()
	if classifyArmCoverageVerdict(uncovered, ran, seen) != armCoverageComplete || total <= 0 {
		return false, "arm coverage incomplete or empty"
	}
	if d.attachedXDPLinks() <= 0 {
		return false, "no attached XDP links"
	}
	helperRunning, crashLooping := d.helperSupervisorState()
	if !helperRunning || crashLooping || d.helperElectionNotReady() || d.helperExitedUnexpectedly() {
		return false, "helper supervisor unhealthy or unready"
	}
	if !d.xskLivenessProven() {
		return false, "XSK liveness not proven"
	}
	if d.hasMissingMemberShim() {
		return false, "RETH data member XDP shim missing"
	}
	return true, ""
}

// applyRearmReady reports whether this daemon was disarmed ONLY by an
// apply-stage arm-coverage failure and currently satisfies all apply-boundary
// re-arm preconditions (non-nil dataplane, complete coverage with total > 0,
// attached XDP links > 0, healthy/ready helper with no active #18791 exit
// grace, proven XSK liveness, and no #19110 missing RETH member shim). This
// NEVER re-arms on its own — it only lets the #9811 retry owner drive a full
// apply when an earlier converging retry attached all interfaces before XSK
// liveness finished proving (#19118).
func (d *Daemon) applyRearmReady() bool {
	if d == nil || d.DataplaneArmed() {
		return false
	}
	if dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()) != dataplaneDisarmApplyCoverage {
		return false
	}
	ok, _ := d.applyRearmPreconditionsMet()
	return ok
}

// armCoverageVerdict is the three-state classification of a coverage report.
type armCoverageVerdict int

const (
	// armCoverageUnknown: no proof has run, the runtime does not publish one,
	// or the proof could not classify. NOT evidence of a hole — gating here
	// would disarm every box before its first apply, a brick not a fence.
	armCoverageUnknown armCoverageVerdict = iota
	// armCoverageComplete: a proof ran and every required surface is covered.
	armCoverageComplete
	// armCoverageIncomplete: a proof ran and at least one surface is uncovered.
	armCoverageIncomplete
)

// classifyArmCoverage maps a report to the gate's verdict. Split out so the
// three-state logic is testable without a daemon or a kernel.
func classifyArmCoverageVerdict(uncovered int, ran, seen bool) armCoverageVerdict {
	switch {
	case !seen || !ran:
		return armCoverageUnknown
	case uncovered > 0:
		return armCoverageIncomplete
	default:
		return armCoverageComplete
	}
}

// evaluateArmCoverage consults the post-attach proof, disarming if any surface
// is uncovered and re-arming at the apply boundary when an apply-stage disarm
// has fully recovered (#7191, #19118). Called from the apply tail, after
// ApplyConfig has run the attach, so the proof it reads describes the
// attachment that just happened.
func (d *Daemon) evaluateArmCoverage(stage string) {
	d.evaluateArmCoverageWithRearm(stage, true)
}

func (d *Daemon) evaluateArmCoverageWithRearm(stage string, allowRearm bool) {
	src, ok := d.dataplane().(armCoverageSource)
	if !ok || src == nil {
		return
	}
	uncovered, total, ran, seen := src.ArmCoverageSummary()
	verdict := classifyArmCoverageVerdict(uncovered, ran, seen)
	if d.DataplaneArmed() {
		switch verdict {
		case armCoverageIncomplete:
			origin := dataplaneDisarmStartOrFatal
			if stage == "apply" {
				origin = dataplaneDisarmApplyCoverage
			}
			d.markDataplaneArmFailedWithOrigin(origin, stage,
				"an interface has no XDP shim attached, so nothing adjudicates its transit; "+
					"check the attach warnings in the log, then re-apply once the interface is present or restart xpfd",
				fmt.Errorf("arm coverage incomplete: %d of %d surface(s) uncovered", uncovered, total))
		case armCoverageComplete:
			slog.Debug("arm coverage complete", "stage", stage, "surfaces", total)
		}
		return
	}
	// Already closed. Only a completed apply-stage boundary may recover an
	// apply-stage coverage disarm (#19118); Start/boot failures, deliberate
	// not-armed states, and rxvlan quarantines stay strictly latched.
	if !allowRearm || stage != "apply" ||
		dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()) != dataplaneDisarmApplyCoverage {
		return
	}
	if verdict != armCoverageComplete {
		return
	}
	if ok, reason := d.applyRearmPreconditionsMet(); !ok {
		slog.Info("apply arm coverage complete, but re-arm withheld",
			"stage", stage, "surfaces", total, "reason", reason)
		return
	}
	d.rearmDataplaneFromApply("apply-recovered")
}
