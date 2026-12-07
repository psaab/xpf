package upgrade

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Non-interactive drain/rejoin for the external LANE-1 HA kernel roll
// (#1930 INC-2). These reuse the RollingCluster surface (#1917) so the kernel
// roll drives the SAME proven automation path as the binary rolling cut — and,
// critically, CONFIRM the strong predicates (r1 Codex Critical: the external
// driver must never arm+reboot an undrained primary, nor advance to the peer
// before this node is fully rejoined).

// drainPollInterval is how often the predicates are re-checked while waiting.
const drainPollInterval = 1 * time.Second

// DrainAndConfirm demotes the local node and waits for the STRONG drain
// predicate (peer owns the RGs + sync clean) within deadline. It first refuses
// to drain if the peer is not alive or not takeover-ready — so a drain can never
// strand VIPs. Unless allowMixedHA is set, it ALSO refuses an HA-incompatible
// peer (exact-equality), so a single-version LANE-1 roll never splits a
// mixed-protocol cluster. allowMixedHA=true (the LANE-2 image-roll second drain,
// whose mixed-base gate already validated window-compat) intentionally BYPASSES
// only that exact-equality HA check; the peer-alive and takeover-ready prechecks
// still apply (Copilot).
func DrainAndConfirm(cl RollingCluster, deadline time.Duration, allowMixedHA bool) error {
	// Pre-checks: a peer that cannot take over must NOT be drained to.
	alive, err := cl.PeerAlive()
	if err != nil {
		return fmt.Errorf("peer-alive check: %w", err)
	}
	if !alive {
		return fmt.Errorf("peer is not alive — refusing to drain (no node to take over)")
	}
	// #14953 (D18-02): the rolling paths (runRollingWith /
	// runRollingRollbackWith) gate demotion on SyncEstablished; this path
	// never did. PeerAlive + wire-version compatibility do not imply the
	// session-sync LINK is up: parseSyncEstablished fails on "unsynced" /
	// Status: Down even with a healthy heartbeat. Demoting into such a peer
	// hands it every RG before it has this node's sessions — DrainComplete
	// would eventually time out and fail back, but only after the node was
	// already demoted, churning stateful sessions for the drain window
	// instead of refusing before any demotion. Fail closed, and surface a
	// transport error rather than treating an unreadable link as synced.
	// NOT gated behind allowMixedHA: that flag relaxes only the
	// exact-equality HA check below, and the rolling sync gate is
	// unconditional.
	synced, err := cl.SyncEstablished()
	if err != nil {
		return fmt.Errorf("session-sync check: %w", err)
	}
	if !synced {
		return fmt.Errorf("session sync not established — refusing to drain " +
			"(draining now would hand the RGs to a peer that has not received " +
			"this node's sessions and blackhole established flows)")
	}
	// #19519: refuse to drain a node that is already under the node-global
	// kernel-upgrade election hold (candidate trial or #5682 fail-closed hold).
	if err := checkNotKernelUpgradeHeld("kernel drain", cl); err != nil {
		return err
	}
	// HAProtocolCompatible is EXACT-equality (local==peer). For the LANE-1
	// kernel roll the cluster is single-version, so equality is correct. For the
	// LANE-2 image-roll the mixed-base gate has ALREADY validated window-compat
	// (peer in [min-compat, version]), and the SECOND node's drain runs against
	// an already-rolled peer that may legitimately differ within that window —
	// exact-equality would wrongly abort it (r3 Codex HIGH). The orchestrator
	// passes allowMixedHA to relax this one check in that vetted case only.
	if !allowMixedHA {
		compat, err := cl.HAProtocolCompatible()
		if err != nil {
			return fmt.Errorf("HA-protocol check: %w", err)
		}
		if !compat {
			// #7990: this message used to say "HA/session-sync protocol
			// incompatible" while the check looked only at the HA protocol
			// version — a claim the code did not support, and since #7925 the
			// two are separate counters. Name only what was checked.
			return fmt.Errorf("HA protocol incompatible with peer — " +
				"this kernel roll is not safe; use image-replace (LANE 2)")
		}
	}
	// #7990: the session-sync WIRE version is a SEPARATE gate from the HA
	// protocol one, and until now the in-place path had neither the channel nor
	// the check. A drain hands the RGs to the peer; if the peer cannot decode
	// this node's session frames, that handover drops every established flow
	// while heartbeat, election and failover all keep working — so the cluster
	// looks healthy and the loss is only discovered at the failover.
	//
	// NOT gated behind allowMixedHA. That flag exists because the LANE-2
	// mixed-base gate already validated the HA WINDOW and exact-equality would
	// wrongly abort the second node; it says nothing about the session wire,
	// which GateProtocolCompat checks for EXACT equality in both cases. Reusing
	// it here would silently disable this gate on exactly the path that most
	// needs it.
	syncOK, syncWhy, err := cl.SessionSyncWireCompatible()
	if err != nil {
		return fmt.Errorf("session-sync wire check: %w", err)
	}
	if !syncOK {
		return fmt.Errorf("session-sync wire incompatible with peer (%s) — draining would "+
			"hand over to a node that cannot receive this node's sessions; use "+
			"image-replace (LANE 2), which gates on this version explicitly", syncWhy)
	}
	ready, err := cl.PeerTakeoverReady()
	if err != nil {
		return fmt.Errorf("peer-takeover-ready check: %w", err)
	}
	if !ready {
		return fmt.Errorf("peer is not takeover-ready — refusing to drain (would strand VIPs)")
	}

	setClusterDrainDeadline(cl, deadline)
	if err := cl.ForceSecondary(); err != nil {
		return fmt.Errorf("force secondary: %w", err)
	}

	// Wait for the STRONG drain predicate. If it does not hold within the
	// deadline, the caller must NOT proceed AND we must NOT leave the node
	// force-demoted with the peer not having taken over — that would strand the
	// VIPs (r2 Codex). FAIL BACK (ResetFailover) before returning the error, so
	// this node resumes serving rather than sitting demoted with no primary.
	dl := time.Now().Add(deadline)
	for {
		ok, derr := cl.DrainComplete()
		if derr == nil && ok {
			return nil
		}
		// Bound the next sleep to the remaining time so we do not overshoot the
		// deadline by up to a full poll interval (Copilot): small deadlines (incl.
		// tests) must not silently turn into deadline+interval.
		if time.Now().After(dl) {
			if rbErr := cl.ResetFailover(); rbErr != nil {
				return fmt.Errorf("drain did not complete within %s AND failback "+
					"failed (%v) — node may be stranded demoted; operator attention needed "+
					"(drain error: %v)", deadline, rbErr, derr)
			}
			// #9038: "failed back" here was an acknowledgement, not an
			// observation — same defect as the rolling abort branch, same fix.
			// A nil ResetFailover re-runs the election; with a healthy peer
			// holding the RG the node stays SECONDARY and the reset still
			// returns nil.
			rejoined, rerr := cl.LocalRejoinComplete()
			if rerr != nil || !rejoined {
				note := ""
				if rerr == nil {
					note = kernelHoldNote(cl)
				}
				return fmt.Errorf("drain did not complete within %s AND the failback was "+
					"ACKNOWLEDGED but this node has NOT resumed ownership of every "+
					"redundancy group (local-rejoined=%v readback-error=%v)%s — operator "+
					"attention needed (drain error: %v)", deadline, rejoined, rerr, note, derr)
			}
			if derr != nil {
				return fmt.Errorf("drain did not complete within %s (failed back, CONFIRMED; last error: %w)", deadline, derr)
			}
			return fmt.Errorf("drain did not complete within %s (peer did not take over / sync not clean; failed back, CONFIRMED)", deadline)
		}
		sleepBounded(dl, drainPollInterval)
	}
}

// sleepBounded sleeps for `interval`, but never past dl — so a poll loop
// re-checks (and reports timeout) at the deadline rather than overshooting it by
// up to a full interval.
//
// #7424: `interval` was `drainPollInterval` until rolling.go's waitPredicate
// became the third caller. That loop polls on the caller-supplied
// RollingConfig.PollInterval, so the interval is a parameter rather than a
// package constant; the two kernel-drain callers pass drainPollInterval and are
// unchanged in behaviour.
func sleepBounded(dl time.Time, interval time.Duration) {
	rem := time.Until(dl)
	if rem <= 0 {
		return
	}
	if rem < interval {
		time.Sleep(rem)
		return
	}
	time.Sleep(interval)
}

// errKernelUpgradeHoldPreserved marks a binary rolling rejoin timeout whose
// local-rejoined=false readback is caused by a preserved node-global
// kernel-upgrade election hold (#19519). Callers inspect it so they do NOT
// advise the operator to blindly run `xpfd upgrade kernel rejoin` (which would
// clear the hold).
var errKernelUpgradeHoldPreserved = errors.New("kernel-upgrade election hold preserved")

type kernelHoldPreservedError struct {
	cause error
}

func (e *kernelHoldPreservedError) Error() string { return e.cause.Error() }
func (e *kernelHoldPreservedError) Unwrap() []error {
	return []error{e.cause, errKernelUpgradeHoldPreserved}
}

// RejoinAndConfirm confirms inbound bulk state before clearing the local
// ForceSecondary hold AND the node-global kernel-upgrade election hold
// (`xpfd upgrade kernel rejoin` -> KernelRejoin / `cluster-rejoin`), then
// confirms election eligibility after the reset. The node must remain held
// secondary while the restarted daemon's session table is incomplete:
// resetting first would let election promote it before #10261's late bulk flow
// arrives.
func RejoinAndConfirm(cl RollingCluster, deadline time.Duration) error {
	return rejoinAndConfirmWith(cl, deadline, drainPollInterval, nil, 0, true)
}

// rejoinAndConfirm shares the bounded rejoin state machine with binary rolling
// upgrades/rollbacks, whose RollingConfig supplies a testable and
// operator-selected poll cadence. Unlike RejoinAndConfirm (the kernel-channel
// rejoin), binary rolling calls ResetFailover (per-RG reset) and NEVER clears
// any node-global kernel-upgrade election hold (#19519).
//
// #18415: when logf is non-nil, a progress line (phase, elapsed against the
// deadline, the four predicates and the last errors) is logged every
// progressEvery. The binary rolling paths pass the Runner's logf; the kernel
// roll's RejoinAndConfirm passes nil and stays as before.
func rejoinAndConfirm(cl RollingCluster, deadline, pollInterval time.Duration,
	logf func(format string, args ...any), progressEvery time.Duration) error {
	return rejoinAndConfirmWith(cl, deadline, pollInterval, logf, progressEvery, false)
}

func rejoinAndConfirmWith(cl RollingCluster, deadline, pollInterval time.Duration,
	logf func(format string, args ...any), progressEvery time.Duration, clearKernelHold bool) error {
	dl := time.Now().Add(deadline)
	if pollInterval <= 0 {
		pollInterval = drainPollInterval
	}
	progress := newWaitProgress(logf, "rejoin, held secondary until the inbound bulk prime completes",
		"", deadline, progressEvery)
	var lastAErr, lastSErr, lastBErr, lastRErr error
	var lastHeld bool
	var lastHoldReason string
	timeout := func(alive, synced, bulkPrimed, rejoined bool) error {
		base := fmt.Errorf("rejoin not confirmed within %s "+
			"(peer-alive=%v sync-established=%v bulk-primed=%v local-rejoined=%v)",
			deadline, alive, synced, bulkPrimed, rejoined)
		var details []string
		if lastAErr != nil {
			details = append(details, fmt.Sprintf("last peer-alive error: %v", lastAErr))
		}
		if lastSErr != nil {
			details = append(details, fmt.Sprintf("last sync-established error: %v", lastSErr))
		}
		if lastBErr != nil {
			details = append(details, fmt.Sprintf("last session-sync bulk-prime error: %v", lastBErr))
		}
		if lastRErr != nil {
			details = append(details, fmt.Sprintf("last local-rejoin error: %v", lastRErr))
		}
		if lastHeld {
			reason := lastHoldReason
			if reason == "" {
				reason = "kernel-upgrade election hold active"
			}
			if clearKernelHold {
				details = append(details, fmt.Sprintf("kernel-upgrade election hold still active (%s)", reason))
			} else {
				details = append(details, fmt.Sprintf("kernel-upgrade election hold still active and preserved (%s)", reason))
			}
		}
		if len(details) > 0 {
			err := fmt.Errorf("%w; %s", base, strings.Join(details, "; "))
			if lastHeld && !clearKernelHold {
				return &kernelHoldPreservedError{cause: err}
			}
			return err
		}
		return base
	}

	// Phase 1: the node is still held secondary. Wait for the peer, sync
	// transport, and the actual inbound BulkEnd before allowing election to
	// resume. LocalRejoinComplete is intentionally not queried yet: reset has
	// not been requested and false is expected.
	var alive, synced, bulkPrimed bool
	for {
		if !time.Now().Before(dl) {
			return timeout(alive, synced, bulkPrimed, false)
		}
		var aerr, serr, berr error
		alive, aerr = cl.PeerAlive()
		synced, serr = cl.SyncEstablished()
		bulkPrimed, berr = cl.SessionSyncBulkPrimed()
		if aerr == nil && serr == nil && berr == nil && alive && synced && bulkPrimed {
			break
		}
		if aerr != nil {
			lastAErr = aerr
		}
		if serr != nil {
			lastSErr = serr
		}
		if berr != nil {
			lastBErr = berr
		} else if !bulkPrimed {
			lastBErr = fmt.Errorf("session-sync inbound bulk prime not complete")
		}
		progress.observe(fmt.Sprintf("peer-alive=%v sync-established=%v bulk-primed=%v "+
			"local-rejoined=not-queried-before-reset", alive, synced, bulkPrimed),
			errors.Join(lastAErr, lastSErr, lastBErr))
		sleepBounded(dl, pollInterval)
	}

	// Phase 2: only now clear the hold, then confirm every configured RG has
	// actually resumed election eligibility before the caller advances.
	// The predicate RPCs above can consume the remaining deadline. Never clear
	// the ForceSecondary hold after the caller's rejoin bound has expired.
	if !time.Now().Before(dl) {
		return timeout(alive, synced, bulkPrimed, false)
	}
	if clearKernelHold {
		if err := cl.KernelRejoin(); err != nil {
			return fmt.Errorf("kernel rejoin: %w", err)
		}
	} else {
		if err := cl.ResetFailover(); err != nil {
			return fmt.Errorf("reset failover: %w", err)
		}
	}
	if progress != nil {
		progress.phase = "rejoin, failover reset sent, confirming every RG rejoined"
	}
	var rejoined bool
	for {
		if !time.Now().Before(dl) {
			return timeout(alive, synced, bulkPrimed, rejoined)
		}
		var aerr, serr, berr, rerr error
		alive, aerr = cl.PeerAlive()
		synced, serr = cl.SyncEstablished()
		bulkPrimed, berr = cl.SessionSyncBulkPrimed()
		rejoined, rerr = cl.LocalRejoinComplete()
		if aerr == nil && serr == nil && berr == nil && rerr == nil &&
			alive && synced && bulkPrimed && rejoined {
			return nil
		}
		if aerr != nil {
			lastAErr = aerr
		}
		if serr != nil {
			lastSErr = serr
		}
		if berr != nil {
			lastBErr = berr
		} else if !bulkPrimed {
			lastBErr = fmt.Errorf("session-sync inbound bulk prime not complete")
		}
		if rerr != nil {
			lastRErr = rerr
			lastHeld = false
			lastHoldReason = ""
		} else if !rejoined {
			if held, reason, herr := cl.KernelUpgradeHeld(); herr == nil {
				lastHeld = held
				lastHoldReason = reason
			} else {
				lastRErr = herr
				lastHeld = false
				lastHoldReason = ""
			}
		} else {
			lastHeld = false
			lastHoldReason = ""
		}
		state := fmt.Sprintf("peer-alive=%v sync-established=%v bulk-primed=%v local-rejoined=%v",
			alive, synced, bulkPrimed, rejoined)
		if lastHeld {
			state += " kernel-upgrade-held=true"
		}
		progress.observe(state, errors.Join(lastAErr, lastSErr, lastBErr, lastRErr))
		sleepBounded(dl, pollInterval)
	}
}
