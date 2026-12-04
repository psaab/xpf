package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

const hostInboundOverlayGenRaceHint18758 = "a concurrent nftables commit raced the readback; re-run commit"

// hostInboundOverlayGenRaceError wraps a VerifyHostInboundOverlay failure when
// and only when it matched xnft.ErrGenerationChanged (#18758). It preserves
// errors.Is(err, xnft.ErrGenerationChanged) and errors.As(*GenerationChangedError)
// while guaranteeing the operator-actionable hint is present without duplicating
// it when the underlying netlinkInstaller error already carries it.
type hostInboundOverlayGenRaceError struct {
	err error
}

func (e *hostInboundOverlayGenRaceError) Error() string {
	msg := e.err.Error()
	if strings.Contains(msg, "raced the readback") {
		return fmt.Sprintf("verify host-input fence overlay: %s", msg)
	}
	return fmt.Sprintf("verify host-input fence overlay: %s (%s)", msg, hostInboundOverlayGenRaceHint18758)
}

func (e *hostInboundOverlayGenRaceError) Unwrap() error {
	return e.err
}

// hostInboundTailGenRaceError marks a host-inbound overlay generation race that
// originated specifically from applyTailReconcilesWithContext's tail
// applyHostInboundFilter step (#18758). Keeping this tag narrow guarantees the
// bounded post-release re-drive fires ONLY for that step — never on content
// mismatches, never on IPsec divert staging, and never on early-barrier handoff
// probes (which have their own #18746 re-read and retry owner).
type hostInboundTailGenRaceError struct {
	err error
}

func (e *hostInboundTailGenRaceError) Error() string {
	return e.err.Error()
}

func (e *hostInboundTailGenRaceError) Unwrap() error {
	return e.err
}

func hasHostInboundTailGenRaceErr(err error) bool {
	if err == nil {
		return false
	}
	var tailRace *hostInboundTailGenRaceError
	return errors.As(err, &tailRace)
}

// replaceHostInboundTailGenRaceErr replaces every *hostInboundTailGenRaceError
// operand in err (including nested errors.Join trees) with replacement, or
// drops it when replacement is nil. Any other errors joined alongside it are
// preserved in their original order.
func replaceHostInboundTailGenRaceErr(err error, replacement error) (error, bool) {
	if err == nil {
		return nil, false
	}
	if _, ok := err.(*hostInboundTailGenRaceError); ok {
		return replacement, true
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return err, false
	}
	subs := joined.Unwrap()
	out := make([]error, 0, len(subs))
	replacedAny := false
	for _, sub := range subs {
		next, replaced := replaceHostInboundTailGenRaceErr(sub, replacement)
		if replaced {
			replacedAny = true
		}
		if next != nil {
			out = append(out, next)
		}
	}
	if !replacedAny {
		return err, false
	}
	return errors.Join(out...), true
}

// redriveHostInboundAfterGenRace performs the single bounded automatic re-drive
// of host-inbound apply after a commit/sync/rollback's tail overlay readback
// failed with xnft.ErrGenerationChanged (#18758).
//
// Precondition: the caller MUST have ALREADY released its initial applySem
// hold. Taking a brand-new applySem hold here lets any queued HA transfer
// pre-activation (beginTransferPreActivation) acquire applySem FIFO in between,
// preserving the #18721/#18723 bound against transferPreActivateLockWait.
//
// Invariants:
//   - Fires ONLY when the caller observed *hostInboundTailGenRaceError (which
//     is produced solely for xnft.ErrGenerationChanged, never content mismatch).
//   - Strictly ONE-SHOT (no loop): if the second attempt also fails with
//     xnft.ErrGenerationChanged, it fails closed with the sentinel and operator
//     hint intact.
//   - Re-runs the full applyHostInboundFilter(compiled) — install, readback,
//     conntrack flush, obsolete gap/pre-activation fence deletion, and early-
//     barrier handoff — against the current live overlay.
//   - Fences against shutdown, factory reset, and newer config promotions
//     (store.ActiveSnapshot() != promotedGen): a superseded commit aborts
//     cleanly without overwriting newer state.
func (d *Daemon) redriveHostInboundAfterGenRace(
	compiled *config.Config,
	promotedGen uint64,
	appliedDigest string,
	otherLocalErrs bool,
	origErr error,
	dischargeRollbackDebt bool,
) error {
	if d == nil || compiled == nil || !hasHostInboundTailGenRaceErr(origErr) {
		return origErr
	}
	if d.testBeforeHostInboundGenRaceRedrive != nil {
		d.testBeforeHostInboundGenRaceRedrive()
	}
	if d.applySem != nil {
		if err := d.applySem.Acquire(d.applyCancelCtx(), 1); err != nil {
			return origErr
		}
		defer d.applySem.Release(1)
	}
	if d.isResetting() || d.applyFencedForBackground() || d.applyCancelCtx().Err() != nil {
		return origErr
	}
	if d.store != nil {
		if curGen, _ := d.store.ActiveSnapshot(); curGen != promotedGen {
			slog.Info("host-inbound generation-race re-drive skipped: superseded by newer config",
				"promoted_gen", promotedGen, "current_gen", curGen, "issue", "#18758")
			return origErr
		}
	}
	slog.Info("host-inbound overlay readback raced a concurrent nftables commit; running one-shot re-drive under a new applySem hold",
		"promoted_gen", promotedGen, "issue", "#18758")
	beginHostAuthAuthority14969()
	redriveErr := d.applyHostInboundFilter(compiled)
	if redriveErr == nil && !otherLocalErrs {
		if dischargeRollbackDebt {
			d.noteConfigApplyResult(nil)
		} else {
			d.stampDigestIfConvergedUnderSem(nil, appliedDigest)
		}
	}
	updated, replaced := replaceHostInboundTailGenRaceErr(origErr, redriveErr)
	if !replaced {
		return origErr
	}
	return updated
}
