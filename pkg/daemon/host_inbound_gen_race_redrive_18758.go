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
	if strings.Contains(msg, hostInboundOverlayGenRaceHint18758) {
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
//   - Fires ONLY when snapshot publication landed on hold #1 (publishLanded)
//     AND origErr carries a replaceable *hostInboundTailGenRaceError (produced
//     solely for xnft.ErrGenerationChanged, never content mismatch). Deferred
//     snapshot publications (!publishLanded) MUST NOT re-drive: applyConfigLocked
//     already failed/wiped the deferred publication on hold #1, so clearing
//     origErr to nil would falsely ACK config-sync without a landed snapshot.
//   - Strictly ONE-SHOT (no loop): if the second attempt also fails with
//     xnft.ErrGenerationChanged, it fails closed with the sentinel and operator
//     hint intact.
//   - Re-runs the full applyHostInboundFilter(compiled) — install, readback,
//     conntrack flush, obsolete gap/pre-activation fence deletion, and early-
//     barrier handoff — against the current live overlay.
//   - Fences against shutdown, factory reset, bootstrap entry, newer config
//     promotions (store.ActiveSnapshot() != promotedGen), AND any interleaved
//     same-generation applyConfigLocked (applyConfigSeq != capturedApplySeq):
//     a superseded apply aborts cleanly without overwriting newer state or
//     wiping a newer apply's debt/applied marker.
func (d *Daemon) redriveHostInboundAfterGenRace(
	compiled *config.Config,
	promotedGen uint64,
	capturedApplySeq uint64,
	appliedDigest string,
	publishLanded bool,
	otherLocalErrs bool,
	origErr error,
	dischargeRollbackDebt bool,
) error {
	if d == nil || compiled == nil || !publishLanded {
		return origErr
	}
	if _, ok := replaceHostInboundTailGenRaceErr(origErr, nil); !ok {
		return origErr
	}
	if d.testBeforeHostInboundGenRaceRedrive != nil {
		d.testBeforeHostInboundGenRaceRedrive()
	}
	permit, ok := d.acquireApplyForBackground(d.applyCancelCtx(), applyBgOpts{
		who:             "redriveHostInboundOnGenRace18758",
		retestFence:     true,
		retestBootstrap: true,
		retestReset:     true,
		retestCtx:       true,
		nilProceed:      true,
	})
	if !ok {
		return origErr
	}
	defer permit.Release()
	if d.applyConfigSeq != capturedApplySeq {
		slog.Info("host-inbound generation-race re-drive skipped: interleaved config apply ran",
			"promoted_gen", promotedGen, "captured_seq", capturedApplySeq, "current_seq", d.applyConfigSeq, "issue", "#18758")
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
	updated, replaced := replaceHostInboundTailGenRaceErr(origErr, redriveErr)
	if !replaced {
		return origErr
	}
	if redriveErr == nil && !otherLocalErrs {
		if dischargeRollbackDebt {
			d.noteConfigApplyResult(nil)
			d.stampDigestIfConvergedUnderSem(nil, appliedDigest)
		} else {
			d.stampDigestIfConvergedUnderSem(nil, appliedDigest)
		}
	} else if dischargeRollbackDebt && redriveErr != nil {
		slog.Error("commit confirmed auto-rollback host-inbound generation-race re-drive failed",
			"err", redriveErr, "issue", "#18758")
		d.noteConfigApplyResult(updated)
	}
	return updated
}
