package frr

import "context"

type primaryReloadOutcome19918 uint8

const (
	primaryReloadSucceeded primaryReloadOutcome19918 = iota
	primaryReloadVerifiedEmpty
	primaryReloadFailed
)

type primaryReloadResult19918 struct {
	outcome        primaryReloadOutcome19918
	primaryErr     error
	pytoolsMissing bool
}

// reloadTestConvergedCtx15203 reports whether `frr-reload.py --test` against
// the on-disk frr.conf finds no diff to the live running config (#15203,
// #19918), honoring caller ctx cancellation so cancelling a retry episode or
// manager lifetime interrupts the verifier immediately. A non-nil executor
// result, unsupported executor, or cancelled ctx reports false (fail closed).
func (m *Manager) reloadTestConvergedCtx15203(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	tester, ok := m.executor().(interface {
		FrrReloadPyTest(ctx context.Context, conf string) error
	})
	if !ok {
		return false
	}
	tctx, tcancel := context.WithTimeout(ctx, reloadTimeout)
	defer tcancel()
	if err := tester.FrrReloadPyTest(tctx, m.frrConf); err != nil {
		return false
	}
	return ctx.Err() == nil
}

// attemptPrimaryReloadLocked19918 runs `frr-reload.py --reload` under ctx and
// classifies the outcome uniformly for both foreground reloadLocked and
// degraded retryReloadOnce (#19918):
//   - primaryReloadSucceeded: primary exited 0;
//   - primaryReloadVerifiedEmpty: primary exited non-zero (not missing-tool),
//     but `frr-reload.py --test` under ctx certified an empty diff (#15203);
//   - primaryReloadFailed: missing tool (logged once, pytoolsMissing=true),
//     remaining diff, verifier error, or cancelled context.
//
// Callers still reconcile QNH metric overlays BEFORE declaring convergence,
// and only foreground reloadLocked falls back to additive `vtysh -f`.
// Caller must hold reloadMu and have already restored static NHT binding.
func (m *Manager) attemptPrimaryReloadLocked19918(ctx context.Context) primaryReloadResult19918 {
	pctx, pcancel := context.WithTimeout(ctx, reloadTimeout)
	perr := m.scrubErrorLocked(m.executor().FrrReloadPy(pctx, m.frrConf))
	pcancel()
	if perr == nil {
		return primaryReloadResult19918{outcome: primaryReloadSucceeded}
	}
	if isFrrReloadPyMissing(perr) {
		m.warnPytoolsOnce(perr)
		return primaryReloadResult19918{
			outcome:        primaryReloadFailed,
			primaryErr:     perr,
			pytoolsMissing: true,
		}
	}
	if m.reloadTestConvergedCtx15203(ctx) {
		return primaryReloadResult19918{
			outcome:    primaryReloadVerifiedEmpty,
			primaryErr: perr,
		}
	}
	return primaryReloadResult19918{
		outcome:    primaryReloadFailed,
		primaryErr: perr,
	}
}

// reloadTestConverged15203 keeps the manager-lifetime verifier helper for
// internal callers/tests while delegating to the cancellation-aware helper.
func (m *Manager) reloadTestConverged15203() bool {
	return m.reloadTestConvergedCtx15203(m.lifetimeCtx())
}
