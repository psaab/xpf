package daemon

import (
	"context"
	"errors"
	"log/slog"

	"golang.org/x/sync/semaphore"
)

// errApplyLockUnavailable is returned by request-scoped apply-lock acquisitions
// when the daemon has no initialized apply semaphore and nilProceed is false.
var errApplyLockUnavailable = errors.New("apply lock unavailable")

// applyPermit is a stack-allocated value handle representing an acquired hold
// on Daemon.applySem (#17022). Using a value handle keeps uncontended
// acquisitions at 0 B/op (preserving #16777 hot ticks) while making Release
// idempotent and safe on unheld permits (#8597).
type applyPermit struct {
	sem  *semaphore.Weighted
	held bool
}

// Release releases the held semaphore permit once. Calling Release on a nil,
// zero-value, or already-released permit is a safe no-op (#8597).
func (p *applyPermit) Release() {
	if p != nil && p.held && p.sem != nil {
		p.held = false
		p.sem.Release(1)
	}
}

// Held reports whether this permit currently holds Daemon.applySem.
func (p applyPermit) Held() bool { return p.held }

// hasApplyLock reports whether the daemon has an initialized apply semaphore.
func (d *Daemon) hasApplyLock() bool { return d != nil && d.applySem != nil }

// acquireApplyForShutdownDefault provides a one-shot bounded shutdown acquire
// using the default applyCloseoutDrainTimeout for callers outside the ordered
// shutdown sequence (#17014).
func (d *Daemon) acquireApplyForShutdownDefault() (applyPermit, error) {
	ctx, cancel := newShutdownApplyContext()
	defer cancel()
	return d.acquireApplyForShutdown(ctx)
}

// acquireApplyForShutdown uses the shared shutdown deadline across ordered
// teardown call sites (#17014). After ctx expires, only a nonblocking
// TryAcquire is attempted so a later teardown step can still proceed if the
// permit has become free. When applySem is nil, it returns an unheld permit
// and a nil error.
func (d *Daemon) acquireApplyForShutdown(ctx context.Context) (applyPermit, error) {
	if !d.hasApplyLock() {
		return applyPermit{}, nil
	}
	if ctx == nil {
		return d.acquireApplyForShutdownDefault()
	}
	if err := ctx.Err(); err != nil {
		if d.applySem.TryAcquire(1) {
			return applyPermit{sem: d.applySem, held: true}, nil
		}
		return applyPermit{}, err
	}
	if err := d.applySem.Acquire(ctx, 1); err != nil {
		return applyPermit{}, err
	}
	return applyPermit{sem: d.applySem, held: true}, nil
}

// acquireApplyForRequest acquires the apply semaphore for a request-scoped or
// synchronous operation bounded by ctx. When applySem is nil, nilProceed=true
// returns an unheld permit and nil error; nilProceed=false returns
// errApplyLockUnavailable.
func (d *Daemon) acquireApplyForRequest(ctx context.Context, nilProceed bool) (applyPermit, error) {
	if !d.hasApplyLock() {
		if nilProceed {
			return applyPermit{}, nil
		}
		return applyPermit{}, errApplyLockUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := d.applySem.Acquire(ctx, 1); err != nil {
		return applyPermit{}, err
	}
	return applyPermit{sem: d.applySem, held: true}, nil
}

// applyTxOpts configures an uncancellable transaction/settlement acquisition
// via acquireApplyForTransaction.
type applyTxOpts struct {
	who         string
	retestFence bool
	retestReset bool
	nilProceed  bool
}

// acquireApplyForTransaction acquires the apply semaphore uncancellably
// (context.Background()) for an internal state transition or stale-owner
// settlement that has no request context to cancel it. It returns no error
// because Acquire(context.Background(), 1) cannot fail; the bool reports
// whether the caller may proceed.
//
// When retestFence is set, the monotonic shutdown fence is tested both before
// and after Acquire (#15054/#6788). When retestReset is set, isResetting is
// tested under the acquired permit (#5281) so a recoverable failed factoryReset
// that clears the flag before releasing applySem cannot cause a false refusal.
func (d *Daemon) acquireApplyForTransaction(opts applyTxOpts) (applyPermit, bool) {
	if !d.hasApplyLock() {
		if d != nil && opts.retestFence && d.applyFencedForBackground() {
			return applyPermit{}, false
		}
		if d != nil && opts.retestReset && d.isResetting() {
			return applyPermit{}, false
		}
		return applyPermit{}, opts.nilProceed
	}
	if opts.retestFence && d.applyFencedForBackground() {
		if opts.who != "" {
			slog.Info("shutdown: refusing transaction apply; the daemon is stopping",
				"caller", opts.who, "issue", "#15054")
		}
		return applyPermit{}, false
	}
	_ = d.applySem.Acquire(context.Background(), 1)
	permit := applyPermit{sem: d.applySem, held: true}
	if opts.retestFence && d.applyFencedForBackground() {
		permit.Release()
		if opts.who != "" {
			slog.Info("shutdown: refusing transaction apply; the daemon began stopping "+
				"while waiting for the apply lock",
				"caller", opts.who, "issue", "#15054")
		}
		return applyPermit{}, false
	}
	if opts.retestReset && d.isResetting() {
		permit.Release()
		return applyPermit{}, false
	}
	return permit, true
}

// applyBgOpts configures a background apply-semaphore acquisition via
// acquireApplyForBackground. Each caller specifies only the gates that apply
// to its lifecycle tier so Tier-2 HA relinquish and bootstrap-compatible
// reconcilers retain their exact admission semantics.
type applyBgOpts struct {
	who             string
	retestFence     bool
	retestBootstrap bool
	retestReset     bool
	retestCtx       bool
	nilProceed      bool
	logRefusal      bool
}

// acquireApplyForBackground acquires the apply semaphore for background
// reconciliation or retry loops bounded by ctx, optionally testing shutdown
// fence, bootstrap mode, and ctx cancellation before and after acquiring the
// permit. When retestReset is set, isResetting is tested under the held permit
// (and in the nil-sem branch when no semaphore exists) so a recoverable failed
// factoryReset that clears resetting before releasing applySem (#5281) does
// not falsely refuse a parked one-shot caller. The returned bool reports
// whether the caller may proceed; when true and applySem is non-nil, the caller
// owns permit and must call permit.Release().
func (d *Daemon) acquireApplyForBackground(ctx context.Context, opts applyBgOpts) (applyPermit, bool) {
	if d == nil {
		return applyPermit{}, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.retestFence && d.applyFencedForBackground() {
		if opts.logRefusal {
			slog.Info("shutdown: refusing background config apply; the daemon is stopping",
				"caller", opts.who, "issue", "#6788")
		}
		return applyPermit{}, false
	}
	if opts.retestBootstrap && d.inBootstrap() {
		if opts.logRefusal {
			slog.Info("bootstrap: refusing background config apply; takeover stays suppressed until an authorized recovery transition (commit, sync, rollback)",
				"caller", opts.who, "issue", "#9884")
		}
		return applyPermit{}, false
	}
	if opts.retestCtx && ctx.Err() != nil {
		if opts.logRefusal {
			slog.Info("shutdown: background config apply acquire cancelled; the daemon is stopping",
				"caller", opts.who, "issue", "#17018")
		}
		return applyPermit{}, false
	}
	if !d.hasApplyLock() {
		if opts.retestReset && d.isResetting() {
			return applyPermit{}, false
		}
		return applyPermit{}, opts.nilProceed
	}
	if err := d.applySem.Acquire(ctx, 1); err != nil {
		if opts.logRefusal {
			slog.Info("shutdown: background config apply acquire cancelled; the daemon is stopping",
				"caller", opts.who, "issue", "#17018")
		}
		return applyPermit{}, false
	}
	permit := applyPermit{sem: d.applySem, held: true}
	if opts.retestCtx && ctx.Err() != nil {
		permit.Release()
		return applyPermit{}, false
	}
	if opts.retestFence && d.applyFencedForBackground() {
		// Fenced while we waited: the apply we queued behind was the last one,
		// and the shutdown drain is what freed this semaphore. Hand it straight
		// back rather than becoming the apply that runs after the drain (#6788).
		permit.Release()
		if opts.logRefusal {
			slog.Info("shutdown: refusing background config apply; the daemon began stopping "+
				"while this applier waited for the apply lock",
				"caller", opts.who, "issue", "#6788")
		}
		return applyPermit{}, false
	}
	if opts.retestBootstrap && d.inBootstrap() {
		// Entered bootstrap while we waited: the transition that flipped it
		// (a rollback to the safe state) already determined this generation
		// must not take over. Hand the semaphore straight back (#9884).
		permit.Release()
		if opts.logRefusal {
			slog.Info("bootstrap: refusing background config apply; the daemon entered bootstrap "+
				"while this applier waited for the apply lock",
				"caller", opts.who, "issue", "#9884")
		}
		return applyPermit{}, false
	}
	if opts.retestReset && d.isResetting() {
		permit.Release()
		return applyPermit{}, false
	}
	return permit, true
}

// beginBackgroundApplyLock is the canonical full-config background apply gate
// (#6788, #9884, #15054, #17018). It tests shutdown fence, bootstrap mode, and
// context cancellation both before and after acquiring applySem, logging any
// refusal. When ctx is nil, it falls back to d.backgroundApplyCtx().
func (d *Daemon) beginBackgroundApplyLock(ctx context.Context, who string) (applyPermit, bool) {
	if d == nil {
		return applyPermit{}, false
	}
	if ctx == nil {
		ctx = d.backgroundApplyCtx()
	}
	return d.acquireApplyForBackground(ctx, applyBgOpts{
		who:             who,
		retestFence:     true,
		retestBootstrap: true,
		retestCtx:       true,
		logRefusal:      true,
	})
}

// acquireBackgroundApplyLock serializes non-full-config background work (such
// as DHCP lease-driven management route and DNS refreshes) under the daemon's
// backgroundApplyCtx() with pre- and post-acquire shutdown-fence and ctx checks
// (#6788, #17018), without bootstrap refusal.
func (d *Daemon) acquireBackgroundApplyLock(who string) (applyPermit, bool) {
	if d == nil {
		return applyPermit{}, false
	}
	return d.acquireApplyForBackground(d.backgroundApplyCtx(), applyBgOpts{
		who:         who,
		retestFence: true,
		retestCtx:   true,
	})
}

// tryAcquireApplyLock performs a pure nonblocking TryAcquire(1) with nil-refuse
// and no shutdown-fence check. Suitable for lock-ordered fast checks (such as
// callbacks running under Manager.mu) and no-debt periodic probes.
func (d *Daemon) tryAcquireApplyLock() (applyPermit, bool) {
	if !d.hasApplyLock() {
		return applyPermit{}, false
	}
	if !d.applySem.TryAcquire(1) {
		return applyPermit{}, false
	}
	return applyPermit{sem: d.applySem, held: true}, true
}
