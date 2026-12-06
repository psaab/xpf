// #19499: two coupled regression guards:
//  1. disableMaskResolved must give each sequential systemctl leg
//     (`is-enabled`, `disable --now`, `mask`) its own bounded timeout context,
//     so a slow or timed-out earlier leg never hands an already-expired
//     context to a subsequent leg (where os/exec.Cmd.Start fails immediately
//     with bare context.DeadlineExceeded).
//  2. commitAndApply / commitConfirmedAndApply with a non-fatal post-promotion
//     apply tail error wrapping context.DeadlineExceeded (the #7618 shape)
//     must return (nonNilCompiled, err) without ErrCommittedNotApplied and
//     classify via configstore.ClassifyCommitError as CommitErrCommittedTail
//     (NOT pre-promotion CommitErrDeadlineExceeded "commit busy").
package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

func TestDisableMaskResolvedPerLegTimeout19499(t *testing.T) {
	installFakeSystemd := func(t *testing.T, timeout time.Duration, fn func(context.Context, ...string) ([]byte, error)) {
		t.Helper()
		origBooted := systemdBootedFn
		origTimeout := resolvedSystemctlTimeoutVal
		origRun := runResolvedSystemctlCmdFn
		systemdBootedFn = func() bool { return true }
		resolvedSystemctlTimeoutVal = timeout
		runResolvedSystemctlCmdFn = fn
		t.Cleanup(func() {
			systemdBootedFn = origBooted
			resolvedSystemctlTimeoutVal = origTimeout
			runResolvedSystemctlCmdFn = origRun
		})
	}

	t.Run("leg1_timeout_does_not_expire_leg2_or_leg3", func(t *testing.T) {
		const (
			legTimeout = 200 * time.Millisecond
			leg2Work   = 25 * time.Millisecond
		)
		var legs [][]string
		var deadlines []time.Time

		installFakeSystemd(t, legTimeout, func(ctx context.Context, args ...string) ([]byte, error) {
			legs = append(legs, slices.Clone(args))
			dl, ok := ctx.Deadline()
			if !ok {
				t.Fatalf("leg %v received context without a deadline", args)
			}
			deadlines = append(deadlines, dl)

			switch args[0] {
			case "is-enabled":
				// Block until leg 1's own context genuinely expires.
				<-ctx.Done()
				return nil, ctx.Err()
			case "disable":
				if err := ctx.Err(); err != nil {
					t.Fatalf("disable leg received already-expired context from leg 1: %v", err)
				}
				if !dl.After(deadlines[0]) {
					t.Fatalf("disable leg deadline %v did not advance past expired is-enabled deadline %v", dl, deadlines[0])
				}
				// Spend measurable time on leg 2 so leg 3's fresh per-leg
				// deadline must advance monotonically past leg 2's deadline.
				time.Sleep(leg2Work)
				if err := ctx.Err(); err != nil {
					t.Fatalf("disable leg expired unexpectedly: %v", err)
				}
				return nil, nil
			case "mask":
				if err := ctx.Err(); err != nil {
					t.Fatalf("mask leg received already-expired context: %v", err)
				}
				if !dl.After(deadlines[1]) {
					t.Fatalf("mask leg deadline %v did not advance past disable deadline %v", dl, deadlines[1])
				}
				if advance := dl.Sub(deadlines[1]); advance < leg2Work/2 {
					t.Fatalf("mask leg deadline advance = %v, want >= %v (legs 2 and 3 must not share a context)", advance, leg2Work/2)
				}
				if rem := time.Until(dl); rem < legTimeout/2 {
					t.Fatalf("mask leg remaining budget = %v, want fresh per-leg budget (>= %v)", rem, legTimeout/2)
				}
				return nil, nil
			default:
				t.Fatalf("unexpected systemctl args: %v", args)
				return nil, nil
			}
		})

		if err := disableMaskResolved(); err != nil {
			t.Fatalf("disableMaskResolved() = %v, want nil when legs 2 and 3 get fresh per-leg budgets", err)
		}
		if len(legs) != 3 {
			t.Fatalf("ran %d systemctl legs (%v), want 3", len(legs), legs)
		}
		if !slices.Equal(legs[0], []string{"is-enabled", "systemd-resolved.service"}) ||
			!slices.Equal(legs[1], []string{"disable", "--now", "systemd-resolved.service"}) ||
			!slices.Equal(legs[2], []string{"mask", "systemd-resolved.service"}) {
			t.Fatalf("unexpected leg sequence: %v", legs)
		}
	})

	t.Run("already_masked_short_circuits", func(t *testing.T) {
		for _, tok := range []string{"masked\n", "not-found\n"} {
			t.Run(tok[:len(tok)-1], func(t *testing.T) {
				calls := 0
				installFakeSystemd(t, time.Second, func(ctx context.Context, args ...string) ([]byte, error) {
					calls++
					if args[0] != "is-enabled" {
						t.Fatalf("unexpected follow-up leg %v after %q", args, tok)
					}
					return []byte(tok), errors.New("exit status 1")
				})
				if err := disableMaskResolved(); err != nil {
					t.Fatalf("disableMaskResolved() = %v, want nil for %q", err, tok)
				}
				if calls != 1 {
					t.Fatalf("calls = %d, want 1", calls)
				}
			})
		}
	})

	t.Run("leg2_timeout_surfaces_deadline_without_running_leg3", func(t *testing.T) {
		var legs []string
		installFakeSystemd(t, 25*time.Millisecond, func(ctx context.Context, args ...string) ([]byte, error) {
			legs = append(legs, args[0])
			switch args[0] {
			case "is-enabled":
				return []byte("enabled\n"), nil
			case "disable":
				<-ctx.Done()
				return nil, ctx.Err()
			default:
				t.Fatalf("unexpected leg after disable failure: %v", args)
				return nil, nil
			}
		})

		err := disableMaskResolved()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("disableMaskResolved() = %v, want wrapped context.DeadlineExceeded", err)
		}
		if !slices.Equal(legs, []string{"is-enabled", "disable"}) {
			t.Fatalf("legs = %v, want [is-enabled disable]", legs)
		}
	})
}

func TestCommitTailDeadlineClassifiedAsCommittedTail19499(t *testing.T) {
	tailDeadlineErr := fmt.Errorf("disable+mask systemd-resolved: disable --now systemd-resolved: %w ()",
		context.DeadlineExceeded)

	for _, confirmed := range []bool{false, true} {
		label := "commit"
		if confirmed {
			label = "commit-confirmed"
		}
		t.Run(label+"/post_promotion_tail_deadline", func(t *testing.T) {
			s := newCommitReadyStore(t, "system host-name OLD", "system host-name NEW")
			t.Cleanup(s.Close)
			d := &Daemon{applySem: semaphore.NewWeighted(1), store: s}
			d.applyBodyForTest = func(_ *config.Config) {}
			d.applyErrForTest = tailDeadlineErr

			var syncCalls int
			d.syncPeerForTest = func() { syncCalls++ }

			var compiled *config.Config
			var err error
			if confirmed {
				compiled, err = d.commitConfirmedAndApply(t.Context(), configstore.InternalCommitter(), 1, peerSyncAlways)
			} else {
				compiled, err = d.commitAndApply(t.Context(), configstore.InternalCommitter(), "", peerSyncAlways)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want wrapped context.DeadlineExceeded", err)
			}
			if errors.Is(err, configstore.ErrCommittedNotApplied) {
				t.Fatalf("non-fatal tail deadline must not wrap ErrCommittedNotApplied: %v", err)
			}
			if compiled == nil || compiled.System.HostName != "NEW" {
				t.Fatalf("compiled = %+v, want non-nil NEW config", compiled)
			}
			if got := s.ActiveConfig().System.HostName; got != "NEW" {
				t.Fatalf("active host-name = %q, want NEW (promoted)", got)
			}
			if syncCalls != 1 {
				t.Fatalf("non-fatal tail deadline must still sync to peer (#7618); got %d pushes", syncCalls)
			}
			if got := configstore.ClassifyCommitError(compiled, err); got != configstore.CommitErrCommittedTail {
				t.Fatalf("ClassifyCommitError(compiled, tailDeadlineErr) = %v, want CommitErrCommittedTail (#19499)", got)
			}
		})

		t.Run(label+"/pre_promotion_deadline_stays_deadline", func(t *testing.T) {
			s := newCommitReadyStore(t, "system host-name OLD", "system host-name NEW")
			t.Cleanup(s.Close)
			d := &Daemon{applySem: semaphore.NewWeighted(1), store: s}
			d.applyBodyForTest = func(_ *config.Config) {}

			expiredCtx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer cancel()

			var compiled *config.Config
			var err error
			if confirmed {
				compiled, err = d.commitConfirmedAndApply(expiredCtx, configstore.InternalCommitter(), 1, peerSyncNever)
			} else {
				compiled, err = d.commitAndApply(expiredCtx, configstore.InternalCommitter(), "", peerSyncNever)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want context.DeadlineExceeded", err)
			}
			if compiled != nil {
				t.Fatalf("pre-promotion deadline must return nil compiled config, got %+v", compiled)
			}
			if got := s.ActiveConfig().System.HostName; got != "OLD" {
				t.Fatalf("active host-name = %q, want OLD (not promoted)", got)
			}
			if got := configstore.ClassifyCommitError(compiled, err); got != configstore.CommitErrDeadlineExceeded {
				t.Fatalf("ClassifyCommitError(nil, prePromoDeadline) = %v, want CommitErrDeadlineExceeded", got)
			}
		})
	}
}
