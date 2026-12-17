package upgrade

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// TestHelperHealthCheckRejectsLateSuccessAfterDeadline20755 verifies #20755:
//  1. A status probe spending 70% + 70% of the deadline budget (dial + reply)
//     and returning a healthy response MUST fail with context.DeadlineExceeded.
//  2. A status probe spending 20% + 20% of the budget succeeds.
//  3. A healthy status probe whose final HelperExe resolution pushes past the
//     deadline MUST also fail with context.DeadlineExceeded.
func TestHelperHealthCheckRejectsLateSuccessAfterDeadline20755(t *testing.T) {
	versionsDir := t.TempDir()
	targetVer := "2.0.0"
	targetExe := filepath.Join(versionsDir, targetVer, "xpf-userspace-dp")
	const budget = 100 * time.Millisecond

	t.Run("overrun_70_plus_70_expires", func(t *testing.T) {
		check := HelperHealthProbe(HelperHealthDeps{
			VersionsDir:   versionsDir,
			ControlSocket: "/run/xpf/userspace-dp.sock",
			PollInterval:  10 * time.Millisecond,
			StatusTimeout: budget,
			UnitActive:    func(context.Context) (bool, error) { return true, nil },
			Status: func(_ string, timeout time.Duration) (bool, bool, int, error) {
				// Simulate two separate phases (dial + reply) each consuming 70% of budget.
				time.Sleep((timeout * 7) / 10)
				time.Sleep((timeout * 7) / 10)
				return true, true, 4242, nil
			},
			HelperExe: func(int) (string, error) { return targetExe, nil },
		})
		err := check(targetVer, budget)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("70%%+70%% late success error = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("within_20_plus_20_succeeds", func(t *testing.T) {
		check := HelperHealthProbe(HelperHealthDeps{
			VersionsDir:   versionsDir,
			ControlSocket: "/run/xpf/userspace-dp.sock",
			PollInterval:  10 * time.Millisecond,
			StatusTimeout: budget,
			UnitActive:    func(context.Context) (bool, error) { return true, nil },
			Status: func(_ string, timeout time.Duration) (bool, bool, int, error) {
				time.Sleep((timeout * 2) / 10)
				time.Sleep((timeout * 2) / 10)
				return true, true, 4242, nil
			},
			HelperExe: func(int) (string, error) { return targetExe, nil },
		})
		if err := check(targetVer, budget); err != nil {
			t.Fatalf("20%%+20%% within budget returned error = %v, want nil", err)
		}
	})

	t.Run("delayed_exe_resolver_expires", func(t *testing.T) {
		check := HelperHealthProbe(HelperHealthDeps{
			VersionsDir:   versionsDir,
			ControlSocket: "/run/xpf/userspace-dp.sock",
			PollInterval:  10 * time.Millisecond,
			StatusTimeout: budget,
			UnitActive:    func(context.Context) (bool, error) { return true, nil },
			Status:        func(string, time.Duration) (bool, bool, int, error) { return true, true, 4242, nil },
			HelperExe: func(int) (string, error) {
				time.Sleep(budget + 30*time.Millisecond)
				return targetExe, nil
			},
		})
		err := check(targetVer, budget)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("delayed HelperExe error = %v, want context.DeadlineExceeded", err)
		}
	})
}
