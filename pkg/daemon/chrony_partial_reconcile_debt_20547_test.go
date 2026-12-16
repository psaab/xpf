package daemon

import (
	"context"
	"os"
	"testing"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
)

// TestApplySystemNTPLatchesReloadDebtOnPartialFileReconcileError20547 verifies
// that when applySystemNTP mutates an earlier managed chrony file and then
// hits a reconcile error on a later file, the owed reload leg(s) are latched
// immediately so neither the periodic retry owner nor a subsequent converged
// apply loses the reload.
func TestApplySystemNTPLatchesReloadDebtOnPartialFileReconcileError20547(t *testing.T) {
	t.Run("sources written then threshold reconcile fails; reassert replays", func(t *testing.T) {
		d, calls, _ := chronyDaemon6800(t)
		d.applySem = semaphore.NewWeighted(1)
		// Cause reconcileManagedFile(chronyThresholdPath, ...) to fail EISDIR
		// regardless of UID.
		if err := os.Mkdir(chronyThresholdPath, 0o755); err != nil {
			t.Fatalf("mkdir threshold fault: %v", err)
		}

		cfg := &config.Config{
			System: config.SystemConfig{
				NTPServers: []string{"192.0.2.10"},
			},
		}
		d.applySystemNTP(cfg)

		if got := calls(); len(got) != 0 {
			t.Fatalf("expected early return before chronyReloadFn, got calls %v", got)
		}
		sourcesOwed, thresholdOwed := d.chronyReloadOwed()
		if !sourcesOwed || thresholdOwed {
			t.Fatalf("chronyReloadOwed() = (%v, %v), want (true, false)", sourcesOwed, thresholdOwed)
		}

		// Heal the fault without changing config; periodic retry owner replays.
		if err := os.Remove(chronyThresholdPath); err != nil {
			t.Fatalf("remove threshold fault: %v", err)
		}
		d.reassertServiceReloadDebtOnce(context.Background())

		got := calls()
		if len(got) != 1 || got[0] != [2]bool{true, false} {
			t.Fatalf("reassert calls = %v, want [[true false]]", got)
		}
		sourcesOwed, thresholdOwed = d.chronyReloadOwed()
		if sourcesOwed || thresholdOwed {
			t.Fatalf("chronyReloadOwed() after reassert = (%v, %v), want (false, false)", sourcesOwed, thresholdOwed)
		}
	})

	t.Run("sources written then threshold fails; converged next apply still reloads", func(t *testing.T) {
		d, calls, _ := chronyDaemon6800(t)
		d.applySem = semaphore.NewWeighted(1)
		if err := os.Mkdir(chronyThresholdPath, 0o755); err != nil {
			t.Fatalf("mkdir threshold fault: %v", err)
		}

		cfg := &config.Config{
			System: config.SystemConfig{
				NTPServers: []string{"192.0.2.20"},
			},
		}
		d.applySystemNTP(cfg)
		if err := os.Remove(chronyThresholdPath); err != nil {
			t.Fatalf("remove threshold fault: %v", err)
		}

		// Re-apply identical config: xpf.sources is already converged on disk
		// (changed=false), so only the latched debt drives the reload.
		d.applySystemNTP(cfg)

		got := calls()
		if len(got) != 1 || got[0] != [2]bool{true, false} {
			t.Fatalf("converged next-apply calls = %v, want [[true false]]", got)
		}
		if s, th := d.chronyReloadOwed(); s || th {
			t.Fatalf("chronyReloadOwed() after converged apply = (%v, %v), want (false, false)", s, th)
		}
	})

	t.Run("sources and threshold written then acquisition reconcile fails latches both", func(t *testing.T) {
		d, calls, _ := chronyDaemon6800(t)
		d.applySem = semaphore.NewWeighted(1)
		if err := os.Mkdir(chronyAcquisitionPath, 0o755); err != nil {
			t.Fatalf("mkdir acquisition fault: %v", err)
		}

		cfg := &config.Config{
			System: config.SystemConfig{
				NTPServers:         []string{"192.0.2.30"},
				NTPThreshold:       60,
				NTPThresholdAction: "accept",
			},
		}
		d.applySystemNTP(cfg)

		if got := calls(); len(got) != 0 {
			t.Fatalf("expected early return before chronyReloadFn, got calls %v", got)
		}
		sourcesOwed, thresholdOwed := d.chronyReloadOwed()
		if !sourcesOwed || !thresholdOwed {
			t.Fatalf("chronyReloadOwed() = (%v, %v), want (true, true)", sourcesOwed, thresholdOwed)
		}

		if err := os.Remove(chronyAcquisitionPath); err != nil {
			t.Fatalf("remove acquisition fault: %v", err)
		}
		d.reassertServiceReloadDebtOnce(context.Background())

		got := calls()
		if len(got) != 1 || got[0] != [2]bool{true, true} {
			t.Fatalf("reassert calls = %v, want [[true true]]", got)
		}
		if s, th := d.chronyReloadOwed(); s || th {
			t.Fatalf("chronyReloadOwed() after reassert = (%v, %v), want (false, false)", s, th)
		}
	})

	t.Run("only threshold written then acquisition fails latches threshold leg only", func(t *testing.T) {
		d, calls, _ := chronyDaemon6800(t)
		d.applySem = semaphore.NewWeighted(1)
		cfg := &config.Config{
			System: config.SystemConfig{
				NTPServers: []string{"192.0.2.40"},
			},
		}
		// First converge sources cleanly.
		d.applySystemNTP(cfg)
		if got := calls(); len(got) != 1 || got[0] != [2]bool{true, false} {
			t.Fatalf("initial apply calls = %v, want [[true false]]", got)
		}

		// Now mutate only threshold while blocking acquisition file reconcile.
		if err := os.Mkdir(chronyAcquisitionPath, 0o755); err != nil {
			t.Fatalf("mkdir acquisition fault: %v", err)
		}
		cfg.System.NTPThreshold = 120
		cfg.System.NTPThresholdAction = "reject"
		d.applySystemNTP(cfg)

		sourcesOwed, thresholdOwed := d.chronyReloadOwed()
		if sourcesOwed || !thresholdOwed {
			t.Fatalf("chronyReloadOwed() = (%v, %v), want (false, true)", sourcesOwed, thresholdOwed)
		}

		if err := os.Remove(chronyAcquisitionPath); err != nil {
			t.Fatalf("remove acquisition fault: %v", err)
		}
		d.reassertServiceReloadDebtOnce(context.Background())

		got := calls()
		if len(got) != 2 || got[1] != [2]bool{false, true} {
			t.Fatalf("calls = %v, want second call [false true]", got)
		}
	})
}
