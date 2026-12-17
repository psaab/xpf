package daemon

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sync/semaphore"
)

func TestStopPolicySchedulerLoopRaceFreeAfterApplyDrainTimeout20717(t *testing.T) {
	for iter := 0; iter < 12; iter++ {
		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		d := &Daemon{
			applySem:  semaphore.NewWeighted(1),
			daemonCtx: daemonCtx,
		}
		cfg1 := &config.Config{
			Schedulers: map[string]*config.SchedulerConfig{
				"work": {Name: "work", StartTime: "08:00:00", StopTime: "18:00:00"},
			},
		}
		cfg2 := &config.Config{
			Schedulers: map[string]*config.SchedulerConfig{
				"work": {Name: "work", StartTime: "09:00:00", StopTime: "17:00:00"},
			},
		}

		// Start generation 1 under applySem.
		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			daemonCancel()
			t.Fatalf("acquire applySem: %v", err)
		}
		d.reconcilePolicySchedulerLockedAt(cfg1, time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))

		// Keep applySem held (simulating a wedged/slow apply) while concurrently
		// replacing the scheduler and firing a timed-out shutdown stop.
		var wg sync.WaitGroup
		wg.Add(2)
		startGate := make(chan struct{})

		var reconcileDone atomic.Bool
		go func() {
			defer wg.Done()
			<-startGate
			d.reconcilePolicySchedulerLockedAt(cfg2, time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC))
			reconcileDone.Store(true)
		}()

		var stopElapsed time.Duration
		go func() {
			defer wg.Done()
			<-startGate
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
			defer stopCancel()
			t0 := time.Now()
			d.shutdownSchedulerJoinBudget.Store(int64(250 * time.Millisecond))
			d.shutdownSchedulerBudgetArmed.Store(true)
			d.stopPolicySchedulerLoopWithContext(stopCtx)
			stopElapsed = time.Since(t0)
		}()

		close(startGate)
		wg.Wait()

		// Release the parked apply permit only after stop has already returned,
		// proving stop remained bounded while applySem stayed held.
		d.applySem.Release(1)

		if !reconcileDone.Load() {
			daemonCancel()
			t.Fatalf("iter %d: reconcile did not finish", iter)
		}
		if !d.schedulerStopped.Load() {
			daemonCancel()
			t.Fatalf("iter %d: schedulerStopped not latched", iter)
		}
		if stopElapsed > 2*time.Second {
			daemonCancel()
			t.Fatalf("iter %d: stopPolicySchedulerLoopWithContext took %v, want bounded return", iter, stopElapsed)
		}

		// No late start may succeed after shutdown latched.
		d.schedulerMu.Lock()
		lateCancel := d.schedulerCancel
		d.schedulerMu.Unlock()
		if lateCancel != nil {
			daemonCancel()
			t.Fatalf("iter %d: schedulerCancel non-nil after stop + concurrent reconcile", iter)
		}

		// Calling startPolicySchedulerLoopLocked again after stop must be a no-op
		// and must not trigger WaitGroup Add-after-Wait.
		d.startPolicySchedulerLoopLocked()
		d.schedulerWg.Wait()
		daemonCancel()
	}
}
