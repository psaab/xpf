package configstore

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestStoreCloseStopsPersistRetryLoop17335 pins #17335 (the unlanded root-cause
// fix from #7075): degrading a Store starts persistRetryLoop, and Store.Close()
// must wake a sleeping loop immediately, wait for the goroutine to exit via its
// done channel, remain idempotent across repeated/concurrent Close calls, and
// refuse to spawn a new retry goroutine on subsequent degraded persist attempts.
func TestStoreCloseStopsPersistRetryLoop17335(t *testing.T) {
	t.Run("wakes_sleeping_loop_and_blocks_subsequent_spawn", func(t *testing.T) {
		s := newTestStore(t)
		commitBaseline(t, s)
		s.ExitConfigure()

		// Hour-long backoff guarantees the loop is asleep in its timer select;
		// Close must wake it via persistRetryStop rather than waiting out the sleep.
		s.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
		s.SetWriteActiveForTesting(func(*config.ConfigTree) error {
			return errDiskFull
		})

		if _, err := s.SyncApply(syncContent, nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}

		s.mu.RLock()
		active := s.persistRetryActive
		done := s.persistRetryDone
		s.mu.RUnlock()
		if !active || done == nil {
			t.Fatalf("degraded SyncApply did not start persistRetryLoop: active=%v done=%v", active, done)
		}
		select {
		case <-done:
			t.Fatal("persistRetryLoop already exited before Close() was called")
		default:
		}

		closeReturned := make(chan struct{})
		go func() {
			s.Close()
			close(closeReturned)
		}()

		select {
		case <-closeReturned:
		case <-time.After(2 * time.Second):
			t.Fatal("Store.Close() did not return promptly while persistRetryLoop was sleeping on 1h backoff")
		}

		// Close() must not return before persistRetryLoop closes its done channel.
		select {
		case <-done:
		default:
			t.Fatal("Store.Close() returned before persistRetryLoop exited (done channel still open)")
		}

		s.mu.RLock()
		stillActive := s.persistRetryActive
		closedFlag := s.closed
		s.mu.RUnlock()
		if stillActive || !closedFlag {
			t.Fatalf("post-Close state: persistRetryActive=%v closed=%v, want false/true", stillActive, closedFlag)
		}

		// Idempotent double-Close must return cleanly without panicking or blocking.
		s.Close()

		// Subsequent degraded persist attempts after Close must NOT spawn a new
		// persistRetryLoop goroutine.
		if _, err := s.SyncApply(syncContent, nil); err != nil {
			t.Fatalf("post-Close SyncApply: %v", err)
		}
		s.mu.RLock()
		respawned := s.persistRetryActive
		doneAfter := s.persistRetryDone
		s.mu.RUnlock()
		if respawned {
			t.Fatal("post-Close degraded SyncApply spawned a new persistRetryLoop goroutine")
		}
		if doneAfter != done {
			t.Fatal("post-Close degraded SyncApply replaced persistRetryDone with a new goroutine channel")
		}
	})

	t.Run("stops_actively_ticking_loop_and_concurrent_close_is_idempotent", func(t *testing.T) {
		s := newTestStore(t)
		commitBaseline(t, s)
		s.ExitConfigure()

		var attempts atomic.Int32
		ticked := make(chan struct{})
		var once sync.Once
		s.SetPersistRetryBackoffForTesting(time.Millisecond, 2*time.Millisecond)
		s.SetWriteActiveForTesting(func(*config.ConfigTree) error {
			if attempts.Add(1) >= 2 {
				once.Do(func() { close(ticked) })
			}
			return errDiskFull
		})

		if _, err := s.SyncApply(syncContent, nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}

		s.mu.RLock()
		done := s.persistRetryDone
		s.mu.RUnlock()
		if done == nil {
			t.Fatal("persistRetryDone is nil after degraded SyncApply")
		}

		select {
		case <-ticked:
		case <-time.After(2 * time.Second):
			t.Fatal("persistRetryLoop did not execute a retry tick")
		}

		// Concurrent Close callers must all wait for exit and never double-close.
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.Close()
			}()
		}
		allClosed := make(chan struct{})
		go func() {
			wg.Wait()
			close(allClosed)
		}()

		select {
		case <-allClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent Store.Close() callers did not return promptly")
		}

		select {
		case <-done:
		default:
			t.Fatal("persistRetryLoop done channel still open after concurrent Close()")
		}
	})

	t.Run("waits_for_done_channel_before_returning", func(t *testing.T) {
		s := newTestStore(t)
		blocker := make(chan struct{})
		s.mu.Lock()
		s.persistRetryDone = blocker
		s.mu.Unlock()

		closeReturned := make(chan struct{})
		go func() {
			s.Close()
			close(closeReturned)
		}()

		// Wait deterministically until Close() has acquired s.mu, flipped
		// s.closed, released s.mu, and is blocked on <-blocker.
		deadline := time.Now().Add(2 * time.Second)
		for {
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed {
				break
			}
			if time.Now().After(deadline) {
				close(blocker)
				t.Fatal("Store.Close() never flipped s.closed")
			}
			time.Sleep(time.Millisecond)
		}

		select {
		case <-closeReturned:
			t.Fatal("Store.Close() returned while persistRetryDone was still open")
		default:
		}

		close(blocker)
		select {
		case <-closeReturned:
		case <-time.After(2 * time.Second):
			t.Fatal("Store.Close() did not return after persistRetryDone closed")
		}
	})

	t.Run("cancels_pending_confirm_timer_without_removing_on_disk_record", func(t *testing.T) {
		s := newTestStore(t)
		commitBaseline(t, s)
		if err := s.SetFromInput("system host-name close-confirm-17335"); err != nil {
			t.Fatalf("SetFromInput: %v", err)
		}
		if _, err := s.CommitConfirmed(10); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		if !s.IsConfirmPending() {
			t.Fatal("setup: confirm window must be pending before Close()")
		}
		recBefore, err := s.db.ReadConfirm()
		if err != nil || recBefore == nil {
			t.Fatalf("setup: on-disk confirm.json missing before Close(): rec=%v err=%v", recBefore, err)
		}

		s.Close()

		if s.IsConfirmPending() {
			t.Fatal("Close() left confirm window pending in memory")
		}
		s.mu.RLock()
		timerNil := s.confirmTimer == nil
		s.mu.RUnlock()
		if !timerNil {
			t.Fatal("Close() did not cancel confirmTimer")
		}
		recAfter, err := s.db.ReadConfirm()
		if err != nil || recAfter == nil {
			t.Fatalf("Close() must leave on-disk confirm.json intact for crash recovery: rec=%v err=%v", recAfter, err)
		}
	})

	t.Run("safe_when_never_started_nil_or_zero_value_store", func(t *testing.T) {
		var nilStore *Store
		nilStore.Close()

		s := newTestStore(t)
		s.Close()
		s.Close()

		var zero Store
		zero.Close()
		zero.Close()
	})
}
