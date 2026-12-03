package configstore

import (
	"path/filepath"
	"sync"
	"testing"
)

func commitConfirmedHost19107(t *testing.T, s *Store, host string, minutes int) uint64 {
	t.Helper()
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure(%s): %v", host, err)
	}
	if err := s.LoadOverride("system { host-name " + host + "; }"); err != nil {
		t.Fatalf("LoadOverride(%s): %v", host, err)
	}
	if _, err := s.CommitConfirmed(minutes); err != nil {
		t.Fatalf("CommitConfirmed(%s, %d): %v", host, minutes, err)
	}
	s.ExitConfigure()
	return s.ConfirmGenForTesting()
}

// TestRetryConfirmedRollbackPinsGeneration19107 pins the generation contract of
// Store.RetryConfirmedRollback (#19107, R19 mutant kill):
//   - RetryConfirmedRollback(g1) MUST dispatch g1 (never the store's current
//     confirmGen g2) so a stale retry after a nested CommitConfirmed or a
//     confirm + new CommitConfirmed is rejected as superseded and leaves g2's
//     pending rollback window untouched;
//   - Positive twin: RetryConfirmedRollback(g2) dispatches g2 and rolls back
//     g2 cleanly.
func TestRetryConfirmedRollbackPinsGeneration19107(t *testing.T) {
	t.Run("registered_executor_nested_commit_confirmed", func(t *testing.T) {
		s, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.CancelConfirmTimerForTesting)

		var (
			mu       sync.Mutex
			gens     []uint64
			promoted []bool
		)
		s.SetRollbackExecutor(func(gen uint64) {
			_, ok := s.PromoteRollback(gen)
			mu.Lock()
			gens = append(gens, gen)
			promoted = append(promoted, ok)
			mu.Unlock()
		})

		g1 := commitConfirmedHost19107(t, s, "box-g1", 1)
		g2 := commitConfirmedHost19107(t, s, "box-g2", 10)
		if g2 == g1 {
			t.Fatalf("nested CommitConfirmed did not advance confirmGen (g1=%d g2=%d)", g1, g2)
		}

		// Stale retry for g1: must dispatch g1, refuse promotion, and leave g2
		// pending and active.
		s.RetryConfirmedRollback(g1)

		mu.Lock()
		gotGens := append([]uint64(nil), gens...)
		gotPromoted := append([]bool(nil), promoted...)
		mu.Unlock()
		if len(gotGens) != 1 || gotGens[0] != g1 {
			t.Fatalf("#19107: RetryConfirmedRollback(%d) dispatched gens=%v, want [%d] (current confirmGen=%d)",
				g1, gotGens, g1, g2)
		}
		if gotPromoted[0] {
			t.Fatalf("#19107: stale RetryConfirmedRollback(%d) promoted rollback despite active gen %d", g1, g2)
		}
		if !s.IsConfirmPending() || s.ConfirmGenForTesting() != g2 {
			t.Fatalf("#19107: stale RetryConfirmedRollback(%d) disturbed g2 window (pending=%v gen=%d want pending=true gen=%d)",
				g1, s.IsConfirmPending(), s.ConfirmGenForTesting(), g2)
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "box-g2" {
			t.Fatalf("#19107: active config mutated by stale g1 retry: got %v, want host-name box-g2", active)
		}

		// Positive twin: RetryConfirmedRollback(g2) dispatches g2 and rolls back.
		s.RetryConfirmedRollback(g2)

		mu.Lock()
		gotGens = append([]uint64(nil), gens...)
		gotPromoted = append([]bool(nil), promoted...)
		mu.Unlock()
		if len(gotGens) != 2 || gotGens[1] != g2 || !gotPromoted[1] {
			t.Fatalf("#19107: positive RetryConfirmedRollback(%d) dispatched gens=%v promoted=%v, want gen=%d promoted=true",
				g2, gotGens, gotPromoted, g2)
		}
		if s.IsConfirmPending() {
			t.Fatal("#19107: positive RetryConfirmedRollback(g2) left confirm window pending")
		}
	})

	t.Run("registered_executor_confirm_then_new_confirmed_commit", func(t *testing.T) {
		s, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.CancelConfirmTimerForTesting)

		var (
			mu       sync.Mutex
			gens     []uint64
			promoted []bool
		)
		s.SetRollbackExecutor(func(gen uint64) {
			_, ok := s.PromoteRollback(gen)
			mu.Lock()
			gens = append(gens, gen)
			promoted = append(promoted, ok)
			mu.Unlock()
		})

		g1 := commitConfirmedHost19107(t, s, "box-g1", 1)
		if err := s.ConfirmCommit(); err != nil {
			t.Fatalf("ConfirmCommit(g1): %v", err)
		}
		g2 := commitConfirmedHost19107(t, s, "box-g2", 10)
		if g2 == g1 {
			t.Fatalf("new CommitConfirmed after ConfirmCommit did not advance confirmGen (g1=%d g2=%d)", g1, g2)
		}

		s.RetryConfirmedRollback(g1)

		mu.Lock()
		gotGens := append([]uint64(nil), gens...)
		gotPromoted := append([]bool(nil), promoted...)
		mu.Unlock()
		if len(gotGens) != 1 || gotGens[0] != g1 || gotPromoted[0] {
			t.Fatalf("#19107: stale RetryConfirmedRollback(%d) dispatched gens=%v promoted=%v, want gen=%d promoted=false",
				g1, gotGens, gotPromoted, g1)
		}
		if !s.IsConfirmPending() || s.ConfirmGenForTesting() != g2 {
			t.Fatalf("#19107: stale g1 retry disturbed g2 window (pending=%v gen=%d want true/%d)",
				s.IsConfirmPending(), s.ConfirmGenForTesting(), g2)
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "box-g2" {
			t.Fatalf("#19107: active config after stale g1 retry = %v, want box-g2", active)
		}

		// Positive twin: RetryConfirmedRollback(g2) reverts to confirmed box-g1.
		s.RetryConfirmedRollback(g2)

		mu.Lock()
		gotGens = append([]uint64(nil), gens...)
		gotPromoted = append([]bool(nil), promoted...)
		mu.Unlock()
		if len(gotGens) != 2 || gotGens[1] != g2 || !gotPromoted[1] {
			t.Fatalf("#19107: positive RetryConfirmedRollback(%d) dispatched gens=%v promoted=%v, want gen=%d promoted=true",
				g2, gotGens, gotPromoted, g2)
		}
		if s.IsConfirmPending() {
			t.Fatal("#19107: positive RetryConfirmedRollback(g2) left confirm window pending")
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "box-g1" {
			t.Fatalf("#19107: active config after g2 rollback = %v, want box-g1", active)
		}
	})

	t.Run("no_executor_fallback_perform_auto_rollback", func(t *testing.T) {
		s, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.CancelConfirmTimerForTesting)

		// Establish a baseline committed config so rollback target is distinct.
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadOverride("system { host-name base; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatal(err)
		}
		s.ExitConfigure()

		g1 := commitConfirmedHost19107(t, s, "box-g1", 1)
		g2 := commitConfirmedHost19107(t, s, "box-g2", 10)
		if g2 == g1 {
			t.Fatalf("nested CommitConfirmed did not advance confirmGen (g1=%d g2=%d)", g1, g2)
		}

		// Stale g1 retry with nil executor (performAutoRollback fallback).
		s.RetryConfirmedRollback(g1)
		if !s.IsConfirmPending() || s.ConfirmGenForTesting() != g2 {
			t.Fatalf("#19107: stale RetryConfirmedRollback(%d) disturbed g2 window via fallback (pending=%v gen=%d want true/%d)",
				g1, s.IsConfirmPending(), s.ConfirmGenForTesting(), g2)
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "box-g2" {
			t.Fatalf("#19107: active config mutated by stale g1 fallback retry: got %v, want box-g2", active)
		}

		// Positive twin: g2 retry rolls back cleanly to base.
		s.RetryConfirmedRollback(g2)
		if s.IsConfirmPending() {
			t.Fatal("#19107: positive RetryConfirmedRollback(g2) fallback left confirm window pending")
		}
		if active := s.ActiveConfig(); active == nil || active.System.HostName != "base" {
			t.Fatalf("#19107: active config after g2 fallback rollback = %v, want base", active)
		}
	})
}
