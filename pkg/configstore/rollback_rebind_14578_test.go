package configstore

// #14578: commit-confirmed timeout revert (PromoteRollback), boot recovery
// (recoverPendingConfirmLocked) and the persist-retry writer
// (retryActiveConfigPersistLocked) rewrite active.json without rebinding
// rollback-meta.json. fsatomic creates a new inode per write, so the next
// restart sees a generation mismatch and tombstones the whole rollback
// ladder. These tests exercise the decisive chain from the issue.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func commitHost14578(t *testing.T, s *Store, host string) {
	t.Helper()
	// Caller must already be in configure mode (Commit keeps candidate open).
	if err := s.SetFromInput("system host-name " + host); err != nil {
		t.Fatalf("SetFromInput %s: %v", host, err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit %s: %v", host, err)
	}
}
func rollbackHost14578(t *testing.T, s *Store, n int) string {
	t.Helper()
	entry, err := s.rollbackEntry(n)
	if err != nil {
		t.Fatalf("rollbackEntry(%d): %v", n, err)
	}
	text := entry.Config.Format()
	// Format is hierarchical: system { host-name hostA; }
	for _, h := range []string{"hostA", "hostB", "hostC", "hostD"} {
		if strings.Contains(text, "host-name "+h) {
			return h
		}
	}
	t.Fatalf("rollback %d config has no known host-name: %q", n, text)
	return ""
}

func assertLadder14578(t *testing.T, s *Store, want ...string) {
	t.Helper()
	for i, w := range want {
		if got := rollbackHost14578(t, s, i+1); got != w {
			t.Errorf("rollback %d host = %q, want %q", i+1, got, w)
		}
	}
	if s.RollbackHistoryDegraded() {
		t.Error("RollbackHistoryDegraded = true, want false")
	}
	// No tombstone marker on disk in any expected live slot.
	for i := 1; i <= len(want); i++ {
		data, err := os.ReadFile(s.rollbackPath(i))
		if err != nil {
			continue
		}
		if strings.Contains(string(data), rollbackTombstoneMarkerPrefix) {
			t.Errorf("slot %d on disk is a tombstone after fix", i)
		}
	}
}

// Runtime path: commit A, commit B, commit-confirmed C, PromoteRollback, restart.
func TestPromoteRollbackRebindsRollbackHistory_14578(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost14578(t, s, "hostA")
	commitHost14578(t, s, "hostB")

	// commit-confirmed C
	if err := s.SetFromInput("system host-name hostC"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(10); err != nil {
	}
	gen := s.ConfirmGenForTesting()
	if _, ok := s.PromoteRollback(gen); !ok {
		t.Fatal("PromoteRollback ok=false")
	}
	if got := s.ActiveConfig().System.HostName; got != "hostB" {
		t.Fatalf("active after rollback = %q, want hostB", got)
	}

	// Restart
	s2 := newTestStoreAt(t, path)
	if err := s2.Load(); err != nil {
		t.Fatalf("Load after PromoteRollback: %v", err)
	}
	if got := s2.ActiveConfig().System.HostName; got != "hostB" {
		t.Fatalf("active after restart = %q, want hostB", got)
	}
	// #14578 / #19480: PromoteRollback pushes timed-out C onto the rollback
	// ladder and persists the shifted slots bound to the new active.json inode.
	// Ladder: slot 1=C (timed-out), slot 2=B (prev of C), slot 3=A (prev of B).
	assertLadder14578(t, s2, "hostC", "hostB", "hostA")

	// Further commit must leave no tombstones and shift correctly.
	if err := s2.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost14578(t, s2, "hostD")
	s3 := newTestStoreAt(t, path)
	if err := s3.Load(); err != nil {
		t.Fatalf("Load after further commit: %v", err)
	}
	// After D commit: slot 1=B, slot 2=C, slot 3=B, slot 4=A.
	assertLadder14578(t, s3, "hostB", "hostC", "hostB", "hostA")
}

// Boot path: commit A, B, commit-confirmed C, crash past deadline, boot recovery, restart again.
func TestBootRecoveryRebindsRollbackHistory_14578(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost14578(t, s, "hostA")
	commitHost14578(t, s, "hostB")
	if err := s.SetFromInput("system host-name hostC"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(10); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	s.CancelConfirmTimerForTesting()
	forceConfirmDeadlinePast(t, path)

	// Boot 1: expired recovery reverts to B
	s2 := newTestStoreAt(t, path)
	if err := s2.Load(); err != nil {
		t.Fatalf("boot1 Load: %v", err)
	}
	if got := s2.ActiveConfig().System.HostName; got != "hostB" {
		t.Fatalf("boot1 active = %q want hostB", got)
	}

	// Boot 2: shifted ladder [C, B, A] must survive
	s3 := newTestStoreAt(t, path)
	if err := s3.Load(); err != nil {
		t.Fatalf("boot2 Load: %v", err)
	}
	assertLadder14578(t, s3, "hostC", "hostB", "hostA")
}

// Persist-retry path: PromoteRollback write fails, retry heals, restart must keep ladder.
func TestPersistRetryRebindsRollbackHistory_14578(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost14578(t, s, "hostA")
	commitHost14578(t, s, "hostB")
	if err := s.SetFromInput("system host-name hostC"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(10); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	gen := s.ConfirmGenForTesting()
	// Fast retry, but failing write first.
	s.SetPersistRetryBackoffForTesting(5*time.Millisecond, 20*time.Millisecond)
	s.SetWriteActiveForTesting(failingWriteActive)
	if _, ok := s.PromoteRollback(gen); !ok {
		t.Fatal("PromoteRollback ok=false")
	}
	if !s.ConfigPersistDegraded() {
		t.Fatal("expected persist degraded after failed rollback write")
	}
	// Heal: retry should write B and rebind.
	s.SetWriteActiveForTesting(nil)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && s.ConfigPersistDegraded() {
		time.Sleep(5 * time.Millisecond)
	}
	if s.ConfigPersistDegraded() {
		t.Fatal("persist retry did not heal")
	}
	// Restart
	s2 := newTestStoreAt(t, path)
	if err := s2.Load(); err != nil {
		t.Fatalf("Load after retry heal: %v", err)
	}
	if got := s2.ActiveConfig().System.HostName; got != "hostB" {
		t.Fatalf("active after retry+restart = %q want hostB", got)
	}
	assertLadder14578(t, s2, "hostC", "hostB", "hostA")
}
