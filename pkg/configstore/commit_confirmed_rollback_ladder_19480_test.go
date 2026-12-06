package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// #19480: A `commit confirmed` that times out must preserve the timed-out
// unconfirmed configuration in rollback slot 1 (matching Junos `rollback 1;
// commit` auto-rollback semantics) instead of discarding it and leaving a
// duplicate of active in slot 1.
//
// RED-on-revert: removing the history push + saveRollbackFiles in
// PromoteRollback / recoverPendingConfirmLocked (or reverting
// ListCommitHistoryRows) leaves active == rollback 1, discards C from memory
// and disk, makes ShowCompareRollback(1) report "[no changes]", and leaves
// the timed-out commit_confirmed row unlabelled (-1), failing every test below.

func commitHost19480(t *testing.T, s *Store, host, desc string) {
	t.Helper()
	if err := s.SetFromInput("system host-name " + host); err != nil {
		t.Fatalf("SetFromInput %s: %v", host, err)
	}
	if _, err := s.CommitWithDescription(desc); err != nil {
		t.Fatalf("CommitWithDescription %s: %v", desc, err)
	}
}

func rollbackHost19480(t *testing.T, s *Store, n int) string {
	t.Helper()
	entry, err := s.rollbackEntry(n)
	if err != nil {
		t.Fatalf("rollbackEntry(%d): %v", n, err)
	}
	text := entry.Config.Format()
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "host-name ") {
			return strings.TrimSuffix(strings.TrimPrefix(line, "host-name "), ";")
		}
	}
	t.Fatalf("rollback %d has no host-name: %q", n, text)
	return ""
}

func assertNoTombstones19480(t *testing.T, s *Store, slots int) {
	t.Helper()
	for i := 1; i <= slots; i++ {
		data, err := os.ReadFile(s.rollbackPath(i))
		if err != nil {
			t.Errorf("read rollback slot %d: %v", i, err)
			continue
		}
		if strings.Contains(string(data), rollbackTombstoneMarkerPrefix) {
			t.Errorf("rollback slot %d on disk is unexpectedly tombstoned", i)
		}
	}
}

func TestCommitConfirmedTimeoutPreservesUnconfirmedInRollback1_19480(t *testing.T) {
	t.Run("timeout preserves C in rollback 1 and survives restart", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		commitHost19480(t, s, "host-b", "set-b")

		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		gen := s.ConfirmGenForTesting()
		if _, ok := s.PromoteRollback(gen); !ok {
			t.Fatal("PromoteRollback ok=false, want true")
		}

		// Active and candidate revert to host-b; no dirty edits remain.
		if got := s.ActiveConfig().System.HostName; got != "host-b" {
			t.Fatalf("active after timeout = %q, want host-b", got)
		}
		if s.IsDirty() {
			t.Fatal("candidate must be clean after timeout rollback")
		}
		if s.RollbackHistoryDegraded() {
			t.Fatal("RollbackHistoryDegraded = true after clean timeout rollback")
		}

		// Rollback ladder: slot 1 = timed-out C, slot 2 = pre-confirm B, slot 3 = A.
		// Slot 1 must NOT be a duplicate of active (B).
		for i, want := range []string{"host-c", "host-b", "host-a"} {
			if got := rollbackHost19480(t, s, i+1); got != want {
				t.Errorf("rollback %d = %q, want %q", i+1, got, want)
			}
		}

		// ShowCompareRollback(1) must show the diff between active (B) and C,
		// not "[no changes]" from a duplicate slot 1.
		diff, err := s.ShowCompareRollback(1)
		if err != nil {
			t.Fatalf("ShowCompareRollback(1): %v", err)
		}
		if strings.Contains(diff, "[no changes]") || !strings.Contains(diff, "host-c") {
			t.Errorf("ShowCompareRollback(1) = %q, want diff mentioning host-c", diff)
		}

		// Commit history labels reconcile against the preserved ladder.
		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatal(err)
		}
		if got := slotOf16721(rows, "set-b"); got != 0 {
			t.Errorf("slot(set-b) = %d, want 0", got)
		}
		if got := slotOf16721(rows, "set-a"); got != 3 {
			t.Errorf("slot(set-a) = %d, want 3", got)
		}
		foundConfirmed := false
		for _, r := range rows {
			if r.Entry.Action == "commit_confirmed" {
				foundConfirmed = true
				if r.RollbackSlot != 1 {
					t.Errorf("timed-out commit_confirmed slot = %d, want 1", r.RollbackSlot)
				}
			}
			if r.Entry.Action == "auto_rollback" && r.RollbackSlot != -1 {
				t.Errorf("auto_rollback slot = %d, want -1", r.RollbackSlot)
			}
		}
		if !foundConfirmed {
			t.Fatal("missing timed-out commit_confirmed row")
		}
		assertLabels17748(t, s)
		assertNoTombstones19480(t, s, 3)

		// Restart from disk: the preserved ladder [C, B, A] and labels must survive.
		restarted := newTestStoreAt(t, path)
		if err := restarted.Load(); err != nil {
			t.Fatalf("Load after timeout: %v", err)
		}
		if got := restarted.ActiveConfig().System.HostName; got != "host-b" {
			t.Fatalf("active after restart = %q, want host-b", got)
		}
		for i, want := range []string{"host-c", "host-b", "host-a"} {
			if got := rollbackHost19480(t, restarted, i+1); got != want {
				t.Errorf("restarted rollback %d = %q, want %q", i+1, got, want)
			}
		}
		if err := restarted.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		assertLabels17748(t, restarted)

		// Operator recovery workflow: `rollback 1` restores timed-out C into candidate
		// and `commit` promotes it cleanly.
		if err := restarted.Rollback(1); err != nil {
			t.Fatalf("Rollback(1) after restart: %v", err)
		}
		if staged := restarted.ShowCandidate(); !strings.Contains(staged, "host-name host-c") {
			t.Fatalf("Rollback(1) staged %q, want host-c", staged)
		}
		if _, err := restarted.CommitWithDescription("recover-c"); err != nil {
			t.Fatalf("Commit recovered C: %v", err)
		}
		if got := restarted.ActiveConfig().System.HostName; got != "host-c" {
			t.Fatalf("active after recovery commit = %q, want host-c", got)
		}
	})

	t.Run("positive control: confirmed commit confirmed does not push extra slot", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		commitHost19480(t, s, "host-b", "set-b")
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		if err := s.ConfirmCommit(); err != nil {
			t.Fatalf("ConfirmCommit: %v", err)
		}
		if got := s.ActiveConfig().System.HostName; got != "host-c" {
			t.Fatalf("active = %q, want host-c", got)
		}
		for i, want := range []string{"host-b", "host-a"} {
			if got := rollbackHost19480(t, s, i+1); got != want {
				t.Errorf("confirmed rollback %d = %q, want %q", i+1, got, want)
			}
		}
		assertLabels17748(t, s)
	})
}

func TestCommitConfirmedNestedTimeoutPreservesBothInLadder_19480(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "host-a", "set-a")
	if err := s.SetFromInput("system host-name host-c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("CommitConfirmed C1: %v", err)
	}
	if err := s.SetFromInput("system host-name host-c2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("nested CommitConfirmed C2: %v", err)
	}
	if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
		t.Fatal("PromoteRollback ok=false")
	}
	if got := s.ActiveConfig().System.HostName; got != "host-a" {
		t.Fatalf("active = %q, want host-a", got)
	}
	for i, want := range []string{"host-c2", "host-c1", "host-a"} {
		if got := rollbackHost19480(t, s, i+1); got != want {
			t.Errorf("nested timeout rollback %d = %q, want %q", i+1, got, want)
		}
	}
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-a"); got != 0 {
		t.Errorf("slot(set-a) = %d, want 0", got)
	}
	var confirmedSlots []int
	for _, r := range rows {
		if r.Entry.Action == "commit_confirmed" {
			confirmedSlots = append(confirmedSlots, r.RollbackSlot)
		}
	}
	// Journal order (oldest-first): C1 -> slot 2, C2 -> slot 1.
	if len(confirmedSlots) != 2 || confirmedSlots[0] != 2 || confirmedSlots[1] != 1 {
		t.Errorf("nested commit_confirmed slots = %v, want [2 1]", confirmedSlots)
	}
	assertLabels17748(t, s)

	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load after nested timeout: %v", err)
	}
	for i, want := range []string{"host-c2", "host-c1", "host-a"} {
		if got := rollbackHost19480(t, restarted, i+1); got != want {
			t.Errorf("restarted nested rollback %d = %q, want %q", i+1, got, want)
		}
	}
}

// A no-op commit_confirmed (same config hash as active) that times out must
// NOT steal live slot 0 from the restored pre-confirm commit row.
func TestCommitConfirmedNoOpTimeoutDoesNotStealSlot0_19480(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "host-a", "set-a")
	commitHost19480(t, s, "host-b", "set-b")
	// No-op commit confirmed with identical host-b tree.
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("no-op CommitConfirmed: %v", err)
	}
	if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
		t.Fatal("PromoteRollback ok=false")
	}
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-b"); got != 0 {
		t.Errorf("slot(set-b) = %d, want 0 (restored live commit)", got)
	}
	if got := slotOf16721(rows, "set-a"); got != 3 {
		t.Errorf("slot(set-a) = %d, want 3", got)
	}
	for _, r := range rows {
		if r.Entry.Action == "commit_confirmed" && r.RollbackSlot != 1 {
			t.Errorf("timed-out no-op commit_confirmed slot = %d, want 1 (must not steal slot 0)", r.RollbackSlot)
		}
		if r.Entry.Action == "auto_rollback" && r.RollbackSlot != -1 {
			t.Errorf("auto_rollback slot = %d, want -1", r.RollbackSlot)
		}
	}
	assertLabels17748(t, s)
}

func TestCommitConfirmedBootRecoveryPreservesUnconfirmedInRollback1_19480(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "host-a", "set-a")
	commitHost19480(t, s, "host-b", "set-b")
	if err := s.SetFromInput("system host-name host-c"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	s.CancelConfirmTimerForTesting()
	forceConfirmDeadlinePast(t, path)

	// Boot 1: expired confirm recovery reverts to host-b and preserves host-c at slot 1.
	boot1 := newTestStoreAt(t, path)
	if err := boot1.Load(); err != nil {
		t.Fatalf("boot1 Load: %v", err)
	}
	if got := boot1.ActiveConfig().System.HostName; got != "host-b" {
		t.Fatalf("boot1 active = %q, want host-b", got)
	}
	for i, want := range []string{"host-c", "host-b", "host-a"} {
		if got := rollbackHost19480(t, boot1, i+1); got != want {
			t.Errorf("boot1 rollback %d = %q, want %q", i+1, got, want)
		}
	}
	if err := boot1.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	rows, err := boot1.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	if got := slotOf16721(rows, "set-b"); got != 0 {
		t.Errorf("boot1 slot(set-b) = %d, want 0", got)
	}
	if got := slotOf16721(rows, "set-a"); got != 3 {
		t.Errorf("boot1 slot(set-a) = %d, want 3", got)
	}
	for _, r := range rows {
		if r.Entry.Action == "commit_confirmed" && r.RollbackSlot != 1 {
			t.Errorf("boot1 timed-out commit_confirmed slot = %d, want 1", r.RollbackSlot)
		}
	}
	assertLabels17748(t, boot1)
	assertNoTombstones19480(t, boot1, 3)

	// Boot 2: second restart keeps [C, B, A] intact without double push or tombstones.
	boot2 := newTestStoreAt(t, path)
	if err := boot2.Load(); err != nil {
		t.Fatalf("boot2 Load: %v", err)
	}
	if got := boot2.ActiveConfig().System.HostName; got != "host-b" {
		t.Fatalf("boot2 active = %q, want host-b", got)
	}
	for i, want := range []string{"host-c", "host-b", "host-a"} {
		if got := rollbackHost19480(t, boot2, i+1); got != want {
			t.Errorf("boot2 rollback %d = %q, want %q", i+1, got, want)
		}
	}
	if boot2.RollbackHistoryDegraded() {
		t.Error("boot2 RollbackHistoryDegraded = true, want false")
	}
	assertNoTombstones19480(t, boot2, 3)
}

func TestCommitConfirmedTimeoutPersistFailureDefersAndHealsLadder_19480(t *testing.T) {
	t.Run("pre-rename failure crash before heal keeps readable ladder and recovers once", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		commitHost19480(t, s, "host-b", "set-b")
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		gen := s.ConfirmGenForTesting()
		s.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
		s.SetWriteActiveForTesting(failingWriteActive)
		if _, ok := s.PromoteRollback(gen); !ok {
			t.Fatal("PromoteRollback ok=false")
		}
		if !s.ConfigPersistDegraded() {
			t.Fatal("expected persistDegraded after pre-rename writeActive failure")
		}
		if !s.rollbackPersistDelayed {
			t.Fatal("expected rollbackPersistDelayed=true on pre-rename writeActive failure")
		}
		// Close before retry heals to simulate crash; expire confirm.json so reboot recovers.
		s.Close()
		forceConfirmDeadlinePast(t, path)

		recovered := newTestStoreAt(t, path)
		if err := recovered.Load(); err != nil {
			t.Fatalf("Load after pre-heal crash: %v", err)
		}
		if got := recovered.ActiveConfig().System.HostName; got != "host-b" {
			t.Fatalf("recovered active = %q, want host-b", got)
		}
		for i, want := range []string{"host-c", "host-b", "host-a"} {
			if got := rollbackHost19480(t, recovered, i+1); got != want {
				t.Errorf("recovered rollback %d = %q, want %q", i+1, got, want)
			}
		}
		assertNoTombstones19480(t, recovered, 3)
	})

	t.Run("post-rename failure persists shifted ladder immediately", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		commitHost19480(t, s, "host-b", "set-b")
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		gen := s.ConfirmGenForTesting()
		s.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
		s.SetWriteActiveForTesting(func(tree *config.ConfigTree) error {
			if err := s.db.WriteActive(tree); err != nil {
				return err
			}
			return &fsatomic.PostRenameSyncError{Path: s.db.activePath(), Err: errors.New("injected dir fsync failure")}
		})
		if _, ok := s.PromoteRollback(gen); !ok {
			t.Fatal("PromoteRollback ok=false")
		}
		if !s.ConfigPersistDegraded() {
			t.Fatal("expected persistDegraded after post-rename durability failure")
		}
		if s.rollbackPersistDelayed {
			t.Fatal("post-rename failure must persist shifted ladder immediately, not defer")
		}
		s.Close()

		restarted := newTestStoreAt(t, path)
		if err := restarted.Load(); err != nil {
			t.Fatalf("Load after post-rename failure: %v", err)
		}
		if got := restarted.ActiveConfig().System.HostName; got != "host-b" {
			t.Fatalf("restarted active = %q, want host-b", got)
		}
		for i, want := range []string{"host-c", "host-b", "host-a"} {
			if got := rollbackHost19480(t, restarted, i+1); got != want {
				t.Errorf("restarted rollback %d = %q, want %q", i+1, got, want)
			}
		}
		assertNoTombstones19480(t, restarted, 3)
	})
}

// #16064 + #19480: if the process dies after PromoteRollback renames active.json
// to B but before saveRollbackFiles writes slot 1, the preparation sidecar must
// certify the one-generation skew so reboot preserves pre-shift history instead
// of mass-tombstoning the ladder.
func TestCommitConfirmedTimeoutCrashAfterActiveRenamePreservesHistory16064_19480(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "host-a", "set-a")
	commitHost19480(t, s, "host-b", "set-b")
	if err := s.SetFromInput("system host-name host-c"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	gen := s.ConfirmGenForTesting()

	oldRBWrite := rbWriteFileDurable
	t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })
	killed := errors.New("simulated crash after PromoteRollback active rename")
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
			if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
				panic(killed)
			}
			return oldRBWrite(p, data, perm, opts...)
		}
		_, _ = s.PromoteRollback(gen)
	}()
	rbWriteFileDurable = oldRBWrite
	if recovered == nil {
		t.Fatal("PromoteRollback did not reach saveRollbackFiles crash point")
	}

	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load after mid-rollback crash: %v", err)
	}
	if got := restarted.ActiveConfig().System.HostName; got != "host-b" {
		t.Fatalf("active after crash = %q, want host-b", got)
	}
	// Pre-shift slots [B, A] must survive intact (not tombstoned by #10723).
	if got := rollbackHost19480(t, restarted, 1); got != "host-b" {
		t.Errorf("pre-shift slot 1 = %q, want host-b", got)
	}
	if got := rollbackHost19480(t, restarted, 2); got != "host-a" {
		t.Errorf("pre-shift slot 2 = %q, want host-a", got)
	}
}

func TestCommitConfirmedFirstCommitTimeoutPreservesAttemptInRollback1_19480(t *testing.T) {
	t.Run("runtime timeout", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.SetFromInput("system host-name first-attempt"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("first CommitConfirmed: %v", err)
		}
		prevCfg, ok := s.PromoteRollback(s.ConfirmGenForTesting())
		if !ok || prevCfg != nil {
			t.Fatalf("first PromoteRollback = (%v, %v), want (nil, true)", prevCfg, ok)
		}
		if s.EverCommitted() {
			t.Fatal("EverCommitted = true after first-commit timeout, want false")
		}
		if got := rollbackHost19480(t, s, 1); got != "first-attempt" {
			t.Fatalf("in-memory rollback 1 = %q, want first-attempt", got)
		}

		restarted := newTestStoreAt(t, path)
		if err := restarted.Load(); err != nil {
			t.Fatalf("Load after first-commit timeout: %v", err)
		}
		if restarted.EverCommitted() {
			t.Fatal("restarted EverCommitted = true, want false (committed=0 preserved)")
		}
		if got := rollbackHost19480(t, restarted, 1); got != "first-attempt" {
			t.Fatalf("restarted rollback 1 = %q, want first-attempt", got)
		}
	})

	t.Run("boot recovery timeout", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.SetFromInput("system host-name first-boot-attempt"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("first CommitConfirmed: %v", err)
		}
		s.CancelConfirmTimerForTesting()
		forceConfirmDeadlinePast(t, path)

		boot1 := newTestStoreAt(t, path)
		if err := boot1.Load(); err != nil {
			t.Fatalf("boot1 Load: %v", err)
		}
		if boot1.EverCommitted() || boot1.ActiveConfig() != nil {
			t.Fatalf("boot1 state = (everCommitted=%v, active=%v), want false/nil",
				boot1.EverCommitted(), boot1.ActiveConfig())
		}
		if got := rollbackHost19480(t, boot1, 1); got != "first-boot-attempt" {
			t.Fatalf("boot1 rollback 1 = %q, want first-boot-attempt", got)
		}

		boot2 := newTestStoreAt(t, path)
		if err := boot2.Load(); err != nil {
			t.Fatalf("boot2 Load: %v", err)
		}
		if boot2.EverCommitted() {
			t.Fatal("boot2 EverCommitted = true, want false")
		}
		if got := rollbackHost19480(t, boot2, 1); got != "first-boot-attempt" {
			t.Fatalf("boot2 rollback 1 = %q, want first-boot-attempt", got)
		}
	})
}

func armDistinctFromAbsentActive19480(t *testing.T, cfgPath, host string) *Store {
	t.Helper()
	st, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
		t.Fatalf("Load() = %v, want ErrConfigAbsentWithHistory", err)
	}
	if err := st.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := st.LoadOverride("system { host-name " + host + "; }"); err != nil {
		t.Fatalf("LoadOverride %s: %v", host, err)
	}
	_, candGen, err := st.CompileCandidateGen()
	if err != nil {
		t.Fatalf("CompileCandidateGen: %v", err)
	}
	_, _, _, confirmGen := st.RollbackTargetForArm()
	if _, err := st.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 10, candGen, confirmGen); err != nil {
		t.Fatalf("CommitConfirmedGenAndConfirmAs: %v", err)
	}
	st.ExitConfigure()
	return st
}

func TestCommitConfirmedAbsentActiveTimeoutPreservesAttemptInRollback1_19480(t *testing.T) {
	t.Run("immediate deleteActive persists distinct attempt at slot 1", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armDistinctFromAbsentActive19480(t, cfgPath, "absent-attempt-19480")

		prevCfg, ok := st.PromoteRollback(st.ConfirmGenForTesting())
		if !ok || prevCfg != nil {
			t.Fatalf("PromoteRollback = (%v, %v), want (nil, true)", prevCfg, ok)
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("active.json must be removed on #10297 timeout, stat err = %v", err)
		}
		if got := rollbackHost19480(t, st, 1); got != "absent-attempt-19480" {
			t.Fatalf("in-memory rollback 1 = %q, want absent-attempt-19480", got)
		}

		restarted := newTestStoreAt(t, cfgPath)
		if err := restarted.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("restarted Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
		if got := rollbackHost19480(t, restarted, 1); got != "absent-attempt-19480" {
			t.Fatalf("restarted rollback 1 = %q, want absent-attempt-19480", got)
		}
		// Slot 2 is the empty pre-arm tree (tombstone), slot 3 is the surviving pre-existing history.
		if got := rollbackHost19480(t, restarted, 3); got != "history-a-19261" {
			t.Fatalf("restarted rollback 3 = %q, want surviving history-a-19261", got)
		}
	})

	t.Run("deleteActive failure defers and heals shifted ladder via persist retry", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armDistinctFromAbsentActive19480(t, cfgPath, "absent-retry-19480")
		st.SetPersistRetryBackoffForTesting(5*time.Millisecond, 20*time.Millisecond)
		st.mu.Lock()
		st.deleteActiveFn = func() error {
			return errors.New("injected deleteActive failure")
		}
		st.mu.Unlock()

		prevCfg, ok := st.PromoteRollback(st.ConfirmGenForTesting())
		if !ok || prevCfg != nil {
			t.Fatalf("PromoteRollback = (%v, %v), want (nil, true)", prevCfg, ok)
		}
		if !st.ConfigPersistDegraded() {
			t.Fatal("expected ConfigPersistDegraded after deleteActive failure")
		}
		if !st.rollbackPersistDelayed {
			t.Fatal("expected rollbackPersistDelayed=true after deleteActive failure")
		}

		// Heal deleteActive and wait for retryActiveConfigPersistLocked to remove
		// active.json AND flush the deferred shifted rollback ladder.
		st.mu.Lock()
		st.deleteActiveFn = nil
		st.mu.Unlock()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && st.ConfigPersistDegraded() {
			time.Sleep(5 * time.Millisecond)
		}
		if st.ConfigPersistDegraded() {
			t.Fatal("absent-active persist retry did not heal")
		}
		if st.rollbackPersistDelayed {
			t.Fatal("rollbackPersistDelayed must clear once absent-active retry saves shifted ladder")
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("active.json must be removed after retry heal, stat err = %v", err)
		}

		restarted := newTestStoreAt(t, cfgPath)
		if err := restarted.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("restarted Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
		if got := rollbackHost19480(t, restarted, 1); got != "absent-retry-19480" {
			t.Fatalf("restarted rollback 1 = %q, want absent-retry-19480", got)
		}
		if got := rollbackHost19480(t, restarted, 3); got != "history-a-19261" {
			t.Fatalf("restarted rollback 3 = %q, want surviving history-a-19261", got)
		}
	})
}

// #19480 R1 BLOCKER regression: when PromoteRollback fails writeActive
// pre-rename (leaving rollbackPersistDelayed=true while on-disk active.json
// still holds C), a subsequent failed Commit(D) before retry heals must NOT
// misclassify the deferred-persist state as #16064 recoveredSkew and overwrite
// rollback-meta.json from unpersisted memory. On crash/restart, Load must
// still recover [C, B, A] cleanly with zero tombstones.
func TestCommitConfirmedTimeoutPreRenameFailureThenFailedCommitKeepsLadder_19480(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "host-a", "set-a")
	commitHost19480(t, s, "host-b", "set-b")
	if err := s.SetFromInput("system host-name host-c"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	gen := s.ConfirmGenForTesting()
	s.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
	s.SetWriteActiveForTesting(failingWriteActive)

	if _, ok := s.PromoteRollback(gen); !ok {
		t.Fatal("PromoteRollback ok=false")
	}
	if !s.rollbackPersistDelayed {
		t.Fatal("premise: expected rollbackPersistDelayed=true after pre-rename failure")
	}

	// Attempt Commit(D) while disk is still failing (pre-rename): prepareRollbackForCommit
	// must skip because rollbackPersistDelayed is set (and on-disk active is still C, not B).
	if err := s.SetFromInput("system host-name host-d"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescription("set-d"); err == nil {
		t.Fatal("premise: Commit(D) must fail while writeActive is failing")
	}

	// Crash before retry heals; expire confirm.json so reboot runs recovery.
	s.Close()
	forceConfirmDeadlinePast(t, path)

	recovered := newTestStoreAt(t, path)
	if err := recovered.Load(); err != nil {
		t.Fatalf("Load after failed-rollback + failed-commit crash: %v", err)
	}
	if got := recovered.ActiveConfig().System.HostName; got != "host-b" {
		t.Fatalf("recovered active = %q, want host-b", got)
	}
	if recovered.RollbackHistoryDegraded() {
		t.Fatal("recovered RollbackHistoryDegraded = true, want false")
	}
	for i, want := range []string{"host-c", "host-b", "host-a"} {
		if got := rollbackHost19480(t, recovered, i+1); got != want {
			t.Errorf("recovered rollback %d = %q, want %q", i+1, got, want)
		}
	}
	assertNoTombstones19480(t, recovered, 3)
}

// #19480 + #8566: an unreadable confirm.json on boot logs
// confirm_recovery_read_error and leaves the previously armed commit_confirmed
// config standing as active. A later commit_confirmed that times out must NOT
// sweep the earlier surviving commit_confirmed row into reverted state.
func TestCommitHistoryWindowBreakOnUnreadableConfirmRecord_19480(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "host-a", "set-a")
	if err := s.SetFromInput("system host-name host-x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatalf("CommitConfirmed X: %v", err)
	}
	s.CancelConfirmTimerForTesting()

	// Corrupt confirm.json so reboot logs confirm_recovery_read_error (#8566)
	// and keeps host-x standing as active.
	confirmPath := filepath.Join(filepath.Dir(path), configDBDirName, "confirm.json")
	if err := os.WriteFile(confirmPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("corrupt confirm.json: %v", err)
	}

	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load with corrupt confirm.json: %v", err)
	}
	if got := restarted.ActiveConfig().System.HostName; got != "host-x" {
		t.Fatalf("premise: active after #8566 read error = %q, want host-x", got)
	}
	if err := restarted.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.SetFromInput("system host-name host-y"); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.CommitConfirmed(5); err != nil {
		t.Fatalf("CommitConfirmed Y: %v", err)
	}
	if _, ok := restarted.PromoteRollback(restarted.ConfirmGenForTesting()); !ok {
		t.Fatal("PromoteRollback Y ok=false")
	}
	if got := restarted.ActiveConfig().System.HostName; got != "host-x" {
		t.Fatalf("active after Y timeout = %q, want host-x", got)
	}

	rows, err := restarted.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatal(err)
	}
	var confirmedSlots []int
	for _, r := range rows {
		if r.Entry.Action == "commit_confirmed" {
			confirmedSlots = append(confirmedSlots, r.RollbackSlot)
		}
		if r.Entry.Action == "auto_rollback" && r.RollbackSlot != -1 {
			t.Errorf("auto_rollback slot = %d, want -1", r.RollbackSlot)
		}
	}
	// Journal order: surviving X -> slot 0 (active), timed-out Y -> slot 1.
	if len(confirmedSlots) != 2 || confirmedSlots[0] != 0 || confirmedSlots[1] != 1 {
		t.Errorf("commit_confirmed slots = %v, want [0 1] (X must not be marked reverted across confirm_recovery_read_error)", confirmedSlots)
	}
	assertLabels17748(t, restarted)
}

// #19480 + #12167: in recoverPendingConfirmLocked on a first-commit rollback,
// if WriteConfirm fails with a PostRenameSyncError (sentinelErr != nil),
// active.json was NEVER written (activeWriteAttempted == false). Recovery must
// defer saving the shifted rollback ladder (rollbackPersistDelayed=true)
// instead of misinterpreting the confirm-record PostRenameSyncError as an
// active-file rename.
func TestCommitConfirmedBootRecoverySentinelPostRenameDoesNotSaveShiftedLadder_19480(t *testing.T) {
	originalNow, originalBootID := confirmWallNow, confirmBootID
	armWall := time.Date(2030, 4, 5, 6, 7, 8, 0, time.UTC)
	now := armWall
	confirmWallNow = func() time.Time { return now }
	confirmBootID = func() string { return "boot-before" }
	t.Cleanup(func() {
		confirmWallNow = originalNow
		confirmBootID = originalBootID
	})

	path := filepath.Join(t.TempDir(), "xpf.conf")
	armed := newTestStoreAt(t, path)
	if err := armed.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := armed.SetFromInput("system host-name first-sentinel"); err != nil {
		t.Fatal(err)
	}
	if _, err := armed.CommitConfirmed(10); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	armed.CancelConfirmTimerForTesting()

	// Backward clock triggers #12167 FIRST sentinel write before active marker.
	now = armWall.Add(-24 * time.Hour)
	oldRBWrite := rbWriteFileDurable
	t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })
	rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
		if filepath.Base(p) == "confirm.json" {
			return &fsatomic.PostRenameSyncError{Path: p, Err: errors.New("injected confirm.json post-rename dir sync failure")}
		}
		return oldRBWrite(p, data, perm, opts...)
	}

	recovered := newTestStoreAt(t, path)
	recovered.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
	if err := recovered.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !recovered.ConfigPersistDegraded() {
		t.Fatal("expected ConfigPersistDegraded after sentinel post-rename error")
	}
	if !recovered.rollbackPersistDelayed {
		t.Fatal("sentinel PostRenameSyncError must NOT save shifted rollback ladder prematurely; expected rollbackPersistDelayed=true")
	}
	// On-disk slot 1 must still be the pre-recovery empty file, not overwritten with first-sentinel.
	slot1Bytes, err := os.ReadFile(recovered.rollbackPath(1))
	if err != nil {
		t.Fatalf("read slot 1: %v", err)
	}
	if strings.Contains(string(slot1Bytes), "first-sentinel") {
		t.Fatalf("slot 1 was overwritten before active.json changed: %q", slot1Bytes)
	}
	recovered.Close()
}

// #19480: verify recoverPendingConfirmLocked pre-rename persist failure (defer
// + retry heal) and mid-rollback crash between writeActive and saveRollbackFiles
// (#16064 preparation at store_persist.go:1243).
func TestCommitConfirmedBootRecoveryPersistFailureAndCrashSkew_19480(t *testing.T) {
	t.Run("boot recovery pre-rename failure defers and retry heals", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		commitHost19480(t, s, "host-b", "set-b")
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		s.CancelConfirmTimerForTesting()
		forceConfirmDeadlinePast(t, path)

		boot1 := newTestStoreAt(t, path)
		boot1.SetPersistRetryBackoffForTesting(5*time.Millisecond, 20*time.Millisecond)
		boot1.SetWriteActiveForTesting(failingWriteActive)
		if err := boot1.Load(); err != nil {
			t.Fatalf("boot1 Load: %v", err)
		}
		if !boot1.ConfigPersistDegraded() || !boot1.rollbackPersistDelayed {
			t.Fatalf("boot1 flags = (degraded=%v, delayed=%v), want true/true",
				boot1.ConfigPersistDegraded(), boot1.rollbackPersistDelayed)
		}
		boot1.SetWriteActiveForTesting(nil)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && boot1.ConfigPersistDegraded() {
			time.Sleep(5 * time.Millisecond)
		}
		if boot1.ConfigPersistDegraded() || boot1.rollbackPersistDelayed {
			t.Fatalf("boot1 retry did not heal (degraded=%v, delayed=%v)",
				boot1.ConfigPersistDegraded(), boot1.rollbackPersistDelayed)
		}

		boot2 := newTestStoreAt(t, path)
		if err := boot2.Load(); err != nil {
			t.Fatalf("boot2 Load: %v", err)
		}
		if got := boot2.ActiveConfig().System.HostName; got != "host-b" {
			t.Fatalf("boot2 active = %q, want host-b", got)
		}
		for i, want := range []string{"host-c", "host-b", "host-a"} {
			if got := rollbackHost19480(t, boot2, i+1); got != want {
				t.Errorf("boot2 rollback %d = %q, want %q", i+1, got, want)
			}
		}
		assertNoTombstones19480(t, boot2, 3)
	})

	t.Run("boot recovery crash after active rename preserves history via 16064 preparation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		commitHost19480(t, s, "host-b", "set-b")
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		s.CancelConfirmTimerForTesting()
		forceConfirmDeadlinePast(t, path)

		oldRBWrite := rbWriteFileDurable
		t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })
		killed := errors.New("simulated crash after boot-recovery active rename")
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
				if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
					panic(killed)
				}
				return oldRBWrite(p, data, perm, opts...)
			}
			boot1 := newTestStoreAt(t, path)
			_ = boot1.Load()
		}()
		rbWriteFileDurable = oldRBWrite
		if recovered == nil {
			t.Fatal("boot recovery did not reach saveRollbackFiles crash point")
		}

		boot2 := newTestStoreAt(t, path)
		if err := boot2.Load(); err != nil {
			t.Fatalf("boot2 Load after mid-recovery crash: %v", err)
		}
		if got := boot2.ActiveConfig().System.HostName; got != "host-b" {
			t.Fatalf("boot2 active = %q, want host-b", got)
		}
		if got := rollbackHost19480(t, boot2, 1); got != "host-b" {
			t.Errorf("pre-shift slot 1 = %q, want host-b", got)
		}
		if got := rollbackHost19480(t, boot2, 2); got != "host-a" {
			t.Errorf("pre-shift slot 2 = %q, want host-a", got)
		}
	})
}
