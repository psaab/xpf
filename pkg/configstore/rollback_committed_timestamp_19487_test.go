package configstore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// #19487: rollback slot N must carry the commit timestamp and comment of the
// generation stored in slot N — NOT the superseding next-newer generation's
// timestamp/comment — so `show system rollback` (CLI, gRPC ListHistory, REST
// config history) agrees with `show system commit history`
// (ListCommitHistoryRows).
//
// RED-on-revert: stamping outgoing s.active with time.Now() / incoming
// description shifts every slot's timestamp and comment by one generation and
// causes every assertion below to fail.

func assertRollbackMatchesCommitHistory19487(t *testing.T, s *Store) {
	t.Helper()
	rows, err := s.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatalf("ListCommitHistoryRows: %v", err)
	}
	history := s.ListHistory()
	matched := 0
	for _, r := range rows {
		if r.RollbackSlot < 1 {
			continue
		}
		matched++
		idx := r.RollbackSlot - 1
		if idx >= len(history) {
			t.Fatalf("commit history slot %d out of range of ListHistory (len=%d)", r.RollbackSlot, len(history))
		}
		entry := history[idx]
		if !entry.Timestamp.Equal(r.Entry.Timestamp) {
			t.Errorf("rollback slot %d timestamp = %s, want commit-history slot %d timestamp %s (action=%s detail=%q)",
				r.RollbackSlot, entry.Timestamp.Format(time.RFC3339Nano),
				r.RollbackSlot, r.Entry.Timestamp.Format(time.RFC3339Nano),
				r.Entry.Action, r.Entry.Detail)
		}
		if r.Entry.Action == "commit" && entry.Comment != r.Entry.Detail {
			t.Errorf("rollback slot %d comment = %q, want commit-history detail %q",
				r.RollbackSlot, entry.Comment, r.Entry.Detail)
		}
	}
	if matched == 0 {
		t.Fatalf("anti-vacuity: expected >=1 rollback-labelled commit history row, got 0 (rows=%d)", len(rows))
	}
}

func TestRollbackTimestampsMatchCommitHistory_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)

	t1 := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		ts      time.Time
		host    string
		comment string
	}{
		{t1, "fw-c1", "commit-c1"},
		{t2, "fw-c2", "commit-c2"},
		{t3, "fw-c3", "commit-c3"},
	} {
		now = step.ts
		if err := s.SetFromInput("system host-name " + step.host); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitWithDescription(step.comment); err != nil {
			t.Fatalf("commit %s: %v", step.host, err)
		}
	}

	// Active = C3 (11:00, commit-c3).
	// Rollback 1 = C2 (10:00, commit-c2).
	// Rollback 2 = C1 (09:00, commit-c1).
	// Rollback 3 = initial pre-first-commit empty tree (zero timestamp, "").
	entries := s.ListHistory()
	if len(entries) != 3 {
		t.Fatalf("len(ListHistory) = %d, want 3", len(entries))
	}
	if !strings.Contains(entries[0].Config.Format(), "fw-c2") ||
		!entries[0].Timestamp.Equal(t2) || entries[0].Comment != "commit-c2" {
		t.Fatalf("rollback 1 = (%v, %q, %q), want (fw-c2, %v, commit-c2)",
			entries[0].Timestamp, entries[0].Comment, entries[0].Config.Format(), t2)
	}
	if !strings.Contains(entries[1].Config.Format(), "fw-c1") ||
		!entries[1].Timestamp.Equal(t1) || entries[1].Comment != "commit-c1" {
		t.Fatalf("rollback 2 = (%v, %q, %q), want (fw-c1, %v, commit-c1)",
			entries[1].Timestamp, entries[1].Comment, entries[1].Config.Format(), t1)
	}
	if !entries[2].Timestamp.IsZero() || entries[2].Comment != "" {
		t.Fatalf("rollback 3 (initial empty tree) = (%v, %q), want (zero, \"\")",
			entries[2].Timestamp, entries[2].Comment)
	}
	if got := FormatRollbackTimestamp(entries[2].Timestamp); got != "initial (uncommitted)" {
		t.Fatalf("FormatRollbackTimestamp(zero) = %q, want %q", got, "initial (uncommitted)")
	}
	assertRollbackMatchesCommitHistory19487(t, s)

	// Restart from disk: active generation's own timestamp/comment (C3 at 11:00)
	// and every slot's timestamp/comment must survive Store.Load, so the next
	// commit C4 (12:00) stamps C3 in rollback 1 with 11:00 / "commit-c3".
	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	assertRollbackMatchesCommitHistory19487(t, restarted)
	reloaded := restarted.ListHistory()
	if len(reloaded) != 3 || !reloaded[0].Timestamp.Equal(t2) || reloaded[0].Comment != "commit-c2" ||
		!reloaded[1].Timestamp.Equal(t1) || reloaded[1].Comment != "commit-c1" ||
		!reloaded[2].Timestamp.IsZero() {
		t.Fatalf("reloaded history = %#v", reloaded)
	}

	restarted.SetCommitClockForTesting(func() time.Time { return t4 })
	if err := restarted.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.SetFromInput("system host-name fw-c4"); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.CommitWithDescription("commit-c4"); err != nil {
		t.Fatalf("commit C4: %v", err)
	}
	afterC4 := restarted.ListHistory()
	if !strings.Contains(afterC4[0].Config.Format(), "fw-c3") ||
		!afterC4[0].Timestamp.Equal(t3) || afterC4[0].Comment != "commit-c3" {
		t.Fatalf("after restart + C4, rollback 1 = (%v, %q), want C3 (%v, commit-c3)",
			afterC4[0].Timestamp, afterC4[0].Comment, t3)
	}
	assertRollbackMatchesCommitHistory19487(t, restarted)
}

func TestRollbackOperatorRollbackThenCommitTimestamps_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)

	t1 := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 2, 11, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("system host-name rb-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescription("first"); err != nil {
		t.Fatal(err)
	}
	now = t2
	if err := s.SetFromInput("system host-name rb-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescription("second"); err != nil {
		t.Fatal(err)
	}

	// Operator runs `rollback 1` and commits at t3.
	if err := s.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	now = t3
	if _, err := s.CommitWithDescription("reverted-to-rb1"); err != nil {
		t.Fatal(err)
	}
	// Slot 1 = rb-2 (t2, "second"), slot 2 = rb-1 (t1, "first").
	assertRollbackMatchesCommitHistory19487(t, s)

	// Next commit at t4 pushes the t3 revert generation into slot 1.
	now = t4
	if err := s.SetFromInput("system host-name rb-4"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescription("fourth"); err != nil {
		t.Fatal(err)
	}
	h := s.ListHistory()
	if !h[0].Timestamp.Equal(t3) || h[0].Comment != "reverted-to-rb1" {
		t.Fatalf("slot 1 = (%v, %q), want (%v, reverted-to-rb1)", h[0].Timestamp, h[0].Comment, t3)
	}
	if !h[1].Timestamp.Equal(t2) || h[1].Comment != "second" {
		t.Fatalf("slot 2 = (%v, %q), want (%v, second)", h[1].Timestamp, h[1].Comment, t2)
	}
	if !h[2].Timestamp.Equal(t1) || h[2].Comment != "first" {
		t.Fatalf("slot 3 = (%v, %q), want (%v, first)", h[2].Timestamp, h[2].Comment, t1)
	}
	assertRollbackMatchesCommitHistory19487(t, s)
}

func TestRollbackCommitConfirmedTimeoutAndBootRecoveryTimestamps_19487(t *testing.T) {
	tA := time.Date(2026, 6, 3, 9, 0, 0, 0, time.UTC)
	tB := time.Date(2026, 6, 3, 10, 0, 0, 0, time.UTC)
	tC := time.Date(2026, 6, 3, 11, 0, 0, 0, time.UTC)
	tC2 := time.Date(2026, 6, 3, 11, 30, 0, 0, time.UTC)
	tD := time.Date(2026, 6, 3, 12, 0, 0, 0, time.UTC)

	t.Run("runtime timeout and subsequent commit preserve original commit timestamps", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		now := tA
		s.SetCommitClockForTesting(func() time.Time { return now })
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		now = tB
		commitHost19480(t, s, "host-b", "set-b")

		now = tC
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		assertRollbackMatchesCommitHistory19487(t, s)

		if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
			t.Fatal("PromoteRollback ok=false")
		}
		// Slot 1 = timed-out C (tC, ""), slot 2 = B (tB, "set-b"), slot 3 = A (tA, "set-a").
		h := s.ListHistory()
		if !h[0].Timestamp.Equal(tC) || h[0].Comment != "" {
			t.Fatalf("slot 1 (timed-out C) = (%v, %q), want (%v, \"\")", h[0].Timestamp, h[0].Comment, tC)
		}
		if !h[1].Timestamp.Equal(tB) || h[1].Comment != "set-b" {
			t.Fatalf("slot 2 (B) = (%v, %q), want (%v, set-b)", h[1].Timestamp, h[1].Comment, tB)
		}
		if !h[2].Timestamp.Equal(tA) || h[2].Comment != "set-a" {
			t.Fatalf("slot 3 (A) = (%v, %q), want (%v, set-a)", h[2].Timestamp, h[2].Comment, tA)
		}
		assertRollbackMatchesCommitHistory19487(t, s)

		// Next commit D pushes restored active B into slot 1 with B's ORIGINAL
		// commit timestamp/comment (tB, "set-b"), matching ListCommitHistoryRows.
		now = tD
		commitHost19480(t, s, "host-d", "set-d")
		h2 := s.ListHistory()
		if !h2[0].Timestamp.Equal(tB) || h2[0].Comment != "set-b" {
			t.Fatalf("after D, slot 1 (restored B) = (%v, %q), want (%v, set-b)", h2[0].Timestamp, h2[0].Comment, tB)
		}
		if !h2[1].Timestamp.Equal(tC) || h2[1].Comment != "" {
			t.Fatalf("after D, slot 2 (timed-out C) = (%v, %q), want (%v, \"\")", h2[1].Timestamp, h2[1].Comment, tC)
		}
		assertRollbackMatchesCommitHistory19487(t, s)
	})

	t.Run("nested commit confirmed timeout preserves both unconfirmed timestamps and base active", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		now := tA
		s.SetCommitClockForTesting(func() time.Time { return now })
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		now = tC
		if err := s.SetFromInput("system host-name host-c1"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		now = tC2
		if err := s.SetFromInput("system host-name host-c2"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
			t.Fatal("PromoteRollback ok=false")
		}
		h := s.ListHistory()
		if !h[0].Timestamp.Equal(tC2) || !h[1].Timestamp.Equal(tC) || !h[2].Timestamp.Equal(tA) || h[2].Comment != "set-a" {
			t.Fatalf("nested timeout ladder = [(%v,%q), (%v,%q), (%v,%q)]",
				h[0].Timestamp, h[0].Comment, h[1].Timestamp, h[1].Comment, h[2].Timestamp, h[2].Comment)
		}
		assertRollbackMatchesCommitHistory19487(t, s)

		now = tD
		commitHost19480(t, s, "host-d", "set-d")
		h2 := s.ListHistory()
		if !h2[0].Timestamp.Equal(tA) || h2[0].Comment != "set-a" {
			t.Fatalf("after nested timeout + D, slot 1 (restored A) = (%v, %q), want (%v, set-a)",
				h2[0].Timestamp, h2[0].Comment, tA)
		}
		assertRollbackMatchesCommitHistory19487(t, s)
	})

	t.Run("boot recovery expired window preserves timed-out and restored timestamps", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		now := tA
		s.SetCommitClockForTesting(func() time.Time { return now })
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		now = tB
		commitHost19480(t, s, "host-b", "set-b")
		now = tC
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		s.CancelConfirmTimerForTesting()
		forceConfirmDeadlinePast(t, path)

		boot1 := newTestStoreAt(t, path)
		if err := boot1.Load(); err != nil {
			t.Fatalf("boot1 Load: %v", err)
		}
		h := boot1.ListHistory()
		if !h[0].Timestamp.Equal(tC) || !h[1].Timestamp.Equal(tB) || h[1].Comment != "set-b" || !h[2].Timestamp.Equal(tA) {
			t.Fatalf("boot1 history = [(%v,%q), (%v,%q), (%v,%q)]",
				h[0].Timestamp, h[0].Comment, h[1].Timestamp, h[1].Comment, h[2].Timestamp, h[2].Comment)
		}
		assertRollbackMatchesCommitHistory19487(t, boot1)

		// Commit D after boot recovery: restored B enters slot 1 with tB / "set-b".
		boot1.SetCommitClockForTesting(func() time.Time { return tD })
		if err := boot1.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, boot1, "host-d", "set-d")
		h2 := boot1.ListHistory()
		if !h2[0].Timestamp.Equal(tB) || h2[0].Comment != "set-b" {
			t.Fatalf("after boot recovery + D, slot 1 = (%v, %q), want (%v, set-b)",
				h2[0].Timestamp, h2[0].Comment, tB)
		}
		assertRollbackMatchesCommitHistory19487(t, boot1)
	})

	t.Run("boot recovery live window re-arm preserves timestamps on later timeout", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := newTestStoreAt(t, path)
		now := tA
		s.SetCommitClockForTesting(func() time.Time { return now })
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, s, "host-a", "set-a")
		now = tB
		commitHost19480(t, s, "host-b", "set-b")
		now = tC
		if err := s.SetFromInput("system host-name host-c"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(5); err != nil {
			t.Fatal(err)
		}
		s.CancelConfirmTimerForTesting()

		// Reboot while window is still live: timer re-arms with confirmPrevTimestamp=tB.
		boot1 := newTestStoreAt(t, path)
		if err := boot1.Load(); err != nil {
			t.Fatalf("boot1 live Load: %v", err)
		}
		defer boot1.CancelConfirmTimerForTesting()
		if !boot1.IsConfirmPending() {
			t.Fatal("expected live confirm window to re-arm after Load")
		}
		if _, ok := boot1.PromoteRollback(boot1.ConfirmGenForTesting()); !ok {
			t.Fatal("PromoteRollback after live re-arm ok=false")
		}
		h := boot1.ListHistory()
		if !h[0].Timestamp.Equal(tC) || !h[1].Timestamp.Equal(tB) || h[1].Comment != "set-b" {
			t.Fatalf("post-rearm timeout history = [(%v,%q), (%v,%q)]",
				h[0].Timestamp, h[0].Comment, h[1].Timestamp, h[1].Comment)
		}
		assertRollbackMatchesCommitHistory19487(t, boot1)

		boot1.SetCommitClockForTesting(func() time.Time { return tD })
		if err := boot1.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost19480(t, boot1, "host-d", "set-d")
		h2 := boot1.ListHistory()
		if !h2[0].Timestamp.Equal(tB) || h2[0].Comment != "set-b" {
			t.Fatalf("after live-rearm timeout + D, slot 1 = (%v, %q), want (%v, set-b)",
				h2[0].Timestamp, h2[0].Comment, tB)
		}
		assertRollbackMatchesCommitHistory19487(t, boot1)
	})
}

func TestRollbackSyncApplyAndRepeatSyncTimestamps_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)

	t1 := time.Date(2026, 6, 4, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 4, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 4, 11, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "local-a", "local-commit-a")
	s.ExitConfigure()

	// Equivalent repeat SyncApply (#12163) must NOT overwrite activeTimestamp/activeComment.
	now = t2
	if _, err := s.SyncApply("system {\n    host-name local-a;\n}\n", nil); err != nil {
		t.Fatalf("equivalent SyncApply: %v", err)
	}

	// Distinct SyncApply at t3 supersedes local-a into slot 1 with local-a's
	// original commit timestamp t1 and comment "local-commit-a".
	now = t3
	if _, err := s.SyncApply("system {\n    host-name synced-b;\n}\n", nil); err != nil {
		t.Fatalf("distinct SyncApply: %v", err)
	}
	h := s.ListHistory()
	if !strings.Contains(h[0].Config.Format(), "local-a") ||
		!h[0].Timestamp.Equal(t1) || h[0].Comment != "local-commit-a" {
		t.Fatalf("after SyncApply(synced-b), slot 1 = (%v, %q), want local-a (%v, local-commit-a)",
			h[0].Timestamp, h[0].Comment, t1)
	}

	// Subsequent SyncApply at t4 pushes synced-b into slot 1 with synced-b's
	// sync time t3 (not t4).
	now = t4
	if _, err := s.SyncApply("system {\n    host-name synced-c;\n}\n", nil); err != nil {
		t.Fatalf("second SyncApply: %v", err)
	}
	h2 := s.ListHistory()
	if !strings.Contains(h2[0].Config.Format(), "synced-b") ||
		!h2[0].Timestamp.Equal(t3) || h2[0].Comment != "" {
		t.Fatalf("after SyncApply(synced-c), slot 1 = (%v, %q), want synced-b (%v, \"\")",
			h2[0].Timestamp, h2[0].Comment, t3)
	}
	if !h2[1].Timestamp.Equal(t1) || h2[1].Comment != "local-commit-a" {
		t.Fatalf("slot 2 = (%v, %q), want (%v, local-commit-a)", h2[1].Timestamp, h2[1].Comment, t1)
	}
}

func TestRollbackLegacyPre19487SidecarUpgradeCompatibility_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)

	t1 := time.Date(2026, 6, 5, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 5, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 5, 11, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "legacy-a", "cmt-a")
	now = t2
	commitHost19480(t, s, "legacy-b", "cmt-b")

	// Strip active_timestamp / active_comment from rollback-meta.json to model
	// an existing node upgrading from a pre-#19487 build.
	metaPath := s.rollbackMetadataPath()
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("read rollback-meta.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal rollback-meta.json: %v", err)
	}
	delete(doc, "active_timestamp")
	delete(doc, "active_comment")
	legacyBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal legacy rollback-meta.json: %v", err)
	}
	if err := os.WriteFile(metaPath, legacyBytes, 0o600); err != nil {
		t.Fatalf("write legacy rollback-meta.json: %v", err)
	}
	activeInfo, err := os.Stat(s.rollbackActivePath())
	if err != nil {
		t.Fatalf("stat active.json: %v", err)
	}

	upgraded := newTestStoreAt(t, path)
	if err := upgraded.Load(); err != nil {
		t.Fatalf("Load legacy store: %v", err)
	}
	// Existing slot 1 loads cleanly (non-tombstoned) with its stored metadata.
	loaded := upgraded.ListHistory()
	if len(loaded) < 1 || loaded[0].Config == nil || !strings.Contains(loaded[0].Config.Format(), "legacy-a") {
		t.Fatalf("legacy upgrade tombstoned or corrupted slot 1: %#v", loaded)
	}
	if !loaded[0].Timestamp.Equal(t1) || loaded[0].Comment != "cmt-a" {
		t.Fatalf("legacy slot 1 = (%v, %q), want (%v, cmt-a)", loaded[0].Timestamp, loaded[0].Comment, t1)
	}

	// Next commit at t3 must stamp outgoing legacy-b with active.json's mtime
	// (NOT t3's superseding commit time!).
	upgraded.SetCommitClockForTesting(func() time.Time { return t3 })
	if err := upgraded.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, upgraded, "legacy-c", "cmt-c")
	after := upgraded.ListHistory()
	if !after[0].Timestamp.Equal(activeInfo.ModTime()) {
		t.Fatalf("after legacy upgrade + C3, slot 1 timestamp = %v, want active.json mtime %v (not C3's %v)",
			after[0].Timestamp, activeInfo.ModTime(), t3)
	}
	if after[0].Timestamp.Equal(t3) {
		t.Fatalf("slot 1 erroneously received superseding commit timestamp %v", t3)
	}
}

func TestRollbackCrashMidCommitRecoversNextActiveTimestamp_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)

	t1 := time.Date(2026, 6, 6, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 6, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 6, 11, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "cr-a", "cmt-a")
	now = t2
	commitHost19480(t, s, "cr-b", "cmt-b")

	// Crash commit C3 (t3, "cmt-c") after active rename, before slot 1 rewrite.
	oldRB := rbWriteFileDurable
	t.Cleanup(func() { rbWriteFileDurable = oldRB })
	killed := errors.New("simulated crash")
	now = t3
	if err := s.SetFromInput("system host-name cr-c"); err != nil {
		t.Fatal(err)
	}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
			if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
				panic(killed)
			}
			return oldRB(p, data, perm, opts...)
		}
		_, _ = s.CommitWithDescription("cmt-c")
	}()
	rbWriteFileDurable = oldRB
	if recovered == nil {
		t.Fatal("did not reach crash point")
	}

	// Reboot: active is cr-c with recovered NextActiveTimestamp=t3, NextActiveComment="cmt-c",
	// and pre-shift history retains cr-a (t1) and the initial empty slot (zero timestamp).
	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load after crash: %v", err)
	}
	pre := restarted.ListHistory()
	if len(pre) < 2 {
		t.Fatalf("after crash Load, len(ListHistory) = %d, want >= 2", len(pre))
	}
	if pre[0].Config == nil || !strings.Contains(pre[0].Config.Format(), "cr-a") ||
		!pre[0].Timestamp.Equal(t1) || pre[0].Comment != "cmt-a" {
		t.Fatalf("after crash Load, pre[0] = (%v, %q), want cr-a (%v, cmt-a)",
			pre[0].Timestamp, pre[0].Comment, t1)
	}
	if !pre[1].Timestamp.IsZero() {
		t.Fatalf("after crash Load, pre[1] (initial empty slot) timestamp = %v, want zero", pre[1].Timestamp)
	}
	restarted.SetCommitClockForTesting(func() time.Time { return t4 })
	if err := restarted.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, restarted, "cr-d", "cmt-d")
	after := restarted.ListHistory()
	if !strings.Contains(after[0].Config.Format(), "cr-c") ||
		!after[0].Timestamp.Equal(t3) || after[0].Comment != "cmt-c" {
		t.Fatalf("after crash recovery + C4, slot 1 = (%v, %q), want cr-c (%v, cmt-c)",
			after[0].Timestamp, after[0].Comment, t3)
	}
}

func TestRollbackCommitConfirmedCrashBetweenWriteActiveAndSaveRecoversTargetMetadata_19487(t *testing.T) {
	t1 := time.Date(2026, 6, 7, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 7, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 7, 11, 0, 0, 0, time.UTC)

	for _, expired := range []bool{true, false} {
		name := "live-rearm"
		if expired {
			name = "expired-boot-recovery"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xpf.conf")
			s := newTestStoreAt(t, path)
			now := t1
			s.SetCommitClockForTesting(func() time.Time { return now })
			if err := s.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			commitHost19480(t, s, "cc-c1", "cmt-1")

			// Crash CommitConfirmed(C2) right after writeActive(C2), before saveRollbackFiles:
			// C1 has NOT been written into xpf.conf.1 yet, so s.history on reboot will NOT contain C1.
			oldRB := rbWriteFileDurable
			t.Cleanup(func() { rbWriteFileDurable = oldRB })
			killed := errors.New("simulated crash between writeActive and saveRollbackFiles")
			now = t2
			if err := s.SetFromInput("system host-name cc-c2"); err != nil {
				t.Fatal(err)
			}
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
					if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
						panic(killed)
					}
					return oldRB(p, data, perm, opts...)
				}
				_, _ = s.CommitConfirmed(5)
			}()
			rbWriteFileDurable = oldRB
			if recovered == nil {
				t.Fatal("CommitConfirmed did not reach crash point")
			}
			s.CancelConfirmTimerForTesting()
			if expired {
				forceConfirmDeadlinePast(t, path)
			}

			boot := newTestStoreAt(t, path)
			if err := boot.Load(); err != nil {
				t.Fatalf("boot Load: %v", err)
			}
			defer boot.CancelConfirmTimerForTesting()
			if !expired {
				if !boot.IsConfirmPending() {
					t.Fatal("expected live confirm window to re-arm")
				}
				if _, ok := boot.PromoteRollback(boot.ConfirmGenForTesting()); !ok {
					t.Fatal("PromoteRollback ok=false")
				}
			}
			if got := boot.ActiveConfig().System.HostName; got != "cc-c1" {
				t.Fatalf("active after recovery = %q, want cc-c1", got)
			}
			// Slot 1 must be timed-out C2 with t2 (not zero).
			h := boot.ListHistory()
			if len(h) == 0 || !h[0].Timestamp.Equal(t2) {
				t.Fatalf("slot 1 (timed-out C2) = %#v, want t2=%v", h, t2)
			}

			// Subsequent commit C3 pushes restored C1 into slot 1: MUST carry C1's
			// t1 / "cmt-1", never zero / "initial (uncommitted)".
			boot.SetCommitClockForTesting(func() time.Time { return t3 })
			if err := boot.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			commitHost19480(t, boot, "cc-c3", "cmt-3")
			after := boot.ListHistory()
			if !strings.Contains(after[0].Config.Format(), "cc-c1") ||
				!after[0].Timestamp.Equal(t1) || after[0].Comment != "cmt-1" {
				t.Fatalf("after C3, slot 1 (restored C1) = (%v, %q), want (%v, cmt-1)",
					after[0].Timestamp, after[0].Comment, t1)
			}
			if FormatRollbackTimestamp(after[0].Timestamp) == "initial (uncommitted)" {
				t.Fatalf("slot 1 degraded to initial (uncommitted)")
			}
		})
	}
}

func TestRollbackNestedCommitConfirmedReturningToBaseAcrossRestart_19487(t *testing.T) {
	t1 := time.Date(2026, 6, 8, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 8, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 8, 11, 0, 0, 0, time.UTC)
	t4 := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	t5 := time.Date(2026, 6, 8, 13, 0, 0, 0, time.UTC)

	for _, expired := range []bool{true, false} {
		name := "live-rearm"
		if expired {
			name = "expired-boot-recovery"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xpf.conf")
			s := newTestStoreAt(t, path)
			now := t1
			s.SetCommitClockForTesting(func() time.Time { return now })
			if err := s.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			// Commit A (t1, "base") -> CC B (t2) -> CC C(=A, t3) -> CC D (t4).
			// Slot 1 holds C(=A) with (t3, ""); slot 3 holds base A with (t1, "base").
			// A naive newest-first history scan would hit slot 1 (t3, "") instead of base A (t1, "base").
			commitHost19480(t, s, "nest-a", "base")
			now = t2
			if err := s.SetFromInput("system host-name nest-b"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CommitConfirmed(5); err != nil {
				t.Fatal(err)
			}
			now = t3
			if err := s.SetFromInput("system host-name nest-a"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CommitConfirmed(5); err != nil {
				t.Fatal(err)
			}
			now = t4
			if err := s.SetFromInput("system host-name nest-d"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CommitConfirmed(5); err != nil {
				t.Fatal(err)
			}
			s.CancelConfirmTimerForTesting()
			if expired {
				forceConfirmDeadlinePast(t, path)
			}

			boot := newTestStoreAt(t, path)
			if err := boot.Load(); err != nil {
				t.Fatalf("boot Load: %v", err)
			}
			defer boot.CancelConfirmTimerForTesting()
			if !expired {
				if !boot.IsConfirmPending() {
					t.Fatal("expected live confirm window to re-arm")
				}
				if _, ok := boot.PromoteRollback(boot.ConfirmGenForTesting()); !ok {
					t.Fatal("PromoteRollback ok=false")
				}
			}
			if got := boot.ActiveConfig().System.HostName; got != "nest-a" {
				t.Fatalf("active after recovery = %q, want nest-a", got)
			}

			// Commit E at t5 pushes restored base A into slot 1: MUST carry (t1, "base"),
			// NOT the unconfirmed C(=A)'s (t3, "").
			boot.SetCommitClockForTesting(func() time.Time { return t5 })
			if err := boot.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			commitHost19480(t, boot, "nest-e", "cmt-e")
			after := boot.ListHistory()
			if !after[0].Timestamp.Equal(t1) || after[0].Comment != "base" {
				t.Fatalf("after E, slot 1 (restored base A) = (%v, %q), want (%v, base) — must not borrow unconfirmed C's (%v, \"\")",
					after[0].Timestamp, after[0].Comment, t1, t3)
			}
		})
	}
}

func TestRollbackConfirmRecoveryNormalizationPreservesTargetMetadata_19487(t *testing.T) {
	t1 := time.Date(2026, 6, 9, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 9, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 9, 11, 0, 0, 0, time.UTC)

	for _, legacySidecar := range []bool{false, true} {
		name := "post-19487-sidecar"
		if legacySidecar {
			name = "legacy-sidecar-raw-hash-fallback"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "xpf.conf")
			s := newTestStoreAt(t, path)

			// Seed a pre-upgrade active config carrying a retired dataplane-type leaf
			// (normalized by normalizePendingConfirmTree during confirm recovery).
			rawBase, errs := config.NewParser("system {\n    host-name norm-a;\n    dataplane-type ebpf;\n}\n").Parse()
			if len(errs) > 0 {
				t.Fatalf("parse rawBase: %v", errs)
			}
			s.active = rawBase
			s.activeTimestamp = t1
			s.activeComment = "base"
			s.everCommitted = true
			if err := s.db.WriteActive(rawBase); err != nil {
				t.Fatalf("WriteActive rawBase: %v", err)
			}
			s.journalLog(&JournalEntry{
				Timestamp:  t1,
				Action:     "commit",
				Detail:     "base",
				ConfigHash: journalConfigHash(rawBase),
				Principal:  "test",
			})
			s.saveRollbackFiles()

			// Now arm CommitConfirmed(norm-b) at t2; confirm.json holds rawBase as PrevTree
			// (with dataplane-type ebpf), while active becomes norm-b.
			s.SetCommitClockForTesting(func() time.Time { return t2 })
			if err := s.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			if err := s.LoadOverride("system {\n    host-name norm-b;\n}\n"); err != nil {
				t.Fatalf("LoadOverride: %v", err)
			}
			if _, err := s.CommitConfirmed(5); err != nil {
				t.Fatalf("CommitConfirmed: %v", err)
			}
			s.CancelConfirmTimerForTesting()
			forceConfirmDeadlinePast(t, path)

			if legacySidecar {
				// Strip confirm_prev_* AND corrupt slot 1 so recovery MUST fall back to
				// rawPrevJournalHash against the journal before normalizePendingConfirmTree
				// strips dataplane-type ebpf from prevTree.
				metaPath := s.rollbackMetadataPath()
				raw, err := os.ReadFile(metaPath)
				if err != nil {
					t.Fatal(err)
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				delete(doc, "confirm_prev_timestamp")
				delete(doc, "confirm_prev_comment")
				updated, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(metaPath, updated, 0o600); err != nil {
					t.Fatal(err)
				}
				// Also tombstone slot 1 on disk so journal fallback is exercised too.
				if err := os.WriteFile(s.rollbackPath(1), []byte(rollbackTombstoneMarker), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			boot := newTestStoreAt(t, path)
			if err := boot.Load(); err != nil {
				t.Fatalf("boot Load: %v", err)
			}
			if got := boot.ActiveConfig().System.HostName; got != "norm-a" {
				t.Fatalf("active after recovery = %q, want norm-a", got)
			}
			boot.SetCommitClockForTesting(func() time.Time { return t3 })
			if err := boot.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			commitHost19480(t, boot, "norm-c", "cmt-c")
			after := boot.ListHistory()
			if !after[0].Timestamp.Equal(t1) || after[0].Comment != "base" {
				t.Fatalf("after recovery + C, slot 1 (normalized norm-a) = (%v, %q), want (%v, base)",
					after[0].Timestamp, after[0].Comment, t1)
			}
		})
	}
}

func TestRollbackCommitConfirmedConfirmThenCommit_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	t1 := time.Date(2026, 6, 10, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 10, 11, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "cc-ok-a", "cmt-a")

	now = t2
	if err := s.SetFromInput("system host-name cc-ok-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmCommit(); err != nil {
		t.Fatal(err)
	}
	assertRollbackMatchesCommitHistory19487(t, s)

	now = t3
	commitHost19480(t, s, "cc-ok-c", "cmt-c")
	h := s.ListHistory()
	if !h[0].Timestamp.Equal(t2) || h[0].Comment != "" {
		t.Fatalf("slot 1 (confirmed B) = (%v, %q), want (%v, \"\")", h[0].Timestamp, h[0].Comment, t2)
	}
	if !h[1].Timestamp.Equal(t1) || h[1].Comment != "cmt-a" {
		t.Fatalf("slot 2 (A) = (%v, %q), want (%v, cmt-a)", h[1].Timestamp, h[1].Comment, t1)
	}
	assertRollbackMatchesCommitHistory19487(t, s)
}

func TestRollbackRebindPreservesActiveTimestampAcrossRestart_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	t1 := time.Date(2026, 6, 11, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 11, 11, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, s, "rebind-a", "cmt-a")
	now = t2
	commitHost19480(t, s, "rebind-b", "cmt-b")

	// Simulate a non-shifting persist-retry active rewrite + rebindRollbackMetadataLocked.
	s.mu.Lock()
	if err := s.writeActive(s.active); err != nil {
		s.mu.Unlock()
		t.Fatalf("rewrite active: %v", err)
	}
	s.rebindRollbackMetadataLocked()
	s.mu.Unlock()

	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load after rebind: %v", err)
	}
	restarted.SetCommitClockForTesting(func() time.Time { return t3 })
	if err := restarted.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, restarted, "rebind-c", "cmt-c")
	after := restarted.ListHistory()
	if !after[0].Timestamp.Equal(t2) || after[0].Comment != "cmt-b" {
		t.Fatalf("after rebind + restart + C3, slot 1 = (%v, %q), want (%v, cmt-b)",
			after[0].Timestamp, after[0].Comment, t2)
	}
	assertRollbackMatchesCommitHistory19487(t, restarted)
}

func TestRollbackFirstCommitConfirmedTimeoutRestartKeepsZeroBaseline_19487(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xpf.conf")
	s := newTestStoreAt(t, path)
	t1 := time.Date(2026, 6, 12, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("system host-name first-cc"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.PromoteRollback(s.ConfirmGenForTesting()); !ok {
		t.Fatal("PromoteRollback ok=false")
	}
	if s.EverCommitted() {
		t.Fatal("expected EverCommitted=false after first-commit timeout")
	}

	// Restart from committed=0 empty DB: activeTimestamp MUST remain zero,
	// NOT fall back to active.json's mtime.
	restarted := newTestStoreAt(t, path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("Load committed=0 DB: %v", err)
	}
	restarted.SetCommitClockForTesting(func() time.Time { return t2 })
	if err := restarted.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	commitHost19480(t, restarted, "real-first", "cmt-real")
	h := restarted.ListHistory()
	if !h[0].Timestamp.IsZero() {
		t.Fatalf("slot 1 (committed=0 baseline) timestamp = %v, want zero (not active.json mtime)", h[0].Timestamp)
	}
	if got := FormatRollbackTimestamp(h[0].Timestamp); got != "initial (uncommitted)" {
		t.Fatalf("FormatRollbackTimestamp = %q, want initial (uncommitted)", got)
	}
	if !h[1].Timestamp.Equal(t1) {
		t.Fatalf("slot 2 (timed-out first-cc) timestamp = %v, want %v", h[1].Timestamp, t1)
	}
}

func TestRollbackSyncApplyEmptyOverAbsentActiveStampsTimestamp_19487(t *testing.T) {
	_, cfgPath, _ := seedAbsentActiveStore19261(t)
	st := newTestStoreAt(t, cfgPath)
	if err := st.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
		t.Fatalf("Load = %v, want ErrConfigAbsentWithHistory", err)
	}
	tSync := time.Date(2026, 6, 13, 9, 0, 0, 0, time.UTC)
	tNext := time.Date(2026, 6, 13, 10, 0, 0, 0, time.UTC)
	now := tSync
	st.SetCommitClockForTesting(func() time.Time { return now })

	// Sync a committed-empty config over the #10297 absent-active store:
	// syncShiftedHistory is false and everCommitted is true, so s.activeAbsent
	// must trigger stamping s.activeTimestamp = tSync.
	if _, err := st.SyncApply("", nil); err != nil {
		t.Fatalf("SyncApply empty over absent-active: %v", err)
	}
	now = tNext
	if _, err := st.SyncApply("system {\n    host-name after-empty;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply after-empty: %v", err)
	}
	h := st.ListHistory()
	if !h[0].Timestamp.Equal(tSync) {
		t.Fatalf("slot 1 (synced committed-empty) timestamp = %v, want %v", h[0].Timestamp, tSync)
	}
}

func TestRollbackSkewSlotAdmissionPost19487Fallback_19487(t *testing.T) {
	tActive := time.Date(2026, 6, 14, 11, 0, 0, 0, time.UTC)
	tSlot1 := time.Date(2026, 6, 14, 10, 0, 0, 0, time.UTC)
	tSlot2 := time.Date(2026, 6, 14, 9, 0, 0, 0, time.UTC)

	snap := rollbackMetadataSnapshot{
		ActiveHash:      "hash-active-old",
		ActiveTimestamp: tActive,
		ActiveComment:   "active-cmt",
		Entries: []rollbackSlotMetadataEntry{
			{
				Hash:      "hash-slot1-old",
				Timestamp: tSlot1,
				Comment:   "slot1-cmt",
			},
			{
				Hash:      "hash-slot2-old",
				Timestamp: tSlot2,
				Comment:   "slot2-cmt",
			},
		},
	}

	valid1, ts1, c1 := rollbackSkewSlotAdmission(snap, true, 1, "hash-active-old", rollbackSlotIdentity{}, false)
	if !valid1 || !ts1.Equal(tActive) || c1 != "active-cmt" {
		t.Fatalf("post-#19487 slot 1 fallback = (%v, %v, %q), want (true, %v, active-cmt)", valid1, ts1, c1, tActive)
	}
	valid2, ts2, c2 := rollbackSkewSlotAdmission(snap, true, 2, "hash-slot1-old", rollbackSlotIdentity{}, false)
	if !valid2 || !ts2.Equal(tSlot1) || c2 != "slot1-cmt" {
		t.Fatalf("post-#19487 slot 2 fallback = (%v, %v, %q), want (true, %v, slot1-cmt)", valid2, ts2, c2, tSlot1)
	}
}
