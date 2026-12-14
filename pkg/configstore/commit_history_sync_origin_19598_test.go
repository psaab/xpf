package configstore

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCommitHistoryRetainedSyncGenerationUnmatched_19598(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xpf.conf")

	s, err := New(cfgPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	t1 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(1 * time.Minute)
	tSync := t1.Add(2 * time.Minute)
	t3 := t1.Add(3 * time.Minute)
	now := t1
	s.SetCommitClockForTesting(func() time.Time { return now })

	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}

	commitHost := func(host, comment, principal string, ts time.Time) {
		t.Helper()
		now = ts
		if err := s.Set([]string{"system", "host-name", host}); err != nil {
			t.Fatalf("Set(%s): %v", host, err)
		}
		if _, err := s.CommitWithDescriptionAs(principal, comment); err != nil {
			t.Fatalf("Commit(%s): %v", host, err)
		}
	}

	// Commit A ("first"), Commit B ("second"), HA Sync back to A, then Commit C ("third").
	commitHost("one", "first", "alice", t1)
	commitHost("two", "second", "bob", t2)

	now = tSync
	if _, err := s.SyncApply("system {\n    host-name one;\n}\n", nil); err != nil {
		t.Fatalf("SyncApply(A): %v", err)
	}

	commitHost("three", "third", "carol", t3)

	assertState := func(phase string, st *Store) {
		t.Helper()
		hist := st.ListHistory()
		if len(hist) < 3 {
			t.Fatalf("%s: ListHistory len = %d, want >= 3", phase, len(hist))
		}
		// Slot 1: synced A (sync timestamp, empty comment, SyncProduced=true)
		if !hist[0].SyncProduced {
			t.Errorf("%s: slot 1 SyncProduced = false, want true", phase)
		}
		if !hist[0].Timestamp.Equal(tSync) || hist[0].Comment != "" {
			t.Errorf("%s: slot 1 meta = (%v, %q), want (%v, %q)", phase, hist[0].Timestamp, hist[0].Comment, tSync, "")
		}
		if !strings.Contains(hist[0].Config.Format(), "host-name one") {
			t.Errorf("%s: slot 1 config = %q, want host-name one", phase, hist[0].Config.Format())
		}
		// Slot 2: local B
		if hist[1].SyncProduced {
			t.Errorf("%s: slot 2 SyncProduced = true, want false", phase)
		}
		if !hist[1].Timestamp.Equal(t2) || hist[1].Comment != "second" {
			t.Errorf("%s: slot 2 meta = (%v, %q), want (%v, %q)", phase, hist[1].Timestamp, hist[1].Comment, t2, "second")
		}
		// Slot 3: local A
		if hist[2].SyncProduced {
			t.Errorf("%s: slot 3 SyncProduced = true, want false", phase)
		}
		if !hist[2].Timestamp.Equal(t1) || hist[2].Comment != "first" {
			t.Errorf("%s: slot 3 meta = (%v, %q), want (%v, %q)", phase, hist[2].Timestamp, hist[2].Comment, t1, "first")
		}

		for _, limit := range []int{50, 0} {
			rows, err := st.ListCommitHistoryRows(limit)
			if err != nil {
				t.Fatalf("%s (limit=%d): ListCommitHistoryRows: %v", phase, limit, err)
			}
			slotByDetail := make(map[string]int)
			for _, r := range rows {
				if r.Entry.Action == "commit" {
					slotByDetail[r.Entry.Detail] = r.RollbackSlot
				}
			}
			if got := slotByDetail["third"]; got != 0 {
				t.Errorf("%s (limit=%d): third row slot = %d, want 0", phase, limit, got)
			}
			if got := slotByDetail["second"]; got != 2 {
				t.Errorf("%s (limit=%d): second row slot = %d, want 2", phase, limit, got)
			}
			if got := slotByDetail["first"]; got != 3 {
				t.Errorf("%s (limit=%d): first row slot = %d, want 3 (must not bind to synced slot 1)", phase, limit, got)
			}
			// No row may claim slot 1 (the retained sync-produced A generation).
			for _, r := range rows {
				if r.RollbackSlot == 1 {
					t.Errorf("%s (limit=%d): row %q/%q wrongly claimed synced slot 1", phase, limit, r.Entry.Action, r.Entry.Detail)
				}
			}
		}
	}

	assertState("live", s)

	// Reload from disk and verify exact provenance agreement survives restart.
	s2, err := New(cfgPath)
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	if err := s2.Load(); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	assertState("reloaded", s2)
}

func TestCommitHistoryEquivalentSyncDoesNotMarkSyncProduced_19598(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xpf.conf")

	s, err := New(cfgPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := s.Set([]string{"system", "host-name", "one"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescriptionAs("alice", "first"); err != nil {
		t.Fatal(err)
	}
	// Equivalent repeat sync over locally committed A must not reclassify A as sync-produced.
	if _, err := s.SyncApply("system {\n    host-name one;\n}\n", nil); err != nil {
		t.Fatalf("equivalent SyncApply: %v", err)
	}
	if err := s.Set([]string{"system", "host-name", "two"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescriptionAs("bob", "second"); err != nil {
		t.Fatal(err)
	}

	check := func(phase string, st *Store) {
		t.Helper()
		hist := st.ListHistory()
		if len(hist) < 1 || hist[0].SyncProduced {
			t.Fatalf("%s: slot 1 should remain locally committed, got SyncProduced=%v", phase, len(hist) > 0 && hist[0].SyncProduced)
		}
		rows, err := st.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatal(err)
		}
		if got := slotOf16721(rows, "first"); got != 1 {
			t.Errorf("%s: first row slot = %d, want 1", phase, got)
		}
		if got := slotOf16721(rows, "second"); got != 0 {
			t.Errorf("%s: second row slot = %d, want 0", phase, got)
		}
	}

	check("live", s)

	s2, err := New(cfgPath)
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	if err := s2.Load(); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	check("reloaded", s2)
}

func TestCommitHistoryConfirmTimeoutPreservesSyncOrigin_19598(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xpf.conf")

	s, err := New(cfgPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.Set([]string{"system", "host-name", "one"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescriptionAs("alice", "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set([]string{"system", "host-name", "two"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitWithDescriptionAs("bob", "second"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncApply("system {\n    host-name one;\n}\n", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Set([]string{"system", "host-name", "three"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	gen := s.confirmGen
	s.mu.RUnlock()
	if _, ok := s.PromoteRollback(gen); !ok {
		t.Fatalf("PromoteRollback: ok=%v, want true", ok)
	}

	// After timeout auto-rollback:
	// slot 0 = synced A (SyncProduced=true -> unlabeled)
	// slot 1 = timed-out commit_confirmed C
	// slot 2 = synced A pushed during commit_confirmed (SyncProduced=true -> unlabeled)
	// slot 3 = local B ("second")
	// slot 4 = local A ("first")
	check := func(phase string, st *Store) {
		t.Helper()
		rows, err := st.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatal(err)
		}
		if got := slotOf16721(rows, "first"); got != 4 {
			t.Errorf("%s: first row slot = %d, want 4", phase, got)
		}
		if got := slotOf16721(rows, "second"); got != 3 {
			t.Errorf("%s: second row slot = %d, want 3", phase, got)
		}
		for _, r := range rows {
			if r.RollbackSlot == 0 || r.RollbackSlot == 2 {
				t.Errorf("%s: row %q/%q wrongly claimed synced slot %d", phase, r.Entry.Action, r.Entry.Detail, r.RollbackSlot)
			}
		}
	}

	check("live", s)

	s2, err := New(cfgPath)
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	if err := s2.Load(); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	check("reloaded", s2)
}
