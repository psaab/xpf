package configstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// #19486:
//  1. Repeated identical SyncApplyGated retries (e.g., when standby apply keeps
//     failing and ActiveApplied() remains false) must not flood the fsynced
//     audit journal with duplicate config_sync, persist_error, or
//     confirm_remove_error rows, while genuinely new configs and initial
//     !everCommitted / activeAbsent syncs still log one config_sync row and
//     equivalent legacy cleartext retries preserve s.active's bcrypt hash.
//  2. ListCommitHistoryRows(limit) must scan/filter commit-family entries until
//     limit matching rows are collected (preserving oldest-first order,
//     syncBoundary, and confirm-window break semantics) so >limit non-commit
//     entries (persist_error, system_action, legacy config_sync floods, etc.)
//     never blank `show system commit history`.

func countJournalAction19486(t *testing.T, s *Store, action string) int {
	t.Helper()
	entries, err := s.journal.Tail(0)
	if err != nil {
		t.Fatalf("journal.Tail(0): %v", err)
	}
	n := 0
	for _, e := range entries {
		if e != nil && e.Action == action {
			n++
		}
	}
	return n
}

// assertBoundedMatchesFull19486 verifies that ListCommitHistoryRows(k) matches
// the suffix of ListCommitHistoryRows(0) entry-for-entry and slot-for-slot.
func assertBoundedMatchesFull19486(t *testing.T, s *Store, limits ...int) {
	t.Helper()
	full, err := s.ListCommitHistoryRows(0)
	if err != nil {
		t.Fatalf("ListCommitHistoryRows(0): %v", err)
	}
	for _, k := range limits {
		got, err := s.ListCommitHistoryRows(k)
		if err != nil {
			t.Fatalf("ListCommitHistoryRows(%d): %v", k, err)
		}
		want := full
		if k > 0 && len(want) > k {
			want = want[len(want)-k:]
		}
		if len(got) != len(want) {
			t.Fatalf("limit=%d: len=%d, want %d (full=%d)", k, len(got), len(want), len(full))
		}
		for i := range want {
			if got[i].RollbackSlot != want[i].RollbackSlot ||
				got[i].Entry.Action != want[i].Entry.Action ||
				got[i].Entry.Detail != want[i].Entry.Detail ||
				got[i].Entry.ConfigHash != want[i].Entry.ConfigHash {
				t.Errorf("limit=%d row[%d] = (%s %q hash=%s slot=%d), want (%s %q hash=%s slot=%d)",
					k, i,
					got[i].Entry.Action, got[i].Entry.Detail, got[i].Entry.ConfigHash, got[i].RollbackSlot,
					want[i].Entry.Action, want[i].Entry.Detail, want[i].Entry.ConfigHash, want[i].RollbackSlot)
			}
		}
	}
}

func TestSyncApplyGatedDedupsIdenticalRetriesJournal19486(t *testing.T) {
	t.Run("60 identical retries log one config_sync while distinct hashes log again", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost16721(t, s, "local-seed", "local-seed-commit")
		s.ExitConfigure()

		peerA := "system {\n    host-name peer-a-19486;\n}\n"
		const retries = 60
		for i := range retries {
			if _, err := s.SyncApplyGated(context.Background(), peerA, nil, nil); err != nil {
				t.Fatalf("SyncApplyGated retry %d: %v", i+1, err)
			}
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 1 {
			t.Fatalf("config_sync entries after %d identical SyncApplyGated retries = %d, want 1", retries, got)
		}

		// Legacy cleartext credential retries must append exactly one
		// config_sync row AND preserve s.active's bcrypt hash across retries
		// so the active tree hash remains aligned with the logged journal hash.
		const cleartextRetries = 4
		peerCleartext := `system {
    host-name peer-secret-19486;
    services {
        web-management {
            api-auth {
                expires 2099-01-01;
                user admin { password correct-horse-battery; }
            }
        }
    }
}`
		var firstCleartextHash string
		for i := range cleartextRetries {
			if _, err := s.SyncApplyGated(context.Background(), peerCleartext, nil, nil); err != nil {
				t.Fatalf("SyncApplyGated cleartext retry %d: %v", i+1, err)
			}
			curHash := journalConfigHash(s.ActiveTree())
			if i == 0 {
				firstCleartextHash = curHash
			} else if curHash != firstCleartextHash {
				t.Fatalf("cleartext retry %d re-salted active hash: got %s, want %s", i+1, curHash, firstCleartextHash)
			}
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 2 {
			t.Fatalf("config_sync entries after %d identical cleartext retries = %d, want 2", cleartextRetries, got)
		}
		entries, err := s.journal.Tail(0)
		if err != nil {
			t.Fatalf("journal.Tail(0): %v", err)
		}
		if last := entries[len(entries)-1]; last.Action != "config_sync" || last.ConfigHash != firstCleartextHash {
			t.Fatalf("last journal entry = (%s hash=%s), want (config_sync hash=%s)",
				last.Action, last.ConfigHash, firstCleartextHash)
		}

		// A genuinely new hash logs another config_sync row.
		peerB := "system {\n    host-name peer-b-19486;\n}\n"
		if _, err := s.SyncApplyGated(context.Background(), peerB, nil, nil); err != nil {
			t.Fatalf("SyncApplyGated peerB: %v", err)
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 3 {
			t.Fatalf("config_sync entries after distinct peerB = %d, want 3", got)
		}

		// Local commit remains visible with its true rollback slot (3: peer-secret=1, peer-a=2, local-seed=3).
		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatalf("ListCommitHistoryRows(50): %v", err)
		}
		if len(rows) != 1 || rows[0].Entry.Detail != "local-seed-commit" || rows[0].RollbackSlot != 3 {
			t.Fatalf("rows = %+v, want [local-seed-commit slot=3]", rows)
		}
	})

	t.Run("fresh never-committed store logs initial empty sync once then dedups retries", func(t *testing.T) {
		s := newTestStore(t)
		for i := range 10 {
			if _, err := s.SyncApplyGated(context.Background(), "", nil, nil); err != nil {
				t.Fatalf("SyncApplyGated empty %d: %v", i+1, err)
			}
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 1 {
			t.Fatalf("config_sync entries for 10 empty syncs on fresh store = %d, want 1", got)
		}
	})

	t.Run("absent-active store logs materializing empty sync once then dedups retries", func(t *testing.T) {
		_, cfgPath, _ := seedAbsentActiveStore19261(t)
		s := newTestStoreAt(t, cfgPath)
		if err := s.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("Load = %v, want ErrConfigAbsentWithHistory", err)
		}
		before := countJournalAction19486(t, s, "config_sync")
		for i := range 10 {
			if _, err := s.SyncApplyGated(context.Background(), "", nil, nil); err != nil {
				t.Fatalf("SyncApplyGated empty over absent-active %d: %v", i+1, err)
			}
		}
		if got := countJournalAction19486(t, s, "config_sync") - before; got != 1 {
			t.Fatalf("new config_sync entries for 10 empty syncs over absent-active = %d, want 1", got)
		}
	})

	t.Run("gate refusal logs no config_sync row", func(t *testing.T) {
		s := newTestStore(t)
		gateErr := errors.New("refused by gate")
		_, err := s.SyncApplyGated(context.Background(), "system {\n    host-name gated;\n}\n", nil,
			func(context.Context, *config.Config) error { return gateErr })
		if !errors.Is(err, gateErr) {
			t.Fatalf("SyncApplyGated err = %v, want %v", err, gateErr)
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 0 {
			t.Fatalf("config_sync entries after gated refusal = %d, want 0", got)
		}
	})

	t.Run("60 retries with failing writeActive edge-trigger persist_error and config_sync", func(t *testing.T) {
		s := newTestStore(t)
		s.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
		s.SetWriteActiveForTesting(failingWriteActive)

		peerA := "system {\n    host-name disk-fail-19486;\n}\n"
		for i := range 60 {
			if _, err := s.SyncApplyGated(context.Background(), peerA, nil, nil); err != nil {
				t.Fatalf("SyncApplyGated retry %d: %v", i+1, err)
			}
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 1 {
			t.Fatalf("config_sync count during 60 writeActive failures = %d, want 1", got)
		}
		if got := countJournalAction19486(t, s, "persist_error"); got != 1 {
			t.Fatalf("persist_error count during 60 continuous writeActive failures = %d, want 1", got)
		}

		// Once healed by a successful write, a subsequent distinct failure
		// episode must log a fresh persist_error.
		s.SetWriteActiveForTesting(nil)
		if _, err := s.SyncApplyGated(context.Background(), peerA, nil, nil); err != nil {
			t.Fatalf("SyncApplyGated heal: %v", err)
		}
		if s.ConfigPersistDegraded() {
			t.Fatal("premise: successful writeActive must clear persistDegraded")
		}
		s.SetWriteActiveForTesting(failingWriteActive)
		if _, err := s.SyncApplyGated(context.Background(), "system {\n    host-name disk-fail-2-19486;\n}\n", nil, nil); err != nil {
			t.Fatalf("SyncApplyGated second failure episode: %v", err)
		}
		if got := countJournalAction19486(t, s, "persist_error"); got != 2 {
			t.Fatalf("persist_error count after heal + second failure episode = %d, want 2", got)
		}
	})

	t.Run("60 retries over #8566 unreadable confirm.json with failing remove edge-trigger confirm_remove_error", func(t *testing.T) {
		s, _ := bootWithLostWindow9887(t)
		s.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
		var failUnlink atomic.Bool
		failUnlink.Store(true)
		restoreRollbackSeams(t)
		t.Cleanup(fsatomic.SetRemoveFileForTesting(func(p string) error {
			if failUnlink.Load() && filepath.Base(p) == "confirm.json" {
				return errInjectedConfirmUnlink
			}
			return os.Remove(p)
		}))

		peerA := "system {\n    host-name lost-confirm-19486;\n}\n"
		for i := range 60 {
			if _, err := s.SyncApplyGated(context.Background(), peerA, nil, nil); err != nil {
				t.Fatalf("SyncApplyGated lost-window retry %d: %v", i+1, err)
			}
		}
		if !s.ConfirmRemovalDegraded() {
			t.Fatal("premise: ConfirmRemovalDegraded must be true while unlink fails")
		}
		if got := countJournalAction19486(t, s, "config_sync"); got != 1 {
			t.Fatalf("config_sync count during 60 lost-window retries = %d, want 1", got)
		}
		if got := countJournalAction19486(t, s, "confirm_remove_error"); got != 1 {
			t.Fatalf("confirm_remove_error count during 60 continuous unlink failures = %d, want 1", got)
		}
		failUnlink.Store(false)
	})
}

// TestListCommitHistoryRowsSurvivesNonCommitFlood19486 is RED on revert of the
// post-filter reverse scan: pre-filter Tail(50) returned 0 rows once >50
// non-commit journal entries followed the commits.
func TestListCommitHistoryRowsSurvivesNonCommitFlood19486(t *testing.T) {
	t.Run("more than 50 trailing non-commit entries do not starve ListCommitHistoryRows(50)", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost16721(t, s, "c1", "commit-1")
		commitHost16721(t, s, "c2", "commit-2")
		commitHost16721(t, s, "c3", "commit-3")

		// Append 65 trailing non-commit entries (mix of persist_error,
		// system_action, rollback_persist_error).
		for i := range 65 {
			switch i % 3 {
			case 0:
				s.journalLog(&JournalEntry{
					Action:    "persist_error",
					Detail:    fmt.Sprintf("disk write err %d", i),
					Principal: "system:configstore",
				})
			case 1:
				s.LogSystemActionAs(fmt.Sprintf("diag-action-%d", i), "ops")
			case 2:
				s.journalLog(&JournalEntry{
					Action:    "rollback_persist_error",
					Detail:    fmt.Sprintf("rb err %d", i),
					Principal: "system:configstore",
				})
			}
		}

		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatalf("ListCommitHistoryRows(50): %v", err)
		}
		if len(rows) != 3 {
			t.Fatalf("ListCommitHistoryRows(50) len = %d, want 3 (trailing non-commit flood must not blank commit history)", len(rows))
		}
		wantDetails := []string{"commit-1", "commit-2", "commit-3"}
		wantSlots := []int{2, 1, 0}
		for i := range wantDetails {
			if rows[i].Entry.Detail != wantDetails[i] || rows[i].RollbackSlot != wantSlots[i] {
				t.Errorf("row[%d] = (%q, slot=%d), want (%q, slot=%d)",
					i, rows[i].Entry.Detail, rows[i].RollbackSlot, wantDetails[i], wantSlots[i])
			}
		}
		assertBoundedMatchesFull19486(t, s, 1, 2, 3, 50, 1000000)

		// ListCommitHistory(50) agrees.
		entries, err := s.ListCommitHistory(50)
		if err != nil {
			t.Fatalf("ListCommitHistory(50): %v", err)
		}
		if len(entries) != 3 || entries[0].Detail != "commit-1" || entries[2].Detail != "commit-3" {
			t.Fatalf("ListCommitHistory(50) = %+v, want [commit-1..commit-3]", entries)
		}
	})

	t.Run("legacy pre-fix 60 config_sync flood preserves syncBoundary and does not blank commits", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost16721(t, s, "one", "set-one")
		commitHost16721(t, s, "two", "set-two")
		// Sync restores host "one" (different from active "two"), then simulate
		// 60 legacy pre-fix duplicate config_sync rows in the journal.
		if _, err := s.SyncApply("system {\n    host-name one;\n}\n", nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}
		syncedHash := journalConfigHash(s.ActiveTree())
		for range 60 {
			s.journalLog(&JournalEntry{
				Action:     "config_sync",
				ConfigHash: syncedHash,
				Principal:  "system:cluster-sync",
			})
		}

		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatalf("ListCommitHistoryRows(50): %v", err)
		}
		if len(rows) != 2 {
			t.Fatalf("ListCommitHistoryRows(50) len = %d, want 2", len(rows))
		}
		// syncBoundary must still prevent pre-sync set-one from claiming slot 0.
		if got := slotOf16721(rows, "set-one"); got != 2 {
			t.Errorf("slot(set-one) = %d, want 2 (must not steal synced slot 0)", got)
		}
		if got := slotOf16721(rows, "set-two"); got != 1 {
			t.Errorf("slot(set-two) = %d, want 1", got)
		}
		assertLabels17748(t, s)
		assertBoundedMatchesFull19486(t, s, 1, 2, 50)
	})

	t.Run("round-trip sync commit(A)->SyncApply(B)->SyncApply(A) sets alwaysBarrier", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost16721(t, s, "alpha", "set-alpha")
		if _, err := s.SyncApply("system {\n    host-name beta;\n}\n", nil); err != nil {
			t.Fatalf("SyncApply(beta): %v", err)
		}
		if _, err := s.SyncApply("system {\n    host-name alpha;\n}\n", nil); err != nil {
			t.Fatalf("SyncApply(alpha): %v", err)
		}
		for i := range 60 {
			s.LogSystemActionAs(fmt.Sprintf("noise-%d", i), "ops")
		}

		// Even though the newest config_sync hash equals commit(alpha), the
		// intervening config_sync(beta) created a barrier, so set-alpha must
		// map to retained slot 2, NEVER live slot 0 (RED if alwaysBarrier on
		// configHash != uniformHash is dropped).
		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatalf("ListCommitHistoryRows(50): %v", err)
		}
		if len(rows) != 1 || rows[0].Entry.Detail != "set-alpha" {
			t.Fatalf("rows = %+v, want [set-alpha]", rows)
		}
		if rows[0].RollbackSlot != 2 {
			t.Errorf("slot(set-alpha) = %d, want 2 (round-trip sync must block slot 0)", rows[0].RollbackSlot)
		}
		assertLabels17748(t, s)
		assertBoundedMatchesFull19486(t, s, 1, 50)
	})

	t.Run("legacy empty-hash config_sync sets barrier alone and before same-hash sync", func(t *testing.T) {
		for _, followedByMatch := range []bool{false, true} {
			name := "empty-only"
			if followedByMatch {
				name = "empty-then-same-hash"
			}
			t.Run(name, func(t *testing.T) {
				s := newTestStore(t)
				if err := s.EnterConfigure(); err != nil {
					t.Fatal(err)
				}
				commitHost16721(t, s, "alpha", "set-alpha")
				alphaHash := journalConfigHash(s.ActiveTree())
				s.journalLog(&JournalEntry{
					Action:     "config_sync",
					ConfigHash: "",
					Principal:  "system:cluster-sync",
				})
				if followedByMatch {
					s.journalLog(&JournalEntry{
						Action:     "config_sync",
						ConfigHash: alphaHash,
						Principal:  "system:cluster-sync",
					})
				}
				for i := range 60 {
					s.LogSystemActionAs(fmt.Sprintf("noise-%d", i), "ops")
				}

				rows, err := s.ListCommitHistoryRows(50)
				if err != nil {
					t.Fatalf("ListCommitHistoryRows(50): %v", err)
				}
				if len(rows) != 1 || rows[0].Entry.Detail != "set-alpha" {
					t.Fatalf("rows = %+v, want [set-alpha]", rows)
				}
				if rows[0].RollbackSlot != -1 {
					t.Errorf("slot(set-alpha) = %d, want -1 (empty-hash config_sync must block slot 0)", rows[0].RollbackSlot)
				}
				assertBoundedMatchesFull19486(t, s, 1, 50)
			})
		}
	})

	t.Run("legacy equivalent config_sync matching active commit still allows slot 0", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		commitHost16721(t, s, "alpha", "set-alpha")
		alphaHash := journalConfigHash(s.ActiveTree())
		// Simulate legacy pre-fix equivalent config_sync rows followed by >50
		// noise entries. Because every config_sync in the gap matches alphaHash,
		// set-alpha must STILL claim slot 0 (RED if applyGap treats any
		// gap.present as an unconditional barrier).
		for range 5 {
			s.journalLog(&JournalEntry{
				Action:     "config_sync",
				ConfigHash: alphaHash,
				Principal:  "system:cluster-sync",
			})
		}
		for i := range 60 {
			s.LogSystemActionAs(fmt.Sprintf("noise-%d", i), "ops")
		}

		rows, err := s.ListCommitHistoryRows(50)
		if err != nil {
			t.Fatalf("ListCommitHistoryRows(50): %v", err)
		}
		if len(rows) != 1 || rows[0].Entry.Detail != "set-alpha" {
			t.Fatalf("rows = %+v, want [set-alpha]", rows)
		}
		if rows[0].RollbackSlot != 0 {
			t.Errorf("slot(set-alpha) = %d, want 0 (equivalent config_sync must not block slot 0)", rows[0].RollbackSlot)
		}
		assertLabels17748(t, s)
		assertBoundedMatchesFull19486(t, s, 1, 50)
	})

	t.Run("windowBreaks survive >50 interleaved non-commit entries for confirm_recovery_read_error and config_sync", func(t *testing.T) {
		for _, breakAction := range []string{"confirm_recovery_read_error", "config_sync"} {
			t.Run(breakAction, func(t *testing.T) {
				s := newTestStore(t)
				if err := s.EnterConfigure(); err != nil {
					t.Fatal(err)
				}
				commitHost16721(t, s, "base", "set-base")
				if err := s.SetFromInput("system host-name survived-cc"); err != nil {
					t.Fatal(err)
				}
				if _, err := s.CommitConfirmed(5); err != nil {
					t.Fatal(err)
				}
				s.CancelConfirmTimerForTesting()

				// Record the non-rendered window break followed by 60
				// non-commit noise rows, then a new commit_confirmed that times out.
				if breakAction == "confirm_recovery_read_error" {
					s.journalLog(&JournalEntry{
						Action:    "confirm_recovery_read_error",
						Detail:    "simulated unreadable confirm.json",
						Principal: "system:configstore",
					})
				} else {
					s.journalLog(&JournalEntry{
						Action:     "config_sync",
						ConfigHash: journalConfigHash(s.ActiveTree()),
						Principal:  "system:cluster-sync",
					})
				}
				for i := range 60 {
					s.LogSystemActionAs(fmt.Sprintf("noise-%d", i), "ops")
				}
				if err := s.SetFromInput("system host-name reverted-cc"); err != nil {
					t.Fatal(err)
				}
				if _, err := s.CommitConfirmed(5); err != nil {
					t.Fatal(err)
				}
				s.performAutoRollback(s.ConfirmGenForTesting())
				if got := s.ActiveConfig().System.HostName; got != "survived-cc" {
					t.Fatalf("active after rollback = %q, want survived-cc", got)
				}

				rows, err := s.ListCommitHistoryRows(50)
				if err != nil {
					t.Fatalf("ListCommitHistoryRows(50): %v", err)
				}
				// Expected rendered rows: set-base, commit_confirmed(survived-cc),
				// commit_confirmed(reverted-cc), auto_rollback.
				if len(rows) != 4 {
					t.Fatalf("rows len = %d, want 4", len(rows))
				}
				// survived-cc was separated from the later auto_rollback by
				// breakAction, so it MUST NOT be marked reverted and MUST
				// claim active slot 0.
				if rows[1].Entry.Action != "commit_confirmed" || rows[1].RollbackSlot != 0 {
					t.Errorf("survived commit_confirmed row = (%s, slot=%d), want (commit_confirmed, slot=0)",
						rows[1].Entry.Action, rows[1].RollbackSlot)
				}
				// reverted-cc timed out and was pushed to rollback slot 1.
				if rows[2].Entry.Action != "commit_confirmed" || rows[2].RollbackSlot != 1 {
					t.Errorf("reverted commit_confirmed row = (%s, slot=%d), want (commit_confirmed, slot=1)",
						rows[2].Entry.Action, rows[2].RollbackSlot)
				}
				if rows[3].Entry.Action != "auto_rollback" || rows[3].RollbackSlot != -1 {
					t.Errorf("auto_rollback row = (%s, slot=%d), want (auto_rollback, slot=-1)",
						rows[3].Entry.Action, rows[3].RollbackSlot)
				}
				if out := RenderCommitHistory(rows, false); !strings.Contains(out, "set-base") {
					t.Errorf("RenderCommitHistory missing set-base:\n%s", out)
				}
				assertBoundedMatchesFull19486(t, s, 2, 3, 4, 50)
			})
		}
	})
}
