package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestAbsentActiveRollbackPostRemoveSyncSavesLadder20335 verifies that when an
// absent-active commit-confirmed rollback unlinks active.json and then fails
// parent-directory fsync (*fsatomic.PostRemoveSyncError), both runtime timeout
// rollback (PromoteRollback) and boot-recovery rollback (Store.Load) persist
// the shifted rollback ladder immediately rather than setting
// rollbackPersistDelayed=true, so a process restart before persist retry heals
// retains the timed-out configuration at rollback 1 (#20335). Genuine
// pre-unlink removal failures continue to defer saving the shifted ladder.
func TestAbsentActiveRollbackPostRemoveSyncSavesLadder20335(t *testing.T) {
	t.Run("runtime PromoteRollback post-unlink sync failure keeps rollback 1 across restart", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armDistinctFromAbsentActive19480(t, cfgPath, "absent-postunlink-20335")
		st.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)

		restore := fsatomic.SetAfterRemoveSyncDirForTesting(func(dir string) error {
			return errors.New("injected after-remove SyncDir failure")
		})
		defer restore()

		prevCfg, ok := st.PromoteRollback(st.ConfirmGenForTesting())
		if !ok || prevCfg != nil {
			t.Fatalf("PromoteRollback = (%v, %v), want (nil, true)", prevCfg, ok)
		}
		if !st.ConfigPersistDegraded() {
			t.Fatal("expected ConfigPersistDegraded=true after post-unlink SyncDir failure")
		}
		if st.rollbackPersistDelayed {
			t.Fatal("rollbackPersistDelayed must be false after post-unlink SyncDir failure (active.json is already unlinked)")
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("expected active.json to be unlinked, stat err = %v", err)
		}

		// Simulate immediate process restart BEFORE the background persist retry runs.
		restore()
		restarted := newTestStoreAt(t, cfgPath)
		if err := restarted.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("restarted Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
		if got := rollbackHost19480(t, restarted, 1); got != "absent-postunlink-20335" {
			t.Fatalf("restarted rollback 1 = %q, want absent-postunlink-20335", got)
		}
		if got := rollbackHost19480(t, restarted, 3); got != "history-a-19261" {
			t.Fatalf("restarted rollback 3 = %q, want surviving history-a-19261", got)
		}
	})

	t.Run("boot recovery expired-confirm post-unlink sync failure keeps rollback 1 across restart", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armDistinctFromAbsentActive19480(t, cfgPath, "absent-boot-postunlink-20335")
		// Expire confirm.json on disk so a fresh Store.Load drives boot recovery.
		rec, err := st.db.ReadConfirm()
		if err != nil || rec == nil {
			t.Fatalf("ReadConfirm = (%v, %v), want pending confirm record", rec, err)
		}
		rec.Deadline = time.Now().Add(-time.Minute)
		if err := st.db.WriteConfirm(rec); err != nil {
			t.Fatalf("WriteConfirm expired: %v", err)
		}
		st.Close()

		restore := fsatomic.SetAfterRemoveSyncDirForTesting(func(dir string) error {
			return errors.New("injected boot after-remove SyncDir failure")
		})
		defer restore()

		boot1 := newTestStoreAt(t, cfgPath)
		boot1.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)
		if err := boot1.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("boot1 Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
		if boot1.rollbackPersistDelayed {
			t.Fatal("boot recovery rollbackPersistDelayed must be false after post-unlink SyncDir failure")
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("expected active.json unlinked on boot recovery, stat err = %v", err)
		}
		boot1.Close()

		// Second restart before retry heals must still have rollback 1 intact.
		restore()
		boot2 := newTestStoreAt(t, cfgPath)
		if err := boot2.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("boot2 Load() = %v, want ErrConfigAbsentWithHistory", err)
		}
		if got := rollbackHost19480(t, boot2, 1); got != "absent-boot-postunlink-20335" {
			t.Fatalf("boot2 rollback 1 = %q, want absent-boot-postunlink-20335", got)
		}
		if got := rollbackHost19480(t, boot2, 3); got != "history-a-19261" {
			t.Fatalf("boot2 rollback 3 = %q, want surviving history-a-19261", got)
		}
	})

	t.Run("genuine pre-unlink remove failure still defers shifted ladder", func(t *testing.T) {
		_, cfgPath, activePath := seedAbsentActiveStore19261(t)
		st := armDistinctFromAbsentActive19480(t, cfgPath, "absent-preunlink-20335")
		st.SetPersistRetryBackoffForTesting(time.Hour, time.Hour)

		restore := fsatomic.SetRemoveFileForTesting(func(path string) error {
			if filepath.Base(path) == "active.json" {
				return errors.New("injected pre-unlink remove failure")
			}
			return os.Remove(path)
		})
		defer restore()

		prevCfg, ok := st.PromoteRollback(st.ConfirmGenForTesting())
		if !ok || prevCfg != nil {
			t.Fatalf("PromoteRollback = (%v, %v), want (nil, true)", prevCfg, ok)
		}
		if !st.rollbackPersistDelayed {
			t.Fatal("rollbackPersistDelayed must remain true on genuine pre-unlink failure")
		}
		if _, err := os.Stat(activePath); err != nil {
			t.Fatalf("expected active.json to remain present on pre-unlink failure, stat err = %v", err)
		}

		// Retry transitions from pre-unlink failure to post-unlink SyncDir
		// failure: active.json is now unlinked, so retryActiveConfigPersistLocked
		// must save the shifted rollback ladder immediately (#20335).
		restore()
		restorePostSync := fsatomic.SetAfterRemoveSyncDirForTesting(func(dir string) error {
			return errors.New("injected retry after-remove SyncDir failure")
		})
		defer restorePostSync()

		st.mu.Lock()
		st.retryActiveConfigPersistLocked(time.Millisecond)
		st.mu.Unlock()

		if st.rollbackPersistDelayed {
			t.Fatal("rollbackPersistDelayed must be cleared after retry hits post-unlink SyncDir failure")
		}
		if _, err := os.Stat(activePath); !os.IsNotExist(err) {
			t.Fatalf("expected active.json to be unlinked after retry, stat err = %v", err)
		}
		restorePostSync()

		restarted := newTestStoreAt(t, cfgPath)
		if err := restarted.Load(); !errors.Is(err, ErrConfigAbsentWithHistory) {
			t.Fatalf("restarted Load() after retry post-unlink sync failure = %v, want ErrConfigAbsentWithHistory", err)
		}
		if got := rollbackHost19480(t, restarted, 1); got != "absent-preunlink-20335" {
			t.Fatalf("restarted rollback 1 = %q, want absent-preunlink-20335", got)
		}
	})
}
