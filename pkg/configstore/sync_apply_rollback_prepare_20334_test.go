package configstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestSyncApplyGatedCrashAfterActiveRenameKeepsRollbackLadder20334 verifies
// that SyncApplyGated publishes the #16064 next-active dual binding before
// writeActive rewrites active.json so a crash between active rename and
// saveRollbackFiles preserves byte-valid rollback history on restart for both
// distinct peer syncs and equivalent/identical resyncs without inventing a
// duplicate history entry (#20334).
func TestSyncApplyGatedCrashAfterActiveRenameKeepsRollbackLadder20334(t *testing.T) {
	seedStandby := func(t *testing.T, path string) *Store {
		t.Helper()
		s := newTestStoreAt(t, path)
		for _, host := range []string{"host-a", "host-b", "host-c"} {
			if err := s.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			if err := s.SetFromInput("system host-name " + host); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CommitWithDescription("commit " + host); err != nil {
				t.Fatalf("commit %s: %v", host, err)
			}
			s.ExitConfigure()
		}
		return s
	}

	t.Run("distinct sync crash right after writeActive preserves pre-shift slots", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := seedStandby(t, path)

		oldRBWrite := rbWriteFileDurable
		t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })

		killed := errors.New("simulated standby crash after sync writeActive")
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
				if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
					panic(killed)
				}
				return oldRBWrite(p, data, perm, opts...)
			}
			_, _ = s.SyncApplyGated(context.Background(), "system {\n    host-name host-d;\n}\n", nil, nil)
		}()
		rbWriteFileDurable = oldRBWrite
		if recovered == nil {
			t.Fatal("SyncApplyGated did not reach injected crash point in saveRollbackFiles")
		}

		restarted := newTestStoreAt(t, path)
		if err := restarted.Load(); err != nil {
			t.Fatalf("restarted Load: %v", err)
		}
		if !strings.Contains(restarted.ShowActive(), "host-d") {
			t.Fatalf("restarted active = %q, want synced host-d", restarted.ShowActive())
		}
		entries := restarted.history.List()
		if len(entries) < 2 {
			t.Fatalf("crash restart loaded %d history slots, want >= 2 preserved slots", len(entries))
		}
		if entries[0].Config == nil || !strings.Contains(entries[0].Config.Format(), "host-b") {
			t.Fatalf("slot 1 = %#v, want non-tombstoned host-b", entries[0])
		}
		if entries[1].Config == nil || !strings.Contains(entries[1].Config.Format(), "host-a") {
			t.Fatalf("slot 2 = %#v, want non-tombstoned host-a", entries[1])
		}
	})

	t.Run("distinct sync crash mid-saveRollbackFiles preserves shifted slot 1 and pre-shift slot 2", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := seedStandby(t, path)

		oldRBWrite := rbWriteFileDurable
		t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })

		killed := errors.New("simulated standby crash mid saveRollbackFiles")
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
				if filepath.Base(p) == "xpf.conf.2" {
					panic(killed)
				}
				return oldRBWrite(p, data, perm, opts...)
			}
			_, _ = s.SyncApplyGated(context.Background(), "system {\n    host-name host-d;\n}\n", nil, nil)
		}()
		rbWriteFileDurable = oldRBWrite
		if recovered == nil {
			t.Fatal("SyncApplyGated did not reach slot-2 crash point")
		}

		restarted := newTestStoreAt(t, path)
		if err := restarted.Load(); err != nil {
			t.Fatalf("restarted Load: %v", err)
		}
		entries := restarted.history.List()
		if len(entries) < 2 {
			t.Fatalf("crash restart loaded %d history slots, want >= 2", len(entries))
		}
		if entries[0].Config == nil || !strings.Contains(entries[0].Config.Format(), "host-c") {
			t.Fatalf("slot 1 = %#v, want shifted host-c", entries[0])
		}
		if entries[1].Config == nil || !strings.Contains(entries[1].Config.Format(), "host-a") {
			t.Fatalf("slot 2 = %#v, want pre-shift host-a", entries[1])
		}
	})

	t.Run("identical resync crash after writeActive preserves slots without duplicate entry", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		s := seedStandby(t, path)
		beforeCount := len(s.history.List())
		activeCommentBefore := s.activeComment
		activeTSBefore := s.activeTimestamp

		oldRBWrite := rbWriteFileDurable
		t.Cleanup(func() { rbWriteFileDurable = oldRBWrite })

		killed := errors.New("simulated crash after identical-resync writeActive")
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			rbWriteFileDurable = func(p string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
				if strings.HasPrefix(filepath.Base(p), "xpf.conf.") {
					panic(killed)
				}
				return oldRBWrite(p, data, perm, opts...)
			}
			_, _ = s.SyncApplyGated(context.Background(), "system {\n    host-name host-c;\n}\n", nil, nil)
		}()
		rbWriteFileDurable = oldRBWrite
		if recovered == nil {
			t.Fatal("identical SyncApplyGated did not reach injected crash point")
		}

		restarted := newTestStoreAt(t, path)
		if err := restarted.Load(); err != nil {
			t.Fatalf("restarted Load: %v", err)
		}
		entries := restarted.history.List()
		if len(entries) != beforeCount {
			t.Fatalf("identical resync crash loaded %d slots, want %d (no duplicate host-c)", len(entries), beforeCount)
		}
		if entries[0].Config == nil || !strings.Contains(entries[0].Config.Format(), "host-b") {
			t.Fatalf("slot 1 = %#v, want host-b (not duplicated host-c)", entries[0])
		}
		if entries[1].Config == nil || !strings.Contains(entries[1].Config.Format(), "host-a") {
			t.Fatalf("slot 2 = %#v, want host-a", entries[1])
		}
		if restarted.activeComment != activeCommentBefore || !restarted.activeTimestamp.Equal(activeTSBefore) {
			t.Fatalf("identical resync crash lost active metadata: got (%q, %v), want (%q, %v)",
				restarted.activeComment, restarted.activeTimestamp, activeCommentBefore, activeTSBefore)
		}
	})
}
