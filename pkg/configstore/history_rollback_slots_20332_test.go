package configstore

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHasHistoryArtifactsReadOnlyDetectsRollbackSlots20332 verifies that
// HasHistoryArtifactsReadOnly detects surviving canonical numbered text
// rollback slots (`xpf.conf.1`..`xpf.conf.50`) alongside `.configdb` even when
// active.json (or `.configdb` itself) is absent, without creating or mutating
// any files (#20332).
func TestHasHistoryArtifactsReadOnlyDetectsRollbackSlots20332(t *testing.T) {
	t.Run("empty configdb with surviving xpf.conf.1", func(t *testing.T) {
		root := t.TempDir()
		dbDir := filepath.Join(root, ".configdb")
		if err := os.MkdirAll(dbDir, 0o700); err != nil {
			t.Fatalf("mkdir .configdb: %v", err)
		}
		if has, err := HasHistoryArtifactsReadOnly(dbDir); err != nil || has {
			t.Fatalf("clean store = (%v, %v), want (false, nil)", has, err)
		}
		if err := os.WriteFile(filepath.Join(root, "xpf.conf.1"), []byte("system { host-name ha0; }\n"), 0o600); err != nil {
			t.Fatalf("write xpf.conf.1: %v", err)
		}
		if has, err := HasHistoryArtifactsReadOnly(dbDir); err != nil || !has {
			t.Fatalf("with xpf.conf.1 = (%v, %v), want (true, nil)", has, err)
		}
	})

	t.Run("missing configdb dir with surviving xpf.conf.50 stays read-only", func(t *testing.T) {
		root := t.TempDir()
		dbDir := filepath.Join(root, ".configdb")
		if err := os.WriteFile(filepath.Join(root, "xpf.conf.50"), []byte("system { host-name ha0; }\n"), 0o600); err != nil {
			t.Fatalf("write xpf.conf.50: %v", err)
		}
		if has, err := HasHistoryArtifactsReadOnly(dbDir); err != nil || !has {
			t.Fatalf("missing .configdb with xpf.conf.50 = (%v, %v), want (true, nil)", has, err)
		}
		if _, err := os.Lstat(dbDir); !os.IsNotExist(err) {
			t.Fatalf("HasHistoryArtifactsReadOnly mutated disk and created %s", dbDir)
		}
	})

	t.Run("slot above defaultRollbackHistoryMax is ignored", func(t *testing.T) {
		root := t.TempDir()
		dbDir := filepath.Join(root, ".configdb")
		if err := os.WriteFile(filepath.Join(root, "xpf.conf.51"), []byte("stray\n"), 0o600); err != nil {
			t.Fatalf("write xpf.conf.51: %v", err)
		}
		if has, err := HasHistoryArtifactsReadOnly(dbDir); err != nil || has {
			t.Fatalf("with xpf.conf.51 only = (%v, %v), want (false, nil)", has, err)
		}
	})
}
