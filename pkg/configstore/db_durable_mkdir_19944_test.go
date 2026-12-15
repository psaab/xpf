package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestNewDB_ColdRetryAfterFailedParentSyncSyncsAncestor_19944 pins #19944 end-to-end
// through configstore.NewDB:
//  1. Cold NewDB creates .configdb and fails specifically on the final parent
//     ancestor SyncDir, leaving .configdb visible on disk.
//  2. Simulating a fresh process restart (ResetPendingMkdirSyncForTesting),
//     retrying NewDB STILL syncs the parent ancestor before succeeding.
//  3. Once active.json is written, ordinary writes sync only the DB directory
//     (never the parent ancestor), and reopening an already-established DB via
//     NewDB pays zero mkdir fsyncs.
func TestNewDB_ColdRetryAfterFailedParentSyncSyncsAncestor_19944(t *testing.T) {
	root := t.TempDir()
	dbDir := filepath.Join(root, ".configdb")
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("EvalSymlinks(root): %v", err)
	}
	resolvedRoot = filepath.Clean(resolvedRoot)

	ancestorErr := errors.New("injected NewDB final ancestor fsync EIO")
	failRoot := true
	var mkdirSynced []string
	restoreMkdirSync := fsatomic.SetMkdirSyncDirForTesting(func(dir string) error {
		c := filepath.Clean(dir)
		if r, rerr := filepath.EvalSymlinks(c); rerr == nil {
			c = filepath.Clean(r)
		}
		mkdirSynced = append(mkdirSynced, c)
		if c == resolvedRoot && failRoot {
			failRoot = false
			return ancestorErr
		}
		return fsatomic.SyncDir(dir)
	})
	t.Cleanup(func() {
		restoreMkdirSync()
		fsatomic.ResetPendingMkdirSyncForTesting()
	})

	// Attempt 1: NewDB creates dbDir, syncs dbDir, and fails on parent root.
	if db, err := NewDB(dbDir); !errors.Is(err, ancestorErr) || db != nil {
		t.Fatalf("attempt 1 NewDB = (%v, %v), want (nil, %v)", db, err, ancestorErr)
	}
	if fi, serr := os.Stat(dbDir); serr != nil || !fi.IsDir() {
		t.Fatalf("dbDir should remain visible after failed parent sync: (%v, %v)", fi, serr)
	}

	// Simulate a fresh process restart: wipe all in-process pending sync debt.
	fsatomic.ResetPendingMkdirSyncForTesting()
	mkdirSynced = nil

	// Attempt 2 (cold retry across restart): must still sync resolvedRoot before succeeding.
	db, err := NewDB(dbDir)
	if err != nil {
		t.Fatalf("attempt 2 cold NewDB retry failed: %v", err)
	}
	if !slices.Contains(mkdirSynced, resolvedRoot) {
		t.Fatalf("cold NewDB retry synced %v, want parent ancestor %s synced before success", mkdirSynced, resolvedRoot)
	}

	// Establish the DB with an ordinary WriteActive; verify it syncs only dbDir
	// (never the parent ancestor).
	resolvedDBDir, err := filepath.EvalSymlinks(dbDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(dbDir): %v", err)
	}
	resolvedDBDir = filepath.Clean(resolvedDBDir)
	var writeSynced []string
	restoreWriteSync := fsatomic.SetAfterRenameSyncDirForTesting(func(dir string) error {
		c := filepath.Clean(dir)
		if r, rerr := filepath.EvalSymlinks(c); rerr == nil {
			c = filepath.Clean(r)
		}
		writeSynced = append(writeSynced, c)
		return fsatomic.SyncDir(dir)
	})
	t.Cleanup(restoreWriteSync)

	tree := &config.ConfigTree{}
	if err := db.WriteActive(tree); err != nil {
		t.Fatalf("WriteActive on established DB: %v", err)
	}
	if !slices.Equal(writeSynced, []string{resolvedDBDir}) {
		t.Fatalf("WriteActive synced %v, want only DB dir [%s]", writeSynced, resolvedDBDir)
	}

	// Reopening the now-established DB (active.json present) takes the cheap
	// zero-fsync path.
	mkdirSynced = nil
	if _, err := NewDB(dbDir); err != nil {
		t.Fatalf("established NewDB reopen failed: %v", err)
	}
	if len(mkdirSynced) != 0 {
		t.Fatalf("established NewDB reopen synced %v, want 0 mkdir fsyncs", mkdirSynced)
	}
}
