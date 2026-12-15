package fsatomic

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestMkdirAllDurable_FailedFinalAncestorSyncRetried_19944 pins #19944:
// when MkdirAllDurable creates nested directories and fails on the final
// pre-existing ancestor SyncDir, the newly created directories stay visible on
// disk. Retrying MkdirAllDurable must NOT take the zero-fsync existing-path
// shortcut; it must retry the failed ancestor SyncDir until it succeeds, and
// only then restore the zero-fsync fast path for established directories.
func TestMkdirAllDurable_FailedFinalAncestorSyncRetried_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	target := filepath.Join(root, "a", "b", "c")
	ancestorErr := errors.New("injected final ancestor fsync EIO")

	failRootRemaining := 2
	var synced []string
	mkdirSyncDir = func(dir string) error {
		synced = append(synced, filepath.Clean(dir))
		if filepath.Clean(dir) == filepath.Clean(root) && failRootRemaining > 0 {
			failRootRemaining--
			return ancestorErr
		}
		return SyncDir(dir)
	}

	// Attempt 1: creates a/b/c, syncs c, b, a, then fails on pre-existing root.
	err := MkdirAllDurable(target, 0o700)
	if !errors.Is(err, ancestorErr) {
		t.Fatalf("attempt 1 error = %v, want %v", err, ancestorErr)
	}
	if fi, serr := os.Stat(target); serr != nil || !fi.IsDir() {
		t.Fatalf("target dir should remain visible after ancestor fsync failure: stat=(%v, %v)", fi, serr)
	}

	// Attempt 2: target is visible, but root sync is still pending and fails again.
	synced = nil
	err = MkdirAllDurable(target, 0o700)
	if !errors.Is(err, ancestorErr) {
		t.Fatalf("attempt 2 error = %v, want %v (must retry failed ancestor sync)", err, ancestorErr)
	}
	if !slices.Contains(synced, filepath.Clean(root)) {
		t.Fatalf("attempt 2 synced = %v, want failed ancestor %s to be retried", synced, root)
	}

	// Attempt 3: root sync now succeeds; must sync root before returning nil.
	synced = nil
	if err := MkdirAllDurable(target, 0o700); err != nil {
		t.Fatalf("attempt 3 unexpected error: %v", err)
	}
	if !slices.Contains(synced, filepath.Clean(root)) {
		t.Fatalf("attempt 3 synced = %v, want failed ancestor %s to be synced before success", synced, root)
	}

	// Attempt 4: now durably established -> zero fsyncs fast path.
	synced = nil
	if err := MkdirAllDurable(target, 0o700); err != nil {
		t.Fatalf("attempt 4 unexpected error: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("established path retry synced %v, want 0 fsyncs", synced)
	}

	// Ordinary WriteFileDurable inside the established directory syncs only the
	// temp file and target dir (never the ancestor root).
	var writeSyncedDirs []string
	afterRenameSyncDir = func(dir string) error {
		writeSyncedDirs = append(writeSyncedDirs, filepath.Clean(dir))
		return SyncDir(dir)
	}
	if err := WriteFileDurable(filepath.Join(target, "active.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFileDurable in established dir: %v", err)
	}
	if !slices.Equal(writeSyncedDirs, []string{filepath.Clean(target)}) {
		t.Fatalf("WriteFileDurable synced dirs = %v, want [%s]", writeSyncedDirs, target)
	}
}

// TestMkdirAllDurable_FailedIntermediateSyncRetriedWithAncestor_19944 verifies
// that a failure on an intermediate created directory retains both that level
// and its parent ancestor in the retry chain.
func TestMkdirAllDurable_FailedIntermediateSyncRetriedWithAncestor_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	levelA := filepath.Join(root, "a")
	target := filepath.Join(levelA, "b", "c")
	midErr := errors.New("injected intermediate dir fsync EIO")

	failA := true
	var synced []string
	mkdirSyncDir = func(dir string) error {
		synced = append(synced, filepath.Clean(dir))
		if filepath.Clean(dir) == filepath.Clean(levelA) && failA {
			failA = false
			return midErr
		}
		return SyncDir(dir)
	}

	if err := MkdirAllDurable(target, 0o755); !errors.Is(err, midErr) {
		t.Fatalf("attempt 1 error = %v, want %v", err, midErr)
	}

	// Unrelated independently established directory must still pay zero fsyncs
	// while target has pending debt.
	other := t.TempDir()
	synced = nil
	if err := MkdirAllDurable(other, 0o755); err != nil {
		t.Fatalf("unrelated established dir error: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("unrelated established dir synced %v, want 0 fsyncs", synced)
	}

	// Retry target: must sync both levelA and root (deepest-first).
	synced = nil
	if err := MkdirAllDurable(target, 0o755); err != nil {
		t.Fatalf("attempt 2 error = %v, want nil", err)
	}
	want := []string{filepath.Clean(levelA), filepath.Clean(root)}
	if !slices.Equal(synced, want) {
		t.Fatalf("attempt 2 synced = %v, want %v", synced, want)
	}
}

// TestMkdirAllDurableFrom_ColdRetryAcrossRestartSyncsAllLevels_19944 models a
// cold process restart after a prior MkdirAll succeeded and ancestor SyncDir
// failed: even with empty in-process failure memory, MkdirAllDurableFrom
// anchored at the known-durable ancestor syncs every level from target up
// through the ancestor before returning success.
func TestMkdirAllDurableFrom_ColdRetryAcrossRestartSyncsAllLevels_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	levelA := filepath.Join(root, "a")
	levelB := filepath.Join(levelA, "b")
	target := filepath.Join(levelB, "c")
	ancestorErr := errors.New("injected cold ancestor fsync EIO")

	failRoot := true
	var synced []string
	mkdirSyncDir = func(dir string) error {
		synced = append(synced, filepath.Clean(dir))
		if filepath.Clean(dir) == filepath.Clean(root) && failRoot {
			failRoot = false
			return ancestorErr
		}
		return SyncDir(dir)
	}

	// First process creates target, fails syncing root, and exits.
	if err := MkdirAllDurable(target, 0o700); !errors.Is(err, ancestorErr) {
		t.Fatalf("initial MkdirAllDurable error = %v, want %v", err, ancestorErr)
	}
	// Simulate process restart: wipe all in-process pending sync state.
	resetPendingMkdirSync()

	// New process performs cold establishment anchored at known-durable root.
	synced = nil
	if err := MkdirAllDurableFrom(root, target, 0o700); err != nil {
		t.Fatalf("cold MkdirAllDurableFrom retry failed: %v", err)
	}
	want := []string{
		filepath.Clean(target),
		filepath.Clean(levelB),
		filepath.Clean(levelA),
		filepath.Clean(root),
	}
	if !slices.Equal(synced, want) {
		t.Fatalf("cold MkdirAllDurableFrom synced = %v, want %v", synced, want)
	}

	// Subsequent MkdirAllDurable on the now-established directory takes the
	// zero-fsync fast path.
	synced = nil
	if err := MkdirAllDurable(target, 0o700); err != nil {
		t.Fatalf("post-cold-establishment MkdirAllDurable: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("post-cold-establishment MkdirAllDurable synced %v, want 0 fsyncs", synced)
	}
}

func TestMkdirAllDurableFrom_RejectsOutsideAncestor_19944(t *testing.T) {
	resetSeams(t)
	parent := t.TempDir()
	anchor := filepath.Join(parent, "anchor")
	if err := os.Mkdir(anchor, 0o755); err != nil {
		t.Fatal(err)
	}
	siblingPrefix := filepath.Join(parent, "anchor-sibling", "child")
	outside := filepath.Join(parent, "other")
	missingAnchor := filepath.Join(parent, "missing-anchor")
	fileAnchor := filepath.Join(parent, "file-anchor")
	if err := os.WriteFile(fileAnchor, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		anchor string
		dir    string
	}{
		{"empty-anchor", "", anchor},
		{"empty-dir", anchor, ""},
		{"parent-of-anchor", anchor, parent},
		{"outside-dir", anchor, outside},
		{"prefix-sibling-trap", anchor, siblingPrefix},
		{"missing-anchor", missingAnchor, filepath.Join(missingAnchor, "child")},
		{"file-anchor", fileAnchor, filepath.Join(fileAnchor, "child")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := MkdirAllDurableFrom(tc.anchor, tc.dir, 0o755); err == nil {
				t.Fatalf("MkdirAllDurableFrom(%q, %q) = nil, want fail-closed error", tc.anchor, tc.dir)
			}
		})
	}
	if _, err := os.Stat(siblingPrefix); !os.IsNotExist(err) {
		t.Fatalf("rejected sibling target should not be created: stat err=%v", err)
	}

	// Anchor == target is valid and syncs anchor once.
	var synced []string
	restore := SetMkdirSyncDirForTesting(func(dir string) error {
		synced = append(synced, filepath.Clean(dir))
		return SyncDir(dir)
	})
	defer restore()
	if err := MkdirAllDurableFrom(anchor, anchor, 0o755); err != nil {
		t.Fatalf("MkdirAllDurableFrom(anchor, anchor): %v", err)
	}
	if !slices.Equal(synced, []string{filepath.Clean(anchor)}) {
		t.Fatalf("anchor==dir synced = %v, want [%s]", synced, anchor)
	}
}
