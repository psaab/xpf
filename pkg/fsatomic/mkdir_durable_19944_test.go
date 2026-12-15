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

// TestMkdirAllDurable_ConcurrentSyncDoesNotClearNewerDebt_19944 pins the
// monotonic sequence guard: a SyncDir that began BEFORE MkdirAllDurable
// exposed a new child must not clear the newer sync debt when it completes,
// and a second MkdirAllDurable caller racing after os.MkdirAll must still see
// pending debt rather than taking the zero-fsync fast path.
func TestMkdirAllDurable_ConcurrentSyncDoesNotClearNewerDebt_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	child := filepath.Join(root, "child")

	syncEntered := make(chan struct{})
	releaseSync := make(chan struct{})
	firstRootSync := true
	var rootSyncCount int

	origSyncFile := syncFile
	syncFile = func(f *os.File) error {
		if filepath.Clean(f.Name()) == filepath.Clean(root) && firstRootSync {
			firstRootSync = false
			close(syncEntered)
			<-releaseSync
		}
		if filepath.Clean(f.Name()) == filepath.Clean(root) {
			rootSyncCount++
		}
		return origSyncFile(f)
	}

	// Goroutine A starts SyncDir(root) BEFORE child exists.
	errCh := make(chan error, 1)
	go func() {
		errCh <- SyncDir(root)
	}()
	<-syncEntered

	// While Goroutine A's SyncDir is paused mid-flight, simulate creator B
	// failing right after creating child (debt recorded before mkdirAll).
	injected := errors.New("creator B root sync EIO")
	mkdirSyncDir = func(dir string) error {
		if filepath.Clean(dir) == filepath.Clean(root) {
			return injected
		}
		return SyncDir(dir)
	}
	if err := MkdirAllDurable(child, 0o700); !errors.Is(err, injected) {
		t.Fatalf("creator B error = %v, want %v", err, injected)
	}

	// Let Goroutine A finish its stale SyncDir(root) that started BEFORE child.
	close(releaseSync)
	if err := <-errCh; err != nil {
		t.Fatalf("stale SyncDir(root) error = %v", err)
	}

	// Stale SyncDir must NOT have cleared creator B's newer debt on root.
	mkdirSyncDir = SyncDir
	before := rootSyncCount
	if err := MkdirAllDurable(child, 0o700); err != nil {
		t.Fatalf("retry MkdirAllDurable(child) error = %v", err)
	}
	if rootSyncCount <= before {
		t.Fatalf("stale concurrent SyncDir cleared newer debt; retry skipped SyncDir(root) (before=%d after=%d)", before, rootSyncCount)
	}
}

// TestMkdirAllDurable_DeletedEphemeralEntryEvicted_19944 verifies that a
// deleted directory whose earlier SyncDir failed does not permanently keep
// hasPendingMkdirSync pinned true.
func TestMkdirAllDurable_DeletedEphemeralEntryEvicted_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	ephemeral := filepath.Join(root, "ephemeral")
	leaf := filepath.Join(ephemeral, "leaf")
	if err := os.Mkdir(ephemeral, 0o755); err != nil {
		t.Fatal(err)
	}

	injected := errors.New("ephemeral parent sync EIO")
	mkdirSyncDir = func(dir string) error {
		if filepath.Clean(dir) == filepath.Clean(ephemeral) {
			return injected
		}
		return SyncDir(dir)
	}
	if err := MkdirAllDurable(leaf, 0o755); !errors.Is(err, injected) {
		t.Fatalf("MkdirAllDurable(leaf) error = %v, want %v", err, injected)
	}
	if !hasPendingMkdirSync.Load() {
		t.Fatal("expected pending sync debt after failure")
	}

	// Delete the ephemeral directory tree without retrying.
	if err := os.RemoveAll(ephemeral); err != nil {
		t.Fatal(err)
	}
	mkdirSyncDir = SyncDir
	other := t.TempDir()
	if err := MkdirAllDurable(other, 0o755); err != nil {
		t.Fatalf("MkdirAllDurable(other) error = %v", err)
	}
	if hasPendingMkdirSync.Load() {
		t.Fatal("deleted ephemeral entry remained in pendingMkdirSync, degrading fast path")
	}
}

// TestMkdirAllDurableFrom_SymlinkCanonicalizationAndEscapeRejection_19944 pins
// canonical symlink resolution: symlinked parents (e.g. /etc/xpf -> /mnt/persist)
// succeed and share tracker keys with their real paths, whereas intermediate
// symlinks escaping durableAncestor or dangling symlinks are rejected.
func TestMkdirAllDurableFrom_SymlinkCanonicalizationAndEscapeRejection_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	realParent := filepath.Join(root, "real-parent")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(realParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(root, "link-parent")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}

	// Legitimate symlinked ancestor succeeds and syncs the canonical chain.
	var synced []string
	mkdirSyncDir = func(dir string) error {
		synced = append(synced, canonicalizeDirPath(dir))
		return SyncDir(dir)
	}
	viaLink := filepath.Join(linkParent, "nested", ".configdb")
	if err := MkdirAllDurableFrom(linkParent, viaLink, 0o700); err != nil {
		t.Fatalf("MkdirAllDurableFrom through symlinked parent failed: %v", err)
	}
	wantRealParent := canonicalizeDirPath(realParent)
	if !slices.Contains(synced, wantRealParent) {
		t.Fatalf("synced = %v, want canonical ancestor %s", synced, wantRealParent)
	}

	// Failed sync recorded via symlinked spelling is retried via real spelling.
	injected := errors.New("symlink-parent sync EIO")
	failOnce := true
	synced = nil
	mkdirSyncDir = func(dir string) error {
		c := canonicalizeDirPath(dir)
		synced = append(synced, c)
		if c == wantRealParent && failOnce {
			failOnce = false
			return injected
		}
		return SyncDir(dir)
	}
	viaLink2 := filepath.Join(linkParent, "second")
	if err := MkdirAllDurable(viaLink2, 0o700); !errors.Is(err, injected) {
		t.Fatalf("MkdirAllDurable(viaLink2) error = %v, want %v", err, injected)
	}
	synced = nil
	viaReal2 := filepath.Join(realParent, "second")
	if err := MkdirAllDurable(viaReal2, 0o700); err != nil {
		t.Fatalf("MkdirAllDurable(viaReal2) retry failed: %v", err)
	}
	if !slices.Contains(synced, wantRealParent) {
		t.Fatalf("retry via real spelling synced = %v, want canonical ancestor %s", synced, wantRealParent)
	}

	// Intermediate symlink escaping durableAncestor must be rejected fail-closed.
	escapeLink := filepath.Join(realParent, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	escapedChild := filepath.Join(escapeLink, "sub")
	if err := MkdirAllDurableFrom(realParent, escapedChild, 0o700); err == nil {
		t.Fatalf("MkdirAllDurableFrom accepted intermediate symlink escaping anchor")
	}
	if _, err := os.Stat(filepath.Join(outside, "sub")); !os.IsNotExist(err) {
		t.Fatalf("escaped child directory was created outside anchor: stat err=%v", err)
	}

	// Dangling symlink inside anchor must be rejected fail-closed.
	dangling := filepath.Join(realParent, "dangling")
	if err := os.Symlink(filepath.Join(outside, "does-not-exist"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAllDurableFrom(realParent, filepath.Join(dangling, "child"), 0o700); err == nil {
		t.Fatalf("MkdirAllDurableFrom accepted dangling intermediate symlink")
	}
}

// TestMkdirAllDurable_PartialMkdirAllFailureRetainsParentDebt_19944 verifies
// that when os.MkdirAll creates a shallow directory before failing on a deeper
// level, both MkdirAllDurable and MkdirAllDurableFrom retain sync debt for the
// created shallow level and its pre-existing parent so a retry syncs them.
func TestMkdirAllDurable_PartialMkdirAllFailureRetainsParentDebt_19944(t *testing.T) {
	for _, useAnchored := range []bool{false, true} {
		name := "MkdirAllDurable"
		if useAnchored {
			name = "MkdirAllDurableFrom"
		}
		t.Run(name, func(t *testing.T) {
			resetSeams(t)
			root := t.TempDir()
			shallow := filepath.Join(root, "a")
			target := filepath.Join(shallow, "b")
			partialErr := errors.New("injected partial mkdir failure on b")

			failOnce := true
			mkdirAll = func(path string, perm os.FileMode) error {
				if failOnce {
					failOnce = false
					if err := os.Mkdir(shallow, perm); err != nil {
						return err
					}
					return partialErr
				}
				return os.MkdirAll(path, perm)
			}

			var err error
			if useAnchored {
				err = MkdirAllDurableFrom(root, target, 0o755)
			} else {
				err = MkdirAllDurable(target, 0o755)
			}
			if !errors.Is(err, partialErr) {
				t.Fatalf("attempt 1 error = %v, want %v", err, partialErr)
			}

			// Retry: shallow now exists, so without retained debt MkdirAllDurable
			// would only sync b and shallow, skipping root!
			var synced []string
			mkdirSyncDir = func(dir string) error {
				synced = append(synced, canonicalizeDirPath(dir))
				return SyncDir(dir)
			}
			if useAnchored {
				err = MkdirAllDurableFrom(root, target, 0o755)
			} else {
				err = MkdirAllDurable(target, 0o755)
			}
			if err != nil {
				t.Fatalf("retry error = %v", err)
			}
			wantRoot := canonicalizeDirPath(root)
			if !slices.Contains(synced, wantRoot) {
				t.Fatalf("retry synced = %v, want pre-existing parent %s synced after partial mkdir failure", synced, wantRoot)
			}
		})
	}
}

// TestMkdirAllDurableFrom_FailureInjectionAndRetry_19944 injects a final
// ancestor SyncDir failure directly inside MkdirAllDurableFrom and verifies
// retry syncs the ancestor before succeeding.
func TestMkdirAllDurableFrom_FailureInjectionAndRetry_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	target := filepath.Join(root, "nested", "db")
	ancestorErr := errors.New("injected MkdirAllDurableFrom ancestor EIO")
	wantRoot := canonicalizeDirPath(root)

	failRoot := true
	var synced []string
	mkdirSyncDir = func(dir string) error {
		c := canonicalizeDirPath(dir)
		synced = append(synced, c)
		if c == wantRoot && failRoot {
			failRoot = false
			return ancestorErr
		}
		return SyncDir(dir)
	}

	if err := MkdirAllDurableFrom(root, target, 0o700); !errors.Is(err, ancestorErr) {
		t.Fatalf("attempt 1 error = %v, want %v", err, ancestorErr)
	}
	synced = nil
	if err := MkdirAllDurableFrom(root, target, 0o700); err != nil {
		t.Fatalf("attempt 2 error = %v", err)
	}
	if !slices.Contains(synced, wantRoot) {
		t.Fatalf("attempt 2 synced = %v, want ancestor %s", synced, wantRoot)
	}
}

// TestSyncMkdirChain_WrappedENOENTEvictsDebt_19944 verifies that syncMkdirChain
// unwraps SyncDir's wrapped ENOENT ("open dir ...: %w") via errors.Is and
// evicts the deleted path from pendingMkdirSync.
func TestSyncMkdirChain_WrappedENOENTEvictsDebt_19944(t *testing.T) {
	resetSeams(t)
	missing := filepath.Join(t.TempDir(), "vanished")
	recordPendingMkdirSync([]string{missing})
	if !hasPendingMkdirSync.Load() {
		t.Fatal("expected pending sync debt before eviction")
	}

	err := syncMkdirChain([]string{missing})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("syncMkdirChain(missing) error = %v, want wrapped os.ErrNotExist", err)
	}
	if hasPendingMkdirSync.Load() {
		t.Fatal("wrapped ENOENT from SyncDir failed to evict deleted path from pendingMkdirSync")
	}
}

// TestMkdirAllDurable_SyncStartedDuringMkdirAllDoesNotClearPostMkdirDebt_19944
// pins the post-mkdir sequence re-bump: a concurrent SyncDir that starts AFTER
// pre-mkdir debt recording but BEFORE mkdirAll creates the child directory must
// not clear the post-mkdir debt when it finishes after mkdirAll completes.
func TestMkdirAllDurable_SyncStartedDuringMkdirAllDoesNotClearPostMkdirDebt_19944(t *testing.T) {
	resetSeams(t)
	root := t.TempDir()
	child := filepath.Join(root, "child")
	wantRoot := canonicalizeDirPath(root)

	syncEntered := make(chan struct{})
	releaseSync := make(chan struct{})
	syncErrCh := make(chan error, 1)

	origSyncFile := syncFile
	firstRootSync := true
	rootSyncs := 0
	syncFile = func(f *os.File) error {
		if canonicalizeDirPath(f.Name()) == wantRoot && firstRootSync {
			firstRootSync = false
			close(syncEntered)
			<-releaseSync
		}
		if canonicalizeDirPath(f.Name()) == wantRoot {
			rootSyncs++
		}
		return origSyncFile(f)
	}

	mkdirAll = func(path string, perm os.FileMode) error {
		// Start concurrent SyncDir(root) AFTER pre-mkdir debt was recorded,
		// BEFORE os.MkdirAll actually creates child!
		go func() {
			syncErrCh <- SyncDir(root)
		}()
		<-syncEntered
		return os.MkdirAll(path, perm)
	}

	injected := errors.New("post-mkdir root sync EIO")
	mkdirSyncDir = func(dir string) error {
		if canonicalizeDirPath(dir) == wantRoot {
			return injected
		}
		return SyncDir(dir)
	}
	if err := MkdirAllDurable(child, 0o700); !errors.Is(err, injected) {
		t.Fatalf("MkdirAllDurable error = %v, want %v", err, injected)
	}

	// Now release the concurrent SyncDir that started before mkdirAll finished.
	close(releaseSync)
	if err := <-syncErrCh; err != nil {
		t.Fatalf("concurrent SyncDir(root) error = %v", err)
	}

	// Retry MUST still sync root because post-mkdir re-bump advanced the seq
	// past the concurrent SyncDir's syncStartSeq.
	mkdirAll = os.MkdirAll
	mkdirSyncDir = SyncDir
	before := rootSyncs
	if err := MkdirAllDurable(child, 0o700); err != nil {
		t.Fatalf("retry MkdirAllDurable(child) error = %v", err)
	}
	if rootSyncs <= before {
		t.Fatalf("SyncDir started during mkdirAll cleared post-mkdir debt (before=%d after=%d)", before, rootSyncs)
	}
}
