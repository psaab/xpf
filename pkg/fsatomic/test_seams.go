package fsatomic

// Test-only export hooks for fsatomic. They live in the production package
// (not an _test.go file) so tests in DEPENDENT packages (e.g. configstore,
// upgrade), which cannot reach the package-private seams, can drive REAL
// rename and post-rename directory-fsync failures end-to-end. Not for
// production callers. Mirrors the pkg/configstore/test_seams.go convention.

// SetAfterRenameSyncDirForTesting overrides the post-rename
// directory-fsync seam (afterRenameSyncDir) and returns a func that
// restores the previous value. It exists SOLELY so a cross-package test can
// force the durability-sync failure that occurs strictly AFTER a successful
// rename — the *PostRenameSyncError path — through a real WriteFileDurable
// call it does not control directly (#5234).
//
// The motivating consumer is pkg/configstore: its converge-to-C tests
// inject failures via the Store's writeActiveFn seam, which BYPASSES the DB
// layer's fmt.Errorf("persist %s: %w", …) wrap, so nothing proved the
// *PostRenameSyncError classification (errors.As in
// isPostRenameDurabilityFailure) still survives that %w boundary. With this
// hook a configstore test can drive db.WriteActive → writeTreeMarked →
// WriteFileDurable and fail the real dir-fsync, exercising the whole chain.
//
// Passing nil is a no-op that still returns a working restore func.
// Production code must NEVER call this; it mutates a process-global seam and
// is not safe under t.Parallel with concurrent WriteFileDurable callers.
func SetAfterRenameSyncDirForTesting(fn func(dir string) error) (restore func()) {
	prev := afterRenameSyncDir
	if fn != nil {
		afterRenameSyncDir = fn
	}
	return func() { afterRenameSyncDir = prev }
}

// SetRenameFileForTesting overrides the rename seam (renameFile) that
// WriteFileAtomic and WriteFileDurable use to publish the temp file, and
// returns a func that restores the previous value. It exists SOLELY so a
// cross-package test can make the rename ITSELF fail — the last PRE-rename
// stage, whose error is NOT a *PostRenameSyncError and leaves the OLD content
// in place — through a real write it does not control directly (#12549).
//
// It is the converse of SetAfterRenameSyncDirForTesting. The motivating
// consumer is pkg/upgrade: armCandidate treats a *PostRenameSyncError from its
// ARMED journal write as landed, so its tests must also prove that a rename
// which never landed still refuses the arm and leaves the journal at ARMING.
//
// Passing nil is a no-op that still returns a working restore func.
// Production code must NEVER call this; it mutates a process-global seam and
// is not safe under t.Parallel with concurrent WriteFileAtomic or
// WriteFileDurable callers.
func SetRenameFileForTesting(fn func(oldpath, newpath string) error) (restore func()) {
	prev := renameFile
	if fn != nil {
		renameFile = fn
	}
	return func() { renameFile = prev }
}

// SetRemoveFileForTesting overrides the unlink seam (removeFile) that
// RemoveDurable uses to unlink path, and returns a func that restores the
// previous value (#17283). It exists SOLELY so cross-package tests can
// observe, pause, or fail the unlink stage of RemoveDurable without bypassing
// RemoveDurable itself.
//
// Passing nil is a no-op that still returns a working restore func.
// Production code must NEVER call this; it mutates a process-global seam and
// is not safe under t.Parallel with concurrent RemoveDurable callers.
func SetRemoveFileForTesting(fn func(path string) error) (restore func()) {
	prev := removeFile
	if fn != nil {
		removeFile = fn
	}
	return func() { removeFile = prev }
}

// SetAfterRemoveSyncDirForTesting overrides the post-unlink directory-fsync
// seam (afterRemoveSyncDir) that RemoveDurable calls after unlinking path
// (including on ENOENT, #5835/#17283), and returns a func that restores the
// previous value. It exists SOLELY so cross-package tests can inject
// post-unlink SyncDir failures or verify that absent retries still reach
// SyncDir through RemoveDurable.
//
// Passing nil is a no-op that still returns a working restore func.
// Production code must NEVER call this; it mutates a process-global seam and
// is not safe under t.Parallel with concurrent RemoveDurable callers.
func SetAfterRemoveSyncDirForTesting(fn func(dir string) error) (restore func()) {
	prev := afterRemoveSyncDir
	if fn != nil {
		afterRemoveSyncDir = fn
	}
	return func() { afterRemoveSyncDir = prev }
}

// SetMkdirSyncDirForTesting overrides the directory-fsync seam (mkdirSyncDir)
// used by MkdirAllDurable and MkdirAllDurableFrom (#19944), and returns a func
// that restores the previous value. It exists SOLELY so cross-package tests can
// inject ancestor-fsync failures or observe which directories are synced during
// directory establishment and retry.
//
// Passing nil is a no-op that still returns a working restore func.
// Production code must NEVER call this; it mutates a process-global seam and
// is not safe under t.Parallel with concurrent MkdirAllDurable callers.
func SetMkdirSyncDirForTesting(fn func(dir string) error) (restore func()) {
	prev := mkdirSyncDir
	if fn != nil {
		mkdirSyncDir = fn
	}
	return func() { mkdirSyncDir = prev }
}

// ResetPendingMkdirSyncForTesting clears in-process pending directory-sync
// debt recorded by failed MkdirAllDurable / MkdirAllDurableFrom calls (#19944).
// It exists SOLELY so cross-package tests (e.g. pkg/configstore cold-startup
// retry tests) can simulate a fresh process restart with empty in-memory state.
// Production code must NEVER call this.
func ResetPendingMkdirSyncForTesting() {
	resetPendingMkdirSync()
}
