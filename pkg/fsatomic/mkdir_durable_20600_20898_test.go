package fsatomic

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestMkdirAllDurable_FailedSiblingPreservesParentDebt20600 verifies #20600:
// after MkdirAllDurable(P/A) fails on P's fsync, an unsuccessful sibling
// MkdirAllDurable(P/B) (or MkdirAllDurableFrom(P, P/B)) that fails before
// creating B must NOT clear P's pre-existing pending sync debt; retrying A
// must still fsync P.
func TestMkdirAllDurable_FailedSiblingPreservesParentDebt20600(t *testing.T) {
	for _, siblingAnchored := range []bool{false, true} {
		name := "sibling_MkdirAllDurable"
		if siblingAnchored {
			name = "sibling_MkdirAllDurableFrom"
		}
		t.Run(name, func(t *testing.T) {
			resetSeams(t)
			parent := t.TempDir()
			dirA := filepath.Join(parent, "a")
			dirB := filepath.Join(parent, "b")

			syncErr := errors.New("injected parent fsync EIO")
			failParentSync := true
			var synced []string
			mkdirSyncDir = func(dir string) error {
				synced = append(synced, filepath.Clean(dir))
				if filepath.Clean(dir) == filepath.Clean(parent) && failParentSync {
					failParentSync = false
					return syncErr
				}
				return SyncDir(dir)
			}

			// 1. Create P/A: fails on P fsync, leaving P with unpaid sync debt.
			if err := MkdirAllDurable(dirA, 0o755); !errors.Is(err, syncErr) {
				t.Fatalf("MkdirAllDurable(P/A) error = %v, want %v", err, syncErr)
			}

			// 2. Sibling P/B fails inside mkdirAll before creating anything.
			mkdirErr := errors.New("injected sibling mkdir EACCES")
			mkdirAll = func(path string, perm os.FileMode) error {
				if filepath.Clean(path) == filepath.Clean(dirB) {
					return mkdirErr
				}
				return os.MkdirAll(path, perm)
			}
			var sibErr error
			if siblingAnchored {
				sibErr = MkdirAllDurableFrom(parent, dirB, 0o755)
			} else {
				sibErr = MkdirAllDurable(dirB, 0o755)
			}
			if !errors.Is(sibErr, mkdirErr) {
				t.Fatalf("sibling mkdir error = %v, want %v", sibErr, mkdirErr)
			}
			mkdirAll = os.MkdirAll

			// 3. Retrying existing P/A must still fsync P (not take zero-fsync fast path).
			synced = nil
			if err := MkdirAllDurable(dirA, 0o755); err != nil {
				t.Fatalf("retry MkdirAllDurable(P/A) error = %v", err)
			}
			if !slices.Contains(synced, filepath.Clean(parent)) {
				t.Fatalf("retry MkdirAllDurable(P/A) synced = %v, want parent %s synced", synced, parent)
			}

			// 4. Control: once P synced cleanly, a subsequent retry takes the zero-fsync fast path.
			synced = nil
			if err := MkdirAllDurable(dirA, 0o755); err != nil {
				t.Fatalf("second retry MkdirAllDurable(P/A) error = %v", err)
			}
			if len(synced) != 0 {
				t.Fatalf("post-sync MkdirAllDurable(P/A) synced = %v, want 0 fsyncs", synced)
			}
		})
	}
}

// TestMkdirAllDurable_UnrelatedRetryBoundedEviction20898 verifies #20898:
// with 0, 16, and 256 live sync-failed paths pending, each unrelated healthy
// existing-directory MkdirAllDurable call does O(1) bounded eviction stats
// (independent of pending count), deleted stale paths are still eventually
// evicted, and matching pending paths still recover on retry.
func TestMkdirAllDurable_UnrelatedRetryBoundedEviction20898(t *testing.T) {
	for _, liveCount := range []int{0, 16, 256} {
		t.Run(fmt.Sprintf("live_%d", liveCount), func(t *testing.T) {
			resetSeams(t)
			root := t.TempDir()
			healthy := filepath.Join(root, "healthy")
			if err := os.MkdirAll(healthy, 0o755); err != nil {
				t.Fatal(err)
			}

			// Seed liveCount live pending directories.
			syncErr := errors.New("injected sync EIO")
			var liveDirs []string
			if liveCount > 0 {
				mkdirSyncDir = func(dir string) error { return syncErr }
				for i := 0; i < liveCount; i++ {
					d := filepath.Join(root, fmt.Sprintf("pending-%03d", i), "leaf")
					_ = MkdirAllDurable(d, 0o755)
					liveDirs = append(liveDirs, d)
				}
				mkdirSyncDir = SyncDir
			}

			var statCalls int
			pendingMkdirStat = func(name string) (os.FileInfo, error) {
				statCalls++
				return os.Stat(name)
			}

			// One unrelated healthy call must bound eviction stats to <= pendingMkdirEvictBatch.
			if err := MkdirAllDurable(healthy, 0o755); err != nil {
				t.Fatalf("MkdirAllDurable(healthy): %v", err)
			}
			if liveCount == 0 && statCalls != 0 {
				t.Fatalf("live=0 statCalls = %d, want 0", statCalls)
			}
			if statCalls > pendingMkdirEvictBatch {
				t.Fatalf("live=%d statCalls = %d, exceeds O(1) batch bound %d", liveCount, statCalls, pendingMkdirEvictBatch)
			}

			if liveCount > 0 {
				// Matching pending path still recovers via exact ancestor lookup.
				target := liveDirs[0]
				var synced []string
				mkdirSyncDir = func(dir string) error {
					synced = append(synced, filepath.Clean(dir))
					return SyncDir(dir)
				}
				if err := MkdirAllDurable(target, 0o755); err != nil {
					t.Fatalf("matching pending path recovery: %v", err)
				}
				if !slices.Contains(synced, filepath.Clean(target)) {
					t.Fatalf("matching pending path did not sync %s (synced=%v)", target, synced)
				}

				// Remove one stale pending leaf and confirm bounded unrelated
				// calls eventually evict it.
				stale := liveDirs[len(liveDirs)-1]
				staleKey := canonicalizeDirPath(stale)
				if err := os.RemoveAll(stale); err != nil {
					t.Fatal(err)
				}
				pendingMkdirStat = os.Stat
				evicted := false
				for step := 0; step < liveCount+8; step++ {
					if err := MkdirAllDurable(healthy, 0o755); err != nil {
						t.Fatalf("MkdirAllDurable(healthy) step %d: %v", step, err)
					}
					pendingMkdirSyncMu.Lock()
					_, stillPresent := pendingMkdirSync[staleKey]
					pendingMkdirSyncMu.Unlock()
					if !stillPresent {
						evicted = true
						break
					}
				}
				if !evicted {
					t.Fatalf("deleted stale pending path %s was not evicted after bounded sweeps", stale)
				}
			}
		})
	}
}
