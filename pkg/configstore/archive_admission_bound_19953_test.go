package configstore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestAutoArchiveBoundedAdmission_19953 pins #19953: when archive storage
// stalls after sequence seeding, continuing canonical commits must still
// succeed while admitting at most maxInFlight async archive writers (bounding
// retained formatted configs and goroutines), counting skipped best-effort
// copies, preserving immutable contents and QuiesceArchival retirement, and
// healing cleanly once writers drain.
func TestAutoArchiveBoundedAdmission_19953(t *testing.T) {
	s := newTestStoreAt(t, filepath.Join(t.TempDir(), "config"))
	archiveDir := filepath.Join(t.TempDir(), "archive")
	s.SetArchiveConfig(archiveDir, 10)
	s.archiveAdmission.maxInFlight = 2

	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}

	var barrierEntered atomic.Int32
	enteredCh := make(chan struct{}, 16)
	releaseCh := make(chan struct{})
	prevBarrier := archiveWriteBarrier
	archiveWriteBarrier = func() {
		barrierEntered.Add(1)
		enteredCh <- struct{}{}
		<-releaseCh
	}
	t.Cleanup(func() { archiveWriteBarrier = prevBarrier })

	const totalCommits = 8
	for i := 0; i < totalCommits; i++ {
		if err := s.SetFromInput(fmt.Sprintf("system host-name bounded-%02d", i)); err != nil {
			t.Fatalf("SetFromInput %d: %v", i, err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit %d must succeed even while archive storage stalls: %v", i, err)
		}
	}

	// Wait for the 2 admitted writers to enter the barrier.
	for i := 0; i < 2; i++ {
		<-enteredCh
	}

	if got := barrierEntered.Load(); got != 2 {
		t.Fatalf("admitted writers at barrier = %d, want 2", got)
	}
	if got := s.archiveSeq.Load(); got != 2 {
		t.Fatalf("archiveSeq = %d, want 2 (skipped commits must not consume archive seq)", got)
	}
	if got := s.ArchiveSkippedCount(); got != totalCommits-2 {
		t.Fatalf("ArchiveSkippedCount() = %d, want %d", got, totalCommits-2)
	}
	ah := s.ArchiveHealth()
	if !ah.Degraded || ah.SkippedCount != totalCommits-2 || ah.FailureCount != totalCommits-2 {
		t.Fatalf("ArchiveHealth() while stalled = %+v, want Degraded=true SkippedCount=%d FailureCount=%d",
			ah, totalCommits-2, totalCommits-2)
	}

	// Release stalled writers and verify clean drain via QuiesceArchival/ResumeArchival.
	close(releaseCh)
	s.QuiesceArchival()
	s.ResumeArchival()

	s.mu.RLock()
	inFlight := s.archiveAdmission.inFlight
	s.mu.RUnlock()
	if inFlight != 0 {
		t.Fatalf("in-flight archive slots after drain = %d, want 0", inFlight)
	}

	// The 2 admitted archives must hold the exact immutable trees of commits 0 and 1.
	ents, err := os.ReadDir(archiveDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(ents) != 2 {
		t.Fatalf("archive files written = %d, want 2", len(ents))
	}
	seen := map[string]bool{}
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join(archiveDir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile %s: %v", e.Name(), err)
		}
		for _, want := range []string{"bounded-00", "bounded-01"} {
			if strings.Contains(string(raw), "host-name "+want) {
				seen[want] = true
			}
		}
	}
	if !seen["bounded-00"] || !seen["bounded-01"] {
		t.Fatalf("admitted archives did not preserve immutable trees of first two commits: %v", seen)
	}

	// Earlier admitted writers (attempts 1..2) must NOT clear the degradation caused
	// by newer skipped commits (attempts 3..8).
	if !s.ArchiveDegraded() {
		t.Fatal("older drained writers falsely cleared ArchiveDegraded set by newer skipped commits")
	}

	// A new commit after drain is admitted, archives cleanly, and heals ArchiveDegraded.
	archiveWriteBarrier = func() {}
	if err := s.SetFromInput("system host-name bounded-healed"); err != nil {
		t.Fatalf("SetFromInput healed: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit healed: %v", err)
	}
	s.archiveWG.Wait()
	if s.ArchiveDegraded() {
		t.Fatal("ArchiveDegraded() = true after clean post-drain archive, want false")
	}
	if got := s.ArchiveSkippedCount(); got != totalCommits-2 {
		t.Fatalf("ArchiveSkippedCount() rewound to %d, want %d", got, totalCommits-2)
	}
}
