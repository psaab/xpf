package configstore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestStoreRenameSelfSubtreeLeavesStateUnchanged20599 pins #20599 at the Store
// boundary: renaming a node into its own subtree must fail without mutating
// the candidate tree, advancing CandidateGen, marking dirty, or recording
// rename ancestry.
func TestStoreRenameSelfSubtreeLeavesStateUnchanged20599(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"policy-options policy-statement blue term t1 then accept",
		"policy-options policy-statement green term old then reject",
	} {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("set %q: %v", cmd, err)
		}
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	beforeTree := s.CandidateTree().Format()
	beforeGen := s.CandidateGeneration()
	beforeDirty := s.IsDirty()
	beforeLineage := len(s.PendingRenameAncestry())

	for _, dst := range [][]string{
		{"policy-options", "policy-statement", "blue", "term", "red"},
		{"policy-options", "policy-statement", "blue", "term", "t1", "term", "deep"},
	} {
		if err := s.Rename([]string{"policy-options", "policy-statement", "blue"}, dst); err == nil {
			t.Fatalf("Store.Rename into own subtree %v succeeded (#20599)", dst)
		}
		if got := s.CandidateTree().Format(); got != beforeTree {
			t.Fatalf("candidate tree changed after refused self-subtree rename %v", dst)
		}
		if got := s.CandidateGeneration(); got != beforeGen {
			t.Fatalf("candidateGen = %d, want unchanged %d", got, beforeGen)
		}
		if got := s.IsDirty(); got != beforeDirty {
			t.Fatalf("dirty = %v, want unchanged %v", got, beforeDirty)
		}
		if got := len(s.PendingRenameAncestry()); got != beforeLineage {
			t.Fatalf("rename lineage count = %d, want unchanged %d", got, beforeLineage)
		}
	}

	// Control: sibling rename succeeds.
	if err := s.Rename(
		[]string{"policy-options", "policy-statement", "green", "term", "old"},
		[]string{"policy-options", "policy-statement", "blue", "term", "moved"},
	); err != nil {
		t.Fatalf("sibling rename failed: %v", err)
	}
	if got := s.CandidateTree().Format(); !strings.Contains(got, "term moved") {
		t.Fatalf("sibling rename missing from candidate:\n%s", got)
	}
}

// TestStoreCopyEnforcesNodeBudget20618 pins #20618: CopyAsPlantClass must
// enforce config.MaxParseNodes and roll back cleanly when a copy would exceed
// the shared node budget, while allowing a copy that lands exactly at the cap.
func TestStoreCopyEnforcesNodeBudget20618(t *testing.T) {
	buildBoundaryStore := func(extraLeaves int) (*Store, int) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		// Build a candidate directly under lock near MaxParseNodes so the test
		// runs in milliseconds instead of parsing 100k CLI strings.
		// Layout:
		//   policy-options {
		//     policy-statement src { term t1 { then accept; } }  // subtree cost = 3
		//     policy-statement filler { ... }
		//   }
		srcNode := &config.Node{
			Keys: []string{"policy-statement", "src"},
			Children: []*config.Node{
				{
					Keys:     []string{"term", "t1"},
					Children: []*config.Node{{Keys: []string{"then", "accept"}, IsLeaf: true}},
				},
			},
		}
		filler := &config.Node{Keys: []string{"policy-statement", "filler"}}
		root := &config.Node{
			Keys:     []string{"policy-options"},
			Children: []*config.Node{srcNode, filler},
		}
		s.mu.Lock()
		s.candidate = &config.ConfigTree{Children: []*config.Node{root}}
		baseCount := s.candidate.NodeCount()
		srcUnits := (&config.ConfigTree{Children: []*config.Node{srcNode}}).NodeCount()
		// Copy of srcNode adds exactly srcUnits budget units.
		// A single filler leaf with K keys costs 1 + K units, so K = remaining - 1.
		remaining := config.MaxParseNodes - baseCount - srcUnits + extraLeaves
		keys := make([]string, remaining-1)
		for i := range keys {
			keys[i] = "k"
		}
		filler.Children = []*config.Node{{Keys: keys, IsLeaf: true}}
		s.dirty = false
		beforeCount := s.candidate.NodeCount()
		s.mu.Unlock()
		return s, beforeCount
	}

	t.Run("exact-limit-succeeds", func(t *testing.T) {
		s, beforeCount := buildBoundaryStore(0)
		if beforeCount != config.MaxParseNodes-9 {
			t.Fatalf("beforeCount = %d, want %d", beforeCount, config.MaxParseNodes-9)
		}
		if err := s.Copy(
			[]string{"policy-options", "policy-statement", "src"},
			[]string{"policy-options", "policy-statement", "dst"},
		); err != nil {
			t.Fatalf("exact-limit copy failed: %v", err)
		}
		if got := s.CandidateTree().NodeCount(); got != config.MaxParseNodes {
			t.Fatalf("after exact-limit copy NodeCount = %d, want %d", got, config.MaxParseNodes)
		}
	})

	t.Run("one-over-limit-rolls-back", func(t *testing.T) {
		s, beforeCount := buildBoundaryStore(1)
		if beforeCount != config.MaxParseNodes-8 {
			t.Fatalf("beforeCount = %d, want %d", beforeCount, config.MaxParseNodes-8)
		}
		beforeGen := s.CandidateGeneration()
		beforeDirty := s.IsDirty()
		err := s.Copy(
			[]string{"policy-options", "policy-statement", "src"},
			[]string{"policy-options", "policy-statement", "dst"},
		)
		if err == nil {
			t.Fatal("over-budget copy succeeded; expected node budget error (#20618)")
		}
		if !strings.Contains(err.Error(), "node budget") {
			t.Fatalf("error = %q, want 'node budget'", err)
		}
		if got := s.CandidateTree().NodeCount(); got != beforeCount {
			t.Fatalf("candidate NodeCount after rollback = %d, want %d", got, beforeCount)
		}
		if got := s.CandidateGeneration(); got != beforeGen {
			t.Fatalf("candidateGen = %d, want unchanged %d", got, beforeGen)
		}
		if got := s.IsDirty(); got != beforeDirty {
			t.Fatalf("dirty = %v, want unchanged %v", got, beforeDirty)
		}
	})
}

// TestArchiveCommaFractionAndForeignSeq20606_20804 pins #20606 (comma-fraction
// foreign names must not be treated as legacy archives) and #20804 (reseeding
// and rotation must share one strict snapshot decoder).
func TestArchiveCommaFractionAndForeignSeq20606_20804(t *testing.T) {
	foreign := []string{
		"config-20260701-010203,1.conf",
		"config-20260701-010203,123456789.conf",
		"config-20260701-010203,123456789.00000000000000000001.conf",
		"config-notes.backup.42.conf",
		"config-20260701-010203.000000000.42.conf",
	}
	for _, name := range foreign {
		if isXPFConfigArchiveSnapshot(name) {
			t.Errorf("isXPFConfigArchiveSnapshot(%q) = true, want false (#20606)", name)
		}
		if seq, ok := parseArchiveSeq(name); ok {
			t.Errorf("parseArchiveSeq(%q) = (%d, true), want (0, false) (#20804)", name, seq)
		}
	}

	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ts := time.Date(2026, 7, 1, 1, 2, 3, 0, time.UTC)
	seq5 := fmt.Sprintf("config-%s.%020d.conf", ts.Format("20060102-150405.000000000"), uint64(5))
	seq7 := fmt.Sprintf("config-%s.%020d.conf", ts.Add(time.Second).Format("20060102-150405.000000000"), uint64(7))
	legacySec := "config-20260601-010203.conf"
	legacyNano := "config-20260601-010203.123456789.conf"

	write("config-20260701-010203,1.conf", "foreign-comma-1\n")
	write("config-20260701-010203,123456789.conf", "foreign-comma-9\n")
	write("config-notes.backup.42.conf", "foreign-seq-42\n")
	write(legacySec, "legacy-sec\n")
	write(legacyNano, "legacy-nano\n")
	write(seq5, "seq-5\n")
	write(seq7, "seq-7\n")

	// Reseed must ignore foreign .42 and legacy snapshots, seeding at 7 (next = 8).
	maxSeq, err := maxArchiveSeq(os.ReadDir, dir)
	if err != nil {
		t.Fatalf("maxArchiveSeq: %v", err)
	}
	if maxSeq != 7 {
		t.Fatalf("maxArchiveSeq = %d, want 7 (next seq 8); foreign .42 must not seed (#20804)", maxSeq)
	}

	// Rotate at retention=1: preserve all three foreign files and seq-7, prune legacy + seq-5.
	if err := rotateArchives(dir, 1); err != nil {
		t.Fatalf("rotateArchives: %v", err)
	}
	remain := archiveContents(t, dir)
	for _, want := range []string{"foreign-comma-1", "foreign-comma-9", "foreign-seq-42", "seq-7"} {
		if !remain[want] {
			t.Errorf("file %q missing after rotation; remain=%v", want, remain)
		}
	}
	for _, pruned := range []string{"legacy-sec", "legacy-nano", "seq-5"} {
		if remain[pruned] {
			t.Errorf("snapshot %q should have been pruned; remain=%v", pruned, remain)
		}
	}
}

// TestCommitSkipsActiveETagWithoutReceipt20790 pins #20790 in pkg/configstore:
// non-receipt commits (CommitWithDescriptionGenAs and
// CommitConfirmedGenAndConfirmAs) must perform zero active-ETag computations,
// while receipt commits compute the promoted tree's exact ETag exactly once
// under Store.mu.
func TestCommitSkipsActiveETagWithoutReceipt20790(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("system host-name non-receipt-1"); err != nil {
		t.Fatal(err)
	}

	before := activeETagComputeCount.Load()
	gen := s.CandidateGeneration()
	if _, err := s.CommitWithDescriptionGenAs(InternalCommitter(), "slotless", gen); err != nil {
		t.Fatalf("CommitWithDescriptionGenAs: %v", err)
	}
	if delta := activeETagComputeCount.Load() - before; delta != 0 {
		t.Fatalf("CommitWithDescriptionGenAs computed active ETag %d times, want 0 (#20790)", delta)
	}

	if err := s.SetFromInput("system host-name non-receipt-confirmed"); err != nil {
		t.Fatal(err)
	}
	before = activeETagComputeCount.Load()
	gen = s.CandidateGeneration()
	_, _, _, confirmGen := s.RollbackTargetForArm()
	if _, err := s.CommitConfirmedGenAndConfirmAs(InternalCommitter(), 1, gen, confirmGen); err != nil {
		t.Fatalf("CommitConfirmedGenAndConfirmAs: %v", err)
	}
	if delta := activeETagComputeCount.Load() - before; delta != 0 {
		t.Fatalf("CommitConfirmedGenAndConfirmAs computed active ETag %d times, want 0 (#20790)", delta)
	}
	if err := s.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	// Receipt path: must compute exact active ETag once under lock.
	if err := s.SetFromInput("system host-name receipt-1"); err != nil {
		t.Fatal(err)
	}
	before = activeETagComputeCount.Load()
	gen = s.CandidateGeneration()
	receipt, err := s.CommitWithDescriptionGenReceiptAs(InternalCommitter(), "with-receipt", gen)
	if err != nil {
		t.Fatalf("CommitWithDescriptionGenReceiptAs: %v", err)
	}
	if delta := activeETagComputeCount.Load() - before; delta != 1 {
		t.Fatalf("CommitWithDescriptionGenReceiptAs computed active ETag %d times, want 1", delta)
	}
	wantTag := s.ActiveETag()
	if receipt.ETag == "" || receipt.ETag != wantTag {
		t.Fatalf("receipt.ETag = %q, want %q", receipt.ETag, wantTag)
	}

	// Commit-confirmed receipt path: exact tag once under lock.
	if err := s.SetFromInput("system host-name receipt-confirmed"); err != nil {
		t.Fatal(err)
	}
	before = activeETagComputeCount.Load()
	gen = s.CandidateGeneration()
	_, _, _, confirmGen = s.RollbackTargetForArm()
	receipt, err = s.CommitConfirmedGenAndConfirmReceiptAs(InternalCommitter(), 1, gen, confirmGen)
	if err != nil {
		t.Fatalf("CommitConfirmedGenAndConfirmReceiptAs: %v", err)
	}
	if delta := activeETagComputeCount.Load() - before; delta != 1 {
		t.Fatalf("CommitConfirmedGenAndConfirmReceiptAs computed active ETag %d times, want 1", delta)
	}
	wantTag = s.ActiveETag()
	if receipt.ETag == "" || receipt.ETag != wantTag {
		t.Fatalf("confirmed receipt.ETag = %q, want %q", receipt.ETag, wantTag)
	}
	if err := s.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit cleanup: %v", err)
	}
}
