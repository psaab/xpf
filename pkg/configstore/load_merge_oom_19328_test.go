package configstore

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func buildAmplifiedHierarchicalStore19328(ancestorLen, leaves int) string {
	var b strings.Builder
	b.Grow(ancestorLen + leaves*10 + 16)
	b.WriteString(strings.Repeat("k", ancestorLen))
	b.WriteString(" {\n")
	for i := range leaves {
		fmt.Fprintf(&b, "a%d;\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

func buildSchemaSplitFlatLineStore19328(groupNameLen, entries int) string {
	var b strings.Builder
	b.Grow(groupNameLen + entries*22 + 32)
	b.WriteString("set groups ")
	b.WriteString(strings.Repeat("g", groupNameLen))
	b.WriteString(" system")
	for i := range entries {
		fmt.Fprintf(&b, " domain-search d%d.example", i)
	}
	return b.String()
}

func TestLoadMergeAmplifiedRefused19328(t *testing.T) {
	// Acceptance fixture: 64 KiB ancestor key x 20,000 leaves (~1.31 GiB unfixed).
	payload := buildAmplifiedHierarchicalStore19328(64<<10, 20_000)

	for _, tc := range []struct {
		name string
		call func(s *Store) error
	}{
		{
			name: "LoadMergeAsPlantClass",
			call: func(s *Store) error { return s.LoadMergeAsPlantClass("", "", payload) },
		},
		{
			name: "LoadMergeAs",
			call: func(s *Store) error { return s.LoadMergeAs("", payload) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			if err := s.EnterConfigure(); err != nil {
				t.Fatal(err)
			}
			if err := s.SetFromInput("system host-name keep-me"); err != nil {
				t.Fatal(err)
			}
			beforeCandidate := s.ShowCandidateSet()

			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)

			err := tc.call(s)

			runtime.ReadMemStats(&after)
			allocDelta := after.TotalAlloc - before.TotalAlloc

			if !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
				t.Fatalf("%s err=%v, want ErrFormatSetBudgetExceeded (#19328)", tc.name, err)
			}
			const maxAllowedAlloc = 48 << 20
			if allocDelta > maxAllowedAlloc {
				t.Fatalf("%s allocated %d bytes (> %d ceiling) before refusing: %v", tc.name, allocDelta, maxAllowedAlloc, err)
			}
			if got := s.ShowCandidateSet(); got != beforeCandidate {
				t.Fatalf("candidate modified on %s refusal: got %q, want %q", tc.name, got, beforeCandidate)
			}
		})
	}
}

func TestLoadOverrideShowCandidateAndDiffSummaryAmplified19328(t *testing.T) {
	// Acceptance fixture: 64 KiB ancestor key x 20,000 leaves (~1.31 GiB unfixed).
	payload := buildAmplifiedHierarchicalStore19328(64<<10, 20_000)
	ancestor := strings.Repeat("k", 64<<10)

	t.Run("LoadOverride refuses cleanly and keeps candidate pristine", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.SetFromInput("system host-name keep-me"); err != nil {
			t.Fatal(err)
		}
		beforeCandidate := s.ShowCandidateSet()

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		err := s.LoadOverride(payload)

		runtime.ReadMemStats(&after)
		allocDelta := after.TotalAlloc - before.TotalAlloc

		if !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("LoadOverride err=%v, want ErrFormatSetBudgetExceeded (#19328)", err)
		}
		const maxAllowedAlloc = 48 << 20
		if allocDelta > maxAllowedAlloc {
			t.Fatalf("LoadOverride allocated %d bytes (> %d ceiling): %v", allocDelta, maxAllowedAlloc, err)
		}
		if got := s.ShowCandidateSet(); got != beforeCandidate {
			t.Fatalf("candidate modified on LoadOverride refusal: got %q, want %q", got, beforeCandidate)
		}
		if diff := s.CommitDiffSummary(); diff == "" {
			t.Fatalf("expected non-empty CommitDiffSummary for staged host-name")
		}
	})

	t.Run("ShowCandidateSet and CommitDiffSummary bounded on in-memory amplified tree", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		amplifiedTree, errs := config.NewParser(payload).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse amplified tree: %v", errs)
		}
		s.mu.Lock()
		s.candidate = amplifiedTree
		s.mu.Unlock()

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		out := s.ShowCandidateSet()

		runtime.ReadMemStats(&after)
		allocDelta := after.TotalAlloc - before.TotalAlloc
		if !strings.Contains(out, "display set failed") {
			t.Fatalf("ShowCandidateSet on amplified tree = %q, want bounded failure message", out[:min(len(out), 120)])
		}
		if allocDelta > 8<<20 {
			t.Fatalf("ShowCandidateSet allocated %d bytes (> 8 MiB)", allocDelta)
		}

		runtime.GC()
		runtime.ReadMemStats(&before)

		pathOut := s.ShowCandidatePathSet([]string{ancestor})

		runtime.ReadMemStats(&after)
		allocDelta = after.TotalAlloc - before.TotalAlloc
		if !strings.Contains(pathOut, "display set failed") {
			t.Fatalf("ShowCandidatePathSet on amplified tree = %q, want bounded failure message", pathOut[:min(len(pathOut), 120)])
		}
		if allocDelta > 8<<20 {
			t.Fatalf("ShowCandidatePathSet allocated %d bytes (> 8 MiB)", allocDelta)
		}

		runtime.GC()
		runtime.ReadMemStats(&before)

		summary := s.CommitDiffSummary()

		runtime.ReadMemStats(&after)
		allocDelta = after.TotalAlloc - before.TotalAlloc
		if !strings.Contains(summary, "diff summary unavailable") {
			t.Fatalf("CommitDiffSummary on amplified tree = %q, want unavailable message", summary)
		}
		if allocDelta > 8<<20 {
			t.Fatalf("CommitDiffSummary allocated %d bytes (> 8 MiB)", allocDelta)
		}

		// Verify CommitDiffSummary when s.active exceeds budget and assert s.mu
		// is properly released via subsequent write and read operations.
		smallCand, errs := config.NewParser("system { host-name small; }").Parse()
		if len(errs) > 0 {
			t.Fatalf("parse small cand: %v", errs)
		}
		s.mu.Lock()
		s.active = amplifiedTree
		s.candidate = smallCand
		s.mu.Unlock()

		if activeDiff := s.CommitDiffSummary(); !strings.Contains(activeDiff, "diff summary unavailable") {
			t.Fatalf("CommitDiffSummary(amplified active) = %q, want unavailable message", activeDiff)
		}
		if err := s.SetFromInput("system host-name after-diff"); err != nil {
			t.Fatalf("SetFromInput after CommitDiffSummary failed (lock leak?): %v", err)
		}
		if got := s.ShowCandidateSet(); !strings.Contains(got, "set system host-name after-diff") {
			t.Fatalf("ShowCandidateSet after CommitDiffSummary = %q", got)
		}

		// Verify ShowRollbackSetPath / ShowRollbackSetRedactedPath with both nil and non-empty paths.
		if _, err := s.ShowRollbackSetPath(0, nil); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("ShowRollbackSetPath(0, nil) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := s.ShowRollbackSetRedactedPath(0, nil); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("ShowRollbackSetRedactedPath(0, nil) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := s.ShowRollbackSetPath(0, []string{ancestor}); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("ShowRollbackSetPath(0, path) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := s.ShowRollbackSetRedactedPath(0, []string{ancestor}); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("ShowRollbackSetRedactedPath(0, path) err=%v, want ErrFormatSetBudgetExceeded", err)
		}
	})
}

func TestParseOverrideFlatSchemaSplitAmplifiedRefused19328(t *testing.T) {
	// Single ~76 KiB #16598 schema-splitting flat `set` line expanding to ~39.3 MiB.
	flatLine := buildSchemaSplitFlatLineStore19328(64<<10, 600)

	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("system host-name keep-me"); err != nil {
		t.Fatal(err)
	}
	beforeCandidate := s.ShowCandidateSet()

	if err := s.LoadOverride(flatLine); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
		t.Fatalf("LoadOverride(flat #16598 split) err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if got := s.ShowCandidateSet(); got != beforeCandidate {
		t.Fatalf("candidate modified on flat LoadOverride refusal: got %q, want %q", got, beforeCandidate)
	}
	if _, err := CheckText(flatLine, -1); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
		t.Fatalf("CheckText(flat #16598 split) err=%v, want ErrFormatSetBudgetExceeded", err)
	}
}

func TestMultiStepLoadMergeAndLoadSetBudgetAndShrink19328(t *testing.T) {
	ancestor := strings.Repeat("k", 64<<10)

	t.Run("multi-step LoadMerge refuses when combined candidate exceeds budget", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		buildBatch := func(start, count int) string {
			var b strings.Builder
			b.WriteString(ancestor)
			b.WriteString(" {\n")
			for i := start; i < start+count; i++ {
				fmt.Fprintf(&b, "a%d;\n", i)
			}
			b.WriteString("}\n")
			return b.String()
		}
		// Batch 1: 300 leaves (~19.6 MiB <= 32 MiB) succeeds.
		if err := s.LoadMergeAs("", buildBatch(0, 300)); err != nil {
			t.Fatalf("LoadMerge batch 1 failed: %v", err)
		}
		beforeNodes := s.candidate.NodeCount()

		// Batch 2: 300 more leaves (~39.3 MiB combined > 32 MiB) must refuse and keep candidate pristine.
		if err := s.LoadMergeAs("", buildBatch(300, 300)); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("LoadMerge batch 2 err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if got := s.candidate.NodeCount(); got != beforeNodes {
			t.Fatalf("candidate modified on batch 2 refusal: %d -> %d", beforeNodes, got)
		}
	})

	t.Run("multi-step LoadSet refuses when combined candidate exceeds budget", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		buildFlatBatch := func(start, count int) string {
			var b strings.Builder
			for i := start; i < start+count; i++ {
				fmt.Fprintf(&b, "set %s a%d\n", ancestor, i)
			}
			return b.String()
		}
		// 200 leaves per batch (~13.1 MiB each; <= 16 MiB input cap).
		if _, err := s.LoadSet(buildFlatBatch(0, 200)); err != nil {
			t.Fatalf("LoadSet batch 1 failed: %v", err)
		}
		if _, err := s.LoadSet(buildFlatBatch(200, 200)); err != nil {
			t.Fatalf("LoadSet batch 2 failed: %v", err)
		}
		beforeNodes := s.candidate.NodeCount()

		// Batch 3 pushes total to 600 leaves (~39.3 MiB > 32 MiB) -> must refuse cleanly.
		if n, err := s.LoadSet(buildFlatBatch(400, 200)); !errors.Is(err, config.ErrFormatSetBudgetExceeded) || n != 0 {
			t.Fatalf("LoadSet batch 3 n=%d err=%v, want n=0 ErrFormatSetBudgetExceeded", n, err)
		}
		if got := s.candidate.NodeCount(); got != beforeNodes {
			t.Fatalf("candidate modified on LoadSet batch 3 refusal: %d -> %d", beforeNodes, got)
		}
	})

	t.Run("already-over-budget candidate admits delete shrink and refuses growth", func(t *testing.T) {
		s := newTestStore(t)
		// Seed active via tolerant HA SyncApplyGated with a real schema path
		// (64 KiB group name x 600 domain-search leaves = ~39.3 MiB > 32 MiB),
		// then EnterConfigure.
		var over strings.Builder
		over.WriteString("groups {\n    ")
		over.WriteString(ancestor)
		over.WriteString(" {\n        system {\n")
		for i := range 600 {
			fmt.Fprintf(&over, "            domain-search d%d.example;\n", i)
		}
		over.WriteString("        }\n    }\n}\n")
		if _, err := s.SyncApply(over.String(), nil); err != nil {
			t.Fatalf("tolerant SyncApply seed failed: %v", err)
		}
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		baseNodes := s.candidate.NodeCount()

		// Non-shrinking addition must be refused.
		if err := s.LoadMerge("system { host-name still-over; }"); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("growing LoadMerge on over-budget candidate err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if _, err := s.LoadSet("set system host-name still-over"); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
			t.Fatalf("growing LoadSet on over-budget candidate err=%v, want ErrFormatSetBudgetExceeded", err)
		}
		if s.candidate.NodeCount() != baseNodes {
			t.Fatalf("refused growth mutated over-budget candidate: %d -> %d", baseNodes, s.candidate.NodeCount())
		}

		// Shrinking delete via LoadMerge and LoadSet must succeed even while
		// the candidate remains above MaxFormatSetBytes.
		if err := s.LoadMerge(fmt.Sprintf("delete groups %s system domain-search d0.example\n", ancestor)); err != nil {
			t.Fatalf("shrinking delete LoadMerge on over-budget candidate failed: %v", err)
		}
		afterMerge := s.candidate.NodeCount()
		if afterMerge >= baseNodes {
			t.Fatalf("delete LoadMerge did not shrink candidate: %d -> %d", baseNodes, afterMerge)
		}
		if _, err := s.LoadSet(fmt.Sprintf("delete groups %s system domain-search d1.example\n", ancestor)); err != nil {
			t.Fatalf("shrinking delete LoadSet on over-budget candidate failed: %v", err)
		}
		if s.candidate.NodeCount() >= afterMerge {
			t.Fatalf("delete LoadSet did not shrink candidate: %d -> %d", afterMerge, s.candidate.NodeCount())
		}
	})
}

func TestSyncApplyTolerantAndCheckTextAmplified19328(t *testing.T) {
	payload := buildAmplifiedHierarchicalStore19328(64<<10, 20_000)
	ancestor := strings.Repeat("k", 64<<10)

	// CheckText (day-0 untrusted config-drive validator) must refuse cleanly with bounded allocation.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	_, err := CheckText(payload, -1)

	runtime.ReadMemStats(&after)
	if !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
		t.Fatalf("CheckText err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 48<<20 {
		t.Fatalf("CheckText allocated %d bytes (> 48 MiB)", delta)
	}

	// SyncApplyGated must stay tolerant (matching #1960/#1476/#1798 HA peer-sync
	// doctrine: never enter a permanent HA divergence loop), invoke its gate,
	// and keep all downstream show/diff paths on the synced tree strictly bounded.
	s := newTestStore(t)
	gateCalled := false
	if _, err := s.SyncApplyGated(context.Background(), payload, nil, func(_ context.Context, _ *config.Config) error {
		gateCalled = true
		return nil
	}); err != nil {
		t.Fatalf("SyncApplyGated tolerant ingress refused peer config: %v", err)
	}
	if !gateCalled {
		t.Fatal("SyncApplyGated did not invoke gate")
	}

	runtime.GC()
	runtime.ReadMemStats(&before)
	activeOut := s.ShowActiveSet()
	runtime.ReadMemStats(&after)
	if !strings.Contains(activeOut, "display set failed") {
		t.Fatalf("ShowActiveSet on synced amplified tree = %q, want bounded failure", activeOut[:min(len(activeOut), 120)])
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 8<<20 {
		t.Fatalf("ShowActiveSet allocated %d bytes (> 8 MiB)", delta)
	}

	if _, err := s.ShowRollbackSetPath(0, nil); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
		t.Fatalf("ShowRollbackSetPath(0, nil) on synced tree err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if _, err := s.ShowRollbackSetPath(0, []string{ancestor}); !errors.Is(err, config.ErrFormatSetBudgetExceeded) {
		t.Fatalf("ShowRollbackSetPath(0, path) on synced tree err=%v, want ErrFormatSetBudgetExceeded", err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if diff := s.CommitDiffSummary(); !strings.Contains(diff, "diff summary unavailable") {
		t.Fatalf("CommitDiffSummary on synced tree = %q, want unavailable message", diff)
	}
}

func TestLoadMergeAndOverrideLegitimateLargeConfigAccepted19328(t *testing.T) {
	var b strings.Builder
	b.WriteString("system {\n    host-name legit-19328;\n}\nsecurity {\n    address-book global {\n")
	for i := range 5_000 {
		fmt.Fprintf(&b, "        address a%d 10.1.%d.%d/32;\n", i, (i>>8)&0xff, i&0xff)
	}
	b.WriteString("    }\n}\n")
	legit := b.String()

	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadMergeAs("", legit); err != nil {
		t.Fatalf("legitimate hierarchical LoadMergeAs failed: %v", err)
	}
	if got := s.ShowCandidateSet(); !strings.Contains(got, "set system host-name legit-19328") ||
		!strings.Contains(got, "set security address-book global address a4999 10.1.19.135/32") {
		t.Fatalf("ShowCandidateSet missing expected merged lines")
	}
	if diff := s.CommitDiffSummary(); !strings.Contains(diff, "5001 statement(s) changed") {
		t.Fatalf("CommitDiffSummary = %q, want 5001 statement(s) changed", diff)
	}

	s2 := newTestStore(t)
	if err := s2.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s2.LoadOverride(legit); err != nil {
		t.Fatalf("legitimate hierarchical LoadOverride failed: %v", err)
	}
}
