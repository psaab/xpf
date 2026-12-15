package configstore

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestCommitDiffSummaryFallbackFidelity_19956 pins #19956: when a differing
// middle section exceeds maxExactLCSCells, CommitDiffSummary must retain the
// bounded-work multiset fallback (never quadratic) AND surface an explicit
// order-insensitive fallback notice even when multiset added/removed counts
// are zero, while preserving exact counts on small reorders and staying quiet
// on identical configs.
func TestCommitDiffSummaryFallbackFidelity_19956(t *testing.T) {
	t.Run("sequenceLineDiffDetails flags fallback only above cap", func(t *testing.T) {
		// Identical large input is exact and quiet.
		ident := makeLines16718(3000)
		d := sequenceLineDiffDetails(ident, ident)
		if d.Added != 0 || d.Removed != 0 || d.OrderInsensitive {
			t.Fatalf("identical 3000 = %+v, want {0 0 false}", d)
		}

		// Small reorder stays exact (OrderInsensitive == false).
		smallOld := []string{"deny", "allow"}
		smallNew := []string{"allow", "deny"}
		d = sequenceLineDiffDetails(smallOld, smallNew)
		if d.Added != 1 || d.Removed != 1 || d.OrderInsensitive {
			t.Fatalf("small reorder = %+v, want {1 1 false}", d)
		}

		// Oversized pure reorder sets OrderInsensitive == true with 0/0 multiset counts.
		n := 2100 // 2100*2100 = 4,410,000 > 2^22
		oldLines := makeLines16718(n)
		newLines := make([]string, n)
		for i, line := range oldLines {
			newLines[n-1-i] = line
		}
		d = sequenceLineDiffDetails(oldLines, newLines)
		if d.Added != 0 || d.Removed != 0 || !d.OrderInsensitive {
			t.Fatalf("oversized pure reorder = %+v, want {0 0 true}", d)
		}

		// Oversized reorder + 1 edit sets OrderInsensitive == true with 1/1 multiset counts.
		newLines[n/2] = "set system host-name changed-19956"
		d = sequenceLineDiffDetails(oldLines, newLines)
		if d.Added != 1 || d.Removed != 1 || !d.OrderInsensitive {
			t.Fatalf("oversized reorder+edit = %+v, want {1 1 true}", d)
		}
	})

	t.Run("CommitDiffSummary renders fallback notice on oversized reorder and stays quiet on identical", func(t *testing.T) {
		const n = 2100 // 2100*2100 > maxExactLCSCells
		build := func(reverse bool, editMid bool) *config.ConfigTree {
			children := make([]*config.Node, 0, n)
			for i := 0; i < n; i++ {
				idx := i
				if reverse {
					idx = n - 1 - i
				}
				name := fmt.Sprintf("addr-%04d", idx)
				if editMid && i == n/2 {
					name = "addr-edited-19956"
				}
				children = append(children, &config.Node{
					Keys:   []string{"address", name},
					IsLeaf: true,
				})
			}
			return &config.ConfigTree{Children: []*config.Node{
				{Keys: []string{"security"}, Children: children},
			}}
		}

		s := newTestStore(t)
		s.active = build(false, false)
		s.candidate = build(false, false)
		if got := s.CommitDiffSummary(); got != "" {
			t.Fatalf("identical large CommitDiffSummary = %q, want empty", got)
		}

		// Oversized pure reorder must NOT return empty string.
		s.candidate = build(true, false)
		got := s.CommitDiffSummary()
		if got == "" || !strings.Contains(got, "order-insensitive fallback") {
			t.Fatalf("oversized pure reorder CommitDiffSummary = %q, want order-insensitive fallback notice", got)
		}

		// Oversized reorder + edit must include counts and fallback notice.
		s.candidate = build(true, true)
		gotEdit := s.CommitDiffSummary()
		if !strings.Contains(gotEdit, "2 statement(s) changed (1 added, 1 removed") ||
			!strings.Contains(gotEdit, "order-insensitive fallback") {
			t.Fatalf("oversized reorder+edit CommitDiffSummary = %q, want counts + fallback notice", gotEdit)
		}
	})
}
