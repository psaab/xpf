package config

import (
	"errors"
	"strings"
	"testing"
)

// TestRenameCopyIntoOwnSubtreeRejected20599 pins #20599: renaming (or copying)
// a node into itself or one of its own descendants must fail before mutation
// rather than detaching the subtree from the root.
func TestRenameCopyIntoOwnSubtreeRejected20599(t *testing.T) {
	build := func() *ConfigTree {
		return parseHierText(t, `
policy-options {
    policy-statement blue {
        term t1 {
            then accept;
        }
    }
    policy-statement green {
        term old {
            then reject;
        }
    }
}`)
	}

	t.Run("rename direct self-subtree", func(t *testing.T) {
		tree := build()
		before := tree.Format()
		err := tree.RenamePath(
			[]string{"policy-options", "policy-statement", "blue"},
			[]string{"policy-options", "policy-statement", "blue", "term", "red"},
		)
		if err == nil {
			t.Fatal("RenamePath into own child succeeded; expected error (#20599)")
		}
		if !strings.Contains(err.Error(), "own subtree") {
			t.Fatalf("error = %q, want 'own subtree'", err)
		}
		if got := tree.Format(); got != before {
			t.Fatalf("failed rename mutated tree:\nbefore:\n%s\nafter:\n%s", before, got)
		}
	})

	t.Run("rename deeper self-subtree", func(t *testing.T) {
		tree := build()
		before := tree.Format()
		err := tree.RenamePath(
			[]string{"policy-options", "policy-statement", "blue"},
			[]string{"policy-options", "policy-statement", "blue", "term", "t1", "term", "nested"},
		)
		if err == nil {
			t.Fatal("RenamePath into deeper descendant succeeded; expected error (#20599)")
		}
		if got := tree.Format(); got != before {
			t.Fatalf("failed deep rename mutated tree:\nbefore:\n%s\nafter:\n%s", before, got)
		}
	})

	t.Run("copy into own subtree rejected", func(t *testing.T) {
		tree := build()
		before := tree.Format()
		err := tree.CopyPath(
			[]string{"policy-options", "policy-statement", "blue"},
			[]string{"policy-options", "policy-statement", "blue", "term", "red"},
		)
		if err == nil {
			t.Fatal("CopyPath into own subtree succeeded; expected error (#20599)")
		}
		if got := tree.Format(); got != before {
			t.Fatalf("failed copy mutated tree:\nbefore:\n%s\nafter:\n%s", before, got)
		}
	})

	t.Run("sibling move succeeds", func(t *testing.T) {
		tree := build()
		if err := tree.RenamePath(
			[]string{"policy-options", "policy-statement", "green", "term", "old"},
			[]string{"policy-options", "policy-statement", "blue", "term", "moved"},
		); err != nil {
			t.Fatalf("sibling term rename failed: %v", err)
		}
		out := tree.Format()
		if !strings.Contains(out, "term moved") || strings.Contains(out, "term old") {
			t.Fatalf("unexpected tree after sibling move:\n%s", out)
		}
	})
}

// TestTruncatedDestinationParentAmbiguousRejected20650 pins #20650: a
// truncated destination parent that matches multiple named siblings equally
// must fail with ErrAmbiguousPath in both sibling orders rather than silently
// choosing the first sibling.
func TestTruncatedDestinationParentAmbiguousRejected20650(t *testing.T) {
	orders := []struct {
		name string
		text string
	}{
		{
			name: "blue-before-green",
			text: `
policy-options {
    policy-statement blue {
        term t1 {
            then accept;
        }
    }
    policy-statement green {
        term old {
            then reject;
        }
    }
}`,
		},
		{
			name: "green-before-blue",
			text: `
policy-options {
    policy-statement green {
        term old {
            then reject;
        }
    }
    policy-statement blue {
        term t1 {
            then accept;
        }
    }
}`,
		},
	}

	for _, tc := range orders {
		t.Run(tc.name+"/copy", func(t *testing.T) {
			tree := parseHierText(t, tc.text)
			before := tree.Format()
			err := tree.CopyPath(
				[]string{"policy-options", "policy-statement", "green", "term", "old"},
				[]string{"policy-options", "policy-statement", "term", "red"},
			)
			if err == nil {
				t.Fatalf("CopyPath with ambiguous truncated destination parent succeeded (%s)", tc.name)
			}
			if !errors.Is(err, ErrAmbiguousPath) {
				t.Fatalf("error = %v, want ErrAmbiguousPath", err)
			}
			if got := tree.Format(); got != before {
				t.Fatalf("failed copy mutated tree:\nbefore:\n%s\nafter:\n%s", before, got)
			}
		})

		t.Run(tc.name+"/rename", func(t *testing.T) {
			tree := parseHierText(t, tc.text)
			before := tree.Format()
			err := tree.RenamePath(
				[]string{"policy-options", "policy-statement", "green", "term", "old"},
				[]string{"policy-options", "policy-statement", "term", "red"},
			)
			if err == nil {
				t.Fatalf("RenamePath with ambiguous truncated destination parent succeeded (%s)", tc.name)
			}
			if !errors.Is(err, ErrAmbiguousPath) {
				t.Fatalf("error = %v, want ErrAmbiguousPath", err)
			}
			if got := tree.Format(); got != before {
				t.Fatalf("failed rename mutated tree:\nbefore:\n%s\nafter:\n%s", before, got)
			}
		})
	}

	t.Run("controls-full-bare-and-unique-prefix", func(t *testing.T) {
		tree := parseHierText(t, orders[0].text)
		// Full destination parent succeeds.
		if err := tree.CopyPath(
			[]string{"policy-options", "policy-statement", "green", "term", "old"},
			[]string{"policy-options", "policy-statement", "blue", "term", "red"},
		); err != nil {
			t.Fatalf("full destination copy failed: %v", err)
		}
		// Legal bare destination succeeds.
		if err := tree.CopyPath(
			[]string{"policy-options", "policy-statement", "green", "term", "old"},
			[]string{"term", "barecopy"},
		); err != nil {
			t.Fatalf("bare destination copy failed: %v", err)
		}
		// Unique prefix parent (only one policy-statement) still succeeds.
		uniqueTree := parseHierText(t, `
policy-options {
    policy-statement solo {
        term old {
            then reject;
        }
    }
}`)
		if err := uniqueTree.CopyPath(
			[]string{"policy-options", "policy-statement", "solo", "term", "old"},
			[]string{"policy-options", "policy-statement", "term", "red"},
		); err != nil {
			t.Fatalf("unique prefix destination copy failed: %v", err)
		}
	})
}
