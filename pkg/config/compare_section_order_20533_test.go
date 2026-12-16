package config

import (
	"strings"
	"testing"
)

// TestFormatCompareSectionOrderDeterministic20533 verifies that when multiple
// identity-matched sibling containers change without moves or add/remove,
// FormatCompare emits [edit ...] sections deterministically in authored
// configuration order rather than Go map iteration order (#20533).
func TestFormatCompareSectionOrderDeterministic20533(t *testing.T) {
	oldCfg := `interfaces {
    ge-0/0/0 {
        description "old-0";
    }
    ge-0/0/1 {
        description "old-1";
    }
    ge-0/0/2 {
        description "old-2";
    }
    ge-0/0/3 {
        description "old-3";
    }
}
system {
    host-name old-box;
}
`
	newCfg := `interfaces {
    ge-0/0/0 {
        description "new-0";
    }
    ge-0/0/1 {
        description "new-1";
    }
    ge-0/0/2 {
        description "new-2";
    }
    ge-0/0/3 {
        description "new-3";
    }
}
system {
    host-name new-box;
}
`
	oldTree := parseHierText(t, oldCfg)
	newTree := parseHierText(t, newCfg)

	wantHeaders := []string{
		"[edit interfaces ge-0/0/0]",
		"[edit interfaces ge-0/0/1]",
		"[edit interfaces ge-0/0/2]",
		"[edit interfaces ge-0/0/3]",
		"[edit system]",
	}

	first := FormatCompare(oldTree, newTree)
	if first == "" {
		t.Fatal("expected non-empty compare diff")
	}

	pos := -1
	for _, hdr := range wantHeaders {
		idx := strings.Index(first, hdr)
		if idx < 0 {
			t.Fatalf("missing section header %q in diff:\n%s", hdr, first)
		}
		if idx <= pos {
			t.Fatalf("section header %q appeared out of authored order (idx=%d <= prev=%d):\n%s", hdr, idx, pos, first)
		}
		pos = idx
	}

	for iter := 0; iter < 50; iter++ {
		got := FormatCompare(oldTree, newTree)
		if got != first {
			t.Fatalf("iter %d: non-deterministic FormatCompare output:\ngot:\n%s\nwant:\n%s", iter, got, first)
		}
	}
}
