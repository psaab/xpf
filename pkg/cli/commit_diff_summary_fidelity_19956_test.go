package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func buildOversizedAddressBookConfig19956(n int, reverse bool) string {
	var b strings.Builder
	b.WriteString("security {\n    address-book {\n        global {\n")
	for i := 0; i < n; i++ {
		idx := i
		if reverse {
			idx = n - 1 - i
		}
		fmt.Fprintf(&b, "            address addr-%04d 10.%d.%d.1/32;\n", idx, (idx/250)%250, idx%250)
	}
	b.WriteString("        }\n    }\n}\n")
	return b.String()
}

// TestCLICommitOversizedReorderSurfacesFallbackNotice_19956 pins #19956 on the
// CLI commit transport: an oversized pure reorder must print the
// order-insensitive fallback notice instead of bare "commit complete", while an
// identical no-op commit remains quiet ("commit complete").
func TestCLICommitOversizedReorderSurfacesFallbackNotice_19956(t *testing.T) {
	const n = 2100 // 2100*2100 = 4,410,000 > maxExactLCSCells (2^22)
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	fwd := buildOversizedAddressBookConfig19956(n, false)
	rev := buildOversizedAddressBookConfig19956(n, true)

	if err := store.LoadOverride(fwd); err != nil {
		t.Fatalf("LoadOverride fwd: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit baseline: %v", err)
	}

	c := &CLI{store: store}
	c.commitFn = func(_ context.Context, comment string) (*config.Config, error) {
		return store.CommitWithDescription(comment)
	}

	// 1. Oversized pure reorder must surface the order-insensitive fallback notice.
	if err := store.LoadOverride(rev); err != nil {
		t.Fatalf("LoadOverride rev: %v", err)
	}
	var commitErr error
	out := captureStdout(t, func() {
		commitErr = c.handleCommit(nil)
	})
	if commitErr != nil {
		t.Fatalf("CLI handleCommit oversized reorder: %v", commitErr)
	}
	if !strings.Contains(out, "order-insensitive fallback") {
		t.Fatalf("CLI commit output = %q, want order-insensitive fallback notice", out)
	}

	// 2. Identical commit must remain quiet ("commit complete" with no summary).
	var noopErr error
	noopOut := captureStdout(t, func() {
		noopErr = c.handleCommit(nil)
	})
	if noopErr != nil {
		t.Fatalf("CLI handleCommit identical: %v", noopErr)
	}
	if strings.TrimSpace(noopOut) != "commit complete" {
		t.Fatalf("CLI identical commit output = %q, want plain %q", noopOut, "commit complete")
	}
}
