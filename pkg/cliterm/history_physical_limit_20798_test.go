package cliterm

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRecordHistoryEnforcesPhysicalRowLimit20798 verifies #20798:
// retention must bound physical on-disk rows at maxPersistedHistoryLines even
// when previously accepted benign context-dependent lines (such as a GRE
// tunnel key edit) are conservatively excluded by ReadHistorySeed on recall.
func TestRecordHistoryEnforcesPhysicalRowLimit20798(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")

	// Seed 9,999 plain show lines plus 1 benign GRE tunnel key edit (accepted
	// by live RecordHistoryLineAt under interfaces gr-0/0/0 unit 0 tunnel,
	// omitted from conservative ReadHistorySeed recall).
	var b strings.Builder
	for i := 0; i < maxPersistedHistoryLines-1; i++ {
		fmt.Fprintf(&b, "show version %d\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("seed history: %v", err)
	}

	greKeyLine := "set key 42"
	if err := RecordHistoryLineAt([]string{"interfaces", "gr-0/0/0", "unit", "0", "tunnel"}, path, greKeyLine); err != nil {
		t.Fatalf("RecordHistoryLineAt(gre key): %v", err)
	}

	// Recording one more show line pushes physical rows to 10,001 and must
	// compact back to maxPersistedHistoryLines (10,000), not append to 10,001.
	if err := RecordHistoryLine(path, "show interfaces terse"); err != nil {
		t.Fatalf("RecordHistoryLine(show): %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read history: %v", err)
	}
	var physical []string
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(ln) != "" {
			physical = append(physical, ln)
		}
	}
	if len(physical) != maxPersistedHistoryLines {
		t.Fatalf("physical row count = %d, want %d (#20798)", len(physical), maxPersistedHistoryLines)
	}
	if physical[0] != "show version 1" {
		t.Fatalf("oldest retained physical line = %q, want %q", physical[0], "show version 1")
	}
	if physical[len(physical)-1] != "show interfaces terse" {
		t.Fatalf("newest retained physical line = %q, want %q", physical[len(physical)-1], "show interfaces terse")
	}

	// Conservative recall must still omit the generic `set key 42` line.
	seed, err := ReadHistorySeed(path)
	if err != nil {
		t.Fatalf("ReadHistorySeed: %v", err)
	}
	for _, ln := range seed {
		if ln == greKeyLine {
			t.Fatalf("ReadHistorySeed must still omit %q from conservative recall", greKeyLine)
		}
	}
	if len(seed) != maxPersistedHistoryLines-1 {
		t.Fatalf("recalled seed len = %d, want %d", len(seed), maxPersistedHistoryLines-1)
	}
}
