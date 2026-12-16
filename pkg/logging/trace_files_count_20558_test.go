package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestTraceWriter_RetainsExactTotalGenerations20558 pins #20558: persistent
// traceoptions `files N` retains exactly N total on-disk files (active plus
// archives .1..(.N-1)), matching pkg/cli/monitor.go and the documented
// 10 MiB x 3 = 30 MiB default bound, and prunes any pre-existing .N excess.
func TestTraceWriter_RetainsExactTotalGenerations20558(t *testing.T) {
	cases := []struct {
		name         string
		fileCount    int
		wantMaxFiles int
	}{
		{name: "files-2", fileCount: 2, wantMaxFiles: 2},
		{name: "files-3-explicit", fileCount: 3, wantMaxFiles: 3},
		{name: "files-default-3", fileCount: 0, wantMaxFiles: config.FlowTraceDefaultFileCount},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			old := traceLogDir
			traceLogDir = dir
			defer func() { traceLogDir = old }()

			tw, err := NewTraceWriter(&config.FlowTraceoptions{
				File:      "trace.log",
				FileSize:  config.FlowTraceMinFileSize,
				FileCount: tc.fileCount,
			})
			if err != nil {
				t.Fatalf("NewTraceWriter: %v", err)
			}
			defer tw.Close()
			if tw.maxFiles != tc.wantMaxFiles {
				t.Fatalf("maxFiles = %d, want %d", tw.maxFiles, tc.wantMaxFiles)
			}

			// Plant a pre-existing excess file at .N to confirm rotation prunes it.
			excessPath := filepath.Join(dir, fmt.Sprintf("trace.log.%d", tc.wantMaxFiles))
			if err := os.WriteFile(excessPath, []byte("legacy-excess\n"), 0o600); err != nil {
				t.Fatalf("seed excess: %v", err)
			}

			// Drive enough rotations to populate every retained archive slot.
			for r := 0; r < tc.wantMaxFiles+2; r++ {
				if _, err := tw.file.WriteString(fmt.Sprintf("gen-%d\n", r)); err != nil {
					t.Fatalf("write gen %d: %v", r, err)
				}
				if err := tw.rotate(); err != nil {
					t.Fatalf("rotate %d: %v", r, err)
				}
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			var gotNames []string
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "trace.log") {
					gotNames = append(gotNames, e.Name())
				}
			}
			if len(gotNames) != tc.wantMaxFiles {
				t.Fatalf("on-disk trace files = %d (%v), want exactly %d total generations",
					len(gotNames), gotNames, tc.wantMaxFiles)
			}
			for g := 1; g < tc.wantMaxFiles; g++ {
				p := filepath.Join(dir, fmt.Sprintf("trace.log.%d", g))
				if _, err := os.Stat(p); err != nil {
					t.Fatalf("expected retained archive %s missing: %v", p, err)
				}
			}
			if _, err := os.Stat(excessPath); err == nil {
				t.Fatalf("excess archive %s still exists after rotation", excessPath)
			}
		})
	}
}
