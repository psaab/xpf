package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/logging"
)

// TestMonitorFlowRefusesCommittedTraceoptionsCollision20557 verifies #20557:
//   - `monitor security flow file <name>` rejects a filename colliding with the
//     committed `security flow traceoptions file` (or its `.N` archive names);
//   - `monitor security flow start` re-checks before opening so a filename set
//     before committing traceoptions cannot open or rotate the persistent file;
//   - a running traceWriter's beforeRotate hook blocks rotation if traceoptions
//     was committed onto the same basename mid-run, leaving the persistent file
//     discoverable at its pathname rather than unlinked;
//   - distinct filenames remain allowed and rotate normally.
func TestMonitorFlowRefusesCommittedTraceoptionsCollision20557(t *testing.T) {
	dir := t.TempDir()
	origDir := traceLogDir
	traceLogDir = dir
	t.Cleanup(func() { traceLogDir = origDir })

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
security {
    flow {
        traceoptions {
            file persistent-flow.log;
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Simulate an existing persistent trace file on disk.
	persistPath := filepath.Join(dir, "persistent-flow.log")
	if err := os.WriteFile(persistPath, []byte("persistent-audit-record\n"), 0o600); err != nil {
		t.Fatalf("seed persistent file: %v", err)
	}

	t.Run("file_command_rejects_exact_and_archive_collision", func(t *testing.T) {
		c := &CLI{store: store, eventBuf: logging.NewEventBuffer(16)}
		for _, bad := range []string{"persistent-flow.log", "persistent-flow.log.1"} {
			if err := c.handleMonitorSecurityFlowFile([]string{bad}); err == nil {
				t.Fatalf("handleMonitorSecurityFlowFile(%q) = nil, want collision error", bad)
			}
			if c.monitorFlow.filename != "" {
				t.Fatalf("colliding filename %q was stored in monitorFlow", bad)
			}
		}
	})

	t.Run("start_rechecks_and_refuses_preconfigured_colliding_name", func(t *testing.T) {
		c := &CLI{store: store, eventBuf: logging.NewEventBuffer(16)}
		c.monitorFlow = newMonitorFlowState()
		c.monitorFlow.filename = "persistent-flow.log"
		c.monitorFlow.filters["f1"] = &monitorFlowFilter{Name: "f1", Protocol: "tcp"}

		err := c.handleMonitorSecurityFlowStart()
		if err == nil {
			t.Fatal("handleMonitorSecurityFlowStart allowed colliding filename; want error")
		}
		if !strings.Contains(err.Error(), "collides") {
			t.Fatalf("unexpected error = %v, want collision notice", err)
		}
		if c.monitorFlow.active {
			t.Fatal("monitorFlow stayed active after collision refusal")
		}
	})

	t.Run("midrun_rotation_blocked_preserving_persistent_inode", func(t *testing.T) {
		c := &CLI{store: store}
		f, _, err := openTraceFile("persistent-flow.log")
		if err != nil {
			t.Fatalf("openTraceFile: %v", err)
		}
		w := newTraceWriter("persistent-flow.log", f, 10, 2)
		w.maxSize = 10 // force rotation check on next write
		w.beforeRotate = func() error {
			return c.checkTraceFileCollisionWithTraceoptions("persistent-flow.log")
		}
		defer w.close()

		if err := w.writeLine("line-that-would-trigger-rotation"); err == nil {
			t.Fatal("writeLine rotated despite traceoptions collision; want error")
		}
		data, err := os.ReadFile(persistPath)
		if err != nil {
			t.Fatalf("persistent file missing after blocked rotation: %v", err)
		}
		if !strings.Contains(string(data), "persistent-audit-record") {
			t.Fatalf("persistent audit record lost: %q", string(data))
		}
		if _, err := os.Stat(persistPath + ".1"); !os.IsNotExist(err) {
			t.Fatalf("blocked rotation created archive %s.1", persistPath)
		}
	})

	t.Run("distinct_filename_succeeds_and_leaves_persistent_file_untouched", func(t *testing.T) {
		c := &CLI{store: store, eventBuf: logging.NewEventBuffer(16)}
		if err := c.handleMonitorSecurityFlowFile([]string{"console-only.log"}); err != nil {
			t.Fatalf("handleMonitorSecurityFlowFile(console-only.log): %v", err)
		}
		if c.monitorFlow.filename != "console-only.log" {
			t.Fatalf("filename = %q, want console-only.log", c.monitorFlow.filename)
		}
		data, err := os.ReadFile(persistPath)
		if err != nil || !strings.Contains(string(data), "persistent-audit-record") {
			t.Fatalf("persistent file disturbed: err=%v data=%q", err, string(data))
		}
	})
}
