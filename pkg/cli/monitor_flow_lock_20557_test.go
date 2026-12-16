package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

// TestMonitorFlowAdvisoryLockCoordination20557 verifies #20557 advisory lock
// coordination between console `monitor security flow start` and persistent
// `logging.TraceWriter` even without shared config-store visibility:
//   - when a live logging.TraceWriter holds flow.log, console start on
//     flow.log or flow.log.1 fails with logging.ErrTraceFileLocked and leaves
//     the persistent writer's file intact;
//   - when console monitor holds console.log, logging.NewTraceWriter on
//     console.log or console.log.1 fails with logging.ErrTraceFileLocked;
//   - once console stop returns, the advisory lock is already released and
//     logging.NewTraceWriter acquires console.log cleanly.
func TestMonitorFlowAdvisoryLockCoordination20557(t *testing.T) {
	dir := t.TempDir()
	origCLIDir := traceLogDir
	traceLogDir = dir
	t.Cleanup(func() { traceLogDir = origCLIDir })
	restoreLogDir := logging.SetTraceLogDirForTest(dir)
	t.Cleanup(restoreLogDir)

	t.Run("persistent_writer_blocks_console_monitor_even_without_store", func(t *testing.T) {
		tw, err := logging.NewTraceWriter(&config.FlowTraceoptions{
			File:      "live-persist.log",
			FileSize:  config.FlowTraceMinFileSize,
			FileCount: 2,
			Flags:     []string{"basic-datapath"},
		})
		if err != nil {
			t.Fatalf("NewTraceWriter: %v", err)
		}
		defer tw.Close()
		tw.HandleEvent(logging.EventRecord{
			Type: "SESSION_OPEN", Action: "PERMIT", Protocol: "tcp",
			SrcAddr: "10.0.0.1:1234", DstAddr: "10.0.0.2:80",
		}, nil)
		tw.SyncForTest()

		for _, target := range []string{"live-persist.log", "live-persist.log.1"} {
			c := &CLI{eventBuf: logging.NewEventBuffer(16)} // nil store on purpose
			c.monitorFlow = newMonitorFlowState()
			c.monitorFlow.filename = target
			c.monitorFlow.filters["f1"] = &monitorFlowFilter{Name: "f1", Protocol: "tcp"}

			err := c.handleMonitorSecurityFlowStart()
			if !errors.Is(err, logging.ErrTraceFileLocked) {
				_ = c.handleMonitorSecurityFlowStop()
				t.Fatalf("handleMonitorSecurityFlowStart(%q) err = %v, want ErrTraceFileLocked", target, err)
			}
			if c.monitorFlow.active {
				t.Fatalf("monitorFlow remained active after lock refusal on %q", target)
			}
		}

		data, err := os.ReadFile(filepath.Join(dir, "live-persist.log"))
		if err != nil || !strings.Contains(string(data), "SESSION_OPEN") {
			t.Fatalf("persistent trace file disturbed: err=%v data=%q", err, string(data))
		}
	})

	t.Run("console_monitor_blocks_persistent_writer_and_releases_on_stop", func(t *testing.T) {
		c := &CLI{eventBuf: logging.NewEventBuffer(16)}
		c.monitorFlow = newMonitorFlowState()
		c.monitorFlow.filename = "console-active.log"
		c.monitorFlow.filters["f1"] = &monitorFlowFilter{Name: "f1", Protocol: "tcp"}

		if err := c.handleMonitorSecurityFlowStart(); err != nil {
			t.Fatalf("handleMonitorSecurityFlowStart: %v", err)
		}

		for _, target := range []string{"console-active.log", "console-active.log.1"} {
			if tw, err := logging.NewTraceWriter(&config.FlowTraceoptions{File: target}); !errors.Is(err, logging.ErrTraceFileLocked) {
				if tw != nil {
					tw.Close()
				}
				_ = c.handleMonitorSecurityFlowStop()
				t.Fatalf("NewTraceWriter(%q) while console monitor active: err=%v, want ErrTraceFileLocked", target, err)
			}
		}

		// Stop must synchronously wait for writer.close() to release the lock.
		if err := c.handleMonitorSecurityFlowStop(); err != nil {
			t.Fatalf("handleMonitorSecurityFlowStop: %v", err)
		}

		tw, err := logging.NewTraceWriter(&config.FlowTraceoptions{File: "console-active.log"})
		if err != nil {
			t.Fatalf("NewTraceWriter after console stop failed: %v", err)
		}
		tw.Close()
	})

	t.Run("console_rejects_reserved_lock_prefix", func(t *testing.T) {
		c := &CLI{eventBuf: logging.NewEventBuffer(16)}
		for _, bad := range []string{
			logging.TraceLockFilePrefix + "flow.log",
			logging.TraceLockFilePrefix + "flow.log.1",
		} {
			out := captureStdout(t, func() {
				_ = c.handleMonitorSecurityFlowFile([]string{bad})
			})
			if !strings.Contains(out, "reserved lock prefix") {
				t.Fatalf("handleMonitorSecurityFlowFile(%q) stdout = %q, want reserved-prefix rejection", bad, out)
			}
			if c.monitorFlow.filename != "" {
				t.Fatalf("reserved-prefix filename %q was stored in monitorFlow", bad)
			}
			if f, _, err := openTraceFile(bad); err == nil {
				_ = f.Close()
				t.Fatalf("openTraceFile(%q) succeeded, want reserved-prefix rejection", bad)
			}
		}
	})
}
