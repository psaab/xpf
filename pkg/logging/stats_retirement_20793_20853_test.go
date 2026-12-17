package logging

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestSyslogDropAccumulatorEvictsFinalizedClients20793 verifies #20793:
// retiring and closing many distinct initialized SyslogClient instances for
// the same destination collapses them into one summed destination row while
// evicting finalized client pointers from foldedByClient so closed clients and
// their 128-slot queues are not retained for daemon lifetime. Reinstalling an
// unclosed client pointer still deduplicates properly.
func TestSyslogDropAccumulatorEvictsFinalizedClients20793(t *testing.T) {
	var acc syslogDropAccumulator
	var pending retiredPending

	const numClients = 50
	for i := 0; i < numClients; i++ {
		c := &SyslogClient{
			remoteAddr: "192.0.2.10:514",
			protocol:   "udp",
		}
		// Simulate nonzero pre-close drops and mark writer finalized via Close.
		c.droppedWrites.Add(3)
		c.droppedDials.Add(1)
		acc.retire("security", c)
		pending.record("security", c)
		c.Close()
		// Two folds: pass 1 captures any close delta, pass 2 sees final+stable and evicts.
		pending.foldInto(&acc)
		pending.foldInto(&acc)
	}

	if got := len(pending); got != 0 {
		t.Fatalf("pending count after finalization = %d, want 0", got)
	}
	if got := len(acc.foldedByClient); got != 0 {
		t.Fatalf("foldedByClient retained %d finalized clients, want 0", got)
	}
	merged := acc.merge(nil)
	if len(merged) != 1 {
		t.Fatalf("merged rows = %d (%+v), want 1 summed destination row", len(merged), merged)
	}
	if merged[0].Writes != numClients*3 || merged[0].Dials != numClients {
		t.Fatalf("summed retired totals = %+v, want Writes=%d Dials=%d", merged[0], numClients*3, numClients)
	}

	// Control: unclosed client retired and reinstalled still deduplicates.
	reused := &SyslogClient{remoteAddr: "192.0.2.11:514", protocol: "udp"}
	reused.droppedWrites.Add(7)
	acc.retire("security", reused)
	pending.record("security", reused)
	pending.foldInto(&acc) // not final -> stays in foldedByClient
	if _, ok := acc.foldedByClient[reused]; !ok {
		t.Fatal("unclosed retired client unexpectedly evicted from foldedByClient")
	}
	acc.forgetClient(reused)
	pending.recordForget(reused)
	mergedAfterReinstall := acc.merge([]SyslogDropStat{syslogDropsFromClient("security", reused)})
	var found bool
	for _, row := range mergedAfterReinstall {
		if row.RemoteAddr == "192.0.2.11:514" {
			found = true
			if row.Writes != 7 {
				t.Fatalf("reinstalled client Writes = %d, want 7 (no double-count)", row.Writes)
			}
		}
	}
	if !found {
		t.Fatal("reinstalled client row missing from merged stats")
	}
}

// TestTraceWriterStatsCapturesPostEvictionCallbackDrop20853 verifies #20853:
// if a callback loaded the old TraceWriter pointer before disable, then Close,
// FoldPending, and two Snapshot calls evict the finalized writer from pending
// and foldedByWriter, resuming the callback must still record exactly one
// additional DroppedWrites in subsequent Snapshot calls.
func TestTraceWriterStatsCapturesPostEvictionCallbackDrop20853(t *testing.T) {
	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	tw, err := NewTraceWriter(&config.FlowTraceoptions{
		File:      "evict-drop.log",
		FileSize:  config.FlowTraceMinFileSize,
		FileCount: 2,
		Flags:     []string{"basic-datapath"},
	})
	if err != nil {
		t.Fatalf("NewTraceWriter: %v", err)
	}

	var ptr atomic.Pointer[TraceWriter]
	var tracker TraceWriterStatsTracker
	tracker.Swap(&ptr, tw)

	// Callback loads old pointer before disable and pauses.
	loaded := ptr.Load()
	if loaded != tw {
		t.Fatalf("loaded = %p, want %p", loaded, tw)
	}

	// Disable tracing: swap to nil, close old writer, fold pending, and take
	// two snapshots so the two-pass #19508 grace evicts tw completely.
	old := tracker.Swap(&ptr, nil)
	old.Close()
	tracker.FoldPending()
	_ = tracker.Snapshot(&ptr)
	before := tracker.Snapshot(&ptr)

	tracker.mu.Lock()
	pendingLen := len(tracker.pending)
	foldedLen := len(tracker.retired.foldedByWriter)
	tracker.mu.Unlock()
	if pendingLen != 0 || foldedLen != 0 {
		t.Fatalf("expected writer evicted after two snapshots: pending=%d folded=%d", pendingLen, foldedLen)
	}

	var dropsBefore uint64
	for _, row := range before {
		dropsBefore += row.DroppedWrites
	}

	// Resume the paused callback against the evicted closed writer.
	loaded.HandleEvent(EventRecord{
		Time:     time.Now(),
		Type:     "SESSION_OPEN",
		Action:   "PERMIT",
		Protocol: "tcp",
		SrcAddr:  "10.0.0.1:1234",
		DstAddr:  "10.0.0.2:80",
	}, nil)

	after := tracker.Snapshot(&ptr)
	var dropsAfter uint64
	for _, row := range after {
		if row.Sink == AuditLogSinkFlowTrace {
			dropsAfter += row.DroppedWrites
		}
	}
	if dropsAfter != dropsBefore+1 {
		t.Fatalf("post-eviction callback drop count = %d (before=%d), want %d (rows=%+v)",
			dropsAfter, dropsBefore, dropsBefore+1, after)
	}
}
