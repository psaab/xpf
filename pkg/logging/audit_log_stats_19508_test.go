package logging

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func triggerLocalQueueDrops19508(t *testing.T, lw *LocalLogWriter, wantDrops int) {
	t.Helper()
	// Hold lw.mu so the async writer goroutine blocks on its first item, then
	// fill the bounded channel and trigger wantDrops overflow drops.
	lw.mu.Lock()
	var dropped int
	for i := 0; i < auditQueueDepth+wantDrops+64 && dropped < wantDrops; i++ {
		if !lw.SendFromEventReader(SyslogInfo, "queue-burst") {
			dropped++
		}
	}
	lw.mu.Unlock()
	lw.SyncForTest()
	if dropped < wantDrops {
		t.Fatalf("triggered %d queue drops, want %d", dropped, wantDrops)
	}
}

func triggerLocalRotationFailure19508(t *testing.T, lw *LocalLogWriter, path string) {
	t.Helper()
	// Plant non-empty directories at <path>.1 and <path>.2 so generation shift
	// (.1 -> .2) AND active rename (path -> .1) fail even when running as root.
	for _, suffix := range []string{".1", ".2", ".3"} {
		blocker := path + suffix
		if err := os.MkdirAll(blocker, 0o700); err != nil {
			t.Fatalf("mkdir blocker %s: %v", blocker, err)
		}
		if err := os.WriteFile(filepath.Join(blocker, "keep"), []byte("x"), 0o600); err != nil {
			t.Fatalf("write blocker sentinel %s: %v", blocker, err)
		}
	}
	before := lw.FailedRotations()
	if err := lw.Send(SyslogInfo, "trigger-rotation-failure-line"); err != nil {
		t.Fatalf("Send should still write before rotate fails: %v", err)
	}
	if got := lw.FailedRotations(); got <= before {
		t.Fatalf("FailedRotations = %d, want > %d", got, before)
	}
	for _, suffix := range []string{".1", ".2", ".3"} {
		_ = os.RemoveAll(path + suffix)
	}
}

func triggerLocalWedgeRecovery19508(t *testing.T, lw *LocalLogWriter) {
	t.Helper()
	oldBackoff := reopenBackoff9118
	reopenBackoff9118 = 0
	t.Cleanup(func() { reopenBackoff9118 = oldBackoff })

	// Simulate a post-failed-reopen wedge (file == nil, closed == false).
	lw.mu.Lock()
	if lw.file != nil {
		_ = lw.file.Close()
		lw.file = nil
	}
	lw.mu.Unlock()

	before := lw.RecoveredWrites()
	if err := lw.Send(SyslogInfo, "recover-wedge"); err != nil {
		t.Fatalf("Send after wedge should recover: %v", err)
	}
	if got := lw.RecoveredWrites(); got != before+1 {
		t.Fatalf("RecoveredWrites = %d, want %d", got, before+1)
	}
}

func TestLocalLogStatsCumulativeAcrossReplaceAndSet19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security.log")
	er := NewEventReader(nil, nil)

	if got := (*EventReader)(nil).LocalLogStats(); got != nil {
		t.Fatalf("nil EventReader LocalLogStats = %v, want nil", got)
	}
	if got := er.LocalLogStats(); got != nil {
		t.Fatalf("empty EventReader LocalLogStats = %v, want nil", got)
	}

	lw1, err := NewLocalLogWriter(LocalLogConfig{Path: path, MaxSize: 16, MaxFiles: 3})
	if err != nil {
		t.Fatalf("NewLocalLogWriter 1: %v", err)
	}
	er.ReplaceLocalWriters([]*LocalLogWriter{lw1})

	// Drive all four counter classes on generation 1.
	triggerLocalRotationFailure19508(t, lw1, path)
	// Raise maxSize before filling the 4096-deep async queue so draining it
	// does not trigger 4096 rotations.
	lw1.mu.Lock()
	lw1.maxSize = 10 * 1024 * 1024
	lw1.mu.Unlock()
	triggerLocalWedgeRecovery19508(t, lw1)
	triggerLocalQueueDrops19508(t, lw1, 3)

	// Also force a direct write drop (close underlying fd while still open).
	lw1.mu.Lock()
	_ = lw1.file.Close()
	lw1.mu.Unlock()
	_ = lw1.Send(SyslogInfo, "bad-fd-drop")

	gen1Drops := lw1.DroppedWrites()
	gen1Queue := lw1.QueueDrops()
	gen1Rot := lw1.FailedRotations()
	gen1Rec := lw1.RecoveredWrites()
	if gen1Drops < 4 || gen1Queue < 3 || gen1Rot == 0 || gen1Rec != 1 {
		t.Fatalf("gen1 premise failed: drops=%d queue=%d rot=%d rec=%d", gen1Drops, gen1Queue, gen1Rot, gen1Rec)
	}

	got := er.LocalLogStats()
	if len(got) != 1 {
		t.Fatalf("live stats rows = %d, want 1 (%+v)", len(got), got)
	}
	if got[0].Sink != AuditLogSinkSecurityLog || got[0].Path != path ||
		got[0].DroppedWrites != gen1Drops || got[0].QueueDrops != gen1Queue ||
		got[0].FailedRotations != gen1Rot || got[0].RecoveredWrites != gen1Rec {
		t.Fatalf("live stats = %+v, want drops=%d queue=%d rot=%d rec=%d",
			got[0], gen1Drops, gen1Queue, gen1Rot, gen1Rec)
	}

	// Replace with generation 2 on the same path (simulating identical-config commit).
	lw2, err := NewLocalLogWriter(LocalLogConfig{Path: path, MaxSize: 10 * 1024 * 1024, MaxFiles: 3})
	if err != nil {
		t.Fatalf("NewLocalLogWriter 2: %v", err)
	}
	er.ReplaceLocalWriters([]*LocalLogWriter{lw2})

	// Retired generation 1 counts must survive intact on the single row.
	gotAfterSwap := er.LocalLogStats()
	if len(gotAfterSwap) != 1 {
		t.Fatalf("after swap rows = %d, want 1 (%+v)", len(gotAfterSwap), gotAfterSwap)
	}
	if gotAfterSwap[0].DroppedWrites < gen1Drops ||
		gotAfterSwap[0].QueueDrops != gen1Queue ||
		gotAfterSwap[0].FailedRotations != gen1Rot ||
		gotAfterSwap[0].RecoveredWrites != gen1Rec {
		t.Fatalf("counters regressed across ReplaceLocalWriters: got %+v, want >= gen1 (%d/%d/%d/%d)",
			gotAfterSwap[0], gen1Drops, gen1Queue, gen1Rot, gen1Rec)
	}
	baseAfterGen1 := gotAfterSwap[0]

	// Add new drops and recoveries on generation 2.
	triggerLocalWedgeRecovery19508(t, lw2)
	triggerLocalQueueDrops19508(t, lw2, 2)

	gotGen2 := er.LocalLogStats()
	if len(gotGen2) != 1 {
		t.Fatalf("gen2 rows = %d, want 1 (%+v)", len(gotGen2), gotGen2)
	}
	if gotGen2[0].DroppedWrites != baseAfterGen1.DroppedWrites+lw2.DroppedWrites() ||
		gotGen2[0].QueueDrops != baseAfterGen1.QueueDrops+lw2.QueueDrops() ||
		gotGen2[0].RecoveredWrites != baseAfterGen1.RecoveredWrites+lw2.RecoveredWrites() {
		t.Fatalf("gen2 cumulative mismatch: got %+v, base=%+v, live=(%d/%d/%d)",
			gotGen2[0], baseAfterGen1, lw2.DroppedWrites(), lw2.QueueDrops(), lw2.RecoveredWrites())
	}

	// Disable event mode: retired non-zero row must persist, while a clean
	// zero-drop writer on another path must NOT leave a phantom zero row.
	cleanPath := filepath.Join(dir, "clean.log")
	cleanLW, err := NewLocalLogWriter(LocalLogConfig{Path: cleanPath})
	if err != nil {
		t.Fatalf("NewLocalLogWriter clean: %v", err)
	}
	er.ReplaceLocalWriters([]*LocalLogWriter{cleanLW})
	er.ReplaceLocalWriters(nil)

	gotDisabled := er.LocalLogStats()
	if len(gotDisabled) != 1 || gotDisabled[0].Path != path {
		t.Fatalf("after disable rows = %+v, want single historical row for %q", gotDisabled, path)
	}
	if gotDisabled[0].DroppedWrites != gotGen2[0].DroppedWrites ||
		gotDisabled[0].QueueDrops != gotGen2[0].QueueDrops ||
		gotDisabled[0].FailedRotations != gotGen2[0].FailedRotations ||
		gotDisabled[0].RecoveredWrites != gotGen2[0].RecoveredWrites {
		t.Fatalf("after disable counts changed: got %+v, want %+v", gotDisabled[0], gotGen2[0])
	}
}

func TestLocalLogStatsFoldsPostRetireCloseDrainFailures19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "drain.log")
	er := NewEventReader(nil, nil)

	lw, err := NewLocalLogWriter(LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	er.SetLocalWriters([]*LocalLogWriter{lw})

	// Hold lw.mu, break the underlying fd so queued writes will fail during
	// Close's async drain, and enqueue 4 lines before retiring.
	lw.mu.Lock()
	_ = lw.file.Close()
	for i := 0; i < 4; i++ {
		if !lw.SendFromEventReader(SyslogInfo, "queued-for-drain-failure") {
			t.Fatalf("enqueue %d unexpectedly failed", i)
		}
	}

	// Retire via SetLocalWriters(nil) BEFORE Close (counts are still 0 at retire).
	er.SetLocalWriters(nil)
	if got := er.LocalLogStats(); len(got) != 0 {
		t.Fatalf("before drain expected 0 rows, got %+v", got)
	}

	// Release lw.mu and Close: async.stop drains all 4 queued lines, each fails
	// on the closed fd and bumps DroppedWrites to 4.
	lw.mu.Unlock()
	_ = lw.Close()

	if got := lw.DroppedWrites(); got != 4 {
		t.Fatalf("premise: lw.DroppedWrites after Close = %d, want 4", got)
	}

	// Repeated stats calls must fold the 4 post-retire drain drops exactly once.
	for call := 1; call <= 3; call++ {
		stats := er.LocalLogStats()
		if len(stats) != 1 || stats[0].DroppedWrites != 4 {
			t.Fatalf("call %d: LocalLogStats = %+v, want 1 row with DroppedWrites=4", call, stats)
		}
	}
}

func TestLocalLogStatsReinstallAndRetainNoDoubleCount19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reinstall.log")
	er := NewEventReader(nil, nil)

	lw, err := NewLocalLogWriter(LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	t.Cleanup(func() { _ = lw.Close() })

	er.SetLocalWriters([]*LocalLogWriter{lw})
	triggerLocalQueueDrops19508(t, lw, 2)
	want := lw.DroppedWrites()

	// Retire without closing, scrape once, then reinstall same pointer.
	er.SetLocalWriters(nil)
	if got := er.LocalLogStats(); len(got) != 1 || got[0].DroppedWrites != want {
		t.Fatalf("after retire: %+v, want %d", got, want)
	}
	er.SetLocalWriters([]*LocalLogWriter{lw})
	if got := er.LocalLogStats(); len(got) != 1 || got[0].DroppedWrites != want {
		t.Fatalf("after reinstall double-counted: %+v, want %d", got, want)
	}

	// Retaining the same writer across ReplaceLocalWriters must NOT close it
	// or double-count it.
	er.ReplaceLocalWriters([]*LocalLogWriter{lw})
	if lw.CountsFinal() {
		t.Fatal("ReplaceLocalWriters closed a retained writer")
	}
	if err := lw.Send(SyslogInfo, "still-open"); err != nil {
		t.Fatalf("retained writer stopped working after ReplaceLocalWriters: %v", err)
	}
	if got := er.LocalLogStats(); len(got) != 1 || got[0].DroppedWrites != want {
		t.Fatalf("after retain ReplaceLocalWriters: %+v, want %d", got, want)
	}
}

func TestLocalLogStatsAggregatesMultipleLiveWritersSamePath19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shared.log")
	er := NewEventReader(nil, nil)

	lw1, err := NewLocalLogWriter(LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("lw1: %v", err)
	}
	lw2, err := NewLocalLogWriter(LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("lw2: %v", err)
	}
	t.Cleanup(func() { er.ReplaceLocalWriters(nil) })

	_ = lw1.Close()
	_ = lw1.Send(SyslogInfo, "d1")
	_ = lw2.Close()
	_ = lw2.Send(SyslogInfo, "d2")
	_ = lw2.Send(SyslogInfo, "d3")

	er.SetLocalWriters([]*LocalLogWriter{lw1, lw2})
	stats := er.LocalLogStats()
	if len(stats) != 1 {
		t.Fatalf("expected 1 aggregated row for shared path, got %d (%+v)", len(stats), stats)
	}
	if stats[0].DroppedWrites != 3 {
		t.Fatalf("aggregated DroppedWrites = %d, want 3", stats[0].DroppedWrites)
	}
}

func TestTraceWriterStatsTrackerLifecycleAndConcurrency19508(t *testing.T) {
	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	oldBackoff := reopenBackoff9118
	reopenBackoff9118 = 0
	defer func() { reopenBackoff9118 = oldBackoff }()

	var ptr atomic.Pointer[TraceWriter]
	var tracker TraceWriterStatsTracker

	if got := tracker.Snapshot(&ptr); got != nil {
		t.Fatalf("empty tracker Snapshot = %v, want nil", got)
	}

	opts := &config.FlowTraceoptions{
		File:     "trace.log",
		FileSize: config.FlowTraceMinFileSize,
		Flags:    []string{"session"},
	}
	tw1, err := NewTraceWriter(opts)
	if err != nil {
		t.Fatalf("NewTraceWriter 1: %v", err)
	}
	tracker.Swap(&ptr, tw1)

	// Trigger queue overflow drops on tw1.
	tw1.mu.Lock()
	var qDrops int
	rec := EventRecord{Type: "SESSION_CLOSE", Time: time.Now()}
	for i := 0; i < auditQueueDepth+64 && qDrops < 3; i++ {
		beforeQ := tw1.QueueDrops()
		tw1.HandleEvent(rec, nil)
		if tw1.QueueDrops() > beforeQ {
			qDrops++
		}
	}
	// Wedge tw1 for recovery.
	_ = tw1.file.Close()
	tw1.file = nil
	tw1.mu.Unlock()
	tw1.SyncForTest()

	// Trigger rotation failure via blocker directories at trace.log.1..3.
	// Remove any rotated regular files produced while draining the burst first.
	for _, suffix := range []string{".1", ".2", ".3"} {
		blocker := filepath.Join(dir, "trace.log"+suffix)
		_ = os.RemoveAll(blocker)
		if err := os.MkdirAll(blocker, 0o700); err != nil {
			t.Fatalf("mkdir blocker %s: %v", blocker, err)
		}
		if err := os.WriteFile(filepath.Join(blocker, "keep"), []byte("x"), 0o600); err != nil {
			t.Fatalf("write blocker %s: %v", blocker, err)
		}
	}
	tw1.mu.Lock()
	tw1.written = tw1.maxSize
	tw1.mu.Unlock()
	tw1.HandleEvent(rec, nil)
	tw1.SyncForTest()
	for _, suffix := range []string{".1", ".2", ".3"} {
		_ = os.RemoveAll(filepath.Join(dir, "trace.log"+suffix))
	}

	if tw1.QueueDrops() < 3 || tw1.DroppedWrites() < 3 || tw1.RecoveredWrites() == 0 || tw1.FailedRotations() == 0 {
		t.Fatalf("tw1 premise: drops=%d queue=%d rot=%d rec=%d",
			tw1.DroppedWrites(), tw1.QueueDrops(), tw1.FailedRotations(), tw1.RecoveredWrites())
	}
	snap1 := tracker.Snapshot(&ptr)
	if len(snap1) != 1 || snap1[0].Sink != AuditLogSinkFlowTrace {
		t.Fatalf("snap1 = %+v", snap1)
	}

	// Concurrent Swap + HandleEvent + Snapshot under -race verifying monotonic counters.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopWorkers := func() {
		stopOnce.Do(func() {
			close(stop)
			wg.Wait()
		})
	}
	defer stopWorkers()

	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if tw := ptr.Load(); tw != nil {
					tw.HandleEvent(rec, nil)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		var prev AuditLogStat
		for {
			select {
			case <-stop:
				return
			default:
				rows := tracker.Snapshot(&ptr)
				if len(rows) != 1 {
					t.Errorf("concurrent Snapshot returned %d rows, want 1", len(rows))
					return
				}
				cur := rows[0]
				if cur.QueueDrops > cur.DroppedWrites {
					t.Errorf("QueueDrops (%d) > DroppedWrites (%d)", cur.QueueDrops, cur.DroppedWrites)
					return
				}
				if cur.DroppedWrites < prev.DroppedWrites ||
					cur.QueueDrops < prev.QueueDrops ||
					cur.FailedRotations < prev.FailedRotations ||
					cur.RecoveredWrites < prev.RecoveredWrites {
					t.Errorf("non-monotonic Snapshot: prev=%+v cur=%+v", prev, cur)
					return
				}
				prev = cur
			}
		}
	}()

	for i := 0; i < 6; i++ {
		next, err := NewTraceWriter(opts)
		if err != nil {
			t.Fatalf("NewTraceWriter %d: %v", i, err)
		}
		old := tracker.Swap(&ptr, next)
		if old != nil {
			old.Close()
			tracker.FoldPending()
		}
	}
	stopWorkers()

	// Disable (swap nil) and confirm historical counts survive.
	if old := tracker.Swap(&ptr, nil); old != nil {
		old.Close()
		tracker.FoldPending()
	}
	final := tracker.Snapshot(&ptr)
	if len(final) != 1 {
		t.Fatalf("final rows = %d, want 1 (%+v)", len(final), final)
	}
	if final[0].DroppedWrites < snap1[0].DroppedWrites ||
		final[0].QueueDrops < snap1[0].QueueDrops ||
		final[0].FailedRotations < snap1[0].FailedRotations ||
		final[0].RecoveredWrites < snap1[0].RecoveredWrites {
		t.Fatalf("final counts regressed below gen1: final=%+v gen1=%+v", final[0], snap1[0])
	}
}

// #19508: QueueDrops must NEVER exceed DroppedWrites even when async overflow
// races with Close() and live snapshots, because asyncAuditWriter.enqueue
// updates ownerDropped before a.dropped under a.mu and before warnRateLimited.
func TestQueueDropsNeverExceedDroppedWritesUnderOverflowAndClose19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overflow-race.log")
	lw, err := NewLocalLogWriter(LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	er := NewEventReader(nil, nil)
	er.SetLocalWriters([]*LocalLogWriter{lw})

	// Stall the writer goroutine by holding lw.mu while flooding the queue and
	// sampling live stats concurrently, then release and Close/replace.
	lw.mu.Lock()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopWorkers := func() {
		stopOnce.Do(func() {
			close(stop)
			wg.Wait()
		})
	}
	defer stopWorkers()

	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < auditQueueDepth+200; i++ {
			_ = lw.SendFromEventReader(SyslogInfo, "overflow-race")
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				st := auditLogStatFromWriter(AuditLogSinkSecurityLog, lw)
				if st.QueueDrops > st.DroppedWrites {
					t.Errorf("invariant violated: QueueDrops (%d) > DroppedWrites (%d)",
						st.QueueDrops, st.DroppedWrites)
					return
				}
				for _, row := range er.LocalLogStats() {
					if row.QueueDrops > row.DroppedWrites {
						t.Errorf("LocalLogStats invariant violated: QueueDrops (%d) > DroppedWrites (%d)",
							row.QueueDrops, row.DroppedWrites)
						return
					}
				}
			}
		}
	}()

	// Wait until overflow drops are observed, then unlock lw.mu and retire+Close.
	deadline := time.Now().Add(3 * time.Second)
	for lw.QueueDrops() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	lw.mu.Unlock()
	er.ReplaceLocalWriters(nil)
	stopWorkers()

	stats := er.LocalLogStats()
	if len(stats) != 1 {
		t.Fatalf("final LocalLogStats = %+v, want 1 row", stats)
	}
	if stats[0].QueueDrops == 0 {
		t.Fatal("premise: expected nonzero QueueDrops")
	}
	if stats[0].QueueDrops > stats[0].DroppedWrites {
		t.Fatalf("final QueueDrops (%d) > DroppedWrites (%d)", stats[0].QueueDrops, stats[0].DroppedWrites)
	}
	if stats[0].DroppedWrites != lw.DroppedWrites() || stats[0].QueueDrops != lw.QueueDrops() {
		t.Fatalf("final retired stats (%+v) != writer final counts (drops=%d queue=%d)",
			stats[0], lw.DroppedWrites(), lw.QueueDrops())
	}
}

// #19508: finalized writers must be evicted from both pending and
// foldedByWriter after the two-pass grace (preventing the ~327 KiB/commit
// leak), while still capturing a post-Close in-flight caller drop that lands
// after Pass 1 and preserving reinstall dedupe for unclosed writers.
func TestAuditLogAccumulatorEvictsFinalizedWritersAndCatchesPostCloseDrop19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evict.log")
	er := NewEventReader(nil, nil)

	lw1, err := NewLocalLogWriter(LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("lw1: %v", err)
	}
	er.SetLocalWriters([]*LocalLogWriter{lw1})
	triggerLocalQueueDrops19508(t, lw1, 2)
	gen1Drops := lw1.DroppedWrites()

	// ReplaceLocalWriters retires lw1, closes it, and runs Pass 1 of foldInto
	// (marking finalObserved=true without evicting yet).
	er.ReplaceLocalWriters(nil)

	// Simulate a preempted in-flight caller that already held lw1 before the
	// swap and executes right after Close() + Pass 1.
	if lw1.SendFromEventReader(SyslogInfo, "post-close-inflight") {
		t.Fatal("SendFromEventReader on closed writer must return false")
	}

	// Next fold (scrape) sees delta==1, folds it into byKey, and keeps lw1 for
	// one stable pass.
	stats := er.LocalLogStats()
	if len(stats) != 1 || stats[0].DroppedWrites != gen1Drops+1 {
		t.Fatalf("post-Close in-flight drop lost: got %+v, want DroppedWrites=%d", stats, gen1Drops+1)
	}

	// Subsequent stable fold evicts lw1 from BOTH pending and foldedByWriter
	// while keeping its cumulative totals in byKey.
	stats = er.LocalLogStats()
	if len(stats) != 1 || stats[0].DroppedWrites != gen1Drops+1 {
		t.Fatalf("counts changed on eviction pass: got %+v, want DroppedWrites=%d", stats, gen1Drops+1)
	}
	er.localMu.Lock()
	pendingLen := len(er.localRetiredPending)
	foldedLen := len(er.localRetired.foldedByWriter)
	er.localMu.Unlock()
	if pendingLen != 0 || foldedLen != 0 {
		t.Fatalf("finalized writer leaked: pending=%d foldedByWriter=%d, want 0/0", pendingLen, foldedLen)
	}

	// Repeated commits with zero scrapes stay O(1) bounded in both maps.
	for i := 0; i < 5; i++ {
		w, err := NewLocalLogWriter(LocalLogConfig{Path: path})
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		er.SetLocalWriters([]*LocalLogWriter{w})
		triggerLocalQueueDrops19508(t, w, 1)
		er.ReplaceLocalWriters(nil)
	}
	er.localMu.Lock()
	pendingLen = len(er.localRetiredPending)
	foldedLen = len(er.localRetired.foldedByWriter)
	er.localMu.Unlock()
	if pendingLen > 1 || foldedLen > 1 {
		t.Fatalf("retired maps grew unbounded across commits: pending=%d foldedByWriter=%d, want <=1", pendingLen, foldedLen)
	}
	// Two scrapes drain the single grace-window entry to 0/0.
	_ = er.LocalLogStats()
	_ = er.LocalLogStats()
	er.localMu.Lock()
	pendingLen = len(er.localRetiredPending)
	foldedLen = len(er.localRetired.foldedByWriter)
	er.localMu.Unlock()
	if pendingLen != 0 || foldedLen != 0 {
		t.Fatalf("after grace drain: pending=%d foldedByWriter=%d, want 0/0", pendingLen, foldedLen)
	}
}

// #19508: swapLocalWritersLocked deduplicates repeated incoming pointers and
// NewLocalLogWriter normalizes paths via filepath.Clean.
func TestSwapLocalWritersDeduplicatesAndCleansPath19508(t *testing.T) {
	dir := t.TempDir()
	dirtyPath := dir + string(filepath.Separator) + string(filepath.Separator) + "clean.log"
	cleanPath := filepath.Clean(dirtyPath)

	lw, err := NewLocalLogWriter(LocalLogConfig{Path: dirtyPath})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	if lw.Path() != cleanPath {
		t.Fatalf("Path() = %q, want cleaned %q", lw.Path(), cleanPath)
	}

	er := NewEventReader(nil, nil)
	t.Cleanup(func() { er.ReplaceLocalWriters(nil) })

	_ = lw.Close()
	_ = lw.Send(SyslogInfo, "one-drop")

	// Passing [lw, lw] must deduplicate to 1 writer and never double-count.
	er.SetLocalWriters([]*LocalLogWriter{lw, lw})
	if got := er.LocalWriterCount(); got != 1 {
		t.Fatalf("LocalWriterCount = %d, want 1 after dedup", got)
	}
	if stats := er.LocalLogStats(); len(stats) != 1 || stats[0].DroppedWrites != 1 {
		t.Fatalf("LocalLogStats on duplicate slice = %+v, want single row DroppedWrites=1", stats)
	}
}

// #19508: deterministic post-Swap Close drain-delta, same-pointer Swap,
// nil-ptr guard, and nil-receiver counter accessors.
func TestTraceWriterStatsTrackerPostSwapDrainAndEdgeCases19508(t *testing.T) {
	// Nil-receiver safety on all counter accessors.
	if (*LocalLogWriter)(nil).DroppedWrites() != 0 ||
		(*LocalLogWriter)(nil).FailedRotations() != 0 ||
		(*LocalLogWriter)(nil).RecoveredWrites() != 0 ||
		(*LocalLogWriter)(nil).QueueDrops() != 0 ||
		(*LocalLogWriter)(nil).Path() != "" ||
		!(*LocalLogWriter)(nil).CountsFinal() {
		t.Fatal("nil LocalLogWriter accessor returned unexpected value")
	}
	if (*TraceWriter)(nil).DroppedWrites() != 0 ||
		(*TraceWriter)(nil).FailedRotations() != 0 ||
		(*TraceWriter)(nil).RecoveredWrites() != 0 ||
		(*TraceWriter)(nil).QueueDrops() != 0 ||
		(*TraceWriter)(nil).Path() != "" ||
		!(*TraceWriter)(nil).CountsFinal() {
		t.Fatal("nil TraceWriter accessor returned unexpected value")
	}

	dir := t.TempDir()
	restore := SetTraceLogDirForTest(dir)
	defer restore()

	var tracker TraceWriterStatsTracker
	if old := tracker.Swap(nil, nil); old != nil {
		t.Fatalf("Swap(nil, nil) = %v, want nil", old)
	}

	opts := &config.FlowTraceoptions{File: "drain-trace.log", Flags: []string{"session"}}
	tw, err := NewTraceWriter(opts)
	if err != nil {
		t.Fatalf("NewTraceWriter: %v", err)
	}
	var ptr atomic.Pointer[TraceWriter]
	tracker.Swap(&ptr, tw)

	// Same-pointer Swap must be a non-retiring no-op.
	if old := tracker.Swap(&ptr, tw); old != tw {
		t.Fatalf("same-pointer Swap returned %v, want tw", old)
	}
	if got := tracker.Snapshot(&ptr); len(got) != 1 || got[0].DroppedWrites != 0 {
		t.Fatalf("after same-pointer Swap: %+v", got)
	}

	// Hold tw.mu, break fd, enqueue 3 lines, Swap(nil) BEFORE Close so counts
	// are 0 at retire, then Close to drain and bump DroppedWrites to 3.
	rec := EventRecord{Type: "SESSION_CLOSE", Time: time.Now()}
	tw.mu.Lock()
	_ = tw.file.Close()
	for i := 0; i < 3; i++ {
		tw.HandleEvent(rec, nil)
	}
	old := tracker.Swap(&ptr, nil)
	if old != tw {
		t.Fatalf("Swap(nil) returned %v, want tw", old)
	}
	tw.mu.Unlock()
	old.Close()
	tracker.FoldPending()

	// Folded post-Swap Close drain delta must appear exactly once across scrapes
	// and evict tw from foldedByWriter on the second stable pass.
	for i := 1; i <= 3; i++ {
		stats := tracker.Snapshot(&ptr)
		if len(stats) != 1 || stats[0].DroppedWrites != 3 {
			t.Fatalf("scrape %d: Snapshot = %+v, want 1 row DroppedWrites=3", i, stats)
		}
	}
	tracker.mu.Lock()
	pLen, fLen := len(tracker.pending), len(tracker.retired.foldedByWriter)
	tracker.mu.Unlock()
	if pLen != 0 || fLen != 0 {
		t.Fatalf("trace tracker leaked finalized writer: pending=%d foldedByWriter=%d", pLen, fLen)
	}
}
