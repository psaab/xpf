package logging

import (
	"sort"
	"sync"
	"sync/atomic"
)

const (
	// AuditLogSinkSecurityLog identifies the event-mode local security-log
	// writer surface (`security log mode event`, LocalLogWriter).
	AuditLogSinkSecurityLog = "security_log"
	// AuditLogSinkFlowTrace identifies the flow-traceoptions writer surface
	// (`security flow traceoptions`, TraceWriter).
	AuditLogSinkFlowTrace = "flow_trace"
)

// AuditLogStat is one local audit-log writer surface's loss and recovery
// accounting, snapshotted for an operator-facing surface (#19508).
//
// Follows the #9165/#16769/#17855/#19538 remote-syslog precedent for local
// audit writers: counters are CUMULATIVE per (Sink, Path). A commit that
// rebuilds, replaces, or disables a LocalLogWriter or TraceWriter folds the
// retired writer's final counts (including any failures or recoveries during
// Close's async queue drain and post-swap in-flight drops) into a per-(sink,
// path) accumulator so exported Prometheus counters remain monotonic instead
// of resetting to zero on every commit. Live writers are read live and never
// double-counted.
type AuditLogStat struct {
	// Sink is AuditLogSinkSecurityLog ("security_log") or
	// AuditLogSinkFlowTrace ("flow_trace").
	Sink string
	// Path is the configured active file path for the writer.
	Path string
	// DroppedWrites counts total audit lines dropped (write errors,
	// nil/wedged/closed file drops, async queue-full drops, and post-close
	// enqueues).
	DroppedWrites uint64
	// QueueDrops counts audit lines dropped specifically because the bounded
	// asyncAuditWriter queue was full (disk backpressure). Also counted in
	// DroppedWrites.
	QueueDrops uint64
	// FailedRotations counts incomplete rotations (generation shift, directory
	// fsync, active-file rename, or post-rotation reopen failure).
	FailedRotations uint64
	// RecoveredWrites counts how many times a rotation-wedged writer
	// successfully reopened its file (#9118).
	RecoveredWrites uint64
}

type auditLogKey struct {
	sink string
	path string
}

type auditLogWriter interface {
	Path() string
	DroppedWrites() uint64
	QueueDrops() uint64
	FailedRotations() uint64
	RecoveredWrites() uint64
	CountsFinal() bool
}

func (dst *AuditLogStat) addCounts(src AuditLogStat) {
	dst.DroppedWrites += src.DroppedWrites
	dst.QueueDrops += src.QueueDrops
	dst.FailedRotations += src.FailedRotations
	dst.RecoveredWrites += src.RecoveredWrites
}

func (st AuditLogStat) isZero() bool {
	return st.DroppedWrites == 0 &&
		st.QueueDrops == 0 &&
		st.FailedRotations == 0 &&
		st.RecoveredWrites == 0
}

func sortAuditLogStats(stats []AuditLogStat) {
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Sink != stats[j].Sink {
			return stats[i].Sink < stats[j].Sink
		}
		return stats[i].Path < stats[j].Path
	})
}

func auditLogStatFromWriter(sink string, w auditLogWriter) AuditLogStat {
	// Read QueueDrops BEFORE DroppedWrites: asyncAuditWriter.enqueue increments
	// ownerDropped BEFORE a.dropped under a.mu, so reading QueueDrops first
	// guarantees QueueDrops <= DroppedWrites on every concurrent snapshot
	// (#19508).
	queueDrops := w.QueueDrops()
	droppedWrites := w.DroppedWrites()
	return AuditLogStat{
		Sink:            sink,
		Path:            w.Path(),
		DroppedWrites:   droppedWrites,
		QueueDrops:      queueDrops,
		FailedRotations: w.FailedRotations(),
		RecoveredWrites: w.RecoveredWrites(),
	}
}

// auditLogAccumulator folds retired local/trace writers' counters per
// (sink, path) so exported counters survive writer swaps and disables
// (#19508). Caller must hold the owning mutex; the zero value is ready.
type auditLogAccumulator struct {
	byKey          map[auditLogKey]*AuditLogStat
	foldedByWriter map[auditLogWriter]AuditLogStat
	// lateDropped holds one stable atomic counter per retired (sink, path) so
	// post-eviction stopped-queue rejections from late callbacks remain
	// visible in exported totals while retired writers are freed (#20853).
	lateDropped map[auditLogKey]*atomic.Uint64
}

func (a *auditLogAccumulator) lateDroppedCounter(sink, path string) *atomic.Uint64 {
	if a.lateDropped == nil {
		a.lateDropped = make(map[auditLogKey]*atomic.Uint64)
	}
	k := auditLogKey{sink: sink, path: path}
	c := a.lateDropped[k]
	if c == nil {
		c = &atomic.Uint64{}
		a.lateDropped[k] = c
	}
	return c
}

// retireSnapshot folds a single pre-captured writer snapshot into the retired
// accumulator. Taking the snapshot once and passing the exact same AuditLogStat
// to both retireSnapshot and recordSnapshot eliminates any torn double-read
// window between them (#19508).
func (a *auditLogAccumulator) retireSnapshot(w auditLogWriter, st AuditLogStat) {
	if w == nil || st.isZero() {
		return
	}
	a.foldFor(w, st)
}

func (a *auditLogAccumulator) foldFor(w auditLogWriter, st AuditLogStat) {
	a.fold(st)
	if a.foldedByWriter == nil {
		a.foldedByWriter = make(map[auditLogWriter]AuditLogStat)
	}
	cur := a.foldedByWriter[w]
	cur.Sink, cur.Path = st.Sink, st.Path
	cur.addCounts(st)
	a.foldedByWriter[w] = cur
}

// evictFinalizedWriter removes a closed, finalized writer's pointer from
// foldedByWriter while preserving its folded totals in byKey so GC can reclaim
// the retired writer and its buffered asyncAuditWriter channel (#19508).
func (a *auditLogAccumulator) evictFinalizedWriter(w auditLogWriter) {
	delete(a.foldedByWriter, w)
}

// forgetWriter subtracts a reinstalled writer's folded contribution so a
// pointer moved back into the live set is not counted both live and retired.
func (a *auditLogAccumulator) forgetWriter(w auditLogWriter) {
	st, ok := a.foldedByWriter[w]
	if !ok {
		return
	}
	k := auditLogKey{sink: st.Sink, path: st.Path}
	if cur, ok := a.byKey[k]; ok {
		cur.DroppedWrites -= st.DroppedWrites
		cur.QueueDrops -= st.QueueDrops
		cur.FailedRotations -= st.FailedRotations
		cur.RecoveredWrites -= st.RecoveredWrites
		if cur.isZero() {
			delete(a.byKey, k)
		}
	}
	delete(a.foldedByWriter, w)
}

func (a *auditLogAccumulator) fold(st AuditLogStat) {
	if a.byKey == nil {
		a.byKey = make(map[auditLogKey]*AuditLogStat)
	}
	k := auditLogKey{sink: st.Sink, path: st.Path}
	cur, ok := a.byKey[k]
	if !ok {
		cp := st
		a.byKey[k] = &cp
		return
	}
	cur.addCounts(st)
}

type auditLogPendingEntry struct {
	snap          AuditLogStat
	finalObserved bool
}

// auditLogRetiredPending tracks each retired writer's last folded snapshot so
// counter growth during Close's async drain (or an in-flight event callback)
// is folded exactly once without double-counting (#17855, #19508).
type auditLogRetiredPending map[auditLogWriter]auditLogPendingEntry

func (p *auditLogRetiredPending) recordSnapshot(w auditLogWriter, st AuditLogStat) {
	if w == nil {
		return
	}
	if *p == nil {
		*p = make(auditLogRetiredPending)
	}
	(*p)[w] = auditLogPendingEntry{snap: st}
}

func (p *auditLogRetiredPending) recordForget(w auditLogWriter) {
	delete(*p, w)
}

func (p *auditLogRetiredPending) foldInto(acc *auditLogAccumulator) {
	sub := func(now, before uint64) uint64 {
		if now <= before {
			return 0
		}
		return now - before
	}
	for w, entry := range *p {
		// Read finality BEFORE counters (#17855, #19508): CountsFinal is
		// stored only after Close's async drain and file close complete, so
		// observing true guarantees every drain increment is visible below.
		finalClaimed := w.CountsFinal()
		now := auditLogStatFromWriter(entry.snap.Sink, w)
		delta := AuditLogStat{
			Sink:            entry.snap.Sink,
			Path:            entry.snap.Path,
			DroppedWrites:   sub(now.DroppedWrites, entry.snap.DroppedWrites),
			QueueDrops:      sub(now.QueueDrops, entry.snap.QueueDrops),
			FailedRotations: sub(now.FailedRotations, entry.snap.FailedRotations),
			RecoveredWrites: sub(now.RecoveredWrites, entry.snap.RecoveredWrites),
		}
		if !delta.isZero() {
			acc.foldFor(w, delta)
		}
		// Two-pass finalization grace (#19508):
		// Pass 1 (finalClaimed && !entry.finalObserved): fold any Close-drain
		// delta and mark finalObserved=true without evicting yet, so a
		// preempted in-flight caller (flowTraceCallback/logEvent/ForwardLogMsg)
		// that snapshotted w before the swap and hits a.stopped right after
		// Close() is still captured on the next fold.
		// Pass 2 (finalClaimed && entry.finalObserved && delta.isZero()): evict
		// w from both pending and acc.foldedByWriter so retired writers (each
		// pinning a 4096-element async channel) are reclaimed by GC in O(1)
		// bounded space even with zero scrapes. Unclosed writers retired via
		// SetLocalWriters keep CountsFinal()==false and stay in foldedByWriter
		// for reinstall deduplication.
		if finalClaimed && entry.finalObserved && delta.isZero() {
			delete(*p, w)
			acc.evictFinalizedWriter(w)
			continue
		}
		(*p)[w] = auditLogPendingEntry{
			snap:          now,
			finalObserved: entry.finalObserved || finalClaimed,
		}
	}
}

func (a *auditLogAccumulator) merge(live []AuditLogStat) []AuditLogStat {
	if len(live) == 0 && len(a.byKey) == 0 && len(a.lateDropped) == 0 {
		return nil
	}
	byKey := make(map[auditLogKey]AuditLogStat, len(live)+len(a.byKey)+len(a.lateDropped))
	for _, st := range live {
		k := auditLogKey{sink: st.Sink, path: st.Path}
		cur, ok := byKey[k]
		if !ok {
			byKey[k] = st
			continue
		}
		cur.addCounts(st)
		byKey[k] = cur
	}
	for k, retired := range a.byKey {
		cur, ok := byKey[k]
		if !ok {
			byKey[k] = *retired
			continue
		}
		cur.addCounts(*retired)
		byKey[k] = cur
	}
	for k, late := range a.lateDropped {
		n := late.Load()
		if n == 0 {
			continue
		}
		cur, ok := byKey[k]
		if !ok {
			byKey[k] = AuditLogStat{
				Sink:          k.sink,
				Path:          k.path,
				DroppedWrites: n,
			}
			continue
		}
		cur.DroppedWrites += n
		byKey[k] = cur
	}
	out := make([]AuditLogStat, 0, len(byKey))
	for _, st := range byKey {
		out = append(out, st)
	}
	sortAuditLogStats(out)
	return out
}

// LocalLogStats snapshots cumulative loss and recovery counters for all
// installed and retired event-mode LocalLogWriter instances (goroutine-safe),
// aggregated per (Sink, Path) (#19508).
func (er *EventReader) LocalLogStats() []AuditLogStat {
	if er == nil {
		return nil
	}
	er.localMu.Lock()
	defer er.localMu.Unlock()
	er.localRetiredPending.foldInto(&er.localRetired)
	live := make([]AuditLogStat, 0, len(er.localWriters))
	for _, w := range er.localWriters {
		if w == nil {
			continue
		}
		live = append(live, auditLogStatFromWriter(AuditLogSinkSecurityLog, w))
	}
	return er.localRetired.merge(live)
}

// TraceWriterStatsTracker preserves cumulative AuditLogStat counters across
// TraceWriter swaps and disables (#19508). The zero value is ready for use.
//
// Swap and Snapshot share an internal leaf mutex (never held across Close or
// disk I/O), while the hot-path callback reads ptr lock-free.
type TraceWriterStatsTracker struct {
	mu      sync.Mutex
	retired auditLogAccumulator
	pending auditLogRetiredPending
}

// Swap atomically installs next into ptr and retires the replaced writer (if
// non-nil and distinct from next) under the tracker mutex so a concurrent
// Snapshot can neither double-count nor observe a counter dip across the swap.
// The caller must Close the returned old writer outside the mutex (if non-nil
// and distinct from next) and then call FoldPending.
func (t *TraceWriterStatsTracker) Swap(ptr *atomic.Pointer[TraceWriter], next *TraceWriter) *TraceWriter {
	if ptr == nil {
		return nil
	}
	t.mu.Lock()
	old := ptr.Swap(next)
	if next != nil {
		next.attachLateDroppedCounter(nil)
		t.retired.forgetWriter(next)
		t.pending.recordForget(next)
	}
	if old != nil && old != next {
		old.attachLateDroppedCounter(t.retired.lateDroppedCounter(AuditLogSinkFlowTrace, old.Path()))
		st := auditLogStatFromWriter(AuditLogSinkFlowTrace, old)
		t.retired.retireSnapshot(old, st)
		t.pending.recordSnapshot(old, st)
	}
	t.mu.Unlock()
	return old
}

// FoldPending folds post-retire counter growth (such as writes, rotations, or
// recoveries during Close's async drain) into the retired accumulator.
func (t *TraceWriterStatsTracker) FoldPending() {
	t.mu.Lock()
	t.pending.foldInto(&t.retired)
	t.mu.Unlock()
}

// Snapshot returns cumulative AuditLogStat rows for the currently installed
// trace writer (if non-nil) combined with all retired generations, aggregated
// per (Sink, Path) and sorted deterministically.
func (t *TraceWriterStatsTracker) Snapshot(ptr *atomic.Pointer[TraceWriter]) []AuditLogStat {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending.foldInto(&t.retired)
	var live []AuditLogStat
	if ptr != nil {
		if tw := ptr.Load(); tw != nil {
			live = []AuditLogStat{auditLogStatFromWriter(AuditLogSinkFlowTrace, tw)}
		}
	}
	return t.retired.merge(live)
}
