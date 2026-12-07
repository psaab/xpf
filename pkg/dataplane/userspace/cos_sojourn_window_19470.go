package userspace

import (
	"os/exec"
	"time"
)

const (
	// cosSojournWindowPeakHold is the Go-side rolling max-hold window over 1 Hz
	// helper status polls (#19470). Matches WR_WINDOW_INTERVAL_NS (60 s) so
	// typical 15–60 s Prometheus scrapes and interactive CLI reads never miss a
	// transient sojourn spike that was overwritten by subsequent quiet 1 Hz
	// status polls, while still decaying cleanly to 0 after 60 s of quiet.
	cosSojournWindowPeakHold = 60 * time.Second

	// cosSojournWindowPeakMaxEntries caps per-queue retained samples under an
	// adversarial strictly-decreasing sequence of non-zero peaks inside one
	// rolling window so collector memory stays O(1) per active queue.
	cosSojournWindowPeakMaxEntries = 64
)

type cosSojournQueueKey struct {
	ifindex int
	queueID int
}

type cosSojournPeakSample struct {
	at     time.Time
	peakNS uint64
}

type cosSojournQueueWindow struct {
	seenGen uint64
	entries []cosSojournPeakSample
}

// cosSojournWindowTracker maintains a bounded per-queue rolling maximum of
// SojournWindowPeakNS across 1 Hz helper status polls (#19470). Guarded by
// Manager.mu; Manager.Status() and CachedStatus() continue to read the
// published immutable ProcessStatus lock-free via helperStatusView.
type cosSojournWindowTracker struct {
	lastPID        int
	lastStartedAt  time.Time
	lastObservedAt time.Time
	gen            uint64
	queues         map[cosSojournQueueKey]*cosSojournQueueWindow
}

func (t *cosSojournWindowTracker) reset() {
	t.lastPID = 0
	t.lastStartedAt = time.Time{}
	t.lastObservedAt = time.Time{}
	t.gen = 0
	t.queues = nil
}

// observe folds status.CoSInterfaces[*].Queues[*].SojournWindowPeakNS into the
// rolling max window and writes back any higher in-window peak using
// copy-on-write on CoSInterfaces/Queues so caller-owned slices are never
// mutated in place. Callers that only want to record raw wire peaks before a
// later publish (e.g. applyHelperStatusAtLocked before fallible BPF writes, or
// statusLoop same-generation discards) MUST call observeOnly instead so status
// retains its raw wire values into recordHelperStatusLocked and quiet polls
// never re-stamp a held peak as a fresh spike. Calling observeOnly followed by
// observe with the same (now, raw status) is idempotent.
func (t *cosSojournWindowTracker) observe(now time.Time, status *ProcessStatus) {
	t.observeInternal(now, status, true)
}

// observeOnly records raw wire SojournWindowPeakNS values into the rolling max
// window without mutating status or cloning its slices (#19470).
func (t *cosSojournWindowTracker) observeOnly(now time.Time, status *ProcessStatus) {
	t.observeInternal(now, status, false)
}

func (t *cosSojournWindowTracker) observeInternal(now time.Time, status *ProcessStatus, writeBack bool) {
	if status == nil {
		return
	}
	if status.PID != 0 && t.lastPID != 0 && status.PID != t.lastPID {
		t.reset()
	} else if !status.StartedAt.IsZero() && !t.lastStartedAt.IsZero() && !status.StartedAt.Equal(t.lastStartedAt) {
		t.reset()
	}
	if status.PID != 0 {
		t.lastPID = status.PID
	}
	if !status.StartedAt.IsZero() {
		t.lastStartedAt = status.StartedAt
	}
	if !t.lastObservedAt.IsZero() && now.Before(t.lastObservedAt) {
		now = t.lastObservedAt
	}
	t.lastObservedAt = now

	if len(status.CoSInterfaces) == 0 {
		t.queues = nil
		return
	}

	t.gen++
	gen := t.gen
	ifacesCloned := false

	for i := range status.CoSInterfaces {
		ifindex := status.CoSInterfaces[i].Ifindex
		queuesCloned := false
		for j := range status.CoSInterfaces[i].Queues {
			q := &status.CoSInterfaces[i].Queues[j]
			key := cosSojournQueueKey{ifindex: ifindex, queueID: q.QueueID}
			held := t.recordQueueSample(key, gen, now, q.SojournWindowPeakNS)
			if writeBack && held > q.SojournWindowPeakNS {
				if !ifacesCloned {
					cloned := make([]CoSInterfaceStatus, len(status.CoSInterfaces))
					copy(cloned, status.CoSInterfaces)
					status.CoSInterfaces = cloned
					ifacesCloned = true
				}
				if !queuesCloned {
					clonedQueues := make([]CoSQueueStatus, len(status.CoSInterfaces[i].Queues))
					copy(clonedQueues, status.CoSInterfaces[i].Queues)
					status.CoSInterfaces[i].Queues = clonedQueues
					queuesCloned = true
				}
				status.CoSInterfaces[i].Queues[j].SojournWindowPeakNS = held
			}
		}
	}

	for key, qw := range t.queues {
		if qw.seenGen != gen || len(qw.entries) == 0 {
			delete(t.queues, key)
		}
	}
}

func (t *cosSojournWindowTracker) recordQueueSample(
	key cosSojournQueueKey,
	gen uint64,
	now time.Time,
	sampleNS uint64,
) uint64 {
	qw := t.queues[key]
	if sampleNS == 0 && qw == nil {
		return 0
	}
	if qw == nil {
		if t.queues == nil {
			t.queues = make(map[cosSojournQueueKey]*cosSojournQueueWindow)
		}
		qw = &cosSojournQueueWindow{}
		t.queues[key] = qw
	}
	qw.seenGen = gen

	// Prune expired samples from the front of the monotonic-decreasing deque.
	drop := 0
	for drop < len(qw.entries) && now.Sub(qw.entries[drop].at) >= cosSojournWindowPeakHold {
		drop++
	}
	if drop > 0 {
		copy(qw.entries, qw.entries[drop:])
		qw.entries = qw.entries[:len(qw.entries)-drop]
	}

	if sampleNS > 0 {
		// Drop dominated older samples (smaller or equal peak at earlier timestamp).
		for len(qw.entries) > 0 && qw.entries[len(qw.entries)-1].peakNS <= sampleNS {
			qw.entries = qw.entries[:len(qw.entries)-1]
		}
		if len(qw.entries) >= cosSojournWindowPeakMaxEntries {
			// The pop-while-<= loop above guarantees last.peakNS > sampleNS;
			// advance its timestamp to keep memory O(1) without losing peaks.
			qw.entries[len(qw.entries)-1].at = now
		} else {
			qw.entries = append(qw.entries, cosSojournPeakSample{at: now, peakNS: sampleNS})
		}
	}

	if len(qw.entries) == 0 {
		return 0
	}
	return qw.entries[0].peakNS
}

// mergeCoSSojournWindowPeaks max-merges per-(ifindex, queue_id)
// SojournWindowPeakNS from src (RPC #1) into dst (RPC #2 confirmation status)
// using copy-on-write on dst's slices so spikes consumed by RPC #1 are never
// wiped to 0 by the sub-ms confirmation read (#19470).
func mergeCoSSojournWindowPeaks(dst, src *ProcessStatus) {
	if dst == nil || src == nil || len(src.CoSInterfaces) == 0 || len(dst.CoSInterfaces) == 0 {
		return
	}
	var srcPeaks map[cosSojournQueueKey]uint64
	for i := range src.CoSInterfaces {
		ifindex := src.CoSInterfaces[i].Ifindex
		for j := range src.CoSInterfaces[i].Queues {
			q := &src.CoSInterfaces[i].Queues[j]
			if q.SojournWindowPeakNS == 0 {
				continue
			}
			if srcPeaks == nil {
				srcPeaks = make(map[cosSojournQueueKey]uint64)
			}
			key := cosSojournQueueKey{ifindex: ifindex, queueID: q.QueueID}
			if q.SojournWindowPeakNS > srcPeaks[key] {
				srcPeaks[key] = q.SojournWindowPeakNS
			}
		}
	}
	if len(srcPeaks) == 0 {
		return
	}

	ifacesCloned := false
	for i := range dst.CoSInterfaces {
		ifindex := dst.CoSInterfaces[i].Ifindex
		queuesCloned := false
		for j := range dst.CoSInterfaces[i].Queues {
			q := &dst.CoSInterfaces[i].Queues[j]
			srcPeak := srcPeaks[cosSojournQueueKey{ifindex: ifindex, queueID: q.QueueID}]
			if srcPeak > q.SojournWindowPeakNS {
				if !ifacesCloned {
					cloned := make([]CoSInterfaceStatus, len(dst.CoSInterfaces))
					copy(cloned, dst.CoSInterfaces)
					dst.CoSInterfaces = cloned
					ifacesCloned = true
				}
				if !queuesCloned {
					clonedQueues := make([]CoSQueueStatus, len(dst.CoSInterfaces[i].Queues))
					copy(clonedQueues, dst.CoSInterfaces[i].Queues)
					dst.CoSInterfaces[i].Queues = clonedQueues
					queuesCloned = true
				}
				dst.CoSInterfaces[i].Queues[j].SojournWindowPeakNS = srcPeak
			}
		}
	}
}

// observeSameGenerationConsumedStatusLocked preserves consumed
// SojournWindowPeakNS values in m.cosSojournWindow when statusLoop discards a
// same-generation poll (e.g. #16653 stale-poll fence, link-cycle discard, or
// failed RPC #2 after a successful consuming RPC #1) without publishing that
// status to m.lastStatus/helperStatusView. Never observes replies from a dead
// or different helper generation (#19470). Caller holds m.mu.
func (m *Manager) observeSameGenerationConsumedStatusLocked(
	pollProc *exec.Cmd,
	pollProcGen uint64,
	observedAt time.Time,
	status *ProcessStatus,
) {
	if status == nil || status.PID == 0 || m.proc != pollProc || m.procGen != pollProcGen {
		return
	}
	if m.lastStatus.PID != 0 && status.PID != m.lastStatus.PID {
		return
	}
	if !m.lastStatus.StartedAt.IsZero() && !status.StartedAt.IsZero() && !status.StartedAt.Equal(m.lastStatus.StartedAt) {
		return
	}
	m.cosSojournWindow.observeOnly(observedAt, status)
}
