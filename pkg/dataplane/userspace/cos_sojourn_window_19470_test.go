package userspace

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestManagerCoSSojournWindowPeakHoldsAcrossQuietStatusPolls19470 pins the
// Go-side 60 s rolling max-hold for CoS SojournWindowPeakNS (#19470).
//
// Helper status polls run at 1 Hz while Prometheus scrapes run every 15–60 s
// and operators run CLI show interactively. Without a Go-side rolling hold,
// a single quiet 1 Hz status poll after a transient spike overwrote
// helperStatusView with SojournWindowPeakNS=0 before Prometheus scraped.
func TestManagerCoSSojournWindowPeakHoldsAcrossQuietStatusPolls19470(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	startedAt := now.Add(-10 * time.Minute)
	m := New()
	m.nowFn = func() time.Time { return now }

	makeStatus := func(pid int, started time.Time, lifetimePeakNS, winPeakNS uint64) ProcessStatus {
		return ProcessStatus{
			PID:       pid,
			StartedAt: started,
			CoSInterfaces: []CoSInterfaceStatus{{
				Ifindex:       80,
				InterfaceName: "reth0.80",
				Queues: []CoSQueueStatus{{
					QueueID:             4,
					SojournPeakNS:       lifetimePeakNS,
					SojournWindowPeakNS: winPeakNS,
				}},
			}},
		}
	}

	// t=0s: 50 ms spike arrives on a 1 Hz status poll.
	st0 := makeStatus(4242, startedAt, 50_000_000, 50_000_000)
	m.mu.Lock()
	m.recordHelperStatusLocked(&st0)
	m.mu.Unlock()
	if got := st0.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("t=0s direct status win_peak = %d, want 50000000", got)
	}

	// t=1s..14s: 14 consecutive quiet 1 Hz polls (SojournWindowPeakNS=0).
	// Both Manager.Status() (used by Prometheus /metrics & CLI) and
	// CachedStatus() must still report 50 ms so a 15 s scrape never misses it.
	for sec := 1; sec <= 14; sec++ {
		now = now.Add(time.Second)
		callerQueues := []CoSQueueStatus{{
			QueueID:             4,
			SojournPeakNS:       50_000_000,
			SojournWindowPeakNS: 0,
		}}
		callerStatus := ProcessStatus{
			PID:       4242,
			StartedAt: startedAt,
			CoSInterfaces: []CoSInterfaceStatus{{
				Ifindex:       80,
				InterfaceName: "reth0.80",
				Queues:        callerQueues,
			}},
		}
		m.mu.Lock()
		m.recordHelperStatusLocked(&callerStatus)
		m.mu.Unlock()

		// Copy-on-write check: the caller's original slice backing array must
		// remain untouched (0) while the recorded/published view carries 50 ms.
		if callerQueues[0].SojournWindowPeakNS != 0 {
			t.Fatalf("t=%ds mutated caller-owned Queues slice in place: got %d, want 0",
				sec, callerQueues[0].SojournWindowPeakNS)
		}
		if got := callerStatus.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
			t.Fatalf("t=%ds recorded status win_peak = %d, want 50000000", sec, got)
		}
		st, err := m.Status()
		if err != nil {
			t.Fatalf("t=%ds Status() err = %v", sec, err)
		}
		if got := st.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
			t.Fatalf("t=%ds Status() win_peak = %d, want 50000000", sec, got)
		}
		cached, ok := m.CachedStatus()
		if !ok || cached.CoSInterfaces[0].Queues[0].SojournWindowPeakNS != 50_000_000 {
			t.Fatalf("t=%ds CachedStatus() ok=%v win_peak=%d, want 50000000",
				sec, ok, cached.CoSInterfaces[0].Queues[0].SojournWindowPeakNS)
		}
	}

	// t=15s: smaller 12 ms spike arrives while 50 ms spike is still in-window.
	now = now.Add(time.Second) // t=15s
	st15 := makeStatus(4242, startedAt, 50_000_000, 12_000_000)
	m.mu.Lock()
	m.recordHelperStatusLocked(&st15)
	m.mu.Unlock()
	if got := st15.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("t=15s win_peak = %d, want 50000000 (50 ms still in 60 s window)", got)
	}

	// t=59s: 50 ms spike from t=0s is 59 s old (< 60 s), still active.
	now = now.Add(44 * time.Second) // t=59s
	st59 := makeStatus(4242, startedAt, 50_000_000, 0)
	m.mu.Lock()
	m.recordHelperStatusLocked(&st59)
	// #19492 interaction: republishLastStatusLocked (e.g. offline counter
	// clear) must NOT falsely advance or zero the 60 s sojourn window tracker
	// or extend the t=0s peak's lifetime.
	republishAt := now
	now = now.Add(5 * time.Second) // clock moves past t=60s before republish
	m.republishLastStatusLocked()
	lastObsAfterRepublish := m.cosSojournWindow.lastObservedAt
	m.mu.Unlock()
	if !lastObsAfterRepublish.Equal(republishAt) {
		t.Fatalf("republishLastStatusLocked advanced cosSojournWindow.lastObservedAt to %v, want %v",
			lastObsAfterRepublish, republishAt)
	}
	if stRepub, ok := m.CachedStatus(); !ok || stRepub.CoSInterfaces[0].Queues[0].SojournWindowPeakNS != 50_000_000 {
		t.Fatalf("republishLastStatusLocked altered cached win_peak: ok=%v got=%d, want 50000000",
			ok, stRepub.CoSInterfaces[0].Queues[0].SojournWindowPeakNS)
	}
	now = republishAt // restore to t=59s for exact t=60s boundary check below
	if got := st59.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("t=59s win_peak = %d, want 50000000", got)
	}

	// t=60s: 50 ms spike from t=0s ages out (>= 60 s) via explicit observedAt
	// (#19492 plumbing), exposing the 12 ms spike recorded at t=15s (45 s old).
	now = now.Add(time.Second) // t=60s
	st60 := makeStatus(4242, startedAt, 50_000_000, 0)
	m.mu.Lock()
	m.recordHelperStatusLocked(&st60, now)
	m.mu.Unlock()
	if got := st60.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 12_000_000 {
		t.Fatalf("t=60s win_peak = %d, want 12000000 after 50 ms spike ages out", got)
	}

	// t=75s: 12 ms spike from t=15s also ages out -> decays cleanly to 0 while
	// lifetime SojournPeakNS stays at 50 ms.
	now = now.Add(15 * time.Second) // t=75s
	st75 := makeStatus(4242, startedAt, 50_000_000, 0)
	m.mu.Lock()
	m.recordHelperStatusLocked(&st75)
	m.mu.Unlock()
	if got := st75.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 0 {
		t.Fatalf("t=75s win_peak = %d, want 0 once all spikes age out", got)
	}
	if got := st75.CoSInterfaces[0].Queues[0].SojournPeakNS; got != 50_000_000 {
		t.Fatalf("t=75s lifetime peak = %d, want 50000000", got)
	}

	// Multi-queue / multi-interface key isolation & partial vanished-queue
	// sweep (Seat 3 MINOR #4): (80,4), (80,5), (81,4) track independently;
	// removing (80,5) while siblings remain prunes ONLY (80,5).
	now = now.Add(time.Second)
	stMulti := ProcessStatus{
		PID:       4242,
		StartedAt: startedAt,
		CoSInterfaces: []CoSInterfaceStatus{
			{
				Ifindex:       80,
				InterfaceName: "reth0.80",
				Queues: []CoSQueueStatus{
					{QueueID: 4, SojournWindowPeakNS: 11_000_000},
					{QueueID: 5, SojournWindowPeakNS: 22_000_000},
				},
			},
			{
				Ifindex:       81,
				InterfaceName: "reth0.81",
				Queues: []CoSQueueStatus{
					{QueueID: 4, SojournWindowPeakNS: 33_000_000},
				},
			},
		},
	}
	m.mu.Lock()
	m.recordHelperStatusLocked(&stMulti)
	now = now.Add(time.Second)
	stPartial := ProcessStatus{
		PID:       4242,
		StartedAt: startedAt,
		CoSInterfaces: []CoSInterfaceStatus{
			{
				Ifindex:       80,
				InterfaceName: "reth0.80",
				Queues:        []CoSQueueStatus{{QueueID: 4, SojournWindowPeakNS: 0}},
			},
			{
				Ifindex:       81,
				InterfaceName: "reth0.81",
				Queues:        []CoSQueueStatus{{QueueID: 4, SojournWindowPeakNS: 0}},
			},
		},
	}
	m.recordHelperStatusLocked(&stPartial)
	trackedAfterPartial := len(m.cosSojournWindow.queues)
	_, droppedExists := m.cosSojournWindow.queues[cosSojournQueueKey{ifindex: 80, queueID: 5}]
	m.mu.Unlock()
	if got := stPartial.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 11_000_000 {
		t.Fatalf("multi-queue (80,4) win_peak = %d, want 11000000", got)
	}
	if got := stPartial.CoSInterfaces[1].Queues[0].SojournWindowPeakNS; got != 33_000_000 {
		t.Fatalf("multi-interface (81,4) win_peak = %d, want 33000000", got)
	}
	if trackedAfterPartial != 2 || droppedExists {
		t.Fatalf("partial vanished-queue sweep: len=%d droppedExists=%v, want len=2 droppedExists=false",
			trackedAfterPartial, droppedExists)
	}

	// Positive control: helper restart (PID change) resets held peaks immediately
	// so a new helper incarnation never inherits a retired helper's spike.
	now = now.Add(time.Second)
	stSpike := makeStatus(4242, startedAt, 50_000_000, 33_000_000)
	m.mu.Lock()
	m.recordHelperStatusLocked(&stSpike)
	now = now.Add(time.Second)
	stNewHelper := makeStatus(9999, now, 0, 0)
	m.recordHelperStatusLocked(&stNewHelper)
	m.mu.Unlock()
	if got := stNewHelper.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 0 {
		t.Fatalf("new helper PID inherited stale win_peak = %d, want 0", got)
	}

	// Positive control: clearLastStatusLocked resets the rolling tracker.
	now = now.Add(time.Second)
	stSpike2 := makeStatus(9999, now.Add(-time.Second), 25_000_000, 25_000_000)
	m.mu.Lock()
	m.recordHelperStatusLocked(&stSpike2)
	m.clearLastStatusLocked()
	now = now.Add(time.Second)
	stAfterClear := makeStatus(9999, now.Add(-2*time.Second), 25_000_000, 0)
	m.recordHelperStatusLocked(&stAfterClear)
	m.mu.Unlock()
	if got := stAfterClear.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 0 {
		t.Fatalf("post-clear win_peak = %d, want 0", got)
	}

	// Bounded memory & vanished-queue pruning under >cosSojournWindowPeakMaxEntries
	// strictly decreasing spikes inside a single rolling window.
	for i := 0; i < cosSojournWindowPeakMaxEntries+40; i++ {
		now = now.Add(100 * time.Millisecond)
		st := makeStatus(9999, startedAt, 100_000_000, uint64(100_000_000-i*100_000))
		m.mu.Lock()
		m.recordHelperStatusLocked(&st)
		entryCount := len(m.cosSojournWindow.queues[cosSojournQueueKey{ifindex: 80, queueID: 4}].entries)
		m.mu.Unlock()
		if got := st.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 100_000_000 {
			t.Fatalf("bounded step %d win_peak = %d, want 100000000", i, got)
		}
		if entryCount > cosSojournWindowPeakMaxEntries {
			t.Fatalf("bounded step %d entries = %d, exceeds cap %d",
				i, entryCount, cosSojournWindowPeakMaxEntries)
		}
	}
	now = now.Add(time.Second)
	stEmpty := ProcessStatus{PID: 9999, StartedAt: startedAt}
	m.mu.Lock()
	m.recordHelperStatusLocked(&stEmpty)
	remaining := len(m.cosSojournWindow.queues)
	m.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("vanished CoS interfaces left %d tracked queues, want 0", remaining)
	}
}

// TestStatusLoopTwoRPCConsumesAndMergesCoSSojournWindowPeak19470 pins the
// R1 BLOCKER fix on the Go control-plane side:
//  1. statusLoop's requestHelperStatusAtSocket sets ConsumeCoSSojournWindow=true
//     on both RPC #1 and RPC #2 (refreshEventStreamSessionDeltaLossStatusAtSocket)
//     and max-merges RPC #1's consumed SojournWindowPeakNS into RPC #2 so
//     the confirmation read never wipes a spike back to 0.
//  2. Non-status RPCs (update_neighbors, update_fabrics) omit
//     consume_cos_sojourn_window on the wire (remain peek-only).
//  3. Same-generation early returns in applyHelperStatusAtLocked (BPF error)
//     and #16653 stale-poll discard retain consumed peaks in cosSojournWindow,
//     while cross-generation replies are ignored.
func TestStatusLoopTwoRPCConsumesAndMergesCoSSojournWindowPeak19470(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 30, 0, 0, time.UTC)
	startedAt := now.Add(-time.Minute)
	m := New()
	m.nowFn = func() time.Time { return now }

	// 1. Two-RPC confirmation: helper advertises EventStreamSessionDeltaLost*
	// and consumes sojourn_window_peak_ns on RPC #1 (returning 50 ms on RPC #1
	// and 0 on RPC #2 for queue 4, plus a fresh sub-ms 70 ms spike on RPC #2
	// for queue 5). Both spikes must survive into the returned/published status.
	var seq uint64
	workerPeakQ4 := uint64(50_000_000)
	var workerPeakQ5 uint64
	var consumeFlags []bool
	hook := func(req ControlRequest, status *ProcessStatus) error {
		if req.Type != "status" {
			t.Fatalf("request type = %q, want status", req.Type)
		}
		consumeFlags = append(consumeFlags, req.ConsumeCoSSojournWindow)
		seq++
		zero := uint64(0)
		s := seq
		q4 := workerPeakQ4
		q5 := workerPeakQ5
		if req.ConsumeCoSSojournWindow {
			workerPeakQ4 = 0
			workerPeakQ5 = 0
		}
		if seq == 1 {
			// Simulate a fresh spike arriving on queue 5 in the sub-ms gap
			// between RPC #1 and RPC #2.
			workerPeakQ5 = 70_000_000
		}
		*status = ProcessStatus{
			PID:                               4242,
			StartedAt:                         startedAt,
			EventStreamSessionDeltaLostOpen:   &zero,
			EventStreamSessionDeltaLostClose:  &zero,
			EventStreamSessionDeltaLostUpdate: &zero,
			HelperStatusMeasurementSequence:   &s,
			CoSInterfaces: []CoSInterfaceStatus{{
				Ifindex:       80,
				InterfaceName: "reth0.80",
				Queues: []CoSQueueStatus{
					{QueueID: 4, SojournPeakNS: 50_000_000, SojournWindowPeakNS: q4},
					{QueueID: 5, SojournPeakNS: 70_000_000, SojournWindowPeakNS: q5},
				},
			}},
		}
		return nil
	}

	first, err := m.requestHelperStatusAtSocket("", hook)
	if err != nil {
		t.Fatalf("RPC #1 failed: %v", err)
	}
	if !hasAnyEventStreamSessionDeltaLossCounter(&first) {
		t.Fatal("premise broken: RPC #1 must carry EventStreamSessionDeltaLost* counters")
	}
	confirmed, err := m.refreshEventStreamSessionDeltaLossStatusAtSocket(first, "", hook)
	if err != nil {
		t.Fatalf("RPC #2 confirmation failed: %v", err)
	}
	if len(consumeFlags) != 2 || !consumeFlags[0] || !consumeFlags[1] {
		t.Fatalf("ConsumeCoSSojournWindow flags across two-RPC poll = %v, want [true true]", consumeFlags)
	}
	if got := confirmed.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("RPC #2 wiped queue 4 win_peak from RPC #1: got %d, want 50000000", got)
	}
	if got := confirmed.CoSInterfaces[0].Queues[1].SojournWindowPeakNS; got != 70_000_000 {
		t.Fatalf("RPC #2 sub-ms spike on queue 5 lost: got %d, want 70000000", got)
	}

	// 2. Non-status RPC wire invariance: update_neighbors and update_fabrics
	// leave ConsumeCoSSojournWindow false and omit the key on the JSON wire.
	for _, req := range []ControlRequest{
		{Type: "update_neighbors", Neighbors: []NeighborSnapshot{}},
		{Type: "update_fabrics", Fabrics: []FabricSnapshot{}},
	} {
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal %s: %v", req.Type, err)
		}
		if strings.Contains(string(raw), "consume_cos_sojourn_window") {
			t.Fatalf("non-status RPC %s emitted consume_cos_sojourn_window on wire: %s", req.Type, raw)
		}
	}

	// 3. Same-generation early return in applyHelperStatusAtLocked (ctrlMap nil
	// error before recordHelperStatusLocked) must still preserve consumed peaks
	// in cosSojournWindow so the next successful poll surfaces them.
	m.mu.Lock()
	errApply := m.applyHelperStatusAtLocked(&confirmed, now)
	if errApply == nil {
		m.mu.Unlock()
		t.Fatal("premise broken: applyHelperStatusAtLocked without BPF maps must error")
	}
	now = now.Add(time.Second)
	quietNext := ProcessStatus{
		PID:       4242,
		StartedAt: startedAt,
		CoSInterfaces: []CoSInterfaceStatus{{
			Ifindex:       80,
			InterfaceName: "reth0.80",
			Queues: []CoSQueueStatus{
				{QueueID: 4, SojournPeakNS: 50_000_000, SojournWindowPeakNS: 0},
				{QueueID: 5, SojournPeakNS: 70_000_000, SojournWindowPeakNS: 0},
			},
		}},
	}
	m.recordHelperStatusLocked(&quietNext, now)
	m.mu.Unlock()
	if got := quietNext.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("applyHelperStatusAtLocked early error lost queue 4 peak: got %d, want 50000000", got)
	}
	if got := quietNext.CoSInterfaces[0].Queues[1].SojournWindowPeakNS; got != 70_000_000 {
		t.Fatalf("applyHelperStatusAtLocked early error lost queue 5 peak: got %d, want 70000000", got)
	}

	// 4. Same-generation #16653 stale-poll discard retains consumed peaks while
	// a cross-generation reply from a replaced helper is ignored.
	liveProc := &exec.Cmd{}
	m.mu.Lock()
	m.proc = liveProc
	m.procGen = 7
	staleSameGen := ProcessStatus{
		PID:       4242,
		StartedAt: startedAt,
		CoSInterfaces: []CoSInterfaceStatus{{
			Ifindex:       80,
			InterfaceName: "reth0.80",
			Queues:        []CoSQueueStatus{{QueueID: 4, SojournWindowPeakNS: 88_000_000}},
		}},
	}
	now = now.Add(time.Second)
	m.observeSameGenerationConsumedStatusLocked(liveProc, 7, now, &staleSameGen)
	// Cross-generation reply (old gen 6) carrying a huge 999 ms spike must be ignored.
	staleOldGen := ProcessStatus{
		PID:       4242,
		StartedAt: startedAt,
		CoSInterfaces: []CoSInterfaceStatus{{
			Ifindex:       80,
			InterfaceName: "reth0.80",
			Queues:        []CoSQueueStatus{{QueueID: 4, SojournWindowPeakNS: 999_000_000}},
		}},
	}
	m.observeSameGenerationConsumedStatusLocked(liveProc, 6, now, &staleOldGen)
	quietCheck := ProcessStatus{
		PID:       4242,
		StartedAt: startedAt,
		CoSInterfaces: []CoSInterfaceStatus{{
			Ifindex:       80,
			InterfaceName: "reth0.80",
			Queues:        []CoSQueueStatus{{QueueID: 4, SojournWindowPeakNS: 0}},
		}},
	}
	now = now.Add(time.Second)
	m.recordHelperStatusLocked(&quietCheck, now)
	m.mu.Unlock()
	if got := quietCheck.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 88_000_000 {
		t.Fatalf("same-gen stale discard / cross-gen isolation: got %d, want 88000000", got)
	}
}

// TestApplyHelperStatusAtLockedSojournWindowPeakExpiresCleanly19470 is the
// R2 Seat-2 regression pin: successful applyHelperStatusAtLocked runs BOTH
// entry-time observeOnly (before fallible BPF/ctrl writes) and tail-time
// recordHelperStatusLocked -> observe on the same status. Driving quiet 1 Hz
// polls through successful applyHelperStatusAtLocked MUST NOT re-stamp the
// held 50 ms peak on each quiet poll — it must hold 50 ms through t=59s,
// expose a secondary 12 ms spike at t=60s, and decay cleanly to 0 at t=75s.
func TestApplyHelperStatusAtLockedSojournWindowPeakExpiresCleanly19470(t *testing.T) {
	now := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	startedAt := now.Add(-5 * time.Minute)
	m, _ := seamedManager(t)
	m.nowFn = func() time.Time { return now }

	makeApplyStatus := func(winPeakNS uint64) ProcessStatus {
		return ProcessStatus{
			PID:       4242,
			StartedAt: startedAt,
			Workers:   1,
			CoSInterfaces: []CoSInterfaceStatus{{
				Ifindex:       80,
				InterfaceName: "reth0.80",
				Queues: []CoSQueueStatus{{
					QueueID:             4,
					SojournPeakNS:       50_000_000,
					SojournWindowPeakNS: winPeakNS,
				}},
			}},
		}
	}

	applyAt := func(at time.Time, rawWinPeakNS uint64) ProcessStatus {
		t.Helper()
		st := makeApplyStatus(rawWinPeakNS)
		m.mu.Lock()
		// Mirror statusLoop: same-generation observeOnly + successful
		// applyHelperStatusAtLocked (which calls observeOnly + recordHelperStatusLocked).
		m.cosSojournWindow.observeOnly(at, &st)
		err := m.applyHelperStatusAtLocked(&st, at)
		m.mu.Unlock()
		if err != nil {
			t.Fatalf("applyHelperStatusAtLocked at %v failed: %v", at, err)
		}
		return st
	}

	// t=0s: 50 ms spike applied cleanly.
	st0 := applyAt(now, 50_000_000)
	if got := st0.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("t=0s applied win_peak = %d, want 50000000", got)
	}

	// t=1s..14s: quiet 1 Hz applies must hold 50 ms without re-stamping it.
	for sec := 1; sec <= 14; sec++ {
		now = now.Add(time.Second)
		st := applyAt(now, 0)
		if got := st.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
			t.Fatalf("t=%ds quiet apply win_peak = %d, want 50000000", sec, got)
		}
	}

	// t=15s: secondary 12 ms spike applied cleanly while 50 ms is still held.
	now = now.Add(time.Second) // t=15s
	st15 := applyAt(now, 12_000_000)
	if got := st15.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
		t.Fatalf("t=15s applied win_peak = %d, want 50000000", got)
	}

	// t=16s..59s: quiet 1 Hz applies through t=59s must still hold 50 ms and
	// must NOT re-stamp 50 ms or overwrite the t=15s 12 ms secondary spike.
	for sec := 16; sec <= 59; sec++ {
		now = now.Add(time.Second)
		st := applyAt(now, 0)
		if got := st.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 50_000_000 {
			t.Fatalf("t=%ds quiet apply win_peak = %d, want 50000000", sec, got)
		}
	}

	// t=60s: 50 ms spike from t=0s expires; secondary 12 ms spike surfaces.
	now = now.Add(time.Second) // t=60s
	st60 := applyAt(now, 0)
	if got := st60.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 12_000_000 {
		t.Fatalf("t=60s quiet apply win_peak = %d, want 12000000 (50 ms must expire, not re-stamp)", got)
	}
	if cached, ok := m.CachedStatus(); !ok || cached.CoSInterfaces[0].Queues[0].SojournWindowPeakNS != 12_000_000 {
		t.Fatalf("t=60s CachedStatus win_peak = %d (ok=%v), want 12000000",
			cached.CoSInterfaces[0].Queues[0].SojournWindowPeakNS, ok)
	}

	// t=75s: secondary 12 ms spike from t=15s also expires -> decays cleanly to 0
	// while lifetime SojournPeakNS stays at 50 ms.
	now = now.Add(15 * time.Second) // t=75s
	st75 := applyAt(now, 0)
	if got := st75.CoSInterfaces[0].Queues[0].SojournWindowPeakNS; got != 0 {
		t.Fatalf("t=75s quiet apply win_peak = %d, want 0", got)
	}
	if got := st75.CoSInterfaces[0].Queues[0].SojournPeakNS; got != 50_000_000 {
		t.Fatalf("t=75s lifetime peak = %d, want 50000000", got)
	}
}
