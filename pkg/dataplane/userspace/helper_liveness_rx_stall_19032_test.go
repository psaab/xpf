package userspace

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestIdleWorkersPollingRXNeverWedge19032 is the positive control for #19032:
// workers with 0 RX packets arriving still sweep poll_binding on every tick
// (~1000x/s in Interrupt mode, faster in BusyPoll), so their RX-poll progress
// epoch advances between every status poll and must NEVER trigger a wedge.
func TestIdleWorkersPollingRXNeverWedge19032(t *testing.T) {
	t0 := time.Now()
	tr := newTracker18685(t0)
	epochs := make([]uint64, 6)
	for sec := 1; sec <= 300; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		for i := range epochs {
			epochs[i] += 1000 // idle worker polling 1ms poll(2) with 0 packets
		}
		tr.noteAnswered(1, now)
		tr.noteStatusWithRXEpochs(1, now, heartbeats18685(6, now.Add(-100*time.Millisecond)), epochs, true)
		if tr.wedgeSuspected(now) {
			t.Fatalf("idle worker polling RX raised wedgeSuspected at +%ds: %s", sec, tr.currentReason(now))
		}
		if due, span := tr.killDue(now); due {
			t.Fatalf("idle worker polling RX became killDue at +%ds (span %s)", sec, span)
		}
	}
}

// TestFreshHeartbeatStalledRXDemotesThenRecovers19032 is the primary #19032
// confirming cell: a worker whose heartbeat stays fresh while pre-sweep work
// skips poll_binding freezes its RX-poll epoch. The tracker must raise the
// suspected verdict (election debt) after helperWorkerFrozenAfter + confirmation
// streak, NOT kill inside helperWorkerFrozenKillAfter, and clear cleanly with
// hysteresis once RX polling resumes.
func TestFreshHeartbeatStalledRXDemotesThenRecovers19032(t *testing.T) {
	t0 := time.Now()
	tr := newTracker18685(t0)

	// Baseline healthy status at t0.
	epochs := []uint64{100, 200, 500, 300, 400, 600}
	tr.noteAnswered(1, t0)
	tr.noteStatusWithRXEpochs(1, t0, heartbeats18685(6, t0), epochs, true)
	if tr.wedgeSuspected(t0) {
		t.Fatal("healthy baseline raised wedgeSuspected")
	}

	// Worker 2 keeps stamping a fresh heartbeat while skipping poll_binding
	// (epoch stuck at 500). All other workers keep advancing normally.
	var raisedAt time.Duration
	for sec := 1; sec <= 30; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		for i := range epochs {
			if i != 2 {
				epochs[i] += 1000
			}
		}
		// Fresh heartbeats on EVERY worker including worker 2.
		hbs := heartbeats18685(6, now.Add(-50*time.Millisecond))
		tr.noteAnswered(1, now)
		tr.noteStatusWithRXEpochs(1, now, hbs, epochs, true)
		if raisedAt == 0 && tr.wedgeSuspected(now) {
			raisedAt = now.Sub(t0)
		}
	}
	if raisedAt < helperWorkerFrozenAfter || raisedAt > helperWorkerFrozenAfter+2*time.Second {
		t.Fatalf("RX-stalled worker raised verdict after %s, want within [%s, %s]",
			raisedAt, helperWorkerFrozenAfter, helperWorkerFrozenAfter+2*time.Second)
	}
	reason := tr.currentReason(t0.Add(30 * time.Second))
	if !strings.Contains(reason, "worker 2") || !strings.Contains(reason, "rx poll epoch stalled at 500") || !strings.Contains(reason, "heartbeat fresh") {
		t.Fatalf("unexpected RX-stall reason: %q", reason)
	}
	if due, _ := tr.killDue(t0.Add(30 * time.Second)); due {
		t.Fatal("RX-stalled worker was killed inside helperWorkerFrozenKillAfter; it must only demote first")
	}

	// Worker 2 resumes polling RX: first healthy poll stays suspected (hysteresis).
	resume := t0.Add(31 * time.Second)
	for i := range epochs {
		epochs[i] += 1000
	}
	tr.noteAnswered(1, resume)
	tr.noteStatusWithRXEpochs(1, resume, heartbeats18685(6, resume), epochs, true)
	if !tr.wedgeSuspected(resume) {
		t.Fatal("verdict cleared on the first recovering status; it must wait out hysteresis")
	}

	// Sustained healthy polls clear the verdict cleanly.
	for sec := 32; sec <= 40; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		for i := range epochs {
			epochs[i] += 1000
		}
		tr.noteAnswered(1, now)
		tr.noteStatusWithRXEpochs(1, now, heartbeats18685(6, now), epochs, true)
	}
	if tr.wedgeSuspected(t0.Add(40 * time.Second)) {
		t.Fatalf("verdict did not clear after worker 2 resumed RX polling: %q", tr.currentReason(t0.Add(40*time.Second)))
	}
}

// TestFreshHeartbeatNeverSweptZeroEpochStalls19032 verifies that a worker that
// stamps a fresh non-zero heartbeat from startup but never reaches poll_binding
// even once (epoch remains 0) is also detected.
func TestFreshHeartbeatNeverSweptZeroEpochStalls19032(t *testing.T) {
	t0 := time.Now()
	tr := newTracker18685(t0)
	epochs := []uint64{10, 0, 10}
	tr.noteAnswered(1, t0)
	tr.noteStatusWithRXEpochs(1, t0, heartbeats18685(3, t0), epochs, true)

	for sec := 1; sec <= 15; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		epochs[0] += 500
		epochs[2] += 500
		tr.noteAnswered(1, now)
		tr.noteStatusWithRXEpochs(1, now, heartbeats18685(3, now), epochs, true)
	}
	if !tr.wedgeSuspected(t0.Add(15 * time.Second)) {
		t.Fatal("worker heartbeating with rx_poll_epoch stuck at 0 never raised wedgeSuspected")
	}
	reason := tr.currentReason(t0.Add(15 * time.Second))
	if !strings.Contains(reason, "worker 1") || !strings.Contains(reason, "stalled at 0") {
		t.Fatalf("unexpected zero-epoch stall reason: %q", reason)
	}
}

// TestFreshHeartbeatStalledRXKillsAtLongBound19032 verifies that a worker whose
// RX poll stays stalled past helperWorkerFrozenKillAfter becomes killDue even
// while its heartbeat stays fresh and the control socket keeps answering.
func TestFreshHeartbeatStalledRXKillsAtLongBound19032(t *testing.T) {
	t0 := time.Now()
	tr := newTracker18685(t0)
	epochs := []uint64{77, 100, 200, 300}
	tr.noteAnswered(1, t0)
	tr.noteStatusWithRXEpochs(1, t0, heartbeats18685(4, t0), epochs, true)

	totalSecs := int((helperWorkerFrozenKillAfter + 2*time.Second) / time.Second)
	for sec := 1; sec <= totalSecs; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		for i := 1; i < len(epochs); i++ {
			epochs[i] += 1000
		}
		tr.noteAnswered(1, now)
		tr.noteStatusWithRXEpochs(1, now, heartbeats18685(4, now), epochs, true)
	}
	end := t0.Add(time.Duration(totalSecs) * time.Second)
	due, span := tr.killDue(end)
	if !due {
		t.Fatalf("RX-stalled worker for %s did not become killDue (span %s)", helperWorkerFrozenKillAfter, span)
	}
	if reason := tr.killReason(end); !strings.Contains(reason, "worker 0") || !strings.Contains(reason, "rx poll epoch stalled at 77") {
		t.Fatalf("unexpected killReason: %q", reason)
	}
}

// TestRXPollEpochWireDecodeAndLegacyBackcompat19032 pins the JSON wire contract
// through ProcessStatus decode and Manager.noteHelperStatusWithRXEpochs, plus
// backward compatibility with older helpers that omit worker_rx_poll_epochs.
func TestRXPollEpochWireDecodeAndLegacyBackcompat19032(t *testing.T) {
	t0 := time.Now().UTC().Truncate(time.Second)
	m := New()
	m.liveTrack.reset(1, t0, false)

	// New helper JSON carrying worker_rx_poll_epochs + worker_runtime.rx_poll_epoch.
	for sec := 0; sec <= 15; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		hb := now.Add(-100 * time.Millisecond).Format(time.RFC3339Nano)
		liveEpoch := uint64(1000 + sec*1000)
		payload, err := json.Marshal(map[string]any{
			"pid":                   4242,
			"forwarding_armed":      true,
			"worker_heartbeats":     []string{hb, hb, hb},
			"worker_rx_poll_epochs": []uint64{liveEpoch, 42, liveEpoch},
			"worker_runtime": []map[string]any{
				{"worker_id": 0, "rx_poll_epoch": liveEpoch},
				{"worker_id": 1, "rx_poll_epoch": 42},
				{"worker_id": 2, "rx_poll_epoch": liveEpoch},
			},
		})
		if err != nil {
			t.Fatalf("marshal status: %v", err)
		}
		var st ProcessStatus
		if err := json.Unmarshal(payload, &st); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if len(st.WorkerRXPollEpochs) != 3 || st.WorkerRXPollEpochs[1] != 42 {
			t.Fatalf("decoded WorkerRXPollEpochs = %v, want [live, 42, live]", st.WorkerRXPollEpochs)
		}
		if len(st.WorkerRuntime) != 3 || st.WorkerRuntime[1].RXPollEpoch != 42 {
			t.Fatalf("decoded WorkerRuntime[1].RXPollEpoch = %d, want 42", st.WorkerRuntime[1].RXPollEpoch)
		}
		m.liveTrack.noteAnswered(1, now)
		m.noteHelperStatusWithRXEpochs(1, now, st.WorkerHeartbeats, st.WorkerRXPollEpochs, st.ForwardingArmed)
	}
	if !m.liveTrack.wedgeSuspected(t0.Add(15 * time.Second)) {
		t.Fatal("decoded JSON with stalled worker_rx_poll_epochs[1] did not raise wedgeSuspected")
	}

	// Legacy helper JSON omitting worker_rx_poll_epochs: decodes nil and stays healthy.
	mLegacy := New()
	mLegacy.liveTrack.reset(1, t0, false)
	for sec := 0; sec <= 20; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		hb := now.Add(-100 * time.Millisecond).Format(time.RFC3339Nano)
		doc := `{"pid":4242,"forwarding_armed":true,"worker_heartbeats":["` + hb + `","` + hb + `"]}`
		var st ProcessStatus
		if err := json.Unmarshal([]byte(doc), &st); err != nil {
			t.Fatalf("unmarshal legacy status: %v", err)
		}
		if len(st.WorkerRXPollEpochs) != 0 {
			t.Fatalf("legacy JSON produced non-empty WorkerRXPollEpochs: %v", st.WorkerRXPollEpochs)
		}
		mLegacy.liveTrack.noteAnswered(1, now)
		mLegacy.noteHelperStatusWithRXEpochs(1, now, st.WorkerHeartbeats, st.WorkerRXPollEpochs, st.ForwardingArmed)
	}
	if mLegacy.liveTrack.wedgeSuspected(t0.Add(20 * time.Second)) {
		t.Fatal("legacy helper omitting worker_rx_poll_epochs falsely raised wedgeSuspected")
	}
}

// TestRXStallRespectsDisarmedGapAndWorkerCountChange19032 verifies the safety
// boundaries against false positives: disarmed helpers, polling gaps (first
// status after a gap needs confirmation), and worker-count changes.
func TestRXStallRespectsDisarmedGapAndWorkerCountChange19032(t *testing.T) {
	t.Run("disarmed_never_stalls", func(t *testing.T) {
		t0 := time.Now()
		tr := newTracker18685(t0)
		for sec := 0; sec <= 30; sec++ {
			now := t0.Add(time.Duration(sec) * time.Second)
			tr.noteAnswered(1, now)
			tr.noteStatusWithRXEpochs(1, now, heartbeats18685(4, now), []uint64{10, 10, 10, 10}, false)
		}
		if tr.wedgeSuspected(t0.Add(30 * time.Second)) {
			t.Fatal("disarmed helper with static rx_poll_epochs raised wedgeSuspected")
		}
	})

	t.Run("first_status_after_gap_needs_confirmation", func(t *testing.T) {
		t0 := time.Now()
		tr := newTracker18685(t0)
		tr.noteAnswered(1, t0)
		tr.noteStatusWithRXEpochs(1, t0, heartbeats18685(4, t0), []uint64{50, 50, 50, 50}, true)

		// 30s polling gap; first poll observes unchanged epoch (streak=1 < 2).
		gapEnd := t0.Add(30 * time.Second)
		tr.noteAnswered(1, gapEnd)
		tr.noteStatusWithRXEpochs(1, gapEnd, heartbeats18685(4, gapEnd), []uint64{50, 50, 50, 50}, true)
		if tr.wedgeSuspected(gapEnd) {
			t.Fatal("single status after a polling gap raised RX-stall verdict")
		}

		// Next poll shows workers resumed advancing.
		next := gapEnd.Add(time.Second)
		tr.noteAnswered(1, next)
		tr.noteStatusWithRXEpochs(1, next, heartbeats18685(4, next), []uint64{51, 51, 51, 51}, true)
		if tr.wedgeSuspected(next) {
			t.Fatal("workers that resumed after polling gap were judged RX-stalled")
		}
	})

	t.Run("worker_count_change_resets_baseline", func(t *testing.T) {
		t0 := time.Now()
		tr := newTracker18685(t0)
		tr.noteAnswered(1, t0)
		tr.noteStatusWithRXEpochs(1, t0, heartbeats18685(2, t0), []uint64{10, 20}, true)
		// Resize from 2 to 4 workers after 20s with overlapping prefix values:
		// must reset baselines rather than attributing the old worker 0/1 timestamps.
		t1 := t0.Add(20 * time.Second)
		tr.noteAnswered(1, t1)
		tr.noteStatusWithRXEpochs(1, t1, heartbeats18685(4, t1), []uint64{10, 20, 30, 40}, true)
		tr.noteAnswered(1, t1.Add(time.Second))
		tr.noteStatusWithRXEpochs(1, t1.Add(time.Second), heartbeats18685(4, t1.Add(time.Second)), []uint64{10, 20, 30, 40}, true)
		if tr.wedgeSuspected(t1.Add(time.Second)) {
			t.Fatal("worker count resize inherited stale stall timestamps")
		}
	})
}

// TestRXStallConcurrentRaceSafety19032 exercises concurrent status updates and
// lock-free/tracker-locked readers under -race.
func TestRXStallConcurrentRaceSafety19032(t *testing.T) {
	m := New()
	t0 := time.Now()
	m.liveTrack.reset(1, t0, false)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		epochs := []uint64{1, 1, 1, 1}
		for i := 0; i < 64; i++ {
			now := t0.Add(time.Duration(i) * time.Second)
			epochs[0]++
			epochs[2]++
			epochs[3]++
			m.liveTrack.noteAnswered(1, now)
			m.noteHelperStatusWithRXEpochs(1, now, heartbeats18685(4, now), epochs, true)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 128; i++ {
			_ = m.HelperWedgeSuspected()
			_ = m.HelperElectionNotReady()
			_ = m.HelperElectionReason()
			_, _ = m.liveTrack.killDue(t0.Add(time.Duration(i) * time.Second))
			_ = m.liveTrack.killReason(t0.Add(time.Duration(i) * time.Second))
		}
	}()
	wg.Wait()
}
