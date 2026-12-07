package fabricsegment

import (
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/bpf"
)

func TestPeerMACConflictRaisesHoldsAndClearsOnce19489(t *testing.T) {
	link := testLink(t)
	type edge struct {
		raised bool
		detail string
	}
	var mu sync.Mutex
	var edges []edge
	tr := NewTracker(link, func(_ Link, raised bool, detail string) {
		mu.Lock()
		edges = append(edges, edge{raised: raised, detail: detail})
		mu.Unlock()
	})

	t0 := time.Unix(5_000_000, 0)
	// Pinned peer MAC, zero, multicast, and short MACs must be ignored.
	tr.ObservePeerMACConflict("10.99.13.2", link.PeerMAC, t0)
	tr.ObservePeerMACConflict("10.99.13.2", net.HardwareAddr{0, 0, 0, 0, 0, 0}, t0)
	tr.ObservePeerMACConflict("10.99.13.2", mac(t, "01:00:5e:00:00:01"), t0)
	tr.ObservePeerMACConflict("10.99.13.2", net.HardwareAddr{1, 2, 3}, t0)
	if got := tr.ConflictAlarm(t0); got != "" {
		t.Fatalf("non-conflict MAC raised alarm: %q", got)
	}

	intruder := mac(t, "18:e8:29:2c:13:7a")
	tr.ObservePeerMACConflict("10.99.13.2", intruder, t0)
	tr.ObservePeerMACConflict("10.99.13.2", intruder, t0.Add(time.Second))
	alarm := tr.ConflictAlarm(t0.Add(2 * time.Second))
	for _, want := range []string{"fab0", "ge-0-0-0", "18:e8:29:2c:13:7a", "10.99.13.2", link.PeerMAC.String(), "2 event(s)", "last 1s ago", "#19489"} {
		if !strings.Contains(alarm, want) {
			t.Errorf("ConflictAlarm %q lacks %q", alarm, want)
		}
	}

	// Held inside AlarmHold.
	tr.Tick(t0.Add(time.Second + AlarmHold))
	if got := tr.ConflictAlarm(t0.Add(time.Second + AlarmHold)); got == "" {
		t.Fatal("conflict alarm cleared inside AlarmHold")
	}

	// Clears once past AlarmHold.
	tr.Tick(t0.Add(time.Second + AlarmHold + time.Second))
	if got := tr.ConflictAlarm(t0.Add(time.Second + AlarmHold + 2*time.Second)); got != "" {
		t.Fatalf("conflict alarm did not clear after AlarmHold: %q", got)
	}
	tr.Tick(t0.Add(2 * AlarmHold)) // no second clear

	mu.Lock()
	defer mu.Unlock()
	if len(edges) != 2 || !edges[0].raised || edges[1].raised || edges[1].detail != ClearConflictHoldExpired {
		t.Fatalf("edges = %+v, want [raise, clear(ClearConflictHoldExpired)]", edges)
	}
}

func TestPeerMACConflictBoundsTableOverflowAndCoexists19489(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Unix(6_000_000, 0)
	mon := NewMonitor(nil)
	mon.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		now = ts
		clockMu.Unlock()
	}
	defer mon.Stop()

	link := testLink(t)
	mon.Update([]Link{link})
	tr := mon.trackerFor(link)
	intruder := mac(t, "18:e8:29:2c:13:7a")

	// Mismatched pinned MAC against an already-armed parent must be ignored.
	mon.ObservePeerMACConflict(link.Parent, "10.99.13.2", mac(t, "10:66:6a:00:00:99"), intruder)
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("mismatched pinned MAC on armed parent raised alarms: %v", alarms)
	}

	// Raise tap at t0, fill tracked table + overflow at t0+5m, verify table cap.
	tr.Observe(intruder, now)
	t5m := now.Add(5 * time.Minute)
	setNow(t5m)
	for i := 0; i < maxTrackedMACs; i++ {
		mon.ObservePeerMACConflict(link.Parent, "10.99.13.2", link.PeerMAC, net.HardwareAddr{0x18, 0xe8, 0x29, 0x00, 0x02, byte(i + 1)})
	}
	// Overflow source arrives 2 minutes later so it outlives the 8 tracked MACs.
	t7m := now.Add(7 * time.Minute)
	setNow(t7m)
	mon.ObservePeerMACConflict(link.Parent, "10.99.13.2", link.PeerMAC, net.HardwareAddr{0x18, 0xe8, 0x29, 0x00, 0x02, 0x99})

	tr.mu.Lock()
	trackedCount, overCount := len(tr.conflictSources), tr.conflictOverflow
	tr.mu.Unlock()
	if trackedCount != maxTrackedMACs || overCount != 1 {
		t.Fatalf("conflict table = %d tracked / %d overflow, want %d / 1", trackedCount, overCount, maxTrackedMACs)
	}
	alarms := mon.Alarms()
	if len(alarms) != 2 || !strings.Contains(alarms[0], "#18719") || !strings.Contains(alarms[1], "#19489") || !strings.Contains(alarms[1], ", and more") {
		t.Fatalf("Alarms() with tap + overflowed conflict = %v", alarms)
	}

	// Tap expires at t0+15m+1s while conflict still has time left.
	tTapExpire := time.Unix(6_000_000, 0).Add(AlarmHold + time.Second)
	setNow(tTapExpire)
	tr.Tick(tTapExpire)
	alarms = mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "#19489") {
		t.Fatalf("Alarms() after tap expiry = %v, want only #19489 conflict", alarms)
	}

	// At t5m + AlarmHold + 1s, the 8 tracked conflict MACs expire while the
	// overflow source (last seen at t7m) is STILL within AlarmHold: alarm must
	// stay raised with NO leading comma ("(, and more)").
	tOverOnly := t5m.Add(AlarmHold + time.Second)
	setNow(tOverOnly)
	tr.Tick(tOverOnly)
	alarms = mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "overflow sources") || strings.Contains(alarms[0], "(, ") {
		t.Fatalf("overflow-only conflict alarm malformed: %v", alarms)
	}

	// Past t7m + AlarmHold, overflow expires and clears cleanly.
	tAllExpire := t7m.Add(AlarmHold + time.Second)
	setNow(tAllExpire)
	tr.Tick(tAllExpire)
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after overflow expiry = %v, want empty", alarms)
	}

	// Verify cBPF filter on pinned link still accepts (catches) intruder MAC.
	raw, err := knownSourceFilter(link.LocalMAC, link.PeerMAC)
	if err != nil {
		t.Fatalf("knownSourceFilter: %v", err)
	}
	prog, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("filter disassemble failed")
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatalf("NewVM: %v", err)
	}
	if n, err := vm.Run(frameFrom(intruder)); err != nil || n == 0 {
		t.Fatalf("cBPF filter dropped intruder %s (n=%d err=%v); pinned filter must catch intruder", intruder, n, err)
	}
}

// TestPeerMACConflictUnarmedPendingAndMergeOnArm19489 (#19489):
// conflicts observed before Monitor.Update arms the fabric link must NOT be
// silently dropped: they surface immediately in Alarms(), merge into the
// Tracker when Update arms the matching PeerMAC, expire after AlarmHold, and
// clear on Update(nil) or link removal.
func TestPeerMACConflictUnarmedPendingAndMergeOnArm19489(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Unix(7_000_000, 0)
	mon := NewMonitor(nil)
	mon.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		now = ts
		clockMu.Unlock()
	}
	defer mon.Stop()

	link := testLink(t)
	intruder := mac(t, "18:e8:29:2c:13:7a")

	// Conflict arrives BEFORE Update arms link.
	mon.ObservePeerMACConflict(link.Parent, "10.99.13.2", link.PeerMAC, intruder)
	alarms := mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "#19489") || !strings.Contains(alarms[0], intruder.String()) {
		t.Fatalf("unarmed conflict Alarms() = %v, want 1 #19489 pending conflict", alarms)
	}

	// Arming link with matching PeerMAC merges pending conflict into Tracker.
	mon.Update([]Link{link})
	tr := mon.trackerFor(link)
	if tr == nil {
		t.Fatal("link did not arm")
	}
	if got := tr.ConflictAlarm(now); !strings.Contains(got, intruder.String()) || !strings.Contains(got, "#19489") {
		t.Fatalf("merged Tracker.ConflictAlarm = %q, want intruder %s", got, intruder)
	}
	if alarms := mon.Alarms(); len(alarms) != 1 || !strings.Contains(alarms[0], "#19489") {
		t.Fatalf("Alarms() after merge = %v, want single merged #19489 alarm", alarms)
	}

	// Update(nil) tears down armed link and clears any pending conflict.
	mon.Update(nil)
	mon.ObservePeerMACConflict(link.Parent, "10.99.13.2", link.PeerMAC, intruder)
	if alarms := mon.Alarms(); len(alarms) != 1 {
		t.Fatalf("expected pending conflict before expiry, got %v", alarms)
	}
	// Pending conflict expires past AlarmHold.
	setNow(now.Add(AlarmHold + time.Second))
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("pending conflict did not expire past AlarmHold: %v", alarms)
	}
}

func TestPeerMACConflictLogTransitionHoldExpiryAndRetirement19489(t *testing.T) {
	t.Run("retirement", func(t *testing.T) {
		h := &captureSlogHandler{}
		prev := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(prev) })

		link := testLink(t)
		mon := NewMonitor(nil)
		defer mon.Stop()
		mon.Update([]Link{link})
		tr := mon.trackerFor(link)

		intruder := mac(t, "18:e8:29:2c:13:7a")
		mon.ObservePeerMACConflict(link.Parent, "10.99.13.2", link.PeerMAC, intruder)
		// Late observe after retirement must be ignored.
		mon.Update(nil)
		tr.ObservePeerMACConflict("10.99.13.2", intruder, time.Now())
		if got := tr.ConflictAlarm(time.Now()); got != "" {
			t.Fatalf("retired tracker re-raised conflict alarm: %q", got)
		}

		recs := h.snapshot()
		if len(recs) != 2 {
			t.Fatalf("records = %+v, want 2 (raise + clear)", recs)
		}
		if recs[0].level != slog.LevelWarn || !strings.Contains(recs[0].msg, "#19489") {
			t.Fatalf("record[0] = %+v, want #19489 WARN", recs[0])
		}
		if recs[1].level != slog.LevelInfo ||
			recs[1].msg != "fabric segment: peer MAC conflict alarm cleared (#19489)" ||
			recs[1].reason != "fabric link identity changed or removed" {
			t.Fatalf("record[1] = %+v, want #19489 INFO clear with clean reason", recs[1])
		}
	})

	t.Run("hold_expiry", func(t *testing.T) {
		h := &captureSlogHandler{}
		prev := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(prev) })

		link := testLink(t)
		t0 := time.Unix(8_000_000, 0)
		tr := NewTracker(link, logTransition)
		tr.ObservePeerMACConflict("10.99.13.2", mac(t, "18:e8:29:2c:13:7a"), t0)
		tr.Tick(t0.Add(AlarmHold + time.Second))

		recs := h.snapshot()
		if len(recs) != 2 {
			t.Fatalf("records = %+v, want 2 (raise + hold-expiry clear)", recs)
		}
		if recs[1].level != slog.LevelInfo ||
			recs[1].msg != "fabric segment: peer MAC conflict alarm cleared (#19489)" ||
			recs[1].reason != ClearConflictHoldExpired {
			t.Fatalf("record[1] = %+v, want ClearConflictHoldExpired INFO log", recs[1])
		}
	})
}
